"""Nœud Boîtes : sauvegardes chiffrées et scellées (vrai programme « age »), restauration d'une partie, page « Sauvegardes »."""
import hashlib
import io
import json
import os
import shutil
import subprocess
import time

import pytest

from test_boxes import config
from test_boxes_backup import MSG, VMAIL_USER, bk, put, site, tree  # noqa: F401
from test_boxes_migration import Doveadm, Webmail
from test_webui import web  # noqa: F401
from test_webui_boxes import admin, node  # noqa: F401

extract, keys = bk.extract, bk.keys
needs_age = pytest.mark.skipif(shutil.which("age") is None, reason="paquet « age » absent")
ACCOUNT = "a@exemple.fr"
IDENTITY = "AGE-SECRET-KEY-1" + "Q" * 58


def again(b):
    """Le nom d'une sauvegarde porte l'heure, à la seconde."""
    time.sleep(1.1)
    return b.destination / b.create()["name"]


@pytest.fixture
def sealed(site):  # noqa: F811
    identity = site.keys.create()
    site.keys.confirm(identity[-8:])
    site.identity_text = identity
    return site


# ------------------------------------------------------------------ clé

@needs_age
def test_key_only_works_once_confirmed(site):  # noqa: F811
    identity = site.keys.create()
    assert site.keys.active() is None and site.create()["encrypted"] is False
    for wrong in ("", "ABCDEFGH", identity[-4:], "é" * 8):
        with pytest.raises(bk.BackupError, match="ne sont pas les 8 derniers"):
            site.keys.confirm(wrong)
    site.keys.confirm(" ".join(identity[-8:].lower()))
    assert site.keys.active() == identity and site.keys.pending() is None
    assert (site.p(keys.SECRETS) / keys.ACTIVE).stat().st_mode & 0o777 == 0o600
    first = keys.key_id(identity)
    site.keys.confirm(site.keys.create()[-8:])
    assert site.keys.active() != identity and site.keys.find(first) == identity     # les anciennes sauvegardes s'ouvrent encore


def test_key_as_the_administrator_may_have_kept_it():
    assert keys.parse_identity(f"{IDENTITY}\n\n{bk.KEY_WARNING}\n") == IDENTITY
    assert keys.parse_identity(f"# créée le…\n {IDENTITY[:40].lower()} {IDENTITY[40:]}\n".split("\n", 1)[1]) == IDENTITY
    for bad in ("", IDENTITY[:-1], IDENTITY + "\n" + IDENTITY[:-1] + "P", "AGE-SECRET-KEY-1" + "B" * 58):
        with pytest.raises(bk.BackupError, match="invalide"):
            keys.parse_identity(bad)


def test_unreadable_key_or_missing_program_never_falls_back_to_clear(site, monkeypatch):  # noqa: F811
    put(site.root, "etc/spambuntu/secrets/backup.key", b"abime")
    with pytest.raises(bk.BackupError, match="illisible"):
        site.create()
    put(site.root, "etc/spambuntu/secrets/backup.key", IDENTITY.encode())
    monkeypatch.setenv("PATH", "/nulle-part")
    with pytest.raises(bk.BackupError, match="n'est pas installé"):
        site.create()
    assert site.names() == [] and not list(site.destination.glob(".en-cours*"))


# ------------------------------------------------------------------ chiffrement et sceau

@needs_age
def test_sealed_backup_reveals_nothing_and_restores(sealed):
    before = tree(sealed.root)
    path = sealed.destination / sealed.create()["name"]
    assert sorted(p.name for p in path.iterdir()) == ["fichiers.tar.gz.age", "manifest.json", "manifest.mac", "sogo.dump.age"]
    for part in path.iterdir():
        assert part.stat().st_mode & 0o777 == 0o600 and sealed.identity_text.encode() not in part.read_bytes()
    assert b"PGDMP" not in (path / "sogo.dump.age").read_bytes()
    names = subprocess.run("age -d -i {} {} | tar tz".format(sealed.p(keys.SECRETS) / keys.ACTIVE, path / "fichiers.tar.gz.age"),
                           shell=True, capture_output=True, text=True, check=True).stdout
    assert "sogo-db.password" in names and "backup.key" not in names        # la clé ne voyage jamais avec les données
    put(sealed.root, MSG, b"perdu")
    sealed.restore(path)
    after = tree(sealed.root)
    assert after[MSG] == before[MSG] and sealed.keys.active() == sealed.identity_text
    assert sealed.runner.restored[-1].startswith(b"PGDMP")


@needs_age
def test_new_machine_needs_the_key_then_keeps_it(sealed):
    path = sealed.destination / sealed.create()["name"]
    shutil.rmtree(sealed.p(keys.SECRETS))
    for given in (None, IDENTITY):
        sealed.given = given
        with pytest.raises(bk.BackupError, match="clé"):
            sealed.restore(path)
    sealed.given = sealed.identity_text
    sealed.restore(path)
    assert sealed.keys.active() == sealed.identity_text


@needs_age
def test_forged_backups_are_refused(sealed, tmp_path):
    clear_first = sealed.keys.active()
    sealed.keys.disable()
    clear = sealed.destination / sealed.create()["name"]
    sealed.keys.install(clear_first)
    path = again(sealed)
    good = {p.name: p.read_bytes() for p in path.iterdir()}
    before = tree(sealed.root)

    def refused(match, target=path):
        for action in (sealed.verify, sealed.restore, lambda f: extract.extract(sealed, f, extract.Choice(ACCOUNT))):
            with pytest.raises(bk.BackupError, match=match):
                action(target)
        for name, data in good.items():
            (path / name).write_bytes(data)

    manifest = json.loads(good["manifest.json"])
    (path / "manifest.json").write_text(json.dumps({**manifest, "hostname": "autre"}))
    refused("sceau")
    # Celui qui connaît la clé publique chiffre une archive à lui et refait un manifeste cohérent : il lui manque le sceau.
    public = subprocess.run(["age-keygen", "-y", str(sealed.p(keys.SECRETS) / keys.ACTIVE)], capture_output=True, text=True, check=True).stdout.strip()
    forged = subprocess.run(["age", "-r", public], input=b"faux", capture_output=True, check=True).stdout
    manifest["files"]["fichiers.tar.gz.age"] = {"size": len(forged), "sha256": hashlib.sha256(forged).hexdigest()}
    (path / "fichiers.tar.gz.age").write_bytes(forged)
    (path / "manifest.json").write_text(json.dumps(manifest))
    refused("sceau")
    (path / "fichiers.tar.gz.age").write_bytes(forged)                      # fichier échangé, manifeste d'origine
    refused("illisible|empreinte|falsifié")
    data = bytearray(good["fichiers.tar.gz.age"])
    data[len(data) // 2] ^= 1
    (path / "fichiers.tar.gz.age").write_bytes(data)
    refused("illisible|empreinte|falsifié")
    (path / "manifest.mac").unlink()
    refused("illisible")
    renamed = path.with_name("boites-20990101T000000Z")                     # ancienne sauvegarde présentée comme la dernière
    shutil.copytree(path, renamed)
    refused("en réalité", renamed)
    with pytest.raises(bk.BackupError, match="ni chiffrée ni scellée"):     # retour au clair : jamais sans accord
        sealed.restore(clear)
    assert tree(sealed.root) == before
    sealed.accept_clear = True
    sealed.restore(clear)


# ------------------------------------------------------------------ restauration d'une partie

@pytest.fixture
def mailbox(site):  # noqa: F811
    """Compte avec trois dossiers ; `go` lance une restauration avec un Dovecot et un webmail simulés."""
    put(site.root, "etc/spambuntu/boxes.json", json.dumps(config()).encode(), 0o640)
    maildir = f"{VMAIL_USER}/Maildir"
    for n, (where, flags) in enumerate((("", "S"), (".Projets/", "FS"), (".Projets.R&AOk-union/", ""), (".Sent/", "S"))):
        body = f"From: =?utf-8?q?Zo=C3=A9?= <z{n}@ext.fr>\r\nSubject: sujet {n}\r\n suite\r\n\r\ncorps {n}".encode()
        os.utime(put(site.root, f"{maildir}/{where}cur/{n}.M{n}.boites,S={len(body)}:2,{flags}a", body), (1_700_000_000 + n,) * 2)
    put(site.root, "var/vmail/exemple.fr/b/Maildir/cur/9.M9.boites:2,", b"Subject: autre compte\r\n\r\n")
    site.saved = site.destination / site.create()["name"]
    doveadm = Doveadm(site.root / "var/vmail")

    def go(**choice):
        return extract.extract(site, site.saved, extract.Choice(ACCOUNT, **{"scopes": ("mail",), **choice}), run=doveadm)
    site.go = go
    site.box = lambda: {k.split("Maildir/")[1]: v for k, v in tree(site.root).items() if k.startswith(maildir)}
    return site


def test_browse(mailbox):
    seen = extract.browse(mailbox, mailbox.saved)
    assert {a["address"]: a["messages"] for a in seen["accounts"]} == {ACCOUNT: 5, "b@exemple.fr": 1}
    seen = extract.browse(mailbox, mailbox.saved, ACCOUNT)
    assert [f["name"] for f in seen["folders"]] == ["INBOX", "Projets", "Projets/Réunion", "Sent"] and not seen["messages"]
    seen = extract.browse(mailbox, mailbox.saved, ACCOUNT, search="SUJET 1")
    assert [(m["from"], m["subject"], m["folder"]) for m in seen["messages"]] == [("Zoé <z1@ext.fr>", "sujet 1 suite", "Projets")]
    index = extract.index_path(mailbox, mailbox.saved.name)
    kept = list(extract.read_index(index))
    assert index.stat().st_mode & 0o777 == 0o600
    index.unlink()                                                          # sauvegarde d'avant, ou machine neuve
    assert extract.browse(mailbox, mailbox.saved) == {"indexed": False}
    extract.build_index(mailbox, mailbox.saved)
    assert sorted(map(str, extract.read_index(index))) == sorted(map(str, kept))
    extract.prune_indexes(index.parent, [])
    assert not index.exists()


def test_nothing_is_added_twice_nor_changed(mailbox):
    before = tree(mailbox.root)
    assert mailbox.go()["mail"] == {"added": 0, "present": 5, "elsewhere": 0, "folders": []}
    assert tree(mailbox.root) == before


def test_one_message_one_folder_then_the_account(mailbox):
    before = mailbox.box()
    projects = mailbox.root / VMAIL_USER / "Maildir/.Projets"
    shutil.rmtree(projects)
    shutil.rmtree(projects.with_name(".Projets.R&AOk-union"))
    new = put(mailbox.root, f"{VMAIL_USER}/Maildir/cur/50.M50.boites:2,", b"recu depuis")
    ident = extract.browse(mailbox, mailbox.saved, ACCOUNT, "Projets")["messages"][0]["id"]
    assert mailbox.go(messages=(ident,))["mail"]["added"] == 1
    assert mailbox.go(messages=(ident,))["mail"] == {"added": 0, "present": 1, "elsewhere": 0, "folders": []}
    assert mailbox.go(folder="Projets")["mail"]["added"] == 1               # le sous-dossier
    assert mailbox.go()["mail"]["added"] == 0
    restored = {k: v for k, v in mailbox.box().items() if ".spambuntu," in k}
    assert sorted((k.split("/")[0].replace("é", "&AOk-"), v[0], v[2], k.split(":2,")[1]) for k, v in restored.items()) == sorted(
        (k.split("/")[0], v[0], v[2], k.split(":2,")[1].rstrip("a")) for k, v in before.items() if "Projets" in k)
    assert new.read_bytes() == b"recu depuis"
    for bad, match in (({"folder": "Absent"}, "aucun message"), ({"messages": ("0" * 16,)}, "ne se trouve pas")):
        with pytest.raises(bk.BackupError, match=match):
            mailbox.go(**bad)


def test_moved_messages_stay_where_they_are_but_the_trash_does_not_count(mailbox):
    maildir = mailbox.root / VMAIL_USER / "Maildir"
    sent = next((maildir / ".Sent/cur").iterdir())
    (maildir / ".Archive/cur").mkdir(parents=True)
    os.rename(sent, maildir / ".Archive/cur" / sent.name)
    assert mailbox.go()["mail"]["elsewhere"] == 1
    (maildir / ".Trash/cur").mkdir(parents=True)
    os.rename(maildir / ".Archive/cur" / sent.name, maildir / ".Trash/cur" / sent.name)
    assert mailbox.go()["mail"]["added"] == 1


def test_apart(mailbox):
    before = mailbox.box()
    done = mailbox.go(apart=True)["mail"]
    assert done["added"] == 5 and all(f.startswith("Restauration ") for f in done["folders"])
    assert before.items() <= mailbox.box().items()
    assert mailbox.go(apart=True)["mail"]["added"] == 0


def test_a_small_quota_is_said_before_writing(mailbox):
    shutil.rmtree(mailbox.root / VMAIL_USER / "Maildir")
    data = config()
    for account in data["accounts"]:
        account["quota_mb"] = 1
    put(mailbox.root, "etc/spambuntu/boxes.json", json.dumps(data).encode())
    put(mailbox.root, f"{VMAIL_USER}/Maildir/cur/1.M1,S=1048570:2,", b"x")
    before = mailbox.box()
    with pytest.raises(bk.BackupError, match="quota"):
        mailbox.go()
    assert mailbox.box() == before


def test_deleted_account(mailbox):
    data = config()
    data["accounts"] = [a for a in data["accounts"] if a["address"] != ACCOUNT]
    data["aliases"] = []
    old = next(a for a in config()["accounts"] if a["address"] == ACCOUNT)
    put(mailbox.root, "etc/spambuntu/boxes.json", json.dumps(data).encode())
    shutil.rmtree(mailbox.root / VMAIL_USER)
    with pytest.raises(bk.BackupError, match="--recreate"):
        mailbox.go()

    class Applier:
        applied = None

        def apply(self, cfg):
            self.applied = cfg

        def group(self, name):
            return None
    applier = Applier()
    report = extract.extract(mailbox, mailbox.saved, extract.Choice(ACCOUNT, ("mail",), recreate=True), run=Doveadm(mailbox.root / "var/vmail"), applier=applier)
    assert report["recreated"] and report["mail"]["added"] == 5
    assert next(a for a in applier.applied["accounts"] if a["address"] == ACCOUNT)["password_hash"] == old["password_hash"]


def test_a_damaged_backup_changes_nothing(mailbox):
    shutil.rmtree(mailbox.root / VMAIL_USER / "Maildir/.Projets")
    path = mailbox.saved / "fichiers.tar.gz"
    data = bytearray(path.read_bytes())
    data[-5] ^= 1                                       # tout est lisible, seule l'empreinte trahit la modification
    path.write_bytes(data)
    before = tree(mailbox.root)
    with pytest.raises(bk.BackupError):
        mailbox.go()
    assert tree(mailbox.root) == before and not [p for p in (mailbox.root / "var/vmail").iterdir() if p.name.startswith(".")]


@pytest.mark.parametrize("bad", [
    {"account": "../b@exemple.fr"}, {"account": "a@exemple.fr'; --"}, {"account": "a"}, {"messages": ("../x",)}, {"scopes": ()},
    {"scopes": ("tout",)}, {"folder": ""}, {"folder": 3}, {"messages": ["0" * 16] * 1001}])
def test_hostile_choices(bad):
    with pytest.raises(bk.BackupError):
        extract.Choice(**{"account": ACCOUNT, **bad})


def test_folder_names_never_become_options_or_paths():
    assert extract.safe_folder("-A/~x/../ok") == "_A/_x/ok" and extract.safe_folder("..") == "INBOX"
    assert extract.utf7_decode("&-co &AOk-t&AOk- &bad") == "&co été &bad" and extract.folder_of("a.&AAo-") == "a/?"


# ------------------------------------------------------------------ agendas et contacts

def test_objects_missing_are_added_and_changes_kept():
    webmail, path = Webmail(), f"/Users/{ACCOUNT}/Calendar/personal"

    def md5(text):
        return hashlib.md5(text.encode()).hexdigest()
    state = {path: {"id": 7, "name": "Agenda", "items": {"meme.ics": md5("A"), "change.ics": md5("B2"), "efface.ics": ""}, "acl": [["b@exemple.fr", "ObjectViewer"]]}}
    calls, sent = [], []

    def psql(sql, db="sogo"):
        calls.append(sql)
        return json.dumps(state) if sql.startswith("SELECT") else ""

    def restore(uid, tables):
        for where, table in tables.items():
            sent.append(table)
            state[where]["items"].update({r["c_name"]: md5(r["c_content"]) for r in table["records"]})
    saved = {path: {"name": "Agenda", "items": {"meme.ics": "A", "change.ics": "B", "efface.ics": "C", "l'ete.ics": "D", "a/b.ics": "E"}}}
    assert extract.put_objects(ACCOUNT, saved, False, psql, restore) == {"added": 2, "replaced": 0, "present": 1, "changed": 1, "refused": 1}
    assert sorted(r["c_name"] for r in sent[0]["records"]) == ["efface.ics", "l'ete.ics"] and sent[0]["acl"] == {"b@exemple.fr": ["ObjectViewer"]}
    assert not any("change.ics" in c for c in calls)
    assert extract.put_objects(ACCOUNT, saved, True, psql, restore)["replaced"] == 1
    assert any("DELETE FROM sogo_store" in c and "'change.ics'" in c for c in calls) and webmail


def test_scratch_database_is_always_dropped(site, tmp_path):  # noqa: F811
    calls = []

    def psql(sql, db="sogo"):
        calls.append((db, sql.split(" ")[0]))
        return "{}"
    dump = put(tmp_path, "d", b"PGDMP")
    site.runner.fail = "pg_restore"
    with pytest.raises(bk.BackupError):
        extract.saved_objects(site, dump, ACCOUNT, ["Calendar"], psql)
    assert calls[-1] == ("postgres", "DROP")
    assert "-t sogo_store -d spambuntu_restauration" in site.runner.calls[-1] and "--clean" not in site.runner.calls[-1]


# ------------------------------------------------------------------ demandes de la console

def test_console_requests(mailbox):
    name = mailbox.saved.name
    listed = bk.console(mailbox, {"action": "list"})
    assert listed["backups"][0]["name"] == name and listed["backups"][0]["indexed"] and listed["key"] is None
    for bad in ({}, {"action": "restore"}, {"action": "browse", "backup": "/etc"}, {"action": "browse", "backup": "../x"}, {"action": "browse", "backup": 3},
                {"action": "extract", "backup": name, "account": "x"}, {"action": "extract", "backup": name, "account": ACCOUNT, "scopes": "mail"},
                {"action": "key-confirm", "tail": ["x"]}):
        with pytest.raises(bk.BackupError):
            bk.console(mailbox, bad)
    assert bk.console(mailbox, {"action": "extract", "backup": name, "account": ACCOUNT, "scopes": ["mail"]}) == {}
    state = mailbox.p(bk.boxes.STATE_DIR)
    assert mailbox.runner.calls[-1] == "systemctl start --no-block spambuntu-boxes-restore.service"
    assert json.loads((state / extract.STATUS_NAME).read_text())["running"] is True
    assert (state / bk.REQUEST_NAME).stat().st_mode & 0o777 == 0o600
    assert bk.cmd_request(mailbox) == 0 and not (state / bk.REQUEST_NAME).exists()
    status = json.loads((state / extract.STATUS_NAME).read_text())
    assert status["ok"] and not status["running"] and "Messages remis : 0" in status["lines"][0] and "sujet" not in json.dumps(status)
    assert bk.cmd_request(mailbox) == 0                                     # plus rien à faire
    with mailbox.lock(), pytest.raises(bk.BackupError, match="déjà en cours"):
        bk.console(mailbox, {"action": "index", "backup": name})


def test_console_page(admin):  # noqa: F811
    asked = []
    name = "boites-20260101T000000Z"
    answers = {"list": {"backups": [{"name": name, "at": 1, "size": 10, "hostname": "h", "encrypted": False, "readable": True, "indexed": True},
                                    {"name": "boites-20260102T000000Z", "error": "<abîmé>"}], "key": None, "pending": "abc"},
               "key-create": {"key": IDENTITY, "id": "abc"},
               "browse": {"indexed": True, "folders": [{"name": "INBOX", "messages": 1}], "total": 1, "page": 1, "pages": 1,
                          "messages": [{"id": "0" * 16, "folder": "INBOX", "date": 1, "size": 1, "from": "<b>x</b>", "subject": "s"}]}}
    entries = []

    def tool(program, args, timeout, stdin=None):
        assert (program, args) == ("spambuntu-boxes-backup", ["console"])
        asked.append(json.loads(stdin))
        return {"ok": True, **answers.get(asked[-1]["action"], {})}
    admin.app.config.update(TOOL_RUNNER=tool, AUDIT_HOOK=lambda event, actor, detail: entries.append((event, detail)))
    page = admin.get("/sauvegardes")
    assert "ne sont pas chiffrées" in page and "&lt;abîmé&gt;" in page and "style=" not in page and f"/sauvegardes/{name}" in page
    shown = admin.post("/sauvegardes/cle")
    assert IDENTITY in shown.get_data(as_text=True) and "définitivement" in shown.get_data(as_text=True) and shown.headers["Cache-Control"] == "no-store"
    assert IDENTITY not in admin.get("/sauvegardes") and IDENTITY not in json.dumps(entries)
    admin.post("/sauvegardes/cle/confirmer", tail="ABCDEFGH")
    page = admin.get(f"/sauvegardes/{name}?compte={ACCOUNT}&dossier=INBOX")
    assert "&lt;b&gt;x" in page and "<b>x" not in page and "style=" not in page
    assert ("boxes.backup", {"action": "browse", "backup": name, "account": ACCOUNT}) in entries
    admin.post(f"/sauvegardes/{name}/restaurer", account=ACCOUNT, what="messages", message=["0" * 16], apart="on")
    assert asked[-1] == {"action": "extract", "backup": name, "account": ACCOUNT, "apart": True, "recreate": False, "other_holder": False, "replace": False,
                         "accept_clear": False, "messages": ["0" * 16]}
    before = len(asked)
    assert admin.post(f"/sauvegardes/{name}/restaurer", account=ACCOUNT, what="messages").status_code == 302 and len(asked) == before
    assert admin.post(f"/sauvegardes/{name}/restaurer", account=ACCOUNT, what="x").status_code == 400


# ------------------------------------------------------------------ relecture de sécurité

def test_a_senders_malformed_header_does_not_block_browsing(mailbox):
    put(mailbox.root, f"{VMAIL_USER}/Maildir/cur/77.M77.boites:2,", b"From: x@y\nSubject: =?utf-8?b?a?=\n\nx")
    found = extract.browse(mailbox, again(mailbox), ACCOUNT, "INBOX")["messages"]
    assert "=?utf-8?b?a?=" in [m["subject"] for m in found]


def test_stage_swapped_by_vmail_never_redirects_root(tmp_path):
    """« vmail » possède /var/vmail : il renomme le dossier réservé et met un lien vers /etc/cron.d à sa place."""
    target, stage = tmp_path / "cron.d", tmp_path / "vmail/.restauration-fine-x"
    target.mkdir()
    stage.parent.mkdir()
    entry = bk.tarfile.TarInfo(f"{VMAIL_USER}/Maildir/cur/1.M1.x:2,S")
    entry.size = 4
    with extract.open_stage(stage) as held:
        stage.rename(tmp_path / "vmail/ailleurs")
        stage.symlink_to(target)
        picker = extract.Picker(extract.Choice(ACCOUNT), held, 100)
        picker.add("var/vmail", "", entry, io.BytesIO(b"mail"))
        assert not list(target.iterdir()) and picker.take(picker.messages[0]) == b"mail"
    assert not list(target.iterdir()) and not list((tmp_path / "vmail/ailleurs").iterdir())


def test_saved_database_is_only_opened_with_a_powerless_role(site, tmp_path):  # noqa: F811
    sql, env = [], []
    answer = {f"/Users/{ACCOUNT}/Calendar/personal": {"name": "A", "items": {"x.ics": "X"}}}

    def run(cmd, **kw):
        env.append((cmd, kw.get("env", {}).get("PGPASSWORD")))
        return subprocess.CompletedProcess(cmd, 0, json.dumps(answer).encode(), b"")
    site.run = run
    dump = put(tmp_path, "d", b"PGDMP")

    def psql(text, db="sogo"):
        assert db == "postgres"                     # le superutilisateur n'ouvre jamais la base provisoire
        sql.append(text)
        return ""
    assert extract.saved_objects(site, dump, ACCOUNT, ["Calendar"], psql) == answer
    assert [c[4] for c, _ in env] == ["pg_restore", "psql"] and all(c[:3] == ["runuser", "-u", "nobody"] and "spambuntu_restauration" in c for c, _ in env)
    assert all(p and p not in " ".join(c) and any(p in s for s in sql) for c, p in env) and "NOSUPERUSER" in "".join(sql)
    for bad in ({"/Users/b@exemple.fr/Calendar/personal": {"name": "", "items": {}}}, {f"/Users/{ACCOUNT}/Calendar/a/b": {"name": "", "items": {}}},
                {f"/Users/{ACCOUNT}/Calendar/a": []}, []):
        answer = bad
        with pytest.raises(bk.BackupError, match="inattendu"):
            extract.saved_objects(site, dump, ACCOUNT, ["Calendar"], psql)


@pytest.mark.parametrize("field", ["created", "entries", "size"])
def test_absurd_numbers_in_a_manifest_do_not_break_the_list(site, field):  # noqa: F811
    path = again(site) / "manifest.json"
    data = json.loads(path.read_text())
    (data["files"]["sogo.dump"] if field == "size" else data)[field] = 10 ** 400
    path.write_text(json.dumps(data))
    assert "invalide" in bk.console(site, {"action": "list"})["backups"][0]["error"]


def test_console_cannot_replace_the_key_in_service(site, monkeypatch):  # noqa: F811
    monkeypatch.setattr(keys, "generate", lambda: IDENTITY)
    bk.console(site, {"action": "key-create"})
    bk.console(site, {"action": "key-confirm", "tail": IDENTITY[-8:]})
    site.keys._write(keys.PENDING, IDENTITY[:-1] + "P")
    for request in ({"action": "key-create"}, {"action": "key-confirm", "tail": "Q" * 7 + "P"}):
        with pytest.raises(bk.BackupError, match="déjà en service"):
            bk.console(site, request)
    assert site.keys.active() == IDENTITY


def test_recreating_an_account_needs_the_settings_right(admin, monkeypatch):  # noqa: F811
    import kit
    asked = []

    def tool(program, args, timeout, stdin=None):
        asked.append(json.loads(stdin)["action"])
        return {"ok": True, "indexed": True, "folders": [], "messages": [], "total": 0, "page": 1, "pages": 1}
    admin.app.config.update(TOOL_RUNNER=tool)
    allowed = kit.Kit.can
    monkeypatch.setattr(kit.Kit, "can", lambda self, right: right != "config.write" and allowed(self, right))
    admin.post("/sauvegardes/boites-20260101T000000Z/restaurer", account=ACCOUNT, what="account", scope="mail", recreate="on")
    assert "extract" not in asked
    admin.post("/sauvegardes/boites-20260101T000000Z/restaurer", account=ACCOUNT, what="account", scope="mail")
    assert "extract" in asked
