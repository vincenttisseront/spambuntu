"""Sauvegarde : chiffrement, contenu, contrôles avant restauration, retour arrière, planification, droits."""
import io
import json
import os
import re
import tarfile
import time

import pytest
from werkzeug.security import generate_password_hash

import app  # noqa: F401  place appliance/admin dans le chemin des modules
import spambuntu_accounts as acc
import spambuntu_backup as backup
import spambuntu_config as config
import spambuntu_mail as mail
from test_admin import account
from test_webui import PASSWORD, auth, web  # noqa: F401

PHRASE = "une phrase vraiment secrète"


def tree(root, **over):
    """Appliance factice : {chemin: contenu}."""
    files = {"/etc/spambuntu/mail.json": json.dumps({**mail.validate({}), "domains": [{"name": "exemple.fr", "relay": "mail.exemple.fr:25"}]}),
             "/etc/spambuntu/webui.json": json.dumps({"admin_user": "admin", "password_hash": generate_password_hash(PASSWORD), "secret_key": "k" * 64}),
             "/etc/spambuntu/conf.d/alerts.json": json.dumps({"enabled": True, "recipients": ["admin@exemple.fr"]}), "/etc/spambuntu/conf.d/alerts.secrets": '["webhook_url"]',
             "/etc/spambuntu/secrets/alerts.json": '{"webhook_url": "https://hooks.test/x"}', "/etc/spambuntu/tls/console.key": "CLE", "/etc/spambuntu/webui.env": "SPAMBUNTU_BIND=0.0.0.0:8443\n",
             "/etc/spambuntu-ai/ai.json": '{"mode": "off"}', "/etc/spambuntu-ai/ai.token": "jeton", "/etc/spambuntu-portal/portal.key": "ab" * 32,
             "/var/lib/spambuntu/dkim/exemple.fr/s1.key": "DKIM", "/var/lib/spambuntu/portal/lists.json": "{}", "/etc/spambuntu/secrets/audit.key": "NON", "/etc/spambuntu/role": "gateway",
             "/etc/spambuntu/update-pubkey.pem": "NON", "/etc/spambuntu/siem/client.key": "NON", "/etc/spambuntu-futur/reglages.json": "{}", **over}
    for name, text in files.items():
        path = root / name.lstrip("/")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


@pytest.fixture
def here(tmp_path):
    return tree(tmp_path / "ici")


def names(root):
    return {k: v[0] for k, v in backup.collect(root=root).items()}


# ------------------------------------------------------------------ archive

def test_archive_round_trip_and_wrong_passphrase(here):
    name, blob = backup.make(PHRASE, root=here)
    assert backup.NAME_RE.fullmatch(name) and blob.startswith(backup.MAGIC)
    assert not any(s in blob for s in (b"exemple.fr", b"hooks.test", b"DKIM", b"mail.json", b"secret"))        # rien ne filtre hors de l'en-tête
    meta, files = backup.unpack(backup.decrypt(blob, PHRASE))
    assert {k: v[0] for k, v in files.items()} == names(here) and meta["version"]
    with pytest.raises(backup.BackupError, match="Phrase secrète incorrecte"):
        backup.decrypt(blob, PHRASE + " ")
    assert backup.make(PHRASE, root=here)[1][60:200] != blob[60:200]                                          # sel et nonce neufs à chaque fois


def test_what_must_stay_home_is_never_saved(here):
    found = names(here)
    assert not any(b"NON" in v for v in found.values())
    assert "/etc/spambuntu-futur/reglages.json" in found and backup.group_of("/etc/spambuntu-futur/reglages.json") == "system"
    assert set(backup.collect({"mail"}, here)) == {"/etc/spambuntu/mail.json"}


def test_any_altered_byte_is_detected(here):
    blob = bytearray(backup.make(PHRASE, root=here)[1])
    for position in (len(backup.MAGIC) + 30, len(blob) // 2, len(blob) - 1):
        bad = bytearray(blob)
        bad[position] ^= 1
        with pytest.raises(backup.BackupError):
            backup.decrypt(bytes(bad), PHRASE)


@pytest.mark.parametrize("header", [b"", b"PK\x03\x04", backup.MAGIC, backup.MAGIC + b"\xff\xff\xff\xff", backup.MAGIC + b"\x00\x00\x00\x02{}"])
def test_foreign_files_are_refused(header):
    with pytest.raises(backup.BackupError):
        backup.decrypt(header + b"x" * 50, PHRASE)


def test_header_cannot_ask_for_a_ruinous_derivation(here):
    blob = backup.make(PHRASE, root=here)[1]
    with pytest.raises(backup.BackupError, match="version plus récente"):
        backup.decrypt(blob.replace(b'"n": 65536', b'"n": 99999', 1), PHRASE)


def archive(entries, manifest=None):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, data in ([("manifest.json", json.dumps(manifest).encode())] if manifest is not None else []) + entries:
            info = tarfile.TarInfo(name)
            if isinstance(data, str):
                info.type, info.linkname = tarfile.SYMTYPE, data
                tar.addfile(info)
            else:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def sha(data):
    import hashlib
    return hashlib.sha256(data).hexdigest()


@pytest.mark.parametrize("path", ["/etc/passwd", "/etc/spambuntu/../passwd", "/etc/spambuntu/secrets/audit.key", "/etc/spambuntu/update-pubkey.pem", "/etc/spambuntu/role", "/etc/sudoers.d/x",
                                  "/var/lib/spambuntu/dkim/../../../../etc/cron.d/x", "etc/spambuntu/mail.json", "/etc/spambuntu/conf.d/X.json", "/etc/spambuntu/secrets/.accounts.lock",
                                  "/etc/spambuntu-ai/../shadow", "/etc/spambuntu/mail.json\n"])
def test_crafted_paths_are_refused(path):
    blob = archive([(f"files{path}", b"x")], {"created": 1, "files": {path: {"mode": 0o644, "owner": "root:root", "sha256": sha(b"x")}}})
    with pytest.raises(backup.BackupError):
        backup.unpack(blob)


def test_links_extra_files_and_bombs_are_refused(monkeypatch):
    good = {"/etc/spambuntu/mail.json": {"mode": 0o644, "owner": "root:root", "sha256": sha(b"{}")}}
    for blob in (archive([("files/etc/spambuntu/mail.json", "/etc/shadow")], {"files": good}), archive([("files/etc/spambuntu/mail.json", b"{}"), ("autre", b"x")], {"files": good}),
                 archive([("files/etc/spambuntu/mail.json", b"{ }")], {"files": good}), archive([], {"files": good}), archive([], {"files": []}), b"pas une archive", archive([("x", b"y")])):
        with pytest.raises(backup.BackupError):
            backup.unpack(blob)
    monkeypatch.setattr(backup, "MAX_CONTENT", 1000)
    with pytest.raises(backup.BackupError, match="démesurée"):
        backup.unpack(archive([("etc-spambuntu/mail.json", b"\0" * 5000)]))


def test_setuid_and_foreign_owners_are_dropped(tmp_path):
    name = "/etc/spambuntu/mail.json"
    _, files = backup.unpack(archive([(f"files{name}", b"{}")], {"created": 1, "files": {name: {"mode": 0o4777, "owner": "postfix:shadow", "sha256": sha(b"{}")}}}))
    assert files[name][1] == 0o755
    backup.write_file(tmp_path / "x", *files[name])
    assert (tmp_path / "x").stat().st_mode & 0o7777 == 0o755


# ------------------------------------------------------------------ restauration

def test_restore_on_a_new_machine_is_identical(here, tmp_path):
    new = tree(tmp_path / "neuve", **{"/etc/spambuntu/mail.json": json.dumps(mail.validate({})), "/etc/spambuntu/conf.d/alerts.json": "{}", "/etc/spambuntu/secrets/alerts.json": "{}"})
    (new / "var/lib/spambuntu/dkim/exemple.fr/s1.key").unlink()
    _, files = backup.unpack(backup.decrypt(backup.make(PHRASE, root=here)[1], PHRASE))
    view = {i["id"]: i for i in backup.describe(files, {}, new)["items"]}
    assert view["mail"]["state"] == "changed" and view["dkim"]["state"] == "new" and view["ai"]["state"] == "same" and view["accounts"]["admin"]
    applied = []
    result = backup.restore(files, backup.items_of(files), new, apply=lambda: applied.append(1), run=lambda *a, **k: None)
    assert applied == [1] and names(new) == names(here) and result["copy"].startswith("avant-restauration-")
    copy = new / "var/lib/spambuntu/backups" / result["copy"]
    assert oct(copy.stat().st_mode & 0o777) == "0o600"
    before = backup.unpack(copy.read_bytes())[1]
    assert json.loads(before["/etc/spambuntu/mail.json"][0])["domains"] == []                                 # la copie de sécurité permet de revenir


def test_selective_restore_touches_nothing_else(here, tmp_path):
    new = tree(tmp_path / "neuve", **{"/etc/spambuntu/mail.json": json.dumps(mail.validate({})), "/etc/spambuntu/conf.d/alerts.json": "{}"})
    files = backup.collect(root=here)
    backup.restore(files, ["section:alerts"], new, apply=lambda: None, run=lambda *a, **k: None)
    assert names(new)["/etc/spambuntu/conf.d/alerts.json"] == names(here)["/etc/spambuntu/conf.d/alerts.json"]
    assert json.loads(names(new)["/etc/spambuntu/mail.json"])["domains"] == []


def test_a_refusal_by_postfix_brings_everything_back(here, tmp_path):
    new = tree(tmp_path / "neuve", **{"/etc/spambuntu/mail.json": json.dumps(mail.validate({}))})
    (new / "var/lib/spambuntu/dkim/exemple.fr/s1.key").unlink()
    before, calls = names(new), []

    def refuse():
        calls.append(1)
        if len(calls) == 1:
            raise mail.MailError("Configuration Postfix refusée : essai")
    with pytest.raises(backup.BackupError, match="rien n'a changé : Configuration Postfix refusée"):
        backup.restore(backup.collect(root=here), backup.items_of(backup.collect(root=here)), new, apply=refuse, run=lambda *a, **k: None)
    assert names(new) == before and len(calls) == 2


@pytest.mark.parametrize("path, text, item", [
    ("/etc/spambuntu/mail.json", '{"domains": [{"name": "x;y", "relay": "z"}]}', "mail"), ("/etc/spambuntu/conf.d/alerts.json", '{"recipients": ["pas une adresse"]}', "section:alerts"),
    ("/etc/spambuntu/conf.d/inconnue.json", "{}", "section:inconnue"), ("/etc/spambuntu/webui.json", "{}", "accounts"), ("/etc/spambuntu/webui.json", "[", "accounts"),
    ("/etc/spambuntu/secrets/accounts.json", json.dumps({"accounts": {}, "roles": [], "policy": {}}), "accounts"),
    ("/etc/spambuntu-ai/ai.json", '{"mode": "tout"}', "ai")])
def test_invalid_content_is_refused_before_anything_is_written(here, tmp_path, path, text, item):
    new = tree(tmp_path / "neuve")
    bad = backup.collect(root=tree(tmp_path / "mauvaise", **{path: text}))
    assert {i["id"]: i for i in backup.describe(bad, {}, new)["items"]}[item]["error"]
    before = names(new)
    with pytest.raises(backup.BackupError):
        backup.restore(bad, [item], new, apply=lambda: pytest.fail("appliqué"), run=lambda *a, **k: None)
    assert names(new) == before


@pytest.mark.parametrize("line", ["systemctl = /tmp/x", "pubkey = /var/lib/spambuntu/backup/user/x.pem", "opt_dir = /tmp", "allow_nonroot = yes", "token_file = /etc/shadow",
                                  "restart_units = ssh.service", "config_dir = /root", "source = branch", "# commentaire\rsystemctl = /tmp/x", "# commentaire\rsource = branch"])
def test_a_crafted_update_conf_cannot_lead_root_elsewhere(here, tmp_path, line):
    """Ces clés sont lues par le moteur de mise à jour, en root : une sauvegarde forgée ne doit pas les choisir."""
    source = backup.collect(root=tree(tmp_path / "forge", **{"/etc/spambuntu/update.conf": f"[update]\n{line}\n"}))
    before = names(here)
    assert "update.conf" in next(i for i in backup.describe(source, {}, here)["items"] if i["id"] == "system")["error"]
    with pytest.raises(backup.BackupError, match="update.conf"):
        backup.restore(source, ["system"], here, apply=lambda: None, run=lambda *a, **k: None)
    assert names(here) == before


@pytest.mark.parametrize("hidden", ["\u2028# --config=/tmp/x.py", "\x85# --config=/tmp/x.py", "\f# --config=/tmp/x.py", "\rSPAMBUNTU_TLS_ARGS=--config=/tmp/x.py"])
def test_console_arguments_cannot_hide_behind_an_odd_line_break(tmp_path, hidden):
    """systemd ne coupe les lignes qu'à \\n et \\r : tout le reste est encore dans les arguments de la console."""
    good = "SPAMBUNTU_BIND=0.0.0.0:8443\r\n# note\nSPAMBUNTU_TLS_ARGS=--certfile=/etc/spambuntu/tls/console.crt"
    backup.check_system({backup.WEBUI_ENV: (good.encode(), 0o644, "root:root")}, tmp_path)
    with pytest.raises(backup.BackupError, match="webui.env"):
        backup.check_system({backup.WEBUI_ENV: ((good + hidden).encode(), 0o644, "root:root")}, tmp_path)


def test_an_ordinary_update_conf_is_restored(here, tmp_path):
    text = (acc.Path(__file__).resolve().parents[1] / "appliance/etc/update.conf.example").read_text(encoding="utf-8").replace("channel = stable", "channel = beta\ntoken = ghp_x")
    (here / "etc/spambuntu/update.conf").write_text("[update]\nrestart_units = spambuntu-webui.service ssh.service\n")
    source = backup.collect(root=tree(tmp_path / "autre", **{"/etc/spambuntu/update.conf": text}))
    backup.restore(source, ["system"], here, apply=lambda: None, run=lambda *a, **k: None)
    assert "channel = beta" in (here / "etc/spambuntu/update.conf").read_text()
    same = backup.collect(root=tree(tmp_path / "meme", **{"/etc/spambuntu/update.conf": "[update]\nsystemctl = /usr/bin/systemctl --quiet\n"}))
    (here / "etc/spambuntu/update.conf").write_text("[update]\nsystemctl = /usr/bin/systemctl --quiet\n")
    backup.restore(same, ["system"], here, apply=lambda: None, run=lambda *a, **k: None)          # déjà choisi par root sur cette machine


def test_a_restored_file_never_belongs_to_the_console(monkeypatch):
    for owner, kept in (("spambuntu:spambuntu", False), ("spambuntu-portal:spambuntu-portal", False), ("root:spambuntu", True), ("spambuntu-ai:spambuntu-ai", True), ("root:_rspamd", True)):
        assert bool(backup.ALLOWED_OWNERS.fullmatch(owner)) is kept, owner


def test_accounts_without_administrator_are_refused(here, tmp_path):
    etc = here / "etc/spambuntu"
    store = acc.Store(etc, acc.audit_for(etc))
    store.login({"user": "admin", "password": PASSWORD})
    data = json.loads(store.path.read_text())
    data["accounts"]["admin"]["enabled"] = False
    store.path.write_text(json.dumps(data))
    assert "au moins un administrateur" in backup.check(backup.collect(root=here), {"accounts"})["accounts"]


def test_backups_made_before_an_update_can_be_restored(here, tmp_path):
    import spambuntu_update as upd
    cfg = upd.Config(config_dir=here / "etc/spambuntu", backup_dir=tmp_path / "backups")
    path = upd.backup_config(cfg, "0.3.0", "0.4.0")
    _, files = backup.unpack(path.read_bytes())
    assert files["/etc/spambuntu/mail.json"][0] == (here / "etc/spambuntu/mail.json").read_bytes() and "/etc/spambuntu/secrets/audit.key" not in files
    assert backup.NAME_RE.fullmatch(path.name)


def test_restoring_a_030_forgets_the_newer_accounts(here, tmp_path):
    new = tree(tmp_path / "neuve")
    store = acc.Store(new / "etc/spambuntu", acc.audit_for(new / "etc/spambuntu"))
    tk = store.login({"user": "admin", "password": PASSWORD})["ticket"]
    store.manage({"ticket": tk, "action": "create", "user": "paul", "role": "admin", "password": "une autre phrase longue"})
    backup.restore(backup.collect(root=here), ["accounts"], new, apply=lambda: None, run=lambda *a, **k: None)
    assert store.login({"user": "admin", "password": PASSWORD})["ok"]
    with pytest.raises(acc.AccountError):
        store.login({"user": "paul", "password": "une autre phrase longue"})


# ------------------------------------------------------------------ planification

def at(day, hour, minute=0):
    return time.mktime((2026, 12, day, hour, minute, 0, 0, 0, -1))


def test_schedule_runs_once_per_slot_and_catches_up():
    daily = config.get("backup").validate({"hour": 2})
    assert not backup.due(daily, at(24, 2, 5), at(25, 1, 59)) and backup.due(daily, at(24, 2, 5), at(25, 2, 5)) and not backup.due(daily, at(25, 2, 5), at(25, 23))
    assert backup.due(daily, at(20, 2, 5), at(25, 1))                                                         # machine arrêtée plusieurs jours
    weekly = {**daily, "frequency": "weekly", "weekday": "6"}                                                 # dimanche ; le 27/12/2026 en est un
    assert not backup.due(weekly, at(20, 2, 5), at(26, 12)) and backup.due(weekly, at(20, 2, 5), at(27, 2, 5)) and not backup.due(weekly, at(27, 2, 5), at(31, 12))


@pytest.mark.parametrize("raw", [{"enabled": True, "target": "sftp"}, {"hour": 24}, {"keep": 0}, {"passphrase": "court"}, {"sftp_path": 'a"b'}, {"sftp_path": "a\nrm x"}, {"sftp_user": "-oProxyCommand=x"},
                                 {"sftp_host": "a b"}, {"sftp_host_key": "ssh-ed25519 x"}, {"sftp_host": "-x"}])
def test_backup_section_refuses_bad_values(raw):
    with pytest.raises(config.ConfigError):
        config.get("backup").validate(raw)


# ------------------------------------------------------------------ console

@pytest.fixture
def page(auth, tmp_path):  # noqa: F811
    calls = []

    def run(program, args, timeout=60, stdin=None):
        payload = json.loads(stdin) if stdin else None
        calls.append((args[0], payload))
        if args[0] == "open":
            return {"ok": True, "id": "a" * 24} if payload["passphrase"] == PHRASE else {"ok": False, "error": "Phrase secrète incorrecte, ou fichier abîmé"}
        if args[0] == "preview":
            return {"ok": True, "id": payload["id"], "meta": {"created": 1, "version": "0.3.0", "host": "gw"}, "installed": "0.4.0",
                    "items": [{"id": "mail", "title": "Messagerie", "about": "", "files": 1, "error": "", "admin": False, "state": "changed"},
                              {"id": "accounts", "title": "Comptes", "about": "", "files": 2, "error": "", "admin": True, "state": "new"}]}
        return {"ok": True, "file": "sauvegarde-gw-20261225-100000.sbk", "planned": [], "automatic": [], "state": {}}
    auth.app.config.update(TOOL_RUNNER=run, BACKUP_DIR=str(tmp_path / "user"), DOWNLOADS=str(tmp_path / "dl"))
    (tmp_path / "user").mkdir()
    auth.calls, auth.dir = calls, tmp_path / "user"
    return auth


def test_export_checks_the_passphrase_twice(page):
    form = {"csrf_token": page.token, "groups": ["mail"], "passphrase": PHRASE}
    assert page.client.post("/sauvegarde", data={**form, "again": "autre"}).status_code == 422 and page.calls == []
    assert page.client.post("/sauvegarde", data={**form, "again": PHRASE}).headers["Location"].endswith(".sbk")
    command, payload = page.calls[-1]
    assert command == "create" and payload["groups"] == ["mail"] and payload["ticket"]


def test_upload_open_and_restore_request(page):
    def send(phrase):
        return page.client.post("/sauvegarde/ouvrir", data={"csrf_token": page.token, "passphrase": phrase, "file": (io.BytesIO(b"contenu"), "../../x.sbk")}, content_type="multipart/form-data")
    r = send("mauvaise phrase")
    assert r.status_code == 422 and "Phrase secrète incorrecte" in r.get_data(as_text=True)
    assert send(PHRASE).headers["Location"].endswith("a" * 24)
    assert re.fullmatch(r"upload-[a-f0-9]{16}\.sbk", page.calls[-1][1]["file"])
    url = "/sauvegarde/restaurer/" + "a" * 24
    assert page.client.post(url, data={"csrf_token": page.token, "items": ["mail"]}).status_code == 422 and page.started == []
    assert page.client.post(url, data={"csrf_token": page.token, "items": ["mail"], "confirm": "on"}).status_code == 302
    request = json.loads((page.dir / "restore-request.json").read_text())
    assert request["items"] == ["mail"] and page.started == ["spambuntu-restore.service"] and oct(os.stat(page.dir / "restore-request.json").st_mode & 0o777) == "0o600"
    assert 'http-equiv="refresh"' in page.client.get("/sauvegarde/progression").get_data(as_text=True)
    assert page.client.post(url, data={"csrf_token": page.token, "items": ["../x"], "confirm": "on"}).status_code == 302 and page.started == ["spambuntu-restore.service"]


def test_accounts_in_a_backup_need_the_right_to_manage_them(page, tmp_path, monkeypatch):
    """La page grise la case ; le programme root, lui, vérifie le ticket."""
    run = page.app.config["ACCOUNTS_RUNNER"]
    tk = run("login", {"user": "admin", "password": PASSWORD})["ticket"]
    role = run("manage", {"ticket": tk, "action": "role_save", "name": "Exploitation", "permissions": ["system.write"]})["role"]
    client, _ = account(page, "exploit", role)
    html = client.get("/sauvegarde").get_data(as_text=True)
    assert re.search(r'value="accounts"[^>]*disabled', html) and not re.search(r'value="mail"[^>]*disabled', html)
    real = acc.Store
    monkeypatch.setattr(backup.accounts, "Store", lambda: real(tmp_path, acc.audit_for(tmp_path)))
    theirs = run("login", {"user": "exploit", "password": "une autre phrase longue"})["ticket"]
    assert backup.authorize({"ticket": theirs}, ["mail", "section:alerts"]) == "exploit"
    for items in (["accounts"], ["mail", "system"]):
        with pytest.raises(backup.BackupError):
            backup.authorize({"ticket": theirs}, items)
    assert backup.authorize({"ticket": tk}, ["accounts", "system"]) == "admin"
    with pytest.raises(acc.AccountError):
        backup.authorize({"ticket": "faux"}, ["mail"])


# ------------------------------------------------------------------ workers du sandbox

def sandbox_node(root, workers=()):
    """Passerelle factice avec sa propre autorité et sa base de workers ; le programme du sandbox est le vrai, sans changement de compte."""
    import sys
    import spambuntu_sandbox_pki as pki
    import spambuntu_sandbox_store as storage
    tree(root)
    folder = root / "etc/spambuntu-sandbox/pki"
    folder.mkdir(parents=True)
    pki.init(folder, "groupe-absent")
    tool = root / backup.WORKERS_TOOL
    tool.parent.mkdir(parents=True)
    state = root / "var/lib/spambuntu/sandbox-gw"
    state.mkdir(parents=True)
    source = next(p for p in sys.path if p.endswith("appliance/sandbox"))
    tool.write_text(f"#!{sys.executable}\nimport sys\nsys.path.insert(0, {source!r})\nimport spambuntu_sandboxctl as c, spambuntu_sandbox_store as s\nfrom pathlib import Path\n"
                    f"c.drop_privileges = lambda: None\nstore = s.Store(Path({str(state)!r}))\ns.Store = lambda: store\nsys.exit(c.main())\n")
    tool.chmod(0o755)
    store = storage.Store(state)
    for name, fingerprint in workers:
        store.add_worker(name, fingerprint, "10.0.0.2", 1000)
    return store


def known(store):
    return {w["fingerprint"][0]: bool(w["revoked"]) for w in store.workers()}


def test_sandbox_workers_come_back_on_a_new_machine(tmp_path):
    old = sandbox_node(tmp_path / "ancienne", [("labo", "a" * 64), ("perdu", "b" * 64)])
    old.revoke(next(w["id"] for w in old.workers() if w["name"] == "perdu"))
    meta, files = backup.unpack(backup.decrypt(backup.make(PHRASE, root=tmp_path / "ancienne")[1], PHRASE))
    assert json.loads(files[backup.WORKERS][0])[0] == {"name": "labo", "fingerprint": "a" * 64, "created": 1000, "revoked": 0}         # ni adresse ni état
    new = sandbox_node(tmp_path / "neuve", [("autre autorité", "c" * 64)])
    ran, root = [], tmp_path / "neuve"
    shown = {i["id"]: i for i in backup.describe(files, meta, root)["items"]}["sandbox"]
    assert shown["error"] == "" and shown["state"] == "changed" and "workers appairés" in shown["about"]
    backup.restore(files, ["sandbox"], root, apply=lambda: None, run=lambda cmd, **k: ran.append(cmd[-1]))
    assert known(new) == {"a": False, "b": True}                                                    # l'ancien certificat de « c » ne vaut plus rien avec cette autorité
    assert (root / backup.SANDBOX_CA.lstrip("/")).read_bytes() == (tmp_path / "ancienne" / backup.SANDBOX_CA.lstrip("/")).read_bytes()
    assert "spambuntu-sandbox-gw.service" in ran and not (root / backup.WORKERS.lstrip("/")).exists()                # root n'écrit rien dans le répertoire du service
    assert {i["id"]: i for i in backup.describe(files, meta, root)["items"]}["sandbox"]["state"] == "same"


def test_an_old_backup_never_gives_access_back(tmp_path):
    store, root = sandbox_node(tmp_path / "a", [("un", "a" * 64), ("deux", "b" * 64)]), tmp_path / "a"
    files = backup.collect(root=root)
    ids = {w["name"]: w["id"] for w in store.workers()}
    store.revoke(ids["un"]), store.revoke(ids["deux"]), store.forget(ids["deux"])
    store.add_worker("trois", "d" * 64, "", 2000)
    backup.restore(files, ["sandbox"], root, apply=lambda: None, run=lambda *a, **k: None)
    assert known(store) == {"a": True, "d": False}                                                    # révoqués depuis : ils le restent ; appairé depuis : gardé


@pytest.mark.parametrize("damage", ["workers", "key", "missing", "database"])
def test_a_damaged_sandbox_backup_changes_nothing(tmp_path, damage):
    sandbox_node(tmp_path / "a", [("un", "a" * 64)])
    store, root = sandbox_node(tmp_path / "b", [("ici", "c" * 64)]), tmp_path / "b"
    files, before = backup.collect(root=tmp_path / "a"), names(root)
    if damage == "workers":
        files[backup.WORKERS] = (json.dumps([{"name": "x", "fingerprint": "../x", "created": 1, "revoked": 0}]).encode(), 0o600, "root:root")
    elif damage == "key":
        files["/etc/spambuntu-sandbox/pki/passerelle.key"] = files["/etc/spambuntu-sandbox/pki/ca.key"]
    elif damage == "missing":
        del files["/etc/spambuntu-sandbox/pki/ca.key"]
    else:                                                                                                  # la base refuse au dernier moment : tout revient en arrière
        (root / backup.WORKERS_TOOL).write_text("#!/bin/sh\ncase $1 in export-workers) echo '{\"ok\": true, \"workers\": []}';; *) echo '{\"ok\": false, \"error\": \"verrou\"}';; esac\n")
    with pytest.raises(backup.BackupError, match="autorité|workers|Workers"):
        backup.restore(files, ["sandbox"], root, apply=lambda: None, run=lambda *a, **k: None)
    after = {k: v for k, v in names(root).items() if k != backup.WORKERS}
    assert after == {k: v for k, v in before.items() if k != backup.WORKERS} and known(store) == {"c": False}
