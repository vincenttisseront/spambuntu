"""Reprise d'un serveur grommunio : script d'export (côté grommunio) et import sur le nœud Boîtes."""
import hashlib
import json
import os
import sqlite3
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "appliance" / "boxes"))
import grommunio_export as export  # noqa: E402
import spambuntu_boxes as boxes  # noqa: E402
import spambuntu_boxes_migrate as migrate  # noqa: E402

CRYPT = "{SHA512-CRYPT}$6$1fUtPtm/EpT/gCGv$" + "a" * 86


# ------------------------------------------------------------------ empreintes reprises

def test_sha512_crypt_hashes_are_accepted_with_a_bounded_cost():
    assert boxes.valid_hash(CRYPT)
    assert boxes.valid_hash(CRYPT.replace("$6$", "$6$rounds=5000$"))
    for bad in (CRYPT.replace("$6$", "$6$rounds=999999999$"), CRYPT.replace("$6$", "$1$"), CRYPT.replace("{SHA512-CRYPT}", "{PLAIN}"),
                CRYPT[:-1], CRYPT + ":x", CRYPT + "\nroot@x.fr:", CRYPT.replace("1fUt", "1f:t"), "$6$abc$" + "a" * 86):
        assert not boxes.valid_hash(bad), bad


# ------------------------------------------------------------------ paquet

def write_package(root: Path, accounts: list, mailboxes: dict, domains=("exemple.fr",), aliases=(), notes=(), lists=()):
    """`mailboxes` : adresse -> (dossiers, éléments) ; chaque élément porte son contenu dans « data »."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "manifest.json").write_text(json.dumps({"format": "spambuntu-migration", "version": 1, "source": "mail.exemple.fr",
                                                     "created": "2026-12-26T00:00:00Z", "domains": list(domains),
                                                     "accounts": accounts, "aliases": list(aliases), "notes": list(notes), "lists": list(lists)}))
    for address, (folders, items) in mailboxes.items():
        base = root / "accounts" / address
        entries = []
        for item in items:
            sub, suffix = migrate.ITEM_FILES[item["kind"]]
            (base / sub).mkdir(parents=True, exist_ok=True)
            (base / sub / f"{item['id']}.{suffix}").write_bytes(item["data"])
            entries.append({**{k: v for k, v in item.items() if k != "data"}, "file": f"{sub}/{item['id']}.{suffix}"})
        base.mkdir(parents=True, exist_ok=True)
        (base / "index.json").write_text(json.dumps({"address": address, "folders": folders, "items": entries, "failed": []}))


def folder(number, name, kind="mail", role=None, parent=None):
    return {"key": f"f{number}", "parent": parent, "kind": kind, "role": role, "name": name}


def mail(number, folder_key="f13", flags="S", cn=1, data=None):
    return {"id": number, "folder": folder_key, "kind": "mail", "cn": cn, "flags": flags, "date": 1_700_000_000,
            "data": data or f"Subject: m{number} v{cn}\r\n\r\nbonjour\r\n".encode()}


def event(number, title="Réunion", folder_key="f15", cn=1):
    body = f"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:e{number}\r\nSUMMARY:{title} <&>\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    return {"id": number, "folder": folder_key, "kind": "event", "cn": cn, "data": body.encode()}


def contact(number):
    return {"id": number, "folder": "f19", "kind": "contact", "cn": 1,
            "data": b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Chlo\xc3\xa9\r\nEND:VCARD\r\n"}


FOLDERS = [folder(13, "Boîte de réception", role="inbox"), folder(10, "Éléments envoyés", role="sent"),
           folder(15, "Calendrier", "calendar"), folder(19, "Contacts", "contacts"), folder(2097152, "Clients"),
           folder(2162688, "Dupont & Fils", parent="f2097152")]


def account(address="jean@exemple.fr", **kw):
    return {"address": address, "name": "Jean", "password_hash": CRYPT, "status": "user", "quota_kb": 1048576, "exported": True, **kw}


def test_package_never_follows_links_nor_leaves_its_directory(tmp_path):
    secret = tmp_path / "secret"
    secret.write_text("x")
    root = tmp_path / "pkg"
    (root / "accounts").mkdir(parents=True)
    (root / "accounts" / "link").symlink_to(secret)
    (root / "escape").symlink_to(tmp_path)
    package = migrate.Package(root)
    for path in ("accounts/link", "escape/secret", "../secret", "accounts/../../secret", "/etc/passwd"):
        with pytest.raises(migrate.MigrationError):
            package.read(path, 100)
        assert package.size(path) is None if ".." not in path and not path.startswith("/") else True
    (root / "big").write_bytes(b"x" * 101)
    with pytest.raises(migrate.MigrationError):
        package.read("big", 100)


def test_index_entries_are_checked_one_by_one(tmp_path):
    write_package(tmp_path, [account()], {"jean@exemple.fr": (FOLDERS, [mail(1), mail(2)])})
    path = tmp_path / "accounts/jean@exemple.fr/index.json"
    data = json.loads(path.read_text())
    good = data["items"][0]
    data["items"] += [{**good, "id": "3"}, {**good, "id": 1}, {**good, "id": 9, "folder": "f999"}, {**good, "id": 4, "kind": "exe"},
                      "texte", {**good, "id": 5}]        # le fichier 5 n'existe pas
    data["items"][1] = {**data["items"][1], "flags": "S,../x", "file": "../../../etc/passwd"}
    path.write_text(json.dumps(data))
    _, items, _, refused = migrate.load_index(migrate.Package(tmp_path), "jean@exemple.fr")
    assert [i["id"] for i in items] == [1, 2] and refused == 6
    assert items[1]["flags"] == "" and items[1]["file"] == "accounts/jean@exemple.fr/mail/2.eml"     # le chemin n'est jamais lu


def test_manifest_of_another_format_is_refused(tmp_path):
    (tmp_path / "manifest.json").write_text('{"format": "autre"}')
    with pytest.raises(migrate.MigrationError, match="paquet de migration"):
        migrate.load_manifest(migrate.Package(tmp_path))


# ------------------------------------------------------------------ comptes

def manifest(accounts, aliases=(), domains=("exemple.fr",)):
    return {"domains": list(domains), "accounts": accounts, "aliases": list(aliases)}


def test_plan_adds_without_touching_what_exists():
    current = boxes.validate({"domains": ["exemple.fr"], "accounts": [
        {"address": "jean@exemple.fr", "name": "Déjà là", "password_hash": boxes.LOCKED_HASH, "quota_mb": 10, "enabled": True}]})
    cfg, report = migrate.plan_config(current, manifest(
        [account(), account("Lea@Exemple.fr", name='Léa "la" <cheffe>'), account("compta@exemple.fr", password_hash=None, quota_kb=None),
         account("parti@exemple.fr", status="suspended"), account("mal formé@exemple.fr"), account("x@ailleurs.test")],
        [{"address": "equipe@exemple.fr", "targets": ["jean@exemple.fr", "lea@exemple.fr", "absent@exemple.fr"]},
         {"address": "lea@exemple.fr", "targets": ["jean@exemple.fr"]}]), {"lea@exemple.fr": 3 * 2**30})
    by = {a["address"]: a for a in cfg["accounts"]}
    assert by["jean@exemple.fr"]["name"] == "Déjà là" and by["jean@exemple.fr"]["password_hash"] == boxes.LOCKED_HASH
    assert by["lea@exemple.fr"]["name"] == "Léa la cheffe" and by["lea@exemple.fr"]["quota_mb"] == 3940      # données + marge
    assert by["compta@exemple.fr"]["password_hash"] == boxes.LOCKED_HASH and report["locked"] == ["compta@exemple.fr"]
    assert by["compta@exemple.fr"]["quota_mb"] == boxes.DEFAULT_QUOTA_MB
    assert by["parti@exemple.fr"]["enabled"] is False
    assert report["existing"] == ["jean@exemple.fr"] and len(by) == 4
    assert cfg["aliases"] == [{"address": "equipe@exemple.fr", "targets": ["jean@exemple.fr", "lea@exemple.fr"]}]
    assert len(report["notes"]) == 3


# ------------------------------------------------------------------ courrier

def test_folder_names_are_safe_and_unique():
    folders = {f["key"]: f for f in [
        folder(13, "Boîte de réception", role="inbox"), folder(1, "Projets", parent="f13"), folder(2, "a.b"), folder(3, "a_b"),
        folder(4, "Sent"), folder(5, "../../etc"), folder(6, "-x*%"), folder(7, "Notes perso", "notes"), folder(10, "Envoyés", role="sent")]}
    names = migrate.folder_names(folders)
    assert names["f13"] == "INBOX" and names["f10"] == "Sent" and names["f1"] == "INBOX/Projets"
    assert names["f2"] == "a_b" and names["f3"] == "a_b (2)" and names["f4"] == "Sent (2)" and names["f7"] == "Notes"
    assert names["f5"] == "______etc" and names["f6"] == "_x__"


class Doveadm:
    """Faux doveadm : un Maildir par dossier, comme « doveadm mailbox path »."""

    def __init__(self, vmail: Path):
        self.vmail, self.calls = vmail, []

    def __call__(self, cmd, **kw):
        self.calls.append(cmd)
        out = ""
        if cmd[:3] == ["doveadm", "mailbox", "path"]:
            local, domain = cmd[4].split("@")
            base = self.vmail / domain / local / "Maildir"
            path = base if cmd[5] == "INBOX" else base / ("." + cmd[5].replace("/", "."))
            out = str(path) + "\n"
        return SimpleNamespace(returncode=0, stdout=out, stderr="")


def messages(vmail: Path, address="jean@exemple.fr") -> dict:
    local, domain = address.split("@")
    base = vmail / domain / local
    return {f"{p.parent.parent.name}/{p.name.split(':')[0].split('.')[1]}": p.name.partition(":2,")[2]
            for p in base.rglob("*") if p.is_file() and p.parent.name == "cur"}


def run_import(tmp_path, items, state, mirror=False, failed=()):
    write_package(tmp_path / "pkg", [account()], {"jean@exemple.fr": (FOLDERS, items)})
    package = migrate.Package(tmp_path / "pkg")
    folders, loaded, _, _ = migrate.load_index(package, "jean@exemple.fr")
    box = migrate.Mail("jean@exemple.fr", Doveadm(tmp_path / "vmail"), tmp_path / "vmail")
    return migrate.import_mail(box, package, folders, loaded, set(failed), state, mirror)


def test_mail_is_copied_with_flags_and_date_then_only_changes(tmp_path):
    state = {}
    first = [mail(1, flags="FS"), mail(2, flags=""), mail(3, "f2162688"), mail(4, flags="RS")]
    assert run_import(tmp_path, first, state)["added"] == 4
    found = messages(tmp_path / "vmail")
    assert found == {"Maildir/M1C1": "FS", "Maildir/M2C1": "", ".Clients.Dupont & Fils/M3C1": "S", "Maildir/M4C1": "RS"}
    path = next((tmp_path / "vmail").rglob("*M1C1*"))
    assert path.read_bytes() == first[0]["data"] and int(path.stat().st_mtime) == 1_700_000_000
    assert run_import(tmp_path, first, state) == {"added": 0, "updated": 0, "removed": 0, "unchanged": 4, "kept": 0, "gone": 0}


def test_what_the_user_changed_on_the_node_is_never_overwritten_nor_resurrected(tmp_path):
    state = {}
    run_import(tmp_path, [mail(1, flags=""), mail(2, flags="")], state)
    one, two = sorted((tmp_path / "vmail").rglob("*spambuntu*"), key=lambda p: p.name)
    one.rename(one.with_name(one.name + "S"))        # lu sur le nœud
    two.unlink()                                     # supprimé sur le nœud
    count = run_import(tmp_path, [mail(1, flags="F"), mail(2, flags="S")], state)
    assert count["kept"] == 2 and count["added"] == count["updated"] == 0
    assert messages(tmp_path / "vmail") == {"Maildir/M1C1": "S"}


def test_source_changes_follow_and_mirror_only_removes_untouched_copies(tmp_path):
    state = {}
    run_import(tmp_path, [mail(1, flags=""), mail(2), mail(3), mail(4)], state)
    three = next((tmp_path / "vmail").rglob("*M3C1*"))
    three.rename(three.with_name(three.name + "T"))
    after = [mail(1, flags="S")]
    count = run_import(tmp_path, after, state, failed=[4])       # 4 : échec d'export, pas une suppression
    assert count["updated"] == 1 and count["gone"] == 2 and count["removed"] == 0
    count = run_import(tmp_path, after, state, mirror=True, failed=[4])
    assert count["removed"] == 1 and count["gone"] == 1
    assert messages(tmp_path / "vmail") == {"Maildir/M1C1": "S", "Maildir/M3C1": "ST", "Maildir/M4C1": "S"}


def test_a_folder_outside_the_mailbox_is_refused(tmp_path):
    def elsewhere(cmd, **kw):
        return SimpleNamespace(returncode=0, stdout="/etc\n", stderr="")
    with pytest.raises(migrate.MigrationError):
        migrate.Mail("jean@exemple.fr", elsewhere, tmp_path).folder("INBOX")


# ------------------------------------------------------------------ agendas et contacts

def test_sogo_plan_keeps_the_user_changes():
    entries = [("1", "n1", "new", "c"), ("2", "n2", "v2", "c"), ("3", "n3", "v2", "c"), ("4", "n4", "v1", "c"), ("5", "n5", "v2", "c")]
    state = {k: {"name": f"n{k}", "md5": "v1"} for k in "234567"}
    target = {"n2": "v1", "n3": "user", "n4": "v1", "n5": "", "n6": "v1", "n7": "user"}
    plan = migrate.plan_sogo(entries, target, state, {"1", "2", "3", "4", "5"}, mirror=True)
    assert [e[0] for e in plan["add"]] == ["1"] and [e[0] for e in plan["replace"]] == ["2"]
    assert plan["unchanged"] == 1 and plan["kept"] == 2          # modifié (3) et supprimé (5) sur le nœud
    assert plan["delete"] == [("6", "n6")] and plan["gone"] == 1


def test_plist_keeps_carriage_returns_and_escapes():
    assert migrate.plist({"a<": ["x\r\n&"]}) == "<dict><key>a&lt;</key><array><string>x&#13;\n&amp;</string></array></dict>"
    assert migrate.sogo_text(b"BEGIN:VCARD\r\nFN:a\x00\x07b\r\n", True) == "BEGIN:VCARD\r\nFN:ab\r\n"
    assert migrate.sogo_text(b"<html>", False) is None


class Webmail:
    """Faux SOGo : la lecture SQL et « sogo-tool restore »."""

    def __init__(self):
        self.folders, self.sql, self.restored = {}, [], []

    def psql(self, sql):
        self.sql.append(sql)
        return json.dumps(self.folders) if sql.startswith("SELECT") else ""

    def restore(self, uid, tables):
        self.restored.append(tables)
        for path, table in tables.items():
            entry = self.folders.setdefault(path, {"id": len(self.folders) + 1, "name": table["displayname"], "items": {}, "acl": []})
            for record in table["records"]:
                entry["items"][record["c_name"]] = hashlib.md5(record["c_content"].encode()).hexdigest()


def run_sogo(tmp_path, webmail, items, state, mirror=False):
    write_package(tmp_path / "pkg", [account()], {"jean@exemple.fr": (FOLDERS, items)})
    package = migrate.Package(tmp_path / "pkg")
    folders, loaded, _, _ = migrate.load_index(package, "jean@exemple.fr")
    return migrate.import_sogo("jean@exemple.fr", package, folders, loaded, set(), state, mirror, webmail.psql, webmail.restore)


def test_events_and_contacts_go_to_the_personal_folders(tmp_path):
    webmail, state = Webmail(), {}
    count, notes = run_sogo(tmp_path, webmail, [event(1), contact(2)], state)
    assert count["added"] == 2 and not notes
    assert set(webmail.folders) == {"/Users/jean@exemple.fr/Calendar/personal", "/Users/jean@exemple.fr/Contacts/personal"}
    assert run_sogo(tmp_path, webmail, [event(1), contact(2)], state)[0]["unchanged"] == 2
    assert len(webmail.restored) == 1
    count, _ = run_sogo(tmp_path, webmail, [event(1, "Déplacée", cn=2), contact(2)], state)
    assert count["updated"] == 1 and any(s.startswith("BEGIN; DELETE FROM sogo_store") for s in webmail.sql)
    assert any("c_version = c_version + 1" in s for s in webmail.sql)
    count, _ = run_sogo(tmp_path, webmail, [contact(2)], state, mirror=True)
    assert count["removed"] == 1 and any("SET c_deleted = 1" in s for s in webmail.sql)


# ------------------------------------------------------------------ reprise complète

@pytest.fixture
def node(tmp_path, monkeypatch):
    conf, state = tmp_path / "boxes.json", tmp_path / "state"
    (tmp_path / "vmail").mkdir()
    webmail, doveadm, applied = Webmail(), Doveadm(tmp_path / "vmail"), []

    class Applier:
        def apply(self, cfg):
            applied.append(cfg)

        def group(self, name):
            return None

        def p(self, path):
            return tmp_path / str(path).lstrip("/")

    write_package(tmp_path / "pkg", [account(), account("compta@exemple.fr", password_hash=None, status="shared")],
                  {"jean@exemple.fr": (FOLDERS, [mail(1), event(2), contact(3)]), "compta@exemple.fr": (FOLDERS, [mail(7)])},
                  aliases=[{"address": "j@exemple.fr", "targets": ["jean@exemple.fr"]}], notes=["règle à recréer"])
    migration = migrate.Migration(tmp_path / "pkg", state, conf, tmp_path / "vmail", doveadm, webmail.psql, webmail.restore, Applier(), (None, None))
    return SimpleNamespace(migration=migration, conf=conf, state=state, applied=applied, webmail=webmail, tmp=tmp_path)


def test_plan_changes_nothing(node):
    assert node.migration.execute("plan", out=lambda line: None) == 0
    assert not node.conf.exists() and not node.applied and not list((node.tmp / "vmail").iterdir())
    status = json.loads((node.state / migrate.STATUS_NAME).read_text())
    assert status["ok"] and not status["running"] and status["summary"]["mail"] == 2
    assert status["summary"]["created"] == ["jean@exemple.fr", "compta@exemple.fr"] and "règle à recréer" in status["notes"]
    assert CRYPT not in (node.state / migrate.STATUS_NAME).read_text()


def test_import_creates_accounts_then_is_repeatable(node):
    lines = []
    assert node.migration.execute("import", out=lines.append) == 0
    cfg = boxes.load_config(node.conf)
    assert [a["address"] for a in cfg["accounts"]] == ["jean@exemple.fr", "compta@exemple.fr"]
    assert cfg["accounts"][0]["password_hash"] == CRYPT and cfg["aliases"][0]["address"] == "j@exemple.fr"
    assert len(node.applied) == 1 and len(lines) == 2 and messages(node.tmp / "vmail") == {"Maildir/M1C1": "S"}
    assert messages(node.tmp / "vmail", "compta@exemple.fr") == {"Maildir/M7C1": "S"}
    assert node.migration.execute("import", out=lines.append) == 0
    assert len(node.applied) == 1                   # rien à changer : Dovecot et Postfix ne sont pas rechargés
    assert node.migration.status["accounts"][1]["mail"]["unchanged"] == 1


def test_import_waits_for_a_pending_console_request(node):
    (node.state / "user").mkdir(parents=True)
    (node.state / "user" / boxes.REQUEST_NAME).write_text("{}")
    with pytest.raises(migrate.MigrationError, match="console"):
        node.migration.execute("import", out=lambda line: None)
    assert not node.conf.exists() and node.migration.status["running"] is False


def test_a_refused_configuration_is_rolled_back(node):
    def refuse(cfg):
        raise boxes.BoxesError("Configuration Postfix refusée")
    node.migration.applier.apply = refuse
    with pytest.raises(migrate.MigrationError, match="Postfix"):
        node.migration.execute("import", out=lambda line: None)
    assert not node.conf.exists() and not list((node.tmp / "vmail").iterdir())


def test_two_imports_cannot_run_together(tmp_path):
    with migrate._single(tmp_path):
        with pytest.raises(migrate.MigrationError, match="déjà en cours"):
            with migrate._single(tmp_path):
                pass


# ------------------------------------------------------------------ export (côté grommunio)

class Database:
    def __init__(self, tables):
        self.data = tables

    def tables(self):
        return set(self.data)

    def rows(self, table, wanted):
        return self.data.get(table, [])


def mailbox(maildir: Path):
    """Boîte gromox réduite : mêmes tables et mêmes numéros de dossiers qu'un serveur réel."""
    (maildir / "exmdb").mkdir(parents=True)
    (maildir / "eml" / "R-aa").mkdir(parents=True)
    (maildir / "eml" / "R-aa" / "one").write_bytes(b"Subject: original\r\n\r\n")
    db = sqlite3.connect(maildir / "exmdb" / "exchange.sqlite3")
    db.executescript("""
        CREATE TABLE folders (folder_id INTEGER, parent_id INTEGER, is_search INTEGER DEFAULT 0, is_deleted INTEGER DEFAULT 0);
        CREATE TABLE folder_properties (folder_id INTEGER, proptag INTEGER, propval);
        CREATE TABLE messages (message_id INTEGER, parent_fid INTEGER, change_number INTEGER, read_state INTEGER,
                               message_size INTEGER, mid_string TEXT, is_deleted INTEGER DEFAULT 0, is_associated INTEGER DEFAULT 0);
        CREATE TABLE message_properties (message_id INTEGER, proptag INTEGER, propval);
        CREATE TABLE rules (x); INSERT INTO rules VALUES (1);
    """)
    for fid, parent, name, container in ((9, 1, "Top", ""), (13, 9, "Boîte de réception", "IPF.Note"),
                                         (12, 9, "Boîte d'envoi", "IPF.Note"), (15, 9, "Calendrier", "IPF.Appointment"),
                                         (100, 13, "Projets", "IPF.Note"), (101, 9, "Caché", "IPF.Contact")):
        db.execute("INSERT INTO folders(folder_id, parent_id) VALUES (?, ?)", (fid, parent))
        db.execute("INSERT INTO folder_properties VALUES (?, ?, ?)", (fid, export.PR_DISPLAY_NAME, name))
        db.execute("INSERT INTO folder_properties VALUES (?, ?, ?)", (fid, export.PR_CONTAINER_CLASS, container))
    db.execute("INSERT INTO folder_properties VALUES (101, ?, 1)", (export.PR_ATTR_HIDDEN,))
    for mid, parent, cls, mid_string, deleted in ((1, 13, "IPM.Note", "R-aa/one", 0), (2, 100, "IPM.Note", "../../etc/passwd", 0),
                                                  (3, 15, "IPM.Appointment", None, 0), (4, 12, "IPM.Note", None, 0),
                                                  (5, 13, "IPM.Note", None, 1)):
        db.execute("INSERT INTO messages(message_id, parent_fid, change_number, read_state, message_size, mid_string, is_deleted)"
                   " VALUES (?,?,?,?,?,?,?)", (mid, parent, mid, mid == 1, 10, mid_string, deleted))
        db.execute("INSERT INTO message_properties VALUES (?, ?, ?)", (mid, export.PR_MESSAGE_CLASS, cls))
    db.execute("INSERT INTO message_properties VALUES (1, ?, 2)", (export.PR_FLAG_STATUS,))
    db.execute("INSERT INTO message_properties VALUES (1, ?, 261)", (export.PR_ICON_INDEX,))
    db.execute("INSERT INTO message_properties VALUES (1, ?, ?)", (export.PR_MESSAGE_DELIVERY_TIME, (1_700_000_000 + 11644473600) * 10**7))
    db.commit()
    db.close()


def database(maildir):
    return Database({
        "domains": [{"id": 1, "domainname": "exemple.fr"}],
        "users": [{"id": 2, "username": "jean@exemple.fr", "password": CRYPT[14:], "domain_id": 1, "maildir": str(maildir),
                   "address_status": 0},
                  {"id": 3, "username": "equipe@exemple.fr", "password": "", "domain_id": 1, "address_status": 0},
                  {"id": 4, "username": "ldap@exemple.fr", "password": "", "externid": "AB", "domain_id": 1, "address_status": 1},
                  {"id": 5, "username": "fiche@exemple.fr", "password": "", "domain_id": 1, "address_status": 5}],
        "user_properties": [{"user_id": 2, "proptag": export.PR_DISPLAY_NAME, "propval_str": "Jean Dûr"},
                            {"user_id": 2, "proptag": export.PR_PROHIBIT_RECEIVE_QUOTA, "propval_str": "2048"}],
        "aliases": [{"aliasname": "j@exemple.fr", "mainname": "jean@exemple.fr"}],
        "mlists": [{"id": 1, "listname": "equipe@exemple.fr", "domain_id": 1, "list_type": 0, "list_privilege": 0}],
        "associations": [{"list_id": 1, "username": "jean@exemple.fr"}, {"list_id": 1, "username": "dehors@ailleurs.test"}],
        "forwards": [{"username": "jean@exemple.fr", "forward_type": 1, "destination": "a@ailleurs.test"}],
    })


def test_export_reads_accounts_lists_and_keeps_passwords(tmp_path):
    data = export.directory(database(tmp_path), [], [])
    jean, ldap = data["accounts"]
    assert jean["name"] == "Jean Dûr" and jean["password_hash"] == CRYPT and jean["quota_kb"] == 2048
    assert ldap["password_hash"] is None and ldap["status"] == "suspended"
    assert data["aliases"] == [{"address": "j@exemple.fr", "targets": ["jean@exemple.fr"]}]
    assert data["lists"] == [{"address": "equipe@exemple.fr", "members": ["jean@exemple.fr"], "senders": "all", "allowed": []}]
    notes = "\n".join(data["notes"])
    assert "dehors@ailleurs.test" in notes and "redirection" in notes and "LDAP" in notes
    with pytest.raises(export.ExportError, match="Domaine inconnu"):
        export.directory(database(tmp_path), ["autre.fr"], [])


def test_export_then_import_reads_the_same_package(tmp_path, monkeypatch):
    mailbox(tmp_path / "maildir")
    converted = []

    def convert(tool, address, message_id):
        converted.append((tool, message_id))
        if tool == "gromox-exm2ical":
            return b"BEGIN:VCALENDAR\r\nMETHOD:PUBLISH\r\nEND:VCALENDAR\r\n"
        return b"Subject: converti\r\n\r\n"

    monkeypatch.setattr(export, "convert", convert)
    args = SimpleNamespace(out=str(tmp_path / "out"), domain=[], user=[], jobs=2)
    assert export.export(args, database(tmp_path / "maildir")) == 0
    assert sorted(converted) == [("gromox-exm2eml", 2), ("gromox-exm2ical", 3)]      # 1 : original en cache ; 2 : chemin refusé
    package = migrate.Package(tmp_path / "out")
    assert [a["address"] for a in migrate.load_manifest(package)["accounts"]] == ["jean@exemple.fr", "ldap@exemple.fr"]
    folders, items, failed, refused = migrate.load_index(package, "jean@exemple.fr")
    assert not failed and not refused and {f["name"] for f in folders.values()} == {"Boîte de réception", "Calendrier", "Projets"}
    assert migrate.folder_names(folders)["f100"] == "INBOX/Projets"
    first = next(i for i in items if i["id"] == 1)
    assert first["flags"] == "FRS" and first["date"] == 1_700_000_000
    assert package.read(first["file"], 1000) == b"Subject: original\r\n\r\n"
    assert b"METHOD" not in package.read("accounts/jean@exemple.fr/cal/3.ics", 1000)
    assert os.stat(tmp_path / "out").st_mode & 0o077 == 0
    notes = "\n".join(migrate.load_manifest(package)["notes"])
    assert "Boîte d'envoi" in notes and "1 règle" in notes
    converted.clear()                                   # second passage : rien n'a changé, rien n'est reconverti
    assert export.export(args, database(tmp_path / "maildir")) == 0 and not converted


def test_export_refuses_a_directory_that_is_not_its_own(tmp_path):
    (tmp_path / "important").write_text("x")
    args = SimpleNamespace(out=str(tmp_path), domain=[], user=[], jobs=1)
    with pytest.raises(export.ExportError, match="pas vide"):
        export.export(args, database(tmp_path))
    assert (tmp_path / "important").read_text() == "x"


def test_export_refuses_a_directory_someone_else_could_change(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    (tmp_path / "link").symlink_to(tmp_path / "elsewhere")
    for out in (shared, tmp_path / "link"):
        with pytest.raises(export.ExportError, match="réservé"):
            export.export(SimpleNamespace(out=str(out), domain=[], user=[], jobs=1), database(tmp_path))
    assert not list(shared.iterdir())


def test_cached_original_must_belong_to_the_mailbox_owner(tmp_path, monkeypatch):
    mailbox(tmp_path / "maildir")
    assert export.cached_original(str(tmp_path / "maildir"), "R-aa/one") == b"Subject: original\r\n\r\n"
    real = os.fstat
    monkeypatch.setattr(export.os, "fstat", lambda fd: os.stat_result([v + (i == 4) for i, v in enumerate(real(fd)[:10])]))         # un autre propriétaire
    assert export.cached_original(str(tmp_path / "maildir"), "R-aa/one") is None


def test_vcard_is_converted_to_version_3():
    out = export.vcard3(b"BEGIN:VCARD\r\nVERSION:4.0\r\nPROFILE:VCARD\r\nFN:Chlo\xc3\xa9\r\n  Dupont\r\n"
                        b"TEL;VALUE=uri;TYPE=cell:tel:+33600\r\nPHOTO:data:image/jpeg;base64,AAAA\r\nEND:VCARD\r\n")
    assert out == ("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Chloé Dupont\r\nTEL;TYPE=cell:+33600\r\n"
                   "PHOTO;ENCODING=b;TYPE=JPEG:AAAA\r\nEND:VCARD\r\n").encode()


def test_export_script_keeps_the_password_out_of_the_command_line(monkeypatch, tmp_path):
    seen = {}

    def run(cmd, **kw):
        seen.update(cmd=cmd, env=kw["env"])
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(export.shutil, "which", lambda name: "/usr/bin/mariadb")
    monkeypatch.setattr(export.subprocess, "run", run)
    config = tmp_path / "mysql.cfg"
    config.write_text("mysql_username=g\nmysql_password=s3cret\nmysql_dbname=grommunio\n")
    export.Database(export.mysql_config(str(config))).tables()
    assert "s3cret" not in " ".join(seen["cmd"]) and seen["env"]["MYSQL_PWD"] == "s3cret"


# ------------------------------------------------------------------ console

from test_webui import csrf, login, web  # noqa: E402,F401
from test_webui_boxes import admin, node as console_node  # noqa: E402,F401


def test_console_page_starts_the_fixed_units_and_shows_the_report(console_node):   # noqa: F811
    application, client = console_node.app, console_node.client
    assert client.get("/migration").status_code == 302
    login(client)
    token = csrf(client, "/")
    page = client.get("/migration").get_data(as_text=True)
    assert "Télécharger grommunio_export.py" in page and "style=" not in page
    assert client.get("/migration/grommunio_export.py").data.startswith(b"#!/usr/bin/env python3")
    for action in ("plan", "import"):
        assert client.post(f"/migration/{action}", data={"csrf_token": token}).status_code == 302
    assert console_node.started == ["spambuntu-boxes-migrate-plan.service", "spambuntu-boxes-migrate.service"]
    assert client.post("/migration/autre", data={"csrf_token": token}).status_code == 404
    state = Path(application.config["BOXES_STATE"])
    state.mkdir(parents=True, exist_ok=True)
    (state / migrate.STATUS_NAME).write_text(json.dumps({
        "action": "import", "running": True, "progress": "1/2", "notes": ["<script>x</script>"],
        "accounts": [{"address": "jean@exemple.fr", "mail": {"added": 3, "updated": 0}}]}))
    page = client.get("/migration").get_data(as_text=True)
    assert "1/2" in page and 'http-equiv="refresh"' in page and "&lt;script&gt;" in page and "<script>x" not in page
    console_node.started.clear()
    client.post("/migration/import", data={"csrf_token": token})
    assert not console_node.started                 # déjà en cours
