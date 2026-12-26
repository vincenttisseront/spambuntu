"""Partage du nœud Boîtes : réglages, membres réels, rendu, opérations, retrait des droits, webmail."""
import json
import socket
import subprocess
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "appliance" / d) for d in ("boxes", "mail", "config", "common")]
import spambuntu_boxes as boxes  # noqa: E402
import spambuntu_boxes_identity as identity  # noqa: E402
import spambuntu_boxes_link as link  # noqa: E402
import spambuntu_boxes_sharing as sharing  # noqa: E402
import spambuntu_boxes_sogo as sogo  # noqa: E402

HASH = "{ARGON2ID}$argon2id$v=19$m=65536,t=3,p=1$" + "b" * 22 + "$" + "c" * 43


def account(name, **changes):
    return {"address": f"{name}@ex.fr", "name": name.title(), "password_hash": HASH, "quota_mb": 100, "enabled": True, **changes}


CFG = {"hostname": "b.ex.fr", "gateway": "", "domains": ["ex.fr"], "accounts": [account(n) for n in ("alice", "bob", "carol", "contact")],
       "aliases": [{"address": "info@ex.fr", "targets": ["contact@ex.fr"]}]}


def member(who, write=True, send=True):
    return {"who": who, "write": write, "send": send}


def settings(**changes):
    return sharing.validate({"enabled": True, "shared": [{"address": "contact@ex.fr", "members": [member("bob@ex.fr"), member("carol@ex.fr", False, False)]}],
                             "lists": [{"address": "equipe@ex.fr", "members": ["alice@ex.fr", "contact@ex.fr"], "senders": "members"}], **changes})


def resolved(conf, groups=None, cfg=CFG):
    return sharing.resolve(sharing.overlay(cfg, conf), conf, groups or {})


# --------------------------------------------------------------------------- réglages

def test_nothing_by_default_and_idempotent():
    empty = sharing.validate({})
    assert empty == sharing.DEFAULTS and not sharing.active(empty)
    assert sharing.validate(settings()) == settings()


@pytest.mark.parametrize("change", [
    {"inconnu": 1}, {"enabled": "oui"}, {"enabled": False}, {"shared": {}}, {"lists": None},
    {"shared": [{"address": "contact@ex.fr", "members": [member("contact@ex.fr")]}]}, {"shared": [{"address": "contact@ex.fr", "members": [member("bob@ex.fr")] * 2}]},
    {"shared": [{"address": "contact@ex.fr", "members": [{"who": "bob@ex.fr", "write": 1}]}]}, {"shared": [{"address": "contact@ex.fr", "members": [{"who": "bob@ex.fr", "admin": True}]}]},
    {"shared": [{"address": "a b@ex.fr"}]}, {"shared": [{"address": "x}\n@ex.fr"}]}, {"shared": [{"address": "../x@ex.fr"}]},
    {"shared": [{"address": "c@ex.fr", "members": [member("groupe:pas une adresse")]}]}, {"shared": [{"address": "c@ex.fr"}, {"address": "C@ex.fr"}]},
    {"lists": [{"address": "contact@ex.fr"}]}, {"lists": [{"address": "l@ex.fr", "senders": "personne"}]}, {"lists": [{"address": "l@ex.fr", "senders": "chosen"}]},
    {"lists": [{"address": "l@ex.fr", "members": ["l@ex.fr"]}]}, {"lists": [{"address": "l@ex.fr", "name": "a\nb"}]}, {"lists": [{"address": "l@ex.fr", "members": "bob@ex.fr"}]},
    {"shared": [{"address": "c@ex.fr", "members": [member("bob@ex.fr userdb_x=1")]}]},
])
def test_refused(change):
    with pytest.raises(boxes.BoxesError):
        settings(**change)


def test_unreadable_settings_are_an_error(tmp_path):
    (tmp_path / "sharing.json").write_text("{", encoding="utf-8")
    with pytest.raises(sharing.SharingError):
        sharing.load(lambda path: tmp_path / Path(path).name)


# --------------------------------------------------------------------------- droits réels

def test_shared_box_loses_every_direct_login():
    cfg = sharing.overlay(CFG, settings())
    box = next(a for a in cfg["accounts"] if a["address"] == "contact@ex.fr")
    assert box["password_hash"] == boxes.LOCKED_HASH and box["enabled"] is False and box["quota_mb"] == 100
    assert identity.sso_accounts(cfg, {})["accounts"]["contact@ex.fr"]["enabled"] is False


def test_members_groups_and_unknown_addresses():
    conf = settings(shared=[{"address": "contact@ex.fr", "members": [member("groupe:ventes@ex.fr", False, True), member("bob@ex.fr", True, False), member("parti@ex.fr"), member("groupe:absent@ex.fr")]},
                            {"address": "fantome@ex.fr", "members": [member("bob@ex.fr")]}])
    found = resolved(conf, {"ventes@ex.fr": ["bob@ex.fr", "contact@ex.fr", "dehors@ex.fr", "alice@ex.fr"]})
    # Droits réunis pour bob ; ni la boîte elle-même ni une adresse sans compte ne deviennent membres.
    assert found["shared"] == {"contact@ex.fr": {"bob@ex.fr": {"write": True, "send": True}, "alice@ex.fr": {"write": False, "send": True}}}
    assert len(found["notes"]) == 3


def test_lists_expand_nested_lists_once_and_survive_loops():
    conf = settings(shared=[], lists=[{"address": "a@ex.fr", "members": ["b@ex.fr", "alice@ex.fr"], "senders": "all"},
                                      {"address": "b@ex.fr", "members": ["a@ex.fr", "bob@ex.fr", "alice@ex.fr"], "senders": "members"},
                                      {"address": "info@ex.fr", "members": ["bob@ex.fr"]}, {"address": "x@autre.fr", "members": ["bob@ex.fr"]}])
    found = resolved(conf)
    assert sorted(found["lists"]["a@ex.fr"]["members"]) == ["alice@ex.fr", "bob@ex.fr"] and set(found["lists"]) == {"a@ex.fr", "b@ex.fr"}
    assert sum("sans effet" in n for n in found["notes"]) == 2


def test_group_address_carried_twice_designates_nobody(monkeypatch):
    monkeypatch.setattr(identity, "load", lambda p=Path: {"directory": {"enabled": True}})
    monkeypatch.setattr(identity, "load_source", lambda p=Path: {
        "users": {"bob@ex.fr": {"aliases": ["robert@ex.fr"]}},
        "groups": {"a": {"addresses": ["x@ex.fr"], "members": ["bob@ex.fr"]}, "b": {"addresses": ["x@ex.fr", "y@ex.fr"], "members": ["robert@ex.fr"]}}})
    assert sharing.directory_groups() == {"y@ex.fr": ["bob@ex.fr"]}


# --------------------------------------------------------------------------- rendu

def test_rights_live_in_the_member_account():
    found = resolved(settings())
    fields = sharing.users_fields(found["shared"])
    ident = sharing.box_id("contact@ex.fr")
    assert fields["bob@ex.fr"] == f" userdb_acl_groups=boite.{ident}.e userdb_namespace/boite_{ident}/disabled=no"
    assert f"boite.{ident}.l" in fields["carol@ex.fr"] and set(fields) == {"bob@ex.fr", "carol@ex.fr"}
    text = sharing.render_dovecot(found["shared"])
    assert text.count("disabled = yes") == 1 and "  list = yes\n" in text and "imap_acl_allow_anyone = no" in text
    # Aucun droit d'administration, et la boîte de réception ne peut pas être supprimée.
    assert "rights = lrwstipekx\n" in text and "mailbox INBOX {" in text and "rights = lrwstipe\n" in text


def test_losing_any_right_closes_sessions():
    def users(**kw):
        return boxes.render_users({"accounts": [{**account("bob"), **kw}]})
    both, one, less = (" userdb_acl_groups=" + g for g in ("boite.1.e,boite.2.l", "boite.1.e", "boite.1.l,boite.2.l"))
    assert sharing.lost(users(fields=both), users(fields=one)) == {"bob@ex.fr"} == sharing.lost(users(fields=both), users(fields=less))
    assert sharing.lost(users(fields=both), "") == {"bob@ex.fr"} and sharing.lost(users(fields=one), users(fields=both)) == set() == sharing.lost(users(), users(fields=one))


def test_sessions_are_killed_when_kick_does_nothing(monkeypatch):
    monkeypatch.setattr(boxes.time, "sleep", lambda s: None)
    calls, alive = [], ["4242"]

    def run(cmd, **kw):
        calls.append(cmd)
        if cmd[0] == "kill" and cmd[1] == "-KILL":
            alive.clear()
        rows = "username\tservice\tpid\tip\n" + "".join(f"bob@ex.fr\timap\t{p}\t::1\n" for p in alive) + "alice@ex.fr\timap\t77\t::1\nbob@ex.fr\tauth\t78\t::1\nbob@ex.fr\timap\t1\t::1\n"
        return subprocess.CompletedProcess(cmd, 0, rows if "who" in cmd else "", "")
    boxes.close_sessions({"bob@ex.fr", "*"}, run)
    assert [c for c in calls if c[0] == "kill"] == [["kill", "-TERM", "4242"], ["kill", "-KILL", "4242"]]
    assert [c for c in calls if "kick" in c] == [["doveadm", "kick", "bob@ex.fr"]]
    calls.clear()
    boxes.close_sessions(set(), run)
    assert calls == []


@pytest.fixture
def tree(tmp_path, monkeypatch):
    """/etc et /var dans une arborescence, commandes factices."""
    def p(path):
        path = Path(path)
        return path if str(path).startswith(str(tmp_path)) else tmp_path / str(path).lstrip("/")
    calls = []
    for module, names in ((identity, ("SETTINGS_PATH", "SECRETS_PATH", "SOURCE_PATH", "STATE_DIR", "VMAIL")), (boxes, ("CONF_PATH", "DIRECTORY_PATH", "STATE_DIR")),
                          (sharing, ("SETTINGS_PATH", "STATE_PATH", "VMAIL"))):
        for name in names:
            monkeypatch.setattr(module, name, p(getattr(module, name)))
    monkeypatch.setattr(boxes.load_config, "__defaults__", (boxes.CONF_PATH,))
    real = boxes.write_atomic
    monkeypatch.setattr(boxes, "write_atomic", lambda path, text, mode=0o644, group=None: real(path, text, mode, None))

    def run(cmd, **kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 1 if tree.broken and tree.broken in " ".join(cmd) else 0, "", "refusé")
    monkeypatch.setattr(boxes, "_run", run)

    class Applier(boxes.Applier):
        def __init__(self):
            super().__init__(None, run)

        def p(self, path):
            return p(path)
    monkeypatch.setattr(boxes, "Applier", Applier)
    monkeypatch.setattr(sogo, "psql", lambda sql, *a, **k: '{"acl": [], "names": {}, "settings": {}}')
    boxes.CONF_PATH.parent.mkdir(parents=True)
    boxes.CONF_PATH.write_text(json.dumps(CFG), encoding="utf-8")
    p(boxes.POSTFIX_MAIN).parent.mkdir(parents=True)
    p(boxes.POSTFIX_MAIN).write_text("", encoding="utf-8")
    tree.p, tree.calls, tree.broken = p, calls, ""
    return tree


tree.broken = ""


def change(op, **args):
    return sharing.cmd_change({"op": op, "args": args})


def test_node_without_sharing_behaves_as_before(tree):
    boxes.Applier().apply(boxes.load_config())
    assert not tree.p(sharing.DOVECOT_CONF).exists() and not tree.p(sharing.POLICY_PATH).exists()
    assert not any("policy" in " ".join(c) or "milter" in " ".join(c) for c in tree.calls)
    assert "userdb_acl_groups" not in tree.p(boxes.USERS_PATH).read_text()


def test_life_of_a_shared_box(tree):
    with pytest.raises(sharing.SharingError):
        change("shared.save", address="ventes@ex.fr", create="new", members=[])                     # partage pas activé
    change("settings", enabled=True)
    change("shared.save", address="Ventes@ex.fr", name="Ventes", quota_mb=500, create="new", members=[member("bob@ex.fr")])
    created = boxes.load_config()["accounts"][-1]
    assert created == {"address": "ventes@ex.fr", "name": "Ventes", "password_hash": boxes.LOCKED_HASH, "quota_mb": 500, "enabled": False}
    policy = json.loads(tree.p(sharing.POLICY_PATH).read_text())
    assert policy["shared"] == {"ventes@ex.fr": ["bob@ex.fr"]} and "ventes@ex.fr" not in policy["accounts"]
    assert any("socketmap:unix:private/spambuntu-partage:expediteurs" in " ".join(c) for c in tree.calls)
    assert ["doveadm", "mailbox", "status", "-u", "ventes@ex.fr", "messages", "INBOX"] in tree.calls        # visible avant son premier message
    for bad in ({"address": "ventes@ex.fr", "create": "new"}, {"address": "bob@ex.fr", "create": "new"}, {"address": "rien@ex.fr"}, {"address": "rien@ex.fr", "create": "convert"},
                {"address": "info@ex.fr", "create": "new"}, {"address": "x@ailleurs.fr", "create": "new"}, {"address": "ventes@ex.fr", "members": [member("faute@ex.fr")]},
                {"address": "bob@ex.fr", "create": "convert"}):
        with pytest.raises(boxes.BoxesError):
            change("shared.save", **bad)
    change("shared.save", address="contact@ex.fr", create="convert", members=[member("alice@ex.fr")])
    with pytest.raises(sharing.SharingError):
        change("shared.save", address="ventes@ex.fr", members=[member("contact@ex.fr")])            # une boîte partagée n'est pas une personne
    with pytest.raises(sharing.SharingError):
        change("settings", enabled=False)
    change("shared.remove", address="contact@ex.fr")
    # Le mot de passe d'origine est gardé, mais ne rouvre rien tout seul.
    assert next(a for a in boxes.load_config()["accounts"] if a["address"] == "contact@ex.fr") == account("contact", enabled=False)


def test_failure_puts_everything_back(tree):
    change("settings", enabled=True)
    before = sharing.SETTINGS_PATH.read_text(), boxes.CONF_PATH.read_text(), tree.p(boxes.USERS_PATH).read_text()
    tree.broken = "doveconf -n"
    with pytest.raises(boxes.BoxesError):
        change("shared.save", address="ventes@ex.fr", create="new", members=[member("bob@ex.fr")])
    tree.broken = ""
    assert before == (sharing.SETTINGS_PATH.read_text(), boxes.CONF_PATH.read_text(), tree.p(boxes.USERS_PATH).read_text())


def test_lists_operations(tree):
    change("list.save", address="equipe@ex.fr", members=["alice@ex.fr"], senders="members", create=True)
    assert "equipe@ex.fr spambuntu-list:" in tree.p(sharing.LISTS_MAP).read_text() and "equipe@ex.fr" in tree.p(boxes.POSTFIX_DIR / "vmailbox").read_text()
    assert not tree.p(sharing.DOVECOT_CONF).exists()                    # des listes seules n'ouvrent pas le partage de dossiers
    change("list.save", address="tous@ex.fr", members=["equipe@ex.fr", "bob@ex.fr"], senders="all", create=True)
    for bad in ({"address": "equipe@ex.fr", "create": True}, {"address": "bob@ex.fr", "create": True}, {"address": "l@ex.fr"}, {"address": "l@ailleurs.fr", "create": True},
                {"address": "l@ex.fr", "create": True, "members": ["dehors@gmail.com"]}):
        with pytest.raises(boxes.BoxesError):
            change("list.save", **bad)
    with pytest.raises(sharing.SharingError):
        change("list.remove", address="equipe@ex.fr")                   # encore utilisée par « tous »
    # Un compte créé ensuite à l'adresse d'une liste est refusé, avec la configuration remise.
    cfg = boxes.load_config()
    with pytest.raises(sharing.SharingError):
        boxes.Applier().apply({**cfg, "accounts": [*cfg["accounts"], account("equipe")]})
    # Seule la liste ouverte à tous est annoncée à la passerelle.
    assert [a for a in link.recipients(identity.load_effective(), ["ex.fr"]) if a in ("tous@ex.fr", "equipe@ex.fr")] == ["tous@ex.fr"]
    change("list.remove", address="tous@ex.fr")
    tree.p(boxes.POSTFIX_MAIN).write_text("smtpd_milters = unix:private/spambuntu-partage-milter")
    change("list.remove", address="equipe@ex.fr")
    assert not tree.p(sharing.POLICY_PATH).exists() and ["systemctl", "stop", "spambuntu-boxes-policy.socket"] in tree.calls
    assert any("smtpd_milters=" in c and "transport_maps=" in c for c in tree.calls)


@pytest.mark.parametrize("payload", [{}, {"op": "rm", "args": {}}, {"op": "settings", "args": None}, {"op": "settings", "args": {"x": 1}}, {"op": ["settings"], "args": {}},
                                     {"op": "shared.save", "args": {"address": 5}}, {"op": "shared.remove", "args": {"address": "rien@ex.fr"}}, {"op": "share.revoke", "args": {"owner": "x"}}])
def test_hostile_requests(tree, payload):
    with pytest.raises((boxes.BoxesError, TypeError)):
        sharing.cmd_change(payload)


def test_pending_console_request_is_not_overwritten(tree):
    (boxes.STATE_DIR / "user").mkdir(parents=True)
    (boxes.STATE_DIR / "user" / boxes.REQUEST_NAME).write_text("{}")
    with pytest.raises(sharing.SharingError, match="réessayez"):
        change("settings", enabled=True)


def test_forget_never_opens_a_list():
    conf = settings(lists=[{"address": "l@ex.fr", "members": ["bob@ex.fr", "alice@ex.fr"], "senders": "chosen", "allowed": ["bob@ex.fr"]}])
    new = sharing.validate(sharing.forget_member(conf, "bob@ex.fr"))
    assert new["lists"][0] == {"address": "l@ex.fr", "name": "", "members": ["alice@ex.fr"], "senders": "members", "allowed": []}
    assert [m["who"] for m in new["shared"][0]["members"]] == ["carol@ex.fr"] and sharing.forget_member(conf, "contact@ex.fr")["shared"] == []


# --------------------------------------------------------------------------- retrait par l'auteur du partage

def event(command, args, **fields):
    return json.dumps({"event": "x", "fields": {"user": "alice@ex.fr", "cmd_name": command, "cmd_human_args": args, "tagged_reply_state": "OK", **fields}}).encode()


@pytest.mark.parametrize("line,user", [
    (event("DELETEACL", "Dossier bob@ex.fr"), "bob@ex.fr"), (event("SETACL", '"D x" bob@ex.fr lr'), "bob@ex.fr"), (event("SETACL", 'INBOX "Bob@ex.fr" ""'), "bob@ex.fr"),
    (event("SETACL", "INBOX bob@ex.fr"), "bob@ex.fr"), (event("DELETEACL", "Dossier $groupe"), ""), (event("DELETEACL", "Dossier alice@ex.fr"), ""),
    (event("DELETEACL", "D bob@ex.fr", tagged_reply_state="NO"), ""), (b"{", b"" and ""), (b"[]", ""), (event("DELETEACL", 5), ""), (event("SETACL", "D -bob@ex.fr lr"), "bob@ex.fr"), (event("DELETEACL", 'D "-bob@ex.fr"'), "bob@ex.fr"), (event("DELETEACL", "D *"), ""),
])
def test_revocation_events(line, user):
    assert sharing.revoked(line) == (user or "")


def test_listener_closes_sessions_then_stops(tmp_path):
    server, closed = socket.socket(socket.AF_UNIX), []
    server.bind(str(tmp_path / "s"))
    server.listen()
    thread = threading.Thread(target=sharing.cmd_listen, args=(server, closed.append, 0.3))
    thread.start()
    with socket.socket(socket.AF_UNIX) as client:
        client.connect(str(tmp_path / "s"))
        data = event("DELETEACL", "D bob@ex.fr") + b"\n"
        client.sendall(data[:40])
        client.sendall(data[40:] + b"n'importe quoi\n")
    thread.join(5)
    assert not thread.is_alive() and closed == [{"bob@ex.fr"}]


# --------------------------------------------------------------------------- webmail

class Base:
    """Base du webmail factice : répond aux lectures, garde les écritures."""

    def __init__(self, acl=(), folders=(), users=None):
        self.acl, self.folders, self.users, self.writes = list(acl), list(folders), users or {}, []

    def __call__(self, sql, *a, **k):
        if "'acl'" in sql:
            return json.dumps({"acl": self.acl, "folders": self.folders, "names": {}, "settings": self.users})
        if sql.startswith("SELECT"):
            return json.dumps(self.users)
        self.writes.append(sql)
        return ""


def test_webmail_rights_follow_the_members():
    base, created = Base(users={"bob@ex.fr": json.dumps({"Mail": {"DelegateFrom": ["alice@ex.fr"]}, "Calendar": {"x": "l'été"}})}), []
    shared = {"contact@ex.fr": {"bob@ex.fr": {"write": True, "send": True}, "carol@ex.fr": {"write": False, "send": False}}}
    sharing.sync_webmail(shared, [], {"contact@ex.fr": "Service"}, base, lambda box, folders: created.append((box, folders)))
    text = "".join(base.writes)
    assert created[0][1] == {"/Users/contact@ex.fr/Calendar/personal": "Service", "/Users/contact@ex.fr/Contacts/personal": "Service"}
    assert '"DelegateFrom": ["alice@ex.fr", "contact@ex.fr"]' in text and '"DelegateTo": ["bob@ex.fr"]' in text and "l''été" in text
    assert text.count("'carol@ex.fr', 'PrivateViewer'") == 1 and "'carol@ex.fr', 'ObjectCreator'" not in text


def test_webmail_withdrawal_comes_first_and_clears_former_owner_shares():
    acl = [["/contact@ex.fr/Calendar/personal", "bob@ex.fr", "PublicModifier"], ["/contact@ex.fr/Calendar/A1-2", "ancien@ex.fr", "PublicViewer"]]
    base = Base(acl, ["/Users/contact@ex.fr/Calendar/personal", "/Users/contact@ex.fr/Contacts/personal"],
                {"bob@ex.fr": json.dumps({"Mail": {"DelegateFrom": ["contact@ex.fr"]}, "Calendar": {"SubscribedFolders": ["contact@ex.fr:Calendar/personal", "a:b"]}}),
                 "contact@ex.fr": json.dumps({"Mail": {"DelegateTo": ["bob@ex.fr", "ancien@ex.fr"]}})})
    sharing.sync_webmail({}, ["contact@ex.fr"], {}, base, None)
    assert base.writes[0].count("DELETE FROM sogo_acl") == 2
    assert '"DelegateFrom": []' in base.writes[1] and '"DelegateTo": []' in base.writes[1] and '"SubscribedFolders": ["a:b"]' in base.writes[1]


def test_shared_box_is_known_to_the_webmail_but_cannot_log_in():
    sql = sogo.users_sql(sharing.overlay({**CFG, "accounts": [*CFG["accounts"], account("off", enabled=False)]}, settings()))
    line = next(row for row in sql.splitlines() if row.startswith("contact@ex.fr"))
    assert boxes.LOCKED_HASH in line and line.endswith("info@ex.fr") and "off@ex.fr" not in sql


def test_withdraw_removes_every_kind_of_share(tmp_path, monkeypatch):
    monkeypatch.setattr(sharing, "VMAIL", tmp_path)
    for owner, folder in (("alice", ".Clients"), ("carol", ".")):
        (tmp_path / "ex.fr" / owner / "Maildir" / folder).mkdir(parents=True)
        (tmp_path / "ex.fr" / owner / "Maildir" / folder / "dovecot-acl").write_text('anyone l\nuser=bob@ex.fr lr\n"user=x y" l\ngroup=bob@ex.fr l\n')
    (tmp_path / "ex.fr" / "carol" / "Maildir" / ".Lien").mkdir()
    (tmp_path / "ex.fr" / "carol" / "Maildir" / ".Lien" / "dovecot-acl").symlink_to("/etc/passwd")
    assert sharing.folder_shares() == {("alice@ex.fr", "bob@ex.fr"), ("carol@ex.fr", "bob@ex.fr")}
    base = Base([["/alice@ex.fr/Calendar/personal", "bob@ex.fr"]], users={"alice@ex.fr": '{"Mail": {"DelegateTo": ["bob@ex.fr", "x@ex.fr"]}}', "bob@ex.fr": '{"Mail": {"DelegateFrom": ["alice@ex.fr"]}}'})
    calls, flushed = [], []

    def run(cmd, **kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "INBOX\n-A\na\u2028b\nPartages\nPartages/x@ex.fr\n" if "list" in cmd else "", "")
    assert sharing.withdraw("bob@ex.fr", "alice@ex.fr", base, run, lambda: flushed.append(1)) == 1
    assert [c[5:7] for c in calls if c[1:3] == ["acl", "delete"]] == [["--", "INBOX"], ["--", "-A"], ["--", "a\u2028b"]] and flushed
    # doveadm factice : rien n'a été retiré des fichiers, et cela doit se dire.
    assert sharing.still_open("bob@ex.fr") == ["alice@ex.fr", "carol@ex.fr"] and sharing.still_open("bob@ex.fr", "x@ex.fr") == []
    assert not any("carol@ex.fr" in c for c in calls) and ["doveadm", "kick", "bob@ex.fr"] in calls
    assert '"DelegateTo": ["x@ex.fr"]' in base.writes[0] and '"DelegateFrom": []' in base.writes[0] and "DELETE FROM sogo_acl WHERE c_uid = 'bob@ex.fr'" in base.writes[0]
