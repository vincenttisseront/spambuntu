"""Annuaire du nœud Boîtes : réglages, secrets, comptes en service, propriété des boîtes, garde-fou, rendu et retour arrière."""
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "appliance" / d) for d in ("boxes", "mail", "config", "common")]
import spambuntu_boxes as boxes  # noqa: E402
import spambuntu_boxes_access as access  # noqa: E402
import spambuntu_boxes_holders as holders  # noqa: E402
import spambuntu_boxes_identity as identity  # noqa: E402
import spambuntu_boxes_sharing as sharing  # noqa: E402
import spambuntu_boxes_sogo as sogo  # noqa: E402

HASH = "{ARGON2ID}$argon2id$v=19$m=65536,t=3,p=1$" + "b" * 22 + "$" + "c" * 43
LOCAL = {"hostname": "boites.exemple.fr", "gateway": "", "domains": ["exemple.fr"], "aliases": [{"address": "contact@exemple.fr", "targets": ["jean@exemple.fr"]}],
         "accounts": [{"address": "jean@exemple.fr", "name": "Jean", "password_hash": HASH, "quota_mb": 100, "enabled": True}]}
DIRECTORY = {"enabled": True, "servers": ["dc1.corp.exemple.fr"], "bind_dn": "lecture@corp.exemple.fr", "base_dn": "DC=corp,DC=exemple,DC=fr"}


def settings(**changes):
    return identity.validate({"directory": {**DIRECTORY, **changes}})


def user(ident="guid:" + "a" * 32, **changes):
    return {"name": "Marie", "aliases": [], "id": ident, "dn": "CN=Marie,DC=corp", "logins": ["marie"], "disabled": False, "stamp": "1" * 32, **changes}


def source(users, owners=None, groups=None):
    return {"synced_at": 1, "users": users, "groups": groups or {}, "owners": owners or {a: u["id"] for a, u in users.items()}}


@pytest.fixture
def tree(tmp_path, monkeypatch):
    """Tout /etc et /var dans une arborescence ; commandes système factices."""
    calls = []

    def p(path):
        return tmp_path / str(path).lstrip("/")
    for module, names in ((identity, ("SETTINGS_PATH", "SECRETS_PATH", "SOURCE_PATH", "STATE_DIR", "VMAIL")), (access, ("SETTINGS_PATH", "ENROLLED_PATH", "EXPORT_PATH", "FACTORS_DB", "FACTORS_SIGNAL")), (boxes, ("CONF_PATH", "DIRECTORY_PATH", "STATE_DIR")),
                          (sharing, ("SETTINGS_PATH", "STATE_PATH", "VMAIL", "SHARE_DIR"))):
        for name in names:
            monkeypatch.setattr(module, name, p(getattr(module, name)))
    monkeypatch.setattr(holders, "PATH", p(holders.PATH))
    run = lambda cmd, **kw: calls.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", "")      # noqa: E731
    monkeypatch.setattr(identity.subprocess, "run", run)
    monkeypatch.setattr(boxes, "_run", run)
    real = boxes.write_atomic
    monkeypatch.setattr(boxes, "write_atomic", lambda path, text, mode=0o644, group=None: real(path, text, mode, None))

    class Applier(boxes.Applier):
        def __init__(self):
            super().__init__(None, run)

        def p(self, path):
            return path if str(path).startswith(str(tmp_path)) else p(path)

        def _reload(self):
            if tree.broken:
                raise boxes.BoxesError("Dovecot refuse")
    monkeypatch.setattr(boxes, "Applier", Applier)

    class Tree:
        broken = False
    tree = Tree()
    tree.p, tree.calls, tree.read = p, calls, lambda path: p(path).read_text()
    p("/etc/postfix").mkdir(parents=True)
    p("/etc/postfix/main.cf").write_text("")
    monkeypatch.setattr(boxes.load_config, "__defaults__", (boxes.CONF_PATH,))
    boxes.CONF_PATH.parent.mkdir(parents=True)
    boxes.CONF_PATH.write_text(json.dumps(LOCAL))
    return tree


# ------------------------------------------------------------------ réglages et secrets

def test_defaults_are_off_and_change_nothing():
    cfg = boxes.validate(LOCAL)
    off = identity.validate({})
    assert not identity.active(off) and identity.effective(cfg, off, source({"marie@exemple.fr": user()}))[0] == cfg


@pytest.mark.parametrize("change", [
    {"security": "none"}, {"servers": []}, {"bind_dn": ""}, {"base_dn": ""}, {"user_filter": "(mail=*"}, {"private_ca": "pas un certificat"},
    {"interval": 1}, {"quota_mb": 0}, {"quota_mb": True}, {"enabled": "oui"}, {"inconnu": 1}, {"servers": ["dc1 ; rm"]}, {"mail_attribute": "mail)(uid=*"}])
def test_unsafe_settings_refused(change):
    with pytest.raises(boxes.BoxesError):
        settings(**change)


def test_certificate_is_always_verified():
    assert identity._query(settings(), "x")["verify"] is True
    with pytest.raises(boxes.BoxesError):
        identity.validate({"directory": {**DIRECTORY, "verify": False}})


def test_stored_secret_is_never_sent_elsewhere():
    before, stored = settings(), {"relay_secret": "f" * 64, "bind_password": "secret"}
    assert identity.merge_secrets({}, {}, settings(interval=30), before, stored) == stored
    for change in ({"servers": ["pirate.example"]}, {"security": "starttls"}, {"bind_dn": "autre"}, {"port": 1636}):
        with pytest.raises(boxes.BoxesError, match="saisissez de nouveau"):
            identity.merge_secrets({}, {}, settings(**change), before, stored)
    assert identity.merge_secrets({}, {"bind_password": "neuf"}, settings(port=1636), before, stored)["bind_password"] == "neuf"
    with pytest.raises(boxes.BoxesError):
        identity.merge_secrets({}, {}, before, before, {})


# ------------------------------------------------------------------ lecture d'une entrée

def test_disabled_accounts():
    assert identity.disabled({"userAccountControl": [b"514"]}) and not identity.disabled({"userAccountControl": [b"512"]})
    assert identity.disabled({"accountExpires": [b"132000000000000000"]})
    assert not identity.disabled({"accountExpires": [b"9223372036854775807"]}) and not identity.disabled({"accountExpires": [b"0"]})
    assert identity.disabled({"pwdAccountLockedTime": [b"000001010000Z"]}) and not identity.disabled({"pwdAccountLockedTime": [b"20260101000000Z"]})
    assert identity.disabled({"nsAccountLock": [b"TRUE"]}) and not identity.disabled({})


def test_record_keeps_a_permanent_identifier():
    raw = {"dn": "CN=X", "objectGUID": [bytes(range(16))], "sAMAccountName": [b"Marie"], "userPrincipalName": [b"Marie@Corp.exemple.fr"], "pwdLastSet": [b"1"]}
    kept = identity.record({"name": 'Marie "<x>"', "aliases": [], "raw": raw})
    assert kept["id"] == "guid:000102030405060708090a0b0c0d0e0f" and kept["logins"] == ["marie", "marie@corp.exemple.fr"] and kept["name"] == "Marie x"
    changed = identity.record({"name": "", "aliases": [], "raw": {**raw, "pwdLastSet": [b"2"]}})
    assert changed["stamp"] != kept["stamp"]
    assert identity.record({"name": "", "aliases": [], "raw": {"dn": "UID=A", "entryUUID": ["x)(uid=*"]}})["id"] == "dn:uid=a"


def test_uid_of_active_directory_is_not_a_login():
    """« uid » est un champ libre d'Active Directory : le titulaire du sAMAccountName « amartin » ouvrait par Kerberos la boîte d'Alice, dont uid=amartin."""
    raw = {"dn": "CN=Alice", "objectGUID": [bytes(16)], "sAMAccountName": [b"alice"], "uid": [b"amartin"]}
    assert identity.record({"name": "", "aliases": [], "raw": raw})["logins"] == ["alice"]
    assert identity.record({"name": "", "aliases": [], "raw": {"dn": "uid=alice", "uid": [b"alice"]}})["logins"] == ["alice"]


def test_sessions_of_the_former_holder_do_not_fit_the_next_one():
    one, two = (identity.record({"name": "", "aliases": [], "raw": {"dn": "x", "entryUUID": [u.encode()]}}) for u in ("a" * 36, "b" * 36))
    assert one["stamp"] != two["stamp"]             # OpenLDAP sans ppolicy : aucune date de mot de passe


def test_foreign_letters_do_not_become_ordinary_ones():
    import spambuntu_ldap as ldapdir
    assert identity.fold("Karl.\u00c9@X.fr") == "karl.\u00e9@x.fr"
    assert identity.fold("\u212aarl") != "karl" and identity.fold("\u0130sa")[0] != "i"
    assert ldapdir._mail("\u212aarl@exemple.fr") == "" and ldapdir._mail("SMTP:Karl@Exemple.fr") == "karl@exemple.fr"


# ------------------------------------------------------------------ propriété des boîtes

def test_two_entries_with_the_same_address():
    """Une seconde entrée qui prend l'adresse de quelqu'un ne gagne ni ne perd rien, quel que soit l'ordre de lecture."""
    victim, thief = user(), user("guid:" + "b" * 32)
    for first, second in ((victim, thief), (thief, victim)):
        found = {"marie@exemple.fr": {**first, "rivals": [second]}}
        users, _, notes = identity.accept_users(found, {"marie@exemple.fr": victim["id"]})
        assert users == {"marie@exemple.fr": victim} and "2 entrées" in notes[0]
        users, owners, _ = identity.accept_users(found, {})
        assert users == {} and owners == {}


def test_directory_reader_reports_rivals():
    import spambuntu_ldap as ldapdir
    entry = lambda n: {"type": "searchResEntry", "dn": f"CN={n}", "raw_attributes": {"mail": [b"marie@exemple.fr"], "objectGUID": [bytes([n]) * 16]}}      # noqa: E731
    conn = type("C", (), {"result": {"result": 0}})()
    conn.extend = type("E", (), {"standard": type("S", (), {"paged_search": staticmethod(lambda *a, **k: [entry(1), entry(2)])})})
    cfg = {**settings()["directory"], "group_filter": ""}
    found = identity.read_users(settings(), "x", lambda q: (ldapdir.read_directory(cfg, conn, identity.EXTRA), "dc1"))["users"]["marie@exemple.fr"]
    assert found["id"] == "guid:" + "01" * 16 and [r["id"] for r in found["rivals"]] == ["guid:" + "02" * 16]
    assert "rivals" not in ldapdir.read_directory(cfg, conn)["users"]["marie@exemple.fr"]


def test_only_served_aliases_designate_a_person():
    """« contact@ » est donnée à Jean par la console : la connexion unique ne doit pas la prendre pour Marie."""
    users = {"marie@exemple.fr": user(aliases=["m@exemple.fr", "contact@exemple.fr", "marie@ailleurs.fr"])}
    cfg, managed, _ = identity.effective(boxes.validate(LOCAL), settings(), source(users))
    assert identity.sso_accounts(cfg, managed)["accounts"]["marie@exemple.fr"]["aliases"] == ["m@exemple.fr"]

def test_reassigned_address_does_not_open_the_former_mailbox():
    users, owners, notes = identity.accept_users({"marie@exemple.fr": user("guid:" + "b" * 32)}, {"marie@exemple.fr": "guid:" + "a" * 32})
    assert users == {} and owners == {"marie@exemple.fr": "guid:" + "a" * 32} and "release" in notes[0]


def test_new_address_keeps_the_mailbox():
    users, owners, _ = identity.accept_users({"marie.curie@exemple.fr": user()}, {"marie@exemple.fr": user()["id"]})
    assert list(users) == ["marie@exemple.fr"] and users["marie@exemple.fr"]["aliases"] == ["marie.curie@exemple.fr"]
    assert owners == {"marie@exemple.fr": user()["id"]}


# ------------------------------------------------------------------ comptes en service

def test_directory_accounts_are_added_and_valid():
    users = {"marie@exemple.fr": user(aliases=["m.curie@exemple.fr", "marie@ailleurs.fr", "contact@exemple.fr"]),
             "zoe@exemple.fr": user("guid:" + "b" * 32, disabled=True), "x@ailleurs.fr": user("guid:" + "c" * 32),
             "o'brien@exemple.fr": user("guid:" + "d" * 32)}
    cfg, managed, notes = identity.effective(boxes.validate(LOCAL), settings(), source(users))
    boxes.DIRECTORY_PATH, kept = Path("/nonexistent"), boxes.DIRECTORY_PATH
    try:
        assert boxes.validate(cfg) == cfg
    finally:
        boxes.DIRECTORY_PATH = kept
    by = {a["address"]: a for a in cfg["accounts"]}
    assert set(by) == {"jean@exemple.fr", "marie@exemple.fr", "zoe@exemple.fr"} and set(managed) == {"marie@exemple.fr", "zoe@exemple.fr"}
    assert by["jean@exemple.fr"]["password_hash"] == HASH and by["zoe@exemple.fr"]["password_hash"] == boxes.LOCKED_HASH
    assert by["marie@exemple.fr"]["password_hash"] not in (HASH, boxes.LOCKED_HASH)
    assert {"address": "m.curie@exemple.fr", "targets": ["marie@exemple.fr"]} in cfg["aliases"]
    assert [a["targets"] for a in cfg["aliases"] if a["address"] == "contact@exemple.fr"] == [["jean@exemple.fr"]]       # alias de la console
    assert any("o'brien" in n for n in notes) and any("domaine" in n for n in notes)


def test_local_account_wins_unless_adopted():
    users = {"jean@exemple.fr": user()}
    cfg, managed, notes = identity.effective(boxes.validate(LOCAL), settings(), source(users))
    assert not managed and cfg["accounts"][0]["password_hash"] == HASH and "mot de passe local" in notes[0]
    cfg, managed, _ = identity.effective(boxes.validate(LOCAL), settings(adopt_local=True), source(users))
    assert list(managed) == ["jean@exemple.fr"] and cfg["accounts"][0]["password_hash"] != HASH and cfg["accounts"][0]["quota_mb"] == 100
    users["jean@exemple.fr"]["disabled"] = True
    assert identity.effective(boxes.validate(LOCAL), settings(adopt_local=True), source(users))[0]["accounts"][0]["enabled"] is False


def test_password_change_changes_the_marker():
    assert identity.marker("0" * 32) != identity.marker("1" + "0" * 31) and boxes.valid_hash(identity.marker("f" * 32))


def test_departure_never_invalidates_the_configuration(monkeypatch, tmp_path):
    known = tmp_path / "directory-accounts.json"
    known.write_text(json.dumps(source({}, {"marie@exemple.fr": "x"})))
    monkeypatch.setattr(boxes, "DIRECTORY_PATH", known)
    raw = {**LOCAL, "aliases": [{"address": "ventes@exemple.fr", "targets": ["marie@exemple.fr", "jean@exemple.fr"]}, {"address": "seule@exemple.fr", "targets": ["marie@exemple.fr"]},
                                {"address": "relais@exemple.fr", "targets": ["seule@exemple.fr"]}]}
    cfg, _, notes = identity.effective(boxes.validate(raw), settings(), source({}))
    assert cfg["aliases"] == [{"address": "ventes@exemple.fr", "targets": ["jean@exemple.fr"]}] and any("2 alias" in n for n in notes)
    known.write_text("abîmé")
    with pytest.raises(boxes.BoxesError):
        boxes.validate(raw)


def test_groups_become_aliases_only_on_request():
    users = {"marie@exemple.fr": user(aliases=["m@exemple.fr"])}
    groups = {"g": {"name": "G", "members": ["marie@exemple.fr", "m@exemple.fr", "parti@exemple.fr"], "addresses": ["equipe@exemple.fr"]}}
    assert all(a["address"] != "equipe@exemple.fr" for a in identity.effective(boxes.validate(LOCAL), settings(), source(users, groups=groups))[0]["aliases"])
    cfg, _, _ = identity.effective(boxes.validate(LOCAL), settings(group_aliases=True), source(users, groups=groups))
    assert {"address": "equipe@exemple.fr", "targets": ["marie@exemple.fr"]} in cfg["aliases"]


# ------------------------------------------------------------------ application et synchronisation

def found(users, **more):
    raw = {a: {"name": "Marie", "aliases": [], "raw": {"dn": f"CN={i}", "objectGUID": [bytes([i]) * 16], "userAccountControl": [b"514" if a in more.get("off", ()) else b"512"]}}
           for i, a in enumerate(users, 1)}
    return lambda cfg: ({"synced_at": 1, "users": raw, "groups": {}, "ignored": 0}, "dc1")


def configure(tree, **changes):
    return identity.cmd_apply({"settings": {"directory": {**DIRECTORY, **changes}}, "secrets": {"bind_password": "mot-de-passe-de-lecture"}})


def test_apply_then_sync(tree):
    assert configure(tree) == {"ok": True}
    assert "mot-de-passe-de-lecture" not in identity.SETTINGS_PATH.read_text() and "bind_password" in json.loads(identity.SETTINGS_PATH.read_text())["stored"]
    assert oct(identity.SECRETS_PATH.stat().st_mode & 0o777) == "0o600"
    assert "auth_mechanisms = plain login xoauth2" in tree.read(identity.DOVECOT_CONF) and tree.p(identity.NGINX_CONF).is_file()
    assert "SOGoAuthenticationType = openid" in tree.read(identity.SOGO_EXTRA)
    # SOGo croirait l'en-tête Authorization de n'importe quel client, sans vérifier le mot de passe.
    assert "TrustProxy" not in tree.read(identity.SOGO_EXTRA)
    state = identity.cmd_sync(found(["marie@exemple.fr", "zoe@exemple.fr"], off=["zoe@exemple.fr"]))
    assert state["ok"] and state["accounts"] == 2 and state["disabled"] == 1
    known = json.loads(tree.read(identity.SSO_DIR / "comptes.json"))["accounts"]
    assert known["marie@exemple.fr"]["directory"] and not known["zoe@exemple.fr"]["enabled"] and not known["jean@exemple.fr"]["directory"]
    assert HASH not in tree.read(identity.SSO_DIR / "comptes.json")
    users = tree.read(boxes.USERS_PATH)
    assert f"zoe@exemple.fr:{boxes.LOCKED_HASH}:" in users and "marie@exemple.fr:" in users
    hashes = identity.sogo_passwords()
    assert set(hashes) == {"marie@exemple.fr"} and hashes["marie@exemple.fr"].startswith("{SSHA512.b64}")
    sql = sogo.users_sql(identity.load_effective(), hashes)
    assert hashes["marie@exemple.fr"] in sql and "zoe@exemple.fr" not in sql and HASH in sql


def test_unchanged_directory_reloads_nothing(tree):
    configure(tree)
    identity.cmd_sync(found(["marie@exemple.fr"]))
    tree.calls.clear()
    assert identity.cmd_sync(found(["marie@exemple.fr"]))["ok"] and tree.calls == []


def test_directory_down_or_emptied_keeps_accounts(tree):
    configure(tree)
    identity.cmd_sync(found([f"u{i}@exemple.fr" for i in range(10)]))
    before = identity.SOURCE_PATH.read_text()

    def down(cfg):
        raise identity.IdentityError("dc1 : connexion impossible")
    for reader, held in ((down, False), (found([]), False), (found(["u0@exemple.fr"]), True)):
        state = identity.cmd_sync(reader)
        assert not state["ok"] and state["held"] is held and "restent en place" in state["message"] and identity.SOURCE_PATH.read_text() == before
    assert identity.cmd_accept()["accounts"] == 1


def test_failed_apply_restores_everything(tree):
    tree.broken = True
    with pytest.raises(boxes.BoxesError, match="Dovecot refuse"):
        configure(tree)
    assert not identity.SETTINGS_PATH.exists() and not identity.SECRETS_PATH.exists() and not tree.p(identity.DOVECOT_CONF).exists()


def test_disabling_asks_when_mail_would_be_refused(tree):
    configure(tree)
    identity.cmd_sync(found(["marie@exemple.fr"]))
    with pytest.raises(boxes.BoxesError, match="confirmation"):
        identity.cmd_apply({"settings": {"directory": {**DIRECTORY, "enabled": False}}})
    assert identity.cmd_apply({"settings": {"directory": {**DIRECTORY, "enabled": False}}, "confirm": True}) == {"ok": True}
    assert not tree.p(identity.NGINX_CONF).exists() and not tree.p(identity.SSO_DIR / "config.json").exists()


def test_release(tree):
    configure(tree)
    identity.cmd_sync(found(["marie@exemple.fr"]))
    def rebuilt(cfg):
        data, host = found(["marie@exemple.fr"])(cfg)
        data["users"]["marie@exemple.fr"]["raw"]["objectGUID"] = [b"\xff" * 16]
        return data, host
    # Annuaire reconstruit : mêmes adresses, autres entrées. Rien n'est retiré du service sans accord.
    state = identity.cmd_sync(rebuilt)
    assert not state["ok"] and state["held"] and "release --all" in state["message"] and "marie@exemple.fr" in tree.read(boxes.USERS_PATH)
    with pytest.raises(boxes.BoxesError):
        identity.cmd_release("autre@exemple.fr")
    identity.cmd_release("", True)
    assert boxes.directory_known() == {"marie@exemple.fr"}
    assert identity.cmd_sync(rebuilt)["accounts"] == 1 and identity.load_source()["owners"] == {"marie@exemple.fr": "guid:" + "ff" * 16}


def test_mail_of_a_deleted_local_account_waits_for_a_decision(tree, monkeypatch):
    forgotten = []
    monkeypatch.setattr(sharing, "cmd_forget", lambda address: forgotten.append(address))       # partages du précédent titulaire : effacés d'abord
    """Un compte supprimé dans la console laisse ses messages : un homonyme de l'annuaire ne doit pas les recevoir tout seul."""
    configure(tree)
    for name in ("paul", "jean"):                   # Jean a toujours son compte local
        (identity.VMAIL / "exemple.fr" / name / "Maildir").mkdir(parents=True)
    state = identity.cmd_sync(found(["marie@exemple.fr", "paul@exemple.fr", "jean@exemple.fr"]))
    assert state["accounts"] == 1 and any("paul@exemple.fr" in n and "release" in n for n in state["notes"])
    assert "paul@exemple.fr" not in tree.read(boxes.USERS_PATH) and "paul@exemple.fr" not in identity.load_source()["owners"]
    (identity.VMAIL / "exemple.fr" / "marie" / "Maildir").mkdir(parents=True)      # première livraison : la boîte est déjà la sienne
    identity.cmd_release("paul@exemple.fr")
    assert forgotten == ["paul@exemple.fr"]
    assert identity.cmd_sync(found(["marie@exemple.fr", "paul@exemple.fr", "jean@exemple.fr"]))["accounts"] == 2
    assert "paul@exemple.fr" in tree.read(boxes.USERS_PATH)


def test_sogo_conf_with_and_without_the_service():
    template = (ROOT / "appliance/boxes/sogo/sogo.conf").read_text(encoding="utf-8")
    plain = sogo.render_conf(template, "a" * 64, "Europe/Paris")
    assert plain.count("SOGoSMTPAuthenticationType = PLAIN;") == 1 and "openid" not in plain and "@" not in re.sub(r"sogo:a+@", "", plain)
    with_sso = sogo.render_conf(template, "a" * 64, "Europe/Paris", "  SOGoAuthenticationType = openid;\n")
    assert "PLAIN" not in with_sso and "sogo_openid" in with_sso and "@DB@" not in with_sso


# ------------------------------------------------------------------ protection des accès

def test_protection_alone_installs_the_door_and_nothing_else_changes(tree):
    before = identity.plan(boxes.load_config())
    assert set(before[1].values()) == {None}                                # rien de réglé : aucun fichier
    assert access.cmd_apply({"settings": {"guard": {"enabled": True}}}) == {"ok": True}
    dovecot = tree.read(identity.DOVECOT_CONF)
    assert "auth_policy_server_url = http://127.0.0.1:11351/politique" in dovecot and "passdb oauth2" not in dovecot and "anvil-auth-penalty" in dovecot
    config = json.loads(tree.read(identity.SSO_DIR / "config.json"))
    assert config["guard"]["enabled"] and config["guard"]["nonce"] in dovecot and config["relay_secret"] not in dovecot
    assert json.loads(tree.read(access.GUARD_DIR / "comptes.json")) == ["jean@exemple.fr"] and identity.sogo_passwords() == {}
    units = [c[1:] for c in tree.calls if c[0] == "systemctl"]
    assert units.index(["restart", access.GUARD_UNIT]) < units.index(["restart", identity.SSO_UNIT])
    assert access.cmd_apply({"settings": {}}) == {"ok": True}
    assert not tree.p(identity.DOVECOT_CONF).exists() and not tree.p(access.GUARD_FILES[0]).exists() and ["systemctl", "stop", access.GUARD_UNIT, "spambuntu-boxes-guard.socket"] in tree.calls


def test_refused_protection_settings_change_nothing(tree):
    tree.broken = True
    with pytest.raises(boxes.BoxesError):
        access.cmd_apply({"settings": {"guard": {"enabled": True}}})
    assert not access.SETTINGS_PATH.exists() and not tree.p(identity.DOVECOT_CONF).exists()
    access.SETTINGS_PATH.write_text("{")
    with pytest.raises(boxes.BoxesError):                                   # illisible : jamais pris pour « désactivé »
        identity.plan(boxes.load_config())


@pytest.fixture
def factors(tree, monkeypatch):
    """Programme des seconds facteurs, remplacé par son état."""
    state = {"enrolled": [], "cuts": {}}
    monkeypatch.setattr(access, "ask_factors", lambda command, data=None, run=None: tree.calls.append(["factors", command, data]) or {"ok": True, **state, "accounts": {}, "password": "p", "data": {"format": 1}})
    monkeypatch.setattr(sogo, "flush_cache", lambda *a: True)
    tree.state = state
    return tree


def test_required_factor_locks_the_main_password_everywhere_but_the_webmail(factors):
    boxes.Applier().apply(boxes.load_config())
    settings = {"settings": {"two_factor": {"enabled": True, "required": "all"}}}
    with pytest.raises(access.AccessError, match="confirmation"):
        access.cmd_apply(settings)
    assert not access.SETTINGS_PATH.exists()
    assert access.cmd_apply({**settings, "confirm": True}) == {"ok": True}
    users, webmail = factors.read(boxes.USERS_PATH), factors.read(access.WEBMAIL_USERS)
    assert HASH not in users and HASH in webmail and webmail.startswith("jean@exemple.fr:")
    dovecot = factors.read(identity.DOVECOT_CONF)
    assert "%{protocol}.principal" in dovecot and "grant_url" in dovecot and "auth_policy" not in dovecot
    assert dovecot.index("passdb principal") < dovecot.index("passdb oauth2")
    known = json.loads(factors.read(identity.SSO_DIR / "comptes.json"))["accounts"]["jean@exemple.fr"]
    assert known["protected"] and known["required"]
    table = identity.sogo_passwords()                                       # SOGo non plus n'accepte plus le mot de passe principal
    assert table["jean@exemple.fr"].startswith("{SSHA512.b64}") and HASH not in sogo.users_sql(identity.load_effective(), table)
    assert HASH in boxes.CONF_PATH.read_text() and ["doveadm", "kick", "jean@exemple.fr"] in factors.calls
    assert access.cmd_apply({"settings": {}}) == {"ok": True}
    assert HASH in factors.read(boxes.USERS_PATH) and not factors.p(access.WEBMAIL_USERS).exists()


def test_converge_follows_people_and_fails_closed(factors):
    access.cmd_apply({"settings": {"two_factor": {"enabled": True}}})
    assert HASH in factors.read(boxes.USERS_PATH) and access.cmd_converge() == {"ok": True, "changed": False, "closed": 0}
    factors.state.update(enrolled=["jean@exemple.fr", "* ; inconnu"], cuts={"imap:jean@exemple.fr": 5.0, "*": 6.0})
    factors.calls.clear()
    assert access.cmd_converge() == {"ok": True, "changed": True, "closed": 1}
    assert HASH not in factors.read(boxes.USERS_PATH) and json.loads(access.ENROLLED_PATH.read_text()) == ["jean@exemple.fr"]
    assert [c for c in factors.calls if c[:2] == ["doveadm", "kick"]] == [["doveadm", "kick", "jean@exemple.fr"]] * 2
    factors.calls.clear()
    assert access.cmd_converge() == {"ok": True, "changed": False, "closed": 0} and not [c for c in factors.calls if c[0] in ("systemctl", "doveadm")]
    access.ENROLLED_PATH.write_text("{")
    with pytest.raises(boxes.BoxesError):                                   # illisible : on ne rouvre pas
        access.cmd_converge()
    assert HASH not in factors.read(boxes.USERS_PATH)


def test_failed_converge_keeps_the_former_state(factors):
    access.cmd_apply({"settings": {"two_factor": {"enabled": True}}})
    factors.state["enrolled"], factors.broken = ["jean@exemple.fr"], True
    with pytest.raises(boxes.BoxesError):
        access.cmd_converge()
    assert not access.ENROLLED_PATH.exists() and HASH in factors.read(boxes.USERS_PATH)     # et la minuterie recommence


def test_deleted_account_takes_its_factors_along(factors):
    access.cmd_apply({"settings": {"two_factor": {"enabled": True}}})
    factors.calls.clear()
    boxes.Applier().apply(boxes.validate({**LOCAL, "accounts": [], "aliases": []}))
    purges = [c for c in factors.calls if c[:2] == ["factors", "purge"]]
    assert len(purges) == 1


def test_deleted_account_takes_its_factors_along_even_when_the_feature_is_off(factors):
    """Sinon, la fonction réactivée rendrait l'adresse, donnée depuis à quelqu'un d'autre, aux mots de passe d'application du précédent."""
    boxes.Applier().apply(boxes.validate({**LOCAL, "accounts": [], "aliases": []}))
    assert not factors.calls or not [c for c in factors.calls if c[0] == "factors"]      # jamais activée : rien à nettoyer
    access.FACTORS_DB.parent.mkdir(parents=True, exist_ok=True)
    access.FACTORS_DB.touch()
    boxes.Applier().apply(boxes.validate({**LOCAL, "accounts": [], "aliases": []}))
    assert [c[1] for c in factors.calls if c[0] == "factors"] == ["purge"]


def test_change_made_meanwhile_is_not_missed(factors, monkeypatch):
    marks = iter([1, 2, 2, 2])
    runs = []
    monkeypatch.setattr(access, "_signal", lambda: next(marks))
    monkeypatch.setattr(access, "_converge", lambda: runs.append(1) or {"ok": True})
    assert access.cmd_converge() == {"ok": True} and len(runs) == 2


def test_administrator_actions(factors):
    with pytest.raises(access.AccessError):
        access.cmd_act({"action": "reset", "address": "jean@exemple.fr"})   # désactivée
    access.cmd_apply({"settings": {"two_factor": {"enabled": True}}})
    for bad in ({"action": "reset", "address": "absent@exemple.fr"}, {"action": "app", "address": "jean@exemple.fr", "label": "x"}, {"action": "revoke", "address": "jean@exemple.fr", "id": "x"}, {"action": "?", "address": "jean@exemple.fr"}):
        with pytest.raises(access.AccessError):
            access.cmd_act(bad)
    assert access.cmd_act({"action": "reset", "address": " Jean@exemple.fr"})["ok"]
    assert ["factors", "reset", {"address": "jean@exemple.fr", "holder": holders.key(holders.load()["jean@exemple.fr"]), "apps": True}] in factors.calls


def test_factors_travel_with_the_backup(factors):
    assert not access.export_factors() and not access.import_factors()
    access.cmd_apply({"settings": {"two_factor": {"enabled": True}}})
    assert access.export_factors() and oct(access.EXPORT_PATH.stat().st_mode & 0o777) == "0o600"
    assert access.import_factors() and not access.EXPORT_PATH.exists() and factors.calls[-1][1] == "import"


def test_protected_directory_account_loses_its_open_connections(factors):
    configure(factors)
    identity.cmd_sync(found(["marie@exemple.fr"]))
    factors.calls.clear()
    access.cmd_apply({"settings": {"two_factor": {"enabled": True, "required": "list", "accounts": ["marie@exemple.fr"]}}, "confirm": True})
    assert [c for c in factors.calls if c[:2] == ["doveadm", "kick"]] == [["doveadm", "kick", "marie@exemple.fr"]]
    assert "marie" not in factors.read(access.WEBMAIL_USERS)                # son mot de passe est dans l'annuaire
    assert identity.sogo_passwords()["marie@exemple.fr"].startswith("{SSHA512.b64}")
