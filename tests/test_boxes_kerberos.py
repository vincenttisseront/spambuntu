"""Session Windows : lecture du keytab, identité tirée du ticket, repli, réseaux internes, compte désactivé."""
import base64
import json
import struct
import sys
import types
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "appliance" / d) for d in ("boxes", "mail", "config", "common")]
import spambuntu_boxes as boxes  # noqa: E402
import spambuntu_boxes_identity as identity  # noqa: E402
import spambuntu_boxes_kerberos as krb  # noqa: E402
import spambuntu_boxes_sso as sso  # noqa: E402

HOST = "boites.exemple.fr"


def entry(service="HTTP", host=HOST, realm="CORP.EXEMPLE.FR", enctype=18, version=3):
    def text(value):
        return struct.pack(">H", len(value)) + value.encode()
    raw = struct.pack(">H", 2) + text(realm) + text(service) + text(host) + struct.pack(">II", 1, 0) + struct.pack(">BH", version, enctype) + struct.pack(">H", 32) + b"k" * 32
    return struct.pack(">i", len(raw)) + raw


def keytab(*entries):
    return base64.b64encode(b"\x05\x02" + b"".join(entries)).decode()


# ------------------------------------------------------------------ keytab

def test_only_useful_keys_are_kept():
    text, about = krb.read_keytab(keytab(entry(), struct.pack(">i", -8) + b"\0" * 8, entry(enctype=23), entry(service="krbtgt", host="CORP"), entry(host="autre.exemple.fr"), entry(enctype=17, version=2)), HOST)
    assert about == {"realm": "CORP.EXEMPLE.FR", "principal": f"HTTP/{HOST}", "version": 3, "enctypes": ["AES128-SHA1", "AES256-SHA1"]}
    assert [(e[1], e[3]) for e in krb._entries(base64.b64decode(text))] == [(["HTTP", HOST], 18), (["HTTP", HOST], 17)]


@pytest.mark.parametrize("text, message", [
    ("", "pas un keytab"), ("????", "pas un keytab"), (base64.b64encode(b"MZ" + b"\0" * 99).decode(), "pas un keytab"), (keytab(entry()[:-5]), "abîmé"), (keytab(entry()[:20]), "abîmé"),
    (keytab(struct.pack(">i", 2 ** 31 - 1)), "abîmé"), (keytab(entry(enctype=23)), "RC4"), (keytab(entry(host="autre.fr")), "aucune clé"), (keytab(), "aucune clé"),
    (keytab(entry(), entry(realm="AUTRE.FR")), "un seul domaine"), (keytab(entry(realm="corp")), "majuscules"), (base64.b64encode(b"\x05\x02" + b"\0" * 70000).decode(), "pas un keytab")])
def test_bad_keytabs(text, message):
    with pytest.raises(krb.KerberosError, match=message):
        krb.read_keytab(text, HOST)


def test_settings():
    directory = {"enabled": True, "servers": ["dc1.exemple.fr"], "bind_dn": "x", "base_dn": "DC=x"}
    cfg = identity.validate({"directory": directory, "kerberos": {"enabled": True, "networks": ["10.1.2.3/8", "10.0.0.0/8"]}})
    assert cfg["kerberos"]["networks"] == ["10.0.0.0/8"]
    for raw in ({"kerberos": {"enabled": True}}, {"directory": directory, "kerberos": {"enabled": True, "networks": ["x"]}}, {"directory": directory, "kerberos": {"enabled": True, "networks": "10.0.0.0/8"}}):
        with pytest.raises(boxes.BoxesError):
            identity.validate(raw)


# ------------------------------------------------------------------ connexion

@pytest.fixture
def node(tmp_path, monkeypatch):
    """gssapi factice : le « ticket » est le nom qu'il prouve."""
    class GSSError(Exception):
        pass

    class Context:
        def __init__(self, creds, usage):
            assert usage == "accept"
            self.complete, self.initiator_name = False, None

        def step(self, raw):
            if raw.startswith(b"faux"):
                raise GSSError("Invalid token was supplied")
            self.complete, self.initiator_name = not raw.startswith(b"suite"), raw.decode()
            return b"reponse"
    fake = types.ModuleType("gssapi")
    fake.SecurityContext, fake.Credentials, fake.exceptions = Context, lambda **kw: kw, SimpleNamespace(GSSError=GSSError)
    monkeypatch.setitem(sys.modules, "gssapi", fake)
    monkeypatch.setenv("KRB5_CONFIG", "")
    accounts = {"marie@exemple.fr": {"enabled": True, "stamp": "s", "directory": True, "id": "dn:x", "dn": "x", "logins": ["marie", "marie.c@corp"], "aliases": ["m"]},
                "zoe@exemple.fr": {"enabled": False, "stamp": "s", "directory": True, "id": "dn:z", "dn": "z", "logins": ["zoe"], "aliases": []},
                "jean@exemple.fr": {"enabled": True, "stamp": "s", "directory": False}}
    (tmp_path / "comptes.json").write_text(json.dumps({"accounts": accounts}))
    (tmp_path / "config.json").write_text(json.dumps({
        "hostname": HOST, "relay_secret": "a" * 64, "oidc": None, "directory": {"servers": ["dc1"], "bind_dn": "l", "bind_password": "x"},
        "kerberos": {"networks": ["10.0.0.0/8"], "realm": "CORP.EXEMPLE.FR", "keytab": krb.read_keytab(keytab(entry()), HOST)[0]}}))
    app = sso.create_app(tmp_path, tmp_path)
    n = SimpleNamespace(app=app, service=app.extensions["sso"], opened=[], present=True)
    n.service.sogo = lambda address, *a: (n.opened.append(address), (200, {}, ["XSRF-TOKEN=x"]))[1]

    def present(account, login="", realm=""):
        assert login == login.lower() and login and realm == "CORP.EXEMPLE.FR"
        if n.present is None:
            raise sso.Unavailable("panne")
        return n.present
    n.service.directory.present = present
    n.get = lambda path, ticket=None, ip="10.1.1.1", base=f"https://{HOST}": app.test_client().get(path, base_url=base, headers={
        "X-Real-IP": ip, **({"Authorization": "Negotiate " + base64.b64encode(ticket).decode()} if ticket else {})})
    return n


def test_ticket_opens_the_mailbox(node):
    answer = node.get("/sso/ouvrir", b"Marie@CORP.EXEMPLE.FR")
    assert answer.status_code == 303 and node.opened == ["marie@exemple.fr"] and answer.headers["WWW-Authenticate"].startswith("Negotiate ")


@pytest.mark.parametrize("ticket", [b"faux", b"suite", b"NTLMSSP\0", b"marie@AUTRE.FR", b"marie@corp.exemple.fr", b"marie/admin@CORP.EXEMPLE.FR", b"zoe@CORP.EXEMPLE.FR", b"jean@CORP.EXEMPLE.FR", b"m@CORP.EXEMPLE.FR",
                                    b"PC01$@CORP.EXEMPLE.FR", b"marie@CORP.EXEMPLE.FR@CORP.EXEMPLE.FR", b"marie\\@exemple.fr@CORP.EXEMPLE.FR", b"@CORP.EXEMPLE.FR", b"marie", b"x" * 70000])
def test_other_tickets_open_nothing(node, ticket):
    answer = node.get("/sso/windows", ticket)
    assert answer.status_code == 403 and not node.opened and "WWW-Authenticate" not in answer.headers


def test_disabled_since_the_ticket_was_issued(node):
    node.present = False
    assert node.get("/sso/windows", b"marie@CORP.EXEMPLE.FR").status_code == 403 and not node.opened
    node.present = None                                                     # annuaire en panne : rien ne dit que le compte est encore actif
    assert node.get("/sso/windows", b"marie@CORP.EXEMPLE.FR").status_code == 503 and not node.opened


@pytest.mark.parametrize("dn, name, control, expected", [
    ("CN=Marie\\, C,OU=X,DC=corp,DC=exemple,DC=fr", b"Marie", b"512", True), ("CN=Marie,DC=corp,DC=exemple,DC=fr", b"marie", b"514", False),
    ("CN=Marie,DC=corp,DC=exemple,DC=fr", b"marie.ancienne", b"512", False),        # identifiant redonné à quelqu'un d'autre depuis la synchronisation
    ("CN=Marie,DC=filiale,DC=corp,DC=exemple,DC=fr", b"marie", b"512", False),     # homonyme d'un autre domaine de la forêt (catalogue global)
    ("CN=Marie,DC=corp,DC=exemple,DC=fr", "marie\u212a".encode(), b"512", False)])
def test_ticket_name_is_the_current_account_name(monkeypatch, dn, name, control, expected):
    import spambuntu_ldap as ldapdir
    monkeypatch.setattr(ldapdir, "_connect", lambda cfg, host: SimpleNamespace(unbind=lambda: None))
    monkeypatch.setattr(ldapdir, "_search", lambda *a: [{"dn": dn, "raw_attributes": {"sAMAccountName": [name], "userAccountControl": [control]}}])
    directory = sso.Directory({"servers": ["dc1"]})
    assert directory.present({"id": "guid:" + "ab" * 16, "dn": dn}, "marie", "CORP.EXEMPLE.FR") is expected
    assert directory.present({"id": "dn:x", "dn": dn}, "marie", "CORP.EXEMPLE.FR") is False


def test_no_ticket_shows_the_ordinary_page(node):
    answer = node.get("/sso/ouvrir")
    assert answer.status_code == 401 and answer.headers["WWW-Authenticate"] == "Negotiate" and 'name="motdepasse"' in answer.get_data(as_text=True)
    outside = node.get("/sso/ouvrir", ip="198.51.100.1")
    assert outside.status_code == 200 and "WWW-Authenticate" not in outside.headers and "/sso/windows" in outside.get_data(as_text=True)
    assert node.get("/sso/windows", base="https://10.0.0.9").headers["Location"] == f"https://{HOST}/sso/windows"


def test_identity_headers_are_ignored(node):
    answer = node.app.test_client().get("/sso/windows", base_url=f"https://{HOST}", headers={"x-webobjects-remote-user": "marie@exemple.fr", "Remote-User": "marie", "X-Sso-User": "marie@exemple.fr"})
    assert answer.status_code == 401 and not node.opened


def test_keytab_is_private(node, tmp_path):
    assert oct((tmp_path / "http.keytab").stat().st_mode & 0o777) == "0o600"
