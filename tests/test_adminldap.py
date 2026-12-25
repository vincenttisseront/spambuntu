"""Connexion par annuaire : vrai dialogue LDAPS avec un petit annuaire de test (ignoré sans python3-ldap3)."""
import json
import socket
import socketserver
import threading
from types import SimpleNamespace

import pytest

ldap3 = pytest.importorskip("ldap3")
from ldap3.protocol import rfc4511 as ldap  # noqa: E402
from pyasn1.codec.ber import encoder  # noqa: E402

import app as webapp  # noqa: E402
import spambuntu_accounts as acc  # noqa: E402
import spambuntu_adminldap as adminldap  # noqa: E402
import spambuntu_config as config  # noqa: E402
from test_siem import pki, server_context  # noqa: E402, F401
from test_webui import PASSWORD, auth, csrf, login, web  # noqa: E402, F401

BASE = "dc=exemple,dc=fr"
PEOPLE = {"sophie": ("mot de passe annuaire", ["sec"]), "marc": ("autre mot", []), "chef": ("mot du chef", ["sec", "adm"])}
READER = ("cn=lecture," + BASE, "lecteur")


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        buffer = b""
        while True:
            try:
                data = self.request.recv(65536)
            except OSError:
                return
            if not data:
                return
            buffer += data
            while len(buffer) > 1 and len(buffer) >= sum(self.length(buffer)):
                start, size = self.length(buffer)
                body, buffer = buffer[start:start + size], buffer[start + size:]
                self.answer(int.from_bytes(body[2:2 + body[1]], "big"), body[2 + body[1]:])

    @staticmethod
    def length(data):
        """(taille de l'en-tête BER, taille du contenu)"""
        if data[1] < 128:
            return 2, data[1]
        count = data[1] & 127
        return 2 + count, int.from_bytes(data[2:2 + count], "big")

    def send(self, ident, name, op):
        m = ldap.LDAPMessage()
        m["messageID"] = ident
        m["protocolOp"] = ldap.ProtocolOp().setComponentByName(name, op)
        self.request.sendall(encoder.encode(m))

    def result(self, kind, code=0):
        r = kind()
        r["resultCode"], r["matchedDN"], r["diagnosticMessage"] = code, b"", b""
        return r

    def answer(self, ident, op):
        if op[0] == 0x60:                                       # BindRequest : version, nom, mot de passe
            start, _ = self.length(op)
            rest = op[start + 3:]
            fields = []
            for _ in range(2):
                head, size = self.length(rest)
                fields.append(rest[head:head + size].decode())
                rest = rest[head + size:]
            dn, password = fields
            self.server.binds.append((dn, password))
            people = {f"uid={u},{BASE}": p for u, (p, _) in PEOPLE.items()}
            ok = (dn, password) == READER or people.get(dn) == password or not password      # comme un vrai annuaire : mot de passe vide = anonyme, accepté
            self.send(ident, "bindResponse", self.result(ldap.BindResponse, 0 if ok else 49))
        elif op[0] == 0x63:                                     # SearchRequest : le filtre se reconnaît à ses valeurs
            for user, (_, groups) in PEOPLE.items():
                dn, needle = f"uid={user},{BASE}", b"\x04\x03uid\x04" + bytes([len(user)]) + user.encode()
                if needle in op:
                    self.entry(ident, dn, {"displayName": [user.title()], "mail": [f"{user}@exemple.fr"]})
                if dn.encode() in op and b"uniqueMember" in op:
                    for g in groups:
                        self.entry(ident, f"cn={g},ou=groupes,{BASE}", {"cn": [g]})
            self.send(ident, "searchResDone", self.result(ldap.SearchResultDone))

    def entry(self, ident, dn, attributes):
        e = ldap.SearchResultEntry()
        e["object"] = dn
        items = ldap.PartialAttributeList()
        for i, (k, values) in enumerate(attributes.items()):
            a, vals = ldap.PartialAttribute(), ldap.Vals()
            a["type"] = k
            for j, v in enumerate(values):
                vals[j] = v
            a["vals"] = vals
            items[i] = a
        e["attributes"] = items
        self.send(ident, "searchResEntry", e)


@pytest.fixture
def annuaire(pki, tmp_path, monkeypatch):  # noqa: F811
    class Server(socketserver.ThreadingTCPServer):
        daemon_threads, allow_reuse_address = True, True

        def get_request(self):
            conn, address = super().get_request()
            return context.wrap_socket(conn, server_side=True), address
    context = server_context(pki)
    server = Server(("127.0.0.1", 0), Handler)
    server.binds = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    cfg = {"enabled": True, "kind": "openldap", "servers": ["siem.test"], "port": server.server_address[1], "security": "ldaps", "verify": True, "private_ca": (pki / "ca.crt").read_text(),
           "bind_dn": READER[0], "bind_password": READER[1], "base_dn": BASE, "group_filter": "(objectClass=groupOfNames)"}
    real = socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, *a, **k: real("127.0.0.1" if host == "siem.test" else host, *a, **k))
    system = tmp_path / "ac.pem"
    system.write_text("")
    monkeypatch.setattr(adminldap, "SYSTEM_CA", str(system))
    monkeypatch.setattr(adminldap.Directory, "settings", lambda self: cfg if cfg["enabled"] else (_ for _ in ()).throw(acc.AccountError("Configurez")))
    yield SimpleNamespace(server=server, cfg=cfg)
    server.shutdown()


@pytest.fixture
def store(tmp_path, annuaire):
    (tmp_path / "webui.json").write_text(json.dumps({"admin_user": "admin", "password_hash": acc.hash_password(PASSWORD), "secret_key": "k" * 32}))
    s = acc.Store(tmp_path, acc.audit_for(tmp_path), adminldap.Directory(tmp_path))
    s.tk = s.login({"user": "admin", "password": PASSWORD})["ticket"]
    s.do = lambda action, **kw: s.manage({"ticket": s.tk, "action": action, "ip": "192.0.2.1", **kw})
    s.do("directory", enabled=True, attribute="uid", mapping=[{"group": "ADM", "role": "admin"}, {"group": f"cn=sec,ou=groupes,{BASE}", "role": "security"}])
    return s


def test_directory_login_creates_the_account_with_the_role_of_its_group(store, annuaire):
    result = store.login({"user": "Sophie", "password": "mot de passe annuaire"})
    view = json.loads(store.public_path.read_text())
    assert result["ok"] and view["accounts"]["sophie"]["role"] == "security" and view["accounts"]["sophie"]["name"] == "Sophie" and view["accounts"]["sophie"]["source"] == "directory"
    store.login({"user": "chef", "password": "mot du chef"})
    assert json.loads(store.public_path.read_text())["accounts"]["chef"]["role"] == "admin"          # première ligne qui correspond
    text = store.path.read_text()
    assert "mot de passe annuaire" not in text and "mark" not in store.public_path.read_text()


@pytest.mark.parametrize("user, password", [("sophie", "faux"), ("sophie", ""), ("inconnue", "x"), ("marc", "autre mot"), ("*", "x"), ("sophie)(uid=*", "x")])
def test_directory_refusals(store, user, password):
    with pytest.raises(acc.AccountError):
        store.login({"user": user, "password": password})


def test_local_account_wins_and_survives_a_dead_directory(store, annuaire):
    store.do("create", user="sophie", role="reader", password="une autre phrase longue")
    before = len(annuaire.server.binds)
    assert store.login({"user": "sophie", "password": "une autre phrase longue"})["ok"]
    with pytest.raises(acc.AccountError):
        store.login({"user": "sophie", "password": "mot de passe annuaire"})
    assert len(annuaire.server.binds) == before                                      # le mot de passe d'un compte local ne part jamais vers l'annuaire
    annuaire.server.shutdown()
    annuaire.server.server_close()
    assert store.login({"user": "admin", "password": PASSWORD})["ok"]
    with pytest.raises(acc.AccountError, match="Annuaire"):
        store.login({"user": "chef", "password": "mot du chef"})


def test_changing_the_server_suspends_directory_login(store, annuaire):
    """Un compte qui peut seulement modifier les réglages ne doit pas pouvoir brancher son propre annuaire pour devenir administrateur."""
    annuaire.cfg["base_dn"] = "dc=pirate"
    with pytest.raises(acc.AccountError):
        store.login({"user": "chef", "password": "mot du chef"})
    assert "ont changé" in store.do("directory_state")["stale"]
    annuaire.cfg["base_dn"] = BASE
    assert store.login({"user": "chef", "password": "mot du chef"})["ok"]


def test_lost_group_means_lost_access_and_disabling_closes_sessions(store, annuaire, monkeypatch):
    tk = store.login({"user": "sophie", "password": "mot de passe annuaire"})["ticket"]
    monkeypatch.setitem(PEOPLE, "sophie", ("mot de passe annuaire", []))
    with pytest.raises(acc.AccountError, match="aucun rôle"):
        store.login({"user": "sophie", "password": "mot de passe annuaire"})
    store.do("directory", enabled=False, attribute="uid", mapping=[])
    with pytest.raises(acc.AccountError):
        store.self_service({"ticket": tk, "action": "totp_begin"})


def test_directory_administrators_do_not_replace_the_last_local_one(store):
    store.login({"user": "chef", "password": "mot du chef"})
    with pytest.raises(acc.AccountError, match="au moins un administrateur"):
        store.do("update", user="admin", role="reader")


def test_lookup_and_validation(store):
    assert store.do("directory_lookup", user="sophie")["role"] == "security" and store.do("directory_lookup", user="marc")["role"] == ""
    assert store.do("directory_lookup", user="personne")["found"] is False
    for bad in ({"enabled": True, "mapping": []}, {"enabled": True, "mapping": [{"group": "x", "role": "dieu"}]}, {"attribute": "a)(b"}, {"enabled": True, "mapping": [{"group": "", "role": "admin"}]}):
        with pytest.raises(acc.AccountError):
            store.do("directory", **{"attribute": "uid", "mapping": [], "enabled": False, **bad})


def test_clear_text_directory_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "sections", lambda *a: {})
    with pytest.raises(acc.AccountError, match="pas de page Annuaire"):
        adminldap.Directory(tmp_path).settings()
    monkeypatch.setattr(config, "sections", lambda *a: {"directory": None})
    for bad in ({"security": "none", "verify": True}, {"security": "ldaps", "verify": False}):
        monkeypatch.setattr(config, "load", lambda *a, bad=bad: {"enabled": True, "servers": ["x"], **bad})
        with pytest.raises(acc.AccountError, match="LDAPS ou StartTLS"):
            adminldap.Directory(tmp_path).settings()


def test_console_login_with_a_directory_account(auth, annuaire):  # noqa: F811
    form = {"csrf_token": auth.token, "enabled": "on", "attribute": "uid", "group": ["sec", ""], "role": ["security", "reader"]}
    assert auth.client.post("/administrateurs/annuaire", data=form).status_code == 302
    assert "Rôle" in auth.client.post("/administrateurs/annuaire/essai", data={"csrf_token": auth.token, "user": "sophie"}).get_data(as_text=True)
    client = auth.app.test_client()
    assert login(client, "mot de passe annuaire", "sophie").status_code == 302 and client.get("/").status_code == 200
    page = client.get("/compte").get_data(as_text=True)
    assert "se change dans l'annuaire" in page.replace("&#39;", "'") and "Mot de passe actuel" not in page
