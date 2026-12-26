"""Service de connexion du nœud Boîtes : mots de passe de l'annuaire, page de connexion, jetons, CalDAV, révocation, entrées hostiles."""
import base64
import json
import re
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "appliance" / d) for d in ("boxes", "mail", "config", "common")]
import spambuntu_boxes_sso as sso  # noqa: E402
import spambuntu_ldap as ldapdir  # noqa: E402

GOOD = "Bon mot de passe é"
ACCOUNTS = {
    "marie@exemple.fr": {"enabled": True, "stamp": "s1", "directory": True, "id": "guid:" + "ab" * 16, "dn": "CN=Marie", "logins": ["marie", "marie@corp"], "aliases": ["m@exemple.fr"]},
    "zoe@exemple.fr": {"enabled": False, "stamp": "s2", "directory": True, "id": "guid:" + "cd" * 16, "dn": "CN=Zoé", "logins": ["zoe"], "aliases": []},
    "piege@exemple.fr": {"enabled": True, "stamp": "s4", "directory": True, "id": "dn:cn=p", "dn": "CN=P", "logins": ["jean@exemple.fr"], "aliases": []},
    "jean@exemple.fr": {"enabled": True, "stamp": "s3", "directory": False},
}


class Refused(Exception):
    pass


Refused.__name__ = "LDAPInvalidCredentialsResult"


@pytest.fixture
def node(tmp_path, monkeypatch):
    conf, state = tmp_path / "conf", tmp_path / "run"
    conf.mkdir()
    state.mkdir()
    n = SimpleNamespace(binds=[], filters=[], down=False, control=b"512", connected=[], totp=None)

    def write(accounts):
        (conf / "comptes.json").write_text(json.dumps({"accounts": accounts}))
    n.write = write
    write(ACCOUNTS)
    config = {"hostname": "boites.exemple.fr", "relay_secret": "a" * 64,
              "directory": {"servers": ["dc1"], "bind_dn": "lecture", "bind_password": "x", "base_dn": "DC=x", "security": "ldaps"}}
    (conf / "config.json").write_text(json.dumps(config))

    def connect(cfg, host):
        if n.down:
            raise OSError("timed out")
        if cfg["bind_dn"] != "lecture":
            n.binds.append((cfg["bind_dn"], cfg["bind_password"]))
            if cfg["bind_password"] != GOOD:
                raise Refused()
        return SimpleNamespace(unbind=lambda: None)

    def search(conn, cfg, text, attributes, limit):
        n.filters.append(text)
        return [{"dn": "CN=Marie déplacée,DC=x", "raw_attributes": {"userAccountControl": [n.control]}}]
    monkeypatch.setattr(ldapdir, "_connect", connect)
    monkeypatch.setattr(ldapdir, "_search", search)
    app = sso.create_app(conf, state)
    n.app, n.service, n.client = app, app.extensions["sso"], app.test_client()
    n.service.local_check = lambda address, password, client: (address, password) == ("jean@exemple.fr", "motdepasselocal")

    def sogo(address, token, host, client, code=""):
        """SOGo vérifie le jeton auprès du service, puis demande le code si l'utilisateur a activé la double authentification."""
        profile = n.client.get("/interne/profil", headers={"Authorization": f"Bearer {token}"})
        if profile.status_code != 200 or profile.json["email"] != address:
            return 403, {}, []
        if n.totp and code != n.totp:
            return (403, {"totpInvalidKey": 1}, []) if code else (202, {"totpMissingKey": 1}, [])
        n.connected.append((address, token))
        return 200, {}, ["0xHIGHFLYxSOGo=secret; path=/SOGo/; secure; HttpOnly", "XSRF-TOKEN=abc; path=/SOGo/"]
    n.service.sogo = sogo

    def login(name, password, client=None, ip="198.51.100.1", path="/sso/ouvrir"):
        client = client or app.test_client()
        page = client.get(path, base_url="https://boites.exemple.fr").get_data(as_text=True)
        token = re.search(r'name="csrf" value="([0-9a-f]+)"', page)[1]
        return client.post("/sso/connexion", base_url="https://boites.exemple.fr", headers={"X-Real-IP": ip},
                           data={"csrf": token, "adresse": name, "motdepasse": password})
    n.login = login
    n.grant = lambda name, password: n.client.post("/interne/jeton", data={"grant_type": "password", "username": name, "password": password})
    n.check = lambda token: n.client.post("/interne/introspection", data={"token": token}).json
    n.dav = lambda name, password: n.client.get("/interne/dav", headers={"Authorization": "Basic " + base64.b64encode(f"{name}:{password}".encode()).decode()})
    return n


# ------------------------------------------------------------------ mots de passe (Dovecot)

def test_password_grant(node):
    assert node.grant("Marie@Exemple.fr", GOOD).json == {"access_token": "mot-de-passe", "active": True, "email": "marie@exemple.fr"}
    assert node.binds == [("CN=Marie déplacée,DC=x", GOOD)]
    assert node.filters == ["(objectGUID=" + "\\ab" * 16 + ")"]             # rien de ce qui est tapé n'entre dans un filtre
    for name, password in (("marie@exemple.fr", "faux"), ("marie@exemple.fr", ""), ("marie@exemple.fr", "a\x00b"), ("marie@exemple.fr", "x" * 300), ("zoe@exemple.fr", GOOD),
                           ("jean@exemple.fr", "motdepasselocal"), ("*", GOOD), ("marie@exemple.fr)(uid=*", GOOD), ("m@exemple.fr", GOOD), ("", GOOD)):
        answer = node.grant(name, password)
        assert answer.status_code == 200 and answer.json["active"] is False and "email" not in answer.json, name
    assert node.check("mot-de-passe") == {"active": False}


def test_same_password_is_not_asked_twice(node):
    for _ in range(5):
        assert node.grant("marie@exemple.fr", GOOD).json["active"]
        assert not node.grant("marie@exemple.fr", "ancien mot de passe").json["active"]
    assert len(node.binds) == 2


def test_failures_stop_before_the_directory_locks_the_account(node):
    assert node.grant("marie@exemple.fr", GOOD).json["active"]
    for i in range(20):
        node.grant("marie@exemple.fr", f"essai{i}")
    assert len(node.binds) == 1 + sso.MAX_FAILURES
    node.service.directory.recent.clear()
    assert node.grant("marie@exemple.fr", GOOD).json["active"]              # le vrai mot de passe passe quand même


def test_burst_does_not_lock_the_account(node, monkeypatch):
    """Soixante mots de passe envoyés ensemble passaient tous avant que le premier échec soit compté : le compte Active Directory se verrouillait."""
    real = ldapdir._connect

    def slow(cfg, host):
        threading.Event().wait(0.02)
        return real(cfg, host)
    monkeypatch.setattr(ldapdir, "_connect", slow)
    verify, account = node.service.directory.verify, node.service.accounts.get("marie@exemple.fr")
    threads = [threading.Thread(target=verify, args=("marie@exemple.fr", account, f"essai{i}")) for i in range(40)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(node.binds) == sso.MAX_FAILURES and not node.service.directory.turns


def test_slow_guesses_stay_under_the_usual_lockout_threshold(node, monkeypatch):
    """Active Directory compte les échecs sur 30 minutes en général : 5 par tranche de 10 minutes atteignaient le seuil courant de 10."""
    now = [1000.0]
    monkeypatch.setattr(sso.time, "monotonic", lambda: now[0])
    for i in range(29):
        for j in range(10):
            node.service.directory.verify("marie@exemple.fr", ACCOUNTS["marie@exemple.fr"], f"essai{i}-{j}")
        now[0] += 60
    assert len(node.binds) == sso.MAX_FAILURES


def test_parallel_good_logins_share_one_check(node):
    verify, account, results = node.service.directory.verify, node.service.accounts.get("marie@exemple.fr"), []
    threads = [threading.Thread(target=lambda: results.append(verify("marie@exemple.fr", account, GOOD))) for _ in range(20)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert results == [True] * 20 and len(node.binds) == 1


def test_disabled_since_last_sync(node):
    node.control = b"514"
    assert not node.grant("marie@exemple.fr", GOOD).json["active"] and node.binds == []


def test_directory_down_is_a_temporary_failure(node):
    node.down = True
    assert node.grant("marie@exemple.fr", GOOD).status_code == 503
    assert node.dav("marie@exemple.fr", GOOD).status_code == 503
    assert node.login("marie@exemple.fr", GOOD).status_code == 503
    assert node.login("jean@exemple.fr", "motdepasselocal").status_code == 303


# ------------------------------------------------------------------ page de connexion

def test_login_opens_a_session(node):
    response = node.login("marie@exemple.fr", GOOD)
    assert response.status_code == 303 and response.headers["Location"] == "/SOGo/so/marie%40exemple.fr/"
    cookies = response.headers.getlist("Set-Cookie")
    assert any("XSRF-TOKEN" in c for c in cookies) and any(c.startswith("__Host-") and "Secure" in c and "HttpOnly" in c and "SameSite=Lax" in c for c in cookies)
    address, token = node.connected[0]
    assert node.check(token) == {"active": True, "email": address}
    raw = (Path(node.service.store.run("PRAGMA database_list").fetchone()["file"])).read_bytes()
    assert token.encode() not in raw


def test_alias_and_login_name_reach_the_account_but_never_someone_else(node):
    assert node.login("m@exemple.fr", GOOD).status_code == 303 and node.login("marie", GOOD).status_code == 303
    assert {a for a, _ in node.connected} == {"marie@exemple.fr"}
    # L'identifiant d'annuaire de « piege » est l'adresse de Jean : ambigu, donc personne.
    assert node.service.accounts.resolve("jean@exemple.fr") is None
    assert node.login("jean@exemple.fr", GOOD).status_code == 403 and node.login("jean@exemple.fr", "motdepasselocal").status_code == 303


def test_refusals_look_the_same(node):
    pages = {re.sub(r'value="[^"]*"', "", node.login(name, "faux").get_data(as_text=True)) for name in ("marie@exemple.fr", "zoe@exemple.fr", "inconnu@exemple.fr", "<script>")}
    assert len(pages) == 1 and node.login("marie@exemple.fr", "faux").status_code == 403


def test_form_needs_its_own_token(node):
    client = node.app.test_client()
    client.get("/sso/connexion", base_url="https://boites.exemple.fr")
    for data in ({}, {"csrf": "0" * 64}, {"csrf": "é"}):
        assert client.post("/sso/connexion", base_url="https://boites.exemple.fr", data={**data, "adresse": "marie@exemple.fr", "motdepasse": GOOD}).status_code == 400
    assert not node.connected


def test_one_address_cannot_try_forever(node):
    for i in range(sso.MAX_CLIENT_FAILURES):
        node.login(f"inconnu{i}@exemple.fr", "x")
    assert node.login("marie@exemple.fr", GOOD).status_code == 403
    assert node.login("marie@exemple.fr", GOOD, ip="198.51.100.2").status_code == 303


def test_one_ipv6_network_is_one_visitor(node):
    for i in range(sso.MAX_CLIENT_FAILURES):
        node.login(f"inconnu{i}@exemple.fr", "x", ip=f"2001:db8:1:1::{i:x}")
    assert node.login("marie@exemple.fr", GOOD, ip="2001:db8:1:1:ffff::1").status_code == 403
    assert node.login("marie@exemple.fr", GOOD, ip="2001:db8:1:2::1").status_code == 303


def test_second_factor_of_the_webmail_is_kept(node):
    node.totp = "123456"
    client = node.app.test_client()
    page = node.login("marie@exemple.fr", GOOD, client).get_data(as_text=True)
    assert 'action="/sso/code"' in page and not node.connected

    def send(code, page):
        token = re.search(r'name="csrf" value="([0-9a-f]+)"', page)[1]
        return client.post("/sso/code", base_url="https://boites.exemple.fr", data={"csrf": token, "code": code})
    answer = send("000000", page)
    assert answer.status_code == 403 and not node.connected
    assert send("123 456", answer.get_data(as_text=True)).status_code == 303 and node.connected
    assert send("123456", page).status_code == 400                         # rien n'attend plus


def test_second_factor_attempts_are_bounded(node):
    node.totp, client = "123456", node.app.test_client()
    page = node.login("marie@exemple.fr", GOOD, client).get_data(as_text=True)
    codes = []
    for i in range(sso.MAX_FAILURES + 2):
        token = re.search(r'name="csrf" value="([0-9a-f]+)"', page)[1]
        answer = client.post("/sso/code", base_url="https://boites.exemple.fr", data={"csrf": token, "code": f"00000{i}"})
        page = answer.get_data(as_text=True)
        codes.append(answer.status_code)
    assert codes[-1] == 400 and not node.connected


def test_a_crafted_openid_return_opens_nothing(node):
    """« /SOGo/?code=… » fabriqué par un tiers : SOGo échange le code ici, et n'obtient jamais de jeton."""
    node.login("marie@exemple.fr", GOOD)
    for code in (node.connected[0][1], "x"):
        assert node.client.post("/interne/jeton", data={"grant_type": "authorization_code", "code": code, "client_id": "sogo"}).status_code == 400


# ------------------------------------------------------------------ révocation

@pytest.mark.parametrize("change", [{"enabled": False}, {"stamp": "nouveau"}, None])
def test_account_change_ends_sessions_at_once(node, change):
    node.login("marie@exemple.fr", GOOD)
    token = node.connected[0][1]
    assert node.check(token)["active"]
    accounts = json.loads(json.dumps(ACCOUNTS))
    if change is None:
        del accounts["marie@exemple.fr"]
    else:
        accounts["marie@exemple.fr"].update(change)
    node.write(accounts)
    assert node.check(token) == {"active": False} and node.client.get("/interne/profil", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    node.write(ACCOUNTS)
    assert not node.check(token)["active"]                                  # la session est détruite, pas suspendue


def test_logout_and_expiry(node, monkeypatch):
    client = node.app.test_client()
    node.login("marie@exemple.fr", GOOD, client)
    node.login("marie@exemple.fr", GOOD)
    first, second = (t for _, t in node.connected)
    client.get("/sso/fin", base_url="https://boites.exemple.fr")
    assert not node.check(first)["active"] and node.check(second)["active"]
    real = sso.time.time
    monkeypatch.setattr(sso.time, "time", lambda: real() + sso.IDLE_TTL + 1)
    assert not node.check(second)["active"]


def test_unreadable_accounts_close_the_door(node):
    node.login("marie@exemple.fr", GOOD)
    node.service.accounts.path.write_text("{")
    assert not node.check(node.connected[0][1])["active"] and not node.grant("marie@exemple.fr", GOOD).json["active"]


# ------------------------------------------------------------------ CalDAV et CardDAV

def test_dav_directory_account(node):
    answer = node.dav("Marie%40exemple.fr", GOOD)
    name, _, password = base64.b64decode(answer.headers["X-Sso-Authorization"].split()[1]).decode().partition(":")
    assert answer.status_code == 204 and name == "marie@exemple.fr" and password.startswith("dav.") and GOOD not in password
    assert node.grant("marie@exemple.fr", password).json["active"]          # invitation envoyée par SOGo
    assert node.dav("marie@exemple.fr", "faux").status_code == 401 and node.dav("zoe@exemple.fr", GOOD).headers.get("X-Sso-Authorization") != answer.headers["X-Sso-Authorization"]
    accounts = json.loads(json.dumps(ACCOUNTS))
    accounts["marie@exemple.fr"]["stamp"] = "nouveau"
    node.write(accounts)
    assert not node.grant("marie@exemple.fr", password).json["active"]


def test_dav_leaves_local_accounts_to_sogo(node):
    for header in ("Basic " + base64.b64encode(b"jean@exemple.fr:x").decode(), "Basic ????", "Bearer x", ""):
        answer = node.client.get("/interne/dav", headers={"Authorization": header} if header else {})
        assert answer.status_code == 204 and answer.headers.get("X-Sso-Authorization", "") == header


# ------------------------------------------------------------------ Dovecot

def test_dovecot_protocol(tmp_path):
    import socket
    path, seen = tmp_path / "auth", []
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(path))
    server.listen(5)

    def serve():
        for answer in ("OK\t1\tuser=jean@exemple.fr\n", "FAIL\t1\tuser=jean@exemple.fr\n", "FAIL\t1\tuser=jean@exemple.fr\ttemp\n", "OK\t1\tuser=autre@exemple.fr\n"):
            conn, _ = server.accept()
            fh = conn.makefile("rwb")
            fh.write(b"VERSION\t1\t2\nMECH\tPLAIN\tplaintext\nSPID\t1\nDONE\n")
            fh.flush()
            seen.append([fh.readline(), fh.readline(), fh.readline()][-1].decode())
            fh.write(answer.encode())
            fh.flush()
            fh.close()
            conn.close()
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    assert sso.dovecot_check("jean@exemple.fr", "a\tb", "198.51.100.1", path) is True
    assert sso.dovecot_check("jean@exemple.fr", "x", "198.51.100.1\tnologin", path) is False
    with pytest.raises(sso.Unavailable):
        sso.dovecot_check("jean@exemple.fr", "x", "", path)
    assert sso.dovecot_check("jean@exemple.fr", "x", "", path) is False
    assert "rip=198.51.100.1\t" in seen[0] and "nologin" not in seen[1] and seen[0].count("\n") == 1
    with pytest.raises(sso.Unavailable):
        sso.dovecot_check("jean@exemple.fr", "x", "", tmp_path / "absent")


def test_responses_are_locked_down(node):
    response = node.client.get("/sso/connexion")
    assert "script" not in response.headers["Content-Security-Policy"] and response.headers["Cache-Control"] == "no-store"
    assert "<script" not in response.get_data(as_text=True) and " style=" not in response.get_data(as_text=True)


def test_a_burst_of_slow_checks_does_not_block_the_others(node, monkeypatch):
    monkeypatch.setattr(sso, "SLOT_WAIT", 0.2)
    release, entered = threading.Event(), threading.Semaphore(0)
    node.login("marie@exemple.fr", GOOD)

    def slow(address, password, client):
        entered.release()
        release.wait(10)
        return False
    node.service.local_check = slow
    threads = [threading.Thread(target=node.login, args=("jean@exemple.fr", "x"), kwargs={"ip": f"203.0.113.{i}"}) for i in range(sso.SLOW_SLOTS)]
    for t in threads:
        t.start()
    for _ in threads:
        assert entered.acquire(timeout=10)
    assert node.login("jean@exemple.fr", "x").status_code == 503
    assert node.check(node.connected[0][1])["active"] and node.login("marie@exemple.fr", GOOD).status_code == 303
    release.set()
    for t in threads:
        t.join()


# ------------------------------------------------------------------ surveillance des connexions

@pytest.fixture
def watched(node, tmp_path, monkeypatch):
    """Service relancé avec la surveillance ; celle-ci est remplacée par un témoin."""
    conf = tmp_path / "conf"
    config = json.loads((conf / "config.json").read_text())
    (conf / "config.json").write_text(json.dumps({**config, "guard": {"enabled": True, "port": 1, "nonce": "n"}}))
    app = sso.create_app(conf, tmp_path / "run")
    node.service.config = app.extensions["sso"].config
    s = node.service
    s.watched, node.told, node.good, node.refuse, node.checks = True, [], [], set(), []

    class Witness:
        healthy = enabled = True

        def allow(self, service, ip, login, password):
            return (login, password) not in node.refuse

        def tell(self, service, ip, login, ok, password=None, method="", rejected=False, final=True):
            (node.told if final else node.good).append((service, ip, login, ok, method, rejected))
    s.sentinel = Witness()
    s.local_check = lambda address, password, client, path=None, service="webmail": node.checks.append(service) or (address, password) == ("jean@exemple.fr", "motdepasselocal")
    return node


def test_webmail_is_told_once_the_session_is_open(watched):
    assert watched.login("jean@exemple.fr", "motdepasselocal").status_code == 303
    assert watched.told == [("webmail", "198.51.100.1", "jean@exemple.fr", True, "motdepasse", False)]
    watched.told.clear()
    watched.login("jean@exemple.fr", "faux")
    assert watched.told == []                                                   # Dovecot l'a déjà annoncé
    watched.login("marie@exemple.fr", "faux")
    assert watched.told == [("webmail", "198.51.100.1", "marie@exemple.fr", False, "", False)]
    # Le bon mot de passe d'annuaire est annoncé comme tel : sinon un collègue qui en essaie d'autres fermerait le webmail à la personne.
    watched.login("marie@exemple.fr", GOOD)
    assert [g[:4] for g in watched.good] == [("webmail", "198.51.100.1", "marie@exemple.fr", True)]


def test_refused_try_does_not_reach_the_directory(watched):
    watched.refuse.add(("marie@exemple.fr", GOOD))
    assert watched.login("marie@exemple.fr", GOOD).status_code == 403 and not watched.binds and watched.told[-1][-1] is True


def test_office_is_not_locked_out_of_the_login_page(watched):
    for i in range(sso.MAX_CLIENT_FAILURES + 5):
        watched.login("jean@exemple.fr", f"faux{i}")
    assert watched.login("jean@exemple.fr", "motdepasselocal").status_code == 303
    watched.service.sentinel.healthy = False                                    # surveillance arrêtée : l'ancien plafond revient
    assert watched.login("jean@exemple.fr", "motdepasselocal").status_code == 403


def test_nothing_unreadable_reaches_sogo_behind_the_guard(watched):
    """SOGo lit ce que ce service refuse de lire : espace dans le base64, fin en trop, tabulation."""
    value = base64.b64encode(b"jean@exemple.fr:essai").decode()
    for header in (f"Basic {value[:8]} {value[8:]}", f"Basic {value}====", f"Basic\t{value}", f"Basic {value[:8]}!{value[8:]}", "Basic " + base64.b64encode(b"jean@exemple.fr:\xe9").decode(), "Basic", "Bearer x",
                   "Basic " + base64.b64encode(b"sans-separateur").decode()):
        answer = watched.client.get("/interne/dav", headers={"Authorization": header})
        assert answer.status_code == 401 and "X-Sso-Authorization" not in answer.headers, header


def test_calendar_of_local_accounts_is_checked_at_the_door(watched):
    for _ in range(3):
        answer = watched.dav("jean@exemple.fr", "motdepasselocal")
        assert answer.status_code == 204 and answer.headers["X-Sso-Authorization"].startswith("Basic ")
    assert watched.checks == ["dav"] and watched.dav("jean@exemple.fr", "faux").status_code == 401
    assert watched.dav("inconnu@exemple.fr", "x").status_code == 401 and watched.told[-1][:4] == ("dav", "", "inconnu@exemple.fr", False)
    assert watched.client.get("/interne/dav").status_code == 204                # sans identifiants : SOGo les demande
    watched.write({**ACCOUNTS, "jean@exemple.fr": {"enabled": True, "stamp": "change", "directory": False}})
    watched.dav("jean@exemple.fr", "motdepasselocal")
    assert watched.checks == ["dav"] * 3                                        # mot de passe changé : revérifié
