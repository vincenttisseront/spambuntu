"""Connexion unique OpenID Connect : fournisseur factice en HTTPS, jetons détournés, retour piégé, compte coupé chez le fournisseur."""
import base64
import hashlib
import hmac
import http.server
import json
import shutil
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

jwt = pytest.importorskip("jwt")
rsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.rsa")

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "appliance" / d) for d in ("boxes", "mail", "config", "common")]
import spambuntu_boxes_oidc as oidc  # noqa: E402
import spambuntu_boxes_sso as sso  # noqa: E402

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None or not Path(oidc.SYSTEM_CA).is_file(), reason="openssl ou autorités système absents")
KEY, OTHER = (rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2))
BOITES = "https://boites.exemple.fr"


@pytest.fixture(scope="module")
def tls(tmp_path_factory):
    folder = tmp_path_factory.mktemp("tls")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-keyout", str(folder / "k"), "-out", str(folder / "c")], check=True, capture_output=True)
    return folder


@pytest.fixture
def idp(tls):
    """Fournisseur factice. `claims` : contenu du prochain jeton d'identité ; `alive` : renouvellement accepté."""
    state = SimpleNamespace(claims={}, alive=200, codes={}, calls=[], active=True, metadata={}, headers=[])

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def answer(self, data, status=200, location=""):
            body = json.dumps(data).encode()
            self.send_response(status)
            if location:
                self.send_header("Location", location)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            state.calls.append(self.path)
            if self.path == "/realm/.well-known/openid-configuration":
                self.answer({"issuer": state.issuer, "authorization_endpoint": state.issuer + "/auth", "token_endpoint": state.issuer + "/token", "jwks_uri": state.issuer + "/keys",
                             "userinfo_endpoint": state.issuer + "/userinfo", "introspection_endpoint": state.issuer + "/introspect", "end_session_endpoint": state.issuer + "/logout", **state.metadata})
            elif self.path == "/realm/keys":
                self.answer({"keys": [{**json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key())), "kid": "k1", "alg": "RS256", "use": "sig"}, "x", {"kty": "oct", "k": "AAAA", "kid": "hmac"}]})
            elif self.path == "/realm/userinfo":
                self.answer({"sub": "u1", "email": "marie@exemple.fr", "email_verified": True})
            else:
                self.answer({}, 302, "https://pirate.example/")

        def do_POST(self):
            form = {k: v[0] for k, v in parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode()).items()}
            state.calls.append(self.path)
            state.headers.append(self.headers.get("Authorization"))
            if self.path == "/realm/introspect":
                return self.answer({"active": state.active})
            if form["grant_type"] == "refresh_token":
                return self.answer({"access_token": "a", "refresh_token": "r2"} if state.alive == 200 else {"error": "invalid_grant"}, state.alive)
            challenge, nonce = state.codes.pop(form["code"], ("", ""))
            if base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"].encode()).digest()).decode().rstrip("=") != challenge:
                return self.answer({"error": "invalid_grant"}, 400)
            self.answer({"access_token": "a", "refresh_token": "r1", "id_token": state.token(nonce=nonce)})
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tls / "c", tls / "k")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    state.issuer = f"https://localhost:{server.server_port}/realm"
    state.ca = (tls / "c").read_text()

    def token(key=KEY, algorithm="RS256", kid="k1", **claims):
        now = int(time.time())
        full = {"iss": state.issuer, "aud": "messagerie", "sub": "u1", "iat": now, "exp": now + 300, "email": "marie@exemple.fr", "email_verified": True, **claims, **state.claims}
        return jwt.encode({k: v for k, v in full.items() if v is not None}, key, algorithm=algorithm, headers={"kid": kid})
    state.token = token
    state.cfg = {"issuer": state.issuer, "client_id": "messagerie", "client_secret": "s:e/cret", "private_ca": state.ca, "scopes": "openid email", "claim": "email", "require_verified": True,
                 "label": "Entreprise", "auto": True, "password_form": True, "client_tokens": True, "enabled": True}
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield state
    server.shutdown()
    server.server_close()


ACCOUNTS = {"marie@exemple.fr": {"enabled": True, "stamp": "s1", "directory": False}, "zoe@exemple.fr": {"enabled": False, "stamp": "s2", "directory": False},
            "jean@exemple.fr": {"enabled": True, "stamp": "s3", "directory": True, "id": "dn:x", "dn": "x", "logins": ["jdupont"], "aliases": ["j@exemple.fr"]}}


@pytest.fixture
def node(tmp_path, idp):
    (tmp_path / "comptes.json").write_text(json.dumps({"accounts": ACCOUNTS}))

    def build(**changes):
        (tmp_path / "config.json").write_text(json.dumps({"hostname": "boites.exemple.fr", "relay_secret": "a" * 64, "directory": None, "oidc": {**idp.cfg, **changes}}))
        app = sso.create_app(tmp_path, tmp_path)
        n = SimpleNamespace(app=app, service=app.extensions["sso"], opened=[], idp=idp)
        n.service.sogo = lambda address, token, host, client, code="": (n.opened.append((address, token)), (200, {}, ["XSRF-TOKEN=x"]))[1]
        n.service.local_check = lambda *a: False
        n.check = lambda token: app.test_client().post("/interne/introspection", data={"token": token}).json

        def leave(client):
            """Va jusqu'au fournisseur ; renvoie l'adresse de retour qu'il donnerait au navigateur."""
            answer = client.get("/sso/ouvrir", base_url=BOITES)
            query = {k: v[0] for k, v in parse_qs(urlsplit(answer.headers["Location"]).query).items()}
            assert query["redirect_uri"] == BOITES + "/sso/retour" and query["code_challenge_method"] == "S256"
            idp.codes["c1"] = (query["code_challenge"], query["nonce"])
            return f"/sso/retour?code=c1&state={query['state']}"
        n.leave = leave

        def login(client=None):
            client = client or app.test_client()
            return client.get(leave(client), base_url=BOITES)
        n.login = login
        return n
    return build


# ------------------------------------------------------------------ connexion

def test_login(node):
    n = node()
    assert n.login().status_code == 303 and n.opened[0][0] == "marie@exemple.fr"
    assert n.check(n.opened[0][1])["active"] and n.idp.headers[0] == "Basic " + base64.b64encode(b"messagerie:s%3Ae%2Fcret").decode()


@pytest.mark.parametrize("claims", [
    {"aud": "autre-application"}, {"aud": ["messagerie", "autre"], "azp": "autre"}, {"iss": "https://pirate.example"}, {"exp": 1}, {"nonce": "autre"}, {"email_verified": False},
    {"email_verified": None}, {"email": None, "sub": "u2"}, {"email": "zoe@exemple.fr"}, {"email": "inconnu@exemple.fr"}, {"email": ["marie@exemple.fr"]}, {"email": "marie@exemple.fr\x00"}, {"sub": None}])
def test_unsuitable_identity_opens_nothing(node, claims):
    n = node()
    n.idp.claims = claims
    answer = n.login()
    assert answer.status_code == 403 and not n.opened and "exemple.fr" not in answer.get_data(as_text=True).replace("boites.exemple.fr", "")


def test_forged_signatures(node, idp):
    provider = oidc.Provider(idp.cfg)
    assert provider.claims(idp.token(), "messagerie")["sub"] == "u1"
    now = int(time.time())
    body = {"iss": idp.issuer, "aud": "messagerie", "sub": "u1", "iat": now, "exp": now + 60}
    public = jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key()).encode()

    def confused():
        """Clé publique du fournisseur utilisée comme secret HMAC."""
        head, payload = (base64.urlsafe_b64encode(json.dumps(part).encode()).decode().rstrip("=") for part in ({"alg": "HS256", "typ": "JWT", "kid": "k1"}, body))
        return f"{head}.{payload}." + base64.urlsafe_b64encode(hmac.new(public, f"{head}.{payload}".encode(), "sha256").digest()).decode().rstrip("=")
    for token in (idp.token(key=OTHER), idp.token(kid="inconnue"), jwt.encode(body, None, algorithm="none"), confused(),
                  jwt.encode(body, "\0" * 32, algorithm="HS256", headers={"kid": "hmac"}), "a.b.c", "", None, "x" * 20000):
        with pytest.raises(oidc.OidcError):
            provider.claims(token, "messagerie")
    before = idp.calls.count("/realm/keys")
    for i in range(10):
        with pytest.raises(oidc.OidcError):
            provider.claims(idp.token(kid=f"k{i + 5}"), "messagerie")
    assert idp.calls.count("/realm/keys") == before


def test_return_belongs_to_the_browser_that_left(node):
    """Un attaquant commence une connexion puis envoie son adresse de retour à la victime."""
    n = node()
    attacker, victim = n.app.test_client(), n.app.test_client()
    url = n.leave(attacker)
    victim.get("/sso/connexion", base_url=BOITES)
    assert victim.get(url, base_url=BOITES).status_code == 400
    assert attacker.get(url, base_url=BOITES).status_code == 400            # « state » ne sert qu'une fois
    assert attacker.get("/sso/retour?code=c1", base_url=BOITES).status_code == 400 and not n.opened
    assert attacker.get(n.leave(attacker).replace("code=c1", "error=access_denied"), base_url=BOITES).status_code == 403


def test_other_host_goes_back_to_the_official_name(node):
    answer = node().app.test_client().get("/sso/fournisseur", base_url="https://192.0.2.1")
    assert answer.headers["Location"] == BOITES + "/sso/fournisseur"


def test_login_name_of_the_directory(node):
    n = node(claim="preferred_username")
    for name, opened in (("JDupont", "jean@exemple.fr"), ("j@exemple.fr", "jean@exemple.fr"), ("marie", None)):
        n.opened.clear()
        n.idp.claims = {"preferred_username": name}
        assert n.login().status_code == (303 if opened else 403) and [a for a, _ in n.opened] == ([opened] if opened else [])


def test_missing_claim_is_read_from_userinfo_of_the_same_person(node):
    n = node()
    n.idp.claims = {"email": None, "email_verified": None}
    assert n.login().status_code == 303
    n.idp.claims = {"email": None, "email_verified": None, "sub": "u2"}
    assert n.login().status_code == 403


def test_password_form_can_be_closed(node):
    n = node(password_form=False, auto=False)
    client = n.app.test_client()
    page = client.get("/sso/ouvrir", base_url=BOITES).get_data(as_text=True)
    assert "Entreprise" in page and "motdepasse" not in page
    assert n.app.test_client().get("/sso/connexion").get_data(as_text=True).count("password") == 0


# ------------------------------------------------------------------ fin de session

def test_account_disabled_at_the_provider(node, monkeypatch):
    n = node()
    n.login()
    token, real = n.opened[0][1], time.time
    assert n.check(token)["active"] and n.idp.calls.count("/realm/token") == 1
    monkeypatch.setattr(sso.time, "time", lambda: real() + sso.RECHECK_EVERY + 1)
    assert n.check(token)["active"] and n.idp.calls.count("/realm/token") == 2 and n.check(token)["active"] and n.idp.calls.count("/realm/token") == 2
    monkeypatch.setattr(sso.time, "time", lambda: real() + 2 * sso.RECHECK_EVERY + 3)
    n.idp.alive = 400
    assert not n.check(token)["active"]
    n.idp.alive = 200
    assert not n.check(token)["active"]


def test_provider_down_is_tolerated_for_an_hour(node, monkeypatch):
    n = node()
    n.login()
    token, real = n.opened[0][1], time.time
    n.idp.alive = 503
    monkeypatch.setattr(sso.time, "time", lambda: real() + sso.RECHECK_LIMIT - 60)
    assert n.check(token)["active"]
    monkeypatch.setattr(sso.time, "time", lambda: real() + sso.RECHECK_LIMIT + 60)
    assert not n.check(token)["active"]


def test_logout_offers_the_provider(node):
    n, client = node(), None
    client = n.app.test_client()
    n.login(client)
    page = client.get("/sso/fin", base_url=BOITES).get_data(as_text=True)
    assert "/realm/logout?id_token_hint=" in page and not n.check(n.opened[0][1])["active"]


# ------------------------------------------------------------------ jeton présenté par un logiciel de messagerie

def test_client_tokens(node):
    n = node()
    good = n.idp.token(typ="Bearer")
    assert n.check(good) == {"active": True, "email": "marie@exemple.fr"}
    for token in (n.idp.token(aud="autre"), n.idp.token(typ="ID"), n.idp.token(at_hash="x"), n.idp.token(key=OTHER), n.idp.token(exp=1), n.idp.token(email="zoe@exemple.fr"), n.idp.token(email_verified=False)):
        assert n.check(token) == {"active": False}
    assert n.check(n.idp.token(aud="account", azp="messagerie"))["active"]
    n.idp.active = False
    assert n.check(n.idp.token(jti="2")) == {"active": False}
    n.idp.active = True
    assert node(client_tokens=False).check(good) == {"active": False}


# ------------------------------------------------------------------ fournisseur

def test_provider_is_verified(idp):
    assert oidc.check({**idp.cfg, "redirect_uri": BOITES})["algorithms"] == ["RS256"]
    with pytest.raises(oidc.ProviderDown, match="certificat"):
        oidc.Provider({**idp.cfg, "private_ca": ""}).metadata()
    with pytest.raises(oidc.ProviderDown, match="certificat"):
        oidc.Provider({**idp.cfg, "issuer": idp.issuer.replace("localhost", "127.0.0.1")}).metadata()
    idp.metadata = {"issuer": "https://pirate.example"}
    with pytest.raises(oidc.OidcError, match="autre nom"):
        oidc.Provider(idp.cfg).metadata()
    idp.metadata = {"token_endpoint": "http://localhost/token"}
    with pytest.raises(oidc.OidcError, match="HTTPS"):
        oidc.Provider(idp.cfg).metadata()


def test_redirects_are_not_followed(idp):
    assert oidc.Provider(idp.cfg).fetch(idp.issuer + "/ailleurs")[0] == 302


def test_issuer_format():
    assert oidc.valid_issuer("https://sso.exemple.fr/realms/x") and oidc.valid_issuer("https://sso.exemple.fr:8443/application/o/x/")
    for bad in ("http://sso.exemple.fr", "https://u:p@sso.exemple.fr", "https://sso.exemple.fr/?a=1", "https://sso.exemple.fr/#a", "https://", "https://a b/", "file:///etc/passwd"):
        assert not oidc.valid_issuer(bad)


# ------------------------------------------------------------------ relecture de sécurité

def test_foreign_letter_is_someone_else(node):
    """Le signe Kelvin s'abaisse en « k » : l'adresse d'une autre personne ne doit pas ouvrir la boîte de karl@."""
    n = node()
    path = n.service.accounts.path
    path.write_text(json.dumps({"accounts": {**ACCOUNTS, "karl@exemple.fr": {"enabled": True, "stamp": "k", "directory": False}}}))
    n.idp.claims = {"email": "\u212aarl@exemple.fr"}
    assert n.login().status_code == 403 and not n.opened
    n.idp.claims = {"email": "Karl@Exemple.fr"}
    assert n.login().status_code == 303


def test_directory_account_disabled_since_last_sync(node):
    n = node()
    n.idp.claims = {"email": "j@exemple.fr"}
    answers = {"value": False}

    def present(account):
        if answers["value"] is None:
            raise sso.Unavailable("panne")
        return answers["value"]
    n.service.directory = SimpleNamespace(present=present, slots=sso.Slots("annuaire"))
    assert n.login().status_code == 403 and not n.check(n.idp.token())["active"] and not n.opened
    answers["value"] = None                         # annuaire en panne : la connexion unique continue, sur la dernière synchronisation
    assert n.login().status_code == 303


def test_unreachable_provider_does_not_hold_everyone(idp, monkeypatch):
    """Chaque visiteur attendait à son tour la fin du délai, derrière un même verrou : le service entier, IMAP compris, s'arrêtait."""
    provider, calls = oidc.Provider(idp.cfg), []

    def silent(*a, **k):
        calls.append(1)
        time.sleep(0.3)
        raise TimeoutError
    monkeypatch.setattr(provider.opener, "open", silent)
    failed, start = [], time.monotonic()

    def visit():
        try:
            provider.authorization_url("https://x/", "s", "n", "v")
        except oidc.ProviderDown:
            failed.append(1)
    threads = [threading.Thread(target=visit) for _ in range(20)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(failed) == 20 and len(calls) == 1 and time.monotonic() - start < 2


def test_forged_token_does_not_choose_the_algorithm(idp, monkeypatch):
    """Clés publiées sans « alg » : un jeton forgé, présenté le premier, fixait l'algorithme et faisait refuser tous les vrais."""
    provider, real = oidc.Provider(idp.cfg), oidc.Provider.fetch

    def fetch(self, url, *a, **k):
        status, data = real(self, url, *a, **k)
        for item in data.get("keys", []):
            if isinstance(item, dict):
                item.pop("alg", None)
        return status, data
    monkeypatch.setattr(oidc.Provider, "fetch", fetch)
    with pytest.raises(oidc.OidcError):
        provider.claims(idp.token(key=OTHER, algorithm="PS256"), "messagerie")
    assert provider.claims(idp.token(), "messagerie")["sub"] == "u1"
    with pytest.raises(oidc.OidcError):
        provider.key("k1", "ES256")
