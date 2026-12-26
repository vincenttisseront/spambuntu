"""Double authentification du webmail et mots de passe d'application : parcours, contournements, réinitialisation, titulaire, base perdue."""
import base64
import json
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "appliance" / d) for d in ("boxes", "mail", "config", "common", "admin")]
import spambuntu_accounts as accounts_lib  # noqa: E402
import spambuntu_boxes_access as access  # noqa: E402
import spambuntu_boxes_sso as sso  # noqa: E402
import spambuntu_boxes_twofactor as tf  # noqa: E402

BASE = "https://boites.exemple.fr"
JEAN, MARIE = "jean@exemple.fr", "marie@exemple.fr"
MAIN = {JEAN: "motdepasse-de-jean", MARIE: "motdepasse-de-marie"}
HJ, HM = "local:" + "1" * 32 + "#0", "guid:" + "ab" * 16 + "#5"             # clés du registre des titulaires
ACCOUNTS = {JEAN: {"enabled": True, "stamp": "s1", "directory": False, "holder": HJ},
            MARIE: {"enabled": True, "stamp": "s2", "directory": True, "holder": HM, "id": "guid:" + "ab" * 16, "dn": "CN=M", "logins": ["marie"], "aliases": []}}


def now_code(secret, shift=0):
    return accounts_lib.hotp(base64.b32decode(secret), int(time.time() // 30) + shift)


@pytest.fixture
def node(tmp_path):
    for name in ("conf", "run", "sso"):
        (tmp_path / name).mkdir()
    (tmp_path / "conf/config.json").write_text(json.dumps({"hostname": "boites.exemple.fr", "relay_secret": "a" * 64, "two_factor": True, "guard": {"enabled": False, "port": 1, "nonce": "n"}}))

    def write(**changes):
        (tmp_path / "conf/comptes.json").write_text(json.dumps({"accounts": {a: {**v, **changes.get(a.split("@")[0], {})} for a, v in ACCOUNTS.items()}}))
    write()
    app = sso.create_app(tmp_path / "conf", tmp_path / "run", tmp_path / "sso")
    s = app.extensions["sso"]
    n = SimpleNamespace(app=app, service=s, factors=s.factors, write=write, opened=[], told=[], folder=tmp_path)
    # Dovecot : mots de passe locaux, puis, comme en vrai, le service de connexion lui-même.
    s.local_check = lambda address, password, client, path=None, service="webmail": MAIN.get(address) == password and address == JEAN or s.directory_password(address, password)
    s.directory = SimpleNamespace(verify=lambda address, account, password: MAIN[address] == password, present=lambda account, *a: True, slots=sso.Slots("annuaire"))

    def sogo(address, token, host, client, code=""):
        assert s.owner(token) == address                    # SOGo vérifie le jeton
        n.opened.append((address, token))
        return 200, {}, ["0xHIGHFLYxSOGo=x; path=/SOGo/; secure; HttpOnly"]
    s.sogo = sogo
    s.sentinel = SimpleNamespace(healthy=True, tell=lambda *a, **k: n.told.append((a, k)), changed=lambda kind, ip, login: n.told.append(kind), recent=lambda login: [], allow=lambda *a: True)

    class Browser:
        def __init__(self, ip="198.51.100.1"):
            self.http, self.ip = app.test_client(), ip

        def go(self, method, path, **data):
            if method == "POST":
                data.setdefault("csrf", getattr(self, "csrf", ""))
            self.answer = self.http.open(path, method=method, base_url=BASE, headers={"X-Real-IP": self.ip}, data=data or None)
            self.html, self.status = self.answer.get_data(as_text=True), self.answer.status_code
            found = re.search(r'name="csrf" value="([0-9a-f]+)"', self.html)
            self.csrf = found[1] if found else getattr(self, "csrf", "")
            return self

        def login(self, address=JEAN, password=None, start="/sso/connexion"):
            self.go("GET", start)
            return self.go("POST", "/sso/connexion", adresse=address, motdepasse=password or MAIN[address])

        def secret(self):
            return re.search(r'class="cle">([A-Z2-7]{32})<', self.html)[1]

        def enrol(self):
            self.key = self.secret()
            self.go("POST", "/sso/enrolement", code=now_code(self.key, -1))     # le code courant reste libre pour la suite
            self.codes = re.findall(r"<li>([a-z2-7-]{19})</li>", self.html)
            return self
    n.browser = Browser

    def enrolled(address=JEAN):
        b = Browser().login(address, start="/sso/compte")
        b.go("GET", "/sso/compte")
        b.go("POST", "/sso/compte/activer", preuve=MAIN[address])
        return b.enrol()
    n.enrolled = enrolled
    n.grant = lambda address, password: app.test_client().post("/interne/jeton", data={"grant_type": "password", "username": address, "password": password}).json["active"]
    n.dav = lambda address, password: app.test_client().get("/interne/dav", headers={"Authorization": "Basic " + base64.b64encode(f"{address}:{password}".encode()).decode()})
    n.app_password = lambda address=JEAN, label="Outlook": n.factors.add_app(address, tf.holder_of(ACCOUNTS[address]), label)
    return n


# ------------------------------------------------------------------ sans second facteur, rien ne change

def test_unprotected_account_is_as_before(node):
    b = node.browser().login()
    assert b.status == 303 and b.answer.headers["Location"].startswith("/SOGo/so/") and node.opened[0][0] == JEAN
    assert node.grant(MARIE, MAIN[MARIE]) and not node.grant(JEAN, MAIN[JEAN])           # jean : Dovecot l'a déjà vérifié avant d'arriver ici
    assert node.dav(JEAN, MAIN[JEAN]).headers["X-Sso-Authorization"].startswith("Basic ")


def test_feature_off_leaves_no_page(tmp_path, node):
    node.service.factors = None
    b = node.browser().go("GET", "/sso/compte")
    assert b.status == 404 and "Sécurité de mon compte" not in b.html
    assert node.browser().login().status == 303


# ------------------------------------------------------------------ parcours

def test_voluntary_enrolment(node):
    b = node.browser().login(start="/sso/compte")
    assert b.status == 303 and b.answer.headers["Location"] == "/sso/compte" and not node.opened
    b.go("GET", "/sso/compte")
    assert b.go("POST", "/sso/compte/activer", preuve="faux").status == 403                # une session ouverte ne suffit pas
    b.go("POST", "/sso/compte/activer", preuve=MAIN[JEAN])
    assert "<svg" in b.html and "style=" not in b.html and "<script" not in b.html
    assert b.go("POST", "/sso/enrolement", code="000000").status == 403 and not node.factors.factor(JEAN, HJ)
    b.enrol()
    assert len(b.codes) == 10 and "activation" in node.told and (node.folder / "sso/changement").exists()
    assert "Active depuis" in b.go("GET", "/sso/compte").html                              # cette session continue
    raw = (node.folder / "sso/acces.db").read_bytes()
    assert not any(c.encode() in raw or c.replace("-", "").encode() in raw for c in b.codes)


def test_code_is_required_then_opens_the_webmail(node):
    key = node.enrolled().key
    b = node.browser().login()
    assert b.status == 200 and "Code de vérification" in b.html and not node.opened
    assert b.go("POST", "/sso/verification", code="abc").status == 403 and not node.opened
    good = now_code(key)
    assert b.go("POST", "/sso/verification", code=good).status == 303 and len(node.opened) == 1
    assert b.go("POST", "/sso/verification", code=now_code(key, 1)).status == 400           # étape à usage unique
    again = node.browser().login()
    assert again.go("POST", "/sso/verification", code=good).status == 403                  # code déjà servi


def test_recovery_code_works_once_and_is_announced(node):
    codes = node.enrolled().codes
    b = node.browser().login()
    assert b.go("POST", "/sso/verification", code=codes[3].upper().replace("-", " ")).status == 303 and "secours" in node.told
    assert node.browser().login().go("POST", "/sso/verification", code=codes[3]).status == 403


def test_required_account_must_enrol_before_anything(node):
    node.write(jean={"protected": True, "required": True})
    b = node.browser().login()
    assert "Votre administrateur demande" in b.html and not node.opened
    for path in ("/sso/continuer", "/sso/webmail", "/sso/compte/creer", "/sso/verification"):
        assert b.go("POST", path, nom="x").status in (400, 403) and not node.opened, path
    b.login().enrol()
    assert b.go("POST", "/sso/continuer").status == 303 and len(node.opened) == 1
    b.go("GET", "/sso/compte")
    assert b.go("POST", "/sso/compte/arreter", preuve=now_code(b.key)).status == 403 and node.factors.factor(JEAN, HJ)


def test_nobody_replaces_an_existing_factor(node):
    node.write(jean={"protected": True, "required": True})
    first, second = node.browser().login(), node.browser("203.0.113.9").login()             # deux enrôlements commencés
    first.enrol()
    assert second.go("POST", "/sso/enrolement", code=now_code(second.secret())).status == 409
    assert node.factors.factor(JEAN, HJ)["secret"] == first.key


# ------------------------------------------------------------------ contournements

def test_main_password_opens_nothing_but_the_first_step(node):
    node.enrolled()
    node.enrolled(MARIE)
    for address in (JEAN, MARIE):
        assert not node.grant(address, MAIN[address]) and node.dav(address, MAIN[address]).status_code == 401
    password = node.app_password()
    assert node.grant(JEAN, password) and node.grant(JEAN, password.replace("-", "").upper()) and not node.grant(MARIE, password)
    assert node.browser().login(JEAN, password).status == 403                              # un mot de passe d'application n'ouvre pas le webmail
    header = node.dav(JEAN, password).headers["X-Sso-Authorization"]
    inner = base64.b64decode(header.split()[1]).decode().split(":", 1)[1]
    assert inner.startswith("dav.") and node.grant(JEAN, inner) and not node.grant(MARIE, inner) and node.browser().login(JEAN, inner).status == 403


def test_application_password_cannot_enrol(node):
    """Compte exigé, pas encore enrôlé : le mot de passe d'application (Outlook piraté) ne doit pas permettre d'enregistrer un téléphone."""
    node.write(jean={"protected": True, "required": True})
    password = node.app_password()
    assert node.grant(JEAN, password)
    b = node.browser().login(JEAN, password)
    assert b.status == 403 and "cle" not in b.html


def test_sessions_opened_before_do_not_survive(node):
    old, portal = node.browser().login(), node.browser().login(start="/sso/compte")
    token = node.opened[0][1]
    assert node.service.owner(token) == JEAN
    b = node.enrolled()
    assert node.service.owner(token) is None and portal.go("GET", "/sso/compte").status == 200 and "Dernières connexions" not in portal.html
    assert "Active depuis" in b.go("GET", "/sso/compte").html and old


def test_lost_database_does_not_reopen(node):
    """comptes.json (écrit par root) dit que le compte est protégé : sans base, on redemande un enrôlement, jamais le mot de passe seul."""
    node.enrolled()
    node.write(jean={"protected": True})
    node.factors.run("DELETE FROM facteurs")
    assert not node.grant(JEAN, MAIN[JEAN]) and node.dav(JEAN, MAIN[JEAN]).status_code == 401
    assert "Activer la double authentification" in node.browser().login().html and not node.opened


def test_forms_need_their_token_and_a_session(node):
    b = node.enrolled()
    b.go("GET", "/sso/compte")
    for action in ("creer", "arreter", "codes", "retirer", "fermer", "activer"):
        assert b.go("POST", f"/sso/compte/{action}", csrf="0" * 64, preuve=now_code(b.key), nom="x").status == 400
        assert node.browser().go("POST", f"/sso/compte/{action}", preuve="x").status == 400
    assert node.factors.factor(JEAN, HJ) and not node.factors.apps(JEAN, HJ)


def test_open_session_alone_cannot_create_a_password(node):
    b = node.enrolled()
    b.go("GET", "/sso/compte")
    for proof in ("", "000000", MAIN[JEAN]):
        assert b.go("POST", "/sso/compte/creer", nom="Outlook", preuve=proof).status == 403
    assert not node.factors.apps(JEAN, HJ)
    b.go("POST", "/sso/compte/creer", nom="Outlook <b>", preuve=now_code(b.key))
    password = re.search(r'class="secret">([a-z2-7-]{24})<', b.html)[1]
    assert node.grant(JEAN, password) and "Outlook &lt;b&gt;" in b.html and "application" in node.told
    assert password not in b.go("GET", "/sso/compte").html


def test_guessing_codes_is_bounded_and_does_not_lock_the_person_out(node):
    b = node.enrolled()                                                                     # réseau habituel : 198.51.100.1
    for i in range(12):                                                                     # l'attaquant connaît le mot de passe et change d'adresse
        attacker = node.browser(f"203.0.{i}.9").login()
        for _ in range(4):
            attacker.go("POST", "/sso/verification", code="000000")
    assert attacker.status == 429
    before = node.factors.verify
    node.factors.verify = lambda *a: pytest.fail("un code au-delà de la limite ne doit pas être vérifié")
    node.browser("203.0.200.9").login().go("POST", "/sso/verification", code="000000")
    node.factors.verify = before
    assert node.browser().login().go("POST", "/sso/verification", code=now_code(b.key)).status == 303


def test_simultaneous_codes_are_all_counted(node, monkeypatch):
    node.enrolled()
    tried, real = [], node.factors.verify
    monkeypatch.setattr(node.factors, "verify", lambda *a: tried.append(1) or time.sleep(0.02) or real(*a))

    def attempt():
        try:
            node.service.check_code(JEAN, "000000", "203.0.113.9")
        except sso.TooMany:
            pass
    threads = [threading.Thread(target=attempt) for _ in range(40)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(tried) <= sso.MAX_FAILURES + 3                                               # course bénigne entre lecture et compte


def test_same_code_twice_at_once(node):
    b = node.enrolled()
    good, results = now_code(b.key), []
    threads = [threading.Thread(target=lambda: results.append(node.factors.verify(JEAN, HJ, good))) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(results) == [""] * 7 + ["code"]


# ------------------------------------------------------------------ connexion unique et session Windows

def test_provider_carries_its_own_factor(node):
    node.enrolled()
    token = node.service.store.open(JEAN, "s1", "temoin", "oidc", {"refresh": ""}, True)
    node.service.provider = SimpleNamespace()
    assert node.service.owner(token) == JEAN


def test_windows_session_still_needs_the_code(node, monkeypatch):
    """Un ticket Kerberos s'obtient avec le seul mot de passe Windows : ce n'est pas un second facteur."""
    key = node.enrolled(MARIE).key
    node.service.kerberos = SimpleNamespace(realm="X")
    monkeypatch.setattr(node.service, "windows_login", lambda token: (MARIE, "reponse"))
    b = node.browser()
    answer = b.http.get("/sso/windows", base_url=BASE, headers={"Authorization": "Negotiate abc", "X-Real-IP": "10.0.0.5"})
    b.csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', answer.get_data(as_text=True))[1]
    assert "Code de vérification" in answer.get_data(as_text=True) and not node.opened
    assert b.go("POST", "/sso/verification", code=now_code(key)).status == 303 and node.opened[0][0] == MARIE


def test_provider_session_must_be_recent_to_change_anything(node, monkeypatch):
    node.write(jean={"protected": True, "required": True})
    node.service.provider = SimpleNamespace()
    b = node.browser()
    value = "v" * 43
    node.service.store.open(JEAN, "s1", value, "oidc", {"refresh": ""}, True)
    b.http.set_cookie(sso.COOKIE, value, domain="boites.exemple.fr", secure=True)
    assert "mots de passe d'application" in b.go("GET", "/sso/compte").html.lower().replace("&#39;", "'")
    assert "secret" in b.go("POST", "/sso/compte/creer", nom="Outlook").html
    node.service.store.run("UPDATE sessions SET created = created - 700, checked = checked - 1")
    b.go("GET", "/sso/compte")
    assert b.go("POST", "/sso/compte/creer", nom="Autre").status == 403 and "/sso/reconnexion" in b.html


def test_moving_to_the_webmail_is_not_a_new_proof(node):
    """Une page piégée du webmail rajeunissait la session par /sso/webmail, puis créait un mot de passe d'application."""
    node.write(jean={"protected": True, "required": True})
    node.service.provider = SimpleNamespace()
    b, value = node.browser(), "v" * 43
    node.service.store.open(JEAN, "s1", value, "oidc", {"refresh": ""}, True)
    b.http.set_cookie(sso.COOKIE, value, domain="boites.exemple.fr", secure=True)
    node.service.store.run("UPDATE sessions SET created = created - 700, checked = checked - 700")
    kept = tuple(node.service.store.run("SELECT created, checked FROM sessions").fetchone())
    b.go("GET", "/sso/compte")
    assert b.go("POST", "/sso/webmail").status == 303 and tuple(node.service.store.run("SELECT created, checked FROM sessions").fetchone()) == kept
    b.go("GET", "/sso/compte")
    assert b.go("POST", "/sso/compte/creer", nom="Autre").status == 403 and not node.factors.apps(JEAN, HJ)


# ------------------------------------------------------------------ étapes gardées par un intrus

def taken_back(node, how):
    if how == "mot de passe changé":
        node.write(jean={"protected": True, "required": True, "stamp": "s9"})
    else:
        node.factors.remove(JEAN, cut=True)


@pytest.mark.parametrize("how", ["mot de passe changé", "réinitialisation"])
def test_pages_left_open_are_worth_nothing_once_the_account_is_taken_back(node, how):
    node.write(jean={"protected": True, "required": True})
    waiting, enrolled = node.browser().login(), node.browser().login().enrol()       # une page QR ouverte ; un second facteur enregistré, sans continuer
    assert len(enrolled.codes) == 10
    taken_back(node, how)
    assert enrolled.go("POST", "/sso/continuer").status == 400 and not node.opened
    node.factors.remove(JEAN)
    waiting.enrol()
    assert waiting.status == 400 and not waiting.codes and not node.service.enrolled(JEAN)


@pytest.mark.parametrize("how", ["mot de passe changé", "fermeture"])
def test_code_page_left_open(node, how):
    b = node.enrolled()
    intruder = node.browser("192.0.2.9").login()
    assert "Code de vérification" in intruder.html
    node.write(jean={"stamp": "s9"}) if how != "fermeture" else node.factors.cut(JEAN)
    assert intruder.go("POST", "/sso/verification", code=now_code(b.key)).status == 400 and not node.opened


def test_portal_enrolment_does_not_open_a_second_session(node):
    b = node.enrolled()
    assert b.codes and b.go("POST", "/sso/continuer").status == 400 and not node.opened


# ------------------------------------------------------------------ retrait, titulaire, sauvegarde

def test_stop_and_close(node):
    b = node.enrolled()
    password = node.app_password()
    b.go("GET", "/sso/compte")
    b.go("POST", "/sso/compte/arreter", preuve=now_code(b.key))
    assert "arrêtée" in b.html and not node.grant(JEAN, password) and node.browser().login().status == 303
    token = node.opened[-1][1]
    b.go("GET", "/sso/compte")
    assert b.go("POST", "/sso/compte/fermer").status == 200 and node.service.owner(token) is None
    assert f"imap:{JEAN}" in node.factors.state()["cuts"]


def test_person_disabled_in_the_directory_loses_application_passwords(node, monkeypatch):
    node.enrolled(MARIE)
    password, asked = node.app_password(MARIE), []
    state = {"answer": True}

    def present(account, *a):
        asked.append(1)
        if state["answer"] is None:
            raise sso.Unavailable("annuaire injoignable")
        return state["answer"]
    node.service.directory.present = present
    assert node.grant(MARIE, password) and node.grant(MARIE, password) and len(asked) == 1
    clock = time.monotonic()
    monkeypatch.setattr(sso.time, "monotonic", lambda: clock + sso.RECENT_TTL + 1)
    state["answer"] = None                                                  # annuaire en panne : la dernière synchronisation fait foi
    assert node.grant(MARIE, password)
    monkeypatch.setattr(sso.time, "monotonic", lambda: clock + 2 * sso.RECENT_TTL + 2)
    state["answer"] = False
    assert not node.grant(MARIE, password) and node.dav(MARIE, password).status_code == 401


def test_former_holder_leaves_nothing(node):
    node.enrolled()
    node.enrolled(MARIE)
    mine, hers = node.app_password(), node.app_password(MARIE)
    other = "guid:" + "cd" * 16 + "#9"
    node.write(marie={"holder": other})                                                     # l'adresse passe à quelqu'un d'autre
    assert not node.grant(MARIE, hers) and not node.service.enrolled(MARIE)
    node.write(jean={"directory": True, "id": "guid:" + "ee" * 16, "dn": "x", "logins": [], "aliases": []})     # compte local rattaché à l'annuaire : même personne
    assert node.grant(JEAN, mine)
    assert node.factors.purge({JEAN: HJ, MARIE: other}) == 2 and node.grant(JEAN, mine)
    assert set(node.factors.state()["cuts"]) == {MARIE} and not node.factors.run("SELECT 1 FROM lieux WHERE adresse = ?", MARIE)
    assert node.factors.purge({}) == 2 and node.factors.state() == {"enrolled": [], "cuts": {}} and not node.factors.summary()


def test_revoked_password_and_limits(node):
    node.enrolled()
    password = node.app_password()
    ident = node.factors.apps(JEAN, HJ)[0]["id"]
    assert not node.factors.revoke_app(MARIE, ident) and node.factors.revoke_app(JEAN, ident) and not node.grant(JEAN, password)
    for i in range(tf.MAX_APPS):
        node.app_password(label=f"n{i}")
    with pytest.raises(tf.FactorError):
        node.app_password()
    for label in ("", "x" * 61, None, "\n"):
        with pytest.raises(tf.FactorError):
            tf.label_of(label)


@pytest.mark.parametrize("password", ["", "a" * 20 + "!", "a" * 19, "é" * 20, "-" * 5000, "a\x00" * 10])
def test_odd_passwords_are_not_application_ones(password):
    assert tf.app_hash(JEAN, password) == ""


def test_export_and_import(node, tmp_path):
    b = node.enrolled()
    password = node.app_password()
    saved = json.loads(json.dumps(node.factors.export()))
    assert password.replace("-", "") not in json.dumps(saved)
    node.factors.remove(JEAN, cut=True)
    assert node.factors.state()["cuts"][JEAN] and not node.grant(JEAN, password)
    node.factors.restore(saved)
    assert node.grant(JEAN, password) and node.factors.verify(JEAN, HJ, now_code(b.key)) == "code"
    for bad in ({}, {"format": 1, "facteurs": [[1]], "applications": []}, {"format": 1, "facteurs": "x", "applications": []}):
        with pytest.raises(tf.FactorError):
            node.factors.restore(bad)
    assert node.grant(JEAN, password)                                                       # rien n'a été effacé


def test_command_line_never_shows_a_secret(node, monkeypatch, capsys):
    b = node.enrolled()
    monkeypatch.setattr(tf, "DATA_DIR", node.folder / "sso")
    monkeypatch.setattr(tf.Factors.__init__, "__defaults__", (node.folder / "sso",))
    for command, data in (("list", {}), ("purge", {"holders": {JEAN: HJ}}), ("app", {"address": JEAN, "holder": HJ, "label": ""}), ("inconnue", {"address": JEAN, "holder": HJ}), ("reset", {})):
        monkeypatch.setattr(sys, "stdin", SimpleNamespace(read=lambda data=data: json.dumps(data)))
        tf.main([command])
    out = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert [o["ok"] for o in out] == [True, True, False, False, False] and b.key not in json.dumps(out)
    assert out[0]["accounts"][JEAN]["codes"] == 10


# ------------------------------------------------------------------ réglages et root

@pytest.mark.parametrize("change", [{"required": "tous"}, {"enabled": 1}, {"accounts": "a@b.fr"}, {"accounts": ["pas une adresse"]}, {"accounts": [5]}, {"enabled": True, "required": "list"}, {"autre": 1}])
def test_bad_settings(change):
    with pytest.raises(access.AccessError):
        access.validate({"two_factor": change})


def test_who_is_protected():
    settings = access.validate({"two_factor": {"enabled": True, "required": "list", "accounts": ["Jean@exemple.fr "]}})
    assert access.protected(settings, JEAN, ()) and not access.protected(settings, MARIE, ()) and access.protected(settings, MARIE, {MARIE}) and not access.required(settings, MARIE)
    off = access.validate({"two_factor": {"required": "all"}})
    assert not access.protected(off, JEAN, {JEAN}) and not access.required(off, JEAN)


def test_unreadable_list_of_protected_accounts_is_an_error(tmp_path):
    path = tmp_path / "x"
    for text in ("{", "{}", "[1]"):
        path.write_text(text)
        with pytest.raises(access.AccessError):
            access.load_enrolled(lambda _: path)
    path.unlink()
    assert access.load_enrolled(lambda _: path) == frozenset()


def test_factor_program_runs_without_root(monkeypatch):
    seen = []

    def run(cmd, **kw):
        seen.append((cmd, kw["input"]))
        return subprocess.CompletedProcess(cmd, 0, answers.pop(0), "")
    answers = ['{"ok": true, "accounts": {}}', "", '{"ok": false, "error": "non"}', "[]"]
    assert access.ask_factors("list", run=run)["accounts"] == {} and seen[0][0][:4] == ["runuser", "-u", "spambuntu-sso", "--"]
    for _ in range(3):
        with pytest.raises(access.AccessError):
            access.ask_factors("list", {"address": JEAN}, run=run)
    assert JEAN not in " ".join(seen[-1][0])                                                # jamais dans les arguments, lisibles par tous
