"""Administration : comptes, rôles, double authentification, sessions, blocages, journal d'audit."""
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
from werkzeug.security import check_password_hash, generate_password_hash

import app as webapp        # en premier : place appliance/admin dans le chemin des modules
import access
import kit as webkit
import spambuntu_accounts as acc
import spambuntu_audit as audit
from test_webui import PASSWORD, auth, csrf, login, web  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
STRONG = "un cheval vert sur la lune"


def totp(secret, now=None, shift=0):
    return acc.hotp(base64.b32decode(secret), int((now or time.time()) // 30) + shift)


@pytest.fixture
def store(tmp_path):
    (tmp_path / "webui.json").write_text(json.dumps({"admin_user": "admin", "password_hash": generate_password_hash(PASSWORD), "secret_key": "k" * 32}))
    return acc.Store(tmp_path, acc.audit_for(tmp_path))


def ticket(store, user="admin", password=PASSWORD):
    return store.login({"user": user, "password": password, "ip": "192.0.2.1"})["ticket"]


def manage(store, tk, action, **kw):
    return store.manage({"ticket": tk, "ip": "192.0.2.1", "action": action, **kw})


def events(store):
    return [e["event"] for _, _, e in store.audit.entries()]


# ------------------------------------------------------------------ journal d'audit

@pytest.fixture
def log(tmp_path):
    a = audit.Audit(tmp_path / "audit", tmp_path / "audit.key")
    for i in range(5):
        a.append("config.update", "admin", "192.0.2.1", {"section": "mail", "n": i})
    return a


def test_audit_chain_is_intact_and_private(log):
    result = log.verify()
    assert result["ok"] and result["count"] == 5 and result["last"]["n"] == 5
    assert oct(log.files()[0].stat().st_mode & 0o777) == "0o600" and oct(log.key_path.stat().st_mode & 0o777) == "0o600"


def _rewrite(log, change):
    path = log.files()[0]
    lines = path.read_text().splitlines()
    path.write_text("\n".join(change(lines)) + "\n")


@pytest.mark.parametrize("change, message", [
    (lambda x: [x[0], x[1].replace('"n": 1', '"n": 9'), *x[2:]], "n° 2 a été modifié"),
    (lambda x: [x[0].replace("admin", "pirate"), *x[1:]], "n° 1 a été modifié"),
    (lambda x: [x[0], *x[2:]], "manquant(s) : n° 2"),
    (lambda x: x[:3], "Fin du journal coupée : événements n° 4 à 5"),
    (lambda x: x[2:], "manquant(s) : n° 1 à 2"),
    (lambda x: [x[1], x[0], *x[2:]], "n'est pas à sa place"),
    (lambda x: [*x[:2], "pas du json", *x[2:]], "Ligne illisible"),
])
def test_audit_detects_every_alteration(log, change, message):
    _rewrite(log, change)
    result = log.verify()
    assert not result["ok"] and any(message in e["message"] for e in result["errors"]), result["errors"]


def test_audit_detects_a_recomputed_chain_without_the_key(log, tmp_path):
    """Qui peut écrire le fichier mais pas lire la clé ne sait pas refaire les empreintes."""
    fake = audit.Audit(tmp_path / "faux", tmp_path / "autre.key")
    for i in range(5):
        fake.append("config.update", "innocent", "192.0.2.1", {"section": "mail", "n": i})
    log.files()[0].write_text(fake.files()[0].read_text())
    assert not log.verify()["ok"]


def test_audit_detects_removed_files_and_head(log):
    head = log.dir / "head.json"
    saved = head.read_text()
    head.write_text(json.dumps({**json.loads(saved), "n": 3}))
    assert "repère de tête" in log.verify()["errors"][0]["message"]
    head.unlink()
    assert not log.verify()["ok"]
    log.files()[0].unlink()
    assert "a été supprimé" in log.verify()["errors"][0]["message"]


def test_audit_continues_after_truncation_but_keeps_the_gap_visible(log):
    _rewrite(log, lambda x: x[:2])
    log.append("login.ok", "admin")
    result = log.verify()
    assert result["last"]["n"] == 6 and any("n° 3 à 5" in e["message"] for e in result["errors"])


def test_audit_prune_keeps_a_verifiable_chain(tmp_path):
    a = audit.Audit(tmp_path / "audit", tmp_path / "audit.key")
    for month in range(1, 13):
        a.append("login.ok", "admin", now=time.mktime((2026, month, 10, 12, 0, 0, 0, 0, -1)))
    assert a.prune(6, now=time.mktime((2026, 12, 20, 12, 0, 0, 0, 0, -1))) == 5
    result = a.verify()
    assert result["ok"], result["errors"]
    assert result["first"]["n"] == 6 and result["last"]["n"] == 13 and a.prune(6, now=time.mktime((2026, 12, 21, 0, 0, 0, 0, 0, -1))) == 0
    a.files()[0].unlink()                                             # une suppression non prévue, elle, se voit
    assert not a.verify()["ok"]


def test_audit_entries_are_bounded_and_never_hold_secrets(log):
    e = log.append("config.update", "ad min\n<x>", "1" * 200, {"password": "secret!", "note": "a\nb" * 500, "liste": list(range(500))})
    assert e["detail"]["password"] == "(masqué)" and "\n" not in e["detail"]["note"] and len(e["detail"]["note"]) <= 200 and len(e["detail"]["liste"]) == 100
    assert "\n" not in e["actor"] and len(e["ip"]) <= 45
    for bad in ("", "LOGIN", "login", "login.ok; rm", None):
        with pytest.raises(audit.AuditError):
            log.append(bad)
    assert not audit.dispatch(log, "append", {"entries": [{"event": "mauvais"}]})["ok"]


def test_audit_concurrent_writers_keep_the_chain(tmp_path):
    def work():
        a = audit.Audit(tmp_path / "audit", tmp_path / "audit.key")
        for _ in range(20):
            a.append("login.ok", "admin")
    threads = [threading.Thread(target=work) for _ in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    result = audit.Audit(tmp_path / "audit", tmp_path / "audit.key").verify()
    assert result["ok"] and result["count"] == 80


def test_audit_search_filters(log):
    log.append("login.fail", "paul", "198.51.100.7", {"reason": "mot de passe"})
    assert [e["actor"] for e in log.search(event="login")["entries"]] == ["paul"]
    assert log.search(actor="paul")["actors"] == ["admin", "paul"]
    assert len(log.search(text="198.51")["entries"]) == 1 and log.search(limit=2)["truncated"]
    assert log.search(since=time.time() + 5)["entries"] == []


# ------------------------------------------------------------------ mots de passe et TOTP

def test_password_format_is_the_one_of_werkzeug_both_ways():
    assert check_password_hash(acc.hash_password("Été à la plage"), "Été à la plage")
    assert acc.check_password(generate_password_hash("abc def ghi"), "abc def ghi")
    assert acc.check_password(generate_password_hash("abc def ghi", method="pbkdf2:sha256:2000"), "abc def ghi")
    for stored in ("", "x", "scrypt:32768:8:1$sel$zz", "scrypt:1048576:64:9$s$00", "md5$s$00", "pbkdf2:sha256:999999999$s$00", None):
        assert not acc.check_password(stored, "abc def ghi")


@pytest.mark.parametrize("password", ["court", "motdepasse2026!", "azertyuiop12", "abcabcabcabc", "aaaaaaaaaaaaaa", "sophie-2026!!", "x" * 300, "abc\ndefghijklm", ""])
def test_weak_passwords_are_refused(password):
    with pytest.raises(acc.AccountError):
        acc.check_strength(password, "sophie", "Sophie Martin", acc.POLICY)


def test_password_classes_policy():
    acc.check_strength("cheval vert lune", "paul", "", acc.POLICY)
    with pytest.raises(acc.AccountError, match="types de caractères"):
        acc.check_strength("cheval vert lune", "paul", "", {**acc.POLICY, "min_classes": 3})
    acc.check_strength("Cheval vert lune 7", "paul", "", {**acc.POLICY, "min_classes": 4})


def test_totp_matches_rfc_vectors_and_refuses_replay():
    secret = b"12345678901234567890"
    for t, code in ((59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924"), (20000000000, "65353130")):     # RFC 6238, annexe B
        assert acc.hotp(secret, t // 30, 8) == code
    b32 = base64.b32encode(secret).decode()
    now = 1234567890
    code = acc.hotp(secret, now // 30)
    counter = acc.totp_counter(b32, code, 0, now)
    assert counter == now // 30
    assert acc.totp_counter(b32, code, counter, now) is None                       # rejeu
    assert acc.totp_counter(b32, code, 0, now + 45) and acc.totp_counter(b32, code, 0, now + 95) is None      # fenêtre de ± 30 s
    assert acc.totp_counter(b32, "12345", 0, now) is None and acc.totp_counter(b32, "١٢٣٤٥٦", 0, now) is None


# ------------------------------------------------------------------ comptes

def test_migration_from_030_makes_the_existing_account_an_administrator(store):
    result = store.login({"user": "Admin", "password": PASSWORD, "ip": "192.0.2.1"})
    assert result["ok"] and result["user"] == "admin"
    view = json.loads(store.public_path.read_text())
    assert view["accounts"]["admin"]["role"] == "admin"
    text = store.public_path.read_text()
    assert "scrypt" not in text and "secret" not in text and "key" not in text                        # aucun secret dans la vue
    assert oct(store.path.stat().st_mode & 0o777) == "0o600" and oct(store.public_path.stat().st_mode & 0o777) == "0o640"
    assert events(store) == ["account.imported", "login.ok"]


def test_rights_added_by_a_new_version_reach_sessions_already_open(store):
    """La vue écrite par la 0.4.0 ne connaît pas « boxes.write » : l'administrateur resterait sans ce droit jusqu'à sa prochaine connexion."""
    ticket(store)
    view = json.loads(store.public_path.read_text())
    view["roles"]["admin"]["permissions"].remove("boxes.write")
    store.public_path.write_text(json.dumps(view))
    before = store.path.read_bytes()
    assert acc.dispatch(store, "sync", {}) == {"ok": True}
    assert "boxes.write" in json.loads(store.public_path.read_text())["roles"]["admin"]["permissions"]
    assert store.path.read_bytes() == before
    mark = store.public_path.stat().st_ino
    acc.dispatch(store, "sync", {})
    assert store.public_path.stat().st_ino == mark                                          # à jour : rien n'est réécrit
    assert "spambuntu-accounts sync" in (ROOT / "appliance/hooks/post-update.sh").read_text()


def test_a_password_changed_by_an_older_version_is_taken_over(store):
    ticket(store)
    conf = json.loads(store.webui_path.read_text())
    store.webui_path.write_text(json.dumps({**conf, "password_hash": generate_password_hash("mot venu de la 030")}))
    assert store.login({"user": "admin", "password": "mot venu de la 030"})["ok"]
    with pytest.raises(acc.AccountError):
        store.login({"user": "admin", "password": PASSWORD})


def test_webui_json_follows_the_password_and_the_administrator(store):
    tk = ticket(store)
    new = store.self_service({"ticket": tk, "action": "password", "password": PASSWORD, "new": STRONG})
    conf = json.loads(store.webui_path.read_text())
    assert check_password_hash(conf["password_hash"], STRONG) and conf["secret_key"] == "k" * 32
    manage(store, new["ticket"], "create", user="paul", role="admin", password="une autre phrase longue")
    paul = ticket(store, "paul", "une autre phrase longue")
    manage(store, paul, "delete", user="admin")
    conf = json.loads(store.webui_path.read_text())
    assert conf["admin_user"] == "paul" and check_password_hash(conf["password_hash"], "une autre phrase longue")
    with pytest.raises(acc.AccountError):
        store.login({"user": "admin", "password": STRONG})


def test_last_administrator_cannot_disappear(store):
    tk = ticket(store)
    manage(store, tk, "create", user="paul", role="security", password="une autre phrase longue")
    for action, kw in (("update", {"role": "reader"}), ("disable", {}), ("delete", {})):
        with pytest.raises(acc.AccountError):
            manage(store, tk, action, user="admin", **kw)
    assert json.loads(store.public_path.read_text())["accounts"]["admin"]["role"] == "admin"
    assert "account.update" not in events(store)                                   # un refus ne laisse pas de trace trompeuse


def test_actions_need_a_valid_ticket_and_the_right(store):
    tk = ticket(store)
    manage(store, tk, "create", user="paul", role="support", password="une autre phrase longue")
    paul = ticket(store, "paul", "une autre phrase longue")
    with pytest.raises(acc.AccountError, match="pas le droit"):
        manage(store, paul, "create", user="eve", role="reader")
    for bad in ("", "x.y", tk[:-2] + "00", None, paul.split(".")[0] + "." + tk.split(".")[1]):
        with pytest.raises(acc.AccountError):
            manage(store, bad, "create", user="eve", role="reader")
    with pytest.raises(acc.AccountError):                                          # un ticket expire
        store.manage({"ticket": tk, "action": "enable", "user": "paul"}, now=time.time() + 90000)
    with pytest.raises(acc.AccountError):                                          # un défi de second facteur n'est pas un ticket
        with store.open() as data:
            challenge = store._sign(data, "code", {"u": "admin", "g": data["accounts"]["admin"]["gen"], "x": int(time.time() + 60)})
        manage(store, challenge, "enable", user="paul")
    manage(store, tk, "reset", user="paul")
    with pytest.raises(acc.AccountError):                                          # le ticket meurt avec l'ancien mot de passe
        store.self_service({"ticket": paul, "action": "profile", "name": "Paul"})


def test_a_role_cannot_give_more_than_the_actor_has(store):
    tk = ticket(store)
    role = manage(store, tk, "role_save", name="Gestion des comptes", permissions=["admin.users", "dashboard.read"])["role"]
    manage(store, tk, "create", user="rh", role=role, password="une autre phrase longue")
    rh = ticket(store, "rh", "une autre phrase longue")
    for action, kw in (("create", {"user": "eve", "role": "admin"}), ("update", {"user": "rh", "role": "admin"}), ("reset", {"user": "admin"}),
                       ("totp_reset", {"user": "admin"}), ("delete", {"user": "admin"}), ("role_save", {"name": "x", "permissions": ["config.write"]})):
        with pytest.raises(acc.AccountError):
            manage(store, rh, action, **kw)
    assert manage(store, rh, "create", user="eve", role=role)["password"]


def test_password_history_policy_and_provisional_password(store):
    tk = ticket(store)
    given = manage(store, tk, "create", user="paul", role="reader")["password"]
    assert json.loads(store.public_path.read_text())["accounts"]["paul"]["must_change"]
    paul = ticket(store, "paul", given)
    with pytest.raises(acc.AccountError, match="incorrect"):
        store.self_service({"ticket": paul, "action": "password", "password": "faux", "new": STRONG})
    with pytest.raises(acc.AccountError, match="déjà été utilisé"):
        store.self_service({"ticket": paul, "action": "password", "password": given, "new": given})
    done = store.self_service({"ticket": paul, "action": "password", "password": given, "new": STRONG})
    assert not json.loads(store.public_path.read_text())["accounts"]["paul"]["must_change"]
    with pytest.raises(acc.AccountError, match="déjà été utilisé"):
        store.self_service({"ticket": done["ticket"], "action": "password", "password": STRONG, "new": given})


@pytest.mark.parametrize("raw", [{"min_length": 4}, {"session_hours": "x"}, {"require_totp": "oui"}, {"allowed_networks": ["pas un réseau"]},
                                 {"max_age_days": 5}, {"inconnu": 1}, {"allowed_networks": ["10.0.0.0/8"]}])
def test_policy_is_validated_and_never_locks_its_author_out(store, raw):
    with pytest.raises(acc.AccountError):
        manage(store, ticket(store), "policy", policy=raw)                       # dernière ligne : 192.0.2.1 n'est pas dans 10.0.0.0/8


@pytest.mark.parametrize("raw", [{"user": "../x"}, {"user": "a b"}, {"user": "admin"}, {"user": "x" * 40}, {"user": "paul", "role": "dieu"}, {"user": "paul", "email": "x"},
                                 {"user": "paul", "name": "<script>"}, {"user": "paul", "password": "court"}, {"user": ""}])
def test_bad_accounts_are_refused(store, raw):
    with pytest.raises(acc.AccountError):
        manage(store, ticket(store), "create", **{"role": "reader", **raw})


def test_totp_enrolment_login_replay_and_recovery(store):
    tk, now = ticket(store), time.time()
    secret = store.self_service({"ticket": tk, "action": "totp_begin"})["secret"]
    assert store.self_service({"ticket": tk, "action": "totp_begin"})["secret"] == secret
    with pytest.raises(acc.AccountError):
        store.self_service({"ticket": tk, "action": "totp_confirm", "code": "000000"}, now)
    codes = store.self_service({"ticket": tk, "action": "totp_confirm", "code": totp(secret, now)}, now)["codes"]
    assert len(set(codes)) == 10 and codes[0] not in store.path.read_text()
    step = store.login({"user": "admin", "password": PASSWORD}, now)
    assert step["step"] == "code" and "ticket" not in step
    with pytest.raises(acc.AccountError, match="déjà utilisé"):                    # le code de l'activation ne ressert pas
        store.code({"challenge": step["challenge"], "code": totp(secret, now)}, now)
    later = now + 31
    assert store.code({"challenge": step["challenge"], "code": totp(secret, later)}, later)["ticket"]
    with pytest.raises(acc.AccountError):
        store.code({"challenge": step["challenge"], "code": totp(secret, later)}, later)
    assert store.code({"challenge": step["challenge"], "code": codes[3].upper().replace("-", " ")}, later)["ticket"]
    with pytest.raises(acc.AccountError):                                          # un code de secours ne sert qu'une fois
        store.code({"challenge": step["challenge"], "code": codes[3]}, later)
    with pytest.raises(acc.AccountError):                                          # le défi expire
        store.code({"challenge": step["challenge"], "code": codes[4]}, now + 400)
    assert json.loads(store.public_path.read_text())["accounts"]["admin"]["recovery_left"] == 9


def test_corrupted_accounts_file_gives_a_clear_error(store):
    ticket(store)
    store.path.write_text("{")
    assert "spambuntu-passwd" in acc.dispatch(store, "login", {"user": "admin", "password": PASSWORD})["error"]


# ------------------------------------------------------------------ spambuntu-passwd

def passwd(etc, *args, stdin=None):
    return subprocess.run([sys.executable, str(ROOT / "appliance/bin/spambuntu-passwd"), *args], capture_output=True, text=True, input=stdin,
                          env={"PATH": "/usr/bin:/bin", "SPAMBUNTU_WEBUI_CONF": str(etc / "webui.json")})


def test_passwd_rescues_password_totp_role_and_network(store, tmp_path):
    tk, now = ticket(store), time.time()
    secret = store.self_service({"ticket": tk, "action": "totp_begin"})["secret"]
    store.self_service({"ticket": tk, "action": "totp_confirm", "code": totp(secret, now)}, now)
    manage(store, tk, "policy", policy={"allowed_networks": ["192.0.2.0/24"]})
    r = passwd(tmp_path, "--disable-totp", "--allow-all-networks")
    assert r.returncode == 0, r.stderr
    done = store.login({"user": "admin", "password": PASSWORD})                    # le mot de passe n'a pas bougé
    assert done["step"] == "done"
    with pytest.raises(acc.AccountError):                                          # les sessions d'avant sont mortes
        manage(store, tk, "policy", policy={})
    assert json.loads(store.public_path.read_text())["policy"]["allowed_networks"] == []
    r = passwd(tmp_path, "--random", "--user", "secours")
    password = re.search(r"Mot de passe .*: (\S+)", r.stdout).group(1)
    assert store.login({"user": "secours", "password": password})["ok"]
    assert "admin " in passwd(tmp_path, "--list").stdout and "secours" in passwd(tmp_path, "--list").stdout
    assert events(store).count("account.rescue") == 2 and store.audit.verify()["ok"]


def test_passwd_restarts_from_a_broken_accounts_file(store, tmp_path):
    ticket(store)
    store.path.write_text("{")
    assert passwd(tmp_path, "--random").returncode == 1
    r = passwd(tmp_path, "--random", "--reset-accounts")
    assert r.returncode == 0, r.stderr
    password = re.search(r"Mot de passe .*: (\S+)", r.stdout).group(1)
    assert store.login({"user": "admin", "password": password})["ok"]
    assert list(tmp_path.glob("secrets/accounts-*.json"))


# ------------------------------------------------------------------ console : connexion, sessions, blocages

def account(web, user, role, password="une autre phrase longue"):  # noqa: F811
    """Crée un compte par l'API du magasin et renvoie un navigateur connecté : (client, jeton CSRF)."""
    run = web.app.config["ACCOUNTS_RUNNER"]
    tk = run("login", {"user": "admin", "password": PASSWORD})["ticket"]
    made = run("manage", {"ticket": tk, "action": "create", "user": user, "role": role, "password": password})
    assert made["ok"], made
    client = web.app.test_client()
    assert login(client, password, user).status_code == 302
    return client, csrf(client, "/compte")


def test_session_is_closed_everywhere_when_the_account_changes(auth):  # noqa: F811
    other = auth.app.test_client()
    login(other)
    r = auth.client.post("/compte/mot-de-passe", data={"csrf_token": auth.token, "password": PASSWORD, "new": STRONG, "again": STRONG})
    assert r.status_code == 302
    assert auth.client.get("/").status_code == 200                                 # la session qui a changé le mot de passe reste ouverte
    assert other.get("/").headers["Location"].startswith("/login")
    assert "expiré ou a été fermée" in other.get("/login").get_data(as_text=True)
    assert login(other).status_code == 401 and login(other, STRONG).status_code == 302


def test_a_stolen_cookie_dies_with_logout(auth):  # noqa: F811
    cookie = auth.client.get_cookie("session").value
    auth.client.post("/logout", data={"csrf_token": auth.token})
    thief = auth.app.test_client()
    thief.set_cookie("session", cookie)
    assert thief.get("/").status_code == 302


def test_idle_and_maximum_duration(auth, monkeypatch):  # noqa: F811
    real = time.time()
    monkeypatch.setattr(access.time, "time", lambda: real + 3500)
    assert auth.client.get("/").status_code == 200
    monkeypatch.setattr(access.time, "time", lambda: real + 3500 + 3700)
    assert auth.client.get("/").status_code == 302


def test_remote_session_close(auth):  # noqa: F811
    paul, _ = account(auth, "paul", "reader")
    page = auth.client.get("/administrateurs/sessions").get_data(as_text=True)
    ident = re.search(r'paul</a>.*?name="id" value="([0-9a-f]{64})"', page, re.S).group(1)
    assert auth.client.post("/administrateurs/sessions", data={"csrf_token": auth.token, "id": ident}).status_code == 302
    assert paul.get("/").status_code == 302


def test_a_user_cannot_close_the_session_of_another(auth):  # noqa: F811
    paul, token = account(auth, "paul", "reader")
    ident = auth.app.extensions["spambuntu"].access.sessions(acc.POLICY, auth.app.extensions["spambuntu"].view.get(), "admin")[0]["id"]
    paul.post("/compte/sessions", data={"csrf_token": token, "id": ident})
    assert auth.client.get("/").status_code == 200


def test_progressive_lockout_is_shared_between_processes(web, tmp_path):  # noqa: F811
    second = webapp.create_app(str(tmp_path / "webui.json")).test_client()            # un autre processus gunicorn : même base, autre mémoire
    for i in range(webapp.LOGIN_MAX_FAILURES):
        assert login(web.client if i % 2 else second, "mauvais").status_code == 401
    assert login(second).status_code == 429 and login(web.client).status_code == 429
    state, now = access.ConsoleState(tmp_path / "console" / "console.db"), time.time()
    assert 0 < state.blocked("127.0.0.1", now=now) <= 60 and state.blocked("127.0.0.1", now=now + 61) == 0
    waits = []
    for step in range(1, 5):
        waits.append(max(state.fail("127.0.0.1", now=now + step * 4000) for _ in range(8)))
    assert waits == [300, 900, 3600, 3600]


def test_account_lockout_spares_known_addresses(tmp_path):
    state = access.ConsoleState(tmp_path / "c.db")
    state.open_session("admin", 1, "t", "192.0.2.10", "")
    for i in range(access.MAX_USER_FAILURES):
        state.fail(f"198.51.100.{i}", "admin")
    assert state.blocked("203.0.113.9", "admin") > 0 and state.blocked("192.0.2.10", "admin") == 0
    for i in range(8):
        state.fail(f"2001:db8:1:1::{i}", "")
    assert state.blocked("2001:db8:1:1::ffff") > 0 and state.blocked("2001:db8:1:2::1") == 0        # une IPv6 compte pour son /64
    (tmp_path / "unlock").touch()                                                  # spambuntu-passwd lève les blocages
    assert state.blocked("203.0.113.9", "admin") == 0 and not (tmp_path / "unlock").exists()


def test_totp_login_through_the_console(auth):  # noqa: F811
    pytest.importorskip("flask")
    page = auth.client.get("/compte/double-authentification").get_data(as_text=True)
    secret = re.search(r'secret-key">([A-Z2-7 ]+)<', page).group(1).replace(" ", "")
    done = auth.client.post("/compte/double-authentification", data={"csrf_token": auth.token, "code": totp(secret)}).get_data(as_text=True)
    codes = re.findall(r"<li>([a-z2-7]{4}(?:-[a-z2-7]{4}){3})</li>", done)
    assert len(codes) == 10
    c = auth.app.test_client()
    assert login(c).headers["Location"] == "/login"
    assert c.get("/").status_code == 302                                           # le mot de passe seul n'ouvre rien
    token = csrf(c)
    assert "Code de votre application" in c.get("/login").get_data(as_text=True)
    assert c.post("/login", data={"csrf_token": token, "step": "code", "code": "000000"}).status_code == 401
    assert c.post("/login", data={"csrf_token": token, "step": "code", "code": totp(secret)}).status_code == 401       # déjà utilisé à l'activation
    assert c.post("/login", data={"csrf_token": token, "step": "code", "code": codes[0]}).status_code == 302
    assert c.get("/").status_code == 200


def test_pending_code_allows_few_tries(auth, tmp_path):  # noqa: F811
    state = access.ConsoleState(tmp_path / "c.db")
    ident = state.begin("admin", "defi")
    assert [bool(state.pending(ident, use=True)) for _ in range(access.PENDING_TRIES + 1)] == [True] * access.PENDING_TRIES + [False]
    assert state.pending(state.begin("admin", "defi", now=time.time() - 400)) is None


def test_mandatory_totp_and_provisional_password_block_everything_else(auth):  # noqa: F811
    run = auth.app.config["ACCOUNTS_RUNNER"]
    tk = run("login", {"user": "admin", "password": PASSWORD})["ticket"]
    given = run("manage", {"ticket": tk, "action": "create", "user": "paul", "role": "reader"})["password"]
    paul = auth.app.test_client()
    assert login(paul, given, "paul").headers["Location"] == "/compte"
    assert paul.get("/").headers["Location"] == "/compte" and paul.get("/api/update/status").status_code == 403
    token = csrf(paul, "/compte")
    paul.post("/compte/mot-de-passe", data={"csrf_token": token, "password": given, "new": STRONG, "again": STRONG})
    assert paul.get("/").status_code == 200
    assert auth.client.post("/administrateurs/acces", data={"csrf_token": auth.token, **{k: v for k, v in acc.POLICY.items() if k in acc.POLICY_LIMITS},
                                                            "require_totp": "on"}).status_code == 302
    assert paul.get("/quarantaine").headers["Location"] == "/compte" and auth.client.get("/").headers["Location"] == "/compte"
    assert "obligatoire" in paul.get("/compte").get_data(as_text=True)


def test_network_restriction_covers_console_but_not_personal_links_nor_health(auth):  # noqa: F811
    run = auth.app.config["ACCOUNTS_RUNNER"]
    tk = run("login", {"user": "admin", "password": PASSWORD})["ticket"]
    assert run("manage", {"ticket": tk, "action": "policy", "policy": {"allowed_networks": ["192.0.2.0/24"]}, "ip": "192.0.2.4"})["ok"]
    outside = {"REMOTE_ADDR": "198.51.100.9"}
    for path in ("/login", "/", "/administrateurs", "/compte"):
        assert auth.client.get(path, environ_overrides=outside).status_code == 403, path
    assert auth.client.get("/api/update/status", environ_overrides=outside).status_code == 403
    assert auth.client.get("/healthz", environ_overrides=outside).status_code == 200
    assert auth.client.get("/digest/x.y", environ_overrides=outside).status_code == 400
    assert auth.app.test_client().get("/login", environ_overrides={"REMOTE_ADDR": "192.0.2.77"}).status_code == 200
    assert auth.app.test_client().get("/login", environ_overrides={"REMOTE_ADDR": "::ffff:192.0.2.77"}).status_code == 200


@pytest.mark.parametrize("wanted, target", [("/journal?q=a", "/journal?q=a"), ("//evil.test", "/"), ("https://evil.test", "/"), ("/\\evil.test", "/"), ("", "/"),
                                            ("/\t/evil.test", "/"), ("/\t\\evil.test", "/"), ("/\r/evil.test", "/"), ("/\n/evil.test", "/")])
def test_return_to_the_requested_page_stays_on_the_console(web, wanted, target):  # noqa: F811
    web.client.get("/login", query_string={"suite": wanted})
    assert login(web.client).headers["Location"] == target


# ------------------------------------------------------------------ rôles : chaque page, chaque action, requêtes forgées comprises

def sample(rule):
    values = {"user": "admin", "rule_id": "inbound_spam", "queue_id": "ABCDEF123", "action": "release", "unit": "rspamd.service"}
    rule = re.sub(r"<any\((\w+)[^)]*\):\w+>", r"\1", rule)
    return re.sub(r"<(?:(\w+):)?(\w+)>", lambda m: "1" if m.group(1) == "int" else values.get(m.group(2), "x"), rule)


@pytest.mark.parametrize("role", list(acc.ROLES))
def test_every_view_follows_the_role(auth, role):  # noqa: F811
    auth.app.config["TOOL_RUNNER"] = lambda *a, **k: {"ok": False, "error": "essai"}
    auth.app.config["QUARANTINE_RUNNER"] = lambda args: {"ok": False, "error": "essai"}
    client, _ = account(auth, "essai", role)
    rights = set(acc.ROLES[role][2]) | acc.ALWAYS
    count = 0
    for rule in auth.app.url_map.iter_rules():
        view = auth.app.view_functions[rule.endpoint]
        permission = getattr(view, "permission", None)
        if permission is None or getattr(view, "api_token", False):
            continue
        for method in rule.methods & {"GET", "POST"}:
            if permission in rights and method == "POST":
                continue                                                           # les actions permises ont leurs propres tests
            headers = {"X-CSRF-Token": csrf(client, "/compte")}
            r = client.open(sample(rule.rule), method=method, headers=headers)
            count += 1
            if permission in rights:
                assert r.status_code != 403, (role, method, rule.rule)
            else:
                assert r.status_code == 403, (role, method, rule.rule, r.status_code)
    assert count > 20
    html = client.get("/compte").get_data(as_text=True)
    for item in auth.app.extensions["spambuntu"]._nav:
        if item.when is not None:                                                  # rubrique d'un nœud Boîtes, aucun n'est appairé ici (test_webui_noeuds.py)
            continue
        assert (f">{item.label.replace(chr(39), '&#39;')}</a>" in html) == (item.permission in rights), (role, item.label)


def test_support_cannot_touch_dangerous_messages(auth):  # noqa: F811
    calls = []

    def runner(args):
        calls.append(args)
        if args[0] == "show":
            return {"ok": True, "message": {"class": "admin" if args[1].startswith("DANGER") else "user"}}
        if args[0] == "release" and args[1].startswith("DANGER") and "--confirm-danger" not in args:
            return {"ok": False, "error": "confirmation nécessaire"}
        return {"ok": True, "message": "fait"}
    auth.app.config["QUARANTINE_RUNNER"] = runner
    client, token = account(auth, "aide", "support")
    client.post("/quarantaine/release", data={"csrf_token": token, "queue_id": "DANGER1", "confirm": "on"})
    client.post("/quarantaine/release", data={"csrf_token": token, "queue_id": "DANGER1"})
    client.post("/quarantaine/delete", data={"csrf_token": token, "queue_id": "DANGER1"})
    client.post("/quarantaine/lot", data={"csrf_token": token, "queue_id": ["DANGER1", "ORDINAIRE2"], "action": "delete"})
    assert [a for a in calls if a[0] != "show"] == [["release", "DANGER1", "--actor", "aide"], ["delete", "ORDINAIRE2", "--actor", "aide"]]
    auth.client.post("/quarantaine/release", data={"csrf_token": auth.token, "queue_id": "DANGER1", "confirm": "on"})
    assert calls[-1] == ["release", "DANGER1", "--actor", "admin", "--confirm-danger"]


def trail(web):  # noqa: F811
    return [(e["event"], e["actor"], e["detail"]) for e in web.app.config["AUDIT_RUNNER"]("list", {})["entries"]]


def test_every_action_is_audited_even_without_a_call(auth):  # noqa: F811
    auth.app.config["QUARANTINE_RUNNER"] = lambda args: {"ok": True, "message": "fait"}
    auth.client.post("/quarantaine/lot", data={"csrf_token": auth.token, "queue_id": ["AAAAAA1", "AAAAAA2"], "action": "delete", "learn": "1"})
    event, actor, detail = trail(auth)[0]
    assert (event, actor, detail["ids"]) == ("quarantine.delete", "admin", ["AAAAAA1", "AAAAAA2"])
    auth.client.post("/api/update/check", headers=auth.headers)
    assert trail(auth)[0][0] == "console.action" and trail(auth)[0][2]["page"] == "api_check"
    reader, token = account(auth, "paul", "reader")
    reader.post("/regles/nouvelle", data={"csrf_token": token})
    assert trail(auth)[0][:2] == ("access.denied", "paul")


def test_configuration_changes_name_the_fields_but_not_the_values(auth, tmp_path):  # noqa: F811
    from test_mail import FORM
    auth.app.config.update(MAIL_CONF=str(tmp_path / "mail.json"), MAIL_STATE=str(tmp_path / "mailstate"))
    (tmp_path / "mailstate" / "user").mkdir(parents=True)
    auth.client.post("/messagerie", data={**FORM, "reject": "17", "csrf_token": auth.token})
    event, _, detail = trail(auth)[0]
    assert event == "config.update" and "thresholds.reject" in detail["fields"] and "domains" in detail["fields"] and "17" not in json.dumps(detail)


def test_changed_fields_describe_lists_of_rules():
    old = {"rules": [{"id": "a", "x": 1}, {"id": "b"}], "n": 1}
    assert webkit.changed_fields(old, {"rules": [{"id": "a", "x": 2}, {"id": "c"}], "n": 1}) == ["rules : ajouté c", "rules : supprimé b", "rules : modifié a"]
    assert webkit.changed_fields(old, {"rules": [{"id": "b"}, {"id": "a", "x": 1}], "n": 1}) == ["rules : ordre modifié"]


def test_audit_page_shows_alteration_and_exports_safe_csv(auth, tmp_path):  # noqa: F811
    login(auth.app.test_client(), "faux", "=cmd")
    assert "Journal intact" in auth.client.get("/audit").get_data(as_text=True)
    text = auth.client.get("/audit/export.csv").get_data(as_text=True)
    assert text.startswith("\ufeffnumero;") and "\n=" not in text and ";=" not in text
    path = next((tmp_path / "audit").glob("*.jsonl"))
    path.write_text(path.read_text().replace('"actor": "admin"', '"actor": "paul"', 1))
    page = auth.client.get("/audit").get_data(as_text=True)
    assert "Le journal a été altéré" in page and "a été modifié" in page


# ------------------------------------------------------------------ API en lecture

def test_api_tokens_are_limited_read_only_and_revocable(auth):  # noqa: F811
    auth.app.config["STATS_RUNNER"] = lambda args: {"ok": True, "hours": 24, "total": 3, "counts": {}} if args[0] == "summary" else {"ok": True, "records": [
        {"ts": 5, "sender": "a@x.test", "rcpts": ["m@exemple.fr"], "ip": "192.0.2.1", "qid": "A1", "class_scores": {"phish": 90}}, {"ts": 6, "sender": "", "rcpts": [], "ip": "", "qid": "", "class_scores": {"spam": 99}}]}
    page = auth.client.post("/administrateurs/jetons", data={"csrf_token": auth.token, "name": "Zabbix", "days": "30", "permissions": ["dashboard.read"]}).get_data(as_text=True)
    token = re.search(r"spb_[A-Za-z0-9_-]+", page).group(0)
    assert token not in auth.client.get("/administrateurs/jetons").get_data(as_text=True)
    api, headers = auth.app.test_client(), {"Authorization": f"Bearer {token}"}
    assert api.get("/api/v1/stats", headers=headers).get_json()["total"] == 3
    threats = api.get("/api/v1/threats?hours=999999", headers=headers).get_json()
    assert threats["counts"]["phish"] == 2 and len(threats["threats"]) == 2 and threats["hours"] == 336
    assert api.get("/api/v1/status", headers=headers).status_code == 403
    assert api.get("/", headers=headers).status_code == 302 and api.get("/api/update/status", headers=headers).status_code == 401      # un jeton n'ouvre pas la console
    for bad in ({}, {"Authorization": token}, {"Authorization": "Bearer spb_" + "x" * 43}, {"Authorization": "Basic YTpi"}):
        assert api.get("/api/v1/stats", headers=bad).status_code == 401
    assert auth.client.get("/api/v1/stats").status_code == 401                     # ni une session à la place d'un jeton
    ident = next(iter(auth.app.extensions["spambuntu"].view.get()["tokens"]))
    assert "127.0.0.1" in auth.client.get("/administrateurs/jetons").get_data(as_text=True)
    auth.client.post("/administrateurs/jetons/supprimer", data={"csrf_token": auth.token, "id": ident})
    assert api.get("/api/v1/stats", headers=headers).status_code == 401


def test_api_rate_limit_and_expiry(tmp_path):
    state = access.ConsoleState(tmp_path / "c.db")
    assert [state.count_call("a", 2, now=1000) for _ in range(3)] == [True, True, False]
    assert state.count_call("b", 2, now=1000) and state.count_call("a", 2, now=1060)


@pytest.mark.parametrize("raw", [{"permissions": ["config.write"]}, {"permissions": []}, {"permissions": ["admin.users"]}, {"name": ""}, {"days": "-1"}, {"days": "x"}])
def test_api_token_limits(store, raw):
    with pytest.raises(acc.AccountError):
        manage(store, ticket(store), "token_create", **{"name": "z", "days": "0", "permissions": ["system.read"], **raw})


# ------------------------------------------------------------------ affichage selon le rôle

def test_forbidden_forms_are_inactive_and_forbidden_links_hidden(auth):  # noqa: F811
    auth.app.config["QUARANTINE_RUNNER"] = lambda args: {"ok": True, "messages": [{"id": "AAAAAAA1", "class": "user", "recipients": ["m@exemple.fr"], "arrived": 1, "score": 6.0, "subject": "x"}]}
    reader, _ = account(auth, "paul", "reader")
    page = reader.get("/messagerie").get_data(as_text=True)
    assert '<fieldset class="readonly" disabled>' in page and "Votre rôle permet de consulter cette page" in page
    rules = reader.get("/regles").get_data(as_text=True)
    assert not re.search(r'href="/regles/nouvelle"(?![^>]* hidden>)', rules) and not re.search(r'href="/quarantaine"[^>]* hidden>', rules)
    assert 'class="readonly" disabled' in reader.get("/quarantaine?vue=tout").get_data(as_text=True)
    assert 'action="/logout">\n        <input' in page                                       # sa déconnexion reste possible
    for path in ("/messagerie", "/regles", "/quarantaine", "/compte"):
        assert "readonly" not in auth.client.get(path).get_data(as_text=True)
    support, _ = account(auth, "aide", "support")
    assert "readonly" not in support.get("/quarantaine?vue=tout").get_data(as_text=True)


def test_role_filter_leaves_unknown_addresses_alone(auth):  # noqa: F811
    import rolefilter
    page = ('<a href="https://ailleurs.test/x">a</a><a href="/inconnu">b</a><a name="c">c</a><form action="/messagerie" method="get">d</form>'
            '<form class="x" action="/messagerie" method="POST"><input type="hidden" name="z"><button>e</button></form>')
    out = rolefilter.adapt(auth.app, lambda p: False, page)
    assert out.count("hidden>") == 0 and out.count("<fieldset") == 1 and "consulter cette page" not in out


def test_every_event_named_by_the_console_is_accepted_by_the_audit_log():
    """Un nom mal formé est refusé par root, et l'action ne laisse alors aucune trace."""
    import re
    from pathlib import Path
    import spambuntu_audit
    pages = [p for p in (Path(__file__).resolve().parents[1] / "appliance/webui").rglob("*.py")]
    names = {n for p in pages for n in re.findall(r"""\baudit\(\s*"([^"{]+)"\s*[,)]""", p.read_text(encoding="utf-8"))}
    assert len(names) > 40 and not [n for n in names if not spambuntu_audit.EVENT_RE.fullmatch(n)]
