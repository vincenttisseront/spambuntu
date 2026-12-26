"""Mises à jour sans version publiée : suivre une branche du dépôt, choisir la source, copie signée pour les workers."""
import base64
import http.server
import io
import json
import subprocess
import tarfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

import spambuntu_update as upd
from test_webui import auth, csrf, post, web  # noqa: F401  (fixtures)


def on_branch(env, branch="main"):
    env.extra_conf.update(source="branch", branch=branch)
    return env


# ------------------------------------------------------------------ noms et numéros

def test_branch_versions_sort_between_published_ones():
    def v(base, when, sha="f620152af7a31e2a18058faa4d6771732ac380ae"):
        return upd.branch_version(base, datetime.fromisoformat(when).replace(tzinfo=timezone.utc), sha)
    order = ["0.4.0-rc.1", v("0.4.0-rc.1", "2026-12-25T19:14:52"), v("0.4.0-rc.1", "2026-12-26T08:00:00", "0" * 40), "0.4.0-rc.2", "0.4.0", v("0.4.0", "2026-12-27T08:00:00"), "0.4.1"]
    assert order[1] == "0.4.0-rc.1.dev.20261225191452.gf620152" and order[5].startswith("0.4.1-dev.20261227080000.g")
    assert sorted(order, key=upd.version_key) == order
    assert upd.version_label(order[1]) == "0.4.0-rc.1, modification f620152" and upd.version_label(order[5]) == "0.4.0, modification f620152" and upd.version_label("0.4.0") == "0.4.0"
    with pytest.raises(upd.UpdateError):
        v("n'importe quoi", "2026-12-25T19:14:52")


def test_branch_names():
    for good in ("main", "feat/0.4.0", "v2_x", "a"):
        assert upd.valid_branch(good)
    for bad in ("", "../x", "a..b", "/main", "main/", "a//b", "x.lock", "a b", "main\n", "-x", "a?b", "é", "x" * 200, None, 3, "refs/pull/1/.head"):
        assert not upd.valid_branch(bad)


# ------------------------------------------------------------------ recherche et installation

def test_each_commit_is_offered_then_installed(env):
    on_branch(env)
    first = env.github.push("main", "Premier", when="2026-12-25T10:00:00Z")
    result = upd.check(env.cfg())
    assert result["update_available"] and result["latest"]["commit"] == first and result["latest"]["kind"] == "branch"
    assert env.apply() == 0
    assert env.current() == f"0.4.0-rc.1.dev.20261225100000.g{first[:7]}" and env.status()["state"] == "success"
    manifest = json.loads((env.opt / "current/manifest.json").read_text())
    assert manifest["commit"] == first and manifest["branch"] == "main"
    assert not (env.opt / "current/tests").exists()                                 # seul le code de l'appliance est installé
    assert "Code non signé" in env.log.read_text()
    assert upd.check(env.cfg())["update_available"] is False

    env.github.push("main", "Deuxième", when="2026-12-25T11:00:00Z")
    third = env.github.push("main", "Troisième <b>x</b>\x07", when="2026-12-25T12:00:00Z")
    result = upd.check(env.cfg())
    assert result["update_available"] and [c["title"] for c in result["changes"]["commits"]] == ["Troisième <b>x</b> ", "Deuxième"] and result["changes"]["complete"]
    assert env.apply() == 0 and env.current().endswith(third[:7])
    assert env.previous().endswith(first[:7])


def test_going_back_to_an_older_commit_is_an_update_too(env):
    on_branch(env)
    old = env.github.push("main", "Bon", when="2026-12-25T10:00:00Z")
    env.github.push("main", "Mauvais", when="2026-12-25T11:00:00Z")
    assert env.apply() == 0
    env.github.branches["main"].pop(0)                                               # « git push --force » vers le commit précédent
    assert upd.check(env.cfg())["update_available"]
    assert env.apply() == 0 and env.current().endswith(old[:7])


def test_what_is_installed_is_what_was_shown(env):
    on_branch(env)
    env.github.push("main", "Vu par l'administrateur", when="2026-12-25T10:00:00Z")
    shown = upd.check(env.cfg())["latest"]["version"]
    env.github.push("main", "Poussé entre-temps", when="2026-12-25T10:05:00Z")
    assert env.apply(requested=shown) == 1
    assert "a changé depuis la recherche" in env.status()["message"] and env.current() == "0.1.0"


def test_archive_of_another_commit_or_without_spambuntu_is_refused(env):
    on_branch(env)
    env.github.push("main", comment="0" * 40)
    assert env.apply() == 1 and "autre commit" in env.status()["message"]
    env.github.push("main", "b", files={"appliance/hooks/pre-update.sh": None})
    assert env.apply() == 1 and "pre-update.sh" in env.status()["message"]
    env.github.push("main", "c", files={k: None for k in ("appliance/install.sh", "appliance/updater/spambuntu_update.py", "appliance/hooks/pre-update.sh", "appliance/hooks/post-update.sh")})
    assert env.apply() == 1 and "appliance" in env.status()["message"]
    env.github.push("main", "d", archive=b"pas une archive")
    assert env.apply() == 1 and "illisible" in env.status()["message"]
    env.github.push("main", "e", version="$(reboot)")
    assert env.apply() == 1 and "VERSION" in env.status()["message"]
    assert env.current() == "0.1.0" and env.release_dirs() == ["0.1.0"]


def test_broken_commit_rolls_back(env, monkeypatch):
    on_branch(env)
    env.github.push("main")
    monkeypatch.setenv("TEST_FAIL_HOOK", "post")
    assert env.apply() == 1 and env.status()["state"] == "rolled_back" and env.current() == "0.1.0"


def test_the_public_key_is_not_needed_for_a_branch_but_still_is_for_releases(env):
    env.pubkey.unlink()
    env.publish("0.2.0")
    assert env.apply() == 1 and "Clé publique" in env.status()["message"]
    on_branch(env).github.push("main")
    assert env.apply() == 0


def test_a_previous_search_never_leaks_into_another_source(env):
    env.publish("9.0.0")
    assert upd.check(env.cfg())["update_available"]
    on_branch(env)
    shown = upd.read_check(env.cfg())
    assert shown["latest"] is None and not shown["update_available"] and shown["checked_at"] is None
    env.github.push("main")
    assert upd.check(env.cfg())["update_available"]
    assert not upd.read_check(env.cfg(branch="autre"))["update_available"]
    assert not upd.read_check(env.cfg(source="releases"))["update_available"]


def test_unencrypted_redirection_is_refused():
    handler = upd._DropAuthOnCrossHostRedirect()
    request = upd.urllib.request.Request("https://api.github.com/x")
    with pytest.raises(upd.urllib.error.URLError):
        handler.redirect_request(request, None, 302, "", {}, "http://ailleurs.example/x")


# ------------------------------------------------------------------ choix de la source

def test_choosing_a_source_keeps_the_rest_of_the_file(env):
    env.github.push("feat/x")
    path = env.write_conf(token="secret-du-depot")
    path.write_text("# commentaire : source = rien\n" + path.read_text())
    path.chmod(0o640)
    assert upd.main(["--conf", str(path), "source", "branch", "--branch", "feat/x"]) == 0
    text, cfg = path.read_text(), upd.Config.load(str(path))
    assert (cfg.source, cfg.branch, cfg.token, cfg.repo) == ("branch", "feat/x", "secret-du-depot", "o/r")
    assert "# commentaire : source = rien" in text and text.count("\nsource = ") == 1 and path.stat().st_mode & 0o777 == 0o640
    assert upd.main(["--conf", str(path), "source", "branch", "--branch", "absente"]) == 1             # rien n'est écrit
    assert path.read_text() == text
    assert upd.main(["--conf", str(path), "source", "releases", "--channel", "beta"]) == 0
    cfg = upd.Config.load(str(path))
    assert (cfg.source, cfg.channel, cfg.branch) == ("releases", "beta", "feat/x") and path.read_text().count("\nsource = ") == 1


@pytest.fixture
def accounts_store(monkeypatch):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "appliance/admin"))
    import spambuntu_accounts as accounts

    class Store:
        def open(self):
            import contextlib
            return contextlib.nullcontext({})

        def _verify(self, data, kind, token, now):
            if kind != "ticket" or token not in ("ticket-admin", "ticket-securite"):
                raise accounts.AccountError("Session expirée : reconnectez-vous")
            return {"u": token.split("-")[1]}

        def permissions_of(self, data, user):
            return {"admin.users", "system.write"} if user == "admin" else {"system.write"}

        def _log(self, event, actor, ip, **detail):
            logged.append((event, actor, ip, detail))
    logged = Store.logged = []
    monkeypatch.setattr(accounts, "Store", Store)
    return Store


def test_the_console_cannot_change_the_source_without_an_administrator(env, accounts_store):
    env.github.push("main")
    path = env.write_conf()

    def ask(**payload):
        return upd.source_request(upd.Config.load(str(path)), path, json.dumps({"source": "branch", "branch": "main", "channel": "stable", **payload}))
    for ticket in (None, "", "forge", 3, ["x"]):
        with pytest.raises(upd.UpdateError):
            ask(ticket=ticket)
    with pytest.raises(upd.UpdateError, match="administrateurs"):
        ask(ticket="ticket-securite")
    for bad in ({"source": "autre"}, {"source": None}, {"branch": "../../x"}, {"branch": "main\nrepo = pirate/x"}, {"channel": "x"}, {"source": ["branch"]}, {"branch": 3}):
        with pytest.raises(upd.UpdateError):
            ask(ticket="ticket-admin", **bad)
    assert upd.Config.load(str(path)).source == "releases" and accounts_store.logged == []
    assert ask(ticket="ticket-admin", ip="192.0.2.7", repo="pirate/x", api_base="https://pirate.example")["ok"]
    cfg = upd.Config.load(str(path))
    assert cfg.source == "branch" and cfg.repo == "o/r" and cfg.api_base == env.github.base
    # inscrit par root : une console compromise ne peut pas s'en dispenser
    assert accounts_store.logged == [("system.update_source", "admin", "192.0.2.7", {"before": "releases", "source": "branch", "channel": "stable", "branch": "main"})]


def test_update_conf_is_never_left_unreadable(env):
    """Une clé écrite autrement (majuscule, valeur sur deux lignes) est remplacée ; ce qui ne peut pas l'être est refusé, fichier intact."""
    env.github.push("main")
    path = env.write_conf()
    base = path.read_text()
    for text in (base + "Source = releases\nBranch : autre\n", base + "source =\n  releases\nkeep_releases_note = x\n"):
        path.write_text(text)
        assert upd.choose_source(upd.Config.load(str(path)), path, "branch", None, "main")["ok"]
        cfg = upd.Config.load(str(path))
        assert (cfg.source, cfg.branch, cfg.repo) == ("branch", "main", "o/r")
    for text in ("[autre]\nsource = x\n" + base, "[update]\n  repo = o/r\n  source = releases\n" + base.split("\n", 2)[2]):
        path.write_text(text)
        with pytest.raises(upd.UpdateError, match="à la main"):
            upd.choose_source(upd.Config.load(str(path)), path, "branch", None, "main")
        assert path.read_text() == text
    path.write_text(base + "token = ghp_secret\nsource = releases\nsource = branch\n")
    with pytest.raises(upd.UpdateError, match="illisible") as exc:
        upd.Config.load(str(path))
    assert "ghp_secret" not in str(exc.value)


def test_a_forged_backup_cannot_switch_to_an_unsigned_source(tmp_path):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "appliance/admin"))
    import spambuntu_backup as backup
    (tmp_path / "etc/spambuntu").mkdir(parents=True)
    (tmp_path / "etc/spambuntu/update.conf").write_text("[update]\nrepo = vincenttisseront/spambuntu\n")

    def check(text):
        backup.check_system({backup.UPDATE_CONF: (f"[update]\n{text}\n".encode(), 0o640, "root:spambuntu")}, tmp_path)
    check("channel = beta")
    for bad in ("source = branch", "repo = pirate/x", "api_base = https://pirate.example", "branch = autre"):
        with pytest.raises(backup.BackupError):
            check(bad)


# ------------------------------------------------------------------ réponses inattendues

@pytest.fixture
def answer(env):
    """Serveur qui répond la même chose à tout : renvoie la recherche faite avec cette réponse."""
    state = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            body = state["body"] if "/contents/" not in self.path else b"0.4.0\n"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body) + state["missing"]))
            self.end_headers()
            for i in range(0, len(body), state["chunk"]):
                self.wfile.write(body[i:i + state["chunk"]])
                time.sleep(state["pause"])
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def ask(body, source="releases", missing=0, chunk=1 << 30, pause=0):
        state.update(body=body if isinstance(body, bytes) else json.dumps(body).encode(), missing=missing, chunk=chunk, pause=pause)
        return upd.check(env.cfg(api_base=f"http://127.0.0.1:{server.server_address[1]}", source=source))
    yield ask
    server.shutdown()
    server.server_close()


def release(**asset):
    files = [{"name": f"spambuntu-9.0.0.tar.gz{end}", "url": "https://api.github.com/x", "size": 3} for end in ("", ".sig")]
    files[0].update(asset)
    return {"tag_name": "v9.0.0", "body": "notes", "assets": files}


def test_a_malformed_release_is_ignored_and_the_others_kept(answer):
    good = {**release(), "tag_name": "v8.0.0", "assets": [{**a, "name": a["name"].replace("9.0.0", "8.0.0")} for a in release()["assets"]]}
    bad = [release(size="abc"), release(size=[1]), release(name=["x"]), {**release(), "assets": 5}, {**release(), "assets": {"a": 1}}, release(size=float("inf")), release(url=None), 3, None, "x"]
    for item in bad:
        assert answer([item, good])["latest"]["version"] == "8.0.0", item
    found = answer([{**good, "name": ["x"], "body": "\ud800" + "n" * 10**6, "published_at": 5}])
    assert len(found["latest"]["notes"]) <= 20_000 and found["latest"]["published_at"] == "5"


def test_a_malformed_commit_is_an_error_message(answer):
    good = {"message": "x", "committer": {"date": "2026-12-25T10:00:00Z"}, "author": {"name": "n"}}
    for change in ({"author": ["x"]}, {"author": "x"}, {"committer": {"date": "0001-01-01T00:00:00+14:00"}}, {"committer": 3}):
        assert answer({"commit": {"sha": "a" * 40, "commit": {**good, **change}}}, source="branch")["error"] == "Réponse GitHub inattendue"
    shown = upd._commit({"sha": "a" * 40, "commit": {**good, "message": "a\u202eb\ud800c\x9bd", "author": {"name": "\u2066n"}}})
    assert shown["title"] == "a b c d" and shown["author"] == " n"


def test_an_endless_or_cut_answer_is_an_error_message(answer, monkeypatch):
    assert answer(b"[" * 200_000)["error"] == "Réponse GitHub illisible"
    assert answer(b"[]", missing=10)["error"] == "Réponse GitHub incomplète"
    monkeypatch.setattr(upd, "MAX_API_BYTES", 1000)
    assert answer(b" " * 5000 + b"[]")["error"] == "Réponse GitHub trop longue"
    monkeypatch.setattr(upd, "API_SECONDS", 0.3)
    assert answer(b" " * 900 + b"[]", chunk=1, pause=0.02)["error"] == "GitHub répond trop lentement"


# ------------------------------------------------------------------ copie pour les workers

def verify(pub, statement, signature, tmp_path):
    (tmp_path / "s").write_text(statement)
    (tmp_path / "s.sig").write_bytes(base64.b64decode(signature))
    return subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pub), "-rawin", "-in", str(tmp_path / "s"), "-sigfile", str(tmp_path / "s.sig")], capture_output=True).returncode == 0


def test_relay_describes_and_signs_the_version_in_service(env, tmp_path):
    on_branch(env).github.push("main", files={"appliance/bin/outil": "x"})
    assert env.apply() == 0
    cfg, pub = env.cfg(), tmp_path / "pki/relay.pub"
    pub.parent.mkdir()
    assert upd.publish_relay(cfg, pub)["ok"]
    relay = json.loads((cfg.relay_dir / "relay.json").read_text())
    statement, data = json.loads(relay["statement"]), (cfg.relay_dir / relay["file"]).read_bytes()
    assert statement["version"] == env.current() and statement["size"] == len(data) and statement["sha256"] == upd.hashlib.sha256(data).hexdigest()
    assert verify(pub, relay["statement"], relay["signature"], tmp_path)
    assert not verify(pub, relay["statement"].replace("0.4.0", "6.6.6"), relay["signature"], tmp_path)
    key = cfg.config_dir / upd.RELAY_KEY
    assert key.stat().st_mode & 0o777 == 0o600 and key.parent.stat().st_mode & 0o077 == 0
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        assert all(n.startswith(f"spambuntu-{env.current()}/") for n in tar.getnames())
    top = tmp_path / "chez-le-worker"
    (tmp_path / "b.tar.gz").write_bytes(data)
    upd.safe_extract(tmp_path / "b.tar.gz", top)
    assert upd.read_manifest(top / f"spambuntu-{env.current()}", env.current())["commit"] == statement["commit"]
    before = {p.name: p.stat().st_mtime_ns for p in cfg.relay_dir.iterdir()}
    upd.publish_relay(cfg, pub)                                                      # inchangée : rien n'est réécrit
    assert {p.name: p.stat().st_mtime_ns for p in cfg.relay_dir.iterdir()} == before
    env.github.push("main", "suite", when="2026-12-26T00:00:00Z")
    assert env.apply() == 0
    upd.publish_relay(cfg, pub)
    assert len(list(cfg.relay_dir.glob("*.tar.gz"))) == 1 and json.loads(json.loads((cfg.relay_dir / "relay.json").read_text())["statement"])["version"] == env.current()


# ------------------------------------------------------------------ console

def test_console_follows_a_branch(auth):
    auth.env.extra_conf.update(source="branch", branch="main")
    auth.env.write_conf()
    sha = auth.env.github.push("main", "Corrige <script>alert(1)</script>")
    page = auth.client.get("/system/update").get_data(as_text=True)
    assert "branche <strong>main</strong>, non signées" in page
    data = post(auth, "/api/update/check").get_json()
    assert data["check"]["changes"]["commits"][0]["commit"] == sha and data["source"]["kind"] == "branch"
    assert "<script>alert" not in auth.client.get("/").get_data(as_text=True)
    assert post(auth, "/api/update/apply", {"version": data["check"]["latest"]["version"]}).status_code == 202
    assert auth.env.apply(from_request=True) == 0
    status = auth.client.get("/api/update/status").get_json()
    assert status["current_label"] == f"0.4.0-rc.1, modification {sha[:7]}" and status["previous_label"] == "0.1.0" and not status["check"]["update_available"]


def test_source_page_hands_the_choice_to_root(auth):
    auth.env.github.push("main")
    auth.env.github.push("feat/x")
    calls = []

    def runner(program, args, timeout, stdin=None):
        calls.append((program, args, json.loads(stdin) if stdin else None))
        return {"ok": False, "error": "Branche « nope » introuvable"} if stdin and "nope" in stdin else {"ok": True}
    auth.app.config["TOOL_RUNNER"] = runner
    assert sorted(auth.client.get("/api/update/branches").get_json()["branches"]) == ["feat/x", "main"]
    page = auth.client.get("/system/update/source").get_data(as_text=True)
    assert "pas signé" in page and 'value="releases" checked' in page
    r = auth.client.post("/system/update/source", data={"csrf_token": auth.token, "source": "branch", "branch": "feat/x"})
    assert r.status_code == 302 and calls[-1][:2] == ("spambuntu-update", ["source-request"])
    assert calls[-1][2]["source"] == "branch" and calls[-1][2]["branch"] == "feat/x" and calls[-1][2]["ticket"] and calls[-1][2]["ip"] == "127.0.0.1"
    r = auth.client.post("/system/update/source", data={"csrf_token": auth.token, "source": "branch", "branch": "nope"})
    assert r.status_code == 422 and 'value="nope"' in r.get_data(as_text=True) and "introuvable" in r.get_data(as_text=True)
    assert auth.client.post("/system/update/source", data={"source": "branch"}).status_code in (400, 403)


def test_workers_are_listed_with_untrusted_text_bounded(auth):
    rows = [{"id": 1, "name": "worker-1", "online": True, "revoked": False, "info": {"version": "0.1.0"}, "update": "current"},
            {"id": 2, "name": "w" * 500, "online": True, "revoked": False, "version": "0.0.9", "update": "failed", "update_message": "x" * 5000},
            {"id": 3, "name": "muet", "online": False, "revoked": False, "info": {}, "update": "bizarre"},
            {"id": 4, "name": "ancien", "online": True, "revoked": True}]
    auth.app.config["TOOL_RUNNER"] = lambda program, args, timeout, stdin=None: {"ok": True, "workers": rows}
    nodes = auth.client.get("/api/update/nodes").get_json()["nodes"]
    assert [n["state"] for n in nodes] == ["À jour", "Échec", "Ne répond pas"] and len(nodes[1]["name"]) == 60 and len(nodes[1]["message"]) == 300


def test_the_rollback_button_says_what_an_older_version_cannot_keep():
    from jinja2 import Environment
    page = (Path(__file__).resolve().parents[1] / "appliance/webui/templates/update.html").read_text(encoding="utf-8")
    card = page[page.index('id="rollback-card"'):page.index("btn-rollback")]
    said = {role: Environment().from_string("<section " + card.partition("<div")[0]).render(role=role) for role in ("gateway", "boxes")}
    assert "rompez d'abord l'appairage" in said["gateway"] and "migration grommunio" in said["boxes"] and "si cette version les accepte" in said["boxes"]
