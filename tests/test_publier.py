"""Publication signée depuis un poste (tools/publier.py) : la release créée est acceptée par le moteur de mise à jour."""
import http.server
import importlib.util
import json
import os
import re
import shutil
import subprocess
import threading
import urllib.parse
from pathlib import Path

import pytest

import spambuntu_update as upd
from conftest import gen_keypair

ROOT = Path(__file__).resolve().parents[1]
SHA = "a" * 40


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.releases, self.assets, self.tags, self.commits, self.seen, self.cut = [], {}, set(), {SHA}, [], False
        self.base = f"http://127.0.0.1:{self.server_address[1]}"


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, data):
        body = data if isinstance(data, bytes) else json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def handle_any(self):
        s, url = self.server, urllib.parse.urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path = url.path.removeprefix("/repos/vincenttisseront/spambuntu")
        s.seen.append((self.command, path, any(not r["draft"] for r in s.releases)))
        if path.startswith("/assets/"):
            return self.reply(200, s.assets[path])
        if self.headers.get("Authorization") != "Bearer jeton":
            return self.reply(401, {"message": "Bad credentials"})
        if path.startswith("/commits/"):
            return self.reply(200, {}) if path[9:] in s.commits else self.reply(404, {})
        if path.startswith("/git/ref/tags/"):
            return self.reply(200, {}) if path[14:] in s.tags else self.reply(404, {})
        if self.command == "GET" and path == "/releases":
            return self.reply(200, s.releases)
        if self.command == "POST" and path == "/releases":
            r = {**json.loads(body), "id": len(s.releases) + 1, "assets": [], "html_url": "https://github.com/x", "upload_url": f"{s.base}/upload/{len(s.releases) + 1}{{?name,label}}"}
            s.releases.append(r)
            return self.reply(201, r)
        if path.startswith("/upload/"):
            name = urllib.parse.parse_qs(url.query)["name"][0]
            r = next(r for r in s.releases if r["id"] == int(path[8:]))
            key = f"/assets/{r['id']}-{name}"
            s.assets[key] = body[:-1] if s.cut else body
            r["assets"].append({"name": name, "size": len(s.assets[key]), "state": "uploaded", "url": s.base + key})
            return self.reply(201, r["assets"][-1])
        number = int(path.rsplit("/", 1)[1])
        if self.command == "DELETE":
            s.releases = [r for r in s.releases if r["id"] != number]
            return self.reply(200, None)
        r = next(r for r in s.releases if r["id"] == number)
        r.update(json.loads(body))
        s.tags.add(r["tag_name"])
        return self.reply(200, r)

    do_GET = do_POST = do_PATCH = do_DELETE = handle_any


@pytest.fixture
def setup(tmp_path, monkeypatch):
    repo = tmp_path / "depot"
    for name in ("appliance", "tools"):
        shutil.copytree(ROOT / name, repo / name, ignore=shutil.ignore_patterns("__pycache__", "bench", "sandbox-image"))
    for name in ("VERSION", "CHANGELOG.md", "MIN_FROM_VERSION"):
        shutil.copy(ROOT / name, repo / name)
    (repo / "VERSION").write_text("0.4.0-rc.9\n")
    priv, pub = gen_keypair(tmp_path / "cles")
    (repo / "appliance/etc/update-pubkey.pem").write_bytes(pub.read_bytes())
    spec = importlib.util.spec_from_file_location("publier", repo / "tools/publier.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    server = Server()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("GITHUB_TOKEN", "jeton")
    monkeypatch.setenv("SPAMBUNTU_COMMIT", SHA)
    yield mod, server, repo, priv, pub
    server.shutdown()
    server.server_close()


def test_published_release_is_offered_and_accepted_by_an_appliance(setup, tmp_path):
    mod, server, repo, priv, pub = setup
    server.releases.append({"id": 77, "tag_name": "v0.4.0-rc.9", "draft": True, "assets": [], "prerelease": True})       # envoi interrompu la veille
    assert mod.main(["--key", str(priv), "--api", server.base]) == 0
    release = server.releases[-1]
    assert [r["id"] for r in server.releases] != [77] and release["prerelease"] and release["target_commitish"] == SHA and "Moteurs d'analyse" in release["body"]
    assert not any(public for method, path, public in server.seen if path.startswith("/upload/"))                        # jamais visible incomplète
    cfg = upd.Config(api_base=server.base, token="jeton", channel="beta", pubkey=pub, opt_dir=tmp_path / "opt", state_dir=tmp_path / "state")
    found = upd.verify_release(cfg)
    assert found["version"] == "0.4.0-rc.9" and found["signature"] == "valide"
    with pytest.raises(SystemExit, match="déjà publiée"):
        mod.main(["--key", str(priv), "--api", server.base])


def test_nothing_is_published_when_something_is_wrong(setup, tmp_path, monkeypatch):
    mod, server, repo, priv, pub = setup
    other, _ = gen_keypair(tmp_path / "autres")
    with pytest.raises(SystemExit, match="ne correspond pas"):
        mod.main(["--key", str(other), "--api", server.base])
    monkeypatch.setenv("SPAMBUNTU_COMMIT", "b" * 40)
    with pytest.raises(SystemExit, match="pas sur GitHub"):
        mod.main(["--key", str(priv), "--api", server.base])
    monkeypatch.setenv("SPAMBUNTU_COMMIT", SHA)
    server.cut = True
    with pytest.raises(SystemExit, match="incomplet"):
        mod.main(["--key", str(priv), "--api", server.base])
    assert all(r["draft"] for r in server.releases)
    monkeypatch.setenv("GITHUB_TOKEN", "faux")
    with pytest.raises(SystemExit, match="401"):
        mod.main(["--key", str(priv), "--api", server.base])
    (repo / "VERSION").write_text("7.7.7\n")
    with pytest.raises(SystemExit, match="CHANGELOG"):
        mod.main(["--key", str(priv), "--api", server.base])


def test_dry_run_sends_nothing(setup, tmp_path):
    mod, server, repo, priv, pub = setup
    assert mod.main(["--key", str(priv), "--api", server.base, "--essai", "--out", str(tmp_path / "out")]) == 0
    assert not server.seen and {p.suffix for p in (tmp_path / "out").iterdir()} == {".gz", ".sig", ""}
    manifest = subprocess.run(["tar", "-xzOf", str(tmp_path / "out/spambuntu-0.4.0-rc.9.tar.gz"), "spambuntu-0.4.0-rc.9/manifest.json"], capture_output=True, text=True, check=True).stdout
    assert json.loads(manifest)["commit"] == SHA


def test_the_token_only_goes_to_github(setup, monkeypatch):
    """Ni une redirection, ni l'adresse d'envoi lue dans une réponse ne l'emmènent ailleurs."""
    mod, server, repo, priv, pub = setup
    other = server.base.replace("127.0.0.1", "localhost")
    gh = mod.GitHub("vincenttisseront/spambuntu", "jeton", server.base)
    sent = []
    monkeypatch.setattr(Handler, "handle_any", lambda self: (sent.append((self.headers["Host"].split(":")[0], self.headers.get("Authorization"))), self.send_response(302 if len(sent) == 1 else 200),
                                                            self.send_header("Location", other + "/x"), self.send_header("Content-Length", "0"), self.end_headers()))
    monkeypatch.setattr(Handler, "do_GET", Handler.handle_any)
    gh.call("GET", "/releases")
    assert sent == [("127.0.0.1", "Bearer jeton"), ("localhost", None)]
    for url in (other + "/upload", "https://uploads.github.com.pirate.example/x", "http://uploads.github.com/x", "file:///etc/passwd"):
        with pytest.raises(SystemExit, match="inattendue"):
            gh.call("POST", url, b"x")
    assert len(sent) == 2


@pytest.mark.skipif(not shutil.which("pwsh"), reason="PowerShell absent")
def test_windows_script_signs_the_commit_and_nothing_else(tmp_path):
    """publier.ps1 avec de faux git.exe et docker : ce que Docker reçoit, et ce qui reste du jeton dans la session."""
    repo, tools, got = tmp_path / "depot", tmp_path / "bin", tmp_path / "recu"
    for d in (repo / "tools", repo / "appliance", tools):
        d.mkdir(parents=True)
    shutil.copy(ROOT / "tools/publier.ps1", repo / "tools")
    (repo / "VERSION").write_text("0.4.0\n")
    (repo / ".gitignore").write_text("*.pem\ndist/\n")
    (repo / "appliance/a.txt").write_text("a\n")
    (tmp_path / "cle").write_text("CLE")
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    for cmd in (["init", "-q", "-b", "main"], ["add", "."], ["commit", "-qm", "x"]):
        subprocess.run([*git, *cmd], check=True)
    (repo / "appliance/brouillon.py").write_text("x")                               # non suivi, puis ignoré : ni l'un ni l'autre ne part
    (repo / "appliance/perso.pem").write_text("x")
    (tools / "git.exe").write_text(f"""#!/bin/bash
case "$*" in "credential fill") cat > /dev/null; echo password=ghp_secret;; *" push "*) echo "$*" >> {tmp_path}/push;; *) exec git "$@";; esac
""")
    (tools / "docker").write_text(f"""#!/bin/bash
[ "$1" = info ] && exit 0
echo "$*" > {tmp_path}/docker; for a in "$@"; do case "$a" in *:/src.tar:ro) mkdir -p {got}; tar -xf "${{a%:/src.tar:ro}}" -C {got};; esac; done
""")
    for f in tools.iterdir():
        f.chmod(0o755)

    def run(extra=""):
        script = f"function Read-Host {{ 'o' }}; try {{ & '{repo}/tools/publier.ps1' -Key '{tmp_path}/cle' {extra} }} catch {{ 'refus' }}; \"session=[$env:GITHUB_TOKEN]\""
        env = {**{k: v for k, v in os.environ.items() if k != "GITHUB_TOKEN"}, "PATH": f"{tools}:{os.environ['PATH']}", "USERPROFILE": str(tmp_path), "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1"}
        return subprocess.run(["pwsh", "-NoProfile", "-Command", script], env=env, capture_output=True, text=True, timeout=120).stdout
    assert "session=[]" in run()
    assert sorted(p.relative_to(got).as_posix() for p in got.rglob("*") if p.is_file()) == [".gitignore", "VERSION", "appliance/a.txt", "tools/publier.ps1"]
    assert "ghp_secret" not in (tmp_path / "docker").read_text() and "refs/heads/main" in (tmp_path / "push").read_text() and not list((repo / "dist").iterdir())
    (repo / "CHANGELOG.md").write_text("# Notes\n\n## [Non publié]\n- é\n\n## [0.4.0] - 2026-12-25\n", encoding="utf-8")
    for cmd in (["add", "CHANGELOG.md"], ["commit", "-qm", "notes"], ["config", "user.name", "t"], ["config", "user.email", "t@example.invalid"]):
        subprocess.run([*git, *cmd], check=True)
    assert "session=[]" in run("-Version 0.5.0")
    notes = (repo / "CHANGELOG.md").read_bytes().decode("utf-8")                       # la section prend le numéro de la version, sans BOM ni accent abîmé
    assert re.fullmatch(r"# Notes\n\n## \[0\.5\.0\] - \d{4}-\d\d-\d\d\n- é\n\n## \[0\.4\.0\] - 2026-12-25\n", notes) and (got / "VERSION").read_text() == "0.5.0\n"
    assert subprocess.run([*git, "status", "--porcelain", "--untracked-files=no"], capture_output=True, text=True, check=True).stdout == ""
    out = run("-CaCert /absent.pem")
    assert "refus" in out and "session=[]" in out
    subprocess.run([*git, "checkout", "-q", "--detach"], check=True)
    assert "Aucune branche active" in run() and (tmp_path / "push").read_text().count("\n") == 2
