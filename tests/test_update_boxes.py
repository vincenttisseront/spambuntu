"""Nœud Boîtes à la version de la passerelle : vrai service TLS des nœuds, vrai programme de mise à jour, faux services système, vraie petite console."""
import fcntl
import http.server
import json
import os
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest

import test_nodes  # noqa: F401  (en premier : règle les chemins)
from conftest import ROOT
from test_update_node import release as worker_release, wait_for
from test_webui import auth, web  # noqa: F401  (fixtures)

import spambuntu_boxes as boxes
import spambuntu_boxes_link as link
import spambuntu_config as config
import spambuntu_mail as mailcfg
import spambuntu_nodes as nodes
import spambuntu_nodes_gw as gw
import spambuntu_sandbox_pki as pki
import spambuntu_sandbox_store as storage
import spambuntu_sandbox_worker as worker
import spambuntu_update as upd
import spambuntu_update_node as node

IDENT = "0123456789ab"


def release(root: Path, version: str, support=True, **kw) -> Path:
    """Version installable qui connaît (ou non) les nœuds Boîtes."""
    worker_release(root, version, **kw)
    if support:
        for name in node.Boxes.NEEDS[1:]:
            (root / name).parent.mkdir(exist_ok=True)
            (root / name).write_text("")
    return root


class Scene:
    def __init__(self, tmp: Path, authority: Path, monkeypatch):
        self.tmp, self.mute, self.wrong = tmp, set(), set()
        etc = tmp / "noeuds"
        etc.mkdir()
        (etc / "pki").symlink_to(authority)
        (tmp / "annonces").mkdir()
        monkeypatch.setattr(nodes, "ETC", etc)
        monkeypatch.setattr(nodes, "SPOOL", tmp / "annonces")
        monkeypatch.setattr(mailcfg, "CONF_PATH", tmp / "mail.json")                # la liste des nœuds pour la console s'écrit à côté
        real = nodes.clean_address
        monkeypatch.setattr(nodes, "clean_address", lambda value: "10.0.0.5" if value == "127.0.0.1" else real(value))
        self.console = self.serve_console()
        self.gw_cfg, self.cfg = self.config("gw", "none"), self.config("n", f"http://127.0.0.1:{self.console.server_port}/healthz")
        monkeypatch.setattr(nodes, "installed_version", lambda: upd.current_version(self.gw_cfg))
        self.folder = self.cfg.config_dir / "link"
        self.folder.mkdir(parents=True)
        (self.cfg.config_dir / "role").write_text("boxes\n")
        self.put("1.0.0")
        key = self.folder / "node.key"
        pki.new_key(key)
        cert = pki.sign_request(pki.new_request(key), authority, "noeud")
        (self.folder / "node.crt").write_bytes(cert)
        (self.folder / "gateway-ca.crt").write_bytes((authority / "ca.crt").read_bytes())
        (self.folder / "relay.pub").write_bytes((tmp / "relay.pub").read_bytes())
        self.paired = {"used": True, "error": "", "grant": None, "nodes": [{"id": IDENT, "slot": 1, "name": "boites", "fingerprint": pki.fingerprint(cert), "address": "10.0.0.5",
                                                                            "created": int(time.time()), "approved": [], "routed": [], "failed": []}]}
        nodes.write_state(self.paired)
        self.start()
        (self.folder / "link.json").write_text(json.dumps({"gateway": "127.0.0.1", "port": self.port, "previous": "", "paired_at": 1}))
        self.conf = tmp / "n/update.conf"
        monkeypatch.setenv("SPAMBUNTU_CONF", str(self.conf))
        release(self.cfg.releases_dir / "1.0.0", "1.0.0")
        upd.set_link(self.cfg.current_link, "releases/1.0.0")
        monkeypatch.setattr(link, "LINK_DIR", self.folder)
        monkeypatch.setattr(link, "UPDATE_STATE", self.cfg.state_dir / "node.json")
        self.client = link.Client("127.0.0.1", self.port, *(self.folder / n for n in ("gateway-ca.crt", "node.crt", "node.key")))
        self.stop = threading.Event()
        self.announcer = threading.Thread(target=self.announce, daemon=True)
        self.announcer.start()

    def config(self, name, health) -> upd.Config:
        base = self.tmp / name
        base.mkdir()
        fake = self.tmp / "systemctl"
        fake.write_text(f'#!/bin/sh\necho "$@" >> "{self.tmp}/systemctl.log"\n[ "$1" = is-active ] && grep -qxs "$3" "{self.tmp}/arretes" && exit 3\nexit 0\n')
        fake.chmod(0o755)
        (base / "update.conf").write_text(f"[update]\nrepo = o/r\nopt_dir = {base}/opt\nstate_dir = {base}/lib/update\nbackup_dir = {base}/backups\nconfig_dir = {base}/etc\nlog_file = {base}/log\n"
                                          f"health_url = {health}\nrestart_units =\nsystemctl = {fake}\nallow_nonroot = yes\n")
        return upd.Config.load(str(base / "update.conf"))

    def serve_console(self):
        scene = self

        class Console(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                version = scene.current()
                body = json.dumps({"status": "error" if version in scene.wrong else "ok", "version": version}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Console)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server

    def announce(self):
        """Joue spambuntu-boxes-link.service : une annonce à chaque « systemctl start », avec la version en place, sauf si elle est cassée."""
        done, path = 0, self.tmp / "systemctl.log"
        while not self.stop.wait(0.02):
            asked = path.read_text().splitlines().count("start --no-block spambuntu-boxes-link.service") if path.exists() else 0
            if asked == done:
                continue
            done = asked
            try:
                if self.current() not in self.mute and "*" not in self.mute:
                    self.client.call("POST", "/v1/status", {"report": {"version": self.current(), "update": link.update_state()}}, 5)
            except (link.LinkError, OSError):
                continue

    def put(self, version, **kw) -> None:
        """La passerelle passe à cette version."""
        folder = self.gw_cfg.releases_dir / version
        if not folder.exists():
            release(folder, version, **kw)
        upd.set_link(self.gw_cfg.current_link, f"releases/{version}")
        upd.publish_relay(self.gw_cfg, self.tmp / "relay.pub")

    def start(self, port=0):
        self.server = gw.Server(("127.0.0.1", port))
        self.server.relay, self.server.trial = self.gw_cfg.relay_dir, self.gw_cfg.state_dir / "status.json"
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def halt(self):
        self.server.shutdown()
        self.server.server_close()

    def run(self, now=False) -> int:
        return node.run(upd.Config.load(str(self.conf)), now)

    def follow(self, value=True) -> None:
        (self.folder / "update.json").write_text(json.dumps({"follow": value}))

    def current(self) -> str:
        return (self.cfg.current_link / "VERSION").read_text().strip()

    def state(self) -> dict:
        return json.loads((self.cfg.state_dir / "node.json").read_text())

    def seen(self) -> dict:
        """Ce que la passerelle affiche de ce nœud, une fois l'annonce arrivée."""
        want = (self.state()["state"], self.state()["message"], self.current())
        told = lambda: nodes.supervision()[0]                                                                         # noqa: E731
        wait_for(lambda: (told()["update"]["state"], told()["update"]["message"], told()["version"]) == want)
        return {**nodes.update_of(told(), time.time()), "installed": told()["version"]}


@pytest.fixture(scope="session")
def authority(tmp_path_factory):
    directory = tmp_path_factory.mktemp("autorite")
    pki.init(directory / "pki", nodes.ACCOUNT, nodes.SERVER_NAME, "Boites Spambuntu")
    return directory / "pki"


@pytest.fixture
def scene(tmp_path, authority, monkeypatch):
    for name, value in (("STEP", 0.05), ("STARTING", 0.6), ("PATIENCE", 1.0), ("SILENCE", 1.0), ("ANNOUNCE_EVERY", 0.3), ("ANNOUNCE_WAIT", 1.0), ("LOCK_WAIT", 1.0)):
        monkeypatch.setattr(node, name, value)
    monkeypatch.setenv("TEST_MARKER", str(tmp_path / "hooks.log"))
    monkeypatch.delenv("TEST_FAIL_HOOK", raising=False)
    s = Scene(tmp_path, authority, monkeypatch)
    yield s
    s.stop.set()
    s.announcer.join()
    s.halt()
    s.console.shutdown()


# --------------------------------------------------------------------------- ce que donne la passerelle

def test_only_a_paired_node_receives_the_version(scene):
    anonymous = worker.Gateway("127.0.0.1", scene.port, scene.folder / "gateway-ca.crt", None, None, node.Boxes.SERVER)
    mine = node.Boxes(scene.cfg).gateway
    for path in ("/v1/update", "/v1/update/bundle?sha256=x"):
        with pytest.raises(worker.Refused, match="requis"):
            anonymous.request("GET", path)
    for query in ("", "?sha256=../../etc/passwd", "?sha256=" + "0" * 64):
        assert mine.request("GET", "/v1/update/bundle" + query)[0] == 409
    code, content = mine.request("GET", "/v1/update")
    assert code == 200 and set(json.loads(content)) == {"statement", "signature", "install", "requested", "worker"}
    assert mine.request("GET", "/v1/ailleurs")[0] == 404 and mine.request("GET", "/v1/ca")[0] == 200
    (scene.gw_cfg.relay_dir / "relay.json").unlink()
    assert mine.request("GET", "/v1/update") == (204, b"") and scene.run(now=True) == 0 and scene.current() == "1.0.0"
    nodes.write_state({**scene.paired, "nodes": []})                                                                 # appairage rompu par la passerelle
    with pytest.raises(worker.Refused, match="rompu"):
        mine.request("GET", "/v1/update")
    assert scene.run(now=True) == 0 and scene.current() == "1.0.0"


def test_a_slow_node_is_not_cut_in_the_middle_of_the_archive(scene, monkeypatch):
    monkeypatch.setattr(gw, "NODE_SECONDS", 0.6)
    monkeypatch.setattr(gw, "STRANGER_SECONDS", 0.6)
    folder = scene.gw_cfg.relay_dir
    said = json.loads((folder / "relay.json").read_text())
    size = 24 << 20                                                                                                  # plus que les tampons du système
    (folder / said["file"]).write_bytes(os.urandom(1 << 20) * (size >> 20))
    sha = json.loads(said["statement"])["sha256"]
    with node.Boxes(scene.cfg).gateway.exchange("GET", f"/v1/update/bundle?sha256={sha}", None, 10) as response:
        first = len(response.read(1 << 16))
        time.sleep(1.2)
        assert first + len(response.read()) == size
    context = node.Boxes(scene.cfg).gateway.context                                                                  # ailleurs, la limite courte reste
    with context.wrap_socket(socket.create_connection(("127.0.0.1", scene.port)), server_hostname=node.Boxes.SERVER) as sock:
        sock.settimeout(5)
        sock.sendall(b"POST /v1/status HTTP/1.1\r\nContent-Length: 50\r\n\r\n{")
        start = time.monotonic()
        try:
            assert sock.recv(100) == b""
        except OSError:
            pass
        assert time.monotonic() - start < 3


def test_the_copy_exists_without_the_sandbox_and_its_key_is_made_once(tmp_path, monkeypatch):
    base = tmp_path / "gw"
    cfg = upd.Config(opt_dir=base / "opt", state_dir=base / "etat", config_dir=base / "etc")
    release(cfg.releases_dir / "1.0.0", "1.0.0")
    upd.set_link(cfg.current_link, "releases/1.0.0")
    pubs = tuple(tmp_path / name / "relay.pub" for name in ("sandbox", "noeuds"))
    monkeypatch.setattr(upd, "RELAY_PUBS", pubs)
    pubs[1].parent.mkdir()                                                                                            # pas de sandbox sur cette passerelle
    real = pki._openssl
    monkeypatch.setattr(pki, "_openssl", lambda *a: (time.sleep(0.1), real(*a))[1])
    both = [threading.Thread(target=upd.publish_relay, args=(cfg,)) for _ in range(2)]                                 # les deux services démarrent ensemble
    [t.start() for t in both], [t.join() for t in both]
    public = subprocess.run(["openssl", "pkey", "-in", str(cfg.config_dir / upd.RELAY_KEY), "-pubout"], capture_output=True, check=True).stdout
    assert not pubs[0].exists() and pubs[1].read_bytes() == public and pki.relay_key(pubs[1].parent) == public
    said = json.loads((cfg.relay_dir / "relay.json").read_text())
    assert (cfg.relay_dir / said["file"]).is_file() and (cfg.relay_dir / "relay.json").stat().st_mode & 0o777 == 0o644
    upd.publish_relay(cfg)
    assert json.loads((cfg.relay_dir / "relay.json").read_text()) == said


# --------------------------------------------------------------------------- à la demande, ou de lui-même

def test_the_node_waits_for_a_request(scene):
    scene.put("1.1.0")
    assert scene.run() == 0 and scene.current() == "1.0.0" and scene.state()["state"] == "pending"
    assert scene.seen() | {"at": 0} == {"state": "pending", "version": "1.1.0", "message": "Ce nœud attend votre demande", "at": 0, "follow": False, "installed": "1.0.0"}
    assert scene.run(now=True) == 0 and scene.current() == "1.1.0" and scene.state()["wanted"] == 0
    seen = scene.seen()
    assert seen["state"] == "current" and seen["installed"] == "1.1.0" and "1.0.0 à la version 1.1.0" in seen["message"]
    assert (scene.tmp / "hooks.log").read_text().splitlines() == ["pre from=1.0.0 to=1.1.0 rollback=", "post from=1.0.0 to=1.1.0 rollback="]
    # la passerelle revient en arrière : là aussi, le nœud attend
    scene.put("1.0.0")
    assert scene.run() == 0 and scene.current() == "1.1.0" and scene.seen()["state"] == "pending"
    assert scene.run(now=True) == 0 and scene.current() == "1.0.0" and scene.seen()["state"] == "current"


def test_the_node_follows_if_asked_to(scene):
    scene.put("1.1.0")
    for value in ("true", 1, None, {}):
        scene.follow(value)
        assert scene.run() == 0 and scene.current() == "1.0.0"
    (scene.folder / "update.json").write_text("[true")
    assert scene.run() == 0 and scene.current() == "1.0.0"
    scene.follow()
    assert scene.run() == 0 and scene.current() == "1.1.0" and scene.seen()["follow"] is True
    scene.put("1.0.0")
    assert scene.run() == 0 and scene.current() == "1.0.0"


def test_a_request_waits_for_the_gateway_and_expires(scene, monkeypatch):
    scene.put("1.1.0")
    status = scene.gw_cfg.state_dir / "status.json"
    status.write_text(json.dumps({"state": "running"}))                                                              # la passerelle essaie elle-même cette version
    assert scene.run(now=True) == 0 and scene.current() == "1.0.0"
    seen = scene.seen()
    assert seen["state"] == "pending" and "suivra" in seen["message"]
    status.write_text(json.dumps({"state": "success"}))
    assert scene.run() == 0 and scene.current() == "1.1.0"                                                           # simple passage de la minuterie
    # passerelle muette : la demande est gardée, une demi-heure
    scene.put("1.2.0")
    scene.halt()
    assert scene.run(now=True) == 0 and scene.current() == "1.1.0" and scene.state()["wanted"]
    scene.start(scene.port)
    with monkeypatch.context() as later:
        later.setattr(node, "REQUEST", 0)
        assert scene.run() == 0 and scene.current() == "1.1.0" and scene.state()["state"] == "pending"
    assert scene.run() == 0 and scene.current() == "1.2.0"


def test_a_request_during_a_passage_is_not_lost(scene):
    scene.put("1.1.0")
    lock = upd.acquire_lock(scene.cfg)
    threading.Timer(0.3, lock.close).start()
    assert scene.run(now=True) == 0 and scene.current() == "1.1.0"
    lock = upd.acquire_lock(scene.cfg)
    scene.put("1.2.0")
    assert scene.run() == 0 and scene.run(now=True) == 0 and scene.current() == "1.1.0"                               # une installation est en cours : on n'insiste pas
    lock.close()


@pytest.mark.parametrize("name,words", [("backup.lock", "sauvegarde"), ("migration.lock", "reprise")])
def test_a_backup_or_a_migration_is_never_interrupted(scene, name, words):
    scene.put("1.1.0")
    (scene.cfg.state_dir.parent / "boxes").mkdir(parents=True)
    with open(scene.cfg.state_dir.parent / "boxes" / name, "w") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        assert scene.run(now=True) == 0 and scene.current() == "1.0.0" and words in scene.seen()["message"]
        assert scene.run() == 0 and scene.current() == "1.0.0" and not (scene.tmp / "hooks.log").exists()
    assert scene.run() == 0 and scene.current() == "1.1.0"


# --------------------------------------------------------------------------- contrôle de santé

@pytest.mark.parametrize("fault,expected", [("mute", "ne reçoit plus les annonces"), ("console", "La console de ce nœud ne répond pas"), ("service", "sogo.service ne démarre pas"),
                                            ("hook", "dovecot refuse"), ("updater", "ne sait plus demander")])
def test_a_broken_version_is_undone_and_not_retried(scene, fault, expected):
    post = {"service": f"echo sogo.service > {scene.tmp}/arretes", "hook": "echo 'Erreur : dovecot refuse la configuration' >&2; exit 1",
            "updater": 'echo "raise SystemExit(1)" > "$SPAMBUNTU_NEW_DIR/updater/spambuntu_update_node.py"'}.get(fault, "")
    scene.put("1.1.0", post=post)
    scene.mute |= {"1.1.0"} if fault == "mute" else set()
    scene.wrong |= {"1.1.0"} if fault == "console" else set()
    if fault == "service":                                                                                           # l'ancienne version, elle, sait le relancer
        hook = scene.cfg.releases_dir / "1.0.0/hooks/post-update.sh"
        hook.write_text(hook.read_text().replace("exit 0\n", f"rm -f {scene.tmp}/arretes\nexit 0\n"))
    scene.follow()
    assert scene.run() == 1 and scene.current() == "1.0.0"
    seen = scene.seen()
    assert seen["state"] == "failed" and expected in seen["message"] and "Retour automatique à la version 1.0.0" in seen["message"] and seen["installed"] == "1.0.0"
    assert nodes.connections()[0]["state"] == "warn" and "Mise à jour en échec" in nodes.connections()[0]["detail"]
    before = (scene.tmp / "hooks.log").read_text()
    assert scene.run() == 0 and (scene.tmp / "hooks.log").read_text() == before                                       # pas en boucle
    time.sleep(1)                                                                                                    # la copie de la configuration porte l'heure, à la seconde
    assert scene.run(now=True) == 1 and (scene.tmp / "hooks.log").read_text() != before and scene.state()["failures"] == 2
    scene.put("1.2.0")                                                                                               # version réparée : tout de suite
    assert scene.run() == 0 and scene.current() == "1.2.0"


def test_what_was_already_down_does_not_condemn_the_new_version(scene):
    (scene.tmp / "arretes").write_text("sogo.service\n")
    scene.mute.add("*")                                                                                              # les annonces n'arrivaient déjà pas
    scene.put("1.1.0")
    assert scene.run(now=True) == 0 and scene.current() == "1.1.0"
    expects = scene.state()["expects"]
    assert "announce" not in expects and "sogo.service" not in expects and "dovecot.service" in expects


def test_a_gateway_that_disappears_does_not_condemn_the_new_version(scene):
    scene.put("1.1.0", post=f"touch {scene.tmp}/bascule")
    threading.Thread(target=lambda: (wait_for((scene.tmp / "bascule").exists, 20), scene.halt()), daemon=True).start()
    assert scene.run(now=True) == 0 and scene.current() == "1.1.0" and scene.state()["unconfirmed"] == "1.1.0" and "contrôle à finir" in scene.state()["message"]
    scene.start(scene.port)
    assert scene.run() == 0                                                                                          # demande une annonce
    wait_for(lambda: nodes.supervision()[0]["version"] == "1.1.0")
    assert scene.run() == 0 and scene.state()["unconfirmed"] == "" and "confirmée" in scene.state()["message"]


def test_a_cut_installation_is_undone_at_the_next_start(scene):
    """Au démarrage, spambuntu-update-recover.service passe avant la minuterie : il doit annuler, et non terminer, une version reçue de la passerelle."""
    release(scene.cfg.releases_dir / "1.1.0", "1.1.0")
    p = upd.Progress(scene.cfg, "node", "1.0.0", "1.1.0")
    upd.set_link(scene.cfg.previous_link, "releases/1.0.0")
    upd.set_link(scene.cfg.current_link, "releases/1.1.0")
    p.step("migrate", 84, "x")
    status = scene.cfg.state_dir / "status.json"
    status.write_text(json.dumps({**json.loads(status.read_text()), "pid": 1}))
    node.Boxes(scene.cfg).save(state="updating", version="1.1.0", message="Installation en cours")
    scene.halt()                                                                                                      # sans même la passerelle
    assert upd.recover(upd.Config.load(str(scene.conf))) == 1 and scene.current() == "1.0.0" and "interrompue" in scene.state()["message"]
    assert upd.recover(upd.Config.load(str(scene.conf))) == 0
    scene.start(scene.port)


# --------------------------------------------------------------------------- refus

def test_what_the_gateway_did_not_sign_is_refused(scene):
    scene.put("1.1.0")
    path = scene.gw_cfg.relay_dir / "relay.json"
    good = json.loads(path.read_text())
    path.write_text(json.dumps({**good, "statement": good["statement"].replace("1.1.0", "1.9.0")}))
    assert scene.run(now=True) == 1 and scene.current() == "1.0.0" and "appairez ce nœud de nouveau" in scene.state()["message"] and scene.state()["wanted"] == 0
    path.write_text(json.dumps(good))
    key = scene.folder / "relay.pub"
    public = key.read_bytes()
    key.unlink()                                                                                                     # appairé avant cette fonction
    assert scene.run() == 1 and "Ce nœud n'a pas la clé" in scene.seen()["message"]
    key.write_bytes(public)
    bundle = scene.gw_cfg.relay_dir / good["file"]
    bundle.write_bytes(bundle.read_bytes()[:-1] + b"x")
    assert scene.run(now=True) == 1 and scene.current() == "1.0.0" and "somme de contrôle" in scene.state()["message"]


def test_a_version_without_boxes_support_is_refused_before_any_change(scene):
    scene.put("0.9.0", support=False)
    assert scene.run(now=True) == 1 and scene.current() == "1.0.0" and "ce nœud garde la sienne" in scene.state()["message"] and not (scene.tmp / "hooks.log").exists()


def test_a_machine_without_a_link_is_not_concerned(scene):
    (scene.folder / "link.json").unlink()
    with pytest.raises(upd.UpdateError, match="ni un nœud Boîtes"):
        scene.run()


# --------------------------------------------------------------------------- annonce et affichage

def test_the_report_carries_the_update_field_by_field(tmp_path, monkeypatch):
    evil = {"state": "<x>", "version": "1.0<script>" * 20, "message": "a\n\u202e<b>" + "x" * 2000, "at": True, "follow": "oui", "autre": "secret"}
    clean = nodes.clean_report({"version": "1" * 60, "update": evil})
    assert set(clean["update"]) == {"state", "version", "message", "at", "follow"} and clean["version"] == "1" * 60 and nodes.clean_report({"version": "1" * 61})["version"] == ""
    assert clean["update"]["state"] == "" and len(clean["update"]["version"]) <= 60 and "<" not in clean["update"]["version"] and clean["update"]["at"] == 0 and clean["update"]["follow"] is False
    assert len(clean["update"]["message"]) == 600 and "\n" not in clean["update"]["message"] and "\u202e" not in clean["update"]["message"]
    for junk in (None, [], "x", {"state": [], "message": {}, "version": None}):
        assert nodes.clean_report({"update": junk})["update"] == {"state": "", "version": "", "message": "", "at": 0, "follow": False}
    monkeypatch.setattr(link, "LINK_DIR", tmp_path)
    monkeypatch.setattr(link, "UPDATE_STATE", tmp_path / "node.json")
    assert link.update_state() == {"state": "", "version": "", "message": "", "at": 0, "follow": False}
    (tmp_path / "node.json").write_text(json.dumps({"state": "failed", "version": "1.1.0", "message": "m", "at": 5, "wanted": 3, "pairing": "x"}))
    (tmp_path / "update.json").write_text('{"follow": true}')
    assert link.update_state() == {"state": "failed", "version": "1.1.0", "message": "m", "at": 5, "follow": True}


def test_states_of_a_node_in_the_list(monkeypatch):
    monkeypatch.setattr(nodes, "installed_version", lambda: "2.0.0")

    def see(version, state="", target="", follow=False, message=""):
        update = {"state": state, "version": target, "message": message, "at": 9_990, "follow": follow}
        return nodes.update_of({"version": version, "update": update}, 10_000)
    assert [see(*a)["state"] for a in (("2.0.0", "current", "2.0.0"), ("1.0.0", "updating", "2.0.0"), ("1.0.0", "failed", "2.0.0"), ("1.0.0", "failed", "1.5.0"), ("1.0.0",))] == [
        "current", "updating", "failed", "pending", "pending"]
    assert see("1.0.0")["message"] == "Ce nœud n'a encore jamais demandé de mise à jour à la passerelle"                 # version d'avant cette fonction
    assert see("")["message"] == "Ce nœud ne s'est pas encore connecté"
    assert see("1.0.0", "pending", "2.0.0", True)["message"] == "Ce nœud prendra cette version dans les deux minutes"
    assert see("1.0.0", "pending", "2.0.0", message="Une sauvegarde est en cours")["message"] == "Une sauvegarde est en cours"
    assert set(see("1.0.0")) == {"state", "version", "message", "at", "follow"}


def test_the_updates_page_shows_boxes_nodes_and_workers(auth):  # noqa: F811
    evil = "<img src=x>" * 40
    listed = [{"id": IDENT, "name": evil, "version": "0.4.0-rc.2.dev.20261225191533.gf620152", "online": True, "update": {"state": "failed", "message": evil * 9}},
              {"id": "b" * 12, "name": "muet", "version": "", "online": False, "update": "x"}]
    rows = [{"id": 1, "name": "w", "online": True, "revoked": False, "version": "1.0.0", "update": "pending", "update_message": "m"}]
    answers = {"spambuntu-nodes": {"ok": True, "nodes": listed}, "spambuntu-sandboxctl": {"ok": True, "workers": rows}}
    auth.app.config["TOOL_RUNNER"] = lambda program, args, timeout, stdin=None: answers[program]
    found = auth.client.get("/api/update/nodes").get_json()["nodes"]
    assert [(n["role"], n["state"], n["level"]) for n in found] == [("Nœud Boîtes", "Échec", "error"), ("Nœud Boîtes", "Ne répond pas", "off"), ("Worker du sandbox", "En attente", "warn")]
    assert found[0]["version"] == "0.4.0-rc.2, modification f620152" and len(found[0]["name"]) == 60 and len(found[0]["message"]) == 300
    answers["spambuntu-nodes"] = {"ok": False, "error": "panne"}
    assert [n["role"] for n in auth.client.get("/api/update/nodes").get_json()["nodes"]] == ["Worker du sandbox"]
    assert "innerHTML" not in (ROOT / "appliance/webui/static/update.js").read_text()


def test_the_list_gives_the_state_against_the_version_of_the_gateway(scene, monkeypatch, tmp_path):
    conf = tmp_path / "mail.json"
    conf.write_text(json.dumps(mailcfg.validate({})))
    monkeypatch.setattr(mailcfg.load_config, "__defaults__", (conf,))
    monkeypatch.setattr(config, "CONF_DIR", tmp_path / "conf.d")
    scene.put("1.1.0")
    scene.run()
    scene.seen()
    listed = nodes.view()
    assert listed["version"] == "1.1.0" and listed["nodes"][0]["version"] == "1.0.0"
    assert listed["nodes"][0]["update"]["state"] == "pending" and listed["nodes"][0]["update"]["version"] == "1.1.0"


# --------------------------------------------------------------------------- unités, hook, constantes communes

def test_units_manifests_and_shared_constants():
    units, manifests = ROOT / "appliance/systemd", ROOT / "appliance/manifest.d"
    service = (units / "spambuntu-nodes.service").read_text()
    assert service.index("spambuntu-nodes init") < service.index("ExecStartPre=+-/usr/local/sbin/spambuntu-update relay") < service.index("ExecStart=/usr/bin/python3")
    assert "dir 0755 root:root /var/lib/spambuntu/update/relay" in (manifests / "20-noeuds.conf").read_text() and "update/relay" not in (manifests / "20-sandbox.conf").read_text()
    assert "enable spambuntu-boxes-update.timer" in (manifests / "50-boites.conf").read_text()
    timer, asked, poll = ((units / f"spambuntu-boxes-update{end}").read_text() for end in (".timer", ".service", "-poll.service"))
    assert "Unit=spambuntu-boxes-update-poll.service" in timer and "ExecStart=/usr/local/sbin/spambuntu-update node --now\n" in asked and "ExecStart=/usr/local/sbin/spambuntu-update node\n" in poll
    import spambuntu_snapshot as snap
    for name in ("spambuntu-boxes-update.service", "spambuntu-boxes-update.timer", "spambuntu-boxes-update-poll.service", "spambuntu-sandbox-update.service"):
        assert snap.SPARED.fullmatch(name), name                                                                     # un retour arrière ne s'arrête pas lui-même
    assert not snap.SPARED.fullmatch("spambuntu-boxes-link.service")
    role = node.Boxes
    assert role.UNITS == link.UNITS and role.SERVER == link.SERVER_NAME == nodes.SERVER_NAME and role.ANNOUNCE.startswith("spambuntu-boxes-link")
    assert all((ROOT / "appliance" / name).is_file() for name in role.NEEDS + node.Node.NEEDS)
    assert set(role.LOCKS) == {"backup.lock", "migration.lock"} and '"backup.lock"' in (ROOT / "appliance/boxes/spambuntu_boxes_backup.py").read_text()
    assert '"migration.lock"' in (ROOT / "appliance/boxes/spambuntu_boxes_migrate.py").read_text() and boxes.STATE_DIR == Path("/var/lib/spambuntu/boxes")
    assert storage.UPDATE_STATES[1:] == ("current", "pending", "updating", "failed")


def test_a_failed_package_installation_says_so(tmp_path):
    """Le nœud Boîtes installe lui-même les paquets qui manquent ; un échec est dit en clair, avant tout changement."""
    lines = (ROOT / "appliance/hooks/pre-update.sh").read_text().splitlines()
    start = next(i for i, x in enumerate(lines) if x.startswith("case ") and "spambuntu/role" in x)
    end = next(i for i, x in enumerate(lines) if x.startswith("# Fichiers système"))
    (tmp_path / "role").write_text("boxes\n")
    script = "set -euo pipefail\nNEW=" + str(tmp_path) + "\n" + "\n".join(lines[start:end]).replace("${DESTDIR:-}/etc/spambuntu/role", f"{tmp_path}/role") + "\necho suite"
    (tmp_path / "packages-boxes.txt").write_text("# commentaire\ndovecot-core\npaquet-neuf\n")
    tools = tmp_path / "bin"
    tools.mkdir()
    (tools / "dpkg").write_text('#!/bin/sh\n[ "$2" != paquet-neuf ]\n')
    (tools / "apt-get").write_text(f'#!/bin/sh\necho "$@" >> {tmp_path}/apt\n[ -f {tmp_path}/ok ] && exit 0\necho "E: Unable to fetch some archives" >&2\nexit 100\n')
    [t.chmod(0o755) for t in tools.iterdir()]
    run = lambda: subprocess.run(["bash", "-c", script], env={"PATH": f"{tools}:{os.environ['PATH']}"}, capture_output=True, text=True)  # noqa: E731
    r = run()
    assert r.returncode == 1 and "suite" not in r.stdout
    assert "Erreur : Paquets Ubuntu impossibles à installer (paquet-neuf) : Unable to fetch some archives." in r.stderr and "n'a pas changé" in r.stderr
    (tmp_path / "ok").touch()
    assert run().returncode == 0 and (tmp_path / "apt").read_text().splitlines()[-1] == "install -y -q --no-install-recommends paquet-neuf"
