"""Workers à la version de la passerelle : copie signée, vrai service TLS, vrai programme de mise à jour, faux services système."""
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import threading
import time
from pathlib import Path

import pytest

import app  # noqa: F401  place appliance/admin dans le chemin des modules
import spambuntu_backup as backup
import spambuntu_sandbox as sb
import spambuntu_sandbox_gw as gw
import spambuntu_sandbox_node as sandbox_node
import spambuntu_sandbox_pki as pki
import spambuntu_sandbox_store as storage
import spambuntu_sandbox_worker as worker
import spambuntu_sandboxctl as ctl
import spambuntu_update as upd
import spambuntu_update_node as node
from conftest import HOOK, ROOT, gen_keypair
from test_backup import PHRASE, sandbox_node as backup_node

CAPS = {"engine": "qemu-tcg", "image": "i", "slots": 1, "memory_mb": 1024, "error": ""}


def release(root: Path, version: str, support=True, min_from="0.0.0", post="") -> Path:
    """Version installable réduite à l'essentiel, avec les vrais programmes de mise à jour et du worker."""
    root.mkdir(parents=True)
    ignore = shutil.ignore_patterns("__pycache__", "guest", *([] if support else ["spambuntu_update_node.py"]))
    for part in ("updater", "sandbox"):
        shutil.copytree(ROOT / "appliance" / part, root / part, ignore=ignore)
    (root / "hooks").mkdir()
    (root / "hooks/pre-update.sh").write_text(HOOK.format(name="pre"))
    (root / "hooks/post-update.sh").write_text(HOOK.format(name="post").replace("exit 0\n", post + "\nexit 0\n"))
    (root / "install.sh").write_text("#!/bin/bash\n")
    (root / "VERSION").write_text(version + "\n")
    (root / "manifest.json").write_text(json.dumps({"version": version, "min_from_version": min_from, "commit": version[0] * 40}))
    return root


class Service(threading.Thread):
    """Le service du worker : annonce à la passerelle la version en place, sauf si cette version est cassée."""

    def __init__(self, scene):
        super().__init__(daemon=True)
        self.scene, self.broken, self.engineless, self.stop = scene, set(), set(), threading.Event()

    def run(self):
        while not self.stop.wait(0.05):
            try:
                version = self.scene.current()
                if version not in self.broken:
                    self.scene.client.call("/v1/hello", {**CAPS, "engine": "" if version in self.engineless else "qemu-tcg", "version": version,
                                                         "update": worker.update_state(self.scene.cfg.state_dir / "node.json")}, 5)
            except (worker.WorkerError, OSError):
                continue


class Scene:
    def __init__(self, tmp: Path, monkeypatch):
        self.tmp = tmp
        self.pki = tmp / "pki"
        pki.init(self.pki)
        (tmp / "file").mkdir()
        self.store = storage.Store(tmp / "file")
        self.gw_cfg = self.config("gw", tmp / "gw/etc")
        self.put("1.0.0")
        self.start()
        code = self.code()
        paths = sandbox_node.Paths(tmp / "w")
        sandbox_node.pair(f"127.0.0.1:{self.port}", code, "labo", paths=paths, firewall=False)
        self.folder = paths.conf_dir
        (paths.etc / "role").write_text("sandbox\n")
        self.cfg = self.config("w", paths.etc)
        self.conf = tmp / "w/update.conf"
        monkeypatch.setenv("SPAMBUNTU_CONF", str(self.conf))
        release(self.cfg.releases_dir / "1.0.0", "1.0.0")
        upd.set_link(self.cfg.current_link, "releases/1.0.0")
        self.client = worker.Gateway("127.0.0.1", self.port, self.folder / "gateway-ca.crt", self.folder / "worker.crt", self.folder / "worker.key")
        self.service = Service(self)
        self.service.start()

    def code(self) -> str:
        code, secret = pki.new_code(pki.fingerprint((self.pki / "ca.crt").read_bytes()), pki.relay_key(self.pki))
        self.store.new_pairing(secret, "admin")
        return code

    def config(self, name, etc) -> upd.Config:
        base = self.tmp / name
        base.mkdir(exist_ok=True)
        fake = self.tmp / "systemctl"
        fake.write_text(f'#!/bin/sh\n[ "$1" = is-active ] && [ -f "{self.tmp}/arretes" ] && exit 3\nexit 0\n')
        fake.chmod(0o755)
        (base / "update.conf").write_text(f"[update]\nrepo = o/r\nopt_dir = {base}/opt\nstate_dir = {base}/state\nbackup_dir = {base}/backups\nconfig_dir = {etc}\nlog_file = {base}/log\n"
                                          f"health_url = none\nrestart_units =\nsystemctl = {fake}\nallow_nonroot = yes\n")
        return upd.Config.load(str(base / "update.conf"))

    def put(self, version, **kw) -> None:
        """La passerelle passe à cette version."""
        folder = self.gw_cfg.releases_dir / version
        if not folder.exists():
            release(folder, version, **kw)
        upd.set_link(self.gw_cfg.current_link, f"releases/{version}")
        upd.publish_relay(self.gw_cfg, self.pki / "relay.pub")

    def start(self, port=0):
        self.server = gw.Server(("127.0.0.1", port), self.store, self.pki, self.gw_cfg.relay_dir, self.gw_cfg.state_dir / "status.json")
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def halt(self):
        self.server.stopping.set()
        self.server.shutdown()
        self.server.server_close()

    def run(self, now=False) -> int:
        return node.run(upd.Config.load(str(self.conf)), now)

    def current(self) -> str:
        return (self.cfg.current_link / "VERSION").read_text().strip()

    def state(self) -> dict:
        return json.loads((self.cfg.state_dir / "node.json").read_text())

    def relay(self, change) -> None:
        path = self.gw_cfg.relay_dir / "relay.json"
        data = json.loads(path.read_text())
        change(data)
        path.write_text(json.dumps(data))

    def bundle(self) -> Path:
        return self.gw_cfg.relay_dir / json.loads((self.gw_cfg.relay_dir / "relay.json").read_text())["file"]


@pytest.fixture
def scene(tmp_path, monkeypatch):
    for name, value in (("STEP", 0.05), ("DRAIN_MIN", 0.2), ("DRAIN_MAX", 1.5), ("STARTING", 0.4), ("PATIENCE", 1.5), ("SILENCE", 1.0)):
        monkeypatch.setattr(node, name, value)
    monkeypatch.setattr(sb, "load_config", lambda: dict(sb.DEFAULTS))
    monkeypatch.setenv("TEST_MARKER", str(tmp_path / "hooks.log"))
    monkeypatch.delenv("TEST_FAIL_HOOK", raising=False)
    s = Scene(tmp_path, monkeypatch)
    yield s
    s.service.stop.set()
    s.service.join()
    s.halt()


def view(scene, version):
    return storage.update_view(scene.store.workers()[0]["info"], version)


def wait_for(test, seconds=5):
    limit = time.time() + seconds
    while not test():
        assert time.time() < limit
        time.sleep(0.05)


# --------------------------------------------------------------------------- copie préparée par root

def test_the_relayed_copy_is_signed_reproducible_and_private(scene):
    folder, key = scene.gw_cfg.relay_dir, scene.gw_cfg.config_dir / upd.RELAY_KEY
    first = (folder / "relay.json").read_bytes()
    upd.publish_relay(scene.gw_cfg, scene.pki / "relay.pub")
    assert (folder / "relay.json").read_bytes() == first and key.stat().st_mode & 0o777 == 0o600                   # même version : rien ne change
    scene.put("1.1.0")
    assert len(list(folder.glob("*.tar.gz"))) == 1 and json.loads(json.loads((folder / "relay.json").read_text())["statement"])["version"] == "1.1.0"
    assert "PRIVATE" not in "".join(p.read_text(errors="replace") for p in (folder / "relay.json", scene.pki / "relay.pub"))
    assert (scene.folder / "relay.pub").read_bytes() == (scene.pki / "relay.pub").read_bytes()                       # remise à l'appairage


def test_only_a_paired_worker_can_ask(scene):
    anonymous = worker.Gateway("127.0.0.1", scene.port, scene.pki / "ca.crt", None, None)
    for path in ("/v1/update", "/v1/update/bundle?sha256=x"):
        with pytest.raises(worker.Refused, match="requis"):
            anonymous.request("GET", path)
    for query in ("", "?sha256=../../etc/passwd", "?sha256=" + "0" * 64):
        assert scene.client.request("GET", "/v1/update/bundle" + query)[0] == 409
    code, content = scene.client.request("GET", "/v1/update")
    assert code == 200 and "file" not in json.loads(content)
    (scene.gw_cfg.relay_dir / "relay.json").unlink()
    assert scene.client.request("GET", "/v1/update") == (204, b"")


@pytest.mark.parametrize("where", ["/v1/ca", "/v1/pair"])
def test_the_exposed_service_cannot_hand_its_own_signing_key_to_a_new_worker(scene, tmp_path, monkeypatch, where):
    """Compromis, il détient la clé de l'autorité : seul le code d'appairage, fait par root, garantit la clé des versions."""
    _, forged = gen_keypair(tmp_path / "pirate")
    reply = gw.Handler.reply
    monkeypatch.setattr(gw.Handler, "reply", lambda self, code, payload=None: reply(self, code, {**(payload or {}), "relay": forged.read_text()} if self.path == where else payload))
    paths = sandbox_node.Paths(tmp_path / "neuf")
    if where == "/v1/ca":
        with pytest.raises(sandbox_node.NodeError, match="ne correspond pas"):
            sandbox_node.pair(f"127.0.0.1:{scene.port}", scene.code(), "neuf", paths=paths, firewall=False)
        assert not paths.relay_key.exists() and scene.store.pairing_state()["valid"]                               # rien n'a été envoyé
    else:
        sandbox_node.pair(f"127.0.0.1:{scene.port}", scene.code(), "neuf", paths=paths, firewall=False)
        assert paths.relay_key.read_bytes() == (scene.pki / "relay.pub").read_bytes()


# --------------------------------------------------------------------------- suivre la passerelle

def test_the_worker_follows_up_and_down(scene):
    assert scene.run() == 0 and scene.state()["state"] == "current" and not (scene.tmp / "hooks.log").exists()       # même version : rien à faire
    scene.put("1.1.0")
    assert view(scene, "1.1.0")["update"] == "pending"
    assert scene.run() == 0 and scene.current() == "1.1.0" and upd.previous_dir(scene.cfg).name == "1.0.0"
    assert (scene.tmp / "hooks.log").read_text().splitlines() == ["pre from=1.0.0 to=1.1.0 rollback=", "post from=1.0.0 to=1.1.0 rollback="]
    wait_for(lambda: view(scene, "1.1.0")["update"] == "current")
    assert view(scene, "1.1.0")["update_message"].startswith("Passé de la version 1.0.0")
    scene.put("1.0.0")                                                                                                # retour arrière de la passerelle
    assert scene.run() == 0 and scene.current() == "1.0.0"
    assert (scene.tmp / "hooks.log").read_text().splitlines()[-1] == "post from=1.1.0 to=1.0.0 rollback=1"             # ses fichiers système sont remis
    assert not list(scene.cfg.releases_dir.glob(".staging*")) and not (scene.cfg.state_dir / "download").exists()


def test_an_old_signed_copy_cannot_bring_a_worker_back(scene, tmp_path, monkeypatch):
    """Le service exposé peut avoir gardé une ancienne version, signée elle aussi. Un vrai retour arrière de la passerelle est signé de nouveau."""
    scene.put("1.1.0")
    old = shutil.copytree(scene.gw_cfg.relay_dir, tmp_path / "gardee")
    scene.put("1.2.0")
    assert scene.run() == 0 and scene.current() == "1.2.0"
    fresh = shutil.copytree(scene.gw_cfg.relay_dir, tmp_path / "actuelle")
    shutil.copytree(old, scene.gw_cfg.relay_dir, dirs_exist_ok=True)
    assert scene.run(now=True) == 1 and scene.current() == "1.2.0" and "plus ancienne" in scene.state()["message"]
    shutil.copytree(fresh, scene.gw_cfg.relay_dir, dirs_exist_ok=True)
    with monkeypatch.context() as clock:
        clock.setattr(upd.time, "time", lambda now=time.time: now() - 86400)                                       # horloge de la passerelle reculée
        scene.put("1.1.0")
    assert scene.run() == 0 and scene.current() == "1.1.0"
    # réinstallée, avec la clé d'une sauvegarde et une horloge juste : un nouvel appairage suffit
    state = scene.state()
    (scene.cfg.state_dir / "node.json").write_text(json.dumps({**state, "serial": state["serial"] + 10**6}))
    assert scene.run() == 1 and "de nouveau" in scene.state()["message"]
    sandbox_node.pair(f"127.0.0.1:{scene.port}", scene.code(), "labo", paths=sandbox_node.Paths(scene.tmp / "w"), firewall=False)
    assert scene.run() == 0 and scene.state()["state"] == "current"


def test_the_setting_can_ask_for_a_request_per_worker(scene, monkeypatch):
    monkeypatch.setattr(sb, "load_config", lambda: {**sb.DEFAULTS, "workers_follow": False})
    scene.put("1.1.0")
    assert scene.run() == 0 and scene.current() == "1.0.0" and scene.state()["state"] == "pending"
    scene.store.request_update(1, "1.0.9", "admin")                                                                  # demande pour une autre version : sans effet
    assert scene.run() == 0 and scene.current() == "1.0.0"
    scene.store.request_update(1, "1.1.0", "admin")
    assert scene.run() == 0 and scene.current() == "1.1.0"
    scene.store.revoke(1)
    with pytest.raises(storage.StoreError):
        scene.store.request_update(1, "1.1.0")
    assert scene.run() == 0                                                                                           # certificat révoqué : pas une panne


def test_workers_wait_while_the_gateway_tries_a_version(scene):
    scene.put("1.1.0")
    upd.write_json_atomic(scene.gw_cfg.state_dir / "status.json", {"state": "running"})
    assert scene.run() == 0 and scene.current() == "1.0.0"
    os.utime(scene.gw_cfg.state_dir / "status.json", (1, 1))                                                          # interrompue il y a longtemps
    assert scene.run() == 0 and scene.current() == "1.1.0"


def test_an_older_version_ignores_the_minimum_but_a_newer_one_does_not(scene):
    scene.put("1.2.0", min_from="1.1.0")
    assert scene.run() == 1 and scene.current() == "1.0.0" and "exige d'abord la version 1.1.0" in scene.state()["message"]
    scene.put("0.9.0", min_from="0.5.0")
    assert scene.run() == 0 and scene.current() == "0.9.0"


def test_a_version_unable_to_follow_is_refused(scene):
    scene.put("0.8.0", support=False)
    assert scene.run() == 1 and scene.current() == "1.0.0" and "garde la sienne" in scene.state()["message"]


# --------------------------------------------------------------------------- contenu refusé

@pytest.mark.parametrize("damage,expected", [("statement", "n'est pas signée"), ("signature", "n'est pas signée"), ("key", "n'est pas signée"), ("nokey", "appairez-le de nouveau"),
                                             ("sum", "somme de contrôle"), ("size", "taille annoncée"), ("shorter", "taille annoncée")])
def test_altered_content_is_refused_before_any_change(scene, damage, expected):
    scene.put("1.1.0")
    data = scene.bundle().read_bytes()
    if damage == "statement":
        scene.relay(lambda d: d.update(statement=d["statement"].replace("1.1.0", "6.6.6")))
    elif damage == "signature":
        scene.relay(lambda d: d.update(signature="AAAA"))
    elif damage == "key":                                                                                            # service compromis : il signe avec sa propre clé
        (scene.gw_cfg.config_dir / upd.RELAY_KEY).unlink()
        upd.publish_relay(scene.gw_cfg, scene.pki / "relay.pub")
    elif damage == "nokey":
        (scene.folder / "relay.pub").unlink()
    elif damage == "sum":
        scene.bundle().write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
    else:
        scene.bundle().write_bytes(data + b"x" * 1000 if damage == "size" else data[:-10])
    assert scene.run() == 1 and scene.current() == "1.0.0" and scene.state()["state"] == "failed" and expected in scene.state()["message"]
    assert not (scene.tmp / "hooks.log").exists() and scene.release_names() == ["1.0.0"]
    wait_for(lambda: view(scene, "6.6.6" if damage == "statement" else "1.1.0")["update"] == "failed")


Scene.release_names = lambda self: sorted(p.name for p in self.cfg.releases_dir.iterdir())


@pytest.mark.parametrize("statement", ['{"format":2,"version":"9.0.0","sha256":"%s","size":5}' % ("a" * 64), '{"format":1,"version":"../../x","sha256":"%s","size":5}' % ("a" * 64),
                                       '{"format":1,"version":"9.0.0","sha256":"x","size":5}', '{"format":1,"version":"9.0.0","sha256":"%s","size":99999999999}' % ("a" * 64), "[]", "texte"])
def test_a_signed_but_absurd_statement_is_refused(scene, statement, tmp_path):
    import base64
    from conftest import sign
    signature = base64.b64encode(sign(statement.encode(), scene.gw_cfg.config_dir / upd.RELAY_KEY, tmp_path)).decode()
    with pytest.raises(node.Untrusted, match="illisible"):
        n = node.Node(scene.cfg, scene.client)
        n.look = lambda: {"statement": statement, "signature": signature, "install": True, "requested": 0, "worker": {}}
        n.ask()


# --------------------------------------------------------------------------- réseau

def test_a_cut_during_the_download_is_retried_without_blame(scene, monkeypatch):
    scene.put("1.1.0")
    whole = gw.Handler.send_file

    def cut(self, path):
        size = path.stat().st_size
        self.send_response(200)
        self.send_header("Content-Length", str(size))
        self.end_headers()
        self.wfile.write(path.read_bytes()[: size // 2])
        self.wfile.flush()
        self.connection.shutdown(socket.SHUT_RDWR)
    monkeypatch.setattr(gw.Handler, "send_file", cut)
    assert scene.run() == 0 and scene.current() == "1.0.0"
    assert scene.state()["state"] == "pending" and scene.state()["failures"] == 0 and "Nouvel essai" in scene.state()["message"]
    monkeypatch.setattr(gw.Handler, "send_file", whole)
    assert scene.run() == 0 and scene.current() == "1.1.0"


def test_a_silent_gateway_changes_nothing(scene):
    assert scene.run() == 0
    before = scene.state()
    scene.put("1.1.0")
    scene.halt()
    assert scene.run() == 0 and scene.state() == before and scene.current() == "1.0.0"
    scene.start(scene.port)


# --------------------------------------------------------------------------- analyse en cours

def test_the_update_waits_for_the_analysis_and_takes_no_new_work(scene, monkeypatch):
    monkeypatch.setattr(node, "DRAIN_MAX", 10)
    monkeypatch.setattr(worker, "UPDATE_STATE", scene.cfg.state_dir / "node.json")
    a = scene.store.submit(b"abc", "a.pdf", "pdf")
    task = scene.store.lease(1)
    scene.put("1.1.0")
    done = []
    t = threading.Thread(target=lambda: done.append(scene.run()))
    t.start()
    wait_for(worker.updating)
    scene.store.submit(b"def", "b.pdf", "pdf")
    assert worker.work_once(scene.client, ask=lambda r: (CAPS, b"")) is False and scene.store.get(2)["state"] == "attente"           # plus de travail pris
    time.sleep(0.6)
    assert not done and scene.current() == "1.0.0" and view(scene, "1.1.0")["update"] == "updating"
    scene.store.fail(1, a["id"], task["lease"], "fini", True)
    t.join(20)
    assert done == [0] and scene.current() == "1.1.0" and not worker.updating()


def test_an_endless_analysis_does_not_block_the_update_for_ever(scene):
    scene.store.submit(b"abc", "a.pdf", "pdf")
    scene.store.lease(1)
    scene.put("1.1.0")
    assert scene.run() == 0 and scene.current() == "1.1.0"


# --------------------------------------------------------------------------- santé et retour arrière

@pytest.mark.parametrize("fault,expected", [("mute", "aucun contact"), ("engine", "Aucun moteur"), ("units", "ne démarre pas"), ("hook", "paquets"), ("updater", "ne sait plus demander")])
def test_a_faulty_version_is_undone_announced_and_not_retried_in_a_loop(scene, fault, expected, monkeypatch):
    scene.put("1.1.0", post="[ -n \"$SPAMBUNTU_ROLLBACK\" ] || { echo 'Erreur : il manque des paquets' >&2; exit 1; }" if fault == "hook" else "")
    if fault == "updater":
        program = scene.gw_cfg.releases_dir / "1.1.0/updater/spambuntu_update_node.py"
        program.write_text("raise SystemExit(1)\n" + program.read_text().replace("from __future__ import annotations", ""))
        scene.put("1.1.0")
    if fault == "units":
        real = upd.set_link
        monkeypatch.setattr(upd, "set_link", lambda link, target: (real(link, target), link.name == "current" and ((scene.tmp / "arretes").touch() if "1.1.0" in target else (scene.tmp / "arretes").unlink())))
    scene.service.broken |= {"1.1.0"} if fault == "mute" else set()
    scene.service.engineless |= {"1.1.0"} if fault == "engine" else set()
    assert scene.run() == 1 and scene.current() == "1.0.0" and scene.release_names() == ["1.0.0"]
    state = scene.state()
    assert state["state"] == "failed" and expected in state["message"] and "Retour automatique à la version 1.0.0" in state["message"] and state["failures"] == 1
    wait_for(lambda: view(scene, "1.1.0")["update"] == "failed")
    log = (scene.tmp / "hooks.log").read_text()
    assert scene.run() == 0 and (scene.tmp / "hooks.log").read_text() == log                                          # trop tôt : pas de nouvel essai
    scene.store.request_update(1, "1.1.0", "admin")                                                                  # bouton « Réessayer »
    assert scene.run() == 1 and scene.state()["failures"] == 2 and scene.state()["next"] - time.time() > 600
    assert scene.run() == 0 and scene.state()["failures"] == 2                                                        # une demande vaut un essai
    scene.service.broken.clear(), scene.service.engineless.clear()
    monkeypatch.undo() if fault == "units" else None
    monkeypatch.setenv("SPAMBUNTU_CONF", str(scene.conf)), monkeypatch.setenv("TEST_MARKER", str(scene.tmp / "hooks.log"))
    if fault != "units":
        scene.put("1.1.1")
        assert scene.run() == 0 and scene.current() == "1.1.1" and scene.state()["failures"] == 0                     # version corrigée : tout de suite


def test_delays_grow_and_stay_bounded(scene):
    n = node.Node(scene.cfg, scene.client)
    for expected in (300, 900, 3600, 21600, 86400, 86400):
        n.failed("9.0.0", "x")
        assert abs(n.state["next"] - time.time() - expected) < 3


def test_a_network_cut_is_not_the_fault_of_the_new_version(scene):
    """La passerelle disparaît juste après la bascule (elle se met elle-même à jour, par exemple)."""
    scene.put("1.1.0", post=f"touch {scene.tmp}/bascule")
    threading.Thread(target=lambda: (wait_for((scene.tmp / "bascule").exists, 20), scene.halt()), daemon=True).start()
    assert scene.run() == 0 and scene.current() == "1.1.0" and scene.state()["unconfirmed"] == "1.1.0" and "contrôle à finir" in scene.state()["message"]
    scene.start(scene.port)
    wait_for(lambda: scene.store.worker_status(1)["version"] == "1.1.0")
    assert scene.run() == 0 and scene.state()["unconfirmed"] == "" and "confirmée" in scene.state()["message"]


def test_a_mute_worker_is_undone_once_the_gateway_is_back(scene):
    scene.put("1.1.0", post=f"touch {scene.tmp}/bascule")
    scene.service.broken = {"1.1.0"}
    threading.Thread(target=lambda: (wait_for((scene.tmp / "bascule").exists, 20), scene.halt()), daemon=True).start()
    assert scene.run() == 0 and scene.current() == "1.1.0"
    scene.start(scene.port)
    assert scene.run() == 0 and scene.run() == 0 and scene.current() == "1.1.0"                                        # laisse au worker le temps de revenir
    assert scene.run() == 1 and scene.current() == "1.0.0" and scene.state()["state"] == "failed" and "aucun contact" in scene.state()["message"]
    assert scene.run() == 0 and scene.current() == "1.0.0"


def cut_installation(scene) -> None:
    scene.put("1.1.0")
    release(scene.cfg.releases_dir / "1.1.0", "1.1.0")
    upd.set_link(scene.cfg.previous_link, "releases/1.0.0")
    upd.set_link(scene.cfg.current_link, "releases/1.1.0")
    node.Node(scene.cfg, scene.client).save(state="updating", version="1.1.0", message="Installation en cours")


@pytest.mark.parametrize("trouble", ["muette", "sans clé"])
def test_a_cut_installation_is_undone_even_if_the_gateway_cannot_help(scene, trouble):
    cut_installation(scene)
    if trouble == "muette":
        scene.halt()
    else:
        (scene.folder / "relay.pub").unlink()
    assert scene.run() == 1 and scene.current() == "1.0.0" and "interrompue" in scene.state()["message"]


def test_a_late_rollback_cut_by_a_power_loss_is_finished(scene, monkeypatch):
    """Retour décidé après coup (la passerelle est revenue et ne voit pas ce worker), coupé alors que le lien est déjà revenu."""
    test_a_network_cut_is_not_the_fault_of_the_new_version(scene)
    n = node.Node(scene.cfg, scene.client)
    with monkeypatch.context() as cut:
        cut.setattr(upd, "run_hook", lambda *a: (_ for _ in ()).throw(KeyboardInterrupt))
        with pytest.raises(KeyboardInterrupt):
            n.go_back("1.1.0", "Essai")
    assert scene.current() == "1.0.0" and scene.state()["state"] == "updating"
    status = scene.cfg.state_dir / "status.json"
    status.write_text(json.dumps({**json.loads(status.read_text()), "pid": 1}))
    hooks = scene.tmp / "hooks.log"
    hooks.write_text("")
    assert scene.run() == 1 and scene.current() == "1.0.0" and "interrompue" in scene.state()["message"]
    assert hooks.read_text().splitlines() == ["post from= to=1.0.0 rollback=1"]


def test_a_rollback_cut_by_a_power_loss_is_finished(scene):
    """Le lien est déjà revenu, pas les fichiers système (pare-feu compris) : la passerelle n'est peut-être plus joignable."""
    scene.put("1.1.0")
    node.Node(scene.cfg, scene.client).save(state="updating", version="1.1.0", message="Installation en cours")
    upd.Progress(scene.cfg, "node", "1.0.0", "1.1.0").step("rollback", 95, "x")
    status = scene.cfg.state_dir / "status.json"
    status.write_text(json.dumps({**json.loads(status.read_text()), "pid": 1}))
    scene.halt()
    assert scene.run() == 1 and scene.current() == "1.0.0" and "interrompue" in scene.state()["message"] and scene.state()["version"] == "1.1.0"
    assert (scene.tmp / "hooks.log").read_text().splitlines() == ["post from= to=1.0.0 rollback=1"]


def test_an_installation_cut_by_a_power_loss_is_undone_then_retried(scene):
    cut_installation(scene)
    assert scene.run() == 1 and scene.current() == "1.0.0" and "interrompue" in scene.state()["message"]
    assert scene.run(now=True) == 0 and scene.current() == "1.1.0"


def test_failed_rollback_asks_for_help(scene, monkeypatch):
    scene.put("1.1.0")
    scene.service.broken = {"1.0.0", "1.1.0"}
    assert scene.run() == 1 and "intervention manuelle requise" in scene.state()["message"]


# --------------------------------------------------------------------------- paquets

def test_missing_packages_are_named_before_any_change(tmp_path):
    """Vrai pre-update.sh ; seuls le fichier de rôle et dpkg sont remplacés."""
    new = tmp_path / "new"
    (new / "webui").mkdir(parents=True), (new / "updater").mkdir(), (tmp_path / "bin").mkdir()
    for name in ("webui/app.py", "updater/spambuntu_update.py", "install.sh"):
        (new / name).write_text("")
    (new / "packages-sandbox.txt").write_text("# paquets\nopenssl\nqemu-nouveau\nautre-outil\n")
    (tmp_path / "role").write_text("sandbox\n")
    (tmp_path / "bin/dpkg").write_text('#!/bin/sh\n[ "$2" = openssl ]\n')
    (tmp_path / "bin/apt-get").write_text(f'#!/bin/sh\ntouch {tmp_path}/apt\n')
    [os.chmod(tmp_path / "bin" / n, 0o755) for n in ("dpkg", "apt-get")]
    script = (ROOT / "appliance/hooks/pre-update.sh").read_text().replace('"${DESTDIR:-}/etc/spambuntu/role"', f'"{tmp_path}/role"')
    (tmp_path / "pre.sh").write_text(script)
    env = {"PATH": f"{tmp_path}/bin:{os.environ['PATH']}", "SPAMBUNTU_NEW_DIR": str(new)}
    r = subprocess.run(["bash", str(tmp_path / "pre.sh")], env=env, capture_output=True, text=True)
    assert r.returncode == 1 and "Erreur : " in r.stderr and "qemu-nouveau autre-outil." in r.stderr and "openssl." not in r.stderr and "sudo apt install" in r.stderr
    assert not (tmp_path / "apt").exists()                                                                             # aucune tentative réseau
    (new / "packages-sandbox.txt").write_text("openssl\n")
    assert subprocess.run(["bash", str(tmp_path / "pre.sh")], env=env, capture_output=True).returncode == 0


def test_the_reason_given_by_a_hook_reaches_the_administrator(scene, tmp_path):
    folder = release(tmp_path / "r", "2.0.0")
    (folder / "hooks/pre-update.sh").write_text("echo 'Erreur : il manque qemu-nouveau' >&2; exit 1\n")
    with pytest.raises(upd.UpdateError, match="^il manque qemu-nouveau"):
        upd.run_hook(upd.Progress(scene.cfg, "x", "1", "2"), folder, "pre-update.sh", {})


# --------------------------------------------------------------------------- ce qu'annonce un worker

def test_what_a_worker_says_is_bounded():
    long = "0.4.0-rc.1.dev.20261225191452.gf620152"
    info = gw.clean_info({**CAPS, "version": long, "update": {"state": "failed", "version": long, "message": "x\n" * 2000, "at": 12}})
    assert info["version"] == long and info["update"]["version"] == long and len(info["update"]["message"]) == 600 and "\n" not in info["update"]["message"]
    evil = gw.clean_info({"version": "<b>1</b>" * 50, "update": {"state": "<x>", "version": ["a"], "message": {}, "at": -5}})
    assert "<" not in evil["version"] and len(evil["version"]) <= 60 and evil["update"] == {"state": "", "version": "", "message": "", "at": 0}
    assert gw.clean_info({"update": "texte"})["update"] == {}


def test_states_shown_by_the_console():
    now, info = 10_000, lambda version, state, target, at=9_990: {"version": version, "update": {"state": state, "version": target, "message": "m", "at": at}}
    see = lambda i: storage.update_view(i, "2.0.0", now)["update"]  # noqa: E731
    assert [see(i) for i in (info("2.0.0", "current", "2.0.0"), info("1.0.0", "updating", "2.0.0"), info("1.0.0", "failed", "2.0.0"), info("1.0.0", "failed", "1.5.0"), info("1.0.0", "current", "1.0.0"),
                             info("1.0.0", "updating", "2.0.0", 100), {}, {"version": "1.0.0"})] == ["current", "updating", "failed", "pending", "pending", "failed", "pending", "pending"]
    assert "ne s'est pas encore connecté" in storage.update_view({}, "2.0.0")["update_message"]
    view = lambda i, **k: (lambda v: (v["update"], v["update_due"], v["update_message"]))(storage.update_view(i, "2.0.0", now, **k))  # noqa: E731
    past, failed = info("1.0.0", "failed", "1.5.0"), info("1.0.0", "failed", "2.0.0")
    assert view(past) == ("pending", True, "Ce worker prendra cette version dans les deux minutes")                      # l'échec d'une version passée ne concerne plus personne
    assert view(past, busy=1)[2].startswith("Ce worker finit son analyse") and view(past, follow=False) == ("pending", False, "Ce worker attend votre demande")
    assert view(past, follow=False, asked=9_995)[:2] == ("pending", True)                                             # la demande faite dans la console se voit tout de suite
    assert view(failed, asked=9_980) == ("failed", True, "m") and view(failed, asked=9_995)[0] == "pending"


def test_command_line_of_the_console(scene, monkeypatch, capsys):
    monkeypatch.setattr(storage, "Store", lambda: scene.store)
    monkeypatch.setattr(ctl, "drop_privileges", lambda: None)
    monkeypatch.setattr(ctl, "version", lambda: "1.1.0")
    scene.put("1.1.0")
    wait_for(lambda: scene.store.workers()[0]["info"])
    assert ctl.main(["workers"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["version"] == "1.1.0" and data["follow"] is True and {k: data["workers"][0][k] for k in ("version", "update")} == {"version": "1.0.0", "update": "pending"}
    assert {"update_message", "updated_at"} <= set(data["workers"][0])
    assert ctl.main(["update-worker", "1", "--actor", "admin"]) == 0 and scene.store.requested_update(1, "1.1.0") > 0
    capsys.readouterr()
    assert ctl.main(["update-worker", "9"]) == 1 and "introuvable" in capsys.readouterr().out


def test_an_existing_database_receives_the_new_tables(tmp_path):
    db = sqlite3.connect(tmp_path / "file.db")
    old = storage.SCHEMA.split("CREATE TABLE IF NOT EXISTS updates", 1)
    db.executescript(old[0] + old[1].split(");\n", 1)[1])                                                               # base d'une version précédente
    db.close()
    store = storage.Store(tmp_path)
    worker_id = store.add_worker("w", "a" * 64, "")
    store.request_update(worker_id, "1.0.0")
    store.revoke(worker_id), store.forget(worker_id)
    assert store.requested_update(worker_id, "1.0.0") == 0


# --------------------------------------------------------------------------- unités et sauvegarde

def test_units_and_manifests():
    units, manifests = ROOT / "appliance/systemd", ROOT / "appliance/manifest.d"
    gateway = (units / "spambuntu-sandbox-gw.service").read_text()
    assert gateway.index("sandboxctl init") < gateway.index("ExecStartPre=+-/usr/local/sbin/spambuntu-update relay") < gateway.index("ExecStart=/usr/bin/python3")
    assert "dir 0755 root:root /var/lib/spambuntu/update/relay" in (manifests / "20-noeuds.conf").read_text()                      # lue par les deux services exposés
    assert "enable spambuntu-sandbox-update.timer" in (manifests / "90-worker.conf").read_text() and "OnUnitInactiveSec=2min" in (units / "spambuntu-sandbox-update.timer").read_text()
    import importlib.util
    spec = importlib.util.spec_from_file_location("snap", ROOT / "appliance/updater/spambuntu_snapshot.py")
    snap = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(snap)
    assert snap.SPARED.fullmatch("spambuntu-sandbox-update.service") and snap.SPARED.fullmatch("spambuntu-sandbox-update.timer")      # le retour arrière ne s'arrête pas lui-même
    assert not snap.SPARED.fullmatch("spambuntu-sandbox-worker.service")


def test_the_relay_key_follows_the_workers_in_a_backup(tmp_path):
    backup_node(tmp_path / "ancienne", [("labo", "a" * 64)])
    key = tmp_path / "ancienne" / backup.RELAY_KEY.lstrip("/")
    key.write_bytes(subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519"], capture_output=True, check=True).stdout)
    files = backup.unpack(backup.decrypt(backup.make(PHRASE, {"sandbox"}, tmp_path / "ancienne")[1], PHRASE))[1]
    backup_node(tmp_path / "neuve")
    backup.restore(files, ["sandbox"], tmp_path / "neuve", apply=lambda: None, run=lambda *a, **k: None)
    assert (tmp_path / "neuve" / backup.RELAY_KEY.lstrip("/")).read_bytes() == key.read_bytes()
    for bad in (b"texte", subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout"], capture_output=True, check=True).stdout):
        with pytest.raises(backup.BackupError, match="clé qui signe"):
            backup.restore({**files, backup.RELAY_KEY: (bad, 0o600, "root:root")}, ["sandbox"], tmp_path / "neuve", apply=lambda: None, run=lambda *a, **k: None)
