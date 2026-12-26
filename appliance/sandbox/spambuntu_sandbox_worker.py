#!/usr/bin/env python3
"""Worker de détonation (service `spambuntu-sandbox-worker`, compte sans privilège `spambuntu-sandbox`).

Il n'ouvre aucun port : il demande du travail à la passerelle (TLS mutuel, port 8444), fait tourner l'échantillon dans une
microVM jetable par le lanceur local (spambuntu_sandbox_vmm), contrôle le rapport et le rend. Tant qu'il travaille, il
prolonge son bail ; s'il meurt, le bail expire et la passerelle confie l'analyse à un autre worker (ou à lui, redémarré).
"""
from __future__ import annotations

import contextlib
import http.client
import io
import json
import os
import re
import signal
import socket
import ssl
import sys
import tarfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))                                       # exécuté avec python3 -I
import spambuntu_sandbox_report as reports  # noqa: E402
import spambuntu_sandbox_vmm as vmm  # noqa: E402

CONF = Path("/etc/spambuntu/sandbox/worker.json")
KEY, CERT, CA = (CONF.parent / n for n in ("worker.key", "worker.crt", "gateway-ca.crt"))
VERSION_FILE = HERE.parent / "VERSION"
UPDATE_STATE = Path("/var/lib/spambuntu/update/node.json")           # écrit par root (spambuntu-update node) : état de la mise à jour de ce worker
DRAIN = 20 * 60                                                      # une mise à jour annoncée depuis plus longtemps a été interrompue
SERVER_NAME = "passerelle.sandbox.spambuntu.internal"               # nom fixe du certificat de la passerelle (son adresse peut changer)
MAX_SAMPLE = 100 * 1024 * 1024
AGENT_FILES = ("agent.py", "observe.py", "deob.py", "office_uno.py", "jsemu.js")


class WorkerError(Exception):
    pass


class Refused(WorkerError):
    """La passerelle a répondu et refuse (certificat révoqué, tâche retirée…)."""


# --------------------------------------------------------------------------- détonation

def build_input(sample: bytes, job: dict) -> bytes:
    """Disque d'entrée de la microVM : archive tar brute (tâche, échantillon, agent de la version installée)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        def add(name: str, data: bytes) -> None:
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o644
            tar.addfile(info, io.BytesIO(data))
        for name in AGENT_FILES:
            add(f"agent/{name}", (HERE / "guest" / name).read_bytes())
        add("agent/spambuntu_sandbox.py", (HERE / "spambuntu_sandbox.py").read_bytes())
        add("job.json", json.dumps(job, ensure_ascii=False).encode("utf-8"))
        add("echantillon", sample)
    return buf.getvalue()


def clean_job(task: dict, size: int, factor: int) -> dict:
    """Tâche transmise à la microVM : seulement les champs attendus, bornés."""
    timeout = task.get("timeout", 90)
    timeout = min(600, max(20, timeout)) if isinstance(timeout, int) else 90
    name = re.sub(r"[\x00-\x1f\x7f/\\]", "_", str(task.get("name", "")))[:200] or "piece_jointe"
    passwords = [str(p)[:60] for p in task.get("passwords", []) if isinstance(p, str) and p][:10]
    return {"sha256": task["sha256"], "size": size, "kind": task["kind"] if task.get("kind") in reports.KINDS else "other", "name": name,
            "timeout": timeout * factor, "factor": factor, "passwords": passwords, "max_depth": 3, "max_members": 15}


def detonate(sample: bytes, task: dict, ask=vmm.ask) -> dict:
    """Une analyse complète : enveloppe prête à rendre à la passerelle. Lève WorkerError (panne) ou ReportError (rapport refusé)."""
    try:
        state, _ = ask({"op": "status"})
        if not state.get("engine"):
            raise WorkerError(state.get("error") or "aucun moteur de microVM")
        factor = int(state.get("factor", 1))
        job = clean_job(task, len(sample), factor)
        answer, disk = ask({"op": "run", "timeout": job["timeout"]}, build_input(sample, job), timeout=job["timeout"] + 60 * factor + 60)
    except vmm.VmError as exc:
        raise WorkerError(str(exc)) from None
    try:
        raw, png, final = reports.unpack_disk(disk)
        guest = reports.clean(raw)
    except reports.ReportError as exc:
        last = [line for line in answer.get("console", "").splitlines() if line.strip()][-3:]
        print(f"rapport refusé : {exc} ; fin : {answer.get('end')} (code {answer.get('status')}) ; console : {' | '.join(last)[:400]}", file=sys.stderr)
        raise
    if guest["sample"]["sha256"] != task["sha256"]:
        raise reports.ReportError("le rapport porte sur un autre échantillon")
    if not final:
        guest["timed_out"], guest["complete"] = True, False
        guest["notes"] = [*guest["notes"][:29], "La microVM a été arrêtée avant la fin de l'analyse : résultat partiel."]
    return reports.envelope(guest, reports.clean_png(png), answer["engine"], state["image"], int(answer["seconds"] * 1000))


# --------------------------------------------------------------------------- passerelle

class Gateway:
    """Client HTTPS de la passerelle. Certificat vérifié par la seule autorité reçue à l'appairage. `name` : nom porté par ce certificat (les
    nœuds Boîtes s'en servent aussi, sur un autre port : updater/spambuntu_update_node.py)."""
    name = SERVER_NAME

    def __init__(self, host: str, port: int, ca: Path = CA, cert: Path | None = CERT, key: Path | None = KEY, name: str = SERVER_NAME):
        self.host, self.port, self.name = host, port, name
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)          # vérifie le certificat et le nom ; aucune autre autorité que la nôtre
        self.context.load_verify_locations(str(ca))
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        if cert:
            self.context.load_cert_chain(str(cert), str(key))

    @contextlib.contextmanager
    def exchange(self, method: str, path: str, data: bytes | None, timeout: float):
        """Réponse HTTP ouverte. Toute coupure, avant ou pendant la lecture, devient WorkerError."""
        try:
            raw = socket.create_connection((self.host, self.port), timeout=min(timeout, 15))
            with self.context.wrap_socket(raw, server_hostname=self.name) as sock:
                sock.settimeout(timeout)
                conn = http.client.HTTPConnection(self.host, self.port)
                conn.sock = sock
                conn.request(method, path, data, {"Content-Type": "application/json"} if data else {})
                yield conn.getresponse()
        except (OSError, http.client.HTTPException) as exc:
            raise WorkerError(f"Passerelle injoignable ({type(exc).__name__}: {str(exc)[:160]})") from None

    def request(self, method: str, path: str, body=None, timeout: float = 60, limit: int = 1 << 20) -> tuple:
        """(code, corps). Lève WorkerError si la passerelle est injoignable, Refused si elle refuse l'accès."""
        data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
        with self.exchange(method, path, data, timeout) as response:
            content = response.read(limit + 1)
        if len(content) > limit:
            raise WorkerError("Réponse de la passerelle trop longue")
        if response.status in (401, 403):
            raise Refused(_message(content) or "accès refusé")
        return response.status, content

    def receive(self, path: str, out, size: int, timeout: float = 60, total: float = 1800) -> None:
        """Écrit dans `out` (fichier ouvert) un contenu dont la taille est connue. WorkerError : coupure ou refus passager, à réessayer.
        ValueError : la passerelle annonce une autre taille ; rien n'est lu."""
        limit, done = time.monotonic() + total, 0
        with self.exchange("GET", path, None, timeout) as response:
            if response.status != 200:
                message = _message(response.read(4096)) or f"Réponse {response.status} de la passerelle"
                raise (Refused if response.status in (401, 403) else WorkerError)(message)
            if response.getheader("Content-Length") != str(size):
                raise ValueError(f"taille annoncée : {str(response.getheader('Content-Length'))[:20]} octets au lieu de {size}")
            while done < size:
                chunk = response.read(min(1 << 16, size - done))
                if not chunk or time.monotonic() > limit:
                    raise WorkerError(f"Téléchargement interrompu ({done} octets sur {size})")
                out.write(chunk)
                done += len(chunk)

    def call(self, path: str, body: dict, timeout: float = 60) -> dict:
        code, content = self.request("POST", path, body, timeout)
        if code == 204:
            return {}
        if code != 200:
            raise WorkerError(_message(content) or f"Réponse {code} de la passerelle")
        try:
            data = json.loads(content)
            if not isinstance(data, dict):
                raise ValueError
            return data
        except ValueError:
            raise WorkerError("Réponse illisible de la passerelle") from None


def _message(content: bytes) -> str:
    try:
        return re.sub(r"[\x00-\x1f\x7f]", " ", str(json.loads(content).get("error", "")))[:200]
    except (ValueError, AttributeError):
        return ""


# --------------------------------------------------------------------------- boucle de travail

def version() -> str:
    try:
        return VERSION_FILE.read_text(encoding="utf-8").strip()[:60]
    except OSError:
        return "?"


def update_state(path: Path | None = None) -> dict:
    """Où en est la mise à jour de ce worker, d'après le programme qui s'en charge."""
    try:
        data = json.loads((path or UPDATE_STATE).read_text(encoding="utf-8"))
        return {"state": str(data["state"]), "version": str(data["version"])[:60], "message": str(data["message"])[:600], "at": int(data["at"])}
    except (OSError, ValueError, KeyError, TypeError):
        return {"state": "", "version": "", "message": "", "at": 0}


def updating() -> bool:
    """Une mise à jour va remplacer ce programme : ne plus prendre de travail."""
    state = update_state()
    return state["state"] == "updating" and 0 <= time.time() - state["at"] < DRAIN


def capabilities(ask=vmm.ask) -> dict:
    """État annoncé à la passerelle à chaque demande de travail."""
    try:
        state, _ = ask({"op": "status"})
    except vmm.VmError as exc:
        return {"version": version(), "update": update_state(), "engine": "", "image": "", "slots": 1, "memory_mb": 0, "error": str(exc)[:200]}
    return {"version": version(), "update": update_state(), "engine": state.get("engine", ""), "image": state.get("image", ""), "slots": state.get("slots", 1),
            "memory_mb": state.get("memory_mb", 0), "error": str(state.get("error", ""))[:200]}


class Heartbeat:
    """Prolonge le bail d'une tâche pendant l'analyse."""

    def __init__(self, gateway: Gateway, task: dict, every: float):
        self.gateway, self.task, self.every, self.done = gateway, task, every, threading.Event()

    def __enter__(self):
        threading.Thread(target=self._beat, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.done.set()

    def _beat(self) -> None:
        while not self.done.wait(self.every):
            try:
                self.gateway.call("/v1/extend", {"task": self.task["id"], "lease": self.task["lease"]}, timeout=20)
            except WorkerError:
                continue                                          # une coupure courte ne perd pas l'analyse : le bail dure plusieurs battements


def work_once(gateway: Gateway, ask=vmm.ask, detonator=detonate) -> bool:
    """Demande une tâche et la traite. False s'il n'y avait rien à faire. Lève WorkerError si la passerelle ne répond pas."""
    caps = capabilities(ask)
    if not caps["engine"] or updating():
        gateway.call("/v1/hello", caps, timeout=20)                 # signale la panne ou la mise à jour à la console, sans prendre de travail
        return False
    task = gateway.call("/v1/lease", caps, timeout=60)
    if not task:
        return False
    if not re.fullmatch(r"[0-9a-f]{64}", str(task.get("sha256", ""))) or not isinstance(task.get("id"), int) or not isinstance(task.get("lease"), str):
        raise WorkerError("Tâche illisible")
    print(f"analyse {task['id']} : {task['sha256'][:16]}… ({task.get('kind')})", flush=True)
    done = {"task": task["id"], "lease": task["lease"]}
    with Heartbeat(gateway, task, max(5, min(60, int(task.get("lease_seconds", 90)) // 3))):
        try:
            code, sample = gateway.request("GET", f"/v1/sample?task={task['id']}&lease={task['lease']}", timeout=120, limit=MAX_SAMPLE)
            import hashlib
            if code != 200 or hashlib.sha256(sample).hexdigest() != task["sha256"]:
                raise WorkerError("Échantillon incomplet ou altéré")
            result = detonator(sample, task, ask)
        except reports.ReportError as exc:
            gateway.call("/v1/fail", {**done, "reason": f"Rapport refusé : {exc}", "final": True})
            return True
        except Refused:
            raise
        except WorkerError as exc:
            gateway.call("/v1/fail", {**done, "reason": str(exc), "final": False})
            return True
        for attempt in range(5):                                    # le rapport ne doit pas être perdu pour une coupure réseau
            try:
                gateway.call("/v1/report", {**done, "report": result}, timeout=120)
                print(f"analyse {task['id']} : rapport rendu ({result['engine']}, {result['duration_ms'] // 1000} s)", flush=True)
                break
            except Refused:
                raise
            except WorkerError as exc:
                print(f"analyse {task['id']} : rapport non remis ({exc})", file=sys.stderr, flush=True)
                time.sleep(2 ** attempt)
    return True


def loop(conf: Path = CONF, stop: threading.Event | None = None) -> None:
    stop, said = stop or threading.Event(), ""
    while not stop.is_set():
        try:
            cfg = json.loads(conf.read_text(encoding="utf-8"))
            gateway = Gateway(cfg["address"], int(cfg["port"]))
            busy = work_once(gateway)
            pause, message = (0 if busy else 2), ""
        except FileNotFoundError:
            pause, message = 10, "non appairé : spambuntu-sandbox pair --gateway HÔTE --code CODE"
        except Refused as exc:
            pause, message = 30, f"la passerelle refuse ce worker : {exc}"
        except (WorkerError, OSError, ssl.SSLError, ValueError, KeyError) as exc:
            pause, message = 10, str(exc)
        if message and message != said:
            print(message, file=sys.stderr, flush=True)
        said = message
        stop.wait(pause)


def main() -> int:
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))            # le bail expire tout seul : rien à sauver
    slots = max(1, min(8, vmm.load_conf().get("slots", 1)))
    for _ in range(slots - 1):
        threading.Thread(target=loop, args=(CONF, stop), daemon=True).start()
    loop(CONF, stop)
    return 0


if __name__ == "__main__":
    sys.exit(main())
