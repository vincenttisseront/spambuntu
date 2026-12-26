#!/usr/bin/env python3
"""Service qui parle aux workers de détonation (port 8444, TLS mutuel, compte dédié sans privilège).

Il n'écoute que si la détonation est activée. Les workers viennent chercher le travail ; la passerelle ne les joint jamais.

  sans certificat   GET  /v1/ca        certificat de l'autorité et clé des versions (vérifiés par le worker grâce au code d'appairage)
                    POST /v1/pair      {code, csr, name} -> {cert, worker} : un code, un worker, 15 minutes
  avec certificat   POST /v1/lease     {état du worker} -> tâche {id, lease, sha256, name, kind, timeout…} ou 204
                    POST /v1/hello     {état du worker} : signale une panne sans demander de travail
                    GET  /v1/sample    ?task=&lease= : contenu de l'échantillon confié
                    GET  /v1/update    version de la passerelle, déclaration signée par root, et « install » : ce worker doit-il s'y mettre ?
                    GET  /v1/update/bundle ?sha256= : l'archive de cette version
                    POST /v1/extend    {task, lease} : le worker travaille toujours
                    POST /v1/report    {task, lease, report}
                    POST /v1/fail      {task, lease, reason, final}

Tout ce que dit un worker est contrôlé : il peut avoir été compromis par ce qu'il analyse. Il n'accède qu'à l'échantillon
qu'on lui a confié, et son rapport repasse par le même contrôle strict que celui de la microVM.

La version transmise aux workers est préparée et signée par root (`spambuntu-update relay`) : ce service, exposé au réseau, la
distribue sans pouvoir ni la modifier ni en fabriquer une autre.
"""
from __future__ import annotations

import collections
import contextlib
import http.server
import json
import os
import re
import signal
import socket
import ssl
import sys
import threading
import time
import urllib.parse
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # exécuté avec python3 -I
import spambuntu_sandbox as sb  # noqa: E402
import spambuntu_sandbox_pki as pki  # noqa: E402
import spambuntu_sandbox_report as reports  # noqa: E402
import spambuntu_sandbox_store as storage  # noqa: E402

BIND = ("0.0.0.0", 8444)
MAX_REPORT_BODY = reports.MAX_REPORT * 2 + reports.MAX_PREVIEW * 2      # JSON échappé et aperçu en base64
MAX_SMALL_BODY = 16 * 1024
POLL = 20                               # secondes d'attente d'une tâche avant de répondre « rien à faire »
MAX_CONNECTIONS, MAX_PER_HOST = 64, 24    # un worker en ouvre deux par analyse, huit analyses au plus : seul, il ne prend pas toute la place
ANONYMOUS, LONGEST = 30, 1800             # durée totale d'une connexion, sans et avec certificat, quel que soit son débit
RELAY = Path("/var/lib/spambuntu/update/relay")                     # écrit par root, lu ici
UPDATE_STATUS = RELAY.parent / "status.json"                          # mise à jour de la passerelle elle-même


def clean_info(raw: dict) -> dict:
    """État annoncé par un worker : champs connus, bornés."""
    def text(key, limit):
        value = raw.get(key, "")
        return re.sub(r"[\x00-\x1f\x7f]", " ", value)[:limit] if isinstance(value, str) else ""

    def number(key, high):
        value = raw.get(key, 0)
        return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= high else 0
    engine, told = text("engine", 20), raw.get("update")
    update = storage.clean_update(told) if isinstance(told, dict) else {}
    return {"version": re.sub(r"[^0-9A-Za-z.+?-]", "", text("version", 60)), "update": update, "engine": engine if engine in reports.ENGINES else "", "image": text("image", 40),
            "slots": number("slots", 64), "memory_mb": number("memory_mb", 1 << 20), "error": text("error", 200)}


def relay(folder: Path) -> dict | None:
    """Version à transmettre : {"statement", "signature", "file", "version", "sha256", "size"}, ou None. Écrite par root."""
    try:
        data = json.loads((folder / "relay.json").read_text(encoding="utf-8"))
        said = json.loads(data["statement"])
        if not re.fullmatch(r"[0-9a-f]{24}\.tar\.gz", data["file"]):
            return None
        return {"statement": data["statement"], "signature": data["signature"], "file": data["file"], "version": said["version"], "sha256": said["sha256"]}
    except (OSError, ValueError, KeyError, TypeError):
        return None


def on_trial(path: Path) -> bool:
    """La passerelle est-elle en train d'essayer une version ? Elle peut encore y renoncer : les workers attendent."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data["state"] == "running" and time.time() - path.stat().st_mtime < 900
    except (OSError, ValueError, KeyError, TypeError):
        return False


class Handler(http.server.BaseHTTPRequestHandler):
    server_version, sys_version, protocol_version = "spambuntu-sandbox-gw", "", "HTTP/1.1"
    timeout = 60

    @property
    def store(self) -> storage.Store:
        return self.server.store

    def log_message(self, *args):
        pass

    def setup(self):
        self.request.settimeout(15)
        self.request.do_handshake()                     # ici, dans le fil de la connexion : un client lent ne bloque pas les autres
        self.fuse = threading.Timer(LONGEST if self.request.getpeercert(binary_form=True) else ANONYMOUS, self.cut)
        self.fuse.daemon = True
        self.fuse.start()
        super().setup()
        self.close_connection = True

    def finish(self):
        self.fuse.cancel()
        super().finish()

    def cut(self) -> None:
        with contextlib.suppress(OSError):
            socket.socket.shutdown(self.request, socket.SHUT_RDWR)      # sous TLS : réveille le fil bloqué en lecture ou en écriture

    def reply(self, code: int, payload: dict | None = None) -> None:
        body = b"" if payload is None else json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def raw_body(self, limit: int) -> bytes:
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            raise storage.StoreError("Longueur manquante") from None
        if not 0 <= length <= limit:
            raise storage.StoreError("Demande trop grosse")
        return self.rfile.read(length) or b"{}"

    def body(self, limit: int) -> dict:
        raw = self.raw_body(limit)
        try:
            data = json.loads(raw)
        except (ValueError, RecursionError):
            raise storage.StoreError("Demande illisible") from None
        if not isinstance(data, dict):
            raise storage.StoreError("Demande invalide")
        return data

    def worker(self) -> dict | None:
        """Worker authentifié par son certificat, ou None (réponse déjà envoyée)."""
        der = self.request.getpeercert(binary_form=True)
        found = self.store.worker_by_fingerprint(pki.fingerprint(der)) if der else None
        if found is None:
            self.reply(403 if der else 401, {"error": "Certificat révoqué ou inconnu : appairez de nouveau ce worker" if der else "Certificat requis"})
        return found

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        try:
            if url.path == "/v1/ca":
                return self.reply(200, {"ca": self.server.ca, "relay": pki.relay_key(self.server.pki).decode("ascii"), "time": int(time.time())})
            if url.path not in ("/v1/sample", "/v1/update", "/v1/update/bundle"):
                return self.reply(404, {"error": "Inconnu"})
            worker = self.worker()
            if worker is None:
                return None
            if url.path == "/v1/update":
                return self.on_update(worker)
            if url.path == "/v1/update/bundle":
                return self.send_version(url.query)
            query = urllib.parse.parse_qs(url.query)
            return self.send_file(self.store.leased_sample(worker["id"], _integer(query.get("task", [""])[0]), query.get("lease", [""])[0]))
        except storage.StoreError as exc:
            return self.reply(409, {"error": str(exc)})
        except FileNotFoundError:
            return self.reply(410, {"error": "Fichier absent"})

    def send_file(self, path: Path) -> None:
        with open(path, "rb") as fh:
            size = os.fstat(fh.fileno()).st_size
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(size))
            self.send_header("Connection", "close")
            self.end_headers()
            while chunk := fh.read(1 << 14):                    # une minute par morceau : assez petit pour une liaison très lente
                self.wfile.write(chunk)

    # Version de la passerelle, pour les workers et pour les nœuds Boîtes (mail/spambuntu_nodes_gw.py).

    def send_offer(self, found: dict | None, seen: dict, install: bool = True, requested: int = 0) -> None:
        """Déclaration signée par root. `seen` : ce que la passerelle voit de cette machine (version, moteur, analyses en cours, secondes depuis
        son dernier contact) ; c'est ce qui lui prouve, après une mise à jour, qu'elle parle vraiment à la passerelle."""
        if found is None:
            return self.reply(204)
        return self.reply(200, {"statement": found["statement"], "signature": found["signature"], "install": install and not on_trial(self.server.trial), "requested": requested,
                                "worker": seen})

    def send_version(self, query: str) -> None:
        found = relay(self.server.relay)
        if found is None or urllib.parse.parse_qs(query).get("sha256", [""])[0] != found["sha256"]:
            raise storage.StoreError("Cette version n'est plus celle de la passerelle")
        self.send_file(self.server.relay / found["file"])

    def on_update(self, worker: dict):
        found = relay(self.server.relay)
        asked = self.store.requested_update(worker["id"], found["version"]) if found else 0
        return self.send_offer(found, self.store.worker_status(worker["id"]), bool(asked or sb.load_config()["workers_follow"]), asked)

    def do_POST(self):
        try:
            if self.path == "/v1/pair":
                return self.pair()
            if self.path not in ("/v1/lease", "/v1/hello", "/v1/extend", "/v1/report", "/v1/fail"):
                return self.reply(404, {"error": "Inconnu"})
            worker = self.worker()
            if worker is None:
                return None
            data = self.body(MAX_REPORT_BODY if self.path == "/v1/report" else MAX_SMALL_BODY)
            return getattr(self, "on_" + self.path[4:])(worker, data)
        except storage.StoreError as exc:
            return self.reply(409, {"error": str(exc)})

    # ------------------------------------------------------------------ appairage

    def pair(self):
        data = self.body(MAX_SMALL_BODY)
        code, csr, name = data.get("code"), data.get("csr"), data.get("name")
        if not all(isinstance(v, str) for v in (code, csr, name)):
            raise storage.StoreError("Demande invalide")
        name = re.sub(r"[^\w.-]", "", name)[:60] or "worker"
        self.store.use_pairing(code)
        try:
            cert = pki.sign_request(csr.encode("ascii", "replace"), self.server.pki)
        except pki.PkiError as exc:
            raise storage.StoreError(str(exc)) from None
        worker = self.store.add_worker(name, pki.fingerprint(cert), self.client_address[0])
        print(f"worker {worker} ({name}) appairé depuis {self.client_address[0]}", flush=True)
        return self.reply(200, {"cert": cert.decode("ascii"), "worker": worker})

    # ------------------------------------------------------------------ travail

    def on_hello(self, worker: dict, data: dict):
        self.store.seen(worker["id"], self.client_address[0], clean_info(data))
        return self.reply(204)

    def on_lease(self, worker: dict, data: dict):
        info, limit = clean_info(data), time.time() + POLL
        self.store.seen(worker["id"], self.client_address[0], info)
        while info["engine"]:
            task = self.store.lease(worker["id"])
            if task:
                cfg = sb.load_config()
                return self.reply(200, {"id": task["id"], "lease": task["lease"], "sha256": task["sha256"], "name": task["name"], "kind": task["kind"], "size": task["size"],
                                        "timeout": cfg["detonate_seconds"], "passwords": json.loads(task["passwords"]), "lease_seconds": storage.LEASE})
            if time.time() > limit or self.server.stopping.wait(1):
                break
        return self.reply(204)

    def on_extend(self, worker: dict, data: dict):
        self.store.extend(worker["id"], _integer(data.get("task")), str(data.get("lease", "")))
        self.store.seen(worker["id"], self.client_address[0])
        return self.reply(204)

    def on_report(self, worker: dict, data: dict):
        analysis, lease = _integer(data.get("task")), str(data.get("lease", ""))
        try:
            guest, png, info = reports.open_envelope(data.get("report"))
        except reports.ReportError as exc:
            self.store.fail(worker["id"], analysis, lease, f"Rapport refusé : {exc}", True)
            print(f"analyse {analysis} : rapport du worker {worker['id']} refusé ({exc})", file=sys.stderr, flush=True)
            return self.reply(204)
        self.store.report(worker["id"], analysis, lease, guest, png, info)
        self.store.seen(worker["id"], self.client_address[0])
        return self.reply(204)

    def on_fail(self, worker: dict, data: dict):
        reason = re.sub(r"[\x00-\x1f\x7f]", " ", str(data.get("reason", "")))[:300] or "échec sans précision"
        self.store.fail(worker["id"], _integer(data.get("task")), str(data.get("lease", "")), reason, data.get("final") is True)
        return self.reply(204)


def _integer(value) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise storage.StoreError("Identifiant invalide") from None
    if not 0 < number < 1 << 62:
        raise storage.StoreError("Identifiant invalide")
    return number


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    handler = Handler                                              # remplacé par le service des nœuds Boîtes (mail/spambuntu_nodes_gw.py)

    def __init__(self, bind=BIND, store: storage.Store | None = None, directory: Path = pki.DIRECTORY, relayed: Path = RELAY, trial: Path = UPDATE_STATUS):
        self.store, self.pki, self.stopping = store or storage.Store(), Path(directory), threading.Event()
        self.relay, self.trial = Path(relayed), Path(trial)
        self.ca = (self.pki / "ca.crt").read_text(encoding="ascii")
        self.hosts, self.count = collections.Counter(), threading.Lock()        # connexions ouvertes par adresse
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_cert_chain(self.pki / "passerelle.crt", self.pki / "passerelle.key")
        self.context.load_verify_locations(self.pki / "ca.crt")
        self.context.verify_mode = ssl.CERT_OPTIONAL            # exigé et comparé à la liste des workers requête par requête (sauf appairage)
        super().__init__(bind, self.handler)
        self.socket.settimeout(10)                                 # l'attente d'une connexion ne fige jamais la boucle (arrêt, réglages)

    def get_request(self):
        conn, address = self.socket.accept()
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return self.context.wrap_socket(conn, server_side=True, do_handshake_on_connect=False), address

    def process_request(self, request, client_address):
        host = client_address[0]
        with self.count:
            full = self.hosts[host] >= MAX_PER_HOST or self.hosts.total() >= MAX_CONNECTIONS
            if not full:
                self.hosts[host] += 1
        if full:
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except RuntimeError:                                       # plus de fil disponible
            self.leave(host)
            raise

    def leave(self, host: str) -> None:
        with self.count:
            self.hosts[host] -= 1
            self.hosts += collections.Counter()                     # oublie les adresses sans connexion

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.leave(client_address[0])

    def handle_error(self, request, client_address):
        kind, exc = sys.exc_info()[:2]
        if not issubclass(kind, (OSError, ssl.SSLError)):           # coupures et poignées de main ratées : rien à signaler
            print(f"erreur avec {client_address[0]} : {kind.__name__}: {exc}", file=sys.stderr, flush=True)


def wanted(cfg: dict) -> bool:
    return cfg["detonation"] and cfg["mode"] != "off"


def main(bind=BIND, store: storage.Store | None = None, directory: Path = pki.DIRECTORY, stop: threading.Event | None = None, pause: float = 2) -> int:
    os.umask(0o007)
    return listen(lambda: wanted(sb.load_config()), lambda: Server(bind, store, directory), "détonation désactivée", stop, pause)


def listen(needed, start, closed: str, stop: threading.Event | None = None, pause: float = 2) -> int:
    """Ouvre ou ferme le port selon les réglages (relus toutes les deux secondes)."""
    stop = stop or threading.Event()
    with contextlib.suppress(ValueError):                       # hors du fil principal (tests)
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
    server, said = None, ""
    while not stop.is_set():
        try:
            if needed():
                if server is None:
                    server = start()
                    threading.Thread(target=server.serve_forever, daemon=True).start()
                    print(f"en écoute sur le port {server.server_address[1]}", flush=True)
            elif server is not None:
                server.stopping.set()
                server.shutdown()
                server.server_close()
                server = None
                print(f"{closed} : port fermé", flush=True)
            said = ""
        except (OSError, ssl.SSLError) as exc:
            if str(exc) != said:
                said = str(exc)
                print(f"écoute impossible : {exc}", file=sys.stderr, flush=True)
        stop.wait(pause)
    if server is not None:
        server.stopping.set()
        server.shutdown()
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
