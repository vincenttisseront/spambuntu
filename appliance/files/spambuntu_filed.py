#!/usr/bin/env python3
"""Service local d'analyse des pièces jointes : 127.0.0.1:11342, appelé par Rspamd et par la console.

  POST /analyze   message complet (en-tête X-Context : JSON en base64) -> symboles à ajouter, pièces à retirer
  POST /test      fichier ou message (X-Name : nom en base64) -> détail complet ; rien n'est conservé ni journalisé
  POST /event     détection de ClamAV signalée par Rspamd -> journal d'événements
  GET  /status    état : règles chargées, erreurs, cache ; GET /ping

Chaque analyse tourne dans un processus séparé, arrêté s'il dépasse le temps ou la mémoire autorisés : un fichier qui
bloque ou fait planter l'analyse ne touche ni le service ni les autres messages. Une analyse qui échoue à cause du message
donne le symbole SPAMBUNTU_FILE_ERROR et suit le réglage « analyse incomplète ». Quand c'est le service qui est débordé, la
réponse demande un refus temporaire (`defer`) : l'expéditeur réessaiera, un petit nombre de fois.
"""
from __future__ import annotations

import base64
import collections
import contextlib
import hashlib
import http.server
import json
import os
import queue
import re
import resource
import select
import shutil
import struct
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(os.path.dirname(HERE), "common")]
import spambuntu_events as events  # noqa: E402
import spambuntu_files as files  # noqa: E402

BIND = ("127.0.0.1", 11342)
MAX_BODY = 120 * 1024 * 1024
WORKERS = max(2, min(4, os.cpu_count() or 2))
WORKER_MEMORY = 1536 * 1024 * 1024
LOG_ROOT = events.ROOT
BIG = threading.BoundedSemaphore(4)     # gros messages en mémoire à la fois : vingt envois simultanés de 50 Mo faisaient tuer le service
JOBS_PER_WORKER = 500                   # recyclage : limite l'effet d'une fuite de mémoire
FULL_TIME = 0.9                         # part du délai qu'une analyse doit avoir eue pour qu'un dépassement soit imputé au message
OVERLOADED = "service surchargé"


# --------------------------------------------------------------------------- processus d'analyse

def _read(fd: int, size: int, deadline: float | None = None) -> bytes:
    out = bytearray()
    while len(out) < size:
        if deadline is not None:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([fd], [], [], left)[0]:
                raise TimeoutError
        block = os.read(fd, min(1 << 20, size - len(out)))
        if not block:
            raise EOFError
        out += block
    return bytes(out)


def _write(fd: int, header: dict, body: bytes = b"") -> None:
    head = json.dumps(header, ensure_ascii=False).encode("utf-8", "replace")
    for block in (struct.pack(">II", len(head), len(body)) + head, body):
        view = memoryview(block)
        while view:
            view = view[os.write(fd, view):]


def _message(fd: int, deadline: float | None = None) -> tuple:
    head, body = struct.unpack(">II", _read(fd, 8, deadline))
    return json.loads(_read(fd, head, deadline)), _read(fd, body, deadline)


def worker() -> None:
    """Boucle d'un processus d'analyse : une demande sur l'entrée standard, une réponse sur la sortie."""
    resource.setrlimit(resource.RLIMIT_AS, (WORKER_MEMORY, WORKER_MEMORY))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    out = os.dup(1)
    os.dup2(2, 1)                                           # rien d'autre ne doit écrire dans le canal des réponses
    analyzer, seen = None, None
    while True:
        try:
            request, body = _message(0)
        except (EOFError, OSError):
            return
        try:
            now = files.stamp()
            if analyzer is None or now != seen:
                analyzer, seen = files.Analyzer(*files.load_config(), files.Cache()), now
            answer = _serve(analyzer, request, body)
        except MemoryError:
            answer = {"ok": False, "error": "mémoire insuffisante"}
        except Exception as exc:                            # noqa: BLE001 - jamais de blocage du courrier
            answer = {"ok": False, "error": f"{type(exc).__name__} : {str(exc)[:200]}"}
        _write(out, answer)


def _serve(analyzer: files.Analyzer, request: dict, body: bytes) -> dict:
    kind = request["op"]
    if kind == "status":
        return {"ok": True, "enabled": analyzer.cfg["enabled"], "yara": {"enabled": analyzer.engines["yara"]["enabled"], "rules": analyzer.yara.count, "errors": analyzer.yara.errors},
                "cache": analyzer.cache.count(), "clamav": analyzer.engines["clamav"]["enabled"]}
    if kind == "test":
        name = request.get("name", "fichier")
        if files.ft.kind_of(body, name) == "eml":
            message = files.up.email.message_from_bytes(body[:200000])
            addresses = lambda *names: re.findall(r"[\w.+-]+@[\w.-]+", " ".join(str(message.get(n, "")) for n in names))      # noqa: E731
            # Essai : l'expéditeur affiché est supposé authentifié, pour montrer l'effet des exceptions.
            context = {"sender": next(iter(addresses("From")), ""), "recipients": addresses("To", "Cc"), "authenticated": True}
            return {**files.analyze(body, analyzer, context, clam_all=True), "message": True}
        return files.analyze_file(body, name, analyzer, request.get("text", ""))
    if not analyzer.cfg["enabled"]:
        return {"ok": True, "enabled": False, "symbols": [], "strip": [], "verdict": "clean", "action": "allow", "count": 0}
    return files.analyze(body, analyzer, request.get("context") or {})


def clean_work(older_than: float = 0) -> None:
    """Efface les répertoires laissés par une analyse interrompue."""
    with contextlib.suppress(OSError):
        for name in os.listdir(files.up.WORK_DIR):
            path = os.path.join(files.up.WORK_DIR, name)
            if time.time() - os.lstat(path).st_mtime >= older_than:
                shutil.rmtree(path, ignore_errors=True)


class Worker:
    def __init__(self):
        self.proc = subprocess.Popen([sys.executable, "-I", os.path.abspath(__file__), "--worker"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, start_new_session=True)
        self.jobs = 0

    def ask(self, request: dict, body: bytes, seconds: float) -> dict:
        deadline = time.monotonic() + seconds
        feeder = threading.Thread(target=self._feed, args=(request, body), daemon=True)      # l'écriture ne doit pas bloquer au-delà du délai
        feeder.start()
        answer, _ = _message(self.proc.stdout.fileno(), deadline)
        self.jobs += 1
        return answer

    def _feed(self, request: dict, body: bytes) -> None:
        with contextlib.suppress(OSError, ValueError):
            _write(self.proc.stdin.fileno(), request, body)

    def kill(self) -> None:
        with contextlib.suppress(OSError):
            os.killpg(self.proc.pid, 9)                     # le groupe comprend un éventuel 7z en cours

    def stop(self) -> None:
        self.kill()
        for pipe in (self.proc.stdin, self.proc.stdout):
            with contextlib.suppress(OSError):
                pipe.close()
        with contextlib.suppress(subprocess.TimeoutExpired):
            self.proc.wait(5)


class Pool:
    """Processus d'analyse réutilisés ; celui qui dépasse son délai est tué et remplacé.

    « busy » dans la réponse : le temps a manqué parce que tous les processus étaient pris, pas à cause de ce message."""

    def __init__(self, size: int = WORKERS, factory=Worker):
        self.factory, self.free = factory, queue.Queue()
        for _ in range(size):
            self.free.put(None)                             # créé à la première demande

    def run(self, request: dict, body: bytes, seconds: float, waited: float = 0.0) -> dict:
        """`seconds` : délai total ; `waited` : ce que le message a déjà attendu ailleurs."""
        started = time.monotonic() - waited
        try:
            worker_ = self.free.get(timeout=max(0.0, seconds - waited))
        except queue.Empty:
            return {"ok": False, "error": OVERLOADED, "busy": True}
        keep, crowded = None, self.free.empty()
        granted = max(1.0, seconds - (time.monotonic() - started))
        try:
            if worker_ is None or worker_.proc.poll() is not None:
                worker_ = self.factory()
            answer = worker_.ask(request, body, granted)
            keep = worker_ if worker_.jobs < JOBS_PER_WORKER else None
            late = answer.get("late") is True
        except TimeoutError:
            answer, late = {"ok": False, "error": "délai d'analyse dépassé"}, True
        except (OSError, EOFError, ValueError, struct.error):
            answer, late = {"ok": False, "error": "l'analyse s'est interrompue"}, False
        finally:
            crowded = crowded and self.free.empty()         # tous les processus pris du début à la fin
            if keep is not None or worker_ is None:
                self.free.put(keep)
            else:                                           # la réponse n'attend pas la fin du processus : Rspamd croirait le service arrêté
                worker_.kill()
                threading.Thread(target=self._replace, args=(worker_,), daemon=True).start()
        return {**answer, "busy": True} if late and (crowded or granted < seconds * FULL_TIME) else answer

    def _replace(self, worker_: Worker) -> None:
        try:
            worker_.stop()
            clean_work(600)
        finally:
            self.free.put(None)


class Refusals:
    """Refus temporaires récents, par message : au-delà de MAX, il n'est plus refusé (il ne doit pas attendre sans fin).
    En mémoire seulement : un redémarrage du service remet les compteurs à zéro."""
    MAX, TTL, SIZE = 4, 6 * 3600, 5000

    def __init__(self):
        self.seen, self.lock = collections.OrderedDict(), threading.Lock()

    def rank(self, context: dict, digest: str, now: float | None = None) -> int:
        """Numéro de ce refus (1, 2…) ; 0 si le message a déjà été assez refusé. Les pièces d'une même remise (même `qid`) comptent une fois."""
        now, qid = now or time.monotonic(), context.get("qid", "")
        parts = [context.get("sender", ""), context.get("mid") or digest, *sorted(context.get("recipients", []))]
        key = hashlib.sha256("\n".join(parts).encode("utf-8", "replace")).digest()
        with self.lock:
            count, last_qid, last = self.seen.pop(key, (0, "", now))
            if now - last > self.TTL:
                count, last_qid = 0, ""
            again = bool(qid) and qid == last_qid
            refused = again or count < self.MAX
            count += refused and not again
            self.seen[key] = (count, qid if refused else last_qid, now)
            while len(self.seen) > self.SIZE:
                self.seen.popitem(last=False)
        return count if refused else 0


# --------------------------------------------------------------------------- service

def deadline_seconds() -> int:
    return files.load_config()[0]["timeout_s"] + 5


def record(result: dict, context: dict, deferred: int = 0) -> None:
    """Un événement par message analysé ; jamais de contenu, seulement des noms de fichiers et des empreintes."""
    if not result.get("ok"):
        events.emit("files", "error", root=LOG_ROOT, qid=context.get("qid"), mid=context.get("mid"), sender=context.get("sender"), rcpts=context.get("recipients"), verdict="error",
                    detail={"error": result.get("error", ""), **({"deferred": deferred} if deferred else {})})
        return
    if result.get("enabled") is False or not result.get("count"):
        return
    detail = {"files": result["count"], "action": result["action"], "cached": result["cached"]}
    if result["reasons"]:
        detail["reason"] = result["reasons"][0]["text"]
    engines = sorted({"yara" if s["name"].startswith("SPAMBUNTU_YARA") else "empreinte" if "HASH_BLOCKED" in s["name"] else "clamav" if "CLAMAV" in s["name"] else "statique"
                      for s in result["symbols"] if s["name"].startswith(("SPAMBUNTU_YARA_MALWARE", "SPAMBUNTU_YARA_SUSPICIOUS", "SPAMBUNTU_HASH_BLOCKED", "SPAMBUNTU_CLAMAV",
                                                                          "SPAMBUNTU_FILE_MALICIOUS", "SPAMBUNTU_FILE_SUSPICIOUS", "SPAMBUNTU_FILE_PHISHING"))})
    if engines:
        detail["engines"] = ",".join(engines)
    if result["incomplete"]:
        detail["incomplete"] = result["incomplete"]
    events.emit("files", "message", root=LOG_ROOT, qid=context.get("qid"), mid=context.get("mid"), sender=context.get("sender"), rcpts=context.get("recipients"), verdict=result["verdict"],
                score=result["score"], threat=result["threat"], sha256=result["sha256"], ms=result["ms"], detail=detail)


def clean_context(raw: str) -> dict:
    """Contexte transmis par Rspamd. Une valeur absente ou mal formée est ignorée."""
    try:
        data = json.loads(base64.b64decode(raw, validate=False))
    except ValueError:
        return {}
    if not isinstance(data, dict):
        return {}
    text = lambda key, size: data[key][:size] if isinstance(data.get(key), str) else ""      # noqa: E731
    rcpts = data.get("recipients")
    return {"qid": re.sub(r"[^A-Za-z0-9_-]", "", text("qid", 40)), "mid": text("mid", 300).strip("<>"), "sender": text("sender", 320), "authenticated": data.get("authenticated") is True,
            "recipients": [r[:320] for r in rcpts if isinstance(r, str)] if isinstance(rcpts, list) else []}


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "spambuntu-filed"
    timeout = 60

    def log_message(self, *args):
        pass

    def _reply(self, code: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _header(self, name: str) -> str:
        try:
            return base64.b64decode(self.headers.get(name, "")).decode("utf-8", "replace")
        except ValueError:
            return ""

    def do_GET(self):
        if self.path == "/ping":
            return self._reply(200, {"status": "ok"})
        if self.path == "/status":
            return self._reply(200, self.server.pool.run({"op": "status"}, b"", 25))
        return self._reply(404, {"ok": False})

    def _skim(self, length: int) -> str:
        """Lit le corps sans le garder (l'appelant n'écouterait pas une réponse arrivée avant la fin de son envoi) ; empreinte."""
        digest = hashlib.sha256()
        while length > 0 and (block := self.rfile.read(min(length, 1 << 20))):
            digest.update(block)
            length -= len(block)
        return digest.hexdigest()

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self._reply(400, {"ok": False, "error": "longueur manquante"})
        analyze = self.path == "/analyze"
        if not 0 <= length <= MAX_BODY:
            if analyze and length > 0:                      # refuser la demande ferait croire à un service en panne
                return self._analyzed({"ok": False, "error": "message trop gros"}, self._skim(length))
            return self._reply(413, {"ok": False, "error": "message trop gros"})
        if length <= 4 * 1024 * 1024:
            return self._answer(self.rfile.read(length))
        started, seconds = time.monotonic(), deadline_seconds()
        if not BIG.acquire(timeout=seconds):
            digest = self._skim(length)
            return self._analyzed({"ok": False, "error": OVERLOADED, "busy": True}, digest) if analyze else self._reply(200, {"ok": False, "error": OVERLOADED})
        try:
            return self._answer(self.rfile.read(length), time.monotonic() - started)
        finally:
            BIG.release()

    def _analyzed(self, result: dict, digest: str, context: dict | None = None):
        """Réponse à Rspamd. `digest` : empreinte du message, pour reconnaître un message sans Message-ID."""
        context = clean_context(self.headers.get("X-Context", "")) if context is None else context
        rank = self.server.refusals.rank(context, digest) if result.get("busy") else 0
        if rank:
            error = files.option(result.get("error") or files.up.LATE)
            record({"ok": False, "error": error}, context, deferred=rank)
            return self._reply(200, {"ok": True, "defer": True, "error": error, "symbols": [{"name": "SPAMBUNTU_FILE_ERROR", "options": [f"{error}, refus temporaire {rank}"]}], "strip": []})
        record(result, context)
        if not result.get("ok"):
            error = files.option(result.get("error", ""))
            symbols = [{"name": "SPAMBUNTU_FILE_ERROR", "options": [error]}]
            action = files.load_config()[0]["incomplete_action"]              # un fichier qui fait échouer l'analyse peut le faire exprès
            if action in files.POLICY_SYMBOLS:
                symbols.append({"name": files.POLICY_SYMBOLS[action], "options": [f"analyse impossible : {error}"]})
            return self._reply(200, {"ok": True, "error": error, "symbols": symbols, "strip": []})
        # « seen » : ce qui a été analysé ; le module Lua soumet à part les pièces que Rspamd voit en plus.
        return self._reply(200, {k: result[k] for k in ("ok", "verdict", "action", "symbols", "strip", "allowed", "accepted", "seen") if k in result})

    def _answer(self, body: bytes, waited: float = 0.0):
        if self.path == "/analyze":
            context = clean_context(self.headers.get("X-Context", ""))
            result = self.server.pool.run({"op": "analyze", "context": context}, body, deadline_seconds(), waited)
            return self._analyzed(result, "" if context.get("mid") or not result.get("busy") else hashlib.sha256(body).hexdigest(), context)
        if self.path == "/test":
            return self._reply(200, self.server.pool.run({"op": "test", "name": self._header("X-Name")[:300] or "fichier", "text": self._header("X-Text")[:4000]}, body, deadline_seconds() + 10))
        if self.path == "/event":
            context = clean_context(self.headers.get("X-Context", ""))
            try:
                data = json.loads(body)
                threat, action = str(data["threat"])[:200], str(data.get("action", ""))[:20]
            except (ValueError, KeyError, TypeError):
                return self._reply(400, {"ok": False})
            events.emit("files", "antivirus", root=LOG_ROOT, qid=context.get("qid"), mid=context.get("mid"), sender=context.get("sender"), rcpts=context.get("recipients"),
                        verdict="suspicious" if data.get("doubtful") is True else "malicious", score=60 if data.get("doubtful") is True else 100, threat=threat,
                        detail={"engines": "clamav", "action": action})
            return self._reply(200, {"ok": True})
        return self._reply(404, {"ok": False})


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, bind=BIND, pool: Pool | None = None):
        super().__init__(bind, Handler)
        self.pool, self.refusals = pool or Pool(), Refusals()


def serve(bind=BIND) -> None:
    clean_work()
    server = Server(bind)
    threading.Thread(target=server.pool.run, args=({"op": "status"}, b"", 60), daemon=True).start()       # règles compilées avant le premier message
    server.serve_forever()


if __name__ == "__main__":
    if sys.argv[1:] == ["--worker"]:
        sys.exit(worker())
    sys.exit(serve() or 0)
