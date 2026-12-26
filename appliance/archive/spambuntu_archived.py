#!/usr/bin/env python3
"""Service d'archivage : reçoit de Rspamd chaque message accepté et l'ajoute à l'archive (spambuntu_archive_store).

  127.0.0.1:11347   POST /record   « métadonnées JSON », saut de ligne, message ; réservé à Rspamd (nftables)
                    GET  /ping
  ctl.sock          {"op": "gap"|"purge"|"note"|"status", …} ; réservé à root (identité du programme appelant, donnée par le noyau)

Compte « spambuntu-archive » : il ajoute, il n'a pas la clé de lecture. Il répond « archivé » quand le message est sur le disque. En cas d'échec, Rspamd livre le
message quand même et le note ; spambuntu-archive (root) retrouve le trou dans le journal, l'inscrit dans la chaîne et alerte l'administrateur.
"""
from __future__ import annotations

import email
import email.header
import email.policy
import http.server
import json
import os
import re
import shutil
import socket
import socketserver
import struct
import sys
import threading
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
sys.path[:0] = [str(HERE), str(HERE.parent / "mail"), str(HERE.parent / "common")]
import spambuntu_archive_store as store  # noqa: E402

BIND = ("127.0.0.1", 11347)
CONF = store.ETC / "archive.json"
CONTROL = Path("/run/spambuntu-archive/ctl.sock")
MAX_META, MAX_HEAD, MAX_ORDER = 512 * 1024, 256 * 1024, 32 * 1024 * 1024
SMALL = 4 * 1024 * 1024
BIG = threading.BoundedSemaphore(2)             # gros messages en mémoire en même temps
READ_TIMEOUT = 20


def _text(value, limit: int) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(value if value is not None else "")).encode("utf-8", "replace").decode("utf-8")[:limit]


def read_meta(data: bytes) -> dict:
    """Métadonnées données par le module Lua. Types contrôlés, tailles bornées."""
    raw = json.loads(data.decode("utf-8", "replace"))
    if not isinstance(raw, dict):
        raise ValueError("objet attendu")
    rcpts = raw.get("rcpts") if isinstance(raw.get("rcpts"), list) else []
    return {"dir": "out" if raw.get("dir") == "out" else "in", "from": _text(raw.get("from"), 320).lower(), "rcpts": [_text(r, 320).lower() for r in rcpts if isinstance(r, str)][:5000],
            **{k: _text(raw.get(k), n) for k, n in (("qid", 40), ("mid", 400), ("ip", 45), ("user", 200), ("action", 30))}}


def headers_of(raw: bytes) -> dict:
    """De, À, Objet et Date, pour la recherche. Un en-tête illisible ne fait jamais perdre le message."""
    head = re.split(rb"\r?\n\r?\n", raw[:MAX_HEAD], maxsplit=1)[0]
    out = {}
    try:
        parsed = email.message_from_bytes(head + b"\r\n\r\n", policy=email.policy.compat32)
    except Exception:                           # noqa: BLE001
        return {"subject": "", "hfrom": "", "hto": "", "date": ""}
    for name, key, limit in (("subject", "subject", 500), ("from", "hfrom", 400), ("to", "hto", 2000), ("date", "date", 80)):
        value = ""
        try:
            value = str(parsed.get(name, ""))[:20000]
            value = str(email.header.make_header(email.header.decode_header(value)))
        except Exception:                       # noqa: BLE001 - encodage inconnu : la forme brute suffit
            pass
        out[key] = _text(value, limit)
    return out


class Service:
    def __init__(self, writer: store.Writer | None = None, conf_path: Path = CONF, base: Path = store.BASE, public: Path = store.PUBLIC_KEY):
        self.conf_path, self.base, self.public = Path(conf_path), Path(base), Path(public)
        self._writer, self._conf, self._stamp = writer, {}, None
        self.lock = threading.Lock()
        self.last_error = ""

    def conf(self) -> dict:
        try:
            st = os.stat(self.conf_path)
            if (st.st_mtime_ns, st.st_ino) != self._stamp:
                data = json.loads(self.conf_path.read_text(encoding="utf-8"))
                self._conf, self._stamp = data if isinstance(data, dict) else {}, (st.st_mtime_ns, st.st_ino)
        except FileNotFoundError:
            self._conf, self._stamp = {}, None
        except (OSError, ValueError):
            pass                                # lecture pendant un remplacement : on garde le réglage connu
        return self._conf

    def writer(self) -> store.Writer:
        """Ouvert au premier besoin : une archive illisible ou un disque absent au démarrage n'empêche pas une reprise plus tard."""
        with self.lock:
            if self._writer is None:
                self._writer = store.Writer(self.base, self.public)
            return self._writer

    def room(self, conf: dict, size: int, writer: store.Writer) -> None:
        limit = int(conf.get("max_gb") or 0) * 1024 ** 3
        if limit and writer.used + size > limit:
            raise store.Full("taille maximale atteinte")
        if shutil.disk_usage(self.base).free - size < int(conf.get("min_free_gb", 5)) * 1024 ** 3:
            raise store.Full("disque presque plein")

    def record(self, meta: dict, raw: bytes) -> dict:
        conf = self.conf()
        if not store.in_scope(conf, meta):
            return {"ok": True, "state": "hors"}
        writer = self.writer()
        self.room(conf, len(raw), writer)
        entry = writer.message(raw, {**headers_of(raw), **meta})
        self.last_error = ""
        return {"ok": True, "state": "ok", "n": entry["n"]}

    # ------------------------------------------------------------------ ordres de root

    def order(self, data: dict) -> dict:
        op, writer = data.get("op"), self.writer()
        if op == "status":
            return {"ok": True, "n": writer.n, "h": writer.head, "t": writer.head_at, "used": writer.used, "error": self.last_error}
        if op == "gap":
            items = data.get("items") if isinstance(data.get("items"), list) else []
            for item in items[:1000]:
                writer.gap({**read_meta(json.dumps(item).encode()), "reason": _text(item.get("reason"), 100), "seen": float(item.get("seen") or 0)})
            return {"ok": True, "n": writer.n, "h": writer.head, "count": len(items[:1000])}
        if op == "purge":
            return {"ok": True, "count": writer.purge(str(data.get("segment")), data.get("ids") if isinstance(data.get("ids"), list) else [])}
        if op == "note":
            if data.get("kind") not in ("hold", "release", "config"):
                raise store.ArchiveError("Ordre inconnu")
            entry = writer.note(data["kind"], id=_text(data.get("id"), 64))
            return {"ok": True, "n": entry["n"], "h": entry["h"]}
        raise store.ArchiveError("Ordre inconnu")


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "spambuntu-archived"
    timeout = READ_TIMEOUT
    service: Service

    def log_message(self, *args):
        pass

    def _reply(self, code: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        return self._reply(200, {"ok": True}) if self.path == "/ping" else self._reply(404, {"ok": False})

    def do_POST(self):
        self.close_connection = True
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self._reply(400, {"ok": False, "error": "longueur manquante"})
        if self.path != "/record":
            return self._reply(404, {"ok": False})
        if not 0 < length <= store.MAX_BODY + MAX_META:
            return self._reply(413, {"ok": False, "error": "message trop volumineux"})
        if length <= SMALL:
            return self._answer(length)
        if not BIG.acquire(timeout=5):
            return self._reply(503, {"ok": False, "error": "service débordé"})
        try:
            return self._answer(length)
        finally:
            BIG.release()

    def _answer(self, length: int) -> None:
        try:
            data = self.rfile.read(length)
            cut = data.find(b"\n", 0, MAX_META)
            if cut < 0 or len(data) != length:
                return self._reply(400, {"ok": False, "error": "demande incomplète"})
            first, raw = data[:cut], data[cut + 1:]
            del data
            return self._reply(200, self.service.record(read_meta(first), raw))
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            return None
        except store.Full as exc:
            code, error = 507, str(exc)
        except store.ArchiveError as exc:
            code, error = 500, str(exc)
        except (ValueError, RecursionError):
            return self._reply(400, {"ok": False, "error": "demande illisible"})
        except OSError as exc:
            code, error = 500, f"écriture impossible ({exc.strerror or type(exc).__name__})"
        except Exception as exc:                # noqa: BLE001 - jamais de blocage du courrier
            code, error = 500, f"erreur interne ({type(exc).__name__})"
        if error != self.service.last_error:
            print(f"Message non archivé : {error}", file=sys.stderr, flush=True)
        self.service.last_error = error
        return self._reply(code, {"ok": False, "error": error})


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64


class Control(socketserver.StreamRequestHandler):
    timeout = 60
    service: Service

    def handle(self):
        try:
            _, uid, _ = struct.unpack("3i", self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
            if uid not in (0, os.getuid()):
                return
            data = json.loads(self.rfile.readline(MAX_ORDER))
            result = self.service.order(data if isinstance(data, dict) else {})
        except (store.ArchiveError, ValueError, TypeError) as exc:
            result = {"ok": False, "error": str(exc)[:300]}
        except OSError as exc:
            result = {"ok": False, "error": f"Archive inaccessible ({exc.strerror or type(exc).__name__})"}
        try:
            self.wfile.write(json.dumps(result).encode() + b"\n")
        except OSError:
            pass


class ControlServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True


def make_server(service: Service, bind=BIND) -> Server:
    return Server(bind, type("BoundHandler", (Handler,), {"service": service}))


def make_control(service: Service, path: Path = CONTROL) -> ControlServer:
    Path(path).unlink(missing_ok=True)
    server = ControlServer(str(path), type("BoundControl", (Control,), {"service": service}))
    os.chmod(path, 0o600)
    return server


def main() -> int:
    os.umask(0o077)
    service = Service()
    threading.Thread(target=make_control(service).serve_forever, daemon=True).start()
    make_server(service).serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
