#!/usr/bin/env python3
"""Export des événements vers un SIEM par syslog (UDP, TCP, TLS), au format RFC 5424 JSON ou CEF.

  spambuntu-siem run                       service : suit les journaux et envoie (root)
  spambuntu-siem test                      envoie un événement d'essai avec les réglages appliqués (JSON)
  spambuntu-siem status                    connexion, événements envoyés, retard (JSON)
  spambuntu-siem preview --format json|cef un exemple récent de chaque flux, tel qu'il part (JSON)

Sans perte ni doublon. Chaque flux a un curseur dans le journal qu'il suit. TCP n'accuse pas réception au niveau de syslog ; mais
le noyau sait combien d'octets la machine d'en face a acquittés (TCP_INFO). Le curseur n'avance que pour les
événements entièrement acquittés : après une coupure, l'envoi reprend exactement au premier événement qui ne l'est pas.
Reste hors de portée ce que le SIEM a reçu puis perdu avant de l'écrire. En UDP, aucune garantie n'est possible.
Chaque événement porte un identifiant stable (event_id), pour dédoublonner si besoin.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import select
import signal
import socket
import ssl
import struct
import sys
import time
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
sys.path[:0] = [str(HERE), str(HERE.parent / "mail"), str(HERE.parent / "common")]
import spambuntu_audit as auditlog  # noqa: E402
import spambuntu_logs as maillogs  # noqa: E402
import spambuntu_mail as mailcfg  # noqa: E402
import spambuntu_tail as tail  # noqa: E402

CONFIG = Path("/etc/spambuntu/siem/config.json")
STATE = Path("/var/lib/spambuntu/siem")
EVENTS = Path("/var/log/spambuntu")
BATCH, POLL, ACK_TIMEOUT = 200, 2.0, 15.0
LIMITS = {"udp": 2048, "tcp": 8192, "tls": 8192}            # taille maximale d'un message (RFC 5426 : 2 048 octets en UDP)
CATEGORY_SEVERITY = {"delivered": 1, "tagged": 3, "deferred": 2, "quarantined": 5, "rejected": 6}
VERDICT_SEVERITY = {"clean": 1, "error": 3, "suspicious": 6, "malicious": 9}
AUDIT_SEVERITY = {"login.fail": 5, "login.blocked": 7, "login.totp_fail": 6, "access.denied": 6, "access.network": 6, "account.delete": 5, "account.totp_off": 6,
                  "account.rescue": 7, "policy.update": 5, "system.poweroff": 6, "backup.restore": 5,
                  "archive.export": 6, "archive.release": 6, "archive.view": 5, "archive.search": 5}


class SiemError(Exception):
    """Envoi impossible (message destiné à l'administrateur)."""


# --------------------------------------------------------------------------- événements normalisés

def iso(t: float) -> str:
    base = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(t))
    zone = time.strftime("%z", time.localtime(t))
    return f"{base}.{int(t % 1 * 1000):03d}{zone[:3]}:{zone[3:]}"


def from_mail(line: str):
    r = maillogs.parse_line(line) if "rspamd_task_write_log" in line else None
    if r is None:
        return None
    severity = CATEGORY_SEVERITY.get(r["category"], 1)
    if max((r["class_scores"].get(k, 0) for k in ("malware", "phish", "impostor")), default=0) >= 80:
        severity = 9
    return {"time": r["ts"], "stream": "mail", "type": f"mail.{r['category']}", "severity": severity, "action": r["category"], "score": r["score"], "queue_id": r["qid"],
            "message_id": r["mid"], "client_ip": r["ip"], "user": r["user"], "sender": r["sender"], "recipients": r["rcpts"], "size": r["size"], "rule": r["rule"],
            "folder": r["folder"], "classes": r["class_scores"], "symbols": r["symbols"]}


def from_engine(line: str, stream: str = "engines"):
    try:
        e = json.loads(line)
        t, engine, kind = float(e["t"]), str(e["engine"])[:30], str(e["kind"])[:40]
    except (ValueError, KeyError, TypeError):
        return None
    detail = e.get("detail") if isinstance(e.get("detail"), dict) else {}
    if stream == "system":
        severity = {"critical": 9, "warning": 6, "info": 2}.get(detail.get("severity"), 3) if kind == "problem" else 2
        return {"time": t, "stream": "system", "type": f"system.{kind}", "severity": severity, "title": detail.get("title", ""), "detail": detail}
    names = {"qid": "queue_id", "mid": "message_id", "rcpts": "recipients", "ms": "duration_ms"}
    out = {"time": t, "stream": "engines", "type": f"engine.{engine}.{kind}", "severity": VERDICT_SEVERITY.get(e.get("verdict"), 2), "engine": engine}
    out.update({names.get(k, k): e[k] for k in ("qid", "mid", "sender", "rcpts", "verdict", "score", "threat", "sha256", "url", "ms", "detail") if k in e})
    return out


def from_audit(line: str):
    try:
        e = json.loads(line)
        return {"time": float(e["t"]), "stream": "audit", "type": f"audit.{e['event']}", "severity": AUDIT_SEVERITY.get(e["event"], 3), "number": e["n"], "user": e["actor"],
                "client_ip": e["ip"], "title": auditlog.LABELS.get(e["event"], e["event"]), "detail": e["detail"], "hash": e["hash"]}
    except (ValueError, KeyError, TypeError):
        return None


# --------------------------------------------------------------------------- mise en forme

def _header(text: str) -> str:
    return str(text).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def _extension(value) -> str:
    if isinstance(value, (list, tuple)):
        value = ",".join(str(v) for v in value)
    elif isinstance(value, dict):
        value = json.dumps(value, ensure_ascii=False)
    return str(value).replace("\\", "\\\\").replace("=", "\\=").replace("\r", "").replace("\n", "\\n")


def cef(event: dict, host: str, version: str) -> str:
    names = {"mail": "Message " + {"delivered": "livré", "tagged": "marqué", "quarantined": "mis en quarantaine", "rejected": "rejeté", "deferred": "différé"}.get(event.get("action"), "traité"),
             "engines": f"Analyse {event.get('engine', '')} : {event.get('verdict') or event['type'].rsplit('.', 1)[-1]}"}
    name = names.get(event["stream"]) or event.get("title") or event["type"]
    ext = {"rt": int(event["time"] * 1000), "dvchost": host, "externalId": event["event_id"], "cat": event["stream"], "act": event.get("action") or event.get("verdict"),
           "src": event.get("client_ip"), "suser": event.get("sender") or event.get("user"), "duser": event.get("recipients"), "fsize": event.get("size"),
           "fileHash": event.get("sha256"), "request": event.get("url"), "msg": event.get("threat") or (event.get("detail") if event["stream"] in ("audit", "system") else None)}
    if event.get("score") is not None:
        ext.update(cfp1Label="score", cfp1=event["score"])
    for i, (key, label) in enumerate((("queue_id", "queueId"), ("message_id", "messageId"), ("rule", "rule"), ("folder", "folder"), ("symbols", "symbols"), ("classes", "classes")), 1):
        if event.get(key):
            ext.update({f"cs{i}Label": label, f"cs{i}": event[key]})
    text = " ".join(f"{k}={_extension(v)}" for k, v in ext.items() if v not in (None, "", [], {}))
    return f"CEF:0|Spambuntu|Spambuntu|{_header(version)}|{_header(event['type'])}|{_header(name)}|{event['severity']}|{text}"


def shrink(event: dict, step: int) -> dict:
    """Version plus courte d'un événement trop long, en gardant l'essentiel et un JSON valide."""
    e = dict(event, truncated=True)
    for key in ("symbols", "classes", "detail", "message_id")[:step]:
        e.pop(key, None)
    if step >= 2 and isinstance(e.get("recipients"), list) and len(e["recipients"]) > 3:
        e["recipients"] = [*e["recipients"][:3], f"+{len(event['recipients']) - 3}"]
    return {k: (v[:200] if isinstance(v, str) and step >= 4 else v) for k, v in e.items()}


def syslog(event: dict, cfg: dict, version: str) -> bytes:
    """Un message syslog RFC 5424, sans découpage."""
    level = 2 if event["severity"] >= 9 else 3 if event["severity"] >= 7 else 4 if event["severity"] >= 5 else 5 if event["severity"] >= 3 else 6
    host = re.sub(r"[^\x21-\x7e]", "", cfg.get("hostname") or socket.gethostname())[:255] or "-"
    message_id = re.sub(r"[^\x21-\x7e]", "", event["type"])[:32] or "-"
    head = f"<{int(cfg['facility']) * 8 + level}>1 {iso(event['time'])} {host} spambuntu - {message_id} - "
    limit = LIMITS[cfg["transport"]]
    for step in range(5):
        e = event if step == 0 else shrink(event, step)
        body = cef(e, host, version) if cfg["format"] == "cef" else json.dumps({**{k: v for k, v in e.items() if v not in (None, "", [], {})}, "time": iso(e["time"]), "host": host}, ensure_ascii=False)
        data = (head + body).encode("utf-8")
        if len(data) <= limit:
            break
    return data[:limit]


def frame(message: bytes, cfg: dict) -> bytes:
    if cfg["transport"] == "udp":
        return message
    return str(len(message)).encode() + b" " + message if cfg["framing"] == "octet" else message + b"\n"


# --------------------------------------------------------------------------- sources

class AuditFollower:
    """Suit le journal d'audit : un fichier par mois, en ajout seul."""

    def __init__(self, directory: Path, cursor: dict | None = None):
        self.dir, self.cursor = Path(directory), dict(cursor or {})

    def files(self) -> list:
        return sorted(p for p in self.dir.glob("*.jsonl") if auditlog.FILE_RE.fullmatch(p.name))

    def start_at_end(self) -> dict:
        files = self.files()
        self.cursor = {"file": files[-1].name if files else "", "offset": files[-1].stat().st_size if files else 0}
        return self.cursor

    def read(self, limit: int) -> list:
        out, name, offset = [], self.cursor.get("file", ""), int(self.cursor.get("offset", 0))
        for path in self.files():
            if path.name < name:
                continue
            with open(path, "rb") as fh:
                fh.seek(offset if path.name == name else 0)
                while len(out) < limit:
                    line = fh.readline(tail.MAX_LINE)
                    if not line.endswith(b"\n"):
                        break
                    out.append((line.decode("utf-8", "replace").rstrip("\n"), {"file": path.name, "offset": fh.tell()}))
            if len(out) >= limit:
                break
        if out:
            self.cursor = out[-1][1]
        return out


class Sources:
    """Tous les flux choisis, avec leurs curseurs. `take` lit, `commit` avance, `rewind` revient au dernier curseur validé."""

    def __init__(self, streams, directory: Path = STATE, events: Path = EVENTS, audit_dir: Path = auditlog.DIRECTORY, mail_log: Path = maillogs.LOG_FILE):
        self.streams, self.path, self.events, self.audit_dir, self.mail_log = list(streams), Path(directory) / "cursors.json", Path(events), Path(audit_dir), Path(mail_log)
        saved = mailcfg.read_json(self.path, None)
        self.first = not isinstance(saved, dict)
        self.since = time.time() if self.first else float(saved.get("since", 0))
        self.cursors = {} if self.first else dict(saved.get("cursors", {}))
        self.sent = 0 if self.first else int(saved.get("sent", 0))
        self.followers: dict = {}
        self.discover()
        self.first = False
        self.save()

    def discover(self) -> None:
        """Ajoute les journaux apparus depuis. À la première activation, on part de maintenant ; un journal créé plus tard est lu en entier."""
        wanted = {}
        if "mail" in self.streams:
            wanted["mail"] = (tail.Follower, self.mail_log)
        if "audit" in self.streams:
            wanted["audit"] = (AuditFollower, self.audit_dir)
        for path in sorted(self.events.glob("*/events.jsonl")):
            name = path.parent.name
            if name == "system" and "system" in self.streams or name != "system" and "engines" in self.streams:
                wanted[f"events:{name}"] = (tail.Follower, path)
        for key, (kind, path) in wanted.items():
            if key not in self.followers:
                follower = self.followers[key] = kind(path, self.cursors.get(key) or ({} if kind is AuditFollower else {"t": self.since}))
                if self.first:
                    self.cursors[key] = follower.start_at_end()

    def take(self, limit: int = BATCH) -> list:
        """[(source, curseur, événement ou None)]. None : ligne sans intérêt, à passer."""
        self.discover()
        out = []
        for key, follower in self.followers.items():
            for text, cursor in follower.read(max(1, limit - len(out))):
                event = from_mail(text) if key == "mail" else from_audit(text) if key == "audit" else from_engine(text, "system" if key == "events:system" else "engines")
                if event:
                    mark = f"{key}|{cursor.get('head') or cursor.get('file')}|{cursor['offset']}"
                    event["event_id"] = hashlib.sha256(mark.encode()).hexdigest()[:16]
                out.append((key, cursor, event))
            if len(out) >= limit:
                break
        return out

    def commit(self, items) -> None:
        for key, cursor, event in items:
            self.cursors[key] = cursor
            self.sent += event is not None
        self.save()

    def rewind(self) -> None:
        for key, follower in self.followers.items():
            follower.cursor = dict(self.cursors.get(key) or ({} if isinstance(follower, AuditFollower) else {"t": self.since}))

    def save(self) -> None:
        mailcfg.write_atomic(self.path, json.dumps({"since": self.since, "sent": self.sent, "cursors": self.cursors}), 0o600)


# --------------------------------------------------------------------------- liaison

def bytes_acked(sock) -> int:
    """Octets acquittés par la machine d'en face depuis l'ouverture (struct tcp_info, champ tcpi_bytes_acked)."""
    info = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 192)
    return struct.unpack_from("=Q", info, 120)[0]


class Link:
    """Connexion vers le SIEM. `send` renvoie le nombre de messages sûrement reçus par la machine d'en face."""

    def __init__(self, cfg: dict, timeout: float = 10):
        self.cfg, self.timeout, self.sock, self.tls = cfg, timeout, None, None
        self.peer = ""

    def open(self) -> None:
        cfg = self.cfg
        try:
            if cfg["transport"] == "udp":
                family, _, _, _, address = socket.getaddrinfo(cfg["host"], cfg["port"], type=socket.SOCK_DGRAM)[0]
                self.sock = socket.socket(family, socket.SOCK_DGRAM)
                self.sock.connect(address)
                return
            self.sock = socket.create_connection((cfg["host"], cfg["port"]), self.timeout)
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            self.base, self.total = bytes_acked(self.sock), 0
            if cfg["transport"] == "tls":
                self._handshake()
        except socket.gaierror:
            raise SiemError(f"Serveur introuvable dans le DNS : {cfg['host']}") from None
        except ssl.SSLCertVerificationError as exc:
            self.close()
            raise SiemError(f"Certificat du serveur refusé : {exc.verify_message}") from None
        except ssl.SSLError as exc:
            self.close()
            raise SiemError(f"Échec TLS : {(exc.reason or str(exc)).replace('_', ' ').lower()}") from None
        except (OSError, ValueError) as exc:
            self.close()
            raise SiemError("Le serveur ne répond pas" if isinstance(exc, TimeoutError) else f"Connexion impossible : {getattr(exc, 'strerror', None) or exc}") from None

    def _handshake(self) -> None:
        context = ssl.create_default_context(cafile=self.cfg["ca"] or None)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        if self.cfg["cert"]:
            context.load_cert_chain(self.cfg["cert"], self.cfg["key"])
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = context.wrap_bio(self.incoming, self.outgoing, server_hostname=self.cfg["host"])
        while True:
            try:
                self.tls.do_handshake()
                self._push()
                break
            except ssl.SSLWantReadError:
                self._push()
                data = self.sock.recv(65536)
                if not data:
                    raise ConnectionResetError(104, "le serveur a fermé la connexion pendant la négociation TLS") from None
                self.incoming.write(data)
        self.peer = f"{self.tls.version()}, {self.tls.cipher()[0]}"
        # En TLS 1.3, le refus de notre certificat arrive après la négociation : l'attendre avant de confier un événement.
        self._poll(0.5 if self.cfg["cert"] or self.tls.version() == "TLSv1.3" else 0)

    def _push(self) -> None:
        data = self.outgoing.read()
        if data:
            self.sock.sendall(data)
            self.total += len(data)

    def _poll(self, wait: float = 0) -> None:
        """Lit ce que le serveur envoie ; lève si la connexion est fermée ou refusée."""
        ready, _, _ = select.select([self.sock], [], [], wait)
        if not ready:
            return
        data = self.sock.recv(65536)
        if not data:
            raise ConnectionResetError(104, "le serveur a fermé la connexion")
        if self.tls:
            self.incoming.write(data)
            try:
                while self.tls.read(65536):
                    pass
                raise ConnectionResetError(104, "le serveur a fermé la connexion")
            except ssl.SSLWantReadError:
                self._push()

    def check(self) -> None:
        """Entre deux envois : la connexion tient-elle encore ?"""
        if self.sock and self.cfg["transport"] != "udp":
            try:
                self._poll()
            except (OSError, ssl.SSLError) as exc:
                self.close()
                raise SiemError(explain(exc)) from None

    def acked(self) -> int:
        try:
            return bytes_acked(self.sock) - self.base
        except OSError:
            return 0

    def send(self, messages: list) -> tuple:
        """(messages acquittés, motif d'interruption ou « »)."""
        if self.cfg["transport"] == "udp":
            for i, m in enumerate(messages):
                try:
                    self.sock.send(m)
                except OSError as exc:
                    return i, explain(exc)
            return len(messages), ""
        marks, error = [], ""
        self.sock.settimeout(ACK_TIMEOUT)
        try:
            self._poll()
            for m in messages:
                if self.tls:
                    self.tls.write(m)
                    self._push()
                else:
                    self.sock.sendall(m)
                    self.total += len(m)
                marks.append(self.total)
            deadline = time.monotonic() + ACK_TIMEOUT
            while self.acked() < marks[-1]:
                if time.monotonic() > deadline:
                    error = "Le serveur n'accuse plus réception"
                    break
                self._poll(0.02)
        except (OSError, ssl.SSLError) as exc:
            error = explain(exc)
        if error:
            time.sleep(0.05)                    # laisse arriver un dernier accusé avant de compter
        done = self.acked()
        count = sum(1 for m in marks if m <= done)
        if error:
            self.close()
        return count, error

    def close(self) -> None:
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
        self.sock = self.tls = None


def explain(exc: Exception) -> str:
    if isinstance(exc, TimeoutError):
        return "Le serveur ne répond plus"
    if isinstance(exc, ssl.SSLError):
        return f"Le serveur a refusé la connexion TLS : {(exc.reason or str(exc)).replace('_', ' ').lower()}"
    return f"Connexion interrompue : {getattr(exc, 'strerror', None) or exc}"


# --------------------------------------------------------------------------- service

def version() -> str:
    try:
        return (HERE.parent / "VERSION").read_text(encoding="utf-8").strip()
    except OSError:
        return "dev"


class Exporter:
    def __init__(self, cfg: dict, sources: Sources, directory: Path = STATE):
        self.cfg, self.sources, self.dir, self.link, self.version = cfg, sources, Path(directory), Link(cfg), version()
        saved = mailcfg.read_json(self.dir / "status.json", {}) or {}
        self.status = {"connected": False, "sent": sources.sent, "error": "", "since": int(time.time()), "last_event": saved.get("last_event", 0), "peer": ""}
        self.written = 0.0
        self.stop = False

    def report(self, force: bool = False, **changes) -> None:
        important = any(self.status.get(k) != v for k, v in changes.items() if k in ("connected", "error"))
        if "connected" in changes and changes["connected"] != self.status["connected"]:
            changes["since"] = int(time.time())
        self.status.update(changes, at=int(time.time()))
        if force or important or time.monotonic() - self.written > 5:
            self.written = time.monotonic()
            mailcfg.write_atomic(self.dir / "status.json", json.dumps(self.status, ensure_ascii=False), 0o600)

    def step(self) -> bool:
        """Lit et envoie un lot. Vrai s'il y avait quelque chose à envoyer."""
        if self.link.sock is None:
            self.link.open()
            self.report(connected=True, error="", peer=self.link.peer)
        items = self.sources.take()
        if not items:
            self.link.check()
            self.report()
            return False
        ready = [(i, frame(syslog(e, self.cfg, self.version), self.cfg)) for i, (_, _, e) in enumerate(items) if e]
        count, error = self.link.send([m for _, m in ready]) if ready else (0, "")
        # Tout ce qui précède le premier événement non acquitté est acquis, lignes sans intérêt comprises.
        done = len(items) if count == len(ready) else ready[count][0]
        if done:
            self.sources.commit(items[:done])
            self.report(sent=self.sources.sent, **({"last_event": int(time.time())} if count else {}))
        if done < len(items):
            self.sources.rewind()
        if error:
            raise SiemError(error)
        return True

    def run(self) -> None:
        delay = 1.0
        while not self.stop:
            try:
                busy = self.step()
                delay = 1.0
                if not busy:
                    self.pause(POLL)
            except SiemError as exc:
                self.sources.rewind()
                self.link.close()
                self.report(connected=False, error=str(exc))
                print(f"Export SIEM interrompu : {exc}. Nouvel essai dans {delay:.0f} s", file=sys.stderr, flush=True)
                self.pause(delay)
                delay = min(delay * 2, 60)
        self.link.close()
        self.report(force=True, connected=False)

    def pause(self, seconds: float) -> None:
        end = time.monotonic() + seconds
        while not self.stop and time.monotonic() < end:
            time.sleep(min(0.2, max(0.0, end - time.monotonic())))


def load() -> dict:
    cfg = mailcfg.read_json(CONFIG, None)
    if not isinstance(cfg, dict):
        raise SiemError("L'export n'est pas activé : activez-le, puis appliquez les réglages")
    return cfg


def serve() -> int:
    try:
        cfg = load()
    except SiemError:
        # Export désactivé : les curseurs sont oubliés, une réactivation repartira de ce moment-là.
        for name in ("cursors.json", "status.json"):
            (STATE / name).unlink(missing_ok=True)
        print("Export SIEM désactivé", flush=True)
        return 0
    STATE.mkdir(parents=True, exist_ok=True)
    exporter = Exporter(cfg, Sources(cfg["streams"]))
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: setattr(exporter, "stop", True))
    print(f"Export SIEM vers {cfg['host']}:{cfg['port']} ({cfg['transport']}, {cfg['format']})", flush=True)
    exporter.run()
    return 0


def test() -> dict:
    cfg, link = load(), None
    now = time.time()
    event = {"time": now, "stream": "system", "type": "system.test", "severity": 2, "title": "Essai de l'export SIEM", "detail": {"origin": "console"},
             "event_id": hashlib.sha256(str(now).encode()).hexdigest()[:16]}
    message = syslog(event, cfg, version())
    link = Link(cfg)
    start = time.monotonic()
    link.open()
    count, error = link.send([frame(message, cfg)])
    peer = link.peer
    link.close()
    if error or not count:
        raise SiemError(error or "Le serveur n'a pas accusé réception")
    text = "Événement d'essai envoyé. UDP ne confirme rien : vérifiez son arrivée dans le SIEM." if cfg["transport"] == "udp" else "Événement d'essai reçu par le serveur."
    return {"ok": True, "message": text, "peer": peer, "ms": int((time.monotonic() - start) * 1000), "sample": message.decode("utf-8", "replace")}


SAMPLES = {
    "mail": {"time": 0, "stream": "mail", "type": "mail.quarantined", "severity": 5, "action": "quarantined", "score": 11.4, "queue_id": "4aBcDeF012", "message_id": "exemple@expediteur.test",
             "client_ip": "192.0.2.25", "sender": "facture@expediteur.test", "recipients": ["marie@exemple.fr"], "size": 18342, "rule": "inbound_spam", "folder": "spam",
             "classes": {"spam": 82}, "symbols": ["R_SPF_FAIL", "BAYES_SPAM"]},
    "engines": {"time": 0, "stream": "engines", "type": "engine.sandbox.verdict", "severity": 9, "engine": "sandbox", "queue_id": "4aBcDeF012", "verdict": "malicious", "threat": "Macro suspecte", "score": 97},
    "audit": {"time": 0, "stream": "audit", "type": "audit.login.fail", "severity": 5, "number": 128, "user": "admin", "client_ip": "198.51.100.7", "title": "Échec de connexion", "detail": {"reason": "mot de passe"}},
    "system": {"time": 0, "stream": "system", "type": "system.problem", "severity": 6, "title": "Service « Analyse IA » arrêté", "detail": {"key": "service:spambuntu-ai.service", "severity": "warning"}},
}


def preview(fmt: str) -> dict:
    """Le dernier événement réel de chaque flux, ou à défaut un exemple."""
    cfg = {"transport": "tls", "format": fmt, "framing": "newline", "facility": "16", "hostname": "", **({k: v for k, v in (mailcfg.read_json(CONFIG, {}) or {}).items() if k in ("hostname", "facility")})}
    found = {}

    def last(path: Path, build, key: str) -> None:
        try:
            size = path.stat().st_size
            with open(path, "rb") as fh:
                fh.seek(max(0, size - 262144))
                for line in reversed(fh.read().decode("utf-8", "replace").splitlines()):
                    event = build(line)
                    if event and (key not in found or event["time"] > found[key]["time"]):
                        found[key] = event
                    if event:
                        return
        except OSError:
            return
    last(maillogs.LOG_FILE, from_mail, "mail")
    for path in EVENTS.glob("*/events.jsonl"):
        stream = "system" if path.parent.name == "system" else "engines"
        last(path, lambda line, s=stream: from_engine(line, s), stream)
    files = AuditFollower(auditlog.DIRECTORY).files()
    if files:
        last(files[-1], from_audit, "audit")
    out = []
    for key, sample in SAMPLES.items():
        event = {**(found.get(key) or {**sample, "time": time.time()}), "event_id": hashlib.sha256(key.encode()).hexdigest()[:16]}
        out.append({"stream": key, "real": key in found, "text": syslog(event, cfg, version()).decode("utf-8", "replace")})
    return {"ok": True, "format": fmt, "events": out}


def status() -> dict:
    state = mailcfg.read_json(STATE / "status.json", {}) or {}
    return {"ok": True, "enabled": CONFIG.exists(), "running": time.time() - state.get("at", 0) < 90, **{k: state.get(k) for k in ("connected", "sent", "error", "since", "last_event", "peer", "at")}}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-siem", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("run", "test", "status"):
        sub.add_parser(name)
    sub.add_parser("preview").add_argument("--format", choices=("json", "cef"), default="json")
    args = ap.parse_args(argv)
    if args.cmd == "run":
        return serve()
    try:
        if os.geteuid() != 0:
            raise SiemError("Cette commande doit être exécutée en root")
        result = {"test": test, "status": status}[args.cmd]() if args.cmd != "preview" else preview(args.format)
    except (SiemError, OSError, ValueError, ssl.SSLError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
