#!/usr/bin/env python3
"""Service local d'analyse : contexte de l'expéditeur, empreinte de campagne et lecture par le LLM.

Rspamd l'appelle (127.0.0.1 uniquement) à trois moments d'un même message, reconnu par son identifiant de tâche :
  POST /sender    avant l'IA : compare le message aux habitudes connues, enregistre son empreinte floue ;
  POST /analyze   score ambigu ou déclencheur : lecture par le LLM, si la configuration le demande ;
  POST /learn     après la décision : un message livré enrichit la base des habitudes, un message retenu n'apprend rien.
Fonctionne sous un utilisateur dédié sans privilège ; la configuration et le jeton sont relus à chaque requête (un
changement est donc pris en compte sans redémarrage). Toute panne se traduit par une réponse vide : le courrier n'est
jamais bloqué, ni retardé au-delà du délai configuré.
"""
from __future__ import annotations

import base64
import collections
import contextlib
import hashlib
import http.server
import json
import os
import re
import sqlite3
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # exécuté avec python3 -I
import spambuntu_ai as ai  # noqa: E402
import spambuntu_bank as bank  # noqa: E402
import spambuntu_events as events  # noqa: E402
import spambuntu_senders as senders  # noqa: E402
import spambuntu_similarity as similar  # noqa: E402

BIND = ("127.0.0.1", 11340)
MAX_BODY = 4 * 1024 * 1024
BIG_BODY = 256 * 1024                       # au-delà, peu de messages à la fois : le service n'a que 512 Mo
BIG_WAIT = 2.0                              # Rspamd en attend 4
PENDING_MAX = 500
PENDING_TTL = 600
PRINTS = "prints.jsonl"                     # empreintes en attente du collecteur « spambuntu-threats » (root)
PRINTS_MAX = 32 * 1024 * 1024
SYMBOL_RE = re.compile(r"[A-Z0-9_]{2,63}")


class Engine:
    """État du service, partagé par les requêtes."""

    def __init__(self, state_dir: Path = ai.STATE_DIR, log_dir: Path = events.ROOT, conf: Path | None = None, now=time.time):
        self.dir, self.log_dir, self.conf, self.now = Path(state_dir), Path(log_dir), conf, now
        self.lock, self.pending = threading.Lock(), collections.OrderedDict()
        self._senders = self._cache = None
        self._last_purge = 0.0

    def config(self) -> dict:
        return ai.load_config(self.conf or ai.CONF_PATH)

    @property
    def base(self) -> senders.SenderBase:
        with self.lock:
            if self._senders is None:
                self._senders = senders.SenderBase(self.dir, self.now)
            return self._senders

    @property
    def cache(self) -> ai.SimilarCache:
        with self.lock:
            if self._cache is None:
                self._cache = ai.SimilarCache(self.dir / "similar.db", self.now)
            return self._cache

    def _remember(self, uid: str, item: dict) -> None:
        if not uid:
            return
        with self.lock:
            self.pending[uid] = {**item, "t": self.now()}
            while len(self.pending) > PENDING_MAX or self.pending and next(iter(self.pending.values()))["t"] < self.now() - PENDING_TTL:
                self.pending.popitem(last=False)

    def _purge(self, cfg: dict) -> None:
        if self.now() - self._last_purge > 3600:
            self._last_purge = self.now()
            self.base.purge(cfg["sender_retention_days"])
            self.cache.purge(max(1, cfg["similar_hours"]) * 3600)

    @staticmethod
    def _extract(raw: bytes, meta: dict, cfg: dict, on_file=None) -> dict:
        parts = ai.extract(raw, cfg["max_chars"], on_file, (meta["author_name"], meta["author"]))
        if meta.get("truncated") and parts["files"]:
            parts["files"] = parts["files"][:-1]            # gros message coupé par Rspamd : l'empreinte de la dernière pièce serait fausse
        return parts

    # -------------------------------------------------------------- 1. contexte

    def sender(self, raw: bytes, meta: dict) -> dict:
        cfg = self.config()
        documents = bank.Documents() if cfg["sender_mode"] != "off" and not meta["internal"] else None
        parts = self._extract(raw, meta, cfg, documents)
        if documents:
            parts["ibans"] = list(dict.fromkeys([*bank.find(f"{parts['subject']}\n{parts['full_text']}"), *documents.ibans]))
        meta = {**meta, "auth": meta["authenticated"], "hour": time.localtime(self.now()).tm_hour}
        out = {"ok": True, "mode": cfg["sender_mode"], "signals": [], "ai": cfg["mode"] != "off"}
        observed = {"signals": [], "facts": [], "known": 0, "warm": False, "alerts": []}
        if cfg["sender_mode"] != "off" and not meta["internal"]:
            observed = self.base.observe(meta, parts, cfg["sender_warmup_days"], cfg["iban_trust_days"])
            out["signals"] = observed["signals"]
            for key, codes in (("iban_action", senders.IBAN_CODES), ("thread_action", senders.THREAD_CODES)):
                raised = [s for s in observed["signals"] if s["code"] in codes]
                if cfg[key] == "observe":                    # au journal, même quand le reste est actif ; NEW_IBAN existait avant ce réglage et n'en dépend pas
                    for s in raised:
                        if s["code"] != "NEW_IBAN":
                            s["publish"] = False
                elif raised and cfg[key] != "signal":        # réglage propre à cette fraude : publié même quand le reste est en observation
                    for s in raised:
                        s["publish"] = True
                    if cfg[key] == "quarantine":
                        out["quarantine"] = raised[0]["text"]
            if observed["alerts"] and not meta["rescan"]:
                with contextlib.suppress(sqlite3.Error):
                    self.base.note_alerts(observed["alerts"], meta["qid"])
        if not meta["rescan"]:
            if not meta["internal"]:
                self._print(meta, parts)
            strong = [s["code"] for s in observed["signals"] if s["code"] != "FIRST_CONTACT"]
            if strong:
                events.emit("ai", "sender", root=self.log_dir, now=self.now(), qid=meta["qid"], mid=parts["mid"], sender=meta["env_from"], rcpts=meta["rcpts"][:20],
                            verdict="suspicious", threat=strong[0], detail={"signals": ",".join(strong), "mode": cfg["sender_mode"]})
            with contextlib.suppress(sqlite3.Error):
                self._purge(cfg)
        self._remember(meta["uid"], {"meta": meta, "parts": {**parts, "full_text": parts["full_text"][:20000]}, "observed": observed})
        return out

    def _print(self, meta: dict, parts: dict) -> None:
        """Empreinte floue du message, lue par le collecteur puis effacée. L'objet y est normalisé et anonymisé."""
        known = ai.protected()
        redactor = ai.redactor_for(parts, known["domains"], [v.get("name", "") for v in known["vip"]], meta["rcpts"])
        subject = redactor.redact(parts["subject"])
        fp = similar.fingerprint(parts["subject"], parts["full_text"], parts["tags"], parts["hosts"], [f["sha256"] for f in parts["files"] if f["size"] >= 1024])
        entry = {"t": int(self.now()), "qid": meta["qid"], "mid": parts["mid"][:250], "from": parts["from_addr"][:254], "country": meta["country"], "subject": subject[:120],
                 "files": [[f["sha256"], f["type"], f["size"]] for f in parts["files"][:10]], "fp": similar.pack(fp)}
        self._hand_over(entry)

    def _hand_over(self, entry: dict) -> None:
        """Ligne destinée au collecteur (0600, effacée après lecture) : ce qui n'a pas sa place dans le journal d'événements."""
        path = self.dir / PRINTS
        with self.lock, contextlib.suppress(OSError):
            if path.exists() and path.stat().st_size > PRINTS_MAX:
                os.replace(path, path.with_suffix(".jsonl.1"))
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n")

    # -------------------------------------------------------------- 2. lecture par le LLM

    def analyze(self, raw: bytes, meta: dict, score) -> dict:
        cfg = self.config()
        with self.lock:
            seen = self.pending.get(meta["uid"]) if meta["uid"] else None
        parts = seen["parts"] if seen else self._extract(raw, meta, cfg)
        observed = seen["observed"] if seen else {"signals": [], "facts": [], "known": 0}
        known = ai.protected()
        domain = parts["from_addr"].rpartition("@")[2]
        settled = observed["known"] >= senders.ESTABLISHED and meta["authenticated"]
        context = {"facts": observed["facts"], "signals": [s["code"] for s in observed["signals"]], "weights": meta["symbols"], "rcpts": meta["rcpts"],
                   "vip": known["vip"], "domains": known["domains"], "members": ai._read_json(ai.EXCLUDED_PATH, []),
                   "bucket": "k:" + hashlib.sha256(domain.encode()).hexdigest()[:16] if settled else "new",
                   "examples": ai.Corrections(self.dir).nearest(parts) if cfg["use_corrections"] and cfg["mode"] != "off" else ()}
        result = ai.analyze(raw, cfg, score, list(meta["symbols"]), ai.read_token(), ai.State(self.dir), audit_log=self.log_dir / "ai" / "ai.log",
                            context=context, cache=self.cache if cfg["similar_hours"] else None, parts=parts)
        self._report(result, meta, parts, score)
        return result

    def _report(self, result: dict, meta: dict, parts: dict, score) -> None:
        if not meta["qid"] and not parts["mid"]:
            return                              # texte soumis par un autre moteur (page web visitée) : ce n'est pas un message reçu
        common = dict(root=self.log_dir, now=self.now(), qid=meta["qid"], mid=parts["mid"], sender=meta["env_from"], rcpts=meta["rcpts"][:20])
        if result.get("failed"):
            events.emit("ai", "error", verdict="error", threat=result["reason"][:120], detail={"trigger": result["trigger"]}, **common)
        if not result["used"]:
            return
        verdict, assessment = result["verdict"], result["assessment"]
        risky = verdict["category"] in ai.RISKY
        events.emit("ai", "verdict", verdict="malicious" if risky and verdict["confidence"] >= 0.75 else "suspicious" if risky else "clean",
                    score=int(verdict["confidence"] * 100), threat=verdict["category"], ms=result["ms"], detail={
                        "mode": result["mode"], "model": result["model"], "trigger": result["trigger"], "cached": result["cached"], "points": assessment["points"],
                        "intent": verdict["intent"], "technique": verdict["technique"], "brand": verdict["brand"], "language": verdict["language"],
                        "injection": result["injection"], "summary": verdict["summary"][:200], "base_score": score,
                        "readings": " ; ".join(f"{r['model']}={r['category']}:{r['confidence']:.2f}:{r['ms']}" for r in result["readings"])}, **common)
        if verdict["evidence"]:                 # extraits anonymisés du message : jamais dans un journal exporté
            self._hand_over({"t": int(self.now()), "qid": meta["qid"], "mid": parts["mid"][:250], "evidence": verdict["evidence"], "cited": verdict.get("cited", [])})

    # -------------------------------------------------------------- 3. apprentissage

    def learn(self, uid: str, action: str) -> bool:
        with self.lock:
            item = self.pending.pop(uid, None)
        if item is None or item["meta"]["rescan"] or action not in ("no action", "add header", "rewrite subject") or self.config()["sender_mode"] == "off":
            return False
        codes = [s["code"] for s in item["observed"]["signals"]]
        if any(code in senders.STRONG for code in codes) and action != "no action":
            return False
        self.base.commit(item["meta"], item["parts"], codes, action == "no action")
        return True


def read_meta(headers) -> dict:
    """Contexte transmis par Rspamd (JSON en base64). Tolère son absence et tout champ mal formé."""
    raw: dict = {}
    with contextlib.suppress(ValueError, TypeError):
        data = json.loads(base64.b64decode(headers.get("X-Spambuntu-Meta", ""), validate=True).decode("utf-8", "replace"))
        raw = data if isinstance(data, dict) else {}
    text = lambda key, limit: re.sub(r"[\x00-\x1f\x7f]+", "", raw[key])[:limit] if isinstance(raw.get(key), str) else ""      # noqa: E731
    symbols = {k: float(v) for k, v in raw["symbols"].items() if SYMBOL_RE.fullmatch(str(k)) and isinstance(v, (int, float))} if isinstance(raw.get("symbols"), dict) else {}
    if not symbols:
        symbols = {s: 1.0 for s in headers.get("X-Symbols", "").split(",") if SYMBOL_RE.fullmatch(s)}
    rcpts = [str(r)[:254].lower() for r in raw["rcpts"] if isinstance(r, str)][:50] if isinstance(raw.get("rcpts"), list) else []
    country = text("country", 2).upper()
    return {
        "uid": re.sub(r"\W", "", text("uid", 64)),
        "qid": re.sub(r"\W", "", text("qid", 25)),
        "env_from": text("env_from", 254).lower(),
        "author": text("author", 254).lower(),
        "author_name": text("author_name", 120),
        "rcpts": rcpts,
        "ip": text("ip", 45),
        "country": country if re.fullmatch(r"[A-Z]{2}", country) else "",
        "internal": raw.get("internal") is True,
        "authenticated": raw.get("authenticated") is True,
        "rescan": raw.get("rescan") is True,
        "truncated": raw.get("truncated") is True,
        "symbols": dict(list(symbols.items())[:200]),
    }


EMPTY = {"ok": True, "used": False, "points": 0.0, "symbols": [], "signals": []}


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "spambuntu-aid"
    engine: Engine
    big = threading.BoundedSemaphore(6)

    def log_message(self, *args):
        pass

    def _reply(self, code: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):
            self.wfile.write(body)

    def do_GET(self):
        self._reply(200, {"status": "ok"}) if self.path == "/ping" else self._reply(404, {"ok": False})

    def do_POST(self):
        if self.path not in ("/sender", "/analyze", "/learn"):
            return self._reply(404, {"ok": False})
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self._reply(400, {"ok": False, "error": "longueur manquante"})
        if not 0 < length <= MAX_BODY:
            return self._reply(413, {"ok": False, "error": "message trop gros"})
        if length <= BIG_BODY or self.path != "/sender":           # la lecture par le LLM dure : elle a sa propre limite (max_parallel)
            return self._answer(length)
        if not self.big.acquire(timeout=BIG_WAIT):       # rafale de gros messages : celui-ci passe sans signal, plutôt que d'épuiser la mémoire
            self.close_connection = True
            return self._reply(200, {**EMPTY, "reason": "service occupé"})
        try:
            self._answer(length)
        finally:
            self.big.release()

    def _answer(self, length: int) -> None:
        raw = self.rfile.read(length)
        meta = read_meta(self.headers)
        try:
            if self.path == "/learn":
                return self._reply(200, {"ok": self.engine.learn(meta["uid"], raw.decode("ascii", "replace"))})
            if self.path == "/sender":
                return self._reply(200, self.engine.sender(raw, meta))
            try:
                score = float(self.headers.get("X-Score", ""))
            except ValueError:
                score = None
            result = self.engine.analyze(raw, meta, score)
        except (ai.AIError, sqlite3.Error, OSError, ValueError, KeyError, TypeError) as exc:
            print(f"{self.path} : {type(exc).__name__}: {str(exc)[:200]}", file=sys.stderr, flush=True)
            return self._reply(200, {**EMPTY, "reason": str(exc)[:200]})
        shadow = result.get("shadow")
        self._reply(200, {"ok": True, "used": result["used"], "points": result["points"], "symbols": result["symbols"],
                          "explanation": result.get("explanation", ""), "reason": result.get("reason", ""), "failed": bool(result.get("failed")),
                          "shadow": f"{result['verdict']['category']} {result['verdict']['confidence']:.2f} {shadow['points']:+.1f}" if shadow else ""})


def serve(bind=BIND, engine: Engine | None = None) -> None:
    Handler.engine = engine or Engine()
    http.server.ThreadingHTTPServer.daemon_threads = True
    http.server.ThreadingHTTPServer.request_queue_size = 128
    http.server.ThreadingHTTPServer(bind, Handler).serve_forever()


if __name__ == "__main__":
    sys.exit(serve() or 0)
