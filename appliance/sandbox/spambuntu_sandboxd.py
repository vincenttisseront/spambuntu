#!/usr/bin/env python3
"""Service local du sandbox : reçoit le message de Rspamd (127.0.0.1 uniquement) et répond avec le verdict en JSON.

  POST /analyze   message complet ; en-têtes X-Queue-Id, X-From, X-Rcpt, X-Mid -> verdict statique, verdict de détonation
                  s'il est déjà connu, et « pending » si l'analyse d'une pièce est encore en cours
                  (X-Skip, X-Accepted : empreintes sur lesquelles la politique des pièces jointes s'est prononcée ;
                  X-Direction : « out » pour le courrier sortant, analysé seulement si le réglage le demande)
  POST /hold      en-têtes X-Queue-Id, X-Action et X-Pending : ce que les règles ont décidé ; répond si le message doit être retenu

Les pièces à faire exploser sont déposées dans la file du worker (spambuntu_sandbox_store). Configuration relue à chaque
requête. Toute panne se traduit par un verdict « error » ou par l'absence de rétention : le courrier n'est jamais bloqué.
Journaux : une ligne JSON par message analysé, sans contenu, dans /var/log/spambuntu/sandbox/.
"""
from __future__ import annotations

import http.server
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # exécuté avec python3 -I
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "common"))
import spambuntu_events as events  # noqa: E402
import spambuntu_message  # noqa: E402
import spambuntu_sandbox as sb  # noqa: E402
import spambuntu_sandbox_report as reports  # noqa: E402
import spambuntu_sandbox_store as storage  # noqa: E402

BIND = ("127.0.0.1", 11341)
MAX_BODY = 60 * 1024 * 1024
LOG_PATH = "/var/log/spambuntu/sandbox/audit.jsonl"
QID_RE = re.compile(r"[0-9A-Za-z]{6,25}")
SHA_RE = re.compile(r"[0-9a-f]{64}")
VERDICT_RANK = {"none": 0, "clean": 1, "suspicious": 2, "malicious": 3}


def audit(entry: dict, path: str = LOG_PATH) -> None:
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass


_NEAR = re.compile(r"(?:mot de passe|mdp|password|passcode|passwort|pwd|code)\b[^\w\n]{0,12}(?:est|is|de l'archive|:|=)?[\s:=\"'«]*([^\s\"'»<>]{3,40})", re.I)


def passwords_of(raw: bytes) -> list:
    """Mots de passe d'archive plausibles cités dans le texte du message (« mot de passe : 1234 »)."""
    found: list = []
    for part in spambuntu_message.parse(raw).walk():
        if part.is_multipart() or part.get_filename() or part.get_content_type() not in ("text/plain", "text/html"):
            continue
        try:
            text = (part.get_payload(decode=True) or b"")[:200_000].decode("utf-8", "replace")
        except (ValueError, LookupError):
            continue
        text = re.sub(r"<[^<>]*>", " ", text) if part.get_content_type() == "text/html" else text
        for word in _NEAR.findall(text):
            for candidate in (word, word.rstrip(".,;:!?)")):
                if candidate not in found and len(found) < 10:
                    found.append(candidate)
    return found


def second_level(raw: bytes, parts: list, qid: str, meta: dict, cfg: dict, store: storage.Store) -> dict:
    """Dépose les pièces éligibles. {"score", "text", "pending", "linked"} ; lève sqlite3.Error ou OSError.
    « linked » : le message est rattaché à une analyse et attend de savoir ce que les règles décident.
    « pending » : un verdict manque. Avec « garder à l'échéance », une pièce qui ne peut pas être analysée (file pleine, analyse
    échouée) compte aussi : le message est retenu, et le service des verdicts le garde aussitôt."""
    keep = cfg["mode"] == "enforce" and cfg["hold"] == "hold" and cfg["hold_expired"] == "keep"
    wanted = [(p, d) for p, d in parts if p["kind"] in cfg["detonate_types"]]
    if not wanted:
        return {"score": 0, "text": "", "pending": False, "linked": False}
    passwords = passwords_of(raw) if cfg["archive_passwords"] and any(p["kind"] in ("archive", "iso") for p, _ in wanted) else []
    score, text, threat, pending, links = 0, "", "malware", False, []
    for part, data in wanted:
        try:
            a = store.submit(data, part["filename"], part["kind"], passwords=passwords, report_days=cfg["report_days"])
        except storage.StoreError as exc:           # file ou espace plein
            print(f"dépôt pour le worker impossible : {exc}", file=sys.stderr, flush=True)
            if not keep:
                continue
            a = store.refuse(data, part["filename"], part["kind"], str(exc))
        links.append((a["id"], part["filename"]))
        if a["state"] == "fini":
            if (a["score"] or 0) > score:
                score, text = a["score"], f"{a['summary']} ({part['filename']})"
                threat = reports.threat_of(store.get_report(a["id"])[0])
        elif a["state"] in storage.ACTIVE or keep:
            pending = True
    linked = bool(links and QID_RE.fullmatch(qid))
    if linked:
        store.link(qid, meta.get("sender", ""), meta.get("rcpts", []), meta.get("mid", ""), links)
    return {"score": score, "text": text, "threat": threat, "pending": pending, "linked": linked}


def handle(raw: bytes, queue_id: str = "", cache: sb.VerdictCache | None = None, cfg: dict | None = None, log: str = LOG_PATH, meta: dict | None = None,
           store: storage.Store | None = None, emit=events.emit) -> dict:
    """Verdict public (sans contenu des pièces) ; ne lève jamais."""
    cfg = cfg or sb.load_config()
    if (meta or {}).get("outbound") and not cfg["outbound"]:
        return {"ok": True, "mode": cfg["mode"], "verdict": "none", "symbols": [], "score": 0, "explanation": "", "urls": [], "pending": False, "linked": False}
    started, parts = time.time(), []
    try:
        detonate = cfg["detonation"] and cfg["mode"] != "off"
        r = sb.analyze_message(raw, cfg, cache or sb.VerdictCache(), (lambda p, d: parts.append((dict(p), d))) if detonate else None,
                               (meta or {}).get("skip", ()), (meta or {}).get("accepted", ()))
    except Exception as exc:                        # noqa: BLE001 - jamais de blocage du courrier
        return {"ok": True, "mode": cfg["mode"], "verdict": "error", "symbols": [sb.SYMBOLS["error"]] if cfg["mode"] != "off" else [],
                "score": 0, "explanation": f"erreur d'analyse ({type(exc).__name__})", "reason": "error", "pending": False, "linked": False}
    second = {"score": 0, "text": "", "pending": False, "linked": False}
    if parts:
        try:
            second = second_level(raw, parts, queue_id, meta or {}, cfg, store or storage.Store())
        except Exception as exc:                    # noqa: BLE001 - base verrouillée ou abîmée : l'analyse statique suffit
            print(f"dépôt pour le worker impossible : {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
    if second["score"] > r["score"]:
        r["score"], r["explanation"] = second["score"], ("Détonation : " + second["text"])[:300]
        verdict = sb.verdict_for(r["score"], cfg)
        if VERDICT_RANK[verdict] >= VERDICT_RANK.get(r["verdict"], 0):
            r["verdict"], r["threat"], r["symbols"] = verdict, second["threat"], sb.symbols_for(verdict, second["threat"])
    if second["pending"] and r["verdict"] == "clean":
        r["symbols"] = []                               # « rien d'anormal » serait prématuré : la détonation n'est pas finie
    if r["mode"] != "off" and r["verdict"] != "none":
        took = int((time.time() - started) * 1000)
        audit({"t": int(started), "queue_id": queue_id[:40], "mode": r["mode"], "verdict": r["verdict"], "score": r["score"],
               "parts": [{"filename": p["filename"], "sha256": p["sha256"], "kind": p["kind"], "score": p.get("score", 0)} for p in r["parts"]],
               "findings": [{"code": f["code"], "points": f["points"]} for f in r["findings"]],
               "cached": r["cached"], "pending": second["pending"], "ms": took}, log)
        if r["verdict"] in ("suspicious", "malicious"):
            worst = max(r["parts"], key=lambda p: p.get("score", 0), default={})
            emit("sandbox", "static", qid=queue_id[:40], mid=(meta or {}).get("mid"), sender=(meta or {}).get("sender"), rcpts=(meta or {}).get("rcpts"), verdict=r["verdict"],
                 score=r["score"], threat=r["explanation"], sha256=worst.get("sha256"), ms=took, detail={"mode": r["mode"], "file": worst.get("filename", ""), "class": r["threat"]})
    return {"ok": True, "mode": r["mode"], "verdict": r["verdict"], "symbols": r["symbols"], "score": r["score"],
            "explanation": r["explanation"], "urls": r["urls"][:20], "pending": second["pending"], "linked": second["linked"]}


def confirm_hold(queue_id: str, action: str, cfg: dict | None = None, store: storage.Store | None = None, pending: bool = True) -> bool:
    """Décision des règles reçue de Rspamd. True : retenir le message jusqu'au verdict (`pending` : une pièce l'attend encore)."""
    cfg = cfg or sb.load_config()
    if not QID_RE.fullmatch(queue_id):
        return False
    try:
        store = store or storage.Store()
        hold = pending and cfg["detonation"] and cfg["mode"] == "enforce" and cfg["hold"] == "hold"
        if hold and cfg["hold_expired"] == "deliver" and not store.alive():
            hold = False                                # aucun worker en ligne : attendre ne ferait que retarder le message
        return store.settle(queue_id, action, hold, cfg["hold_minutes"])
    except Exception as exc:                        # noqa: BLE001 - sans confirmation, Rspamd livre le message
        print(f"rétention impossible : {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        return False


def _addresses(value: str, limit: int) -> list:
    return [a for a in (re.sub(r"[\x00-\x20\x7f<>\"]", "", x)[:320] for x in value.split(",")[:limit]) if a]


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "spambuntu-sandboxd"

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
        self._reply(200, {"status": "ok"}) if self.path == "/ping" else self._reply(404, {"ok": False})

    def do_POST(self):
        queue_id = "".join(c for c in self.headers.get("X-Queue-Id", "") if c.isalnum() or c in "-_")
        if self.path == "/hold":
            return self._reply(200, {"ok": True, "hold": confirm_hold(queue_id, self.headers.get("X-Action", "")[:30], pending=self.headers.get("X-Pending", "1") != "0")})
        if self.path != "/analyze":
            return self._reply(404, {"ok": False})
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self._reply(400, {"ok": False, "error": "longueur manquante"})
        if not 0 < length <= MAX_BODY:
            return self._reply(413, {"ok": False, "error": "message trop gros"})
        raw = self.rfile.read(length)
        meta = {"sender": "".join(_addresses(self.headers.get("X-From", ""), 1)), "rcpts": _addresses(self.headers.get("X-Rcpt", ""), 50),
                "mid": "".join(_addresses(self.headers.get("X-Mid", ""), 1)),
                "outbound": self.headers.get("X-Direction", "") == "out",
                "skip": set(SHA_RE.findall(self.headers.get("X-Skip", ""))), "accepted": set(SHA_RE.findall(self.headers.get("X-Accepted", "")))}
        self._reply(200, handle(raw, queue_id, meta=meta))


def serve(bind=BIND) -> None:
    os.umask(0o007)                                 # base et échantillons partagés avec le service qui parle aux workers
    http.server.ThreadingHTTPServer.daemon_threads = True
    http.server.ThreadingHTTPServer(bind, Handler).serve_forever()


if __name__ == "__main__":
    sys.exit(serve() or 0)
