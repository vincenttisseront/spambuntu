#!/usr/bin/env python3
"""Messages signalés par les utilisateurs : dépôt, analyse, décision, réponse.

  spambuntu-reports submit --recipient ADRESSE --qid ID --source portail    un destinataire signale un message reçu
  spambuntu-reports receive --sender S --recipient R < message              dépôt par courriel (transport Postfix, compte sans droit)
  spambuntu-reports process                                                 root, minuterie : dépôts, analyses, rétention
  spambuntu-reports list [--state new|done] | show ID | analyze ID --actor NOM
  spambuntu-reports decide ID --decision phishing|spam|legitimate --actor NOM [--no-reply] [--comment TEXTE]

Un signalement par courriel contient le message suspect en pièce jointe (message/rfc822 ou .eml) ; transféré dans le corps,
il reste exploitable mais sans ses en-têtes d'origine. `receive` ne fait que déposer un fichier borné : tout le traitement est
fait plus tard, hors de la chaîne de livraison. Le contenu signalé est gardé en 0600 (root) le temps fixé par la section
« reports ». Protections : auteurs du domaine seulement (sauf réglage contraire), nombre par personne et par heure, doublons
réunis, réponse envoyée seulement à une adresse protégée et vérifiée, jamais automatiquement. Sortie : JSON.
"""
from __future__ import annotations

import argparse
import contextlib
import email
import email.message
import email.utils
import hashlib
import json
import os
import re
import secrets
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "common"), str(HERE.parent / "threats"), str(HERE.parent / "awareness")]     # exécuté avec python3 -I
import spambuntu_awareness as awareness  # noqa: E402
import spambuntu_events as events  # noqa: E402
import spambuntu_message as msgs  # noqa: E402
import spambuntu_quarantine as quarantine  # noqa: E402
import spambuntu_symbols as symdoc  # noqa: E402
import spambuntu_threatmodel as model  # noqa: E402

BASE_DIR = Path("/var/lib/spambuntu/reports")
CONF_FILE = Path("/etc/spambuntu/conf.d/reports.json")
MAIL_CONF = Path("/etc/spambuntu/mail.json")
SECTION = HERE.parent / "config" / "sections" / "reports.py"
MAX_BYTES = 30 * 1024 * 1024
MAX_INCOMING = 500                          # dépôts en attente : au-delà, le courrier est différé (jamais perdu)
MAX_SCAN = 10 * 1024 * 1024
SOURCES = ("portail", "banniere", "courriel")
DECISIONS = {"phishing": "Hameçonnage confirmé", "spam": "Spam", "legitimate": "Légitime"}
VERDICTS = {"malicious": "Dangereux", "suspicious": "Suspect", "clean": "Rien de suspect", "unknown": "Indéterminé"}
ACTOR_RE = re.compile(r"[\w.@ -]{1,64}")
RSPAMD_URL = "http://127.0.0.1:11333/checkv2"
EX_TEMPFAIL = 75

SCHEMA = """
CREATE TABLE IF NOT EXISTS reports(
  id INTEGER PRIMARY KEY, t INTEGER, reporter TEXT, origin TEXT, source TEXT, state TEXT, qid TEXT, mid TEXT, sender TEXT, from_name TEXT, subject TEXT, received INTEGER,
  digest TEXT, content TEXT, partial INTEGER, verdict TEXT, score REAL, symbols TEXT, ai TEXT, analyzed INTEGER, decision TEXT, decided_by TEXT, decided_at INTEGER, comment TEXT, replied INTEGER, message INTEGER, count INTEGER);
CREATE INDEX IF NOT EXISTS reports_state ON reports(state, t);
CREATE INDEX IF NOT EXISTS reports_digest ON reports(digest);
CREATE INDEX IF NOT EXISTS reports_reporter ON reports(reporter, t);
CREATE TABLE IF NOT EXISTS voices(report INTEGER, reporter TEXT, t INTEGER, origin TEXT, PRIMARY KEY(report, reporter)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS refused(t INTEGER, reason TEXT);
"""


class ReportError(Exception):
    """Opération refusée (message affichable)."""


def _run(cmd, stdin: bytes = b"", timeout: int = 60):
    return subprocess.run(cmd, input=stdin, capture_output=True, timeout=timeout, check=False)


def _json(path: Path) -> dict:
    with contextlib.suppress(OSError, ValueError):
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    return {}


def settings(path: Path | None = None) -> dict:
    """Section « reports » (validée à l'application) complétée par ses valeurs par défaut."""
    import importlib.util
    sys.path.insert(0, str(SECTION.parent.parent))
    spec = importlib.util.spec_from_file_location("spambuntu_section_reports_defaults", SECTION)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    raw = _json(path or CONF_FILE)
    try:
        return module.validate(raw)
    except Exception:                      # noqa: BLE001 - fichier abîmé : valeurs par défaut (aucune adresse, donc rien n'entre par courriel)
        return module.validate({})


def protected_domains(path: Path | None = None) -> set:
    domains = _json(path or MAIL_CONF).get("domains")
    return {str(d.get("name", "")).lower() for d in domains if isinstance(d, dict)} if isinstance(domains, list) else set()


class Reports:
    def __init__(self, directory: Path | None = None, cfg: dict | None = None, domains: set | None = None, now=time.time, run=_run):
        self.dir, self.now, self.run = Path(directory or BASE_DIR), now, run
        self.cfg = cfg if cfg is not None else settings()
        self.domains = domains if domains is not None else protected_domains()
        self.messages = self.dir / "messages"
        self.messages.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = self.dir / "reports.db"
        self.db = sqlite3.connect(path, timeout=15, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)
        self.db.executescript("PRAGMA journal_mode=WAL;" + SCHEMA)

    def one(self, sql: str, args=()):
        return self.db.execute(sql, args).fetchone()

    # ------------------------------------------------------------------ dépôt

    def _refuse(self, reason: str) -> None:
        self.db.execute("INSERT INTO refused VALUES(?,?)", (int(self.now()), reason))
        raise ReportError(reason)

    def _admit(self, reporter: str) -> None:
        """Bornes communes à toutes les entrées."""
        hour = int(self.now()) - 3600
        if self.one("SELECT count(*) n FROM voices WHERE t>=?", (hour,))["n"] >= self.cfg["max_per_hour"]:
            self._refuse("Trop de signalements en ce moment : réessayez dans une heure")
        if self.one("SELECT count(*) n FROM voices WHERE reporter=? AND t>=?", (reporter, hour))["n"] >= self.cfg["max_per_sender_hour"]:
            self._refuse("Vous avez envoyé beaucoup de signalements : réessayez dans une heure")

    def add(self, reporter: str, origin: str, source: str, raw: bytes, *, qid: str = "", mid: str = "", sender: str = "", received: int = 0, partial: bool = False) -> dict:
        """Enregistre un signalement. Le même message signalé par plusieurs personnes ne donne qu'une fiche."""
        reporter = reporter.lower()
        self._admit(reporter)
        head = describe(raw) if raw else {"from_name": "", "sender": sender, "subject": "", "mid": mid}
        mid = head["mid"] or mid
        digest = hashlib.sha256((mid or qid or "").encode() if (mid or qid) else raw).hexdigest()
        now = int(self.now())
        found = self.one("SELECT * FROM reports WHERE digest=? AND state='new' ORDER BY t DESC LIMIT 1", (digest,)) or self.one(
            "SELECT * FROM reports WHERE digest=? AND t>? ORDER BY t DESC LIMIT 1", (digest, now - 7 * 86400)
        )
        if found:
            fresh = self.db.execute("INSERT OR IGNORE INTO voices VALUES(?,?,?,?)", (found["id"], reporter, now, origin)).rowcount
            if fresh:
                self.db.execute("UPDATE reports SET count=count+1 WHERE id=?", (found["id"],))
            if raw and not found["content"]:
                self._keep(found["id"], raw)
            return {"id": found["id"], "known": True, "state": found["state"]}
        cur = self.db.execute(
            "INSERT INTO reports(t, reporter, origin, source, state, qid, mid, sender, from_name, subject, received, digest, partial, count) VALUES(?,?,?,?,'new',?,?,?,?,?,?,?,?,1)",
            (
                now,
                reporter,
                origin,
                source,
                qid,
                mid[:250],
                (head["sender"] or sender)[:254],
                head["from_name"][:120],
                head["subject"][:200],
                received,
                digest,
                int(partial),
            ),
        )
        self.db.execute("INSERT INTO voices VALUES(?,?,?,?)", (cur.lastrowid, reporter, now, origin))
        if raw:
            self._keep(cur.lastrowid, raw)
        return {"id": cur.lastrowid, "known": False, "state": "new"}

    def _keep(self, ident: int, raw: bytes) -> None:
        path = self.messages / f"{ident}.eml"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw[:MAX_BYTES])
        self.db.execute("UPDATE reports SET content=? WHERE id=?", (path.name, ident))

    def content(self, row) -> bytes:
        with contextlib.suppress(OSError):
            return (self.messages / f"{row['id']}.eml").read_bytes()
        return b""

    def submit(self, recipient: str, qid: str, source: str) -> dict:
        """Signalement depuis le portail ou une bannière : le message doit avoir été adressé à cette personne."""
        if not quarantine.RCPT_RE.fullmatch(recipient) or recipient.rpartition("@")[2].lower() not in self.domains:
            raise ReportError("Adresse invalide")
        if not quarantine.QUEUE_ID_RE.fullmatch(qid):
            raise ReportError("Identifiant de message invalide")
        recipient, raw, sender, mid, received = recipient.lower(), b"", "", "", 0
        with contextlib.suppress(quarantine.QuarantineError, OSError, subprocess.TimeoutExpired):
            item = next((d for d in quarantine.held() if d["queue_id"] == qid), None)
            if item is not None:
                if recipient not in {str(r.get("address", "")).lower() for r in item.get("recipients", [])}:
                    raise ReportError("Ce message n'est pas destiné à cette adresse")
                head, body = self.run(["postcat", "-qh", qid]), self.run(["postcat", "-qb", qid])
                if head.returncode == 0 and body.returncode == 0:
                    raw = head.stdout + b"\n" + body.stdout
                sender, received = str(item.get("sender", "")), int(item.get("arrival_time", 0))
        if not raw:
            row = threat_row(qid)
            if row is None or recipient not in (row["rcpts"] or "").lower().split():
                raise ReportError("Ce message est introuvable : transférez-le en pièce jointe à l'adresse de signalement")
            sender, mid, received = row["sender"] or "", row["mid"] or "", row["ts"]
        out = self.add(recipient, "authenticated", source, raw, qid=qid, mid=mid, sender=sender, received=received)
        text = "Vous aviez déjà signalé ce message : il est entre les mains de l'administrateur." if out["known"] else "Merci : le message est transmis à l'administrateur."
        return {**out, "message": text}

    # ------------------------------------------------------------------ dépôts par courriel

    def process(self) -> dict:
        out = {"received": 0, "ignored": 0, "analyzed": 0}
        incoming = self.dir / "incoming"
        for path in sorted(incoming.glob("*.msg"))[:200]:
            try:
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
                with os.fdopen(fd, "rb") as fh:
                    envelope, _, raw = fh.read(MAX_BYTES + 4096).partition(b"\n")
                self.intake(json.loads(envelope), raw)
                out["received"] += 1
            except (ReportError, OSError, ValueError, KeyError, TypeError) as exc:
                out["ignored"] += 1
                print(f"{path.name} : ignoré ({exc})", file=sys.stderr)
            with contextlib.suppress(OSError):
                path.unlink()
        if self.cfg["auto_analyze"]:
            for row in self.db.execute("SELECT * FROM reports WHERE state='new' AND analyzed IS NULL ORDER BY t LIMIT 10").fetchall():
                self.analyze(row["id"])
                out["analyzed"] += 1
        self.purge()
        return out

    def intake(self, envelope: dict, raw: bytes) -> dict:
        """Courriel reçu à l'adresse de signalement -> fiche."""
        msg = msgs.parse(raw, msgs.MODERN)
        origin = str(msg.get("X-Spambuntu-Report", "external")).strip()
        origin = origin if origin in ("internal", "authenticated") else "external"
        author = email.utils.parseaddr(str(msg.get("From", "")))[1].lower()
        sender = str(envelope.get("sender", "")).lower()
        if not sender or str(msg.get("Auto-Submitted", "no")).strip().lower() not in ("", "no"):
            self._refuse("message automatique")                       # avis de non-remise, réponse d'absence : jamais un signalement
        if not quarantine.RCPT_RE.fullmatch(author):
            author = sender
        if author.rpartition("@")[2] not in self.domains:
            origin = "external"
        if origin == "external" and not self.cfg["accept_external"]:
            self._refuse("signalement extérieur ou auteur non vérifié")
        original, partial = attached(msg)
        if original is None:
            original, partial = strip_wrapper(raw), True
        if origin != "external" and awareness.reported(original):
            return {"exercise": True}                                 # message d'exercice : bien vu, rien à analyser
        head = describe(original)
        row = threat_row("", head["mid"]) if head["mid"] else None
        return self.add(author, origin, "courriel", original, qid=row["qid"] if row else "", mid=head["mid"], sender=head["sender"], received=row["ts"] if row else 0, partial=partial)

    # ------------------------------------------------------------------ analyse

    def analyze(self, ident: int, ask=None, scan=None) -> dict:
        """Nouvelle lecture par tous les moteurs, puis par l'IA. Sans contenu, seules les traces de la passerelle sont relues."""
        row = self.get(ident)
        raw, symbols, score, notes = as_received(self.content(row)), [], None, {}
        origin = threat_row(row["qid"] or "", row["mid"] or "")
        if raw:
            symbols, score = (scan or rescan)(raw)
            notes = (ask or ask_ai)(raw, score, symbols, self.run)
        weights = {s["name"]: s["score"] for s in symbols}
        threat, _ = model.classify(weights, "quarantined", "", None) if symbols else ("", [])
        ai_risk = notes.get("verdict", {})
        risky = ai_risk.get("risky") and ai_risk.get("confidence", 0)
        first = (origin["threat"] or "") if origin else ""
        if threat in model.SEVERE or first in model.SEVERE or risky and risky >= 0.75:
            verdict = "malicious"
        elif risky or score is not None and score >= 5 or first:
            verdict = "suspicious"
        else:
            verdict = "clean" if symbols else "unknown"
        self.db.execute("UPDATE reports SET verdict=?, score=?, symbols=?, ai=?, analyzed=?, message=? WHERE id=?",
                        (verdict, score, json.dumps(symbols[:80], ensure_ascii=False), json.dumps(notes, ensure_ascii=False), int(self.now()), origin["id"] if origin else None, ident))
        return {"id": ident, "verdict": verdict, "ai_error": notes.get("error", "")}

    # ------------------------------------------------------------------ lecture

    def get(self, ident: int):
        row = self.one("SELECT * FROM reports WHERE id=?", (ident,))
        if row is None:
            raise ReportError("Signalement introuvable")
        return row

    def public(self, row) -> dict:
        out = {
            k: row[k]
            for k in (
                "id",
                "t",
                "reporter",
                "origin",
                "source",
                "state",
                "qid",
                "mid",
                "sender",
                "from_name",
                "subject",
                "received",
                "verdict",
                "score",
                "analyzed",
                "decision",
                "decided_by",
                "decided_at",
                "comment",
                "count",
                "replied",
            )
        }
        return {
            **out,
            "partial": bool(row["partial"]),
            "has_content": bool(row["content"]),
            "verdict_name": VERDICTS.get(row["verdict"] or "", ""),
            "decision_name": DECISIONS.get(row["decision"] or "", ""),
        }

    def list(self, state: str, limit: int = 300) -> dict:
        order = "CASE verdict WHEN 'malicious' THEN 0 WHEN 'suspicious' THEN 1 ELSE 2 END, count DESC, t DESC" if state == "new" else "decided_at DESC"
        rows = self.db.execute(f"SELECT * FROM reports WHERE state=? ORDER BY {order} LIMIT ?", (state, limit)).fetchall()
        return {"reports": [self.public(r) for r in rows], "stats": self.stats()}

    def stats(self, days: int = 30) -> dict:
        since = int(self.now()) - days * 86400
        decided = self.db.execute("SELECT decision, count(*) n, avg(decided_at-t) delay FROM reports WHERE state='done' AND decided_at>=? GROUP BY decision", (since,)).fetchall()
        total = sum(r["n"] for r in decided)
        top = self.db.execute(
            "SELECT v.reporter, count(*) n, sum(r.decision='phishing') good FROM voices v JOIN reports r ON r.id=v.report WHERE v.t>=? AND v.origin<>'external' GROUP BY 1 ORDER BY 3 DESC, 2 DESC LIMIT 5",
            (since,),
        ).fetchall()
        return {"days": days, "new": self.one("SELECT count(*) n FROM reports WHERE state='new'")["n"], "received": self.one("SELECT count(*) n FROM voices WHERE t>=?", (since,))["n"],
                "decisions": {r["decision"]: r["n"] for r in decided}, "delay": int(sum((r["delay"] or 0) * r["n"] for r in decided) / total) if total else None,
                "reporters": [dict(r) for r in top], "refused": self.one("SELECT count(*) n FROM refused WHERE t>=?", (since,))["n"]}

    def show(self, ident: int) -> dict:
        row = self.get(ident)
        raw = self.content(row)
        symbols = json.loads(row["symbols"]) if row["symbols"] else []
        for s in symbols:
            s["category"], s["text"] = symdoc.describe(s["name"])
            s["detects"] = model.detects(s["name"], s["score"])
        voices = [dict(v) for v in self.db.execute("SELECT reporter, t, origin FROM voices WHERE report=? ORDER BY t LIMIT 50", (ident,))]
        origin = threat_row(row["qid"] or "", row["mid"] or "")
        return {
            "report": {
                **self.public(row),
                "symbols": symbols,
                "ai": json.loads(row["ai"]) if row["ai"] else {},
                "voices": voices,
                "preview": quarantine.content_preview(raw, quarantine.PREVIEW_CHARS) if raw else None,
                "headers": describe(raw) if raw else None,
                "gateway": {
                    "ts": origin["ts"],
                    "category": model.CATEGORIES[origin["category"]],
                    "threat": model.LABELS.get(origin["threat"] or "", ""),
                    "campaign": origin["cluster"],
                    "ident": origin["qid"] or origin["mid"],
                    "rule": origin["rule"] or "",
                }
                if origin
                else None,
            },
            "reply": {"enabled": self.cfg["reply_enabled"], "possible": bool(self.reply_targets(row)), "address": self.cfg["addresses"][:1]},
        }

    # ------------------------------------------------------------------ décision

    def reply_targets(self, row) -> list:
        """Auteurs à qui l'on peut répondre : adresse d'un domaine protégé, provenance vérifiée."""
        return [v["reporter"] for v in self.db.execute("SELECT reporter, origin FROM voices WHERE report=? LIMIT 50", (row["id"],))
                if v["origin"] in ("internal", "authenticated") and v["reporter"].rpartition("@")[2] in self.domains and quarantine.RCPT_RE.fullmatch(v["reporter"])]

    def decide(self, ident: int, decision: str, actor: str, reply: bool = True, comment: str = "", feed=quarantine._feed_rspamd, send=None) -> dict:
        row = self.get(ident)
        if decision not in DECISIONS:
            raise ReportError("Décision inconnue")
        if row["state"] == "done":
            raise ReportError(f"Déjà traité par {row['decided_by']}")
        done, raw = [], as_received(self.content(row))
        if self.cfg["learn"] and raw and not row["partial"]:
            learned = feed("ham" if decision == "legitimate" else "spam", raw)
            done.append("apprentissage effectué" if learned else "apprentissage impossible (message déjà appris ou trop court)")
        sent = 0
        if reply and self.cfg["reply_enabled"]:
            for address in self.reply_targets(row):
                sent += (send or self._send)(self.compose(row, decision, address))
            done.append(f"{sent} réponse(s) envoyée(s)" if sent else "aucune réponse envoyée")
        now = int(self.now())
        self.db.execute(
            "UPDATE reports SET state='done', decision=?, decided_by=?, decided_at=?, comment=?, replied=? WHERE id=? AND state='new'",
            (decision, actor, now, comment[:300], sent, ident),
        )
        found = mark_threat(row, decision, actor, now)
        events.emit(
            "reports",
            "decision",
            qid=row["qid"] or "",
            mid=row["mid"] or "",
            sender=row["sender"] or "",
            verdict={"phishing": "malicious", "spam": "suspicious", "legitimate": "clean"}[decision],
            threat=decision,
            detail={"actor": actor, "reports": row["count"], "report": ident},
        )
        return {"id": ident, "done": done, **found}

    def compose(self, row, decision: str, address: str) -> email.message.EmailMessage:
        domain = address.rpartition("@")[2]
        values = {
            "date": time.strftime("%d/%m/%Y", time.localtime(row["t"])),
            "objet": _one_line(row["subject"] or "(sans objet)", 120),
            "expediteur": _one_line(row["sender"] or "inconnu", 120),
        }
        text = re.sub(r"\{(date|objet|expediteur)\}", lambda m: values[m.group(1)], self.cfg["reply_" + decision])
        msg = email.message.EmailMessage()
        msg["From"] = self.cfg["reply_from"] or f"securite@{domain}"
        msg["To"], msg["Subject"] = address, f"Votre signalement : {DECISIONS[decision].lower()}"
        msg["Date"], msg["Message-ID"] = email.utils.formatdate(self.now()), email.utils.make_msgid(domain=msg["From"].addresses[0].domain)
        msg["Auto-Submitted"], msg["X-Auto-Response-Suppress"] = "auto-replied", "All"
        msg.set_content(text + "\n")
        return msg

    def _send(self, msg) -> int:
        try:
            res = self.run(["/usr/sbin/sendmail", "-i", "-f", msg["From"].addresses[0].addr_spec, "--", msg["To"].addresses[0].addr_spec], msg.as_bytes())
        except (OSError, subprocess.TimeoutExpired):
            return 0
        return int(res.returncode == 0)

    def purge(self) -> None:
        limit = int(self.now()) - self.cfg["keep_days"] * 86400
        for row in self.db.execute("SELECT id FROM reports WHERE content IS NOT NULL AND t<?", (limit,)).fetchall():
            (self.messages / f"{row['id']}.eml").unlink(missing_ok=True)
            self.db.execute("UPDATE reports SET content=NULL WHERE id=?", (row["id"],))
        old = int(self.now()) - 400 * 86400                       # statistiques : un peu plus d'un an
        self.db.execute("DELETE FROM voices WHERE report IN (SELECT id FROM reports WHERE t<?)", (old,))
        self.db.execute("DELETE FROM reports WHERE t<?", (old,))
        self.db.execute("DELETE FROM refused WHERE t<?", (int(self.now()) - 90 * 86400,))


# --------------------------------------------------------------------------- aides

def _one_line(text: str, limit: int) -> str:
    return re.sub(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]+", " ", str(text)).strip()[:limit]


def describe(raw: bytes) -> dict:
    """En-têtes utiles d'un message, décodés et bornés."""
    msg = email.message_from_bytes(raw[:262144])
    head = lambda name, n=300: quarantine.decode_header(str(msg.get(name, "")), n)             # noqa: E731
    name, address = email.utils.parseaddr(head("From"))
    return {
        "from": head("From"),
        "from_name": _one_line(name, 120),
        "sender": address.lower()[:254],
        "subject": head("Subject", 200),
        "mid": head("Message-ID", 250).strip("<> "),
        "reply_to": head("Reply-To"),
        "to": head("To"),
        "date": head("Date", 80),
        "received": [_one_line(r, 200) for r in msg.get_all("Received", [])[:6]],
    }


def attached(msg) -> tuple:
    """Message joint à un signalement : (octets, False), ou (None, True) s'il n'y en a pas."""
    for index, part in enumerate(msg.walk()):
        if index > 50:
            break
        if part.get_content_type() == "message/rfc822":
            inner = part.get_payload()
            if isinstance(inner, list) and inner:
                return bytes(inner[0]), False
        elif (part.get_filename() or "").lower().endswith(".eml"):
            data = part.get_payload(decode=True) or b""
            if re.match(rb"[\x21-\x39\x3b-\x7e]+:", data):
                return data, False
    return None, True


def strip_wrapper(raw: bytes) -> bytes:
    """Signalement par simple transfert : corps gardé, en-têtes de l'auteur du signalement réduits à l'objet."""
    msg = email.message_from_bytes(raw)
    keep = [(k, v) for k, v in msg.items() if k.lower() in ("subject", "content-type", "content-transfer-encoding", "mime-version", "date")]
    for key in list(msg.keys()):
        del msg[key]
    for key, value in keep:
        msg[key] = value
    return bytes(msg)


def as_received(raw: bytes) -> bytes:
    """Le message sans ce que la passerelle lui a ajouté : ni la relecture ni l'apprentissage ne doivent lire nos propres conclusions."""
    head, sep, body = raw.partition(b"\r\n\r\n") if b"\r\n\r\n" in raw[:262144] else raw.partition(b"\n\n")
    lines, skip = [], False
    for line in head.splitlines(keepends=True):
        if line[:1] not in (b" ", b"\t"):
            skip = bool(re.match(rb"(?i)(x-spam(d-result|-[\w-]+)?|x-rspamd-[\w-]+|x-spambuntu-[\w-]+|authentication-results)\s*:", line))
        if not skip:
            lines.append(line)
    return b"".join(lines).rstrip(b"\r\n") + sep + body


def threat_row(qid: str, mid: str = ""):
    """Trace du message dans la base des menaces, ou None."""
    with contextlib.suppress(Exception):       # base absente ou occupée : le signalement reste possible
        import spambuntu_threats_store as threats
        if threats.available():
            store = threats.Store()
            store.sync(wait=0.3)
            return store.find_message(qid, mid)
    return None


def mark_threat(row, decision: str, actor: str, now: int) -> dict:
    """Relie la décision à la base des menaces : étiquette pour la qualité de l'IA, alerte si le message a été livré."""
    with contextlib.suppress(Exception):
        import spambuntu_threats_store as threats
        if threats.available():
            store = threats.Store()
            found = store.find_message(row["qid"] or "", row["mid"] or "")
            if found is not None:
                label = {"phishing": "phishing", "spam": "spam", "legitimate": "legitimate"}[decision]
                store.db.execute(
                    "INSERT INTO notes(message, t, kind, actor, data) VALUES(?,?,'label',?,?)",
                    (found["id"], now, actor, json.dumps({"category": label, "note": "signalement"})),
                )
                if decision == "phishing" and model.CATEGORIES[found["category"]] in ("delivered", "tagged"):
                    store.alert(found["id"], "report", "reports", f"signalement {row['id']}", now)
                return {"campaign": found["cluster"], "ident": found["qid"] or found["mid"]}
    return {}


def rescan(raw: bytes, url: str = RSPAMD_URL) -> tuple:
    """Nouvelle analyse par Rspamd (local). L'adresse IP d'origine n'est pas rejouée : SPF et réputation ne comptent pas."""
    skip = re.compile(r"^(R_SPF|R_DKIM|DMARC|ARC_|RBL_|RWL_|HFILTER|RCVD_|RDNS|AUTH_NA|VIOLATED|SPAMBUNTU_(RULE|SENDER|AI|REPORT)|ONCE_RECEIVED|FORGED_)")
    try:
        request = urllib.request.Request(url, data=raw[:MAX_SCAN], headers={"X-Spambuntu-Rescan": "1", "Content-Type": "application/octet-stream"}, method="POST")
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=90) as resp:
            data = json.loads(resp.read(1024 * 1024))
    except (urllib.error.URLError, OSError, ValueError):
        return [], None
    symbols = []
    for name, spec in (data.get("symbols") or {}).items():
        if re.fullmatch(r"[A-Z][A-Z0-9_]{1,63}", name) and isinstance(spec, dict) and not skip.match(name):
            symbols.append({"name": name, "score": round(float(spec.get("score") or 0), 2), "options": " ".join(_one_line(o, 80) for o in (spec.get("options") or [])[:4])})
    symbols.sort(key=lambda s: (-abs(s["score"]), s["name"]))
    return symbols, round(sum(s["score"] for s in symbols), 2)


def ask_ai(raw: bytes, score, symbols: list, run=_run) -> dict:
    """Lecture par le LLM (compte spambuntu-ai) ; {"error"} si elle n'est pas possible."""
    try:
        res = run(
            [
                "/usr/local/sbin/spambuntu-ai",
                "analyze",
                "--force",
                "--symbols",
                ",".join(s["name"] for s in symbols)[:4000],
                *([f"--score={score}"] if score is not None else []),
            ],
            raw[: 4 * 1024 * 1024],
            130,
        )
        data = json.loads(res.stdout or b"{}")
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {"error": "programme d'analyse IA indisponible"}
    if not data.get("ok") or not data.get("used"):
        return {"error": str(data.get("error") or data.get("reason") or "aucun verdict")[:200]}
    sys.path.insert(0, str(HERE.parent / "ai"))
    from spambuntu_ai_schema import CATEGORY_INFO, RISKY
    verdict = data["verdict"]
    return {"model": data.get("model", ""), "verdict": {**verdict, "risky": verdict["category"] in RISKY, "category_name": CATEGORY_INFO[verdict["category"]][2]}}


def pending_count(directory: Path | None = None) -> int:
    path = Path(directory or BASE_DIR) / "reports.db"
    if not path.exists():
        return 0
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=2)
    try:
        return db.execute("SELECT count(*) FROM reports WHERE state='new'").fetchone()[0]
    finally:
        db.close()


def receive(sender: str, recipient: str, stream, directory: Path | None = None) -> int:
    """Transport Postfix : dépose le message et rend la main. Code 75 (réessayer plus tard) si le dépôt est plein."""
    incoming = Path(directory or BASE_DIR) / "incoming"
    try:
        if sum(1 for _ in incoming.glob("*.msg")) >= MAX_INCOMING:
            print("dépôt plein", file=sys.stderr)
            return EX_TEMPFAIL
        raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            print("message trop volumineux", file=sys.stderr)
            return 69                          # EX_UNAVAILABLE : refus définitif
        name = f"{int(time.time())}-{secrets.token_hex(8)}"
        tmp = incoming / (name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(json.dumps({"sender": sender[:254], "recipient": recipient[:254], "t": int(time.time())}).encode() + b"\n" + raw)
        os.rename(tmp, incoming / (name + ".msg"))
        return 0
    except OSError as exc:
        print(f"dépôt impossible : {exc.strerror}", file=sys.stderr)
        return EX_TEMPFAIL


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-reports", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("submit")
    p.add_argument("--recipient", required=True)
    p.add_argument("--qid", required=True)
    p.add_argument("--source", choices=SOURCES[:2], required=True)
    p = sub.add_parser("receive")
    p.add_argument("--sender", default="")
    p.add_argument("--recipient", default="")
    sub.add_parser("process")
    p = sub.add_parser("list")
    p.add_argument("--state", choices=("new", "done"), default="new")
    for name in ("show", "analyze", "decide"):
        p = sub.add_parser(name)
        p.add_argument("id", type=int)
        if name != "show":
            p.add_argument("--actor", required=True)
        if name == "decide":
            p.add_argument("--decision", choices=tuple(DECISIONS), required=True)
            p.add_argument("--no-reply", action="store_true")
            p.add_argument("--comment", default="")
    args = ap.parse_args(argv)
    if args.cmd == "receive":
        return receive(args.sender, args.recipient, sys.stdin.buffer)
    try:
        if getattr(args, "actor", None) and not ACTOR_RE.fullmatch(args.actor):
            raise ReportError("Nom d'acteur invalide")
        reports = Reports()
        if args.cmd == "submit":
            data = reports.submit(args.recipient, args.qid, args.source)
        elif args.cmd == "process":
            data = reports.process()
        elif args.cmd == "list":
            data = reports.list(args.state)
        elif args.cmd == "show":
            data = reports.show(args.id)
        elif args.cmd == "analyze":
            data = reports.analyze(args.id)
        else:
            data = reports.decide(args.id, args.decision, args.actor, not args.no_reply, _one_line(args.comment, 300))
    except (ReportError, sqlite3.Error, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc) if isinstance(exc, ReportError) else f"Signalements indisponibles ({type(exc).__name__})"}, ensure_ascii=False))
        return 1
    print(json.dumps({"ok": True, **data}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    socket.setdefaulttimeout(120)
    sys.exit(main())
