#!/usr/bin/env python3
"""Comptes du nœud Boîtes peut-être compromis : envois inhabituels, rejets en série, filtres qui expédient ou cachent le courrier.

  spambuntu-boxes-guard scan               lit le journal de Postfix et les filtres (unité spambuntu-boxes-watch, chaque minute)
  spambuntu-boxes-guard list               alertes, comptes en attente (JSON)
  spambuntu-boxes-guard decide < JSON      décision de l'administrateur {"action", "id" ou "account", "actor", "ip"} :
                                           ack (alerte traitée ; un filtre est alors accepté), hold, release, delete (envois en attente)

Par défaut, ce programme alerte seulement. Avec « hold », les envois d'un compte dont le volume ou les rejets s'emballent sont mis en attente (file
« hold » de Postfix) : rien n'est perdu, l'administrateur relâche ou supprime. Ce qu'un tiers peut provoquer de l'extérieur (faux avis de
non-remise) alerte, mais ne met jamais un compte en attente.

Gardé : nombre de messages et de destinataires par compte et par heure, et une empreinte (HMAC) de chaque destinataire pour savoir s'il est nouveau.
Jamais d'objet, de contenu ni d'adresse de correspondant. Seules les lignes écrites par Postfix lui-même (compte vérifié par journald) comptent.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import hmac
import json
import os
import pwd
import re
import secrets
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
sys.path[:0] = [str(HERE), *(str(HERE.parent / d) for d in ("admin", "common"))]     # exécuté avec python3 -I
import spambuntu_boxes as boxes  # noqa: E402
import spambuntu_boxes_flow as flow  # noqa: E402
import spambuntu_boxes_identity as identity  # noqa: E402
import spambuntu_boxes_sieve as sieve  # noqa: E402

VMAIL = Path("/var/vmail")
STATUS_NAME = "guard-status.json"                           # dans boxes.STATE_DIR (root) : la console et la liaison ne font que le lire
HOUR, DAY = 3600, 86400
HISTORY = 30                                                # jours comparés
LEARN = 7                                                   # jours d'historique avant de parler d'« inhabituel »
FLOOR, FACTOR = 50, 5                                       # inhabituel : au moins 50 destinataires et 5 fois le maximum connu, dont la moitié de nouveaux
MAX_LINES = 500_000                                         # par passage ; la suite au passage suivant
MAX_OPEN = 1000                                             # alertes affichées
QID = r"([0-9A-Za-z]{6,25})"
QID_RE = re.compile(QID)
# Expéditeur, destinataires, nom annoncé (HELO), paramètre AUTH= et réponse du serveur distant sont choisis par un tiers, qui peut y recopier un bout de journal :
# chaque expression suit la ligne depuis son début, ou depuis une fin que lui ne peut pas écrire. Postfix coupe ses lignes à 2000 caractères : une fin coupée ne prouve rien.
CUT = 2000
LOGIN_RE = re.compile(rf"{QID}: client=\S+, sasl_method=[^\s,]+, sasl_username=([^\s,]+)(?:,|$)")
QUEUED_RE = re.compile(rf"{QID}: from=<(.*)>, size=\d+, nrcpt=(\d+) \(queue active\)$")
MID_RE = re.compile(rf"{QID}: message-id=<\d{{14}}\.[0-9A-Za-z]{{6,25}}@[^>]+>$")            # avis de non-remise écrit par un Postfix, d'après son Message-ID
RESULT_RE = re.compile(rf"{QID}: to=<(.*?)>, (?:orig_to=<.*?>, )?relay=\S+, (?:conn_use=\d+, )?delay=[\d.]+, delays=[\d./]+, dsn=(\d)\.\d+\.\d+, status=(sent|bounced)\b")
REFUSED_RE = re.compile(r"(?:NOQUEUE|[0-9A-Za-z]{6,25}): reject: RCPT from .*?: 5\d\d .* helo=<[^<>]*> sasl_method=[^\s,]+ sasl_username=([^\s,]+)$")
KINDS = {"volume": "Envoi en nombre", "rejects": "Rejets en série", "forward": "Filtre qui expédie le courrier à l'extérieur", "hide": "Filtre qui cache du courrier"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS mails(qid TEXT, t INTEGER, account TEXT, rcpts INTEGER, PRIMARY KEY(qid, t)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS mails_account ON mails(account, t);
CREATE TABLE IF NOT EXISTS notices(qid TEXT PRIMARY KEY, t INTEGER, mark INTEGER) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS facts(t INTEGER, account TEXT, kind TEXT);
CREATE INDEX IF NOT EXISTS facts_account ON facts(account, kind, t);
CREATE TABLE IF NOT EXISTS known(account TEXT, rcpt TEXT, first INTEGER, last INTEGER, PRIMARY KEY(account, rcpt)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS hours(account TEXT, h INTEGER, rcpts INTEGER, PRIMARY KEY(account, h)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, account TEXT, kind TEXT, target TEXT, first INTEGER, last INTEGER, state TEXT, detail TEXT, actor TEXT);
CREATE INDEX IF NOT EXISTS alerts_state ON alerts(state, account, kind, target);
CREATE TABLE IF NOT EXISTS accepted(account TEXT, kind TEXT, target TEXT, PRIMARY KEY(account, kind, target)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS pardon(account TEXT PRIMARY KEY, t INTEGER) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS holds(account TEXT PRIMARY KEY, t INTEGER, actor TEXT) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID;
"""


class GuardError(Exception):
    """Décision impossible (message destiné à l'administrateur)."""


class Book:
    def __init__(self, path: Path | None = None):
        path = path or boxes.STATE_DIR / "guard" / "guard.db"
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fresh = not path.exists()
        self.db = sqlite3.connect(path, timeout=15, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        if fresh:
            os.chmod(path, 0o600)
        self.db.executescript("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;" + SCHEMA)
        if self.meta("key") is None:
            self.meta("key", secrets.token_hex(32))
        self.key = bytes.fromhex(self.meta("key"))

    def one(self, sql, args=()):
        return self.db.execute(sql, args).fetchone()

    def all(self, sql, args=()):
        return self.db.execute(sql, args).fetchall()

    def meta(self, key: str, value: str | None = None):
        if value is not None:
            self.db.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (key, value))
            return value
        row = self.one("SELECT v FROM meta WHERE k=?", (key,))
        return row["v"] if row else None

    def mark(self, address: str) -> str:
        return hmac.new(self.key, address.lower().encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:24]

    def total(self, sql: str, *args) -> int:
        return self.one(sql, args)[0] or 0


# --------------------------------------------------------------------------- journal de Postfix

def journal(cursor: str | None, spawn=subprocess.Popen):
    """(ligne de Postfix, heure, curseur) depuis le dernier passage. journald certifie le compte qui écrit (_UID) : un autre programme ne peut pas
    fabriquer d'envois au nom d'un compte."""
    trusted = {"0"}
    with contextlib.suppress(KeyError):
        trusted.add(str(pwd.getpwnam("postfix").pw_uid))
    command = ["journalctl", "--facility=mail", "-o", "json", "--no-pager", "-q", "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_UID"]
    with spawn([*command, *([f"--after-cursor={cursor}"] if cursor else ["--since=-1h"])], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL) as proc:
        count = 0
        for raw in proc.stdout:
            with contextlib.suppress(ValueError, KeyError, TypeError, AttributeError, RecursionError):
                e = json.loads(raw)
                name, text = str(e.get("SYSLOG_IDENTIFIER") or ""), e.get("MESSAGE")
                wanted = name.startswith("postfix/") and e.get("_UID") in trusted and isinstance(text, str)
                yield (name, text) if wanted else ("", ""), int(e["__REALTIME_TIMESTAMP"]) // 1_000_000, e["__CURSOR"]
            count += 1
            if count >= MAX_LINES:
                proc.terminate()
                break
    if proc.returncode not in (0, -15) and not count and cursor:
        raise GuardError("journal")                         # curseur perdu : journal effacé ou recréé


def ingest(book: Book, accounts, lines) -> int:
    """Range les lignes utiles. Un compte inconnu du nœud est ignoré."""
    accounts, last, seen = set(accounts), None, 0
    db = book.db
    db.execute("BEGIN IMMEDIATE")
    try:
        for (name, text), t, cursor in lines:
            last, seen = cursor, seen + 1
            if not name or len(text) > 4000:
                continue
            if name.endswith("/smtpd"):
                m = LOGIN_RE.match(text) if "sasl_username=" in text else None
                refused = REFUSED_RE.match(text) if m is None and "reject: RCPT" in text and len(text) < CUT else None
                if m and m[2].lower() in accounts:
                    db.execute("INSERT OR IGNORE INTO mails VALUES(?,?,?,NULL)", (m[1], t, m[2].lower()))
                elif refused and refused[1].lower() in accounts:
                    db.execute("INSERT INTO facts VALUES(?,?,'refused')", (t, refused[1].lower()))
            elif name.endswith("/cleanup"):
                if m := MID_RE.match(text):
                    db.execute("INSERT OR REPLACE INTO notices VALUES(?,?,0)", (m[1], t))
            elif name.endswith("/qmgr"):
                if not (m := QUEUED_RE.match(text)):
                    continue
                mail = mail_of(book, m[1], t)
                if mail and mail["rcpts"] is None:          # une seule fois : la ligne revient à chaque nouvel essai
                    n = min(int(m[3]), 100_000)
                    db.execute("UPDATE mails SET rcpts=? WHERE qid=? AND t=?", (n, mail["qid"], mail["t"]))
                    db.execute("INSERT INTO hours VALUES(?,?,?) ON CONFLICT DO UPDATE SET rcpts=rcpts+excluded.rcpts", (mail["account"], mail["t"] // HOUR, n))
                elif not m[2]:
                    db.execute("UPDATE notices SET mark=1 WHERE qid=?", (m[1],))
            elif m := RESULT_RE.match(text):
                mail, to = mail_of(book, m[1], t), m[2].lower()
                if mail:
                    mark = book.mark(to)
                    if db.execute("INSERT OR IGNORE INTO known VALUES(?,?,?,?)", (mail["account"], mark, mail["t"], t)).rowcount:
                        db.execute("INSERT INTO facts VALUES(?,?,'fresh')", (mail["t"], mail["account"]))
                    else:
                        db.execute("UPDATE known SET last=? WHERE account=? AND rcpt=?", (t, mail["account"], mark))
                    if m[4] == "bounced":
                        db.execute("INSERT INTO facts VALUES(?,?,'refused')", (t, mail["account"]))
                elif m[4] == "sent" and to in accounts and book.one("SELECT 1 FROM notices WHERE qid=? AND mark=1", (m[1],)):
                    db.execute("INSERT INTO facts VALUES(?,?,'notice')", (t, to))
        if last:
            book.meta("cursor", last)
        db.execute("COMMIT")
    except BaseException:
        db.execute("ROLLBACK")
        raise
    return seen


def mail_of(book: Book, qid: str, t: int):
    """Envoi soumis sous cet identifiant de file (ils resservent : le plus récent, d'une semaine au plus)."""
    return book.one("SELECT * FROM mails WHERE qid=? AND t<=? AND t>? ORDER BY t DESC LIMIT 1", (qid, t + 5, t - 7 * DAY))


def purge(book: Book, now: int) -> None:
    for table, column, days in (("mails", "t", 10), ("notices", "t", 2), ("facts", "t", 10), ("known", "last", 400)):
        book.db.execute(f"DELETE FROM {table} WHERE {column}<?", (now - days * DAY,))
    book.db.execute("DELETE FROM hours WHERE h<?", ((now - (HISTORY + 1) * DAY) // HOUR,))
    book.db.execute("DELETE FROM alerts WHERE state='done' AND last<?", (now - 180 * DAY,))


# --------------------------------------------------------------------------- volume et rejets

def allowed(cfg: dict, account: str, recipients: int, now: int) -> bool:
    return any(a["account"] == account and (not a["until"] or a["until"] > now) and (not a["limit"] or recipients <= a["limit"]) for a in cfg["allow"])


def judge(book: Book, account: str, cfg: dict, now: int) -> list:
    """[(genre, détail, mise en attente possible ?)] pour la dernière heure d'un compte. Ce que l'administrateur a déjà traité ne compte plus."""
    pardon = book.one("SELECT t FROM pardon WHERE account=?", (account,))
    since, out = max(now - HOUR, pardon["t"] if pardon else 0), []
    # Un message mis en attente dès sa réception n'a pas encore de nombre de destinataires : il compte pour un.
    sent, messages = (book.total(f"SELECT {what} FROM mails WHERE account=? AND t>?", account, since) for what in ("SUM(coalesce(rcpts, 1))", "COUNT(*)"))
    fresh, refused, notices = (book.total("SELECT COUNT(*) FROM facts WHERE account=? AND kind=? AND t>?", account, kind, since) for kind in ("fresh", "refused", "notice"))
    usual = book.total("SELECT MAX(rcpts) FROM hours WHERE account=? AND h>? AND h<?", account, (now - HISTORY * DAY) // HOUR, (now - DAY) // HOUR)
    started = int(book.meta("started") or now)
    free = allowed(cfg, account, sent, now)
    unusual = now - started >= LEARN * DAY and sent >= FLOOR and sent >= FACTOR * usual and 2 * fresh >= sent
    if (sent >= cfg["recipients_hour"] or unusual) and not free:
        out.append(("volume", {"recipients": sent, "messages": messages, "fresh": fresh, "usual": usual, "limit": cfg["recipients_hour"], "unusual": unusual}, True))
    # Un avis de non-remise peut être forgé : il n'y en a jamais plus que de destinataires écrits la veille, et il ne suffit pas à bloquer un compte.
    wrote = book.total("SELECT SUM(coalesce(rcpts, 1)) FROM mails WHERE account=? AND t>?", account, now - DAY)
    returned = refused + min(notices, wrote)
    if returned >= cfg["rejects_hour"]:
        out.append(("rejects", {"rejects": returned, "recipients": sent}, refused >= cfg["rejects_hour"] and not free))
    return out


# --------------------------------------------------------------------------- filtres

def filters(accounts, hosted) -> dict:
    """{(compte, genre, cible): vaut pour tout le courrier ?} de tous les filtres actifs."""
    out = {}
    for account in accounts:
        local, _, domain = account.partition("@")
        script = sieve.read_active(str(VMAIL / domain / local))
        for f in sieve.findings(script, hosted) if script else []:
            out[(account, f["kind"], f["target"])] = f["always"]
    return out


# --------------------------------------------------------------------------- alertes

def raise_alert(book: Book, account: str, kind: str, target: str, detail: dict, now: int) -> bool:
    """Ouvre une alerte, ou met à jour celle qui l'est déjà. Vrai si elle est nouvelle."""
    row = book.one("SELECT id FROM alerts WHERE state='open' AND account=? AND kind=? AND target=?", (account, kind, target))
    if row:
        book.db.execute("UPDATE alerts SET last=?, detail=? WHERE id=?", (now, json.dumps(detail), row["id"]))
        return False
    book.db.execute("INSERT INTO alerts(account, kind, target, first, last, state, detail, actor) VALUES(?,?,?,?,?,'open',?,'')", (account, kind, target, now, now, json.dumps(detail)))
    flow.audit("guard.alert", None, account=account, kind=kind, **({"target": target} if target else {}), **detail)
    return True


def sentence(kind: str, target: str, detail: dict) -> str:
    """Ce qui a été vu, en une phrase (console et courriel)."""
    if kind == "volume":
        text = f"{detail['recipients']} destinataires en une heure ({detail['messages']} messages), dont {detail['fresh']} à qui ce compte n'avait jamais écrit"
        return text + (f". Son maximum habituel est de {detail['usual']}" if detail["unusual"] else f". Limite : {detail['limit']}")
    if kind == "rejects":
        return f"{detail['rejects']} adresses refusées en une heure"
    what = "tout le courrier" if detail.get("always") else "une partie du courrier"
    return f"Un filtre expédie {what} à {target}" if kind == "forward" else f"Un filtre cache {what} à l'utilisateur ({target})"


# --------------------------------------------------------------------------- mise en attente

def held_ids(book: Book, account: str, names, run=None) -> list:
    """Messages de ce compte présents dans ces files de Postfix."""
    out = []
    for item in flow.queue(run):
        qid, arrival = item.get("queue_id"), item.get("arrival_time")
        if item.get("queue_name") in names and isinstance(qid, str) and QID_RE.fullmatch(qid) and isinstance(arrival, int):
            mail = mail_of(book, qid, arrival + 60)
            known = mail is not None and abs(mail["t"] - arrival) <= 120
            # Ligne de journal absente : l'expéditeur suffit, Postfix n'accepte d'un compte que ses propres adresses.
            if mail["account"] == account if known else str(item.get("sender") or "").lower() == account:
                out.append(qid)
    return out


def postsuper(option: str, ids: list, *queues, run=None) -> None:
    """Agit sur ces messages, jamais sur « ALL »."""
    if ids:
        res = (run or boxes._run)(["postsuper", option, "-", *queues], input="\n".join(ids) + "\n")
        if res.returncode:
            raise GuardError(f"Postfix a refusé l'opération : {(res.stderr or '').strip()[:200]}")


def write_table(book: Book, run=None) -> None:
    """Comptes dont chaque nouvel envoi va dans la file « hold » (check_sasl_access, services 465 et 587)."""
    path = boxes.POSTFIX_DIR / "held"
    text = "".join(f"{r['account']} HOLD Envois du compte en attente\n" for r in book.all("SELECT account FROM holds ORDER BY account"))
    if not path.is_file() or path.read_text(encoding="utf-8") != text:
        boxes.write_atomic(path, text)
        res = (run or boxes._run)(["systemctl", "reload", "postfix"])
        if res.returncode:
            raise GuardError(f"Rechargement de Postfix impossible : {(res.stderr or '').strip()[:200]}")


def hold(book: Book, account: str, payload: dict | None, now: int, run=None) -> bool:
    if book.one("SELECT 1 FROM holds WHERE account=?", (account,)):
        return False
    actor = str((payload or {}).get("actor") or "systeme")[:120]
    book.db.execute("INSERT INTO holds VALUES(?,?,?)", (account, now, actor))
    write_table(book, run)
    ids = held_ids(book, account, ("incoming", "active", "deferred"), run)
    postsuper("-h", ids, run=run)
    flow.audit("guard.hold", payload, account=account, messages=len(ids))
    return True


def end_hold(book: Book, account: str, option: str, payload: dict, now: int, run=None) -> int:
    """Relâche (-H) ou supprime (-d) les envois en attente, puis laisse de nouveau le compte envoyer."""
    ids = held_ids(book, account, ("hold",), run)
    let_go(option, ids, run)
    book.db.execute("DELETE FROM holds WHERE account=?", (account,))
    write_table(book, run)
    book.db.execute("INSERT OR REPLACE INTO pardon VALUES(?,?)", (account, now))
    late = [i for i in held_ids(book, account, ("hold",), run) if i not in ids]         # arrivés pendant l'opération
    let_go(option, late, run)
    flow.audit("guard.release" if option == "-H" else "guard.delete", payload, account=account, messages=len(ids) + len(late))
    return len(ids) + len(late)


def let_go(option: str, ids: list, run=None) -> None:
    """Un message relâché alors que le courrier interne ne passe plus par la passerelle est remis en circuit (-r) : sinon, il irait encore vers elle."""
    if ids and option == "-H" and flow.current(run) == "":
        option = "-r"
    postsuper(option, ids, "hold", run=run)


def forgotten(book: Book, now: int, run=None) -> None:
    """Une connexion ouverte avant la fin de l'attente garde l'ancienne table : ses messages arrivent encore dans « hold », où plus personne ne les verrait."""
    for row in book.all("SELECT account FROM pardon WHERE t>? AND account NOT IN (SELECT account FROM holds)", (now - DAY,)):
        ids = held_ids(book, row["account"], ("hold",), run)
        if ids:
            let_go("-H", ids, run)
            flow.audit("guard.release", None, account=row["account"], messages=len(ids))


def catch_up(book: Book, accounts, lines=None) -> None:
    """Lit la suite du journal."""
    try:
        ingest(book, accounts, lines if lines is not None else journal(book.meta("cursor")))
    except GuardError:
        ingest(book, accounts, journal(None))


# --------------------------------------------------------------------------- passage

def scan(book: Book | None = None, now: float | None = None, lines=None, run=None, send=None) -> dict:
    now, settings, cfg = int(now or time.time()), flow.load()["guard"], identity.load_effective(cfg=boxes.load_config())
    book = book or Book()
    write_table(book, run)                                  # après une restauration ou un retour arrière, la table suit la base
    accounts = {a["address"] for a in cfg["accounts"]}
    if not settings["enabled"]:
        if book.one("SELECT 1 FROM holds"):                 # compte mis en attente à la main, ou avant de couper la surveillance
            catch_up(book, accounts, lines)
        else:
            book.meta("cursor", "")
        forgotten(book, now, run)
        return publish(book)
    if book.meta("started") is None:
        book.meta("started", str(now))
    catch_up(book, accounts, lines)
    forgotten(book, now, run)
    news, held = [], []
    for row in book.all("SELECT DISTINCT account FROM mails WHERE t>? UNION SELECT DISTINCT account FROM facts WHERE t>?", (now - HOUR, now - HOUR)):
        account = row["account"]
        if account not in accounts:
            continue
        for kind, detail, serious in judge(book, account, settings, now):
            if raise_alert(book, account, kind, "", detail, now):
                news.append((account, kind, "", detail))
            if serious and settings["hold"] and hold(book, account, None, now, run):
                held.append(account)
    found = filters(sorted(accounts), cfg["domains"])
    for (account, kind, target), always in found.items():
        if not book.one("SELECT 1 FROM accepted WHERE account=? AND kind=? AND target=?", (account, kind, target)):
            if raise_alert(book, account, kind, target, {"always": always}, now):
                news.append((account, kind, target, {"always": always}))
    for row in book.all("SELECT * FROM alerts WHERE state='open' AND kind IN ('forward','hide')"):
        if (row["account"], row["kind"], row["target"]) not in found:       # filtre retiré par l'utilisateur
            book.db.execute("UPDATE alerts SET state='done', actor='filtre retiré', last=? WHERE id=?", (now, row["id"]))
    if news:
        lines_ = [f"{account} : {sentence(kind, target, detail)}." for account, kind, target, detail in news[:30]]
        if len(news) > 30:
            lines_.append(f"Et {len(news) - 30} autre(s).")
        if held:
            lines_.append(f"Envois mis en attente : {', '.join(held[:20])}. Rien n'est perdu : relâchez-les ou supprimez-les dans la console.")
        lines_.append("Si ce n'est pas l'utilisateur : changez son mot de passe, retirez le filtre, puis vérifiez ses messages envoyés.")
        (send or flow.notify)("Compte à vérifier" if len({n[0] for n in news}) == 1 else "Comptes à vérifier", lines_)
    if now - int(book.meta("purged") or 0) > DAY:
        purge(book, now)
        book.meta("purged", str(now))
    return publish(book)


def publish(book: Book) -> dict:
    """Deux nombres, pour le tableau de bord et la passerelle : aucun nom de compte."""
    status = {"open": book.total("SELECT COUNT(*) FROM alerts WHERE state='open'"), "held": book.total("SELECT COUNT(*) FROM holds"), "at": int(time.time())}
    boxes.write_atomic(boxes.STATE_DIR / STATUS_NAME, json.dumps(status))
    return {"ok": True, **status}


def listing(book: Book | None = None, run=None) -> dict:
    book, out = book or Book(), {"open": [], "done": []}
    for state, limit in (("open", MAX_OPEN), ("done", 50)):
        for r in book.all("SELECT * FROM alerts WHERE state=? ORDER BY last DESC LIMIT ?", (state, limit)):
            out[state].append({**{k: r[k] for k in ("id", "account", "kind", "first", "last", "actor")}, "label": KINDS[r["kind"]], "text": sentence(r["kind"], r["target"], json.loads(r["detail"]))})
    held = [{"account": r["account"], "since": r["t"], "actor": r["actor"], "messages": len(held_ids(book, r["account"], ("hold",), run))} for r in book.all("SELECT * FROM holds ORDER BY account")]
    return {"ok": True, **out, "held": held, "started": int(book.meta("started") or 0)}


def decide(payload: dict, book: Book | None = None, now: float | None = None, run=None, lines=None) -> dict:
    book, now, action = book or Book(), int(now or time.time()), payload.get("action")
    if action == "ack":
        ident = payload.get("id")
        row = book.one("SELECT * FROM alerts WHERE id=? AND state='open'", (ident,)) if isinstance(ident, int) and not isinstance(ident, bool) else None
        if row is None:
            raise GuardError("Cette alerte est déjà traitée")
        book.db.execute("UPDATE alerts SET state='done', actor=? WHERE id=?", (str(payload.get("actor") or "root")[:120], ident))
        if row["kind"] in ("forward", "hide"):
            book.db.execute("INSERT OR IGNORE INTO accepted VALUES(?,?,?)", (row["account"], row["kind"], row["target"]))
            flow.audit("guard.accept", payload, account=row["account"], kind=row["kind"], target=row["target"])
            message = "Filtre accepté : il ne sera plus signalé tant qu'il ne change pas"
        else:
            if not book.one("SELECT 1 FROM holds WHERE account=?", (row["account"],)):
                book.db.execute("INSERT OR REPLACE INTO pardon VALUES(?,?)", (row["account"], now))
            flow.audit("guard.ack", payload, account=row["account"], kind=row["kind"])
            message = "Alerte traitée"
    else:
        account = payload.get("account")
        accounts = {a["address"] for a in identity.load_effective(cfg=boxes.load_config())["accounts"]} | {r["account"] for r in book.all("SELECT account FROM holds")}
        if not isinstance(account, str) or account not in accounts:
            raise GuardError("Compte inconnu")
        with contextlib.suppress(GuardError, OSError):      # envois de la dernière minute : sans eux, ils resteraient dans « hold » pour toujours
            catch_up(book, accounts, lines)
        if action == "hold":
            if not hold(book, account, payload, now, run):
                raise GuardError("Les envois de ce compte sont déjà en attente")
            message = f"Les envois de {account} attendent votre décision"
        elif action in ("release", "delete"):
            if not book.one("SELECT 1 FROM holds WHERE account=?", (account,)):
                raise GuardError("Les envois de ce compte ne sont pas en attente")
            count = end_hold(book, account, "-H" if action == "release" else "-d", payload, now, run)
            message = f"{count} message(s) de {account} {'relâché(s)' if action == 'release' else 'supprimé(s)'}. Le compte peut de nouveau envoyer"
        else:
            raise GuardError("Action inconnue")
    publish(book)
    return {"ok": True, "message": message}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-boxes-guard", description=__doc__.split("\n\n")[0])
    ap.add_argument("cmd", choices=("scan", "list", "decide"))
    cmd = ap.parse_args(argv).cmd
    try:
        if os.geteuid() != 0:
            raise GuardError("Cette commande doit être exécutée en root")
        import spambuntu_audit as auditlog
        payload = auditlog.read_stdin() if cmd == "decide" else {}
        with open(boxes.STATE_DIR / "guard.lock", "a", encoding="ascii") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            result = scan() if cmd == "scan" else listing() if cmd == "list" else decide(payload)
    except Exception as exc:                                # noqa: BLE001 - la console attend toujours une réponse lisible
        known = isinstance(exc, (GuardError, flow.FlowError, boxes.BoxesError, auditlog.AuditError))
        result = {"ok": False, "error": str(exc) if known else f"Surveillance indisponible ({type(exc).__name__})"}
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
