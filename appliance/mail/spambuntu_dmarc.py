#!/usr/bin/env python3
"""Rapports DMARC agrégés : réception, analyse, conservation, envoi.

  spambuntu-dmarc ingest < message               rapport reçu par courrier (transport Postfix « spambuntu-dmarc »)
  spambuntu-dmarc import --upload ID [--name N]  fichier déposé dans la console (.xml, .gz, .zip)
  spambuntu-dmarc overview [--days N] [--domain D]
  spambuntu-dmarc rates                          conformité par domaine (30 jours)
  spambuntu-dmarc guide                          assistant : étape de chaque domaine vers p=reject (voir spambuntu_dmarcguide)
  spambuntu-dmarc report --id N
  spambuntu-dmarc classify --source CLÉ --as legit|spoof|none
  spambuntu-dmarc delete --id N
  spambuntu-dmarc maintain                       minuterie : noms inverses, durée de conservation
  spambuntu-dmarc send                           minuterie : rapports envoyés aux autres domaines (rspamadm dmarc_report)

Tout rapport est une entrée hostile : n'importe qui peut écrire à l'adresse publiée. Le programme abandonne ses droits
root dès le départ (compte « spambuntu-dmarc »), borne tailles, durées et nombres, refuse DTD et entités XML, et ne garde
que les rapports qui parlent d'un domaine protégé. Les réponses de la console sont en JSON.
"""
from __future__ import annotations

import argparse
import contextlib
import email
import email.policy
import email.utils
import io
import ipaddress
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "common")]
import spambuntu_dnscheck as dnscheck  # noqa: E402
import spambuntu_events as events  # noqa: E402

ACCOUNT = "spambuntu-dmarc"
CONFIG = Path("/etc/spambuntu-dmarc/config.json")
DATABASE = Path("/var/lib/spambuntu/dmarc/reports.db")
UPLOAD_DIR = Path("/var/lib/spambuntu/conf/user")
UPLOAD_RE = re.compile(r"[0-9a-f]{32}")
MAX_MESSAGE = 30 * 1024 * 1024
MAX_UPLOAD = 10 * 1024 * 1024
MAX_XML = 20 * 1024 * 1024
MAX_RECORDS = 50000             # lignes par rapport
MAX_PENDING_ELEMENTS = 5000     # éléments XML gardés en mémoire entre deux lignes
MAX_PARTS, MAX_FILES = 40, 10
MAX_PER_DAY = 3000              # rapports acceptés par jour : l'adresse est publique
MAX_ROWS = 3_000_000            # lignes conservées : au-delà, les plus anciennes partent
IGNORED_KEPT = 50
PTR_PER_RUN = 300
PTR_TTL = 30 * 86400
SENT_RE = re.compile(r"Reporting collection has finished (\d+) dates processed, (\d+) reports: (\d+) completed, (\d+) failed")


class ReportError(Exception):
    """Rapport refusé (motif affiché à l'administrateur)."""


# --------------------------------------------------------------------------- lecture d'un fichier

def gunzip(data: bytes) -> bytes:
    engine = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        out = engine.decompress(data, MAX_XML + 1)
    except zlib.error:
        raise ReportError("archive gzip abîmée") from None
    if len(out) > MAX_XML:
        raise ReportError("rapport trop volumineux une fois décompressé")
    return out


def unzip(data: bytes) -> list:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = [e for e in archive.infolist() if not e.is_dir()]
            if len(entries) > MAX_FILES:
                raise ReportError("archive zip avec trop de fichiers")
            out, total = [], 0
            for entry in entries:
                if entry.flag_bits & 1:
                    raise ReportError("archive zip protégée par mot de passe")
                if entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                    raise ReportError("compression zip non prise en charge")
                if not entry.filename.lower().endswith(".xml") and len(entries) > 1:
                    continue
                with archive.open(entry) as fh:
                    content = fh.read(MAX_XML + 1 - total)
                total += len(content)
                if total > MAX_XML:
                    raise ReportError("rapport trop volumineux une fois décompressé")
                out.append(content)
            return out
    except (zipfile.BadZipFile, EOFError, zlib.error, NotImplementedError, RuntimeError, OSError, ValueError):
        raise ReportError("archive zip abîmée") from None


def documents(data: bytes) -> list:
    """Documents XML contenus dans un fichier, d'après son contenu (jamais d'après son nom). [] si ce n'est pas un rapport."""
    if data[:2] == b"\x1f\x8b":
        return [gunzip(data)]
    if data[:4] == b"PK\x03\x04":
        return unzip(data)
    head = data[:400].lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    return [data] if head.startswith((b"<?xml", b"<feedback")) or b"<feedback" in head else []


# --------------------------------------------------------------------------- analyse XML

def _text(node, path: str, limit: int = 200) -> str:
    found = node.find(path) if node is not None else None
    return re.sub(r"[\x00-\x1f\x7f]+", " ", (found.text or "") if found is not None else "").strip()[:limit]


def _host(value: str) -> str:
    value = value.strip().rstrip(".").lower()
    return value if re.fullmatch(r"[a-z0-9_-]+(\.[a-z0-9_-]+)*", value) and len(value) <= 253 else ""


def _choice(value: str, allowed, default: str = "") -> str:
    value = value.strip().lower()
    return value if value in allowed else default


def _integer(value: str, low: int, high: int, what: str) -> int:
    if not re.fullmatch(r"\d{1,12}", value) or not low <= int(value) <= high:
        raise ReportError(f"{what} invalide")
    return int(value)


RESULTS = ("none", "neutral", "pass", "fail", "softfail", "policy", "temperror", "permerror", "hardfail")


def _record(node) -> dict:
    try:
        ip = str(ipaddress.ip_address(_text(node, "row/source_ip", 60)))
    except ValueError:
        raise ReportError("adresse d'envoi invalide") from None
    evaluated = node.find("row/policy_evaluated")
    signatures = [(_host(_text(d, "domain")), _text(d, "selector", 64), _choice(_text(d, "result"), RESULTS)) for d in node.findall("auth_results/dkim")[:10]]
    header_from = _host(_text(node, "identifiers/header_from"))
    best = next((s for s in signatures if s[2] == "pass"), signatures[0] if signatures else ("", "", ""))
    return {
        "ip": ip, "count": _integer(_text(node, "row/count", 14) or "0", 0, 10 ** 9, "nombre de messages"),
        "disposition": _choice(_text(evaluated, "disposition"), ("none", "quarantine", "reject"), "none"),
        "dkim": int(_text(evaluated, "dkim").lower() == "pass"), "spf": int(_text(evaluated, "spf").lower() == "pass"),
        "reason": _text(evaluated, "reason/type", 40), "header_from": header_from,
        "dkim_domain": best[0], "dkim_selector": best[1], "dkim_result": best[2],
        "spf_domain": _host(_text(node, "auth_results/spf/domain")), "spf_result": _choice(_text(node, "auth_results/spf/result"), RESULTS),
    }


def parse_report(xml: bytes, now: float | None = None) -> dict:
    """Rapport agrégé (RFC 7489, annexe C). Lecture au fil de l'eau : la mémoire ne dépend pas de la taille du fichier."""
    try:
        from defusedxml import ElementTree, common
    except ImportError:
        raise ReportError("le paquet python3-defusedxml manque : relancez la mise à jour de l'appliance") from None
    now = now or time.time()
    report: dict = {"records": []}
    depth, pending, root = 0, 0, None
    try:
        for event, node in ElementTree.iterparse(io.BytesIO(xml), events=("start", "end"), forbid_dtd=True):
            if event == "start":
                node.tag = str(node.tag).rpartition("}")[2]          # certains émetteurs déclarent un espace de noms
                depth, pending = depth + 1, pending + 1
                if root is None:
                    root = node
                    if node.tag != "feedback":
                        raise ReportError("ce n'est pas un rapport DMARC agrégé")
                if pending > MAX_PENDING_ELEMENTS or depth > 12:
                    raise ReportError("structure XML anormale")
                continue
            depth -= 1
            if depth != 1:
                continue
            if node.tag == "report_metadata":
                begin = _integer(_text(node, "date_range/begin", 14), 1262304000, int(now) + 172800, "date de début")
                report.update(org=_text(node, "org_name", 120), email=_text(node, "email", 200), report_id=_text(node, "report_id", 200), begin=begin,
                              end=_integer(_text(node, "date_range/end", 14), begin, begin + 40 * 86400, "date de fin"))
            elif node.tag == "policy_published":
                # « testing » (RFC 9990, étiquette t=y) : politique publiée mais pas appliquée, comme pct=0 autrefois.
                pct = "0" if _text(node, "testing", 4).lower() == "y" else _text(node, "pct", 4)
                report.update(domain=_host(_text(node, "domain")), p=_choice(_text(node, "p"), ("none", "quarantine", "reject")),
                              sp=_choice(_text(node, "sp"), ("none", "quarantine", "reject")), pct=min(int(pct), 100) if pct.isdigit() else 100,
                              adkim=_choice(_text(node, "adkim"), ("r", "s"), "r"), aspf=_choice(_text(node, "aspf"), ("r", "s"), "r"))
            elif node.tag == "record":
                if len(report["records"]) >= MAX_RECORDS:
                    raise ReportError(f"plus de {MAX_RECORDS} lignes")
                report["records"].append(_record(node))
            root.clear()
            pending = 0
    except common.DefusedXmlException:
        raise ReportError("XML refusé : DTD ou entités interdites") from None
    except (ElementTree.ParseError, ValueError, LookupError):
        raise ReportError("XML illisible") from None
    if not report.get("domain") or not report.get("report_id") or "begin" not in report:
        raise ReportError("rapport incomplet (domaine, identifiant ou dates absents)")
    if not report["records"]:
        raise ReportError("rapport sans aucune ligne")
    return report


# --------------------------------------------------------------------------- base

SCHEMA = """
CREATE TABLE IF NOT EXISTS reports (id INTEGER PRIMARY KEY, org TEXT NOT NULL, email TEXT, report_id TEXT NOT NULL, domain TEXT NOT NULL,
  begin INTEGER NOT NULL, end INTEGER NOT NULL, day TEXT NOT NULL, p TEXT, sp TEXT, pct INTEGER, adkim TEXT, aspf TEXT,
  received INTEGER NOT NULL, source TEXT NOT NULL, verified INTEGER, messages INTEGER NOT NULL, passed INTEGER NOT NULL,
  UNIQUE (org, report_id, domain));
CREATE TABLE IF NOT EXISTS records (report INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE, ip TEXT NOT NULL, count INTEGER NOT NULL,
  disposition TEXT, dkim INTEGER, spf INTEGER, reason TEXT, header_from TEXT, dkim_domain TEXT, dkim_selector TEXT, dkim_result TEXT,
  spf_domain TEXT, spf_result TEXT);
CREATE INDEX IF NOT EXISTS records_report ON records (report);
CREATE INDEX IF NOT EXISTS reports_day ON reports (day, domain);
CREATE TABLE IF NOT EXISTS hosts (ip TEXT PRIMARY KEY, name TEXT, confirmed INTEGER, checked INTEGER);
CREATE TABLE IF NOT EXISTS decisions (source TEXT PRIMARY KEY, status TEXT NOT NULL, at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS ignored (at INTEGER NOT NULL, sender TEXT, subject TEXT, reason TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sendings (at INTEGER NOT NULL, ok INTEGER NOT NULL, sent INTEGER, failed INTEGER, detail TEXT);
"""
RECORD_FIELDS = ("ip", "count", "disposition", "dkim", "spf", "reason", "header_from", "dkim_domain", "dkim_selector", "dkim_result", "spf_domain", "spf_result")


@contextlib.contextmanager
def database(path: Path | None = None):
    connection = sqlite3.connect(path or DATABASE, timeout=20)
    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.executescript(SCHEMA)
        if "sender" not in {r[1] for r in connection.execute("PRAGMA table_info(reports)")}:        # base d'une version précédente
            with contextlib.suppress(sqlite3.OperationalError):
                connection.execute("ALTER TABLE reports ADD COLUMN sender TEXT")
        with connection:
            yield connection
    finally:
        connection.close()


def store(db, report: dict, source: str, domains: list, verified=None, now: float | None = None, sender: str | None = None) -> int:
    now = int(now or time.time())
    if not any(report["domain"] == d or report["domain"].endswith("." + d) for d in domains):
        raise ReportError(f"{report['domain']} n'est pas un domaine protégé")
    if source == "mail" and db.execute("SELECT count(*) FROM reports WHERE received > ?", (now - 86400,)).fetchone()[0] >= MAX_PER_DAY:
        raise ReportError(f"plus de {MAX_PER_DAY} rapports en 24 heures")
    rows = report["records"]
    middle = (report["begin"] + report["end"]) // 2
    try:
        cursor = db.execute(
            "INSERT INTO reports (org, email, report_id, domain, begin, end, day, p, sp, pct, adkim, aspf, received, source, verified, messages, passed, sender)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (report["org"] or "inconnu", report["email"], report["report_id"], report["domain"], report["begin"], report["end"],
             time.strftime("%Y-%m-%d", time.gmtime(middle)), report["p"], report["sp"], report["pct"], report["adkim"], report["aspf"], now, source, verified,
             sum(r["count"] for r in rows), sum(r["count"] for r in rows if r["dkim"] or r["spf"]), sender))
    except sqlite3.IntegrityError:
        raise ReportError("rapport déjà enregistré") from None
    db.executemany(f"INSERT INTO records (report, {', '.join(RECORD_FIELDS)}) VALUES (?{',?' * len(RECORD_FIELDS)})",
                   [(cursor.lastrowid, *(r[f] for f in RECORD_FIELDS)) for r in rows])
    return cursor.lastrowid


def ignore(db, sender: str, subject: str, reason: str, now: float | None = None) -> None:
    clean = lambda v: re.sub(r"[\x00-\x1f\x7f]+", " ", str(v or "")).strip()[:200]  # noqa: E731
    db.execute("INSERT INTO ignored VALUES (?,?,?,?)", (int(now or time.time()), clean(sender), clean(subject), clean(reason)))
    db.execute("DELETE FROM ignored WHERE rowid NOT IN (SELECT rowid FROM ignored ORDER BY at DESC, rowid DESC LIMIT ?)", (IGNORED_KEPT,))


def add_files(db, files: list, source: str, domains: list, verified=None, now: float | None = None, sender: str | None = None) -> tuple:
    """Enregistre les rapports trouvés dans des fichiers. ([rapports], [motifs de refus])"""
    stored, refused = [], []
    for data in files[:MAX_FILES]:
        try:
            found = documents(data)
            if not found and source != "mail":
                raise ReportError("ce fichier n'est ni du XML, ni une archive .gz ou .zip")
            for xml in found:
                report = parse_report(xml, now)
                ident = store(db, report, source, domains, verified, now, sender)
                stored.append({"id": ident, "org": report["org"], "domain": report["domain"], "records": len(report["records"])})
        except ReportError as exc:
            refused.append(str(exc))
    return stored, refused


# --------------------------------------------------------------------------- réception par courrier

def message_files(message) -> list:
    out = []
    for i, part in enumerate(message.walk()):
        if i >= MAX_PARTS:
            break
        if part.is_multipart():
            continue
        payload = part.get_payload(decode=True) or b""
        if payload[:2] == b"\x1f\x8b" or payload[:4] == b"PK\x03\x04" or b"<feedback" in payload[:2000]:
            out.append(payload)
    return out


def ingest(data: bytes, db, conf: dict, now: float | None = None) -> dict:
    """Message reçu à l'adresse des rapports. Ne lève que des erreurs de base (le message est alors représenté plus tard) :
    un message malformé est noté et abandonné, jamais renvoyé à un expéditeur souvent usurpé."""
    sender = subject = ""
    stored, refused = [], []
    try:
        message = email.message_from_bytes(data if len(data) <= MAX_MESSAGE else data[:65536], policy=email.policy.compat32)
        sender, subject = str(message.get("From", ""))[:300], str(message.get("Subject", ""))[:300]
        # Le premier en-tête est celui que la passerelle vient d'ajouter ; ceux de l'expéditeur sont plus bas.
        # « none » seul : message interne, remis par la passerelle elle-même ou par un réseau de confiance.
        checked = " ".join(str(message.get("Authentication-Results", "")).lower().split())
        # Chaque résultat DMARC doit être « pass » : l'adresse d'enveloppe, choisie par l'expéditeur, y est recopiée et peut contenir « dmarc=pass ».
        proven = {"pass"} == set(re.findall(r";\s*dmarc\s*=\s*(\w+)", checked))
        verified = int(proven or bool(re.fullmatch(r"[^;]+; none", checked)))
        if len(data) > MAX_MESSAGE:
            refused = ["message trop volumineux"]
        else:
            stored, refused = add_files(db, message_files(message), "mail", conf.get("domains", []), verified, now,
                                        _host(email.utils.parseaddr(sender)[1].rpartition("@")[2]) if proven else "")      # un message interne ne prouve pas qu'il vient de Google
    except (ValueError, LookupError, TypeError, AttributeError, RecursionError, MemoryError) as exc:
        refused.append(f"message illisible ({type(exc).__name__})")
    if not stored and not refused:
        refused = ["aucun rapport dans ce message"]
    for reason in refused:
        ignore(db, sender, subject, reason, now)
    return {"stored": stored, "refused": refused}


# --------------------------------------------------------------------------- vues

def source_key(ip: str, name: str | None, confirmed) -> str:
    """Domaine du nom inverse s'il est confirmé ; sinon le réseau voisin (/24 ou /64) : une ligne par adresse serait illisible."""
    if name and confirmed:
        return dnscheck.org_domain(name)
    return str(ipaddress.ip_network((ip, 64 if ":" in ip else 24), strict=False))


def _since(days: int, now: float) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(now - days * 86400))


def sources(db, since: str, domain: str = "", reports: list | None = None) -> list:
    """Sources d'envoi regroupées (voir source_key), celles à traiter d'abord. `reports` : ces rapports seulement."""
    where, args = "reports.day >= ?", [since]
    if domain:
        where, args = where + " AND reports.domain = ?", [*args, domain]
    if reports is not None:
        where, args = where + " AND reports.id IN (SELECT value FROM json_each(?))", [*args, json.dumps(reports)]
    decisions = {r["source"]: r["status"] for r in db.execute("SELECT source, status FROM decisions")}
    groups: dict = {}
    for row in db.execute(f"""
        SELECT records.ip AS ip, hosts.name AS name, hosts.confirmed AS confirmed, sum(records.count) AS total,
               sum(records.count * (records.dkim OR records.spf)) AS passed, sum(records.count * records.spf) AS spf, sum(records.count * records.dkim) AS dkim,
               sum(records.count * (records.disposition != 'none')) AS blocked, max(reports.day) AS last,
               group_concat(DISTINCT reports.domain) AS domains, group_concat(DISTINCT records.dkim_domain) AS dkim_domains, group_concat(DISTINCT records.spf_domain) AS spf_domains
        FROM records JOIN reports ON reports.id = records.report LEFT JOIN hosts ON hosts.ip = records.ip
        WHERE {where} GROUP BY records.ip ORDER BY total DESC LIMIT 5000""", args):  # noqa: S608 (condition fixe, valeurs liées)
        key = source_key(row["ip"], row["name"], row["confirmed"])
        g = groups.setdefault(key, {"key": key, "named": "/" not in key, "total": 0, "passed": 0, "spf": 0, "dkim": 0, "blocked": 0, "last": "", "ips": [],
                                    "ip_count": 0, "domains": set(), "auth_domains": set(), "name": ""})
        for field in ("total", "passed", "spf", "dkim", "blocked"):
            g[field] += row[field] or 0
        g["last"] = max(g["last"], row["last"])
        g["ip_count"] += 1
        if len(g["ips"]) < 25:
            g["ips"].append({"ip": row["ip"], "name": row["name"] or "", "confirmed": bool(row["confirmed"]), "total": row["total"], "passed": row["passed"]})
        g["domains"].update(filter(None, (row["domains"] or "").split(",")))
        g["auth_domains"].update(filter(None, f"{row['dkim_domains'] or ''},{row['spf_domains'] or ''}".split(",")))
    out = []
    for g in groups.values():
        g["decision"] = decisions.get(g["key"], "")
        g["state"] = "ok" if g["passed"] == g["total"] else ("partial" if g["passed"] else "fail")
        g["todo"] = g["state"] != "ok" and g["passed"] < g["total"] * 0.98 and not g["decision"]
        g["domains"], g["auth_domains"] = sorted(g["domains"])[:10], sorted(g["auth_domains"])[:8]
        out.append(g)
    out.sort(key=lambda g: (not g["todo"], -g["total"]))
    return out


def overview(db, days: int, domain: str = "", now: float | None = None) -> dict:
    now = now or time.time()
    since = _since(days, now)
    where, args = "day >= ?", [since]
    if domain:
        where, args = where + " AND domain = ?", [*args, domain]
    timeline = {time.strftime("%Y-%m-%d", time.gmtime(now - i * 86400)): [0, 0] for i in range(days - 1, -1, -1)}
    for row in db.execute(f"SELECT day, sum(messages) AS total, sum(passed) AS passed FROM reports WHERE {where} GROUP BY day", args):  # noqa: S608
        if row["day"] in timeline:
            timeline[row["day"]] = [row["passed"], row["total"] - row["passed"]]
    found = sources(db, since, domain)
    spoofed = sum(s["total"] - s["passed"] for s in found if s["decision"] == "spoof")
    per_domain = [dict(r) for r in db.execute(
        f"SELECT domain, sum(messages) AS total, sum(passed) AS passed, count(*) AS reports, max(p) AS p FROM reports WHERE {where} GROUP BY domain ORDER BY total DESC LIMIT 200", args)]  # noqa: S608
    for d in per_domain:
        last = db.execute("SELECT p, pct FROM reports WHERE domain = ? ORDER BY end DESC, id DESC LIMIT 1", (d["domain"],)).fetchone()
        d["p"], d["pct"] = last["p"], last["pct"]
    total, passed = sum(d["total"] for d in per_domain), sum(d["passed"] for d in per_domain)
    reports = [dict(r) for r in db.execute(
        f"SELECT id, org, email, domain, begin, end, messages, passed, source, verified, received FROM reports WHERE {where} ORDER BY end DESC, id DESC LIMIT 100", args)]  # noqa: S608
    last_sent = db.execute("SELECT * FROM sendings ORDER BY at DESC LIMIT 1").fetchone()
    return {
        "days": days, "domain": domain, "total": total, "passed": passed, "spoofed": spoofed, "report_count": sum(d["reports"] for d in per_domain),
        "timeline": [{"day": day, "passed": v[0], "failed": v[1]} for day, v in timeline.items()], "domains": per_domain, "sources": found[:300],
        "source_count": len(found), "todo": sum(s["todo"] for s in found), "reports": reports,
        "ignored": [dict(r) for r in db.execute("SELECT * FROM ignored ORDER BY at DESC, rowid DESC LIMIT 20")], "last_sent": dict(last_sent) if last_sent else None,
        "last_received": db.execute("SELECT max(received) FROM reports").fetchone()[0],
    }


def rates(db, days: int = 30, now: float | None = None) -> dict:
    """{domaine: {"total", "rate", "days", "blockers"}} hors usurpations et rapports non prouvés : base des recommandations de politique."""
    import spambuntu_dmarcguide as guide
    now, out = now or time.time(), {}
    for row in db.execute("SELECT DISTINCT domain FROM reports WHERE day >= ? LIMIT 300", (_since(days, now),)).fetchall():
        e = guide.evidence(db, row["domain"], now, days)
        out[row["domain"]] = {"total": e["total"], "rate": e["rate"], "days": e["days"], "blockers": len(e["unknown"]) + len(e["fix"])}
    return out


def report_view(db, ident: int) -> dict:
    row = db.execute("SELECT * FROM reports WHERE id = ?", (ident,)).fetchone()
    if row is None:
        raise ReportError("Rapport introuvable : il a peut-être dépassé la durée de conservation")
    lines = [dict(r) for r in db.execute(
        "SELECT records.*, hosts.name AS name, hosts.confirmed AS confirmed FROM records LEFT JOIN hosts ON hosts.ip = records.ip WHERE report = ?"
        " ORDER BY (records.dkim OR records.spf), count DESC LIMIT 500", (ident,))]
    return {**dict(row), "records": lines, "record_count": db.execute("SELECT count(*) FROM records WHERE report = ?", (ident,)).fetchone()[0]}


def classify(db, source: str, status: str, now: float | None = None) -> None:
    if not re.fullmatch(r"[a-z0-9._:/-]{1,253}", source):
        raise ReportError("Source invalide")
    if status == "none":
        db.execute("DELETE FROM decisions WHERE source = ?", (source,))
    else:
        db.execute("INSERT INTO decisions VALUES (?,?,?) ON CONFLICT (source) DO UPDATE SET status = excluded.status, at = excluded.at", (source, status, int(now or time.time())))


# --------------------------------------------------------------------------- entretien et envoi

def purge(db, days: int, now: float | None = None) -> int:
    removed = db.execute("DELETE FROM reports WHERE day < ?", (_since(days, now or time.time()),)).rowcount
    while db.execute("SELECT count(*) FROM records").fetchone()[0] > MAX_ROWS:
        removed += db.execute("DELETE FROM reports WHERE id IN (SELECT id FROM reports ORDER BY day, id LIMIT 200)").rowcount
    db.execute("DELETE FROM hosts WHERE ip NOT IN (SELECT ip FROM records)")
    return removed


def unresolved(db, limit: int, now: float) -> list:
    return [r["ip"] for r in db.execute(
        "SELECT records.ip AS ip FROM records LEFT JOIN hosts ON hosts.ip = records.ip WHERE hosts.ip IS NULL OR hosts.checked < ? GROUP BY records.ip"
        " ORDER BY sum(records.count) DESC LIMIT ?", (now - PTR_TTL, limit))]


def resolve_names(ips: list, resolver) -> list:
    """[(ip, nom, confirmé)] ; une adresse dont la recherche échoue est laissée de côté (elle sera reprise)."""
    def one(ip):
        try:
            name, confirmed = resolver.reverse(ip)
            return ip, name, int(confirmed)
        except dnscheck.DnsError:
            return None
    with ThreadPoolExecutor(max_workers=8) as pool:
        return [r for r in pool.map(one, ips) if r]


def update_names(conf: dict, limit: int, total: float, now: float | None = None, resolver=None) -> int:
    now = now or time.time()
    with database() as db:
        ips = unresolved(db, limit, now)
    if not ips:
        return 0
    try:
        names = resolve_names(ips, resolver or dnscheck.Resolver(conf.get("resolver", ""), total=total))      # hors transaction : le DNS peut être lent
    except dnscheck.DnsError:
        return 0
    with database() as db:
        db.executemany("INSERT INTO hosts VALUES (?,?,?,?) ON CONFLICT (ip) DO UPDATE SET name = excluded.name, confirmed = excluded.confirmed, checked = excluded.checked",
                       [(*n, int(now)) for n in names])
    return len(names)


def run_sender(run=subprocess.run) -> dict:
    """Lance l'outil de Rspamd avec son compte. Il lit Redis et envoie par Postfix (127.0.0.1)."""
    account = {"user": "_rspamd", "group": "_rspamd", "extra_groups": []} if os.geteuid() == 0 else {}
    try:
        result = run(["rspamadm", "dmarc_report"], capture_output=True, text=True, timeout=1800, check=False, cwd="/", **account)
    except (OSError, subprocess.SubprocessError, KeyError) as exc:
        return {"ok": 0, "sent": 0, "failed": 0, "detail": f"rspamadm n'a pas pu s'exécuter ({type(exc).__name__})"}
    output = result.stdout + result.stderr
    match = SENT_RE.search(output)
    if match:
        sent, failed = int(match.group(3)), int(match.group(4))
        return {"ok": int(failed == 0), "sent": sent, "failed": failed, "detail": f"{sent} rapport(s) envoyé(s)" + (f", {failed} en échec" if failed else "")}
    if "No reports for" in output:
        return {"ok": 1, "sent": 0, "failed": 0, "detail": "Aucun rapport à envoyer"}
    return {"ok": 0, "sent": 0, "failed": 0, "detail": (output.strip().splitlines() or ["Aucune réponse"])[-1][:300]}


# --------------------------------------------------------------------------- programme

def drop_privileges(account: str = ACCOUNT) -> None:
    if os.geteuid() != 0:
        return
    import pwd
    entry = pwd.getpwnam(account)
    os.setgroups([])
    os.setgid(entry.pw_gid)
    os.setuid(entry.pw_uid)
    os.umask(0o027)


def read_upload(ident: str) -> bytes:
    if not UPLOAD_RE.fullmatch(ident or ""):
        raise ReportError("Dépôt invalide")
    path = UPLOAD_DIR / f"dmarc-upload-{ident}"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        raise ReportError("Fichier déposé introuvable : recommencez") from None
    with os.fdopen(fd, "rb") as fh:
        data = fh.read(MAX_UPLOAD + 1)
    with contextlib.suppress(OSError):
        path.unlink()
    if len(data) > MAX_UPLOAD:
        raise ReportError(f"Fichier trop gros ({MAX_UPLOAD // 1024 // 1024} Mo au plus)")
    return data


def load_config(path: Path | None = None) -> dict:
    try:
        data = json.loads((path or CONFIG).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _days(value: str) -> int:
    if not value.isdigit() or not 1 <= int(value) <= 400:
        raise argparse.ArgumentTypeError("de 1 à 400 jours")
    return int(value)


def execute(args, conf: dict) -> dict:
    if args.cmd == "import":
        data = args.data
        with database() as db:
            stored, refused = add_files(db, [data], "upload", conf.get("domains", []))
        if stored:
            update_names(conf, 40, 6)
            return {"stored": stored, "refused": refused}
        raise ReportError(f"Rapport refusé : {refused[0] if refused else 'fichier vide'}")
    if args.cmd == "maintain":
        with database() as db:
            removed = purge(db, int(conf.get("retention_days", 400)))
        return {"removed": removed, "named": update_names(conf, PTR_PER_RUN, 45)}
    with database() as db:
        if args.cmd == "overview":
            domain = args.domain.strip().lower()
            if domain and not _host(domain):
                raise ReportError("Domaine invalide")
            return overview(db, args.days, domain)
        if args.cmd == "rates":
            return {"rates": rates(db)}
        if args.cmd == "guide":
            import spambuntu_dmarcguide as guide
            return {"domains": guide.run(db, conf)}
        if args.cmd == "report":
            return {"report": report_view(db, args.id)}
        if args.cmd == "classify":
            classify(db, args.source.strip().lower(), args.status)
            return {}
        if db.execute("DELETE FROM reports WHERE id = ?", (args.id,)).rowcount == 0:
            raise ReportError("Rapport introuvable")
        return {}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-dmarc", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("ingest", "rates", "guide", "maintain", "send"):
        sub.add_parser(name)
    p = sub.add_parser("import")
    p.add_argument("--upload", required=True)
    p = sub.add_parser("overview")
    p.add_argument("--days", type=_days, default=30)
    p.add_argument("--domain", default="")
    for name in ("report", "delete"):
        sub.add_parser(name).add_argument("--id", type=int, required=True)
    p = sub.add_parser("classify")
    p.add_argument("--source", required=True)
    p.add_argument("--as", dest="status", required=True, choices=("legit", "spoof", "none"))
    args = ap.parse_args(argv)
    conf = load_config()
    try:
        if args.cmd == "send":
            if not conf.get("send"):
                print("Envoi des rapports DMARC désactivé")
                return 0
            result = run_sender()                    # encore root : l'outil tourne sous le compte de Rspamd
            drop_privileges()
            with database() as db:
                db.execute("INSERT INTO sendings VALUES (?,?,?,?,?)", (int(time.time()), result["ok"], result["sent"], result["failed"], result["detail"]))
                db.execute("DELETE FROM sendings WHERE at < ?", (int(time.time()) - 90 * 86400,))
            print(result["detail"])
            return 0 if result["ok"] else 1
        if args.cmd == "import":
            args.data = read_upload(args.upload)     # le dépôt appartient à la console : lu avant d'abandonner root
        drop_privileges()
        if args.cmd == "ingest":
            data = sys.stdin.buffer.read(MAX_MESSAGE + 1)
            while sys.stdin.buffer.read(1024 * 1024):
                pass                                 # tout lire : sinon Postfix croit à un échec
            with database() as db:
                result = ingest(data, db, conf)
            for item in result["stored"]:
                events.emit("dmarc", "report", detail={"org": item["org"], "domain": item["domain"], "records": item["records"]})
            return 0
        print(json.dumps({"ok": True, **execute(args, conf)}, ensure_ascii=False))
        return 0
    except ReportError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 1
    except (sqlite3.Error, OSError, KeyError) as exc:
        if args.cmd == "ingest":
            print(f"Rapport non enregistré, nouvelle tentative plus tard ({type(exc).__name__}: {exc})", file=sys.stderr)
            return 75                                # EX_TEMPFAIL : Postfix représentera le message
        print(json.dumps({"ok": False, "error": f"Base des rapports indisponible ({type(exc).__name__})"}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    sys.exit(main())
