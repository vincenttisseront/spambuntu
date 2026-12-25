#!/usr/bin/env python3
"""Statistiques et recherche de messages : base des menaces (spambuntu-threats), complétée par le journal de Rspamd.

  spambuntu-mailstats summary [--hours N]
  spambuntu-mailstats search [--q TEXTE] [--action A] [--hours N] [--limit N] [--sender S] [--rcpt R] [--ip IP]
                             [--symbol RÈGLE] [--rule CLASSIFICATION] [--min-score N] [--max-score N]
                             [--threat TYPE] [--country CC]
  spambuntu-mailstats export  (mêmes filtres)     jusqu'à 20 000 messages, au format CSV
  spambuntu-mailstats trace IDENTIFIANT [--hours N]

Exécuté en root via sudo par la console (le journal n'est pas lisible par l'utilisateur de la console) :
tous les arguments sont validés ici. Seules des métadonnées sont exposées (expéditeur, destinataires, score,
règles) : ni objet ni contenu. La base garde les métadonnées aussi longtemps que la section « threats » le demande ;
si elle est indisponible, le journal de Rspamd (≈ 5 jours) est relu directement.
"""
from __future__ import annotations

import argparse
import collections
import datetime
import functools
import gzip
import json
import os
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # exécuté avec python3 -I
import spambuntu_engines as engines  # noqa: E402

LOG_FILE = Path("/var/log/rspamd/rspamd.log")
MAIL_LOG = Path("/var/log/mail.log")
MAX_HOURS = 24 * 14                         # lecture directe du journal
MAX_STORE_HOURS = 24 * 366
MAX_LIMIT = 500
MAX_EXPORT = 20000
QUERY_RE = re.compile(r"[\w@.+\-:\[\] ]{1,100}")
IDENT_RE = re.compile(r"[\w.@+\-=%$#/!*]{3,200}")             # identifiant de file Postfix ou Message-ID (sans chevrons)
QID_RE = re.compile(r"[0-9A-Za-z]{6,25}")

ACTIONS = {                     # action de Rspamd -> catégorie affichée
    "no action": "delivered",
    "add header": "tagged",
    "rewrite subject": "tagged",
    "quarantine": "quarantined",
    "reject": "rejected",
    "soft reject": "deferred",
    "greylist": "deferred",
    "discard": "rejected",
}
CATEGORIES = ("delivered", "tagged", "quarantined", "rejected", "deferred")

LINE_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) .*?rspamd_task_write_log: (.*)$")
FIELD_RES = {
    "qid": re.compile(r"\bqid: <([^>]*)>"),
    "ip": re.compile(r"\bip: ([0-9a-fA-F:.]+),"),
    "user": re.compile(r"\buser: ([^,\s]+),"),
    "sender": re.compile(r"\bfrom: <([^>]*)>"),
    "rcpts": re.compile(r"\brcpts: <([^\n]*?)>(?:, mime_rcpts|, file:|, forced:|, settings_id:|$)"),
    "size": re.compile(r"\blen: (\d+)"),
    "mid": re.compile(r"\bid: <([^>]*)>"),
    "time_ms": re.compile(r"\btime: ([\d.]+)ms"),
}
VERDICT_RE = re.compile(r"\(default: ([TF]) \(([a-z ]+)\): \[(-?[\d.]+)/([\d.]+)\] \[(.*?)\]\),")
RULE_ID_RE = re.compile(r"[a-z][a-z0-9_]{2,39}")
CLASS_NAMES = ("spam", "malware", "phish", "impostor", "bulk")
SYMBOL_RE = re.compile(r"([A-Z][A-Z0-9_]+)\((-?[\d.]+)\)(?:\{([^}]*)\})?")


@functools.lru_cache(maxsize=4096)
def _minute(text: str):
    try:
        return int(time.mktime(time.strptime(text, "%Y-%m-%d %H:%M")))
    except (ValueError, OverflowError):
        return None


def _stamp(text: str):
    """« 2026-12-25 10:14:16 » -> secondes ; la conversion coûteuse n'est faite qu'une fois par minute de journal."""
    base = _minute(text[:16])
    return None if base is None else base + int(text[17:19])


def parse_line(line: str):
    """Une ligne du journal -> enregistrement, ou None si ce n'est pas un bilan d'analyse."""
    m = LINE_RE.match(line.rstrip("\n"))
    if not m:
        return None
    stamp, rest = m.groups()
    verdict = VERDICT_RE.search(rest)
    if not verdict:
        return None
    _, action, score, limit, symbols = verdict.groups()
    ts = _stamp(stamp)
    if ts is None:
        return None
    record = {"ts": ts, "action": action, "category": ACTIONS.get(action, "delivered"),
              "score": float(score), "limit": float(limit)}
    for name, regex in FIELD_RES.items():
        found = regex.search(rest)
        record[name] = found.group(1) if found else ""
    record["rcpts"] = [r.strip() for r in re.split(r">,\s*<|,\s*", record["rcpts"]) if r.strip()][:20] if record["rcpts"] else []
    record["size"] = int(record["size"] or 0)
    found = SYMBOL_RE.findall(symbols)
    record["symbols"] = [name for name, weight, _ in found if abs(float(weight)) >= 1.0][:10]
    record["sym_all"] = [{"name": n, "score": float(w), "options": o[:120]} for n, w, o in found][:80]
    record["time_ms"] = float(record["time_ms"] or 0)
    options = {n: [x for x in o.split(";") if x] for n, _, o in found if n in ("SPAMBUNTU_RULE", "SPAMBUNTU_RULE_SEEN")}
    applied = engines.rule_options(options.get("SPAMBUNTU_RULE", []))
    record["rule"] = applied["id"] if RULE_ID_RE.fullmatch(applied["id"]) else ""              # règle de filtrage appliquée
    record["folder"] = applied.get("folder", "")
    record["class_scores"] = {k: int(applied[k]) for k in CLASS_NAMES if applied.get(k, "").isdigit()}
    record["effect"] = applied.get("do", "")                    # « discard » (supprimé sans avis) ou « redirect » : l'action seule ne le dit pas
    seen = [o.partition(":")[::2] for o in options.get("SPAMBUNTU_RULE_SEEN", [])]
    record["rules_with"] = [i for k, i in seen if k == "with" and RULE_ID_RE.fullmatch(i)]     # règles « poursuivre » satisfaites
    record["rules_watched"] = [i for k, i in seen if k == "watch" and RULE_ID_RE.fullmatch(i)]  # règles en observation satisfaites
    return record


def _open(path: Path):
    return gzip.open(path, "rt", encoding="utf-8", errors="replace") if path.suffix == ".gz" else \
        open(path, encoding="utf-8", errors="replace")


def log_files(log_file: Path = LOG_FILE, since: float = 0):
    """Journal courant et fichiers tournés, du plus ancien au plus récent, dont le contenu peut être dans la fenêtre."""
    files = [p for p in log_file.parent.glob(log_file.name + "*") if p.is_file()]
    return sorted((p for p in files if p.stat().st_mtime >= since), key=lambda p: p.stat().st_mtime)


def read_records(hours: int, now: float | None = None, log_file: Path = LOG_FILE, needle: str = ""):
    """Bilans d'analyse du journal sur la période ; `needle` : seulement les lignes qui contiennent ce texte (bien plus rapide)."""
    now = now or time.time()
    since = now - hours * 3600
    records = []
    for path in log_files(log_file, since):
        try:
            with _open(path) as fh:
                for line in fh:
                    if needle and needle not in line or "rspamd_task_write_log" not in line:
                        continue
                    rec = parse_line(line)
                    if rec and since <= rec["ts"] <= now + 60:
                        records.append(rec)
        except OSError:
            continue
    records.sort(key=lambda r: r["ts"])
    return records


def summarize(records: list, hours: int, now: float | None = None) -> dict:
    now = int(now or time.time())
    counts = collections.Counter(r["category"] for r in records)
    step = 3600 if hours <= 48 else 86400
    first = (now - hours * 3600) // step * step
    buckets = [{"start": first + i * step, **{c: 0 for c in CATEGORIES}} for i in range((now - first) // step + 1)]
    for r in records:
        index = (r["ts"] - first) // step
        if 0 <= index < len(buckets):
            buckets[index][r["category"]] += 1
    blocked = [r for r in records if r["category"] in ("quarantined", "rejected", "tagged")]
    senders = collections.Counter(r["sender"].rsplit("@", 1)[-1].lower() for r in blocked if "@" in r["sender"])
    ips = collections.Counter(r["ip"] for r in blocked if r["ip"])
    symbols = collections.Counter(s for r in blocked for s in r["symbols"])
    top = lambda counter, n=8: [{"name": k, "count": v} for k, v in counter.most_common(n)]  # noqa: E731
    return {
        "hours": hours, "total": len(records), "counts": {c: counts.get(c, 0) for c in CATEGORIES},
        "step": step, "timeline": buckets,
        "top_sender_domains": top(senders), "top_ips": top(ips), "top_symbols": top(symbols),
        "rule_hits": dict(collections.Counter(i for r in records for i in (r.get("rule"), *r.get("rules_with", ())) if i)),
        "rule_watched": dict(collections.Counter(i for r in records for i in r.get("rules_watched", ()))),
        "oldest": records[0]["ts"] if records else None,
    }


def public(record: dict) -> dict:
    """Enregistrement pour les listes : sans le détail des règles (réservé à la vue de trace)."""
    return {k: v for k, v in record.items() if k not in ("sym_all", "limit", "time_ms")}


def search(records: list, query: str = "", action: str = "", limit: int = 100, *, sender: str = "", rcpt: str = "", ip: str = "",
           symbol: str = "", rule: str = "", min_score=None, max_score=None) -> list:
    needle, sender, rcpt, ip, symbol, rule = (x.strip().lower() for x in (query, sender, rcpt, ip, symbol, rule))
    out = []
    for r in reversed(records):                                  # plus récents d'abord
        if action and r["category"] != action:
            continue
        if needle and not any(needle in str(v).lower() for v in (r["sender"], r["qid"], r["mid"], r["ip"], *r["rcpts"])):
            continue
        if sender and sender not in r["sender"].lower():
            continue
        if rcpt and not any(rcpt in x.lower() for x in r["rcpts"]):
            continue
        if ip and ip not in r["ip"].lower():
            continue
        if symbol and not any(symbol in s["name"].lower() for s in r["sym_all"]):
            continue
        if rule and rule not in (r.get("rule", ""), *r.get("rules_with", ()), *r.get("rules_watched", ())):
            continue
        if min_score is not None and r["score"] < min_score:
            continue
        if max_score is not None and r["score"] > max_score:
            continue
        out.append(public(r))
        if len(out) >= limit:
            break
    return out


POSTFIX_RE = re.compile(r"^(?P<when>\S+(?:\s+\d+\s+[\d:]+)?)\s+\S+\s+postfix/(?P<comp>[a-z/]+)\[\d+\]: (?P<qid>[0-9A-Za-z]+): (?P<rest>.*)$")


def _when(text: str) -> int:
    """Horodatage d'une ligne de Postfix : « Nov 11 14:41:02 » (syslog classique) ou ISO 8601 (Ubuntu récent)."""
    try:
        year = time.localtime().tm_year
        t = time.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")
        return int(time.mktime((*t[:6], 0, 0, -1)))
    except ValueError:
        pass
    try:
        return int(datetime.datetime.fromisoformat(text).timestamp())
    except ValueError:
        return 0


def read_delivery(qid: str, hours: int, now: float | None = None, mail_log: Path = MAIL_LOG) -> list:
    """Étapes de Postfix (réception, livraison, report) d'un message, à partir de son identifiant de file."""
    if not QID_RE.fullmatch(qid or ""):
        return []
    now = now or time.time()
    out = []
    for path in log_files(mail_log, now - hours * 3600):
        try:
            with _open(path) as fh:
                for line in fh:
                    if qid not in line:
                        continue
                    m = POSTFIX_RE.match(line.rstrip("\n"))
                    if not m or m["qid"] != qid:
                        continue
                    fields = dict(re.findall(r"(\w+)=(<[^>]*>|\[[^\]]*\][^,\s]*|[^,\s]*)", m["rest"]))
                    status = re.search(r"status=(\w+)(?: \((.*)\))?", m["rest"])
                    out.append({"ts": _when(m["when"]), "component": m["comp"], "to": fields.get("to", "").strip("<>")[:200],
                                "relay": fields.get("relay", "")[:200], "dsn": fields.get("dsn", "")[:20], "delay": fields.get("delay", "")[:20],
                                "status": status.group(1) if status else "", "detail": re.sub(r"[\x00-\x1f]+", " ", (status.group(2) if status and status.group(2) else ""))[:300],
                                "from": fields.get("from", "").strip("<>")[:200]})
        except OSError:
            continue
    out.sort(key=lambda x: x["ts"])
    return out[:60]


def trace(records: list, ident: str, hours: int, now: float | None = None, mail_log: Path = MAIL_LOG) -> dict:
    """Parcours d'un message : verdict(s) de Rspamd avec toutes les règles, puis étapes de Postfix."""
    matches = [r for r in records if ident in (r["qid"], r["mid"])]
    qids = [r["qid"] for r in matches if QID_RE.fullmatch(r["qid"] or "")] or ([ident] if QID_RE.fullmatch(ident) else [])
    for r in matches:
        r["sym_all"] = sorted(r["sym_all"], key=lambda x: (-abs(x["score"]), x["name"]))
    return {"verdicts": list(reversed(matches))[:10], "delivery": read_delivery(qids[0], hours, now, mail_log) if qids else []}


def store_open():
    """Base des menaces, complétée par les dernières lignes du journal ; None si elle n'est pas utilisable ici."""
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "threats"))
        import spambuntu_threats_store as threats
        if not threats.available():
            return None
        store = threats.Store()
        store.sync(wait=0.5)
        return store
    except Exception as exc:                 # noqa: BLE001 - repli sur la lecture du journal
        print(f"base des menaces indisponible : {type(exc).__name__}: {exc}", file=sys.stderr)
        return None


EXPORT_HEADER = ("date", "résultat", "score", "expéditeur", "destinataires", "ip", "pays", "règle", "menace", "dossier", "taille", "file", "message-id", "symboles")


def export(records: list) -> str:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "threats"))
    from spambuntu_stix import to_csv

    return to_csv(
        list(EXPORT_HEADER),
        (
            [
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"])),
                r["category"],
                f"{r['score']:.2f}",
                r["sender"],
                " ".join(r["rcpts"]),
                r["ip"],
                r.get("country", ""),
                r.get("rule", ""),
                r.get("threat", ""),
                r.get("folder", ""),
                r["size"],
                r["qid"],
                r["mid"],
                " ".join(r["symbols"]),
            ]
            for r in records
        ),
    )


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-mailstats", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("summary")
    s.add_argument("--hours", type=int, default=24)
    for name in ("search", "export"):
        q = sub.add_parser(name)
        q.add_argument("--q", default="")
        q.add_argument("--action", default="", choices=("",) + CATEGORIES)
        q.add_argument("--hours", type=int, default=24)
        q.add_argument("--limit", type=int, default=100 if name == "search" else MAX_EXPORT)
        for option in ("sender", "rcpt", "ip", "symbol", "rule", "threat", "country"):
            q.add_argument(f"--{option}", default="")
        q.add_argument("--min-score", type=float, default=None)
        q.add_argument("--max-score", type=float, default=None)
    t = sub.add_parser("trace")
    t.add_argument("ident")
    t.add_argument("--hours", type=int, default=MAX_HOURS)
    args = ap.parse_args(argv)
    try:
        for value in [getattr(args, k, "") for k in ("q", "sender", "rcpt", "ip", "symbol", "rule", "threat", "country")]:
            if value and not QUERY_RE.fullmatch(value):
                raise ValueError("Recherche invalide (lettres, chiffres et @ . + - : seulement)")
        if args.cmd == "trace" and not IDENT_RE.fullmatch(args.ident):
            raise ValueError("Identifiant invalide")
        now, store = time.time(), store_open()
        hours = max(1, min(args.hours, MAX_STORE_HOURS if store else MAX_HOURS))
        if store:
            import spambuntu_threats_views as views
        if args.cmd == "summary":
            result = {"ok": True, **(views.summary(store, hours, now) if store else summarize(read_records(hours), hours))}
        elif args.cmd == "trace":
            found = trace(read_records(MAX_HOURS, needle=args.ident), args.ident, MAX_HOURS)      # le journal garde le détail de chaque règle
            if store and not found["verdicts"]:
                rows = store.all("SELECT * FROM messages WHERE qid=? OR mid=? ORDER BY ts DESC LIMIT 10", (args.ident, args.ident))
                found = trace([store.record(r, detail=True) for r in reversed(rows)], args.ident, MAX_HOURS)
            result = {"ok": True, **found}
        else:
            limit = max(1, min(args.limit, MAX_LIMIT if args.cmd == "search" else MAX_EXPORT))
            filters = {k: getattr(args, k) for k in ("sender", "rcpt", "ip", "symbol", "rule", "min_score", "max_score")}
            if store:
                records = views.search(store, hours, now, query=args.q, action=args.action, threat=args.threat, country=args.country.upper(), limit=limit, **filters)
            else:
                records = search(read_records(hours), args.q, args.action, limit, **filters)
            result = {"ok": True, "records": records} if args.cmd == "search" else {"ok": True, "count": len(records), "csv": export(records)}
    except (OSError, ValueError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
