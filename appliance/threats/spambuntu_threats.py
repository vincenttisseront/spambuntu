#!/usr/bin/env python3
"""Base des menaces de Spambuntu : collecte, vues de la console, analyse à la demande.

  spambuntu-threats collect                          root, minuterie : journal, événements, campagnes, rétention
  spambuntu-threats dashboard --hours H              tableau de bord
  spambuntu-threats overview --hours H               vue d'ensemble des menaces
  spambuntu-threats campaigns --hours H [--threat T] | campaign ID | export ID --format csv|json|stix
  spambuntu-threats message IDENTIFIANT              fiche complète d'un message (file Postfix ou Message-ID)
  spambuntu-threats alerts [--state open|done] | ack ID --actor NOM
  spambuntu-threats analyze IDENTIFIANT --actor NOM          lecture par le LLM d'un message encore présent sur la passerelle
  spambuntu-threats note IDENTIFIANT --actor NOM             note de synthèse par le LLM, à partir des faits seulement
  spambuntu-threats correct IDENTIFIANT --category C --actor NOM [--note N] [--example]     étiquette de l'administrateur
  spambuntu-threats ai-quality --days N

Exécuté en root par la console (sudo) : tous les arguments sont validés ici, la sortie est en JSON. Le LLM n'est jamais
appelé en root : `spambuntu-ai` abandonne ses droits avant de lire le message.
"""
from __future__ import annotations

import argparse
import json
import re
import socket
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "mail"), str(HERE.parent / "common")]     # exécuté avec python3 -I
import spambuntu_logs as logs  # noqa: E402
import spambuntu_stix as stix  # noqa: E402
import spambuntu_threatmodel as model  # noqa: E402
import spambuntu_threats_views as views  # noqa: E402
from spambuntu_threats_store import Store, StoreError  # noqa: E402

AI = "/usr/local/sbin/spambuntu-ai"
ACTOR_RE = re.compile(r"[\w.@ -]{1,64}")
MAX_MESSAGE = 8 * 1024 * 1024
SERVICES = {"ai": 11340, "sandbox": 11341, "attachments": 11342, "links": 11343, "rspamd": 11334, "clamav": "/run/clamav/clamd.ctl"}


def _run(cmd, stdin: bytes = b"", timeout: int = 60):
    return subprocess.run(cmd, input=stdin, capture_output=True, timeout=timeout, check=False)


def held_ids(run=_run) -> frozenset:
    """Identifiants des messages actuellement en quarantaine (file « hold »)."""
    try:
        res = run(["postqueue", "-j"])
    except (OSError, subprocess.TimeoutExpired):
        return frozenset()
    out = set()
    for line in res.stdout.decode("utf-8", "replace").splitlines():
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict) and item.get("queue_name") == "hold":
            out.add(str(item.get("queue_id", "")))
    return frozenset(out)


def read_message(qid: str, run=_run) -> bytes:
    """Contenu d'un message encore présent dans une file de Postfix."""
    if not logs.QID_RE.fullmatch(qid or ""):
        raise StoreError("Le contenu de ce message n'est plus sur la passerelle")
    try:
        head, body = run(["postcat", "-qh", qid]), run(["postcat", "-qb", qid])
    except (OSError, subprocess.TimeoutExpired):
        raise StoreError("Lecture du message impossible") from None
    if head.returncode or body.returncode or not head.stdout:
        raise StoreError("Le contenu de ce message n'est plus sur la passerelle : seuls les messages en quarantaine peuvent être relus. La note de synthèse reste possible.")
    return (head.stdout + b"\n" + body.stdout)[:MAX_MESSAGE]


def ask_ai(args: list, stdin: bytes, run=_run) -> dict:
    """Appelle spambuntu-ai, qui abandonne ses droits root. Lève StoreError avec un message affichable."""
    try:
        res = run([AI, *args], stdin, 130)
        data = json.loads(res.stdout or b"{}")
    except (OSError, ValueError, subprocess.TimeoutExpired):
        raise StoreError("Le programme d'analyse IA ne répond pas") from None
    if not data.get("ok"):
        raise StoreError("Analyse IA impossible : " + str(data.get("error") or "réponse vide")[:200])
    return data


def pings(ports: dict | None = None) -> dict:
    """Services locaux joignables ?"""
    out = {}
    for name, port in (ports or SERVICES).items():
        try:
            if isinstance(port, str):
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as link:
                    link.settimeout(0.3)
                    link.connect(port)
            else:
                socket.create_connection(("127.0.0.1", port), timeout=0.3).close()
            out[name] = True
        except OSError:
            out[name] = False
    return out


def vips() -> list:
    try:
        return [str(v.get("address", "")).lower() for v in json.loads(Path("/etc/spambuntu/mail.json").read_text(encoding="utf-8")).get("vip", [])]
    except (OSError, ValueError, AttributeError):
        return []


def waiting_requests(path: Path = Path("/var/lib/spambuntu/portal/state.db")) -> int:
    """Demandes de libération déposées par les utilisateurs sur leur portail (0 si le portail n'en gère pas)."""
    if not path.exists():
        return 0
    try:
        db = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=2)
        try:
            return db.execute("SELECT count(*) FROM requests WHERE status='pending'").fetchone()[0]
        finally:
            db.close()
    except sqlite3.Error:
        return 0


def dashboard(store: Store, hours: int, now: float, held=None) -> dict:
    held = held_ids() if held is None else held
    waiting = 0
    for i in range(0, len(held), 400):
        chunk = sorted(held)[i:i + 400]
        waiting += store.one(
            f"SELECT count(DISTINCT qid) n FROM messages WHERE qid IN ({','.join('?' * len(chunk))}) AND threat IN ({views.SEVERE_SQL}) AND ts>=?",
            (*chunk, now - 60 * 86400),
        )["n"]
    recent, seen_groups = [], set()
    for r in store.all(f"SELECT * FROM messages WHERE ts>=? AND threat IN ({views.SEVERE_SQL}) ORDER BY ts DESC LIMIT 300", (now - 30 * 86400,)):
        group = r["cluster"] or f"m{r['id']}"
        if group in seen_groups or len(recent) >= 6:
            continue
        seen_groups.add(group)                          # une campagne n'occupe qu'une ligne
        m = store.record(r)
        size = store.one("SELECT n FROM clusters WHERE id=?", (r["cluster"],)) if r["cluster"] else None
        m["alike"] = size["n"] if size and size["n"] >= store.cfg["campaign_min"] else 1
        m["threat_name"], m["held"] = model.LABELS[m["threat"]], m["qid"] in held
        recent.append(m)
    try:
        import spambuntu_reports as reports
        pending = reports.pending_count()
    except Exception:                    # noqa: BLE001 - le tableau de bord s'affiche même si les signalements sont illisibles
        pending = 0
    start, end, before = views.window(hours, now)
    asked = waiting_requests()
    seen, was = views.totals(store, "threat", start, end), views.totals(store, "threat", before, start)
    severe = lambda t: sum(t.get(k, 0) for k in model.SEVERE)                    # noqa: E731
    missed = store.one(f"SELECT count(*) n FROM messages WHERE ts>=? AND threat IN ({views.SEVERE_SQL}) AND category IN (0,1)", (start,))["n"]
    return {
        "summary": views.summary(store, hours, now),
        "recent": recent,
        "services": pings(),
        "threats": {"severe": severe(seen), "severe_previous": severe(was), "types": {k: seen.get(k, 0) for k in model.THREATS}, "missed": missed},
        "todo": {
            "held": len(held),
            "dangerous": waiting,
            "requests": asked,
            "alerts": store.one("SELECT count(*) n FROM alerts WHERE state='open'")["n"],
            "reports": pending,
        },
        **views.state(store),
    }


def collect(store: Store) -> dict:
    result = store.sync(wait=120)
    try:                                 # adresses des groupes exclus de l'IA : l'annuaire a pu changer
        sys.path.insert(0, str(HERE.parent / "ai"))
        import spambuntu_ai as ai
        ai.expand_groups(ai.load_config())
    except Exception as exc:             # noqa: BLE001 - sans rapport avec la collecte
        print(f"groupes exclus de l'IA : {type(exc).__name__}", file=sys.stderr)
    return result


def _hours(value: int) -> int:
    return value if value in views.PERIODS else 24


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-threats", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("collect")
    for name in ("dashboard", "overview", "campaigns"):
        p = sub.add_parser(name)
        p.add_argument("--hours", type=int, default=24)
        if name == "campaigns":
            p.add_argument("--threat", default="", choices=("", *model.THREATS))
    p = sub.add_parser("campaign")
    p.add_argument("id", type=int)
    p = sub.add_parser("export")
    p.add_argument("id", type=int)
    p.add_argument("--format", choices=("csv", "json", "stix"), required=True)
    p = sub.add_parser("alerts")
    p.add_argument("--state", choices=("open", "done"), default="open")
    p = sub.add_parser("ack")
    p.add_argument("id", type=int)
    p.add_argument("--actor", required=True)
    for name in ("message", "analyze", "note", "correct"):
        p = sub.add_parser(name)
        p.add_argument("ident")
        if name != "message":
            p.add_argument("--actor", required=True)
        if name == "correct":
            p.add_argument("--category", required=True)
            p.add_argument("--note", default="")
            p.add_argument("--example", action="store_true")
    sub.add_parser("replay")                         # règle à rejouer, en JSON sur l'entrée standard
    p = sub.add_parser("ai-quality")
    p.add_argument("--days", type=int, default=30)
    args = ap.parse_args(argv)
    try:
        if getattr(args, "actor", None) and not ACTOR_RE.fullmatch(args.actor):
            raise StoreError("Nom d'acteur invalide")
        if getattr(args, "ident", None) is not None and not logs.IDENT_RE.fullmatch(args.ident):
            raise StoreError("Identifiant invalide")
        store = Store()
        if args.cmd == "collect":
            print(json.dumps({"ok": True, **collect(store)}))
            return 0
        now = time.time()
        synced = store.sync(wait=0.5)                 # complète la base avec les dernières lignes ; ne bloque pas si la minuterie travaille
        result = {"busy": synced["busy"], **run(args, store, now)}
        print(json.dumps({"ok": True, **result}, ensure_ascii=False))
        return 0
    except (StoreError, sqlite3.Error, OSError, ValueError) as exc:
        print(json.dumps({"ok": False, "error": str(exc) if isinstance(exc, StoreError) else f"Base des menaces indisponible ({type(exc).__name__})"}, ensure_ascii=False))
        return 1


def run(args, store: Store, now: float) -> dict:
    if args.cmd == "dashboard":
        return dashboard(store, _hours(args.hours), now)
    if args.cmd == "overview":
        return views.overview(store, _hours(args.hours), now, vips())
    if args.cmd == "campaigns":
        return views.campaigns(store, _hours(args.hours), now, args.threat)
    if args.cmd == "campaign":
        return {"campaign": views.campaign(store, args.id, held_ids())}
    if args.cmd == "export":
        return stix.export(views.campaign(store, args.id), args.format)
    if args.cmd == "alerts":
        return {"alerts": views.alerts(store, args.state)}
    if args.cmd == "ack":
        done = store.db.execute("UPDATE alerts SET state='done', acked_by=?, acked_at=? WHERE id=? AND state='open'", (args.actor, int(now), args.id)).rowcount
        if not done:
            raise StoreError("Cette alerte est déjà traitée")
        return {"id": args.id}
    if args.cmd == "replay":
        import spambuntu_mail as mailcfg
        import spambuntu_replay as replay
        import spambuntu_rules as rulescfg
        try:
            rule, original, position = replay.request(sys.stdin.buffer.read(65536))
            return replay.replay(store, mailcfg.load_config(), rule, original, position, now=now)
        except (rulescfg.RulesError, mailcfg.MailError) as exc:
            raise StoreError(str(exc)) from None
    if args.cmd == "ai-quality":
        return views.ai_quality(store, max(1, min(args.days, 365)), now, risky_categories())
    data = views.message(store, args.ident, held_ids())
    if args.cmd == "message":
        return data
    m = data["message"]
    if args.cmd == "analyze":
        raw = read_message(m["qid"])
        names = [s["name"] for s in m["sym_all"] if not s["name"].startswith("SPAMBUNTU_AI")]
        extra = [x for r in m["rcpts"][:20] for x in ("--rcpt", r)]
        found = ask_ai(["analyze", "--force", f"--score={m['score']}", "--symbols", ",".join(names)[:4000], *extra], raw)
        if not found.get("used"):
            raise StoreError("Aucun verdict : " + str(found.get("reason") or "réponse vide")[:200])
        note = {
            "model": found["model"],
            "verdict": found["verdict"],
            "points": found["assessment"]["points"],
            "readings": found.get("readings", []),
            "injection": found.get("injection", False),
            "ms": found.get("ms", 0),
        }
        kind = "analysis"
    elif args.cmd == "note":
        found = ask_ai(["note"], json.dumps(views.facts(data), ensure_ascii=False).encode())
        note, kind = {k: found[k] for k in ("model", "summary", "risk", "actions")}, "note"
    else:
        if args.category not in categories():
            raise StoreError("Catégorie inconnue")
        note, kind = {"category": args.category, "note": args.note[:160]}, "label"
        if args.example:
            ask_ai(["correct", "--category", args.category, "--note", args.note[:160]], read_message(m["qid"]))
            note["example"] = True
    store.db.execute("INSERT INTO notes(message, t, kind, actor, data) VALUES(?,?,?,?,?)", (m["id"], int(now), kind, args.actor, json.dumps(note, ensure_ascii=False)))
    return {"note": note}


def categories() -> tuple:
    sys.path.insert(0, str(HERE.parent / "ai"))
    from spambuntu_ai_schema import CATEGORIES
    return CATEGORIES


def risky_categories() -> tuple:
    sys.path.insert(0, str(HERE.parent / "ai"))
    from spambuntu_ai_schema import RISKY
    return RISKY


if __name__ == "__main__":
    sys.exit(main())
