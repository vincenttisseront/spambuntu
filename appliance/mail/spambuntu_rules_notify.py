#!/usr/bin/env python3
"""Alertes demandées par les règles (« prévenir l'administrateur »).

  spambuntu-rules-notify run [--dry-run]

Lancé toutes les deux minutes par une minuterie, en root. Lit la suite du journal de Rspamd, retient les messages traités par une
règle qui demande une alerte, et envoie UN message par destinataire d'alerte, toutes règles confondues. Le premier part tout de
suite, les suivants sont regroupés par tranches de quinze minutes : une vague de spam produit quelques alertes, pas des milliers.
Le message ne contient que des métadonnées (date, expéditeur, destinataires, règle, décision), jamais l'objet ni le contenu.

Déposé localement (sendmail), il n'est pas évalué par les règles : une alerte ne peut pas en provoquer une autre.
"""
from __future__ import annotations

import argparse
import email.message
import email.utils
import json
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # exécuté avec python3 -I
sys.path.insert(1, str(Path(os.path.abspath(__file__)).parent.parent / "common"))
import spambuntu_events as events  # noqa: E402
import spambuntu_logs as logs  # noqa: E402
import spambuntu_mail as mailcfg  # noqa: E402
import spambuntu_rules as rulescfg  # noqa: E402

STATE_FILE = Path("/var/lib/spambuntu/mail/rules-notify.json")
SENDMAIL = "/usr/sbin/sendmail"
GROUPING = 15 * 60                  # délai entre deux alertes à la même adresse
MAX_READ = 64 * 1024 * 1024         # journal lu par passage
MAX_PENDING = 200                   # messages détaillés par alerte ; au-delà, seul le compte continue
CATEGORY = {"delivered": "livré", "tagged": "marqué", "quarantined": "quarantaine", "rejected": "rejeté", "deferred": "différé"}


def load_state(path: Path = STATE_FILE) -> dict:
    data = mailcfg.read_json(path, {})
    return data if isinstance(data, dict) else {}


def new_lines(state: dict, log_file: Path = logs.LOG_FILE) -> list:
    """Lignes écrites depuis le dernier passage, rotation comprise. Premier passage : aucune (pas d'alerte sur le passé)."""
    try:
        current = log_file.stat()
    except OSError:
        return []
    position, state["log"] = state.get("log"), {"inode": current.st_ino, "offset": current.st_size}
    if not isinstance(position, dict) or not isinstance(position.get("offset"), int):
        return []
    chunks = []
    if position.get("inode") != current.st_ino:                    # le journal a été tourné : finir l'ancien fichier
        old = next((p for p in log_file.parent.glob(log_file.name + ".*") if p.suffix != ".gz" and p.stat().st_ino == position.get("inode")), None)
        if old:
            chunks.append((old, position["offset"]))
        chunks.append((log_file, 0))
    else:
        chunks.append((log_file, position["offset"] if position["offset"] <= current.st_size else 0))
    out, left = [], MAX_READ
    for path, offset in chunks:
        with open(path, "rb") as fh:
            fh.seek(offset)
            data = fh.read(left)
            left -= len(data)
            if path == log_file:                                   # une ligne incomplète sera relue au prochain passage
                data = data[: data.rfind(b"\n") + 1]
                state["log"]["offset"] = offset + len(data)
            out += data.decode("utf-8", "replace").splitlines()
    return out


def collect(lines: list, rules: list) -> list:
    """[(adresse d'alerte, règle, enregistrement)] des messages qui demandent une alerte."""
    wanted = {r["id"]: r for r in rules if r["enabled"] and r.get("notify") and not r.get("observe")}
    out = []
    for line in lines if wanted else ():
        if "SPAMBUNTU_RULE" not in line:
            continue
        record = logs.parse_line(line)
        for rule_id in dict.fromkeys([record["rule"], *record["rules_with"]] if record else ()):
            if rule_id in wanted:
                out += [(address, wanted[rule_id], record) for address in wanted[rule_id]["notify"]]
    return out


def clean(text, limit: int = 120) -> str:
    return re.sub(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]+", " ", str(text)).strip()[:limit]


def compose(address: str, waiting: dict, sender: str, base_url: str = "", now: float | None = None) -> email.message.EmailMessage:
    total = sum(waiting["counts"].values())
    names = list(waiting["counts"])
    msg = email.message.EmailMessage()
    msg["From"], msg["To"] = sender, address
    what = f"« {waiting['names'].get(names[0], names[0])} »" if len(names) == 1 else f"{len(names)} règles"
    msg["Subject"] = f"[Spambuntu] {total} message{'s' if total > 1 else ''} : {what}"
    msg["Date"] = email.utils.formatdate(now or time.time(), localtime=True)
    msg["Message-ID"] = email.utils.make_msgid(domain=sender.rsplit("@", 1)[-1])
    msg["Auto-Submitted"], msg["X-Auto-Response-Suppress"] = "auto-generated", "All"
    lines = ["Des règles de filtrage vous demandent d'être prévenu.", ""]
    for rule_id in names:
        lines += [f"Règle {rule_id} ({waiting['names'].get(rule_id, '')}) : {waiting['counts'][rule_id]} message(s)"]
        shown = [e for e in waiting["items"] if e["rule"] == rule_id]
        for e in shown:
            lines += [f"  {time.strftime('%d/%m %H:%M:%S', time.localtime(e['ts']))}  {e['decision']}, score {e['score']:g}",
                      f"    de {e['sender'] or '(expéditeur vide)'} à {', '.join(e['rcpts']) or '?'}", f"    identifiant {e['qid'] or '-'}"]
        if waiting["counts"][rule_id] > len(shown):
            lines.append(f"  … et {waiting['counts'][rule_id] - len(shown)} autre(s)")
        lines.append("")
    if base_url:
        lines += [f"Journal des messages : {base_url}/journal", ""]
    msg.set_content("\n".join([*lines, "Alerte automatique de la passerelle Spambuntu."]))
    return msg


def send(msg: email.message.EmailMessage) -> bool:
    try:
        return subprocess.run([SENDMAIL, "-i", "-f", str(msg["From"]), "--", str(msg["To"])], input=msg.as_bytes(), capture_output=True, timeout=60, check=False).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def run(cfg: dict, state: dict, lines: list, now: float | None = None, sender=send, emit=events.emit) -> dict:
    """Ajoute les nouveaux messages à ce qui attend, envoie ce qui est dû. Un envoi impossible est retenté au passage suivant."""
    now = now or time.time()
    waiting, last = state.setdefault("waiting", {}), state.setdefault("last", {})
    seen = set()
    for address, rule, record in collect(lines, [*cfg["rules"], *cfg["rules_out"]]):
        decision = {"discard": "supprimé", "redirect": "redirigé"}.get(record["effect"], CATEGORY.get(record["category"], record["category"]))
        slot = waiting.setdefault(address, {"counts": {}, "names": {}, "items": []})
        slot["counts"][rule["id"]] = slot["counts"].get(rule["id"], 0) + 1
        slot["names"][rule["id"]] = rule["description"]
        if len(slot["items"]) < MAX_PENDING:
            slot["items"].append({"rule": rule["id"], "ts": record["ts"], "decision": decision, "score": record["score"], "sender": clean(record["sender"]),
                                  "rcpts": [clean(r) for r in record["rcpts"][:5]], "qid": clean(record["qid"], 25)})
        if (record["qid"], rule["id"]) not in seen:
            seen.add((record["qid"], rule["id"]))
            emit("regles", "alert", now=record["ts"], qid=record["qid"], mid=record["mid"], sender=record["sender"], rcpts=record["rcpts"],
                 detail={"rule": rule["id"], "description": rule["description"], "decision": decision, "spam_score": record["score"]})
    origin = cfg.get("digest_from") or f"quarantaine@{cfg['hostname'] or socket.getfqdn()}"
    report = {"sent": 0, "failed": 0, "waiting": 0}
    for address in list(waiting):
        if now - last.get(address, 0) < GROUPING:
            report["waiting"] += 1
        elif sender(compose(address, waiting[address], origin, cfg.get("digest_base_url") or "", now)):
            report["sent"] += 1
            last[address] = int(now)
            del waiting[address]
        else:
            report["failed"] += 1
    state["last"] = {a: t for a, t in last.items() if now - t < 86400}
    return report


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-rules-notify", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--dry-run", action="store_true", help="affiche les alertes sans les envoyer ni changer l'état")
    args = ap.parse_args(argv)
    try:
        cfg = mailcfg.load_config()
    except mailcfg.MailError as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1
    state = load_state()
    lines = new_lines(state)
    if args.dry_run:
        run(cfg, state, lines, sender=lambda msg: print(msg.as_string()) or True, emit=lambda *a, **k: None)
        return 0
    report = run(cfg, state, lines)
    mailcfg.write_atomic(STATE_FILE, json.dumps(state, ensure_ascii=False), 0o600)
    if any(report.values()):
        print(json.dumps(report))
    return 1 if report["failed"] else 0


if __name__ == "__main__":
    sys.exit(main())
