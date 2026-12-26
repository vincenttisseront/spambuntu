#!/usr/bin/env python3
"""Courrier du nœud Boîtes : réglages de protection, et passage du courrier interne par la passerelle appairée.

  spambuntu-boxes-flow set < JSON      enregistre les réglages (console) {"internal", "recall", "notify", "guard", "actor", "ip"}
  spambuntu-boxes-flow show            réglages et état
  spambuntu-boxes-flow watch           chaque minute : état du filtrage interne, comptes surveillés, retraits demandés (unité spambuntu-boxes-watch)

Sans ce filtrage, un message entre deux boîtes du nœud est remis tout de suite par Dovecot : personne ne l'analyse. Avec lui, ce que les
utilisateurs envoient (ports 465 et 587, webmail compris) part vers la passerelle quel que soit le destinataire ; elle l'analyse et rend au
nœud ce qui est pour lui. Pas de boucle : seule la soumission est détournée (content_filter de Postfix), jamais ce qui entre par le port 25.
Restent remis directement : les réponses d'absence et les redirections Sieve (issues d'un message déjà passé par la passerelle), et les avis
de non-remise du nœud.

Le détour n'est actif que si la passerelle rend vraiment au nœud le courrier de TOUS ses domaines : elle le dit à chaque annonce. Sinon le
courrier d'un domaine non accordé serait refusé. Passerelle injoignable : le courrier attend dans la file, l'administrateur est prévenu.
"""
from __future__ import annotations

import argparse
import contextlib
import email.message
import email.utils
import json
import os
import re
import smtplib
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
sys.path[:0] = [str(HERE), *(str(HERE.parent / d) for d in ("admin", "common"))]     # exécuté avec python3 -I
import spambuntu_boxes as boxes  # noqa: E402

CONF_PATH = Path("/etc/spambuntu/courrier.json")            # root:spambuntu 0640, repris par la sauvegarde avec /etc/spambuntu
STATUS_NAME = "flow-status.json"                            # dans boxes.STATE_DIR (root) : la console ne fait que le lire
SETTING = "spambuntu_internal_filter"                       # paramètre de main.cf cité par les services de soumission (boxes/configure.sh)
TRANSPORT = "spambuntu-gw:"                                 # transport de master.cf ; destination : default_filter_nexthop = $relayhost
WAIT_ALERT = 15 * 60                                        # courrier interne en attente depuis plus longtemps : l'administrateur est prévenu
MAX_ALLOW = 200
GUARD = {"enabled": False, "hold": False, "recipients_hour": 200, "rejects_hour": 20, "allow": []}
DEFAULTS = {"internal": False, "recall": False, "notify": "", "guard": GUARD}
STATES = {
    "off": "Désactivé", "active": "Actif", "unpaired": "Inactif : ce nœud n'est pas appairé", "refused": "Inactif : la passerelle ne reconnaît plus ce nœud",
    "old": "Inactif : la passerelle ne connaît pas encore cette fonction, mettez-la à jour", "domains": "Inactif : la passerelle ne confie pas à ce nœud tous ses domaines",
}


class FlowError(Exception):
    """Réglage refusé (message destiné à l'administrateur)."""


# --------------------------------------------------------------------------- réglages

def _bool(value, what: str) -> bool:
    if not isinstance(value, bool):
        raise FlowError(f"{what} : oui ou non attendu")
    return value


def _count(value, what: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise FlowError(f"{what} : nombre entier entre {low} et {high}")
    return value


def _allow(value) -> list:
    """Envois en nombre autorisés : compte, jusqu'à quand (0 : sans limite), destinataires par heure au plus (0 : sans plafond)."""
    if not isinstance(value, list) or len(value) > MAX_ALLOW:
        raise FlowError(f"Envois autorisés : {MAX_ALLOW} au plus")
    out = {}
    for item in value:
        if not isinstance(item, dict) or set(item) - {"account", "until", "limit", "note"}:
            raise FlowError("Envoi autorisé mal formé")
        note = item.get("note", "")
        if not isinstance(note, str) or len(note) > 120 or not note.isprintable():
            raise FlowError("Envoi autorisé : motif de 120 caractères au plus")
        account = _account(item.get("account"), "Envoi autorisé")
        out[account] = {"account": account, "until": _count(item.get("until", 0), "Fin de l'autorisation", 0, 1 << 40),
                        "limit": _count(item.get("limit", 0), "Plafond par heure", 0, 1_000_000), "note": note.strip()}
    return list(out.values())


def _account(value, what: str) -> str:
    local, _, domain = value.partition("@") if isinstance(value, str) else ("", "", "")
    if not boxes.LOCAL_RE.fullmatch(local) or len(domain) > 253 or not boxes.DOMAIN_RE.fullmatch(domain):
        raise FlowError(f"{what} : adresse de compte invalide « {str(value)[:60]} »")
    return value.lower()


def validate(raw) -> dict:
    if not isinstance(raw, dict) or set(raw) - set(DEFAULTS):
        raise FlowError("Réglages du courrier illisibles")
    raw = {**DEFAULTS, **raw}
    guard = raw["guard"]
    if not isinstance(guard, dict) or set(guard) - set(GUARD):
        raise FlowError("Réglages de la surveillance illisibles")
    guard = {**GUARD, **guard}
    return {
        "internal": _bool(raw["internal"], "Filtrage du courrier interne"), "recall": _bool(raw["recall"], "Retraits demandés par la passerelle"),
        "notify": _account(raw["notify"], "Compte à prévenir") if raw["notify"] != "" else "",
        "guard": {"enabled": _bool(guard["enabled"], "Surveillance des comptes"), "hold": _bool(guard["hold"], "Mise en attente"),
                  "recipients_hour": _count(guard["recipients_hour"], "Destinataires par heure", 10, 100_000),
                  "rejects_hour": _count(guard["rejects_hour"], "Rejets par heure", 3, 10_000), "allow": _allow(guard["allow"])},
    }


def load(path: Path | None = None) -> dict:
    """Réglages installés. Un fichier abîmé est une erreur : le prendre pour vide couperait la protection sans le dire."""
    try:
        raw = json.loads((path or CONF_PATH).read_text(encoding="utf-8"))
    except FileNotFoundError:
        raw = {}
    except (OSError, ValueError, RecursionError):
        raise FlowError(f"Réglages du courrier illisibles ({path or CONF_PATH})") from None
    return validate(raw)


def store(cfg: dict, group: str | None = "spambuntu") -> None:
    boxes.write_atomic(CONF_PATH, json.dumps(validate(cfg), indent=1, ensure_ascii=False) + "\n", 0o640, group)


def read_state(name: str) -> dict:
    with contextlib.suppress(OSError, ValueError, RecursionError):
        data = json.loads((boxes.STATE_DIR / name).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    return {}


# --------------------------------------------------------------------------- faut-il détourner le courrier interne ?

def decide(domains, settings: dict, link: dict) -> tuple:
    """(état, domaines que la passerelle ne rend pas à ce nœud). `link` : état de la liaison (link-status.json), vide sans appairage. Une passerelle
    muette ne change rien : le courrier attend, il ne redevient pas sans contrôle."""
    if not settings["internal"]:
        return "off", []
    if not link.get("gateway"):
        return "unpaired", []
    if link.get("state") == "refused":
        return "refused", []
    served = link.get("served")
    if not isinstance(served, list):
        return "old", []
    missing = [d for d in domains if d not in served]
    return ("domains", missing) if missing or not domains else ("active", [])


def filter_value(domains) -> str:
    """Valeur de SETTING pour ces domaines. Réglages illisibles : le réglage en place est gardé (None)."""
    return TRANSPORT if decide(domains, load(), read_state("link-status.json"))[0] == "active" else ""


def call(cmd: list, run=None):
    return (run or boxes._run)(cmd)


def current(run=None) -> str | None:
    res = call(["postconf", "-h", SETTING], run)
    return res.stdout.strip() if res.returncode == 0 else None


def requeue(run=None) -> None:
    """Remet dans le circuit les messages déjà destinés à la passerelle (enregistrement FILTER de la file). « hold » n'est pas touchée."""
    res = call(["postsuper", "-r", "ALL", "incoming", "active", "deferred"], run)
    if res.returncode:
        raise FlowError(f"Remise en circuit de la file impossible : {(res.stderr or '').strip()[:200]}")


def refresh(run=None, payload: dict | None = None) -> dict:
    """Met Postfix d'accord avec les réglages et ce que dit la passerelle."""
    domains, link = boxes.load_config()["domains"], read_state("link-status.json")
    state, missing = decide(domains, load(), link)
    wanted, before = TRANSPORT if state == "active" else "", current(run)
    if before is not None and before != wanted:
        for cmd in (["postconf", "-e", f"{SETTING}={wanted}"], ["systemctl", "reload", "postfix"]):
            res = call(cmd, run)
            if res.returncode:
                call(["postconf", "-e", f"{SETTING}={before}"], run)
                raise FlowError(f"Postfix a refusé le changement : {(res.stderr or '').strip()[:200]}")
        if not wanted:
            requeue(run)
        audit("flow.internal", payload, state=state, missing=missing[:20])
    return {"state": state, "missing": missing, "active": state == "active"}


# --------------------------------------------------------------------------- courrier interne en attente

def queue(run=None) -> list:
    res = call(["postqueue", "-j"], run)
    out = []
    for line in (res.stdout or "").splitlines()[:200_000]:
        with contextlib.suppress(ValueError, RecursionError):
            item = json.loads(line)
            if isinstance(item, dict) and isinstance(item.get("recipients"), list):
                out.append(item)
    return out


def waiting(domains, items: list) -> dict:
    """Messages entre boîtes que la passerelle n'a pas encore pris. Une boîte pleine fait aussi attendre un message, mais c'est Dovecot qui le dit."""
    hosted, count, oldest = set(domains), 0, 0
    for item in items:
        if item.get("queue_name") == "hold":
            continue
        for rcpt in item["recipients"]:
            address, reason = (str(rcpt.get(k) or "") for k in ("address", "delay_reason")) if isinstance(rcpt, dict) else ("", "")
            if address.rpartition("@")[2].lower() in hosted and reason and "dovecot-lmtp" not in reason:
                count += 1
                arrival = item.get("arrival_time")
                oldest = min(oldest or arrival, arrival) if isinstance(arrival, int) else oldest
                break
    return {"waiting": count, "oldest": oldest}


def watch(now: float | None = None, run=None, send=None) -> dict:
    now, before = int(now or time.time()), read_state(STATUS_NAME)
    status = refresh(run)
    status |= waiting(boxes.load_config()["domains"], queue(run)) if status["active"] else {"waiting": 0, "oldest": 0}
    late = bool(status["waiting"]) and now - status["oldest"] > WAIT_ALERT
    told = bool(before.get("told"))
    if late and not told:
        told = (send or notify)("La passerelle ne prend plus le courrier",
                                [f"{status['waiting']} message(s) entre boîtes du nœud attendent la passerelle, le plus ancien depuis {(now - status['oldest']) // 60} minutes.",
                                 "Rien n'est perdu : ils partiront dès son retour. Sans elle pendant plusieurs jours, leurs expéditeurs seraient avertis de la non-remise.",
                                 "Vérifiez que la passerelle fonctionne et que son port 25 est joignable depuis le nœud."])
        audit("flow.waiting", None, count=status["waiting"], told=told)
    elif not status["waiting"]:
        told = False
    boxes.write_atomic(boxes.STATE_DIR / STATUS_NAME, json.dumps({**status, "late": late, "told": told, "at": now}, ensure_ascii=False))
    return status


# --------------------------------------------------------------------------- audit, avis à l'administrateur

def audit(event: str, payload: dict | None, **detail) -> None:
    import spambuntu_audit as auditlog
    payload = payload or {}
    with contextlib.suppress(auditlog.AuditError, OSError):
        auditlog.Audit().append(event, str(payload.get("actor") or "systeme"), str(payload.get("ip") or ""), detail)


def notify(subject: str, lines: list, smtp=smtplib.SMTP) -> bool:
    """Courriel au compte choisi dans la console, remis sur place : il arrive même si la passerelle est arrêtée. Faux si rien n'est parti."""
    try:
        to = load()["notify"]
        if not to:
            return False
        message = email.message.EmailMessage()
        message["From"] = f"Spambuntu <spambuntu@{to.rpartition('@')[2]}>"
        message["To"], message["Subject"] = to, "[Spambuntu] " + re.sub(r"\s+", " ", subject)[:150]
        message["Date"], message["Auto-Submitted"] = email.utils.formatdate(localtime=True), "auto-generated"
        message["Message-ID"] = email.utils.make_msgid(domain=to.rpartition("@")[2])
        message.set_content("\n\n".join([*(str(x)[:1000] for x in lines[:50]), "Détail : console du nœud Boîtes, page « Protection »."]) + "\n")
        with smtp("127.0.0.1", 25, local_hostname="localhost", timeout=20) as session:
            session.send_message(message, from_addr="", to_addrs=[to])
        return True
    except (FlowError, OSError, smtplib.SMTPException, ValueError) as exc:
        print(f"Avis à l'administrateur non remis : {type(exc).__name__}", file=sys.stderr)
        return False


# --------------------------------------------------------------------------- demandes de la console

def save(payload: dict, run=None, group: str | None = "spambuntu") -> dict:
    before, cfg = load(), boxes.load_config()
    raw = {k: payload[k] for k in DEFAULTS if k in payload}
    if isinstance(raw.get("guard"), dict):
        raw["guard"] = {**before["guard"], **raw["guard"]}
    new = validate({**before, **raw})
    import spambuntu_boxes_identity as identity
    accounts = {a["address"] for a in identity.load_effective(cfg=cfg)["accounts"]}
    for address, what in ((new["notify"], "Compte à prévenir"), *((a["account"], "Envoi autorisé") for a in new["guard"]["allow"] if a not in before["guard"]["allow"])):
        if address and address not in accounts:
            raise FlowError(f"{what} : {address} n'est pas un compte de ce nœud")
    store(new, group)
    changed = [k for k in ("internal", "recall", "notify") if new[k] != before[k]] + [f"guard.{k}" for k in GUARD if new["guard"][k] != before["guard"][k]]
    audit("config.update", payload, section="courrier", fields=changed)
    status = refresh(run, payload)
    message = "Réglages enregistrés"
    if new["internal"] and not status["active"]:
        message += f". Filtrage du courrier interne : {STATES[status['state']][:1].lower()}{STATES[status['state']][1:]}" + (f" ({', '.join(status['missing'][:5])})" if status["missing"] else "")
    return {"ok": True, "message": message, "status": status}


def paired(group: str | None = "spambuntu") -> None:
    """Premier appairage : les protections que la passerelle apporte sont activées, sauf si l'administrateur a déjà choisi."""
    if not CONF_PATH.exists():
        store({**DEFAULTS, "internal": True, "recall": True}, group)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-boxes-flow", description=__doc__.split("\n\n")[0])
    ap.add_argument("cmd", choices=("set", "show", "watch"))
    cmd = ap.parse_args(argv).cmd
    try:
        if os.geteuid() != 0:
            raise FlowError("Cette commande doit être exécutée en root")
        import spambuntu_audit as auditlog
        if cmd == "set":
            try:
                payload = auditlog.read_stdin()
            except auditlog.AuditError as exc:
                raise FlowError(str(exc)) from None
            result = save(payload)
        elif cmd == "show":
            result = {"ok": True, "settings": load(), "status": read_state(STATUS_NAME)}
        else:
            result = {"ok": True, **watch()}
    except (FlowError, boxes.BoxesError, OSError, subprocess.SubprocessError) as exc:
        result = {"ok": False, "error": str(exc)}
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.modules.setdefault("spambuntu_boxes_flow", sys.modules[__name__])
    sys.exit(main())
