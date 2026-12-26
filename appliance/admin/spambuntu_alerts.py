#!/usr/bin/env python3
"""Alertes de l'appliance : une par problème, puis un rappel, puis le retour à la normale. Jamais de tempête.

  spambuntu-alerts test       envoie une alerte d'essai par chaque voie configurée (résultat en JSON)
  spambuntu-alerts state      problèmes en cours et derniers envois (JSON)

Appelé chaque minute par « spambuntu-health collect » avec l'état de la machine. Un problème est annoncé quand il est
confirmé (deux passages pour un service, un seul pour un disque), regroupé avec ceux qui arrivent dans la même fenêtre,
retenu pendant les heures calmes sauf s'il est critique. Une notification reste dans une boîte d'envoi tant que chaque voie ne l'a
pas acceptée : le courriel et le webhook sont suivis séparément, l'échec de l'un ne fait pas répéter l'autre.
Si Postfix est arrêté, le courriel part directement vers le serveur de messagerie du destinataire.
"""
from __future__ import annotations

import argparse
import contextlib
import email.charset
import email.header
import email.message
import email.mime.text
import email.utils
import http.client
import ipaddress
import json
import os
import re
import smtplib
import socket
import ssl
import sys
import time
import urllib.parse
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
sys.path[:0] = [str(HERE), str(HERE.parent / "mail"), str(HERE.parent / "config"), str(HERE.parent / "common"), str(HERE.parent / "updater")]
import spambuntu_audit as auditlog  # noqa: E402
import spambuntu_config as config  # noqa: E402
import spambuntu_events as events  # noqa: E402
import spambuntu_health as health  # noqa: E402
import spambuntu_mail as mailcfg  # noqa: E402

STATE = Path("/var/lib/spambuntu/health/alerts.json")
ACCOUNTS_VIEW = Path("/etc/spambuntu/console-accounts.json")
UPDATE_CHECK = Path("/var/lib/spambuntu/update/user/check.json")
BACKUP_STATE = Path("/var/lib/spambuntu/backup/state.json")
RANK = {"info": 0, "warning": 1, "critical": 2}
# Passages consécutifs (une minute chacun) avant de croire à un problème : un redémarrage ou une coupure brève n'alerte personne.
CONFIRM = {"service": 2, "external": 3, "ai": 3, "siem": 10, "memory": 5, "clock": 30}
CLEAR = 2                                               # passages sans le problème avant d'annoncer le retour à la normale
OUTBOX_TTL = 86400
SENDMAIL = "/usr/sbin/sendmail"


def section_module():
    return config.get("alerts")


def load_config() -> dict:
    try:
        return config.load("alerts", secrets_dir=config.SECRETS_DIR)
    except config.ConfigError:
        return section_module().validate({})


# --------------------------------------------------------------------------- évaluation

def hour_total(column: str, now: float) -> tuple:
    """(total de la dernière heure, moyenne horaire des jours précédents ou None s'il y a moins d'un jour d'historique)."""
    assert column in health.COLUMNS
    with health.history_db() as con:
        recent = con.execute(f"SELECT SUM({column}) FROM samples WHERE t > ?", (int(now) - 3600,)).fetchone()[0] or 0
        first, before = con.execute(f"SELECT MIN(t), SUM({column}) FROM samples WHERE t <= ?", (int(now) - 3600,)).fetchone()
    hours = (now - 3600 - first) / 3600 if first else 0
    return int(recent), (before or 0) / hours if hours >= 24 else None


def login_failures(now: float, directory: Path = auditlog.DIRECTORY) -> int:
    """Échecs de connexion de la dernière heure, lus à la fin du journal d'audit."""
    count = 0
    with contextlib.suppress(OSError):
        for line in health.last_lines(directory / (time.strftime("%Y-%m", time.localtime(now)) + ".jsonl"), 2000):
            with contextlib.suppress(ValueError, TypeError, KeyError):
                e = json.loads(line)
                count += now - 3600 <= e["t"] <= now + 60 and e["event"] in ("login.fail", "login.totp_fail", "login.blocked")
    return count


def evaluate(snap: dict, cfg: dict, state: dict, now: float) -> list:
    """Problèmes présents : [{"key", "check", "severity", "title", "detail"}]."""
    out = []

    def add(check, key, severity, title, detail=""):
        out.append({"key": f"{check}:{key}", "check": check, "severity": severity, "title": title, "detail": detail})

    for s in snap.get("services", []):
        if s["state"] == "error":
            add("service", s["unit"], "critical" if s.get("critical") else "warning", f"Service « {s['label']} » arrêté",
                f"{s['detail']}. {s.get('about', '')}".strip(". ") + f" ({s['unit']}).")
        elif s["state"] == "warn" and s.get("timer"):
            add("service", s["unit"], "warning", f"Tâche « {s['label']} » en échec", s["detail"])
    waiting = snap.get("queue", {}).get("waiting", 0)
    if waiting > cfg["queue_max"]:
        add("queue", "length", "warning", f"{waiting} messages en attente de livraison", f"Seuil : {cfg['queue_max']}. Le serveur de destination répond-il ?")
    for d in snap.get("disks", []):
        level = max(d["percent"], d.get("inodes", 0))
        if level >= cfg["disk_percent"]:
            add("disk", d["path"], "critical" if level >= 95 else "warning", f"Le disque de {d['path']} est plein à {level:g} %",
                "Postfix refuse le courrier quand il n'y a plus de place." if d["path"] in ("/", "/var", str(health.SPOOL)) else "")
    if snap.get("memory", {}).get("percent", 0) >= 95:
        add("memory", "ram", "warning", f"Mémoire occupée à {snap['memory']['percent']:g} %", "Ajoutez de la mémoire à la machine, ou réduisez les analyses simultanées.")
    if snap.get("host", {}).get("synced") is False:
        add("clock", "ntp", "warning", "L'horloge n'est pas synchronisée", "La double authentification, les signatures DKIM et les journaux dépendent de l'heure.")
    for s in snap.get("signatures", []):
        if s["age_days"] > cfg["signature_days"]:
            add("signature", s["name"], "warning", f"{s['name']} : signatures vieilles de {s['age_days']:g} jours", "Vérifiez l'accès au serveur de mise à jour des signatures.")
    for c in snap.get("certificates", []):
        if c["days"] is not None and c["days"] < cfg["certificate_days"]:
            add("certificate", c["name"], "critical" if c["days"] <= 3 else "warning",
                f"{c['name']} : certificat {'expiré' if c['days'] < 0 else 'expire dans ' + str(c['days']) + ' jour(s)'}", c["path"])
    for column, limit, title in (("malware", cfg["malware_hour"], "logiciels malveillants arrêtés en une heure"), ("rejected", cfg["rejected_hour"], "messages rejetés en une heure")):
        total, usual = hour_total(column, now)
        if total >= limit and (usual is None or total >= 3 * usual):
            add(column, "peak", "warning", f"{total} {title}", f"Moyenne habituelle : {usual:.0f} par heure." if usual is not None else f"Seuil : {limit}.")
    for e in snap.get("external", []):
        if e["state"] == "error" and not e["key"].startswith("secours:"):
            kind = {"ai": "ai", "siem": "siem", "worker": "worker"}.get(e["key"].split(":")[0], "external")
            add(kind, e["key"], "warning", f"{e['name']} : {e['detail'][:1].lower() + e['detail'][1:]}", str(e["target"]))
    for node in snap.get("nodes", []):                  # nœuds Boîtes appairés : mêmes surveillances, mêmes seuils que la passerelle
        for check, key, severity, title, detail in health.nodes.problems(node, cfg, now):
            add(check, f"node-{node['id']}-{key}", severity, title, detail)
    for p in snap.get("archive", []):                   # surveillance « service » : elle existe aussi dans les réglages déjà enregistrés
        add("service", f"archive-{p['key']}", p["severity"], p["title"], p["detail"])
    for p in snap.get("secours", []):                   # passerelle de secours : relais pris, silence, réglages non recopiés
        add(p["check"], f"secours-{p['key']}", p["severity"], p["title"], p["detail"])
    failures = login_failures(now)
    if failures >= cfg["login_failures"]:
        add("login", "console", "warning", f"{failures} échecs de connexion à la console en une heure", "Détail dans le Journal d'audit. Limitez l'accès à vos réseaux d'administration.")
    backup = health.read_json(BACKUP_STATE, {}) or {}
    if backup.get("ok") is False:
        add("backup", "planned", "warning", "La dernière sauvegarde planifiée a échoué", str(backup.get("message", ""))[:200])
    if state.get("audit_altered"):
        add("audit", "chain", "critical", "Le journal d'audit a été altéré", str(state["audit_altered"])[:200])
    with contextlib.suppress(Exception):                # noqa: BLE001 - une recherche de mise à jour illisible ne doit rien empêcher
        import spambuntu_update as upd
        check = upd.read_check(upd.Config.load())
        if check.get("update_available"):
            latest = check["latest"]
            if latest.get("kind") == "branch":              # une seule alerte, pas une par modification
                add("update", "branch", "info", f"De nouvelles modifications de la branche {latest['branch']} sont disponibles", "Page Mises à jour.")
            else:
                add("update", latest["version"], "info", f"La version {latest['version']} de Spambuntu est disponible", "Page Mises à jour.")
    return [p for p in out if p["check"] in cfg["checks"]]


# --------------------------------------------------------------------------- suivi : confirmation, regroupement, rappels

def in_quiet_hours(cfg: dict, now: float) -> bool:
    if not cfg["quiet"]:
        return False
    current = time.strftime("%H:%M", time.localtime(now))
    start, end = cfg["quiet_start"], cfg["quiet_end"]
    return start <= current < end if start < end else current >= start or current < end


def track(state: dict, current: list, cfg: dict, now: float) -> list:
    """Met à jour les problèmes suivis et renvoie les notifications à envoyer : [{"event", "items"}]. Sans effet extérieur."""
    known, seen = state.setdefault("problems", {}), set()
    changes = state["changes"] = []                     # apparitions et disparitions confirmées, pour le flux « système »
    for p in current:
        seen.add(p["key"])
        entry = known.setdefault(p["key"], {"first": int(now), "count": 0, "notified": 0, "confirmed": False})
        entry.update(p, last=int(now), missing=0, count=entry["count"] + 1)
        if not entry["confirmed"] and entry["count"] >= CONFIRM.get(p["check"], 1):
            entry["confirmed"], entry["confirmed_at"] = True, int(now)
            changes.append(("problem", {k: entry[k] for k in ("key", "severity", "title", "detail")}))
    recovered = state.setdefault("recovered", [])
    for key in [k for k in known if k not in seen]:
        entry = known[key]
        entry["missing"] = entry.get("missing", 0) + 1
        if entry["missing"] < CLEAR and entry["confirmed"]:
            continue
        if entry["confirmed"]:
            changes.append(("recovery", {k: entry[k] for k in ("key", "severity", "title", "detail")}))
            if entry["notified"] and cfg["recovery"]:
                recovered.append({k: entry[k] for k in ("key", "severity", "title", "detail", "first")} | {"end": int(now)})
        del known[key]
    if not (cfg["enabled"] or cfg["webhook"]):
        recovered.clear()
        return []
    level, quiet = RANK[cfg["min_severity"]], in_quiet_hours(cfg, now)
    allowed = lambda p: RANK[p["severity"]] >= level and (not quiet or cfg["quiet_critical"] and p["severity"] == "critical")  # noqa: E731
    out = []
    fresh = [p for p in known.values() if p["confirmed"] and not p["notified"] and allowed(p)]
    urgent = any(p["severity"] == "critical" for p in fresh)
    if fresh and (urgent or now - min(p["confirmed_at"] for p in fresh) >= cfg["group_minutes"] * 60):
        out.append({"event": "problem", "items": sorted(({k: p[k] for k in ("key", "severity", "title", "detail", "first")} for p in fresh), key=lambda p: -RANK[p["severity"]])})
        for p in fresh:
            p["notified"] = int(now)
    if cfg["reminder_hours"]:
        late = [p for p in known.values() if p["confirmed"] and p["notified"] and p["notified"] != int(now) and p["severity"] != "info"
                and now - p["notified"] >= cfg["reminder_hours"] * 3600 and allowed(p)]
        if late:
            out.append({"event": "reminder", "items": [{k: p[k] for k in ("key", "severity", "title", "detail", "first")} for p in late]})
            for p in late:
                p["notified"] = int(now)
    ready = [r for r in recovered if allowed(r) or not quiet]
    if ready:
        out.append({"event": "recovery", "items": ready})
        state["recovered"] = [r for r in recovered if r not in ready]
    return out


# --------------------------------------------------------------------------- messages

EVENTS = {"problem": "Problème", "reminder": "Toujours en cours", "recovery": "Retour à la normale", "test": "Essai"}


def ago(seconds: float) -> str:
    seconds = int(seconds)
    return f"{seconds // 60} minutes" if seconds < 7200 else (f"{seconds // 3600} heures" if seconds < 172800 else f"{seconds // 86400} jours")


def describe(note: dict, host: str, now: float) -> tuple:
    """(titre, texte) d'une notification."""
    names, items = section_module().SEVERITIES, note["items"]
    worst = max((i["severity"] for i in items), key=lambda s: RANK[s], default="info")
    if note["event"] == "test":
        title = "Essai des alertes"
    elif len(items) == 1:
        title = f"{'Retour à la normale' if note['event'] == 'recovery' else ('Rappel' if note['event'] == 'reminder' else names[worst])} : {items[0]['title']}"
    else:
        title = f"{len(items)} {'retours à la normale' if note['event'] == 'recovery' else 'problèmes'}"
    lines = [f"Machine : {host}", ""]
    for i in items:
        if note["event"] == "test":
            lines += [i["title"], i["detail"]]
        elif note["event"] == "recovery":
            lines.append(f"- Terminé : {i['title']} (a duré {ago(i['end'] - i['first'])})")
        else:
            lines.append(f"- {names[i['severity']]} : {i['title']}")
            if i["detail"]:
                lines.append(f"  {i['detail']}")
            lines.append(f"  Depuis le {time.strftime('%d/%m/%Y à %H:%M', time.localtime(i['first']))}.")
    if note["event"] in ("problem", "reminder"):
        lines += ["", "Voir et corriger : console Spambuntu, page Supervision."]
    return title, "\n".join(lines)


def host_name() -> str:
    try:
        return mailcfg.load_config()["hostname"] or socket.gethostname()
    except mailcfg.MailError:
        return socket.gethostname()


def compose(cfg: dict, title: str, text: str, host: str, urgent: bool) -> email.message.Message:
    quoted = email.charset.Charset("utf-8")
    quoted.body_encoding = email.charset.QP                 # lisible tel quel dans un journal ou un vieux client
    msg = email.mime.text.MIMEText(text + "\n\nMessage automatique de Spambuntu. Réglages : console, page Alertes et export.\n", "plain", quoted)
    domain = host if "." in host else f"{host}.localdomain"
    msg["From"] = email.utils.formataddr(("Spambuntu", cfg["sender"] or f"alertes@{domain}"))
    msg["To"] = ", ".join(cfg["recipients"])
    # Header plutôt qu'EmailMessage : celui-ci perd des espaces quand il coupe un objet accentué en plusieurs morceaux.
    msg["Subject"] = email.header.Header(re.sub(r"\s+", " ", f"[Spambuntu] {title}")[:200], "utf-8")
    msg["Date"] = email.utils.formatdate(localtime=True)
    msg["Message-ID"] = email.utils.make_msgid(domain=domain)
    msg["Auto-Submitted"] = "auto-generated"
    msg["X-Auto-Response-Suppress"] = "All"
    if urgent:
        msg["Importance"] = "High"
    return msg


def send_mail(cfg: dict, title: str, text: str, host: str, urgent: bool, postfix_ok: bool) -> str:
    """Envoie le courriel ; renvoie « » ou le motif d'échec."""
    msg = compose(cfg, title, text, host, urgent)
    sender = email.utils.parseaddr(msg["From"])[1]
    if postfix_ok:
        r = health.run([SENDMAIL, "-i", "-f", sender, "--", *cfg["recipients"]], timeout=60, input=msg.as_string())
        return "" if r.returncode == 0 else f"Postfix a refusé le message ({r.stderr.strip()[:120]})"
    # Postfix est arrêté : remise directe au serveur de messagerie de chaque destinataire, s'il est connu.
    try:
        relays = {d["name"]: d["relay"] for d in mailcfg.load_config()["domains"]}
    except mailcfg.MailError:
        relays = {}
    failed = []
    for rcpt in cfg["recipients"]:
        relay = relays.get(rcpt.rsplit("@", 1)[-1])
        if not relay:
            failed.append(f"{rcpt} : Postfix est arrêté et ce domaine n'a pas de serveur connu")
            continue
        server, _, port = relay.partition(":")
        try:
            with smtplib.SMTP(server, int(port or 25), local_hostname=host, timeout=15) as smtp:
                smtp.send_message(msg, sender, [rcpt])
        except (OSError, smtplib.SMTPException) as exc:
            failed.append(f"{rcpt} : {type(exc).__name__}")
    return "" if len(failed) < len(cfg["recipients"]) else "; ".join(failed)[:300]


def webhook_body(cfg: dict, note: dict, title: str, text: str, host: str, now: float) -> bytes:
    worst = max((i["severity"] for i in note["items"]), key=lambda s: RANK[s], default="info")
    kind, stamp = cfg["webhook_format"], time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(now))
    if kind == "custom":
        return section_module().fill(cfg["webhook_template"], {"event": note["event"], "severity": worst, "host": host, "title": title, "text": text, "date": stamp}).encode()
    if kind == "teams":
        color = "Good" if note["event"] in ("recovery", "test") else ("Attention" if worst == "critical" else "Warning")
        body = {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": {
            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": [
                {"type": "TextBlock", "text": f"Spambuntu · {title}", "weight": "Bolder", "size": "Medium", "color": color, "wrap": True},
                {"type": "TextBlock", "text": text.replace("\n", "\n\n"), "wrap": True}]}}]}
    elif kind in ("slack", "mattermost"):
        bold = "*" if kind == "slack" else "**"
        safe = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;") if kind == "slack" else text
        body = {"text": f"{bold}Spambuntu · {title}{bold}\n{safe}"}
    else:
        body = {"source": "spambuntu", "event": note["event"], "severity": worst, "host": host, "title": title, "text": text, "date": stamp,
                "items": [{k: i.get(k) for k in ("key", "severity", "title", "detail")} for i in note["items"]]}
    return json.dumps(body, ensure_ascii=False).encode()


def remote_address(host: str, port: int) -> str:
    """Adresse à joindre, vérifiée puis utilisée telle quelle : une réponse DNS qui change entre-temps n'y peut rien."""
    try:
        found = [i[4][0] for i in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]
        addresses = [ipaddress.ip_address(a.split("%")[0]) for a in found]
    except (OSError, ValueError):
        raise health.HealthError("Nom du serveur introuvable dans le DNS") from None
    addresses = [getattr(a, "ipv4_mapped", None) or a for a in addresses]
    if not found or any(a.is_loopback or a.is_link_local or a.is_unspecified or a.is_multicast for a in addresses):
        raise health.HealthError("Adresse refusée : elle désigne la machine elle-même ou un réseau local de service")
    return found[0]


def send_webhook(url: str, body: bytes, timeout: float = 10, context: ssl.SSLContext | None = None) -> str:
    """POST HTTPS sans redirection, vers une adresse publique ou privée mais jamais la machine elle-même. « » ou motif d'échec."""
    parts = urllib.parse.urlsplit(url)
    host, port = parts.hostname or "", parts.port or 443
    if parts.scheme != "https" or not host:
        return "Adresse invalide"
    conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=context or ssl.create_default_context())
    try:
        address = remote_address(host, port)
        conn._create_connection = lambda _target, *args, **kw: socket.create_connection((address, port), timeout)      # le certificat reste vérifié pour `host`
        conn.request("POST", (parts.path or "/") + (f"?{parts.query}" if parts.query else ""), body,
                     {"Content-Type": "application/json; charset=utf-8", "User-Agent": "Spambuntu"})
        response = conn.getresponse()
        response.read(4096)
        return "" if 200 <= response.status < 300 else f"Le serveur a répondu {response.status}"
    except health.HealthError as exc:
        return str(exc)
    except ssl.SSLCertVerificationError as exc:
        return f"Certificat refusé ({exc.verify_message})"
    except (OSError, http.client.HTTPException) as exc:
        return f"Connexion impossible ({type(exc).__name__})"
    finally:
        conn.close()


def deliver(note: dict, cfg: dict, host: str, now: float, postfix_ok: bool) -> dict:
    """Tente chaque voie encore en attente de `note["channels"]`. Renvoie {voie: motif d'échec ou « »}."""
    title, text = describe(note, host, note.get("at", now))
    results = {}
    for channel in list(note["channels"]):
        if channel == "mail":
            error = send_mail(cfg, title, text, host, any(i["severity"] == "critical" for i in note["items"]) and note["event"] == "problem", postfix_ok) \
                if cfg["recipients"] else ""
        else:
            error = send_webhook(cfg["webhook_url"], webhook_body(cfg, note, title, text, host, note.get("at", now))) if cfg["webhook_url"] else "Aucune adresse enregistrée"
        results[channel] = error
        if not error:
            note["channels"].remove(channel)
    return results


def channels(cfg: dict) -> list:
    return [c for c, on in (("mail", cfg["enabled"]), ("webhook", cfg["webhook"])) if on]


# --------------------------------------------------------------------------- passage de la minuterie

def daily(state: dict, now: float) -> None:
    """Une fois par jour : contrôle de la chaîne d'audit et purge selon la durée de conservation."""
    if now - state.get("daily_at", 0) < 86400:
        return
    state["daily_at"] = int(now)
    with contextlib.suppress(auditlog.AuditError, OSError, KeyError, TypeError, ValueError):
        audit, view = auditlog.Audit(), health.read_json(ACCOUNTS_VIEW, {}) or {}
        audit.prune(int((view.get("policy") or {}).get("audit_months", 24)), now)
        result = audit.verify()
        state["audit_altered"] = "" if result["ok"] else result["errors"][0]["message"]


def run(snapshot: dict, now: float | None = None) -> dict:
    now, cfg = now or time.time(), load_config()
    state = health.read_json(STATE, {}) or {}
    daily(state, now)
    notes = track(state, evaluate(snapshot, cfg, state, now), cfg, now)
    for kind, item in state.pop("changes", []):
        events.emit("system", kind, now=now, detail=item)
    outbox = [n for n in state.get("outbox", []) if now - n["at"] < OUTBOX_TTL]
    outbox += [{**n, "at": int(now), "channels": channels(cfg)} for n in notes]
    postfix_ok = not any(s["unit"] == "postfix.service" and s["state"] != "ok" for s in snapshot.get("services", []))
    host, active = host_name(), set(channels(cfg))
    for note in outbox:
        note["channels"] = [c for c in note["channels"] if c in active]
        results = deliver(note, cfg, host, now, postfix_ok)
        for channel, error in results.items():
            state.setdefault("last", {})[channel] = {"at": int(now), "error": error}
        if not note["channels"]:
            state["sent"] = [{"at": int(now), "event": note["event"], "title": describe(note, host, now)[0], "channels": sorted(results)}, *state.get("sent", [])][:50]
    state["outbox"] = [n for n in outbox if n["channels"]][-50:]
    state["at"] = int(now)
    mailcfg.write_atomic(STATE, json.dumps(state, ensure_ascii=False), 0o600)
    return state


def test_channels() -> dict:
    cfg, now = load_config(), time.time()
    wanted = channels(cfg)
    if not wanted:
        return {"ok": False, "error": "Activez d'abord les alertes par courriel ou le webhook, puis appliquez."}
    note = {"event": "test", "channels": wanted, "at": int(now),
            "items": [{"key": "test", "severity": "info", "title": "Les alertes de Spambuntu arrivent bien ici.", "detail": "Cet essai a été demandé depuis la console.", "first": int(now)}]}
    postfix_ok = health.service_state("postfix.service")["state"] == "ok"
    results = deliver(note, cfg, host_name(), now, postfix_ok)
    return {"ok": True, "results": results, "recipients": cfg["recipients"] if "mail" in results else []}


def view_state() -> dict:
    state = health.read_json(STATE, {}) or {}
    problems = sorted((p for p in state.get("problems", {}).values() if p.get("confirmed")), key=lambda p: (-RANK[p["severity"]], p["first"]))
    return {"ok": True, "at": state.get("at", 0), "problems": problems, "sent": state.get("sent", []), "pending": len(state.get("outbox", [])), "last": state.get("last", {})}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-alerts", description=__doc__.split("\n\n")[0])
    ap.add_argument("cmd", choices=("test", "state"))
    args = ap.parse_args(argv)
    try:
        if os.geteuid() != 0:
            raise health.HealthError("Cette commande doit être exécutée en root")
        result = test_channels() if args.cmd == "test" else view_state()
    except (health.HealthError, config.ConfigError, OSError, ValueError) as exc:
        result = {"ok": False, "error": str(exc)}
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
