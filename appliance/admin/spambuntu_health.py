#!/usr/bin/env python3
"""Supervision de l'appliance : services, ressources, certificats, signatures, connexions, file d'attente, journaux.

  spambuntu-health status [--fresh]          état complet (JSON) ; --fresh refait les essais de connexion
  spambuntu-health history --hours N         mesures des dernières heures
  spambuntu-health queue                     file d'attente de Postfix, motifs de report
  spambuntu-health queue-act < JSON          {"action": "retry|hold|release|delete", "ids": [...]} ou "domain"
  spambuntu-health queue-flush               relance toute la file
  spambuntu-health restart UNITÉ             redémarre un service de l'appliance
  spambuntu-health logs UNITÉ --lines N      journal récent d'un service
  spambuntu-health reboot | poweroff         redémarre ou arrête la machine
  spambuntu-health diagnostic                archive de diagnostic, sans secret
  spambuntu-health collect                   mesures, puis alertes (minuterie, toutes les minutes)

Exécuté en root (sudo) : la console ne peut lancer que ces sous-commandes, et chaque argument est contrôlé ici. Les services
proposés sont ceux des manifestes d'installation : un nouveau composant apparaît sans rien ajouter dans ce programme.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import ctypes
import io
import json
import os
import platform
import re
import socket
import sqlite3
import struct
import subprocess
import sys
import tarfile
import time
import urllib.parse
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
RELEASE = HERE.parent
sys.path[:0] = [str(HERE), str(RELEASE / "mail"), str(RELEASE / "config"), str(RELEASE / "common")]
import spambuntu_held as admin_held  # noqa: E402
import spambuntu_local as local  # noqa: E402
import spambuntu_logs as maillogs  # noqa: E402
import spambuntu_mail as mailcfg  # noqa: E402
import spambuntu_nodes as nodes  # noqa: E402
import spambuntu_secours as secours  # noqa: E402
import spambuntu_tail as tail  # noqa: E402

sys.modules.setdefault("spambuntu_health", sys.modules[__name__])       # lancé comme programme : spambuntu_alerts doit retrouver ce module-ci

STATE = Path("/var/lib/spambuntu/health")
SPOOL = Path("/var/spool/postfix")
DOWNLOADS = Path("/var/lib/spambuntu/downloads")          # fichiers remis à la console, effacés au bout d'une heure
CLAMAV = Path("/var/lib/clamav")
CONF_DIR = Path("/etc/spambuntu/conf.d")
QID_RE = re.compile(r"[0-9A-Za-z]{6,25}")
UNIT_RE = re.compile(r"[A-Za-z0-9@_.-]{1,80}\.(service|timer|path)")
CLAMAV_CONF = Path("/etc/spambuntu-files/clamav.json")     # écrit par la section « antivirus » : dit si ClamAV doit tourner
UNITS_DIR = Path("/etc/systemd/system")
DOMAIN_RE = re.compile(r"[A-Za-z0-9.-]{1,253}")
MAX_QUEUE, MAX_ACT, MAX_LINES = 1000, 1000, 1000
KEEP_DAYS = 8
ARCHIVE_STATE = Path("/var/lib/spambuntu/archive-admin/state.json")     # tenu par spambuntu-archive tick
EXTERNAL_EVERY = 300

LABELS = {
    "redis-server.service": ("Redis", "Réputation, listes et statistiques du filtre"), "rspamd.service": ("Rspamd", "Moteur d'analyse du courrier"),
    "postfix.service": ("Postfix", "Réception et livraison du courrier"), "spambuntu-ai.service": ("Analyse IA", "Interroge le serveur de modèles"),
    "spambuntu-sandboxd.service": ("Sandbox", "Analyse des pièces jointes"), "spambuntu-sandbox-gw.service": ("Sandbox : workers", "Leur confie les fichiers à ouvrir"),
    "spambuntu-nodes.service": ("Nœuds Boîtes", "Reçoit leur état et leurs destinataires"), "spambuntu-nodes-sync.path": ("Nœuds Boîtes, suivi", "Réagit à leurs annonces"),
    "spambuntu-secours.service": ("Passerelle de secours", "Lui transmet les réglages et reçoit son état"),
    "spambuntu-secours-sync.path": ("Passerelle de secours, suivi", "Réagit à ses annonces"),
    "spambuntu-secours-sync.timer": ("Passerelle de secours, contrôle", "Toutes les minutes"),
    "spambuntu-nodes-sync.timer": ("Nœuds Boîtes, contrôle", "Toutes les cinq minutes"),
    "spambuntu-sandboxd-verdict.service": ("Sandbox : verdicts", "Libère ou garde les messages retenus"), "spambuntu-webui.service": ("Console web", "Cette interface"),
    "spambuntu-portal.service": ("Portail utilisateur", "Espace des destinataires"), "spambuntu-siem.service": ("Export SIEM", "Envoi des événements"),
    "spambuntu-filed.service": ("Analyse des fichiers", "Types, YARA et politique des pièces jointes"),
    "spambuntu-linkd.service": ("Liens et bannières", "Réécriture des messages"), "clamav-daemon.service": ("ClamAV", "Antivirus"),
    "clamav-freshclam.service": ("Signatures ClamAV", "Mise à jour des signatures"), "spambuntu-repd.service": ("Réputation", "Ancienneté des domaines"),
    "unbound.service": ("Unbound", "Résolveur DNS local"), "spambuntu-digest.timer": ("Résumé de quarantaine", "Envoi aux destinataires"),
    "spambuntu-update-check.timer": ("Recherche de mises à jour", "Tous les jours"), "spambuntu-health.timer": ("Supervision", "Mesures et alertes, toutes les minutes"),
    "spambuntu-backup.timer": ("Sauvegarde planifiée", "Selon les réglages"), "spambuntu-auth.timer": ("Authentification", "Contrôle des clés DKIM et du DNS"),
    "spambuntu-dmarc-report.timer": ("Rapports DMARC", "Envoi aux domaines qui en demandent"), "spambuntu-threats.timer": ("Menaces", "Regroupement en campagnes"),
    "spambuntu-directory-check.timer": ("Annuaire", "Synchronisation des destinataires"), "spambuntu-quarantine-purge.timer": ("Purge de la quarantaine", "Selon la durée de conservation"),
    "spambuntu-postfix-dns.service": ("Résolveur de Postfix", "Exécuté au démarrage"),
    "spambuntu-postfix-dns.path": ("Résolveur de Postfix, suivi", "Réagit à un changement de DNS"),
    "spambuntu-clamav.service": ("Choix de l'antivirus", "Exécuté au démarrage"),
    "spambuntu-clamav.timer": ("Choix de l'antivirus, suivi", "Selon la mémoire et les réglages"),
    "spambuntu-groups.path": ("Groupes des règles", "Réagit à une synchronisation de l'annuaire"),
    "spambuntu-links-groups.path": ("Groupes des bannières", "Réagit à une synchronisation de l'annuaire"),
    "spambuntu-reseau.service": ("Réseau", "Remet l'ancien réglage si la machine s'arrête pendant un essai"),
    "spambuntu-local.service": ("Cloisonnement local", "Réserve chaque service interne aux comptes qui en ont besoin"),
    "spambuntu-archive.service": ("Archivage", "Ajoute à l'archive les messages acceptés"), "spambuntu-archive-tick.timer": ("Archivage, suivi", "Trous, ancrage et effacement à échéance"),
    "spambuntu-awareness.timer": ("Exercices de sensibilisation", "Envois prévus et fin des campagnes"),
    "spambuntu-rules-notify.timer": ("Notifications des règles", "Envoi aux personnes désignées par une règle"),
}
CRITICAL = {"postfix.service", "rspamd.service", "redis-server.service"}         # sans eux, le courrier n'est plus filtré ou plus reçu


class HealthError(Exception):
    """Demande refusée ou impossible (message destiné à l'administrateur)."""


def run(cmd: list, timeout: float = 20, **kw) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout, check=False, **kw)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return subprocess.CompletedProcess(cmd, 127, "", str(exc))


def read_json(path: Path, default=None):
    return mailcfg.read_json(Path(path), default)


def section(name: str) -> dict:
    """Réglages d'une section, lus sans dépendre du module qui la fournit ({} si elle n'existe pas)."""
    data = read_json(CONF_DIR / f"{name}.json", {})
    return data if isinstance(data, dict) else {}


# --------------------------------------------------------------------------- services

def manifest_units(release: Path = RELEASE) -> list:
    """Unités « enable » des manifestes de la passerelle, sans doublon, dans l'ordre."""
    units = []
    for path in sorted((release / "manifest.d").glob("*.conf")):
        lines = [line.split() for line in path.read_text(encoding="utf-8").splitlines()]
        if ["role", "gateway"] not in lines:
            continue
        units += [line[1] for line in lines if len(line) == 2 and line[0] == "enable" and line[1] not in units]
    # ClamAV est piloté par ses réglages plutôt que par un manifeste.
    return units + [u for u in ("clamav-daemon.service", "clamav-freshclam.service") if CLAMAV_CONF.is_file() and u not in units]


def switched_off(unit: str) -> bool:
    """Service arrêté parce que sa fonction est désactivée : ce n'est pas une panne."""
    if unit == "spambuntu-siem.service":
        return not section("siem").get("enabled")
    if unit.startswith("clamav-"):
        clamav = read_json(CLAMAV_CONF, {}) or {}
        return not clamav.get("enabled") or unit == "clamav-freshclam.service" and not clamav.get("updates", True)
    return False


def runs_once(unit: str, info: dict) -> bool:
    """Tâche de démarrage (Type=oneshot) : une fois faite, elle n'est plus active, et c'est normal."""
    kind = info.get("Type", "")
    if not kind and unit.endswith(".service"):
        with contextlib.suppress(OSError):
            kind = "".join(re.findall(r"^Type=(\S+)", (UNITS_DIR / unit).read_text(encoding="utf-8"), re.M)[-1:])
    return kind == "oneshot"


def show(unit: str) -> dict:
    wanted = "Type,LoadState,ActiveState,SubState,MainPID,NRestarts,ActiveEnterTimestamp,Result,MemoryCurrent,Description,ConditionResult,Triggers,LastTriggerUSec"
    r = run(["systemctl", "show", f"--property={wanted}", unit])
    return dict(line.split("=", 1) for line in r.stdout.splitlines() if "=" in line)


def process_memory(pid: int) -> int:
    """Mémoire résidente d'un processus et de ses enfants, en octets (quand systemd ne la compte pas)."""
    children, total, todo = {}, 0, [pid]
    for stat in Path("/proc").glob("[0-9]*/stat"):
        with contextlib.suppress(OSError, ValueError, IndexError):
            fields = stat.read_text().rsplit(")", 1)[1].split()
            children.setdefault(int(fields[1]), []).append(int(stat.parent.name))
    while todo:
        current = todo.pop()
        todo += children.get(current, [])
        with contextlib.suppress(OSError, ValueError, IndexError):
            total += int(Path(f"/proc/{current}/statm").read_text().split()[1]) * os.sysconf("SC_PAGE_SIZE")
    return total


def service_state(unit: str) -> dict:
    info = show(unit)
    active, load = info.get("ActiveState", ""), info.get("LoadState", "")
    label, detail = LABELS.get(unit, (info.get("Description") or unit, ""))
    out = {"unit": unit, "label": label, "about": detail, "active": active, "critical": unit in CRITICAL, "timer": unit.endswith((".timer", ".path")),
           "since": info.get("ActiveEnterTimestamp", ""), "restarts": int(info["NRestarts"]) if info.get("NRestarts", "").isdigit() else 0, "memory": 0}
    if unit == local.UNIT and load != "not-found":                       # les règles elles-mêmes comptent, pas l'unité qui les a posées
        out.update(local.status(), timer=True)
    elif load == "not-found":
        out.update(state="error", detail="Service introuvable : relancez l'installation de cette version")
    elif switched_off(unit):
        out.update(state="off", detail="Fonction désactivée dans les réglages")
    elif active == "active":
        pid = int(info["MainPID"]) if info.get("MainPID", "").isdigit() else 0
        memory = info.get("MemoryCurrent", "")
        out.update(state="ok", detail="", memory=int(memory) if memory.isdigit() and int(memory) < 2 ** 60 else (process_memory(pid) if pid > 1 else 0))
        triggered = info.get("Triggers", "")
        if out["timer"] and triggered.endswith(".service"):
            result = show(triggered.split()[0]).get("Result", "success")
            if result not in ("", "success"):
                out.update(state="warn", detail=f"La dernière exécution a échoué ({result})")
    elif active in ("activating", "reloading"):
        out.update(state="warn", detail="Démarrage en cours")
    elif runs_once(unit, info) and active == "inactive" and info.get("Result", "success") in ("", "success"):
        out.update(state="ok", detail="Exécuté au démarrage", timer=True)
    elif info.get("ConditionResult") == "no":
        out.update(state="off", detail="Fonction non configurée")
    else:
        reason = info.get("Result", "")
        out.update(state="error", detail="Arrêté" + (f" ({reason})" if reason not in ("", "success") else ""))
    return out


def services() -> list:
    units = manifest_units()
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        return list(pool.map(service_state, units))


def known_unit(unit: str) -> str:
    if not UNIT_RE.fullmatch(unit or "") or unit not in manifest_units():
        raise HealthError("Service inconnu de l'appliance")
    return unit


def restart(unit: str) -> dict:
    """Redémarre un service. La console, elle, se relance après avoir répondu."""
    known_unit(unit)
    if switched_off(unit):
        raise HealthError("Cette fonction est désactivée : activez-la dans ses réglages, le service démarrera")
    if unit == "spambuntu-webui.service":
        subprocess.Popen(["/bin/sh", "-c", "sleep 1; exec systemctl restart --no-block spambuntu-webui.service"], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        return {"ok": True, "message": "La console redémarre : cette page répondra de nouveau dans quelques secondes"}
    r = run(["systemctl", "restart", unit], timeout=90)
    if r.returncode:
        raise HealthError(f"Le redémarrage a échoué : {(r.stderr or r.stdout).strip()[:300] or 'voir le journal du service'}")
    return {"ok": True, "message": f"{LABELS.get(unit, (unit,))[0]} : redémarré"}


# --------------------------------------------------------------------------- machine

def cpu_times() -> tuple:
    """(temps occupé, temps total) depuis le démarrage."""
    with contextlib.suppress(OSError, ValueError, IndexError):
        values = [int(v) for v in Path("/proc/stat").read_text().splitlines()[0].split()[1:9]]
        return sum(values) - values[3] - values[4], sum(values)
    return 0, 0


def cpu_percent(before: tuple, after: tuple) -> float:
    total = after[1] - before[1]
    return round(max(0.0, min(100.0, 100 * (after[0] - before[0]) / total)), 1) if total > 0 else 0.0


def memory() -> dict:
    info = {}
    with contextlib.suppress(OSError):
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, _, value = line.partition(":")
            with contextlib.suppress(ValueError, IndexError):
                info[key] = int(value.split()[0]) * 1024
    total, free = info.get("MemTotal", 0), info.get("MemAvailable", 0)
    swap = info.get("SwapTotal", 0)
    return {"total": total, "used": total - free, "percent": round(100 * (total - free) / total, 1) if total else 0,
            "swap_total": swap, "swap_used": swap - info.get("SwapFree", 0)}


def disks(paths=("/", "/var", "/var/log", "/var/lib/spambuntu", str(SPOOL), "/boot")) -> list:
    out, seen = [], set()
    for path in paths:
        with contextlib.suppress(OSError):
            device = os.stat(path).st_dev
            if device in seen:
                continue
            seen.add(device)
            st = os.statvfs(path)
            total, free = st.f_blocks * st.f_frsize, st.f_bavail * st.f_frsize
            if total:
                used = total - st.f_bfree * st.f_frsize
                out.append({"path": path, "total": total, "free": free, "percent": round(100 * used / (used + free), 1) if used + free else 0,
                            "inodes": round(100 * (st.f_files - st.f_ffree) / st.f_files, 1) if st.f_files else 0})
    return out


def clock_synchronized():
    """Vrai si le noyau suit une source de temps (chrony, systemd-timesyncd), None si on ne peut pas le savoir."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        code = libc.adjtimex(ctypes.create_string_buffer(512))
        return None if code < 0 else code != 5                          # 5 : TIME_ERROR, horloge non synchronisée
    except (OSError, AttributeError):
        return None


def machine() -> dict:
    uptime, release = 0, ""
    with contextlib.suppress(OSError, ValueError, IndexError):
        uptime = int(float(Path("/proc/uptime").read_text().split()[0]))
    with contextlib.suppress(OSError):
        release = next((line.split("=", 1)[1].strip('"') for line in Path("/etc/os-release").read_text().splitlines() if line.startswith("PRETTY_NAME=")), "")
    version = (RELEASE / "VERSION").read_text().strip() if (RELEASE / "VERSION").is_file() else "dev"
    return {"hostname": socket.gethostname(), "uptime": uptime, "os": release, "kernel": platform.release(), "cpus": os.cpu_count() or 1, "version": version,
            "load": [round(x, 2) for x in os.getloadavg()], "synced": clock_synchronized(), "timezone": time.strftime("%Z"),
            "reboot_required": Path("/run/reboot-required").exists()}


# --------------------------------------------------------------------------- certificats et signatures

def certificates() -> list:
    paths = []
    with contextlib.suppress(OSError):
        found = re.search(r"--certfile=(\S+)", Path("/etc/spambuntu/webui.env").read_text(encoding="utf-8"))
        paths.append(("Console web", found.group(1) if found else "/etc/spambuntu/tls/console.crt"))
    smtp = run(["postconf", "-h", "smtpd_tls_cert_file"]).stdout.strip()
    smtp = smtp or run(["postconf", "-h", "smtpd_tls_chain_files"]).stdout.split(",")[0].strip()
    paths += [("Réception du courrier (STARTTLS)", smtp), ("Portail utilisateur", "/etc/spambuntu-portal/portal.crt"),
              ("Export SIEM (certificat client)", "/etc/spambuntu/siem/client.crt")]
    return certificate_states(paths)


def certificate_states(paths: list) -> list:
    """Échéance de chaque certificat de [(nom, chemin)] qui existe."""
    out = []
    for name, path in paths:
        if not path or not Path(path).is_file():
            continue
        r = run(["openssl", "x509", "-noout", "-enddate", "-subject", "-issuer", "-nameopt", "RFC2253", "-in", path])
        end = re.search(r"notAfter=(.+)", r.stdout)
        item = {"name": name, "path": path, "expires": 0, "days": None, "subject": "", "self_signed": False, "state": "error", "detail": "Certificat illisible"}
        if end:
            with contextlib.suppress(ValueError):
                item["expires"] = int(time.mktime(time.strptime(end.group(1).strip().replace(" GMT", ""), "%b %d %H:%M:%S %Y")) - time.timezone)
                item["days"] = int((item["expires"] - time.time()) // 86400)
                subject, issuer = (re.search(rf"^{k}=\s*(.*)$", r.stdout, re.M) for k in ("subject", "issuer"))
                item["subject"] = subject.group(1)[:120] if subject else ""
                item["self_signed"] = bool(subject and issuer and subject.group(1) == issuer.group(1))
                item["state"] = "error" if item["days"] < 0 else ("warn" if item["days"] < 21 else "ok")
                item["detail"] = f"Expiré depuis {-item['days']} jour(s)" if item["days"] < 0 else f"Expire dans {item['days']} jours"
        out.append(item)
    return out


def signatures() -> list:
    """Âge des signatures antivirus (date de fabrication de la base, sinon date du fichier)."""
    newest = 0.0
    with contextlib.suppress(OSError):
        for path in CLAMAV.iterdir():
            if path.suffix not in (".cvd", ".cld", ".hdb", ".ndb") or path.name.startswith(("main.", "bytecode.")):
                continue
            stamp = path.stat().st_mtime
            if path.suffix in (".cvd", ".cld"):
                with open(path, "rb") as fh, contextlib.suppress(ValueError):
                    fields = fh.read(512).decode("latin-1").split(":")          # ClamAV-VDB:15 Dec 2026 09-36 -0500:…:horodatage
                    stamp = int(fields[8].split()[0]) if len(fields) > 8 and fields[8].split() and fields[8].split()[0].isdigit() else stamp
            newest = max(newest, stamp)
    if not newest:
        return []
    age = max(0.0, (time.time() - newest) / 86400)
    return [{"name": "Antivirus ClamAV", "updated": int(newest), "age_days": round(age, 1)}]


# --------------------------------------------------------------------------- connexions aux services externes

def tcp_check(host: str, port: int, timeout: float = 4) -> tuple:
    start = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout):
            return "ok", "Répond", int((time.monotonic() - start) * 1000)
    except socket.gaierror:
        return "error", "Nom introuvable dans le DNS", 0
    except (TimeoutError, OSError) as exc:
        return "error", "Pas de réponse" if isinstance(exc, TimeoutError) else (exc.strerror or "Connexion impossible"), 0


def dns_check(server: str, timeout: float = 3) -> tuple:
    """Une question réelle au résolveur (NS de la racine)."""
    start = time.monotonic()
    ident = os.urandom(2)
    query = ident + struct.pack(">HHHHH", 0x0100, 1, 0, 0, 0) + b"\x00" + struct.pack(">HH", 2, 1)
    try:
        with socket.socket(socket.AF_INET6 if ":" in server else socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.connect((server, 53))
            s.send(query)
            reply = s.recv(4096)
        code = reply[3] & 15 if len(reply) > 3 and reply[:2] == ident else 15
        ms = int((time.monotonic() - start) * 1000)
        return ("ok", "Répond", ms) if code in (0, 3) else ("error", f"Refuse les questions (code {code})", ms)
    except OSError as exc:
        return "error", "Pas de réponse" if isinstance(exc, TimeoutError) else (exc.strerror or "injoignable"), 0


def external_targets() -> list:
    """[(clé, nom, cible affichée, fonction de contrôle)] d'après la configuration active."""
    out = []
    try:
        cfg = mailcfg.load_config()
    except mailcfg.MailError:
        cfg = {"domains": []}
    relays = {}
    for d in cfg["domains"]:
        relays.setdefault(d["relay"], []).append(d["name"])
    for relay, names in sorted(relays.items())[:20]:
        host, _, port = relay.partition(":")
        out.append((f"relay:{relay}", f"Serveur de messagerie ({names[0]}{f' et {len(names) - 1} autre(s)' if len(names) > 1 else ''})", relay,
                    lambda h=host, p=int(port or 25): tcp_check(h, p)))
    with contextlib.suppress(OSError):
        servers = re.findall(r"^\s*nameserver\s+(\S+)", Path("/etc/resolv.conf").read_text(), re.M)
        for server in servers[:3]:
            out.append((f"dns:{server}", "Résolveur DNS", server, lambda s=server.split("%")[0]: dns_check(s)))
    ai = read_json(Path("/etc/spambuntu-ai/ai.json"), {}) or {}
    if ai.get("mode", "off") != "off" and ai.get("endpoint"):
        url = urllib.parse.urlsplit(str(ai["endpoint"]))
        if url.hostname:
            out.append(("ai", "Serveur d'analyse IA", url.netloc, lambda h=url.hostname, p=url.port or (443 if url.scheme == "https" else 80): ai_check(h, p)))
    siem = section("siem")
    if siem.get("enabled") and siem.get("host"):
        out.append(("siem", "SIEM", f"{siem['host']}:{siem.get('port')}", siem_check))
    return out


def ai_check(host: str, port: int) -> tuple:
    state = read_json(Path("/var/lib/spambuntu/ai/state.json"), {}) or {}
    if float(state.get("open_until", 0) or 0) > time.time():
        return "error", "Les dernières analyses ont échoué : l'IA est mise en pause quelques minutes", 0
    return tcp_check(host, port)


def siem_check() -> tuple:
    state = read_json(Path("/var/lib/spambuntu/siem/status.json"), {}) or {}
    if state.get("connected"):
        return "ok", f"Connecté, {state.get('sent', 0)} événement(s) envoyé(s)", 0
    return ("error", str(state.get("error") or "Pas encore connecté")[:200], 0) if state else ("warn", "Pas encore démarré", 0)


def sandbox_worker(runner=run) -> list:
    """Dernier signe de vie des workers de détonation (spambuntu-sandboxctl lit la file sous le compte du sandbox). Détonation
    désactivée : la passerelle ne les écoute pas, leur silence est normal."""
    cfg = section("sandbox")
    if not cfg.get("detonation") or cfg.get("mode") not in ("monitor", "enforce"):
        return []
    try:
        data = json.loads(runner(["/usr/local/sbin/spambuntu-sandboxctl", "workers"]).stdout)
        workers = [w for w in data["workers"] if not w["revoked"]][:20]
    except (ValueError, KeyError, TypeError):
        return []
    out = []
    for w in workers:
        silent, late = time.time() - w["last_seen"], w.get("update") == "failed"
        out.append({"key": f"worker:{w['id']}", "name": "Worker du sandbox", "target": str(w["name"])[:60], "ms": 0, "at": int(time.time()),
                    "state": ("warn" if late else "ok") if silent < 300 else "error",
                    "detail": f"Mise à jour en échec : {str(w.get('update_message', ''))[:160]}" if late and silent < 300 else "Actif" if silent < 300 else (f"Muet depuis {int(silent // 60)} minutes" if w["last_seen"] else "Jamais vu")})
    return out


def external() -> list:
    targets = external_targets()
    linked = sandbox_worker() + nodes.connections() + secours.connections()
    if not targets:
        return linked

    def check(item):
        key, name, target, probe = item
        state, detail, ms = probe()
        return {"key": key, "name": name, "target": target, "state": state, "detail": detail, "ms": ms, "at": int(time.time())}
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        return list(pool.map(check, targets)) + linked


# --------------------------------------------------------------------------- file d'attente de Postfix

def held_by_admin() -> set:
    """Messages retenus depuis cette page. La file « hold » contient aussi la quarantaine, qui a sa propre page et ses propres droits."""
    return admin_held.ids(STATE / "held.json")


def queue_counts() -> dict:
    """Taille des files, comptée dans les répertoires : rapide même avec des milliers de messages."""
    counts, oldest = {}, 0.0
    for name in ("incoming", "active", "deferred", "hold"):
        counts[name] = 0
        for base, _, files in os.walk(SPOOL / name):
            counts[name] += len(files)
            for f in files if name == "deferred" and counts[name] <= 5000 else ():
                with contextlib.suppress(OSError):
                    stamp = os.stat(os.path.join(base, f)).st_ctime
                    oldest = min(oldest or stamp, stamp)
    counts["quarantine"] = max(0, counts.pop("hold") - len(held_by_admin()))
    return {**counts, "waiting": counts["incoming"] + counts["active"] + counts["deferred"], "oldest": int(oldest)}


def reason_group(text: str) -> str:
    """Motif de report sans ses détails variables, pour regrouper les messages."""
    text = re.sub(r"\[[^\]]*\](:\d+)?", "", text or "")
    text = re.sub(r"\b[0-9A-F]{8,}\b|<[^>]*>|\(in reply to [^)]*\)", "", text)
    text = re.sub(r"^(host|connect to|lost connection with|conversation with)\s+\S+?(?=:|\s)", r"\1 …", text)
    return re.sub(r"\s+", " ", text).strip(" :")[:160] or "En cours de livraison"


def queue_messages(limit: int = MAX_QUEUE) -> tuple:
    """(messages en attente hors quarantaine, liste incomplète ?) d'après « postqueue -j »."""
    admin, out = held_by_admin(), []
    try:
        proc = subprocess.Popen(["postqueue", "-j"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
    except OSError as exc:
        raise HealthError(f"File d'attente illisible : {exc.strerror}") from None
    truncated = False
    with proc:
        for line in proc.stdout:
            try:
                m = json.loads(line)
                ident, where = m["queue_id"], m["queue_name"]
            except (ValueError, KeyError, TypeError):
                continue
            if not QID_RE.fullmatch(ident) or where == "hold" and ident not in admin:
                continue
            if len(out) >= limit:
                truncated = True
                proc.kill()
                break
            recipients = [{"address": str(r.get("address", ""))[:254], "reason": str(r.get("delay_reason", ""))[:300]} for r in m.get("recipients", [])[:50]]
            reasons = [r["reason"] for r in recipients if r["reason"]]
            out.append({"id": ident, "queue": where, "arrived": int(m.get("arrival_time", 0)), "size": int(m.get("message_size", 0)),
                        "sender": str(m.get("sender", ""))[:254], "recipients": recipients, "count": len(m.get("recipients", [])),
                        "domains": sorted({r["address"].rsplit("@", 1)[-1].lower() for r in recipients if "@" in r["address"]}),
                        "reason": reasons[0] if reasons else "", "group": reason_group(reasons[0]) if reasons else ""})
    out.sort(key=lambda m: m["arrived"])
    return out, truncated


def queue() -> dict:
    messages, truncated = queue_messages()
    domains, reasons = {}, {}
    for m in messages:
        for d in m["domains"]:
            domains[d] = domains.get(d, 0) + 1
        if m["group"]:
            reasons[m["group"]] = reasons.get(m["group"], 0) + 1
    top = lambda x: [{"name": k, "count": v} for k, v in sorted(x.items(), key=lambda i: -i[1])[:10]]  # noqa: E731
    return {"ok": True, "messages": messages, "truncated": truncated, "domains": top(domains), "reasons": top(reasons), "counts": queue_counts()}


def queue_act(payload: dict) -> dict:
    """Agit sur des messages en attente. Un message en quarantaine n'est jamais touché ici."""
    action, ids, domain = payload.get("action"), payload.get("ids"), payload.get("domain")
    if action not in ("retry", "hold", "release", "delete"):
        raise HealthError("Action inconnue")
    everything, _ = queue_messages(20000)
    if domain is not None:
        if not isinstance(domain, str) or not DOMAIN_RE.fullmatch(domain):
            raise HealthError("Domaine invalide")
        chosen = [m for m in everything if m["domains"] == [domain.lower()]]
        shared = sum(1 for m in everything if domain.lower() in m["domains"] and len(m["domains"]) > 1)
    else:
        if not isinstance(ids, list) or not 0 < len(ids) <= MAX_ACT or not all(isinstance(i, str) and QID_RE.fullmatch(i) for i in ids):
            raise HealthError("Sélectionnez au moins un message")
        chosen, shared = [m for m in everything if m["id"] in set(ids)], 0
    if action == "release":
        chosen = [m for m in chosen if m["queue"] == "hold"]
    elif action in ("hold", "retry"):
        chosen = [m for m in chosen if m["queue"] != "hold"]
    chosen = chosen[:MAX_ACT]
    if not chosen:
        raise HealthError("Aucun message concerné : ils ont sans doute été livrés entre-temps")
    names = [m["id"] for m in chosen]
    if action == "retry":
        if len(names) > 50:
            r = run(["postqueue", "-f"])
        else:
            r = next((x for x in (run(["postqueue", "-i", i]) for i in names) if x.returncode), subprocess.CompletedProcess([], 0, "", ""))
    else:
        admin = held_by_admin()
        # Inscrits avant l'opération : un message retenu ici ne doit jamais apparaître, même un instant, dans la quarantaine d'un utilisateur.
        if action == "hold":
            mailcfg.write_atomic(STATE / "held.json", json.dumps(sorted(admin | set(names))), 0o600)
        r = run(["postsuper", {"hold": "-h", "release": "-H", "delete": "-d"}[action], "-"], input="\n".join(names) + "\n", timeout=60)
        if action != "hold" and not r.returncode:
            mailcfg.write_atomic(STATE / "held.json", json.dumps(sorted(admin - set(names))), 0o600)
    if r.returncode:
        raise HealthError(f"Postfix a refusé : {(r.stderr or r.stdout).strip()[:200]}")
    verb = {"retry": "relancé(s)", "hold": "retenu(s)", "release": "relâché(s)", "delete": "supprimé(s)"}[action]
    extra = f". {shared} message(s) adressé(s) aussi à d'autres domaines n'ont pas été touchés." if shared else ""
    return {"ok": True, "count": len(names), "ids": names[:100], "message": f"{len(names)} message(s) {verb}{extra}"}


def queue_flush() -> dict:
    r = run(["postqueue", "-f"])
    if r.returncode:
        raise HealthError(f"Postfix a refusé : {r.stderr.strip()[:200]}")
    return {"ok": True, "message": "Toute la file d'attente est relancée"}


# --------------------------------------------------------------------------- journaux et diagnostic

REDACT = (
    (re.compile(r"[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"), "[jeton masqué]"),                                  # liens personnels signés
    (re.compile(r"\bspb_[A-Za-z0-9_-]{10,}"), "[jeton masqué]"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9+/=._-]{8,}"), r"\1 [masqué]"),
    (re.compile(r"(?i)([\"']?\b\w*(?:passw(?:or)?d|passphrase|secret|token|api_?key|authorization)\w*[\"']?\s*[=:]\s*)[\"']?[^\s\"',;}]+"), r"\1[masqué]"),
    (re.compile(r"(https?://[^\s/:@]+:)[^\s/@]+@"), r"\1[masqué]@"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE\sKEY-----.*?(?:-----END [A-Z ]*PRIVATE\sKEY-----|\Z)", re.S), "[clé privée masquée]"),
)
FILES = {"rspamd.service": ("/var/log/rspamd/rspamd.log",), "postfix.service": ("/var/log/mail.log",), "redis-server.service": ("/var/log/redis/redis-server.log",),
         "clamav-daemon.service": ("/var/log/clamav/clamav.log",), "clamav-freshclam.service": ("/var/log/clamav/freshclam.log",)}


def redact(text: str) -> str:
    for pattern, replacement in REDACT:
        text = pattern.sub(replacement, text)
    return text


def last_lines(path: Path, lines: int) -> list:
    with open(path, "rb") as fh:
        size = fh.seek(0, 2)
        fh.seek(max(0, size - lines * 600))
        return fh.read().decode("utf-8", "replace").splitlines()[-lines:]


def logs(unit: str, lines: int = 200) -> dict:
    """Journal récent d'un service : journald, sinon son fichier. Les jetons et mots de passe sont masqués."""
    known_unit(unit)
    unit = re.sub(r"\.(timer|path)$", ".service", unit)
    lines = max(10, min(lines, MAX_LINES))
    r = run(["journalctl", "-u", unit, "-n", str(lines), "--no-pager", "-o", "short-iso", "-q"])
    found, source = [x for x in r.stdout.splitlines() if x.strip()] if r.returncode == 0 else [], "journal du système"
    if unit in ("rspamd.service", "postfix.service") or not found:               # ces deux-là écrivent l'essentiel dans leur propre fichier
        for name in (*FILES.get(unit, ()), *sorted(str(p) for p in Path("/var/log").glob(f"*/{unit}.log"))):
            with contextlib.suppress(OSError):
                content = last_lines(Path(name), lines)
                if content:
                    found, source = content, name
                    break
    return {"ok": True, "unit": unit, "source": source, "lines": [redact(x)[:2000] for x in found]}


def publish(name: str, data: bytes) -> dict:
    """Dépose un fichier que la console pourra lire (et elle seule), effacé au bout d'une heure."""
    import grp
    DOWNLOADS.mkdir(parents=True, exist_ok=True)
    path = DOWNLOADS / name
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        with contextlib.suppress(KeyError, OSError):
            os.fchown(fh.fileno(), 0, grp.getgrnam("spambuntu").gr_gid)
    return {"ok": True, "file": name, "size": len(data)}


def purge_downloads(max_age: float = 3600) -> None:
    with contextlib.suppress(OSError):
        for path in DOWNLOADS.iterdir():
            with contextlib.suppress(OSError):
                if time.time() - path.lstat().st_mtime > max_age:
                    path.unlink()


def diagnostic() -> dict:
    """Archive destinée au support : état, versions, réglages publics, journaux. Aucun fichier de secret n'est ouvert."""
    texts = {"etat.json": json.dumps(status(fresh=True), indent=2, ensure_ascii=False)}
    commands = {
        "postfix/reglages.txt": ["postconf", "-n"], "postfix/services.txt": ["postconf", "-M"], "postfix/controle.txt": ["postfix", "check"],
        "rspamd/controle.txt": ["rspamadm", "configtest"], "systeme/disques.txt": ["df", "-h"], "systeme/memoire.txt": ["free", "-m"],
        "systeme/ports.txt": ["ss", "-lntu"], "systeme/adresses.txt": ["ip", "-brief", "address"], "systeme/routes.txt": ["ip", "route"],
        "systeme/processus.txt": ["ps", "-eo", "pid,user,rss,pcpu,etime,comm", "--sort=-rss"],
        "systeme/paquets.txt": ["dpkg-query", "-W", "-f", "${Package} ${Version}\\n", "postfix", "rspamd", "redis-server", "clamav", "python3", "python3-flask", "gunicorn"],
        "systeme/evenements-noyau.txt": ["journalctl", "-k", "-p", "warning", "-n", "200", "--no-pager"],
    }
    for name, cmd in commands.items():
        r = run(cmd, timeout=30)
        texts[name] = (r.stdout + r.stderr)[:500000]
    sources = [Path("/etc/spambuntu/mail.json"), Path("/etc/spambuntu/update.conf"), Path("/etc/spambuntu/webui.env"), Path("/etc/spambuntu-ai/ai.json"),
               Path("/etc/spambuntu-sandbox/sandbox.json"), *sorted(CONF_DIR.glob("*.json")), Path("/var/lib/spambuntu/update/status.json")]
    for path in sources:
        with contextlib.suppress(OSError):
            texts[f"reglages/{path.name}"] = path.read_text(encoding="utf-8", errors="replace")[:1000000]
    for unit in manifest_units():
        if unit.endswith(".service"):
            texts[f"journaux/{unit}.txt"] = "\n".join(logs(unit, 400)["lines"])
    texts["LISEZ-MOI.txt"] = ("Diagnostic Spambuntu. Mots de passe, clés et jetons ne sont pas inclus ou sont masqués.\n"
                              "Les réglages et les journaux contiennent des adresses de messagerie et des noms de serveurs : transmettez ce fichier avec précaution.\n")
    buffer, stamp = io.BytesIO(), time.strftime("%Y%m%d-%H%M%S")
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, text in sorted(texts.items()):
            data = redact(text).encode("utf-8")
            info = tarfile.TarInfo(f"diagnostic-{stamp}/{name}")
            info.size, info.mtime, info.mode = len(data), int(time.time()), 0o600
            tar.addfile(info, io.BytesIO(data))
    return publish(f"diagnostic-{stamp}.tar.gz", buffer.getvalue())


# --------------------------------------------------------------------------- mesures et historique

COLUMNS = ("cpu", "mem", "disk", "load", "queue", "messages", "rejected", "malware")


@contextlib.contextmanager
def history_db():
    STATE.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(STATE / "history.db", timeout=20)
    try:
        con.execute(f"CREATE TABLE IF NOT EXISTS samples(t INTEGER PRIMARY KEY, {', '.join(f'{c} REAL' for c in COLUMNS)})")
        with con:
            yield con
    finally:
        con.close()


def history(hours: int) -> dict:
    """Moyennes (ou sommes, pour le courrier) par intervalle : 5 minutes sur un jour, une demi-heure sur une semaine."""
    hours = max(1, min(hours, KEEP_DAYS * 24))
    step = 300 if hours <= 24 else 1800
    end = int(time.time()) // step * step + step
    start = end - hours * 3600
    sums = {"messages", "rejected", "malware"}
    select = ", ".join(f"{'SUM' if c in sums else 'MAX' if c == 'queue' else 'AVG'}({c})" for c in COLUMNS)
    with history_db() as con:
        rows = con.execute(f"SELECT t / {step} * {step}, {select} FROM samples WHERE t >= ? GROUP BY 1 ORDER BY 1", (start,)).fetchall()
    return {"ok": True, "hours": hours, "step": step, "start": start, "end": end,
            "points": [{"t": r[0], **{c: round(v, 2) if v is not None else None for c, v in zip(COLUMNS, r[1:])}} for r in rows]}


MALWARE_SYMBOL_RE = re.compile(r"CLAM|VIRUS|MALWARE|YARA|SANDBOX_MALICIOUS|EICAR")


def count_mail(state: dict) -> dict:
    """Décisions de courrier depuis le dernier passage (lecture incrémentale du journal de Rspamd)."""
    follower = tail.Follower(maillogs.LOG_FILE, state.get("mail_cursor"))
    counts = {"messages": 0, "rejected": 0, "malware": 0}
    if not state.get("mail_cursor"):
        follower.start_at_end()
    else:
        for _ in range(100):
            lines = follower.read(2000)
            for text, _cursor in lines:
                record = maillogs.parse_line(text) if "rspamd_task_write_log" in text else None
                if record:
                    counts["messages"] += 1
                    counts["rejected"] += record["category"] == "rejected"
                    counts["malware"] += record["class_scores"].get("malware", 0) >= 80 or any(MALWARE_SYMBOL_RE.search(s["name"]) and s["score"] > 0 for s in record["sym_all"])
            if len(lines) < 2000:
                break
    state["mail_cursor"] = follower.cursor
    return counts


def status(fresh: bool = False) -> dict:
    """État complet. Les essais de connexion viennent du dernier passage de la minuterie, sauf `fresh`."""
    cached = read_json(STATE / "status.json", {}) or {}
    before = cpu_times()
    svc = services()
    age = time.time() - float(cached.get("external_at", 0) or 0)
    ext, ext_at = (external(), int(time.time())) if fresh or age > 3 * EXTERNAL_EVERY else (cached.get("external", []), cached.get("external_at"))
    time.sleep(max(0.0, 0.2 - 0.02 * len(svc)))
    return {"ok": True, "at": int(time.time()), "host": machine(), "services": svc, "cpu": cpu_percent(before, cpu_times()), "memory": memory(), "disks": disks(),
            "certificates": certificates(), "signatures": signatures(), "external": ext, "external_at": ext_at, "queue": queue_counts(),
            "nodes": nodes.supervision(), "archive": archive_problems(), "collected_at": cached.get("at", 0)}


def archive_problems() -> list:
    """Problèmes relevés par le suivi de l'archive (messages livrés sans copie, place, chaîne rompue…)."""
    found = (read_json(ARCHIVE_STATE, {}) or {}).get("problems")
    return [p for p in found if isinstance(p, dict) and {"key", "severity", "title", "detail"} <= set(p)] if isinstance(found, list) else []


def collect(now: float | None = None) -> dict:
    """Passage de la minuterie : une ligne d'historique, l'état pour la console, puis les alertes."""
    now = now or time.time()
    STATE.mkdir(parents=True, exist_ok=True)
    state = read_json(STATE / "collect.json", {}) or {}
    cached = read_json(STATE / "status.json", {}) or {}
    times = cpu_times()
    cpu = cpu_percent(tuple(state.get("cpu", times)), times) if state.get("cpu") else 0.0
    counts, mem, dsk, waiting = count_mail(state), memory(), disks(), queue_counts()
    due = now - float(cached.get("external_at", 0) or 0) >= EXTERNAL_EVERY - 5
    snapshot = {"ok": True, "at": int(now), "host": machine(), "services": services(), "cpu": cpu, "memory": mem, "disks": dsk, "queue": waiting, "nodes": nodes.supervision(now),
                "archive": archive_problems(), "secours": secours.problems(now),
                "certificates": certificates() if due or not cached.get("certificates") else cached["certificates"], "signatures": signatures(),
                "external": external() if due else cached.get("external", []), "external_at": int(now) if due else cached.get("external_at")}
    with history_db() as con:
        con.execute(f"INSERT OR REPLACE INTO samples VALUES({','.join('?' * (len(COLUMNS) + 1))})",
                    (int(now) // 60 * 60, cpu, mem["percent"], max((d["percent"] for d in dsk), default=0), os.getloadavg()[0], waiting["waiting"],
                     counts["messages"], counts["rejected"], counts["malware"]))
        con.execute("DELETE FROM samples WHERE t < ?", (int(now) - KEEP_DAYS * 86400,))
    state["cpu"] = list(times)
    mailcfg.write_atomic(STATE / "collect.json", json.dumps(state), 0o600)
    mailcfg.write_atomic(STATE / "status.json", json.dumps(snapshot, ensure_ascii=False), 0o600)
    # Un message livré ou supprimé autrement n'a plus à figurer parmi ceux retenus depuis la page Supervision.
    admin = held_by_admin()
    if admin:
        left = {q for q in admin if any((SPOOL / "hold").rglob(q))}
        if left != admin:
            mailcfg.write_atomic(STATE / "held.json", json.dumps(sorted(left)), 0o600)
    purge_downloads()
    return snapshot


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-health", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status").add_argument("--fresh", action="store_true")
    sub.add_parser("history").add_argument("--hours", type=int, default=24)
    for name in ("queue", "queue-act", "queue-flush", "reboot", "poweroff", "diagnostic", "collect"):
        sub.add_parser(name)
    sub.add_parser("restart").add_argument("unit")
    p = sub.add_parser("logs")
    p.add_argument("unit")
    p.add_argument("--lines", type=int, default=200)
    args = ap.parse_args(argv)
    try:
        if os.geteuid() != 0:
            raise HealthError("Cette commande doit être exécutée en root")
        if args.cmd == "status":
            result = status(args.fresh)
        elif args.cmd == "history":
            result = history(args.hours)
        elif args.cmd == "queue":
            result = queue()
        elif args.cmd == "queue-act":
            payload = json.loads(sys.stdin.read(256 * 1024) or "{}")
            result = queue_act(payload if isinstance(payload, dict) else {})
        elif args.cmd == "queue-flush":
            result = queue_flush()
        elif args.cmd == "restart":
            result = restart(args.unit)
        elif args.cmd == "logs":
            result = logs(args.unit, args.lines)
        elif args.cmd == "diagnostic":
            result = diagnostic()
        elif args.cmd == "collect":
            snapshot = collect()
            try:
                import spambuntu_alerts
                spambuntu_alerts.run(snapshot)
            except ImportError:
                pass
            result = {"ok": True}
        else:
            subprocess.Popen(["/bin/sh", "-c", f"sleep 2; exec systemctl {args.cmd}"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
            result = {"ok": True, "message": "La machine redémarre" if args.cmd == "reboot" else "La machine s'arrête"}
    except (HealthError, OSError, ValueError, sqlite3.Error) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
