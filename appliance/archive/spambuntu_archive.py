#!/usr/bin/env python3
"""Archive du courrier : clés, trous, ancrages, conservation, gels, recherche, lecture et export (root).

  spambuntu-archive init                  crée les clés si besoin (démarrage du service)
  spambuntu-archive tick                  minuterie : messages livrés sans copie, ancrage, horodatage, effacement à échéance
  spambuntu-archive verify [--full]       contrôle toute la chaîne ; --full relit aussi chaque message
  spambuntu-archive status                état sans donnée personnelle (JSON)
  spambuntu-archive holds|hold|release|search|read|export < JSON     demandes de la console

Chaque recherche, lecture, export ou gel exige le ticket signé d'un compte qui a le droit « archive.read » et un motif, et s'inscrit au journal d'audit
AVANT de rendre quoi que ce soit : journal indisponible, pas de consultation. La console, même détournée, ne lit donc rien sans qu'un archiviste soit
réellement connecté. En ligne de commande, root reste root : ces protections ne l'arrêtent pas.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import fcntl
import grp
import hashlib
import ipaddress
import json
import os
import pwd
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
sys.path[:0] = [str(HERE), *(str(HERE.parent / d) for d in ("admin", "mail", "config", "common"))]
import spambuntu_accounts as accounts  # noqa: E402
import spambuntu_archive_store as store  # noqa: E402
import spambuntu_audit as auditlog  # noqa: E402
import spambuntu_events as events  # noqa: E402
import spambuntu_logs as maillogs  # noqa: E402
import spambuntu_mail as mailcfg  # noqa: E402
import spambuntu_tail as tail  # noqa: E402

ADMIN = Path("/var/lib/spambuntu/archive-admin")            # root seul : ancrages, gels, état
CONF = store.ETC / "archive.json"
RSPAMD_CONF = Path("/etc/rspamd/local.d/spambuntu-archive.json")
CONTROL = "/run/spambuntu-archive/ctl.sock"
MAIL_CONF = Path("/etc/spambuntu/mail.json")
PRIVATE = ("192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "169.254.0.0/16", "fd00::/8", "fe80::/10")
DOWNLOADS = Path("/var/lib/spambuntu/downloads")
ACCOUNT = "spambuntu-archive"
RIGHT = "archive.read"
DAY = 86400
GRACE_DAYS = 7                                              # une durée raccourcie, ou une horloge qui a sauté, n'efface rien avant ce délai
JUMP_DAYS = 4                                               # entre deux passages : machine éteinte longtemps, ou horloge fausse
MAX_RESULTS, MAX_EXPORT, MAX_EXPORT_BYTES, SEARCH_SECONDS = 200, 1000, 512 * 1024 * 1024, 40
MAX_PENDING = 20000
MAX_INPUT = 256 * 1024
ACCEPTED = ("delivered", "tagged", "quarantined")
FAILURE_RE = re.compile(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) #\d+\(\w+\) <\w*>; lua; spambuntu_archive\.lua:\d+: spambuntu_archive : message non archivé \(([^)]*)\)(.*)")
DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
ADDRESS_RE = re.compile(r"@?[^\s@<>\"',;]{1,64}(@[A-Za-z0-9.-]{1,253})?")

ArchiveError = store.ArchiveError


# --------------------------------------------------------------------------- état

@contextlib.contextmanager
def locked(name: str, wait: bool = True):
    """Verrou entre deux passages. `wait=False` : cède la place (False) si un autre travaille déjà."""
    ADMIN.mkdir(parents=True, exist_ok=True, mode=0o700)
    with open(ADMIN / f".{name}.lock", "a", encoding="ascii") as fh:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except BlockingIOError:
            yield False
            return
        yield True


def load(name: str, default):
    data = mailcfg.read_json(ADMIN / name, default)
    return data if isinstance(data, type(default)) else default


def save(name: str, data) -> None:
    mailcfg.write_atomic(ADMIN / name, json.dumps(data, ensure_ascii=False), 0o600)


def configuration() -> dict:
    data = mailcfg.read_json(CONF, {})
    return {"enabled": False, "days": 365, "max_gb": 0, "min_free_gb": 5, "tsa_url": "", "tsa_ca": "", **(data if isinstance(data, dict) else {})}


def anchors() -> list:
    out = []
    with contextlib.suppress(OSError):
        for line in (ADMIN / "anchors.jsonl").read_text(encoding="ascii").splitlines():
            with contextlib.suppress(ValueError, KeyError, TypeError):
                a = json.loads(line)
                out.append({**a, "n": int(a["n"]), "h": str(a["h"])})
    return out


def order(timeout: float = 120, **data) -> dict:
    """Ordre donné au service d'archivage par son socket (il n'obéit qu'à root)."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(CONTROL)
            sock.sendall(json.dumps(data).encode() + b"\n")
            with sock.makefile("rb") as fh:
                result = json.loads(fh.readline(1024 * 1024))
    except (OSError, ValueError):
        raise ArchiveError("Le service d'archivage ne répond pas") from None
    if not isinstance(result, dict) or not result.get("ok"):
        raise ArchiveError(str((result or {}).get("error") if isinstance(result, dict) else "") or "Le service d'archivage a refusé la demande")
    return result


# --------------------------------------------------------------------------- trous : messages livrés sans copie

def gap_of(line: str, conf: dict, since: float):
    """Une ligne du journal de Rspamd -> message livré sans copie, ou None. Un échec se lit dans la ligne du module d'archivage. Le bilan de Rspamd recopie des
    textes choisis par l'expéditeur (enveloppe, identifiant, Reply-To), qui peuvent l'imiter ou le faire couper : il ne sert qu'à voir un module qui ne s'exécute pas."""
    found = FAILURE_RE.match(line)
    if found:
        return failed_copy(*found.groups(), conf, since)
    if "rspamd_task_write_log: " not in line or "SPAMBUNTU_ARCHIVE(" in line:
        return None
    r = maillogs.parse_line(line)
    if not r or not r["qid"] or r["ts"] < since or not (r["category"] in ACCEPTED or r["effect"] == "discard"):
        return None
    if not r["ip"] or r["ip"].startswith("127.") or r["ip"] == "::1":
        return None                                         # message de la passerelle elle-même
    outbound = r["user"] not in ("", "unknown") or is_local(r["ip"])
    item = {"dir": "out" if outbound else "in", "from": r["sender"].lower(), "rcpts": r["rcpts"], "qid": r["qid"], "mid": r["mid"], "ip": r["ip"], "user": "" if r["user"] == "unknown" else r["user"],
            "action": "quarantine" if r["category"] == "quarantined" else r["action"], "reason": "module d'archivage non exécuté", "seen": r["ts"]}
    return item if store.in_scope(conf, item) else None


def failed_copy(stamp: str, why: str, text: str, conf: dict, since: float):
    try:
        seen = time.mktime(time.strptime(stamp, "%Y-%m-%d %H:%M:%S"))
    except (ValueError, OverflowError):
        return None
    if seen < since:
        return None
    try:
        data = json.loads(text)
        if not isinstance(data, dict) or not isinstance(data.get("rcpts"), list):
            raise ValueError
    except (ValueError, RecursionError):                    # ligne coupée : le trou est dit quand même
        return {"dir": "in", "from": "", "rcpts": [], "reason": f"{why} (détails illisibles)"[:100], "seen": seen}
    count = data.get("count") if isinstance(data.get("count"), int) else 0
    item = {**{k: str(data.get(k) or "")[:400] for k in ("dir", "action", "qid", "mid", "from", "ip", "user")}, "rcpts": [str(a)[:320] for a in data["rcpts"][:50]], "reason": why[:100], "seen": seen}
    more = count - len(item["rcpts"])
    if more > 0:
        item["reason"] = f"{why} ({more} destinataire(s) de plus)"[:100]
        if item["dir"] != "out":                            # un destinataire non listé peut être dans le périmètre
            return item
    return item if store.in_scope(conf, item) else None


def is_local(ip: str) -> bool:
    """Même frontière que Rspamd (`local_addrs`) : les réseaux de confiance de la page Messagerie, à défaut les réseaux privés."""
    trusted = (mailcfg.read_json(MAIL_CONF, {}) or {}).get("trusted_networks") or PRIVATE
    try:
        address = ipaddress.ip_address(ip)
        return any(address in ipaddress.ip_network(n, strict=False) for n in trusted)
    except (ValueError, TypeError):
        return False


def collect_gaps(state: dict, conf: dict, now: float, log_file: Path | None = None) -> None:
    follower = tail.Follower(log_file or maillogs.LOG_FILE, state.get("cursor"))
    if not conf["enabled"] or not state.get("cursor"):
        state["cursor"] = follower.start_at_end()
        return
    try:
        since = RSPAMD_CONF.stat().st_mtime + 60            # Rspamd n'a pas encore relu un réglage tout neuf
    except OSError:
        return
    pending = state.setdefault("pending", [])
    for _ in range(100):
        lines = follower.read(5000)
        for text, _cursor in lines:
            item = gap_of(text, conf, since)
            if item:
                if len(pending) < MAX_PENDING:
                    pending.append(item)
                else:
                    state["unlisted"] = state.get("unlisted", 0) + 1
                hours = state.setdefault("gaps", {})
                hour = str(int(item["seen"] // 3600))
                hours[hour] = hours.get(hour, 0) + 1
                state["last_gap"] = {"t": item["seen"], "reason": item["reason"]}
        if follower.lost:
            follower.lost = False
            pending.append({"dir": "in", "from": "", "rcpts": [], "reason": "journal de Rspamd purgé avant d'avoir été relu : période non contrôlée", "seen": now})
            state["last_gap"] = {"t": now, "reason": "période non contrôlée (journal purgé)"}
        state["cursor"] = follower.cursor
        if len(lines) < 5000:
            break
    state["gaps"] = {h: c for h, c in state.get("gaps", {}).items() if int(h) * 3600 > now - 31 * DAY}


def send_gaps(state: dict) -> None:
    pending = state.get("pending") or []
    while pending:
        order(op="gap", items=pending[:500])
        del pending[:500]
    if state.get("unlisted"):
        order(op="gap", items=[{"dir": "in", "from": "", "rcpts": [], "reason": f"liste d'attente pleine : {state['unlisted']} autre(s) message(s) sans copie, non détaillé(s)", "seen": time.time()}])
        state["unlisted"] = 0


# --------------------------------------------------------------------------- ancrage et horodatage

def anchor(state: dict, conf: dict, now: float, exchange=None) -> dict:
    """Recopie le dernier maillon hors de portée du service d'écriture, puis (si réglé) le fait horodater par un tiers une fois par jour."""
    head = order(op="status")
    known = anchors()
    last = known[-1] if known else {"n": 0, "h": store.ZERO}
    if head["n"] < last["n"] or head["n"] == last["n"] and head["h"] != last["h"]:
        state["broken"] = f"L'archive s'arrête au n° {head['n']} alors que le n° {last['n']} avait été ancré : des entrées ont disparu ou ont été réécrites"
    line = {"t": int(now), "n": head["n"], "h": head["h"]}
    stamp = None
    if conf["tsa_url"] and head["n"] and now - state.get("tsa_at", 0) >= DAY - 300 and state.get("tsa_n") != head["n"] and now - state.get("tsa_try", 0) >= 3000:
        state["tsa_try"] = now
        try:
            stamp = (exchange or stamp_as_service)(conf["tsa_url"], head["h"], conf["tsa_ca"])
            token = base64.b64decode(stamp["token"], validate=True)
            (ADMIN / "tsa").mkdir(exist_ok=True, mode=0o700)
            (ADMIN / "tsa" / f"{head['n']}.tsr").write_bytes(token)
            line["tsa"] = {"time": str(stamp["time"])[:60], "verified": bool(stamp["verified"])}
            state.update(tsa_at=now, tsa_n=head["n"], tsa_error="", tsa_since=0)
        except (ArchiveError, ValueError, KeyError, OSError) as exc:
            state["tsa_error"] = str(exc)[:200]
            state["tsa_since"] = state.get("tsa_since") or now
    if not conf["tsa_url"]:
        state.update(tsa_error="", tsa_since=0)
    if head["n"] > last["n"] or stamp:
        with open(ADMIN / "anchors.jsonl", "a", encoding="ascii") as fh:
            fh.write(json.dumps(line, sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
    if head["n"] > state.get("sent_n", 0) and now - state.get("sent_at", 0) >= 3300:     # copie hors de la machine, si l'export SIEM est réglé
        events.emit("archive", "head", detail={"n": head["n"], "h": head["h"]})
        state.update(sent_at=now, sent_n=head["n"])
    return head


def stamp_as_service(url: str, digest: str, authority: str) -> dict:
    """Dialogue avec le service d'horodatage sous le compte de l'archive : root n'interprète pas une réponse venue d'internet."""
    user = pwd.getpwnam(ACCOUNT)
    done = subprocess.run([sys.executable, "-I", os.path.abspath(__file__), "tsa-exchange"], input=json.dumps({"url": url, "digest": digest, "ca": authority}), capture_output=True,
                          text=True, timeout=90, check=False, user=user.pw_uid, group=user.pw_gid, extra_groups=[], cwd="/", env={"PATH": "/usr/bin:/bin", "HOME": "/"})
    try:
        result = json.loads(done.stdout)
    except ValueError:
        raise ArchiveError("Horodatage : réponse illisible") from None
    if not result.get("ok"):
        raise ArchiveError(str(result.get("error"))[:200])
    return result


def tsa_exchange(url: str, digest: str, authority: str) -> dict:
    """RFC 3161 : fait horodater une empreinte. Sans certificat d'autorité, le jeton est gardé mais sa signature n'est pas contrôlée."""
    if not re.fullmatch(r"https?://[^\s\"'<>]{1,500}", url) or not store.HASH_RE.fullmatch(digest):
        raise ArchiveError("Adresse d'horodatage invalide")
    run = lambda *a: subprocess.run(["openssl", "ts", *a], capture_output=True, text=True, errors="replace", timeout=30, check=False)  # noqa: E731
    with tempfile.TemporaryDirectory(prefix="spambuntu-tsa-") as tmp:
        query, reply, ca = f"{tmp}/q.tsq", f"{tmp}/r.tsr", f"{tmp}/ca.pem"
        if run("-query", "-digest", digest, "-sha256", "-cert", "-out", query).returncode:
            raise ArchiveError("Horodatage : demande impossible à préparer")
        request = urllib.request.Request(url, Path(query).read_bytes(), {"Content-Type": "application/timestamp-query", "User-Agent": "timestamp-client"})
        try:
            with urllib.request.urlopen(request, timeout=30) as answer:     # noqa: S310 - http(s) seulement, contrôlé ci-dessus
                data = answer.read(256 * 1024)
        except (OSError, ValueError) as exc:
            raise ArchiveError(f"Le service d'horodatage ne répond pas ({type(exc).__name__})") from None
        Path(reply).write_bytes(data)
        text = run("-reply", "-in", reply, "-text").stdout
        when = re.search(r"^Time stamp: (.+)$", text, re.M)
        if not re.search(r"^Status: Granted", text, re.M) or not when or bytes.fromhex(digest) not in data:
            raise ArchiveError("Le service d'horodatage a refusé la demande, ou a répondu pour une autre empreinte")
        verified = False
        if authority:
            Path(ca).write_text(authority, encoding="ascii")
            if run("-verify", "-queryfile", query, "-in", reply, "-CAfile", ca).returncode:
                raise ArchiveError("Horodatage : la signature ne correspond pas à l'autorité enregistrée")
            verified = True
    return {"ok": True, "token": base64.b64encode(data).decode(), "time": when.group(1).strip(), "verified": verified}


# --------------------------------------------------------------------------- conservation, gels

def day_bounds(first: str, last: str) -> tuple:
    """« AAAA-MM-JJ » -> [début, fin[ en secondes, heure locale. Vide : sans borne."""
    out = []
    for text, shift in ((first, 0), (last, 1)):
        if not text:
            out.append(None)
            continue
        if not DATE_RE.fullmatch(str(text)):
            raise ArchiveError("Date : « AAAA-MM-JJ » attendu")
        try:
            d = time.strptime(text, "%Y-%m-%d")
            out.append(time.mktime((d.tm_year, d.tm_mon, d.tm_mday + shift, 0, 0, 0, 0, 0, -1)))
        except (ValueError, OverflowError):
            raise ArchiveError("Date inconnue") from None
    if out[0] is not None and out[1] is not None and out[0] >= out[1]:
        raise ArchiveError("La date de fin précède la date de début")
    return out[0], out[1]


def concerns(address: str, meta: dict) -> bool:
    """Adresse (« jean@exemple.fr ») ou domaine (« exemple.fr », « @exemple.fr ») parmi l'expéditeur et les destinataires."""
    wanted = address.lower().lstrip("@")
    for found in (meta.get("from", ""), *meta.get("rcpts", [])):
        person, domain = store._person(found)
        if wanted in (person, domain, str(found).lower()):
            return True
    shown = str(meta.get("hfrom", "")).lower()                  # adresse affichée différente de celle de l'enveloppe
    return wanted in shown if "@" in wanted else bool(re.search(rf"@{re.escape(wanted)}(?![\w.-])", shown))


def open_holds() -> dict:
    """Gels enregistrés. Un fichier illisible n'est pas « aucun gel » : rien ne s'efface, et rien ne le remplace."""
    try:
        data = json.loads((ADMIN / "holds.json").read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not all(isinstance(h, dict) for h in data.get("open", [])):
            raise ValueError
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, TypeError):
        raise ArchiveError("Le registre des gels est illisible : aucun effacement tant qu'il n'est pas restauré") from None
    return data


def is_held(meta: dict, holds: list) -> bool:
    for hold in holds:
        first, last = day_bounds(hold.get("from", ""), hold.get("to", ""))
        if (first is None or meta["t"] >= first) and (last is None or meta["t"] < last) and (not hold.get("address") or concerns(hold["address"], meta)):
            return True
    return False


def effective_days(state: dict, wanted: int, now: float) -> int:
    """Durée appliquée. Allongée : tout de suite. Raccourcie : après GRACE_DAYS, le temps de voir une erreur ou une malveillance."""
    kept = state.setdefault("retention", {"days": wanted})
    if wanted >= kept["days"]:
        kept.clear()
        kept["days"] = wanted
    elif kept.get("next") != wanted:
        kept.update(next=wanted, since=int(now))
    elif now - kept["since"] >= GRACE_DAYS * DAY:
        kept.clear()
        kept["days"] = wanted
    return kept["days"]


def jumped(state: dict, now: float) -> bool:
    """L'horloge a avancé d'un coup depuis le dernier passage : attendre avant d'effacer, une heure fausse viderait l'archive."""
    last = state.get("at", 0)
    if last and now - last > JUMP_DAYS * DAY:
        state["jump"] = {"at": int(now), "days": int((now - last) // DAY)}
    jump = state.get("jump")
    if jump and (now < jump["at"] or now - jump["at"] >= GRACE_DAYS * DAY):
        del state["jump"]
    return "jump" in state


def purge(state: dict, conf: dict, now: float, reader: store.Reader | None = None) -> int:
    """Efface les messages dont la durée est écoulée, sauf ceux d'un gel. Un doute (segment ou registre des gels illisible) n'efface rien."""
    days, reader = effective_days(state, int(conf["days"]), now), reader or store.Reader()
    if now - state.get("purge_at", 0) < DAY - 600:
        return 0
    limit, total, problem, started = time.strftime("%Y%m%d", time.localtime(now - (days + 1) * DAY - 7200)), 0, "", time.time()
    for name in store.segments(reader.base):
        if name[:8] > limit or time.time() - started > 1200:
            break
        if not (reader.base / "segments" / name / "key.json").exists():
            continue                                        # déjà entièrement effacé
        try:
            with locked("gels"):                            # un gel ouvert pendant l'effacement vaut pour les segments suivants
                holds = open_holds().get("open", [])
                due = [m["id"] for m in reader.metas(name) if not is_held(m, holds)]
                decide(reader.base, name, due)
                for i in range(0, len(due), 20000):
                    total += order(op="purge", segment=name, ids=due[i:i + 20000], timeout=1200)["count"]
        except (ArchiveError, ValueError, KeyError, TypeError, OSError) as exc:
            problem = problem or f"{name} : {exc}"[:200]
    state.update(purge_at=now, purge_error=problem)
    if total:
        auditlog.Audit().append("archive.purge", "systeme", "", {"count": total, "days": days})
    return total


def decide(base: Path, segment: str, ids: list) -> None:
    """Inscrit, hors de portée du service, ce que root va faire effacer : le contrôle refuse tout autre effacement déclaré dans la chaîne."""
    wanted = set(ids)
    numbers = [e["n"] for e in store.chain(segment, base) if e.get("k") in ("msg", "gap") and e.get("id") in wanted]
    if numbers:
        with open(ADMIN / "purges.jsonl", "a", encoding="ascii") as fh:
            fh.write(json.dumps({"seg": segment, "r": store.ranges(numbers)}) + "\n")
            fh.flush()
            os.fsync(fh.fileno())


def decided() -> dict:
    out: dict = {}
    with contextlib.suppress(FileNotFoundError):
        for line in (ADMIN / "purges.jsonl").read_text(encoding="ascii").splitlines():
            with contextlib.suppress(ValueError, KeyError, TypeError):
                a = json.loads(line)
                out.setdefault(str(a["seg"]), []).extend((int(low), int(high)) for low, high in a["r"])
    return out


# --------------------------------------------------------------------------- minuterie, contrôle, état

def problems(state: dict, conf: dict, now: float) -> list:
    """Pour les alertes et la page : [{"key", "severity", "title", "detail"}]."""
    out = []
    add = lambda key, severity, title, detail="": out.append({"key": key, "severity": severity, "title": title, "detail": detail})  # noqa: E731
    recent = sum(c for h, c in state.get("gaps", {}).items() if int(h) * 3600 > now - DAY)
    last = state.get("last_gap") or {}
    if last and now - last["t"] < DAY:
        add("gap", "critical" if now - last["t"] < 1800 else "warning", f"Archive : {recent or 'des'} message(s) livré(s) sans copie depuis 24 heures",
            f"Dernière cause : {last['reason']}. Le courrier n'est pas retardé ; la liste est dans l'archive (recherche, « Trous seulement »).")
    if state.get("error") and conf["enabled"]:
        add("service", "warning", "Archive : service injoignable", state["error"])
    used, limit = state.get("used", 0), conf["max_gb"] * 1024 ** 3
    if conf["enabled"] and limit and used >= 0.9 * limit:
        add("quota", "critical" if used >= 0.98 * limit else "warning", f"Archive : {100 * used / limit:.0f} % de la taille autorisée", "Au-delà, les messages sont livrés sans copie. Rien n'est effacé avant son échéance.")
    if conf["enabled"] and state.get("free") is not None and state["free"] < 1.5 * conf["min_free_gb"] * 1024 ** 3:
        add("disk", "warning", "Archive : le disque se remplit", f"Sous {conf['min_free_gb']} Go libres, l'archivage s'arrête pour laisser la place au courrier.")
    checked = load("verify.json", {})
    if state.get("broken") or checked and not checked.get("ok"):
        add("chain", "critical", "Archive : la chaîne d'empreintes est rompue", state.get("broken") or (checked.get("errors") or ["contrôle en échec"])[0])
    if state.get("purge_error"):
        add("purge", "warning", "Archive : effacement à échéance impossible", state["purge_error"])
    if state.get("jump"):
        add("clock", "warning", f"Archive : l'horloge a avancé de {state['jump']['days']} jours d'un coup", f"Vérifiez la date de l'appliance. Aucun effacement avant {GRACE_DAYS} jours.")
    if state.get("tsa_since") and now - state["tsa_since"] > 2 * DAY:
        add("tsa", "warning", "Archive : horodatage par un tiers interrompu", state.get("tsa_error", ""))
    return out


def used_before() -> bool:
    return bool(store.segments()) or bool(anchors())         # tout le répertoire disparu : ce n'est pas « jamais utilisée »


def cmd_tick(now: float | None = None) -> dict:
    now, conf = now or time.time(), configuration()
    for left in ADMIN.glob(".export-*"):                    # export interrompu (arrêt, délai dépassé) : du courrier en clair
        with contextlib.suppress(OSError):
            if now - left.lstat().st_mtime > 3600:
                left.unlink()
    with locked("etat", wait=False) as mine:
        if not mine:
            return {"ok": True, "skipped": True}
        state = load("state.json", {})
        if not conf["enabled"] and not used_before():       # fonction jamais utilisée
            return {"ok": True, "skipped": True}
        wait = jumped(state, now)
        collect_gaps(state, conf, now)
        save("state.json", state)                           # le curseur d'abord : un trou n'est jamais compté deux fois
        try:
            send_gaps(state)
            head = anchor(state, conf, now)
            state.update(n=head["n"], h=head["h"], head_at=head["t"], used=head["used"], free=shutil.disk_usage(store.BASE).free, error="")
            with locked("chaine", wait=False) as free:
                if free and not wait:
                    purge(state, conf, now)
        except ArchiveError as exc:
            state["error"] = str(exc)[:200]
        checked = load("verify.json", {})
        state.update(at=int(now), problems=problems(state, conf, now))
        save("state.json", state)
    if now - checked.get("at", 0) >= DAY - 600:
        cmd_verify(False)
    return {"ok": True}


def cmd_verify(full: bool) -> dict:
    with locked("chaine"):
        started = time.time()
        result = store.verify(store.BASE, anchors(), full, decided=decided())
        result.update(at=int(started), seconds=round(time.time() - started, 1))
        if not full:                                        # la date du dernier contrôle complet reste affichée
            result["full_at"] = load("verify.json", {}).get("full_at", 0)
        else:
            result["full_at"] = result["at"]
        save("verify.json", result)
    if not result["ok"]:
        events.emit("archive", "verify", verdict="error", detail={"errors": result["error_count"], "first": result["errors"][0]})
    return result


def cmd_status() -> dict:
    conf, state, now = configuration(), load("state.json", {}), time.time()
    gaps = state.get("gaps", {})
    known = anchors()
    keys = sorted(p.stem for p in store.KEYS_DIR.glob("*.pem")) if store.KEYS_DIR.is_dir() else []
    return {"ok": True, "enabled": conf["enabled"], "used_before": used_before(), "at": state.get("at", 0), "n": state.get("n", 0), "h": state.get("h", ""), "head_at": state.get("head_at", 0),
            "used": state.get("used", 0), "free": state.get("free"), "gaps_day": sum(c for h, c in gaps.items() if int(h) * 3600 > now - DAY),
            "gaps_month": sum(gaps.values()), "last_gap": state.get("last_gap"), "pending": len(state.get("pending") or []), "problems": problems(state, conf, now) if conf["enabled"] or used_before() else [],
            "verify": load("verify.json", {}), "retention": state.get("retention") or {"days": conf["days"]}, "holds": len(load("holds.json", {}).get("open", [])),
            "tsa": next((a for a in reversed(known) if a.get("tsa")), None), "tsa_error": state.get("tsa_error", ""), "key_ids": keys, "grace": GRACE_DAYS}


# --------------------------------------------------------------------------- demandes de la console

def authorize(payload: dict) -> tuple:
    """(compte, adresse, motif) : ticket signé d'un compte qui a le droit dédié, et motif obligatoire."""
    accounts_store = accounts.Store()
    ip = str(payload.get("ip") or "")[:45]
    with accounts_store.open() as data:
        actor = accounts_store._verify(data, "ticket", payload.get("ticket"), time.time())["u"]
        allowed = RIGHT in accounts_store.permissions_of(data, actor)
    if not allowed:
        auditlog.Audit().append("access.denied", actor, ip, {"permission": RIGHT})
        raise ArchiveError("Votre rôle ne permet pas de consulter l'archive")
    return actor, ip, words(payload.get("reason"), "Motif", 5, 300)


def words(value, label: str, low: int, high: int) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if re.search(r"[\x00-\x1f\x7f<>]", text) or not low <= len(text) <= high:
        raise ArchiveError(f"{label} : {low} à {high} caractères, sans < ni >")
    return text


def criteria_of(raw) -> dict:
    raw = raw if isinstance(raw, dict) else {}
    out = {"address": str(raw.get("address") or "").strip().lower(), "subject": str(raw.get("subject") or "").strip()[:200], "from": str(raw.get("from") or ""), "to": str(raw.get("to") or ""),
           "direction": raw.get("direction") if raw.get("direction") in ("in", "out") else "", "gaps": raw.get("gaps") is True, "mid": str(raw.get("mid") or "").strip(" <>")[:400]}
    if out["address"] and not ADDRESS_RE.fullmatch(out["address"]):
        raise ArchiveError("Adresse ou domaine invalide")
    day_bounds(out["from"], out["to"])
    return out


def matches(meta: dict, c: dict, first, last) -> bool:
    return ((first is None or meta["t"] >= first) and (last is None or meta["t"] < last) and (not c["address"] or concerns(c["address"], meta))
            and (not c["direction"] or meta.get("dir") == c["direction"]) and (not c["subject"] or c["subject"].casefold() in str(meta.get("subject", "")).casefold())
            and (not c["mid"] or c["mid"] == meta.get("mid")) and (not c["gaps"] or meta.get("kind") == "gap"))


def scan(c: dict, limit: int, reader: store.Reader) -> tuple:
    """(résultats du plus récent au plus ancien, tronqué, segments illisibles)."""
    first, last = day_bounds(c["from"], c["to"])
    found, unreadable, started = [], [], time.time()
    for name in reversed(store.segments(reader.base)):
        begin = time.mktime(time.strptime(name[:8], "%Y%m%d"))
        if last is not None and begin >= last:
            continue
        # Un segment porte le jour de son ouverture ; il ne reçoit plus rien le lendemain (sauf horloge reculée : marge d'un jour).
        if first is not None and begin + 2 * DAY < first:
            break
        if not (reader.base / "segments" / name / "key.json").exists():
            continue
        try:
            here = []
            for meta in reader.metas(name):
                if matches(meta, c, first, last):
                    here.append(meta)
                if time.time() - started > SEARCH_SECONDS:
                    return (found + here[::-1])[:limit], True, unreadable
            found += here[::-1]
        except (ArchiveError, ValueError, KeyError, TypeError) as exc:
            unreadable.append(str(exc)[:200])
        if len(found) > limit:
            return found[:limit], True, unreadable
    return found, False, unreadable


def row(meta: dict) -> dict:
    out = {k: meta.get(k) for k in ("seg", "id", "t", "kind", "dir", "from", "subject", "size", "action", "reason", "hfrom", "mid", "qid")}
    out["t"] = meta.get("seen") or meta["t"]                # trou : heure du message, pas celle de sa découverte
    out["rcpts"], out["rcpt_count"] = (meta.get("rcpts") or [])[:5], len(meta.get("rcpts") or [])
    return out


def cmd_search(payload: dict, reader: store.Reader | None = None) -> dict:
    actor, ip, reason = authorize(payload)
    c = criteria_of(payload.get("criteria"))
    shown = {k: v for k, v in c.items() if v}
    if not shown:
        raise ArchiveError("Indiquez au moins un critère : adresse, objet ou période")
    auditlog.Audit().append("archive.search", actor, ip, {"reason": reason, "criteria": shown})
    found, cut, unreadable = scan(c, MAX_RESULTS, reader or store.Reader())
    return {"ok": True, "results": [row(m) for m in found], "truncated": cut, "unreadable": unreadable}


def anchor_after(n: int) -> dict | None:
    return next((a for a in anchors() if a["n"] >= n), None)


def cmd_read(payload: dict, reader: store.Reader | None = None) -> dict:
    import spambuntu_quarantine as quarantine
    actor, ip, reason = authorize(payload)
    segment, ident = str(payload.get("segment") or ""), str(payload.get("id") or "")
    if not store.SEGMENT_RE.fullmatch(segment) or not store.ID_RE.fullmatch(ident):
        raise ArchiveError("Ce message n'est pas dans l'archive")
    auditlog.Audit().append("archive.view", actor, ip, {"reason": reason, "ids": [f"{segment}/{ident}"]})
    reader = reader or store.Reader()
    entry, plain, raw = reader.find(segment, ident)
    meta = json.loads(plain)
    anchor = anchor_after(entry["n"])
    preview = quarantine.content_preview(raw, 20000) if raw is not None and len(raw) <= 32 * 1024 * 1024 else {"text": "", "truncated": False, "attachments": [], "links": [], "skipped": raw is not None}
    return {"ok": True, "message": {**row({**meta, "seg": segment}), "rcpts": (meta.get("rcpts") or [])[:200], "hto": meta.get("hto", ""), "date": meta.get("date", ""), "ip": meta.get("ip", ""),
                                    "user": meta.get("user", ""), "sha256": meta.get("sha256", "")},
            "preview": preview, "chain": {k: entry[k] for k in ("n", "t", "h")}, "anchor": anchor,
            "linked": anchor is None or store.reaches(segment, entry, anchor, reader.base)}


README = """Export de l'archive Spambuntu
=============================

messages/N.eml     message tel que la passerelle {host} l'a reçu, octet pour octet
messages/N.json    enveloppe et contexte de ce message ; contient l'empreinte SHA-256 du .eml et un sel aléatoire
chaine.jsonl       lignes de la chaîne d'empreintes, du premier message exporté jusqu'à l'ancrage qui le suit
ancrages.jsonl     dates auxquelles l'appliance a recopié le dernier maillon ; « tsa » : horodaté par un tiers
horodatage/N.tsr   jetons RFC 3161 correspondants (openssl ts -reply -in N.tsr -text)
verifier.py        recalcule tout : python3 verifier.py (bibliothèque standard, aucun accès réseau)

Ce que ces fichiers montrent
- les messages, leur enveloppe et leur ordre correspondent à la chaîne d'empreintes fournie ;
- si un maillon de cette chaîne figure aussi HORS de l'appliance (jeton d'un tiers, journal d'un SIEM), tout ce qui le précède existait déjà,
  à l'identique, à cette date.

Ce qu'ils ne montrent pas
- sans copie extérieure d'un maillon, une personne ayant les pleins pouvoirs sur l'appliance aurait pu tout reconstruire ;
- la date de chaque message est celle de l'horloge de l'appliance ;
- ni l'identité réelle de l'expéditeur, ni la lecture du message par son destinataire ;
- que rien d'autre n'a existé : voir les lignes « gap » (messages livrés sans copie) et le périmètre d'archivage du moment.
La valeur juridique de cet export est appréciée par un juge ; il n'est pas présenté comme conforme à une norme d'archivage.
"""


def cmd_export(payload: dict, reader: store.Reader | None = None) -> dict:
    actor, ip, reason = authorize(payload)
    reader = reader or store.Reader()
    items = payload.get("items")
    if items:
        if not isinstance(items, list) or len(items) > MAX_EXPORT:
            raise ArchiveError(f"{MAX_EXPORT} messages au plus par export")
        chosen = []
        for item in dict.fromkeys(items):
            segment, _, ident = str(item).partition("/")
            if not store.SEGMENT_RE.fullmatch(segment) or not store.ID_RE.fullmatch(ident):
                raise ArchiveError("Sélection invalide")
            chosen.append((segment, ident))
        shown = {}
    else:
        c = criteria_of(payload.get("criteria"))
        shown = {"criteria": {k: v for k, v in c.items() if v}}
        if not shown["criteria"]:
            raise ArchiveError("Choisissez les messages à exporter")
        auditlog.Audit().append("archive.search", actor, ip, {"reason": reason, **shown})
        found, cut, unreadable = scan(c, MAX_EXPORT, reader)
        if cut or unreadable:
            raise ArchiveError(unreadable[0] if unreadable else f"Plus de {MAX_EXPORT} messages, ou recherche trop longue : réduisez la période")
        chosen = [(m["seg"], m["id"]) for m in found]
    if not chosen:
        raise ArchiveError("Aucun message à exporter")
    for i in range(0, len(chosen), 100):                    # le journal garde cent éléments par événement : tous les messages remis y figurent
        auditlog.Audit().append("archive.export", actor, ip, {"reason": reason, "count": len(chosen), **shown, "ids": [f"{s}/{n}" for s, n in chosen[i:i + 100]]})
    chosen.sort(key=lambda x: (x[0][:8], int(x[0][9:])))
    fd, tmp = tempfile.mkstemp(dir=ADMIN, prefix=".export-")
    try:
        numbers, size, known = [], 0, anchors()
        with os.fdopen(fd, "wb") as fh, zipfile.ZipFile(fh, "w", zipfile.ZIP_DEFLATED) as out:
            for segment, ident in chosen:
                entry, plain, raw = reader.find(segment, ident)
                size += len(raw or b"")
                if size > MAX_EXPORT_BYTES:
                    raise ArchiveError(f"Export trop gros : {MAX_EXPORT_BYTES // 1024 ** 2} Mo au plus")
                numbers.append(entry["n"])
                out.writestr(f"messages/{entry['n']}.json", plain)
                if raw is not None:
                    out.writestr(f"messages/{entry['n']}.eml", raw)
            first, end = min(numbers), next((a["n"] for a in known if a["n"] >= max(numbers)), None)
            end = next((a["n"] for a in known if a["n"] >= max(numbers) and a.get("tsa")), end)      # jusqu'à l'horodatage d'un tiers, s'il existe
            started = store.segments(reader.base).index(chosen[0][0])
            with out.open("chaine.jsonl", "w") as lines:
                for name in store.segments(reader.base)[started:]:
                    for entry in store.chain(name, reader.base):
                        if entry["n"] >= first and (end is None or entry["n"] <= end):
                            lines.write(json.dumps(entry, sort_keys=True, separators=(",", ":")).encode() + b"\n")
                    if end is not None and entry["n"] >= end:
                        break
            useful = [a for a in known if a["n"] >= first and (end is None or a["n"] <= end)]
            out.writestr("ancrages.jsonl", "".join(json.dumps(a, sort_keys=True) + "\n" for a in useful))
            for a in useful:
                if a.get("tsa") and (ADMIN / "tsa" / f"{a['n']}.tsr").is_file():
                    out.write(ADMIN / "tsa" / f"{a['n']}.tsr", f"horodatage/{a['n']}.tsr")
            out.writestr("export.json", json.dumps({"par": actor, "motif": reason, "le": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "machine": socket.gethostname(), "messages": len(numbers)}, ensure_ascii=False, indent=1))
            out.writestr("LISEZ-MOI.txt", README.format(host=socket.gethostname()))
            out.write(HERE / "verifier.py", "verifier.py")
        name = f"archive-{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(8)}.zip"
        with contextlib.suppress(KeyError, PermissionError):
            os.chown(tmp, 0, grp.getgrnam("spambuntu").gr_gid)
        os.chmod(tmp, 0o640)
        DOWNLOADS.mkdir(parents=True, exist_ok=True)
        size = os.path.getsize(tmp)
        os.replace(tmp, DOWNLOADS / name)                   # effacé au bout d'une heure par la supervision
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    return {"ok": True, "file": name, "size": size, "count": len(numbers)}


def cmd_holds(payload: dict) -> dict:
    accounts_store = accounts.Store()
    with accounts_store.open() as data:
        actor = accounts_store._verify(data, "ticket", payload.get("ticket"), time.time())["u"]
        if RIGHT not in accounts_store.permissions_of(data, actor):
            raise ArchiveError("Votre rôle ne permet pas de consulter l'archive")
    holds = open_holds()
    return {"ok": True, "open": holds.get("open", []), "closed": holds.get("closed", [])[-50:]}


def cmd_hold(payload: dict, now: float | None = None) -> dict:
    """Gel : les messages concernés, présents et à venir, ne s'effacent plus à leur échéance."""
    actor, ip, reason = authorize(payload)
    c = criteria_of(payload)
    if not c["address"] and not (c["from"] and c["to"]):
        raise ArchiveError("Un gel porte sur une adresse, un domaine, ou une période complète (début et fin)")
    hold = {"id": secrets.token_hex(8), "name": words(payload.get("name"), "Nom du gel", 2, 80), "reason": reason, "address": c["address"], "from": c["from"], "to": c["to"], "by": actor, "at": int(now or time.time())}
    with locked("gels"):                                    # jamais pendant l'effacement d'un segment ; un contrôle complet, lui, ne le retarde pas
        holds = open_holds()
        if len(holds.get("open", [])) >= 200:
            raise ArchiveError("200 gels ouverts au plus")
        auditlog.Audit().append("archive.hold", actor, ip, {k: v for k, v in hold.items() if v and k not in ("by", "at")})
        holds.setdefault("open", []).append(hold)
        save("holds.json", holds)
    with contextlib.suppress(ArchiveError):
        order(op="note", kind="hold", id=hashlib.sha256(store.canonical(hold)).hexdigest())
    return {"ok": True, "id": hold["id"]}


def cmd_release(payload: dict, now: float | None = None) -> dict:
    actor, ip, reason = authorize(payload)
    with locked("gels"):
        holds = open_holds()
        hold = next((h for h in holds.get("open", []) if h["id"] == payload.get("id")), None)
        if hold is None:
            raise ArchiveError("Ce gel n'existe plus")
        auditlog.Audit().append("archive.release", actor, ip, {"id": hold["id"], "name": hold["name"], "reason": reason})
        holds["open"].remove(hold)
        holds.setdefault("closed", []).append({**hold, "closed_by": actor, "closed_at": int(now or time.time()), "closed_reason": reason})
        save("holds.json", holds)
    with contextlib.suppress(ArchiveError):
        order(op="note", kind="release", id=hashlib.sha256(store.canonical(hold)).hexdigest())
    return {"ok": True}


def cmd_init() -> dict:
    ident = store.new_keys()
    with contextlib.suppress(KeyError, PermissionError):
        os.chown(store.PUBLIC_KEY, 0, grp.getgrnam(ACCOUNT).gr_gid)
    return {"ok": True, "key": ident}


PAYLOAD = {"search": cmd_search, "read": cmd_read, "export": cmd_export, "holds": cmd_holds, "hold": cmd_hold, "release": cmd_release}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-archive", description=__doc__.split("\n\n")[0])
    ap.add_argument("command", choices=("init", "tick", "verify", "status", "tsa-exchange", *PAYLOAD))
    ap.add_argument("--full", action="store_true")
    args = ap.parse_args(argv)
    try:
        if args.command == "tsa-exchange":
            data = json.loads(sys.stdin.read(MAX_INPUT))
            result = tsa_exchange(str(data["url"]), str(data["digest"]), str(data.get("ca") or ""))
        elif os.geteuid() != 0:
            raise ArchiveError("Cette commande doit être exécutée en root")
        elif args.command in PAYLOAD:
            payload = json.loads(sys.stdin.read(MAX_INPUT))
            if not isinstance(payload, dict):
                raise ArchiveError("Demande invalide")
            result = PAYLOAD[args.command](payload)
        else:
            result = {"init": cmd_init, "tick": cmd_tick, "status": cmd_status, "verify": lambda: cmd_verify(args.full)}[args.command]()
    except (ArchiveError, accounts.AccountError, auditlog.AuditError) as exc:
        result = {"ok": False, "error": str(exc)}
    except (OSError, ValueError, KeyError, TypeError) as exc:
        result = {"ok": False, "error": f"Archive : opération impossible ({type(exc).__name__})"}
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
