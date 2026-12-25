#!/usr/bin/env python3
"""ClamAV dans Spambuntu : client de clamd, état, mise à jour des signatures, mise en route des services.

  spambuntu-clamav status      état en JSON : service, version, signatures, dernière mise à jour
  spambuntu-clamav ensure      root : met les services en accord avec la configuration (minuterie, toutes les 5 minutes)
  spambuntu-clamav update      root : télécharge les signatures maintenant et note le résultat

clamd ne démarre pas sans signatures, et une appliance installée sans internet n'en a pas : ses unités ne sont donc pas
activées au démarrage. `ensure` lance le téléchargement, attend l'arrivée d'une base, puis démarre clamd ; il l'arrête si
l'administrateur désactive l'antivirus ou si la mémoire ne suffit pas (mode automatique). Pendant ce temps le courrier est
livré, analysé par les autres moteurs.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

SOCKET = "/run/clamav/clamd.ctl"
DB_DIR = Path("/var/lib/clamav")
CONF_DIR = Path("/etc/spambuntu-files")
CLAMD_CONF = Path("/etc/clamav/clamd.conf")
FRESHCLAM_CONF = Path("/etc/clamav/freshclam.conf")
FRESHCLAM_LOG = Path("/var/log/clamav/freshclam.log")
STATE_PATH = Path("/run/spambuntu-clamav.json")                     # empreintes de ce avec quoi les services tournent (perdues au redémarrage)
RESULT_PATH = Path("/var/lib/spambuntu/files/clamav-update.json")   # résultat de la dernière mise à jour demandée
ALLOW_FILE = "spambuntu-autorisees.sfp"                             # empreintes autorisées par l'administrateur
CLAMD, FRESHCLAM = "clamav-daemon.service", "clamav-freshclam.service"
CLAMD_SOCKET_UNIT = "clamav-daemon.socket"
DROPINS = (Path("/etc/systemd/system/clamav-daemon.service.d/spambuntu.conf"), Path("/etc/systemd/system/clamav-daemon.socket.d/spambuntu.conf"))
MIN_MEMORY_MB = 2800                    # mode automatique : en dessous, clamd (environ 1,3 Go) mettrait la messagerie en danger
DB_EXTENSIONS = ("cvd", "cld", "cud", "db", "hdb", "hdu", "hsb", "hsu", "mdb", "msb", "ndb", "ndu", "ldb", "ldu", "cdb", "cbc", "pdb", "wdb", "gdb", "yar", "yara", "ftm", "fp", "sfp", "ign", "ign2", "crb",
                 "idb", "info", "pwdb", "zmd", "rmd", "cfg", "ioc", "imp")
_ACCESSORY = ("fp", "sfp", "ign", "ign2", "ftm", "cfg", "info", "crb", "pwdb")


class ClamError(Exception):
    """clamd absent, occupé ou en erreur."""


# --------------------------------------------------------------------------- client clamd

def _talk(path: str, chunks, timeout: float) -> str:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(path)
            for chunk in chunks:
                sock.sendall(chunk)
            answer = b""
            while b"\0" not in answer and len(answer) < 65536:
                block = sock.recv(4096)
                if not block:
                    break
                answer += block
    except (OSError, ValueError) as exc:
        raise ClamError("clamd ne répond pas" if isinstance(exc, TimeoutError) else f"clamd injoignable ({getattr(exc, 'strerror', None) or exc})") from None
    return answer.split(b"\0")[0].decode("utf-8", "replace").strip()


def instream(data: bytes, path: str = SOCKET, timeout: float = 10.0) -> str:
    """Nom de la menace trouvée par clamd, ou ""."""
    answer = _talk(path, (b"zINSTREAM\0", struct.pack(">I", len(data)), data, struct.pack(">I", 0)), timeout)
    if answer.endswith(" OK"):
        return ""
    found = re.fullmatch(r"stream: (.+) FOUND", answer)
    if not found:
        raise ClamError(f"réponse de clamd : {answer[:120] or 'vide'}")
    return found.group(1)[:200]


def ping(path: str = SOCKET, timeout: float = 2.0) -> bool:
    try:
        return _talk(path, (b"zPING\0",), timeout) == "PONG"
    except ClamError:
        return False


# --------------------------------------------------------------------------- mémoire et signatures

def memory_mb(path: str = "/proc/meminfo") -> int:
    try:
        found = re.search(r"MemTotal:\s+(\d+) kB", Path(path).read_text())
        return int(found.group(1)) // 1024 if found else 0
    except OSError:
        return 0


def effective(mode: str, memory: int | None = None) -> bool:
    """L'antivirus doit-il tourner ? (« auto » : si la machine a assez de mémoire)"""
    memory = memory_mb() if memory is None else memory
    return mode == "on" or (mode == "auto" and memory >= MIN_MEMORY_MB)


def databases(directory: Path = DB_DIR) -> list:
    """Bases présentes : [{"name", "version", "signatures", "built", "modified", "size"}]"""
    out = []
    try:
        paths = sorted(p for p in directory.iterdir() if p.is_file() and p.suffix.lstrip(".").lower() in DB_EXTENSIONS and p.name != ALLOW_FILE)
    except OSError:
        return []
    for path in paths:
        try:
            st = path.stat()
            entry = {"name": path.name, "version": "", "signatures": 0, "built": 0, "modified": int(st.st_mtime), "size": st.st_size}
            with open(path, "rb") as fh:
                head = fh.read(512)
                if head.startswith(b"ClamAV-VDB:"):
                    fields = head.decode("latin-1").split(":")
                    # ClamAV-VDB:date avec heure « 08-32 »:version:signatures:niveau:md5:signature:auteur:secondes
                    entry["version"], entry["signatures"] = fields[2].strip()[:12], int(fields[3])
                    seconds = fields[8].strip() if len(fields) > 8 else ""
                    entry["built"] = int(seconds) if seconds.isdigit() else 0
                elif st.st_size < 64 * 1024 * 1024 and path.suffix not in (".cbc",):
                    entry["signatures"] = head.count(b"\n") + sum(block.count(b"\n") for block in iter(lambda: fh.read(1 << 20), b""))
        except (OSError, ValueError, IndexError):
            continue
        out.append(entry)
    return out


def has_signatures(directory: Path = DB_DIR) -> bool:
    return any(d["name"].rsplit(".", 1)[-1] not in _ACCESSORY for d in databases(directory))


def read_json(path: Path) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write_json(path: Path, data: dict, mode: int = 0o644) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def settings(directory: Path = CONF_DIR) -> dict:
    """Ce que la section « antivirus » demande : {"enabled", "mode", "updates", "allowed": [sha256]}."""
    return {"enabled": False, "mode": "off", "updates": True, "allowed": [], **read_json(Path(directory) / "clamav.json")}


# --------------------------------------------------------------------------- état

_REASONS = (
    (r"couldn't resolve proxy", "le nom du proxy est introuvable (DNS)"), (r"couldn't resolve|could not resolve", "le nom du serveur est introuvable (DNS)"),
    (r"couldn't connect|failed to connect|connection refused", "connexion au serveur impossible"), (r"timeout was reached|timed out", "le serveur ne répond pas"),
    (r"ssl|certificate", "la connexion sécurisée au serveur a été refusée"), (r"\b407\b|proxy authentication", "le proxy refuse l'identifiant ou le mot de passe"),
    (r"\b(?:403|429)\b|rate.?limit|cool-?down", "le serveur refuse la demande (trop de téléchargements, réessayez plus tard)"), (r"\b404\b|not found", "fichier absent du serveur"),
    (r"no space|write", "écriture impossible (disque plein ?)"),
)


def reason(lines: list) -> str:
    """Cause d'un échec de freshclam, en clair ; vide s'il n'y a pas d'erreur."""
    errors = [line for line in lines if "ERROR" in line]
    if not errors:
        return ""
    text = "\n".join(line for line in lines if re.search(r"ERROR|WARNING", line)).lower()
    for pattern, french in _REASONS:
        if re.search(pattern, text):
            return french
    return re.sub(r"^.*(?:ERROR|->):?\s*", "", errors[-1]).strip()[:200]


def last_log(path: Path = FRESHCLAM_LOG) -> dict:
    """Dernier passage de freshclam d'après son journal : {"at" (secondes), "ok", "message"} ; « ok » vaut None s'il n'est pas terminé."""
    try:
        with open(path, "rb") as fh:
            fh.seek(max(0, os.fstat(fh.fileno()).st_size - 32768))
            lines = fh.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return {}
    start = max((i for i, line in enumerate(lines) if line.endswith("-> --------------------------------------")), default=-1)
    if start < 0:
        return {}
    try:
        at = int(time.mktime(time.strptime(lines[start].split(" -> ")[0].strip(), "%a %b %d %H:%M:%S %Y")))
    except (ValueError, OverflowError):
        at = 0
    message = reason(lines[start:])
    done = any(re.search(r"up[- ]to[- ]date|updated \(version", line) for line in lines[start:])
    return {"at": at, "ok": False if message else True if done else None, "message": message}


def _run(cmd, timeout: int = 60):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return subprocess.CompletedProcess(cmd, 1, "", str(exc))


def status(run=_run) -> dict:
    conf, bases = settings(), databases()
    alive = ping()
    main = [b for b in bases if b["name"].rsplit(".", 1)[-1] not in _ACCESSORY]
    daily = next((b for b in main if b["name"].startswith("daily.")), None)
    newest = daily or max(main, key=lambda b: b["modified"], default=None)
    version = ""
    with contextlib.suppress(OSError, ClamError):
        version = _talk(SOCKET, (b"zVERSION\0",), 2.0).split("/")[0] if alive else ""
    return {"ok": True, "mode": conf["mode"], "enabled": bool(conf["enabled"]), "updates": bool(conf["updates"]), "memory_mb": memory_mb(), "min_memory_mb": MIN_MEMORY_MB,
            "clamd": alive, "clamd_unit": run(["systemctl", "is-active", CLAMD]).stdout.strip() == "active",
            "freshclam_unit": run(["systemctl", "is-active", FRESHCLAM]).stdout.strip() == "active",
            "version": version if version.startswith("ClamAV") else "", "databases": bases[:60], "signatures": sum(b["signatures"] for b in main),
            "daily": daily["version"] if daily else "", "built": (newest["built"] or newest["modified"]) if newest else 0,
            "updated": max((b["modified"] for b in main), default=0), "ready": bool(main), "last": last_log(), "manual": read_json(RESULT_PATH),
            "updating": run(["systemctl", "is-active", "spambuntu-clamav-update.service"]).stdout.strip() in ("active", "activating")}


# --------------------------------------------------------------------------- services

def _digest(*paths) -> str:
    h = hashlib.sha256()
    for path in paths:
        with contextlib.suppress(OSError):
            h.update(Path(path).read_bytes())
        h.update(b"|")
    return h.hexdigest()[:16]


def _allowed_file(conf: dict, directory: Path) -> bool:
    """Écrit les empreintes autorisées au format ClamAV (.sfp). Vrai si le fichier a changé."""
    path = directory / ALLOW_FILE
    text = "".join(f"{h}:*:Spambuntu.autorisee:73\n" for h in conf["allowed"] if re.fullmatch(r"[0-9a-f]{64}", str(h)))
    try:
        current = path.read_text()
    except OSError:
        current = ""
    if text == current:
        return False
    if text:
        path.write_text(text)
        os.chmod(path, 0o644)
    else:
        path.unlink(missing_ok=True)
    return True


def ensure(run=_run, directory: Path = DB_DIR, conf_dir: Path = CONF_DIR, state_path: Path = STATE_PATH) -> list:
    """Met les services en accord avec la configuration. Renvoie la liste des actions faites. Idempotent."""
    conf, state, done = settings(conf_dir), read_json(state_path), []
    active = lambda unit: run(["systemctl", "is-active", "--quiet", unit]).returncode == 0        # noqa: E731
    new = {"units": _digest(*DROPINS), "clamd": _digest(CLAMD_CONF), "freshclam": _digest(FRESHCLAM_CONF)}
    if new["units"] != state.get("units"):
        run(["systemctl", "daemon-reload"])
        done.append("unités relues")
    if state.get("boot") is None:                           # les services sont pilotés ici, pas par l'activation au démarrage
        run(["systemctl", "disable", CLAMD_SOCKET_UNIT, CLAMD, FRESHCLAM])
    if conf["mode"] == "auto" and bool(conf["enabled"]) != effective("auto"):
        # Mémoire ajoutée ou retirée à la machine depuis le dernier réglage : la configuration est rendue à nouveau, dans une unité à
        # part (elle relance celle-ci).
        run(["systemd-run", "--no-block", "--collect", "--quiet", "/usr/local/sbin/spambuntu-config", "apply"])
        done.append("mémoire de la machine modifiée : le choix automatique est refait")
    if not conf["enabled"]:
        for unit in (CLAMD_SOCKET_UNIT, CLAMD, FRESHCLAM):
            if active(unit):
                run(["systemctl", "stop", unit])
                done.append(f"{unit} arrêté")
        write_json(state_path, {**new, "boot": True})
        return done
    changed = _allowed_file(conf, directory) if directory.is_dir() else False
    if not conf["updates"]:
        if active(FRESHCLAM):
            run(["systemctl", "stop", FRESHCLAM])
            done.append("mise à jour des signatures arrêtée")
    elif not active(FRESHCLAM):
        run(["systemctl", "start", FRESHCLAM])
        done.append("mise à jour des signatures démarrée")
    elif state.get("freshclam") not in (None, new["freshclam"]):
        run(["systemctl", "restart", FRESHCLAM])
        done.append("mise à jour des signatures redémarrée")
    if not has_signatures(directory):
        if active(CLAMD_SOCKET_UNIT):                       # une socket ouverte ferait démarrer clamd en vain à chaque message
            run(["systemctl", "stop", CLAMD_SOCKET_UNIT])
        run(["systemctl", "stop", CLAMD])                   # essai fait par le paquet au premier démarrage : ni relance, ni panne affichée
        run(["systemctl", "reset-failed", CLAMD])
        done.append("aucune signature : clamd attend le premier téléchargement")
        new["clamd"] = ""
    elif not active(CLAMD):
        run(["systemctl", "start", "--no-block", CLAMD])
        done.append("clamd démarré")
    elif state.get("clamd") not in (None, new["clamd"]):
        run(["systemctl", "restart", CLAMD])
        done.append("clamd redémarré")
    elif changed:
        with contextlib.suppress(ClamError):
            _talk(SOCKET, (b"zRELOAD\0",), 5.0)
        done.append("signatures relues")
    write_json(state_path, {**new, "boot": True})
    return done


def update(run=_run) -> dict:
    """Télécharge les signatures maintenant. Le service est arrêté pendant l'opération : freshclam verrouille son journal."""
    if not settings()["enabled"]:
        result = {"ok": False, "message": "L'antivirus est désactivé"}
    else:
        run(["systemctl", "stop", FRESHCLAM])
        res = run(["freshclam", "--foreground", "--stdout"], timeout=1500)
        if settings()["updates"]:
            run(["systemctl", "start", FRESHCLAM])
        text = (res.stdout or "") + (res.stderr or "")
        if res.returncode == 0:
            updated = re.findall(r"^(\S+) updated \(version: (\d+)", text, re.M)
            result = {"ok": True, "message": "Signatures mises à jour : " + ", ".join(f"{n} {v}" for n, v in updated) if updated else "Les signatures étaient déjà à jour"}
        else:
            result = {"ok": False, "message": f"Échec du téléchargement : {reason(text.splitlines()) or f'freshclam a rendu le code {res.returncode}'}"}
    result["at"] = int(time.time())
    result["message"] = result["message"][:300]
    write_json(RESULT_PATH, result)
    if result["ok"]:
        ensure(run)
    return result


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-clamav", description=__doc__.split("\n\n")[0])
    ap.add_argument("cmd", choices=("status", "ensure", "update"))
    args = ap.parse_args(argv)
    if args.cmd == "status":
        print(json.dumps(status(), ensure_ascii=False))
        return 0
    if os.geteuid() != 0:
        print("Cette commande doit être exécutée en root", file=sys.stderr)
        return 1
    if args.cmd == "ensure":
        for line in ensure():
            print(line)
        return 0
    result = update()
    print(result["message"])
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
