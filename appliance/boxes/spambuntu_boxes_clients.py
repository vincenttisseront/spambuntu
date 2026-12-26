#!/usr/bin/env python3
"""Autoconfiguration des logiciels de messagerie et outil Outlook : réglages et publication (nœud Boîtes, root).

  spambuntu-boxes-clients apply     applique la demande de la console s'il y en a une, puis publie
  spambuntu-boxes-clients show      affiche les réglages et l'état du connecteur

Réglages : /etc/spambuntu/clients.json. Publication, dans un dossier lisible par tous car tout y est public :
`autoconfig.json` (lu par spambuntu_boxes_autoconf.py) et `www/outlook/` (servi par nginx). Aucun compte n'y figure. Une
fonction désactivée retire ses fichiers.

L'outil Outlook est le même, octet pour octet, sur tous les nœuds : le nom du serveur voyage à côté de lui, dans un fichier
JSON que le script lit comme une donnée et contrôle. Le connecteur (programme tiers) n'est accepté et publié que si son
empreinte SHA-256 est celle qui est inscrite ici et dans le script.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import html
import io
import ipaddress
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import time
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))        # « python3 -I » n'ajoute pas le dossier du script
import spambuntu_boxes as boxes  # noqa: E402

CONF_PATH = Path("/etc/spambuntu/clients.json")
STATE_DIR = boxes.STATE_DIR
REQUEST_NAME, STATUS_NAME = "clients-request.json", "clients-status.json"
UPLOAD_NAME = "clients-connecteur.zip"
SOURCE = Path(__file__).resolve().with_name("outlook")

DEFAULTS = {"enabled": False, "outlook": False, "dns_resolver": ""}

# Connecteur Outlook CalDav Synchronizer (AGPL). Mêmes valeurs dans outlook/Spambuntu-Outlook.ps1 (contrôlé par les tests).
CONNECTOR = {
    "version": "4.7.1",
    "size": 4169589,
    "sha256": "46ae790a0518936ad1e58d3c6723f53497136d35e88b1af56c1dfe299686846c",
    "url": "https://github.com/aluxnimm/outlookcaldavsynchronizer/releases/download/v4.7.1/OutlookCalDavSynchronizer-4.7.1.zip",
    "source": "https://github.com/aluxnimm/outlookcaldavsynchronizer/tree/v4.7.1",
}
CONNECTOR_NAME = "OutlookCalDavSynchronizer-4.7.1.zip"
TOOL_NAME = "spambuntu-outlook.zip"
TOOL_FILES = ("Spambuntu-Outlook.ps1", "Installer.cmd", "LISEZMOI.txt")

ClientsError = boxes.BoxesError


# --------------------------------------------------------------------------- réglages

def validate(raw) -> dict:
    if not isinstance(raw, dict) or set(raw) - set(DEFAULTS):
        raise ClientsError("Réglages des logiciels de messagerie illisibles")
    cfg = {**DEFAULTS, **raw}
    for name in ("enabled", "outlook"):
        if not isinstance(cfg[name], bool):
            raise ClientsError("Réglages des logiciels de messagerie illisibles")
    if cfg["dns_resolver"] != "":
        try:
            address = ipaddress.ip_address(cfg["dns_resolver"] if isinstance(cfg["dns_resolver"], str) else "")
        except ValueError:
            raise ClientsError("Serveur DNS : indiquez une adresse IP") from None
        if address.is_multicast or address.is_unspecified:
            raise ClientsError("Serveur DNS : indiquez une adresse IP")
        cfg["dns_resolver"] = str(address)
    return cfg


def load(path: Path = CONF_PATH) -> dict:
    try:
        return validate(json.loads(path.read_text(encoding="utf-8")))
    except FileNotFoundError:
        return dict(DEFAULTS)
    except (OSError, ValueError, RecursionError) as exc:
        raise ClientsError(f"Réglages illisibles ({path}) : {type(exc).__name__}") from None


def publishable(hostname: str) -> bool:
    """Un nom complet est nécessaire : c'est lui que porte le certificat et que les logiciels contactent."""
    return bool(boxes.DOMAIN_RE.fullmatch(hostname))


# --------------------------------------------------------------------------- connecteur

def read_upload(path: Path) -> bytes:
    """Fichier déposé par la console : ordinaire, sans suivre de lien, de la taille attendue et avec la bonne empreinte."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise ClientsError(f"Connecteur illisible : {exc.strerror}") from None
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise ClientsError("Connecteur refusé : ce n'est pas un fichier ordinaire")
        data = fh.read(CONNECTOR["size"] + 1)
    check_connector(data)
    return data


def check_connector(data: bytes) -> None:
    if len(data) != CONNECTOR["size"] or hashlib.sha256(data).hexdigest() != CONNECTOR["sha256"]:
        raise ClientsError(f"Connecteur refusé : ce n'est pas le fichier {CONNECTOR_NAME} de la publication officielle (empreinte différente)")


def write_bytes(path: Path, data: bytes, mode: int = 0o644) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            os.fchmod(fh.fileno(), mode)
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


# --------------------------------------------------------------------------- publication

def windows_text(data: bytes) -> bytes:
    """Fins de ligne de Windows, quelle que soit la façon dont git a posé le fichier (cmd.exe lit mal un fichier Unix)."""
    return data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")


def tool_archive(hostname: str, source: Path = SOURCE) -> bytes:
    """Archive de l'outil : fichiers fixes et reglages.json. Dates fixes : même contenu, même empreinte."""
    out = io.BytesIO()
    settings = json.dumps({"serveur": hostname}).encode("ascii") + b"\r\n"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in [*((n, windows_text((source / n).read_bytes())) for n in TOOL_FILES), ("reglages.json", settings)]:
            info = zipfile.ZipInfo(f"Spambuntu-Outlook/{name}", (2026, 1, 1, 0, 0, 0))
            info.compress_type, info.external_attr = zipfile.ZIP_DEFLATED, 0o644 << 16
            archive.writestr(info, data)
    return out.getvalue()


def page(hostname: str, tool_digest: str, connector: bool, source: Path = SOURCE) -> str:
    text = (source / "page.html").read_text(encoding="utf-8")
    local = (f'<p>Poste sans accès à internet : l\'outil prend le connecteur sur ce serveur (<a href="{CONNECTOR_NAME}">{CONNECTOR_NAME}</a>).</p>'
             if connector else "")
    values = {"HOTE": html.escape(hostname), "OUTIL": TOOL_NAME, "EMPREINTE": tool_digest, "LOCAL": local,
              "VERSION": CONNECTOR["version"], "SOURCE": html.escape(CONNECTOR["source"])}
    return re.sub(r"@@([A-Z]+)@@", lambda m: values[m.group(1)], text)


def publish(cfg: dict, box: dict, base: Path, source: Path = SOURCE) -> str:
    """Écrit (ou retire) les fichiers publics. Retourne le message d'état."""
    base.mkdir(parents=True, exist_ok=True)
    www = base / "www" / "outlook"
    ready = publishable(box["hostname"])
    if cfg["enabled"] and ready:
        boxes.write_atomic(base / "autoconfig.json", json.dumps({"hostname": box["hostname"], "domains": box["domains"]}) + "\n")
    else:
        (base / "autoconfig.json").unlink(missing_ok=True)
    if cfg["outlook"] and ready:
        for folder in (www.parent, www):
            folder.mkdir(exist_ok=True)
            os.chmod(folder, 0o755)
        connector = base / CONNECTOR_NAME
        present = connector.is_file()
        if present:
            data = connector.read_bytes()
            check_connector(data)
            write_bytes(www / CONNECTOR_NAME, data)
        tool = tool_archive(box["hostname"], source)
        write_bytes(www / TOOL_NAME, tool)
        write_bytes(www / "page.css", (source / "page.css").read_bytes())
        write_bytes(www / "index.html", page(box["hostname"], hashlib.sha256(tool).hexdigest(), present, source).encode())
        known = {TOOL_NAME, "page.css", "index.html", *([CONNECTOR_NAME] if present else [])}
        for stale in www.iterdir():             # connecteur d'une version précédente
            if stale.name not in known:
                stale.unlink()
    elif www.exists():
        shutil.rmtree(www)
    for stale in base.glob("OutlookCalDavSynchronizer-*.zip"):
        if stale.name != CONNECTOR_NAME:
            stale.unlink()
    if (cfg["enabled"] or cfg["outlook"]) and not ready:
        return "En attente : renseignez un nom d'hôte complet dans Réglages"
    return "Configuration appliquée"


def apply(conf: Path = CONF_PATH, boxes_conf: Path = boxes.CONF_PATH, state: Path = STATE_DIR, group: str | None = "spambuntu",
          source: Path = SOURCE) -> tuple:
    """(succès, message, demande traitée). La demande et le fichier déposé sont toujours retirés."""
    request, upload, base = state / "user" / REQUEST_NAME, state / "user" / UPLOAD_NAME, state / "clients"
    base.mkdir(parents=True, exist_ok=True)
    asked = False
    try:
        if os.path.lexists(upload):
            asked = True
            try:
                write_bytes(base / CONNECTOR_NAME, read_upload(upload))
            finally:
                with contextlib.suppress(OSError):
                    os.unlink(upload)
        if os.path.lexists(request):
            asked, seen = True, boxes.request_stat(request)
            try:
                data, seen = boxes.read_request(request)
                boxes.write_atomic(conf, json.dumps(validate(data), indent=2) + "\n", 0o640, group)
            finally:
                boxes.discard_request(request, seen)
        return True, publish(load(conf), boxes.load_config(boxes_conf), base, source), asked
    except ClientsError as exc:
        return False, str(exc), asked
    except (OSError, ValueError, KeyError) as exc:
        return False, f"Erreur inattendue ({type(exc).__name__}) : {str(exc)[:200]}", asked


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-boxes-clients", description=__doc__.split("\n\n")[0])
    ap.add_argument("command", choices=("apply", "show"))
    args = ap.parse_args(argv)
    if args.command == "show":
        try:
            print(json.dumps({**load(), "connecteur": (STATE_DIR / "clients" / CONNECTOR_NAME).is_file()}, indent=2))
        except ClientsError as exc:
            print(f"Erreur : {exc}", file=sys.stderr)
            return 1
        return 0
    if os.geteuid() != 0:
        print("Erreur : cette commande doit être exécutée en root", file=sys.stderr)
        return 1
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    with open(STATE_DIR / "clients.lock", "w", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        ok, message, asked = apply()
        pending = asked and any(os.path.lexists(STATE_DIR / "user" / n) for n in (REQUEST_NAME, UPLOAD_NAME))
        if pending:                             # demande arrivée pendant l'application : systemd ignore ce second démarrage
            ok, message, _ = apply()
        boxes.write_atomic(STATE_DIR / "user" / STATUS_NAME, json.dumps(
            {"ok": ok, "message": message, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}, ensure_ascii=False))
    print(message if ok else f"Erreur : {message}", file=sys.stdout if ok else sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
