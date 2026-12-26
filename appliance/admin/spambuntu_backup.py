#!/usr/bin/env python3
"""Sauvegarde et restauration de la configuration de l'appliance.

  spambuntu-backup create < JSON      archive chiffrée {"passphrase", "groups"} remise à la console
  spambuntu-backup open < JSON        ouvre une archive {"file", "passphrase"} et décrit son contenu, sans rien changer
  spambuntu-backup list               sauvegardes présentes sur l'appliance
  spambuntu-backup fetch|delete       {"name"} : télécharge ou supprime une sauvegarde planifiée
  spambuntu-backup restore --from-request   applique la demande de la console (spambuntu-restore.service)
  spambuntu-backup scheduled [--now]  sauvegarde planifiée (minuterie)
  spambuntu-backup sftp-key|sftp-scan clé publique de l'appliance ; clé du serveur distant {"host", "port"}
  spambuntu-backup restore-file FICHIER [--groups a,b]   en ligne de commande : la phrase secrète est demandée

Une archive (.sbk) contient un en-tête lisible (version, date, machine), puis un tar.gz chiffré en AES-256-GCM. La clé est
dérivée de la phrase secrète par scrypt ; l'en-tête est authentifié. Phrase perdue : archive illisible, sans recours.

Restauration : tout est contrôlé avant d'écrire (format, chemins, chaque section revalidée), une copie de sécurité est prise, puis
l'ensemble passe par la même transaction que la console (Postfix et Rspamd contrôlent). Au moindre refus, tout revient en
arrière. Les comptes et les fichiers système exigent, en plus, un ticket d'administrateur (voir spambuntu_accounts).
"""
from __future__ import annotations

import argparse
import base64
import configparser
import contextlib
import getpass
import grp
import hashlib
import io
import json
import os
import pwd
import re
import secrets
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import zlib
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
sys.path[:0] = [str(HERE), str(HERE.parent / "mail"), str(HERE.parent / "config"), str(HERE.parent / "ai"), str(HERE.parent / "sandbox"), str(HERE.parent / "common")]
import spambuntu_accounts as accounts  # noqa: E402
import spambuntu_audit as auditlog  # noqa: E402
import spambuntu_config as config  # noqa: E402
import spambuntu_health as health  # noqa: E402
import spambuntu_mail as mailcfg  # noqa: E402

BASE = Path("/var/lib/spambuntu/backup")
USER_DIR = BASE / "user"                                    # demandes et fichiers envoyés par la console
STAGED = BASE / "staged"                                    # contenus ouverts, en attente de confirmation (root seulement)
PLANNED = BASE / "planned"                                  # sauvegardes planifiées, chiffrées
AUTOMATIC = Path("/var/lib/spambuntu/backups")              # copies faites avant une mise à jour ou une restauration, non chiffrées, root seulement
SFTP_KEY = Path("/etc/spambuntu/secrets/backup_ed25519")
MAGIC = b"SPAMBUNTU-BACKUP\n"
SCRYPT = {"n": 2 ** 16, "r": 8, "p": 1}
MAX_FILE, MAX_CONTENT, MAX_MEMBERS = 64 * 1024 * 1024, 200 * 1024 * 1024, 5000
STAGED_TTL = 1800
NAME_RE = re.compile(r"(sauvegarde|config|avant-restauration)-[A-Za-z0-9._-]{1,120}\.(sbk|tar\.gz)")
UPLOAD_RE = re.compile(r"upload-[a-f0-9]{16}\.sbk")

GROUPS = {                                                  # ordre d'affichage : (titre, explication, droit d'administrateur nécessaire)
    "mail": ("Messagerie, règles et listes", "Domaines, seuils, règles de filtrage, listes de blocage et sûre", False),
    "sections": ("Réglages des pages", "Chaque page de réglages, secrets compris", False),
    "ai": ("Analyse IA", "Serveur, modèles, jeton", False),
    "dkim": ("Clés DKIM", "Signature du courrier sortant", False),
    "portal": ("Portail et listes personnelles", "Clé des liens signés, certificat, listes des utilisateurs", False),
    "sandbox": ("Workers du sandbox", "Autorité interne et workers appairés : ils se reconnectent sans nouvel appairage", False),
    "archive": ("Clés de l'archive du courrier", "Sans elles, une copie de l'archive est illisible. Les messages archivés, eux, ne sont pas dans la sauvegarde", True),
    "tls": ("Certificats", "Console et réception du courrier", False),
    "accounts": ("Comptes de la console", "Mots de passe, double authentification, rôles, jetons", True),
    "system": ("Fichiers de l'appliance", "Adresse d'écoute de la console, réglages des mises à jour", True),
}
# (groupe, répertoire, motif des chemins relatifs). Le premier motif qui convient décide du groupe ; ce qui ne correspond à rien n'est ni
# sauvegardé ni restauré. Un nouveau répertoire /etc/spambuntu-xxx est pris d'office dans « Fichiers de l'appliance ».
PLACES = (
    (None, "/etc/spambuntu", r"secrets/(audit\.key|accounts-\d+\.json|\..*)|update-pubkey\.pem|role|console-(accounts|nodes)\.json|siem/.*|(.*/)?\.[^/]*"),
    ("mail", "/etc/spambuntu", r"mail\.json"),
    ("accounts", "/etc/spambuntu", r"webui\.json|secrets/accounts\.json"),
    ("sections", "/etc/spambuntu", r"conf\.d/[a-z][a-z0-9_]{1,30}\.(json|secrets)|secrets/[a-z][a-z0-9_]{1,30}\.json"),
    ("tls", "/etc/spambuntu", r"tls/[A-Za-z0-9._-]+"),
    ("ai", "/etc/spambuntu-ai", r"[A-Za-z0-9._-]+"),
    ("portal", "/etc/spambuntu-portal", r"portal\.(key|crt|pem)"),
    ("portal", "/var/lib/spambuntu/portal", r"lists\.json"),
    ("dkim", "/var/lib/spambuntu/dkim", r"[A-Za-z0-9._/-]+"),
    ("archive", "/etc/spambuntu-archive", r"public\.pem|keys/[0-9a-f]{16}\.pem"),
    ("sandbox", "/etc/spambuntu-sandbox", r"[A-Za-z0-9._/-]+"),
    ("sandbox", "/etc/spambuntu", r"sandbox/[A-Za-z0-9._/-]+|secrets/relay\.pem"),
    ("sandbox", "/var/lib/spambuntu/sandbox-gw", r"workers\.json"),
    ("system", "/etc/spambuntu", r"webui\.env|update\.conf|secrets/backup_ed25519(\.pub)?"),
)
# Pas un fichier : extrait de la base du sandbox, et remis dedans, par spambuntu-sandboxctl qui abandonne root (ce répertoire appartient à un
# service, root n'y lit ni n'y écrit rien lui-même).
WORKERS, WORKERS_TOOL = "/var/lib/spambuntu/sandbox-gw/workers.json", "usr/local/sbin/spambuntu-sandboxctl"
SANDBOX_CA, RELAY_KEY = "/etc/spambuntu-sandbox/pki/ca.crt", "/etc/spambuntu/secrets/relay.pem"
UPDATE_CONF, WEBUI_ENV = "/etc/spambuntu/update.conf", "/etc/spambuntu/webui.env"
# Réglages d'update.conf que le moteur de mise à jour suit en root (programmes, chemins, clé de confiance) : une sauvegarde, même envoyée par
# un administrateur de la console, ne les choisit pas. Admis : la valeur déjà en place sur cette machine, ou celle de l'installation.
ROOT_ONLY = {"systemctl": "systemctl", "pubkey": "/etc/spambuntu/update-pubkey.pem", "opt_dir": "/opt/spambuntu", "state_dir": "/var/lib/spambuntu/update",
             "backup_dir": "/var/lib/spambuntu/backups", "config_dir": "/etc/spambuntu", "log_file": "/var/log/spambuntu/update.log",
             "restart_units": "spambuntu-webui.service", "allow_nonroot": "", "token_file": "/etc/spambuntu/github-token",
             "repo": "vincenttisseront/spambuntu", "api_base": "https://api.github.com", "source": "releases", "branch": "main"}   # une branche n'est pas signée
RENDERED = {"/etc/spambuntu-portal"}                        # seuls les fichiers cités ci-dessus : le reste est produit par les sections


class BackupError(Exception):
    """Sauvegarde ou restauration refusée (message destiné à l'administrateur)."""


# --------------------------------------------------------------------------- chemins

def group_of(path: str):
    """Groupe d'un chemin absolu, ou None s'il n'a pas sa place dans une sauvegarde."""
    if path != os.path.normpath(path) or not path.startswith("/") or re.search(r"[\x00-\x1f]", path):
        return None
    for group, root, pattern in PLACES:
        if path.startswith(root + "/") and re.fullmatch(pattern, path[len(root) + 1:]):
            return group
    # Composant installé plus tard : ses fichiers de configuration, dans un répertoire à lui.
    top = re.match(r"/etc/(spambuntu-[a-z0-9-]+)/[A-Za-z0-9._/-]+$", path)
    known = {root for _, root, _ in PLACES} | RENDERED
    return "system" if top and f"/etc/{top.group(1)}" not in known and not path.endswith(".tmp") else None


def collect(groups=None, root: Path = Path("/")) -> dict:
    """{chemin absolu: (données, mode, propriétaire)} de la configuration actuelle."""
    out = {}
    places = [Path("etc/spambuntu"), Path("var/lib/spambuntu/portal"), Path("var/lib/spambuntu/dkim"),
              *sorted(p.relative_to(root) for p in (root / "etc").glob("spambuntu-*") if p.is_dir())]
    for place in places:
        for path in sorted((root / place).rglob("*")):
            name = "/" + str(path.relative_to(root))
            group = group_of(name)
            if group is None or groups is not None and group not in groups or path.is_symlink() or not path.is_file():
                continue
            st = path.stat()
            if st.st_size > MAX_FILE:
                raise BackupError(f"Fichier trop gros pour une sauvegarde : {name}")
            out[name] = (path.read_bytes(), stat.S_IMODE(st.st_mode) & 0o755, _names(st))
    if groups is None or "sandbox" in groups:
        workers = sandbox_workers(root, "export-workers").get("workers")
        if workers:
            out[WORKERS] = (json.dumps(workers, ensure_ascii=False, indent=1).encode(), 0o600, "root:root")
    return out


def sandbox_workers(root: Path, *args: str, stdin: bytes = b"") -> dict:
    """Liste des workers appairés, lue ou reprise par le programme du sandbox ; {} s'il n'est pas installé."""
    tool = root / WORKERS_TOOL
    if not tool.is_file():
        return {}
    try:
        r = subprocess.run([str(tool), *args], input=stdin, capture_output=True, timeout=60, check=False)
        data = json.loads(r.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        data = {"error": "le programme du sandbox ne répond pas"}
    if not data.get("ok"):
        raise BackupError(f"Workers du sandbox : {str(data.get('error', 'échec'))[:200]}")
    return data


def _names(st) -> str:
    try:
        return f"{pwd.getpwuid(st.st_uid).pw_name}:{grp.getgrgid(st.st_gid).gr_name}"
    except KeyError:
        return "root:root"


def version() -> str:
    try:
        return (HERE.parent / "VERSION").read_text(encoding="utf-8").strip()
    except OSError:
        return "dev"


# --------------------------------------------------------------------------- archive

def pack(files: dict, meta: dict) -> bytes:
    """tar.gz : manifest.json (métadonnées, mode, propriétaire et empreinte de chaque fichier), puis les fichiers."""
    listing = {name: {"mode": mode, "owner": owner, "sha256": hashlib.sha256(data).hexdigest()} for name, (data, mode, owner) in files.items()}
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, data in [("manifest.json", json.dumps({**meta, "files": listing}, ensure_ascii=False).encode()), *((f"files{n}", d) for n, (d, _, _) in sorted(files.items()))]:
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o600, int(meta["created"])
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def unpack(data: bytes) -> tuple:
    """(métadonnées, {chemin: (données, mode, propriétaire)}). Refuse tout chemin inattendu, lien, doublon ou démesure."""
    contents, total = {}, 0
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            for count, member in enumerate(tar, 1):
                total += member.size
                if count > MAX_MEMBERS or total > MAX_CONTENT:
                    raise BackupError("Archive démesurée")
                if member.isdir():
                    continue
                if not member.isfile() or member.name in contents:
                    raise BackupError(f"Archive refusée : élément inattendu ({member.name[:80]})")
                contents[member.name] = (tar.extractfile(member).read(), member)
    except (tarfile.TarError, OSError, EOFError, zlib.error) as exc:
        raise BackupError(f"Archive illisible ({type(exc).__name__})") from None
    if "manifest.json" in contents:
        try:
            meta = json.loads(contents.pop("manifest.json")[0])
            listing = meta.pop("files")
            assert isinstance(listing, dict) and isinstance(meta, dict)
        except (ValueError, KeyError, AssertionError):
            raise BackupError("Archive illisible : sommaire abîmé") from None
        files = {}
        for name, entry in listing.items():
            found = contents.pop(f"files{name}", None)
            if group_of(name) is None:
                raise BackupError(f"Archive refusée : emplacement inattendu ({name[:80]})")
            if found is None or hashlib.sha256(found[0]).hexdigest() != entry.get("sha256"):
                raise BackupError(f"Archive abîmée : {name[:80]}")
            files[name] = (found[0], int(entry.get("mode", 0o600)) & 0o755, str(entry.get("owner", "root:root")))
        if contents:
            raise BackupError("Archive refusée : fichier absent du sommaire")
        return meta, files
    # Copie faite par le programme de mise à jour : le répertoire /etc/spambuntu tel quel.
    files = {}
    for name, (blob, member) in contents.items():
        path = "/etc/spambuntu/" + name.removeprefix("etc-spambuntu/")
        if name.startswith("etc-spambuntu/") and group_of(path):
            files[path] = (blob, member.mode & 0o755, f"{member.uname or 'root'}:{member.gname or 'root'}")
    if not files:
        raise BackupError("Cette archive ne contient pas de configuration de Spambuntu")
    return {"created": 0, "version": "", "host": ""}, files


def _derive(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(passphrase.encode("utf-8"), salt=salt, n=n, r=r, p=p, maxmem=256 * n * r * p, dklen=32)


def encrypt(data: bytes, passphrase: str, meta: dict) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    header = json.dumps({"format": 1, **SCRYPT, "salt": base64.b64encode(salt).decode(), "nonce": base64.b64encode(nonce).decode(), **meta}, ensure_ascii=False).encode()
    prefix = MAGIC + struct.pack(">I", len(header)) + header
    return prefix + AESGCM(_derive(passphrase, salt, **SCRYPT)).encrypt(nonce, data, prefix)


def read_header(blob: bytes) -> tuple:
    """(en-tête, longueur du préfixe) ou BackupError."""
    try:
        if not blob.startswith(MAGIC):
            raise ValueError
        size = struct.unpack(">I", blob[len(MAGIC):len(MAGIC) + 4])[0]
        end = len(MAGIC) + 4 + size
        if size > 65536 or len(blob) < end:
            raise ValueError
        header = json.loads(blob[len(MAGIC) + 4:end])
        n, r, p = (header[k] for k in ("n", "r", "p"))
        if header["format"] != 1 or not all(isinstance(x, int) for x in (n, r, p)) or n not in (2 ** i for i in range(14, 19)) or not 1 <= r <= 16 or not 1 <= p <= 4:
            raise BackupError("Cette sauvegarde vient d'une version plus récente de Spambuntu : mettez l'appliance à jour d'abord")
        return header, end
    except (ValueError, KeyError, struct.error, TypeError):
        raise BackupError("Ce fichier n'est pas une sauvegarde de Spambuntu") from None


def decrypt(blob: bytes, passphrase: str) -> bytes:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    header, end = read_header(blob)
    try:
        salt, nonce = base64.b64decode(header["salt"]), base64.b64decode(header["nonce"])
        return AESGCM(_derive(passphrase, salt, header["n"], header["r"], header["p"])).decrypt(nonce, blob[end:], blob[:end])
    except (InvalidTag, ValueError, KeyError):
        raise BackupError("Phrase secrète incorrecte, ou fichier abîmé") from None


def make(passphrase: str, groups=None, root: Path = Path("/")) -> tuple:
    """(nom de fichier, archive chiffrée)."""
    host = re.sub(r"[^A-Za-z0-9-]", "", socket.gethostname().split(".")[0]) or "spambuntu"
    meta = {"created": int(time.time()), "version": version(), "host": socket.gethostname()}
    files = collect(groups, root)
    if not files:
        raise BackupError("Rien à sauvegarder dans cette sélection")
    return f"sauvegarde-{host}-{time.strftime('%Y%m%d-%H%M%S')}.sbk", encrypt(pack(files, meta), passphrase, meta)


# --------------------------------------------------------------------------- contrôle du contenu

def _json(files: dict, name: str):
    if name not in files:
        return None
    try:
        return json.loads(files[name][0].decode("utf-8"))
    except ValueError:
        raise BackupError(f"Contenu illisible : {name}") from None


def section_names(files: dict) -> list:
    names = {Path(n).stem for n in files if n.startswith("/etc/spambuntu/conf.d/") and n.endswith(".json")}
    return sorted(names)


def _lines(text: str) -> list:
    """Lignes telles que les voient ceux qui liront le fichier (Python, systemd) : \r seul en termine une, U+2028 ou \f non."""
    return re.split(r"\r\n|\r|\n", text)


def _update_settings(text: str) -> dict:
    parser = configparser.ConfigParser(interpolation=None)
    parser.read_string("\n".join(_lines(text)))
    return {k: v.strip() for k, v in parser["update"].items()} if parser.has_section("update") else {}


def check_system(files: dict, root: Path) -> None:
    """Fichiers de l'appliance : rien qui fasse exécuter ou lire autre chose à root, ni à la console."""
    if UPDATE_CONF in files:
        wanted = _update_settings(files[UPDATE_CONF][0].decode("utf-8"))
        try:
            here = _update_settings((root / UPDATE_CONF.lstrip("/")).read_text(encoding="utf-8"))
        except (OSError, ValueError, configparser.Error):
            here = {}
        for key, default in ROOT_ONLY.items():
            if wanted.get(key, "") not in ("", default, here.get(key, "")):
                raise BackupError(f"update.conf change « {key} », un réglage réservé à root : modifiez-le sur l'appliance, puis restaurez")
    if WEBUI_ENV in files:
        for line in _lines(files[WEBUI_ENV][0].decode("utf-8")):
            if line.strip() and not re.fullmatch(r"\s*(#.*|SPAMBUNTU_BIND=[A-Za-z0-9.:\[\]-]+|SPAMBUNTU_TLS_ARGS=(\s*--(certfile|keyfile)=/etc/spambuntu/tls/[A-Za-z0-9._-]+)*)\s*", line):
                raise BackupError("webui.env contient autre chose que l'adresse d'écoute et le certificat de la console")


def check(files: dict, chosen: set, root: Path = Path("/")) -> dict:
    """Valide chaque élément choisi avec le code de CETTE version. {élément: message d'erreur ou « »}."""
    out = {}
    for item in chosen:
        try:
            if item == "mail":
                mailcfg.validate(_json(files, "/etc/spambuntu/mail.json"))
            elif item.startswith("section:"):
                name = item[8:]
                raw = {**_json(files, f"/etc/spambuntu/conf.d/{name}.json"), **(_json(files, f"/etc/spambuntu/secrets/{name}.json") or {})}
                config.get(name).validate(config.read_back(config.get(name), raw))
            elif item == "ai":
                import spambuntu_ai
                raw = _json(files, "/etc/spambuntu-ai/ai.json")
                if raw is not None:
                    spambuntu_ai.validate(raw)
            elif item == "accounts":
                check_accounts(files)
            elif item == "system":
                check_system(files, root)
            elif item in ("sandbox", "portal"):
                [_json(files, n) for n in files if group_of(n) == item and n.endswith(".json")]
                if item == "sandbox":
                    check_sandbox(files)
            out[item] = ""
        except (BackupError, mailcfg.MailError, config.ConfigError, accounts.AccountError) as exc:
            out[item] = str(exc)
        except Exception as exc:                        # noqa: BLE001 - un contenu hostile ne doit pas interrompre le contrôle des autres
            out[item] = f"Contenu refusé ({type(exc).__name__})"
    return out


def check_sandbox(files: dict) -> None:
    """Workers et autorité interne : une liste contrôlée champ par champ, quatre fichiers qui vont ensemble."""
    import spambuntu_sandbox_pki as pki
    import spambuntu_sandbox_store as store
    try:
        if WORKERS in files:
            store.clean_workers(_json(files, WORKERS))
        parts = {n.rsplit("/", 1)[1]: files[n][0] for n in files if n.startswith("/etc/spambuntu-sandbox/pki/")}
        if parts:
            with tempfile.TemporaryDirectory() as tmp:                  # créé 0700
                for name, data in parts.items():
                    (Path(tmp) / name).write_bytes(data)
                pki.verify(Path(tmp))
        if RELAY_KEY in files:                                          # sans elle, les workers refuseraient les versions de la passerelle restaurée
            with tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / "relay.pem").write_bytes(files[RELAY_KEY][0])
                pki.verify_relay(Path(tmp) / "relay.pem")
    except (store.StoreError, pki.PkiError) as exc:
        raise BackupError(str(exc)) from None


def check_accounts(files: dict) -> None:
    """Les comptes sauvegardés doivent s'ouvrir avec ce code et garder au moins un administrateur actif."""
    webui, data = _json(files, "/etc/spambuntu/webui.json"), _json(files, "/etc/spambuntu/secrets/accounts.json")
    if not isinstance(webui, dict) or not all(isinstance(webui.get(k), str) and webui[k] for k in ("admin_user", "password_hash", "secret_key")):
        raise BackupError("Comptes : webui.json est incomplet")
    with tempfile.TemporaryDirectory() as tmp:
        etc = Path(tmp)
        (etc / "secrets").mkdir()
        (etc / "webui.json").write_text(json.dumps(webui), encoding="utf-8")
        if data is not None:
            (etc / "secrets" / "accounts.json").write_text(json.dumps(data), encoding="utf-8")
        store = accounts.Store(etc, auditlog.Audit(etc / "audit", etc / "audit.key"))
        with store.open() as loaded:
            store._keep_one_admin(loaded)
            store.public(loaded)


def items_of(files: dict) -> list:
    """Éléments présents, dans l'ordre d'affichage : « mail », « section:digest »…"""
    present = {group_of(n) for n in files}
    out = []
    for group in GROUPS:
        if group == "sections":
            out += [f"section:{n}" for n in section_names(files)]
        elif group in present:
            out.append(group)
    return out


def paths_of(files: dict, item: str) -> list:
    if item.startswith("section:"):
        name = item[8:]
        wanted = {f"/etc/spambuntu/conf.d/{name}.json", f"/etc/spambuntu/conf.d/{name}.secrets", f"/etc/spambuntu/secrets/{name}.json"}
        return [n for n in files if n in wanted]
    return [n for n in files if group_of(n) == item]


def label_of(item: str) -> tuple:
    if item.startswith("section:"):
        try:
            return config.get(item[8:]).TITLE, "Réglages de cette page"
        except config.ConfigError:
            return item[8:], "Page inconnue de cette version"
    return GROUPS[item][:2]


def needs_admin(item: str) -> bool:
    return not item.startswith("section:") and GROUPS[item][2]


def describe(files: dict, meta: dict, root: Path = Path("/")) -> dict:
    """Aperçu pour la console : ce que contient l'archive, ce qui changerait, ce qui serait refusé. Aucun secret."""
    items = items_of(files)
    errors, out = check(files, set(items), root), []
    for item in items:
        paths, new, changed = paths_of(files, item), 0, 0
        for name in paths:
            if name == WORKERS:
                now = sandbox_workers(root, "export-workers").get("workers")
                new, changed = new + (not now), changed + (bool(now) and now != _json(files, name))
                continue
            here = root / name.lstrip("/")
            try:
                changed += here.read_bytes() != files[name][0]
            except OSError:
                new += 1
        title, about = label_of(item)
        out.append({"id": item, "title": title, "about": about, "files": len(paths), "error": errors[item], "admin": needs_admin(item),
                    "state": "new" if new == len(paths) else "changed" if new or changed else "same"})
    return {"meta": {k: meta.get(k) for k in ("created", "version", "host")}, "items": out, "installed": version()}


# --------------------------------------------------------------------------- échanges avec la console

def _regular(path: Path, limit: int = MAX_FILE) -> bytes:
    """Contenu d'un fichier ordinaire, sans suivre de lien (le répertoire appartient à la console)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        raise BackupError("Fichier introuvable : envoyez-le de nouveau") from None
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            raise BackupError(f"Fichier refusé : {limit // 1024 // 1024} Mo au plus")
        return fh.read(limit + 1)


def authorize(payload: dict, items) -> str:
    """Nom du demandeur. Les comptes et les fichiers système exigent le ticket d'un compte qui gère les administrateurs."""
    store = accounts.Store()
    with store.open() as data:
        actor = store._verify(data, "ticket", payload.get("ticket"), time.time())["u"]
        rights = store.permissions_of(data, actor)
    if "system.write" not in rights:
        raise BackupError("Votre rôle ne permet pas de sauvegarder ni de restaurer")
    if any(needs_admin(i) for i in items) and "admin.users" not in rights:
        raise BackupError("Les comptes et les fichiers de l'appliance sont réservés aux rôles qui gèrent les administrateurs")
    return actor


def purge_staged() -> None:
    for directory in (STAGED, USER_DIR):
        with contextlib.suppress(OSError):
            for path in directory.iterdir():
                if (directory == STAGED or path.name.startswith("upload-")) and time.time() - path.lstat().st_mtime > STAGED_TTL:
                    path.unlink(missing_ok=True)


def cmd_create(payload: dict) -> dict:
    passphrase = config.get("backup").check_passphrase(payload.get("passphrase") or "")
    if not passphrase:
        raise BackupError("Choisissez une phrase secrète")
    groups = [g for g in GROUPS if g in (payload.get("groups") or [])]
    if not groups:
        raise BackupError("Choisissez au moins un élément à sauvegarder")
    actor = authorize(payload, groups)
    name, blob = make(passphrase, set(groups))
    result = health.publish(name, blob)
    auditlog.Audit().append("backup.create", actor, str(payload.get("ip", "")), {"file": name, "groups": groups})
    return result


def load_source(name: str, passphrase: str) -> tuple:
    """(métadonnées, fichiers) d'un envoi de la console ou d'une sauvegarde présente sur l'appliance."""
    if UPLOAD_RE.fullmatch(name):
        blob = _regular(USER_DIR / name)
    elif NAME_RE.fullmatch(name):
        blob = _regular((PLANNED if name.endswith(".sbk") else AUTOMATIC) / name)
    else:
        raise BackupError("Sauvegarde inconnue")
    if blob.startswith(MAGIC):
        return unpack(decrypt(blob, passphrase))
    if UPLOAD_RE.fullmatch(name):
        raise BackupError("Ce fichier n'est pas une sauvegarde de Spambuntu")
    meta, files = unpack(blob)
    found = re.match(r"config-(.+?)-to-(.+?)-(\d{8}-\d{6})", name)
    if found and not meta["created"]:
        with contextlib.suppress(ValueError):
            meta = {"version": found.group(1), "host": socket.gethostname(), "created": int(time.mktime(time.strptime(found.group(3), "%Y%m%d-%H%M%S")))}
    return meta, files


def cmd_open(payload: dict) -> dict:
    name, ip = str(payload.get("file") or ""), str(payload.get("ip", ""))
    actor = authorize(payload, [])
    purge_staged()
    try:
        meta, files = load_source(name, str(payload.get("passphrase") or "")[:500])
        view = describe(files, meta)
    except BackupError as exc:
        auditlog.Audit().append("backup.open_fail", actor, ip, {"reason": str(exc)})
        raise
    finally:
        if UPLOAD_RE.fullmatch(name):
            (USER_DIR / name).unlink(missing_ok=True)
    ident = secrets.token_hex(12)
    STAGED.mkdir(parents=True, exist_ok=True)
    fd = os.open(STAGED / ident, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pack(files, {"created": meta.get("created") or 0, "version": str(meta.get("version", "")), "host": str(meta.get("host", ""))}))
    auditlog.Audit().append("backup.open", actor, ip, {"from_version": str(meta.get("version", "")), "host": str(meta.get("host", ""))})
    return {"ok": True, "id": ident, **view}


def read_staged(ident: str) -> tuple:
    if not re.fullmatch(r"[a-f0-9]{24}", ident or ""):
        raise BackupError("Demande invalide")
    path = STAGED / ident
    if not path.is_file() or time.time() - path.stat().st_mtime > STAGED_TTL:
        raise BackupError("Cette sauvegarde n'est plus ouverte : recommencez")
    return unpack(path.read_bytes())


def cmd_preview(payload: dict) -> dict:
    """Décrit de nouveau une sauvegarde déjà ouverte (rechargement de la page)."""
    authorize(payload, [])
    meta, files = read_staged(str(payload.get("id") or ""))
    return {"ok": True, "id": payload["id"], **describe(files, meta)}


def cmd_list() -> dict:
    def entries(directory: Path, suffixes: tuple) -> list:
        out = []
        with contextlib.suppress(OSError):
            for path in directory.iterdir():
                if NAME_RE.fullmatch(path.name) and path.name.endswith(suffixes) and path.is_file() and not path.is_symlink():
                    found = re.match(r"config-(.+?)-to-(.+?)-\d{8}-\d{6}", path.name)
                    out.append({"name": path.name, "size": path.stat().st_size, "at": int(path.stat().st_mtime),
                                "about": f"Avant la mise à jour de {found.group(1)} vers {found.group(2)}" if found else "Avant une restauration" if path.name.startswith("avant") else ""})
        return sorted(out, key=lambda x: -x["at"])
    return {"ok": True, "planned": entries(PLANNED, (".sbk",)), "automatic": entries(AUTOMATIC, (".tar.gz",)), "state": health.read_json(BASE / "state.json", {}) or {}}


def cmd_fetch(payload: dict) -> dict:
    name = str(payload.get("name") or "")
    authorize(payload, ["accounts"])                        # une sauvegarde planifiée contient tout, comptes compris
    if not NAME_RE.fullmatch(name) or not name.endswith(".sbk"):
        raise BackupError("Sauvegarde inconnue")
    blob = _regular(PLANNED / name)
    (health.DOWNLOADS / name).unlink(missing_ok=True)
    return health.publish(name, blob)


def cmd_delete(payload: dict) -> dict:
    name = str(payload.get("name") or "")
    actor = authorize(payload, ["accounts"])
    path = (PLANNED if name.endswith(".sbk") else AUTOMATIC) / name
    if not NAME_RE.fullmatch(name) or not path.is_file():
        raise BackupError("Sauvegarde inconnue")
    path.unlink()
    auditlog.Audit().append("backup.delete", actor, str(payload.get("ip", "")), {"file": name})
    return {"ok": True}


# --------------------------------------------------------------------------- restauration

# Propriétaires d'origine : root, sauf le jeton d'IA. Jamais la console ni le portail : ils pourraient ensuite réécrire le fichier eux-mêmes.
ALLOWED_OWNERS = re.compile(r"(root|spambuntu-ai):(root|_rspamd|spambuntu[a-z-]*)")


def write_file(path: Path, data: bytes, mode: int, owner: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        user, _, group = (owner if ALLOWED_OWNERS.fullmatch(owner) else "root:root").partition(":")
        with contextlib.suppress(KeyError, PermissionError):
            os.chown(tmp, pwd.getpwnam(user).pw_uid, grp.getgrnam(group).gr_gid)
        os.chmod(tmp, mode & 0o755)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def safety_copy(root: Path = Path("/")) -> str:
    """Copie de la configuration actuelle, non chiffrée, lisible par root seul. Les cinq dernières sont gardées."""
    name = f"avant-restauration-{time.strftime('%Y%m%d-%H%M%S')}.tar.gz"
    directory = root / str(AUTOMATIC).lstrip("/")
    directory.mkdir(parents=True, exist_ok=True)
    fd = os.open(directory / name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pack(collect(root=root), {"created": int(time.time()), "version": version(), "host": socket.gethostname()}))
    for stale in sorted(directory.glob("avant-restauration-*.tar.gz"))[:-5]:
        stale.unlink(missing_ok=True)
    return name


def apply_configuration() -> None:
    """Même transaction que la console : rend tout, contrôle Postfix et Rspamd, recharge."""
    applier = mailcfg.Applier()
    applier.overlay = config.build_overlay()
    applier.apply(mailcfg.load_config())


def restore(files: dict, items: list, root: Path = Path("/"), apply=apply_configuration, run=health.run) -> dict:
    """Restaure les éléments choisis. Lève BackupError après être revenu à l'état de départ."""
    present = items_of(files)
    items = [i for i in present if i in items]
    if not items:
        raise BackupError("Choisissez au moins un élément à restaurer")
    refused = {i: e for i, e in check(files, set(items), root).items() if e}
    if refused:
        item, error = next(iter(refused.items()))
        raise BackupError(f"{label_of(item)[0]} : {error}")
    copy = safety_copy(root)
    names, before = [n for i in items for n in paths_of(files, i)], {}
    if any(i == "accounts" for i in items) and "/etc/spambuntu/secrets/accounts.json" not in files:
        # Sauvegarde d'une 0.3.0 : un seul compte, repris de webui.json. Les comptes actuels n'ont plus cours.
        target = root / "etc/spambuntu/secrets/accounts.json"
        before[target] = (target.read_bytes(), 0o600, "root:root") if target.is_file() else None
        target.unlink(missing_ok=True)

    def undo() -> None:
        for path, old in before.items():
            if old is None:
                path.unlink(missing_ok=True)
            else:
                write_file(path, *old)

    changed = []
    try:
        for name in names:
            if name == WORKERS:
                continue
            path = root / name.lstrip("/")
            data, mode, owner = files[name]
            if path.is_symlink() or path.exists() and not path.is_file():
                raise BackupError(f"Emplacement inattendu : {name}")
            old = (path.read_bytes(), stat.S_IMODE(path.stat().st_mode), _names(path.stat())) if path.is_file() else None
            before[path] = old
            if old is None or old[0] != data:
                changed.append(name)
            write_file(path, data, mode, owner)
        apply()
        if "sandbox" in items:                              # en dernier : un refus annule tout ce qui précède
            new_ca = SANDBOX_CA in changed                  # autre autorité : les workers absents de la sauvegarde ne peuvent plus se connecter
            if WORKERS in names or new_ca:
                sandbox_workers(root, "import-workers", *(["--replace"] if new_ca else []), stdin=files[WORKERS][0] if WORKERS in names else b"[]")
    except (BackupError, mailcfg.MailError, config.ConfigError, OSError, ValueError) as exc:
        undo()
        with contextlib.suppress(mailcfg.MailError, config.ConfigError, OSError):
            apply()
        raise BackupError(f"Restauration annulée, rien n'a changé : {exc}") from None
    after(items, changed, run)
    return {"items": items, "files": len(names), "changed": len(changed), "copy": copy}


def after(items: list, changed: list, run) -> None:
    """Redémarre ce qui ne relit pas sa configuration de lui-même. La console en dernier, après avoir pu lire le résultat."""
    units = []
    if "portal" in items:
        units.append("spambuntu-portal.service")
    if "ai" in items:
        units.append("spambuntu-ai.service")
    if "sandbox" in items:
        units += ["spambuntu-sandboxd.service", "spambuntu-sandbox-gw.service"]          # le second a chargé l'autorité au démarrage
    if "archive" in items:
        units.append("spambuntu-archive.service")           # la clé publique est lue à l'ouverture d'un segment
    if any(n.startswith("/etc/spambuntu-nodes/") for n in changed):
        units.append("spambuntu-nodes.service")             # même raison
    for unit in units:
        run(["systemctl", "try-restart", unit], timeout=60)
    if any(n in ("/etc/spambuntu/webui.json", "/etc/spambuntu/webui.env") or n.startswith("/etc/spambuntu/tls/console") for n in changed):
        subprocess.Popen(["/bin/sh", "-c", "sleep 4; exec systemctl restart --no-block spambuntu-webui.service"], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


def write_status(state: str, message: str, **extra) -> None:
    mailcfg.write_atomic(USER_DIR / "restore-status.json", json.dumps({"state": state, "message": message, "at": int(time.time()), **extra}, ensure_ascii=False))


def cmd_restore_request() -> int:
    """Demande déposée par la console, exécutée par spambuntu-restore.service."""
    path, actor, ip = USER_DIR / "restore-request.json", "inconnu", ""
    try:
        try:
            payload = json.loads(_regular(path, 65536))
        except ValueError:
            raise BackupError("Demande illisible") from None
        finally:
            path.unlink(missing_ok=True)
        if not isinstance(payload, dict) or not isinstance(payload.get("items"), list) or not all(isinstance(i, str) for i in payload["items"]):
            raise BackupError("Demande illisible")
        ip = str(payload.get("ip", ""))
        items = [i for i in payload["items"] if i in GROUPS and i != "sections" or i.startswith("section:")]
        actor = authorize(payload, items)
        write_status("running", "Restauration en cours : contrôle, écriture, rechargement…")
        ident = str(payload.get("id") or "")
        meta, files = read_staged(ident)
        with mailcfg.lock():
            result = restore(files, items)
        (STAGED / ident).unlink(missing_ok=True)
    except (BackupError, accounts.AccountError, mailcfg.MailError, OSError) as exc:
        write_status("failed", str(exc))
        auditlog.Audit().append("backup.restore", actor, ip, {"refused": str(exc)[:200]})
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1
    auditlog.Audit().append("backup.restore", actor, ip, {"groups": result["items"], "from_version": str(meta.get("version", "")), "host": str(meta.get("host", ""))})
    write_status("done", f"{len(result['items'])} élément(s) restauré(s), {result['changed']} fichier(s) modifié(s).", relogin="accounts" in result["items"], copy=result["copy"])
    print("Restauration terminée")
    return 0


# --------------------------------------------------------------------------- sauvegarde planifiée

def due(cfg: dict, last: float, now: float) -> bool:
    """La sauvegarde de la dernière échéance a-t-elle été faite ? Une échéance manquée (machine arrêtée) est rattrapée."""
    t = time.localtime(now)
    slot = time.mktime((t.tm_year, t.tm_mon, t.tm_mday, cfg["hour"], 0, 0, 0, 0, -1))
    if cfg["frequency"] == "weekly":
        slot -= (t.tm_wday - int(cfg["weekday"])) % 7 * 86400
    if slot > now:
        slot -= 7 * 86400 if cfg["frequency"] == "weekly" else 86400
    return last < slot


def sftp(cfg: dict, commands: list) -> subprocess.CompletedProcess:
    """Lot de commandes SFTP : clé de l'appliance, clé du serveur vérifiée, aucune question."""
    with tempfile.TemporaryDirectory() as tmp:
        known = Path(tmp) / "known_hosts"
        host = f"[{cfg['sftp_host']}]:{cfg['sftp_port']}"
        known.write_text(f"{host} {cfg['sftp_host_key']}\n" + (f"{cfg['sftp_host']} {cfg['sftp_host_key']}\n" if cfg["sftp_port"] == 22 else ""), encoding="ascii")
        return health.run(["sftp", "-b", "-", "-P", str(cfg["sftp_port"]), "-i", str(SFTP_KEY), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
                           "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}", "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=15",
                           f"{cfg['sftp_user']}@{cfg['sftp_host']}"], timeout=300, input="\n".join(commands) + "\n")


def explain_sftp(r) -> str:
    text = (r.stderr or r.stdout).strip()
    for mark, message in (("Host key verification failed", "la clé du serveur a changé ; vérifiez-la, puis acceptez la nouvelle"),
                          ("Permission denied (", "le serveur refuse la clé de l'appliance"), ("Permission denied", "écriture refusée dans le répertoire distant"),
                          ("Connection refused", "connexion refusée"), ("timed out", "le serveur ne répond pas"), ("Could not resolve", "nom introuvable dans le DNS"),
                          ("No such file", "le répertoire distant n'existe pas")):
        if mark in text:
            return message
    return re.sub(r"\s+", " ", text.splitlines()[-1] if text else "échec")[:200]


def send_copy(cfg: dict, name: str) -> None:
    """Envoie sous un nom provisoire, renomme, puis applique la même conservation à distance."""
    base = cfg["sftp_path"].rstrip("/") + "/" if cfg["sftp_path"] else ""
    r = sftp(cfg, [f'put "{PLANNED / name}" "{base}.{name}.partiel"', f'rename "{base}.{name}.partiel" "{base}{name}"', f'ls -1 "{base or "."}"'])
    if r.returncode:
        raise BackupError(f"Copie SFTP : {explain_sftp(r)}")
    prefix = name[: -len("20261225-020000.sbk")]
    remote = sorted(n for n in (line.strip().rsplit("/", 1)[-1] for line in r.stdout.splitlines()) if n.startswith(prefix) and NAME_RE.fullmatch(n))
    if stale := remote[:-cfg["keep"]]:
        sftp(cfg, [f'-rm "{base}{n}"' for n in stale])


def scheduled(force: bool = False, now: float | None = None) -> dict:
    now = now or time.time()
    cfg = config.load("backup", secrets_dir=config.SECRETS_DIR)
    state = health.read_json(BASE / "state.json", {}) or {}
    if not cfg["enabled"] and not force:
        if state:
            (BASE / "state.json").unlink(missing_ok=True)   # désactivée : l'échec d'hier n'est plus un problème
        return {"ok": True, "message": "Sauvegarde planifiée désactivée"}
    if not force and not due(cfg, float(state.get("slot", 0)), now):
        return {"ok": True, "message": "Rien à faire"}
    result = {"slot": int(now), "at": int(now), "ok": False, "message": "", "file": ""}
    try:
        if not cfg["passphrase"]:
            raise BackupError("Aucune phrase secrète enregistrée")
        name, blob = make(cfg["passphrase"])
        PLANNED.mkdir(parents=True, exist_ok=True)
        write_file(PLANNED / name, blob, 0o600, "root:root")
        for stale in sorted(PLANNED.glob("sauvegarde-*.sbk"), key=lambda p: p.stat().st_mtime)[:-cfg["keep"]]:
            stale.unlink(missing_ok=True)
        result["file"] = name
        if cfg["target"] == "sftp":
            send_copy(cfg, name)
        result.update(ok=True, message="Copiée sur le serveur SFTP" if cfg["target"] == "sftp" else "Gardée sur l'appliance")
    except (BackupError, OSError) as exc:
        result["message"] = str(exc) + (" (la copie locale est faite)" if result["file"] else "")
    mailcfg.write_atomic(BASE / "state.json", json.dumps(result, ensure_ascii=False), 0o600)
    auditlog.Audit().append("backup.create", "planifiée", "", {"file": result["file"], **({} if result["ok"] else {"refused": result["message"][:200]})})
    return {**result, **({} if result["ok"] else {"error": result["message"]})}


def cmd_sftp_key() -> dict:
    if not shutil.which("ssh-keygen"):
        raise BackupError("Le client OpenSSH n'est pas installé (paquet openssh-client)")
    if not SFTP_KEY.exists():
        r = health.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"spambuntu@{socket.gethostname()}", "-f", str(SFTP_KEY)])
        if r.returncode:
            raise BackupError(f"Création de la clé impossible : {r.stderr.strip()[:200]}")
        os.chmod(SFTP_KEY, 0o600)
    return {"ok": True, "public_key": SFTP_KEY.with_suffix(".pub").read_text(encoding="ascii").strip()}


def cmd_sftp_scan(payload: dict) -> dict:
    """Clé publique présentée par le serveur, à comparer par l'administrateur avant de l'accepter."""
    host, port = config.as_host(payload.get("host"), "Serveur SFTP"), config.as_int(payload.get("port", 22), "Port SFTP", 1, 65535)
    r = health.run(["ssh-keyscan", "-T", "8", "-p", str(port), "-t", "ed25519,ecdsa,rsa", host], timeout=30)
    keys = {}
    for line in r.stdout.splitlines():
        fields = line.split()
        if len(fields) == 3 and not line.startswith("#") and re.fullmatch(config.get("backup").HOST_KEY_RE, f"{fields[1]} {fields[2]}"):
            keys[fields[1]] = fields[2]
    if not keys:
        raise BackupError("Ce serveur ne répond pas en SSH")
    kind = next((k for k in ("ssh-ed25519", "ecdsa-sha2-nistp256") if k in keys), next(iter(keys)))
    digest = base64.b64encode(hashlib.sha256(base64.b64decode(keys[kind])).digest()).decode().rstrip("=")
    return {"ok": True, "host_key": f"{kind} {keys[kind]}", "fingerprint": f"SHA256:{digest}", "kind": kind}


# --------------------------------------------------------------------------- ligne de commande

def cmd_restore_file(path: str, wanted: str) -> int:
    """Secours : restauration en root depuis un terminal, par exemple sur une appliance neuve."""
    blob = Path(path).read_bytes()
    meta, files = unpack(decrypt(blob, getpass.getpass("Phrase secrète : "))) if blob.startswith(MAGIC) else unpack(blob)
    view = describe(files, meta)
    for i in view["items"]:
        print(f"  {i['id']:24} {i['title']}{'  REFUSÉ : ' + i['error'] if i['error'] else ''}")
    items = [w.strip() for w in wanted.split(",")] if wanted else [i["id"] for i in view["items"] if not i["error"]]
    if "sections" in items:
        items += [i["id"] for i in view["items"] if i["id"].startswith("section:")]
    with mailcfg.lock():
        result = restore(files, items)
    auditlog.Audit().append("backup.restore", "root", "", {"groups": result["items"], "from_version": str(meta.get("version", "")), "host": str(meta.get("host", ""))})
    print(f"{len(result['items'])} élément(s) restauré(s). Copie de sécurité : {AUTOMATIC / result['copy']}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-backup", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("create", "open", "preview", "list", "fetch", "delete", "sftp-key", "sftp-scan"):
        sub.add_parser(name)
    sub.add_parser("restore").add_argument("--from-request", action="store_true", required=True)
    sub.add_parser("scheduled").add_argument("--now", action="store_true")
    p = sub.add_parser("restore-file")
    p.add_argument("file")
    p.add_argument("--groups", default="")
    args = ap.parse_args(argv)
    try:
        if os.geteuid() != 0:
            raise BackupError("Cette commande doit être exécutée en root")
        if args.cmd == "restore":
            return cmd_restore_request()
        if args.cmd == "restore-file":
            return cmd_restore_file(args.file, args.groups)
        if args.cmd in ("list", "sftp-key"):
            result = cmd_list() if args.cmd == "list" else cmd_sftp_key()
        elif args.cmd == "scheduled":
            result = scheduled(args.now)
        else:
            handler = {"create": cmd_create, "open": cmd_open, "preview": cmd_preview, "fetch": cmd_fetch, "delete": cmd_delete, "sftp-scan": cmd_sftp_scan}[args.cmd]
            result = handler(auditlog.read_stdin())
    except (BackupError, accounts.AccountError, auditlog.AuditError, config.ConfigError, mailcfg.MailError, OSError, ValueError) as exc:
        result = {"ok": False, "error": str(exc)}
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
