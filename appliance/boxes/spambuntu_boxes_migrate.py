#!/usr/bin/env python3
"""Reprise d'un serveur grommunio sur le nœud Boîtes : comptes, mots de passe, alias, courrier, agendas, tâches, contacts.

  spambuntu-boxes-migrate plan   [PAQUET]      lit le paquet et dit ce qui serait fait, sans rien modifier
  spambuntu-boxes-migrate import [PAQUET]      importe ; relancer ne reprend que ce qui a changé (--mirror, --user)
  spambuntu-boxes-migrate status               dernier rapport

Le paquet est produit sur le serveur grommunio par grommunio_export.py (voir docs/migration-grommunio.md). Sans argument,
il est lu dans /var/lib/spambuntu/boxes/import.

Le paquet vient d'une autre machine : rien n'en est cru sans validation (chemins, liens, tailles, adresses, empreintes).

Ce qui a été modifié sur le nœud Boîtes n'est jamais écrasé : un message déplacé, supprimé ou dont les drapeaux ont changé ici
reste tel quel. « --mirror » retire en plus ce qui a disparu du serveur grommunio, et seulement ce que l'import avait créé et
que personne n'a touché depuis.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
import math
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))        # « python3 -I » n'ajoute pas le dossier du script
import spambuntu_boxes as boxes  # noqa: E402
import spambuntu_boxes_identity as identity  # noqa: E402
import spambuntu_boxes_migrate_shares as shares  # noqa: E402
import spambuntu_boxes_sharing as sharing  # noqa: E402
import spambuntu_boxes_sogo as sogo  # noqa: E402

PACKAGE_DIR = boxes.STATE_DIR / "import"
VMAIL = Path("/var/vmail")
STATUS_NAME = "migration-status.json"       # dans STATE_DIR : écrit par root, lu par la console
FORMAT, VERSION = "spambuntu-migration", 1
MANIFEST_MAX, INDEX_MAX, MAIL_MAX, ITEM_MAX = 64 * 2**20, 512 * 2**20, 512 * 2**20, 16 * 2**20
MAX_NOTES = 500
MAX_FOLDER_DEPTH = 20
# Dossiers standard : mêmes noms que la configuration de Dovecot et de SOGo.
ROLE_FOLDERS = {"inbox": "INBOX", "sent": "Sent", "drafts": "Drafts", "trash": "Trash", "junk": "Junk", "archive": "Archive"}
FOLDER_KINDS = {"mail", "notes", "calendar", "tasks", "contacts"}
ITEM_FILES = {"mail": ("mail", "eml"), "event": ("cal", "ics"), "task": ("cal", "ics"), "contact": ("card", "vcf")}
FLAGS_RE = re.compile(r"D?F?P?R?S?T?")
KEY_RE = re.compile(r"f[0-9]{1,20}")
SOGO_NAME_RE = re.compile(r"(grommunio-[0-9]{1,20}|import-[0-9a-f]{40})\.(ics|vcf)")
# Dossiers par défaut de grommunio : Calendrier (0xf), Tâches (0x12), Contacts (0x13) vont dans les dossiers personnels de SOGo.
PERSONAL = {"f15": "Calendar/personal", "f18": "Calendar/personal", "f19": "Contacts/personal"}


class MigrationError(Exception):
    """Reprise impossible (message destiné à l'administrateur)."""


def _run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=3600, check=False, **kw)


# --------------------------------------------------------------------------- paquet

class Package:
    """Lecture du paquet sans jamais suivre de lien ni sortir de son répertoire."""

    def __init__(self, root: Path):
        self.root = Path(root)

    def _open(self, relative: str) -> int:
        parts = relative.split("/")
        if any(p in ("", ".", "..") or "\0" in p for p in parts):
            raise MigrationError(f"Chemin refusé dans le paquet : {relative[:80]!r}")
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for part in parts[:-1]:
                step = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = step
            return os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        finally:
            os.close(fd)

    def size(self, relative: str) -> int | None:
        try:
            fd = self._open(relative)
        except OSError:
            return None
        try:
            st = os.fstat(fd)
            return st.st_size if stat.S_ISREG(st.st_mode) else None
        finally:
            os.close(fd)

    def read(self, relative: str, limit: int) -> bytes:
        try:
            fd = self._open(relative)
        except OSError as exc:
            raise MigrationError(f"Fichier illisible dans le paquet : {relative} ({exc.strerror})") from None
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
                raise MigrationError(f"Fichier refusé dans le paquet (type ou taille) : {relative}")
            return fh.read(limit + 1)[:limit]

    def json(self, relative: str, limit: int) -> dict:
        try:
            data = json.loads(self.read(relative, limit).decode("utf-8"))
        except (ValueError, RecursionError):
            raise MigrationError(f"JSON invalide dans le paquet : {relative}") from None
        if not isinstance(data, dict):
            raise MigrationError(f"Contenu inattendu dans le paquet : {relative}")
        return data


def _list(value) -> list:
    return value if isinstance(value, list) else []


def _str(value, limit: int = 1000) -> str:
    return value[:limit] if isinstance(value, str) else ""


def _int(value, low: int = 0, high: int = 2**62) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and low <= value <= high else None


def load_manifest(package: Package) -> dict:
    data = package.json("manifest.json", MANIFEST_MAX)
    if data.get("format") != FORMAT or data.get("version") != VERSION:
        raise MigrationError("Ce répertoire n'est pas un paquet de migration reconnu (manifest.json)")
    domains = [d.lower() for d in _list(data.get("domains")) if isinstance(d, str) and boxes.DOMAIN_RE.fullmatch(d)]
    accounts = [a for a in _list(data.get("accounts")) if isinstance(a, dict) and isinstance(a.get("address"), str)]
    aliases = [a for a in _list(data.get("aliases")) if isinstance(a, dict) and isinstance(a.get("address"), str)]
    return {"domains": domains, "accounts": accounts, "aliases": aliases, "source": _str(data.get("source"), 253),
            "created": _str(data.get("created"), 40), "notes": [_str(n) for n in _list(data.get("notes"))], "sharing": shares.read(data)}


def load_index(package: Package, address: str) -> tuple:
    """(dossiers, éléments, identifiants non exportés, nombre d'entrées refusées) d'une boîte."""
    data = package.json(f"accounts/{address}/index.json", INDEX_MAX)
    folders, items, refused = {}, [], 0
    for f in _list(data.get("folders")):
        if isinstance(f, dict) and KEY_RE.fullmatch(_str(f.get("key"))) and f.get("kind") in FOLDER_KINDS:
            folders[f["key"]] = {"key": f["key"], "parent": _str(f.get("parent")) or None, "kind": f["kind"],
                                 "role": f.get("role") if f.get("role") in ROLE_FOLDERS else None,
                                 "name": _str(f.get("name"), 200)}
        else:
            refused += 1
    seen = set()
    for i in _list(data.get("items")):
        ok = isinstance(i, dict) and i.get("kind") in ITEM_FILES and _str(i.get("folder")) in folders
        ident = _int(i.get("id"), 1) if ok else None
        if ident is None or ident in seen:
            refused += 1
            continue
        sub, suffix = ITEM_FILES[i["kind"]]
        item = {"id": ident, "kind": i["kind"], "folder": i["folder"], "cn": _int(i.get("cn")) or 0,
                "file": f"accounts/{address}/{sub}/{ident}.{suffix}"}
        if i["kind"] == "mail":
            flags = _str(i.get("flags"), 8)
            item["flags"] = flags if FLAGS_RE.fullmatch(flags) else ""
            item["date"] = _int(i.get("date"), 0, 2**33) or int(time.time())
        item["size"] = package.size(item["file"])
        if item["size"] is None or item["size"] > (MAIL_MAX if i["kind"] == "mail" else ITEM_MAX):
            refused += 1
            continue
        seen.add(ident)
        items.append(item)
    failed = {i for i in _list(data.get("failed")) if _int(i) is not None}
    return folders, items, failed, refused


# --------------------------------------------------------------------------- comptes et alias

def clean_name(value: str) -> str:
    """Nom affiché accepté par le nœud Boîtes."""
    kept = "".join(c for c in value if c.isprintable() and c not in '"\\<>[]:;,')
    return " ".join(kept.split())[:boxes.MAX_NAME].strip()


def quota_for(quota_kb, size: int) -> int:
    """Quota d'un nouveau compte : celui de grommunio, sans jamais être inférieur à ce qui est importé (avec de la marge)."""
    wanted = math.ceil(quota_kb / 1024) if isinstance(quota_kb, int) and quota_kb > 0 else boxes.DEFAULT_QUOTA_MB
    needed = math.ceil(size * 1.25 / 2**20) + 100
    return min(max(wanted, needed), boxes.MAX_QUOTA_MB)


def plan_config(current: dict, manifest: dict, sizes: dict, directory: dict | None = None) -> tuple:
    """Configuration après reprise, sans rien modifier de l'existant. Retourne (configuration, rapport). `directory` : comptes venus de
    l'annuaire, {adresse: compte} ; leur courrier est repris, aucun compte local n'est créé pour eux."""
    cfg = json.loads(json.dumps(current))
    report = {"domains": [], "created": [], "existing": [], "locked": [], "aliases": [], "notes": []}
    for domain in manifest["domains"]:
        if domain not in cfg["domains"]:
            cfg["domains"].append(domain)
            report["domains"].append(domain)
    accounts = {**(directory or {}), **{a["address"]: a for a in cfg["accounts"]}}
    aliases = {a["address"]: a for a in cfg["aliases"]}
    for item in manifest["accounts"]:
        address = item["address"].lower()
        if address in accounts:
            report["existing"].append(address)
            continue
        if address in aliases:
            report["notes"].append(f"{address} : un alias porte déjà cette adresse sur le nœud, compte non créé")
            continue
        digest = item.get("password_hash")
        locked = not boxes.valid_hash(digest)
        account = {"address": address, "name": clean_name(_str(item.get("name"), 200)),
                   "password_hash": boxes.LOCKED_HASH if locked else digest,
                   "quota_mb": quota_for(item.get("quota_kb"), sizes.get(address, 0)), "enabled": item.get("status") != "suspended"}
        try:
            boxes.validate({"domains": cfg["domains"], "accounts": [account]})
        except boxes.BoxesError as exc:
            report["notes"].append(f"Compte non créé : {exc}")
            continue
        cfg["accounts"].append(account)
        accounts[address] = account
        report["created"].append(address)
        if locked:
            report["locked"].append(address)
    for item in manifest["aliases"]:
        address = item["address"].lower()
        targets = [t.lower() for t in _list(item.get("targets")) if isinstance(t, str)]
        targets = list(dict.fromkeys(t for t in targets if t in accounts or t in aliases))
        if address in aliases:
            if set(aliases[address]["targets"]) != set(targets):
                report["notes"].append(f"Alias {address} : existe déjà sur le nœud avec d'autres destinations, inchangé")
            continue
        if address in accounts or not targets:
            report["notes"].append(f"Alias {address[:100]} non créé (adresse d'un compte, ou aucune destination reprise)")
            continue
        alias = {"address": address, "targets": targets}
        try:
            boxes.validate({**cfg, "aliases": [*cfg["aliases"], alias]})
        except boxes.BoxesError as exc:
            report["notes"].append(f"Alias non créé : {exc}")
            continue
        cfg["aliases"].append(alias)
        aliases[address] = alias
        report["aliases"].append(address)
    return boxes.validate(cfg), report


# --------------------------------------------------------------------------- courrier

def folder_component(name: str) -> str:
    """Nom de dossier accepté par Dovecot en Maildir : ni « . » ni « / » (hiérarchie), ni jokers IMAP."""
    cleaned = "".join(c if c.isprintable() else " " for c in name)
    cleaned = re.sub(r"[./*%\\]", "_", " ".join(cleaned.split()))[:100].strip()
    if cleaned.startswith(("~", "-", "#")):
        cleaned = "_" + cleaned[1:]
    return cleaned or "Dossier"


def folder_names(folders: dict) -> dict:
    """Clé de dossier source -> nom de la boîte IMAP sur le nœud."""
    names, used = {}, {v.lower() for v in ROLE_FOLDERS.values()}
    for key, f in folders.items():
        if f["role"]:
            names[key] = ROLE_FOLDERS[f["role"]]

    def resolve(key, depth=0):
        if key in names:
            return names[key]
        f = folders[key]
        if f["kind"] == "notes" and (f["parent"] not in folders or folders[f["parent"]]["kind"] != "notes"):
            base = "Notes"
        else:
            base = folder_component(f["name"])
            if f["parent"] in folders and depth < MAX_FOLDER_DEPTH:
                base = f"{resolve(f['parent'], depth + 1)}/{base}"
        name, n = base, 2
        while name.lower() in used:
            name, n = f"{base} ({n})", n + 1
        used.add(name.lower())
        names[key] = name
        return name

    for key, f in folders.items():
        if f["kind"] in ("mail", "notes"):
            resolve(key)
    return names


@contextlib.contextmanager
def as_owner(uid: int | None, gid: int | None):
    """Écritures dans /var/vmail avec les droits de « vmail » : un lien posé là ne détourne jamais les droits de root."""
    if uid is None or os.geteuid() != 0:
        yield
        return
    os.setegid(gid)
    os.seteuid(uid)
    try:
        yield
    finally:
        os.seteuid(0)
        os.setegid(0)


class Mail:
    """Messages d'un compte, écrits directement dans son Maildir (drapeaux et date de réception conservés)."""

    def __init__(self, address: str, run=_run, vmail: Path = VMAIL, owner: tuple = (None, None)):
        self.address, self.run, self.vmail, self.owner = address, run, Path(vmail), owner
        self.listings, self.paths = {}, {}

    def folder(self, name: str) -> Path:
        if name in self.paths:
            return self.paths[name]
        if name != "INBOX":
            self.run(["doveadm", "mailbox", "create", "-u", self.address, "-s", name])     # échoue s'il existe déjà
        else:
            self.run(["doveadm", "mailbox", "status", "-u", self.address, "messages", "INBOX"])     # crée la boîte
        res = self.run(["doveadm", "mailbox", "path", "-u", self.address, name])
        path = Path(res.stdout.strip()) if res.returncode == 0 and res.stdout.strip() else None
        local, _, domain = self.address.partition("@")
        home = os.path.realpath(self.vmail / domain / local)
        if path is None or not (os.path.realpath(path) + "/").startswith(home + "/"):
            raise MigrationError(f"{self.address} : dossier « {name} » impossible à créer ({(res.stderr or '').strip()[:200]})")
        with as_owner(*self.owner):
            for sub in ("cur", "new", "tmp"):
                (path / sub).mkdir(mode=0o700, parents=True, exist_ok=True)
        self.paths[name] = path
        return path

    def listing(self, name: str) -> dict:
        """Nom de base -> chemin des messages présents dans un dossier."""
        if name not in self.listings:
            path = self.folder(name)
            with as_owner(*self.owner):
                self.listings[name] = {entry.name.split(":")[0]: Path(entry.path)
                                       for sub in ("new", "cur") for entry in os.scandir(path / sub)}
        return self.listings[name]

    def write(self, name: str, base: str, data: bytes, flags: str, date: int) -> None:
        path = self.folder(name)
        tmp, final = path / "tmp" / base, path / "cur" / f"{base}:2,{flags}"
        with as_owner(*self.owner):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)          # reste d'un passage interrompu
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            os.utime(tmp, (date, date))             # date de réception vue par IMAP
            os.replace(tmp, final)
        self.listing(name)[base] = final

    def set_flags(self, name: str, base: str, flags: str) -> None:
        old = self.listing(name)[base]
        new = old.parent.parent / "cur" / f"{base}:2,{flags}"
        with as_owner(*self.owner):
            os.replace(old, new)
        self.listing(name)[base] = new

    def remove(self, name: str, base: str) -> None:
        path = self.listing(name).pop(base)
        with as_owner(*self.owner):
            os.unlink(path)


def flags_of(path: Path) -> str:
    return path.name.partition(":2,")[2]


def import_mail(mail: Mail, package: Package, folders: dict, items: list, failed: set, state: dict, mirror: bool,
                save=lambda: None) -> dict:
    """Ajoute, met à jour et (avec `mirror`) retire les messages. `state` mémorise ce que l'import a écrit."""
    count = {"added": 0, "updated": 0, "removed": 0, "unchanged": 0, "kept": 0, "gone": 0}
    names = folder_names(folders)
    for key, folder in folders.items():         # arborescence complète, dossiers vides compris
        if folder["kind"] == "mail":
            mail.folder(names[key])
    present = set()
    for number, item in enumerate((i for i in items if i["kind"] == "mail"), 1):
        key, name = str(item["id"]), names.get(item["folder"])
        present.add(key)
        if name is None:
            continue
        base = f"{item['date']}.M{item['id']}C{item['cn']}.spambuntu,S={item['size']}"
        known = state.get(key)
        if known is None:
            found = mail.listing(name).get(base)
            if found is None:
                mail.write(name, base, package.read(item["file"], MAIL_MAX), item["flags"], item["date"])
                count["added"] += 1
            state[key] = {"base": base, "folder": name, "flags": item["flags"], "cn": item["cn"]}
        else:
            current = mail.listing(known["folder"]).get(known["base"])
            if current is None or flags_of(current) != known["flags"]:
                count["kept"] += 1              # déplacé, supprimé ou relu sur le nœud : on n'y touche plus
            elif item["cn"] != known["cn"] and base != known["base"]:
                mail.remove(known["folder"], known["base"])
                mail.write(known["folder"], base, package.read(item["file"], MAIL_MAX), item["flags"], item["date"])
                state[key] = {"base": base, "folder": known["folder"], "flags": item["flags"], "cn": item["cn"]}
                count["updated"] += 1
            elif item["flags"] != known["flags"]:
                mail.set_flags(known["folder"], known["base"], item["flags"])
                known["flags"] = item["flags"]
                count["updated"] += 1
            else:
                count["unchanged"] += 1
        if number % 500 == 0:
            save()
    for key in [k for k in state if k not in present and int(k) not in failed]:
        known = state[key]
        current = mail.listing(known["folder"]).get(known["base"])
        if current is None:
            del state[key]
        elif mirror and flags_of(current) == known["flags"]:
            mail.remove(known["folder"], known["base"])
            del state[key]
            count["removed"] += 1
        else:
            count["gone"] += 1
    return count


# --------------------------------------------------------------------------- agendas et contacts

def sogo_folder(folder: dict) -> tuple:
    """(chemin relatif SOGo, nom affiché si le dossier n'existe pas encore)."""
    contacts = folder["kind"] == "contacts"
    personal = PERSONAL.get(folder["key"])
    if personal:
        return personal, "Contacts personnels" if contacts else "Agenda personnel"
    number = folder["key"][1:]
    name = " ".join("".join(c for c in folder["name"] if c.isprintable()).split())[:100] or "Importé"
    return f"{'Contacts' if contacts else 'Calendar'}/grommunio-{number}", name


def sogo_text(data: bytes, contact: bool) -> str | None:
    text = data.decode("utf-8", "replace")
    text = re.sub("[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]", "", text)
    return text if text.startswith("BEGIN:VCARD" if contact else "BEGIN:VCALENDAR") else None


def plist(value) -> str:
    """Liste de propriétés XML lue par « sogo-tool restore ». Écrite ici : plistlib perd les retours chariot."""
    if isinstance(value, str):
        escaped = value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\r", "&#13;")
        return f"<string>{escaped}</string>"
    if isinstance(value, dict):
        return "<dict>" + "".join(f"<key>{plist(k)[8:-9]}</key>{plist(v)}" for k, v in value.items()) + "</dict>"
    return "<array>" + "".join(map(plist, value)) + "</array>"


def plan_sogo(entries: list, target: dict, state: dict, present: set, mirror: bool) -> dict:
    """Actions sur un dossier SOGo. `entries` : (identifiant, nom, empreinte, contenu) ; `target` : nom -> empreinte md5 sur le
    nœud ("" : supprimé par l'utilisateur) ; `state` : ce que l'import y a écrit ; `present` : identifiants encore à la source."""
    plan = {"add": [], "replace": [], "delete": [], "unchanged": 0, "kept": 0, "gone": 0}
    for key, name, digest, content in entries:
        known, current = state.get(key), target.get(name)
        if current is None and known is None:
            plan["add"].append((key, name, digest, content))
        elif current == digest:
            state[key] = {"name": name, "md5": digest}
            plan["unchanged"] += 1
        elif known is not None and current == known["md5"]:      # inchangé ici, modifié sur grommunio
            plan["replace"].append((key, name, digest, content))
        else:
            plan["kept"] += 1           # modifié ou supprimé sur le nœud
    for key in [k for k in state if k not in present]:
        known = state[key]
        current = target.get(known["name"])
        if not current:
            del state[key]
        elif mirror and current == known["md5"]:
            plan["delete"].append((key, known["name"]))
        else:
            plan["gone"] += 1
    return plan


def read_sogo(uid: str, psql=sogo.psql) -> dict:
    """Dossiers d'agendas et de contacts du compte sur le nœud. `uid` est une adresse validée."""
    out = psql(
        "SELECT coalesce(json_object_agg(f.c_path, json_build_object('id', f.c_folder_id, 'name', f.c_foldername,"
        " 'items', (SELECT coalesce(json_object_agg(s.c_name, CASE WHEN coalesce(s.c_deleted, 0) = 1 THEN ''"
        " ELSE md5(s.c_content) END), '{}') FROM sogo_store s WHERE s.c_folder_id = f.c_folder_id),"
        " 'acl', (SELECT coalesce(json_agg(json_build_array(a.c_uid, a.c_role)), '[]') FROM sogo_acl a"
        " WHERE a.c_folder_id = f.c_folder_id))), '{}')"
        f" FROM sogo_folder_info f WHERE f.c_path2 = '{uid}';")
    return json.loads(out.strip() or "{}")


def _sql_names(names: list) -> str:
    assert all(SOGO_NAME_RE.fullmatch(n) for n in names)        # noms fabriqués ici, jamais lus dans le paquet
    return ", ".join(f"'{n}'" for n in names)


def restore_records(uid: str, tables: dict, run=_run, owner: str = "sogo") -> None:
    """« sogo-tool restore » (sans mot de passe) : ajoute les objets manquants."""
    work = Path(tempfile.mkdtemp(prefix="spambuntu-migration-"))
    try:
        path = work / uid
        path.write_text('<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0">' + plist({"tables": tables}) + "</plist>\n",
                        encoding="utf-8")
        if os.geteuid() == 0:
            shutil.chown(path, owner)
            shutil.chown(work, owner)
        res = run(["runuser", "-u", owner, "--", "sogo-tool", "restore", "-f", "ALL", str(work), uid], cwd="/")
        if res.returncode != 0:
            last = ((res.stderr or res.stdout or "").strip().splitlines() or ["erreur inconnue"])[-1]
            raise MigrationError(f"{uid} : sogo-tool a échoué ({last[-300:]})")
    finally:
        shutil.rmtree(work, ignore_errors=True)


def import_sogo(uid: str, package: Package, folders: dict, items: list, failed: set, state: dict, mirror: bool,
                psql=sogo.psql, restore=restore_records) -> tuple:
    count = {"added": 0, "updated": 0, "removed": 0, "unchanged": 0, "kept": 0, "gone": 0}
    notes, targets = [], {}
    for item in items:
        if item["kind"] == "mail":
            continue
        folder = folders[item["folder"]]
        if folder["kind"] in ("mail", "notes"):
            continue
        contact = item["kind"] == "contact"
        content = sogo_text(package.read(item["file"], ITEM_MAX), contact)
        if content is None:
            notes.append(f"{uid} : élément {item['id']} illisible, non importé")
            failed.add(item["id"])
            continue
        relative, display = sogo_folder(folder)
        name = f"grommunio-{item['id']}.{'vcf' if contact else 'ics'}"
        digest = hashlib.md5(content.encode("utf-8"), usedforsecurity=False).hexdigest()
        targets.setdefault(relative, (display, []))[1].append((str(item["id"]), name, digest, content))
    for relative in state:                      # dossiers vidés à la source
        targets.setdefault(relative, ("", []))
    if not targets:
        return count, notes
    return sync_sogo(uid, targets, {str(i["id"]) for i in items} | {str(i) for i in failed}, state, mirror, count, notes, psql, restore)


def sync_sogo(uid: str, targets: dict, present: set, state: dict, mirror: bool, count: dict, notes: list, psql, restore) -> tuple:
    """Écrit dans le webmail les objets de `targets` : dossier -> (nom affiché, [(clé, nom SOGo, empreinte, contenu)])."""
    existing = read_sogo(uid, psql)
    tables, expected, replaced = {}, {}, []
    for relative, (display, entries) in targets.items():
        path = f"/Users/{uid}/{relative}"
        folder = existing.get(path) or {"id": None, "name": display, "items": {}, "acl": []}
        known = state.setdefault(relative, {})
        plan = plan_sogo(entries, folder["items"], known, present, mirror)
        for key in ("unchanged", "kept", "gone"):
            count[key] += plan[key]
        quick = "sogo_quick_contact" if relative.startswith("Contacts/") else "sogo_quick_appointment"
        if folder["id"] is not None:
            number = int(folder["id"])
            if plan["delete"]:
                # Suppression à la manière de SOGo : une trace reste, pour que les clients synchronisés la voient.
                names = _sql_names([n for _, n in plan["delete"]])
                psql(f"BEGIN; UPDATE sogo_store SET c_deleted = 1, c_content = '', c_lastmodified = {int(time.time())}"
                     f" WHERE c_folder_id = {number} AND c_name IN ({names});"
                     f" DELETE FROM {quick} WHERE c_folder_id = {number} AND c_name IN ({names}); COMMIT;")
                for key, _ in plan["delete"]:
                    del known[key]
                count["removed"] += len(plan["delete"])
            if plan["replace"]:
                names = _sql_names([n for _, n, _, _ in plan["replace"]])
                psql(f"BEGIN; DELETE FROM sogo_store WHERE c_folder_id = {number} AND c_name IN ({names});"
                     f" DELETE FROM {quick} WHERE c_folder_id = {number} AND c_name IN ({names}); COMMIT;")
                replaced.append((number, names))
        adding = plan["add"] + plan["replace"]
        if adding:
            acl = {}
            for user, role in folder["acl"]:
                acl.setdefault(user, []).append(role)
            tables[path] = {"displayname": folder["name"] or display or "Importé", "acl": acl,
                            "records": [{"c_name": n, "c_content": c} for _, n, _, c in adding]}
            expected[path] = (relative, plan)
    if tables:
        restore(uid, tables)
        after = read_sogo(uid, psql)
        for path, (relative, plan) in expected.items():
            done = (after.get(path) or {}).get("items", {})
            for kind, label in (("add", "added"), ("replace", "updated")):
                for key, name, digest, _ in plan[kind]:
                    if done.get(name):
                        state[relative][key] = {"name": name, "md5": done[name]}
                        count[label] += 1
                    else:
                        notes.append(f"{uid} : élément {key} refusé par le webmail")
        for number, names in replaced:          # nouvelle version : les clients synchronisés rechargent l'objet
            psql(f"UPDATE sogo_store SET c_version = c_version + 1 WHERE c_folder_id = {number} AND c_name IN ({names});")
    return count, notes


# --------------------------------------------------------------------------- orchestration

class Migration:
    """Une reprise. Les accès au système sont injectables (tests)."""

    def __init__(self, package: Path = PACKAGE_DIR, state_dir: Path = boxes.STATE_DIR, conf: Path = boxes.CONF_PATH,
                 vmail: Path = VMAIL, run=_run, psql=sogo.psql, restore=restore_records, applier=None, owner: tuple | None = None):
        self.package, self.state_dir, self.conf, self.vmail = Package(package), Path(state_dir), Path(conf), Path(vmail)
        self.run, self.psql, self.restore = run, psql, restore
        self.applier = applier or boxes.Applier()
        self.owner = owner              # (uid, gid) de « vmail » ; None : cherché sur la machine
        self.status, self.todo = {}, {}

    # état et rapport

    def save_status(self) -> None:
        boxes.write_atomic(self.state_dir / STATUS_NAME, json.dumps(self.status, ensure_ascii=False),
                           0o640, self.applier.group("spambuntu"))

    def _state_path(self, address: str) -> Path:
        return self.state_dir / "migration" / f"{address}.json"

    def load_state(self, address: str) -> dict:
        try:
            data = json.loads(self._state_path(address).read_text(encoding="utf-8"))
        except FileNotFoundError:
            data = {}
        except (OSError, ValueError):
            raise MigrationError(f"État de reprise illisible : {self._state_path(address)} (déplacez-le pour repartir de zéro)") from None
        return {"mail": data.get("mail", {}), "sogo": data.get("sogo", {}), "shares": data.get("shares", {})}

    def save_state(self, address: str, state: dict) -> None:
        boxes.write_atomic(self._state_path(address), json.dumps(state), 0o600)

    # analyse

    def analyse(self, only: list) -> tuple:
        manifest = load_manifest(self.package)
        wanted = {a.lower() for a in only}
        known = {a["address"].lower() for a in manifest["accounts"]}
        if wanted - known:
            raise MigrationError("Compte absent du paquet : " + ", ".join(sorted(wanted - known)))
        indexes, sizes, notes = {}, {}, list(manifest["notes"])
        for account in manifest["accounts"]:
            address = account["address"].lower()
            local, _, domain = address.partition("@")
            # L'adresse sert de nom de répertoire et de fichier : validée avant tout accès.
            if not boxes.LOCAL_RE.fullmatch(local) or not boxes.DOMAIN_RE.fullmatch(domain):
                notes.append(f"Adresse non acceptée par le nœud Boîtes, compte non repris : {address[:100]!r}")
                continue
            if wanted and address not in wanted:
                continue
            if not account.get("exported", True):
                continue
            try:
                folders, items, failed, refused = load_index(self.package, address)
            except MigrationError as exc:
                notes.append(f"{address} : {exc}")
                continue
            if refused:
                notes.append(f"{address} : {refused} entrée(s) du paquet refusée(s)")
            indexes[address] = (folders, items, failed)
            sizes[address] = sum(i["size"] for i in items if i["kind"] == "mail")
        if wanted:
            manifest = {**manifest, "accounts": [a for a in manifest["accounts"] if a["address"].lower() in wanted],
                        "aliases": [a for a in manifest["aliases"]
                                    if wanted & {str(t).lower() for t in _list(a.get("targets"))}],
                        "sharing": {**manifest["sharing"], "lists": []}}            # essai sur quelques boîtes : les listes attendent l'import complet
        current = boxes.load_config(self.conf)
        planned, report = plan_config(current, manifest, sizes, self.in_service(current))
        notes += report.pop("notes")
        _, self.todo, found, more = self.plan_shares(planned, manifest, indexes)
        report.update(found, locked=[a for a in report["locked"] if a not in found["shared"]])
        notes += more
        return manifest, indexes, sizes, report, notes

    def summary(self, indexes: dict, sizes: dict, report: dict) -> dict:
        items = [i for _, entries, _ in indexes.values() for i in entries]
        totals = {kind: sum(1 for i in items if i["kind"] == kind) for kind in ITEM_FILES}
        return {**report, **totals, "mailboxes": len(indexes), "bytes": sum(sizes.values())}

    def check_space(self, size: int) -> None:
        free = shutil.disk_usage(self.vmail).free
        if size > free * 0.9:
            raise MigrationError(f"Espace insuffisant : {size // 2**20} Mo à importer, {free // 2**20} Mo libres sous {self.vmail}")

    # configuration

    def in_service(self, cfg: dict) -> dict:
        """Comptes en service, ceux de l'annuaire compris."""
        return {a["address"]: a for a in identity.load_effective(cfg=cfg)["accounts"]}

    def plan_shares(self, cfg: dict, manifest: dict, indexes: dict) -> tuple:
        """Voir spambuntu_boxes_migrate_shares.plan()."""
        served = self.in_service(cfg)
        return shares.plan(manifest["sharing"], manifest, indexes, cfg, served, sharing.load(self.applier.p), sogo_folder)

    def apply_accounts(self, manifest: dict, sizes: dict, indexes: dict | None = None) -> None:
        """Ajoute domaines, comptes, alias, boîtes partagées et listes, sous le même verrou que la console et « spambuntu-boxes apply ». Sans `indexes`
        (reprise IMAP, compte recréé depuis une sauvegarde) : les partages ne changent pas."""
        with boxes._lock(self.state_dir):
            if boxes.request_stat(self.state_dir / "user" / boxes.REQUEST_NAME) is not None:
                raise MigrationError("Une modification faite depuis la console attend d'être appliquée : réessayez après")
            current = boxes.load_config(self.conf)
            new, _ = plan_config(current, manifest, sizes, self.in_service(current))
            files = {self.conf: boxes.dump_config(new)} if new != current or not self.conf.is_file() else {}
            if indexes is not None:
                settings = self.plan_shares(new, manifest, indexes)[0]
                sharing.check_names(new, settings)
                if settings != sharing.load(self.applier.p):
                    files[self.applier.p(sharing.SETTINGS_PATH)] = sharing.dump(settings)
            if not files:
                return
            previous = {path: path.read_text(encoding="utf-8") if path.is_file() else None for path in files}
            group = self.applier.group("spambuntu")
            try:
                for path, text in files.items():
                    boxes.write_atomic(path, text, 0o640, group)
                self.applier.apply(new)
            except BaseException:
                for path, text in previous.items():
                    if text is None:
                        path.unlink(missing_ok=True)
                    else:
                        boxes.write_atomic(path, text, 0o640, group)
                raise

    # import

    def vmail_owner(self) -> tuple:
        if self.owner is not None:
            return self.owner
        if os.geteuid() != 0:
            return None, None
        entry = pwd.getpwnam("vmail")
        return entry.pw_uid, entry.pw_gid

    def import_account(self, address: str, folders: dict, items: list, failed: set, enabled: bool, mirror: bool) -> dict:
        state = self.load_state(address)
        result = {"address": address, "notes": []}
        try:
            mail = Mail(address, self.run, self.vmail, self.vmail_owner())
            result["mail"] = import_mail(mail, self.package, folders, items, set(failed), state["mail"], mirror,
                                         save=lambda: self.save_state(address, state))
            self.run(["doveadm", "index", "-u", address, "*"])          # premier accès rapide, quota à jour
            if enabled:
                result["sogo"], notes = import_sogo(address, self.package, folders, items, set(failed), state["sogo"], mirror,
                                                    self.psql, self.restore)
                result["notes"] += notes
            elif any(i["kind"] != "mail" for i in items):
                result["notes"].append(f"{address} : compte désactivé, agendas et contacts non importés (activez-le puis relancez)")
            if address in self.todo:
                done, notes = shares.apply(address, self.todo[address], folder_names(folders), state["shares"], self.run, self.psql, lambda box, wanted: self.restore(
                                               box, {path: {"displayname": name, "acl": {}, "records": []} for path, name in wanted.items()}), sogo.flush_cache)
                result["shares"] = done
                result["notes"] += notes
        finally:
            self.save_state(address, state)
        return result

    def execute(self, action: str, only: list = (), mirror: bool = False, out=print) -> int:
        self.status = {"action": action, "running": True, "ok": False, "started": int(time.time()), "accounts": [], "notes": []}
        self.save_status()
        try:
            manifest, indexes, sizes, report, notes = self.analyse(list(only))
            self.status.update(source=manifest["source"], created=manifest["created"], summary=self.summary(indexes, sizes, report),
                               notes=notes[:MAX_NOTES])
            self.save_status()
            errors = 0
            if action == "import":
                self.check_space(sum(sizes.values()))
                self.apply_accounts(manifest, sizes, indexes)
                accounts = self.in_service(boxes.load_config(self.conf))
                enabled = {address for address, account in accounts.items() if account["enabled"] or account.get("shared")}
                for number, (address, (folders, items, failed)) in enumerate(sorted(indexes.items()), 1):
                    if address not in accounts:
                        continue
                    try:
                        result = self.import_account(address, folders, items, failed, address in enabled, mirror)
                    except (MigrationError, sogo.SogoError, OSError, subprocess.SubprocessError) as exc:
                        errors += 1
                        result = {"address": address, "error": str(exc)[:300], "notes": []}
                    notes += result.pop("notes")
                    self.status["accounts"].append(result)
                    self.status["notes"] = notes[:MAX_NOTES]
                    self.status["progress"] = f"{number}/{len(indexes)}"
                    self.save_status()
                    out(f"[{number}/{len(indexes)}] {describe(result)}")
            self.status.update(running=False, ok=not errors, message=f"{errors} compte(s) en erreur" if errors else "")
            return 2 if errors else 0
        except (MigrationError, boxes.BoxesError, sogo.SogoError, OSError, KeyError, subprocess.SubprocessError) as exc:
            self.status.update(running=False, message=str(exc)[:500])
            raise MigrationError(str(exc)) from None
        finally:
            if self.status.get("running"):
                self.status.update(running=False, message="Reprise interrompue : relancez-la")
            self.status["finished"] = int(time.time())
            self.save_status()


def describe(result: dict) -> str:
    if "error" in result:
        return f"{result['address']} : ERREUR {result['error']}"
    parts = []
    for label, key in (("courrier", "mail"), ("agendas et contacts", "sogo")):
        c = result.get(key)
        if c:
            text = f"{label} +{c['added']} ~{c['updated']} -{c['removed']} ={c['unchanged']}"
            parts.append(text + (f" (conservés tels quels : {c['kept']})" if c["kept"] else ""))
    return f"{result['address']} : " + ", ".join(parts)


def print_report(status: dict, out=print) -> None:
    summary = status.get("summary")
    if summary:
        out(f"Paquet de {status.get('source') or '?'} ({status.get('created') or '?'}) : {summary['mailboxes']} boîte(s), "
            f"{summary['mail']} message(s) ({summary['bytes'] / 2**20:.1f} Mo), {summary['event']} événement(s), "
            f"{summary['task']} tâche(s), {summary['contact']} contact(s)")
        out(f"Domaines à ajouter : {', '.join(summary['domains']) or 'aucun'}")
        out(f"Comptes à créer : {len(summary['created'])}, déjà présents : {len(summary['existing'])}, "
            f"alias à créer : {len(summary['aliases'])}")
        if summary.get("shared") or summary.get("lists") or summary.get("shares") or summary.get("delegates"):
            out(f"Boîtes partagées : {', '.join(summary['shared']) or 'aucune'} ; listes : {', '.join(summary['lists']) or 'aucune'} ; "
                f"partages entre utilisateurs : {summary['shares']} ; envois au nom d'un autre : {summary['delegates']}")
        if summary["locked"]:
            out("Sans mot de passe (à définir dans la console) : " + ", ".join(summary["locked"]))
    for note in status.get("notes", []):
        out(f"  - {note}")
    if status.get("message"):
        out(f"Erreur : {status['message']}")


@contextlib.contextmanager
def _single(state_dir: Path):
    state_dir.mkdir(parents=True, exist_ok=True)
    with open(state_dir / "migration.lock", "a", encoding="utf-8") as fh:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise MigrationError("Une reprise est déjà en cours") from None
        yield


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="spambuntu-boxes-migrate", description="Reprise d'un serveur grommunio.")
    sub = parser.add_subparsers(dest="action", required=True)
    for name in ("plan", "import"):
        p = sub.add_parser(name)
        p.add_argument("package", nargs="?", default=str(PACKAGE_DIR))
        p.add_argument("--user", action="append", default=[], help="seulement ce compte (répétable)")
        if name == "import":
            p.add_argument("--mirror", action="store_true", help="retirer ce qui a disparu de grommunio")
    sub.add_parser("status")
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        print("Erreur : cette commande doit être exécutée en root", file=sys.stderr)
        return 1
    if args.action == "status":
        try:
            status = json.loads((boxes.STATE_DIR / STATUS_NAME).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            print("Aucune reprise lancée sur ce nœud")
            return 0
        print_report(status)
        for result in status.get("accounts", []):
            print(describe(result))
        return 0
    os.umask(0o077)
    migration = Migration(Path(args.package))
    try:
        with _single(migration.state_dir):
            code = migration.execute(args.action, args.user, getattr(args, "mirror", False))
    except MigrationError as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1
    print_report(migration.status)
    return code


if __name__ == "__main__":
    sys.exit(main())
