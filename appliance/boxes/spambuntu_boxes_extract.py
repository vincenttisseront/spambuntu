"""Restauration fine : une boîte, un dossier, un message, les agendas ou les contacts d'un compte, sans toucher au reste.

Règle : rien de ce qui existe sur le nœud n'est remplacé ni supprimé. Un message encore présent n'est pas ajouté une seconde fois ; un
rendez-vous modifié depuis reste tel quel, sauf demande contraire (« replace »).

La sauvegarde est lue en entier une seule fois : ce qui est choisi est mis de côté dans un dossier réservé à root, et n'est remis en place
qu'une fois l'empreinte de l'ensemble contrôlée. L'index (objet, expéditeur, date de chaque message) évite de tout relire pour parcourir une
sauvegarde ; il reste sur le nœud, root seul, et disparaît avec elle.

Ce module est chargé par spambuntu_boxes_backup.py, qui lui fournit l'accès à la sauvegarde (Backup).
"""
from __future__ import annotations

import contextlib
import email.header
import email.utils
import gzip
import hashlib
import json
import os
import pwd
import re
import secrets
import shutil
import stat
import sys
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import spambuntu_boxes as boxes  # noqa: E402
import spambuntu_boxes_holders as holders  # noqa: E402
import spambuntu_boxes_identity as identity  # noqa: E402
import spambuntu_boxes_migrate as migrate  # noqa: E402
import spambuntu_boxes_sogo as sogo  # noqa: E402
from spambuntu_boxes_key import BackupError  # noqa: E402

INDEX_DIR = boxes.STATE_DIR / "restore"
STATUS_NAME = "restore-status.json"             # dans STATE_DIR : écrit par root, lu par la console ; ni objet ni expéditeur
VMAIL, BOXES_JSON = "var/vmail", "etc/spambuntu/boxes.json"
DIRECTORY_JSON, HOLDERS_JSON = "etc/spambuntu/directory-accounts.json", "etc/spambuntu/holders.json"     # à qui étaient les adresses
SCRATCH_DB = "spambuntu_restauration"
SCOPES = ("mail", "calendars", "contacts")
PAGE = 50
ID_RE = re.compile(r"[0-9a-f]{16}")
MESSAGE_RE = re.compile(rf"{VMAIL}/([^/]+)/([^/]+)/Maildir/(?:\.([^/]+)/)?(?:cur|new)/([^/]+)")
HEADER_RE = re.compile(rb"^(from|subject):[ \t]*((?:.*(?:\r?\n[ \t].*)*))", re.I | re.M)
OBJECT_NAME_RE = re.compile(r"[^/\x00-\x1f]{1,250}")
DISCARDED = ("Trash", "Junk")                   # un message qui n'est plus que là compte comme perdu


# --------------------------------------------------------------------------- noms

def utf7_decode(name: str) -> str:
    """Nom de dossier tel que Dovecot l'écrit sur disque (UTF-7 modifié d'IMAP). Un nom mal formé est rendu tel quel."""
    import base64

    def part(match):
        body = match.group(1)
        if not body:
            return "&"
        return base64.b64decode(body.replace(",", "/") + "=" * (-len(body) % 4)).decode("utf-16-be")
    try:
        return re.sub(r"&([A-Za-z0-9+,]*)-", part, name)
    except (ValueError, UnicodeError):
        return name


def folder_of(directory: str | None) -> str:
    """Sous-dossier du Maildir (« .Projets.2026 ») -> nom IMAP (« Projets/2026 »)."""
    if not directory:
        return "INBOX"
    text = utf7_decode(directory.replace(".", "/"))
    return "".join(c if c.isprintable() else "?" for c in text)


def base_of(filename: str) -> str:
    return filename.split(":")[0]


def message_id(address: str, directory: str | None, filename: str) -> str:
    """Repère stable d'un message dans une sauvegarde : son compte, son dossier et son nom, sans les drapeaux."""
    text = "/".join((address, directory or "", base_of(filename)))
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()[:16]


def split_message(path: str):
    """(adresse, sous-dossier, nom de fichier) d'un message, None pour tout autre fichier."""
    m = MESSAGE_RE.fullmatch(path)
    return (f"{m[2]}@{m[1]}", m[3], m[4]) if m else None


def shown(raw: str, limit: int = 200) -> str:
    """En-tête brut -> texte affichable."""
    raw = re.sub(r"\r?\n[ \t]*", " ", raw)
    try:
        text = str(email.header.make_header(email.header.decode_header(raw)))
    except Exception:                           # en-tête écrit par n'importe quel expéditeur : email.errors n'hérite pas de ValueError
        text = raw
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())[:limit]


# --------------------------------------------------------------------------- index

class IndexWriter:
    """Une ligne JSON par message, compressée. Une erreur d'écriture n'empêche jamais la sauvegarde : l'index sera reconstruit."""

    HEAD = 32 * 1024

    def __init__(self, folder: Path, name: str):
        self.tmp, self.final, self.fh = folder / f".{name}.tmp", folder / f"{name}.jsonl.gz", None
        with contextlib.suppress(OSError):
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)
            self.tmp.unlink(missing_ok=True)
            fd = os.open(self.tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            self.raw = os.fdopen(fd, "wb")
            self.fh = gzip.GzipFile(fileobj=self.raw, mode="wb", compresslevel=3)

    @staticmethod
    def wants(name: str) -> bool:
        return MESSAGE_RE.fullmatch(name) is not None

    def add(self, name: str, size: int, mtime: int, head: bytes) -> None:
        if self.fh is None:
            return
        head = head.replace(b"\r\n", b"\n").partition(b"\n\n")[0]
        fields = {}
        for key, value in HEADER_RE.findall(head):
            fields.setdefault(key.lower().decode(), value[:1000].decode("utf-8", "replace"))
        try:
            self.fh.write(json.dumps([name, size, mtime, fields.get("from", ""), fields.get("subject", "")]).encode() + b"\n")
        except OSError:
            self.drop()

    def keep(self) -> None:
        if self.fh is not None:
            try:
                self.fh.close()
                self.raw.close()
                os.replace(self.tmp, self.final)
            except OSError:
                self.drop()
            self.fh = None

    def drop(self) -> None:
        if self.fh is not None:
            self.fh = None
            with contextlib.suppress(OSError):
                self.raw.close()
            self.tmp.unlink(missing_ok=True)

    # utilisé comme destination de read_archive(), pour une sauvegarde faite sans index
    def __call__(self, root: str, rel: str, ti, src) -> None:
        if src is not None and self.wants(ti.name):
            self.add(ti.name, ti.size, int(ti.mtime), src.read(self.HEAD))


class _Sink:
    def __init__(self, add):
        self.add = add


def index_path(b, name: str) -> Path:
    return b.p(INDEX_DIR) / f"{name}.jsonl.gz"


def prune_indexes(folder: Path, names: list) -> None:
    if folder.is_dir():
        for path in folder.iterdir():
            if path.name.removesuffix(".jsonl.gz") not in names:
                path.unlink(missing_ok=True)


def build_index(b, folder: Path) -> Path:
    """Relit toute la sauvegarde. L'index n'est gardé que si elle est intacte."""
    manifest = b.trusted_manifest(folder)
    writer = IndexWriter(b.p(INDEX_DIR), manifest.get("name") or folder.name)
    if writer.fh is None:
        raise BackupError(f"écriture impossible dans {b.p(INDEX_DIR)}")
    try:
        b.scan(folder, manifest, _Sink(writer))
        writer.keep()
    finally:
        writer.drop()
    return writer.final


def read_index(path: Path, address: str | None = None):
    """(adresse, sous-dossier, fichier, taille, date, expéditeur, objet) de chaque message."""
    prefix = None
    if address:
        local, _, domain = address.partition("@")
        prefix = json.dumps([f"{VMAIL}/{domain}/{local}/"])[:-2].encode()
    with gzip.open(path, "rb") as fh:
        for line in fh:
            if prefix and not line.startswith(prefix):
                continue
            name, size, mtime, sender, subject = json.loads(line)
            found = split_message(name)
            if found:
                yield (*found, size, mtime, sender, subject)


def browse(b, folder: Path, address: str | None = None, box: str | None = None, search: str = "", page: int = 1) -> dict:
    """Comptes, puis dossiers d'un compte, puis messages d'un dossier (les plus récents d'abord)."""
    path = index_path(b, folder.name)
    if not path.is_file():
        return {"indexed": False}
    if address is None:
        counts, sizes = Counter(), Counter()
        for item in read_index(path):
            counts[item[0]] += 1
            sizes[item[0]] += item[3]
        return {"indexed": True, "accounts": [{"address": a, "messages": counts[a], "size": sizes[a]} for a in sorted(counts)]}
    folders, found, search = Counter(), [], search.strip().lower()
    for _, directory, filename, size, mtime, sender, subject in read_index(path, address):
        name = folder_of(directory)
        folders[name] += 1
        if box is not None and name != box or box is None and not search:
            continue
        if search and search not in shown(subject).lower() and search not in shown(sender).lower():
            continue
        found.append((mtime, message_id(address, directory, filename), name, size, sender, subject))
    found.sort(reverse=True)
    pages = max(1, (len(found) + PAGE - 1) // PAGE)
    page = min(max(1, page), pages)
    return {"indexed": True, "account": address, "folders": [{"name": n, "messages": folders[n]} for n in sorted(folders, key=str.lower)],
            "total": len(found), "page": page, "pages": pages,
            "messages": [{"id": i, "folder": f, "date": t, "size": s, "from": shown(a), "subject": shown(o)}
                         for t, i, f, s, a, o in found[(page - 1) * PAGE:page * PAGE]]}


# --------------------------------------------------------------------------- choix

@dataclass
class Choice:
    """Ce que l'administrateur demande de remettre."""
    account: str
    scopes: tuple = SCOPES
    folder: str | None = None               # un dossier et ses sous-dossiers
    messages: tuple = ()                    # repères affichés par « browse »
    apart: bool = False                     # dans un dossier à part, au lieu de l'emplacement d'origine
    recreate: bool = False                  # recréer le compte supprimé, avec son mot de passe d'alors
    other_holder: bool = False              # l'adresse a changé de titulaire depuis : l'administrateur accepte de tout donner à l'actuel
    replace: bool = False                   # agendas et contacts : reprendre la version sauvegardée de ce qui a changé depuis

    def __post_init__(self):
        local, _, domain = str(self.account).partition("@")
        if not boxes.LOCAL_RE.fullmatch(local) or not boxes.DOMAIN_RE.fullmatch(domain):
            raise BackupError("adresse de compte invalide")
        self.account, self.scopes, self.messages = self.account.lower(), tuple(self.scopes), tuple(self.messages)
        if not self.scopes or set(self.scopes) - set(SCOPES):
            raise BackupError("choisissez au moins un élément à remettre : messages, agendas ou contacts")
        if len(self.messages) > 1000 or not all(isinstance(m, str) and ID_RE.fullmatch(m) for m in self.messages):
            raise BackupError("message désigné de façon invalide")
        if self.folder is not None and (not isinstance(self.folder, str) or not self.folder or len(self.folder) > 1000):
            raise BackupError("nom de dossier invalide")
        if self.folder is not None or self.messages:
            self.scopes = ("mail",)

    def takes(self, directory: str | None, filename: str) -> bool:
        if self.messages:
            return message_id(self.account, directory, filename) in self.messages
        if self.folder is None:
            return True
        name = folder_of(directory)
        return name == self.folder or name.startswith(self.folder + "/")


@dataclass
class Staged:
    name: str
    folder: str
    base: str
    flags: str
    date: int
    size: int


@dataclass
class Picker:
    """Met de côté les messages choisis et la configuration d'alors ; le reste de l'archive ne fait que passer."""
    choice: Choice
    stage: int                                              # descripteur du dossier réservé (open_stage)
    room: int                                               # place à ne pas dépasser
    messages: list = field(default_factory=list)
    config: dict = field(default_factory=dict)              # fichiers de configuration d'alors, par nom
    known: bool = False                                     # le compte figure dans la sauvegarde
    size: int = 0

    def add(self, root: str, rel: str, ti, src) -> None:
        if src is None:
            return
        if ti.name in (BOXES_JSON, DIRECTORY_JSON, HOLDERS_JSON):
            if ti.size > boxes.REQUEST_MAX_BYTES:
                raise BackupError("configuration trop grande dans la sauvegarde")
            self.config[ti.name] = src.read()
            return
        found = split_message(ti.name)
        if not found or found[0] != self.choice.account:
            return
        self.known = True
        if "mail" not in self.choice.scopes or not self.choice.takes(*found[1:]):
            return
        self.size += ti.size
        if self.size > self.room:
            raise BackupError("espace insuffisant pour remettre ces messages")
        name = str(len(self.messages))
        with os.fdopen(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=self.stage), "wb") as out:
            shutil.copyfileobj(src, out, 1024 * 1024)
        flags = "".join(sorted(c for c in found[2].partition(":2,")[2] if c in "DFPRS"))
        self.messages.append(Staged(name, folder_of(found[1]), base_of(found[2]), flags, int(ti.mtime), ti.size))


    def take(self, message: Staged) -> bytes:
        with os.fdopen(os.open(message.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=self.stage), "rb") as fh:
            data = fh.read()
        os.unlink(message.name, dir_fd=self.stage)
        return data


@contextlib.contextmanager
def open_stage(path: Path):
    """Dossier réservé à root, tenu par un descripteur. /var/vmail appartient à « vmail », qui peut y renommer ce dossier et mettre un lien à sa
    place : un chemin relu à chaque écriture ferait écrire root ailleurs."""
    os.mkdir(path, 0o700)
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077:
            raise BackupError(f"{path} a été remplacé pendant l'opération")
        try:
            yield fd
        finally:
            for name in os.listdir(fd):
                with contextlib.suppress(OSError):
                    os.unlink(name, dir_fd=fd)
    finally:
        os.close(fd)
        with contextlib.suppress(OSError):
            os.rmdir(path)


# --------------------------------------------------------------------------- compte

def ensure_account(b, choice: Choice, config: dict, created: int, size: int, applier=None) -> tuple:
    """(compte actuel, vrai s'il vient d'être recréé, vrai si son titulaire a changé et que l'administrateur l'accepte). Le courrier d'une personne
    n'est jamais remis à celle qui a repris son adresse sans cet accord."""
    def current():
        return next((a for a in identity.load_effective(b.p)["accounts"] if a["address"] == choice.account), None)
    saved = config.get(BOXES_JSON, b"")
    account, holder = current(), holders.current(choice.account, b.p)
    ident, known = holders.saved(choice.account, saved, config.get(DIRECTORY_JSON, b""), config.get(HOLDERS_JSON, b""))
    changed = holders.changed(holder, ident, known, created)
    if account:
        if changed and not choice.other_holder:
            raise BackupError(f"l'adresse {choice.account} a changé de titulaire depuis cette sauvegarde, ou rien ne prouve le contraire : ce courrier est peut-être "
                              "celui de quelqu'un d'autre. Pour le remettre quand même au titulaire actuel, donnez votre accord (--other-holder)")
        return account, False, changed
    if holder and changed:                      # recréer le compte ouvrirait aussi ce que son dernier titulaire a laissé sur le nœud
        raise BackupError(f"le courrier resté sur le nœud à l'adresse {choice.account} est celui d'un autre titulaire que dans cette sauvegarde : mettez-le "
                          f"d'abord de côté (spambuntu-boxes-holder decide {choice.account} --other), puis relancez")
    if not choice.recreate:
        raise BackupError(f"le compte {choice.account} n'existe plus sur ce nœud : créez-le, ou demandez à le recréer (--recreate)")
    try:
        data = {**json.loads(saved.decode("utf-8")), "aliases": []}          # les alias ne sont pas repris : ils n'ont pas à être valables ici
        old = next(a for a in boxes.validate(data)["accounts"] if a["address"] == choice.account)
    except (ValueError, TypeError, RecursionError, StopIteration, boxes.BoxesError):
        raise BackupError(f"le compte {choice.account} ne figure pas dans la configuration sauvegardée") from None
    holders.adopt(choice.account, ident, created, b.p, None if b.root else "spambuntu", holder)
    job = migrate.Migration(state_dir=b.p(boxes.STATE_DIR), conf=b.p(boxes.CONF_PATH), applier=applier)
    try:
        job.apply_accounts({"domains": [choice.account.partition("@")[2]], "aliases": [], "accounts": [
            {"address": old["address"], "name": old["name"], "password_hash": old["password_hash"], "quota_kb": old["quota_mb"] * 1024,
             "status": "active" if old["enabled"] else "suspended"}]}, {choice.account: size})
    except migrate.MigrationError as exc:
        raise BackupError(str(exc)) from None
    account = current()
    if not account:
        raise BackupError(f"le compte {choice.account} n'a pas pu être recréé (un alias porte peut-être cette adresse)")
    return account, True, False


# --------------------------------------------------------------------------- messages

def safe_folder(name: str) -> str:
    """Le nom vient d'un utilisateur : jamais pris pour une option par doveadm, ni pour un chemin."""
    parts = [p for p in name.split("/") if p not in ("", ".", "..")]
    return "/".join("_" + p[1:] if p[0] in "-~" else p for p in parts) or "INBOX"


def present(home: Path, owner: tuple) -> tuple:
    """{nom de base: dossiers où il se trouve}, taille totale des messages actuels du compte."""
    found, total = {}, 0
    with migrate.as_owner(*owner):
        maildir = home / "Maildir"
        if not maildir.is_dir():
            return found, 0
        for directory in [None, *sorted(e.name for e in os.scandir(maildir) if e.name.startswith(".") and e.is_dir(follow_symlinks=False))]:
            for sub in ("new", "cur"):
                with contextlib.suppress(FileNotFoundError):
                    for entry in os.scandir(maildir / (directory or "") / sub):
                        base = base_of(entry.name)
                        found.setdefault(base, set()).add(folder_of(directory[1:] if directory else None))
                        size = re.search(r",S=(\d{1,15})", base)
                        with contextlib.suppress(FileNotFoundError):
                            total += int(size[1]) if size else entry.stat(follow_symlinks=False).st_size
    return found, total


def restored_base(message: Staged) -> str:
    """Nom neuf mais toujours le même : relancer la restauration n'ajoute pas de second exemplaire."""
    mark = hashlib.sha256(f"{message.folder}/{message.base}".encode("utf-8", "surrogateescape")).hexdigest()[:20]
    return f"{message.date}.R{mark}.spambuntu,S={message.size}"


def put_messages(b, choice: Choice, picker: Picker, quota_mb: int, tag: str, run) -> dict:
    local, _, domain = choice.account.partition("@")
    count = {"added": 0, "present": 0, "elsewhere": 0, "folders": []}
    owner = (None, None)
    if os.geteuid() == 0 and b.root is None:
        entry = pwd.getpwnam("vmail")
        owner = entry.pw_uid, entry.pw_gid
    current, used = present(b.p(VMAIL) / domain / local, owner)
    todo = []
    for message in picker.messages:
        target = safe_folder(message.folder)
        if choice.apart:
            target = f"Restauration {tag}" + ("" if target == "INBOX" else f"/{target}")
        where = current.get(message.base, set()) | current.get(restored_base(message), set())
        if target in where or not choice.apart and message.folder in where:
            count["present"] += 1
        elif not choice.apart and not choice.messages and where - set(DISCARDED):
            count["elsewhere"] += 1             # déplacé depuis : toujours là, ailleurs
        else:
            todo.append((message, target))
    needed = sum(m.size for m, _ in todo)
    if used + needed > quota_mb * 2**20:
        raise BackupError(f"le quota du compte ({quota_mb} Mo) ne suffit pas : {(used + needed) // 2**20 + 1} Mo seraient occupés. Une boîte pleine "
                          "ne reçoit plus rien : augmentez d'abord le quota")
    mail = migrate.Mail(choice.account, run, b.p(VMAIL), owner)
    try:
        for message, target in todo:
            mail.write(target, restored_base(message), picker.take(message), message.flags, message.date)
            count["added"] += 1
    except migrate.MigrationError as exc:
        raise BackupError(str(exc)) from None
    if todo:
        run(["doveadm", "index", "-u", choice.account, "*"])
        count["folders"] = sorted({t for _, t in todo})[:50]
    return count


# --------------------------------------------------------------------------- agendas et contacts

FOLDERS_SQL = ("SELECT coalesce(json_object_agg(f.c_path, json_build_object('name', f.c_foldername, 'items',"
               " (SELECT coalesce(json_object_agg(s.c_name, s.c_content), '{{}}') FROM sogo_store s"
               " WHERE s.c_folder_id = f.c_folder_id AND coalesce(s.c_deleted, 0) = 0))), '{{}}')"
               " FROM sogo_folder_info f WHERE f.c_path2 = '{uid}' AND f.c_path LIKE '/Users/{uid}/{kind}/%';")


def saved_objects(b, dump: Path, uid: str, kinds: list, psql) -> dict:
    """Agendas et carnets du compte dans la sauvegarde. La base est ouverte à part, sous un rôle provisoire sans droit ailleurs, et supprimée
    ensuite. Ce qu'elle rend est contrôlé : une sauvegarde en clair a pu être fabriquée."""
    drop, password = f"DROP DATABASE IF EXISTS {SCRATCH_DB} WITH (FORCE);\nDROP ROLE IF EXISTS {SCRATCH_DB};", secrets.token_hex(24)
    psql(drop, "postgres")
    try:
        psql(f"CREATE ROLE {SCRATCH_DB} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{password}';", "postgres")
        psql(f"CREATE DATABASE {SCRATCH_DB} OWNER {SCRATCH_DB} TEMPLATE template0 ENCODING 'UTF8' LOCALE 'C.UTF-8';", "postgres")
        psql(f"REVOKE ALL ON DATABASE {SCRATCH_DB} FROM PUBLIC;", "postgres")
        b.open_scratch(dump, SCRATCH_DB, ("sogo_folder_info", "sogo_store"), password)
        out = {}
        for kind in kinds:
            found = json.loads(b.query_scratch(FOLDERS_SQL.format(uid=uid, kind=kind), SCRATCH_DB, password).strip() or "{}")
            for path, folder in found.items():
                if not re.fullmatch(rf"/Users/{re.escape(uid)}/{kind}/[^/\x00-\x1f]{{1,200}}", path) or not isinstance(folder["items"], dict):
                    raise ValueError
                out[path] = {"name": folder["name"] if isinstance(folder["name"], str) else "", "items": folder["items"]}
        return out
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise BackupError("agendas et contacts : contenu inattendu dans la base sauvegardée") from None
    finally:
        psql(drop, "postgres")


def put_objects(uid: str, saved: dict, replace: bool, psql, restore) -> dict:
    """Ajoute ce qui manque. Un objet modifié depuis la sauvegarde n'est remplacé que sur demande."""
    count = {"added": 0, "replaced": 0, "present": 0, "changed": 0, "refused": 0}
    existing = migrate.read_sogo(uid, psql)
    tables, wanted, bump = {}, {}, []
    for path, folder in saved.items():
        now = existing.get(path) or {"id": None, "name": folder["name"], "items": {}, "acl": []}
        records, stale = [], []
        for name, content in folder["items"].items():
            if not OBJECT_NAME_RE.fullmatch(name) or not isinstance(content, str):
                count["refused"] += 1
                continue
            current = now["items"].get(name)            # "" : effacé, une trace reste pour les téléphones
            if current:
                same = current == hashlib.md5(content.encode("utf-8"), usedforsecurity=False).hexdigest()
                if same or not replace:
                    count["present" if same else "changed"] += 1
                    continue
            if current is not None:
                stale.append(name)
            records.append({"c_name": name, "c_content": content})
            wanted.setdefault(path, {})[name] = "replaced" if current else "added"
        if stale:
            number, names = int(now["id"]), ", ".join("'" + n.replace("'", "''") + "'" for n in stale)
            quick = "sogo_quick_contact" if "/Contacts/" in path else "sogo_quick_appointment"
            psql(f"SET standard_conforming_strings = on; BEGIN; DELETE FROM sogo_store WHERE c_folder_id = {number} AND c_name IN ({names});"
                 f" DELETE FROM {quick} WHERE c_folder_id = {number} AND c_name IN ({names}); COMMIT;")
            bump.append((number, names))
        if records:
            acl = {}
            for user, role in now["acl"]:
                acl.setdefault(user, []).append(role)
            tables[path] = {"displayname": now["name"] or folder["name"] or "Restauré", "acl": acl, "records": records}
    if tables:
        restore(uid, tables)
        after = migrate.read_sogo(uid, psql)
        for path, names in wanted.items():
            items = (after.get(path) or {}).get("items", {})
            for name, label in names.items():
                count[label if items.get(name) else "refused"] += 1
        for number, names in bump:                      # nouvelle version : les téléphones rechargent l'objet
            psql(f"UPDATE sogo_store SET c_version = coalesce(c_version, 0) + 1 WHERE c_folder_id = {number} AND c_name IN ({names});")
    return count


# --------------------------------------------------------------------------- opération

def extract(b, folder: Path, choice: Choice, run=migrate._run, psql=sogo.psql, restore=migrate.restore_records, applier=None) -> dict:
    """Remet le choix en place et rend le compte de ce qui a été fait."""
    manifest = b.trusted_manifest(folder)
    tag = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    vmail = b.p(VMAIL)
    stage = vmail / f".restauration-fine-{tag}"             # même volume que les boîtes, ignoré par la sauvegarde
    dump = b.p("var/lib/spambuntu/backups") / f".restauration-fine-{tag}.dump"
    dump.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    report = {"account": choice.account, "backup": manifest.get("name") or folder.name, "notes": []}
    with open_stage(stage) as held, contextlib.ExitStack() as cleaning:
        cleaning.callback(dump.unlink, missing_ok=True)
        picker = Picker(choice, held, max(0, shutil.disk_usage(vmail).free - b.min_free))
        b.scan(folder, manifest, picker)                    # empreintes contrôlées à la sortie : la suite peut s'y fier
        if choice.messages and len(picker.messages) != len(set(choice.messages)):
            raise BackupError("un des messages demandés ne se trouve pas dans cette sauvegarde")
        if choice.folder is not None and not picker.messages:
            raise BackupError(f"aucun message dans le dossier « {choice.folder[:100]} » de cette sauvegarde")
        account, report["recreated"], report["other_holder"] = ensure_account(b, choice, picker.config, manifest["created"], picker.size, applier)
        if "mail" in choice.scopes:
            report["mail"] = put_messages(b, choice, picker, account["quota_mb"], time.strftime("%d-%m-%Y"), run)
        kinds = [k for scope, k in (("calendars", "Calendar"), ("contacts", "Contacts")) if scope in choice.scopes]
        if kinds and not (account["enabled"] or account.get("shared")):
            report["notes"].append("compte désactivé : agendas et contacts non remis (activez-le puis relancez)")
        elif kinds:
            b.fetch_dump(folder, manifest, dump)
            try:
                report["objects"] = put_objects(choice.account, saved_objects(b, dump, choice.account, kinds, psql), choice.replace, psql, restore)
            except (migrate.MigrationError, sogo.SogoError) as exc:
                raise BackupError(f"agendas et contacts : {exc}") from None
        return report


def describe(report: dict) -> list:
    lines = [f"Compte {report['account']} recréé avec son mot de passe d'alors"] if report.get("recreated") else []
    if report.get("other_holder"):
        lines.append(f"{report['account']} a changé de titulaire depuis la sauvegarde : remis au titulaire actuel, avec votre accord")
    if c := report.get("mail"):
        lines.append(f"Messages remis : {c['added']} ; déjà présents : {c['present']}"
                     + (f" ; toujours là, dans un autre dossier : {c['elsewhere']}" if c["elsewhere"] else ""))
        if c["folders"]:
            lines.append("Dossiers concernés : " + ", ".join(c["folders"]))
    if c := report.get("objects"):
        lines.append(f"Agendas et contacts remis : {c['added']} ; déjà présents : {c['present']}"
                     + (f" ; remplacés : {c['replaced']}" if c["replaced"] else "")
                     + (f" ; modifiés depuis, laissés tels quels : {c['changed']}" if c["changed"] else "")
                     + (f" ; refusés par le webmail : {c['refused']}" if c["refused"] else ""))
    return lines + report["notes"]
