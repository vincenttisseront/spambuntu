#!/usr/bin/env python3
"""Sauvegarde et restauration du nœud Boîtes de Spambuntu (root).

  spambuntu-boxes-backup create                 crée une sauvegarde, la relit, puis applique la rétention
  spambuntu-boxes-backup list                   liste les sauvegardes de la destination
  spambuntu-boxes-backup verify [SAUVEGARDE]    relit et contrôle une sauvegarde (la plus récente par défaut)
  spambuntu-boxes-backup restore SAUVEGARDE     remplace les données de cette machine (confirmation demandée, ou --yes)

SAUVEGARDE est un nom affiché par « list » ou le chemin d'un dossier de sauvegarde. Réglages (destination, rétention) :
/etc/spambuntu/backup.conf. Une sauvegarde est un dossier de trois fichiers : manifest.json, fichiers.tar.gz, sogo.dump.

Elle contient les messages, des empreintes de mots de passe et des clés privées : fichiers en 0600, dossiers en 0700.
Bibliothèque standard uniquement.
"""
from __future__ import annotations

import argparse
import configparser
import contextlib
import fcntl
import grp
import gzip
import hashlib
import json
import os
import pwd
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))        # « python3 -I » n'ajoute pas le dossier du script
import spambuntu_boxes as boxes  # noqa: E402
import spambuntu_boxes_access as access  # noqa: E402

CONF_PATH = Path("/etc/spambuntu/backup.conf")
STATUS_NAME = "backup-status.json"              # dans STATE_DIR (root) : la console ne fait que le lire
SAFETY_DIR = Path("/var/lib/spambuntu/backups")
DEFAULT_DESTINATION = "/var/backups/spambuntu-boites"
DEFAULT_KEEP = 7

FORMAT = 1
MANIFEST, FILES, DUMP = "manifest.json", "fichiers.tar.gz", "sogo.dump"
NAME_RE = re.compile(r"boites-\d{8}T\d{6}Z")
PARTIAL_RE = re.compile(r"\.en-cours-boites-\d{8}T\d{6}Z")
MANIFEST_MAX = 64 * 1024
CHUNK = 1024 * 1024
MIN_FREE = 512 * 1024 * 1024                    # jamais remplir le volume : il porte peut-être aussi les messages
ASIDE = "avant-restauration"

# Contenu de fichiers.tar.gz : rien d'autre n'est accepté à la restauration.
ETC, LOCAL_D, SOGO_DEFAULT, VMAIL = "etc/spambuntu", "etc/dovecot/spambuntu/local.d", "etc/default/sogo", "var/vmail"
ROOTS = (ETC, LOCAL_D, SOGO_DEFAULT, VMAIL)
REQUIRED = (f"{ETC}/role", f"{ETC}/boxes.json", f"{ETC}/sogo-db.password")
VMAIL_ID = 5000                                 # numéro fixe du compte « vmail » (install.sh)

POSTGRES = ["runuser", "-u", "postgres", "--"]


class BackupError(Exception):
    """Opération impossible (message destiné à l'administrateur)."""


def _run(cmd, **kw):
    kw.setdefault("stdout", subprocess.PIPE)
    return subprocess.run(cmd, stderr=subprocess.PIPE, check=False, cwd="/", **kw)


def size_label(size: int) -> str:
    for unit, factor in (("Go", 2**30), ("Mo", 2**20), ("Ko", 2**10)):
        if size >= factor:
            return f"{size / factor:.1f} {unit}".replace(".", ",")
    return f"{size} octets"


def date_label(when: float) -> str:
    return time.strftime("%d/%m/%Y %H:%M", time.localtime(when))


# --------------------------------------------------------------------------- réglages

def load_settings(path: Path = CONF_PATH) -> dict:
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read_string(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        pass
    except (OSError, ValueError, configparser.Error) as exc:
        raise BackupError(f"{path} illisible : {str(exc).splitlines()[0]}") from None
    section = parser["backup"] if parser.has_section("backup") else {}
    unknown = set(section) - {"destination", "keep", "mount_point"}
    if unknown:
        raise BackupError(f"{path} : réglage inconnu « {sorted(unknown)[0]} »")
    destination = section.get("destination", "").strip() or DEFAULT_DESTINATION
    mount_point = section.get("mount_point", "").strip()
    keep = section.get("keep", str(DEFAULT_KEEP)).strip()
    if not re.fullmatch(r"[0-9]{1,4}", keep) or int(keep) < 1:
        raise BackupError(f"{path} : « keep » doit être un nombre entier d'au moins 1")
    for value in filter(None, (destination, mount_point)):
        if not value.startswith("/") or ".." in Path(value).parts:
            raise BackupError(f"{path} : chemin absolu attendu, sans « .. » : {value}")
    if mount_point and not Path(destination).is_relative_to(mount_point):
        raise BackupError(f"{path} : la destination doit se trouver sous le point de montage {mount_point}")
    return {"destination": Path(destination), "keep": int(keep), "mount_point": Path(mount_point) if mount_point else None}


# --------------------------------------------------------------------------- fichiers

def secure_create(path: Path):
    """Nouveau fichier 0600. O_EXCL et O_NOFOLLOW : ni un fichier existant, ni un lien, ni un périphérique ne peut être
    ouvert ici, donc aucun changement de droits ne peut atteindre autre chose que le fichier créé."""
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb")


def secure_open(path: Path):
    """Lecture d'un fichier ordinaire, sans suivre de lien ni bloquer sur un tube."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise BackupError(f"{path} n'est pas un fichier ordinaire")
    return os.fdopen(fd, "rb")


def check_private(path: Path) -> None:
    if os.lstat(path).st_mode & 0o077:
        raise BackupError(f"{path} serait lisible par d'autres comptes : la destination n'applique pas les droits Unix. "
                          "Pour un partage Windows, montez-le avec « uid=0,gid=0,file_mode=0600,dir_mode=0700 »")


class HashWriter:
    """Écrit en calculant taille et SHA-256 ; s'arrête avant de remplir le volume."""

    def __init__(self, fh, min_free: int = MIN_FREE):
        self.fh, self.sha, self.size, self.min_free, self._next = fh, hashlib.sha256(), 0, min_free, 0

    def write(self, data) -> int:
        if self.size >= self._next:
            vfs = os.fstatvfs(self.fh.fileno())
            if vfs.f_bavail * vfs.f_frsize < self.min_free:
                raise BackupError(f"espace libre insuffisant sur la destination (moins de {size_label(self.min_free)})")
            self._next = self.size + 64 * 2**20
        self.fh.write(data)
        self.sha.update(data)
        self.size += len(data)
        return len(data)

    def flush(self) -> None:
        self.fh.flush()

    def summary(self) -> dict:
        return {"size": self.size, "sha256": self.sha.hexdigest()}


class HashReader:
    def __init__(self, fh):
        self.fh, self.sha, self.size = fh, hashlib.sha256(), 0

    def read(self, n: int = -1) -> bytes:
        data = self.fh.read(n)
        self.sha.update(data)
        self.size += len(data)
        return data

    def check(self, expected: dict, name: str) -> None:
        while self.read(CHUNK):
            pass
        if {"size": self.size, "sha256": self.sha.hexdigest()} != expected:
            raise BackupError(f"{name} est abîmé : taille ou empreinte SHA-256 différente du manifeste")


class ExactReader:
    """Fournit exactement `size` octets : un index de Dovecot peut raccourcir ou grandir pendant sa copie."""

    def __init__(self, fh, size: int):
        self.fh, self.left = fh, size

    def read(self, n: int = -1) -> bytes:
        n = self.left if n < 0 else min(n, self.left)
        data = self.fh.read(n)
        data += b"\0" * (n - len(data))
        self.left -= n
        return data


# --------------------------------------------------------------------------- écriture de l'archive

def link_allowed(name: str, target: str) -> bool:
    """Seuls liens admis : ceux d'une boîte vers elle-même (~/.dovecot.sieve -> sieve/filtre.sieve). Un « .. » n'est
    accepté qu'en tête : après un autre lien, il sortirait de la boîte sans que cela se voie dans le chemin."""
    parts = name.split("/")
    if not name.startswith(VMAIL + "/") or len(parts) < 5 or not target or target.startswith("/") or "\0" in target:
        return False
    steps = [p for p in target.split("/") if p not in ("", ".")]
    up = 0
    while up < len(steps) and steps[up] == "..":
        up += 1
    return ".." not in steps[up:] and up <= len(parts) - 5


class ArchiveWriter:
    """Parcourt les sources descripteur par descripteur, sans suivre de lien : /var/vmail appartient à « vmail », et root
    ne doit pas pouvoir être amené à copier un autre fichier du système dans une boîte."""

    def __init__(self, tar: tarfile.TarFile):
        self.tar = tar
        self.seen, self.entries, self.bytes, self.skipped, self.missed = set(), 0, 0, [], 0

    def _add(self, name: str, st, kind=tarfile.REGTYPE, fh=None, target: str = "") -> None:
        ti = tarfile.TarInfo(name)
        ti.type, ti.linkname = kind, target
        ti.mode, ti.mtime, ti.uid, ti.gid = stat.S_IMODE(st.st_mode), int(st.st_mtime), st.st_uid, st.st_gid
        with contextlib.suppress(KeyError):
            ti.uname = pwd.getpwuid(st.st_uid).pw_name
        with contextlib.suppress(KeyError):
            ti.gname = grp.getgrgid(st.st_gid).gr_name
        if fh is not None:
            ti.size = st.st_size
            self.tar.addfile(ti, ExactReader(fh, st.st_size))
        else:
            self.tar.addfile(ti)
        self.entries += 1
        self.bytes += ti.size

    @staticmethod
    def _key(name: str) -> str:
        """Un message lu est renommé (new -> cur, drapeaux après « :2, ») : il est reconnu par son nom unique DANS SON
        DOSSIER. Dovecot donne le même nom à une copie placée dans un autre dossier : ce sont bien deux messages."""
        parts = name.split("/")
        if name.startswith(VMAIL + "/") and len(parts) > 5 and parts[-2] in ("new", "cur"):
            return "/".join([*parts[:-2], "", parts[-1].split(":")[0]])
        return name

    def tree(self, path: Path, name: str, follow: bool) -> None:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            self._dir(fd, name, follow)
        finally:
            os.close(fd)

    def _dir(self, fd: int, name: str, follow: bool) -> None:
        if name not in self.seen:
            self._add(name, os.fstat(fd), tarfile.DIRTYPE)
            self.seen.add(name)
        depth = name.count("/") + 1
        if depth > 5 and name.startswith(VMAIL + "/") and name.endswith("/tmp"):
            return                              # livraisons en cours : jamais des messages complets
        with os.scandir(fd) as it:
            found = sorted(it, key=lambda e: (e.name == "cur", e.name))     # « cur » après « new »
        for entry in found:
            child = f"{name}/{entry.name}"
            if name == VMAIL and not boxes.DOMAIN_RE.fullmatch(entry.name):
                if not entry.name.startswith(".") and entry.name != "lost+found":
                    self.skipped.append(child)
                continue                        # restes d'une restauration, dossiers du système de fichiers
            if entry.name.startswith("dovecot") and entry.name.endswith(".lock"):
                continue
            try:
                self._entry(fd, entry, child, follow)
            except FileNotFoundError:
                self.missed += 1                # déplacé ou supprimé entre-temps : repris au passage suivant

    def _entry(self, fd: int, entry, child: str, follow: bool) -> None:
        if entry.is_symlink():
            if child in self.seen:
                return
            if follow:                          # configuration, que seul root modifie : le certificat de certbot, par exemple
                st = os.stat(entry.name, dir_fd=fd)
                if not stat.S_ISREG(st.st_mode):
                    raise BackupError(f"/{child} : seuls les liens vers un fichier peuvent être sauvegardés")
                self._file(os.open(entry.name, os.O_RDONLY | os.O_NONBLOCK, dir_fd=fd), child)
            elif link_allowed(child, target := os.readlink(entry.name, dir_fd=fd)):
                self._add(child, os.stat(entry.name, dir_fd=fd, follow_symlinks=False), tarfile.SYMTYPE, target=target)
            else:
                self.skipped.append(child)
            self.seen.add(child)
        elif entry.is_dir(follow_symlinks=False):
            sub = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            try:
                self._dir(sub, child, follow)
            finally:
                os.close(sub)
        elif self._key(child) not in self.seen:
            if entry.is_file(follow_symlinks=False):
                self._file(os.open(entry.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), child)
            else:
                self.skipped.append(child)      # tube, socket, périphérique
            self.seen.add(self._key(child))

    def _file(self, fd: int, name: str) -> None:
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise BackupError(f"/{name} a été remplacé pendant la sauvegarde")
            self._add(name, st, fh=fh)

    def mailboxes(self, path: Path) -> None:
        """Dovecot continue de travailler : on repasse tant que des messages ont bougé, pour n'en manquer aucun."""
        for _ in range(5):
            before, self.missed = self.entries, 0
            self.tree(path, VMAIL, follow=False)
            if _ and self.entries == before and not self.missed:
                return


# --------------------------------------------------------------------------- lecture de l'archive

def split_member(name: str) -> tuple:
    """(racine, chemin relatif) d'une entrée. Refuse tout ce qui n'est pas, à la lettre, sous une racine attendue."""
    parts = name.split("/")
    if not name or len(name) > 4096 or "\0" in name or any(p in ("", ".", "..") or len(os.fsencode(p)) > 255 for p in parts):
        raise BackupError(f"archive refusée : chemin interdit {name[:200]!r}")
    for root in ROOTS:
        if name == root or name.startswith(root + "/"):
            rel = name[len(root) + 1:]
            if root == VMAIL and rel and not boxes.DOMAIN_RE.fullmatch(rel.split("/")[0]):
                break
            return root, rel
    raise BackupError(f"archive refusée : chemin inattendu {name[:200]!r}")


def read_archive(fh, manifest: dict, sink=None) -> None:
    """Lit et contrôle toute l'archive. `sink` (Extractor) reçoit chaque entrée validée. Les entrées spéciales (liens
    physiques, périphériques, tubes, fichiers à trous) n'existent pas dans nos sauvegardes : elles sont refusées."""
    raw = HashReader(fh)
    dirs, names, total = set(), set(), 0
    try:
        with gzip.GzipFile(fileobj=raw, mode="rb") as gz:
            with tarfile.open(fileobj=gz, mode="r|", encoding="utf-8", errors="surrogateescape") as tar:
                for ti in tar:
                    root, rel = split_member(ti.name)
                    if ti.name in names:
                        raise BackupError(f"archive refusée : entrée en double {ti.name[:200]!r}")
                    if rel and ti.name.rpartition("/")[0] not in dirs:
                        raise BackupError(f"archive refusée : dossier parent absent pour {ti.name[:200]!r}")
                    if ti.sparse is not None or ti.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE, tarfile.SYMTYPE):
                        raise BackupError(f"archive refusée : type d'entrée interdit {ti.name[:200]!r}")
                    if ti.issym() and not link_allowed(ti.name, ti.linkname):
                        raise BackupError(f"archive refusée : lien interdit {ti.name[:200]!r}")
                    if not rel and ti.isdir() == (root == SOGO_DEFAULT):    # un fichier, les autres racines sont des dossiers
                        raise BackupError(f"archive refusée : type inattendu {ti.name[:200]!r}")
                    names.add(ti.name)
                    if ti.isdir():
                        dirs.add(ti.name)
                    total += ti.size
                    if len(names) > manifest["entries"] or total > manifest["bytes"]:
                        raise BackupError("archive refusée : plus de données que n'en annonce le manifeste")
                    if sink is not None:
                        sink.add(root, rel, ti, tar.extractfile(ti) if ti.isreg() else None)
            if len(gz.read(CHUNK)) == CHUNK:
                raise BackupError("archive refusée : données en trop")
    except (tarfile.TarError, EOFError, gzip.BadGzipFile, UnicodeError, ValueError) as exc:
        raise BackupError(f"{FILES} illisible : {str(exc)[:200]}") from None
    except OSError as exc:
        if exc.errno is None:                   # zlib, fin prématurée
            raise BackupError(f"{FILES} illisible : {str(exc)[:200]}") from None
        raise
    raw.check(manifest["files"][FILES], FILES)
    if (len(names), total) != (manifest["entries"], manifest["bytes"]):
        raise BackupError(f"{FILES} est incomplet")
    missing = [n for n in (*REQUIRED, VMAIL) if n not in names]
    if missing:
        raise BackupError(f"{FILES} est incomplet : {', '.join(missing)}")


class Extractor:
    """Écrit les entrées déjà validées dans des dossiers neufs. Les liens sont créés à la toute fin : aucune écriture ne
    peut donc en traverser un. Droits et propriétaires viennent de listes fermées, pas de l'archive."""

    def __init__(self, stages: dict, chown: bool):
        self.stages, self.chown, self.links, self.dirs, self.present = stages, chown, [], [], set()

    def _owner(self, root: str, ti) -> tuple:
        if root == VMAIL:
            return VMAIL_ID, VMAIL_ID
        # Les numéros de « spambuntu » changent d'une machine à l'autre : seul le nom compte.
        uid = pwd.getpwnam("spambuntu").pw_uid if ti.uname == "spambuntu" else 0
        return uid, grp.getgrnam("spambuntu").gr_gid if ti.gname == "spambuntu" else 0

    def add(self, root: str, rel: str, ti, src) -> None:
        self.present.add(root)
        path = self.stages[root] / rel if rel else self.stages[root]
        owner = self._owner(root, ti) if self.chown else None
        if ti.isdir():
            if rel:
                os.mkdir(path, 0o700)
            self.dirs.append((path, (ti.mode & 0o755) | 0o700, owner, ti.mtime))
        elif ti.issym():
            self.links.append((path, ti.linkname, owner))
        else:
            with secure_create(path) as out:
                shutil.copyfileobj(src, out, CHUNK)
                out.flush()
                if owner:
                    os.fchown(out.fileno(), *owner)
                os.fchmod(out.fileno(), (ti.mode & 0o755) | 0o400)
                os.utime(out.fileno(), (ti.mtime, ti.mtime))       # date de réception affichée par IMAP

    def finish(self) -> None:
        for path, target, owner in self.links:
            os.symlink(target, path)
            if owner:
                os.lchown(path, *owner)
        for path, mode, owner, mtime in reversed(self.dirs):
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                if owner:
                    os.fchown(fd, *owner)
                os.fchmod(fd, mode)
                os.utime(fd, (mtime, mtime))
            finally:
                os.close(fd)
        os.sync()


def read_manifest(folder: Path) -> dict:
    try:
        with secure_open(folder / MANIFEST) as fh:
            data = json.loads(fh.read(MANIFEST_MAX + 1)[:MANIFEST_MAX].decode("utf-8"))
    except OSError as exc:
        raise BackupError(f"{folder / MANIFEST} illisible : {exc.strerror}") from None
    except (ValueError, RecursionError):
        raise BackupError(f"{folder / MANIFEST} illisible") from None

    def number(value):
        return isinstance(value, int) and not isinstance(value, bool) and value >= 0
    if not isinstance(data, dict) or data.get("format") != FORMAT:
        raise BackupError(f"{folder.name} : format de sauvegarde inconnu (version plus récente de Spambuntu ?)")
    files = data.get("files")
    if (not all(number(data.get(k)) for k in ("created", "entries", "bytes"))
            or not all(isinstance(data.get(k), str) and data[k].isprintable() and len(data[k]) < 300 for k in ("version", "hostname"))
            or not isinstance(files, dict) or set(files) != {FILES, DUMP}
            or not all(isinstance(f, dict) and set(f) == {"size", "sha256"} and number(f["size"]) for f in files.values())):
        raise BackupError(f"{folder.name} : manifeste invalide")
    return data


# --------------------------------------------------------------------------- opérations

class Backup:
    """`root` place toutes les données dans un arbre factice et `run` est injectable (tests)."""

    def __init__(self, root: Path | None = None, run=_run, min_free: int = MIN_FREE):
        self.root, self.run, self.min_free = root, run, min_free
        self.settings = load_settings(self.p(CONF_PATH))
        self.destination = self.p(self.settings["destination"])

    def p(self, path) -> Path:
        return self.root / str(path).lstrip("/") if self.root else Path("/") / path

    def check(self, cmd: list, what: str, **kw):
        try:
            res = self.run(cmd, **kw)
        except (OSError, subprocess.SubprocessError) as exc:
            raise BackupError(f"{what} : {exc}") from None
        if res.returncode != 0:
            # Première ligne seulement : la suite d'une erreur PostgreSQL peut citer des données.
            text = (res.stderr or b"").decode("utf-8", "replace").strip()
            raise BackupError(f"{what} : {(text.splitlines() or ['code ' + str(res.returncode)])[0][:300]}")
        return res

    @contextlib.contextmanager
    def lock(self):
        state = self.p(boxes.STATE_DIR)
        state.mkdir(parents=True, exist_ok=True)
        with open(state / "backup.lock", "w", encoding="utf-8") as fh:
            try:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise BackupError("une sauvegarde ou une restauration est déjà en cours") from None
            yield

    # ------------------------------------------------------------------ destination

    def check_mount(self) -> None:
        mount = self.settings["mount_point"]
        if mount is None:
            return
        with contextlib.suppress(OSError):
            os.listdir(self.p(mount))           # réveille un montage automatique
        if not os.path.ismount(self.p(mount)):
            raise BackupError(f"le partage {mount} n'est pas monté")

    def open_destination(self) -> None:
        self.check_mount()
        real = Path(os.path.realpath(self.destination))
        for root in ROOTS:
            if real.is_relative_to(os.path.realpath(self.p(root))):
                raise BackupError(f"la destination {real} se trouve dans les données à sauvegarder")
        real.mkdir(mode=0o700, parents=True, exist_ok=True)
        if real.stat().st_mode & 0o002:
            raise BackupError(f"la destination {real} est modifiable par tous les comptes")

    def names(self) -> list:
        """Sauvegardes terminées, de la plus ancienne à la plus récente (la date est dans le nom)."""
        self.check_mount()
        try:
            return sorted(e.name for e in os.scandir(self.destination)
                          if NAME_RE.fullmatch(e.name) and e.is_dir(follow_symlinks=False))
        except FileNotFoundError:
            return []

    def find(self, wanted: str | None) -> Path:
        if wanted and "/" in wanted:
            folder = Path(wanted).absolute()
        else:
            names = self.names()
            if wanted is None and not names:
                raise BackupError(f"aucune sauvegarde dans {self.destination}")
            if wanted is not None and wanted not in names:
                raise BackupError(f"sauvegarde introuvable dans {self.destination} : {wanted}")
            folder = self.destination / (wanted or names[-1])
        if not folder.is_dir():
            raise BackupError(f"{folder} n'est pas un dossier de sauvegarde")
        return folder

    # ------------------------------------------------------------------ création

    def dump(self, path: Path) -> dict:
        """pg_dump écrit dans un fichier que root a créé en 0600 : « postgres » n'a aucun accès à la destination."""
        with secure_create(path) as fh:
            # Jetons de session du service de connexion : une sauvegarde ne doit ouvrir aucune boîte.
            self.check([*POSTGRES, "pg_dump", "-Fc", "--exclude-table-data=sogo_openid", "sogo"], "Copie de la base du webmail impossible", stdout=fh)
            os.fsync(fh.fileno())
        with secure_open(path) as fh:
            reader = HashReader(fh)
            while reader.read(CHUNK):
                pass
        if not reader.size:
            raise BackupError("Copie de la base du webmail impossible : fichier vide")
        return {"size": reader.size, "sha256": reader.sha.hexdigest()}

    def create(self) -> dict:
        now = int(time.time())
        name = time.strftime("boites-%Y%m%dT%H%M%SZ", time.gmtime(now))
        self.open_destination()
        boxes.load_config(self.p(boxes.CONF_PATH))          # une configuration illisible ne donnerait rien de restaurable
        for entry in list(os.scandir(self.destination)):    # sauvegarde interrompue par un arrêt brutal
            if PARTIAL_RE.fullmatch(entry.name) and entry.is_dir(follow_symlinks=False):
                shutil.rmtree(entry.path)
        partial, final = self.destination / f".en-cours-{name}", self.destination / name
        if final.exists():
            raise BackupError(f"{final} existe déjà")
        os.mkdir(partial, 0o700)
        try:
            check_private(partial)
            access.export_factors(self.p)               # seconds facteurs : leur base appartient à un autre compte
            files = {DUMP: self.dump(partial / DUMP)}
            check_private(partial / DUMP)
            with secure_create(partial / FILES) as fh:
                out = HashWriter(fh, self.min_free)
                with gzip.GzipFile(filename="", fileobj=out, mode="wb", compresslevel=1, mtime=now) as gz:
                    with tarfile.open(fileobj=gz, mode="w|", format=tarfile.GNU_FORMAT, encoding="utf-8",
                                      errors="surrogateescape") as tar:
                        writer = ArchiveWriter(tar)
                        writer.tree(self.p(ETC), ETC, follow=True)
                        if self.p(LOCAL_D).is_dir():
                            writer.tree(self.p(LOCAL_D), LOCAL_D, follow=True)
                        if self.p(SOGO_DEFAULT).is_file():
                            writer._file(os.open(self.p(SOGO_DEFAULT), os.O_RDONLY), SOGO_DEFAULT)
                        writer.mailboxes(self.p(VMAIL))
                fh.flush()
                os.fsync(fh.fileno())
            files[FILES] = out.summary()
            manifest = {"format": FORMAT, "created": now, "version": installed_version(), "hostname": socket.gethostname(),
                        "entries": writer.entries, "bytes": writer.bytes, "files": files}
            with secure_create(partial / MANIFEST) as fh:
                fh.write((json.dumps(manifest, indent=2) + "\n").encode())
                fh.flush()
                os.fsync(fh.fileno())
            self.verify(partial)
            os.rename(partial, final)
        except BaseException:
            shutil.rmtree(partial, ignore_errors=True)
            raise
        finally:
            self.p(access.EXPORT_PATH).unlink(missing_ok=True)
        for item in writer.skipped[:20]:
            print(f"Ignoré (lien ou fichier spécial) : /{item!r}", file=sys.stderr)
        size = sum(f["size"] for f in files.values())
        removed = self.prune(name)
        return {"name": name, "at": now, "size": size, "removed": removed, "skipped": len(writer.skipped)}

    def prune(self, created: str) -> list:
        """Seulement après une sauvegarde réussie : une suite d'échecs n'efface jamais les anciennes. Celle qui vient
        d'être créée est toujours gardée, même si l'horloge a reculé."""
        others = [name for name in self.names() if name != created]
        old = others[:max(0, len(others) - (self.settings["keep"] - 1))]
        for name in old:
            shutil.rmtree(self.destination / name)
        return old

    def write_status(self, result: dict | None, error: str = "") -> None:
        path = self.p(boxes.STATE_DIR) / STATUS_NAME
        try:
            last = json.loads(path.read_text(encoding="utf-8")).get("last")
        except (OSError, ValueError, AttributeError):
            last = None
        if result:
            last = {k: result[k] for k in ("name", "at", "size")}
        same = None
        with contextlib.suppress(OSError):
            same = os.stat(self.destination).st_dev == os.stat(self.p(VMAIL)).st_dev
        boxes.write_atomic(path, json.dumps(
            {"ok": result is not None, "at": int(time.time()), "message": error, "last": last,
             "destination": str(self.settings["destination"]), "same_volume": same}, ensure_ascii=False))

    # ------------------------------------------------------------------ contrôle

    def verify(self, folder: Path) -> dict:
        manifest = read_manifest(folder)
        with secure_open(folder / FILES) as fh:
            read_archive(fh, manifest)
        with secure_open(folder / DUMP) as fh:
            HashReader(fh).check(manifest["files"][DUMP], DUMP)
        with secure_open(folder / DUMP) as fh:
            self.check([*POSTGRES, "pg_restore", "--list"], f"{DUMP} illisible", stdin=fh)
        return manifest

    # ------------------------------------------------------------------ restauration

    def restore(self, folder: Path) -> None:
        """Rien n'est touché avant que tout soit extrait et contrôlé ; ensuite, tout échec remet l'état précédent."""
        tag = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        manifest = read_manifest(folder)
        free = shutil.disk_usage(self.p(VMAIL)).free
        if free < manifest["bytes"] + self.min_free:
            raise BackupError(f"espace insuffisant dans /{VMAIL} : {size_label(manifest['bytes'] + self.min_free)} nécessaires "
                              f"(les messages actuels sont conservés à côté), {size_label(free)} libres")
        safety = self.p(SAFETY_DIR)
        safety.mkdir(mode=0o700, parents=True, exist_ok=True)
        stages = {ETC: self.p(f"etc/.spambuntu-restauration-{tag}"),
                  LOCAL_D: self.p(f"etc/dovecot/spambuntu/.local.d-restauration-{tag}"),
                  SOGO_DEFAULT: self.p(f"etc/default/.sogo-restauration-{tag}"),
                  VMAIL: self.p(f"{VMAIL}/.restauration-{tag}")}
        new_dump, old_dump = safety / f".restauration-{tag}.dump", safety / f"sogo-{ASIDE}-{tag}.dump"
        stopped = False
        try:
            # La console d'abord : ses modifications ne doivent pas se mêler à la restauration. Puis plus personne n'écrit
            # dans /var/vmail (la passerelle garde les messages entrants) avant que root n'y travaille.
            print("Arrêt des services")
            stopped = True
            self.stop_services()
            print("Extraction et contrôle de la sauvegarde")
            for root in (ETC, LOCAL_D, VMAIL):
                self.p(root).parent.mkdir(parents=True, exist_ok=True)
                os.mkdir(stages[root], 0o700)
            extractor = Extractor(stages, chown=self.root is None)
            with secure_open(folder / FILES) as fh:
                read_archive(fh, manifest, extractor)
            extractor.finish()
            with secure_open(folder / DUMP) as src, secure_create(new_dump) as out:
                shutil.copyfileobj(src, out, CHUNK)
            with secure_open(new_dump) as fh:                   # la copie locale, celle qui sera restaurée
                HashReader(fh).check(manifest["files"][DUMP], DUMP)
            self.check_config(stages[ETC])
            self.replace(stages, extractor.present, new_dump, old_dump, tag)
        finally:
            for root, stage in stages.items():
                if root == SOGO_DEFAULT:
                    stage.unlink(missing_ok=True)
                else:
                    shutil.rmtree(stage, ignore_errors=True)
            new_dump.unlink(missing_ok=True)
            if stopped:
                self.start_services()

    def check_config(self, etc: Path) -> None:
        if (etc / "role").read_text(encoding="utf-8").strip() != "boxes":
            raise BackupError("cette sauvegarde ne vient pas d'un nœud Boîtes")
        boxes.load_config(etc / "boxes.json")
        # Restent ceux de cette machine : la clé qui valide les mises à jour, et celle qui scelle le journal d'audit (il n'est pas
        # sauvegardé : avec la clé d'une autre machine, sa chaîne paraîtrait falsifiée).
        for name, mode in (("update-pubkey.pem", 0o644), ("secrets/audit.key", 0o600)):
            current, restored = self.p(f"{ETC}/{name}"), etc / name
            if current.is_file():
                restored.parent.mkdir(mode=0o700, exist_ok=True)
                restored.unlink(missing_ok=True)
                with secure_create(restored) as out:
                    out.write(current.read_bytes())
                    os.fchmod(out.fileno(), mode)
            elif name == "secrets/audit.key":
                restored.unlink(missing_ok=True)

    def swap(self, stages: dict, present: set, tag: str, moved: list) -> None:
        """Met les fichiers en place par renommage. `moved` reçoit chaque renommage, pour pouvoir revenir en arrière."""
        def move(src: Path, dst: Path) -> None:
            os.rename(src, dst)
            moved.append((src, dst))
        for root in (ETC, LOCAL_D, SOGO_DEFAULT):
            if root in present:
                live = self.p(root)
                if os.path.lexists(live):
                    move(live, live.with_name(f"{live.name}.{ASIDE}-{tag}"))
                move(stages[root], live)
        vmail, aside = self.p(VMAIL), self.p(f"{VMAIL}/.{ASIDE}-{tag}")
        os.mkdir(aside, 0o700)
        for name in sorted(os.listdir(vmail)):
            if boxes.DOMAIN_RE.fullmatch(name):
                move(vmail / name, aside / name)
        for name in sorted(os.listdir(stages[VMAIL])):
            move(stages[VMAIL] / name, vmail / name)
        with contextlib.suppress(OSError):
            os.rmdir(aside)                     # machine neuve : rien à conserver

    def pg_restore(self, dump: Path) -> None:
        with secure_open(dump) as fh:           # une seule transaction : la base est remplacée en entier ou pas du tout
            self.check([*POSTGRES, "pg_restore", "--clean", "--if-exists", "--exit-on-error", "--single-transaction",
                        "-d", "sogo"], "Restauration de la base du webmail impossible", stdin=fh)

    def activate(self, restore_dump: Path | None) -> None:
        self.systemctl("restart", "spambuntu-boxes-firewall.service")       # avant que le port 25 ne réponde
        self.systemctl("start", "spambuntu-boxes-sogo.service")             # rôle, mot de passe et base
        if restore_dump:
            self.pg_restore(restore_dump)
        (self.p(boxes.STATE_DIR) / "user" / boxes.REQUEST_NAME).unlink(missing_ok=True)     # demande d'avant
        try:
            access.import_factors(self.p)
        except (boxes.BoxesError, OSError, ValueError, subprocess.SubprocessError) as exc:
            raise BackupError(f"Seconds facteurs non restaurés ({exc})") from None
        # Régénère les fichiers de Dovecot et de Postfix, démarre les deux, remplace les comptes du webmail.
        self.check([sys.executable, "-I", str(Path(boxes.__file__).resolve()), "apply"], "Application de la configuration impossible")

    def replace(self, stages: dict, present: set, new_dump: Path, old_dump: Path, tag: str) -> None:
        self.systemctl("start", "postgresql.service")
        have_old = True
        try:
            self.dump(old_dump)
        except BackupError as exc:              # machine neuve ou base abîmée : la restauration sert justement à cela
            old_dump.unlink(missing_ok=True)
            have_old = False
            print(f"Base actuelle du webmail non conservée ({exc})", file=sys.stderr)
        with contextlib.suppress(boxes.BoxesError, OSError, ValueError, subprocess.SubprocessError):
            access.export_factors(self.p)       # part avec l'ancien /etc/spambuntu : un échec remet aussi les seconds facteurs d'avant
        moved: list = []
        try:
            print("Remplacement des données")
            self.swap(stages, present, tag, moved)
            self.activate(new_dump)
        except BaseException as exc:
            print("Échec : remise de l'état précédent", file=sys.stderr)
            problems = []
            for src, dst in reversed(moved):
                try:
                    os.rename(dst, src)
                except OSError as err:
                    problems.append(f"{dst} ({err.strerror})")
            with contextlib.suppress(OSError):
                os.rmdir(self.p(f"{VMAIL}/.{ASIDE}-{tag}"))
            try:
                self.activate(old_dump if have_old else None)
            except BackupError as err:
                problems.append(str(err))
            if have_old and not problems:
                old_dump.unlink(missing_ok=True)
            state = f"retour arrière incomplet : {' ; '.join(problems)}" if problems else "l'état précédent a été remis"
            raise BackupError(f"{describe(exc)} ; {state}") from exc
        kept = [dst for _, dst in moved if ASIDE in dst.name] + [p for p in (self.p(f"{VMAIL}/.{ASIDE}-{tag}"), old_dump) if p.exists()]
        if kept:
            print("Données précédentes conservées, à supprimer quand tout est vérifié :")
            for path in kept:
                print(f"  {path}")

    # ------------------------------------------------------------------ services

    def systemctl(self, action: str, *units: str) -> None:
        self.check(["systemctl", action, *units], f"systemctl {action} {' '.join(units)} a échoué")

    def stop_services(self) -> None:
        self.systemctl("stop", "spambuntu-webui.service")
        with boxes._lock(self.p(boxes.STATE_DIR)):          # laisse finir une application en cours
            pass
        self.systemctl("stop", "spambuntu-boxes-sessions.timer", "sogo.service", "postfix.service")
        # Le socket de Dovecot, s'il existe, relancerait le service à la première connexion.
        self.run(["systemctl", "stop", "dovecot.socket"])
        self.systemctl("stop", "dovecot.service")

    def start_services(self) -> None:
        """Après un succès comme après un échec. Le certificat a pu changer : nginx est rechargé."""
        failed = []
        for action, unit in (("start", "dovecot.service"), ("start", "postfix.service"), ("start", "sogo.service"),
                             ("start", "spambuntu-boxes-sessions.timer"), ("reload-or-restart", "nginx.service"),
                             ("start", "spambuntu-webui.service")):
            try:
                self.systemctl(action, unit)
            except BackupError:
                failed.append(unit)
        if failed:
            print(f"ATTENTION : services à vérifier (systemctl status) : {', '.join(failed)}", file=sys.stderr)


def installed_version() -> str:
    try:
        return (Path(__file__).resolve().parents[1] / "VERSION").read_text(encoding="utf-8").strip()
    except OSError:
        return "inconnue"


# --------------------------------------------------------------------------- commandes

def cmd_create(b: Backup) -> int:
    with b.lock():
        try:
            result = b.create()
        except BaseException as exc:
            b.write_status(None, describe(exc))
            raise
        b.write_status(result)
    print(f"Sauvegarde créée et relue : {b.destination / result['name']} ({size_label(result['size'])})")
    if result["removed"]:
        print(f"Anciennes sauvegardes supprimées : {', '.join(result['removed'])}")
    return 0


def cmd_list(b: Backup) -> int:
    names = b.names()
    for name in reversed(names):
        try:
            m = read_manifest(b.destination / name)
        except BackupError as exc:
            print(f"{name}  INUTILISABLE : {exc}")
        else:
            print(f"{name}  {date_label(m['created'])}  {size_label(sum(f['size'] for f in m['files'].values())):>12}  "
                  f"{m['hostname']}, version {m['version']}")
    if not names:
        print(f"Aucune sauvegarde dans {b.destination}")
    return 0


def cmd_verify(b: Backup, wanted: str | None) -> int:
    folder = b.find(wanted)
    m = b.verify(folder)
    print(f"{folder.name} : sauvegarde complète et lisible ({date_label(m['created'])}, {m['entries']} fichiers et dossiers, "
          f"{size_label(m['bytes'])})")
    return 0


def cmd_restore(b: Backup, wanted: str, yes: bool) -> int:
    with b.lock():
        folder = b.find(wanted)
        print(f"Contrôle de {folder}")
        m = b.verify(folder)
        print(f"Sauvegarde du {date_label(m['created'])}, machine {m['hostname']}, version {m['version']}, {size_label(m['bytes'])}")
        if m["version"] != installed_version():
            print(f"ATTENTION : cette machine est en version {installed_version()}", file=sys.stderr)
        if not yes:
            print("Les comptes, les messages, les agendas, les réglages et le mot de passe de la console de cette machine vont\n"
                  "être remplacés. La messagerie est arrêtée pendant l'opération.")
            if not sys.stdin.isatty():
                raise BackupError("confirmation impossible sans terminal : ajoutez --yes")
            if input("Tapez RESTAURER pour continuer : ").strip() != "RESTAURER":
                print("Restauration abandonnée, rien n'a été modifié")
                return 1
        b.restore(folder)
    print("Restauration terminée")
    return 0


def describe(exc: BaseException) -> str:
    if isinstance(exc, (BackupError, boxes.BoxesError)):
        return str(exc)
    if isinstance(exc, KeyboardInterrupt):
        return "opération interrompue"
    return f"erreur inattendue ({type(exc).__name__}) : {str(exc)[:300]}"


def _interrupt(signum, frame):
    # Un seul arrêt demandé suffit : le nettoyage et le retour arrière ne doivent pas être interrompus à leur tour.
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, signal.SIG_IGN)
    raise KeyboardInterrupt


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-boxes-backup", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("create", help="créer une sauvegarde")
    sub.add_parser("list", help="lister les sauvegardes")
    v = sub.add_parser("verify", help="contrôler une sauvegarde")
    v.add_argument("backup", nargs="?", metavar="SAUVEGARDE")
    r = sub.add_parser("restore", help="restaurer une sauvegarde sur cette machine")
    r.add_argument("backup", metavar="SAUVEGARDE")
    r.add_argument("--yes", action="store_true", help="ne pas demander de confirmation")
    args = ap.parse_args(argv)
    if os.geteuid() != 0:
        print("Erreur : cette commande doit être exécutée en root", file=sys.stderr)
        return 1
    os.umask(0o077)
    sys.stdout.reconfigure(line_buffering=True)     # messages et erreurs dans l'ordre, même dans le journal
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, _interrupt)
    try:
        try:
            b = Backup()
        except BackupError as exc:              # réglages invalides : la console doit aussi le montrer
            if args.cmd == "create":
                boxes.write_atomic(boxes.STATE_DIR / STATUS_NAME, json.dumps(
                    {"ok": False, "at": int(time.time()), "message": str(exc), "last": None}, ensure_ascii=False))
            raise
        if args.cmd == "create":
            return cmd_create(b)
        if args.cmd == "list":
            return cmd_list(b)
        if args.cmd == "verify":
            return cmd_verify(b, args.backup)
        return cmd_restore(b, args.backup, args.yes)
    except (BackupError, boxes.BoxesError, OSError, KeyError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
        print(f"Erreur : {describe(exc)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
