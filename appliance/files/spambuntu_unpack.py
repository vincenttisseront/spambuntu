"""Ouverture bornée des conteneurs : archives, images disque, messages imbriqués, OneNote, winmail.dat.

Les archives zip ordinaires sont lues en mémoire (zlib). Tout le reste passe par la commande 7z dans un sous-processus
confiné : répertoire privé supprimé aussitôt, temps, mémoire, taille et nombre de fichiers limités, aucun droit d'écriture
hors de ce répertoire et aucun accès réseau (Landlock, si le noyau le permet). Rien de ce qui est extrait n'est exécuté.

`unpack(data, kind, name, limits, budget, passwords)` -> Unpacked(files=[(nom, contenu)], encrypted, password, notes).
"""
from __future__ import annotations

import contextlib
import ctypes
import email
import email.header
import html
import io
import os
import re
import resource
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path

sys.path.append(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "common"))
import spambuntu_filetypes as ft  # noqa: E402
import spambuntu_message as msgs  # noqa: E402
import spambuntu_ole as ole  # noqa: E402

SEVENZIP = "/usr/bin/7z"
STATE_DIR = os.environ.get("SPAMBUNTU_FILES_STATE", "/var/lib/spambuntu/files")
WORK_DIR = os.path.join(STATE_DIR, "work")
MB = 1024 * 1024
MAX_NESTING = 40                        # niveaux d'un message ; un transfert de transfert en joint en compte vite une dizaine


class Exhausted(Exception):
    """Budget de temps, de fichiers ou de volume épuisé."""


LATE = "temps d'analyse épuisé"


@dataclass
class Budget:
    """Ce que l'analyse d'un message peut consommer, tous fichiers confondus."""
    seconds: float = 15.0
    files: int = 500
    volume: int = 200 * MB
    started: float = field(default_factory=time.monotonic)
    exhausted: str = ""
    late: bool = False                                  # le temps a manqué : sur une machine moins chargée, l'analyse aurait pu aboutir

    def left(self) -> float:
        return self.seconds - (time.monotonic() - self.started)

    def check(self) -> None:
        if self.left() <= 0:
            self.exhausted, self.late = LATE, True
            raise Exhausted(self.exhausted)

    def take(self, size: int) -> None:
        self.check()
        self.files -= 1
        self.volume -= size
        if self.files < 0:
            self.exhausted = "trop de fichiers"
        elif self.volume < 0:
            self.exhausted = "volume décompressé trop grand"
        if self.exhausted:
            raise Exhausted(self.exhausted)


@dataclass
class Unpacked:
    files: list = field(default_factory=list)           # [(nom, contenu)]
    encrypted: bool = False                             # une partie du contenu est chiffrée
    password: str = ""                                  # mot de passe qui a ouvert l'archive
    names: list = field(default_factory=list)           # noms des membres chiffrés restés fermés
    notes: list = field(default_factory=list)           # [(code, explication)] : bomb (une limite est atteinte), damaged, unsupported


# --------------------------------------------------------------------------- mots de passe

_PASSWORD_RE = re.compile(
    r"(?:mots?\s+de\s+passe|mdp|pass\s?-?(?:word|phrase|code|wort|e)?|pwd|psw|pw|kennwort|contrase[ñn]a|clave|parola(?:\s+d'ordine)?|senha|wachtwoord|"
    r"code(?:\s+(?:d'acc[èe]s|pin|secret|de\s+s[ée]curit[ée]|d'ouverture))?|pin|cl[ée])"
    r"(?:[^\S\n]+(?:de\s+l'archive|du\s+(?:fichier|document|zip|dossier)|d'ouverture|(?:for|to)\s+[\w ]{1,30}?))?\s*(?:est|is|ist|es|:|=|->|→|\n)+\s*"
    r"(?:le\s+suivant\s*:?\s*)?[«\"'“‘`(\[*]*\s*([^\s«»\"“”‘’`<>*]{2,64})", re.I)
COMMON_PASSWORDS = ("infected", "password", "1234", "12345", "123456", "0000", "abc123")


def find_passwords(text: str, limit: int = 24) -> list:
    """Mots de passe probables d'une archive, d'après le texte du message ; les plus plausibles d'abord."""
    text = re.sub(r"[\u200b-\u200f\u2060\ufeff\u00ad]", "", text[:200_000]).replace("\u00a0", " ")
    text = re.sub(r"\s{4,}", lambda m: "\n" if "\n" in m.group(0) else " ", text)     # des milliers de lignes vides feraient exploser la recherche
    out: list = []

    def add(value):
        for candidate in (value, value.strip(".,;:!?)]}'’"), value.strip(".,;:!?)]}'’([{")):
            if 2 <= len(candidate) <= 64 and candidate not in out:
                out.append(candidate)
    for found in _PASSWORD_RE.finditer(text):
        add(found.group(1))
    near = re.search(r"(?i)mot de passe|password|\bmdp\b|\bpwd\b|passwort|\bpasse\b|\bcode\b|\bpin\b", text)
    if near:                                                # à défaut de formule reconnue : les mots « techniques » proches
        window = text[max(0, near.start() - 200):near.end() + 300]
        for token in re.findall(r"[^\s«»\"“”<>]{4,32}", window):
            if re.search(r"\d", token) or (re.search(r"[A-Z]", token[1:]) and re.search(r"[a-z]", token)):
                add(token)
    for value in COMMON_PASSWORDS:
        add(value)
    return out[:limit]


# --------------------------------------------------------------------------- 7z confiné

class _PathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("access", ctypes.c_uint64), ("fd", ctypes.c_int32)]


def _landlock(writable: str) -> None:
    """Lecture seule partout, écriture dans `writable` seulement, aucun TCP. Sans effet si le noyau ne connaît pas Landlock."""
    libc = ctypes.CDLL(None, use_errno=True)
    version = libc.syscall(444, None, ctypes.c_size_t(0), 1)
    if version < 1:
        return
    read, write = 0b1101, 0b1111111110010                   # exécuter, lire, lister ; écrire, supprimer, créer
    if version >= 2:
        write |= 1 << 13
    if version >= 3:
        write |= 1 << 14
    attrs = struct.pack("<QQ", read | write, 0b11) if version >= 4 else struct.pack("<Q", read | write)
    ruleset = libc.syscall(444, attrs, ctypes.c_size_t(len(attrs)), 0)
    if ruleset < 0:
        return
    for path, access in (("/usr", read), ("/etc/ld.so.cache", 0b100), ("/lib", read), ("/lib64", read), ("/proc/self", 0b1100), ("/sys/devices/system/cpu", 0b1100),
                         ("/dev/null", 0b110), (writable, read | write)):
        try:
            fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
        except OSError:
            continue
        rule = _PathAttr(access, fd)
        libc.syscall(445, ruleset, 1, ctypes.byref(rule), 0)
        os.close(fd)
    libc.prctl(38, 1, 0, 0, 0)                              # PR_SET_NO_NEW_PRIVS
    libc.syscall(446, ruleset, 0)
    os.close(ruleset)


def _confine(workdir: str, seconds: int, max_file: int):
    def run():
        os.setsid()
        os.umask(0o077)
        for limit, value in ((resource.RLIMIT_CPU, seconds + 1), (resource.RLIMIT_AS, 768 * MB), (resource.RLIMIT_FSIZE, max_file), (resource.RLIMIT_NOFILE, 128),
                             (resource.RLIMIT_CORE, 0)):
            resource.setrlimit(limit, (value, value))
        with contextlib.suppress(OSError, AttributeError, ValueError):
            os.nice(5)
            _landlock(workdir)
    return run


def _tree_size(path: str) -> tuple:
    total = count = 0
    for root, _, files in os.walk(path):
        for name in files:
            with contextlib.suppress(OSError):
                total += os.lstat(os.path.join(root, name)).st_blocks * 512
            count += 1
            if count > 20000:
                return total, count
    return total, count


def run_7z(args: list, workdir: str, seconds: float, *, max_file: int = 64 * MB, max_total: int = 0, max_files: int = 0,
           content: bool = False) -> tuple:
    """Lance 7z ; renvoie (code, sortie). Code -1 : arrêté (temps, volume ou nombre de fichiers dépassé).
    `content` : la sortie est le contenu d'un fichier (option -so), les messages sont écartés."""
    seconds = max(1.0, seconds)
    out_path = os.path.join(workdir, "sortie")
    with open(out_path, "wb") as out:
        proc = subprocess.Popen([SEVENZIP, *args], cwd=workdir, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.DEVNULL if content else subprocess.STDOUT, close_fds=True,
                                env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": workdir, "TMPDIR": workdir},
                                preexec_fn=_confine(workdir, int(seconds) + 1, max_file))
        deadline, killed = time.monotonic() + seconds, False
        delay = 0.004
        while True:
            try:
                proc.wait(delay)
                break
            except subprocess.TimeoutExpired:
                delay = min(delay * 1.6, 0.1)
            over = False
            if max_total or max_files:
                size, count = _tree_size(os.path.join(workdir, "x"))
                over = bool(max_total and size > max_total) or bool(max_files and count > max_files)
            if over or time.monotonic() > deadline:
                killed = True
                with contextlib.suppress(OSError):
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
                break
    with open(out_path, "rb") as fh:
        text = fh.read(4 * MB).decode("utf-8", "replace")
    return (-1 if killed else proc.returncode), text


def _listing(text: str) -> tuple:
    """Sortie de « 7z l -slt » -> (propriétés de l'archive, [propriétés des membres])."""
    head, _, body = text.partition("\n----------\n")
    def blocks(part):
        for block in re.split(r"\n\s*\n", part):
            props = dict(line.split(" = ", 1) if " = " in line else (line[:-2], "") for line in block.splitlines() if " = " in line or line.endswith(" ="))
            if props:
                yield props
    return {k: v for b in blocks(head) for k, v in b.items()}, [b for b in blocks(body) if "Path" in b]


def _normal(path: str) -> str:
    return "/".join(p for p in path.replace("\\", "/").split("/") if p not in ("", ".", ".."))


def _open_7z(data: bytes, kind: str, name: str, limits: dict, budget: Budget, passwords: list) -> Unpacked:
    result = Unpacked()
    if not os.path.exists(SEVENZIP):
        result.notes.append(("unsupported", "7-Zip n'est pas installé : archive non ouverte"))
        return result
    max_file = limits["max_file_mb"] * MB + 1           # un octet de trop : l'analyse voit que le fichier dépasse la limite
    Path(WORK_DIR).mkdir(parents=True, exist_ok=True)
    work = tempfile.mkdtemp(prefix="a-", dir=WORK_DIR)
    try:
        # Une extension connue aide 7-Zip à choisir le bon format (images disque en particulier).
        suffix = {"gzip": "gz", "bzip2": "bz2", "fs-image": "img", "vhd": "vhd", "z": "z", "lzma": "lzma"}.get(kind, "bin")
        archive = os.path.join(work, f"a.{suffix}")
        with open(archive, "wb") as fh:
            fh.write(data)
        code, text = run_7z(["l", "-slt", "-p", "-bd", "--", archive], work, min(budget.left(), 10), max_file=8 * MB)
        if code == -1:
            result.notes.append(("bomb", "Lecture de l'archive interrompue : trop longue"))
            return result
        locked = "Wrong password" in text or "encrypted archive" in text.lower()        # même la liste des noms est chiffrée
        _, members = _listing(text)
        if not members and not locked:
            result.notes.append(("unsupported" if "Can not open" in text or "Cannot open" in text else "damaged", "L'archive n'a pas pu être ouverte (format inconnu ou fichier abîmé)"))
            return result
        members = [m for m in members if m.get("Folder") != "+"]
        closed = [m for m in members if m.get("Encrypted") == "+"]
        result.encrypted = locked or bool(closed)
        declared = sum(int(m["Size"]) for m in members if m.get("Size", "").isdigit())
        if declared > budget.volume or (declared > 50 * MB and declared > 200 * max(1, len(data))):
            result.notes.append(("bomb", f"Taille décompressée anormale ({declared // MB} Mo annoncés) : archive non ouverte"))
            return result
        if len(members) > budget.files:
            result.notes.append(("bomb", f"Archive de {len(members)} fichiers : au-delà de la limite d'analyse"))
            return result
        if result.encrypted:
            target = min(closed, key=lambda m: int(m["Size"]) if m.get("Size", "").isdigit() else 0)["Path"] if closed else ""
            select = [f"-i!{target}"] if target and not re.search(r"[*?]", target) else []
            for candidate in passwords:
                if budget.left() < 2:
                    break
                code, text = run_7z(["t", f"-p{candidate}", "-bd", *select, "--", archive], work, min(budget.left(), 6))
                if code == 0 and ("Everything is Ok" in text) and "No files to process" not in text:
                    result.password = candidate
                    break
            if locked and not result.password:
                return result
        os.mkdir(os.path.join(work, "x"), 0o700)
        code, text = run_7z(["x", "-y", "-aou", "-bd", "-mmt1", f"-p{result.password}", f"-o{work}/x", "--", archive], work, min(budget.left(), 15), max_file=max_file,
                            max_total=min(budget.volume, limits["max_unpacked_mb"] * MB) + 8 * MB, max_files=budget.files)
        if code == -1:
            result.notes.append(("bomb", "Décompression interrompue : l'archive dépasse les limites de temps ou de volume"))
        hidden = {_normal(m["Path"]) for m in closed} if closed and not result.password else set()
        result.names = sorted(hidden)[:50]
        single = members[0]["Path"] if len(members) == 1 and kind in ("gzip", "bzip2", "xz", "z", "lzma", "zstd") else ""
        found = set()
        for root, dirs, files in os.walk(os.path.join(work, "x")):
            dirs.sort()
            for entry in sorted(files):
                path = os.path.join(root, entry)
                relative = os.path.relpath(path, os.path.join(work, "x"))
                found.add(relative)
                if relative in hidden:
                    continue
                content = _read_plain(path, max_file)
                if content is None:
                    continue
                if single:
                    relative = _inner_name(name, relative)
                result.files.append((relative, content))
        missing = [m["Path"] for m in members if _normal(m["Path"]) not in found and _normal(m["Path"]) not in hidden
                   and m.get("Size", "0") not in ("", "0") and not m.get("Symbolic Link") and not m.get("Hard Link")]
        if missing and code != -1:                          # chemins piégés (liens, collisions) : lus directement, sans passer par le disque
            for path in missing[:10]:
                if re.search(r"[*?]", path) or budget.left() < 1:
                    continue
                run_7z(["x", "-so", "-bd", f"-p{result.password}", f"-i!{path}", "--", archive], work, min(budget.left(), 5), max_file=max_file, content=True)
                content = _read_plain(os.path.join(work, "sortie"), max_file)
                if content:
                    result.files.append((_normal(path), content))
            if len(missing) > 10:
                result.notes.append(("bomb", f"{len(missing)} fichiers de l'archive n'ont pas pu être extraits"))
            elif not result.files:
                result.notes.append(("damaged", f"{len(missing)} fichier(s) de l'archive n'ont pas pu être extraits"))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return result


def _read_plain(path: str, limit: int) -> bytes | None:
    """Contenu d'un fichier ordinaire (jamais à travers un lien)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if (st.st_mode & 0o170000) != 0o100000:
            return None
        return fh.read(limit)


def _inner_name(outer: str, inner: str) -> str:
    """« facture.pdf.gz » contient « facture.pdf » ; .tgz et .tbz contiennent un .tar."""
    base = re.split(r"[\\/]", outer)[-1]
    stem, dot, ext = base.rpartition(".")
    if dot and ext.lower() in ("tgz", "tbz", "tbz2", "txz", "taz"):
        return stem + ".tar"
    if dot and ext.lower() in ("gz", "bz2", "xz", "z", "lzma", "zst"):
        return stem
    return inner


def _open_zip(data: bytes, name: str, limits: dict, budget: Budget, passwords: list) -> Unpacked:
    """Zip sans chiffrement ni méthode rare : lu en mémoire. Sinon, 7-Zip."""
    result = Unpacked()
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            infos = [i for i in zf.infolist() if not i.is_dir()]
            if any(i.flag_bits & 1 or i.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) for i in infos):
                return _open_7z(data, "zip", name, limits, budget, passwords)
            total = sum(i.file_size for i in infos)
            if total > budget.volume or (total > 50 * MB and total > 200 * max(1, len(data))):
                result.notes.append(("bomb", f"Taille décompressée anormale ({total // MB} Mo annoncés) : archive non ouverte"))
                return result
            if len(infos) > budget.files:
                result.notes.append(("bomb", f"Archive de {len(infos)} fichiers : au-delà de la limite d'analyse"))
                return result
            limit, volume = limits["max_file_mb"] * MB, budget.volume
            for info in infos:
                budget.check()
                with zf.open(info) as fh:
                    content = fh.read(min(limit, volume) + 1)
                volume -= len(content)
                if volume < 0:
                    result.notes.append(("bomb", "Volume décompressé supérieur à la limite d'analyse"))
                    break
                result.files.append((info.filename, content))           # un octet de trop si le fichier dépasse la limite : l'analyse le voit
    except (zipfile.BadZipFile, OSError, ValueError, KeyError, RuntimeError, NotImplementedError, EOFError, IndexError, zlib.error, struct.error):
        return _open_7z(data, "zip", name, limits, budget, passwords)          # zip abîmé ou piégé : 7-Zip est plus tolérant, comme le poste du destinataire
    return result


# --------------------------------------------------------------------------- messages

@dataclass
class MailPart:
    name: str
    content_type: str
    data: bytes
    inline: bool = False


def _decoded_name(part) -> str:
    try:
        name = part.get_filename() or part.get_param("name", header="content-type") or ""
    except (ValueError, TypeError, LookupError, UnicodeError, AttributeError):
        name = ""
    if isinstance(name, tuple):
        name = name[2] or ""
    if "=?" in str(name):
        with contextlib.suppress(Exception):
            name = str(email.header.make_header(email.header.decode_header(str(name))))
    return str(name)[:400]


def read_mail(raw: bytes, max_parts: int = 200) -> tuple:
    """Message -> (pièces [MailPart], texte des corps, tronqué ?). Les messages joints sont parcourus aussi."""
    message = msgs.parse(raw)
    parts, texts, truncated = [], [str(message.get("Subject", ""))[:1000]], message.bounded

    def walk(node, depth, prefix):
        nonlocal truncated
        if depth > MAX_NESTING:
            truncated = True
            return
        kind = node.get_content_type()
        payload = node.get_payload()
        if isinstance(payload, list):
            for sub in payload:
                if kind == "message/rfc822" or (kind.startswith("message/") and hasattr(sub, "keys") and sub.get("From")):
                    label = _decoded_name(node) or f"{str(sub.get('Subject', '') or 'message')[:60]}.eml"
                    parts.append(MailPart(prefix + label, "message/rfc822", b"", True))
                    walk(sub, depth + 1, f"{prefix}{label}/")
                else:
                    walk(sub, depth + 1, prefix)
            return
        name = _decoded_name(node)
        disposition = str(node.get("Content-Disposition") or "").lower()
        try:
            data = node.get_payload(decode=True) or b""
        except Exception:                                   # noqa: BLE001 - codage invalide : contenu brut
            data = str(payload).encode("utf-8", "replace")
        body = kind in ("text/plain", "text/html") and not name and not disposition.startswith("attachment")
        if body and not ft.looks_textual(data) and ft.KIND_FAMILY[ft.kind_of(data[:200_000])] not in ("text", "html", "message", "unknown"):
            body = False                                    # programme ou archive annoncé comme du texte
        if body:
            text = ft.as_text(data, 500_000)
            texts.append(html.unescape(re.sub(r"<br\s*/?>|</(?:p|div|td|tr|li)>|<[^>]{0,2000}>", _tag, _without_code(text))) if kind == "text/html" else text)
            if kind == "text/plain":
                parts.extend(MailPart(prefix + n, "application/octet-stream", d) for n, d in uudecode(data))
            return
        if not data:
            return
        if len(parts) >= max_parts:
            truncated = True
            return
        parts.append(MailPart(prefix + (name or f"piece-{len(parts) + 1}{_guess_ext(kind)}"), kind, data, bool(node.get("Content-ID")) and not disposition.startswith("attachment")))
    walk(message, 0, "")
    return parts, "\n".join(texts), truncated


def _without_code(text: str) -> str:
    """HTML sans ses styles ni ses scripts, en une seule passe (une balise jamais fermée n'est cherchée qu'une fois)."""
    out, pos, low, absent = [], 0, text.lower(), set()
    for found in re.finditer(r"<(style|script)\b", low):
        name = found.group(1)
        if found.start() < pos or name in absent:
            continue
        end = low.find(f"</{name}>", found.end())
        if end < 0:
            absent.add(name)
            continue
        out.append(text[pos:found.start()])
        pos = end + len(name) + 3
    return "".join([*out, text[pos:]])


def _tag(found) -> str:
    return "\n" if found.group(0)[:6].lower().startswith(("<br", "</p", "</div", "</td", "</tr", "</li")) else ""


def _guess_ext(kind: str) -> str:
    return {"text/calendar": ".ics", "text/html": ".html", "text/plain": ".txt", "application/pdf": ".pdf", "application/ms-tnef": ".tnef", "image/png": ".png",
            "image/jpeg": ".jpg", "image/gif": ".gif", "image/svg+xml": ".svg", "application/pgp-signature": ".asc", "application/pkcs7-signature": ".p7s"}.get(kind, "")


def uudecode(data: bytes, limit: int = 20) -> list:
    """Pièces uuencodées dans un corps en texte (encore décodées par Outlook)."""
    out = []
    for found in list(re.finditer(rb"^begin [0-7]{3,4} ([^\r\n]{1,200})\r?\n", data, re.M))[:limit]:
        import binascii
        content = bytearray()
        for line in data[found.end():found.end() + 40 * MB].splitlines():
            if line.strip() in (b"end", b"`", b""):
                break
            try:
                content += binascii.a2b_uu(line)
            except binascii.Error:
                break
        if content:
            out.append((found.group(1).decode("utf-8", "replace").strip(), bytes(content)))
    return out


def _open_msg(data: bytes) -> tuple:
    """Message Outlook (.msg) -> (pièces, texte)."""
    cfb = ole.CompoundFile(data)
    files, text = [], ""
    for folder in [p for p in cfb.storages if "__attach_version1.0_" in p.rsplit("/", 1)[-1]][:200]:
        def prop(tag, folder=folder):
            for suffix, codec in (("001F", "utf-16-le"), ("001E", "cp1252")):
                raw = cfb.read(f"{folder}/__substg1.0_{tag}{suffix}", 2000)
                if raw:
                    return raw.decode(codec, "replace").rstrip("\0")
            return ""
        name = prop("3707") or prop("3704") or prop("3001") or "piece"
        content = cfb.read(f"{folder}/__substg1.0_37010102")
        if content:
            files.append((name, content))
    for tag, codec in (("1000001F", "utf-16-le"), ("1000001E", "cp1252"), ("0037001F", "utf-16-le")):
        text += cfb.read(f"__substg1.0_{tag}", 400_000).decode(codec, "replace") + "\n"
    return files, text


def _open_tnef(data: bytes) -> list:
    """winmail.dat (TNEF) -> pièces jointes."""
    out, title, content, pos = [], "", b"", 6
    while pos + 9 <= len(data) and len(out) < 200:
        ident, size = struct.unpack_from("<xII", data, pos)
        body = data[pos + 9:pos + 9 + size]
        pos += 9 + size + 2
        if ident == 0x00069002:                             # attAttachRenddata : début d'une pièce
            if content:
                out.append((title or "piece", content))
            title, content = "", b""
        elif ident == 0x00018010:
            title = body.split(b"\0")[0].decode("cp1252", "replace")
        elif ident == 0x0006800F:
            content = body
        elif ident == 0x00069005 and not title:             # propriétés MAPI : nom long en Unicode
            found = re.search(rb"\x1f\x00\x07\x37\x01\x00\x00\x00(.{4})", body, re.S)
            if found:
                length = struct.unpack("<I", found.group(1))[0]
                title = body[found.end():found.end() + min(length, 600)].decode("utf-16-le", "replace").rstrip("\0")
    if content:
        out.append((title or "piece", content))
    return out


_FILE_DATA = b"\xe7\x16\xe3\xbd\x65\x26\x11\x45\xa4\xc4\x8d\x4d\x0b\x7a\x9e\xac"


def _open_onenote(data: bytes) -> list:
    """Fichiers incorporés d'un bloc-notes OneNote (FileDataStoreObject)."""
    names = [n.decode("utf-16-le", "replace") for n in re.findall(rb"(?:[\x20-\x7e\x80-\xff]\x00){2,80}\.\x00(?:[a-zA-Z0-9]\x00){2,4}(?=\x00\x00)", data[:20 * MB])]
    names = [n for n in dict.fromkeys(names) if ft.ext_of(n) in ft.EXT_FAMILY]
    out, pos = [], 0
    while len(out) < 100:
        pos = data.find(_FILE_DATA, pos)
        if pos < 0 or pos + 36 > len(data):
            break
        size = struct.unpack_from("<Q", data, pos + 16)[0]
        content = data[pos + 36:pos + 36 + min(size, 64 * MB)]
        if content:
            out.append(content)
        pos += 36 + min(size, len(data))
    risky = [n for n in names if ft.EXT_FAMILY.get(ft.ext_of(n)) not in ("media",)]
    result = []
    for index, content in enumerate(out):
        kind, family = ft.identify(content)
        name = f"objet-{index + 1}"
        if family != "media" and risky:                     # le nom n'est pas rattaché au contenu dans le fichier : premier nom plausible
            name = next((n for n in risky if ft.KIND_FAMILY[ft.kind_of(content, n)] == ft.EXT_FAMILY.get(ft.ext_of(n))), risky[0])
            risky.remove(name)
        result.append((name, content))
    return result


# --------------------------------------------------------------------------- aiguillage

def unpack(data: bytes, kind: str, name: str, limits: dict, budget: Budget, passwords: list) -> tuple:
    """(Unpacked, texte utile pour trouver un mot de passe). Kind non conteneur : résultat vide."""
    budget.check()
    text = ""
    if kind in ("zip", "epub"):
        return _open_zip(data, name, limits, budget, passwords), text
    if kind in ft.SEVENZIP_KINDS:
        return _open_7z(data, kind, name, limits, budget, passwords), text
    if kind in ("ace", "zstd"):
        return Unpacked(notes=[("unsupported", f"Format {kind} : la passerelle ne sait pas l'ouvrir")]), text
    try:
        if kind == "eml":
            parts, text, _ = read_mail(data)
            return Unpacked(files=[(p.name, p.data) for p in parts if p.data]), text
        if kind == "msg":
            files, text = _open_msg(data)
            return Unpacked(files=files), text
        if kind == "tnef":
            return Unpacked(files=_open_tnef(data)), text
        if kind == "onenote":
            return Unpacked(files=_open_onenote(data)), text
    except (Exhausted, MemoryError):
        raise
    except Exception as exc:                                # noqa: BLE001 - conteneur piégé
        return Unpacked(notes=[("damaged", f"Contenu illisible ({type(exc).__name__})")]), text
    return Unpacked(), text
