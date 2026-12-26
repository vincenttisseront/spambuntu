"""Codes QR des images et liens des PDF, lus par des programmes externes dans un cadre étroit.

zbarimg (et la bibliothèque d'images qu'il utilise) et poppler lisent des fichiers hostiles : chaque appel est un processus séparé,
avec mémoire, temps de calcul, durée et taille de fichier limités, un répertoire de travail jetable et un environnement vide.
Le format de l'image est reconnu à ses premiers octets et imposé : le nom ou le type annoncés par le message ne comptent pas.
"""
from __future__ import annotations

import hashlib
import re
import shutil
import struct
import subprocess
import tempfile
import threading
import time
from collections import OrderedDict
from pathlib import Path

MAGIC = ((b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpg"), (b"GIF87a", "gif"), (b"GIF89a", "gif"), (b"BM", "bmp"))
MAX_IMAGES, MAX_PDFS, PDF_PAGES = 8, 3, 3
MAX_PIXELS = 40_000_000
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": "/nonexistent", "MAGICK_MEMORY_LIMIT": "192MiB", "MAGICK_MAP_LIMIT": "192MiB", "MAGICK_DISK_LIMIT": "0",
       "MAGICK_AREA_LIMIT": "64MP", "MAGICK_WIDTH_LIMIT": "12KP", "MAGICK_HEIGHT_LIMIT": "12KP", "MAGICK_THREAD_LIMIT": "1", "MAGICK_TIME_LIMIT": "5"}
_SLOTS = threading.BoundedSemaphore(2)                     # deux programmes à la fois : la passerelle garde du processeur pour le courrier
_CACHE: OrderedDict = OrderedDict()                        # empreinte -> résultat : les logos des signatures reviennent sans cesse
_LOCK = threading.Lock()


def available() -> dict:
    return {"qr": bool(shutil.which("zbarimg", path=ENV["PATH"])), "pdf": bool(shutil.which("pdftoppm", path=ENV["PATH"]))}


LIMITS = ["/usr/bin/prlimit", f"--as={640 * 1024 * 1024}", "--cpu=6", f"--fsize={64 * 1024 * 1024}", "--core=0", "--"]


def _run(args: list, cwd: str, timeout: float = 8.0, limits=None, patience: float = -1) -> bytes:
    if not _SLOTS.acquire(timeout=patience):
        return b""
    try:
        r = subprocess.run([*(limits or LIMITS), *args], cwd=cwd, env={**ENV, "TMPDIR": cwd}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=timeout, check=False)
        return r.stdout[:256 * 1024]
    except (OSError, subprocess.SubprocessError):
        return b""
    finally:
        _SLOTS.release()


def image_kind(data: bytes) -> str:
    """Format accepté, ou chaîne vide : format inconnu, image minuscule (pastille de suivi) ou démesurée."""
    kind = next((k for m, k in MAGIC if data.startswith(m)), "")
    if not kind and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    size = None
    try:
        if kind == "png":
            size = struct.unpack(">II", data[16:24])
        elif kind == "gif":
            size = struct.unpack("<HH", data[6:10])
        elif kind == "bmp":
            size = tuple(abs(v) for v in struct.unpack("<ii", data[18:26]))
        elif kind == "jpg":
            m = re.search(rb"\xff[\xc0-\xc3\xc5-\xc7\xc9-\xcb\xcd-\xcf]..(.)(..)(..)", data[:200_000], re.S)
            size = (int.from_bytes(m.group(3), "big"), int.from_bytes(m.group(2), "big")) if m else None
    except struct.error:
        return ""
    if kind and size and (min(size) < 40 or size[0] * size[1] > MAX_PIXELS):
        return ""
    return kind


def _cached(data: bytes, compute):
    key = hashlib.sha256(data).digest()
    with _LOCK:
        if key in _CACHE:
            _CACHE.move_to_end(key)
            return _CACHE[key]
    value = compute()
    with _LOCK:
        _CACHE[key] = value
        while len(_CACHE) > 4000:
            _CACHE.popitem(last=False)
    return value


def _zbar(files: list, cwd: str) -> list:
    out = _run(["zbarimg", "--quiet", "--raw", "--nodbus", "-Sdisable", "-Sqrcode.enable", *files], cwd)
    return [line.strip()[:4000] for line in out.decode("utf-8", "replace").splitlines() if line.strip()][:10]


def read_image(data: bytes) -> list:
    """Textes des codes QR d'une image."""
    kind = image_kind(data)
    if not kind or not available()["qr"]:
        return []

    def compute():
        with tempfile.TemporaryDirectory(prefix="qr-") as tmp:
            Path(tmp, "image").write_bytes(data)
            return _zbar([f"{kind}:image"], tmp)
    return _cached(data, compute)


def read_pdf(data: bytes) -> dict:
    """{"links": adresses des liens et du texte, "qr": textes des codes QR} des premières pages d'un PDF."""
    if b"%PDF-" not in data[:1024] or not available()["pdf"]:
        return {"links": [], "qr": []}

    def compute():
        with tempfile.TemporaryDirectory(prefix="pdf-") as tmp:
            Path(tmp, "doc.pdf").write_bytes(data)
            listing = _run(["pdfinfo", "-url", "-l", "10", "doc.pdf"], tmp).decode("utf-8", "replace")
            links = [m.group(1) for m in re.finditer(r"(?m)^\s*\d+\s+\S+\s+(\S.*?)\s*$", listing) if "://" in m.group(1)]
            text = _run(["pdftotext", "-l", str(PDF_PAGES), "-q", "doc.pdf", "-"], tmp).decode("utf-8", "replace")
            links += re.findall(r"(?i)\bhttps?://[^\s<>\"]{4,2000}", text)
            _run(["pdftoppm", "-q", "-gray", "-r", "110", "-scale-to", "1400", "-f", "1", "-l", str(PDF_PAGES), "-png", "doc.pdf", "page"], tmp)
            pages = sorted(p.name for p in Path(tmp).glob("page*.png"))[:PDF_PAGES]
            return {"links": list(dict.fromkeys(links))[:40], "qr": _zbar([f"png:{p}" for p in pages], tmp) if pages else []}
    return _cached(data, compute)


def pdf_text(data: bytes, pages: int, timeout: float) -> str:
    """Texte des premières pages d'un PDF. Limites plus basses que LIMITS : le service qui l'appelle (analyse IA) a 512 Mo en tout."""
    if b"%PDF-" not in data[:1024] or not shutil.which("pdftotext", path=ENV["PATH"]):
        return ""
    limits = ["/usr/bin/prlimit", f"--as={200 * 1024 * 1024}", "--cpu=3", f"--fsize={8 * 1024 * 1024}", "--core=0", "--"]
    until = time.monotonic() + timeout
    with tempfile.TemporaryDirectory(prefix="pdf-") as tmp:
        Path(tmp, "doc.pdf").write_bytes(data)
        _run(["pdftotext", "-layout", "-l", str(pages), "-q", "doc.pdf", "text"], tmp, max(0.2, until - time.monotonic()), limits, max(0.0, timeout / 2))
        try:                                                # par un fichier : sa taille est limitée, celle d'un tube ne l'est pas
            with open(Path(tmp, "text"), "rb") as fh:
                return fh.read(1024 * 1024).decode("utf-8", "replace")
        except OSError:
            return ""


def collect(images: list, pdfs: list, deadline: float) -> tuple:
    """(textes QR, liens des PDF) pour les pièces repérées par spambuntu_links.extract ; s'arrête à l'échéance."""
    codes, links = [], []
    for name, item in images[:MAX_IMAGES]:
        if time.monotonic() > deadline:
            break
        data = item if isinstance(item, bytes) else item.decoded(8 * 1024 * 1024)
        codes += [(name, text) for text in read_image(data)]
    for name, part in pdfs[:MAX_PDFS]:
        if time.monotonic() > deadline:
            break
        found = read_pdf(part.decoded(16 * 1024 * 1024))
        codes += [(name, text) for text in found["qr"]]
        links += [(name, link) for link in found["links"]]
    return codes, links
