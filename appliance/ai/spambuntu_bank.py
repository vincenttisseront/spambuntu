"""IBAN cités par un message : texte, et documents joints (PDF, texte, HTML, Word, Excel, OpenDocument).

Le message est une entrée hostile : nombre de documents, tailles et durée sont bornés, un PDF est lu par pdftotext dans un processus
limité (voir spambuntu_qr), une archive bureautique n'est lue qu'à la bonne entrée et jusqu'à une taille fixe. Un document illisible
est ignoré : ce module ne lève pas d'erreur et ne décide de rien. Un IBAN dessiné dans une image n'est pas vu.
"""
from __future__ import annotations

import html
import io
import os
import re
import sys
import time
import unicodedata
import zipfile
import zlib

sys.path.append(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "links"))
import spambuntu_qr as documents  # noqa: E402
from spambuntu_rules import IBAN_LENGTH, iban_ok  # noqa: E402

MAX_TEXT = 400_000                          # caractères lus par source
MAX_IBANS = 60                              # un message en cite rarement plus de quelques-uns ; au-delà, la suite est ignorée
MAX_DOCS, PDF_PAGES, DOC_BYTES = 4, 8, 4 * 1024 * 1024
BUDGET = 2.5                                # secondes pour tous les documents d'un message : Rspamd en attend 4
START_RE = re.compile(r"(?:(?<![A-Z0-9])|(?<=IBAN))(?=[A-Z]{2}[^A-Z0-9]{0,3}[0-9]{2})")
GAP = 3                                     # séparateurs acceptés entre deux caractères : « FR76 - 3000 », retour à la ligne…
OFFICE = re.compile(r"word/(?:document|header\d?|footer\d?)\.xml|xl/sharedStrings\.xml|content\.xml")


def find(text: str) -> list:
    """IBAN valides (longueur du pays et clé ISO 13616) cités dans un texte, sans espaces, dans l'ordre."""
    text = unicodedata.normalize("NFKC", text[:MAX_TEXT])
    text = re.sub("[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]", "", text)
    text = re.sub(r"[ \t]+", " ", text).upper()                 # un PDF aligne ses colonnes avec de longues suites d'espaces
    out: dict = {}
    for match in START_RE.finditer(text):
        size = IBAN_LENGTH.get(text[match.start():match.start() + 2], 0)
        value, at, gap = "", match.start(), 0
        while size and len(value) < size and at < len(text) and gap <= GAP:
            char = text[at]
            if char.isascii() and char.isalnum():
                value, gap = value + char, 0
            elif char in " \t\r\n.-_/|:*":
                gap += 1
            else:
                break
            at += 1
        if size and len(value) == size and not text[at:at + 1].isdigit() and value[2:4].isdigit() and iban_ok(value):
            out[value] = True
            if len(out) >= MAX_IBANS:
                break
    return list(out)


def _markup(text: str) -> str:
    """Texte d'un document balisé : une fin de paragraphe ou de cellule sépare, une balise de mise en forme non."""
    text = re.sub(r"(?i)<(?:/w:p|/text:p|/si|/tr|/td|/p|/div|/li|br|w:br|w:tab|text:s|text:tab)\b[^<>]{0,500}>", "\n", text)
    return html.unescape(re.sub(r"<[^<>]{0,2000}>", "", text))


def _office(payload: bytes) -> str:
    out, left = [], DOC_BYTES
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            for entry in archive.infolist()[:500]:
                if left <= 0 or entry.flag_bits & 1 or not OFFICE.fullmatch(entry.filename) or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                    continue
                with archive.open(entry) as fh:
                    data = fh.read(left)
                left -= len(data)
                out.append(_markup(data.decode("utf-8", "replace")))
    except (zipfile.BadZipFile, zlib.error, OSError, EOFError, ValueError, RuntimeError, NotImplementedError):
        pass
    return "\n".join(out)


def readable(name: str, ctype: str, payload: bytes) -> str:
    """Genre de document d'après son contenu, le nom et le type annoncés ne servant que pour le texte : pdf, office, markup, text ou ""."""
    if b"%PDF-" in payload[:1024]:
        return "pdf"
    if payload[:4] == b"PK\x03\x04":
        return "office"
    if b"\x00" in payload[:2048] and payload[:2] not in (b"\xff\xfe", b"\xfe\xff"):
        return ""
    if ctype == "text/html" or re.search(r"(?i)\.(?:x?html?|xml)$", name):
        return "markup"
    return "text" if ctype.startswith("text/") or re.search(r"(?i)\.(?:txt|csv|rtf|md)$", name) else ""


class Documents:
    """Lit les documents d'un message au fil de son extraction (voir spambuntu_ai_text.extract, `on_file`)."""

    def __init__(self, clock=time.monotonic):
        self.clock, self.deadline, self.count, self.ibans = clock, clock() + BUDGET, 0, []

    def __call__(self, name: str, ctype: str, payload: bytes) -> None:
        kind = readable(name, ctype, payload)
        left = self.deadline - self.clock()
        if not kind or self.count >= MAX_DOCS or left <= 0.2 or len(self.ibans) >= MAX_IBANS:
            return
        self.count += 1
        if kind == "pdf":
            text = documents.pdf_text(payload, PDF_PAGES, left)
        elif kind == "office":
            text = _office(payload)
        else:
            codec = "utf-16" if payload[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8"
            text = payload[:DOC_BYTES].decode(codec, "replace")
            text = _markup(text) if kind == "markup" else text
        self.ibans += [i for i in find(text) if i not in self.ibans]
