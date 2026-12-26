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
import threading
import time
import unicodedata
import zipfile
import zlib

sys.path.append(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "links"))
import spambuntu_qr as documents  # noqa: E402
import spambuntu_visual as visual  # noqa: E402
from spambuntu_rules import IBAN_LENGTH, iban_ok  # noqa: E402

MAX_TEXT = 400_000                          # caractères lus par source
MAX_IBANS = 60                              # un message en cite rarement plus de quelques-uns ; au-delà, la suite est ignorée
PDF_PAGES, DOC_BYTES = 8, 4 * 1024 * 1024
ENTRY_BYTES, ENTRIES = 2 * 1024 * 1024, 200 # par feuille ou partie d'un document bureautique
BUDGET = 2.5                                # secondes pour tous les documents d'un message : Rspamd en attend 4
_READERS = threading.BoundedSemaphore(2)             # documents lus à la fois, tous messages confondus : une rafale ne prive pas les autres messages de leur analyse
# Caractères qui ne se voient pas, et accents combinés : un IBAN coupé par eux se lit et se copie normalement.
UNSEEN_RE = re.compile("[\u00ad\u0300-\u036f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\U000e0000-\U000e0fff]")
SEP = r"[\W_]{0,3}"                          # séparateurs acceptés entre deux caractères : « FR76 - 3000 », tiret long, retour à la ligne…
START_RE = re.compile(rf"(?:(?<![A-Z0-9])|(?<=IBAN))(?=([A-Z]){SEP}([A-Z]){SEP}[0-9]{SEP}[0-9])", re.A)
# Forme du compte par pays (registre ISO 13616 : n chiffres, a lettres, c l'un ou l'autre). La clé seule laisse passer une suite de mots sur 97 :
# sans la forme, « de 10 personnes attendues… » se lisait parfois comme un IBAN allemand.
SHAPES = dict(x.split(":") for x in """AD:8n12c AE:19n AL:8n16c AT:16n AZ:4a20c BA:16n BE:12n BG:4a6n8c BH:4a14c BR:23n1a1c BY:4c4n16c CH:5n12c CR:18n CY:8n16c CZ:20n DE:18n DK:14n
 DO:4c20n EE:16n EG:25n ES:20n FI:14n FO:14n FR:10n11c2n GB:4a14n GE:2a16n GI:4a15c GL:14n GR:7n16c GT:24c HR:17n HU:24n IE:4a14n IL:19n IQ:4a15n IS:22n IT:1a10n12c JO:4a4n18c
 KW:4a22c KZ:3n13c LB:4n20c LC:4a24c LI:5n12c LT:16n LU:3n13c LV:4a13c LY:21n MC:10n11c2n MD:20c ME:18n MK:3n10c2n MR:23n MT:4a5n18c MU:4a19n3a NL:4a10n NO:11n PK:4a16c PL:24n
 PS:4a21c PT:21n QA:4a21c RO:4a16c RS:18n SA:2n18c SC:4a20n3a SD:14n SE:20n SI:15n SK:20n SM:1a10n12c ST:21n SV:4a20n TN:20n TR:6n16c UA:6n19c VA:18n VG:4a16n XK:16n""".split())


def _body(country: str) -> re.Pattern:
    kinds = {"n": "[0-9]", "a": "[A-Z]", "c": "[A-Z0-9]"}
    shape = "".join(f"(?:{SEP}{kinds[kind]}){{{count}}}" for count, kind in re.findall(r"([0-9]+)([nac])", SHAPES.get(country, f"{IBAN_LENGTH[country] - 4}c")))
    return re.compile(rf"[A-Z]{SEP}[A-Z](?:{SEP}[0-9]){{2}}{shape}(?![0-9])", re.A)


BODY_RE = {country: _body(country) for country in IBAN_LENGTH}
LONG_REF_RE = re.compile(r"&#[0-9]{8,};?")            # Python refuse de convertir un très grand nombre : tout le document serait perdu
# Toute partie qui porte du texte : Word 365 nomme parfois la principale « document2.xml », et Excel écrit aussi du texte dans les feuilles.
OFFICE = re.compile(r"(?i)/?(?:word/(?!styles|theme|settings|fonttable|numbering|websettings)[^/]{1,60}\.xml|xl/sharedstrings\.xml|xl/worksheets/[^/]{1,60}\.xml|content\.xml)")


def _plain(text: str) -> str:
    """Majuscules latines ordinaires, sans caractère invisible, espaces réduits."""
    text = text[:MAX_TEXT]
    if not text.isascii():
        out, size = [], 0
        for at in range(0, len(text), 5000):            # un seul caractère peut en donner dix-huit : on s'arrête à la même taille
            out.append(unicodedata.normalize("NFKC", UNSEEN_RE.sub("", text[at:at + 5000].translate(visual.CONFUSABLES))))
            size += len(out[-1])
            if size >= MAX_TEXT:
                break
        text = UNSEEN_RE.sub("", "".join(out))[:MAX_TEXT]
    return re.sub(r"\s+", " ", text).upper()            # un PDF aligne ses colonnes avec de longues suites d'espaces


def find(text: str) -> list:
    """IBAN valides (longueur du pays et clé ISO 13616) cités dans un texte, sans espaces, dans l'ordre."""
    text, out = _plain(text), {}
    for match in START_RE.finditer(text):
        shape = BODY_RE.get(match[1] + match[2])
        found = shape and shape.match(text, match.start())
        value = re.sub(r"[\W_]+", "", found[0], flags=re.A) if found else ""
        if value and iban_ok(value):
            out[value] = True
            if len(out) >= MAX_IBANS:
                break
    return list(out)


def _markup(text: str) -> str:
    """Texte d'un document balisé : une fin de paragraphe ou de cellule sépare, une balise de mise en forme non."""
    text = re.sub(r"(?i)<(?:/w:p|/text:p|/si|/is|/c|/tr|/td|/th|/p|/div|/li|br|w:br|w:tab|text:s|text:tab)\b[^<>]{0,500}>", "\n", text)
    text = re.sub(r"<[^<>]{0,2000}>", "", text)
    return html.unescape(LONG_REF_RE.sub(" ", text[:MAX_TEXT * 2]))


def _office(payload: bytes, expired=lambda: False) -> list:
    """Texte de chaque partie utile : une partie bourrée de texte n'empêche pas de lire les suivantes."""
    out, left = [], DOC_BYTES
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        entries = [e for e in archive.infolist() if not e.flag_bits & 1 and OFFICE.fullmatch(e.filename) and e.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)]
        for entry in entries[:ENTRIES]:
            if left <= 0 or expired():
                break
            try:
                with archive.open(entry) as fh:
                    data = fh.read(min(left, ENTRY_BYTES))
            except (zipfile.BadZipFile, zlib.error, OSError, EOFError, ValueError, RuntimeError, NotImplementedError):
                continue
            left -= len(data)
            out.append(_markup(data.decode("utf-8", "replace")))
    return out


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
    """Lit les documents d'un message au fil de son extraction (voir spambuntu_ai_text.extract, `on_file`). Ne lève jamais d'erreur.

    Seul le temps est compté : un nombre maximal de pièces se contourne en joignant d'abord des fichiers vides."""

    def __init__(self, clock=time.monotonic):
        self.clock, self.deadline, self.ibans = clock, clock() + BUDGET, []

    def _left(self) -> float:
        return self.deadline - self.clock()

    def __call__(self, name: str, ctype: str, payload: bytes) -> None:
        if len(self.ibans) >= MAX_IBANS or self._left() <= 0.2 or not _READERS.acquire(timeout=max(0.0, self._left() - 0.2)):
            return
        try:
            if self._left() <= 0.2:                          # le temps est passé à attendre son tour
                return
            for text in self._texts(name, ctype, payload):
                self.ibans += [i for i in find(text) if i not in self.ibans]
        except Exception:                    # noqa: BLE001 - document hostile : une erreur ici ferait perdre tous les autres signaux du message
            return
        finally:
            _READERS.release()

    def _texts(self, name: str, ctype: str, payload: bytes) -> list:
        kind = readable(name, ctype, payload)
        if kind == "pdf":                                    # la moitié du temps restant au plus : un PDF lent n'empêche pas de lire le suivant
            return [documents.pdf_text(payload, PDF_PAGES, max(0.5, self._left() / 2))]
        if kind == "office":
            return _office(payload, lambda: self._left() <= 0.2)
        if not kind:
            return []
        codec = "utf-16" if payload[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8"
        text = payload[:DOC_BYTES].decode(codec, "replace")
        return [_markup(text) if kind == "markup" else text]
