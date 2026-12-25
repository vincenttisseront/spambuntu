"""Structure MIME d'un message, repérée par positions dans les octets d'origine.

Le module `email` de Python reconstruit un message quand on le modifie : retours à la ligne, encodages et en-têtes peuvent
changer. Ici, rien n'est reconstruit : chaque partie connaît ses positions, une modification remplace une tranche d'octets,
et tout le reste (pièces jointes comprises) est recopié tel quel.

Entrées hostiles : profondeur, nombre de parties et tailles décodées bornés ; ne lève pas d'exception sur un message abîmé.
"""
from __future__ import annotations

import binascii
import email.errors
import email.header
import email.message
import email.parser
import email.policy
import re

import spambuntu_message as msgs

MAX_DEPTH = 40
MAX_PARTS = 400
MAX_HEADER = 256 * 1024
BLANK_RE = re.compile(rb"\r?\n(?=\r?\n)")
_PARSER = email.parser.BytesHeaderParser(policy=email.policy.compat32)


class Part:
    """Partie MIME : `raw[start:body]` = en-têtes et ligne vide, `raw[body:end]` = contenu encodé."""
    __slots__ = ("raw", "start", "head_end", "body", "end", "head", "ctype", "cte", "charset", "disposition", "filename", "children", "parent", "path")

    def __init__(self, raw: bytes, start: int, end: int, parent=None, path: str = "1"):
        self.raw, self.start, self.end, self.parent, self.path = raw, start, end, parent, path
        self.children: list = []
        limit = min(end, start + MAX_HEADER)
        if raw[start:start + 1] == b"\n":                                   # aucune ligne d'en-tête
            self.head_end, self.body = start, start + 1
        elif raw[start:start + 2] == b"\r\n":
            self.head_end, self.body = start, start + 2
        else:
            m = BLANK_RE.search(raw, start, limit)
            if m:
                self.head_end = m.end()
                self.body = self.head_end + (2 if raw[self.head_end:self.head_end + 2] == b"\r\n" else 1)
            else:
                self.head_end = self.body = end
        try:
            self.head = _PARSER.parsebytes(raw[self.start:self.head_end])
        except Exception:                                                    # noqa: BLE001 - en-têtes illisibles : partie opaque
            self.head = email.message.Message()
        self.ctype = self._safe(self.head.get_content_type, "application/octet-stream")
        self.charset = (self._safe(self.head.get_content_charset, "") or "").strip()[:40]
        self.cte = msgs.transfer_encoding(self.head.get_all("Content-Transfer-Encoding"), raw[self.body:min(end, self.body + 4000)].decode("latin-1")) or "7bit"
        self.disposition = str(self.head.get("Content-Disposition", "") or "").split(";")[0].strip().lower()[:30]
        self.filename = self._filename()

    @staticmethod
    def _safe(call, default):
        try:
            return call()
        except Exception:                                                    # noqa: BLE001 - paramètre mal formé
            return default

    def _filename(self) -> str:
        name = self._safe(self.head.get_filename, "") or ""
        try:
            name = str(email.header.make_header(email.header.decode_header(name)))
        except Exception:                                                    # noqa: BLE001
            name = str(name)
        return re.sub(r"[\x00-\x1f\x7f]+", " ", name.encode("utf-8", "replace").decode("utf-8")).strip()[:200]

    @property
    def is_attachment(self) -> bool:
        return self.disposition == "attachment" or bool(self.filename and self.disposition != "inline") or \
            bool(self.filename and not self.ctype.startswith(("text/", "image/")))

    def walk(self):
        yield self
        for child in self.children:
            yield from child.walk()

    def decoded(self, limit: int = 64 * 1024 * 1024) -> bytes:
        """Contenu décodé (base64 et quoted-printable tolérants)."""
        data = self.raw[self.body:self.end]
        if self.cte == "base64":
            return b64_lenient(data[:limit * 3 // 2])[:limit]
        if self.cte == "quoted-printable":
            return binascii.a2b_qp(data[:limit * 3])[:limit]
        return data[:limit]


def b64_lenient(data: bytes) -> bytes:
    data = re.sub(rb"[^A-Za-z0-9+/=]", b"", data)
    cut = data.find(b"=")
    if cut >= 0:                                                            # contenu après le remplissage : ignoré comme dans les messageries
        data = data[:cut]
    if len(data) % 4 == 1:
        data = data[:-1]
    return binascii.a2b_base64(data + b"=" * (-len(data) % 4)) if data else b""


def newline_of(raw: bytes, part: Part | None = None) -> bytes:
    """Fin de ligne utilisée par le message."""
    pos = raw.find(b"\n", part.start if part else 0)
    return b"\r\n" if pos > 0 and raw[pos - 1:pos] == b"\r" else b"\n"


def parse(raw: bytes) -> Part:
    root = Part(raw, 0, len(raw))
    _split(root, 0, [1])
    return root


def _split(part: Part, depth: int, count: list) -> None:
    if depth >= MAX_DEPTH or count[0] >= MAX_PARTS:
        return
    if part.ctype.startswith("multipart/"):
        boundary = Part._safe(part.head.get_boundary, None)
        if not boundary:
            return
        for n, (start, end) in enumerate(_sections(part, boundary.encode("utf-8", "surrogateescape")), 1):
            if count[0] >= MAX_PARTS:
                break
            count[0] += 1
            child = Part(part.raw, start, end, part, f"{part.path}.{n}")
            part.children.append(child)
            _split(child, depth + 1, count)
    elif part.ctype == "message/rfc822" and part.cte in ("7bit", "8bit", "binary"):
        count[0] += 1
        child = Part(part.raw, part.body, part.end, part, part.path + ".1")
        part.children.append(child)
        _split(child, depth + 1, count)


def _sections(part: Part, boundary: bytes):
    """Positions (début, fin) des parties entre les délimiteurs ; la fin de ligne avant un délimiteur ne fait pas partie du contenu."""
    raw, marker, pos, start = part.raw, b"--" + boundary, part.body, None
    while True:
        pos = raw.find(marker, pos, part.end)
        if pos < 0:
            break
        after = pos + len(marker)
        if pos > part.body and raw[pos - 1:pos] != b"\n":                    # au milieu d'une ligne
            pos = after
            continue
        closing = raw[after:after + 2] == b"--"
        eol = raw.find(b"\n", after, part.end)
        rest = raw[after + (2 if closing else 0): eol if eol >= 0 else part.end]
        if rest.strip(b" \t\r"):                                             # délimiteur plus long : celui d'une autre partie
            pos = after
            continue
        if start is not None:
            stop = pos
            if stop > start and raw[stop - 1:stop] == b"\n":
                stop -= 1
                if stop > start and raw[stop - 1:stop] == b"\r":
                    stop -= 1
            yield start, stop
        start = None
        if closing or eol < 0:
            return
        start = pos = eol + 1
    if start is not None and start < part.end:                              # dernier délimiteur absent (message tronqué)
        yield start, part.end


def header_span(part: Part, name: str) -> list:
    """Positions (début, fin) des en-têtes `name`, fin de ligne comprise, lignes de continuation comprises."""
    pattern = re.compile(rb"(?im)^" + re.escape(name.encode("ascii")) + rb"[ \t]*:[^\n]*(?:\n[ \t][^\n]*)*(?:\n|\Z)")
    return [(m.start(), m.end()) for m in pattern.finditer(part.raw, part.start, part.head_end)]


def header_text(part: Part, name: str, limit: int = 2000) -> str:
    """Valeur décodée et dépliée d'un en-tête, sans caractère de contrôle. Des octets bruts sont lus en UTF-8, sinon en latin-1."""
    spans = header_span(part, name)
    if not spans:
        return ""
    value = re.sub(rb"\r?\n[ \t]*", b" ", part.raw[spans[0][0]:spans[0][1]].partition(b":")[2].strip())[:limit * 4]
    try:
        text = value.decode("utf-8")
    except UnicodeDecodeError:
        text = value.decode("latin-1")
    try:
        text = "".join(piece.decode(charset or "ascii", "replace") if isinstance(piece, bytes) else piece for piece, charset in email.header.decode_header(text)) if "=?" in text else text
    except (LookupError, ValueError, email.errors.HeaderParseError):
        pass
    return re.sub(r"[\x00-\x1f\x7f]+", " ", text.encode("utf-8", "replace").decode("utf-8")).strip()[:limit]


def apply_edits(raw: bytes, edits: list) -> bytes:
    """Remplace des tranches [(début, fin, octets)] disjointes ; tout le reste est recopié octet pour octet.
    Une insertion (début = fin) passe avant un remplacement qui commence au même endroit."""
    out, pos = [], 0
    for start, end, data in sorted(edits, key=lambda e: (e[0], e[1])):
        if start < pos:
            raise ValueError("modifications qui se chevauchent")
        out += [raw[pos:start], data]
        pos = end
    out.append(raw[pos:])
    return b"".join(out)
