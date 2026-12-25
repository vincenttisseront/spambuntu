"""Lecture tolérante du HTML de courriel, par positions dans les octets : retrouve les adresses et l'endroit où insérer du contenu.

Aucune reconstruction du document : l'appelant remplace des tranches. Le HTML mal formé (guillemet manquant, balise non fermée,
commentaire inachevé) est lu comme le ferait une messagerie, sans jamais échouer. Les commentaires conditionnels d'Outlook
(`<!--[if mso]>`) sont lus comme du contenu : leurs liens sont cliquables.

Travaille sur des octets dont les 128 premiers codes sont ceux de l'ASCII (toutes les pages de code courantes et UTF-8) ;
les autres encodages (UTF-16, UTF-7, ISO-2022-JP) sont convertis avant par l'appelant.
"""
from __future__ import annotations

import html
import re
from dataclasses import dataclass, field

TAG_RE = re.compile(rb"<(/?)([a-zA-Z][^\s/>\x00]*)")
ATTR_RE = re.compile(rb"""[\s/]*([^\s/>=][^\s/>=]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|(["'])|([^\s>]+))?)?""")
RAW_TEXT = {b"script", b"style", b"xmp", b"title", b"textarea", b"noembed", b"noframes", b"iframe"}
TEXT_URL_RE = re.compile(rb"""(?i)(?<![\w@./:=-])(?:https?:/{2}|www\.(?=[a-z0-9]))[^\s<>"\x00-\x1f\x7f]{3,}""")
ENTITY_CUT_RE = re.compile(rb"(?i)&(?:nbsp|lt|gt|quot|laquo|raquo|#160|#xa0|#34|#39|#60|#62);")
COMMENT_IF_RE = re.compile(rb"<!--\[if[^\]>]{0,200}\]>(?:<!-->)?")
COMMENT_END_RE = re.compile(rb"--!?>")
PUNCTUATION = tuple(b"%c" % c for c in b".,;:!?'*_~\"\\")
MAX_URL = 16384
MAX_TAGS = 60000
MAX_REFRESH = 8192


@dataclass
class Tag:
    name: bytes
    start: int
    end: int
    closing: bool = False
    attrs: list = field(default_factory=list)            # [(nom en minuscules, début de valeur, fin, guillemet)]


@dataclass
class Ref:
    """Adresse trouvée dans le document. `start:end` : octets de la valeur (sans guillemets)."""
    kind: str                                             # link, form, refresh, text, base
    value: str                                            # valeur lisible (entités décodées)
    start: int
    end: int
    quote: bytes = b'"'
    text: str = ""                                        # texte affiché du lien
    prefix: bytes = b""                                   # à conserver avant l'adresse (« 0;url= » d'une redirection)


@dataclass
class Scan:
    refs: list = field(default_factory=list)
    base: str = ""
    body_at: int | None = None                            # juste après <body ...>
    head_end: int | None = None                           # juste après </head> (ou <html ...>, ou <!doctype>)
    body_close: int | None = None                         # juste avant </body> (ou </html>)
    images: list = field(default_factory=list)            # adresses data: des images
    password: bool = False                                # champ de mot de passe
    title: str = ""


def _text(data: bytes, charset: str) -> str:
    try:
        return data.decode(charset or "utf-8", "replace")
    except (LookupError, ValueError):
        return data.decode("utf-8", "replace")


def tags(data: bytes):
    """Balises du document, dans l'ordre. Un commentaire (sauf conditionnel) ou le contenu d'un script donne un élément « !-- »."""
    pos, size, count = 0, len(data), 0
    while count < MAX_TAGS:
        pos = data.find(b"<", pos)
        if pos < 0:
            return
        if data.startswith(b"<!--", pos):
            opener = COMMENT_IF_RE.match(data, pos)
            if opener:
                pos = opener.end()
                continue
            m = COMMENT_END_RE.search(data, pos + 2)
            end = m.end() if m else size
            yield Tag(b"!--", pos, end)
            pos = end
            continue
        m = TAG_RE.match(data, pos)
        if not m:
            pos += 1
            continue
        count += 1
        tag = Tag(m.group(2).lower(), pos, size, bool(m.group(1)))
        at = m.end()
        while at < size:
            gap = at
            while gap < size and data[gap] in b" \t\r\n\x0c/":
                gap += 1
            if gap >= size:
                return                                                       # balise jamais fermée : rien n'est affiché
            if data[gap] == 0x3E:                                            # >
                tag.end = gap + 1
                break
            a = ATTR_RE.match(data, at)
            if not a or a.end() == at:
                at = gap + 1
                continue
            if a.group(4):                                                   # guillemet jamais refermé
                return
            for group, quote in ((2, b'"'), (3, b"'"), (5, b"")):
                if a.group(group) is not None:
                    tag.attrs.append((a.group(1).lower(), a.start(group), a.end(group), quote))
                    break
            else:
                tag.attrs.append((a.group(1).lower(), a.end(), a.end(), b""))
            at = a.end()
        else:
            return
        yield tag
        pos = tag.end
        if tag.name in RAW_TEXT and not tag.closing:
            close = re.compile(rb"(?i)</" + re.escape(tag.name) + rb"(?=[\s/>])").search(data, pos)
            pos = close.start() if close else size
            if pos > tag.end:
                yield Tag(b"!--", tag.end, pos)


def trim_url(value: bytes) -> bytes:
    """Retire la ponctuation qui suit une adresse écrite dans une phrase : « (voir https://a.fr/b). »"""
    end = len(value)
    extra = {close: value.count(close) - value.count(opening) for close, opening in ((b")", b"("), (b"]", b"["), (b"}", b"{"))}
    while end:
        last = value[end - 1:end]
        if last in PUNCTUATION:
            end -= 1
        elif extra.get(last, 0) > 0:
            extra[last] -= 1
            end -= 1
        elif value.endswith((b"\xe2\x80\x99", b"\xe2\x80\x9d", b"\xe2\x80\xa6"), 0, end):          # ’ ” …
            end -= 3
        elif value.endswith((b"\xc2\xbb", b"\xc2\xa0"), 0, end):                                     # » espace insécable
            end -= 2
        else:
            break
    return value[:end]


def text_urls(data: bytes, start: int = 0, end: int | None = None, entities: bool = False):
    """(début, fin) des adresses écrites en clair dans un texte. `entities` : texte HTML (une espace peut s'écrire « &nbsp; »)."""
    for m in TEXT_URL_RE.finditer(data, start, len(data) if end is None else end):
        value = m.group(0)
        cut = ENTITY_CUT_RE.search(value) if entities else None
        value = trim_url(value[:cut.start()] if cut else value)
        if 10 < len(value) <= MAX_URL:
            yield m.start(), m.start() + len(value)


def scan(data: bytes, charset: str = "utf-8", max_refs: int = 2000) -> Scan:
    out = Scan()
    current, last, title_at = None, 0, None                                  # lien ouvert, fin de la balise précédente

    def visible(start: int, end: int) -> None:
        """Texte entre deux balises : adresses que la messagerie rendra cliquables d'elle-même."""
        if current is None:
            for a, b in text_urls(data, start, end, entities=True):
                if len(out.refs) < max_refs:
                    out.refs.append(Ref("text", html.unescape(_text(data[a:b], charset)), a, b, b""))

    text_from = 0
    for tag in tags(data):
        if tag.start > last:
            visible(last, tag.start)
        last = tag.end
        if tag.name == b"!--":
            continue
        attr = {}
        for name, start, end, quote in tag.attrs:
            attr.setdefault(name, (start, end, quote))                       # attribut répété : le premier compte
        value = lambda n: html.unescape(_text(data[attr[n][0]:attr[n][1]], charset)) if n in attr else ""  # noqa: E731
        if tag.closing:
            if tag.name in (b"a", b"area") or tag.name.endswith((b":a", b":roundrect", b":rect", b":shape")):
                if current is not None:
                    current.text = _label(data[text_from:tag.start], charset)
                    current = None
            elif tag.name == b"head" and out.head_end is None:
                out.head_end = tag.end
            elif tag.name in (b"body", b"html") and out.body_close is None:
                out.body_close = tag.start
            elif tag.name == b"title" and title_at is not None:
                out.title, title_at = _label(data[title_at:tag.start], charset), None
            continue
        if tag.name == b"body" and out.body_at is None:
            out.body_at = tag.end
        elif tag.name == b"html" and out.head_end is None and out.body_at is None:
            out.head_end = tag.end
        elif tag.name == b"title" and not out.title:
            title_at = tag.end
        elif tag.name == b"base" and "href".encode() in attr and not out.base:
            out.base = value(b"href").strip()
        elif tag.name == b"input" and value(b"type").strip().lower() == "password":
            out.password = True
        elif tag.name == b"img" and value(b"src").strip().lower().startswith("data:image/"):
            if len(out.images) < 10:
                out.images.append(value(b"src").strip())
        if len(out.refs) >= max_refs:
            continue
        if tag.name == b"meta" and value(b"http-equiv").strip().lower() == "refresh" and b"content" in attr:
            start, end, quote = attr[b"content"]
            m = re.match(rb"(?is)(\s*[\d.]*\s*[;,]?\s*(?:url\s*=\s*)?[\"']?)(.*?)[\"']?\s*$", data[start:min(end, start + MAX_REFRESH)])
            if m and m.group(2).strip():
                out.refs.append(Ref("refresh", html.unescape(_text(m.group(2), charset)), start + m.start(2), start + m.end(2), quote, prefix=m.group(1)))
            continue
        for name in (b"href", b"xlink:href"):
            if name in attr and tag.name not in (b"link", b"base"):
                start, end, quote = attr[name]
                ref = Ref("link", value(name), start, end, quote)
                out.refs.append(ref)
                if current is not None:                                      # <a> jamais fermé : le suivant le ferme
                    current.text = _label(data[text_from:tag.start], charset)
                    current = None
                if tag.name != b"area":
                    current, text_from = ref, tag.end
                break
        for name in (b"action", b"formaction"):
            if name in attr and tag.name in (b"form", b"button", b"input"):
                start, end, quote = attr[name]
                out.refs.append(Ref("form", value(name), start, end, quote))
    visible(last, len(data))
    if current is not None:
        current.text = _label(data[text_from:text_from + 400], charset)
    return out


def strip_tags(data: bytes, skip=()) -> bytes:
    """Retire balises et commentaires, en une seule passe. `skip` : éléments dont le contenu est retiré aussi."""
    out, pos, absent = [], 0, set()
    while True:
        lt = data.find(b"<", pos)
        if lt < 0:
            out.append(data[pos:])
            break
        out += [data[pos:lt], b" "]
        if data.startswith(b"<!--", lt):
            end = data.find(b"-->", lt + 4)
            pos = end + 3 if end >= 0 else len(data)
            continue
        gt = data.find(b">", lt + 1)
        if gt < 0:
            break
        pos = gt + 1
        m = TAG_RE.match(data, lt)
        name = m.group(2).lower() if m and not m.group(1) else b""
        if name in skip and name not in absent:
            close = re.compile(rb"(?i)</" + re.escape(name)).search(data, pos)
            if close:
                pos = close.start()
            else:
                absent.add(name)                                             # une seule recherche infructueuse par élément
    return b"".join(out)


def _label(data: bytes, charset: str) -> str:
    """Texte affiché d'un fragment (sans balises), sur une ligne."""
    text = html.unescape(_text(strip_tags(data[:8000]), charset))
    return re.sub(r"[\s\x00-\x1f\u200b-\u200f\u2060\ufeff\u00ad]+", " ", text).strip()[:300]


def to_text(data: bytes, charset: str = "utf-8", limit: int = 20000) -> str:
    """Texte visible d'une page (analyse de contenu)."""
    text = html.unescape(_text(strip_tags(data[:2_000_000], (b"script", b"style", b"head", b"template")), charset))
    return re.sub(r"\s+", " ", text).strip()[:limit]
