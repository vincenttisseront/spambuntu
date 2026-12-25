"""Empreinte floue d'un message : regroupe les variantes d'une même campagne sans conserver leur contenu.

Une empreinte contient l'objet normalisé, une signature MinHash des couples de mots du texte, une empreinte de la
structure HTML, les domaines des liens et les SHA-256 des pièces jointes. La signature ne permet pas de retrouver le
texte. Elle sert à deux usages : réutiliser un verdict de l'IA pour un message quasi identique (service d'analyse) et
rassembler les messages d'une campagne (page « Menaces »).
Bibliothèque standard uniquement ; déterministe d'une machine et d'une version à l'autre.
"""
from __future__ import annotations

import base64
import hashlib
import re
import struct
import unicodedata

SIZE = 64                                   # valeurs de la signature MinHash
ROWS, BANDS = 4, 10                         # index : 10 bandes de 4 valeurs
MAX_SHINGLES = 320
MAX_LINKS = MAX_FILES = 10
MASK = (1 << 61) - 1
# Permutations fixes, dérivées d'une graine : la même empreinte partout.
_PERM = [tuple(int.from_bytes(hashlib.blake2b(f"spambuntu-minhash-{i}-{c}".encode(), digest_size=7).digest(), "big") | (c == "a") for c in "ab")
         for i in range(SIZE)]

# Domaines présents dans tant de messages légitimes qu'ils ne rapprochent rien.
COMMON_DOMAINS = frozenset((
    "w3.org", "schema.org", "google.com", "googleapis.com", "gstatic.com", "microsoft.com", "office.com", "outlook.com", "live.com", "windows.net",
    "apple.com", "facebook.com", "twitter.com", "x.com", "linkedin.com", "instagram.com", "youtube.com", "youtu.be", "whatsapp.com", "tiktok.com",
    "amazonaws.com", "cloudfront.net", "akamaized.net", "mailchimp.com", "list-manage.com", "sendgrid.net", "mailjet.com", "sendinblue.com", "brevo.com",
    "bit.ly", "goo.gl", "aka.ms", "adobe.com", "gmail.com", "orange.fr", "free.fr",
))
SECOND_LEVEL = frozenset((
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "co.jp", "com.br", "com.tr", "co.in", "com.mx", "co.za", "com.cn", "gouv.fr", "asso.fr", "com.fr",
    "co.nz", "com.ar", "com.sg", "com.hk", "co.kr", "com.pl", "com.ua",
))
_WORD = re.compile(r"[a-z]+|0+")
_PREFIX = re.compile(r"^(?:(?:re|ref|rép|rep|fw|fwd|tr|wg|aw|sv|vs)\s*(?:\[\d+\])?\s*:\s*|\[[^\]]{1,30}\]\s*)+", re.I)


def registrable(host: str) -> str:
    """Domaine enregistré d'un nom d'hôte (« a.b.exemple.co.uk » -> « exemple.co.uk ») ; une adresse IP reste telle quelle."""
    host = (host or "").lower().strip(".")
    if not host or re.fullmatch(r"[\d.]+|\[?[0-9a-f:]+\]?", host):
        return host
    labels = host.split(".")
    take = 3 if ".".join(labels[-2:]) in SECOND_LEVEL else 2
    return ".".join(labels[-take:])


def fold(text: str) -> str:
    """Minuscules, sans accent ; les chiffres deviennent 0, les liens et adresses des mots fixes."""
    text = re.sub(r"https?://\S+", " url ", text, flags=re.I)
    text = re.sub(r"(?<!\S)\S+@\S+", " mail ", text)             # un mot n'est examiné qu'à son début : coût linéaire
    text = "".join(c for c in unicodedata.normalize("NFKD", text.lower()) if not unicodedata.combining(c))
    return re.sub(r"\d", "0", text)


def normal_subject(subject: str) -> str:
    """Objet sans préfixe de réponse, sans numéro ni ponctuation variable."""
    text = _PREFIX.sub("", (subject or "").strip())
    return re.sub(r"0+", "0", re.sub(r"[^a-z0]+", " ", fold(text))).strip()[:120]


def _shingles(text: str) -> set:
    words = [w if w[0] != "0" else "0" for w in _WORD.findall(fold(text)) if len(w) > 1 or w[0] == "0"][:4000]
    if len(words) < 2:
        return set(words)
    return {f"{a} {b}" for a, b in zip(words, words[1:], strict=False)}


def _minhash(items: set) -> list:
    if not items:
        return []
    hashes = sorted(int.from_bytes(hashlib.blake2b(s.encode(), digest_size=7).digest(), "big") for s in items)[:MAX_SHINGLES]
    return [min((a * h + b) & MASK for h in hashes) & 0xFFFF for a, b in _PERM]


def fingerprint(subject: str, text: str, tags=(), hosts=(), files=()) -> dict:
    """Empreinte d'un message. `tags` : suite des balises HTML ; `hosts` : hôtes des liens ; `files` : SHA-256 des pièces."""
    shingles = _shingles(text)
    links = [d for d in dict.fromkeys(registrable(h) for h in hosts) if d][:MAX_LINKS]
    tags = [t for t in tags if t in ("table", "tr", "td", "div", "p", "a", "img", "h1", "h2", "h3", "ul", "li", "form", "input", "button", "center", "font")][:400]
    html = hashlib.blake2b(" ".join(tags).encode(), digest_size=6).hexdigest() if len(tags) >= 8 else ""
    return {"s": normal_subject(subject), "t": _minhash(shingles), "n": len(shingles), "h": html, "l": links, "f": [str(f)[:64] for f in files][:MAX_FILES]}


def similarity(a: dict, b: dict) -> float:
    """Ressemblance de 0 à 1. Une pièce jointe identique, ou le même objet et le même domaine de lien, suffisent."""
    if set(a["f"]) & set(b["f"]):
        return 1.0
    text = sum(x == y for x, y in zip(a["t"], b["t"], strict=False)) / SIZE if a["t"] and b["t"] else 0.0
    # Deux textes très courts se ressemblent par hasard : ils comptent moins.
    text *= min(1.0, 0.4 + min(a["n"], b["n"]) / 20)
    rare = lambda fp: {d for d in fp["l"] if d not in COMMON_DOMAINS}      # noqa: E731
    same_link = bool(rare(a) & rare(b))
    same_subject = bool(a["s"]) and a["s"] == b["s"]
    same_html = bool(a["h"]) and a["h"] == b["h"]
    if same_link and same_subject:
        return max(0.9, text)
    bonus = 0.12 * same_link + 0.08 * same_subject + 0.08 * same_html
    return round(min(1.0, text + (bonus if text >= 0.25 else 0)), 3)


def keys(fp: dict) -> list:
    """Clés d'index : deux messages assez proches en partagent presque toujours au moins une."""
    out = [f"f{x[:32]}" for x in fp["f"]]
    if fp["t"]:
        for i in range(BANDS):
            row = struct.pack(f">{ROWS}H", *fp["t"][i * ROWS:(i + 1) * ROWS])
            out.append(f"{i:x}" + base64.b64encode(row).decode().rstrip("="))
    if len(fp["s"]) >= 6:
        out.append("s" + hashlib.blake2b(fp["s"].encode(), digest_size=8).hexdigest())
    return out


def pack(fp: dict) -> dict:
    """Forme compacte pour un journal JSON ou une base."""
    return {**fp, "t": base64.b64encode(struct.pack(f">{len(fp['t'])}H", *fp["t"])).decode()}


def unpack(data: dict) -> dict:
    raw = base64.b64decode(data.get("t") or "")
    if len(raw) not in (0, SIZE * 2):
        raise ValueError("signature invalide")
    text = lambda key, n: [str(x)[:n] for x in (data.get(key) or [])[:MAX_LINKS]]      # noqa: E731
    return {"s": str(data.get("s") or "")[:120], "t": list(struct.unpack(f">{len(raw) // 2}H", raw)), "n": int(data.get("n") or 0),
            "h": str(data.get("h") or "")[:12], "l": text("l", 253), "f": text("f", 64)}
