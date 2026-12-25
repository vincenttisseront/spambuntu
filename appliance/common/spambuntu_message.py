"""Lecture d'un message hostile, commune aux moteurs : même contenu que celui que verra la messagerie du destinataire.

Le module `email` de Python suit la norme à la lettre ; les messageries, elles, sont tolérantes. Un expéditeur se sert de l'écart :
une pièce annoncée « base64 » avec une espace de trop, ou un message joint encodé, est décodée sur le poste du destinataire mais
restait du texte illisible pour l'analyse. `parse` corrige ces formes et survit à une imbrication sans fin.
"""
from __future__ import annotations

import binascii
import email
import email.policy
import os
import re
import sys

_TOKEN = re.compile(r"base64|quoted-printable|x-uuencode|uuencode|x-uue|uue|7bit|8bit|binary", re.I)
_COMMENT = re.compile(r"\([^()]{0,200}\)")
_BASE64 = re.compile(r"[A-Za-z0-9+/=\s]{40,}")
MAX_ENCODED_MESSAGES = 20                   # messages joints encodés, rouverts dans un même message


class _Modern(email.policy.EmailPolicy):
    """email.policy.default dont les en-têtes sont coupés avant leur analyse : le coût de celle-ci est quadratique."""

    def header_fetch_parse(self, name, value):
        return super().header_fetch_parse(name, value[:2000 if name.lower().startswith("content-") else 4000] if type(value) is str else value)


MODERN = _Modern()


def transfer_encoding(values, sample: str = "") -> str:
    """Encodage de transfert effectif d'une partie, d'après ses en-têtes (« base64 », « base64; », « "base64" », en double…).
    `sample` : début du contenu, pour trancher entre deux en-têtes contradictoires ou deviner un nom inconnu. Vide : aucun en-tête."""
    values = [str(v) for v in values or ()]
    if not values:
        return ""
    known = [m.group(0).lower() for v in values if (m := _TOKEN.search(_COMMENT.sub(" ", v)))]
    if len(set(known)) > 1 or not known:
        if _BASE64.fullmatch(sample[:4000]) and ("base64" in known or not known):
            return "base64"
        known = [k for k in known if k == "quoted-printable"] or known
    return known[0] if known else "7bit"


def decode(encoding: str, data: bytes) -> bytes:
    if encoding == "base64":
        data = re.sub(rb"[^A-Za-z0-9+/=]", b"", data).split(b"=", 1)[0]
        data = data[:-1] if len(data) % 4 == 1 else data
        return binascii.a2b_base64(data + b"=" * (-len(data) % 4)) if data else b""
    return binascii.a2b_qp(data) if encoding == "quoted-printable" else data


SMIME = ("application/pkcs7-mime", "application/x-pkcs7-mime")
_SIGNED = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"      # identifiant ASN.1 de « SignedData »


def _element(data: bytes, pos: int) -> tuple:
    """(étiquette, début du contenu, fin) d'un élément BER ; fin None : longueur indéfinie."""
    tag, size, pos = data[pos], data[pos + 1], pos + 2
    if size == 0x80:
        return tag, pos, None
    if size & 0x80:
        count = size & 0x7F
        size, pos = int.from_bytes(data[pos:pos + count], "big"), pos + count
    return tag, pos, min(pos + size, len(data))


def _after(data: bytes, pos: int, depth: int = 0) -> int:
    """Position qui suit un élément, longueur indéfinie comprise."""
    _, start, end = _element(data, pos)
    if end is not None:
        return end
    if depth > 8:
        raise ValueError("structure trop imbriquée")
    while data[start:start + 2] != b"\0\0":
        start = _after(data, start, depth + 1)
    return start + 2


def _octets(data: bytes, pos: int, depth: int = 0) -> bytes:
    tag, start, end = _element(data, pos)
    if tag == 0x04 and end is not None:
        return data[start:end]
    if tag != 0x24 or depth > 3:
        raise ValueError("contenu inattendu")
    out = []
    while start < (len(data) if end is None else end) and not (end is None and data[start:start + 2] == b"\0\0"):
        out.append(_octets(data, start, depth + 1))
        start = _after(data, start)
    return b"".join(out)


def signed_content(data: bytes) -> bytes:
    """Message contenu dans une enveloppe S/MIME « signée en bloc » (smime.p7m) ; b"" si elle est chiffrée ou illisible. Outlook ouvre
    ce contenu sans aucune clé, quel que soit le certificat : non lu, il traverserait la passerelle sans analyse."""
    try:
        pos = _element(data, 0)[1]
        if data[pos:pos + len(_SIGNED)] != _SIGNED:
            return b""
        pos = _element(data, _element(data, pos + len(_SIGNED))[1])[1]      # [0], puis SEQUENCE : version, algorithmes, contenu
        pos = _element(data, _after(data, _after(data, pos)))[1]
        pos = _after(data, pos)                                             # type du contenu
        return _octets(data, _element(data, pos)[1]) if data[pos] == 0xA0 else b""
    except (IndexError, ValueError):
        return b""


def parse(raw: bytes, policy=email.policy.compat32):
    """Message prêt à parcourir : encodages normalisés, messages joints encodés ouverts. `message.bounded` : imbrication coupée."""
    message, bounded = _read(raw, policy)
    todo, opened = [message], 0
    while todo:
        part = todo.pop()
        payload = part.get_payload()
        encoding = transfer_encoding(part.get_all("Content-Transfer-Encoding"), payload if isinstance(payload, str) else "")
        if isinstance(payload, list):
            if encoding in ("base64", "quoted-printable") and part.get_content_type() == "message/rfc822" and payload and opened < MAX_ENCODED_MESSAGES:
                opened += 1
                inner, cut = _read(decode(encoding, _source(payload[0])), policy)
                bounded = bounded or cut
                part.set_payload([inner])
                _set(part, "7bit")
            todo.extend(p for p in part.get_payload() if hasattr(p, "get_payload"))
        elif part.get_content_type() in SMIME and opened < MAX_ENCODED_MESSAGES and (
                content := signed_content(decode(encoding, payload.encode("ascii", "surrogateescape")))):
            opened += 1
            inner, cut = _read(content, policy)
            bounded = bounded or cut
            del part["Content-Type"]
            part["Content-Type"] = "message/rfc822"
            part.set_payload([inner])
            _set(part, "7bit")
            todo.append(inner)
        elif encoding and [str(v) for v in part.get_all("Content-Transfer-Encoding")] != [encoding]:
            _set(part, encoding)
    message.bounded = bounded
    return message


def _set(part, encoding: str) -> None:
    del part["Content-Transfer-Encoding"]
    part["Content-Transfer-Encoding"] = encoding


def _source(message) -> bytes:
    """Octets lus par erreur comme un message (le contenu encodé d'un message joint)."""
    try:
        return message.as_bytes(policy=email.policy.compat32)
    except Exception:                                       # noqa: BLE001 - contenu impossible à réécrire : au moins son texte
        payload = message.get_payload()
        return payload.encode("utf-8", "surrogateescape") if isinstance(payload, str) else b""


def _read(raw: bytes, policy) -> tuple:
    """(message, imbrication coupée ?). Le lecteur de Python est récursif : des milliers de niveaux l'arrêtent."""
    try:
        return email.message_from_bytes(raw, policy=policy), False
    except RecursionError:
        sys.path.append(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "links"))
        import spambuntu_mime as mime
        return _convert(mime.parse(raw), policy), True


def _convert(part, policy):
    """Arbre de spambuntu_mime (profondeur et nombre de parties bornés) -> message de la bibliothèque standard."""
    try:
        message = email.message_from_bytes(part.raw[part.start:part.body], policy=policy)
    except RecursionError:                                  # en-tête aux mille parenthèses : lu sans être interprété
        message = email.message_from_bytes(part.raw[part.start:part.body], policy=email.policy.compat32)
    message.set_payload([_convert(child, policy) for child in part.children] if part.children
                        else part.raw[part.body:part.end].decode("ascii", "surrogateescape"))
    return message
