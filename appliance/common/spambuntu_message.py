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
