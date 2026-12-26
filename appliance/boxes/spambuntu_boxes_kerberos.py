"""Connexion sans ressaisie avec Active Directory (Kerberos, « Negotiate ») : lecture du keytab et vérification d'un ticket.

Le navigateur d'un poste du domaine présente un ticket chiffré pour HTTP/<nom d'hôte> ; seul le détenteur du keytab peut l'ouvrir. Il est vérifié par la bibliothèque
MIT Kerberos (python3-gssapi), dans le service de connexion : aucune identité ne passe par un en-tête entre nginx, ce service et SOGo.
"""
from __future__ import annotations

import base64
import binascii
import os
import re
import struct
from pathlib import Path

from spambuntu_boxes_identity import fold

AES = {17: "AES128-SHA1", 18: "AES256-SHA1", 19: "AES128-SHA256", 20: "AES256-SHA384"}       # RC4 et DES : refusés
MAX_KEYTAB, MAX_TOKEN = 64 * 1024, 64 * 1024
KRB5_CONF = """# Généré par le service de connexion.
[libdefaults]
  permitted_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96 aes256-cts-hmac-sha384-192 aes128-cts-hmac-sha256-128
  dns_lookup_kdc = false
  dns_lookup_realm = false
  rdns = false
"""


class KerberosError(Exception):
    """Keytab ou ticket refusé (message destiné à l'administrateur)."""


def _entries(data: bytes):
    """(entrée brute, composants, domaine, chiffrement, version) de chaque clé d'un keytab MIT 0x502."""
    if len(data) > MAX_KEYTAB or data[:2] != b"\x05\x02":
        raise KerberosError("ce fichier n'est pas un keytab")
    offset = 2
    try:
        while offset < len(data):
            size, = struct.unpack_from(">i", data, offset)
            offset += 4
            if size <= 0:                                   # emplacement effacé
                if size == 0:
                    break
                offset += -size
                continue
            raw = data[offset:offset + size]
            if len(raw) != size:
                raise struct.error
            offset += size
            count, at = struct.unpack_from(">H", raw)[0], 2
            texts = []
            for _ in range(count + 1):
                length, = struct.unpack_from(">H", raw, at)
                texts.append(raw[at + 2:at + 2 + length].decode("utf-8"))
                at += 2 + length
            at += 8                                         # type de nom, date
            version, enctype = struct.unpack_from(">BH", raw, at)
            yield raw, texts[1:], texts[0], enctype, version
    except (struct.error, UnicodeDecodeError):
        raise KerberosError("keytab abîmé") from None


def read_keytab(text: str, hostname: str) -> tuple:
    """(keytab réduit, en base64 ; {"realm", "principal", "version", "enctypes"}). Seules les clés AES de HTTP/<nom d'hôte> sont gardées : un
    keytab plus riche donnerait à ce service des clés dont il n'a pas besoin."""
    try:
        data = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise KerberosError("ce fichier n'est pas un keytab") from None
    found = [e for e in _entries(data) if len(e[1]) == 2 and e[1][0].upper() == "HTTP" and e[1][1].lower() == hostname.lower()]
    if not found:
        raise KerberosError(f"aucune clé pour HTTP/{hostname} dans ce keytab")
    kept = [e for e in found if e[3] in AES]
    if not kept:
        raise KerberosError("ce keytab n'a que des clés RC4 ou DES : activez AES 256 sur le compte de service, puis recréez-le")
    realms = {e[2] for e in kept}
    if len(realms) != 1 or not re.fullmatch(r"[A-Z0-9.-]{1,253}", next(iter(realms))):
        raise KerberosError("le keytab doit contenir un seul domaine Kerberos, en majuscules")
    latest = max(e[4] for e in kept)
    reduced = b"\x05\x02" + b"".join(struct.pack(">i", len(e[0])) + e[0] for e in kept)
    return base64.b64encode(reduced).decode(), {"realm": realms.pop(), "principal": "/".join(kept[0][1]), "version": latest, "enctypes": sorted({AES[e[3]] for e in kept})}


class Acceptor:
    def __init__(self, keytab: str, realm: str, state_dir: Path):
        self.realm, self.path = realm, Path(state_dir) / "http.keytab"
        conf = Path(state_dir) / "krb5.conf"
        for path, content in ((self.path, base64.b64decode(keytab)), (conf, KRB5_CONF.encode())):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(content)
        os.environ["KRB5_CONFIG"] = str(conf)               # avant le premier appel à la bibliothèque

    def login(self, token: str) -> tuple:
        """(identifiant dans l'annuaire, réponse à rendre au navigateur). KerberosError si le ticket ne convient pas."""
        import gssapi
        try:
            raw = base64.b64decode(token, validate=True)
        except (binascii.Error, ValueError):
            raise KerberosError("jeton illisible") from None
        if len(raw) > MAX_TOKEN:
            raise KerberosError("jeton trop long")
        if raw.startswith(b"NTLMSSP"):
            raise KerberosError("le poste a présenté NTLM au lieu de Kerberos (hors du domaine, ou nom d'hôte sans SPN)")
        try:
            context = gssapi.SecurityContext(creds=gssapi.Credentials(usage="accept", store={"keytab": f"FILE:{self.path}"}), usage="accept")
            answer = context.step(raw)
            if not context.complete:
                raise KerberosError("échange incomplet")
            name = str(context.initiator_name)
        except gssapi.exceptions.GSSError as exc:
            raise KerberosError(" ".join(str(exc).split())[:300]) from None
        return self.account(name), base64.b64encode(answer or b"").decode()

    def account(self, principal: str) -> str:
        """« marie@CORP.EXEMPLE.FR » -> « marie ». Un autre domaine, même approuvé, est refusé : le même identifiant y désigne quelqu'un d'autre."""
        user, _, realm = principal.rpartition("@")
        if realm != self.realm or not user or re.search(r"[/\\@\x00-\x1f]", user) or len(user) > 256:
            raise KerberosError(f"identité refusée : {principal[:200]!r}")
        return fold(user)
