"""Configuration des mobiles d'un compte : profil iPhone/iPad (.mobileconfig), lien signé, QR code, réglages Android.

Aucun mot de passe n'entre ici : ni dans le profil (le téléphone le demande), ni dans le lien, ni dans le QR code.
Le lien est ouvert par un téléphone sans session : il ne porte qu'une adresse signée, valable LINK_TTL secondes, et ne
donne que des noms de serveurs et de ports. Le profil est rendu au moment de l'ouverture, jamais stocké.
"""
from __future__ import annotations

import hashlib
import plistlib
import subprocess
import uuid
from pathlib import Path

from itsdangerous import BadData, URLSafeTimedSerializer

try:
    import segno                # paquet python3-segno
except ImportError:             # un paquet manquant ne doit pas empêcher la console de démarrer : lien sans QR code
    segno = None

LINK_TTL = 15 * 60
PROFILE_TYPE = "application/x-apple-aspen-config"
IMAP_PORT, SMTP_PORT, DAV_PORT = 993, 465, 443
CERTIFICATES = (("mail.crt", "la messagerie"), ("console.crt", "la console"))


# --------------------------------------------------------------------------- lien signé

def _signer(secret: str) -> URLSafeTimedSerializer:
    # Le sel sépare ces jetons des cookies de session, signés avec la même clé.
    return URLSafeTimedSerializer(secret, salt="spambuntu-profil-mobile-v1",
                                  signer_kwargs={"key_derivation": "hmac", "digest_method": hashlib.sha256})


def make_token(secret: str, address: str) -> str:
    return _signer(secret).dumps(address)


def read_token(secret: str, token: str) -> str | None:
    """Adresse portée par le jeton, None s'il est falsifié ou expiré."""
    try:
        address = _signer(secret).loads(token, max_age=LINK_TTL)
    except BadData:
        return None
    return address if isinstance(address, str) else None


def allowed_account(cfg: dict, address: str | None) -> dict | None:
    """Compte pour lequel un profil peut être délivré : il existe, il est actif et le nœud a un nom d'hôte."""
    if not cfg["hostname"] or address is None:
        return None
    return next((a for a in cfg["accounts"] if a["address"] == address and a["enabled"]), None)


# --------------------------------------------------------------------------- réglages et profil

def dav_path(address: str) -> str:
    return f"/SOGo/dav/{address}/"


def profile(hostname: str, address: str, name: str = "") -> bytes:
    """Profil de configuration Apple. Les identifiants sont stables : réinstaller le profil remplace le précédent."""
    def ident(kind: str) -> dict:
        uid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{kind}/{address}/{hostname}"))
        return {"PayloadIdentifier": f"spambuntu.{kind}.{uid}", "PayloadUUID": uid.upper(), "PayloadVersion": 1}

    def dav(prefix: str, kind: str, label: str) -> dict:
        return {**ident(kind), "PayloadType": f"com.apple.{kind}.account", "PayloadDisplayName": label,
                f"{prefix}AccountDescription": f"{label} {address}", f"{prefix}HostName": hostname, f"{prefix}Port": DAV_PORT,
                f"{prefix}UseSSL": True, f"{prefix}Username": address, f"{prefix}PrincipalURL": dav_path(address)}

    def server(prefix: str, port: int) -> dict:
        return {f"{prefix}MailServerAuthentication": "EmailAuthPassword", f"{prefix}MailServerHostName": hostname,
                f"{prefix}MailServerPortNumber": port, f"{prefix}MailServerUseSSL": True, f"{prefix}MailServerUsername": address}

    mail = {**ident("mail"), "PayloadType": "com.apple.mail.managed", "PayloadDisplayName": "Courrier",
            "EmailAccountType": "EmailTypeIMAP", "EmailAccountDescription": address, "EmailAccountName": name or address,
            "EmailAddress": address, **server("Incoming", IMAP_PORT), **server("Outgoing", SMTP_PORT),
            "OutgoingPasswordSameAsIncomingPassword": True}
    return plistlib.dumps({
        **ident("profil"), "PayloadType": "Configuration", "PayloadDisplayName": f"Messagerie {address}",
        "PayloadDescription": "Courrier, agendas et contacts. Le mot de passe du compte est demandé pendant l'installation.",
        "PayloadOrganization": hostname, "PayloadRemovalDisallowed": False,
        "PayloadContent": [mail, dav("CalDAV", "caldav", "Agendas"), dav("CardDAV", "carddav", "Contacts")]})


# --------------------------------------------------------------------------- affichage

def qr_svg(text: str) -> str | None:
    """QR code en SVG, sans style ni script (CSP). Fond blanc et marge de 4 modules compris : lisible en thème sombre."""
    if segno is None:
        return None
    return segno.make(text, error="m", micro=False).svg_inline(border=4, dark="#000", light="#fff", omitsize=True)


def untrusted_certificates(tls_dir: Path, hostname: str) -> list:
    """Services dont le certificat serait refusé par un téléphone : autorité inconnue de cette machine, nom différent
    ou date dépassée. Un certificat illisible est signalé aussi : l'absence d'avertissement doit être fiable."""
    refused = []
    for filename, label in CERTIFICATES:
        path = str(tls_dir / filename)
        try:
            ok = subprocess.run(["openssl", "verify", "-purpose", "sslserver", "-verify_hostname", hostname,
                                 "-untrusted", path, path], capture_output=True, timeout=5, check=False).returncode == 0
        except (OSError, subprocess.SubprocessError):
            ok = False
        if not ok:
            refused.append(label)
    return refused
