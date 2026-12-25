"""Jetons signés des liens personnels (portail utilisateur, résumé de quarantaine, contrôle des liens au clic).

Un jeton transporte des champs lisibles mais infalsifiables : `charge.signature`, HMAC-SHA256 tronqué à 128 bits, avec
une clé dérivée par usage (« scope ») de la clé du portail. Un jeton d'un usage n'est jamais valable pour un autre.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import time
from pathlib import Path

KEY_PATH = Path("/etc/spambuntu-portal/portal.key")
SEPARATOR = "\x1f"


class TokenError(Exception):
    """Jeton invalide ou expiré (message affichable)."""


def load_key(path: Path = KEY_PATH) -> bytes:
    try:
        key = bytes.fromhex(Path(path).read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        raise TokenError("Clé du portail illisible") from None
    if len(key) < 32:
        raise TokenError("Clé du portail trop courte")
    return key


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _mac(key: bytes, scope: str, payload: str) -> bytes:
    derived = hmac.new(key, b"spambuntu-portal-v1|" + scope.encode(), hashlib.sha256).digest()
    return hmac.new(derived, payload.encode("ascii"), hashlib.sha256).digest()[:16]


def sign(key: bytes, scope: str, fields, ttl: int | None, now: float | None = None) -> str:
    """`ttl` en secondes ; None : sans expiration."""
    fields = [str(f) for f in fields]
    if any(SEPARATOR in f for f in fields):
        raise ValueError("séparateur interdit dans un champ")
    expires = 0 if ttl is None else int((now or time.time()) + ttl)
    payload = _b64(SEPARATOR.join([str(expires), *fields]).encode("utf-8"))
    return f"{payload}.{_b64(_mac(key, scope, payload))}"


def verify(key: bytes, scope: str, token: str, count: int, now: float | None = None) -> list:
    """Champs du jeton (exactement `count`), ou TokenError."""
    try:
        payload, signature = token.split(".")
        if not hmac.compare_digest(_unb64(signature), _mac(key, scope, payload)):
            raise ValueError
        expires, *fields = _unb64(payload).decode("utf-8").split(SEPARATOR)
        if len(fields) != count:
            raise ValueError
        expires = int(expires)
    except (ValueError, UnicodeError):
        raise TokenError("Ce lien n'est pas valide") from None
    if expires and expires < (now or time.time()):
        raise TokenError("Ce lien a expiré")
    return fields
