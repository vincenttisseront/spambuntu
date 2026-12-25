"""Remise d'un message par le service SMTP privé de Postfix (section « quarantine »), sans nouvelle analyse.

Le socket /var/spool/postfix/private/spambuntu-inject n'est accessible qu'à root et à Postfix : aucun compte de service
(console, portail, moteurs) ne peut s'en servir pour contourner le filtrage. Sert aux copies libérées pour un seul
destinataire, au résumé et aux avis : ils citent des objets de spam et seraient sinon retenus à leur tour.
"""
from __future__ import annotations

import re
import smtplib
import socket
from pathlib import Path

SOCKET = Path("/var/spool/postfix/private/spambuntu-inject")


class InjectError(Exception):
    """Remise impossible (message destiné à l'administrateur)."""


class _LocalSMTP(smtplib.SMTP):
    """Client SMTP sur un socket Unix."""

    def __init__(self, path: Path, timeout: float):
        self._path = str(path)
        super().__init__("localhost", 25, local_hostname="localhost", timeout=timeout)

    def _get_socket(self, host, port, timeout):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(self._path)
        except OSError:
            sock.close()
            raise
        return sock


def available(path: Path = SOCKET) -> bool:
    return Path(path).is_socket()


def crlf(data: bytes) -> bytes:
    return re.sub(rb"\r\n|\r|\n", b"\r\n", data)


def deliver(sender: str, recipients: list, data: bytes, path: Path = SOCKET, timeout: float = 60) -> None:
    """Dépose `data` dans la file de Postfix pour `recipients`. Tous les destinataires doivent être acceptés."""
    if not recipients:
        raise InjectError("Aucun destinataire")
    try:
        with _LocalSMTP(path, timeout) as smtp:
            smtp.ehlo()
            options = ["BODY=8BITMIME"] if smtp.has_extn("8bitmime") else []
            if any(ord(c) > 127 for c in sender + "".join(recipients)) and smtp.has_extn("smtputf8"):
                options.append("SMTPUTF8")
            code, reply = smtp.mail(sender, options)
            if code != 250:
                raise InjectError(f"Postfix refuse l'expéditeur : {code} {reply.decode('utf-8', 'replace')[:150]}")
            for rcpt in recipients:
                code, reply = smtp.rcpt(rcpt)
                if code not in (250, 251):
                    raise InjectError(f"Postfix refuse {rcpt} : {code} {reply.decode('utf-8', 'replace')[:150]}")
            code, reply = smtp.data(crlf(data))
            if code != 250:
                raise InjectError(f"Postfix refuse le message : {code} {reply.decode('utf-8', 'replace')[:150]}")
    except (OSError, smtplib.SMTPException) as exc:
        raise InjectError(f"Le service de remise de Postfix ne répond pas ({type(exc).__name__})") from None
