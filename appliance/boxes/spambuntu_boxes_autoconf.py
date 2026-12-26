#!/usr/bin/env python3
"""Autoconfiguration des logiciels de messagerie (nœud Boîtes) : Thunderbird (autoconfig) et Outlook (Autodiscover POX).

Service local derrière nginx, sur un socket Unix. Ces adresses sont publiques et sans session. Le programme tourne sous un
compte jetable et ne lit que `autoconfig.json` (nom d'hôte et domaines) : il ignore la liste des comptes, donc aucune réponse
ne peut dire si une adresse existe. Bibliothèque standard uniquement.

Outlook envoie du XML : sa taille et sa profondeur sont bornées, et toute déclaration DOCTYPE est refusée (ni entité, ni
fichier, ni adresse externe).
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import socketserver
import sys
import threading
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from xml.parsers import expat
from xml.sax.saxutils import escape

CONFIG = Path("/var/lib/spambuntu/boxes/clients/autoconfig.json")
SOCKET = Path("/run/spambuntu-boxes-autoconf/http.sock")
IMAP_PORT, SMTP_PORT, SUBMISSION_PORT = 993, 465, 587

MAX_BODY = 8 * 1024
MAX_DEPTH = 8
MAX_PARALLEL = 16
CONFIG_MAX = 4 * 1024 * 1024
TIMEOUT = 5

AUTODISCOVER = "/autodiscover/autodiscover.xml"
AUTOCONFIG = ("/mail/config-v1.1.xml", "/.well-known/autoconfig/mail/config-v1.1.xml")

REQUEST_NS = "http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006"
ANSWER_NS = "http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006"
OUTLOOK_NS = "http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a"

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DOMAIN_RE = re.compile(rf"{_LABEL}(?:\.{_LABEL})+")
ADDRESS_RE = re.compile(rf"[a-z0-9_][a-z0-9_.+-]{{0,63}}@({_LABEL}(?:\.{_LABEL})+)")


class Refused(Exception):
    """Demande mal formée."""


def domain_of(address: str) -> str:
    """Domaine d'une adresse bien formée, sinon « » (la partie locale n'est jamais comparée à quoi que ce soit)."""
    match = ADDRESS_RE.fullmatch(address.strip().lower()) if len(address) <= 320 else None
    return match.group(1) if match else ""


# --------------------------------------------------------------------------- demande d'Outlook

def read_request(body: bytes) -> tuple:
    """(adresse, schéma de réponse accepté) d'une demande Autodiscover. Lève Refused."""
    if not body or len(body) > MAX_BODY:
        raise Refused
    parser = expat.ParserCreate(namespace_separator=" ")
    path: list = []
    found = {"EMailAddress": "", "AcceptableResponseSchema": ""}

    def refuse(*_):
        raise Refused

    def start(name, _attributes):
        if len(path) >= MAX_DEPTH:
            raise Refused
        path.append(name)

    def text(data):
        namespace, _, name = path[-1].rpartition(" ")
        if namespace == REQUEST_NS and name in found and len(path) == 3:
            found[name] += data

    parser.StartDoctypeDeclHandler = refuse
    parser.EntityDeclHandler = refuse
    parser.ExternalEntityRefHandler = refuse
    parser.StartElementHandler = start
    parser.EndElementHandler = lambda _name: path.pop()
    parser.CharacterDataHandler = text
    try:
        parser.Parse(body, True)
    except (expat.ExpatError, ValueError, LookupError):      # LookupError : encodage annoncé inconnu
        raise Refused from None
    return found["EMailAddress"].strip(), found["AcceptableResponseSchema"].strip()


# --------------------------------------------------------------------------- réponses

def outlook_error(code: int, message: str) -> str:
    return (f'<?xml version="1.0" encoding="utf-8"?>\n<Autodiscover xmlns="{ANSWER_NS}"><Response><Error Time="00:00:00.0000000" Id="0">'
            f"<ErrorCode>{code}</ErrorCode><Message>{escape(message)}</Message><DebugData/></Error></Response></Autodiscover>\n")


def outlook_settings(hostname: str, address: str) -> str:
    """Comptes IMAP et SMTP. L'adresse est renvoyée telle que le client l'a donnée (en minuscules : SOGo l'exige)."""
    def protocol(kind: str, port: int, extra: str = "") -> str:
        return (f"<Protocol><Type>{kind}</Type><Server>{escape(hostname)}</Server><Port>{port}</Port><DomainRequired>off</DomainRequired>"
                f"<LoginName>{escape(address)}</LoginName><SPA>off</SPA><SSL>on</SSL><Encryption>SSL</Encryption>"
                f"<AuthRequired>on</AuthRequired>{extra}</Protocol>")
    return (f'<?xml version="1.0" encoding="utf-8"?>\n<Autodiscover xmlns="{ANSWER_NS}"><Response xmlns="{OUTLOOK_NS}">'
            f"<User><DisplayName>{escape(address)}</DisplayName></User><Account><AccountType>email</AccountType><Action>settings</Action>"
            + protocol("IMAP", IMAP_PORT) + protocol("SMTP", SMTP_PORT, "<UsePOPAuth>on</UsePOPAuth><SMTPLast>off</SMTPLast>")
            + "</Account></Response></Autodiscover>\n")


def autodiscover(config: dict, body: bytes) -> str:
    try:
        address, schema = read_request(body)
    except Refused:
        return outlook_error(600, "Invalid Request")
    if schema != OUTLOOK_NS:                                # téléphones (ActiveSync) : ce nœud ne le propose pas
        return outlook_error(601, "Requested schema version not supported")
    if domain_of(address) not in config["domains"]:
        return outlook_error(500, "The email address can't be found.")
    return outlook_settings(config["hostname"], address.lower())


def thunderbird(config: dict, domain: str) -> str:
    """Seul le domaine demandé figure dans la réponse : les autres domaines du nœud ne sont pas dévoilés."""
    host = escape(config["hostname"])

    def server(tag: str, kind: str, port: int, socket_type: str) -> str:
        return (f'    <{tag} type="{kind}">\n      <hostname>{host}</hostname>\n      <port>{port}</port>\n      <socketType>{socket_type}</socketType>\n'
                f"      <username>%EMAILADDRESS%</username>\n      <authentication>password-cleartext</authentication>\n    </{tag}>\n")
    return (f'<?xml version="1.0" encoding="UTF-8"?>\n<clientConfig version="1.1">\n  <emailProvider id="{host}">\n    <domain>{escape(domain)}</domain>\n'
            f"    <displayName>{escape(domain)}</displayName>\n    <displayShortName>{escape(domain)}</displayShortName>\n"
            + server("incomingServer", "imap", IMAP_PORT, "SSL") + server("outgoingServer", "smtp", SMTP_PORT, "SSL")
            + server("outgoingServer", "smtp", SUBMISSION_PORT, "STARTTLS") + "  </emailProvider>\n</clientConfig>\n")


def respond(config: dict | None, method: str, target: str, host: str, body: bytes, plain: bool) -> tuple:
    """(code, type, contenu, redirection). `plain` : demande arrivée sans TLS, qui n'obtient qu'une redirection."""
    missing = (404, "text/plain; charset=utf-8", "Introuvable\n", "")
    parts = urlsplit(target)
    path = parts.path.lower()
    if config is None or (path != AUTODISCOVER and path not in AUTOCONFIG):
        return missing
    if plain:           # le certificat ne couvre que le nom du nœud : c'est vers lui que l'on renvoie
        query = parse_qs(parts.query, max_num_fields=10).get("emailaddress", [""])[0] if path in AUTOCONFIG else ""
        domain = domain_of(query) or asked_domain(host)
        suffix = f"?emailaddress=courrier@{domain}" if path in AUTOCONFIG and domain else ""
        return 302, "text/plain; charset=utf-8", "", f"https://{config['hostname']}{path}{suffix}"
    if path == AUTODISCOVER:
        return 200, "text/xml; charset=utf-8", autodiscover(config, body if method == "POST" else b""), ""
    query = parse_qs(parts.query, max_num_fields=10).get("emailaddress", [""])[0]
    domain = domain_of(query) or asked_domain(host)
    if method == "POST" or domain not in config["domains"]:
        return missing
    return 200, "text/xml; charset=utf-8", thunderbird(config, domain), ""


def asked_domain(host: str) -> str:
    """« autoconfig.exemple.fr » demande le domaine « exemple.fr »."""
    name = host.lower().removeprefix("autoconfig.")
    return name if len(name) <= 253 and DOMAIN_RE.fullmatch(name) else ""


# --------------------------------------------------------------------------- service

class Settings:
    """Réglages publiés par root, relus quand le fichier change. None : fonction désactivée."""

    def __init__(self, path: Path = CONFIG):
        self.path, self._stamp, self._value, self._lock = path, None, None, threading.Lock()

    def get(self) -> dict | None:
        with self._lock:
            try:
                st = self.path.stat()
                stamp = (st.st_ino, st.st_mtime_ns, st.st_size)
                if stamp != self._stamp:
                    self._stamp, self._value = stamp, self._read()
            except OSError:
                self._stamp, self._value = None, None
            return self._value

    def _read(self) -> dict | None:
        with open(self.path, encoding="utf-8") as fh:
            text = fh.read(CONFIG_MAX + 1)
        try:
            raw = json.loads(text)
            hostname, domains = raw["hostname"], raw["domains"]
            if not isinstance(hostname, str) or not DOMAIN_RE.fullmatch(hostname):
                return None
            return {"hostname": hostname, "domains": frozenset(d for d in domains if isinstance(d, str))}
        except (ValueError, KeyError, TypeError):
            return None


class Handler(BaseHTTPRequestHandler):
    timeout = TIMEOUT
    server_version, sys_version = "Spambuntu", ""
    settings = Settings()

    def _answer(self) -> None:
        length = self.headers.get("Content-Length", "0")
        if not re.fullmatch(r"\d{1,6}", length) or int(length) > MAX_BODY or self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            return self._send(413, "text/plain; charset=utf-8", "Demande trop longue\n")
        body = self.rfile.read(int(length))
        host = re.sub(r":\d{1,5}$", "", self.headers.get("Host", ""))
        try:
            answer = respond(self.settings.get(), self.command, self.path[:2048], host, body, self.headers.get("X-Spambuntu-Plain") == "1")
        except ValueError:                                  # adresse mal formée (urlsplit, parse_qs)
            answer = (404, "text/plain; charset=utf-8", "Introuvable\n", "")
        return self._send(*answer)

    def _send(self, code: int, kind: str, text: str, location: str = "") -> None:
        data = text.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        if location:
            self.send_header("Location", location)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = do_POST = do_HEAD = _answer

    def address_string(self) -> str:                        # socket Unix : pas d'adresse
        return "nginx"

    def log_message(self, *_args) -> None:                  # nginx tient déjà le journal d'accès
        pass


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, *args, **kw):
        self.slots = threading.BoundedSemaphore(MAX_PARALLEL)
        super().__init__(*args, **kw)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):          # débordé : nginx répond à la place
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):        # client parti, délai dépassé : sans importance
        if not isinstance(sys.exc_info()[1], OSError):
            super().handle_error(request, client_address)


def main() -> int:
    with contextlib.suppress(FileNotFoundError):
        SOCKET.unlink()
    with Server(str(SOCKET), Handler) as server:
        os.chmod(SOCKET, 0o666)                             # nginx (www-data) s'y connecte ; le contenu est public
        server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
