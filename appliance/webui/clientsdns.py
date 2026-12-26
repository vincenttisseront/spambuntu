"""Enregistrements DNS qui permettent à Outlook, Thunderbird et aux mobiles de trouver le nœud Boîtes, et leur contrôle.

Le nœud n'a pas dnspython (une mise à jour n'installe pas de paquet) : le petit client ci-dessous ne sait lire que A, AAAA,
CNAME et SRV. Les réponses viennent du réseau : tailles, sauts de compression et nombre d'enregistrements sont bornés.
"""
from __future__ import annotations

import ipaddress
import secrets
import socket
import struct
import time
from pathlib import Path

TYPES = {"A": 1, "CNAME": 5, "AAAA": 28, "SRV": 33}
TIMEOUT, TOTAL = 2.0, 12.0
MAX_ANSWERS, MAX_JUMPS = 64, 32
RESOLV_CONF = Path("/etc/resolv.conf")


class DnsError(Exception):
    """Pas de réponse exploitable : le point n'est pas vérifié, jamais déclaré absent."""


# --------------------------------------------------------------------------- client DNS

def encode_name(name: str) -> bytes:
    labels = name.encode("ascii").split(b".")
    if len(name) > 253 or any(not 1 <= len(label) <= 63 for label in labels):
        raise DnsError("Nom DNS invalide")
    return b"".join(bytes([len(label)]) + label for label in labels) + b"\0"


def read_name(data: bytes, at: int) -> tuple:
    """(nom, position suivante). Un pointeur ne peut que reculer ; le nombre de sauts est borné."""
    labels, end, jumps, size = [], None, 0, 0
    while True:
        length = data[at]
        if length & 0xC0 == 0xC0:
            target = (length & 0x3F) << 8 | data[at + 1]
            end = at + 2 if end is None else end
            jumps += 1
            if target >= at or jumps > MAX_JUMPS:
                raise ValueError("compression")
            at = target
        elif length & 0xC0:
            raise ValueError("étiquette")
        elif length == 0:
            return ".".join(labels), at + 1 if end is None else end
        else:
            label = data[at + 1:at + 1 + length]
            size += length + 1
            if len(label) != length or size > 255:
                raise ValueError("nom tronqué")
            labels.append("".join(chr(c) if 33 <= c < 127 else "?" for c in label).lower())
            at += 1 + length


def parse(data: bytes, ident: int, name: str, rtype: int) -> list:
    """Valeurs du type demandé. Les alias (CNAME) sont suivis par le résolveur : toute la section réponse compte."""
    try:
        number, flags, questions, answers, _, _ = struct.unpack_from(">6H", data)
        if number != ident or not flags & 0x8000 or questions != 1:
            raise DnsError("Réponse DNS inattendue")
        asked, at = read_name(data, 12)
        if asked != name or struct.unpack_from(">2H", data, at) != (rtype, 1):
            raise DnsError("Réponse DNS inattendue")
        at += 4
        if flags & 0x0F == 3:
            return []
        if flags & 0x0F:
            raise DnsError(f"Le serveur DNS a répondu par une erreur (code {flags & 0x0F})")
        out = []
        for _ in range(min(answers, MAX_ANSWERS)):
            _, at = read_name(data, at)
            kind, family, _, size = struct.unpack_from(">HHIH", data, at)
            at += 10
            if at + size > len(data):
                raise ValueError("donnée tronquée")
            if kind == rtype and family == 1:
                if rtype in (1, 28):
                    out.append(str(ipaddress.ip_address(data[at:at + size])))
                elif rtype == 5:
                    out.append(read_name(data, at)[0])
                else:
                    priority, weight, port = struct.unpack_from(">3H", data, at)
                    out.append(f"{priority} {weight} {port} {read_name(data, at + 6)[0]}")
            at += size
        return out
    except (IndexError, ValueError, struct.error):
        raise DnsError("Réponse DNS illisible") from None


def nameservers(path: Path = RESOLV_CONF) -> list:
    found = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        lines = []
    for line in lines:
        words = line.split()
        if len(words) > 1 and words[0] == "nameserver":
            try:
                found.append(str(ipaddress.ip_address(words[1])))
            except ValueError:
                continue
    return found[:2] or ["127.0.0.53"]


class Client:
    """Une instance par contrôle : réponses gardées, durée totale bornée."""

    def __init__(self, server: str = "", total: float = TOTAL):
        self.servers, self.deadline, self.cache = [server] if server else nameservers(), time.monotonic() + total, {}

    def __call__(self, name: str, rtype: str) -> list:
        key = (name.lower(), rtype)
        if key not in self.cache:
            try:
                self.cache[key] = self._ask(*key)
            except DnsError as exc:
                self.cache[key] = exc
        if isinstance(self.cache[key], DnsError):
            raise self.cache[key]
        return self.cache[key]

    def _ask(self, name: str, rtype: str) -> list:
        ident = secrets.randbelow(65536)
        query = struct.pack(">6H", ident, 0x0100, 1, 0, 0, 0) + encode_name(name) + struct.pack(">2H", TYPES[rtype], 1)
        for server in self.servers:
            if time.monotonic() > self.deadline:
                raise DnsError("Délai dépassé : relancez le contrôle")
            try:
                data = self._udp(server, query)
                if len(data) > 2 and data[2] & 0x02:                # réponse tronquée : la même question en TCP
                    data = self._tcp(server, query)
            except OSError:
                continue
            return parse(data, ident, name, TYPES[rtype])
        raise DnsError("Le serveur DNS ne répond pas")

    @staticmethod
    def _family(server: str) -> int:
        return socket.AF_INET6 if ":" in server else socket.AF_INET

    def _udp(self, server: str, query: bytes) -> bytes:
        with socket.socket(self._family(server), socket.SOCK_DGRAM) as s:
            s.settimeout(TIMEOUT)
            s.connect((server, 53))                                 # seules les réponses de ce serveur sont reçues
            s.send(query)
            return s.recv(4096)

    def _tcp(self, server: str, query: bytes) -> bytes:
        with socket.create_connection((server, 53), timeout=TIMEOUT) as s:
            s.sendall(struct.pack(">H", len(query)) + query)
            # Durée totale bornée, et pas seulement l'attente entre deux morceaux : un serveur qui répond octet par octet
            # retiendrait la console pendant des heures.
            deadline, data = time.monotonic() + TIMEOUT, b""
            while len(data) < 2 or len(data) < 2 + struct.unpack_from(">H", data)[0]:
                s.settimeout(max(deadline - time.monotonic(), 0.001))
                chunk = s.recv(65536) if time.monotonic() < deadline else b""
                if not chunk:
                    raise OSError("réponse incomplète")
                data += chunk
            return data[2:2 + struct.unpack_from(">H", data)[0]]


# --------------------------------------------------------------------------- enregistrements

def records(domain: str, hostname: str) -> list:
    """Ce qu'il faut publier. (clé, usage, nom, type, valeur, indispensable)."""
    def srv(service: str, port: int, weight: int = 1) -> tuple:
        return f"_{service}._tcp.{domain}", "SRV", f"0 {weight} {port} {hostname}"
    return [
        ("outlook", "Outlook : réglages du compte", *srv("autodiscover", 443), True),
        ("thunderbird", "Thunderbird : réglages du compte", f"autoconfig.{domain}", "CNAME", hostname, True),
        ("imaps", "Réception (IMAP)", *srv("imaps", 993), False),
        ("submissions", "Envoi (SMTP)", *srv("submissions", 465), False),
        ("caldavs", "Agendas (CalDAV)", *srv("caldavs", 443), False),
        ("carddavs", "Contacts (CardDAV)", *srv("carddavs", 443), False),
    ]


def _judge(rtype: str, value: str, hostname: str, name: str, lookup) -> tuple:
    """(niveau, texte, valeurs trouvées) d'un enregistrement."""
    found = lookup(name, rtype)
    if rtype == "SRV":
        port, target = value.split()[2:]
        if any(f.split()[2:] == [port, target] for f in found):
            return "ok", "Publié", found
        return ("error", "Publié avec une autre destination", found) if found else ("warn", "Absent", [])
    if hostname in found:
        return "ok", "Publié", found
    here = {a for t in ("A", "AAAA") for a in lookup(hostname, t)}
    there = [a for t in ("A", "AAAA") for a in lookup(name, t)]
    if there and here & set(there):
        return "ok", "Publié (même adresse IP que le nœud)", there
    if found or there:
        return "error", "Publié avec une autre destination", found or there
    return "warn", "Absent", []


def check(domain: str, hostname: str, lookup=None) -> dict:
    """Liste des enregistrements avec leur état, et remarques. Sans `lookup`, rien n'est interrogé."""
    rows, notes = [], []
    for key, usage, name, rtype, value, needed in records(domain, hostname):
        level, text, found = "off", "", []
        if lookup:
            try:
                level, text, found = _judge(rtype, value, hostname, name, lookup)
            except DnsError as exc:
                level, text = "off", f"Non vérifié : {exc}"
            if level == "warn" and not needed:
                level, text = "off", "Absent (facultatif)"
        rows.append({"key": key, "usage": usage, "name": name, "type": rtype, "value": value, "needed": needed, "level": level, "text": text,
                     "found": found if level == "error" else []})
    if lookup:
        try:
            if not [a for t in ("A", "AAAA") for a in lookup(hostname, t)]:
                notes.append(("error", f"{hostname} n'a pas d'adresse IP dans le DNS : aucun logiciel ne peut joindre le nœud."))
        except DnsError as exc:
            notes.append(("warn", f"{hostname} : {exc}"))
        try:
            # Outlook essaie « autodiscover.<domaine> » avant l'enregistrement SRV : un reste de l'ancien serveur l'emporterait.
            old = [a for t in ("A", "AAAA") for a in lookup(f"autodiscover.{domain}", t)]
            here = {a for t in ("A", "AAAA") for a in lookup(hostname, t)}
            if old and not here & set(old):
                notes.append(("error", f"autodiscover.{domain} mène à un autre serveur ({', '.join(old[:3])}). Outlook l'essaie en premier : "
                                       "supprimez cet enregistrement s'il date de l'ancien serveur."))
            elif old:
                notes.append(("warn", f"autodiscover.{domain} mène à ce nœud. Si le certificat ne couvre pas ce nom, Outlook affiche un "
                                      "avertissement : supprimez l'enregistrement, le SRV suffit."))
        except DnsError as exc:
            notes.append(("warn", f"autodiscover.{domain} : {exc}"))
    return {"rows": rows, "notes": notes}
