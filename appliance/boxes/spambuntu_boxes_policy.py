#!/usr/bin/env python3
"""Qui peut envoyer au nom de qui, et qui peut écrire à une liste : la règle, et le service que Postfix interroge.

Le service (spambuntu-boxes-policy.service, compte « spambuntu-partage ») tient deux sockets de Postfix, ouvertes par systemd :
  private/spambuntu-partage           table « expediteurs » (protocole socketmap) : comptes autorisés, en plus de son titulaire, à envoyer
                                      depuis une adresse. Lue par smtpd_sender_login_maps à chaque message, jamais gardée par Postfix : un
                                      membre retiré est refusé dès le message suivant, même dans une session déjà ouverte.
  private/spambuntu-partage-milter    milter : l'en-tête From d'un envoi authentifié doit appartenir au compte, une liste n'accepte que
                                      ses expéditeurs, et un envoi au nom d'un autre porte l'en-tête Sender.
                                      Quand la passerelle filtre aussi le courrier interne, il remplace une liste réservée par ses membres :
                                      partie telle quelle, elle reviendrait de la passerelle sans la preuve de qui a écrit.
Service arrêté : Postfix diffère (4xx), il n'accepte rien sans contrôle.

Il lit /etc/spambuntu-partage/policy.json, écrit par « spambuntu-boxes apply », à chaque modification. Les délégations accordées dans le webmail
sont lues dans la base au moment de l'envoi. Bibliothèque standard uniquement.
"""
from __future__ import annotations

import asyncio
import contextlib
import email.header
import json
import os
import re
import socket
import struct
import sys
import unicodedata
from pathlib import Path

POLICY_PATH = Path("/etc/spambuntu-partage/policy.json")
MAIN_CF = Path("/etc/postfix/main.cf")
FILTER_RE = re.compile(r"^spambuntu_internal_filter[ \t]*=[ \t]*\S", re.MULTILINE)       # posé par spambuntu-boxes-flow
EMPTY = {"accounts": [], "domains": [], "aliases": {}, "shared": {}, "lists": {}, "delegation": False}
ADDRESS_RE = re.compile(r"[a-z0-9_][a-z0-9_.-]{0,63}@[a-z0-9.-]{1,253}")
KEY_RE = re.compile(r"[a-z0-9_.+-]{1,64}@[a-z0-9.-]{1,253}")
# Dans un en-tête : tout ce qui touche l'arobase en fait partie. « direction&jean@ex.fr » n'est pas l'adresse de jean. Longueurs bornées : temps linéaire.
FOUND_RE = re.compile(r"[^\s<>()\[\],;:@?=]{1,64}@[a-z0-9.-]{1,253}")
WORD_RE = re.compile(r"=\?[^?\s]{1,40}\?[bq]\?[^?\s]*\?=", re.IGNORECASE)
MAX_PACKET = 1024 * 1024        # Postfix coupe les en-têtes bien avant
MAX_FROM = 8 * 1024             # un en-tête From ou Sender ; au-delà, refus
MAX_GAP = 200                   # espaces regardés entre un nom et son chevron
MAX_QUERIES = 8                 # interrogations simultanées de la base : elle sert d'abord le webmail
IDLE = 600                      # secondes : au-delà du plus long silence de Postfix entre deux commandes


class PolicyError(Exception):
    """Règles illisibles : rien n'est autorisé."""


def plain(address: str) -> str:
    """Adresse en minuscules, sans sous-adresse (jean+factures@)."""
    local, sep, domain = address.strip().strip("<>").lower().rpartition("@")
    return f"{local.partition('+')[0]}{sep}{domain}"


# --------------------------------------------------------------------------- règles

class Policy:
    """`delegates(titulaire)` : comptes auxquels cette personne a accordé, dans le webmail, l'envoi en son nom."""

    def __init__(self, data: dict, delegates=lambda owner: ()):
        self.data = {**EMPTY, **data}
        self.accounts, self.domains, self.delegates = set(self.data["accounts"]), set(self.data["domains"]), delegates

    def _boxes_of(self, sender: str) -> list:
        """L'adresse, et la boîte à laquelle elle mène si elle est l'alias d'une seule."""
        targets = self.data["aliases"].get(sender, [])
        return [sender, *(targets if len(targets) == 1 else [])]

    def owners(self, sender: str) -> set:
        """Comptes autorisés en plus du titulaire : membres d'une boîte partagée, délégués."""
        found = set()
        for box in self._boxes_of(sender):
            found.update(self.data["shared"].get(box, ()))
            if self.data["delegation"] and box in self.accounts:
                found.update(self.delegates(box))
        return found & self.accounts

    def may_send(self, login: str, sender: str) -> str | None:
        """« own », « shared » ou « delegate » ; None : refus."""
        login, sender = login.lower(), plain(sender)
        if login not in self.accounts:
            return None
        if sender == login or login in self.data["aliases"].get(sender, ()):
            return "own"
        for box in self._boxes_of(sender):
            if login in self.data["shared"].get(box, ()):
                return "shared"
        return "delegate" if login in self.owners(sender) else None

    def is_list(self, address: str) -> bool:
        return plain(address) in self.data["lists"]

    def may_post(self, address: str, login: str, sender: str) -> bool:
        """`login` : compte authentifié, « » pour un message venu d'ailleurs. L'expéditeur annoncé ne prouve rien sans authentification."""
        rule = self.data["lists"][plain(address)]
        if rule["senders"] == "all":
            return bool(sender)                 # un avis de non-remise n'a rien à faire dans une liste : personne n'écrit en son nom
        login = login.lower()
        if login not in self.accounts or not sender:
            return False
        who = {login} | ({plain(sender)} if self.may_send(login, sender) in ("own", "shared") else set())
        if rule["senders"] == "domain":
            return any(w.rpartition("@")[2] == plain(address).rpartition("@")[2] for w in who)
        return bool(who & set(rule["allowed"] if rule["senders"] == "chosen" else rule["members"]))


class Store:
    """Règles en vigueur, relues dès que le fichier change."""

    def __init__(self, path: Path = POLICY_PATH):
        self.path, self.mark, self.data = Path(path), None, None

    def read(self) -> dict:
        try:
            st = os.stat(self.path)
            mark = (st.st_ino, st.st_mtime_ns, st.st_size)
            if mark != self.mark:
                data = json.loads(self.path.read_text(encoding="utf-8"))
                if not isinstance(data, dict):
                    raise ValueError
                self.data, self.mark = data, mark
        except (OSError, ValueError, RecursionError) as exc:
            self.mark = None
            raise PolicyError(f"{self.path} illisible ({type(exc).__name__})") from None
        return self.data


def _outside_quotes(text: str) -> tuple:
    """Le texte sans les noms entre guillemets placés devant une adresse entre chevrons (« "Jean" <jean@…> »), en deux lectures : commentaires retirés, ou
    leur contenu gardé. Lu caractère par caractère : une expression régulière prendrait un guillemet fermant pour un ouvrant."""
    without, whole, i, depth, end = [], [], 0, 0, len(text)
    while i < end:
        c = text[i]
        if c == "\\":
            pass                                    # le caractère suivant n'ouvre ni ne ferme rien
        elif c == '"' and not depth:
            j = i + 1
            while j < end and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            if j < end:                             # sinon, guillemet jamais fermé : tout ce qui suit reste visible
                if not text[j + 1:j + 2 + MAX_GAP].lstrip().startswith("<"):
                    content = text[i + 1:j].replace("\\", "")
                    without.append(content)
                    whole.append(content)
                without.append("" if text[j + 1:j + 2] == "@" else " ")
                whole.append(without[-1])
                i = j + 1
                continue
        elif c in "()":
            depth = max(0, depth + (1 if c == "(" else -1))
            whole.append(" ")
        else:
            whole.append(c)
            if not depth:
                without.append(c)
        if c == "\\" and i + 1 < end:
            whole.append(text[i + 1])
            if not depth:
                without.append(text[i + 1])
            i += 1
        i += 1
    return "".join(without), "".join(whole)


def visible_addresses(value: str) -> set:
    """Adresses qu'un logiciel de messagerie peut prendre pour l'expéditeur : toutes, commentaires compris, sauf dans un nom entre guillemets. Un en-tête
    ambigu (« a@x <b@x> ») les donne toutes : chacune doit appartenir au compte. `value` : MAX_FROM caractères au plus."""
    texts = [value]
    with contextlib.suppress(Exception):            # mot encodé invalide : seul le texte brut est examiné
        decoded = str(email.header.make_header(email.header.decode_header(value)))
        texts = [WORD_RE.sub(" ", value), decoded]
    found = set()
    for text in texts:
        # Formes que des logiciels ramènent à l'adresse ordinaire : pleine chasse, point idéographique, caractères invisibles.
        text = unicodedata.normalize("NFKC", text).replace("\u3002", ".")
        text = "".join(c for c in text if unicodedata.category(c) != "Cf").lower()
        for part in _outside_quotes(text):
            part = re.sub(r" ?([@.]) ?", r"\1", " ".join(part.replace('"', "").split()))
            found.update(plain(a.strip("'").rstrip(".")) for a in FOUND_RE.findall(part))
    return found


# --------------------------------------------------------------------------- délégations

async def read_delegates(owner: str) -> set:
    """Le titulaire les accorde et les retire lui-même dans le webmail (Courrier, Délégation). Base arrêtée : aucune."""
    if not ADDRESS_RE.fullmatch(owner):
        return set()
    process = await asyncio.create_subprocess_exec(
        "psql", "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-d", "sogo", "-c", f"SELECT public.spambuntu_delegates('{owner}')",
        stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL, cwd="/", env={"PATH": "/usr/bin:/bin", "PGCONNECT_TIMEOUT": "3"})
    try:
        out, _ = await asyncio.wait_for(process.communicate(), 5)
    except (asyncio.TimeoutError, asyncio.CancelledError):
        with contextlib.suppress(ProcessLookupError):
            process.kill()
        await process.wait()
        return set()
    return {line for line in out.decode("utf-8", "replace").lower().split() if ADDRESS_RE.fullmatch(line)} if process.returncode == 0 else set()


class Service:
    def __init__(self, store: Store | None = None, delegates=read_delegates, log=lambda text: print(text, file=sys.stderr, flush=True), main_cf: Path = MAIN_CF):
        self.store, self.read_delegates, self.log, self.main_cf = store or Store(), delegates, log, main_cf
        self.queries = asyncio.Semaphore(MAX_QUERIES)

    def filtered(self) -> bool:
        """Les envois passent-ils tous par la passerelle ? Illisible : OSError, l'envoi est différé."""
        return bool(FILTER_RE.search(self.main_cf.read_text(encoding="utf-8", errors="replace")))

    async def policy(self, *addresses: str) -> Policy:
        """Règles du moment, avec les délégations qui concernent ces adresses."""
        data = self.store.read()
        found, probe = {}, Policy(data)
        if probe.data["delegation"]:
            for box in {b for a in addresses for b in probe._boxes_of(plain(a))} & probe.accounts:
                async with self.queries:
                    found[box] = await self.read_delegates(box)
        return Policy(data, lambda owner: found.get(owner, ()))

    # ------------------------------------------------------------------ socketmap

    async def lookup(self, request: bytes) -> bytes:
        name, _, key = request.decode("utf-8", "replace").partition(" ")
        address = key.lower()
        if name != "expediteurs" or not KEY_RE.fullmatch(address):
            return b"NOTFOUND "
        try:
            found = (await self.policy(address)).owners(address)
        except (PolicyError, OSError) as exc:
            self.log(f"Expéditeurs : {exc}")
            return b"TEMP partage indisponible"
        return b"OK " + ",".join(sorted(found)).encode() if found else b"NOTFOUND "

    async def senders(self, reader, writer) -> None:
        with contextlib.suppress(asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError, ValueError, asyncio.LimitOverrunError):
            while True:
                size = (await asyncio.wait_for(reader.readuntil(b":"), IDLE))[:-1]
                if not size.isdigit() or len(size) > 5:
                    break
                body = await asyncio.wait_for(reader.readexactly(int(size) + 1), 30)
                if body[-1:] != b",":
                    break
                answer = await self.lookup(body[:-1])
                writer.write(b"%d:%s," % (len(answer), answer))
                await writer.drain()
        writer.close()

    # ------------------------------------------------------------------ milter

    async def milter(self, reader, writer) -> None:
        with contextlib.suppress(asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
            session = Session(self)
            while True:
                size = struct.unpack("!I", await asyncio.wait_for(reader.readexactly(4), IDLE))[0]
                if not 1 <= size <= MAX_PACKET:
                    break
                packet = await asyncio.wait_for(reader.readexactly(size), 60)
                if packet[:1] == b"Q":
                    break
                try:
                    answers = await session.handle(packet[:1], packet[1:])
                except (PolicyError, OSError, ValueError, IndexError, struct.error) as exc:
                    self.log(f"Contrôle des envois : {exc}")
                    answers = [] if packet[:1] in (b"D", b"A", b"K") else [reply("451 4.7.1 Contrôle des envois indisponible, réessayez")]
                for answer in answers:
                    writer.write(struct.pack("!I", len(answer)) + answer)
                await writer.drain()
        writer.close()


def reply(text: str) -> bytes:
    """Réponse SMTP : ASCII seulement."""
    table = str.maketrans("àâçéèêëîïôùûüÀÉÈÊ«»’", "aaceeeeiiouuuAEEE\"\"'")
    return b"y" + text.translate(table).encode("ascii", "replace").replace(b"%", b"%%") + b"\0"


def strings(data: bytes) -> list:
    return [part.decode("utf-8", "replace") for part in data.split(b"\0")[:-1]]


CONTINUE = b"c"
# Actions demandées à Postfix : ajouter et modifier des en-têtes, ajouter et retirer des destinataires. Étapes inutiles : corps, HELO, DATA, commandes inconnues.
ACTIONS, SKIPPED = 0x01 | 0x04 | 0x08 | 0x10, 0x02 | 0x10 | 0x100 | 0x200


class Session:
    """Une connexion SMTP vue par le milter, protocole version 6."""

    def __init__(self, service: Service):
        self.service, self.login, self.client = service, "", ""
        self.reset()

    def reset(self) -> None:
        self.sender, self.sent_from, self.senders, self.lists, self.broken = "", [], [], [], False

    async def handle(self, command: bytes, data: bytes) -> list:
        if command == b"O":
            version, actions, steps = struct.unpack("!III", data[:12])
            if actions & ACTIONS != ACTIONS:
                raise ValueError("version de Postfix non prise en charge")
            return [b"O" + struct.pack("!III", min(version, 6), ACTIONS, steps & SKIPPED)]
        if command == b"D":
            values = strings(data[1:])
            macros = dict(zip(values[::2], values[1::2]))
            if data[:1] == b"M":                    # à chaque message : la session peut avoir commencé sans authentification
                self.login = macros.get("{auth_authen}", "").lower()
            return []
        if command == b"C":
            values = data.split(b"\0", 1)
            self.client = values[1][3:].split(b"\0")[0].decode("ascii", "replace") if len(values) > 1 and values[1][:1] in (b"4", b"6") else ""
            return [CONTINUE]
        if command in (b"A", b"K"):
            self.reset()
            return []
        if command == b"M":
            self.reset()
            self.sender = strings(data)[0].strip("<> ").lower()
            # Sans expéditeur : accusés de lecture. L'en-tête From est contrôlé plus loin.
            if self.login and self.sender and not (await self.service.policy(self.sender)).may_send(self.login, self.sender):
                return [self.refused(self.sender, "550 5.7.1 Ce compte ne peut pas envoyer depuis cette adresse")]
            return [CONTINUE]
        if command == b"R":
            return [await self.recipient(strings(data)[0].strip("<> "))]
        if command == b"L":
            name, value = (strings(data) + ["", ""])[:2]
            name = name.strip().lower()             # « From : » est encore un en-tête From pour un logiciel de messagerie
            if self.login:
                kept = {"from": self.sent_from, "sender": self.senders}.get(name, ())
                if name in ("from", "sender") and (len(value) > MAX_FROM or len(kept) >= 10):
                    self.broken = True
                elif name in ("from", "sender"):
                    kept.append(value)
            return [CONTINUE]
        if command == b"E":
            answers = await self.finish() if self.login else [CONTINUE]
            self.reset()
            return answers
        return [CONTINUE]

    def refused(self, what: str, text: str) -> bytes:
        self.service.log(f"Refus : {self.login or 'sans authentification'} [{self.client}], {what[:200]!r} : {text}")
        return reply(text)

    async def recipient(self, address: str) -> bytes:
        policy = Policy(self.service.store.read())
        # Formes que Postfix pourrait réécrire en une adresse de liste (« domaine!liste », « liste%domaine »). Les listes n'ont pas d'autre nom.
        if re.search(r'[!%"\\\s]|@.*@', address) and any(d in address.lower() for d in policy.domains):
            return self.refused(address, "550 5.1.3 Adresse refusée")
        # La base n'est interrogée que s'il le faut : un message peut avoir mille destinataires.
        if not policy.is_list(address) or (await self.service.policy(*([self.sender] if self.login else []))).may_post(address, self.login, self.sender):
            if self.login and policy.is_list(address) and policy.data["lists"][plain(address)]["senders"] != "all":
                self.lists.append(address)
            return CONTINUE
        if not self.login and self.client and self.client != "::1" and not self.client.startswith("127."):     # le pare-feu n'y laisse que la passerelle
            # Refuser ferait envoyer par la passerelle un avis de non-remise à un expéditeur souvent usurpé : la liste écartera le message.
            self.service.log(f"Écarté : {self.sender[:200]!r} n'écrit pas à {plain(address)} depuis l'extérieur")
            return CONTINUE
        return self.refused(address, "550 5.7.1 Vous n'avez pas le droit d'écrire à cette liste")

    async def finish(self) -> list:
        if self.broken:
            return [self.refused("en-têtes", "550 5.7.1 En-têtes mal formés")]
        if len(self.sent_from) > 1:
            return [self.refused("From", "550 5.7.1 En-tête From refusé")]
        behalf, shown = None, visible_addresses(self.sent_from[0]) if self.sent_from else set()
        if self.sent_from and not shown:            # rien qu'un nom : il pourrait être celui de n'importe qui
            return [self.refused("From", "550 5.7.1 En-tête From sans adresse")]
        for address in sorted(shown):
            if address.rpartition("@")[2] not in self.service.store.read().get("domains", ()):
                continue                            # adresse d'ailleurs : la passerelle et DMARC s'en occupent
            right = (await self.service.policy(address)).may_send(self.login, address)
            if not right:
                return [self.refused(address, "550 5.7.1 L'expéditeur affiché n'appartient pas à ce compte")]
            behalf = address if right == "delegate" else behalf
        if behalf is None and self.sender and (await self.service.policy(self.sender)).may_send(self.login, self.sender) == "delegate":
            behalf = self.sender
        answers = []
        if behalf:
            self.service.log(f"Envoi de {self.login} au nom de {behalf}")
            value = f"<{self.login}>"
            if [s.strip() for s in self.senders] != [value]:
                for index in range(len(self.senders), 0, -1):       # valeur vide : en-tête retiré
                    answers.append(b"m" + struct.pack("!I", index) + b"Sender\0\0")
                answers.append(b"hSender\0" + value.encode() + b"\0")
        elif self.senders:                          # affiché à côté de l'expéditeur (« X de la part de Y »)
            domains = self.service.store.read().get("domains", ())
            for address in sorted(set().union(*map(visible_addresses, self.senders))):
                if address.rpartition("@")[2] in domains and not (await self.service.policy(address)).may_send(self.login, address):
                    return [self.refused(address, "550 5.7.1 L'en-tête Sender n'appartient pas à ce compte")]
        return [*answers, *self.expand(), CONTINUE]

    def expand(self) -> list:
        """Listes réservées, remplacées par leurs membres quand la passerelle filtre le courrier interne. Le droit d'écrire vient d'être vérifié."""
        if not self.lists or not self.service.filtered():
            return []
        rules, members = Policy(self.service.store.read()).data["lists"], []
        for address in self.lists:
            members += rules.get(plain(address), {"members": []})["members"]
        members = list(dict.fromkeys(m for m in members if ADDRESS_RE.fullmatch(m)))
        if not members:                             # tel quel : la distribution de la liste s'en explique
            return []
        self.service.log(f"Envoi de {self.login} à {', '.join(sorted(set(map(plain, self.lists))))[:200]} : {len(members)} membre(s), par la passerelle")
        return [*(b"-<" + a.encode() + b">\0" for a in dict.fromkeys(self.lists)), *(b"+<" + m.encode() + b">\0" for m in members)]


# --------------------------------------------------------------------------- démarrage

def inherited() -> dict:
    """Sockets ouvertes par systemd, reconnues à leur nom de fichier."""
    if os.environ.get("LISTEN_PID") != str(os.getpid()):
        raise SystemExit("Ce service est lancé par systemd (spambuntu-boxes-policy.socket)")
    found = [socket.socket(fileno=3 + i) for i in range(int(os.environ.get("LISTEN_FDS", "0")))]
    return {"milter" if s.getsockname().endswith("-milter") else "expediteurs": s for s in found}


async def serve(sockets: dict, service: Service) -> None:
    handlers = {"expediteurs": service.senders, "milter": service.milter}
    # Python 3.13 et plus voudraient supprimer eux-mêmes le socket, qui appartient à systemd dans un dossier fermé à ce compte.
    kept = {"cleanup_socket": False} if sys.version_info >= (3, 13) else {}
    servers = [await asyncio.start_unix_server(handlers[name], sock=sock, limit=MAX_PACKET, **kept) for name, sock in sockets.items() if name in handlers]
    if len(servers) != len(handlers):
        raise SystemExit("Sockets manquantes (spambuntu-boxes-policy.socket)")
    await asyncio.gather(*(server.serve_forever() for server in servers))


def main() -> int:
    asyncio.run(serve(inherited(), Service()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
