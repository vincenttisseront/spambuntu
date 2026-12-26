#!/usr/bin/env python3
"""Reprise du courrier d'un serveur IMAP, Exchange ou Microsoft 365 sur le nœud Boîtes ; import d'agendas (ICS) et de contacts (VCF).

  spambuntu-boxes-imap configure < JSON         serveur, comptes et identifiants (voir docs/migration-imap.md)
  spambuntu-boxes-imap plan   [--user A]        se connecte et compte, sans rien modifier d'un côté ni de l'autre
  spambuntu-boxes-imap import [--user A]        reprend le courrier ; relancer ne reprend que ce qui a changé (--mirror)
  spambuntu-boxes-imap status                   dernier rapport
  spambuntu-boxes-imap forget [--if-expired]    efface les identifiants
  spambuntu-boxes-imap files ADRESSE FICHIER…   importe des fichiers ICS ou VCF (--dry-run : compte seulement)

Serveur distant : hostile par hypothèse. TLS toujours vérifié ; dossiers ouverts en lecture seule (EXAMINE, BODY.PEEK) ; noms, nombres, tailles et
durées bornés ; aucun texte du serveur n'est repris dans un rapport.

Identifiants : gardés en mémoire (/run, root seul), jamais sur disque ni dans une sauvegarde, jamais réaffichés. Effacés à la fin de l'import,
au redémarrage, et au plus tard après trois jours.

Ce qui a été modifié sur le nœud n'est jamais écrasé (mêmes règles que la reprise de grommunio, spambuntu_boxes_migrate.py).
"""
from __future__ import annotations

import argparse
import base64
import calendar
import contextlib
import errno
import hashlib
import imaplib
import ipaddress
import json
import os
import pwd
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))        # « python3 -I » n'ajoute pas le dossier du script
import spambuntu_boxes as boxes  # noqa: E402
import spambuntu_boxes_agenda as agenda  # noqa: E402
import spambuntu_boxes_extract as extract  # noqa: E402
import spambuntu_boxes_identity as identity  # noqa: E402
import spambuntu_boxes_migrate as migrate  # noqa: E402
import spambuntu_boxes_sogo as sogo  # noqa: E402
from spambuntu_boxes_migrate import MigrationError  # noqa: E402

WORK = boxes.STATE_DIR / "imap"                     # root seul : réglages sans secret, état de chaque compte, fichiers déposés
SOURCE_NAME, DEPOSIT_NAME = "source.json", "depot.json"
STATUS_NAME = "imap-status.json"                    # dans STATE_DIR, lu par la console
SECRETS = Path("/run/spambuntu-boxes-imap/identifiants.json")
SECRETS_TTL = 3 * 86400
VMAIL = migrate.VMAIL
MODES = ("password", "master", "m365")
M365_HOST, M365_LOGIN, M365_SCOPE = "outlook.office365.com", "https://login.microsoftonline.com", "https://outlook.office365.com/.default"

MAX_ACCOUNTS, MAX_FOLDERS, MAX_MESSAGES = 5000, 2000, 2_000_000        # MAX_MESSAGES : par compte
MESSAGE_MAX = 160 * 2**20                           # Microsoft 365 s'arrête à 150 Mo
BATCH_BYTES, BATCH_COUNT, PART = 8 * 2**20, 50, 8 * 2**20
LISTING = 2000                                      # messages décrits par demande
CONTROL_BYTES, LISTING_BYTES = 4 * 2**20, 16 * 2**20
SOCKET_TIMEOUT, COMMAND_SECONDS = 60, 900
MIN_FREE = 1024 * 2**20
RETRIES = (5, 15, 30, 60)

TENANT_RE = re.compile(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}|" + boxes.DOMAIN_RE.pattern)
GUID_RE = re.compile(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
SPECIAL = {"\\sent": "Sent", "\\drafts": "Drafts", "\\trash": "Trash", "\\junk": "Junk", "\\archive": "Archive"}
VIRTUAL = {"\\all", "\\flagged", "\\important"}     # vues de messages rangés ailleurs (Gmail) : les reprendre doublerait tout
NAMES = {"Sent": ("sent", "sent items", "sent messages", "sent mail", "éléments envoyés", "envoyés", "messages envoyés", "gesendete elemente"),
         "Drafts": ("drafts", "brouillons", "entwürfe"),
         "Trash": ("trash", "deleted items", "deleted messages", "éléments supprimés", "corbeille", "messages supprimés", "gelöschte elemente"),
         "Junk": ("junk", "junk email", "junk e-mail", "spam", "courrier indésirable", "pourriel", "indésirables", "junk-e-mail"),
         "Archive": ("archive", "archives")}
BY_NAME = {alias: target for target, aliases in NAMES.items() for alias in aliases}
# Exchange montre aussi ses dossiers sans courrier : leur contenu en IMAP n'est pas exploitable.
NOT_MAIL = {"calendar", "calendrier", "contacts", "journal", "notes", "tasks", "tâches", "outbox", "boîte d'envoi", "sync issues", "problèmes de synchronisation",
            "rss feeds", "flux rss", "conversation history", "historique des conversations", "public folders", "dossiers publics"}


class SourceError(MigrationError):
    """Le serveur d'origine refuse, ment ou ne répond pas comme prévu (message destiné à l'administrateur)."""


class Refused(SourceError):
    """Inutile de réessayer : identifiants ou protocole."""


# --------------------------------------------------------------------------- réglages

def _text(value, what: str, limit: int = 320, empty: bool = False) -> str:
    if not isinstance(value, str) or len(value) > limit or not (value or empty) or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise MigrationError(f"{what} : valeur invalide")
    return value


def validate(raw) -> tuple:
    """(réglages sans secret, secrets) d'une demande. Tout est contrôlé ici, d'où qu'elle vienne."""
    if not isinstance(raw, dict):
        raise MigrationError("Demande invalide")
    mode = raw.get("mode")
    if mode not in MODES:
        raise MigrationError("Choisissez un mode de connexion")
    m365 = mode == "m365"
    host = M365_HOST if m365 else _text(raw.get("host", ""), "Nom du serveur", 253).strip().lower().rstrip(".")
    if not boxes.HOSTNAME_RE.fullmatch(host):
        raise MigrationError("Nom du serveur invalide")
    security = "tls" if m365 else raw.get("security", "tls")
    if security not in ("tls", "starttls"):
        raise MigrationError("Le chiffrement est obligatoire : TLS ou STARTTLS")
    port = 993 if m365 else raw.get("port") or (993 if security == "tls" else 143)
    if isinstance(port, str) and re.fullmatch(r"[0-9]{1,5}", port):
        port = int(port)
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise MigrationError("Port invalide")
    ca = "" if m365 else str(raw.get("ca") or "").strip()
    if ca:
        try:
            if len(ca) > 64 * 1024:
                raise ValueError
            ssl.create_default_context(cadata=ca)
        except (ValueError, ssl.SSLError):
            raise MigrationError("Certificat d'autorité illisible : format PEM attendu (-----BEGIN CERTIFICATE-----)") from None
    cfg = {"mode": mode, "host": host, "port": port, "security": security, "ca": ca, "accounts": [], "exclude": [],
           "create": raw.get("create") is True, "keep": raw.get("keep") is True}
    secrets = {"passwords": {}}
    if mode == "master":
        cfg["master_user"] = _text(raw.get("master_user", ""), "Compte administrateur")
        cfg["login"] = _text(raw.get("login") or "", "Forme de l'identifiant", 200, empty=True)
        if cfg["login"] and "{user}" not in cfg["login"] and "{local}" not in cfg["login"]:
            raise MigrationError("Forme de l'identifiant : elle doit contenir {user} ou {local}")
        secrets["master"] = _text(raw.get("master_password") or "", "Mot de passe administrateur", 1000, empty=True)
    elif m365:
        cfg["tenant"], cfg["client_id"] = str(raw.get("tenant", "")).strip(), str(raw.get("client_id", "")).strip()
        if not TENANT_RE.fullmatch(cfg["tenant"]) or not GUID_RE.fullmatch(cfg["client_id"]):
            raise MigrationError("Microsoft 365 : l'identifiant du locataire ou de l'application est invalide")
        secrets["client_secret"] = _text(raw.get("client_secret") or "", "Secret de l'application", 1000, empty=True)
    accounts, seen = raw.get("accounts"), set()
    if not isinstance(accounts, list) or not 1 <= len(accounts) <= MAX_ACCOUNTS:
        raise MigrationError("Indiquez au moins un compte à reprendre")
    for item in accounts:
        if not isinstance(item, dict):
            raise MigrationError("Compte invalide")
        user = _text(item.get("user", ""), "Identifiant d'origine").strip()
        address = str(item.get("address") or user).strip().lower()
        local, _, domain = address.partition("@")
        if not boxes.LOCAL_RE.fullmatch(local) or not boxes.DOMAIN_RE.fullmatch(domain):
            raise MigrationError(f"« {address[:100]} » n'est pas une adresse : indiquez celle du compte sur ce nœud après l'identifiant")
        if address in seen:
            raise MigrationError(f"{address} est la destination de deux comptes")
        seen.add(address)
        cfg["accounts"].append({"user": user, "address": address})
        if mode == "password" and item.get("password"):
            secrets["passwords"][user] = _text(item["password"], f"Mot de passe de {address}", 1000)
    exclude = raw.get("exclude") or []
    if not isinstance(exclude, list) or len(exclude) > 200:
        raise MigrationError("Dossiers à ignorer : liste invalide")
    cfg["exclude"] = [_text(e, "Dossier à ignorer", 300).strip().lower() for e in exclude]
    return cfg, secrets


def target_of(cfg: dict) -> str:
    """À qui les secrets sont envoyés. Si cela change, ils sont à ressaisir : jamais transmis à un autre serveur."""
    return hashlib.sha256(json.dumps([cfg.get(k) for k in ("mode", "host", "port", "security", "ca", "tenant", "client_id", "master_user")]).encode()).hexdigest()


class Vault:
    """Identifiants, en mémoire vive (/run)."""

    def __init__(self, path: Path = SECRETS):
        self.path = Path(path)

    def load(self, cfg: dict | None = None) -> dict:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        if data.get("expires", 0) < time.time():
            self.forget()
            return {}
        return data if cfg is None or data.get("target") == target_of(cfg) else {}

    def save(self, cfg: dict, secrets: dict) -> None:
        """Un secret laissé vide garde le précédent, si le serveur est resté le même."""
        old = self.load(cfg)
        users = {a["user"] for a in cfg["accounts"]}
        merged = {"passwords": {u: p for u, p in {**old.get("passwords", {}), **secrets["passwords"]}.items() if u in users}}
        for name in ("master", "client_secret"):
            if name in secrets:
                merged[name] = secrets[name] or old.get(name, "")
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.path.parent, 0o700)
        boxes.write_atomic(self.path, json.dumps({**merged, "target": target_of(cfg), "expires": int(time.time()) + SECRETS_TTL}), 0o600)

    def forget(self) -> None:
        self.path.unlink(missing_ok=True)

    def missing(self, cfg: dict) -> list:
        """Comptes dont le mot de passe manque ; [""] si c'est le secret commun."""
        have = self.load(cfg)
        if cfg["mode"] == "password":
            return [a["address"] for a in cfg["accounts"] if not have.get("passwords", {}).get(a["user"])]
        return [] if have.get("master" if cfg["mode"] == "master" else "client_secret") else [""]


# --------------------------------------------------------------------------- connexion

def allowed_address(text: str) -> bool:
    """Le nœud lui-même et les adresses sans machine derrière ne sont jamais un serveur à reprendre : la console ne doit pas pouvoir s'en servir pour
    parler aux services locaux."""
    ip = ipaddress.ip_address(text.split("%")[0])
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return not (ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local or own_address(ip))


def own_address(ip) -> bool:
    """Vrai si l'adresse est portée par ce nœud (réseau local, VPN) : le noyau n'accepte de s'y attacher que dans ce cas. En cas de doute, vrai."""
    try:
        with socket.socket(socket.AF_INET6 if ip.version == 6 else socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind((str(ip), 0))
    except OSError as exc:
        return exc.errno not in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT)
    return True


@contextlib.contextmanager
def deadline(cut):
    """Coupe la connexion d'un serveur qui répond au compte-gouttes : le délai du socket ne compte que le silence."""
    timer = threading.Timer(COMMAND_SECONDS, cut)
    timer.daemon = True
    timer.start()
    try:
        yield
    finally:
        timer.cancel()


class _Imap(imaplib.IMAP4):
    """imaplib, avec un plafond d'octets reçus par commande et TLS dès la connexion si demandé."""

    allowance = CONTROL_BYTES
    resolver = staticmethod(socket.getaddrinfo)
    permitted = staticmethod(allowed_address)

    def __init__(self, host: str, port: int, security: str, context: ssl.SSLContext):
        self.security, self.context = security, context
        with deadline(self._cut):
            super().__init__(host, port, SOCKET_TIMEOUT)

    def _cut(self) -> None:
        with contextlib.suppress(Exception):
            self.sock.shutdown(socket.SHUT_RDWR)

    def _create_socket(self, timeout):
        found = [info[4][0] for info in self.resolver(self.host, self.port, type=socket.SOCK_STREAM)]
        targets = [a for a in found if self.permitted(a)]
        if not targets:
            raise Refused("Adresse refusée : ce nom désigne ce nœud lui-même ou une adresse locale")
        error = None
        for address in targets:
            try:
                sock = socket.create_connection((address, self.port), timeout)
            except OSError as exc:
                error = exc
                continue
            if self.security == "tls":
                try:
                    return self.context.wrap_socket(sock, server_hostname=self.host)
                except BaseException:
                    sock.close()
                    raise
            return sock
        raise error

    def _spend(self, size: int) -> None:
        self.allowance -= size
        if self.allowance < 0:
            raise Refused("Le serveur d'origine envoie beaucoup plus de données qu'attendu : connexion coupée")

    def read(self, size):
        self._spend(size)                           # avant de lire : la taille annoncée ne réserve aucune mémoire
        return super().read(size)

    def readline(self):
        line = super().readline()
        self._spend(len(line))
        return line


def tls_context(ca: str) -> ssl.SSLContext:
    context = ssl.create_default_context(cadata=ca or None)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if ca:                                          # autorité interne choisie par l'administrateur : souvent sans toutes les extensions récentes
        context.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    return context


@dataclass
class Folder:
    raw: bytes                                      # nom envoyé au serveur
    parts: list                                     # nom lisible, niveau par niveau
    attributes: set
    dest: str = ""
    validity: int = 0
    messages: dict = field(default_factory=dict)    # uid -> (drapeaux, date, taille annoncée)
    refused: int = 0

    @property
    def key(self) -> str:
        return self.raw.decode("latin-1")

    @property
    def label(self) -> str:
        return "/".join(self.parts)[:200]


class Token:
    """Jeton d'application Microsoft 365 (OAuth 2.0, « client credentials »), renouvelé avant son échéance."""

    def __init__(self, tenant: str, client_id: str, secret: str, login: str = M365_LOGIN):
        self.url = f"{login}/{tenant}/oauth2/v2.0/token"
        self.form = {"client_id": client_id, "client_secret": secret, "scope": M365_SCOPE, "grant_type": "client_credentials"}
        self.value, self.until = "", 0.0

    def get(self) -> str:
        if time.time() < self.until:
            return self.value
        request = urllib.request.Request(self.url, urllib.parse.urlencode(self.form).encode(), {"Content-Type": "application/x-www-form-urlencoded"})
        try:
            with urllib.request.urlopen(request, timeout=30, context=ssl.create_default_context()) as answer:
                data = json.loads(answer.read(65536))
            self.value, life = data["access_token"], data["expires_in"]
            if not isinstance(self.value, str) or not re.fullmatch(r"[\x21-\x7e]{1,20000}", self.value):
                raise ValueError
            self.until = time.time() + max(60, int(life) - 300)
        except urllib.error.HTTPError as exc:
            code = re.search(rb"AADSTS[0-9]{4,8}", exc.read(65536))
            raise Refused("Microsoft refuse l'application" + (f" ({code[0].decode()})" if code else "")
                          + " : vérifiez le locataire, l'identifiant, le secret et le consentement de l'administrateur") from None
        except (OSError, ValueError, KeyError, TypeError):
            raise SourceError("Jeton Microsoft 365 impossible à obtenir : login.microsoftonline.com est-il joignable ?") from None
        return self.value


class Source:
    """Une boîte du serveur d'origine, en lecture seule."""

    factory = _Imap

    def __init__(self, cfg: dict, secrets: dict, user: str, token: Token | None = None):
        self.cfg, self.secrets, self.user, self.token, self.imap = cfg, secrets, user, token, None

    # échanges

    def _call(self, allowance: int, method, *args):
        """Une commande : octets et durée bornés. Le minuteur coupe la connexion d'un serveur qui répond au compte-gouttes."""
        imap = self.imap
        imap.allowance = allowance
        try:
            with deadline(imap._cut):
                return method(*args)
        except SourceError:
            self.close()
            raise
        except imaplib.IMAP4.abort:
            raise SourceError("La connexion au serveur d'origine a été interrompue") from None
        except (OSError, EOFError) as exc:
            raise SourceError(f"La connexion au serveur d'origine a été interrompue ({type(exc).__name__})") from None
        except (ValueError, IndexError, KeyError, TypeError, AttributeError, RecursionError):      # réponse que imaplib ne sait pas lire
            raise SourceError("Réponse incompréhensible du serveur d'origine") from None

    def _ok(self, answer, what: str):
        kind, data = answer
        if kind != "OK":
            raise SourceError(f"Le serveur d'origine refuse : {what}")
        return data

    def open(self) -> None:
        cfg = self.cfg
        context = tls_context(cfg["ca"])
        try:
            self.imap = self.factory(cfg["host"], cfg["port"], cfg["security"], context)
            if cfg["security"] == "starttls":
                self.imap.allowance = CONTROL_BYTES
                with deadline(self.imap._cut):
                    self.imap.starttls(context)
                self.imap.untagged_responses = {}       # reçu en clair, peut-être d'un autre que le serveur
        except ssl.SSLCertVerificationError as exc:
            reason = re.sub(r"[^A-Za-z0-9 .,'-]", "", str(exc.verify_message))[:120]
            raise Refused(f"Le certificat de {cfg['host']} n'est pas reconnu ({reason}). Utilisez le nom inscrit dans le certificat, ou fournissez celui de son "
                          "autorité") from None
        except ssl.SSLError:
            raise Refused(f"Pas de TLS 1.2 ou plus récent avec {cfg['host']} sur le port {cfg['port']}") from None
        except socket.gaierror:
            raise Refused(f"Nom de serveur introuvable : {cfg['host']}") from None
        except SourceError:
            raise
        except (OSError, EOFError, imaplib.IMAP4.error, ValueError, TypeError, IndexError, AttributeError):
            self.close()
            raise SourceError(f"{cfg['host']} ne répond pas en IMAP sur le port {cfg['port']}") from None
        try:
            self._call(CONTROL_BYTES, self._login)
            self._call(CONTROL_BYTES, self.imap._get_capabilities)      # souvent plus complètes une fois connecté
        except imaplib.IMAP4.error:                 # le texte du serveur n'est pas repris : il pourrait y glisser ce qu'il vient de recevoir
            self.close()
            raise Refused({"password": "Identifiant ou mot de passe refusé", "master": "Connexion refusée : compte administrateur, mot de passe ou forme de l'identifiant",
                           "m365": "Microsoft 365 refuse l'accès à cette boîte : autorisation IMAP.AccessAsApp, New-ServicePrincipal et Add-MailboxPermission sont "
                                   "nécessaires"}[cfg["mode"]]) from None

    def _login(self) -> None:
        cfg, imap, mode = self.cfg, self.imap, self.cfg["mode"]
        if mode == "m365":
            answers = [f"user={self.user}\x01auth=Bearer {self.token.get()}\x01\x01".encode()]
            imap.authenticate("XOAUTH2", lambda _: answers.pop() if answers else b"")
            return
        if mode == "password":
            identity, login, password = "", self.user, self.secrets["passwords"][self.user]
        else:
            password, login = self.secrets["master"], cfg["master_user"]
            identity = "" if cfg["login"] else self.user
            if cfg["login"]:
                login = cfg["login"].replace("{user}", self.user).replace("{local}", self.user.partition("@")[0]).replace("{master}", cfg["master_user"])
        if "AUTH=PLAIN" in imap.capabilities:
            imap.authenticate("PLAIN", lambda _: "\0".join((identity, login, password)).encode())
        elif identity:
            raise Refused("Ce serveur n'accepte pas AUTHENTICATE PLAIN : indiquez la forme de l'identifiant, par exemple {user}*{master}")
        elif "LOGINDISABLED" in imap.capabilities:
            raise Refused("Ce serveur n'accepte pas la connexion par mot de passe")
        else:
            quoted = [b'"' + v.encode().replace(b"\\", b"\\\\").replace(b'"', b'\\"') + b'"' for v in (login, password)]
            kind, _ = imap._simple_command("LOGIN", *quoted)
            if kind != "OK":
                raise imaplib.IMAP4.error("refus")
            imap.state = "AUTH"

    def close(self) -> None:
        imap, self.imap = self.imap, None
        if imap is not None:
            with contextlib.suppress(Exception):
                imap.shutdown()

    # lecture

    def folders(self) -> tuple:
        """(dossiers de courrier, notes). Les dossiers des autres (partages, dossiers publics) ne sont pas repris."""
        notes, foreign = [], self._foreign()
        with self._no():
            data = self._ok(self._call(CONTROL_BYTES, self.imap.list, '""', "*"), "la liste des dossiers")
        if len(data) > MAX_FOLDERS * 2:
            raise SourceError(f"Plus de {MAX_FOLDERS} dossiers annoncés par le serveur d'origine")
        found, seen = [], set()
        for item in data:
            parsed = parse_list(item)
            if parsed is None:
                continue
            attributes, delimiter, raw = parsed
            if raw in seen or attributes & {"\\noselect", "\\nonexistent"}:
                continue
            seen.add(raw)
            if any(raw.startswith(p) for p in foreign):
                notes.append(f"dossier partagé ou public non repris : {readable(raw)}")
                continue
            parts = [readable(p) for p in (raw.split(delimiter) if delimiter else [raw])]
            if not raw or len(raw) > 1000 or re.search(rb"[\x00-\x1f\x7f]", raw):
                notes.append("un dossier au nom illisible n'est pas repris")
                continue
            if attributes & VIRTUAL:
                notes.append(f"vue d'ensemble non reprise (messages déjà rangés ailleurs) : {'/'.join(parts)[:100]}")
                continue
            if "/".join(parts).lower() in self.cfg["exclude"] or parts[0].lower() in NOT_MAIL:
                notes.append(f"dossier ignoré : {'/'.join(parts)[:100]}")
                continue
            found.append(Folder(raw, parts, attributes))
        if len(found) > MAX_FOLDERS:
            raise SourceError(f"Plus de {MAX_FOLDERS} dossiers annoncés par le serveur d'origine")
        return found, notes[:50]

    @contextlib.contextmanager
    def _no(self):
        """Refus (NO) ou syntaxe refusée (BAD) d'une commande."""
        try:
            yield
        except imaplib.IMAP4.error:
            raise SourceError("Le serveur d'origine refuse une commande de lecture") from None

    def _foreign(self) -> list:
        """Préfixes des espaces « autres utilisateurs » et « partagés » (NAMESPACE)."""
        if "NAMESPACE" not in self.imap.capabilities:
            return []
        try:
            data = self._ok(self._call(CONTROL_BYTES, self.imap.namespace), "NAMESPACE")
        except (imaplib.IMAP4.error, SourceError):
            if self.imap is None:
                raise SourceError("La connexion au serveur d'origine a été interrompue") from None
            return []
        text = data[-1] if data and isinstance(data[-1], bytes) else b""
        groups = re.findall(rb'NIL|\((?:\((?:"(?:[^"\\]|\\.)*"|[^()"])*\))+\)', text[:20000])
        return [p for group in groups[1:3] for p in re.findall(rb'\("((?:[^"\\]|\\.)+)" ', group)]

    def examine(self, folder: Folder) -> int:
        quoted = b'"' + folder.raw.replace(b"\\", b"\\\\").replace(b'"', b'\\"') + b'"'
        with self._no():
            data = self._ok(self._call(CONTROL_BYTES, self.imap.select, quoted, True), f"l'ouverture de « {folder.label} »")
        folder.validity = plain_number(self.imap.response("UIDVALIDITY")[1])
        return plain_number(data)

    def survey(self, folder: Folder, room: int) -> None:
        """Décrit tous les messages d'un dossier."""
        count = self.examine(folder)
        if count > room:
            raise SourceError(f"Plus de {MAX_MESSAGES} messages annoncés pour ce compte")
        now = int(time.time())
        for start in range(1, count + 1, LISTING):
            with self._no():
                data = self._ok(self._call(LISTING_BYTES, self.imap.fetch, f"{start}:{min(count, start + LISTING - 1)}", "(UID FLAGS INTERNALDATE RFC822.SIZE)"),
                                "la liste des messages")
            for text, _ in groups_of(data):
                uid, size = number(rb"UID ([0-9]{1,10})\b", text), number(rb"RFC822\.SIZE ([0-9]{1,12})\b", text)
                if not uid or uid in folder.messages or len(folder.messages) >= count:
                    continue
                if size is None or size > MESSAGE_MAX:
                    folder.refused += 1
                    continue
                folder.messages[uid] = (flags_of(text), date_of(text, now), size)

    def bodies(self, folder: Folder, uids: list):
        """(uid, contenu) de chaque message, par lots ; un grand message arrive en morceaux. Un contenu absent n'est pas rendu."""
        batch, weight = [], 0
        for uid in [*uids, None]:
            size = folder.messages[uid][2] if uid else 0
            if batch and (uid is None or weight + size > BATCH_BYTES or len(batch) >= BATCH_COUNT):
                yield from self._batch(batch, weight)
                batch, weight = [], 0
            if uid and size > BATCH_BYTES:
                data = self._large(uid)
                if data:
                    yield uid, data
            elif uid:
                batch.append(uid)
                weight += size

    def _batch(self, uids: list, weight: int):
        # Exchange arrondit les tailles qu'il annonce : une marge, puis la coupure.
        with self._no():
            data = self._ok(self._call(weight * 2 + CONTROL_BYTES, self.imap.uid, "FETCH", ",".join(map(str, uids)), "(UID BODY.PEEK[])"), "la lecture d'un message")
        waiting = set(uids)
        for text, literal in groups_of(data):
            uid = number(rb"UID ([0-9]{1,10})\b", text)
            if uid in waiting and literal:
                waiting.discard(uid)
                yield uid, literal

    def _large(self, uid: int) -> bytes:
        out = bytearray()
        while len(out) <= MESSAGE_MAX:
            with self._no():
                data = self._ok(self._call(PART + CONTROL_BYTES, self.imap.uid, "FETCH", str(uid), f"(UID BODY.PEEK[]<{len(out)}.{PART}>)"), "la lecture d'un message")
            part = next((literal for text, literal in groups_of(data) if literal), b"")
            out += part
            if len(part) < PART:
                return bytes(out)
        return b""


def parse_list(item) -> tuple | None:
    """(attributs, séparateur, nom brut) d'une réponse LIST."""
    head, literal = item if isinstance(item, tuple) else (item, None)
    m = re.match(rb'\(([^()]{0,2000})\) (NIL|"(?:\\.|[^"\\])") (.*)', head if isinstance(head, bytes) else b"", re.S)
    if not m:
        return None
    raw = m[3]
    if literal is not None:
        raw = literal
    elif raw[:1] == b'"' and raw[-1:] == b'"' and len(raw) > 1:
        raw = re.sub(rb"\\(.)", rb"\1", raw[1:-1])
    return {a.lower().decode("latin-1") for a in m[1].split()}, b"" if m[2] == b"NIL" else m[2][1:-1][-1:], raw


def readable(raw: bytes) -> str:
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return "".join(c if c.isprintable() else " " for c in raw.decode("utf-8", "replace"))[:200]
    return "".join(c if c.isprintable() else " " for c in extract.utf7_decode(text))[:200]


def plain_number(data) -> int:
    """Nombre seul dans une réponse ; 0 s'il manque ou si le serveur envoie autre chose à sa place."""
    value = data[0] if data else None
    return int(value) if isinstance(value, bytes) and re.fullmatch(rb"[0-9]{1,10}", value) else 0


def groups_of(data: list) -> list:
    """[(texte de la réponse, premier contenu)] par message : le contenu n'est jamais mêlé au texte, il ne peut donc pas l'imiter."""
    groups = []
    for item in data or []:
        head, literal = item if isinstance(item, tuple) else (item, None)
        if not isinstance(head, bytes):
            continue
        if re.match(rb"[0-9]{1,10} \(", head):
            groups.append([[head], literal])
        elif groups:
            groups[-1][0].append(head)              # réunis à la fin : un serveur hostile peut en envoyer des millions
            groups[-1][1] = groups[-1][1] if groups[-1][1] is not None else literal
    return [[b" ".join(heads), literal] for heads, literal in groups]


def number(pattern: bytes, text: bytes) -> int | None:
    m = re.search(pattern, text)
    return int(m[1]) if m else None


def flags_of(text: bytes) -> str:
    m = re.search(rb"FLAGS \(([^()]*)\)", text)
    names = {f.lower() for f in m[1].split()} if m else set()
    letters = {b"\\draft": "D", b"\\flagged": "F", b"$forwarded": "P", b"\\answered": "R", b"\\seen": "S", b"\\deleted": "T"}
    return "".join(sorted(letters[n] for n in names if n in letters))


def date_of(text: bytes, now: int) -> int:
    """Date de réception ; une date absente, illisible ou à venir devient l'heure actuelle."""
    m = re.search(rb'INTERNALDATE "([ 0-9]?[0-9]-[A-Z][a-z]{2}-[0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2}) ([+-])([0-9]{2})([0-9]{2})"', text)
    try:
        moment = calendar.timegm(time.strptime(re.sub(r"[A-Z][a-z]{2}", lambda x: f"{MONTHS.index(x[0]) + 1:02d}", m[1].decode().strip()), "%d-%m-%Y %H:%M:%S"))
        moment -= (1 if m[2] == b"+" else -1) * (int(m[3]) * 3600 + int(m[4]) * 60)
    except (TypeError, ValueError, OverflowError):
        return now
    return moment if 0 < moment <= now + 86400 else now


MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


# --------------------------------------------------------------------------- dossiers de destination

def name_folders(folders: list, known: dict) -> None:
    """Choisit le dossier de chacun sur le nœud. `known` : choix des passages précédents, gardés même si l'arborescence a changé."""
    used = {v.lower() for v in migrate.ROLE_FOLDERS.values()} | {d.lower() for d in known.values()}
    taken = {d for d in known.values()}
    for folder in folders:                          # INBOX et dossiers standard d'abord
        if folder.key in known:
            folder.dest = known[folder.key]
            continue
        inside = folder.parts[1:] if folder.parts[0].upper() == "INBOX" and len(folder.parts) > 1 else folder.parts
        role = "INBOX" if [p.upper() for p in folder.parts] == ["INBOX"] else next((SPECIAL[a] for a in folder.attributes if a in SPECIAL), None)
        role = role or (BY_NAME.get(inside[0].lower()) if len(inside) == 1 else None)
        if role and role not in taken:
            folder.dest = role
            taken.add(role)
    tops = {}                                       # « Éléments envoyés/2024 » suit le dossier « Sent »
    for folder in folders:
        if folder.dest and folder.dest != "INBOX":
            tops["/".join(folder.parts).lower()] = folder.dest
    for folder in folders:
        if folder.dest:
            continue
        parts = folder.parts[1:] if folder.parts[0].upper() == "INBOX" and len(folder.parts) > 1 else folder.parts
        prefix = next(("/".join(folder.parts[:n]).lower() for n in range(len(folder.parts) - 1, 0, -1) if "/".join(folder.parts[:n]).lower() in tops), None)
        clean = [migrate.folder_component(p) for p in parts[:migrate.MAX_FOLDER_DEPTH]]
        base = "/".join(clean)
        if prefix is not None:
            base = tops[prefix] + "/" + "/".join(migrate.folder_component(p) for p in folder.parts[prefix.count("/") + 1:])
        if len(base.encode("utf-16-be")) * 4 // 3 > 200:        # nom de répertoire borné par le système de fichiers, une fois encodé
            base = base[:40].rstrip("/ ") + "~" + hashlib.sha256(folder.raw).hexdigest()[:12]
        name, n = base, 2
        while name.lower() in used:
            name, n = f"{base} ({n})", n + 1
        used.add(name.lower())
        folder.dest = name


# --------------------------------------------------------------------------- copie

class Copy:
    """Reprise d'un compte. L'état retient, pour chaque message d'origine, ce qui a été écrit ici : [nom, dossier, drapeaux, empreinte]."""

    def __init__(self, source: Source, mail: migrate.Mail, state: dict, save, mirror: bool, free=None):
        self.source, self.mail, self.state, self.save, self.mirror = source, mail, state, save, mirror
        self.free = free or (lambda: shutil.disk_usage(mail.vmail).free)
        self.count = {"added": 0, "updated": 0, "moved": 0, "removed": 0, "unchanged": 0, "kept": 0, "gone": 0, "failed": 0}
        self.written = 0

    def _untouched(self, known: list) -> bool:
        path = self.mail.listing(known[1]).get(known[0])
        return path is not None and migrate.flags_of(path) == known[2]

    def run(self, folders: list) -> dict:
        table = self.state.setdefault("folders", {})
        gone = self.state.setdefault("gone", [])
        for folder in folders:
            entry = table.setdefault(folder.key, {"validity": folder.validity, "dest": folder.dest, "seen": {}})
            self.mail.folder(folder.dest)
            if entry["validity"] != folder.validity:            # le serveur a renuméroté ce dossier : ses messages sont reconnus à leur contenu
                gone += entry["seen"].values()
                entry.update(validity=folder.validity, seen={})
            for uid in [u for u in entry["seen"] if int(u) not in folder.messages]:
                gone.append(entry["seen"].pop(uid))
        for key in [k for k in table if k not in {f.key for f in folders}]:
            gone += table.pop(key)["seen"].values()
        self.save()
        orphans: dict = {}
        for known in gone:
            orphans.setdefault(known[3], []).append(known)
        announced = sum(size for f in folders for uid, (_, _, size) in f.messages.items() if str(uid) not in table[f.key]["seen"])
        self.limit = announced * 1.2 + 50 * 2**20
        for folder in folders:
            self._folder(folder, table[folder.key]["seen"], orphans)
        self._leftovers(orphans)
        self.save()
        return self.count

    def _folder(self, folder: Folder, seen: dict, orphans: dict) -> None:
        todo = []
        for uid in sorted(folder.messages):
            known, flags = seen.get(str(uid)), folder.messages[uid][0]
            if known is None:
                todo.append(uid)
            elif not self._untouched(known):
                self.count["kept"] += 1                         # lu, déplacé ou supprimé sur le nœud : on n'y touche plus
            elif flags != known[2]:
                self.mail.set_flags(known[1], known[0], flags)
                known[2] = flags
                self.count["updated"] += 1
            else:
                self.count["unchanged"] += 1
        if not todo:
            return
        self.source.examine(folder)
        got = 0
        for uid, data in self.source.bodies(folder, todo):
            got += 1
            flags, date, _ = folder.messages[uid]
            digest = hashlib.sha256(data).hexdigest()[:32]
            seen[str(uid)] = self._place(folder, uid, data, flags, date, digest, orphans)
            if got % 200 == 0 or len(data) > BATCH_BYTES:
                self.save()
        self.count["failed"] += len(todo) - got
        self.save()

    def _place(self, folder: Folder, uid: int, data: bytes, flags: str, date: int, digest: str, orphans: dict) -> list:
        same, moved = orphans.get(digest), False
        if same:                                                # déplacé ou renuméroté à l'origine : pas un nouveau message
            known = next((k for k in same if k[1] == folder.dest), same[0])
            same.remove(known)
            if known[1] == folder.dest or not self._untouched(known):
                self.count["unchanged"] += 1
                return known
            self.mail.remove(known[1], known[0])
            self.count["moved"] += 1
            moved = True
        else:
            self.written += len(data)
            if self.written > self.limit:
                raise Refused("Le serveur d'origine envoie beaucoup plus de courrier qu'il n'en a annoncé : reprise de ce compte arrêtée")
            if self.free() < MIN_FREE + len(data):
                raise MigrationError("Moins de 1 Go libre pour les messages : reprise arrêtée")
        base = f"{date}.I{digest[:16]}U{uid}.spambuntu,S={len(data)}"
        if base not in self.mail.listing(folder.dest):          # passage interrompu avant l'écriture de l'état
            self.mail.write(folder.dest, base, data, flags, date)
            self.count["added"] += not moved
        return [base, folder.dest, flags, digest]

    def _leftovers(self, orphans: dict) -> None:
        """Messages disparus à l'origine : gardés ici, sauf « --mirror » et si personne n'y a touché."""
        rest = []
        for known in (k for items in orphans.values() for k in items):
            if self.mail.listing(known[1]).get(known[0]) is None:
                continue
            if self.mirror and self._untouched(known):
                self.mail.remove(known[1], known[0])
                self.count["removed"] += 1
            else:
                rest.append(known)
                self.count["gone"] += 1
        self.state["gone"] = rest


# --------------------------------------------------------------------------- orchestration

class Job:
    """Analyse ou import. Les accès au système sont injectables (tests)."""

    def __init__(self, state_dir: Path = boxes.STATE_DIR, conf: Path = boxes.CONF_PATH, vmail: Path = VMAIL, vault: Vault | None = None, run=migrate._run,
                 psql=sogo.psql, restore=migrate.restore_records, applier=None, owner: tuple | None = None, hasher=boxes.hash_password, sleep=time.sleep):
        self.state_dir, self.conf, self.vmail, self.vault = Path(state_dir), Path(conf), Path(vmail), vault or Vault()
        self.work = self.state_dir / WORK.name
        self.run, self.psql, self.restore, self.hasher, self.sleep = run, psql, restore, hasher, sleep
        self.applier, self.owner = applier or boxes.Applier(), owner
        self.status: dict = {}

    # réglages et état

    def configure(self, raw) -> dict:
        cfg, secrets = validate(raw)
        self.work.mkdir(mode=0o700, parents=True, exist_ok=True)
        boxes.write_atomic(self.work / SOURCE_NAME, json.dumps(cfg, ensure_ascii=False), 0o600)
        self.vault.save(cfg, secrets)
        return cfg

    def source(self) -> dict | None:
        try:
            return json.loads((self.work / SOURCE_NAME).read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            raise MigrationError("Réglages de reprise illisibles : enregistrez-les à nouveau") from None

    def _state_path(self, address: str) -> Path:
        return self.work / f"{address}.json"

    def load_state(self, address: str) -> dict:
        try:
            return json.loads(self._state_path(address).read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except (OSError, ValueError):
            raise MigrationError(f"État de reprise illisible : {self._state_path(address)} (déplacez-le pour repartir de zéro)") from None

    def save_state(self, address: str, state: dict) -> None:
        self.work.mkdir(mode=0o700, parents=True, exist_ok=True)
        boxes.write_atomic(self._state_path(address), json.dumps(state), 0o600)

    def save_status(self) -> None:
        boxes.write_atomic(self.state_dir / STATUS_NAME, json.dumps(self.status, ensure_ascii=False), 0o640, self.applier.group("spambuntu"))

    def repair_status(self) -> None:
        """Une reprise tuée (mémoire épuisée, machine éteinte) laisse « en cours » : la console refuserait toute nouvelle reprise."""
        path = self.state_dir / STATUS_NAME
        try:
            status = json.loads(path.read_text(encoding="utf-8"))
            if not status.get("running") or b"spambuntu_boxes_imap" in Path(f"/proc/{int(status['pid'])}/cmdline").read_bytes():
                return
        except (FileNotFoundError, ProcessLookupError, KeyError):
            if not path.is_file():
                return
        except (OSError, ValueError, TypeError, AttributeError):
            return
        self.status = {**status, "running": False, "ok": False, "message": "Reprise interrompue : relancez-la"}
        self.save_status()

    # comptes

    def in_service(self) -> dict:
        """Comptes en service, ceux de l'annuaire compris."""
        return {a["address"]: a for a in identity.load_effective(cfg=boxes.load_config(self.conf))["accounts"]}

    def survey(self, cfg: dict, secrets: dict, account: dict, token) -> tuple:
        """(source ouverte, dossiers décrits et nommés, notes)."""
        source = Source(cfg, secrets, account["user"], token)
        source.open()
        try:
            folders, notes = source.folders()
            known = self.load_state(account["address"]).get("sources", {}).get(self.origin(cfg, account), {}).get("folders", {})
            name_folders(folders, {k: v["dest"] for k, v in known.items()})
            total = 0
            for folder in folders:
                source.survey(folder, MAX_MESSAGES - total)
                total += len(folder.messages)
                if folder.refused:
                    notes.append(f"« {folder.label} » : {folder.refused} message(s) de plus de {MESSAGE_MAX // 2**20} Mo ou illisible(s), non repris")
            return source, folders, notes
        except BaseException:
            source.close()
            raise

    @staticmethod
    def origin(cfg: dict, account: dict) -> str:
        return f"{cfg['host']}|{account['user']}"

    def account_config(self, cfg: dict, secrets: dict, account: dict) -> dict:
        """Compte à créer. Le mot de passe d'origine, vérifié par la connexion, est repris s'il est assez long ; sinon le compte est verrouillé."""
        password, digest = secrets.get("passwords", {}).get(account["user"], ""), None
        if cfg["mode"] == "password":
            with contextlib.suppress(boxes.BoxesError):
                digest = self.hasher(password)
        return {"address": account["address"], "name": "", "password_hash": digest, "quota_kb": None, "status": "active"}

    def vmail_owner(self) -> tuple:
        if self.owner is not None:
            return self.owner
        if os.geteuid() != 0:
            return None, None
        entry = pwd.getpwnam("vmail")
        return entry.pw_uid, entry.pw_gid

    def _room(self, address: str, quota_mb: int, folders: list, state: dict) -> None:
        local, _, domain = address.partition("@")
        _, used = extract.present(self.vmail / domain / local, self.vmail_owner())
        seen = {(k, u) for k, v in state.get("folders", {}).items() for u in v["seen"]}
        needed = sum(m[2] for f in folders for u, m in f.messages.items() if (f.key, str(u)) not in seen)
        if used + needed > quota_mb * 2**20:
            raise MigrationError(f"Quota insuffisant ({quota_mb} Mo) : {(used + needed) // 2**20 + 1} Mo nécessaires. Une boîte pleine ne reçoit plus rien : augmentez-le")
        free = shutil.disk_usage(self.vmail).free
        if needed + MIN_FREE > free:
            raise MigrationError(f"Espace insuffisant : {needed // 2**20} Mo à importer, {free // 2**20} Mo libres")

    def one(self, action: str, cfg: dict, secrets: dict, account: dict, token, mirror: bool, known: dict) -> dict:
        address = account["address"]
        result = {"address": address, "user": account["user"], "exists": address in known}
        source, folders, notes = self.survey(cfg, secrets, account, token)
        try:
            size = sum(m[2] for f in folders for m in f.messages.values())
            result.update(messages=sum(len(f.messages) for f in folders), bytes=size, notes=notes,
                          folders=[{"source": f.label, "dest": f.dest, "messages": len(f.messages)} for f in folders if f.messages or f.dest != "INBOX"][:200])
            if action == "plan":
                if address not in known and not cfg["create"]:
                    notes.append("ce compte n'existe pas sur le nœud : créez-le, ou cochez la création des comptes absents")
                return result
            if address not in known:
                if not cfg["create"]:
                    raise MigrationError("Ce compte n'existe pas sur le nœud : créez-le, ou cochez la création des comptes absents")
                wanted = self.account_config(cfg, secrets, account)
                job = migrate.Migration(state_dir=self.state_dir, conf=self.conf, vmail=self.vmail, applier=self.applier)
                job.apply_accounts({"domains": [address.partition("@")[2]], "accounts": [wanted], "aliases": []}, {address: size})
                known.update(self.in_service())
                if address not in known:
                    raise MigrationError("Compte impossible à créer : un alias porte peut-être cette adresse")
                result["created"] = True
                if not wanted["password_hash"]:
                    notes.append("compte créé verrouillé : définissez son mot de passe dans la page Comptes")
            state = self.load_state(address)
            mine = state.setdefault("sources", {}).setdefault(self.origin(cfg, account), {})
            self._room(address, known[address]["quota_mb"], folders, mine)
            mail = migrate.Mail(address, self.run, self.vmail, self.vmail_owner())
            copy = Copy(source, mail, mine, lambda: self.save_state(address, state), mirror)
            try:
                result["mail"] = copy.run(folders)
            finally:
                self.save_state(address, state)
                result["mail"] = copy.count
            self.run(["doveadm", "index", "-u", address, "*"])
            if copy.count["failed"]:
                notes.append(f"{copy.count['failed']} message(s) que le serveur d'origine n'a pas donnés : relancez l'import")
            return result
        finally:
            source.close()

    def attempt(self, *args) -> dict:
        """Une coupure est fréquente sur une longue reprise (Microsoft 365 limite le débit) : on reprend où l'on en était."""
        for pause in (*RETRIES, None):
            try:
                return self.one(*args)
            except Refused:
                raise
            except SourceError:
                if pause is None:
                    raise
                self.sleep(pause)
        raise AssertionError                        # la dernière tentative rend un résultat ou une erreur

    def execute(self, action: str, only: list = (), mirror: bool = False, out=print) -> int:
        cfg = self.source()
        self.status = {"action": action, "running": True, "ok": False, "started": int(time.time()), "accounts": [], "notes": [], "message": "", "pid": os.getpid(),
                       "host": cfg["host"] if cfg else ""}
        self.save_status()
        try:
            if cfg is None:
                raise MigrationError("Indiquez d'abord le serveur et les comptes")
            wanted = {a.lower() for a in only}
            accounts = [a for a in cfg["accounts"] if not wanted or a["address"] in wanted]
            if not accounts:
                raise MigrationError("Compte absent des réglages")
            missing = self.vault.missing(cfg)
            if missing == [""] or missing and not {a["address"] for a in accounts} - set(missing):
                raise MigrationError("Identifiants absents ou effacés : saisissez-les à nouveau")
            secrets = self.vault.load(cfg)
            token = Token(cfg["tenant"], cfg["client_id"], secrets["client_secret"]) if cfg["mode"] == "m365" else None
            known = self.in_service()
            errors = 0
            for rank, account in enumerate(accounts, 1):
                try:
                    if account["address"] in missing:
                        raise MigrationError("Mot de passe absent : saisissez-le")
                    result = self.attempt(action, cfg, secrets, account, token, mirror, known)
                except Exception as exc:                    # le serveur d'un compte ne doit pas arrêter la reprise des autres
                    errors += 1
                    expected = isinstance(exc, (MigrationError, boxes.BoxesError, extract.BackupError, OSError, subprocess.SubprocessError))
                    result = {"address": account["address"], "user": account["user"],
                              "error": (expected and str(exc) or f"erreur inattendue ({type(exc).__name__})")[:400]}
                self.status["accounts"].append(result)
                self.status["progress"] = f"{rank}/{len(accounts)}"
                self.save_status()
                out(f"[{rank}/{len(accounts)}] {describe(result)}")
            self.status.update(running=False, ok=not errors, message=f"{errors} compte(s) en erreur" if errors else "")
            return 2 if errors else 0
        except (MigrationError, boxes.BoxesError, OSError, KeyError) as exc:
            self.status.update(running=False, message=str(exc)[:400])
            raise MigrationError(str(exc)) from None
        finally:
            if self.status.get("running"):
                self.status.update(running=False, message="Reprise interrompue : relancez-la")
            if action == "import" and not (cfg or {}).get("keep"):
                self.vault.forget()
            self.status["finished"] = int(time.time())
            self.save_status()

    # agendas et contacts

    def files(self, address: str, contents: list, dry: bool = False) -> dict:
        """Importe des fichiers ICS ou VCF dans l'agenda et le carnet personnels d'un compte actif."""
        account = self.in_service().get(address)
        if account is None or not (account["enabled"] or account.get("shared")):
            raise MigrationError("Choisissez un compte actif de ce nœud")
        parsed, report = [agenda.parse(data) for data in contents], {"address": address, "events": 0, "contacts": 0, "refused": 0}
        for kind, objects, refused in parsed:
            report["events" if kind == "ics" else "contacts"] += len(objects)
            report["refused"] += refused
        if dry:
            return report
        state = self.load_state(address)
        report.update(added=0, updated=0, unchanged=0, kept=0)
        try:
            for kind, objects, _ in parsed:
                done = agenda.import_objects(address, kind, objects, state.setdefault("sogo", {}), self.psql, self.restore)
                for key in ("added", "updated", "unchanged", "kept"):
                    report[key] += done[key]
                report["refused"] += done["notes"]
        finally:
            self.save_state(address, state)
        return report


def describe(result: dict) -> str:
    if "error" in result:
        return f"{result['address']} : ERREUR {result['error']}"
    text = f"{result['address']} : {result['messages']} message(s), " + f"{result['bytes'] / 2**20:.1f} Mo".replace(".", ",")
    if c := result.get("mail"):
        text += f" ; ajoutés {c['added']}, mis à jour {c['updated']}, déplacés {c['moved']}, inchangés {c['unchanged']}"
        text += "".join(f", {label} {c[key]}" for key, label in (("kept", "modifiés ici et laissés"), ("removed", "retirés"), ("gone", "disparus à l'origine")) if c[key])
    return text


def describe_files(report: dict) -> str:
    text = f"{report['address']} : {report['events']} rendez-vous ou tâche(s), {report['contacts']} contact(s)"
    if "added" in report:
        text += f" ; ajoutés {report['added']}, mis à jour {report['updated']}, déjà présents {report['unchanged']}, modifiés ici et laissés {report['kept']}"
    return text + (f" ; illisibles ou en double {report['refused']}" if report["refused"] else "")


# --------------------------------------------------------------------------- console

UNITS = {"plan": "spambuntu-boxes-imap-plan.service", "import": "spambuntu-boxes-imap.service"}
CONSOLE_MAX = 60 * 2**20
PUBLIC = ("mode", "host", "port", "security", "ca", "master_user", "login", "tenant", "client_id", "accounts", "exclude", "create", "keep")


def console(job: Job, data: dict) -> dict:
    """Demande de la console (JSON). Aucune réponse ne contient de mot de passe ni de secret."""
    action = data.get("action")
    if action == "show":
        job.repair_status()
        cfg = job.source()
        try:
            deposit = json.loads((job.work / DEPOSIT_NAME).read_text(encoding="utf-8"))["report"]
        except (OSError, ValueError, KeyError):
            deposit = None
        return {"source": {k: cfg[k] for k in PUBLIC if k in cfg} if cfg else None, "missing": job.vault.missing(cfg) if cfg else [], "deposit": deposit}
    if action == "forget":
        job.vault.forget()
        return {}
    if action == "files-cancel":
        (job.work / DEPOSIT_NAME).unlink(missing_ok=True)
        return {}
    with single(job.state_dir):                             # jamais pendant un import
        if action == "configure":
            job.configure(data.get("source"))
            return {}
        if action == "files":
            contents = data.get("files")
            if not isinstance(contents, list) or not 1 <= len(contents) <= 20 or not all(isinstance(c, str) for c in contents):
                raise MigrationError("Choisissez au moins un fichier, vingt au plus")
            try:
                raw = [base64.b64decode(c, validate=True) for c in contents]
            except ValueError:
                raise MigrationError("Fichier illisible") from None
            report = job.files(str(data.get("address", "")).lower(), raw, dry=True)
            job.work.mkdir(mode=0o700, parents=True, exist_ok=True)
            boxes.write_atomic(job.work / DEPOSIT_NAME, json.dumps({"report": report, "files": contents}), 0o600)
            return {"report": report}
        if action == "files-import":
            try:
                deposit = json.loads((job.work / DEPOSIT_NAME).read_text(encoding="utf-8"))
            except (OSError, ValueError):
                raise MigrationError("Aucun fichier en attente : envoyez-le à nouveau") from None
            report = job.files(deposit["report"]["address"], [base64.b64decode(c) for c in deposit["files"]])
            (job.work / DEPOSIT_NAME).unlink(missing_ok=True)
            return {"report": report, "text": describe_files(report)}
    if action in UNITS:
        cfg = job.source()
        if cfg is None:
            raise MigrationError("Indiquez d'abord le serveur et les comptes")
        res = job.run(["systemctl", "start", "--no-block", UNITS[action]])
        if res.returncode != 0:
            raise MigrationError("Lancement impossible")
        return {}
    raise MigrationError("Demande inconnue")


def cmd_console(job: Job) -> int:
    try:
        data = json.loads(sys.stdin.read(CONSOLE_MAX + 1)[:CONSOLE_MAX])
        if not isinstance(data, dict):
            raise MigrationError("Demande invalide")
        result = {"ok": True, **console(job, data)}
    except (ValueError, RecursionError):
        result = {"ok": False, "error": "Demande invalide ou trop grande"}
    except (MigrationError, boxes.BoxesError, sogo.SogoError, OSError, KeyError, subprocess.SubprocessError) as exc:
        result = {"ok": False, "error": str(exc)[:400] or type(exc).__name__}
    print(json.dumps(result, ensure_ascii=False))
    return 0


# --------------------------------------------------------------------------- commandes

@contextlib.contextmanager
def single(state_dir: Path):
    """Même verrou que la reprise de grommunio : une seule écrit dans les boîtes."""
    with migrate._single(state_dir):
        yield


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="spambuntu-boxes-imap", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("configure", help="lire serveur, comptes et identifiants (JSON) sur l'entrée standard")
    for name in ("plan", "import"):
        p = sub.add_parser(name)
        p.add_argument("--user", action="append", default=[], metavar="ADRESSE", help="seulement ce compte du nœud (répétable)")
        if name == "import":
            p.add_argument("--mirror", action="store_true", help="retirer d'ici ce qui a disparu du serveur d'origine")
    sub.add_parser("status")
    f = sub.add_parser("forget", help="effacer les identifiants")
    f.add_argument("--if-expired", action="store_true")
    f = sub.add_parser("files", help="importer des fichiers ICS ou VCF")
    f.add_argument("address", metavar="ADRESSE")
    f.add_argument("files", nargs="+", type=Path, metavar="FICHIER")
    f.add_argument("--dry-run", action="store_true")
    sub.add_parser("console", help="demande de la console (JSON sur l'entrée standard)")
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        print("Erreur : cette commande doit être exécutée en root", file=sys.stderr)
        return 1
    os.umask(0o077)
    job = Job()
    if args.action == "console":
        return cmd_console(job)
    try:
        if args.action == "configure":
            with single(job.state_dir):
                cfg = job.configure(json.loads(sys.stdin.read(CONSOLE_MAX)))
            print(f"{len(cfg['accounts'])} compte(s) à reprendre de {cfg['host']}")
        elif args.action == "forget":
            if not args.if_expired:
                job.vault.forget()
            job.vault.load()                                # efface ce qui a expiré
        elif args.action == "status":
            try:
                status = json.loads((job.state_dir / STATUS_NAME).read_text(encoding="utf-8"))
            except (OSError, ValueError):
                print("Aucune reprise lancée sur ce nœud")
                return 0
            for result in status.get("accounts", []):
                print(describe(result))
                for folder in result.get("folders", []):
                    print(f"    {folder['source']} -> {folder['dest']} : {folder['messages']}")
                for note in result.get("notes", []):
                    print(f"  - {note}")
            if status.get("message"):
                print(status["message"])
        elif args.action == "files":
            with single(job.state_dir):
                print(describe_files(job.files(args.address.lower(), [p.read_bytes() for p in args.files], args.dry_run)))
        else:
            with single(job.state_dir):
                code = job.execute(args.action, args.user, getattr(args, "mirror", False))
            for result in job.status["accounts"]:
                for note in result.get("notes", []):
                    print(f"  - {result['address']} : {note}")
            return code
    except (MigrationError, boxes.BoxesError, sogo.SogoError, OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
