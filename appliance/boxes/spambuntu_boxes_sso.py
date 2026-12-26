"""Service de connexion du nœud Boîtes (spambuntu-boxes-sso.service, 127.0.0.1:11350, compte « spambuntu-sso »).

Il ne tourne que si l'annuaire, la connexion unique ou la protection des accès sont activés. Il est alors le seul à décider qui entre :

  /sso/…        publié par nginx : page de connexion du webmail et retour du fournisseur d'identité
  /interne/…    jamais publié (nginx ne transmet que /sso/, et nftables réserve le port à nginx, SOGo et Dovecot) :
      openid-configuration, jeton, profil    pour SOGo, qui le voit comme un fournisseur OpenID Connect
      jeton (grant_type=password)            pour Dovecot : mot de passe d'un compte de l'annuaire (IMAP, envoi)
      introspection                          pour Dovecot : jeton présenté en XOAUTH2 ou OAUTHBEARER
      dav                                    pour nginx (auth_request)

Pourquoi un relais plutôt que SOGo directement relié au fournisseur : SOGo 5.12 ne vérifie ni le certificat du fournisseur
(CURLOPT_SSL_VERIFYPEER à 0), ni « state », ni l'émetteur et le destinataire des jetons, et range le jeton dans une colonne de 255 caractères.
SOGo ne reçoit ici que des jetons opaques, créés et révoqués sur cette machine. Son retour OpenID (« /SOGo/?code=… ») n'est jamais utilisé : il ouvrirait
la session sans jeton anti-CSRF et sans la double authentification du webmail. Une fois l'identité prouvée, ce service se connecte à SOGo comme le
fait sa propre page (POST /SOGo/connect), le jeton servant de mot de passe, et remet au navigateur les cookies reçus.

Double authentification (spambuntu_boxes_twofactor.py) : pour un compte protégé, le mot de passe principal ne suffit nulle part. Ici, il mène à la
demande d'un code ; en IMAP, à l'envoi, en CalDAV et CardDAV, seul un mot de passe d'application est accepté, et un mot de passe d'application n'ouvre
ni le webmail ni /sso/compte, le portail où la personne gère tout cela. OpenID Connect : le second facteur est celui du fournisseur. Kerberos : un ticket
s'obtient avec le seul mot de passe Windows, le code est donc demandé aussi.

Les comptes viennent de comptes.json, relu dès qu'il change : un compte désactivé ou dont le mot de passe a changé perd aussitôt ses jetons.
"""
from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import secrets
import socket
import sqlite3
import sys
import threading
import time
from pathlib import Path
from urllib.parse import quote

from flask import Flask, Response, jsonify, redirect, render_template, request

HERE = Path(os.path.abspath(__file__)).parent
sys.path[:0] = [str(HERE)] + [p for p in (str(HERE.parent / d) for d in ("mail", "config", "common")) if p not in sys.path]
sys.path.append(str(HERE.parent / "webui"))         # qrsvg ; en dernier : ses autres modules ne doivent rien masquer

import qrsvg  # noqa: E402
import spambuntu_boxes_identity as identity  # noqa: E402
import spambuntu_boxes_kerberos as krb  # noqa: E402
import spambuntu_boxes_oidc as oidc  # noqa: E402
import spambuntu_boxes_twofactor as twofactor  # noqa: E402
import spambuntu_sentinel as sentinel  # noqa: E402

CONFIG_DIR = Path("/etc/spambuntu-sso")
STATE_DIR = Path("/run/spambuntu-boxes-sso")
DOVECOT_SOCKET = Path("/run/dovecot/auth-sso")
COOKIE = "__Host-spambuntu-sso"
DESTINATION = "__Host-spambuntu-suite"      # « compte » : revenir au portail, pas au webmail, après la connexion
PENDING_TTL = 300                   # délai pour saisir le code de double authentification du webmail
IDLE_TTL, SESSION_TTL = 12 * 3600, 7 * 86400
RECENT_TTL = 120                    # un mot de passe vérifié n'est pas revérifié pendant ce délai (CalDAV l'envoie à chaque requête)
REFUSED_TTL = 300                   # le même mauvais mot de passe n'est pas représenté à l'annuaire : un logiciel resté sur l'ancien le verrouillerait
MAX_FAILURES, FAILURE_WINDOW = 5, 600           # par compte, avant de cesser d'interroger l'annuaire (qui, sinon, verrouillerait le compte)
DIRECTORY_WINDOW = 1800                         # délai après lequel Active Directory oublie d'ordinaire les échecs : 5 par tranche de 10 minutes en feraient 15
MAX_CLIENT_FAILURES = 30                        # par adresse IP, page de connexion et CalDAV
DOWN_TTL = 15                       # annuaire injoignable : nouvel essai après ce délai, sans faire attendre chaque connexion
MAX_PASSWORD = 256


RECHECK_EVERY, RECHECK_LIMIT = 300, 3600        # le fournisseur d'identité est réinterrogé ; injoignable, il l'est encore pendant une heure au plus
WITHOUT_REFRESH = 4 * 3600          # durée d'une session quand le fournisseur ne permet pas de le réinterroger
BEARER_TTL = 60
STEP_TTL, MAX_STEPS = 900, 10000    # entre le mot de passe et le code ; l'enrôlement demande d'installer une application
RECENT_PROOF = 600                  # connexion assez récente pour changer un réglage sans autre preuve (fournisseur d'identité, session Windows)
MAX_CODES, CODES_WINDOW = 20, 1800  # codes faux par compte, depuis des réseaux d'où la personne n'est jamais entrée
SLOW_SLOTS, SLOT_WAIT = 12, 5       # attentes simultanées par destination (annuaire, Dovecot, fournisseur, SOGo) : une rafale de mauvais mots de passe,
                                    # que Dovecot fait patienter, ne doit pas occuper tout le service et fermer le webmail des autres


class Unavailable(Exception):
    """L'annuaire ou Dovecot ne répond pas : ni oui, ni non."""


class TooMany(Exception):
    """Trop de codes faux."""


class Slots:
    """Nombre borné d'attentes simultanées vers une destination lente."""

    def __init__(self, what: str):
        self.what, self.free = what, threading.BoundedSemaphore(SLOW_SLOTS)

    def __enter__(self):
        if not self.free.acquire(timeout=SLOT_WAIT):
            raise Unavailable(f"{self.what} : trop de demandes en attente")

    def __exit__(self, *exc):
        self.free.release()


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()


# --------------------------------------------------------------------------- comptes

class Accounts:
    """comptes.json, relu quand il change. Illisible : plus personne n'entre."""

    def __init__(self, path: Path):
        self.path, self.mark, self.data, self.lock = path, None, {}, threading.Lock()

    def _all(self) -> dict:
        try:
            st = os.stat(self.path)
            mark = (st.st_ino, st.st_mtime_ns, st.st_size)
            with self.lock:
                if mark != self.mark:
                    accounts = json.loads(self.path.read_text(encoding="utf-8"))["accounts"]
                    names: dict = {}
                    for address, account in accounts.items():
                        for name in {*account.get("logins", []), *account.get("aliases", [])} if account["directory"] else ():
                            names.setdefault(name, set()).add(address)
                    self.data, self.mark = {"accounts": accounts, "names": names}, mark
                return self.data
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            print(f"Comptes illisibles : {type(exc).__name__}", file=sys.stderr)
            return {"accounts": {}, "names": {}}

    def get(self, address: str) -> dict | None:
        """Compte actif, sinon None."""
        account = self._all()["accounts"].get(address)
        return account if account and account["enabled"] else None

    def resolve(self, name: str) -> str | None:
        """Adresse du compte désigné par une identité PROUVÉE : son adresse, ou l'identifiant d'annuaire qui n'appartient qu'à lui. Une
        identité qui désigne deux comptes (l'identifiant de l'un est l'adresse de l'autre) n'en ouvre aucun."""
        data, name = self._all(), identity.fold(name)
        found = set(data["names"].get(name, ())) | ({name} if name in data["accounts"] else set())
        if len(found) != 1:
            return None
        address = found.pop()
        return address if self.get(address) else None

    def login_name(self, name: str) -> str | None:
        """Pour Kerberos : l'identifiant de l'annuaire seulement, jamais une adresse. Directory.present() vérifie que c'est bien son sAMAccountName."""
        data, name = self._all(), identity.fold(name)
        found = {a for a in data["names"].get(name, ()) if name in data["accounts"][a].get("logins", [])}
        return found.pop() if len(found) == 1 and self.get(next(iter(found))) else None


# --------------------------------------------------------------------------- mots de passe

class Limiter:
    """Échecs récents par clé. En mémoire : borné en nombre de clés."""

    def __init__(self, limit: int, window: int, size: int = 20000):
        self.limit, self.window, self.size = limit, window, size
        self.seen: dict = {}
        self.lock = threading.Lock()

    def blocked(self, key: str) -> bool:
        now = time.monotonic()
        with self.lock:
            recent = [t for t in self.seen.get(key, ()) if now - t < self.window]
            return len(recent) >= self.limit

    def fail(self, key: str) -> None:
        now = time.monotonic()
        with self.lock:
            if len(self.seen) >= self.size:
                self.seen = {k: v for k, v in self.seen.items() if now - v[-1] < self.window}
                if len(self.seen) >= self.size:
                    self.seen.pop(next(iter(self.seen)))
            self.seen[key] = [*(t for t in self.seen.get(key, ()) if now - t < self.window), now][-self.limit:]

    def clear(self, key: str) -> None:
        with self.lock:
            self.seen.pop(key, None)


def visitor(client: str) -> str:
    """Un visiteur : son adresse IPv4, ou son réseau /64 en IPv6, où il dispose d'autant d'adresses qu'il veut."""
    try:
        address = ipaddress.ip_address(client)
    except ValueError:
        return client
    return str(address) if address.version == 4 else str(ipaddress.ip_network((address, 64), strict=False))


class Directory:
    """Vérifie un mot de passe par une vraie connexion à l'annuaire. Rien de ce que tape l'utilisateur n'entre dans une recherche : l'entrée
    est retrouvée par son identifiant permanent, noté à la synchronisation."""

    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.key = secrets.token_bytes(32)
        self.recent: dict = {}
        self.refused: dict = {}
        self.known: dict = {}               # dernier bon mot de passe : il passe même quand un tiers a bloqué le compte
        self.failures = Limiter(MAX_FAILURES, DIRECTORY_WINDOW)
        self.turns: dict = {}
        self.down_until = 0.0
        self.lock = threading.Lock()
        self.slots = Slots("annuaire")

    def _mark(self, address: str, account: dict, password: str) -> bytes:
        return hashlib.blake2b(json.dumps([address, account["stamp"], password]).encode(), key=self.key).digest()

    @contextlib.contextmanager
    def turn(self, address: str):
        """Une seule vérification à la fois par compte : sinon une rafale de mots de passe passe tout entière avant que le premier échec soit compté."""
        with self.lock:
            entry = self.turns.setdefault(address, [threading.Lock(), 0])
            entry[1] += 1
        taken = entry[0].acquire(timeout=SLOT_WAIT)
        try:
            if not taken:
                raise Unavailable("annuaire : trop de demandes en attente pour ce compte")
            yield
        finally:
            if taken:
                entry[0].release()
            with self.lock:
                entry[1] -= 1
                if not entry[1]:
                    self.turns.pop(address, None)

    def verify(self, address: str, account: dict, password: str) -> bool:
        if not password or len(password) > MAX_PASSWORD or "\x00" in password:       # vide : l'annuaire dirait oui (connexion anonyme)
            return False
        with self.turn(address):
            return self._verify(address, account, password)

    def _verify(self, address: str, account: dict, password: str) -> bool:
        mark, now = self._mark(address, account, password), time.monotonic()
        with self.lock:
            kept = self.recent.get(address)
            if kept and hmac.compare_digest(kept[0], mark) and now - kept[1] < RECENT_TTL:
                return True
            refused = [(m, t) for m, t in self.refused.get(address, ()) if now - t < REFUSED_TTL]
            if any(hmac.compare_digest(m, mark) for m, _ in refused):
                return False
            trusted = hmac.compare_digest(self.known.get(address, b""), mark)
        if self.failures.blocked(address) and not trusted:
            return False
        with self.slots:
            accepted = self._bind(account, password)
        if accepted:
            with self.lock:
                self.recent[address], self.known[address] = (mark, now), mark
            self.failures.clear(address)
            return True
        with self.lock:
            self.refused[address] = [*refused, (mark, now)][-MAX_FAILURES:]
            if trusted:                     # l'annuaire vient de refuser l'ancien mot de passe
                self.known.pop(address, None)
        self.failures.fail(address)
        return False

    @staticmethod
    def _filter(ident: str) -> str:
        kind, _, value = ident.partition(":")
        if kind == "guid" and re.fullmatch(r"[0-9a-f]{32}", value):
            return "(objectGUID=" + "".join(f"\\{value[i:i + 2]}" for i in range(0, 32, 2)) + ")"
        if kind == "uuid" and re.fullmatch(r"[0-9a-f-]{36}", value):
            return f"(entryUUID={value})"
        return ""

    def _bind(self, account: dict, password: str) -> bool:
        import spambuntu_ldap as ldapdir
        if time.monotonic() < self.down_until:
            raise Unavailable("annuaire injoignable")
        for host in self.cfg["servers"]:
            try:
                dn = self._current_dn(ldapdir, host, account)
                if not dn:
                    return False
                try:
                    conn = ldapdir._connect({**self.cfg, "bind_dn": dn, "bind_password": password}, host)
                except Exception as exc:                        # noqa: BLE001 - ldap3 : une classe par code de retour
                    # Refus de l'annuaire (mot de passe faux, expiré, compte verrouillé, horaires) : non. Tout le reste : essai suivant.
                    if type(exc).__name__ in ("LDAPInvalidCredentialsResult", "LDAPInappropriateAuthenticationResult", "LDAPUnwillingToPerformResult",
                                              "LDAPConstraintViolationResult", "LDAPNoSuchObjectResult", "LDAPInsufficientAccessRightsResult",
                                              "LDAPPasswordIsMandatoryError", "LDAPSASLPrepError"):
                        return False
                    raise
                with contextlib.suppress(Exception):
                    conn.unbind()
                return True
            except Exception as exc:                            # noqa: BLE001
                print(f"Annuaire {host} : {ldapdir._explain(exc)}", file=sys.stderr)
        self.down_until = time.monotonic() + DOWN_TTL
        raise Unavailable("annuaire injoignable")

    def present(self, account: dict, login: str = "", realm: str = "") -> bool:
        """L'entrée existe-t-elle encore, active ? `login`, `realm` : et porte-t-elle, en ce moment, ce sAMAccountName dans ce domaine ? Un identifiant a pu
        être redonné à quelqu'un d'autre depuis la synchronisation, et un catalogue global contient les homonymes des autres domaines."""
        import spambuntu_ldap as ldapdir
        if time.monotonic() < self.down_until:
            raise Unavailable("annuaire injoignable")
        for host in self.cfg["servers"]:
            try:
                return bool(self._current_dn(ldapdir, host, account, login, realm))
            except Exception as exc:                            # noqa: BLE001
                print(f"Annuaire {host} : {ldapdir._explain(exc)}", file=sys.stderr)
        self.down_until = time.monotonic() + DOWN_TTL
        raise Unavailable("annuaire injoignable")

    def _current_dn(self, ldapdir, host: str, account: dict, login: str = "", realm: str = "") -> str:
        """DN actuel de l'entrée, ou "" si elle a disparu ou est désactivée depuis la dernière synchronisation."""
        wanted = self._filter(account["id"])
        if not wanted:
            return "" if login else account["dn"]
        conn = ldapdir._connect(self.cfg, host)
        try:
            found = list(ldapdir._search(conn, self.cfg, wanted, [*identity.EXTRA, "sAMAccountName"], 2))
        finally:
            with contextlib.suppress(Exception):
                conn.unbind()
        if len(found) != 1:
            return ""
        raw = {k.lower(): v for k, v in (found[0].get("raw_attributes") or {}).items()}
        if login:
            domain = ".".join(part[3:] for part in re.split(r"(?<!\\),", found[0]["dn"]) if part[:3].upper() == "DC=")
            if [identity.fold(v.decode("utf-8", "replace")) for v in raw.get("samaccountname", [])] != [login] or domain.lower() != realm.lower():
                return ""
        return "" if identity.disabled({a: raw.get(a.lower(), []) for a in identity.EXTRA}) else found[0]["dn"]


def dovecot_check(address: str, password: str, client: str, path: Path | None = None, service: str = "webmail") -> bool:
    """Mot de passe d'un compte local, vérifié par Dovecot : ce service ne lit aucune empreinte. Protocole client de l'authentification de
    Dovecot (celui de Postfix), sur un socket réservé à ce compte."""
    if not password or len(password) > MAX_PASSWORD or "\x00" in password:
        return False
    response = base64.b64encode(f"\0{address}\0{password}".encode("utf-8", "surrogatepass")).decode()
    rip = f"\trip={client}" if re.fullmatch(r"[0-9a-fA-F.:]{2,45}", client) else ""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(30)                    # Dovecot retarde ses réponses après des échecs répétés
            s.connect(str(path or DOVECOT_SOCKET))
            fh = s.makefile("rwb")
            fh.write(f"VERSION\t1\t2\nCPID\t{os.getpid()}\n".encode())
            fh.write(f"AUTH\t1\tPLAIN\tservice={service}\tsecured=tls{rip}\tresp={response}\n".encode())
            fh.flush()
            for _ in range(200):
                verdict = fh.readline(65536).decode("utf-8", "replace").rstrip("\n").split("\t")
                if verdict[0] in ("OK", "FAIL") and verdict[1:2] == ["1"]:
                    if verdict[0] == "FAIL" and "temp" in verdict:
                        raise Unavailable("authentification locale indisponible")
                    return verdict[0] == "OK" and f"user={address}" in verdict
                if verdict == [""]:
                    break
    except OSError as exc:
        raise Unavailable(f"Dovecot ne répond pas ({type(exc).__name__})") from None
    raise Unavailable("réponse inattendue de Dovecot")


def sogo_connect(address: str, token: str, host: str, client: str, code: str = "") -> tuple:
    """Ouvre la session dans SOGo. (code HTTP, réponse JSON, cookies). `host` : nom demandé par le navigateur, transmis comme le fait nginx."""
    body = json.dumps({"userName": address, "password": token, "verificationCode": code, "rememberLogin": 0})
    conn = http.client.HTTPConnection("127.0.0.1", 20000, timeout=40)
    try:
        conn.request("POST", "/SOGo/connect", body, {
            "Host": host, "Content-Type": "application/json", "x-webobjects-server-protocol": "HTTP/1.0", "x-webobjects-remote-host": client,
            "x-webobjects-server-name": host, "x-webobjects-server-port": "443", "x-webobjects-server-url": f"https://{host}"})
        answer = conn.getresponse()
        text = answer.read(65536)
        with contextlib.suppress(ValueError):
            data = json.loads(text)
            return answer.status, data if isinstance(data, dict) else {}, answer.headers.get_all("Set-Cookie") or []
        return answer.status, {}, answer.headers.get_all("Set-Cookie") or []
    except (OSError, http.client.HTTPException) as exc:
        raise Unavailable(f"SOGo ne répond pas ({type(exc).__name__})") from None
    finally:
        conn.close()


# --------------------------------------------------------------------------- sessions

class Store:
    """Jetons et connexions en cours. Seules des empreintes de jetons y sont écrites : lire la base ne donne aucun accès."""

    SCHEMA = """
    CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, address TEXT NOT NULL, stamp TEXT NOT NULL, browser TEXT NOT NULL,
        method TEXT NOT NULL, upstream TEXT NOT NULL, created REAL NOT NULL, seen REAL NOT NULL, checked REAL NOT NULL, factor INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS flows (state TEXT PRIMARY KEY, browser TEXT NOT NULL, nonce TEXT NOT NULL, verifier TEXT NOT NULL, created REAL NOT NULL);
    """

    def __init__(self, path: Path):
        self.lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(self.SCHEMA)
        if "factor" not in [c["name"] for c in self.db.execute("PRAGMA table_info(sessions)")]:       # sessions gardées par une mise à jour
            self.db.execute("ALTER TABLE sessions ADD COLUMN factor INTEGER NOT NULL DEFAULT 0")
        self.cleaned = 0.0

    def run(self, sql: str, *args) -> sqlite3.Cursor:
        with self.lock:
            return self.db.execute(sql, args)

    def clean(self) -> None:
        now = time.time()
        if now - self.cleaned < 60:
            return
        self.cleaned = now
        self.run("DELETE FROM flows WHERE created < ?", now - 600)
        self.run("DELETE FROM sessions WHERE seen < ? OR created < ?", now - IDLE_TTL, now - SESSION_TTL)

    def open(self, address: str, stamp: str, browser: str, method: str, upstream: dict, factor: bool = False, proof: tuple | None = None) -> str:
        """`proof` : (date de la connexion, dernier contrôle par le fournisseur) d'une session que celle-ci remplace : changer de page ne vaut pas nouvelle preuve."""
        self.clean()
        token, now = secrets.token_urlsafe(32), time.time()
        created, checked = proof or (now, now)
        self.run("INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?,?,?)", digest(token), address, stamp, digest(browser), method, json.dumps(upstream), created, now, checked, int(factor))
        return token

    def session(self, token: str) -> sqlite3.Row | None:
        return self.alive(self.run("SELECT * FROM sessions WHERE token = ?", digest(token)).fetchone())

    def of_browser(self, browser: str) -> list:
        rows = self.run("SELECT * FROM sessions WHERE browser = ? ORDER BY created DESC", digest(browser)).fetchall()
        return [row for row in rows if self.alive(row)]

    def strengthen(self, browser: str, address: str) -> None:
        """La personne vient de donner un bon code dans ce navigateur."""
        self.run("UPDATE sessions SET factor = 1 WHERE browser = ? AND address = ?", digest(browser), address)

    def alive(self, row: sqlite3.Row | None) -> sqlite3.Row | None:
        now = time.time()
        if row is None:
            return None
        if row["seen"] < now - IDLE_TTL or row["created"] < now - SESSION_TTL:
            self.drop(row["token"])
            return None
        if now - row["seen"] > 30:
            self.run("UPDATE sessions SET seen = ? WHERE token = ?", now, row["token"])
        return row

    def checked(self, hashed: str, upstream: dict) -> None:
        self.run("UPDATE sessions SET checked = ?, upstream = ? WHERE token = ?", time.time(), json.dumps(upstream), hashed)

    def new_flow(self, browser: str) -> tuple:
        """Départ vers le fournisseur : (state, nonce, verifier), à usage unique et liés à ce navigateur."""
        self.clean()
        state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
        self.run("INSERT INTO flows VALUES (?,?,?,?,?)", digest(state), digest(browser), nonce, verifier, time.time())
        return state, nonce, verifier

    def take_flow(self, state: str, browser: str) -> sqlite3.Row | None:
        with self.lock:
            row = self.run("SELECT * FROM flows WHERE state = ?", digest(state)).fetchone()
            self.run("DELETE FROM flows WHERE state = ?", digest(state))
        return row if row and browser and row["browser"] == digest(browser) and row["created"] > time.time() - 600 else None

    def drop(self, hashed: str) -> None:
        self.run("DELETE FROM sessions WHERE token = ?", hashed)

    def drop_browser(self, browser: str) -> list:
        with self.lock:
            rows = self.run("SELECT * FROM sessions WHERE browser = ?", digest(browser)).fetchall()
            self.run("DELETE FROM sessions WHERE browser = ?", digest(browser))
        return rows


# --------------------------------------------------------------------------- service

class Steps:
    """Connexions arrêtées entre le mot de passe et le code, par navigateur. En mémoire, bornées."""

    def __init__(self):
        self.lock, self.data = threading.Lock(), {}

    def put(self, browser: str, step: dict) -> None:
        now = time.monotonic()
        with self.lock:
            self.data = {k: v for k, v in self.data.items() if v["until"] > now}
            while len(self.data) >= MAX_STEPS:
                self.data.pop(next(iter(self.data)))
            self.data[digest(browser)] = {**step, "until": now + STEP_TTL}

    def get(self, browser: str) -> dict | None:
        with self.lock:
            step = self.data.get(digest(browser)) if browser else None
        return step if step and step["until"] > time.monotonic() else None

    def pop(self, browser: str) -> dict | None:
        """À usage unique : deux envois du même formulaire n'ouvrent pas deux sessions."""
        with self.lock:
            step = self.data.pop(digest(browser), None) if browser else None
        return step if step and step["until"] > time.monotonic() else None


class Service:
    def __init__(self, config_dir: Path, state_dir: Path, data_dir: Path):
        self.config = json.loads((config_dir / "config.json").read_text(encoding="utf-8"))
        self.accounts = Accounts(config_dir / "comptes.json")
        self.store = Store(state_dir / "sessions.db")
        self.directory = Directory(self.config["directory"]) if self.config.get("directory") else None
        self.provider = oidc.Provider(self.config["oidc"]) if self.config.get("oidc") else None
        windows = self.config.get("kerberos")
        self.kerberos = krb.Acceptor(windows["keytab"], windows["realm"], state_dir) if windows else None
        self.networks = [ipaddress.ip_network(n) for n in windows["networks"]] if windows else []
        self.bearers: dict = {}
        self.rechecks: dict = {}
        self.clients = Limiter(MAX_CLIENT_FAILURES, FAILURE_WINDOW)
        self.codes = Limiter(MAX_FAILURES, FAILURE_WINDOW)
        self.local_check = dovecot_check
        self.dovecot_slots, self.sogo_slots, self.provider_slots = Slots("Dovecot"), Slots("SOGo"), Slots("fournisseur")
        self.sogo = sogo_connect
        guard = self.config.get("guard") or {}
        self.sentinel = sentinel.Sentinel(bool(guard), guard.get("nonce", ""), guard.get("port", sentinel.PORT))
        self.watched = bool(guard.get("enabled"))       # blocages actifs
        self.factors = twofactor.Factors(data_dir) if self.config.get("two_factor") else None
        self.steps = Steps()
        self.own_codes, self.all_codes = Limiter(MAX_FAILURES, FAILURE_WINDOW), Limiter(MAX_CODES, CODES_WINDOW)
        self.repeats = Limiter(1, FAILURE_WINDOW)       # le même mauvais mot de passe d'un téléphone oublié n'est compté qu'une fois
        self.present_until: dict = {}                   # comptes de l'annuaire dont l'entrée vient d'être vue active
        self.local_ok: dict = {}                        # comptes locaux vérifiés pour CalDAV et CardDAV
        self.pending: dict = {}             # navigateur -> identité prouvée qui attend le code de double authentification
        self.lock = threading.Lock()

    # ------------------------------------------------------------------ mots de passe

    def directory_password(self, address: str, password: str) -> bool:
        """IMAP, envoi, CalDAV, CardDAV. Compte protégé : mot de passe d'application seulement."""
        account = self.accounts.get(address)
        protected = account is not None and self.protected(address)
        if account is None or not (protected or account["directory"]):
            return False
        # Invitation envoyée par SOGo au nom d'un client CalDAV : il présente à Postfix le mot de passe interne reçu de dav().
        if self.is_internal(address, account, password):
            return True
        if protected:
            return self.factors.check_app(address, twofactor.holder_of(account), password) and not self.left(address, account)
        return self.main_password(address, account, password)

    def left(self, address: str, account: dict) -> bool:
        """Un mot de passe d'application ne passe pas par l'annuaire : sans cette question, posée toutes les deux minutes au plus, une personne désactivée
        garderait son courrier jusqu'à la synchronisation suivante."""
        key, now = (address, account["stamp"]), time.monotonic()
        if not account["directory"] or self.present_until.get(key, 0) > now:
            return False
        if self.gone(address):
            return True
        with self.lock:
            self.present_until = {k: v for k, v in self.present_until.items() if v > now}
            self.present_until[key] = now + RECENT_TTL
        return False

    def main_password(self, address: str, account: dict, password: str) -> bool:
        """Mot de passe d'annuaire. Dans le webmail, un second facteur peut encore être demandé ensuite."""
        return account["directory"] and self.directory is not None and self.directory.verify(address, account, password)

    # ------------------------------------------------------------------ second facteur

    def protected(self, address: str) -> bool:
        """`protected` dans comptes.json : exigé par l'administrateur, ou activé par la personne et connu de root. Une base perdue ne rouvre donc rien."""
        account = self.accounts.get(address)
        return self.factors is not None and account is not None and (bool(account.get("protected")) or self.enrolled(address))

    def enrolled(self, address: str) -> bool:
        account = self.accounts.get(address)
        return self.factors is not None and account is not None and self.factors.factor(address, twofactor.holder_of(account)) is not None

    def check_code(self, address: str, code: str, client: str) -> str:
        """« code », « secours » ou « ». Lève TooMany. Celui qui essaie des codes ailleurs ne ferme pas la porte à la personne : les réseaux d'où elle est
        déjà entrée ont leur propre compteur."""
        account, place = self.accounts.get(address), visitor(client)
        if account is None or self.factors is None:
            return ""
        own, usual = f"{address}|{place}", self.factors.place(address, place)
        if self.own_codes.blocked(own) or (not usual and self.all_codes.blocked(address)):
            raise TooMany
        self.own_codes.fail(own)                # compté avant la vérification : des essais simultanés ne passent pas au travers
        if not usual:
            self.all_codes.fail(address)
        kind = self.factors.verify(address, twofactor.holder_of(account), code[:40])
        if not kind:
            self.sentinel.tell("webmail", client, address, False, method="code")
            return ""
        self.own_codes.clear(own)
        self.factors.remember(address, place)
        if kind == "secours":
            self.sentinel.changed("secours", client, address)
        return kind

    def is_internal(self, address: str, account: dict, password: str) -> bool:
        return password.startswith("dav.") and hmac.compare_digest(password.encode("utf-8", "surrogatepass"), self.internal(address, account).encode())

    def internal(self, address: str, account: dict) -> str:
        return identity.dav_secret(self.config["relay_secret"], address, account["stamp"])

    def inside(self, client: str) -> bool:
        """Poste d'un réseau interne : lui seul est interrogé d'office. Ailleurs, un navigateur afficherait une fenêtre de mot de passe."""
        try:
            address = ipaddress.ip_address(client)
        except ValueError:
            return False
        return any(address in network for network in self.networks)

    def windows_login(self, token: str) -> tuple:
        """(adresse du compte ou None, réponse Kerberos)."""
        name, answer = self.kerberos.login(token)
        address = self.accounts.login_name(name)
        account = self.accounts.get(address) if address else None
        if account is None or self.directory is None:
            print(f"Connexion Windows : aucun compte actif pour {name[:200]!r}", file=sys.stderr)
            return None, answer
        # Un ticket reste valable des heures après la désactivation du compte : l'annuaire est interrogé, et sans lui personne n'entre.
        with self.directory.slots:
            return (address if self.directory.present(account, name, self.kerberos.realm) else None), answer

    def gone(self, address: str) -> bool:
        """Compte de l'annuaire désactivé ou supprimé depuis la dernière synchronisation, alors que le fournisseur d'identité l'accepte encore. L'annuaire
        injoignable ne bloque pas la connexion unique : la dernière synchronisation fait foi."""
        account = self.accounts.get(address)
        if account is None or not account["directory"] or self.directory is None:
            return account is None
        with contextlib.suppress(Unavailable), self.directory.slots:
            return not self.directory.present(account)
        return False

    def form_login(self, name: str, password: str, client: str) -> str | None:
        """Adresse du compte, ou None. Réponse identique quel que soit le motif du refus."""
        if self.crowded(client):
            return None
        # L'adresse d'abord : c'est le mot de passe qui prouve l'identité, une ambiguïté ne doit pas empêcher son titulaire d'entrer.
        address = identity.fold(name) if self.accounts.get(identity.fold(name)) else self.accounts.resolve(name)
        account = self.accounts.get(address) if address else None
        if account and self.protected(address) and (self.factors.check_app(address, twofactor.holder_of(account), password) or self.is_internal(address, account, password)):
            ok = False                          # Dovecot dirait oui : un mot de passe d'application n'ouvre pas le webmail
        elif account and account["directory"]:
            ok = self.watch_password("webmail", address, password, client)
        else:
            # Compte inconnu : Dovecot est interrogé quand même, pour que la durée de la réponse n'apprenne rien.
            with self.dovecot_slots:
                ok = self.local_check(address or "inconnu@invalid", password, client)
        if ok and account:
            return address
        self.clients.fail(visitor(client))
        return None

    def crowded(self, client: str) -> bool:
        """Trop d'échecs depuis cette adresse. Le service de surveillance, quand il répond, décide mieux : il ne bloque pas tout un bureau."""
        return not (self.watched and self.sentinel.healthy) and self.clients.blocked(visitor(client))

    def watch_password(self, service: str, address: str, password: str, client: str) -> bool:
        """Mot de passe que Dovecot ne voit pas passer : la surveillance est prévenue d'ici."""
        if self.watched and not self.sentinel.allow(service, client, address, password):
            self.sentinel.tell(service, client, address, False, password, rejected=True)
            return False
        account = self.accounts.get(address)
        ok = self.main_password(address, account, password) if service == "webmail" and account else self.directory_password(address, password)
        # Webmail : la connexion est annoncée quand la session s'ouvre vraiment ; ici, seulement que ce mot de passe est bon, pour qu'il passe toujours.
        self.sentinel.tell(service, client, address, ok, password, final=not ok or service != "webmail")
        return ok

    def local_dav(self, address: str, password: str, client: str) -> bool:
        """Compte local, CalDAV et CardDAV : vérifié par Dovecot, qui applique et renseigne la surveillance. SOGo vérifie encore ensuite. Un logiciel envoie
        son mot de passe à chaque requête : la réponse vaut deux minutes."""
        key, now = digest(json.dumps([address, self.accounts.get(address)["stamp"], password])), time.monotonic()
        with self.lock:
            if self.local_ok.get(key, 0) > now:
                return True
        with self.dovecot_slots:
            ok = self.local_check(address, password, client, service="dav")
        if ok:
            with self.lock:
                self.local_ok = {k: v for k, v in self.local_ok.items() if v > now}
                self.local_ok[key] = now + RECENT_TTL
        return ok

    def begin(self, browser: str, address: str, **step) -> None:
        """Garde la première preuve en attendant la suite, avec l'état du compte à ce moment."""
        self.steps.put(browser, {"address": address, "stamp": self.accounts.get(address)["stamp"], "since": time.time(), "done": False, **step})

    def step(self, browser: str) -> dict | None:
        """Étape encore permise. Le mot de passe changé, le second facteur réinitialisé ou les sessions fermées depuis : la preuve ne vaut plus rien. Sans
        cela, une page laissée ouverte par un intrus lui rendrait la boîte juste après que l'administrateur l'a reprise."""
        step = self.steps.get(browser)
        account = self.accounts.get(step["address"]) if step else None
        if account is None or self.factors is None or not hmac.compare_digest(account["stamp"], step["stamp"]) or step["since"] <= self.factors.cut_at(step["address"]):
            self.steps.pop(browser)
            return None
        return step

    # ------------------------------------------------------------------ jetons

    def owner(self, token: str) -> str | None:
        """Adresse du compte ACTIF à qui appartient ce jeton, sinon None."""
        if not token or len(token) > 20000:
            return None
        row = self.store.session(token)
        if row is None:
            return self.bearer(token) if token.count(".") == 2 else None
        return row["address"] if self.valid(row) else None

    def valid(self, row) -> bool:
        """Session encore permise ; sinon elle est retirée."""
        address, account = row["address"], self.accounts.get(row["address"])
        ok = (account is not None and hmac.compare_digest(account["stamp"], row["stamp"])
              and (bool(row["factor"]) or not self.protected(address))              # ouverte avant que le second facteur soit exigé
              and (self.factors is None or row["created"] > self.factors.cut_at(address))
              and (row["method"] != "oidc" or self.recheck(row)))
        if not ok:
            self.store.drop(row["token"])
        return ok

    def recheck(self, row) -> bool:
        """La personne est-elle toujours autorisée par le fournisseur ? Une question toutes les cinq minutes, posée par une seule requête à la fois : un
        jeton de renouvellement ne sert souvent qu'une fois."""
        now, upstream = time.time(), json.loads(row["upstream"])
        if self.provider is None:
            return False
        if not upstream.get("refresh"):
            return now - row["created"] < WITHOUT_REFRESH
        if now - row["checked"] < RECHECK_EVERY:
            return True
        with self.lock:
            lock = self.rechecks.setdefault(row["token"], threading.Lock())
        if not lock.acquire(blocking=False):
            return now - row["checked"] < RECHECK_LIMIT
        try:
            current = self.store.run("SELECT * FROM sessions WHERE token = ?", row["token"]).fetchone()
            if current is None:
                return False
            if now - current["checked"] < RECHECK_EVERY:
                return True
            self.store.checked(row["token"], self.provider.refresh(json.loads(current["upstream"])))
            return True
        except oidc.ProviderDown as exc:
            print(f"Fournisseur d'identité : {exc}", file=sys.stderr)
            return now - row["checked"] < RECHECK_LIMIT
        except oidc.OidcError as exc:
            print(f"Session fermée par le fournisseur d'identité : {exc}", file=sys.stderr)
            return False
        finally:
            lock.release()
            with self.lock:
                self.rechecks.pop(row["token"], None)

    def bearer(self, token: str) -> str | None:
        """Jeton d'accès du fournisseur présenté par un logiciel de messagerie, si l'administrateur l'a permis."""
        if self.provider is None or not self.config["oidc"]["client_tokens"]:
            return None
        key, now = digest(token), time.monotonic()
        with self.lock:
            self.bearers = {k: v for k, v in self.bearers.items() if v[1] > now}
            name = self.bearers.get(key, ("",))[0]
        if not name:
            try:
                name = self.provider.bearer(token)
            except oidc.OidcError as exc:
                print(f"Jeton de messagerie refusé : {exc}", file=sys.stderr)
                return None
            address = self.accounts.resolve(name)
            if address is None or self.gone(address):
                return None
            with self.lock:
                self.bearers[key] = (name, now + BEARER_TTL)
        return self.accounts.resolve(name)


SERVICES = {"imap": "Courrier (IMAP)", "smtp": "Envoi", "webmail": "Webmail", "dav": "Agendas, contacts"}
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"}


def create_app(config_dir: Path = CONFIG_DIR, state_dir: Path = STATE_DIR, data_dir: Path = twofactor.DATA_DIR) -> Flask:
    app = Flask(__name__, template_folder=str(HERE / "sso_pages"), static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
    service = app.extensions["sso"] = Service(Path(config_dir), Path(state_dir), Path(data_dir))

    @app.after_request
    def headers(response):
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        return response

    def client() -> str:
        return request.headers.get("X-Real-IP", "")

    def same(given: str, expected: str) -> bool:
        return hmac.compare_digest(given.encode("utf-8", "surrogatepass"), expected.encode())

    # ------------------------------------------------------------------ pages publiques

    def browser() -> str:
        value = request.cookies.get(COOKIE, "")
        return value if re.fullmatch(r"[A-Za-z0-9_-]{43}", value) else ""

    def with_browser(response, value: str):
        response.set_cookie(COOKIE, value, secure=True, httponly=True, samesite="Lax", path="/")
        return response

    def csrf(value: str) -> str:
        return hmac.new(service.config["relay_secret"].encode(), f"formulaire:{value}".encode(), "sha256").hexdigest()

    def form(error: str = "", name: str = "", status: int = 200, signed_out: bool = False, ask_code: bool = False, provider_logout: str = ""):
        value = browser() or secrets.token_urlsafe(32)
        page = render_template("connexion.html", error=error, name=name, csrf=csrf(value), signed_out=signed_out, ask_code=ask_code, windows=service.kerberos is not None, passwords=passwords_allowed(),
                               provider=service.config["oidc"]["label"] if service.provider else "", provider_logout=provider_logout, account_link=portal_open())
        return with_browser(app.make_response((page, status)), value)

    def passwords_allowed() -> bool:
        return service.provider is None or service.config["oidc"]["password_form"]

    def admit(address: str, method: str, upstream: dict | None = None):
        """Première preuve acceptée. Compte protégé : le code, ou l'enrôlement s'il n'a pas encore de second facteur."""
        if method == "oidc" or not service.protected(address):
            return arrive(address, method, upstream or {}, method == "oidc")
        enrolled = service.enrolled(address)
        value = secrets.token_urlsafe(32)           # nouveau témoin : celui d'avant a pu être fixé par un tiers
        service.begin(value, address, method=method, upstream=upstream or {}, secret="" if enrolled else twofactor.new_secret())
        return ask_factor(value)

    def ask_factor(value: str, error: str = "", status: int = 200):
        step = service.step(value)
        if step is None:
            return form("La page avait expiré : recommencez.", status=400)
        if step["secret"]:
            return page("enrolement.html", value, status, error=error, address=step["address"], secret=step["secret"], forced=not step.get("portal"),
                        qr=qrsvg.modules(twofactor.otpauth(step["address"], step["secret"], service.config["hostname"])))
        return page("code.html", value, status, error=error)

    def page(template: str, value: str, status: int = 200, **context):
        return with_browser(app.make_response((render_template(template, csrf=csrf(value), **context), status)), value)

    def arrive(address: str, method: str, upstream: dict, factor: bool):
        """Toutes les preuves sont là : le webmail, ou le portail si c'est lui qui a demandé la connexion."""
        if request.cookies.get(DESTINATION) != "compte":
            return enter(address, method, upstream, factor)
        account = service.accounts.get(address)
        if account is None:
            return form("Ce compte n'a pas de boîte aux lettres active sur ce serveur.", status=403)
        value = secrets.token_urlsafe(32)
        service.store.open(address, account["stamp"], value, method, upstream, factor)
        service.sentinel.tell("webmail", client(), address, True, method=method)
        response = with_browser(redirect("/sso/compte", 303), value)
        response.delete_cookie(DESTINATION, secure=True, httponly=True, samesite="Lax", path="/")
        return response

    def enter(address: str, method: str, upstream: dict | None = None, factor: bool = False, code: str = "", proof: tuple | None = None):
        """Identité prouvée : ouvre la session dans SOGo et remet ses cookies à ce navigateur."""
        account = service.accounts.get(address)
        if account is None:
            return form("Ce compte n'a pas de boîte aux lettres active sur ce serveur.", status=403)
        # Un nouveau témoin de navigateur à chaque connexion : celui d'avant a pu être fixé par un tiers.
        value = secrets.token_urlsafe(32)
        token = service.store.open(address, account["stamp"], value, method, upstream or {}, factor, proof)
        try:
            with service.sogo_slots:
                status, data, cookies = service.sogo(address, token, request.host, client(), code)
        except Unavailable:
            service.store.drop(digest(token))
            return form("Le webmail démarre ou ne répond pas. Réessayez dans une minute.", address, 503)
        if status == 200 and cookies:
            service.sentinel.tell("webmail", client(), address, True, method=method)
            response = with_browser(redirect(f"/SOGo/so/{quote(address)}/", 303), value)
            for cookie in cookies:
                response.headers.add("Set-Cookie", cookie)
            return response
        service.store.drop(digest(token))
        if "totpMissingKey" in data or "totpInvalidKey" in data:
            current = browser() or value
            now = time.monotonic()
            with service.lock:
                service.pending = {k: v for k, v in service.pending.items() if v[0] > now}
                service.pending.setdefault(digest(current), (now + PENDING_TTL, address, method, upstream or {}, factor))
            return with_browser(form("Code refusé." if "totpInvalidKey" in data else "", status=403 if "totpInvalidKey" in data else 200, ask_code=True), current)
        print(f"SOGo a refusé la session (HTTP {status})", file=sys.stderr)
        return form("Le webmail a refusé d'ouvrir la session. Réessayez, puis prévenez votre administrateur.", address, 502)

    @app.get("/sso/ouvrir")
    def start():
        """SOGo envoie ici toute personne sans session."""
        if service.kerberos and service.inside(client()):
            return with_windows()
        if service.provider and service.config["oidc"]["auto"]:
            return to_provider()
        return form()

    @app.get("/sso/windows")
    def with_windows():
        """Session Windows (Kerberos). Sans ticket, le navigateur affiche la page qui accompagne le refus : la page de connexion ordinaire."""
        if service.kerberos is None:
            return form(status=404)
        if request.host != service.config["hostname"]:          # le ticket est demandé pour le nom affiché dans la barre d'adresse
            return redirect(f"https://{service.config['hostname']}/sso/windows", 302)
        scheme, _, token = request.headers.get("Authorization", "").partition(" ")
        if scheme.lower() != "negotiate" or not token.strip():
            page = form(status=401)
            page.headers["WWW-Authenticate"] = "Negotiate"
            return page
        try:
            address, answer = service.windows_login(token.strip())
        except Unavailable as exc:
            print(f"Connexion Windows : {exc}", file=sys.stderr)
            return form("La vérification de votre compte est momentanément indisponible. Réessayez dans une minute.", status=503)
        except krb.KerberosError as exc:
            print(f"Connexion Windows refusée : {exc}", file=sys.stderr)
            return form("Votre session Windows n'a pas été acceptée. Connectez-vous avec votre adresse et votre mot de passe.", status=403)
        if address is None:
            return form("Votre session Windows est reconnue, mais aucune boîte aux lettres active ne lui correspond sur ce serveur.", status=403)
        response = app.make_response(admit(address, "windows"))
        if answer:
            response.headers["WWW-Authenticate"] = f"Negotiate {answer}"
        return response

    @app.get("/sso/fournisseur")
    def to_provider():
        """Départ vers le fournisseur d'identité, depuis le nom d'hôte officiel : c'est le seul qu'il connaisse."""
        if service.provider is None:
            return form(status=404)
        hostname = service.config["hostname"]
        if request.host != hostname:
            return redirect(f"https://{hostname}/sso/fournisseur", 302)
        value = browser() or secrets.token_urlsafe(32)
        state, nonce, verifier = service.store.new_flow(value)
        try:
            url = service.provider.authorization_url(identity.redirect_uri(hostname), state, nonce, verifier)
        except oidc.OidcError as exc:
            print(f"Fournisseur d'identité : {exc}", file=sys.stderr)
            return form("Le service de connexion de l'entreprise ne répond pas. Réessayez dans une minute.", status=503)
        return with_browser(redirect(url, 302), value)

    @app.get("/sso/retour")
    def from_provider():
        flow = service.store.take_flow(request.args.get("state", ""), browser())
        if service.provider is None or flow is None:
            return form("Cette connexion a expiré ou n'a pas commencé dans ce navigateur : recommencez.", status=400)
        if "code" not in request.args:
            return form("La connexion a été annulée ou refusée par le service de votre entreprise.", status=403)
        try:
            with service.provider_slots:
                claims, upstream = service.provider.redeem(request.args["code"], flow["verifier"], identity.redirect_uri(service.config["hostname"]), flow["nonce"])
            name = service.provider.name(claims)
        except (oidc.ProviderDown, Unavailable) as exc:
            print(f"Fournisseur d'identité : {exc}", file=sys.stderr)
            return form("Le service de connexion de l'entreprise ne répond pas. Réessayez dans une minute.", status=503)
        except oidc.OidcError as exc:
            print(f"Connexion unique refusée : {exc}", file=sys.stderr)
            return form("La réponse du service de connexion de l'entreprise n'a pas été acceptée. Prévenez votre administrateur.", status=403)
        address = service.accounts.resolve(name)
        if address is None or service.gone(address):
            print(f"Connexion unique : aucun compte actif pour {name[:200]!r}", file=sys.stderr)
            return form("Votre identité est reconnue, mais aucune boîte aux lettres active ne lui correspond sur ce serveur.", status=403)
        return admit(address, "oidc", upstream)

    @app.get("/sso/connexion")
    def login_page():
        return form()

    @app.post("/sso/connexion")
    def login():
        value = browser()
        if not value or not same(request.form.get("csrf", ""), csrf(value)):
            return form("La page avait expiré : recommencez.", status=400)
        if not passwords_allowed():
            return form("La connexion par mot de passe est désactivée.", status=403)
        name = request.form.get("adresse", "").strip()[:254]
        try:
            address = service.form_login(name, request.form.get("motdepasse", ""), client())
        except Unavailable:
            return form("La vérification des mots de passe est momentanément indisponible. Réessayez dans une minute.", name, 503)
        if address is None:
            return form("Adresse ou mot de passe refusé. Après plusieurs échecs, attendez une demi-heure.", name, 403)
        return admit(address, "motdepasse")

    @app.post("/sso/verification")
    def factor_code():
        """Second facteur d'un compte protégé, après le mot de passe ou la session Windows."""
        value = browser()
        if not value or not same(request.form.get("csrf", ""), csrf(value)):
            return form("La page avait expiré : recommencez.", status=400)
        step = service.step(value)
        if step is None or step["secret"]:
            return form("La page avait expiré : recommencez.", status=400)
        try:
            kind = service.check_code(step["address"], request.form.get("code", ""), client())
        except TooMany:
            return ask_factor(value, "Trop de codes refusés. Attendez une demi-heure.", 429)
        if not kind:
            return ask_factor(value, "Code refusé. Attendez le code suivant, et vérifiez l'heure de votre téléphone.", 403)
        if service.steps.pop(value) is None:
            return form("La page avait expiré : recommencez.", status=400)
        return arrive(step["address"], step["method"], step["upstream"], True)

    @app.post("/sso/enrolement")
    def enrol():
        """Premier code : il prouve que l'application du téléphone est bien réglée. Les codes de secours ne sont montrés qu'ici."""
        value = browser()
        if not value or not same(request.form.get("csrf", ""), csrf(value)):
            return form("La page avait expiré : recommencez.", status=400)
        step = service.step(value)
        account = service.accounts.get(step["address"]) if step else None
        if step is None or account is None or not step["secret"] or step["done"]:
            return form("La page avait expiré : recommencez.", status=400)
        address = step["address"]
        try:
            codes = service.factors.enrol(address, twofactor.holder_of(account), step["secret"], request.form.get("code", "")[:40])
        except twofactor.FactorError as exc:                    # activée entre-temps dans un autre navigateur
            service.steps.pop(value)
            return form(f"{exc} : reconnectez-vous.", address, 409)
        if codes is None:
            return ask_factor(value, "Code refusé. Attendez le code suivant, et vérifiez l'heure de votre téléphone.", 403)
        service.factors.remember(address, visitor(client()))
        service.sentinel.changed("activation", client(), address)
        service.steps.put(value, {**step, "secret": "", "done": True})
        if step.get("portal"):
            service.store.strengthen(value, address)
        return page("codes.html", value, codes=codes, target="/sso/compte" if step.get("portal") else "", passwords=True)

    @app.post("/sso/continuer")
    def after_codes():
        value = browser()
        if not value or not same(request.form.get("csrf", ""), csrf(value)):
            return form("La page avait expiré : recommencez.", status=400)
        step = service.step(value) and service.steps.pop(value)
        if step is None or not step["done"] or step.get("portal"):
            return form("Votre second facteur est enregistré : reconnectez-vous.", status=400)
        return arrive(step["address"], step["method"], step["upstream"], True)

    # ------------------------------------------------------------------ portail de la personne

    def me():
        """Session de ce navigateur, ouverte par le webmail ou par le portail."""
        value = browser()
        return next((row for row in service.store.of_browser(value) if service.valid(row)), None) if value else None

    def portal_open() -> bool:
        return service.factors is not None or service.watched

    def portal(row, error: str = "", status: int = 200, notice: str = "", **shown):
        address = row["address"]
        account = service.accounts.get(address)
        if account is None:
            return form("Votre session est terminée : reconnectez-vous.", status=403)
        holder = twofactor.holder_of(account)
        factor = service.factors.factor(address, holder) if service.factors else None
        return page("compte.html", browser(), status, address=address, error=error, notice=notice, available=service.factors is not None,
                    since=factor["depuis"] if factor else 0, codes_left=len(json.loads(factor["secours"])) if factor else 0,
                    protected=service.protected(address), required=bool(account.get("required")), method=row["method"],
                    apps=service.factors.apps(address, holder) if service.factors else [], recent=[r for r in service.sentinel.recent(address) if r.get("debut", 0) >= account.get("since", 0)][:15], hostname=service.config["hostname"],
                    services=SERVICES, when=lambda at: time.strftime("%d/%m/%Y à %H:%M", time.localtime(at)), **shown)

    def proven(row) -> str:
        """Une session ouverte ne suffit pas pour changer un réglage : une page piégée du webmail, ou un poste laissé ouvert, en aurait autant. Renvoie le motif du refus."""
        address, given = row["address"], request.form.get("preuve", "")
        if service.enrolled(address):
            try:
                return "" if service.check_code(address, given, client()) else "Code refusé. Un code ne sert qu'une fois : attendez le suivant."
            except TooMany:
                return "Trop de codes refusés. Attendez une demi-heure."
        if row["method"] == "motdepasse":
            try:
                return "" if service.form_login(address, given, client()) == address else "Mot de passe refusé."
            except Unavailable:
                return "La vérification des mots de passe est momentanément indisponible. Réessayez dans une minute."
        return "" if time.time() - row["created"] < RECENT_PROOF else "Par sécurité, reconnectez-vous avant ce changement."

    @app.get("/sso/compte")
    def account_page():
        if not portal_open():
            return form(status=404)
        row = me()
        if row is not None:
            return portal(row)
        response = app.make_response(start())
        response.set_cookie(DESTINATION, "compte", max_age=900, secure=True, httponly=True, samesite="Lax", path="/")
        return response

    @app.get("/sso/reconnexion")
    def again():
        """Nouvelle preuve d'identité, puis retour au portail."""
        response = app.make_response(start())
        response.set_cookie(DESTINATION, "compte", max_age=900, secure=True, httponly=True, samesite="Lax", path="/")
        return response

    @app.post("/sso/webmail")
    def to_webmail():
        """Du portail au webmail, avec la même preuve. La session du portail est remplacée : un jeton de renouvellement ne sert qu'à une."""
        value = browser()
        row = me() if value and same(request.form.get("csrf", ""), csrf(value)) else None
        if row is None:
            return form("Votre session est terminée : reconnectez-vous.", status=403)
        service.store.drop(row["token"])
        return enter(row["address"], row["method"], json.loads(row["upstream"]), bool(row["factor"]), proof=(row["created"], row["checked"]))

    @app.post("/sso/compte/<action>")
    def account_change(action: str):
        value = browser()
        if not portal_open() or not value or not same(request.form.get("csrf", ""), csrf(value)):
            return form("La page avait expiré : recommencez.", status=400)
        row = me()
        if row is None:
            return form("Votre session est terminée : reconnectez-vous.", status=403)
        address = row["address"]
        account = service.accounts.get(address)
        if account is None or service.factors is None:
            return form(status=404)
        holder = twofactor.holder_of(account)
        if action == "retirer":                                 # restreindre un accès ne demande pas d'autre preuve
            ident = request.form.get("id", "")
            done = bool(re.fullmatch(r"[0-9]{1,15}", ident)) and service.factors.revoke_app(address, int(ident))
            return portal(row, notice="Mot de passe d'application retiré : le logiciel qui l'utilisait est déconnecté." if done else "", error="" if done else "Ce mot de passe d'application n'existe plus.")
        if action == "fermer":
            service.factors.publish_kick(address)
            service.factors.cut(address)
            return form("Toutes vos sessions sont fermées.", address)
        if action not in ("activer", "arreter", "codes", "creer"):
            return form(status=404)
        if action == "activer" and service.enrolled(address) or action in ("arreter", "codes") and not service.enrolled(address):
            return portal(row, "La page n'était plus à jour.", 409)
        if action == "arreter" and account.get("required"):
            return portal(row, "Votre administrateur exige la double authentification.", 403)
        if action == "creer" and not service.protected(address):
            return portal(row, "Activez d'abord la double authentification : sans elle, votre mot de passe habituel convient.", 409)
        try:
            label = twofactor.label_of(request.form.get("nom")) if action == "creer" else ""
        except twofactor.FactorError as exc:
            return portal(row, str(exc), 422)
        refused = proven(row)
        if refused:
            return portal(row, refused, 403, label=request.form.get("nom", "")[:60])
        if action == "activer":
            service.begin(value, address, method=row["method"], upstream={}, secret=twofactor.new_secret(), portal=True)
            return ask_factor(value)
        if action == "arreter":
            service.factors.remove(address)
            service.sentinel.changed("retrait", client(), address)
            return portal(row, notice="Double authentification arrêtée. Votre mot de passe habituel fonctionne de nouveau partout, dans une minute.")
        if action == "codes":
            codes = service.factors.new_codes(address)
            service.sentinel.changed("codes", client(), address)
            return page("codes.html", value, codes=codes, target="/sso/compte", passwords=False)
        try:
            password = service.factors.add_app(address, holder, label)
        except twofactor.FactorError as exc:
            return portal(row, str(exc), 422)
        service.sentinel.changed("application", client(), address)
        return portal(row, created=password, created_label=label)

    @app.post("/sso/code")
    def second_factor():
        """Code de double authentification du webmail (réglé par l'utilisateur dans ses préférences) : c'est SOGo qui le vérifie."""
        value = browser()
        if not value or not same(request.form.get("csrf", ""), csrf(value)):
            return form("La page avait expiré : recommencez.", status=400)
        with service.lock:
            waiting = service.pending.pop(digest(value), None)
        code = request.form.get("code", "").replace(" ", "")
        if waiting is None or waiting[0] < time.monotonic() or service.codes.blocked(waiting[1]):
            return form("La page avait expiré : recommencez.", status=400)
        service.codes.fail(waiting[1])          # compté avant la vérification : des essais simultanés ne passent pas au travers
        response = enter(*waiting[1:], code=code if re.fullmatch(r"[0-9]{6}", code) else "000000")
        if app.make_response(response).status_code == 303:
            service.codes.clear(waiting[1])
        return response

    @app.get("/sso/fin")
    def logout():
        value, url = browser(), ""
        for row in service.store.drop_browser(value) if value else []:
            if row["method"] == "oidc" and service.provider:
                with contextlib.suppress(oidc.OidcError):
                    url = service.provider.logout_url(json.loads(row["upstream"]), f"https://{service.config['hostname']}/sso/connexion")
        return form(signed_out=True, provider_logout=url)

    @app.get("/sso/style.css")
    def style():
        return Response((HERE / "sso_pages" / "style.css").read_text(encoding="utf-8"), mimetype="text/css", headers={"Cache-Control": "max-age=3600"})

    # ------------------------------------------------------------------ pour nginx

    @app.route("/interne/dav", methods=["GET", "POST", "PUT", "HEAD", "DELETE", "OPTIONS"])
    def dav():
        """Compte de l'annuaire : vérifié ici, puis présenté à SOGo avec son mot de passe interne (identity.dav_secret). Pour tout autre,
        l'en-tête est transmis tel quel : SOGo vérifie."""
        header = request.headers.get("Authorization", "")
        refused = Response(status=401, headers={"WWW-Authenticate": 'Basic realm="SOGo"'})
        untouched = Response(status=204, headers={"X-Sso-Authorization": header} if header else {})
        scheme, _, value = header.partition(" ")
        # En-tête que ce service ne sait pas lire : SOGo, plus tolérant, y vérifierait un mot de passe à l'insu de la surveillance.
        unreadable = refused if header and service.watched else untouched
        if scheme.lower() != "basic":
            return unreadable
        try:
            name, sep, password = base64.b64decode(value.strip(), validate=True).decode("utf-8").partition(":")
        except (binascii.Error, UnicodeDecodeError):
            return unreadable
        address = identity.fold(name.replace("%40", "@").strip())
        account = service.accounts.get(address)
        if not sep or account is None or not (account["directory"] or service.protected(address)):
            if not service.watched or not sep:
                return untouched if sep else unreadable
            if service.crowded(client()):
                return refused
            try:
                if account is None:
                    service.sentinel.tell("dav", client(), address[:254], False, password)
                    return refused
                if service.local_dav(address, password, client()):
                    return untouched
            except Unavailable:
                return "", 503
            service.clients.fail(visitor(client()))
            return refused
        if service.crowded(client()):
            return refused
        try:
            if not service.watch_password("dav", address, password, client()):
                seen = digest(f"{address}|{password}")
                if service.factors is None or not service.repeats.blocked(seen):
                    service.clients.fail(visitor(client()))
                service.repeats.fail(seen)
                return refused
        except Unavailable:
            return "", 503
        value = base64.b64encode(f"{address}:{service.internal(address, account)}".encode()).decode()
        return Response(status=204, headers={"X-Sso-Authorization": f"Basic {value}"})

    # ------------------------------------------------------------------ pour SOGo

    base = "http://127.0.0.1:11350/interne"

    @app.get("/interne/openid-configuration")
    def configuration():
        # Adresses relatives pour le navigateur : elles valent quel que soit le nom par lequel il a joint le webmail.
        return jsonify(issuer=base, authorization_endpoint="/sso/ouvrir", token_endpoint=f"{base}/jeton", userinfo_endpoint=f"{base}/profil",
                       end_session_endpoint="/sso/fin")

    @app.post("/interne/jeton")
    def token():
        kind = request.form.get("grant_type", "")
        if kind == "password":                                  # Dovecot
            address = identity.fold(request.form.get("username", ""))
            try:
                ok = service.directory_password(address, request.form.get("password", ""))
            except Unavailable:
                return jsonify(error="temporarily_unavailable"), 503
            # Un refus se dit par « active » : Dovecot 2.4 prend « invalid_grant » pour une panne. Le jeton ne sert à rien d'autre.
            return jsonify(access_token="mot-de-passe", active=ok, **({"email": address} if ok else {}))
        # « authorization_code » compris : un lien « /SOGo/?code=… » fabriqué par un tiers n'ouvre donc aucune session.
        return jsonify(error="unsupported_grant_type"), 400

    @app.get("/interne/profil")
    def profile():
        scheme, _, value = request.headers.get("Authorization", "").partition(" ")
        address = service.owner(value.strip()) if scheme.lower() == "bearer" else None
        return jsonify(sub=address, email=address) if address else (jsonify(error="invalid_token"), 401)

    # ------------------------------------------------------------------ pour Dovecot

    @app.post("/interne/introspection")
    def introspect():
        address = service.owner(request.form.get("token", ""))
        return jsonify(active=True, email=address) if address else jsonify(active=False)

    return app
