#!/usr/bin/env python3
"""Comptes de la console : mots de passe, rôles, double authentification, règles d'accès, jetons d'API.

  spambuntu-accounts login|code|self|manage|sync < JSON

Sécurité. La console (compte « spambuntu ») ne lit ni n'écrit les comptes : elle appelle ce programme root, qui
vérifie les mots de passe et les codes, applique les règles et inscrit chaque action dans le journal d'audit.
  /etc/spambuntu/secrets/accounts.json   0600 root    condensés des mots de passe, secrets TOTP, codes de secours
  /etc/spambuntu/console-accounts.json   0640 root:spambuntu   vue sans secret : rôles, droits, comptes actifs
Après une connexion complète (mot de passe, puis code si nécessaire), la console reçoit un ticket signé avec une clé
qu'elle ne connaît pas. Toute modification d'un compte exige ce ticket : une console détournée ne peut donc pas créer
d'administrateur sans qu'un administrateur se soit réellement connecté.

Compatibilité 0.3.0 : /etc/spambuntu/webui.json reste la porte de secours de root. Son compte est repris tel quel comme
administrateur ; s'il change (spambuntu-passwd, retour à une ancienne version), le nouveau mot de passe est repris à la
connexion suivante. À l'inverse, changer ce mot de passe dans la console met webui.json à jour.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import copy
import fcntl
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # exécuté avec python3 -I
import spambuntu_audit as auditlog  # noqa: E402

sys.modules.setdefault("spambuntu_accounts", sys.modules[__name__])     # lancé comme programme : une seule copie de ce module, donc une seule AccountError

ETC = Path("/etc/spambuntu")

# Droits : une page demande un droit, jamais un rôle. Un rôle est un ensemble de droits. Repris par webui/kit.py.
PERMISSIONS = {
    "dashboard.read": "Voir le tableau de bord et les menaces",
    "quarantine.read": "Consulter la quarantaine",
    "quarantine.act": "Libérer ou supprimer un message",
    "quarantine.danger": "Libérer un message dangereux",
    "journal.read": "Rechercher dans le journal",
    "config.read": "Voir les réglages",
    "config.write": "Modifier les réglages",
    "boxes.write": "Gérer les boîtes aux lettres et leurs mots de passe",
    "system.read": "Voir l'état du système",
    "system.write": "Mettre à jour, sauvegarder, redémarrer",
    "admin.users": "Gérer les administrateurs et le journal d'audit",
    "awareness.manage": "Lancer des exercices d'hameçonnage pour les utilisateurs",
    "archive.read": "Rechercher, lire, exporter et geler le courrier archivé",
    "account.self": "Gérer son propre compte",
}
ALWAYS = {"account.self"}                       # accordé à tout compte connecté
IMPLIES = {"quarantine.act": {"quarantine.read"}, "quarantine.danger": {"quarantine.act", "quarantine.read"},
           "config.write": {"config.read"}, "boxes.write": {"config.read"}, "system.write": {"system.read"}}
# Lire le courrier de tout le monde n'est pas de l'administration : le rôle Administrateur n'a pas ces droits d'office. Il peut les donner (c'est inscrit au journal).
RESERVED = {"archive.read"}
ROLES = {
    "admin": ("Administrateur", "Tous les droits, y compris les comptes et le journal d'audit, sauf la lecture de l'archive.", tuple(p for p in PERMISSIONS if p not in RESERVED)),
    "security": ("Sécurité", "Quarantaine complète, menaces, règles et réglages de filtrage. Ni comptes, ni boîtes aux lettres, ni redémarrage.",
                 ("dashboard.read", "quarantine.read", "quarantine.act", "quarantine.danger", "journal.read", "config.read",
                  "config.write", "system.read")),
    "support": ("Assistance", "Quarantaine ordinaire et journal, pour répondre aux utilisateurs. Aucun réglage.",
                ("dashboard.read", "quarantine.read", "quarantine.act", "journal.read")),
    "reader": ("Lecture seule", "Voir sans rien modifier.",
               ("dashboard.read", "quarantine.read", "journal.read", "config.read", "system.read")),
    "trainer": ("Sensibilisation", "Exercices d'hameçonnage pour les utilisateurs de l'organisation, et rien d'autre.", ("awareness.manage",)),
    "archivist": ("Archiviste", "Archive du courrier seulement : recherche, lecture, export et gel, chaque fois avec un motif inscrit au journal d'audit.", ("archive.read",)),
}
MAIN_ROLE = "admin"
POLICY = {
    "min_length": 12, "min_classes": 1, "history": 5, "max_age_days": 0, "require_totp": False,
    "session_hours": 8, "idle_minutes": 60, "allowed_networks": [], "audit_months": 24,
}
POLICY_LIMITS = {"min_length": (10, 64, "Longueur minimale"), "min_classes": (1, 4, "Types de caractères"), "history": (0, 24, "Mots de passe mémorisés"),
                 "max_age_days": (0, 730, "Durée de validité"), "session_hours": (1, 24, "Durée d'une session"),
                 "idle_minutes": (5, 1440, "Inactivité"), "audit_months": (3, 120, "Conservation du journal d'audit")}
USER_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,31}")
ROLE_RE = re.compile(r"[a-z][a-z0-9_-]{1,30}")
MAX_ACCOUNTS, MAX_ROLES, MAX_TOKENS, MAX_PASSWORD = 200, 50, 50, 256
CHALLENGE_TTL, ENROLL_TTL = 300, 900
TOTP_STEP, TOTP_DIGITS, TOTP_WINDOW = 30, 6, 1
RECOVERY_CODES = 10
ISSUER = "Spambuntu"
# Mots de passe les plus courants (listes publiques de fuites) : refusés seuls ou complétés par des chiffres et des signes.
COMMON = frozenset("""password motdepasse azerty azertyuiop qwerty qwertyuiop admin administrateur administrator root spambuntu
 letmein welcome bienvenue soleil bonjour changeme changezmoi iloveyou jetaime doudou loulou marseille chocolat
 football dragon monkey master superman batman princesse sunshine shadow passw0rd p@ssw0rd p@ssword password1 secret
 test essai demo ubuntu linux postfix rspamd proofpoint antispam messagerie entreprise societe france paris lyon
 000000 111111 123123 123321 1234 12345 123456 1234567 12345678 123456789 1234567890 654321 666666 987654321 abc123
 abcdef azerty123 qwerty123 aqwzsx wxcvbn qsdfgh""".split())


class AccountError(Exception):
    """Demande refusée (message destiné à l'utilisateur). `code` : précision pour la console."""

    def __init__(self, message: str, code: str = "refused"):
        super().__init__(message)
        self.code = code


# --------------------------------------------------------------------------- mots de passe (format de Werkzeug : lisible par la 0.3.0)

def hash_password(password: str) -> str:
    n, r, p = 32768, 8, 1
    salt = secrets.token_urlsafe(12)
    digest = hashlib.scrypt(password.encode(), salt=salt.encode(), n=n, r=r, p=p, maxmem=132 * n * r * p).hex()
    return f"scrypt:{n}:{r}:{p}${salt}${digest}"


def check_password(stored: str, password: str) -> bool:
    """scrypt ou pbkdf2 (formats de Werkzeug), paramètres bornés."""
    try:
        method, salt, digest = str(stored).split("$", 2)
        name, *args = method.split(":")
        if name == "scrypt":
            n, r, p = (int(a) for a in args) if args else (32768, 8, 1)
            if not (n <= 2 ** 17 and r <= 16 and p <= 4):
                return False
            found = hashlib.scrypt(password.encode(), salt=salt.encode(), n=n, r=r, p=p, maxmem=132 * n * r * p).hex()
        elif name == "pbkdf2":
            algo, rounds = args[0], int(args[1]) if len(args) > 1 else 600000
            if algo not in ("sha256", "sha512") or not 1000 <= rounds <= 5_000_000:
                return False
            found = hashlib.pbkdf2_hmac(algo, password.encode(), salt.encode(), rounds).hex()
        else:
            return False
        return hmac.compare_digest(found, digest)
    except (ValueError, IndexError, OverflowError):
        return False


def check_strength(password, user: str, name: str, policy: dict) -> None:
    if not isinstance(password, str) or not password:
        raise AccountError("Saisissez un nouveau mot de passe")
    if len(password) > MAX_PASSWORD:
        raise AccountError(f"Le mot de passe doit contenir {MAX_PASSWORD} caractères au plus")
    if any(ord(c) < 32 for c in password):
        raise AccountError("Le mot de passe contient un caractère de contrôle")
    if len(password) < policy["min_length"]:
        raise AccountError(f"Le mot de passe doit contenir au moins {policy['min_length']} caractères")
    classes = sum(bool(re.search(p, password)) for p in (r"[a-zà-ÿ]", r"[A-ZÀ-Þ]", r"\d", r"[^\w\s]|_|\s"))
    if classes < policy["min_classes"]:
        raise AccountError(f"Le mot de passe doit mélanger au moins {policy['min_classes']} types de caractères : minuscules, majuscules, chiffres, signes")
    lowered = password.lower()
    core = re.sub(r"[\W\d_]+$", "", re.sub(r"^[\W\d_]+", "", lowered))
    if lowered in COMMON or core in COMMON or re.fullmatch(r"(.{1,4})\1+", lowered) or len(set(lowered)) < 4:
        raise AccountError("Ce mot de passe est trop courant : choisissez plutôt une phrase de plusieurs mots")
    parts = [user, *re.split(r"[\s._-]+", (name or "").lower())]
    if any(len(p) >= 4 and p in lowered and len(lowered) - len(p) < 8 for p in parts):
        raise AccountError("Le mot de passe ne doit pas reposer sur le nom du compte")


def random_password() -> str:
    alphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "-".join("".join(secrets.choice(alphabet) for _ in range(5)) for _ in range(4))


# --------------------------------------------------------------------------- double authentification (RFC 4226, RFC 6238)

def hotp(secret: bytes, counter: int, digits: int = TOTP_DIGITS) -> str:
    digest = hmac.new(secret, counter.to_bytes(8, "big"), hashlib.sha1).digest()
    offset = digest[-1] & 15
    return str((int.from_bytes(digest[offset:offset + 4], "big") & 0x7FFFFFFF) % 10 ** digits).zfill(digits)


def totp_counter(secret_b32: str, code: str, last: int, now: float | None = None):
    """Compteur auquel correspond le code, ou None. Un compteur déjà accepté (`last`) ou plus ancien est refusé : pas de rejeu."""
    code = re.sub(r"\s", "", code or "")
    if not re.fullmatch(r"[0-9]{%d}" % TOTP_DIGITS, code):
        return None
    try:
        secret = base64.b32decode(secret_b32)
    except (ValueError, TypeError):
        return None
    current, found = int((now or time.time()) // TOTP_STEP), None
    for counter in range(current - TOTP_WINDOW, current + TOTP_WINDOW + 1):
        if hmac.compare_digest(hotp(secret, counter), code) and counter > last:
            found = counter
    return found


def otpauth_uri(user: str, secret_b32: str, host: str = "") -> str:
    label = urllib.parse.quote(f"{ISSUER}:{user}" + (f"@{host}" if host else ""))
    return f"otpauth://totp/{label}?secret={secret_b32}&issuer={ISSUER}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_STEP}"


def new_recovery_codes() -> tuple:
    """(codes à montrer une fois, condensés à garder). 80 bits d'aléa par code : un condensé simple suffit."""
    codes = []
    for _ in range(RECOVERY_CODES):
        raw = base64.b32encode(secrets.token_bytes(10)).decode().lower()
        codes.append("-".join(raw[i:i + 4] for i in range(0, 16, 4)))
    return codes, [recovery_hash(c) for c in codes]


def recovery_hash(code: str) -> str:
    return hashlib.sha256(b"recovery|" + re.sub(r"[^a-z2-7]", "", code.lower()).encode()).hexdigest()


# --------------------------------------------------------------------------- validation

def _text(value, label: str, limit: int, empty: bool = True) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str) or len(value.strip()) > limit or re.search(r"[\x00-\x1f\x7f<>]", value):
        raise AccountError(f"{label} : {limit} caractères au plus, sans < ni >")
    if not value.strip() and not empty:
        raise AccountError(f"{label} : valeur obligatoire")
    return value.strip()


def _email(value) -> str:
    text = _text(value, "Adresse", 254)
    if text and not re.fullmatch(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+", text):
        raise AccountError(f"Adresse invalide : « {text[:60]} »")
    return text.lower()


def username(value) -> str:
    text = str(value or "").strip().lower()
    if not USER_RE.fullmatch(text):
        raise AccountError("Identifiant : 1 à 32 caractères parmi lettres sans accent, chiffres, point, tiret et souligné")
    return text


def permission_set(values) -> list:
    if not isinstance(values, list) or any(v not in PERMISSIONS for v in values):
        raise AccountError("Droit inconnu")
    wanted = set(values) | {i for v in values for i in IMPLIES.get(v, ())}
    return [p for p in PERMISSIONS if p in wanted and p not in ALWAYS]


def validate_policy(raw) -> dict:
    if not isinstance(raw, dict) or set(raw) - set(POLICY):
        raise AccountError("Règles d'accès : réglage inconnu")
    policy = {**copy.deepcopy(POLICY), **raw}
    for key, (low, high, label) in POLICY_LIMITS.items():
        try:
            value = int(str(policy[key]).strip())
        except ValueError:
            raise AccountError(f"{label} : nombre entier attendu") from None
        if not low <= value <= high:
            raise AccountError(f"{label} : valeur entre {low} et {high} attendue")
        policy[key] = value
    if 0 < policy["max_age_days"] < 30:
        raise AccountError("Durée de validité : 0 (sans limite) ou au moins 30 jours")
    if not isinstance(policy["require_totp"], bool):
        raise AccountError("Double authentification obligatoire : oui ou non attendu")
    networks = []
    if not isinstance(policy["allowed_networks"], list) or len(policy["allowed_networks"]) > 100:
        raise AccountError("Réseaux autorisés : 100 au plus")
    for item in policy["allowed_networks"]:
        try:
            net = str(ipaddress.ip_network(str(item).strip(), strict=False))
        except ValueError:
            raise AccountError(f"Réseau invalide : « {str(item)[:60]} »") from None
        if net not in networks:
            networks.append(net)
    policy["allowed_networks"] = networks
    return policy


def network_allowed(ip: str, networks) -> bool:
    """Vide : tout est autorisé. La machine elle-même l'est toujours."""
    if not networks:
        return True
    try:
        address = ipaddress.ip_address(str(ip).split("%")[0])
        address = getattr(address, "ipv4_mapped", None) or address
    except ValueError:
        return False
    return address.is_loopback or any(address in ipaddress.ip_network(n) for n in networks)


def hash_token(token: str) -> str:
    return hashlib.sha256(b"api|" + token.encode()).hexdigest()


# --------------------------------------------------------------------------- magasin

def write_private(path: Path, data: dict, mode: int = 0o600, group: str = "") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=1)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        if group:
            with contextlib.suppress(KeyError, OSError, ImportError):
                import grp
                os.chown(tmp, -1, grp.getgrnam(group).gr_gid)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


class Store:
    """Comptes, rôles et règles d'accès. Chaque opération est faite sous verrou et inscrite dans le journal d'audit."""

    def __init__(self, etc: Path = ETC, audit: auditlog.Audit | None = None, directory=None):
        self.etc = Path(etc)
        self.path = self.etc / "secrets" / "accounts.json"
        self.public_path = self.etc / "console-accounts.json"
        self.webui_path = self.etc / "webui.json"
        self.audit = audit or auditlog.Audit()
        self.directory = directory                  # connexion par annuaire (spambuntu_adminldap), facultative

    # ------------------------------------------------------------------ lecture et écriture

    @contextlib.contextmanager
    def open(self):
        """Données sous verrou ; réécrites (avec la vue publique) si elles ont changé, ou si cette vue ne leur correspond plus."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path.parent / ".accounts.lock", "a", encoding="ascii") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            data = self._load()
            before = json.dumps(data, sort_keys=True)
            self._import_webui(data)
            try:
                yield data
            finally:
                if json.dumps(data, sort_keys=True) != before or self._outdated(data):
                    self._save(data)

    def _outdated(self, data: dict) -> bool:
        """La vue publique manque, ou elle a été écrite par une version dont les rôles n'avaient pas les mêmes droits."""
        try:
            return json.loads(self.public_path.read_text(encoding="utf-8")) != json.loads(json.dumps(self.public(data)))
        except (OSError, ValueError):
            return True

    def _load(self) -> dict:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or not isinstance(data.get("accounts"), dict):
                raise ValueError
        except FileNotFoundError:
            data = {"format": 1, "key": secrets.token_hex(32), "legacy": "", "accounts": {}, "roles": {}, "policy": {}, "tokens": {}}
        except (OSError, ValueError):
            raise AccountError("Fichier des comptes illisible : lancez « spambuntu-passwd --reset-accounts » sur l'appliance", "broken") from None
        data["policy"] = validate_policy({k: v for k, v in data.get("policy", {}).items() if k in POLICY})
        return data

    def _save(self, data: dict) -> None:
        write_private(self.path, data)
        write_private(self.public_path, self.public(data), 0o640, "spambuntu")

    def _webui(self) -> dict:
        try:
            conf = json.loads(self.webui_path.read_text(encoding="utf-8"))
            return conf if isinstance(conf, dict) else {}
        except (OSError, ValueError):
            return {}

    @staticmethod
    def _legacy_mark(conf: dict) -> str:
        return hashlib.sha256(f"{conf.get('admin_user')}|{conf.get('password_hash')}".encode()).hexdigest()

    def _import_webui(self, data: dict) -> None:
        """Reprend le compte de webui.json (0.3.0, spambuntu-passwd) quand il a changé."""
        conf = self._webui()
        user = str(conf.get("admin_user") or "").strip().lower()
        if not conf.get("password_hash") or not USER_RE.fullmatch(user):
            return
        mark = self._legacy_mark(conf)
        if data["legacy"] == mark:
            return
        account = data["accounts"].get(user)
        if account is None:
            data["accounts"][user] = self._new_account("", "", MAIN_ROLE, str(conf["password_hash"]), "systeme")
        else:
            account.update(password=str(conf["password_hash"]), role=MAIN_ROLE, source="local", enabled=True, must_change=False,
                           changed_at=int(time.time()), gen=account["gen"] + 1)
        data["legacy"] = mark
        self._log("account.imported", "systeme", "", user=user)

    def _sync_webui(self, data: dict, user: str = "") -> None:
        """webui.json suit le mot de passe de son compte ; s'il n'est plus administrateur, un autre prend sa place."""
        conf = self._webui()
        if not conf:
            return
        current = str(conf.get("admin_user") or "").lower()
        if not self._is_main(data, current):
            current = next((u for u in sorted(data["accounts"]) if self._is_main(data, u)), "")
        elif user and user != current:
            return
        if not current:
            return
        wanted = {**conf, "admin_user": current, "password_hash": data["accounts"][current]["password"]}
        if wanted != conf:
            write_private(self.webui_path, wanted, 0o640, "spambuntu")
        data["legacy"] = self._legacy_mark(wanted)

    @staticmethod
    def _new_account(name: str, email: str, role: str, password: str, by: str, must_change: bool = False) -> dict:
        now = int(time.time())
        return {"name": name, "email": email, "role": role, "enabled": True, "password": password, "changed_at": now, "must_change": must_change,
                "gen": secrets.randbelow(2 ** 30) + 1, "history": [], "totp": None, "pending": None, "recovery": [], "created_at": now,
                "created_by": by, "last_login": 0, "last_ip": "", "source": "local"}

    def _log(self, event: str, actor: str, ip: str, **detail) -> None:
        """Le journal ne doit jamais empêcher une connexion de secours (disque plein…) : l'erreur est signalée sur la sortie d'erreur."""
        try:
            self.audit.append(event, actor, ip, detail)
        except (auditlog.AuditError, OSError) as exc:
            print(f"Journal d'audit indisponible : {exc}", file=sys.stderr)

    # ------------------------------------------------------------------ rôles

    @staticmethod
    def roles(data: dict) -> dict:
        out = {k: {"name": n, "description": d, "permissions": [p for p in perms if p not in ALWAYS], "builtin": True} for k, (n, d, perms) in ROLES.items()}
        out.update({k: {**r, "builtin": False} for k, r in data["roles"].items() if k not in out})
        return out

    def permissions_of(self, data: dict, user: str) -> set:
        account = data["accounts"].get(user) or {}
        role = self.roles(data).get(account.get("role"))
        return set(role["permissions"]) | ALWAYS if role and account.get("enabled") else set()

    def _grantable(self, data: dict, actor: str) -> set:
        """Droits que ce compte peut donner : les siens et, pour un administrateur, ceux que son propre rôle n'a pas."""
        return self.permissions_of(data, actor) | (RESERVED if data["accounts"].get(actor, {}).get("role") == MAIN_ROLE else set())

    def holder(self, ticket, permission: str, now: float | None = None) -> str:
        """Compte au nom de qui un autre programme root va agir : ticket valable, et droit que son rôle lui donne aujourd'hui. AccountError sinon."""
        with self.open() as data:
            user = self._verify(data, "ticket", ticket, now or time.time())["u"]
            if permission not in self.permissions_of(data, user):
                raise AccountError(f"Votre compte n'a pas ce droit : {PERMISSIONS[permission].lower()}", "forbidden")
        return user

    def _is_main(self, data: dict, user: str) -> bool:
        account = data["accounts"].get(user)
        return bool(account and account["enabled"] and account["role"] == MAIN_ROLE and account["source"] == "local")

    def _keep_one_admin(self, data: dict) -> None:
        if not any(self._is_main(data, u) for u in data["accounts"]):
            raise AccountError("Impossible : il doit rester au moins un administrateur actif. Donnez d'abord ce rôle à un autre compte.")

    def public(self, data: dict) -> dict:
        """Vue lue par la console à chaque requête : aucun secret."""
        accounts = {}
        for user, a in data["accounts"].items():
            accounts[user] = {k: a[k] for k in ("name", "email", "role", "enabled", "gen", "must_change", "changed_at", "created_at", "created_by",
                                                "last_login", "last_ip", "source")}
            accounts[user].update(totp=bool(a["totp"]), totp_since=(a["totp"] or {}).get("since", 0), recovery_left=len(a["recovery"]))
        tokens = {k: {x: t[x] for x in ("name", "hash", "permissions", "created_at", "created_by", "expires_at")} for k, t in data["tokens"].items()}
        return {"accounts": accounts, "roles": self.roles(data), "policy": data["policy"], "tokens": tokens,
                "directory": {k: v for k, v in (data.get("directory") or {}).items() if k != "mark"}}

    # ------------------------------------------------------------------ jetons signés remis à la console

    @staticmethod
    def _sign(data: dict, kind: str, fields: dict) -> str:
        payload = base64.urlsafe_b64encode(json.dumps({"k": kind, **fields}, sort_keys=True).encode()).decode().rstrip("=")
        return payload + "." + hmac.new(bytes.fromhex(data["key"]), f"{kind}|{payload}".encode(), hashlib.sha256).hexdigest()

    @staticmethod
    def _verify(data: dict, kind: str, token, now: float) -> dict:
        try:
            payload, mac = str(token).split(".")
            if not hmac.compare_digest(mac, hmac.new(bytes.fromhex(data["key"]), f"{kind}|{payload}".encode(), hashlib.sha256).hexdigest()):
                raise ValueError
            fields = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
            account = data["accounts"].get(fields["u"])
            if fields["x"] < now or not account or not account["enabled"] or account["gen"] != fields["g"]:
                raise ValueError
        except (ValueError, KeyError, TypeError):
            raise AccountError("Votre session n'est plus valable : reconnectez-vous", "expired") from None
        return fields

    def _ticket(self, data: dict, user: str, now: float) -> dict:
        account = data["accounts"][user]
        return {"user": user, "gen": account["gen"], "ticket": self._sign(data, "ticket", {"u": user, "g": account["gen"], "x": int(now + 86400)})}

    # ------------------------------------------------------------------ connexion

    def login(self, payload: dict, now: float | None = None) -> dict:
        now = now or time.time()
        user = str(payload.get("user") or "").strip().lower()[:64]
        password = str(payload.get("password") or "")[:MAX_PASSWORD + 1]
        ip = str(payload.get("ip") or "")[:45]
        found = None
        if self.directory and USER_RE.fullmatch(user) and password:
            with self.open() as data:
                local = data["accounts"].get(user, {}).get("source") == "local"         # un compte local passe toujours avant l'annuaire
                access = copy.deepcopy(data.get("directory") or {})
            if not local and access.get("enabled"):
                found = self.directory.login(access, user, password)                    # hors verrou : l'annuaire peut être lent
        with self.open() as data:
            account = data["accounts"].get(user)
            if account is None or account["source"] == "directory":
                if found:
                    account = self._directory_account(data, user, found, ip)
                    ok = True
                else:
                    ok = False
                    if account is None:
                        hash_password(password)             # même durée, que le compte existe ou non
            else:
                ok = check_password(account["password"], password)
            if not ok or not account["enabled"]:
                reason = "mot de passe" if account else "compte inconnu"
                self._log("login.fail", user if USER_RE.fullmatch(user) else "inconnu", ip, reason=reason if not ok else "compte désactivé")
                raise AccountError("Identifiant ou mot de passe incorrect.", "credentials")
            if account["totp"]:
                challenge = self._sign(data, "code", {"u": user, "g": account["gen"], "x": int(now + CHALLENGE_TTL), "r": secrets.token_hex(8)})
                return {"ok": True, "step": "code", "user": user, "challenge": challenge}
            return self._logged_in(data, user, ip, now)

    def code(self, payload: dict, now: float | None = None) -> dict:
        """Second facteur : code TOTP, ou code de secours (consommé)."""
        now = now or time.time()
        ip, code = str(payload.get("ip") or "")[:45], str(payload.get("code") or "")[:40]
        with self.open() as data:
            user = self._verify(data, "code", payload.get("challenge"), now)["u"]
            account = data["accounts"][user]
            if not account["totp"]:
                raise AccountError("La double authentification a été retirée : reconnectez-vous", "expired")
            kind = self._second_factor(account, code, now)
            if kind == "recovery":
                self._log("login.recovery", user, ip, recovery_left=len(account["recovery"]))
            elif not kind:
                self._log("login.totp_fail", user, ip)
                raise AccountError("Code incorrect ou déjà utilisé. Attendez le code suivant.", "code")
            return self._logged_in(data, user, ip, now)

    @staticmethod
    def _second_factor(account: dict, code: str, now: float) -> str:
        """« totp », « recovery » ou « »."""
        counter = totp_counter(account["totp"]["secret"], code, account["totp"]["last"], now)
        if counter is not None:
            account["totp"]["last"] = counter
            return "totp"
        digest = recovery_hash(code)
        if len(re.sub(r"[^a-z2-7]", "", code.lower())) == 16 and digest in account["recovery"]:
            account["recovery"].remove(digest)
            return "recovery"
        return ""

    def _logged_in(self, data: dict, user: str, ip: str, now: float) -> dict:
        account = data["accounts"][user]
        account.update(last_login=int(now), last_ip=ip)
        self._log("login.ok", user, ip, role=account["role"], double=bool(account["totp"]))
        return {"ok": True, "step": "done", **self._ticket(data, user, now)}

    def _directory_account(self, data: dict, user: str, found: dict, ip: str) -> dict:
        """Compte d'annuaire : créé à la première connexion, rôle et nom repris à chaque connexion."""
        role = found["role"] if found["role"] in self.roles(data) else ""
        if not role:
            raise AccountError("Votre compte d'annuaire n'a accès à aucun rôle de la console.", "credentials")
        account = data["accounts"].get(user)
        if account is None:
            if len(data["accounts"]) >= MAX_ACCOUNTS:
                raise AccountError("Trop de comptes")
            account = data["accounts"][user] = {**self._new_account("", "", role, "", "annuaire"), "source": "directory"}
            self._log("account.create", "annuaire", ip, user=user, role=role)
        elif account["role"] != role:
            self._log("account.update", "annuaire", ip, user=user, fields=["role"], role=role)
        account.update(role=role, name=str(found.get("name") or "")[:80], email=str(found.get("email") or "")[:254])
        return account

    # ------------------------------------------------------------------ son propre compte

    def self_service(self, payload: dict, now: float | None = None) -> dict:
        now = now or time.time()
        ip, action = str(payload.get("ip") or "")[:45], payload.get("action")
        with self.open() as data:
            user = self._verify(data, "ticket", payload.get("ticket"), now)["u"]
            account, policy = data["accounts"][user], data["policy"]
            local = account["source"] == "local"

            def confirm_password():
                if local and not check_password(account["password"], str(payload.get("password") or "")[:MAX_PASSWORD + 1]):
                    self._log("login.fail", user, ip, reason="confirmation du mot de passe")
                    raise AccountError("Mot de passe actuel incorrect", "credentials")

            if action == "password":
                if not local:
                    raise AccountError("Ce mot de passe se change dans l'annuaire")
                confirm_password()
                self._set_password(account, user, payload.get("new"), policy)
                self._sync_webui(data, user)
                self._log("account.password", user, ip, user=user)
                return {"ok": True, **self._ticket(data, user, now)}
            if action == "profile":
                account.update(name=_text(payload.get("name"), "Nom", 80), email=_email(payload.get("email")))
                self._log("account.update", user, ip, user=user, fields=["name", "email"])
                return {"ok": True}
            if action == "totp_begin":
                if account["totp"]:
                    raise AccountError("La double authentification est déjà active")
                if account["pending"] and now - account["pending"]["at"] < ENROLL_TTL and not payload.get("renew"):
                    secret = account["pending"]["secret"]           # recharger la page ne change pas le QR code
                else:
                    secret = base64.b32encode(secrets.token_bytes(20)).decode()
                    account["pending"] = {"secret": secret, "at": int(now)}
                return {"ok": True, "secret": secret, "uri": otpauth_uri(user, secret, _hostname())}
            if action == "totp_confirm":
                pending = account["pending"]
                if not pending or now - pending["at"] > ENROLL_TTL:
                    account["pending"] = None
                    raise AccountError("La demande a expiré : recommencez avec le nouveau QR code", "expired_enroll")
                counter = totp_counter(pending["secret"], str(payload.get("code") or ""), 0, now)
                if counter is None:
                    raise AccountError("Code incorrect : vérifiez l'heure du téléphone et saisissez le code affiché", "code")
                codes, account["recovery"] = new_recovery_codes()
                account["totp"] = {"secret": pending["secret"], "last": counter, "since": int(now)}
                account["pending"] = None
                self._log("account.totp_on", user, ip, user=user)
                return {"ok": True, "codes": codes}
            if action in ("totp_off", "recovery"):
                if not account["totp"]:
                    raise AccountError("La double authentification n'est pas active")
                confirm_password()
                if action == "totp_off":
                    if policy["require_totp"]:
                        raise AccountError("La double authentification est obligatoire sur cette console")
                    account.update(totp=None, recovery=[], pending=None)
                    self._log("account.totp_off", user, ip, user=user)
                    return {"ok": True}
                codes, account["recovery"] = new_recovery_codes()
                self._log("account.recovery", user, ip, user=user)
                return {"ok": True, "codes": codes}
            raise AccountError("Action inconnue")

    def _set_password(self, account: dict, user: str, password, policy: dict, must_change: bool = False) -> None:
        check_strength(password, user, account["name"], policy)
        previous = [account["password"], *account["history"]][:max(policy["history"], 1)]
        if any(check_password(h, password) for h in previous if h):
            raise AccountError("Ce mot de passe a déjà été utilisé : choisissez-en un autre")
        account["history"] = [h for h in [account["password"], *account["history"]] if h][:max(policy["history"] - 1, 0)]
        account.update(password=hash_password(password), changed_at=int(time.time()), must_change=must_change, gen=account["gen"] + 1)

    # ------------------------------------------------------------------ gestion (droit admin.users)

    def manage(self, payload: dict, now: float | None = None) -> dict:
        now = now or time.time()
        ip, action = str(payload.get("ip") or "")[:45], payload.get("action")
        with self.open() as data:
            actor = self._verify(data, "ticket", payload.get("ticket"), now)["u"]
            if "admin.users" not in self.permissions_of(data, actor):
                raise AccountError("Votre compte n'a pas le droit de gérer les administrateurs", "forbidden")
            work = copy.deepcopy(data)
            handler = getattr(self, f"_do_{action}", None) if isinstance(action, str) and re.fullmatch(r"[a-z_]{3,30}", action) else None
            if handler is None:
                raise AccountError("Action inconnue")
            result = handler(work, actor, ip, payload, now) or {}
            self._keep_one_admin(work)
            event = result.pop("_event", None)                      # une action refusée ne laisse ni modification ni trace trompeuse
            data.clear()
            data.update(work)
            if event:
                self._log(event[0], actor, ip, **event[1])
            return {"ok": True, **result}

    def _target(self, data: dict, actor: str, payload: dict) -> tuple:
        user = str(payload.get("user") or "").lower()
        account = data["accounts"].get(user)
        if account is None:
            raise AccountError("Ce compte n'existe plus")
        if not self.permissions_of({**data, "accounts": {user: {**account, "enabled": True}}}, user) <= self._grantable(data, actor):
            raise AccountError("Ce compte a des droits que vous n'avez pas : seul un administrateur peut le modifier", "forbidden")
        return user, account

    def _role(self, data: dict, actor: str, role) -> str:
        known = self.roles(data)
        if role not in known:
            raise AccountError("Rôle inconnu")
        if not set(known[role]["permissions"]) <= self._grantable(data, actor):
            raise AccountError("Vous ne pouvez pas donner un rôle qui a plus de droits que le vôtre", "forbidden")
        return role

    def _do_create(self, data, actor, ip, payload, now):
        user = username(payload.get("user"))
        if user in data["accounts"]:
            raise AccountError(f"Le compte « {user} » existe déjà")
        if len(data["accounts"]) >= MAX_ACCOUNTS:
            raise AccountError(f"{MAX_ACCOUNTS} comptes au plus")
        role, name, email = self._role(data, actor, payload.get("role")), _text(payload.get("name"), "Nom", 80), _email(payload.get("email"))
        generated = "" if payload.get("password") else random_password()
        password = payload.get("password") or generated
        if not generated:
            check_strength(password, user, name, data["policy"])
        data["accounts"][user] = self._new_account(name, email, role, hash_password(password), actor, bool(generated) or bool(payload.get("must_change")))
        return {"user": user, "password": generated, "_event": ("account.create", {"user": user, "role": role})}

    def _do_update(self, data, actor, ip, payload, now):
        user, account = self._target(data, actor, payload)
        fields = []
        if account["source"] == "local":
            new = {"name": _text(payload.get("name", account["name"]), "Nom", 80), "email": _email(payload.get("email", account["email"]))}
            if payload.get("role", account["role"]) != account["role"]:
                new["role"] = self._role(data, actor, payload["role"])
            fields = [k for k, v in new.items() if account[k] != v]
            account.update(new)
        if fields:
            self._sync_webui(data)
            return {"_event": ("account.update", {"user": user, "fields": fields, **({"role": account["role"]} if "role" in fields else {})})}

    def _do_enable(self, data, actor, ip, payload, now):
        user, account = self._target(data, actor, payload)
        account["enabled"] = True
        return {"_event": ("account.enable", {"user": user})}

    def _do_disable(self, data, actor, ip, payload, now):
        user, account = self._target(data, actor, payload)
        if user == actor:
            raise AccountError("Vous ne pouvez pas désactiver votre propre compte")
        account.update(enabled=False, gen=account["gen"] + 1)
        self._keep_one_admin(data)
        self._sync_webui(data)
        return {"_event": ("account.disable", {"user": user})}

    def _do_delete(self, data, actor, ip, payload, now):
        user, _ = self._target(data, actor, payload)
        if user == actor:
            raise AccountError("Vous ne pouvez pas supprimer votre propre compte")
        del data["accounts"][user]
        self._keep_one_admin(data)
        self._sync_webui(data)
        return {"_event": ("account.delete", {"user": user})}

    def _do_reset(self, data, actor, ip, payload, now):
        """Mot de passe provisoire, à changer à la prochaine connexion."""
        user, account = self._target(data, actor, payload)
        if account["source"] != "local":
            raise AccountError("Ce mot de passe se change dans l'annuaire")
        password = random_password()
        self._set_password(account, user, password, {**data["policy"], "min_classes": 1, "min_length": 10}, must_change=True)
        self._sync_webui(data, user)
        return {"password": password, "_event": ("account.reset", {"user": user})}

    def _do_require_change(self, data, actor, ip, payload, now):
        user, account = self._target(data, actor, payload)
        account["must_change"] = True
        return {"_event": ("account.update", {"user": user, "fields": ["must_change"]})}

    def _do_totp_reset(self, data, actor, ip, payload, now):
        user, account = self._target(data, actor, payload)
        account.update(totp=None, recovery=[], pending=None, gen=account["gen"] + 1)
        return {"_event": ("account.totp_off", {"user": user})}

    def _do_role_save(self, data, actor, ip, payload, now):
        role = str(payload.get("role") or "")
        name = _text(payload.get("name"), "Nom du rôle", 40, empty=False)
        permissions = permission_set(payload.get("permissions") or [])
        if not permissions:
            raise AccountError("Choisissez au moins un droit")
        if not set(permissions) <= self._grantable(data, actor):
            raise AccountError("Vous ne pouvez pas donner un droit que vous n'avez pas", "forbidden")
        if not role:
            slug = re.sub(r"[^a-z0-9]+", "-", _ascii(name).lower()).strip("-")[:24] or "role"
            role = slug if ROLE_RE.fullmatch(slug) else f"r-{slug}"[:26]
            base, n = role, 2
            while role in self.roles(data):
                role, n = f"{base}-{n}", n + 1
            if len(data["roles"]) >= MAX_ROLES:
                raise AccountError(f"{MAX_ROLES} rôles personnalisés au plus")
        elif role in ROLES:
            raise AccountError("Les rôles fournis ne se modifient pas : créez un rôle personnalisé")
        elif role not in data["roles"]:
            raise AccountError("Ce rôle n'existe plus")
        if any(r["name"].lower() == name.lower() for k, r in self.roles(data).items() if k != role):
            raise AccountError(f"Un rôle « {name} » existe déjà")
        data["roles"][role] = {"name": name, "description": _text(payload.get("description"), "Description", 200), "permissions": permissions}
        return {"role": role, "_event": ("role.save", {"role": role, "name": name, "permissions": permissions})}

    def _do_role_delete(self, data, actor, ip, payload, now):
        role = str(payload.get("role") or "")
        if role not in data["roles"]:
            raise AccountError("Ce rôle n'existe plus" if role not in ROLES else "Les rôles fournis ne se suppriment pas")
        users = [u for u, a in data["accounts"].items() if a["role"] == role]
        if users:
            raise AccountError(f"Ce rôle est utilisé par : {', '.join(users[:5])}. Changez d'abord leur rôle.")
        del data["roles"][role]
        return {"_event": ("role.delete", {"role": role})}

    def _do_policy(self, data, actor, ip, payload, now):
        policy = validate_policy({**data["policy"], **(payload.get("policy") if isinstance(payload.get("policy"), dict) else {})})
        if not network_allowed(ip, policy["allowed_networks"]):
            raise AccountError(f"Votre propre adresse ({ip}) n'est pas dans les réseaux autorisés : vous perdriez l'accès à la console")
        fields = [k for k in policy if policy[k] != data["policy"][k]]
        data["policy"] = policy
        return {"_event": ("policy.update", {"fields": fields, **{k: policy[k] for k in fields}})} if fields else None

    def _do_directory(self, data, actor, ip, payload, now):
        """Connexion par annuaire : groupes admis et leur rôle. Enregistrer vaut confirmation du serveur configuré."""
        if self.directory is None:
            raise AccountError("La connexion par annuaire n'est pas installée")
        access = self.directory.validate(payload, self.roles(data))
        for item in access["mapping"]:
            self._role(data, actor, item["role"])
        data["directory"] = access
        if not access["enabled"]:                               # plus personne n'entre par là : les sessions ouvertes non plus
            for account in data["accounts"].values():
                if account["source"] == "directory":
                    account["gen"] += 1
        return {"_event": ("policy.update", {"fields": ["directory"], "groups": [f"{m['group']} : {m['role']}" for m in access["mapping"]]})}

    def _do_directory_lookup(self, data, actor, ip, payload, now):
        if self.directory is None:
            raise AccountError("La connexion par annuaire n'est pas installée")
        access = data.get("directory") or {}
        return {**self.directory.lookup({"attribute": "sAMAccountName", "mapping": [], **access}, username(payload.get("user"))), "stale": self.directory.stale(access)}

    def _do_directory_state(self, data, actor, ip, payload, now):
        if self.directory is None:
            return {"available": False, "reason": "La connexion par annuaire n'est pas installée"}
        try:
            cfg = self.directory.settings()
            return {"available": True, "servers": cfg["servers"], "stale": self.directory.stale(data.get("directory") or {})}
        except AccountError as exc:
            return {"available": False, "reason": str(exc)}

    def _do_token_create(self, data, actor, ip, payload, now):
        name, permissions = _text(payload.get("name"), "Nom du jeton", 60, empty=False), permission_set(payload.get("permissions") or [])
        allowed = {"dashboard.read", "system.read"}
        if not permissions or not set(permissions) <= allowed:
            raise AccountError("Choisissez au moins un droit de lecture")
        if len(data["tokens"]) >= MAX_TOKENS:
            raise AccountError(f"{MAX_TOKENS} jetons au plus")
        try:
            days = int(payload.get("days") or 0)
        except (TypeError, ValueError):
            days = -1
        if not 0 <= days <= 3650:
            raise AccountError("Durée de validité : entre 1 et 3650 jours, ou 0 sans limite")
        ident, token = secrets.token_hex(4), "spb_" + secrets.token_urlsafe(32)
        data["tokens"][ident] = {"name": name, "hash": hash_token(token), "permissions": permissions, "created_at": int(now), "created_by": actor,
                                 "expires_at": int(now + days * 86400) if days else 0}
        return {"token": token, "_event": ("token.create", {"name": name, "permissions": permissions, "days": days})}

    def _do_token_delete(self, data, actor, ip, payload, now):
        token = data["tokens"].pop(str(payload.get("id") or ""), None)
        if token is None:
            raise AccountError("Ce jeton n'existe plus")
        return {"_event": ("token.delete", {"name": token["name"]})}

    # ------------------------------------------------------------------ secours en ligne de commande (spambuntu-passwd)

    def rescue(self, user: str, password: str | None = None, *, admin: bool = False, totp_off: bool = False, all_networks: bool = False) -> dict:
        """Répare l'accès depuis l'appliance (root) : aucune règle de mot de passe autre que la longueur, aucun ticket."""
        user = username(user)
        with self.open() as data:
            account = data["accounts"].get(user)
            if account is None:
                if password is None:
                    raise AccountError(f"Le compte « {user} » n'existe pas : donnez-lui un mot de passe pour le créer")
                account = data["accounts"][user] = self._new_account("", "", MAIN_ROLE, "", "systeme")
            elif account["source"] != "local" and password is not None:
                account["source"] = "local"
            if password is not None:
                account.update(password=hash_password(password), changed_at=int(time.time()), must_change=False, enabled=True)
            if admin:
                account.update(role=MAIN_ROLE, enabled=True)
            if totp_off:
                account.update(totp=None, recovery=[], pending=None)
            if all_networks:
                data["policy"]["allowed_networks"] = []
            account["gen"] += 1
            self._sync_webui(data, user)
            self._log("account.rescue", "root", "", user=user, new_password=password is not None, admin=admin, totp_off=totp_off, all_networks=all_networks)
            return {"user": user, "role": account["role"], "totp": bool(account["totp"])}


def _ascii(text: str) -> str:
    import unicodedata
    return unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode()


def _hostname() -> str:
    try:
        return re.sub(r"[^A-Za-z0-9.-]", "", Path("/etc/hostname").read_text(encoding="utf-8").strip())[:80]
    except OSError:
        return ""


def audit_for(etc: Path) -> auditlog.Audit:
    """Journal d'audit de l'arborescence qui contient `etc` (/etc/spambuntu, ou un répertoire d'installation ou de test)."""
    etc = Path(etc)
    var = etc.parent.parent / "var/lib/spambuntu/audit" if etc.parts[-2:] == ("etc", "spambuntu") else etc / "audit"
    return auditlog.Audit(var, etc / "secrets" / "audit.key")


def dispatch(store: Store, command: str, payload: dict) -> dict:
    """Commandes ouvertes à la console. Utilisé par le programme root et, dans les tests, directement."""
    handlers = {"login": store.login, "code": store.code, "self": store.self_service, "manage": store.manage}
    try:
        if command == "sync":
            with store.open():
                return {"ok": True}
        return handlers[command](payload)
    except AccountError as exc:
        return {"ok": False, "error": str(exc), "code": exc.code}


def load_directory(etc: Path = ETC):
    """Connexion par annuaire, si le module et la section « directory » sont installés."""
    try:
        import spambuntu_adminldap
        return spambuntu_adminldap.Directory(etc)
    except ImportError:
        return None


def tell_guard(command: str, payload: dict, result: dict) -> None:
    """Nœud Boîtes : un échec ou une réussite de connexion à la console compte avec ceux du courrier. Sans effet ailleurs, ni sur le résultat."""
    if command not in ("login", "code") or not (result.get("ok") and result.get("step") == "done" or result.get("code") in ("credentials", "code")):
        return
    try:
        common = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "common")
        if common not in sys.path:
            sys.path.append(common)
        import spambuntu_sentinel
        spambuntu_sentinel.of_this_node().tell("console", str(payload.get("ip") or "")[:45], "", bool(result.get("ok")),
                                               str(payload.get("password") or "") if command == "login" and not result.get("ok") else None)
    except Exception:                                   # noqa: BLE001 - la surveillance ne doit jamais empêcher d'administrer
        pass


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-accounts", description=__doc__.split("\n\n")[0])
    ap.add_argument("cmd", choices=("login", "code", "self", "manage", "sync"))
    args = ap.parse_args(argv)
    payload: dict = {}
    try:
        if os.geteuid() != 0:
            raise AccountError("Cette commande doit être exécutée en root")
        payload = auditlog.read_stdin() if args.cmd != "sync" else {}
        result = dispatch(Store(directory=load_directory()), args.cmd, payload)
    except (AccountError, auditlog.AuditError, OSError) as exc:
        result = {"ok": False, "error": str(exc), "code": getattr(exc, "code", "failure")}
    tell_guard(args.cmd, payload, result)
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
