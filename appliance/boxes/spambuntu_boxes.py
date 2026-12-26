#!/usr/bin/env python3
"""Comptes, alias et quotas du nœud Boîtes de Spambuntu (Dovecot 2.4, Postfix, SOGo).

  spambuntu-boxes init                 crée la configuration par défaut si elle n'existe pas (root)
  spambuntu-boxes apply                applique /etc/spambuntu/boxes.json : rend les fichiers, recharge (root)
  spambuntu-boxes apply --from-request applique la demande déposée par la console web (root)
  spambuntu-boxes show                 affiche la configuration, sans les empreintes de mots de passe

La console web n'écrit jamais dans /etc : elle dépose une demande JSON, qu'une unité root valide
(à nouveau, intégralement) avant de l'installer. Toute valeur injectée dans la configuration de
Postfix ou de Dovecot passe d'abord par les validateurs de ce module.

Mots de passe : seule l'empreinte circule (demande, configuration, passwd-file). La console l'obtient, en
ARGON2ID, avec hash_password() : voir les contraintes de privilèges dans la documentation de cette fonction.
Les comptes repris d'un serveur grommunio gardent leur empreinte SHA512-CRYPT jusqu'au prochain changement de mot
de passe (voir spambuntu_boxes_migrate.py).
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import graphlib
import grp
import ipaddress
import json
import os
import pwd
import re
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # exécuté avec python3 -I

CONF_PATH = Path("/etc/spambuntu/boxes.json")
STATE_DIR = Path("/var/lib/spambuntu/boxes")
POSTFIX_DIR = Path("/etc/postfix/spambuntu")
POSTFIX_MAIN = Path("/etc/postfix/main.cf")
USERS_PATH = Path("/etc/dovecot/spambuntu/users")
# Comptes lus dans l'annuaire (spambuntu_boxes_identity.py). Ils ne sont jamais écrits dans boxes.json.
DIRECTORY_PATH = Path("/etc/spambuntu/directory-accounts.json")
REQUEST_NAME = "boxes-request.json"
STATUS_NAME = "boxes-status.json"
REQUEST_MAX_AGE = 600
REPEAT_SECONDS = 60     # au-delà, « apply --from-request » rend la main (TimeoutStartSec de l'unité : 3 min)
REQUEST_MAX_BYTES = 32 * 1024 * 1024    # garde-fou mémoire, pas une limite d'utilisateurs (plus de 100 000 comptes)

# Copie des comptes dans la base du webmail (programme distinct : il s'exécute en root et relit boxes.json).
HERE = Path(__file__).resolve().parent
WEBMAIL_SYNC = HERE / "spambuntu_boxes_sogo.py"

DEFAULT_QUOTA_MB = 2048
MAX_QUOTA_MB = 100 * 1024 * 1024        # 100 To
MAX_NAME = 80
# Postfix abandonne la distribution au-delà de virtual_alias_expansion_limit (1000 par défaut) : refusé dès la saisie.
MAX_ALIAS_EXPANSION = 1000
MIN_PASSWORD_CHARS = 10
MAX_PASSWORD_BYTES = 256

DEFAULTS = {"hostname": "", "gateway": "", "domains": [], "accounts": [], "aliases": []}
ACCOUNT_FIELDS = {"address", "name", "password_hash", "quota_mb", "enabled"}
ALIAS_FIELDS = {"address", "targets"}

# Tant que la passerelle n'est pas renseignée, le courrier sortant attend dans la file (nom réservé, jamais résolu) :
# un relayhost vide ferait partir les messages directement sur internet, sans signature DKIM.
NO_GATEWAY = "passerelle-non-configuree.invalid"

_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
HOSTNAME_RE = re.compile(rf"{_LABEL}(?:\.{_LABEL})*")
DOMAIN_RE = re.compile(rf"{_LABEL}(?:\.{_LABEL})+")
# La partie locale devient une clé de passwd-file, une clé de table Postfix et un nom de dossier sous /var/vmail :
# ni « : », ni espace, ni « / », ni « % » (variables de Dovecot), ni point en tête, en fin ou doublé. Le « + » est
# réservé aux sous-adresses (jean+factures@), que Dovecot retire avant de chercher le compte.
LOCAL_RE = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]|\.(?=[A-Za-z0-9_-])){0,63}")
# Format exact produit par « doveadm pw -s ARGON2ID » : sel de 16 octets, condensat de 32, un seul fil.
HASH_RE = re.compile(r"\{ARGON2ID\}\$argon2id\$v=19\$m=(\d{1,7}),t=(\d{1,2}),p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}")
# Mémoire (Kio) : le plafond évite qu'une empreinte forgée n'épuise le processus d'authentification de Dovecot.
HASH_MEMORY = (19456, 131072)
HASH_ROUNDS = (2, 10)
# Empreinte reprise de grommunio : sha512crypt (« $6$ »). Le nombre de tours est plafonné pour la même raison que la
# mémoire d'ARGON2ID ; absent, il vaut 5000.
CRYPT_HASH_RE = re.compile(r"\{SHA512-CRYPT\}\$6\$(?:rounds=([1-9]\d{3,5})\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}")
CRYPT_MAX_ROUNDS = 500_000
# Empreinte bien formée dont le condensat est nul : aucun mot de passe connu n'y correspond. Voir render_users().
LOCKED_HASH = "{ARGON2ID}$argon2id$v=19$m=65536,t=2,p=1$" + "A" * 22 + "$" + "A" * 43


class BoxesError(Exception):
    """Configuration invalide ou opération refusée (message destiné à l'administrateur)."""


# --------------------------------------------------------------------------- validation

def _shown(value) -> str:
    return repr(str(value)[:60])


def _hostname(value, what: str) -> str:
    if not isinstance(value, str) or len(value) > 253 or not HOSTNAME_RE.fullmatch(value):
        raise BoxesError(f"{what} invalide : {_shown(value)}")
    return value.lower()


def _gateway(value) -> str:
    """Nom DNS ou IPv4 de la passerelle ; le port est toujours 25."""
    try:
        return str(ipaddress.IPv4Address(value if isinstance(value, str) else ""))
    except ValueError:
        host = _hostname(value, "Adresse de la passerelle")
    if host.rsplit(".", 1)[-1].isdigit():               # « 10.0.0.300 » n'est pas un nom d'hôte
        raise BoxesError(f"Adresse de la passerelle invalide : {_shown(value)}")
    return host


def _domains(value) -> list:
    if not isinstance(value, list):
        raise BoxesError("Liste de domaines invalide")
    clean = {}
    for item in value:
        if (not isinstance(item, str) or len(item) > 253 or not DOMAIN_RE.fullmatch(item)
                or item.rsplit(".", 1)[-1].isdigit()):
            raise BoxesError(f"Nom de domaine invalide : {_shown(item)}")
        name = item.lower()
        if name in clean:
            raise BoxesError(f"Domaine en double : {name}")
        clean[name] = True
    return list(clean)


def _address(value, what: str, domains: set) -> str:
    local, sep, domain = value.partition("@") if isinstance(value, str) else ("", "", "")
    if not sep or not LOCAL_RE.fullmatch(local) or len(domain) > 253 or not DOMAIN_RE.fullmatch(domain):
        raise BoxesError(f"{what} invalide : {_shown(value)}")
    if domain.lower() not in domains:
        raise BoxesError(f"{what} : le domaine de {value.lower()} n'est pas déclaré")
    return value.lower()


def valid_hash(value) -> bool:
    """Vrai si `value` est une empreinte au format Dovecot (ARGON2ID, ou SHA512-CRYPT reprise d'un autre serveur),
    avec un coût raisonnable."""
    if not isinstance(value, str) or not value.isascii():
        return False
    m = HASH_RE.fullmatch(value)
    if m:
        return (HASH_MEMORY[0] <= int(m.group(1)) <= HASH_MEMORY[1]
                and HASH_ROUNDS[0] <= int(m.group(2)) <= HASH_ROUNDS[1])
    m = CRYPT_HASH_RE.fullmatch(value)
    return bool(m and int(m.group(1) or 5000) <= CRYPT_MAX_ROUNDS)


def _accounts(value, domains: set) -> list:
    if not isinstance(value, list):
        raise BoxesError("Liste de comptes invalide")
    clean, seen = [], set()
    for item in value:
        if not isinstance(item, dict) or set(item) - ACCOUNT_FIELDS:
            raise BoxesError("Compte mal formé")
        address = _address(item.get("address"), "Adresse de compte", domains)
        if address in seen:
            raise BoxesError(f"Compte en double : {address}")
        seen.add(address)
        name = item.get("name", "")
        # isprintable() écarte sauts de ligne, caractères de contrôle et marques de sens d'écriture invisibles.
        if not isinstance(name, str) or len(name) > MAX_NAME or not name.isprintable() or set(name) & set('"\\<>[]:;,'):
            raise BoxesError(f"Nom affiché invalide pour {address}")
        # La valeur refusée n'est jamais citée : ce pourrait être un mot de passe en clair envoyé par erreur.
        if not valid_hash(item.get("password_hash")):
            raise BoxesError(f"Empreinte de mot de passe invalide pour {address} (format Dovecot attendu)")
        quota = item.get("quota_mb", DEFAULT_QUOTA_MB)
        if isinstance(quota, bool) or not isinstance(quota, int) or not 1 <= quota <= MAX_QUOTA_MB:
            raise BoxesError(f"Quota invalide pour {address} : nombre entier de Mo entre 1 et {MAX_QUOTA_MB}")
        enabled = item.get("enabled", True)
        if not isinstance(enabled, bool):
            raise BoxesError(f"État d'activation invalide pour {address}")
        clean.append({"address": address, "name": " ".join(name.split()), "password_hash": item["password_hash"],
                      "quota_mb": quota, "enabled": enabled})
    return clean


def directory_known(path: Path | set | None = None) -> set:
    """Adresses de boîtes qui viennent, ou sont venues, de l'annuaire : un alias peut les viser. Une adresse n'en sort que sur demande de
    l'administrateur : un départ ne doit pas rendre la configuration invalide. Un ensemble est rendu tel quel : la passerelle, qui valide la
    configuration d'un nœud, tient ces adresses de lui."""
    if isinstance(path, (set, frozenset)):
        return path
    try:
        data = json.loads(Path(path or DIRECTORY_PATH).read_text(encoding="utf-8"))
        return {a for a in data.get("owners", {}) if isinstance(a, str)}
    except FileNotFoundError:
        return set()
    except (OSError, ValueError, AttributeError, TypeError, RecursionError) as exc:
        raise BoxesError(f"Comptes de l'annuaire illisibles ({type(exc).__name__})") from None


def _aliases(value, domains: set, accounts: set, directory: Path | None = None) -> list:
    if not isinstance(value, list):
        raise BoxesError("Liste d'alias invalide")
    graph = {}
    for item in value:
        if not isinstance(item, dict) or set(item) - ALIAS_FIELDS:
            raise BoxesError("Alias mal formé")
        address = _address(item.get("address"), "Adresse d'alias", domains)
        if address in accounts:
            raise BoxesError(f"L'alias {address} porte l'adresse d'un compte existant")
        if address in graph:
            raise BoxesError(f"Alias en double : {address}")
        targets = item.get("targets")
        if not isinstance(targets, list) or not targets:
            raise BoxesError(f"L'alias {address} n'a aucune destination")
        clean = [_address(t, f"Destination de l'alias {address}", domains) for t in targets]
        if len(set(clean)) != len(clean):
            raise BoxesError(f"Destination en double dans l'alias {address}")
        graph[address] = clean
    known = None                                        # lu seulement si un alias vise autre chose qu'un compte ou un alias de la console
    for address, targets in graph.items():
        for target in targets:
            if target in graph or target in accounts:
                continue
            known = directory_known(directory) if known is None else known
            if target not in known:
                raise BoxesError(f"L'alias {address} pointe vers {target}, qui n'existe pas")
    # Un alias peut pointer vers un autre alias, jamais en boucle. Le tri topologique (non récursif) donne les
    # destinations avant les alias qui les utilisent : la taille du développement se calcule au passage.
    try:
        order = list(graphlib.TopologicalSorter(graph).static_order())
    except graphlib.CycleError as exc:
        cycle = [str(a) for a in reversed(exc.args[1])]
        path = " -> ".join(cycle[:6]) + (" -> ..." if len(cycle) > 6 else "")
        raise BoxesError(f"Alias en boucle : {path}") from None
    size = {}
    for address in order:
        size[address] = sum(1 + size[t] for t in graph.get(address, ()))
        if size[address] > MAX_ALIAS_EXPANSION:
            raise BoxesError(f"L'alias {address} se développe en trop d'adresses (maximum {MAX_ALIAS_EXPANSION})")
    return [{"address": a, "targets": t} for a, t in graph.items()]


def validate(raw, directory: Path | set | None = None) -> dict:
    """Valide et normalise une configuration. Lève BoxesError ; ne renvoie que des valeurs sûres. `directory` : comptes de l'annuaire qui vont avec
    elle (ceux de cette machine par défaut)."""
    if not isinstance(raw, dict):
        raise BoxesError("Configuration illisible")
    unknown = set(raw) - set(DEFAULTS)
    if unknown:
        raise BoxesError(f"Champ inconnu : {_shown(sorted(map(str, unknown))[0])}")
    raw = {**DEFAULTS, **raw}
    hostname = _hostname(raw["hostname"], "Nom d'hôte") if raw["hostname"] != "" else ""
    gateway = _gateway(raw["gateway"]) if raw["gateway"] != "" else ""
    if gateway and (gateway == hostname or gateway == "localhost" or gateway.startswith("127.")):
        raise BoxesError("La passerelle ne peut pas être le nœud Boîtes lui-même (boucle de messagerie)")
    domains = _domains(raw["domains"])
    accounts = _accounts(raw["accounts"], set(domains))
    aliases = _aliases(raw["aliases"], set(domains), {a["address"] for a in accounts}, directory)
    return {"hostname": hostname, "gateway": gateway, "domains": domains, "accounts": accounts, "aliases": aliases}


def public_view(cfg: dict) -> dict:
    """Copie de la configuration sans les empreintes de mots de passe (affichage, journaux)."""
    return {**cfg, "accounts": [{k: v for k, v in a.items() if k != "password_hash"} for a in cfg["accounts"]]}


# --------------------------------------------------------------------------- mots de passe

def _run(cmd, timeout=60, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False, **kw)


def check_password(password) -> None:
    """Contrôles d'un nouveau mot de passe, communs aux deux calculs d'empreinte. Les messages ne le citent jamais."""
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_CHARS:
        raise BoxesError(f"Le mot de passe doit contenir au moins {MIN_PASSWORD_CHARS} caractères")
    try:
        size = len(password.encode("utf-8"))
    except UnicodeEncodeError:
        raise BoxesError("Le mot de passe contient un caractère invalide") from None
    if size > MAX_PASSWORD_BYTES:
        raise BoxesError(f"Le mot de passe est trop long (maximum {MAX_PASSWORD_BYTES} octets)")
    # Un saut de ligne tronquerait silencieusement la saisie lue par doveadm.
    if any(ord(c) < 32 or 127 <= ord(c) < 160 for c in password):
        raise BoxesError("Le mot de passe contient un caractère de contrôle")


def hash_password(password: str, run=_run) -> str:
    """Empreinte ARGON2ID (format Dovecot) d'un nouveau mot de passe, à placer dans « password_hash » de la demande.

    Prévue pour être appelée par la console elle-même (utilisateur « spambuntu »), AVANT le dépôt de la demande :
      - aucun privilège n'est nécessaire, et il ne faut PAS passer par sudo ni par l'unité root : calculer une
        empreinte est un pur calcul, et le mot de passe en clair ne quitte ainsi jamais la mémoire de la console ;
      - le mot de passe est transmis à doveadm par son entrée standard (saisie et confirmation), jamais avec
        « -p » : les arguments d'un processus sont lisibles par tous les utilisateurs dans /proc ;
      - doveadm (paquet dovecot-core) lit la configuration de Dovecot au démarrage : elle doit rester lisible par
        « spambuntu », sinon BoxesError. Ne JAMAIS y remédier en ouvrant le passwd-file ou la clé TLS ;
      - chaque appel consomme environ 64 Mio de mémoire : à prévoir si l'unité de la console est limitée.
    L'unité root ne reçoit que l'empreinte et en revérifie le format ; elle ne peut pas juger la robustesse du mot de
    passe, dont le contrôle de longueur se fait donc ici. Les messages d'erreur ne citent jamais le mot de passe.
    """
    check_password(password)
    try:
        res = run(["doveadm", "pw", "-s", "ARGON2ID"], input=f"{password}\n{password}\n", encoding="utf-8")
    except (OSError, subprocess.SubprocessError):
        raise BoxesError("Calcul de l'empreinte impossible : doveadm ne répond pas") from None
    digest = res.stdout.strip()
    if res.returncode != 0 or not (digest.startswith("{ARGON2ID}") and valid_hash(digest)):
        raise BoxesError(f"Calcul de l'empreinte impossible (doveadm, code {res.returncode})")
    return digest


def hash_password_here(password: str) -> str:
    """Même empreinte, sans doveadm : la passerelle n'a pas Dovecot, et le mot de passe ne doit pas voyager jusqu'au nœud qui l'a.

    Calculée dans le processus de la console par la bibliothèque de référence d'Argon2 (paquet python3-argon2), avec les coûts de
    « doveadm pw -s ARGON2ID » : le nœud ne voit aucune différence.
    """
    check_password(password)
    try:
        from argon2.low_level import Type, hash_secret
        digest = "{ARGON2ID}" + hash_secret(password.encode("utf-8"), os.urandom(16), time_cost=3, memory_cost=65536, parallelism=1, hash_len=32, type=Type.ID).decode("ascii")
    except ImportError:
        raise BoxesError("Calcul de l'empreinte impossible : le paquet python3-argon2 manque sur cette machine (sudo apt install python3-argon2)") from None
    except Exception as exc:                                    # argon2 ou mémoire : ni détail ni valeur, le message pourrait citer l'entrée
        raise BoxesError(f"Calcul de l'empreinte impossible ({type(exc).__name__})") from None
    if not valid_hash(digest):
        raise BoxesError("Calcul de l'empreinte impossible (format inattendu)")
    return digest


# --------------------------------------------------------------------------- rendu

def render_users(cfg: dict) -> str:
    """Passwd-file de Dovecot, à la fois passdb (connexion) et userdb (distribution LMTP, quota).

    Un compte désactivé RESTE dans le fichier : LMTP continue de le trouver et de ranger ses messages. Seule son
    empreinte est remplacée par une valeur impossible à satisfaire. Le champ « nologin » de Dovecot ne convient pas :
    il n'est appliqué que par les services de connexion de Dovecot (IMAP), pas par l'authentification SMTP de Postfix.
    """
    return "".join(
        f"{a['address']}:{a['password_hash'] if a['enabled'] else LOCKED_HASH}"
        f"::::::userdb_quota_storage_size={a['quota_mb']}M{a.get('fields', '')}\n" for a in cfg["accounts"])


def render(cfg: dict, system_hostname: str = "localhost.localdomain") -> dict:
    """Retourne {"files": {nom: contenu}, "postconf": {clé: valeur}} pour une configuration VALIDÉE."""
    files = {
        "users": render_users(cfg),
        "vmailbox_domains": "".join(f"{d} OK\n" for d in cfg["domains"]),
        # La valeur est indicative (la distribution passe par LMTP) : seule la présence de la clé compte.
        "vmailbox": "".join("{0} {2}/{1}/\n".format(a["address"], *a["address"].split("@")) for a in [*cfg["accounts"], *cfg.get("lists", [])]),
        "virtual": "".join(f"{a['address']} {', '.join(a['targets'])}\n" for a in cfg["aliases"]),
    }
    postconf = {
        "myhostname": cfg["hostname"] or system_hostname,
        "virtual_mailbox_domains": f"texthash:{POSTFIX_DIR}/vmailbox_domains",
        "virtual_mailbox_maps": f"texthash:{POSTFIX_DIR}/vmailbox",
        "virtual_alias_maps": f"texthash:{POSTFIX_DIR}/virtual",
        "relayhost": f"[{cfg['gateway'] or NO_GATEWAY}]:25",
    }
    return {"files": files, "postconf": postconf}


# --------------------------------------------------------------------------- fichiers

def write_atomic(path: Path, text: str, mode: int = 0o644, group: str | None = None) -> None:
    """Écriture atomique. Droits et groupe sont posés sur le descripteur, AVANT la mise en place : le contenu n'est
    jamais exposé, et un lien substitué dans un dossier de la console ne peut pas détourner le chmod de root."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            if group is not None:
                os.fchown(fh.fileno(), -1, grp.getgrnam(group).gr_gid)
            os.fchmod(fh.fileno(), mode)
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def dump_config(cfg: dict) -> str:
    return json.dumps(cfg, indent=2, ensure_ascii=False) + "\n"


def load_config(conf: Path = CONF_PATH) -> dict:
    """Configuration installée. Un fichier présent mais illisible est une ERREUR : le traiter comme vide
    supprimerait tous les comptes à l'application suivante. Les comptes de l'annuaire sont lus à côté d'elle : ceux d'une sauvegarde vont avec elle."""
    try:
        raw = json.loads(conf.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raw = {}
    except OSError as exc:
        raise BoxesError(f"Configuration illisible ({conf}) : {exc.strerror}") from None
    except (ValueError, RecursionError):
        raise BoxesError(f"Configuration illisible ({conf}) : JSON invalide") from None
    return validate(raw, conf.with_name(DIRECTORY_PATH.name))


def read_request(request: Path) -> tuple:
    """Lit la demande de la console : fichier ordinaire, non lié symboliquement, récent. Retourne (données, stat)."""
    try:
        fd = os.open(request, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)      # O_NONBLOCK : pas de blocage sur un tube
    except OSError as exc:
        raise BoxesError(f"Demande illisible : {exc.strerror}") from None
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > REQUEST_MAX_BYTES:
            raise BoxesError("Demande invalide")
        if time.time() - st.st_mtime > REQUEST_MAX_AGE:
            raise BoxesError("Demande périmée : renvoyez-la depuis la console")
        body = fh.read(REQUEST_MAX_BYTES + 1)
    if len(body) > REQUEST_MAX_BYTES:
        raise BoxesError("Demande invalide")
    try:
        return json.loads(body.decode("utf-8")), st
    except (ValueError, RecursionError):
        raise BoxesError("Demande illisible") from None


def request_stat(request: Path):
    """État de la demande déposée (sans suivre de lien), None s'il n'y en a pas."""
    try:
        return os.lstat(request)
    except OSError:
        return None


def same_request(a, b) -> bool:
    return a is not None and b is not None and (a.st_ino, a.st_mtime_ns) == (b.st_ino, b.st_mtime_ns)


def discard_request(request: Path, st) -> None:
    """Retire la demande traitée, sauf si la console en a déposé une autre entre-temps."""
    if same_request(request_stat(request), st):
        with contextlib.suppress(OSError):
            os.unlink(request)


# --------------------------------------------------------------------------- application

class Applier:
    """Applique une configuration validée. `root` permet de tester dans un arbre factice ;
    `run` est injectable (tests). `confined` : dans l'agent, qui n'écrit que dans les dossiers déclarés par son unité systemd ; ce qui touche au courrier
    (/var/vmail) est alors confié à une unité à part."""

    def __init__(self, root: Path | None = None, run=_run, reload: bool = True, confined: bool = False):
        self.root = Path(root) if root else None
        self.run = run
        self.reload = reload
        self.confined = confined
        self.rights: dict = {}

    def p(self, path: Path) -> Path:
        return self.root / str(path).lstrip("/") if self.root else Path(path)

    def group(self, name: str) -> str | None:
        return None if self.root else name

    def _write(self, name: str, path: Path, text: str) -> None:
        # Le passwd-file contient les empreintes : lisible par root et par l'authentification de Dovecot seulement.
        if name == "users":
            write_atomic(path, text, 0o640, self.group("dovecot"))
        elif name in self.rights or name.startswith("/"):       # retour arrière d'un fichier retiré : droits les plus stricts qui conviennent
            mode, group = self.rights.get(name, (0o640, None))
            write_atomic(path, text, mode, self.group(group) if group else None)
        else:
            write_atomic(path, text)

    def _check(self, cmd: list, what: str) -> None:
        res = self.run(cmd)
        if res.returncode != 0:
            raise BoxesError(f"{what} : {(res.stderr or res.stdout or '').strip()[:300]}")

    def _reload(self) -> None:
        # Dovecot repère un passwd-file modifié à sa date et à sa taille : deux changements de mot de passe dans la même
        # seconde lui échapperaient, d'où le rechargement explicite.
        for unit in ("dovecot", "postfix"):
            self._check(["systemctl", "reload-or-restart", unit], f"Rechargement de {unit} impossible")

    def apply(self, cfg: dict) -> None:
        etc_hostname = self.p(Path("/etc/hostname"))
        system = etc_hostname.read_text(encoding="utf-8").strip() if etc_hostname.is_file() else ""
        if str(HERE) not in sys.path:                   # « python3 -I » n'ajoute pas le dossier du script
            sys.path.insert(0, str(HERE))
        import spambuntu_boxes_identity as identity     # ici seulement : ces modules importent celui-ci
        import spambuntu_boxes_holders as holders
        import spambuntu_boxes_sharing as sharing
        sharing.check_names(cfg, sharing.load(self.p))
        register = holders.plan(cfg, identity.load_effective(self.p, cfg), self.p)       # refuse avant tout changement
        cfg, extra = identity.plan(cfg, self.p, holders.parse(register))
        extra[holders.PATH] = (register, 0o640, "spambuntu")
        cfg, more, postconf = sharing.plan(cfg, self.p)
        extra = {**extra, **more}
        plan = render(cfg, system if HOSTNAME_RE.fullmatch(system) else "localhost.localdomain")
        plan["postconf"].update(postconf)
        if not self.root:
            plan["postconf"].update(self._internal(cfg))
        targets = {name: self.p(USERS_PATH if name == "users" else POSTFIX_DIR / name) for name in plan["files"]}
        # main.cf est sauvegardé en entier : relire les valeurs avec postconf figerait les valeurs par défaut.
        saved = {**targets, "main.cf": self.p(POSTFIX_MAIN), **{str(path): self.p(path) for path in extra}}
        self.rights = {str(path): item[1:] for path, item in extra.items() if item}
        before = {name: (path.read_text(encoding="utf-8") if path.is_file() else None) for name, path in saved.items()}
        changed = {path for path, item in extra.items() if before[str(path)] != (item[0] if item else None)}
        reloading = False
        try:
            for name, path in targets.items():
                self._write(name, path, plan["files"][name])
            for path in changed:
                if extra[path]:
                    self._write(str(path), self.p(path), extra[path][0])
                else:
                    self.p(path).unlink(missing_ok=True)
            self._check(["postconf", "-e", *[f"{k}={v}" for k, v in plan["postconf"].items()]], "postconf a échoué")
            self._check(["postfix", "check"], "Configuration Postfix refusée")
            if self.reload:
                reloading = True
                identity.reload_services(changed, self._check, self.p)
                sharing.reload_services(changed, self.run, self._check, self.p, self.confined)
                self._reload()
                # Sans attendre le webmail : un accès partagé retiré se ferme tout de suite.
                close_sessions(sharing.lost(before["users"] or "", plan["files"]["users"]), self.run)
                # En dernier : la copie est une transaction, elle n'a donc pas besoin de retour arrière.
                self._check([sys.executable, "-I", str(WEBMAIL_SYNC), "sync"], "Mise à jour du webmail impossible")
        except BaseException as exc:
            failed = self._restore(saved, before)
            if reloading:
                with contextlib.suppress(BoxesError, OSError, subprocess.SubprocessError):
                    identity.reload_services(changed, self._check, self.p)
                with contextlib.suppress(BoxesError, OSError, subprocess.SubprocessError):
                    self._reload()
            if failed:
                raise BoxesError(f"{exc} ; retour arrière incomplet : {', '.join(failed)}") from exc
            raise
        if self.reload:
            self._kick(before["users"] or "", plan["files"]["users"])
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                (sharing.hand_over if self.confined else sharing.settle)(before["users"] or "", plan["files"]["users"], self.run)
            identity.access.after_apply()

    @staticmethod
    def _internal(cfg: dict) -> dict:
        """Passage du courrier interne par la passerelle, décidé avec les NOUVEAUX domaines : un domaine qu'elle ne connaît pas encore verrait
        son courrier refusé. Réglages illisibles : Postfix garde ce qu'il a."""
        import spambuntu_boxes_flow as flow
        try:
            return {flow.SETTING: flow.filter_value(cfg["domains"])}
        except flow.FlowError as exc:
            print(f"AVERTISSEMENT : {exc}", file=sys.stderr)
            return {}

    def _restore(self, saved: dict, before: dict) -> list:
        """Remet l'état précédent. Retourne les fichiers qui n'ont pas pu l'être."""
        failed = []
        for name, path in saved.items():
            try:
                if (path.read_text(encoding="utf-8") if path.is_file() else None) == before[name]:
                    continue                            # intact : rien à écrire, y compris dans un dossier que l'agent ne peut pas modifier
                if before[name] is None:
                    path.unlink(missing_ok=True)
                else:
                    self._write(name, path, before[name])
            except (OSError, KeyError, UnicodeError):
                failed.append(str(path))
        return failed

    def _kick(self, old: str, new: str) -> None:
        """Ferme les sessions ouvertes des comptes supprimés, désactivés, ou dont le mot de passe a changé. Sans cela,
        un client IMAP déjà connecté le resterait. Sans effet sur le résultat : doveadm échoue s'il n'y a pas de session."""
        def secrets(text):
            return dict(line.split(":", 2)[:2] for line in text.splitlines() if line.count(":") >= 2)
        current = secrets(new)
        close_sessions({address for address, digest in secrets(old).items() if current.get(address) != digest}, self.run)


def close_sessions(addresses: set, run) -> None:
    """Ferme les sessions IMAP de ces comptes. « doveadm kick » ne suffit pas : Dovecot 2.4.2 l'annonce réussi mais n'en fait rien quand la session a
    ouvert le dossier partagé d'un autre utilisateur (constaté sur banc : le processus se croit alors au nom de cet autre). Le processus de la session
    est donc arrêté lui-même s'il est encore là."""
    # Un ancien fichier modifié à la main n'est pas digne de confiance : « * » fermerait toutes les sessions.
    names = sorted(a for a in addresses if re.fullmatch(r"[a-z0-9_][a-z0-9_.-]*@[a-z0-9.-]+", a))

    def attempt(cmd):
        try:
            return run(cmd).stdout or ""
        except (OSError, subprocess.SubprocessError):
            return ""
    for address in names:
        attempt(["doveadm", "kick", address])
    for signal in ("-TERM", "-KILL") if names else ():
        rows = [line.split("\t") for line in attempt(["doveadm", "-f", "tab", "who", "-1"]).splitlines()]
        pids = [r[2] for r in rows if len(r) > 2 and r[0] in names and r[1] in ("imap", "managesieve") and re.fullmatch(r"[1-9]\d{1,9}", r[2])]
        if not pids:
            return
        attempt(["kill", signal, *pids])
        time.sleep(0.5)


def write_status(state_dir: Path, ok: bool, message: str) -> None:
    write_atomic(state_dir / "user" / STATUS_NAME,
                 json.dumps({"ok": ok, "message": message,
                             "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}, ensure_ascii=False))


@contextlib.contextmanager
def _lock(state_dir: Path):
    """Une seule application à la fois (unité de la console et ligne de commande)."""
    state_dir.mkdir(parents=True, exist_ok=True)
    with open(state_dir / "apply.lock", "w", encoding="utf-8") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        yield


def _put_back(previous: str | None, conf: Path, group: str | None) -> None:
    if previous is None:
        conf.unlink(missing_ok=True)
    else:
        write_atomic(conf, previous, 0o640, group)


def unfinished(conf: Path = CONF_PATH) -> Path:
    """Présent pendant une application ; contient la configuration d'avant. S'il reste, l'application a été coupée net."""
    return conf.with_name(f".{conf.name}.en-cours")


def install(cfg: dict, applier: Applier, conf: Path, others: dict | None = None) -> None:
    """Écrit une configuration validée et l'applique ; en cas d'échec la précédente est remise. À appeler sous le verrou. `others` : {chemin: contenu}
    des réglages qui changent avec elle (partage), écrits et remis avec elle."""
    previous, group, mark = conf.read_text(encoding="utf-8") if conf.is_file() else None, applier.group("spambuntu"), unfinished(conf)
    before = {path: path.read_text(encoding="utf-8") if path.is_file() else None for path in others or {}}
    write_atomic(mark, json.dumps(previous), 0o600)
    try:
        write_atomic(conf, dump_config(cfg), 0o640, group)
        for path, text in (others or {}).items():
            write_atomic(path, text, 0o640, group)
        applier.apply(cfg)
    except BaseException:
        _put_back(previous, conf, group)
        for path, text in before.items():
            _put_back(text, path, group)
        mark.unlink(missing_ok=True)
        raise
    mark.unlink(missing_ok=True)


def repair(applier: Applier, conf: Path) -> bool:
    """Après une coupure de courant ou un arrêt net en pleine application : la configuration dit une chose (compte désactivé), Dovecot, Postfix ou le
    webmail peut-être encore une autre. Elle est appliquée de nouveau, ou celle d'avant si elle ne passe pas. À appeler sous le verrou."""
    mark = unfinished(conf)
    if not mark.is_file():
        return False
    try:
        applier.apply(load_config(conf))
    except BoxesError:
        with contextlib.suppress(ValueError):               # marque illisible : il n'y a pas d'autre configuration à remettre
            _put_back(json.loads(mark.read_text(encoding="utf-8")), conf, applier.group("spambuntu"))
        applier.apply(load_config(conf))
    mark.unlink(missing_ok=True)
    return True


def cmd_repair(applier: Applier | None = None, conf: Path = CONF_PATH, state_dir: Path = STATE_DIR) -> int:
    """Demandé par l'agent, qui n'a pas le droit d'écrire tous les fichiers d'une application commencée sur la console du nœud."""
    if os.geteuid() != 0:
        print("Erreur : cette commande doit être exécutée en root", file=sys.stderr)
        return 1
    with _lock(state_dir):
        try:
            print("Application coupée en route : terminée" if repair(applier or Applier(), conf) else "Rien à reprendre")
        except (BoxesError, OSError, KeyError, ValueError, subprocess.SubprocessError) as exc:
            print(f"Erreur : {exc}", file=sys.stderr)
            return 1
    return 0


def _apply_request(applier: Applier, conf: Path, request: Path) -> None:
    """Valide la demande, l'installe et l'applique ; en cas d'échec la configuration précédente est remise."""
    st = request_stat(request)          # si la lecture échoue, c'est cette demande-là qui est retirée, pas une suivante
    try:
        data, st = read_request(request)
        install(validate(data), applier, conf)
    finally:
        # Retirée même après un refus : la console ne doit pas repartir d'une demande rejetée, et elle contient des empreintes.
        discard_request(request, st)


def cmd_apply(args, applier: Applier | None = None, conf: Path = CONF_PATH, state_dir: Path = STATE_DIR) -> int:
    applier = applier or Applier()
    if os.geteuid() != 0 and not applier.root:
        print("Erreur : cette commande doit être exécutée en root", file=sys.stderr)
        return 1
    request = state_dir / "user" / REQUEST_NAME
    deadline = time.monotonic() + REPEAT_SECONDS
    with _lock(state_dir):
        while True:
            seen = request_stat(request)
            code = _apply_once(args.from_request, applier, conf, state_dir)
            # systemd ignore le démarrage d'une unité déjà en cours : une demande arrivée pendant l'application n'aurait
            # personne pour la traiter. La même demande restée en place (impossible à retirer) n'est pas reprise.
            left = request_stat(request) if args.from_request else None
            if left is None or same_request(left, seen):
                return code
            if time.monotonic() >= deadline:
                print("Une demande plus récente reste à appliquer : relancez l'application", file=sys.stderr)
                return code


def _apply_once(from_request: bool, applier: Applier, conf: Path, state_dir: Path) -> int:
    try:
        if from_request:
            _apply_request(applier, conf, state_dir / "user" / REQUEST_NAME)
        else:
            applier.apply(load_config(conf))
    except (BoxesError, OSError, KeyError, ValueError, subprocess.SubprocessError) as exc:
        message = str(exc) if isinstance(exc, BoxesError) else f"Erreur inattendue ({type(exc).__name__}) : {str(exc)[:300]}"
        write_status(state_dir, False, message)
        print(f"Erreur : {message}", file=sys.stderr)
        return 1
    write_status(state_dir, True, "Configuration appliquée")
    print("Configuration des boîtes appliquée")
    return 0


def cmd_init(args, applier: Applier | None = None, conf: Path = CONF_PATH, state_dir: Path = STATE_DIR) -> int:
    applier = applier or Applier(reload=not args.no_reload)
    if os.geteuid() != 0 and not applier.root:
        print("Erreur : cette commande doit être exécutée en root", file=sys.stderr)
        return 1
    if not conf.exists():
        write_atomic(conf, dump_config(validate({})), 0o640, applier.group("spambuntu"))
    user_dir = state_dir / "user"
    if not user_dir.is_dir():
        user_dir.mkdir(parents=True)
        if not applier.root:                # la console doit pouvoir y déposer ses demandes
            owner = pwd.getpwnam("spambuntu")
            os.chown(user_dir, owner.pw_uid, owner.pw_gid)
    return cmd_apply(argparse.Namespace(from_request=False), applier, conf, state_dir)


def cmd_show(conf: Path = CONF_PATH) -> int:
    try:
        cfg = load_config(conf)
    except BoxesError as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1
    print(json.dumps(public_view(cfg), indent=2, ensure_ascii=False))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-boxes", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("init", help="créer la configuration par défaut")
    i.add_argument("--no-reload", action="store_true", help="ne pas recharger les services (installation, ISO)")
    a = sub.add_parser("apply", help="appliquer la configuration")
    a.add_argument("--from-request", action="store_true", help="appliquer la demande déposée par la console")
    sub.add_parser("show", help="afficher la configuration, sans les empreintes")
    sub.add_parser("repair", help="terminer une application coupée en route, s'il y en a une")
    args = ap.parse_args(argv)
    if args.cmd == "show":
        return cmd_show()
    if args.cmd == "repair":
        return cmd_repair()
    return cmd_init(args) if args.cmd == "init" else cmd_apply(args)


if __name__ == "__main__":
    sys.modules["spambuntu_boxes"] = sys.modules["__main__"]        # un seul exemplaire de ce module, donc de ses erreurs
    sys.exit(main())
