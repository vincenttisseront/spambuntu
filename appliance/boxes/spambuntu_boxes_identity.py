#!/usr/bin/env python3
"""Annuaire et connexion unique du nœud Boîtes. Sortie : JSON.

  spambuntu-boxes-identity apply        enregistre et applique les réglages reçus sur l'entrée standard (root)
  spambuntu-boxes-identity test         essaie la connexion à l'annuaire reçue sur l'entrée standard, sans rien changer (root)
  spambuntu-boxes-identity sync [--if-due]   lit l'annuaire et met à jour les comptes (root ; minuterie)
  spambuntu-boxes-identity accept       accepte une synchronisation retenue par le garde-fou (root)
  spambuntu-boxes-identity release ADRESSE   libère une boîte liée à une ancienne entrée de l'annuaire (root) ; --all : toutes, après le
                                        remplacement de l'annuaire
  spambuntu-boxes-identity status       réglages (sans secret) et dernier état

Fichiers :
  /etc/spambuntu/identity.json            réglages, sans secret (0640 root:spambuntu : la console les affiche)
  /etc/spambuntu/secrets/identity.json    secrets (0600 root) : jamais rendus par ce programme
  /etc/spambuntu/directory-accounts.json  dernier contenu accepté de l'annuaire (sauvegardé avec le reste de /etc/spambuntu)
  /etc/spambuntu-sso/                     ce que lit le service de connexion (root:spambuntu-sso) ; regénéré à chaque application

Les comptes de l'annuaire ne sont jamais écrits dans boxes.json : « spambuntu-boxes apply » les ajoute au moment de rendre les fichiers
(plan()). Un compte ou un alias saisi dans la console l'emporte toujours sur l'annuaire.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets as random
import subprocess
import sys
import textwrap
import time
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
sys.path[:0] = [str(HERE)] + [p for p in (str(HERE.parent / d) for d in ("mail", "config", "common")) if p not in sys.path]
import spambuntu_boxes as boxes  # noqa: E402
import spambuntu_boxes_access as access  # noqa: E402

SETTINGS_PATH = Path("/etc/spambuntu/identity.json")
SECRETS_PATH = Path("/etc/spambuntu/secrets/identity.json")
SOURCE_PATH = boxes.DIRECTORY_PATH
STATE_DIR = Path("/var/lib/spambuntu/directory")
VMAIL = Path("/var/vmail")
SSO_DIR = Path("/etc/spambuntu-sso")
DOVECOT_CONF = Path("/etc/dovecot/spambuntu/identite.conf")
NGINX_CONF = Path("/etc/nginx/spambuntu/sso.conf")
SOGO_EXTRA = SSO_DIR / "sogo.conf"          # lignes ajoutées à sogo.conf par spambuntu_boxes_sogo.py
SSO_ACCOUNT, SSO_UNIT = "spambuntu-sso", "spambuntu-boxes-sso.service"
SSO_URL = "http://127.0.0.1:11350"
SYNC_UNIT = "spambuntu-boxes-directory.service"
MAX_STDIN = 1024 * 1024

# Lus en plus des adresses : identifiant permanent, état du compte, date du mot de passe.
EXTRA = ("objectGUID", "entryUUID", "userPrincipalName", "userAccountControl", "accountExpires", "pwdLastSet", "pwdAccountLockedTime",
         "pwdChangedTime", "nsAccountLock")
PRESETS = {
    "ad": {"user_filter": "(&(objectCategory=person)(objectClass=user)(mail=*))", "group_filter": "(&(objectClass=group)(mail=*))",
           "name_attribute": "displayName", "mail_attribute": "mail", "alias_attributes": ["proxyAddresses"], "member_attribute": "member"},
    "openldap": {"user_filter": "(&(objectClass=inetOrgPerson)(mail=*))", "group_filter": "",
                 "name_attribute": "cn", "mail_attribute": "mail", "alias_attributes": ["mailAlternateAddress", "mailLocalAddress"],
                 "member_attribute": "member"},
}
CONNECTION = ("enabled", "kind", "servers", "port", "security", "private_ca", "bind_dn", "base_dn", "user_filter", "group_filter",
              "name_attribute", "mail_attribute", "alias_attributes", "member_attribute", "max_drop")
DEFAULTS = {
    "directory": {"enabled": False, "kind": "ad", "servers": [], "port": 0, "security": "ldaps", "private_ca": "", "bind_dn": "", "base_dn": "",
                  **PRESETS["ad"], "max_drop": 30, "interval": 15, "quota_mb": boxes.DEFAULT_QUOTA_MB, "adopt_local": False, "group_aliases": False},
    # Fournisseur OpenID Connect : Keycloak, Authentik, AD FS.
    "oidc": {"enabled": False, "issuer": "", "client_id": "", "private_ca": "", "scopes": "openid email profile", "claim": "email", "require_verified": True,
             "label": "Connexion de l'entreprise", "auto": True, "password_form": True, "client_tokens": False},
    # Postes d'un domaine Active Directory, sans autre serveur (Negotiate).
    "kerberos": {"enabled": False, "networks": []},
}
SECRET_NAMES = ("bind_password", "client_secret")
# Un secret enregistré n'est réutilisé que vers la même destination : sinon un essai suffirait à l'envoyer ailleurs.
SECRET_TARGETS = {"bind_password": ("directory", ("servers", "port", "security", "bind_dn", "private_ca")),
                  "client_secret": ("oidc", ("issuer", "client_id", "private_ca"))}


class IdentityError(boxes.BoxesError):
    """Réglage refusé ou opération impossible (message destiné à l'administrateur)."""


# --------------------------------------------------------------------------- réglages

def _section(raw, name: str) -> dict:
    raw = raw.get(name, {})
    if not isinstance(raw, dict) or set(raw) - set(DEFAULTS[name]):
        raise IdentityError("Réglages mal formés")
    return {**DEFAULTS[name], **raw}


def _flag(cfg: dict, *names) -> None:
    for name in names:
        if not isinstance(cfg[name], bool):
            raise IdentityError("Réglages mal formés : case à cocher attendue")


def _integer(value, label: str, low: int, high: int) -> int:
    try:
        number = int(value) if not isinstance(value, bool) else None
    except (TypeError, ValueError):
        number = None
    if number is None or not low <= number <= high:
        raise IdentityError(f"{label} : nombre entre {low} et {high} attendu")
    return number


def _directory(raw: dict) -> dict:
    """La connexion et les filtres suivent les mêmes contrôles que l'annuaire de la passerelle (config/sections/directory.py)."""
    import spambuntu_config as config
    cfg = _section(raw, "directory")
    _flag(cfg, "enabled", "adopt_local", "group_aliases")
    if cfg["security"] not in ("ldaps", "starttls"):
        raise IdentityError("Annuaire : LDAPS ou StartTLS obligatoire, les mots de passe des utilisateurs y passent")
    try:
        checked = config.get("directory").validate({**{k: cfg[k] for k in CONNECTION}, "verify": True})
    except config.ConfigError as exc:
        raise IdentityError(str(exc)) from None
    cfg.update({k: checked[k] for k in CONNECTION})
    if cfg["enabled"] and not cfg["bind_dn"]:
        raise IdentityError("Annuaire : indiquez le compte de lecture")
    cfg["interval"] = _integer(cfg["interval"], "Intervalle de synchronisation (minutes)", 5, 1440)
    cfg["quota_mb"] = _integer(cfg["quota_mb"], "Quota (Mo)", 1, boxes.MAX_QUOTA_MB)
    return cfg


def _oidc(raw: dict) -> dict:
    import spambuntu_boxes_oidc as oidc
    import spambuntu_config as config
    cfg = _section(raw, "oidc")
    _flag(cfg, "enabled", "require_verified", "auto", "password_form", "client_tokens")
    for name, label, limit, pattern in (("client_id", "Identifiant du client", 200, r"[A-Za-z0-9._~:/@+-]*"), ("claim", "Champ qui porte l'adresse", 100, r"[A-Za-z0-9_.:/-]+"),
                                        ("scopes", "Étendues", 300, r"[A-Za-z0-9_.:/ -]+"), ("label", "Texte du bouton", 60, r"[^\x00-\x1f\x7f<>]+")):
        value = cfg[name].strip() if isinstance(cfg[name], str) else None
        if value is None or len(value) > limit or not re.fullmatch(pattern, value):
            raise IdentityError(f"Connexion unique : {label.lower()} invalide")
        cfg[name] = " ".join(value.split())
    cfg["issuer"] = cfg["issuer"].strip() if isinstance(cfg["issuer"], str) else ""
    if cfg["issuer"] and not oidc.valid_issuer(cfg["issuer"]):
        raise IdentityError("Connexion unique : adresse de l'émetteur invalide (https://…)")
    if "openid" not in cfg["scopes"].split():
        raise IdentityError("Connexion unique : l'étendue « openid » est obligatoire")
    try:
        cfg["private_ca"] = config.get("directory").validate({"private_ca": cfg["private_ca"]})["private_ca"]
    except config.ConfigError as exc:
        raise IdentityError(str(exc)) from None
    if cfg["enabled"] and not (cfg["issuer"] and cfg["client_id"]):
        raise IdentityError("Connexion unique : indiquez l'adresse de l'émetteur et l'identifiant du client")
    return cfg


def _kerberos(raw: dict, directory: dict) -> dict:
    cfg = _section(raw, "kerberos")
    _flag(cfg, "enabled")
    if not isinstance(cfg["networks"], list) or len(cfg["networks"]) > 50:
        raise IdentityError("Connexion Windows : 50 réseaux au plus")
    try:
        cfg["networks"] = list(dict.fromkeys(str(ipaddress.ip_network(n.strip(), strict=False)) for n in cfg["networks"]))
    except (ValueError, AttributeError):
        raise IdentityError("Connexion Windows : réseau invalide (exemple : 10.0.0.0/8)") from None
    if cfg["enabled"] and not directory["enabled"]:
        raise IdentityError("Connexion Windows : activez d'abord l'annuaire, qui dit à quelle boîte correspond chaque identifiant")
    return cfg


def ensure_relay_secret(p=Path) -> None:
    """Secret interne du service de connexion, créé avec le premier réglage qui a besoin de lui."""
    stored = _read(p(SECRETS_PATH), "Secrets de l'annuaire")
    if not re.fullmatch(r"[0-9a-f]{64}", str(stored.get("relay_secret", ""))):
        boxes.write_atomic(p(SECRETS_PATH), json.dumps({**stored, "relay_secret": random.token_hex(32)}) + "\n", 0o600)


def redirect_uri(hostname: str) -> str:
    return f"https://{hostname}/sso/retour"


def validate(raw) -> dict:
    if not isinstance(raw, dict) or set(raw) - set(DEFAULTS) - {"stored", "keytab"}:
        raise IdentityError("Réglages mal formés")
    directory = _directory(raw)
    return {"directory": directory, "oidc": _oidc(raw), "kerberos": _kerberos(raw, directory)}


def active(settings: dict) -> bool:
    return any(settings[name]["enabled"] for name in DEFAULTS)


def needed(settings: dict, p=Path) -> bool:
    """Le service de connexion est nécessaire dès que SOGo ne peut plus vérifier lui-même tous les mots de passe, ou que les accès sont protégés."""
    return active(settings) or access.active(access.load(p))


def _read(path: Path, what: str) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, RecursionError) as exc:
        raise IdentityError(f"{what} illisible ({path}, {type(exc).__name__})") from None
    if not isinstance(data, dict):
        raise IdentityError(f"{what} illisible ({path})")
    return data


def load(p=Path) -> dict:
    """Réglages installés. `p` traduit un chemin absolu (essais dans une arborescence)."""
    return validate(_read(p(SETTINGS_PATH), "Réglages de l'annuaire"))


def load_secrets(p=Path) -> dict:
    data = _read(p(SECRETS_PATH), "Secrets de l'annuaire")
    return {k: v for k, v in data.items() if isinstance(v, str)}


def load_source(p=Path) -> dict:
    data = _read(p(SOURCE_PATH), "Comptes de l'annuaire")
    users, owners = data.get("users", {}), data.get("owners", {})
    if not isinstance(users, dict) or not isinstance(owners, dict):
        raise IdentityError(f"Comptes de l'annuaire illisibles ({SOURCE_PATH})")
    return {"synced_at": 0, "groups": {}, **data, "users": users, "owners": owners}


def read_keytab(text: str, hostname: str) -> tuple:
    import spambuntu_boxes_kerberos as kerberos
    if not hostname:
        raise IdentityError("Connexion Windows : renseignez d'abord le nom d'hôte de messagerie (page Réglages)")
    if not text:
        raise IdentityError("Connexion Windows : déposez le keytab du compte de service")
    try:
        return kerberos.read_keytab(text, hostname)
    except kerberos.KerberosError as exc:
        raise IdentityError(f"Connexion Windows : {exc}") from None


def merge_secrets(raw: dict, new: dict, settings: dict, before: dict, stored: dict) -> dict:
    """Secrets à garder : saisis, sinon enregistrés si leur destination n'a pas changé. raw : {"clear": [noms]}."""
    out = {"relay_secret": stored.get("relay_secret") or random.token_hex(32)}
    for name in SECRET_NAMES:
        value = new.get(name) or ""
        if not isinstance(value, str) or len(value) > 200 or re.search(r"[\x00-\x1f\x7f]", value):
            raise IdentityError("Secret refusé : 200 caractères au plus, sur une seule ligne")
        section, fields = SECRET_TARGETS[name]
        if not value and name not in raw.get("clear", []) and stored.get(name):
            if any(settings[section][f] != before[section][f] for f in fields):
                if not settings[section]["enabled"]:
                    continue                                # fonction arrêtée : le secret est oublié
                raise IdentityError("Le serveur ou le compte a changé : saisissez de nouveau le secret qui lui est destiné")
            value = stored[name]
        if value:
            out[name] = value
    if settings["directory"]["enabled"] and not out.get("bind_password"):
        raise IdentityError("Annuaire : saisissez le mot de passe du compte de lecture")
    if settings["oidc"]["enabled"] and not out.get("client_secret"):
        raise IdentityError("Connexion unique : saisissez le secret du client")
    return out


# --------------------------------------------------------------------------- contenu de l'annuaire

def _text(values, limit: int = 1000) -> str:
    value = values[0] if values else b""
    return (value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value))[:limit]


def fold(value: str) -> str:
    """Minuscules, sans qu'un caractère étranger devienne une lettre ordinaire : le signe Kelvin « \u212a » s'abaisse en « k », et une adresse écrite
    avec lui, attribuée à quelqu'un d'autre par le fournisseur d'identité, désignerait la boîte du voisin."""
    return "".join(c if not c.isascii() and c.lower()[:1].isascii() else c.lower() for c in value)


def disabled(raw: dict, now: float | None = None) -> bool:
    """Compte désactivé, expiré ou verrouillé sans limite de durée (Active Directory, OpenLDAP, 389 Directory Server)."""
    control, expires = _text(raw.get("userAccountControl")), _text(raw.get("accountExpires"))
    if control.lstrip("-").isdigit() and int(control) & 2:
        return True
    # accountExpires : centaines de nanosecondes depuis 1601 ; 0 et la valeur maximale signifient « jamais ».
    if expires.isdigit() and 0 < int(expires) < 0x7FFFFFFFFFFFFFFF and int(expires) / 1e7 - 11644473600 < (now or time.time()):
        return True
    return _text(raw.get("nsAccountLock")).lower() == "true" or _text(raw.get("pwdAccountLockedTime")).startswith("000001010000")


def record(info: dict) -> dict:
    """Ce qui est gardé d'un utilisateur lu par spambuntu_ldap.read_directory(..., EXTRA)."""
    raw = info["raw"]
    guid, uuid = (raw.get("objectGUID") or [b""])[0], _text(raw.get("entryUUID")).lower()
    if isinstance(guid, bytes) and len(guid) == 16:
        ident = f"guid:{guid.hex()}"
    elif re.fullmatch(r"[0-9a-f-]{36}", uuid):
        ident = f"uuid:{uuid}"
    else:
        ident = f"dn:{raw['dn'].lower()}"
    # Active Directory : « uid » y est un champ libre, qui peut valoir le sAMAccountName de quelqu'un d'autre.
    names = ("sAMAccountName", "userPrincipalName") if raw.get("sAMAccountName") else ("uid", "userPrincipalName")
    logins = [fold(_text(raw.get(a), 256).strip()) for a in names]
    # L'identifiant en fait partie : sans date de mot de passe (OpenLDAP sans ppolicy), les sessions du précédent titulaire vaudraient pour le suivant.
    changed = ident + "|" + _text(raw.get("pwdLastSet")) + "|" + _text(raw.get("pwdChangedTime"))
    return {"name": clean_name(info["name"]), "aliases": info["aliases"], "id": ident, "dn": raw["dn"], "logins": sorted({v for v in logins if v}),
            "disabled": disabled(raw), "stamp": hashlib.sha256(changed.encode()).hexdigest()[:32],
            **({"rivals": [record(r) for r in info["rivals"]]} if info.get("rivals") else {})}


def clean_name(value: str) -> str:
    kept = "".join(c if c.isprintable() and c not in '"\\<>[]:;,' else " " for c in value)
    return " ".join(kept.split())[:boxes.MAX_NAME].strip()


def leftovers(owners: dict, local: dict) -> set:
    """Boîtes d'un compte supprimé de la console, sans entrée de l'annuaire connue : messages sur le disque, ou compte inscrit au registre (ses agendas
    sont peut-être encore là, même s'il n'a jamais reçu de message ou si leur mise à l'écart s'est arrêtée en route)."""
    import spambuntu_boxes_holders as holders
    known = {a["address"] for a in local["accounts"]} | set(owners)
    return (holders.on_disk(lambda _: VMAIL) | {a for a, e in (holders.load() or {}).items() if e["gone"]}) - known


def hand_over(address: str) -> str:
    return (f"Pour ouvrir une boîte vide à cette personne : spambuntu-boxes-holder decide {address} --other. Pour lui donner aussi l'ancien courrier : "
            f"spambuntu-boxes-identity release {address}")


def accept_users(found: dict, owners: dict, orphans=frozenset()) -> tuple:
    """(utilisateurs, propriétaires, remarques). Une boîte appartient à la première entrée de l'annuaire qui a porté son adresse : une
    adresse réattribuée à quelqu'un d'autre ne lui ouvre pas le courrier du précédent, et une personne qui change d'adresse garde sa boîte.
    `orphans` : boîtes laissées par des comptes supprimés de la console ; elles ne s'ouvrent à une entrée de l'annuaire que sur demande."""
    owners, users, notes = dict(owners), {}, []
    home = {ident: address for address, ident in owners.items() if ident}        # "" : boîte libérée par cmd_release
    single = {}
    for address, user in found.items():
        # Plusieurs entrées portent cette adresse : celle qui possède déjà la boîte, sinon aucune. L'ordre de l'annuaire ne décide de rien.
        claims = [{k: v for k, v in u.items() if k != "rivals"} for u in (user, *user.get("rivals", []))]
        if len(claims) > 1:
            notes.append(f"{address} : {len(claims)} entrées de l'annuaire portent cette adresse, corrigez l'annuaire")
            claims = [u for u in claims if u["id"] == owners.get(address)]
        if claims:
            single[address] = claims[0]
    found = single
    for address, user in sorted(found.items()):
        old = home.get(user["id"])
        if old and old != address and old not in found:
            user = {**user, "aliases": [a for a in dict.fromkeys([address, *user["aliases"]]) if a != old]}
            notes.append(f"{address} : la boîte garde son adresse d'origine, {old} ; la nouvelle adresse y mène")
            address = old
        elif address in orphans:
            notes.append(f"{address} : des messages d'un compte supprimé sont encore là. {hand_over(address)}")
            continue
        elif owners.get(address) not in (None, "", user["id"]):
            notes.append(f"{address} : cette boîte appartenait à une autre entrée de l'annuaire. {hand_over(address)}")
            continue
        owners[address] = user["id"]
        users[address] = user
    return users, owners, notes


def marker(stamp: str) -> str:
    """Empreinte impossible à satisfaire, propre au dernier changement de mot de passe : quand elle change, les sessions sont fermées."""
    salt = base64.b64encode(bytes.fromhex(stamp)[:16]).decode().rstrip("=")
    return f"{{ARGON2ID}}$argon2id$v=19$m=65536,t=2,p=1${salt}${'A' * 43}"


def effective(cfg: dict, settings: dict, source: dict) -> tuple:
    """(configuration complète, {adresse: entrée} des comptes vérifiés par l'annuaire, remarques). `cfg` est validée ; ce qui vient de
    l'annuaire ne l'est pas : une entrée inutilisable est écartée, elle ne bloque jamais les autres."""
    if not settings["directory"]["enabled"]:
        users, options = {}, DEFAULTS["directory"]
    else:
        users, options = source["users"], settings["directory"]
    domains, notes, managed = set(cfg["domains"]), [], {}
    accounts, taken = [], {a["address"] for a in cfg["aliases"]}

    def usable(address: str) -> bool:
        try:
            return boxes._address(address, "Adresse", domains) == address
        except boxes.BoxesError:
            return False

    def secret(user: dict, enabled: bool) -> dict:
        return {"password_hash": marker(user["stamp"]) if enabled else boxes.LOCKED_HASH, "enabled": enabled}

    for account in cfg["accounts"]:
        user = users.get(account["address"])
        if user and options["adopt_local"]:
            account = {**account, **secret(user, account["enabled"] and not user["disabled"])}
            managed[account["address"]] = user
        elif user:
            notes.append(f"{account['address']} : compte saisi dans la console, il garde son mot de passe local")
        accounts.append(account)
        taken.add(account["address"])
    outside = 0
    for address, user in users.items():
        if address in managed or address in taken:
            if address not in managed and not any(a["address"] == address for a in cfg["accounts"]):
                notes.append(f"{address} : un alias saisi dans la console porte déjà cette adresse")
        elif address.rpartition("@")[2] not in domains:
            outside += 1
        elif not usable(address):
            notes.append(f"{address} : adresse non prise en charge (caractères)")
        else:
            accounts.append({"address": address, "name": clean_name(user["name"]), "quota_mb": options["quota_mb"], **secret(user, not user["disabled"])})
            managed[address] = user
            taken.add(address)
    if outside:
        notes.append(f"{outside} utilisateur(s) ignoré(s) : leur domaine n'est pas déclaré sur ce nœud")
    known = {a["address"] for a in accounts}
    # Destination disparue de l'annuaire : l'alias continue avec les autres. Un tour retire une couche d'alias devenus vides.
    aliases = cfg["aliases"]
    while True:
        names = known | {a["address"] for a in aliases}
        pruned = [{**a, "targets": kept} for a in aliases if (kept := [t for t in a["targets"] if t in names])]
        if pruned == aliases:
            break
        aliases = pruned
    if len(aliases) != len(cfg["aliases"]):
        notes.append(f"{len(cfg['aliases']) - len(aliases)} alias sans effet : leurs destinataires ne sont plus dans l'annuaire")
    aliases, extra = list(aliases), 0
    for address, user in managed.items():
        for alias in user["aliases"]:
            if alias.rpartition("@")[2] not in domains:
                continue
            if alias in taken or not usable(alias):
                extra += 1
                continue
            aliases.append({"address": alias, "targets": [address]})
            taken.add(alias)
    if extra:
        notes.append(f"{extra} adresse(s) secondaire(s) ignorée(s) : déjà utilisées ailleurs ou non prises en charge")
    if options["group_aliases"]:
        moved = {alias: address for address, user in managed.items() for alias in user["aliases"]}      # personne qui a changé d'adresse
        for group in source["groups"].values():
            targets = [t for t in dict.fromkeys(m if m in known else moved.get(m) for m in group.get("members", [])) if t]
            for alias in group.get("addresses", []):
                if alias.rpartition("@")[2] not in domains or not targets:
                    continue
                if alias in taken or not usable(alias) or len(targets) > boxes.MAX_ALIAS_EXPANSION:
                    notes.append(f"{alias} : liste de l'annuaire non reprise (adresse déjà utilisée, ou plus de {boxes.MAX_ALIAS_EXPANSION} membres)")
                    continue
                aliases.append({"address": alias, "targets": targets})
                taken.add(alias)
    return {**cfg, "accounts": accounts, "aliases": aliases}, managed, notes


def _shared(cfg: dict, p=Path) -> dict:
    """Une boîte partagée n'a aucune connexion directe, par aucun moyen : ni mot de passe, ni jeton, ni CalDAV."""
    import spambuntu_boxes_sharing as sharing
    return sharing.overlay(cfg, sharing.load(p))


def load_effective(p=Path, cfg: dict | None = None) -> dict:
    """Comptes et alias réellement en service : ceux de la console et ceux de l'annuaire. Boîtes partagées marquées « shared », listes dans « lists »."""
    cfg = cfg if cfg is not None else boxes.load_config(p(boxes.CONF_PATH))
    return _shared(effective(cfg, load(p), load_source(p))[0], p)


# --------------------------------------------------------------------------- rendu

def _stamp(account: dict, holder: str = "") -> str:
    return hashlib.sha256("|".join(filter(None, (account["password_hash"], holder))).encode()).hexdigest()[:32]


def sso_accounts(cfg: dict, managed: dict, protection: dict | None = None, enrolled=frozenset(), register: dict | None = None) -> dict:
    """Ce que le service de connexion sait des comptes : jamais une empreinte. « stamp » change avec le mot de passe, l'état du compte
    ou son titulaire : les sessions du précédent ne valent rien pour le suivant."""
    import spambuntu_boxes_holders as holders
    out, register = {}, register or {}
    # Seulement les alias en service : une adresse secondaire écartée (la console l'a donnée à quelqu'un d'autre) ne désigne pas cette personne.
    served = {a["address"]: a["targets"] for a in cfg["aliases"]}
    for account in cfg["accounts"]:
        user, entry = managed.get(account["address"]), register.get(account["address"])
        holder = holders.key(entry)
        out[account["address"]] = {"enabled": account["enabled"], "stamp": _stamp(account, holder), "holder": holder, "since": entry["back"] or entry["since"] if entry else 0, "directory": user is not None,
                                   **({"protected": True} if protection and access.protected(protection, account["address"], enrolled) else {}),
                                   **({"required": True} if protection and access.required(protection, account["address"]) else {}),
                                   **({"id": user["id"], "dn": user["dn"], "logins": user["logins"],
                                       "aliases": [a for a in user["aliases"] if served.get(a) == [account["address"]]]} if user else {})}
    return {"accounts": out}


def dav_secret(relay_secret: str, address: str, stamp: str) -> str:
    """Mot de passe interne d'un compte de l'annuaire, pour CalDAV et CardDAV. SOGo ne sait vérifier qu'une empreinte de sa table : une fois
    l'annuaire interrogé, le service de connexion présente ce secret à la place du mot de passe de l'utilisateur. Il change avec lui.
    SOGoTrustProxyAuthentication ferait la même chose, mais SOGo croirait alors aussi l'en-tête « Authorization » de n'importe quel client, sans
    vérifier le mot de passe (constaté avec SOGo 5.12.4)."""
    return "dav." + hmac.new(bytes.fromhex(relay_secret), f"{address}|{stamp}".encode(), "sha256").hexdigest()


def sogo_passwords(p=Path) -> dict:
    """{adresse: empreinte pour la table des comptes de SOGo} des comptes actifs vérifiés par l'annuaire ou protégés par un second facteur. SHA-512 suffit : 256 bits aléatoires."""
    import spambuntu_boxes_holders as holders
    settings = load(p)
    if not needed(settings, p):
        return {}
    register = holders.load(p) or {}
    cfg, managed, _ = effective(boxes.load_config(p(boxes.CONF_PATH)), settings, load_source(p))
    cfg = _shared(cfg, p)
    relay, out = load_secrets(p)["relay_secret"], {}
    protection, enrolled = access.load(p), access.load_enrolled(p)
    for account in cfg["accounts"]:
        if account["enabled"] and (account["address"] in managed or access.protected(protection, account["address"], enrolled)):
            salt = random.token_bytes(8)
            value = hashlib.sha512(dav_secret(relay, account["address"], _stamp(account, holders.key(register.get(account["address"])))).encode() + salt).digest() + salt
            out[account["address"]] = "{SSHA512.b64}" + base64.b64encode(value).decode()
    return out


DOVECOT_TEMPLATE = """# Géré par Spambuntu (spambuntu-boxes apply) : ne pas modifier.
# Jetons du webmail et mots de passe de l'annuaire : vérifiés par le service de connexion (spambuntu-boxes-sso), sur cette machine.
auth_mechanisms = plain login xoauth2 oauthbearer
oauth2 {
@INTROSPECTION@}
service auth {
  # Page de connexion du webmail : mots de passe des comptes locaux.
  unix_listener auth-sso {
    mode = 0600
    user = spambuntu-sso
  }
}
"""
INTROSPECTION = """introspection_url = @URL@/interne/introspection
introspection_mode = post
force_introspection = yes
username_attribute = email
active_attribute = active
active_value = true
"""
DOVECOT_PASSWORDS = """# Après les comptes locaux : le service de connexion ne répond « oui » que pour un compte de l'annuaire actif, ou un mot de passe d'application. Sa réponse contient déjà tout
# (« active », « email ») : l'introspection, que Dovecot oblige à déclarer, n'est pas appelée ici.
passdb oauth2 {
  mechanisms_filter = plain login
  oauth2 {
    grant_url = @URL@/interne/jeton
    # Dovecot les exige ; ce ne sont pas des secrets (ce fichier est lisible) : le port est réservé par spambuntu-local.
    client_id = dovecot
    client_secret = local
@INTROSPECTION@  }
}
"""


def plan(cfg: dict, p=Path, register: dict | None = None) -> tuple:
    """(configuration complète, {chemin: (contenu, droits, groupe) ou None}) pour « spambuntu-boxes apply ».
    `register` : titulaires tels que cette application les écrit."""
    import spambuntu_boxes_holders as holders
    register = register or {}
    settings, protection = load(p), access.load(p)
    cfg, managed, _ = effective(cfg, settings, load_source(p))
    cfg = _shared(cfg, p)
    names = (DOVECOT_CONF, NGINX_CONF, SOGO_EXTRA, SSO_DIR / "config.json", SSO_DIR / "comptes.json", access.WEBMAIL_USERS)
    guard = access.guard_files(protection, cfg)
    if not needed(settings, p):
        return cfg, {**dict.fromkeys(names), **guard}
    stored = load_secrets(p)
    if not re.fullmatch(r"[0-9a-f]{64}", stored.get("relay_secret", "")):
        raise IdentityError(f"Secrets de l'annuaire incomplets ({SECRETS_PATH}) : enregistrez de nouveau la page Annuaire")
    directory = settings["directory"]
    oidc = settings["oidc"]
    if oidc["enabled"] and not cfg["hostname"]:
        raise IdentityError("Connexion unique : renseignez d'abord le nom d'hôte de messagerie (page Réglages)")
    keytab = None
    if settings["kerberos"]["enabled"]:
        keytab = read_keytab(stored.get("keytab", ""), cfg["hostname"])
    config = {"hostname": cfg["hostname"], "relay_secret": stored["relay_secret"],
              "oidc": {**oidc, "client_secret": stored.get("client_secret", "")} if oidc["enabled"] else None,
              "kerberos": {"networks": settings["kerberos"]["networks"], "keytab": keytab[0], "realm": keytab[1]["realm"]} if keytab else None,
              "directory": {**{k: directory[k] for k in CONNECTION}, "verify": True, "bind_password": stored.get("bind_password", "")} if directory["enabled"] else None,
              "guard": access.sso_config(protection, stored["relay_secret"]), "two_factor": protection["two_factor"]["enabled"]}
    enrolled = access.load_enrolled(p)
    accounts = sso_accounts(cfg, managed, protection, enrolled, register)
    webmail, locked = [], []
    for account in cfg["accounts"]:
        if account["enabled"] and access.protected(protection, account["address"], enrolled):
            if account["address"] not in managed:
                webmail.append(f"{account['address']}:{account['password_hash']}::::::\n")
            # IMAP, envoi : plus aucun mot de passe principal. L'empreinte change, y compris pour un compte de l'annuaire : les connexions déjà ouvertes sont fermées.
            account = {**account, "password_hash": marker(hashlib.sha256(f"protégé|{_stamp(account, holders.key(register.get(account['address'])))}".encode()).hexdigest()[:32])}
        locked.append(account)
    cfg = {**cfg, "accounts": locked}
    dovecot = DOVECOT_TEMPLATE.replace("@INTROSPECTION@", textwrap.indent(INTROSPECTION, "  "))
    two_factor = protection["two_factor"]["enabled"]
    if two_factor:
        dovecot += access.DOVECOT_WEBMAIL
    if directory["enabled"] or two_factor:
        dovecot += DOVECOT_PASSWORDS.replace("@INTROSPECTION@", textwrap.indent(INTROSPECTION, "    ").replace("introspection = yes", "introspection = no"))
    dovecot = dovecot.replace("@URL@", SSO_URL) + access.dovecot_policy(protection, stored["relay_secret"])
    nginx = (HERE / "nginx" / "sso.conf").read_text(encoding="utf-8")
    sogo = [
        'SOGoAuthenticationType = openid;', f'SOGoOpenIdConfigUrl = "{SSO_URL}/interne/openid-configuration";', 'SOGoOpenIdScope = "openid";',
        'SOGoOpenIdClient = "sogo";', 'SOGoOpenIdClientSecret = "inutilise";', 'SOGoOpenIdEmailParam = "email";',
        'SOGoOpenIdEnableRefreshToken = NO;', 'SOGoOpenIdLogoutEnabled = YES;', 'NGImap4AuthMechanism = "xoauth2";',
        'SOGoSMTPAuthenticationType = xoauth2;']
    return cfg, guard | dict(zip(names, (
        (dovecot, 0o644, None), (nginx, 0o644, None), ("".join(f"  {line}\n" for line in sogo), 0o600, None),
        (json.dumps(config, ensure_ascii=False) + "\n", 0o640, SSO_ACCOUNT),
        (json.dumps(accounts, ensure_ascii=False, separators=(",", ":")) + "\n", 0o640, SSO_ACCOUNT),
        ("".join(webmail), 0o640, "dovecot") if two_factor else None)))


def reload_services(changed: set, check, p=Path) -> None:
    """Relance ce que les fichiers modifiés concernent. `check(commande, message)` lève une erreur si la commande échoue."""
    config = SSO_DIR / "config.json"
    access.reload_guard(changed, check, p)
    if config in changed:           # avant Dovecot, nginx et SOGo, qui l'interrogent
        action = ["restart", SSO_UNIT] if needed(load(p), p) else ["stop", SSO_UNIT, SSO_UNIT.replace(".service", ".socket")]
        check(["systemctl", *action], "Service de connexion impossible à relancer")
    if DOVECOT_CONF in changed:     # un rechargement refusé ne se verrait que dans le journal
        check(["doveconf", "-n"], "Configuration de Dovecot refusée")
        # Relance complète : Dovecot 2.4.2 s'arrête net (SIGSEGV) quand un simple rechargement change ses points d'écoute (constaté).
        check(["systemctl", "restart", "dovecot"], "Relance de Dovecot impossible")
    if NGINX_CONF in changed:
        check(["nginx", "-t", "-q"], "Configuration de nginx refusée")
        check(["systemctl", "reload-or-restart", "nginx"], "Rechargement de nginx impossible")
    if SOGO_EXTRA in changed:
        check(["systemctl", "restart", "--no-block", "sogo.service"], "Relance du webmail impossible")


# --------------------------------------------------------------------------- opérations (root)

def _state(**values) -> dict:
    state = {**_safe_state(), **values}
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    boxes.write_atomic(STATE_DIR / "state.json", json.dumps(state, ensure_ascii=False) + "\n", 0o640, "spambuntu")
    return state


def _safe_state() -> dict:
    try:
        return _read(STATE_DIR / "state.json", "État")
    except IdentityError:
        return {}


def _write_source(data: dict) -> None:
    boxes.write_atomic(SOURCE_PATH, json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n", 0o640, "spambuntu")


def _reader(cfg: dict) -> tuple:
    import spambuntu_ldap as ldapdir
    try:
        data, host = ldapdir.fetch(cfg, extra=EXTRA)
    except ldapdir.DirectoryError as exc:
        raise IdentityError(str(exc)) from None
    return data, host


def _query(settings: dict, password: str) -> dict:
    import spambuntu_boxes_sharing as sharing
    directory = settings["directory"]
    return {**{k: directory[k] for k in CONNECTION}, "verify": True, "bind_password": password,
            "group_filter": directory["group_filter"] if directory["group_aliases"] or sharing.uses_groups(sharing.load()) else ""}


def read_users(settings: dict, password: str, reader=None) -> dict:
    data, host = (reader or _reader)(_query(settings, password))
    return {"users": {a: record(u) for a, u in data["users"].items()}, "groups": data["groups"], "ignored": data["ignored"], "server": host,
            "synced_at": data["synced_at"]}


def cmd_apply(payload: dict) -> dict:
    """{"settings": {...}, "secrets": {...}, "clear": [...], "confirm": bool}"""
    with boxes._lock(boxes.STATE_DIR):
        settings = _apply(payload)
    if settings["directory"]["enabled"]:
        subprocess.run(["systemctl", "start", "--no-block", SYNC_UNIT], capture_output=True, timeout=30, check=False)
    return {"ok": True}


def _apply(payload: dict) -> dict:
    before, stored, source = load(), load_secrets(), load_source()
    settings = validate(payload.get("settings"))
    merged = merge_secrets(payload, payload.get("secrets") or {}, settings, before, stored)
    local = boxes.load_config()
    keytab, about = (payload.get("secrets") or {}).get("keytab") or stored.get("keytab", ""), None
    if keytab and isinstance(keytab, str) and (settings["kerberos"]["enabled"] or keytab != stored.get("keytab")):
        merged["keytab"], about = read_keytab(keytab, local["hostname"])        # réduit aux seules clés utiles
    elif keytab:
        merged["keytab"], about = keytab, _read(SETTINGS_PATH, "Réglages de l'annuaire").get("keytab")
    if payload.get("confirm") is not True:
        lost = {a["address"] for a in effective(local, before, source)[0]["accounts"]} - {a["address"] for a in effective(local, settings, source)[0]["accounts"]}
        if lost:
            raise IdentityError(f"{len(lost)} compte(s) de l'annuaire n'existeraient plus sur ce nœud et leur courrier serait refusé : cochez la confirmation si c'est voulu")
    files = {SETTINGS_PATH: (json.dumps({**settings, "stored": sorted(k for k in merged if k in SECRET_NAMES), **({"keytab": about} if about else {})}, indent=2, ensure_ascii=False) + "\n", 0o640, "spambuntu"),
             SECRETS_PATH: (json.dumps(merged) + "\n", 0o600, None)}
    previous = {path: path.read_text(encoding="utf-8") if path.is_file() else None for path in files}
    try:
        for path, (text, mode, group) in files.items():
            boxes.write_atomic(path, text, mode, group)
        boxes.Applier().apply(local)
    except BaseException:
        for path, text in previous.items():
            if text is None:
                path.unlink(missing_ok=True)
            else:
                boxes.write_atomic(path, text, *files[path][1:])
        raise
    return settings


def cmd_test_oidc(payload: dict) -> dict:
    import spambuntu_boxes_oidc as oidc
    raw = payload.get("settings")
    if isinstance(raw, dict) and isinstance(raw.get("oidc"), dict):
        raw = {**raw, "oidc": {**raw["oidc"], "enabled": True}}
    settings = validate(raw)
    merged = merge_secrets({}, payload.get("secrets") or {}, settings, load(), load_secrets())
    try:
        return {"ok": True, **oidc.check({**settings["oidc"], "client_secret": merged["client_secret"], "redirect_uri": redirect_uri(boxes.load_config()["hostname"])})}
    except oidc.OidcError as exc:
        raise IdentityError(f"Fournisseur d'identité : {exc}") from None


def cmd_test(payload: dict, reader=None) -> dict:
    if payload.get("what") == "oidc":
        return cmd_test_oidc(payload)
    before, stored = load(), load_secrets()
    raw = payload.get("settings")
    if isinstance(raw, dict) and isinstance(raw.get("directory"), dict):
        raw = {**raw, "directory": {**raw["directory"], "enabled": True}}
    settings = validate(raw)
    merged = merge_secrets({}, payload.get("secrets") or {}, settings, before, stored)
    found = read_users(settings, merged["bind_password"], reader)
    owners, local = load_source()["owners"], boxes.load_config()
    users, _, notes = accept_users(found["users"], owners, leftovers(owners, local))
    _, managed, more = effective(local, settings, {"users": users, "groups": found["groups"], "owners": {}})
    return {"ok": True, "server": found["server"], "users": len(users), "usable": len(managed), "ignored": found["ignored"], "notes": (notes + more)[:30],
            "sample": [{"address": a, "name": u["name"], "aliases": u["aliases"][:5], "disabled": u["disabled"]} for a, u in list(managed.items())[:12]]}


def install(found: dict, source: dict) -> tuple:
    """Remplace le contenu de l'annuaire ; n'applique la configuration que si les comptes en service changent."""
    users, owners, notes = accept_users(found["users"], source["owners"], leftovers(source["owners"], boxes.load_config()))
    new = {"synced_at": found["synced_at"], "users": users, "groups": found["groups"], "owners": owners}
    changed = any(new[k] != source.get(k) for k in ("users", "groups", "owners"))
    if changed:
        _write_source(new)
        try:
            boxes.Applier().apply(boxes.load_config())
        except BaseException:
            _write_source(source)
            raise
    _, managed, more = effective(boxes.load_config(), load(), new)
    return managed, (notes + more)[:200]


def cmd_sync(reader=None, now: float | None = None, force: dict | None = None) -> dict:
    import spambuntu_ldap as ldapdir
    now, settings, known = int(now or time.time()), load(), load_source()["users"]
    if not settings["directory"]["enabled"]:
        return {"ok": False, "error": "L'annuaire n'est pas activé"}
    pending = STATE_DIR / "pending.json"
    if force is None:
        try:
            found = read_users(settings, load_secrets().get("bind_password", ""), reader)
        except IdentityError as exc:
            return _state(ok=False, at=now, held=False, message=f"{exc}. Les comptes déjà connus restent en place.")
        # Comptés après le contrôle de propriété : un annuaire reconstruit rend les mêmes adresses, mais toutes appartiennent à d'autres entrées.
        owners = load_source()["owners"]
        accepted, _, notes = accept_users(found["users"], owners, leftovers(owners, boxes.load_config()))
        reason = ldapdir.held_back(len(accepted), len(known), settings["directory"]["max_drop"])
        if reason and len(accepted) < len(found["users"]):
            reason = f"{len(found['users']) - len(accepted)} boîte(s) appartenaient à d'autres personnes ou entrées de l'annuaire (annuaire remplacé ? voir « spambuntu-boxes-identity release --all »)"
        if reason:
            if found["users"]:
                boxes.write_atomic(pending, json.dumps(found, ensure_ascii=False), 0o600)
            return _state(ok=False, at=now, held=bool(found["users"]), notes=notes[:200], message=f"{reason}. Les comptes déjà connus restent en place.")
    else:
        found = force
    with boxes._lock(boxes.STATE_DIR):              # la lecture de l'annuaire, qui peut durer, ne retient pas les modifications de la console
        managed, notes = install(found, load_source())
    pending.unlink(missing_ok=True)
    return _state(ok=True, at=now, success_at=now, held=False, server=found["server"], accounts=len(managed), notes=notes,
                  disabled=sum(1 for u in managed.values() if u["disabled"]), message=f"{len(managed)} compte(s) de l'annuaire en service")


def cmd_accept() -> dict:
    found = _read(STATE_DIR / "pending.json", "Synchronisation en attente")
    if not found.get("users"):
        raise IdentityError("Aucune synchronisation n'est en attente")
    return cmd_sync(force=found)


def cmd_release(address: str, everything: bool = False) -> dict:
    address = address.strip().lower()
    source = load_source()
    if not everything and address in set(source["owners"]) | leftovers(source["owners"], boxes.load_config()):
        # Avant d'ouvrir la boîte à quelqu'un d'autre. Tout l'annuaire remplacé (--all) : ce sont les mêmes personnes, elles gardent leurs partages.
        import spambuntu_boxes_sharing as sharing
        sharing.cmd_forget(address)
    with boxes._lock(boxes.STATE_DIR):
        source = load_source()
        available = set(source["owners"]) | leftovers(source["owners"], boxes.load_config())
        chosen = available if everything else {address} & available
        if not chosen:
            raise IdentityError(f"{address[:200] or 'Cette boîte'} n'est liée à aucune entrée de l'annuaire")
        # Les comptes restent en service jusque-là ; l'adresse reste connue, pour les alias qui la visent.
        _write_source({**source, "owners": {**source["owners"], **dict.fromkeys(sorted(chosen), "")}})
    return {"ok": True, "message": f"{len(chosen)} boîte(s) : attribuée(s) à la prochaine synchronisation à l'entrée qui porte leur adresse"}


def due(settings: dict, now: float | None = None) -> bool:
    return settings["directory"]["enabled"] and (now or time.time()) - _safe_state().get("at", 0) >= settings["directory"]["interval"] * 60 - 30


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-boxes-identity", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("apply", "test", "accept", "status"):
        sub.add_parser(name)
    sub.add_parser("sync").add_argument("--if-due", action="store_true", help="seulement si l'intervalle est écoulé (minuterie)")
    release = sub.add_parser("release")
    release.add_argument("address", nargs="?", default="")
    release.add_argument("--all", action="store_true", dest="everything")
    args = ap.parse_args(argv)
    try:
        if os.geteuid() != 0:
            raise IdentityError("Cette commande doit être exécutée en root")
        payload = {}
        if args.cmd in ("apply", "test"):
            text = sys.stdin.read(MAX_STDIN + 1)
            payload = json.loads(text) if len(text) <= MAX_STDIN else None
            if not isinstance(payload, dict):
                raise IdentityError("Demande illisible")
        if args.cmd == "status":
            result = {"ok": True, "settings": load(), "state": _safe_state()}
        elif args.cmd == "test":
            result = cmd_test(payload)
        elif args.cmd == "sync" and args.if_due and not due(load()):
            return 0
        else:
            result = {"apply": lambda: cmd_apply(payload), "sync": cmd_sync, "accept": cmd_accept, "release": lambda: cmd_release(args.address, args.everything)}[args.cmd]()
    except (boxes.BoxesError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        message = str(exc) if isinstance(exc, boxes.BoxesError) else f"Erreur inattendue ({type(exc).__name__})"
        result = {"ok": False, "error": message}
        if args.cmd in ("sync", "accept"):
            with contextlib.suppress(OSError, KeyError):
                _state(ok=False, at=int(time.time()), message=message)
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result.get("ok") or args.cmd in ("apply", "test") else 1


if __name__ == "__main__":
    sys.exit(main())
