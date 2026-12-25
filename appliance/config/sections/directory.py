"""Annuaire : LDAP ou Active Directory (synchronisation planifiée) et destinataires saisis à la main.

La synchronisation (spambuntu-directory, minuterie systemd) écrit /var/lib/spambuntu/directory/ldap.json ; la table des destinataires
valides de Postfix en est tirée, ici et à chaque synchronisation (spambuntu_ldap.recipient_tables)."""
from __future__ import annotations

import re

import spambuntu_ldap as ldapdir
from spambuntu_config import (ConfigError, File, Plan, as_bool, as_choice, as_email, as_host, as_int, as_list, as_text, mailcfg, merge_defaults)

NAME, TITLE, ORDER = "directory", "Annuaire", 35
SECRETS = ("bind_password",)
SECRET_TARGETS = {"bind_password": ("servers", "port", "security", "verify", "bind_dn", "private_ca")}      # repris par spambuntu_ldap.SAME_SERVER

KINDS = {"ad": "Active Directory", "openldap": "OpenLDAP", "custom": "Personnalisé"}
SECURITY = {"ldaps": "LDAPS (636)", "starttls": "StartTLS (389)", "none": "Sans chiffrement"}
PRESETS = {
    # Les boîtes partagées d'Exchange sont des comptes désactivés : les exclure ferait refuser leur courrier.
    "ad": {"user_filter": "(&(|(objectClass=user)(objectClass=contact)(objectClass=publicFolder))(!(objectClass=computer))(|(mail=*)(proxyAddresses=*)))",
           "group_filter": "(objectClass=group)", "name_attribute": "displayName", "mail_attribute": "mail",
           "alias_attributes": ["proxyAddresses"], "member_attribute": "member"},
    "openldap": {"user_filter": "(&(objectClass=inetOrgPerson)(mail=*))", "group_filter": "(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames))",
                 "name_attribute": "cn", "mail_attribute": "mail", "alias_attributes": ["mailAlternateAddress", "mailLocalAddress"],
                 "member_attribute": "member"},
}
DEFAULTS = {
    "enabled": False, "kind": "ad", "servers": [], "port": 0, "security": "ldaps", "private_ca": "", "verify": True,
    "bind_dn": "", "bind_password": "", "base_dn": "",
    "user_filter": PRESETS["ad"]["user_filter"], "group_filter": PRESETS["ad"]["group_filter"],
    "name_attribute": "displayName", "mail_attribute": "mail", "alias_attributes": ["proxyAddresses"], "member_attribute": "member",
    "interval": 60, "max_drop": 30,
    "recipients": [],                                # saisie manuelle : {"address": "marie@exemple.fr", "name": "Marie", "aliases": []}
}
POSTFIX = str(mailcfg.POSTFIX_DIR)
MAX_MANUAL = 10000
ATTRIBUTE = r"[A-Za-z][A-Za-z0-9-]{0,63}"


def as_filter(value, label: str) -> str:
    """Filtre LDAP : parenthèses équilibrées, sans caractère de contrôle. Il est écrit par l'administrateur, jamais par un message."""
    text = as_text(value, label, max_len=2000)
    if not text:
        return ""
    depth = 0
    for char in re.sub(r"\\[0-9a-fA-F]{2}", "", text):
        depth += {"(": 1, ")": -1}.get(char, 0)
        if depth < 0:
            break
    if depth or not text.startswith("(") or not text.endswith(")"):
        raise ConfigError(f"{label} : filtre LDAP mal formé (parenthèses)")
    return text


def _recipient(value, label: str) -> dict:
    if not isinstance(value, dict) or set(value) - {"address", "name", "aliases"}:
        raise ConfigError(f"{label} : destinataire mal formé")
    return {"address": as_email(value.get("address"), label), "name": as_text(value.get("name", ""), f"{label}, nom", max_len=120),
            "aliases": as_list(value.get("aliases", []), f"{label}, alias", as_email, max_items=50)}


def validate(raw) -> dict:
    cfg = merge_defaults(raw, DEFAULTS, TITLE)
    as_bool(cfg["enabled"], "Synchronisation avec un annuaire")
    as_choice(cfg["kind"], "Type d'annuaire", KINDS)
    cfg["servers"] = as_list(cfg["servers"], "Serveurs LDAP", as_host, max_items=5)
    cfg["port"] = as_int(cfg["port"], "Port", 0, 65535)
    as_choice(cfg["security"], "Chiffrement", SECURITY)
    as_bool(cfg["verify"], "Vérification du certificat")
    cfg["bind_dn"] = as_text(cfg["bind_dn"], "Compte de lecture", max_len=500)
    cfg["base_dn"] = as_text(cfg["base_dn"], "Base de recherche", max_len=500)
    password = cfg["bind_password"]
    if not isinstance(password, str) or len(password) > 200 or re.search(r"[\x00-\x1f\x7f]", password):
        raise ConfigError("Mot de passe du compte de lecture : 200 caractères au plus, sur une seule ligne")
    cfg["user_filter"] = as_filter(cfg["user_filter"], "Filtre des utilisateurs")
    cfg["group_filter"] = as_filter(cfg["group_filter"], "Filtre des groupes")
    for key, label in (("name_attribute", "Attribut du nom"), ("mail_attribute", "Attribut de l'adresse"), ("member_attribute", "Attribut des membres")):
        cfg[key] = as_text(cfg[key], label, max_len=64, empty=False, pattern=ATTRIBUTE)
    cfg["alias_attributes"] = as_list(cfg["alias_attributes"], "Attributs des alias", lambda v, label: as_text(v, label, max_len=64, empty=False, pattern=ATTRIBUTE), max_items=10)
    cfg["interval"] = as_int(cfg["interval"], "Intervalle de synchronisation (minutes)", 15, 1440)
    cfg["max_drop"] = as_int(cfg["max_drop"], "Baisse maximale acceptée (%)", 1, 100)
    if not isinstance(cfg["private_ca"], str):
        raise ConfigError("Autorité privée : texte PEM attendu")
    cfg["private_ca"] = cfg["private_ca"].strip() and cfg["private_ca"].strip().replace("\r\n", "\n") + "\n"
    if cfg["private_ca"]:
        import spambuntu_certs as certs
        try:
            cfg["private_ca"] = certs.pem(certs.load_chain(cfg["private_ca"]))
        except certs.CertError as exc:
            raise ConfigError(f"Autorité privée : {exc}") from None
    if cfg["enabled"]:
        if not cfg["servers"] or not cfg["base_dn"] or not cfg["user_filter"]:
            raise ConfigError("Annuaire : indiquez au moins un serveur, la base de recherche et le filtre des utilisateurs")
        if cfg["bind_dn"] and cfg["security"] == "none":
            raise ConfigError("Annuaire : le mot de passe du compte de lecture circulerait en clair ; choisissez LDAPS ou StartTLS")
    cfg["recipients"] = as_list(cfg["recipients"], "Destinataires saisis", _recipient, max_items=MAX_MANUAL)
    seen: set = set()
    for item in cfg["recipients"]:
        for address in (item["address"], *item["aliases"]):
            if address in seen:
                raise ConfigError(f"Destinataires saisis : {address} apparaît deux fois")
            seen.add(address)
    return cfg


def render(cfg: dict, ctx) -> Plan:
    # Les tables de Postfix suivent la configuration (domaines, saisie manuelle) sans attendre la prochaine synchronisation.
    merged = ldapdir.merge(ldapdir.load_source() if cfg["enabled"] else None, cfg["recipients"])
    strict, known = ldapdir.recipient_tables(ctx.domains, merged)
    if (ctx.sections.get("smtp") or {}).get("recipient_check") == "directory":
        reason = ldapdir.sharp_drop(ldapdir.installed_table(), strict, cfg["max_drop"])
        if reason:
            raise ConfigError(f"{reason} : leur courrier serait refusé. Si c'est voulu, choisissez d'abord une autre vérification des "
                              "destinataires (page Connexion SMTP), puis recommencez.")
    return Plan(files={f"{POSTFIX}/recipients": File(strict), f"{POSTFIX}/recipients_ok": File(known)})


def after_apply(cfg: dict) -> str:
    ldapdir.publish(cfg)
    if not cfg["enabled"]:
        return "Configuration appliquée"
    started = mailcfg._run(["systemctl", "start", "--no-block", "spambuntu-directory.service"]).returncode == 0
    return "Configuration appliquée, synchronisation lancée" if started else "Configuration appliquée ; la synchronisation n'a pas pu démarrer"
