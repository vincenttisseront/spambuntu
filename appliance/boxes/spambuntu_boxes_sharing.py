#!/usr/bin/env python3
"""Partage sur le nœud Boîtes : boîtes partagées, partage de dossiers, envoi au nom d'un autre, listes de diffusion. Sortie : JSON.

  spambuntu-boxes-sharing show              réglages, membres réels, partages et délégations accordés par les utilisateurs (root)
  spambuntu-boxes-sharing change            applique une opération reçue sur l'entrée standard : {"op": …, "args": {…}} (root ; voir OPERATIONS)
  spambuntu-boxes-sharing forget ADRESSE    retire tous les droits donnés à cette adresse et par elle, avant de la réattribuer (root) ; fait
                                            de lui-même quand un compte est supprimé dans la console
  spambuntu-boxes-sharing listen            ferme les sessions de ceux à qui un partage vient d'être retiré (spambuntu-boxes-revoke.service)

/etc/spambuntu/sharing.json (0640 root:spambuntu) ne contient que des droits. Une boîte partagée est un compte ordinaire (boxes.json ou annuaire) dont
la connexion directe est bloquée tant qu'elle est partagée : quota, alias, sauvegarde et reprise ne changent pas.

Les droits d'un membre sont dans son compte (/etc/dovecot/spambuntu/users : groupes, espaces de noms), pas dans la boîte : le retirer le coupe de tous les
dossiers à la fois, même de ceux créés depuis. Les partages entre utilisateurs, eux, se donnent dans le webmail et sont gardés par Dovecot et SOGo.

« spambuntu-boxes apply » appelle plan(), qui ne change rien tant que rien n'est activé.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import spambuntu_boxes as boxes  # noqa: E402

SETTINGS_PATH = Path("/etc/spambuntu/sharing.json")
POLICY_PATH = Path("/etc/spambuntu-partage/policy.json")
DOVECOT_CONF = Path("/etc/dovecot/spambuntu/partage.conf")
LISTS_MAP = boxes.POSTFIX_DIR / "lists"
STATE_PATH = boxes.STATE_DIR / "partage.json"       # boîtes partagées à la dernière application
VMAIL = Path("/var/vmail")
SHARE_DIR = VMAIL / ".partage"                      # index de Dovecot : qui a partagé quelque chose avec qui
MAKE_SHARE_DIR = ["runuser", "-u", "vmail", "--", "install", "-d", "-m", "0700", str(SHARE_DIR)]      # avec les droits de « vmail », à qui est /var/vmail : root n'y suit aucun lien
PENDING_NAME = "partage-suite.json"                 # dans STATE_DIR : comptes et accès d'avant, que l'agent laisse à SETTLE_UNIT
SETTLE_UNIT = "spambuntu-boxes-settle.service"
SETTLE_WAIT = 90                                    # secondes : au-delà, la passerelle (150 s pour tout l'ordre) croirait la modification perdue ; l'unité continue seule
GROUP_RE = re.compile(r"boite\.[0-9a-f]{16}\.[el]")
ACCOUNT = "spambuntu-partage"
UNITS = ("spambuntu-boxes-policy.socket", "spambuntu-boxes-policy.service", "spambuntu-boxes-revoke.socket")
PREFIX = "Partages/"
GROUP = "groupe:"
SENDERS = ("all", "domain", "members", "chosen")
DEFAULTS = {"enabled": False, "delegation": False, "shared": [], "lists": []}
MAX_MEMBERS = 5000
MAX_STDIN = 4 * 1024 * 1024
DAV_FOLDERS = ("Calendar/personal", "Contacts/personal")
# Rôles de SOGo. Les rendez-vous privés d'une boîte partagée sont ceux du service : ses membres les voient.
DAV_ROLES = {("Calendar/personal", False): ("PublicViewer", "PrivateViewer", "ConfidentialViewer"),
             ("Calendar/personal", True): ("PublicModifier", "PrivateModifier", "ConfidentialModifier", "ObjectCreator", "ObjectEraser"),
             ("Contacts/personal", False): ("ObjectViewer",),
             ("Contacts/personal", True): ("ObjectViewer", "ObjectEditor", "ObjectCreator", "ObjectEraser")}


class SharingError(boxes.BoxesError):
    """Réglage refusé ou opération impossible (message destiné à l'administrateur)."""


# --------------------------------------------------------------------------- réglages

def _address(value, what: str) -> str:
    local, _, domain = value.strip().partition("@") if isinstance(value, str) else ("", "", "")
    if not boxes.LOCAL_RE.fullmatch(local) or len(domain) > 253 or not boxes.DOMAIN_RE.fullmatch(domain):
        raise SharingError(f"{what} invalide : {boxes._shown(value)}")
    return f"{local}@{domain}".lower()


def _who(value, what: str) -> str:
    """Adresse, ou « groupe:adresse du groupe » de l'annuaire."""
    if isinstance(value, str) and value.strip().lower().startswith(GROUP):
        return GROUP + _address(value.strip()[len(GROUP):], what)
    return _address(value, what)


def _fields(item, wanted: dict, what: str) -> dict:
    if not isinstance(item, dict) or set(item) - set(wanted):
        raise SharingError(f"{what} : champs inattendus")
    return {**wanted, **item}


def _people(value, what: str) -> list:
    if not isinstance(value, list) or len(value) > MAX_MEMBERS:
        raise SharingError(f"{what} : {MAX_MEMBERS} membres au plus (utilisez un groupe de l'annuaire au-delà)")
    return list(dict.fromkeys(_who(v, what) for v in value))


def _flag(value, what: str) -> bool:
    if not isinstance(value, bool):
        raise SharingError(f"{what} : oui ou non attendu")
    return value


def _shared(item) -> dict:
    item = _fields(item, {"address": "", "members": []}, "Boîte partagée")
    address = _address(item["address"], "Adresse de la boîte partagée")
    if not isinstance(item["members"], list) or len(item["members"]) > MAX_MEMBERS:
        raise SharingError(f"{address} : {MAX_MEMBERS} membres au plus (utilisez un groupe de l'annuaire au-delà)")
    members = {}
    for member in item["members"]:
        member = _fields(member, {"who": "", "write": True, "send": True}, f"Membre de {address}")
        who = _who(member["who"], f"Membre de {address}")
        if who == address:
            raise SharingError(f"{address} ne peut pas être son propre membre")
        if who in members:
            raise SharingError(f"{address} : {who} figure deux fois parmi les membres")
        members[who] = {"who": who, **{k: _flag(member[k], f"Droit de {who}") for k in ("write", "send")}}
    return {"address": address, "members": list(members.values())}


def _list(item) -> dict:
    item = _fields(item, {"address": "", "name": "", "members": [], "senders": "members", "allowed": []}, "Liste")
    address = _address(item["address"], "Adresse de la liste")
    if item["senders"] not in SENDERS:
        raise SharingError(f"{address} : dites qui peut écrire à la liste (tous, domaine, membres, personnes choisies)")
    name = item["name"]
    if not isinstance(name, str) or len(name) > boxes.MAX_NAME or not name.isprintable():
        raise SharingError(f"{address} : nom affiché invalide")
    members, allowed = _people(item["members"], f"Membre de {address}"), _people(item["allowed"], f"Expéditeur de {address}")
    if address in members or address in allowed:
        raise SharingError(f"{address} ne peut pas figurer dans sa propre liste")
    if item["senders"] == "chosen" and not allowed:
        raise SharingError(f"{address} : indiquez au moins une personne autorisée à écrire")
    return {"address": address, "name": " ".join(name.split()), "members": members, "senders": item["senders"], "allowed": allowed if item["senders"] == "chosen" else []}


def validate(raw) -> dict:
    cfg = _fields(raw, DEFAULTS, "Réglages du partage")
    out = {k: _flag(cfg[k], "Partage") for k in ("enabled", "delegation")}
    taken: set = set()
    for name, check in (("shared", _shared), ("lists", _list)):
        if not isinstance(cfg[name], list):
            raise SharingError("Réglages du partage mal formés")
        out[name] = [check(item) for item in cfg[name]]
        for item in out[name]:
            if item["address"] in taken:
                raise SharingError(f"{item['address']} est utilisée deux fois")
            taken.add(item["address"])
    if out["shared"] and not out["enabled"]:
        raise SharingError("Retirez d'abord les boîtes partagées : sans le partage, plus personne ne pourrait les ouvrir")
    return out


def load(p=Path) -> dict:
    try:
        raw = json.loads(p(SETTINGS_PATH).read_text(encoding="utf-8"))
    except FileNotFoundError:
        raw = {}
    except (OSError, ValueError, RecursionError) as exc:
        raise SharingError(f"Réglages du partage illisibles ({SETTINGS_PATH}, {type(exc).__name__})") from None
    return validate(raw)


def active(settings: dict) -> bool:
    return settings["enabled"] or settings["delegation"] or bool(settings["lists"])


def uses_groups(settings: dict) -> bool:
    return any(who.startswith(GROUP) for box in settings["shared"] for who in (m["who"] for m in box["members"])) or any(
        who.startswith(GROUP) for item in settings["lists"] for who in (*item["members"], *item["allowed"]))


# --------------------------------------------------------------------------- comptes en service

def overlay(cfg: dict, settings: dict) -> dict:
    """Comptes en service, vus avec le partage : une boîte partagée n'a pas de connexion directe, quel que soit son mot de passe enregistré.
    « lists » : adresses des listes, qui reçoivent elles aussi du courrier."""
    shared = {box["address"] for box in settings["shared"]}
    accounts = [{**a, "password_hash": boxes.LOCKED_HASH, "enabled": False, "shared": True} if a["address"] in shared else a for a in cfg["accounts"]]
    taken = {i["address"] for kind in ("accounts", "aliases") for i in cfg[kind]}
    lists = [item for item in settings["lists"] if item["address"] not in taken and item["address"].rpartition("@")[2] in cfg["domains"]]
    return {**cfg, "accounts": accounts, "lists": lists}


def directory_groups(p=Path) -> dict:
    """{adresse du groupe: [adresses des membres]}. Une adresse portée par deux groupes n'en désigne aucun."""
    import spambuntu_boxes_identity as identity
    if not identity.load(p)["directory"]["enabled"]:
        return {}
    source = identity.load_source(p)
    moved = {alias: address for address, user in source["users"].items() for alias in user.get("aliases", [])}      # personne qui a changé d'adresse
    groups, twice = {}, set()
    for group in source["groups"].values():
        members = [m if m in source["users"] else moved.get(m, m) for m in group.get("members", [])]
        for address in group.get("addresses", []):
            if address in groups:
                twice.add(address)
            groups[address] = members
    return {address: members for address, members in groups.items() if address not in twice}


def resolve(cfg: dict, settings: dict, groups: dict) -> dict:
    """Droits réels, pour des comptes en service (overlay()) : {"shared": {boîte: {membre: {"write", "send"}}}, "lists": {liste: {…}}, "notes": […]}.
    Une adresse sans compte n'ouvre rien : elle est signalée."""
    people = {a["address"] for a in cfg["accounts"] if not a.get("shared")}
    everyone = {a["address"] for a in cfg["accounts"]}
    lists = {item["address"]: item for item in cfg["lists"]}
    notes = []

    def members(who: str, among: set, where: str, seen: frozenset = frozenset()) -> list:
        if who.startswith(GROUP):
            group = groups.get(who[len(GROUP):])
            if group is None:
                notes.append(f"{where} : le groupe {who[len(GROUP):]} est inconnu de l'annuaire (ou pas encore lu), personne n'en profite")
            return [m for m in group or () if m in among]
        if who in among:
            return [who]
        if who in lists and among is everyone and who not in seen:      # liste dans une liste : la règle de la première décide
            return [m for inner in lists[who]["members"] for m in members(inner, among, where, seen | {who})]
        if who not in seen:
            notes.append(f"{where} : {who} n'a pas de compte en service sur ce nœud, ignoré")
        return []

    shared = {}
    for box in settings["shared"]:
        if box["address"] not in everyone:
            notes.append(f"{box['address']} : aucune boîte en service à cette adresse, partage sans effet")
            continue
        rights: dict = {}
        for member in box["members"]:
            for address in members(member["who"], people, box["address"]):
                known = rights.setdefault(address, {"write": False, "send": False})         # membre à plusieurs titres : droits réunis
                rights[address] = {k: known[k] or member[k] for k in known}
        shared[box["address"]] = rights
    resolved = {}
    for address, item in lists.items():
        found = {key: list(dict.fromkeys(m for who in item[key] for m in members(who, everyone, address, frozenset({address})))) for key in ("members", "allowed")}
        resolved[address] = {**found, "senders": item["senders"], "name": item["name"]}
        if not found["members"]:
            notes.append(f"{address} : aucun membre en service, les messages sont perdus")
    for item in settings["lists"]:
        if item["address"] not in lists:
            notes.append(f"{item['address']} : liste sans effet, un compte ou un alias porte cette adresse, ou son domaine n'est pas déclaré")
    return {"shared": shared, "lists": resolved, "notes": list(dict.fromkeys(notes))}


# --------------------------------------------------------------------------- rendu

def box_id(address: str) -> str:
    return hashlib.sha256(address.encode()).hexdigest()[:16]


DOVECOT_BASE = """# Géré par Spambuntu (spambuntu-boxes apply) : ne pas modifier.
mail_plugins {
  acl = yes
}
protocol imap {
  mail_plugins {
    imap_acl = yes
  }
}
acl_driver = vfile
# Un utilisateur ne partage qu'avec des personnes nommées, jamais avec « tout le monde ».
imap_acl_allow_anyone = no
# Qui a partagé quelque chose avec qui : sert à lister les partages, ne donne aucun droit.
acl_sharing_map {
  dict file {
    path = @SHARE@/partages.db
  }
}
# Dossiers partagés par d'autres utilisateurs (webmail : menu du dossier, Partage).
namespace partages {
  type = shared
  separator = /
  prefix = Partages/$user/
  mail_path = %{owner_home}/Maildir
  subscriptions = no
  list = children
}
# Retrait d'un partage : le service « spambuntu-boxes-revoke » ferme les sessions de la personne, un dossier déjà ouvert restant lisible sinon.
event_exporter partage {
  driver = unix
  format = json
  unix_path = /run/spambuntu-boxes-revoke.sock
}
metric partage {
  filter = event=imap_command_finished AND (cmd_name=SETACL OR cmd_name=DELETEACL)
  exporter = partage
  exporter_include = name fields
  fields = user cmd_name cmd_human_args tagged_reply_state
}
"""
# Un espace de noms par boîte partagée, absent par défaut : seul le compte de ses membres l'active (users_fields). Ces droits valent pour tous les
# dossiers, ceux à venir compris. Lettres : l lister, r lire, w s t marquer, i p déposer, e purger, k x créer et supprimer un dossier ; jamais
# « a » : un membre ne peut pas inviter quelqu'un.
DOVECOT_BOX = """
namespace boite_@ID@ {
  type = public
  separator = /
  prefix = Partages/@ADDRESS@/
  mail_path = @VMAIL@/@DOMAIN@/@LOCAL@/Maildir
  subscriptions = no
  # « children » cacherait une boîte sans sous-dossier.
  list = yes
  disabled = yes
  acl membres {
    id = group=boite.@ID@.e
    rights = lrwstipekx
  }
  acl lecteurs {
    id = group=boite.@ID@.l
    rights = lr
  }
  # Sans « x » : supprimer ou renommer la boîte de réception effacerait tout son courrier.
  mailbox INBOX {
    acl membres {
      id = group=boite.@ID@.e
      rights = lrwstipe
    }
  }
}
"""


def render_dovecot(shared) -> str:
    out = [DOVECOT_BASE.replace("@SHARE@", str(SHARE_DIR))]
    for address in sorted(shared):
        local, _, domain = address.partition("@")
        out.append(DOVECOT_BOX.replace("@ID@", box_id(address)).replace("@ADDRESS@", address).replace("@DOMAIN@", domain).replace("@LOCAL@", local)
                   .replace("@VMAIL@", str(VMAIL)))
    return "".join(out)


def users_fields(shared: dict) -> dict:
    """{membre: champs ajoutés à son compte dans le fichier de Dovecot}."""
    groups: dict = {}
    for box, rights in sorted(shared.items()):
        for member, right in rights.items():
            groups.setdefault(member, []).append((box_id(box), "e" if right["write"] else "l"))
    return {member: "".join([f" userdb_acl_groups={','.join(f'boite.{i}.{level}' for i, level in found)}",
                             *(f" userdb_namespace/boite_{i}/disabled=no" for i, _ in found)]) for member, found in groups.items()}


def render_policy(cfg: dict, settings: dict, rights: dict) -> dict:
    return {"accounts": sorted(a["address"] for a in cfg["accounts"] if a["enabled"]), "domains": cfg["domains"],
            "aliases": {a["address"]: a["targets"] for a in cfg["aliases"]},
            "shared": {box: sorted(m for m, r in members.items() if r["send"]) for box, members in rights["shared"].items()},
            "lists": {address: {k: item[k] for k in ("members", "senders", "allowed")} for address, item in rights["lists"].items()},
            "delegation": settings["delegation"]}


# Valeurs de boxes/postfix/main.settings et de Postfix, remises quand plus rien n'est partagé.
LOGIN_MAPS = f"regexp:{boxes.POSTFIX_DIR}/sender_self.regexp, texthash:{boxes.POSTFIX_DIR}/virtual"
POSTFIX_OFF = {"smtpd_sender_login_maps": f"unionmap:{{{LOGIN_MAPS}}}", "smtpd_milters": "", "milter_default_action": "tempfail", "transport_maps": ""}
POSTFIX_ON = {"smtpd_sender_login_maps": f"unionmap:{{{LOGIN_MAPS}, socketmap:unix:private/spambuntu-partage:expediteurs}}",
              "smtpd_milters": "unix:private/spambuntu-partage-milter", "milter_default_action": "tempfail", "transport_maps": f"texthash:{LISTS_MAP}"}


def check_names(local: dict, settings: dict) -> None:
    """Une adresse ne désigne qu'une chose. Un compte ou un alias venu de l'annuaire, lui, écarte la liste sans bloquer la synchronisation (overlay)."""
    taken = {i["address"]: what for kind, what in (("accounts", "un compte"), ("aliases", "un alias")) for i in local[kind]}
    for item in settings["lists"]:
        if item["address"] in taken:
            raise SharingError(f"{item['address']} : {taken[item['address']]} et une liste de diffusion ne peuvent pas porter la même adresse")


def plan(cfg: dict, p=Path) -> tuple:
    """(configuration complète, {chemin: (contenu, droits, groupe) ou None}, réglages Postfix) pour « spambuntu-boxes apply ». `cfg` : comptes en service,
    déjà passés par overlay()."""
    settings = load(p)
    names = (DOVECOT_CONF, LISTS_MAP, POLICY_PATH)
    if not active(settings):
        main = p(boxes.POSTFIX_MAIN)
        was = main.is_file() and "spambuntu-partage" in main.read_text(encoding="utf-8", errors="replace")
        return cfg, dict.fromkeys(names), POSTFIX_OFF if was else {}
    rights = resolve(cfg, settings, directory_groups(p) if uses_groups(settings) else {})
    fields = users_fields(rights["shared"])
    cfg = {**cfg, "accounts": [{**a, "fields": fields[a["address"]]} if a["address"] in fields else a for a in cfg["accounts"]]}
    return cfg, {
        DOVECOT_CONF: (render_dovecot(rights["shared"]), 0o644, None) if settings["enabled"] else None,
        LISTS_MAP: ("".join(f"{address} spambuntu-list:\n" for address in rights["lists"]), 0o644, None),
        POLICY_PATH: (json.dumps(render_policy(cfg, settings, rights), ensure_ascii=False, separators=(",", ":")) + "\n", 0o640, ACCOUNT)}, POSTFIX_ON


def reload_services(changed: set, run, check, p=Path, confined: bool = False) -> None:
    """Avant Postfix et Dovecot, qui s'adressent à ces services. Le service de contrôle relit ses règles lui-même. `confined` : /var/vmail est en lecture
    seule ; le dossier existe depuis l'activation du partage, et settle() le recrée au besoin."""
    settings = load(p)
    if active(settings):
        if settings["enabled"] and not confined:
            check(MAKE_SHARE_DIR, "Dossier des partages impossible à créer")
        for unit in UNITS:
            check(["systemctl", "start", unit], f"{unit} impossible à démarrer")
    elif POLICY_PATH in changed:
        for unit in UNITS:
            run(["systemctl", "stop", unit])
    if DOVECOT_CONF in changed:             # un rechargement refusé ne se verrait que dans le journal
        check(["doveconf", "-n"], "Configuration de Dovecot refusée")


# --------------------------------------------------------------------------- après l'application (root)

def _groups(users: str) -> dict:
    """{compte: groupes} d'un fichier users de Dovecot."""
    out = {}
    for line in users.splitlines():
        found = re.search(r" userdb_acl_groups=(\S+)", line)
        if found:
            out[line.partition(":")[0]] = set(found.group(1).split(","))
    return out


def lost(before: str, after: str) -> set:
    """Comptes qui perdent un droit sur une boîte partagée : leurs sessions sont fermées."""
    now = _groups(after)
    return {address for address, groups in _groups(before).items() if groups - now.get(address, set())}


def mailboxes(address: str, run) -> list:
    res = run(["doveadm", "mailbox", "list", "-u", address])
    # Pas splitlines() : un nom de dossier peut contenir un séparateur de ligne Unicode.
    return [line for line in res.stdout.split("\n") if line and not line.startswith(PREFIX) and line != PREFIX[:-1]] if res.returncode == 0 else []


def follow(before: str, after: str, shared: list, previous: list, run) -> None:
    """Abonne les nouveaux membres aux dossiers de la boîte : Outlook n'affiche que les dossiers abonnés. Sans effet sur les droits."""
    old, new, ids = _groups(before), _groups(after), {box_id(a): a for a in {*shared, *previous}}

    def opened(groups):
        return {g.split(".")[1] for g in groups}

    def folders(address):
        root = PREFIX + address
        return [root, *(f"{root}/{f}" for f in mailboxes(address, run) if f != "INBOX")][:500]
    for member in new:
        for ident in sorted(opened(new[member]) - opened(old.get(member, set()))):
            if ident in ids:
                run(["doveadm", "mailbox", "subscribe", "-u", member, *folders(ids[ident])])
    for member in old:
        for ident in opened(old[member]) - opened(new.get(member, set())):
            if ident in ids and member in after:
                # L'espace de noms, retiré au membre, est rouvert pour cette seule commande : sans lui, Dovecot ne retrouve pas la racine de la boîte.
                opened_once = ["-o", f"namespace/boite_{ident}/disabled=no"] if ids[ident] in shared else []
                run(["doveadm", *opened_once, "mailbox", "unsubscribe", "-u", member, *folders(ids[ident])])


def sql_text(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _json(text) -> dict:
    try:
        data = json.loads(text or "{}")
    except (ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def _names(settings: dict, *path) -> list:
    """Liste de noms dans les réglages d'un utilisateur du webmail."""
    for key in path:
        settings = settings.get(key) if isinstance(settings, dict) else None
    return [v for v in settings if isinstance(v, str)] if isinstance(settings, list) else []


def dav_rights(shared: dict) -> set:
    """{(boîte, dossier, membre, rôle)} voulus dans l'agenda et le carnet des boîtes partagées."""
    return {(box, folder, member, role) for box, members in shared.items() for member, right in members.items() for folder in DAV_FOLDERS
            for role in DAV_ROLES[(folder, right["write"])]}


def _subscribed(settings: dict, kind: str, reference: str, name: str | None) -> None:
    """Abonne un compte à un agenda ou un carnet dans ses réglages du webmail, comme le ferait SOGo ; `name` None : désabonne."""
    module = settings.setdefault(kind, {})
    if not isinstance(module, dict):
        module = settings[kind] = {}
    listed = [f for f in _names(module, "SubscribedFolders") if f != reference]
    module["SubscribedFolders"] = listed if name is None else [*listed, reference]
    for key in ("FolderDisplayNames", "FolderShowAlarms"):
        values = module.get(key) if isinstance(module.get(key), dict) else {}
        values.pop(reference, None)
        if name is not None:
            values[reference] = name if key == "FolderDisplayNames" else 0          # pas de rappels en double chez chaque membre
        module[key] = values


def sync_webmail(shared: dict, previous: list, names: dict, psql, create) -> None:
    """Agenda, carnet et identité d'expéditeur des boîtes partagées dans le webmail. `shared` : {boîte: {membre: droits}} ; `previous` : boîtes partagées
    avant ; `names` : {boîte: nom affiché}. `psql(sql)` : base du webmail ; `create(boîte, {chemin: nom})` : crée les dossiers absents."""
    known = sorted({*shared, *previous})
    if not known:
        return
    boxes_in = "(" + ", ".join(map(sql_text, known)) + ")"
    data = json.loads(psql(
        "SELECT json_build_object("
        f"'acl', (SELECT coalesce(json_agg(json_build_array(c_object, c_uid, c_role)), '[]') FROM sogo_acl WHERE split_part(c_object, '/', 2) IN {boxes_in}),"
        f"'folders', (SELECT coalesce(json_agg(c_path), '[]') FROM sogo_folder_info WHERE c_path2 IN {boxes_in}));"))
    wanted = dav_rights(shared)
    present = {(o.split("/")[1], "/".join(o.split("/")[2:]), user, role) for o, user, role in data["acl"] if o.count("/") >= 3}
    # Retraits d'abord, y compris ce qu'un ancien titulaire avait accordé à d'autres.
    sql = [f"DELETE FROM sogo_acl WHERE c_object = {sql_text(f'/{box}/{folder}')} AND c_uid = {sql_text(user)} AND c_role = {sql_text(role)};"
           for box, folder, user, role in sorted(present - wanted)]
    if sql:
        psql("BEGIN;\n" + "\n".join(sql) + "\nCOMMIT;\n")
    for box in sorted(shared):
        missing = {f"/Users/{box}/{folder}": names.get(box) or box for folder in DAV_FOLDERS if f"/Users/{box}/{folder}" not in data["folders"]}
        if missing:
            create(box, missing)
    before, after = {r[:3] for r in present}, {r[:3] for r in wanted}
    senders = {box: sorted(m for m, r in shared.get(box, {}).items() if r["send"]) for box in known}
    concerned = sorted({*known, *(user for _, _, user in before | after)})
    rows = json.loads(psql("SELECT coalesce(json_object_agg(c_uid, c_settings), '{}') FROM sogo_user_profile WHERE strpos(c_settings, 'DelegateFrom') > 0 OR c_uid IN ("
                           + ", ".join(map(sql_text, concerned)) + ");"))
    sql = []
    for uid in sorted({*rows, *concerned}):
        settings = _json(rows.get(uid))
        old = json.dumps(settings, sort_keys=True)
        key = "DelegateTo" if uid in senders else "DelegateFrom"
        current = _names(settings, "Mail", key)
        new = senders[uid] if uid in senders else [b for b in current if b not in senders] + [b for b in known if uid in senders[b]]
        if set(new) != set(current):
            settings["Mail"] = {**(settings["Mail"] if isinstance(settings.get("Mail"), dict) else {}), key: new}
        for box, folder, user in sorted(before ^ after):
            if user == uid and folder in DAV_FOLDERS:
                _subscribed(settings, folder.partition("/")[0], f"{box}:{folder}", (names.get(box) or box) if (box, folder, user) in after else None)
        if json.dumps(settings, sort_keys=True) != old:
            # Le webmail peut enregistrer au même instant : sa version l'emporte, aucun droit n'en dépend.
            guard = f" WHERE sogo_user_profile.c_settings IS NOT DISTINCT FROM {sql_text(rows[uid]) if rows.get(uid) is not None else 'NULL'}"
            sql.append(f"INSERT INTO sogo_user_profile (c_uid, c_settings) VALUES ({sql_text(uid)}, {sql_text(json.dumps(settings, ensure_ascii=False))})"
                       f" ON CONFLICT (c_uid) DO UPDATE SET c_settings = excluded.c_settings{guard};")
    sql += [f"INSERT INTO sogo_acl (c_folder_id, c_object, c_uid, c_role) SELECT c_folder_id, {sql_text(f'/{box}/{folder}')}, {sql_text(user)}, {sql_text(role)}"
            f" FROM sogo_folder_info WHERE c_path = {sql_text(f'/Users/{box}/{folder}')};" for box, folder, user, role in sorted(wanted - present)]
    if sql:
        psql("BEGIN;\n" + "\n".join(sql) + "\nCOMMIT;\n")


def _create_folders(box: str, folders: dict) -> None:
    from spambuntu_boxes_migrate import MigrationError, restore_records
    try:
        restore_records(box, {path: {"displayname": name, "acl": {}, "records": []} for path, name in folders.items()})
    except MigrationError as exc:
        raise SharingError(f"Agenda et carnet de {box} impossibles à créer : {exc}") from None


def _clear_folders(owner: str, run) -> None:
    """Retire tous les partages de dossiers accordés par ce titulaire, avec les droits de « vmail »."""
    local, _, domain = owner.partition("@")
    home = VMAIL / domain / local / "Maildir"
    if home.is_dir():
        run(["runuser", "-u", "vmail", "--", "find", str(home), "-maxdepth", "2", "-type", "f", "-name", "dovecot-acl", "-delete"])


def previous_boxes() -> list:
    try:
        return [a for a in json.loads(STATE_PATH.read_text(encoding="utf-8")).get("shared", []) if isinstance(a, str)]
    except (OSError, ValueError, AttributeError):
        return []


def settle_webmail(psql) -> None:
    """Appelé par la copie des comptes du webmail (spambuntu_boxes_sogo.py), une fois ceux-ci en place."""
    import spambuntu_boxes_identity as identity
    settings, previous = load(), previous_boxes()
    if not settings["shared"] and not previous:
        return
    served = identity.load_effective()
    rights = resolve(served, settings, directory_groups() if uses_groups(settings) else {})
    sync_webmail(rights["shared"], previous, {a["address"]: a["name"] for a in served["accounts"] if a.get("shared")}, psql, _create_folders)


def _names_of(users: str) -> set:
    return {line.partition(":")[0] for line in users.splitlines() if re.fullmatch(r"[a-z0-9_][a-z0-9_.-]*@[a-z0-9.-]+", line.partition(":")[0])}


def settle(before: str, after: str | None, run) -> set:
    """Après une application réussie : dossiers proposés aux nouveaux membres, traces d'un ancien partage effacées. Sans effet sur le résultat. Retourne les
    comptes supprimés dont les partages n'ont pas pu être effacés : ils restent dans la suite en attente. `after` None : comptes en service, lus ici."""
    path = boxes.STATE_DIR / PENDING_NAME
    waiting = _pending(path)                     # suite d'un ordre de la passerelle, ou effacement qui a échoué
    if after is None:                            # après la suite : un ordre arrivé entre les deux lectures la change, et elle est alors gardée plus bas
        after = boxes.USERS_PATH.read_text(encoding="utf-8")
    before = _joined(waiting, before) if waiting else before
    settings, previous = load(), previous_boxes()
    # Comptes supprimés par l'administrateur. Ceux de l'annuaire gardent leurs droits : une boîte n'y change de titulaire que sur demande (« release »).
    gone = _names_of(before) - _names_of(after)
    gone = gone - boxes.directory_known() if gone else gone
    failed = set()
    if gone:
        for address in sorted(gone):
            settings = forget_member(settings, address)
        if settings != load():
            boxes.write_atomic(SETTINGS_PATH, dump(validate(settings)), 0o640, "spambuntu")
        import spambuntu_boxes_sogo as sogo
        for address in sorted(gone):
            try:
                forget_shares(address, sogo.psql, run, sogo.flush_cache)
                if left := still_open(address):
                    raise SharingError(f"encore ouverts chez {', '.join(left[:5])}")
            except (boxes.BoxesError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
                failed.add(address)
                print(f"Partages de {address} non effacés ({exc}) : nouvel essai à la prochaine modification. Avant de réutiliser l'adresse : "
                      "« spambuntu-boxes-sharing forget »", file=sys.stderr)
    shared = [b["address"] for b in settings["shared"]]
    for address in sorted(set(shared) - set(previous)):
        # Compte devenu boîte partagée : les partages accordés par son ancien titulaire ne valent plus.
        _clear_folders(address, run)
        # Une boîte qui n'a encore rien reçu n'existe pas sur le disque : ses membres ne la verraient pas.
        run(["doveadm", "mailbox", "status", "-u", address, "messages", "INBOX"])
        run(["doveadm", "acl", "recalc", "-u", address])
    follow(before, after, shared, previous, run)
    if settings["enabled"] and not (SHARE_DIR / "partages.db").exists():       # index absent d'une sauvegarde : refait d'après les droits
        for owner in sorted({owner for owner, _ in folder_shares()}):
            run(["doveadm", "acl", "recalc", "-u", owner])
    if set(shared) != set(previous):
        boxes.write_atomic(STATE_PATH, json.dumps({"shared": shared}) + "\n", 0o600)
    if _pending(path) == waiting:                     # sinon, un autre ordre vient de la compléter : elle contient toujours ces comptes
        if failed:
            boxes.write_atomic(path, json.dumps({address: [] for address in sorted(failed)}) + "\n", 0o600)
        elif waiting:
            path.unlink(missing_ok=True)
    return failed


def _summary(users: str) -> dict:
    """{compte: groupes} d'un fichier users de Dovecot, sans les empreintes."""
    return {a: sorted(g) for a, g in {**dict.fromkeys(_names_of(users), ()), **{a: g for a, g in _groups(users).items() if a in _names_of(users)}}.items()}


def _pending(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return {}
    if not isinstance(data, dict):
        return {}
    # Ces noms deviennent des chemins et des arguments : mêmes règles qu'à la création d'un compte.
    return {a: groups for a, groups in data.items() if boxes.LOCAL_RE.fullmatch(a.partition("@")[0]) and boxes.DOMAIN_RE.fullmatch(a.partition("@")[2])
            and isinstance(groups, list) and all(isinstance(g, str) and GROUP_RE.fullmatch(g) for g in groups)}


def _joined(left: dict, users: str) -> str:
    """Un fichier users, réduit aux comptes et à leurs groupes, qui réunit la suite en attente et `users`."""
    now = _summary(users)
    return "".join(f"{a}:::::::" + (f" userdb_acl_groups={','.join(sorted(groups))}" if groups else "") + "\n"
                   for a in sorted({*left, *now}) for groups in ({*left.get(a, ()), *now.get(a, ())},))


def hand_over(before: str, after: str, run) -> None:
    """settle(), pour l'agent : lui ne peut pas écrire dans le courrier. Ce qui était en place est noté, une unité à part fait la suite, et l'agent
    attend sa fin, SETTLE_WAIT secondes au plus. Qu'une adresse réattribuée n'hérite de rien ne dépend pas d'elle : voir spambuntu_boxes_holders.py."""
    settings, path = load(), boxes.STATE_DIR / PENDING_NAME
    if not (_names_of(before) - _names_of(after) or settings["enabled"] or settings["shared"] or previous_boxes() or _pending(path)):
        return
    boxes.write_atomic(path, json.dumps(_summary(_joined(_pending(path), before))) + "\n", 0o600)
    try:
        done = run(["systemctl", "start", SETTLE_UNIT], timeout=SETTLE_WAIT)
    except subprocess.TimeoutExpired:
        print(f"Suite du partage toujours en cours après {SETTLE_WAIT} secondes : elle continue sans l'agent, voir « journalctl -u {SETTLE_UNIT} »", file=sys.stderr)
        return
    if done.returncode != 0:
        print(f"Suite du partage non faite : voir « journalctl -u {SETTLE_UNIT} ». Elle sera reprise à la prochaine modification", file=sys.stderr)


def cmd_settle() -> dict:
    if load()["enabled"]:
        boxes._run(MAKE_SHARE_DIR)
    failed: set = set()
    for _ in range(5):                          # complétée pendant ce temps : recommencer, mais pas pour ce qui vient d'échouer
        if not set(_pending(boxes.STATE_DIR / PENDING_NAME)) - failed:
            break
        failed = settle("", None, boxes._run)
    if failed:
        raise SharingError(f"Partages non effacés, gardés pour la prochaine modification : {', '.join(sorted(failed)[:5])}")
    return {"ok": True}


# --------------------------------------------------------------------------- partages accordés par les utilisateurs

def folder_shares(vmail: Path | None = None) -> set:
    """{(titulaire, personne)} des dossiers de courrier partagés, lus dans les droits eux-mêmes : l'index de Dovecot (partages.db) peut en oublier, après
    une restauration par exemple, et un partage oublié ne serait pas retiré."""
    found = set()
    for home in Path(vmail or VMAIL).glob("[!.]*/*/Maildir"):
        for path in (home / "dovecot-acl", *home.glob(".*/dovecot-acl")):
            try:
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            except OSError:
                continue
            with os.fdopen(fd, encoding="utf-8", errors="replace") as fh:
                text = fh.read(MAX_STDIN)
            found.update((f"{home.parent.name}@{home.parent.parent.name}", user.lower()) for user in re.findall(r'^"?user=([^\s"@]+@[^\s"@]+)"? \S', text, re.MULTILINE))
    return found


def user_shares(psql) -> dict:
    """Ce que les utilisateurs ont eux-mêmes accordé : dossiers de courrier, agendas et carnets, envoi en leur nom."""
    mail = folder_shares()
    data = json.loads(psql("SELECT json_build_object('acl', (SELECT coalesce(json_agg(DISTINCT jsonb_build_array(c_object, c_uid)), '[]') FROM sogo_acl),"
                           " 'names', (SELECT coalesce(json_object_agg(c_path, c_foldername), '{}') FROM sogo_folder_info),"
                           " 'settings', (SELECT coalesce(json_object_agg(c_uid, c_settings), '{}') FROM sogo_user_profile WHERE strpos(c_settings, 'DelegateTo') > 0));"))
    dav = [{"owner": o.split("/")[1], "user": user, "folder": data["names"].get(f"/Users{o}") or "/".join(o.split("/")[2:]), "kind": o.split("/")[2]}
           for o, user in data["acl"] if o.count("/") >= 3]
    delegates = [{"owner": uid, "user": user} for uid, text in data["settings"].items() for user in _names(_json(text), "Mail", "DelegateTo")]

    def ordered(items):
        return sorted(items, key=lambda i: (i["owner"], i["user"]))
    return {"mail": ordered({"owner": o, "user": u} for o, u in mail), "dav": ordered(dav), "delegates": ordered(delegates)}


def withdraw(user: str, owner: str | None, psql, run, flush) -> int:
    """Retire ce que `owner` (tout le monde si None) a accordé à `user`, puis ferme ses sessions. Retourne le nombre de personnes concernées."""
    shares = user_shares(psql)
    owners = sorted({s["owner"] for kind in ("mail", "dav", "delegates") for s in shares[kind] if s["user"] == user and owner in (None, s["owner"])})
    if not owners:
        return 0
    for name in sorted({s["owner"] for s in shares["mail"] if s["user"] == user} & set(owners)):
        if not boxes.LOCAL_RE.fullmatch(name.partition("@")[0]):
            continue
        for folder in mailboxes(name, run):
            run(["doveadm", "acl", "delete", "-u", name, "--", folder, f"user={user}"])        # « -- » : un dossier peut s'appeler « -A »
        run(["doveadm", "acl", "recalc", "-u", name])
    sql = [f"DELETE FROM sogo_acl WHERE c_uid = {sql_text(user)} AND split_part(c_object, '/', 2) = {sql_text(name)};" for name in owners]
    rows = json.loads(psql("SELECT coalesce(json_object_agg(c_uid, c_settings), '{}') FROM sogo_user_profile WHERE c_uid IN ("
                           + ", ".join(sql_text(n) for n in [user, *owners]) + ");"))
    for uid, text in rows.items():
        settings, key = _json(text), "DelegateFrom" if uid == user else "DelegateTo"
        gone = set(owners) if uid == user else {user}
        old = _names(settings, "Mail", key)
        if gone & set(old):
            settings = {**settings, "Mail": {**settings["Mail"], key: [n for n in old if n not in gone]}}
            sql.append(f"UPDATE sogo_user_profile SET c_settings = {sql_text(json.dumps(settings, ensure_ascii=False))} WHERE c_uid = {sql_text(uid)};")
    psql("BEGIN;\n" + "\n".join(sql) + "\nCOMMIT;\n")
    flush()
    boxes.close_sessions({user}, run)
    return len(owners)


def still_open(user: str, owner: str | None = None) -> list:
    """Titulaires dont un dossier reste partagé avec cette personne après un retrait : à dire, plutôt que d'annoncer une réussite."""
    return sorted({o for o, u in folder_shares() if u == user and o != user and owner in (None, o)})


def forget_shares(address: str, psql, run, flush) -> int:
    """Partages donnés à cette adresse et par elle : le prochain titulaire n'hérite d'aucun."""
    count = withdraw(address, None, psql, run, flush)
    _clear_folders(address, run)
    settings = _json(json.loads(psql(f"SELECT coalesce(json_object_agg(c_uid, c_settings), '{{}}') FROM sogo_user_profile WHERE c_uid = {sql_text(address)};")).get(address))
    sql = [f"DELETE FROM sogo_acl WHERE split_part(c_object, '/', 2) = {sql_text(address)};"]
    if isinstance(settings.get("Mail"), dict):
        settings["Mail"] = {**settings["Mail"], "DelegateTo": [], "DelegateFrom": []}
        sql.append(f"UPDATE sogo_user_profile SET c_settings = {sql_text(json.dumps(settings, ensure_ascii=False))} WHERE c_uid = {sql_text(address)};")
    psql("BEGIN;\n" + "\n".join(sql) + "\nCOMMIT;\n")
    flush()
    return count


# --------------------------------------------------------------------------- opérations

def _find(items: list, address: str, what: str) -> dict:
    found = next((i for i in items if i["address"] == address), None)
    if found is None:
        raise SharingError(f"{address} : {what} introuvable")
    return found


def _known(state: dict, whos: list, allow_lists: bool = False) -> None:
    """Une faute de frappe dans un membre se voit à la saisie. Les groupes sont vérifiés à la lecture de l'annuaire."""
    served = state["served"]
    names = {a["address"] for a in served["accounts"]} | ({i["address"] for i in state["settings"]["lists"]} if allow_lists else set())
    unknown = [w for w in whos if not w.startswith(GROUP) and w not in names]
    if unknown:
        raise SharingError(f"Aucun compte à cette adresse : {', '.join(unknown[:5])}")


def op_settings(state: dict, args: dict) -> str:
    args = _fields(args, {"enabled": state["settings"]["enabled"], "delegation": state["settings"]["delegation"]}, "Réglages du partage")
    state["settings"].update({k: _flag(v, "Partage") for k, v in args.items()})
    return "Réglages du partage enregistrés"


def op_shared_save(state: dict, args: dict) -> str:
    """create : « new » (créer la boîte), « convert » (partager un compte existant), « » (modifier)."""
    args = _fields(args, {"address": "", "name": None, "quota_mb": None, "members": [], "create": ""}, "Boîte partagée")
    item = _shared({"address": args["address"], "members": args["members"]})
    address, cfg, settings = item["address"], state["cfg"], state["settings"]
    if not settings["enabled"]:
        raise SharingError("Activez d'abord le partage")
    old = next((b for b in settings["shared"] if b["address"] == address), None)
    account = next((a for a in cfg["accounts"] if a["address"] == address), None)
    served = {a["address"] for a in state["served"]["accounts"]}
    if args["create"] not in ("", "new", "convert") or (args["create"] and old):
        raise SharingError(f"{address} est déjà une boîte partagée")
    if args["create"] == "new":
        if address in served or any(a["address"] == address for a in state["served"]["aliases"]):
            raise SharingError(f"{address} existe déjà : partagez ce compte, ou choisissez une autre adresse")
        account = {"address": address, "name": args["name"] or "", "password_hash": boxes.LOCKED_HASH, "quota_mb": args["quota_mb"] or boxes.DEFAULT_QUOTA_MB, "enabled": False}
        cfg["accounts"].append(account)
    elif args["create"] == "convert":
        if address not in served:
            raise SharingError(f"{address} : aucun compte à cette adresse")
        if any(m["who"] == address for b in settings["shared"] for m in b["members"]):
            raise SharingError(f"{address} est membre d'une autre boîte partagée : retirez d'abord ce compte de ses membres")
    elif old is None:
        raise SharingError(f"{address} : boîte partagée introuvable")
    if account is not None:
        account.update({k: args[k] for k in ("name", "quota_mb") if args[k] is not None})
    _known(state, [m["who"] for m in item["members"] if not old or m["who"] not in {o["who"] for o in old["members"]}])
    shared = {b["address"] for b in settings["shared"]} | {address}
    nested = [m["who"] for m in item["members"] if m["who"] in shared]
    if nested:
        raise SharingError(f"{nested[0]} est une boîte partagée : ajoutez plutôt ses membres")
    settings["shared"] = [b for b in settings["shared"] if b["address"] != address] + [item]
    return f"Boîte partagée {address} enregistrée"


def op_shared_remove(state: dict, args: dict) -> str:
    """La boîte et ses messages restent : elle redevient un compte, désactivé. Un compte de l'annuaire retrouve l'état qu'il y a."""
    address = _address(_fields(args, {"address": ""}, "Boîte partagée")["address"], "Adresse")
    state["settings"]["shared"].remove(_find(state["settings"]["shared"], address, "boîte partagée"))
    local = [a for a in state["cfg"]["accounts"] if a["address"] == address]
    for account in local:
        account["enabled"] = False
    return f"{address} n'est plus partagée : ses messages sont gardés dans un compte {'désactivé' if local else 'ordinaire, régi par l’annuaire'}"


def op_list_save(state: dict, args: dict) -> str:
    args = dict(args) if isinstance(args, dict) else {}
    create = args.pop("create", False)
    item, settings = _list(args), state["settings"]
    address = item["address"]
    old = next((i for i in settings["lists"] if i["address"] == address), None)
    if create and (old or any(i["address"] == address for kind in ("accounts", "aliases") for i in state["served"][kind])):
        raise SharingError(f"{address} est déjà utilisée")
    if not create and old is None:
        raise SharingError(f"{address} : liste introuvable")
    if address.rpartition("@")[2] not in state["cfg"]["domains"]:
        raise SharingError(f"Le domaine de {address} n'est pas déclaré")
    before = {*old["members"], *old["allowed"]} if old else set()
    _known(state, [w for w in (*item["members"], *item["allowed"]) if w not in before], allow_lists=True)
    settings["lists"] = [i for i in settings["lists"] if i["address"] != address] + [item]
    return f"Liste {address} enregistrée"


def op_list_remove(state: dict, args: dict) -> str:
    address, settings = _address(_fields(args, {"address": ""}, "Liste")["address"], "Adresse"), state["settings"]
    used = [i["address"] for i in settings["lists"] if address in i["members"] or address in i["allowed"]]
    if used:
        raise SharingError(f"Retirez d'abord {address} des listes qui l'utilisent : {', '.join(used[:5])}")
    settings["lists"].remove(_find(settings["lists"], address, "liste"))
    return f"Liste {address} supprimée"


# Opérations sur les réglages : pures (elles ne changent que `state`), réutilisables hors de la console du nœud.
OPERATIONS = {"settings": op_settings, "shared.save": op_shared_save, "shared.remove": op_shared_remove, "list.save": op_list_save, "list.remove": op_list_remove}


def forget_member(settings: dict, address: str) -> dict:
    """Réglages sans cette personne : ni membre, ni expéditeur autorisé, ni boîte partagée."""
    shared = [{**b, "members": [m for m in b["members"] if m["who"] != address]} for b in settings["shared"] if b["address"] != address]
    lists = [{**i, "members": [w for w in i["members"] if w != address], "allowed": [w for w in i["allowed"] if w != address]} for i in settings["lists"]]
    # Plus personne de choisi : la liste se ferme sur ses membres plutôt que de s'ouvrir.
    lists = [{**i, "senders": "members"} if i["senders"] == "chosen" and not i["allowed"] else i for i in lists]
    return {**settings, "shared": shared, "lists": lists}


def dump(settings: dict) -> str:
    return json.dumps(settings, indent=2, ensure_ascii=False) + "\n"


def install(cfg: dict, settings: dict, applier=None) -> None:
    """Écrit réglages et comptes, puis applique ; tout revient en place après un échec. Verrou des comptes déjà pris."""
    boxes.install(cfg, applier or boxes.Applier(), boxes.CONF_PATH, {SETTINGS_PATH: dump(settings)})


def cmd_change(payload: dict) -> dict:
    import spambuntu_boxes_identity as identity
    import spambuntu_boxes_sogo as sogo
    name, args = payload.get("op"), payload.get("args")
    if name == "share.revoke":
        args = _fields(args, {"owner": "", "user": ""}, "Partage")
        user, owner = _address(args["user"], "Adresse"), _address(args["owner"], "Adresse")
        shared = {b["address"] for b in load()["shared"]}
        if owner in shared:
            raise SharingError(f"{owner} est une boîte partagée : modifiez ses membres")
        count = withdraw(user, owner, sogo.psql, boxes._run, sogo.flush_cache)
        if still_open(user, owner):
            raise SharingError(f"{user} a encore accès à un dossier de courrier de {owner} : le retrait n'a pas abouti, réessayez")
        return {"ok": True, "message": f"{user} n'a plus accès à ce que {owner} avait partagé" if count else "Aucun partage à retirer"}
    if name not in OPERATIONS or not isinstance(args, dict):
        raise SharingError("Opération inconnue")
    with boxes._lock(boxes.STATE_DIR):
        if boxes.request_stat(boxes.STATE_DIR / "user" / boxes.REQUEST_NAME) is not None:
            raise SharingError("Une autre modification est en cours d'application : réessayez dans quelques secondes")
        cfg = boxes.load_config()
        state = {"cfg": cfg, "settings": load(), "served": identity.load_effective(cfg=cfg)}
        state = json.loads(json.dumps(state))
        message = OPERATIONS[name](state, args)
        settings, new = validate(state["settings"]), boxes.validate(state["cfg"])
        check_names(new, settings)
        install(new, settings)
    if uses_groups(settings) and identity.load()["directory"]["enabled"]:       # les groupes ne sont lus que s'ils servent
        boxes._run(["systemctl", "start", "--no-block", identity.SYNC_UNIT])
    return {"ok": True, "message": message}


def cmd_forget(address: str) -> dict:
    """Avant de réattribuer une adresse, ou après la suppression d'un compte."""
    import spambuntu_boxes_sogo as sogo
    address = _address(address, "Adresse")
    with boxes._lock(boxes.STATE_DIR):
        settings = load()
        new = validate(forget_member(settings, address))
        if new != settings:
            install(boxes.load_config(), new)
    count = forget_shares(address, sogo.psql, boxes._run, sogo.flush_cache)
    if left := still_open(address):
        raise SharingError(f"{address} a encore accès à des dossiers de {', '.join(left[:5])} : ne réattribuez pas cette adresse")
    return {"ok": True, "message": f"{address} : droits retirés ({count} partage(s) accordé(s) par d'autres personnes)"}


def cmd_show() -> dict:
    import spambuntu_boxes_identity as identity
    import spambuntu_boxes_sogo as sogo
    settings, served = load(), identity.load_effective()
    rights = resolve(served, settings, directory_groups() if uses_groups(settings) else {})
    shared = {b["address"] for b in settings["shared"]}
    try:
        shares, error = user_shares(sogo.psql), ""
    except (sogo.SogoError, OSError, subprocess.SubprocessError, ValueError) as exc:
        shares, error = {"mail": [], "dav": [], "delegates": []}, f"Partages des utilisateurs illisibles : {exc}"
    shares = {kind: [s for s in items if s["owner"] not in shared] for kind, items in shares.items()}
    names = {a["address"]: {"name": a["name"], "quota_mb": a["quota_mb"]} for a in served["accounts"] if a["address"] in shared}
    return {"ok": True, "settings": settings, "rights": rights, "boxes": names, "shares": shares, "error": error}


# --------------------------------------------------------------------------- retrait d'un partage par son auteur

def revoked(line: bytes) -> str:
    """Personne visée par un événement SETACL ou DELETEACL réussi de Dovecot ; « » si aucun compte n'est concerné. « -jean@… » : droits
    retranchés, un retrait aussi."""
    try:
        fields = json.loads(line)["fields"]
        args, command = fields["cmd_human_args"], fields["cmd_name"]
        if fields["tagged_reply_state"] != "OK" or not isinstance(args, str):
            return ""
    except (ValueError, KeyError, TypeError, RecursionError):
        return ""
    found = re.search(r'(?:^| )"?-?([a-z0-9_][a-z0-9_.-]*@[a-z0-9.-]+)"?' + (r'(?: \S+)?$' if command == "SETACL" else "$"), args.lower())
    return found.group(1) if found and found.group(1) != fields.get("user") else ""


def cmd_listen(server: socket.socket, close=None, idle: float = 60) -> int:
    """Lit les événements que Dovecot envoie sur ce socket (ouvert par systemd, réservé à Dovecot). S'arrête quand il ne se passe rien."""
    import selectors
    close = close or (lambda users: boxes.close_sessions(users, boxes._run))
    selector, buffers = selectors.DefaultSelector(), {}
    selector.register(server, selectors.EVENT_READ)
    while True:
        ready = selector.select(idle)
        if not ready and not buffers:
            return 0
        users = set()
        for key, _ in ready:
            if key.fileobj is server:
                connection, _ = server.accept()
                connection.setblocking(False)
                buffers[connection] = b""
                selector.register(connection, selectors.EVENT_READ)
                continue
            connection = key.fileobj
            try:
                data = connection.recv(65536)
            except BlockingIOError:
                continue
            except OSError:
                data = b""
            *lines, rest = (buffers[connection] + data).split(b"\n")
            users.update(u for u in map(revoked, lines) if u)
            buffers[connection] = rest if len(rest) < 65536 else b""
            if not data:
                selector.unregister(connection)
                connection.close()
                del buffers[connection]
        if users:
            print("Partage modifié, sessions fermées : " + ", ".join(sorted(users)), file=sys.stderr, flush=True)
            close(users)


# --------------------------------------------------------------------------- programme

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-boxes-sharing", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("show", "change", "listen", "settle"):
        sub.add_parser(name)
    sub.add_parser("forget").add_argument("address")
    args = ap.parse_args(argv)
    try:
        if os.geteuid() != 0:
            raise SharingError("Cette commande doit être exécutée en root")
        if args.cmd == "listen":
            if os.environ.get("LISTEN_PID") != str(os.getpid()):
                raise SharingError("Cette commande est lancée par systemd (spambuntu-boxes-revoke.socket)")
            return cmd_listen(socket.socket(fileno=3))
        if args.cmd == "change":
            text = sys.stdin.read(MAX_STDIN + 1)
            payload = json.loads(text) if len(text) <= MAX_STDIN else None
            if not isinstance(payload, dict):
                raise SharingError("Demande illisible")
            result = cmd_change(payload)
        else:
            result = cmd_show() if args.cmd == "show" else cmd_settle() if args.cmd == "settle" else cmd_forget(args.address)
    except (boxes.BoxesError, OSError, ValueError, KeyError, RecursionError, subprocess.SubprocessError) as exc:
        result = {"ok": False, "error": str(exc) if isinstance(exc, boxes.BoxesError) else f"Erreur inattendue ({type(exc).__name__})"}
    except Exception as exc:  # noqa: BLE001 - base du webmail arrêtée (SogoError) : la console attend toujours une réponse JSON
        result = {"ok": False, "error": str(exc)[:300]}
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["ok"] or args.cmd == "change" else 1


if __name__ == "__main__":
    sys.exit(main())
