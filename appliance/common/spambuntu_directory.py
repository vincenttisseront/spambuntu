#!/usr/bin/env python3
"""Annuaire de Spambuntu : utilisateurs et groupes, d'où qu'ils viennent.

  /etc/spambuntu/conf.d/groups.json              groupes saisis dans la console (page « Groupes »)
  /var/lib/spambuntu/directory/ldap.json         utilisateurs et groupes synchronisés depuis un annuaire LDAP (lecture seule) :
      {"synced_at": s, "users": {"adresse": {"name": "", "aliases": []}},
       "groups": {"identifiant": {"name": "", "members": ["adresse"], "addresses": ["adresse du groupe, facultatif"]}}}

  from spambuntu_directory import load, members, groups_of
  load()              {"users": {...}, "groups": {identifiant: {"name", "members", "source": "local" | "ldap"}}, "synced_at": s}
  members("compta")   ensemble des adresses et domaines du groupe (alias des utilisateurs compris)
  groups_of(adresse)  identifiants des groupes qui contiennent cette adresse (par adresse, alias ou domaine)

  spambuntu-groups export         root : écrit les groupes utilisés par les règles pour Rspamd, qui les relit sans rechargement.
                                  Lancé par spambuntu-groups.path à chaque synchronisation de l'annuaire.

Un membre est une adresse (« a@exemple.fr ») ou un domaine (« exemple.fr », sous-domaines compris). Si un groupe saisi et un groupe
LDAP portent le même identifiant, le groupe saisi garde le nom et l'autre devient « ldap:identifiant ». Fichier absent ou abîmé : ignoré.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

LOCAL_PATH = Path("/etc/spambuntu/conf.d/groups.json")
LDAP_PATH = Path("/var/lib/spambuntu/directory/ldap.json")
RSPAMD_PATH = Path("/etc/rspamd/local.d/spambuntu-groups.json")
MAX_FILE = 64 * 1024 * 1024
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
MEMBER_RE = re.compile(r"(?:[a-z0-9._%+'=/-]{1,64}@)?" + _LABEL + r"(?:\." + _LABEL + r")+")


def _read(path) -> dict:
    try:
        if os.path.getsize(path) > MAX_FILE:
            return {}
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _entries(raw) -> list:
    values = (str(v).strip().lower() for v in raw if isinstance(v, str)) if isinstance(raw, list) else ()
    return list(dict.fromkeys(v for v in values if len(v) <= 254 and MEMBER_RE.fullmatch(v)))


def load(local_path=None, ldap_path=None, local_groups: list | None = None) -> dict:
    """Annuaire complet. `local_groups` : groupes saisis en cours d'essai, pas encore écrits (section « groups »)."""
    ldap = _read(ldap_path or LDAP_PATH)
    users = {}
    for address, info in (ldap.get("users") if isinstance(ldap.get("users"), dict) else {}).items():
        address = str(address).strip().lower()
        if "@" in address and MEMBER_RE.fullmatch(address):
            info = info if isinstance(info, dict) else {}
            users[address] = {"name": str(info.get("name", ""))[:200], "aliases": [a for a in _entries(info.get("aliases")) if "@" in a]}
    if local_groups is None:
        local_groups = _read(local_path or LOCAL_PATH).get("groups")
    groups = {}
    for item in local_groups if isinstance(local_groups, list) else []:
        if isinstance(item, dict) and isinstance(item.get("id"), str):
            groups[item["id"]] = {"name": str(item.get("name", item["id"]))[:200], "members": _entries(item.get("members")), "source": "local"}
    for ident, item in sorted((ldap.get("groups") if isinstance(ldap.get("groups"), dict) else {}).items()):
        if isinstance(item, dict) and len(ident) <= 190 and not re.search(r'[\x00-\x1f\x7f;"\\]', ident):
            groups[ident if ident not in groups else f"ldap:{ident}"] = {
                "name": str(item.get("name") or ident)[:200], "source": "ldap",
                "members": list(dict.fromkeys(_entries(item.get("members")) + _entries(item.get("addresses"))))}
    synced = ldap.get("synced_at")
    return {"users": users, "groups": groups, "synced_at": int(synced) if isinstance(synced, (int, float)) and not isinstance(synced, bool) else 0}


def expand(directory: dict, ident: str) -> set:
    """Membres d'un groupe, avec les alias des utilisateurs connus."""
    group = directory["groups"].get(ident)
    out = set(group["members"]) if group else set()
    for address in tuple(out):
        out.update(directory["users"].get(address, {}).get("aliases", ()))
    return out


def members(ident: str, directory: dict | None = None) -> set:
    return expand(directory or load(), ident)


def groups_of(address: str, directory: dict | None = None) -> list:
    directory, address = directory or load(), address.strip().lower()
    labels = address.rpartition("@")[2].split(".")
    wanted = {address, *(".".join(labels[i:]) for i in range(len(labels) - 1))}
    wanted.update(user for user, info in directory["users"].items() if address in info["aliases"])
    return [ident for ident in directory["groups"] if not wanted.isdisjoint(directory["groups"][ident]["members"])]


def for_rspamd(directory: dict, wanted) -> str:
    """Groupes utilisés par les règles, sous la forme lue par spambuntu_rules.lua. Un groupe introuvable est absent : ses conditions sont fausses."""
    out = {ident: sorted(expand(directory, ident)) for ident in sorted(wanted) if ident in directory["groups"]}
    return json.dumps({"groups": out}, ensure_ascii=False, separators=(",", ":")).replace("$", "\\u0024") + "\n"


def export() -> bool:
    """Réécrit le fichier de Rspamd s'il a changé. Renvoie True s'il a été modifié."""
    sys.path.insert(0, str(Path(os.path.abspath(__file__)).parent.parent / "mail"))
    import spambuntu_mail as mailcfg
    import spambuntu_rules as rulescfg
    cfg = mailcfg.load_config()
    text = for_rspamd(load(), rulescfg.references([*cfg["rules"], *cfg["rules_out"]], "group"))
    try:
        if RSPAMD_PATH.read_text(encoding="utf-8") == text:
            return False
    except (OSError, UnicodeDecodeError):
        pass
    mailcfg.write_atomic(RSPAMD_PATH, text, 0o644)
    return True


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-groups", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("export", help="transmettre à Rspamd les groupes utilisés par les règles (root)")
    s = sub.add_parser("show", help="groupes connus et nombre de membres")
    s.add_argument("group", nargs="?", help="membres de ce groupe")
    args = ap.parse_args(argv)
    if args.cmd == "export":
        try:
            print("Groupes transmis à Rspamd" if export() else "Groupes inchangés")
        except Exception as exc:       # noqa: BLE001 - configuration illisible : les groupes précédents restent en place
            print(f"Erreur : {exc}", file=sys.stderr)
            return 1
        return 0
    directory = load()
    if args.group:
        print("\n".join(sorted(expand(directory, args.group))))
    else:
        for ident, group in directory["groups"].items():
            print(f"{ident:30} {group['source']:6} {len(group['members']):6}  {group['name']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
