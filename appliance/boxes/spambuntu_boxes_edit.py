"""Modifications nommées de la configuration d'un nœud Boîtes : la même liste sert à sa console et aux ordres signés de la passerelle.

Une modification est un nom et des valeurs simples (JSON) : c'est ce qui passe de la passerelle au nœud, jamais la configuration entière. La
passerelle n'a donc pas besoin des empreintes de mots de passe, et deux administrateurs qui changent deux comptes ne s'effacent pas l'un l'autre.
`apply_edit` change la configuration sur place ; l'appelant la valide ensuite en entier (spambuntu_boxes.validate).
"""
from __future__ import annotations

import spambuntu_boxes as boxes

ACCOUNT_FIELDS = {"name": str, "quota_mb": int, "enabled": bool, "password_hash": str}


def _text(args: dict, key: str) -> str:
    value = args.get(key)
    if not isinstance(value, str) or len(value) > 1024:
        raise boxes.BoxesError(f"Valeur invalide : {key}")
    return value


def _fields(args: dict) -> dict:
    """Champs d'un compte présents dans la demande, du bon type (« True » n'est pas un quota)."""
    unknown = set(args) - {"address", *ACCOUNT_FIELDS}
    if unknown:
        raise boxes.BoxesError(f"Champ inconnu : {sorted(unknown)[0][:40]}")
    for key, kind in ACCOUNT_FIELDS.items():
        if key in args and type(args[key]) is not kind:
            raise boxes.BoxesError(f"Valeur invalide : {key}")
    return {k: v for k, v in args.items() if k != "address"}


def _find(items: list, address: str, what: str) -> dict:
    found = next((i for i in items if i["address"] == address), None)
    if found is None:
        raise boxes.BoxesError(f"{what} {address[:80]} n'existe plus")
    return found


def users_of(cfg: dict, address: str) -> list:
    """Alias qui distribuent directement vers cette adresse."""
    return [a["address"] for a in cfg["aliases"] if address in a["targets"]]


def _free(cfg: dict, address: str) -> None:
    used_by = users_of(cfg, address)
    if used_by:
        raise boxes.BoxesError(f"Retirez d'abord {address} des alias qui l'utilisent : {', '.join(used_by[:5])}")


def account_add(cfg: dict, args: dict) -> None:
    fields = _fields(args)
    if set(fields) != set(ACCOUNT_FIELDS):
        raise boxes.BoxesError("Compte incomplet")
    cfg["accounts"].append({"address": _text(args, "address"), **fields})


def account_update(cfg: dict, args: dict) -> None:
    _find(cfg["accounts"], _text(args, "address"), "Le compte").update(_fields(args))


def account_delete(cfg: dict, args: dict) -> None:
    found = _find(cfg["accounts"], _text(args, "address"), "Le compte")
    _free(cfg, found["address"])
    cfg["accounts"].remove(found)


def _targets(args: dict) -> list:
    value = args.get("targets")
    if not isinstance(value, list) or not all(isinstance(t, str) for t in value):
        raise boxes.BoxesError("Destinataires invalides")
    return value


def alias_add(cfg: dict, args: dict) -> None:
    cfg["aliases"].append({"address": _text(args, "address"), "targets": _targets(args)})


def alias_update(cfg: dict, args: dict) -> None:
    _find(cfg["aliases"], _text(args, "address"), "L'alias")["targets"] = _targets(args)


def alias_delete(cfg: dict, args: dict) -> None:
    found = _find(cfg["aliases"], _text(args, "address"), "L'alias")
    _free(cfg, found["address"])
    cfg["aliases"].remove(found)


def domain_add(cfg: dict, args: dict) -> None:
    cfg["domains"].append(_text(args, "name"))


def domain_delete(cfg: dict, args: dict) -> None:
    name = _text(args, "name")
    if any(i["address"].rsplit("@", 1)[-1] == name for kind in ("accounts", "aliases") for i in cfg[kind]):
        raise boxes.BoxesError(f"Supprimez d'abord les comptes et les alias de {name}")
    if name not in cfg["domains"]:
        raise boxes.BoxesError(f"Le domaine {name[:80]} n'existe plus")
    cfg["domains"].remove(name)


def settings(cfg: dict, args: dict) -> None:
    for key in args:
        if key not in ("hostname", "gateway"):
            raise boxes.BoxesError(f"Réglage inconnu : {key[:40]}")
        cfg[key] = _text(args, key)


EDITS = {"account.add": account_add, "account.update": account_update, "account.delete": account_delete, "alias.add": alias_add, "alias.update": alias_update,
         "alias.delete": alias_delete, "domain.add": domain_add, "domain.delete": domain_delete, "settings": settings}


def apply_edit(cfg: dict, name: str, args: dict) -> None:
    edit = EDITS.get(name) if isinstance(name, str) else None
    if edit is None or not isinstance(args, dict):
        raise boxes.BoxesError("Modification inconnue")
    edit(cfg, args)
