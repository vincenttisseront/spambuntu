"""Reprise de grommunio : boîtes partagées, partages de dossiers, délégations et listes de diffusion (voir spambuntu_boxes_migrate.py).

Le paquet donne les droits tels que grommunio les connaît ; ici, ils deviennent ceux du nœud, sans jamais en donner plus :
  - une personne ne devient membre d'une boîte partagée que si elle en lisait déjà tous les dossiers ;
  - un droit retiré ou modifié sur le nœud n'est pas rétabli par un second import ;
  - tout ce qui n'a pas d'équivalent est écrit dans le rapport, avec ce qu'il faut recréer.
Rien du paquet n'est cru : adresses, dossiers et droits sont vérifiés comme une saisie.
"""
from __future__ import annotations

import json
import re

import spambuntu_boxes as boxes
import spambuntu_boxes_sharing as sharing

MAX_ENTRIES = 100_000
KEY_RE = re.compile(r"store|f[0-9]{1,20}")
# Droits de gromox (mapidefs.h)
READ, CREATE, EDIT, DELETE, SUBFOLDER, OWNER, VISIBLE, BUSY = 0x1, 0x2, 0x20, 0x40, 0x80, 0x100, 0x400, 0x1800
MAIL, DAV = ("mail", "notes"), ("calendar", "tasks", "contacts")


def _address(value) -> str:
    try:
        return sharing._address(value, "Adresse")
    except boxes.BoxesError:
        return ""


def _dicts(value) -> list:
    return [v for v in value[:MAX_ENTRIES] if isinstance(v, dict)] if isinstance(value, list) else []


def _addresses(value) -> list:
    return [a for a in dict.fromkeys(_address(v) for v in value[:MAX_ENTRIES]) if a] if isinstance(value, list) else []


def read(manifest: dict) -> dict:
    """Partie « partages » d'un manifeste. {"lists": […], "shares": {titulaire: {"folders": […], "delegates": […], "sendas": […]}}}"""
    lists = []
    for item in _dicts(manifest.get("lists")):
        if address := _address(item.get("address")):
            senders = item.get("senders") if item.get("senders") in sharing.SENDERS else "members"          # inconnu : le choix le plus fermé
            lists.append({"address": address, "members": _addresses(item.get("members")), "senders": senders, "allowed": _addresses(item.get("allowed"))})
    shares = {}
    for account in _dicts(manifest.get("accounts")):
        raw, owner = account.get("shares"), _address(account.get("address"))
        if owner and isinstance(raw, dict):
            folders = [{"folder": f["folder"], "user": _address(f.get("user")), "rights": f["rights"]} for f in _dicts(raw.get("folders"))
                       if isinstance(f.get("folder"), str) and KEY_RE.fullmatch(f["folder"]) and type(f.get("rights")) is int and _address(f.get("user"))]
            shares[owner] = {"folders": folders, "delegates": _addresses(raw.get("delegates")), "sendas": _addresses(raw.get("sendas"))}
    return {"lists": lists, "shares": shares}


# --------------------------------------------------------------------------- traduction

def mail_rights(value: int) -> str:
    """Droits IMAP (RFC 4314). Jamais « a » : une personne invitée n'invite personne."""
    if not value & READ:
        return ""
    return "lr" + ("ip" if value & CREATE else "") + ("sw" if value & EDIT else "") + ("te" if value & DELETE else "") + ("k" if value & SUBFOLDER else "")


def dav_roles(value: int, contacts: bool) -> tuple:
    if contacts:
        found = ("ObjectViewer",) if value & READ else ()
        return found + tuple(role for bit, role in ((EDIT, "ObjectEditor"), (CREATE, "ObjectCreator"), (DELETE, "ObjectEraser")) if found and value & bit)
    if not value & READ:
        return ("PublicDAndTViewer",) if value & BUSY else ()
    # Privé et confidentiel : seulement les horaires, comme Outlook le montre à une personne invitée.
    return ("PublicModifier" if value & EDIT else "PublicViewer", "ConfidentialDAndTViewer", "PrivateDAndTViewer",
            *(role for bit, role in ((CREATE, "ObjectCreator"), (DELETE, "ObjectEraser")) if value & bit))


def _members(owner: str, given: dict, folders: dict) -> tuple:
    """Membres d'une boîte partagée : (membres, remarques)."""
    wanted = {key for key, f in folders.items() if f["kind"] in MAIL or key in ("f15", "f19")}         # courrier, agenda et carnet personnels
    rights: dict = {}
    for item in given["folders"]:
        rights.setdefault(item["user"], {})[item["folder"]] = item["rights"]
    members, notes, senders = [], [], {*given["delegates"], *given["sendas"]}
    for user in sorted(rights):
        own = rights[user]
        whole = own.get("store", 0) & OWNER
        readable = {key for key, value in own.items() if value & READ}
        if whole or (wanted and wanted <= readable):
            write = bool(whole) or all(own[key] & (EDIT | DELETE) for key in wanted)
            members.append({"who": user, "write": write, "send": user in senders})
        else:
            names = sorted(folders[k]["name"] for k in own if k in folders)
            if names:
                notes.append(f"{owner} : {user} n'avait accès qu'à {', '.join(f'« {n} »' for n in names[:8])}. Une boîte partagée s'ouvre en entier : ajoutez cette personne aux membres si c'est voulu")
    for user in sorted(senders - set(rights)):
        notes.append(f"{owner} : {user} pouvait envoyer au nom de cette boîte sans la lire : ajoutez cette personne aux membres si c'est voulu")
    return members, notes


def _dav(owner: str, wanted: dict, folders: dict, items: list, place) -> tuple:
    """({(chemin SOGo, personne): (nom, rôles)}, remarques). Plusieurs dossiers de grommunio (Calendrier et Tâches) vont dans le même agenda : une
    personne n'y entre que si elle avait accès à tous ceux qui contiennent quelque chose, et avec les droits qu'elle avait partout."""
    filled, found, notes = {i["folder"] for i in items}, {}, []
    for (key, user), value in wanted.items():
        path, name = place(folders[key])
        others = [k for k, f in folders.items() if f["kind"] in DAV and k != key and k in filled and place(f)[0] == path]
        for other in others:
            value &= wanted.get((other, user), 0)
        roles = dav_roles(value, folders[key]["kind"] == "contacts")
        if roles:
            found[(path, user)] = (name, roles)
        elif others and dav_roles(wanted[(key, user)], folders[key]["kind"] == "contacts") and (path, user) not in found:
            notes.append(f"{owner} : « {folders[key]['name']} » était partagé avec {user}, mais pas {', '.join('« ' + folders[k]['name'] + ' »' for k in others)}, repris dans le même agenda : à partager depuis le webmail si c'est voulu")
    return found, notes


def plan(data: dict, manifest: dict, indexes: dict, cfg: dict, served: dict, settings: dict, place) -> tuple:
    """`place(dossier)` : (chemin SOGo, nom) d'un agenda ou d'un carnet. Retourne (réglages du partage après reprise, {titulaire: {"mail", "dav", "delegates"}}, résumé, remarques). `cfg` : comptes et alias du nœud après reprise ;
    `served` : {adresse: compte} en service après reprise, annuaire compris ; `indexes` : {adresse: (dossiers, …)} du paquet."""
    settings = json.loads(json.dumps(settings))
    notes, todo, report = [], {}, {"shared": [], "lists": [], "shares": 0, "delegates": 0}
    already = {b["address"] for b in settings["shared"]}
    states = {a["address"].lower(): a.get("status") for a in manifest["accounts"]}
    boxes_wanted = [a for a, status in states.items() if status == "shared" and a in indexes and a in served]
    for owner in boxes_wanted:
        given = data["shares"].get(owner, {"folders": [], "delegates": [], "sendas": []})
        if owner in already:
            continue                                        # déjà reprise : ses membres se règlent sur le nœud
        if served[owner]["password_hash"] != boxes.LOCKED_HASH:
            notes.append(f"{owner} : boîte partagée sur grommunio, mais ce compte a un mot de passe sur le nœud : partagez-le depuis la console si c'est voulu")
            continue
        if not served[owner].get("enabled", True):          # compte fermé (personne partie, compte désactivé dans l'annuaire) : son courrier ne s'ouvre pas de lui-même
            notes.append(f"{owner} : boîte partagée sur grommunio, mais ce compte est désactivé sur le nœud : partagez-le depuis la console si c'est voulu")
            continue
        members, more = _members(owner, given, indexes[owner][0])
        notes += more
        settings["shared"].append({"address": owner, "members": members})
        settings["enabled"] = True
        report["shared"].append(owner)
    shared = {b["address"] for b in settings["shared"]}
    for box in settings["shared"]:
        if box["address"] in report["shared"]:
            unknown = [m["who"] for m in box["members"] if m["who"] not in served or m["who"] in shared]
            box["members"] = [m for m in box["members"] if m["who"] not in unknown]
            if unknown:
                notes.append(f"{box['address']} : membre(s) sans compte sur le nœud, non repris : {', '.join(unknown[:20])}")
            if not box["members"]:
                notes.append(f"{box['address']} : boîte partagée sans membre repris, ajoutez-les dans la console (Partage et listes)")

    for owner, given in sorted(data["shares"].items()):
        if owner in shared or owner not in indexes or owner not in served or states.get(owner) == "shared":
            continue
        folders, mail, dav, lost = indexes[owner][0], {}, {}, set()
        for item in given["folders"]:
            user = item["user"]
            if user == owner:
                continue
            if user not in served or user in shared:
                lost.add(user)
                continue
            keys = [item["folder"]] if item["folder"] != "store" else [k for k, f in folders.items() if f["kind"] in (*MAIL, *DAV)]
            if item["folder"] == "store":
                notes.append(f"{owner} : toute la boîte était ouverte à {user}. Ses dossiers actuels sont repris ; les prochains seront à partager")
            for key in keys:
                if key in folders:
                    target = mail if folders[key]["kind"] in MAIL else dav
                    value = item["rights"] | (0x7FF if item["folder"] == "store" else 0)
                    target[(key, user)] = target.get((key, user), 0) | value
        mail = {k: r for k, v in mail.items() if (r := mail_rights(v))}
        dav, more = _dav(owner, dav, folders, indexes[owner][1], place)
        notes += more
        delegates = [u for u in given["delegates"] if u in served and u not in shared and u != owner]
        lost |= {u for u in given["delegates"] if u not in served}
        if lost:
            notes.append(f"{owner} : partages avec des adresses sans compte sur le nœud, non repris : {', '.join(sorted(lost)[:20])}")
        for user in sorted(set(given["sendas"]) - set(given["delegates"]) - {owner}):
            notes.append(f"{owner} : {user} pouvait envoyer en se faisant passer pour cette personne. {owner} peut l'accorder dans le webmail (Courrier, Délégation) : le message dira alors qui l'a envoyé")
        if mail or dav or delegates:
            todo[owner] = {"mail": mail, "dav": dav, "delegates": delegates}
            settings["enabled"] = settings["enabled"] or bool(mail)
            settings["delegation"] = settings["delegation"] or bool(delegates)
            report["shares"] += len(mail) + len(dav)
            report["delegates"] += len(delegates)

    _plan_lists(data["lists"], cfg, served, settings, report, notes)
    return sharing.validate(settings), todo, report, notes


def _plan_lists(lists: list, cfg: dict, served: dict, settings: dict, report: dict, notes: list) -> None:
    known = {i["address"] for i in settings["lists"]}
    taken = set(served) | {a["address"] for a in cfg["aliases"]}
    fresh = []
    for item in lists:
        if item["address"] in known:
            continue
        if item["address"] in taken:
            notes.append(f"Liste {item['address']} non créée : cette adresse est déjà celle d'un compte ou d'un alias du nœud (supprimez l'alias, puis relancez l'import)")
        elif item["address"].rpartition("@")[2] not in cfg["domains"]:
            notes.append(f"Liste {item['address']} non créée : son domaine n'est pas déclaré sur le nœud")
        else:
            fresh.append(item)
            known.add(item["address"])
    usable = set(served) | known
    for item in fresh:
        lost = sorted({*item["members"], *item["allowed"]} - usable)
        members, allowed = ([w for w in item[key] if w in usable and w != item["address"]] for key in ("members", "allowed"))
        if lost:
            notes.append(f"Liste {item['address']} : adresses sans compte sur le nœud, non reprises : {', '.join(lost[:20])}")
        senders = item["senders"]
        if senders == "chosen" and not allowed:
            senders = "members"
            notes.append(f"Liste {item['address']} : aucun expéditeur autorisé n'a été repris, seuls ses membres peuvent y écrire")
        settings["lists"].append({"address": item["address"], "name": "", "members": members, "senders": senders, "allowed": allowed if senders == "chosen" else []})
        report["lists"].append(item["address"])


# --------------------------------------------------------------------------- application (root)

def apply(owner: str, todo: dict, names: dict, state: dict, run, psql, create, flush) -> tuple:
    """Donne à un compte repris ses partages. `names` : {dossier: nom IMAP}. `state` retient ce qui a déjà été
    donné : ce que le titulaire a retiré depuis ne revient pas. Retourne (nombre, remarques)."""
    count, notes = 0, []
    for (key, user), rights in sorted(todo["mail"].items()):
        mark = f"mail|{key}|{user}"
        if mark in state or key not in names:
            continue
        words = {"l": "lookup", "r": "read", "s": "write-seen", "w": "write", "i": "insert", "p": "post", "t": "write-deleted", "e": "expunge", "k": "create"}
        res = run(["doveadm", "acl", "set", "-u", owner, "--", names[key], f"user={user}", *(words[c] for c in rights)])
        if res.returncode != 0:
            notes.append(f"{owner} : partage de « {names[key]} » avec {user} non repris ({(res.stderr or '').strip()[-150:]})")
            continue
        state[mark] = rights
        count += 1
    dav = {(path, user): value for (path, user), value in sorted(todo["dav"].items()) if f"dav|{path}|{user}" not in state}
    delegates = [u for u in todo["delegates"] if f"delegate||{u}" not in state]
    if dav or delegates:
        q = sharing.sql_text
        present = set(json.loads(psql(f"SELECT coalesce(json_agg(c_path), '[]') FROM sogo_folder_info WHERE c_path2 = {q(owner)};")))
        missing = {f"/Users/{owner}/{path}": name for (path, _), (name, _) in dav.items() if f"/Users/{owner}/{path}" not in present}
        if missing:
            create(owner, missing)
        users = sorted({owner, *(user for _, user in dav), *delegates})
        rows = json.loads(psql("SELECT coalesce(json_object_agg(c_uid, c_settings), '{}') FROM sogo_user_profile WHERE c_uid IN (" + ", ".join(map(q, users)) + ");"))
        sql, changed = [], {uid: sharing._json(rows.get(uid)) for uid in users}
        for (path, user), (name, roles) in dav.items():
            place = f"/{owner}/{path}"
            sql.append(f"DELETE FROM sogo_acl WHERE c_object = {q(place)} AND c_uid = {q(user)};")
            sql += [f"INSERT INTO sogo_acl (c_folder_id, c_object, c_uid, c_role) SELECT c_folder_id, {q(place)}, {q(user)}, {q(role)} FROM sogo_folder_info"
                    f" WHERE c_path = {q('/Users' + place)};" for role in roles]
            sharing._subscribed(changed[user], path.partition("/")[0], f"{owner}:{path}", f"{name} ({owner})")
        for user in delegates:
            for uid, key, value in ((owner, "DelegateTo", user), (user, "DelegateFrom", owner)):
                mail = changed[uid].get("Mail") if isinstance(changed[uid].get("Mail"), dict) else {}
                changed[uid]["Mail"] = {**mail, key: list(dict.fromkeys([*sharing._names(changed[uid], "Mail", key), value]))}
        sql += [f"INSERT INTO sogo_user_profile (c_uid, c_settings) VALUES ({q(uid)}, {q(json.dumps(value, ensure_ascii=False))})"
                " ON CONFLICT (c_uid) DO UPDATE SET c_settings = excluded.c_settings;" for uid, value in changed.items() if value != sharing._json(rows.get(uid))]
        psql("BEGIN;\n" + "\n".join(sql) + "\nCOMMIT;\n")
        flush()
        state.update({f"dav|{path}|{user}": " ".join(roles) for (path, user), (_, roles) in dav.items()}, **{f"delegate||{u}": "" for u in delegates})
        count += len(dav) + len(delegates)
    return count, notes
