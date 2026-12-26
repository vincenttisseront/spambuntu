#!/usr/bin/env python3
"""Titulaires des boîtes : à qui appartient le courrier rangé sous une adresse.

  spambuntu-boxes-holder list                              adresses qui ont servi et dont le courrier est resté sur le nœud (JSON)
  spambuntu-boxes-holder decide ADRESSE --same | --other   à qui va l'adresse, avant de recréer le compte (root)
  spambuntu-boxes-holder decide < JSON                     même demande, envoyée par la console {"address", "choice", "actor", "ip"}

Une adresse peut changer de personne. Le registre /etc/spambuntu/holders.json (repris par la sauvegarde) donne à chaque titulaire un identifiant : au
hasard pour un compte de la console, celui de l'entrée pour un compte de l'annuaire. Il sert à trois choses :
  - un compte supprimé laisse ses messages : recréer son adresse demande de dire si c'est la même personne. Sinon, l'ancien courrier est rangé hors
    d'atteinte (/var/vmail/.comptes-supprimes) et l'agenda retiré du webmail, avant que le suivant n'arrive ;
  - une sauvegarde ou un retrait fait du temps de l'ancien titulaire n'est pas remis au nouveau sans accord ;
  - second facteur, mots de passe d'application et sessions ne valent que pour la « clé » du titulaire (key), qui change aussi quand un compte
    supprimé revient, ou qu'un compte devient une boîte partagée ou cesse de l'être : même si leur effacement a échoué, rien de l'ancien compte n'ouvre
    le suivant.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
sys.path[:0] = [str(HERE), *(str(HERE.parent / d) for d in ("admin", "common"))]     # exécuté avec python3 -I
import spambuntu_boxes as boxes  # noqa: E402

PATH = Path("/etc/spambuntu/holders.json")
VMAIL = Path("/var/vmail")
ASIDE = ".comptes-supprimes"                    # le point en tête l'écarte des sauvegardes et des boîtes
DECISION = 3600                                 # une décision vaut pour la création qui suit, pas pour toujours
SAME, OTHER = "same", "other"
COMMAND = "spambuntu-boxes-holder decide ADRESSE --same (même personne) ou --other (quelqu'un d'autre)"


class HolderError(boxes.BoxesError):
    """Décision impossible ou manquante (message destiné à l'administrateur)."""


# --------------------------------------------------------------------------- registre

def parse(text: str) -> dict:
    """{adresse: {"id", "since", "back", "gone", "local", "next", "shared"}}. since 0 : titulaire présent avant ce registre ; back : dernier retour d'un compte supprimé,
    ou dernier passage entre compte et boîte partagée."""
    try:
        accounts = json.loads(text)["accounts"]
        return {a: {"id": str(e["id"]), "since": int(e["since"]), "gone": int(e["gone"]), "local": bool(e["local"]), "next": int(e.get("next", 0)), "back": int(e.get("back", 0)),
                    "shared": bool(e.get("shared", False))}
                for a, e in accounts.items()}
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise HolderError("Registre des titulaires illisible") from None


def load(p=Path) -> dict | None:
    """Registre installé ; None s'il n'existe pas encore."""
    try:
        return parse(p(PATH).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, UnicodeError) as exc:
        raise HolderError(f"Registre des titulaires illisible ({type(exc).__name__})") from None


def dump(entries: dict) -> str:
    return json.dumps({"accounts": dict(sorted(entries.items()))}, separators=(",", ":")) + "\n"


def entry(ident: str | None = None, since: int = 0, gone: int = 0, local: bool = True) -> dict:
    return {"id": ident or f"local:{secrets.token_hex(16)}", "since": since, "gone": gone, "local": local, "next": 0, "back": 0, "shared": False}


def key(e: dict | None) -> str:
    """Titulaire ET période de service : ce qui a été enregistré avant une suppression ne vaut plus après, même pour la même personne."""
    return f"{e['id']}#{e['back'] or e['since']}" if e else ""


def later(old: dict, now: int) -> int:
    """Nouvelle valeur de « back », donc nouvelle clé : avance toujours, même dans la même seconde ou après un recul de l'horloge."""
    return max(now, old["back"] + 1, old["since"] + 1)


def returned(old: dict, now: int, **changes) -> dict:
    """Titulaire de nouveau en service."""
    return {**old, "gone": 0, "next": 0, "back": later(old, now) if old["gone"] else old["back"], **changes}


def on_disk(p=Path) -> set:
    """Adresses qui ont quelque chose dans /var/vmail. « vmail » choisit ces noms : seuls ceux qu'un compte peut porter comptent. Un lien à la place d'une
    boîte compte aussi : Dovecot le suivrait, et le compte suivant ouvrirait le courrier qu'il désigne."""
    out = set()
    try:
        domains = [name for name in os.listdir(p(VMAIL)) if boxes.DOMAIN_RE.fullmatch(name)]
    except FileNotFoundError:
        return out
    except OSError as exc:
        raise HolderError(f"{VMAIL} illisible ({exc.strerror})") from None
    for domain in domains:
        try:
            out |= {f"{name}@{domain}" for name in os.listdir(p(VMAIL) / domain) if boxes.LOCAL_RE.fullmatch(name)}
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as exc:                          # « vide » ferait passer l'ancien courrier au compte suivant
            raise HolderError(f"{VMAIL / domain} illisible ({exc.strerror})") from None
    return out


def seed(served: set, mine: set, users: dict) -> dict:
    """Entrées des comptes déjà en service sur un nœud, ou dans une sauvegarde, qui n'avait pas ce registre. `mine` : ceux de la console."""
    return {a: entry(users[a]["id"], local=False) if a in users and a not in mine else entry() for a in served}


def register(p=Path, now: int = 0, served: set | None = None) -> dict:
    """Registre installé, ou celui qu'aurait le nœud à sa première application : comptes déjà en service, et messages laissés par d'anciens comptes."""
    import spambuntu_boxes_identity as identity
    known = load(p)
    if known is not None:
        return known
    source, mine = identity.load_source(p), {a["address"] for a in boxes.load_config(p(boxes.CONF_PATH))["accounts"]}
    if served is None:
        served = in_users(p) | {a["address"] for a in identity.load_effective(p)["accounts"]}
    return {**{a: entry(source["owners"].get(a), gone=now or int(time.time())) for a in on_disk(p) - served}, **seed(served, mine, source["users"])}


def in_users(p=Path) -> set:
    """Comptes en service d'après le fichier de Dovecot, écrit par la dernière application."""
    with contextlib.suppress(FileNotFoundError):
        return {line.split(":", 1)[0] for line in p(boxes.USERS_PATH).read_text(encoding="utf-8").splitlines()}
    return set()


def plan(local: dict, served: dict, p=Path, now: float | None = None) -> str:
    """Registre après application. `local` : comptes de la console ; `served` : tous les comptes en service. Lève HolderError si une adresse qui a déjà
    servi revient sans que l'administrateur ait dit à qui elle va."""
    import spambuntu_boxes_identity as identity
    now, mine, users = int(now or time.time()), {a["address"] for a in local["accounts"]}, identity.load_source(p)["users"]
    active = {a["address"] for a in served["accounts"]}
    before, disk = in_users(p), on_disk(p)              # déjà en service : rien ne leur est demandé
    known = register(p, now, before)
    out, asked = {}, []
    for address in active:
        old = known.get(address)
        if address not in mine:                         # l'annuaire a ses propres contrôles (identity.accept_users)
            ident = users[address]["id"]
            out[address] = returned(old, now, local=False) if old and old["id"] == ident else entry(ident, now, local=False)
        elif old and not old["gone"] and (old["local"] or address not in before):      # inchangé, ou nœud remis en entier depuis une sauvegarde
            out[address] = {**old, "local": True, "next": 0}
        elif old and abs(now - old["next"]) <= DECISION:        # « même personne »
            out[address] = returned(old, now, local=True)
        elif address in before and (old is None or old["gone"]):        # créé sans ce registre, par une version plus ancienne
            out[address] = entry(since=now)
        elif old or address in disk:
            asked.append(address)
        else:
            out[address] = entry(since=now)
    for account in served["accounts"]:                  # mots de passe d'application et sessions d'une personne n'ouvrent pas la boîte partagée, ni l'inverse
        address, shared = account["address"], bool(account.get("shared"))
        if address in out and out[address]["shared"] != shared:
            out[address] = {**out[address], "shared": shared, "back": later(out[address], now)}
    if asked:
        shown = ", ".join(sorted(asked)[:5]) + (f" et {len(asked) - 5} autre(s)" if len(asked) > 5 else "")
        raise HolderError(f"{shown} : cette adresse a déjà servi et son courrier est encore là. Dites d'abord à qui elle va : {COMMAND}")
    for address, old in known.items():
        if address not in active:
            out[address] = old if old["gone"] else {**old, "gone": now, "next": 0}
    return dump(out)


def current(address: str, p=Path) -> dict | None:
    return register(p).get(address)


def adopt(address: str, ident: str | None, since: int, p=Path, group: str | None = "spambuntu", seen: dict | None = None) -> None:
    """Prépare le retour d'un titulaire connu (compte recréé depuis une sauvegarde). `seen` : ce que le registre disait quand l'accord a été vérifié."""
    with boxes._lock(p(boxes.STATE_DIR)):               # sinon, une application en cours serait effacée du registre
        installed, now = load(p), int(time.time())
        entries = register(p) if installed is None else installed
        old = entries.get(address)
        if installed is not None and old != seen:
            raise HolderError(f"{address} vient de changer de titulaire : relancez")
        entries[address] = {**(old or entry(ident, since, now)), "next": now}
        boxes.write_atomic(p(PATH), dump(entries), 0o640, group)


# --------------------------------------------------------------------------- titulaire dans une sauvegarde

def saved(address: str, config: bytes, directory: bytes, register: bytes) -> tuple:
    """(identifiant ou None, l'adresse y avait-elle un titulaire connu ?) d'après les fichiers d'une sauvegarde."""
    def read(raw: bytes) -> dict:
        try:
            data = json.loads(raw.decode("utf-8")) if raw else {}
        except (ValueError, RecursionError):
            data = None
        if not isinstance(data, dict):
            raise HolderError("Comptes de la sauvegarde illisibles")
        return data
    if register:
        found = parse(register.decode("utf-8", "replace")).get(address)
        return (found["id"], True) if found else (None, False)
    accounts = read(config).get("accounts")
    if isinstance(accounts, list) and any(isinstance(a, dict) and str(a.get("address")).lower() == address for a in accounts):
        return None, True
    owners = read(directory).get("owners")
    ident = owners.get(address) if isinstance(owners, dict) else None
    return (ident, True) if isinstance(ident, str) and ident else (None, False)


def changed(now: dict | None, ident: str | None, known: bool, created: int) -> bool:
    """Le titulaire actuel est-il, ou peut-il être, quelqu'un d'autre que celui de la sauvegarde ? Le doute compte pour un oui, sauf pour un compte
    qui figurait déjà dans la sauvegarde et dont rien, depuis, n'indique le remplacement."""
    if now is None:
        return ident is not None or not known
    if ident is not None:
        return now["id"] != ident
    return not known or not now["local"] or now["since"] > created


# --------------------------------------------------------------------------- mise à l'écart

FOLDERS = ("SELECT coalesce(json_object_agg(f.c_path, json_build_object('name', f.c_foldername, 'items', (SELECT coalesce(json_object_agg(s.c_name, s.c_content), '{{}}')"
           " FROM sogo_store s WHERE s.c_folder_id = f.c_folder_id AND coalesce(s.c_deleted, 0) = 0))), '{{}}')"
           " FROM sogo_folder_info f WHERE f.c_path2 = '{uid}';")


TAG_RE = re.compile(r"[0-9]{8}T[0-9]{6}Z")


def put_aside(address: str, tag: str, p=Path, run=None, psql=None) -> str:
    """Range les messages, puis une copie des agendas et des contacts, dans un dossier réservé à root ; retire ensuite l'agenda du webmail. Relancer
    après un échec reprend où l'on en était. /var/vmail appartient à « vmail » : aucun lien n'y est suivi, et les
    noms ne sont résolus qu'à partir de dossiers déjà ouverts. Renvoie où et quoi, en une phrase."""
    import spambuntu_boxes_sogo as sogo
    run, psql = run or boxes._run, psql or sogo.psql
    local, _, domain = address.partition("@")
    if not boxes.LOCAL_RE.fullmatch(local) or not boxes.DOMAIN_RE.fullmatch(domain):
        raise HolderError("Adresse invalide")
    try:
        agendas = psql(FOLDERS.format(uid=address)).strip()
    except (sogo.SogoError, OSError, subprocess.SubprocessError) as exc:
        raise HolderError(f"Agendas et contacts illisibles, rien n'a été déplacé : {exc}") from None
    flags, opened = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, []

    def enter(name, parent=None):
        opened.append(os.open(name, flags, dir_fd=parent))
        return opened[-1]
    name, moved, note = f"{domain}-{local}-{tag}", False, ""
    try:
        top = enter(p(VMAIL))
        with contextlib.suppress(FileExistsError):
            os.mkdir(ASIDE, 0o700, dir_fd=top)
        store = enter(ASIDE, top)
        st = os.fstat(store)
        if st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise HolderError(f"{VMAIL / ASIDE} n'appartient pas à root : vérifiez ce dossier")
        os.mkdir(name, 0o700, dir_fd=store)
        box = enter(name, store)
        if agendas and agendas != "{}":
            with os.fdopen(os.open("agendas-contacts.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=box), "w", encoding="utf-8") as fh:
                fh.write(agendas)
                fh.flush()
                os.fsync(fh.fileno())
        with contextlib.suppress(FileNotFoundError):
            os.rename(local, "boite", src_dir_fd=enter(domain, top), dst_dir_fd=box)
            moved = True
        if moved and not stat.S_ISDIR(os.stat("boite", dir_fd=box, follow_symlinks=False).st_mode):
            note = ". ATTENTION : à la place de la boîte se trouvait un lien ou un fichier, gardé tel quel. Le courrier qu'il désignait n'a pas été déplacé : cherchez pourquoi"
        elif not moved:                                 # reprise : la boîte a été déplacée par un essai précédent
            before = [n for n in sorted(os.listdir(store)) if n != name and n.startswith(f"{domain}-{local}-") and TAG_RE.fullmatch(n[len(domain) + len(local) + 2:])]
            note = f" (messages rangés plus tôt : {', '.join(before[-3:])})" if before else ""
        for fd in reversed(opened):                     # sur le disque avant que l'agenda ne soit retiré du webmail
            os.fsync(fd)
    except OSError as exc:
        raise HolderError(f"L'ancien courrier de {address} n'a pas pu être mis de côté ({exc.strerror})") from None
    finally:
        for fd in reversed(opened):
            os.close(fd)
    res = run(["runuser", "-u", "sogo", "--", "sogo-tool", "remove", address])
    try:
        # Restes que sogo-tool ne retire pas, dont les droits que des collègues avaient donnés à l'ancien titulaire sur leurs agendas.
        psql(f"DELETE FROM sogo_acl WHERE c_uid = '{address}'; DELETE FROM sogo_user_profile WHERE c_uid = '{address}';")
        left = psql(f"SELECT count(*) FROM sogo_folder_info WHERE c_path2 = '{address}';").strip()
    except (sogo.SogoError, OSError, subprocess.SubprocessError) as exc:
        raise HolderError(f"Les agendas de l'ancien titulaire de {address} n'ont pas pu être retirés : {exc}") from None
    if left != "0":
        raise HolderError(f"Les agendas de l'ancien titulaire de {address} n'ont pas pu être retirés du webmail : {(res.stderr or res.stdout or '').strip()[-200:] or 'sogo-tool a échoué'}")
    for folder in ("migration", "imap"):                # une reprise croirait ces messages déjà importés
        (p(boxes.STATE_DIR) / folder / f"{address}.json").unlink(missing_ok=True)
    return f"{VMAIL / ASIDE / name}{note}"


def forget_sharing(address: str, p=Path, run=None, psql=None, group: str | None = "spambuntu") -> None:
    """Partages, délégations, boîtes et listes : le suivant n'hérite de rien. Déjà fait à la suppression d'un compte de la console ; pas pour un compte
    disparu de l'annuaire, ni si le webmail était arrêté."""
    import spambuntu_boxes_sharing as sharing
    import spambuntu_boxes_sogo as sogo
    try:
        settings = sharing.load(p)
        new = sharing.validate(sharing.forget_member(settings, address))
        if new != settings:                             # l'adresse n'est pas en service : les règles déjà appliquées ne la citent pas
            boxes.write_atomic(p(sharing.SETTINGS_PATH), sharing.dump(new), 0o640, group)
        sharing.forget_shares(address, psql or sogo.psql, run or boxes._run, sogo.flush_cache if psql is None else lambda: None)
        left = sharing.still_open(address)
    except (sogo.SogoError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        raise HolderError(f"Les partages de l'ancien titulaire de {address} n'ont pas pu être retirés, rien n'a été déplacé : {exc}") from None
    if left:
        raise HolderError(f"{address} a encore accès à des dossiers de {', '.join(left[:5])} : rien n'a été déplacé, réessayez")


def decide(address, choice, p=Path, run=None, psql=None, group: str | None = "spambuntu") -> dict:
    import spambuntu_boxes_identity as identity
    if choice not in (SAME, OTHER) or not isinstance(address, str):
        raise HolderError("Dites si l'adresse va à la même personne ou à quelqu'un d'autre")
    address = address.strip().lower()
    with boxes._lock(p(boxes.STATE_DIR)):
        local, entries = boxes.load_config(p(boxes.CONF_PATH)), register(p)
        served = {a["address"] for a in identity.load_effective(p, local)["accounts"]}
        if any(a["address"] == address for a in local["accounts"]) or address in served and choice == OTHER:
            raise HolderError(f"{address} est en service : supprimez d'abord le compte")
        if address not in entries and address not in on_disk(p):
            raise HolderError(f"{address[:200]} n'a jamais servi sur ce nœud")
        now = int(time.time())
        if choice == SAME:
            entries[address] = {**entries.get(address, entry(gone=now)), "next": now}
            message = f"{address} : le compte recréé dans l'heure retrouvera son courrier"
        else:
            # Écrit d'abord : si la suite échoue une fois les messages déplacés, l'adresse reste « à décider » au lieu de passer pour neuve.
            entries.setdefault(address, entry(gone=now))
            boxes.write_atomic(p(PATH), dump(entries), 0o640, group)
            forget_sharing(address, p, run, psql, group)
            where = put_aside(address, time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now)), p, run, psql)
            entries.pop(address, None)
            source = identity.load_source(p)
            if source["owners"].get(address):           # entrée de l'annuaire qui a eu cette boîte : la prochaine synchronisation la donne à la suivante
                boxes.write_atomic(p(identity.SOURCE_PATH), json.dumps({**source, "owners": {**source["owners"], address: ""}}, ensure_ascii=False,
                                                                       separators=(",", ":")) + "\n", 0o640, group)
            message = f"{address} est libre. L'ancien courrier est gardé dans {where} : à supprimer quand il ne servira plus"
        boxes.write_atomic(p(PATH), dump(entries), 0o640, group)
    return {"ok": True, "message": message}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-boxes-holder", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    d = sub.add_parser("decide")
    d.add_argument("address", nargs="?")
    who = d.add_mutually_exclusive_group()
    who.add_argument("--same", action="store_const", const=SAME, dest="choice", help="même personne : elle retrouve son courrier")
    who.add_argument("--other", action="store_const", const=OTHER, dest="choice", help="quelqu'un d'autre : l'ancien courrier est mis de côté")
    args = ap.parse_args(argv)
    try:
        if os.geteuid() != 0:
            raise HolderError("Cette commande doit être exécutée en root")
        if args.cmd == "list":
            result = {"ok": True, "gone": {a: e["gone"] for a, e in (load() or {}).items() if e["gone"]}}
        else:
            import spambuntu_audit as auditlog
            payload = {"address": args.address, "choice": args.choice}
            if args.address is None:
                try:
                    payload = auditlog.read_stdin()
                except auditlog.AuditError as exc:
                    raise HolderError(str(exc)) from None
            result = decide(payload.get("address"), payload.get("choice"))
            with contextlib.suppress(auditlog.AuditError, OSError):
                auditlog.Audit().append("boxes.holder", str(payload.get("actor") or "root"), str(payload.get("ip") or ""),
                                        {"account": payload["address"][:320], "choice": payload["choice"]})
    except (boxes.BoxesError, OSError, KeyError, subprocess.SubprocessError) as exc:
        result = {"ok": False, "error": str(exc) if isinstance(exc, boxes.BoxesError) else f"Erreur inattendue ({type(exc).__name__})"}
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
