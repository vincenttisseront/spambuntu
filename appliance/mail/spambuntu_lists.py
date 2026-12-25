"""Listes d'expéditeurs, de domaines, d'adresses IP et de mots (clé `lists` de mail.json).

  {"block": ["pirate@x.test", "203.0.113.0/24"], "safe": ["partenaire.fr"],          listes de blocage et sûre (format 0.3.0)
   "notes": {"block": {"pirate@x.test": {"comment": "…", "expires": "2027-01-31"}}},  facultatif : commentaire et expiration
   "named": [{"id": "concurrents", "name": "Concurrents", "kind": "domains",          facultatif : listes nommées
              "entries": [{"value": "x.test", "comment": "", "expires": ""}]}]}

`block` et `safe` restent de simples listes de textes : un autre composant peut y ajouter une entrée sans rien savoir
de `notes`. Une entrée expirée est ignorée par le moteur dès la fin du jour indiqué, sans rechargement ; elle reste
affichée pour pouvoir être prolongée ou retirée.
"""
from __future__ import annotations

import csv
import datetime
import io
import ipaddress
import re
import time

from spambuntu_rulefields import LIST_ID_RE, LIST_KINDS, RulesError, fold

MAX_LIST = 1000                 # listes de blocage et sûre
MAX_NAMED = 50
MAX_ENTRIES = 2000              # par liste nommée
MAX_TOTAL = 10000               # toutes listes nommées confondues
KINDS = dict(LIST_KINDS)
BUILTIN = {"block": "Liste de blocage", "safe": "Liste sûre"}

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
ADDRESS_RE = re.compile(r"[a-z0-9._%+-]{1,64}@" + _LABEL + r"(?:\." + _LABEL + r")+")
DOMAIN_RE = re.compile(_LABEL + r"(?:\." + _LABEL + r")+")
COMMENT_RE = re.compile(r"[^\x00-\x1f\x7f]{0,120}")
NAME_RE = re.compile(r"[^\x00-\x1f\x7f<>]{1,60}")
WORD_RE = re.compile(r"[^\x00-\x1f\x7f]{2,120}")


def entry_kind(entry: str) -> str:
    if "@" in entry:
        return "address"
    try:
        ipaddress.ip_network(entry, strict=False)
        return "ip"
    except ValueError:
        return "domain"


def validate_entry(item, what: str, kinds: tuple = ("address", "domain", "ip")) -> str:
    """Adresse (a@b.fr), domaine (b.fr, sous-domaines compris) ou adresse IP / réseau (203.0.113.0/24)."""
    if not isinstance(item, str) or len(item) > 254:
        raise RulesError(f"Entrée invalide dans la {what}")
    entry = item.strip().lower()
    kind = entry_kind(entry)
    if kind == "address" and not ADDRESS_RE.fullmatch(entry):
        raise RulesError(f"Adresse invalide dans la {what} : {item[:60]!r}")
    if kind == "domain" and (not DOMAIN_RE.fullmatch(entry) or entry.rsplit(".", 1)[1].isdigit()):
        raise RulesError(f"Entrée invalide dans la {what} : {item[:60]!r} (adresse, domaine ou réseau IP attendus)")
    if kind not in kinds:
        expected = " ou ".join({"address": "une adresse", "domain": "un domaine", "ip": "une adresse ou un réseau IP"}[k] for k in kinds)
        raise RulesError(f"Entrée inattendue dans la {what} : {item[:60]!r} ({expected} attendu)")
    if kind == "ip":
        net = ipaddress.ip_network(entry, strict=False)
        if net.prefixlen == 0:
            raise RulesError(f"Un réseau « tout internet » est refusé dans la {what}")
        entry = str(net.network_address) if net.num_addresses == 1 else str(net)
    return entry


def validate_list(raw, what: str = "liste") -> list:
    if not isinstance(raw, list) or len(raw) > MAX_LIST:
        raise RulesError(f"La {what} est invalide (maximum {MAX_LIST} entrées)")
    return list(dict.fromkeys(validate_entry(item, what) for item in raw))


def validate_date(value, what: str) -> str:
    """« 2027-01-31 » ou « 31/01/2027 » -> « 2027-01-31 » ; vide : pas d'expiration."""
    text = str(value or "").strip()
    if not text:
        return ""
    m = re.fullmatch(r"(\d{1,2})/(\d{1,2})/(\d{4})", text)
    try:
        return (datetime.date(int(m[3]), int(m[2]), int(m[1])) if m else datetime.date.fromisoformat(text)).isoformat()
    except ValueError:
        raise RulesError(f"Date d'expiration invalide dans la {what} : {text[:20]!r} (exemple : 31/01/2027)") from None


def _note(raw, what: str) -> dict:
    if not isinstance(raw, dict) or set(raw) - {"comment", "expires"}:
        raise RulesError(f"Entrée mal formée dans la {what}")
    comment = raw.get("comment", "")
    if not isinstance(comment, str) or not COMMENT_RE.fullmatch(comment.strip()):
        raise RulesError(f"Commentaire invalide dans la {what} (120 caractères au plus, sur une ligne)")
    return {"comment": comment.strip(), "expires": validate_date(raw.get("expires", ""), what)}


def _named_value(value, kind: str, what: str) -> str:
    if kind == "words":
        if not isinstance(value, str) or not WORD_RE.fullmatch(value.strip()) or len(fold(value)) < 2:
            raise RulesError(f"Expression invalide dans la {what} : {str(value)[:60]!r} (2 à 120 caractères)")
        return " ".join(value.split())
    return validate_entry(value, what, {"senders": ("address", "domain"), "domains": ("domain",), "ip": ("ip",)}[kind])


def validate_named(raw) -> dict:
    if not isinstance(raw, dict) or set(raw) - {"id", "name", "kind", "entries"}:
        raise RulesError("Liste nommée mal formée")
    ident, name, kind, entries = raw.get("id"), raw.get("name"), raw.get("kind"), raw.get("entries", [])
    if not isinstance(ident, str) or not LIST_ID_RE.fullmatch(ident) or ident in BUILTIN:
        raise RulesError("Identifiant de liste invalide (minuscules, chiffres et _, 2 à 40 caractères)")
    if not isinstance(name, str) or not NAME_RE.fullmatch(name.strip()):
        raise RulesError("Nom de liste invalide (1 à 60 caractères)")
    if kind not in KINDS:
        raise RulesError("Genre de liste invalide")
    what = f"liste « {name.strip()} »"
    if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
        raise RulesError(f"La {what} est invalide (maximum {MAX_ENTRIES} entrées)")
    clean: dict = {}
    for item in entries:
        item = {"value": item} if isinstance(item, str) else item
        if not isinstance(item, dict):
            raise RulesError(f"Entrée mal formée dans la {what}")
        value = _named_value(item.get("value"), kind, what)
        clean.setdefault(value, {"value": value, **_note({k: v for k, v in item.items() if k != "value"}, what)})
    return {"id": ident, "name": " ".join(name.split()), "kind": kind, "entries": list(clean.values())}


def validate_lists(raw) -> dict:
    if raw is None:
        return {"block": [], "safe": []}
    if not isinstance(raw, dict) or set(raw) - {"block", "safe", "notes", "named"}:
        raise RulesError("Listes invalides")
    out = {"block": validate_list(raw.get("block", []), "liste de blocage"), "safe": validate_list(raw.get("safe", []), "liste sûre")}
    notes = raw.get("notes") or {}
    if not isinstance(notes, dict) or set(notes) - set(BUILTIN):
        raise RulesError("Commentaires de listes invalides")
    kept = {}
    for key, table in notes.items():
        if not isinstance(table, dict):
            raise RulesError("Commentaires de listes invalides")
        known = set(out[key])
        clean = {value: _note(note, BUILTIN[key].lower()) for value, note in table.items() if value in known}
        clean = {value: note for value, note in clean.items() if note["comment"] or note["expires"]}
        if clean:
            kept[key] = clean
    if kept:
        out["notes"] = kept
    named = raw.get("named") or []
    if not isinstance(named, list) or len(named) > MAX_NAMED:
        raise RulesError(f"{MAX_NAMED} listes nommées au plus")
    named = [validate_named(item) for item in named]
    if len({n["id"] for n in named}) != len(named):
        raise RulesError("Deux listes nommées portent le même identifiant")
    if sum(len(n["entries"]) for n in named) > MAX_TOTAL:
        raise RulesError(f"{MAX_TOTAL} entrées au plus pour l'ensemble des listes nommées")
    if named:
        out["named"] = named
    return out


# --------------------------------------------------------------------------- vue commune et opérations

def catalogue(lists: dict) -> list:
    """Toutes les listes sous la même forme : [{"id", "name", "kind", "builtin", "entries": [{"value", "comment", "expires"}]}]."""
    out = []
    for key, name in BUILTIN.items():
        notes = lists.get("notes", {}).get(key, {})
        out.append({"id": key, "name": name, "kind": "mixed", "builtin": True,
                    "entries": [{"value": v, **notes.get(v, {"comment": "", "expires": ""})} for v in lists.get(key, [])]})
    return out + [{**n, "builtin": False} for n in lists.get("named", [])]


def find(lists: dict, ident: str) -> dict:
    item = next((x for x in catalogue(lists) if x["id"] == ident), None)
    if item is None:
        raise RulesError("Liste introuvable")
    return item


def replace(lists: dict, ident: str, entries: list, **changes) -> dict:
    """Nouvelle valeur de `lists` où la liste `ident` contient `entries` (non validé : passer ensuite par validate_lists)."""
    out = {k: v for k, v in lists.items()}
    if ident in BUILTIN:
        out[ident] = [e["value"] for e in entries]
        table = {validate_entry(e["value"], "liste"): {"comment": e.get("comment", ""), "expires": e.get("expires", "")} for e in entries}
        out["notes"] = {**lists.get("notes", {}), ident: table}
        return out
    find(lists, ident)
    out["named"] = [{**n, **changes, "entries": entries} if n["id"] == ident else n for n in lists.get("named", [])]
    return out


def expired(entry: dict, now: float | None = None) -> bool:
    return bool(entry.get("expires")) and (now or time.time()) >= expiry_time(entry["expires"])


def expiry_time(date: str) -> int:
    """Fin du jour d'expiration, à l'heure de l'appliance."""
    day = datetime.date.fromisoformat(date) + datetime.timedelta(days=1)
    return int(time.mktime((day.year, day.month, day.day, 0, 0, 0, 0, 0, -1)))


def slug(name: str, taken) -> str:
    base = re.sub(r"[^a-z0-9]+", "_", fold(name)).strip("_")[:34]
    base = base if re.match(r"[a-z]", base) and len(base) > 1 else ("liste_" + base).strip("_")
    ident, n = base, 2
    while ident in taken or ident in BUILTIN:
        ident, n = f"{base}_{n}", n + 1
    return ident


# --------------------------------------------------------------------------- texte et CSV

def parse_lines(text: str) -> list:
    """Une entrée par ligne, commentaire facultatif après « # »."""
    out = []
    for line in (text or "").splitlines():
        value, _, comment = line.partition("#")
        out += [{"value": v.strip(), "comment": comment.strip()[:120], "expires": ""} for v in re.split(r"[,;]", value) if v.strip()]
    return out


def to_csv(entries: list) -> str:
    """valeur;commentaire;expiration. Une cellule qui commence comme une formule est neutralisée pour les tableurs."""
    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=";", lineterminator="\r\n")
    writer.writerow(["valeur", "commentaire", "expiration"])
    safe = lambda text: "'" + text if text[:1] in ("=", "+", "-", "@") else text      # noqa: E731
    for e in entries:
        writer.writerow([safe(e["value"]), safe(e.get("comment", "")), e.get("expires", "")])
    return "﻿" + buf.getvalue()


def from_csv(data: bytes) -> list:
    """Lit un export de Spambuntu ou une simple colonne de valeurs (séparateur « ; », « , » ou tabulation)."""
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("cp1252", "replace")
    if "\x00" in text:
        raise RulesError("Ce fichier n'est pas un fichier CSV")
    first = next((line for line in text.splitlines() if line.strip()), "")
    delimiter = next((d for d in (";", "\t", ",") if d in first), ";")
    out = []
    try:
        for i, row in enumerate(csv.reader(io.StringIO(text), delimiter=delimiter)):
            cells = [c.strip() for c in row] + ["", "", ""]
            cells = [c[1:] if c[:1] == "'" and c[1:2] in ("=", "+", "-", "@") else c for c in cells]
            if not cells[0] or cells[0].startswith("#") or (i == 0 and cells[0].lower() in ("valeur", "value", "adresse", "domaine", "email")):
                continue
            out.append({"value": cells[0], "comment": cells[1][:120], "expires": cells[2]})
            if len(out) > MAX_ENTRIES:
                raise RulesError(f"Ce fichier a plus de {MAX_ENTRIES} entrées")
    except csv.Error as exc:
        raise RulesError(f"Fichier CSV illisible : {exc}") from None
    return out


# --------------------------------------------------------------------------- rendu pour le moteur

def _compiled(entries: list, kind: str) -> dict:
    """{"kind", "e": {valeur comparée: fin de validité ou 0}} ; les réseaux IP sont à part, dans l'ordre."""
    out: dict = {"kind": kind, "e": {}}
    for item in entries:
        value = item["value"]
        until = expiry_time(item["expires"]) if item.get("expires") else 0
        if kind == "words":
            value = fold(value)
        out["e"][value] = until
    return out


def render(lists: dict) -> dict:
    """Listes de blocage et sûre (format historique), leurs expirations, et listes nommées."""
    until = {key: {v: expiry_time(n["expires"]) for v, n in table.items() if n["expires"]} for key, table in lists.get("notes", {}).items()}
    return {"lists": {"block": lists["block"], "safe": lists["safe"]},
            "lists_until": {k: v for k, v in until.items() if v},
            "named": {n["id"]: _compiled(n["entries"], n["kind"]) for n in lists.get("named", [])}}
