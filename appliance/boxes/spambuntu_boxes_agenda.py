"""Import d'agendas (ICS) et de contacts (VCF) dans le webmail : découpage d'un fichier en objets, puis ajout sans doublon.

Le fichier vient d'un autre logiciel, peut-être d'un inconnu : taille, nombre d'objets et longueur sont bornés, rien n'est interprété hors des
lignes utiles. Chaque objet reçoit un nom tiré de son identifiant (UID) : importer deux fois le même fichier n'ajoute rien, et un objet
modifié ou supprimé sur le nœud depuis reste tel quel.
"""
from __future__ import annotations

import hashlib
import quopri
import re

import spambuntu_boxes_migrate as migrate
from spambuntu_boxes_migrate import MigrationError

FILE_MAX, OBJECT_MAX, COUNT_MAX = 32 * 2**20, 4 * 2**20, 50_000
FOLDERS = {"ics": ("Calendar/personal", "Agenda personnel"), "vcf": ("Contacts/personal", "Contacts personnels")}
PRODID = "-//Spambuntu//Import//FR"
# Propriétés de vCard 2.1 : types écrits sans « TYPE= ».
BARE_PARAMS = {"ENCODING", "CHARSET", "TYPE", "VALUE", "LANGUAGE"}


def decode(data: bytes) -> str:
    """Texte d'un fichier exporté : UTF-8 le plus souvent, UTF-16 ou Windows-1252 pour d'anciens logiciels."""
    if len(data) > FILE_MAX:
        raise MigrationError(f"Fichier trop grand : {FILE_MAX // 2**20} Mo au maximum. Exportez l'agenda en plusieurs périodes")
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("cp1252", "replace")


def lines_of(text: str) -> list:
    """Lignes logiques : les suites (espace en tête) sont recollées."""
    out: list = []
    size = 0
    for line in re.split(r"\r\n|\n|\r", re.sub("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ufffe\uffff]", "", text)):
        if line[:1] in (" ", "\t") and out:
            size += len(line)
            if size > OBJECT_MAX:
                raise MigrationError("Fichier refusé : une ligne démesurée")
            out[-1].append(line[1:])
        elif line.strip():
            size = len(line)
            out.append([line])
    return ["".join(parts) for parts in out]


def fold(line: str) -> str:
    """Une ligne logique -> lignes de 75 octets au plus."""
    data, chunks = line.encode("utf-8"), []
    while len(data) > 74:
        cut = 74
        while data[cut] & 0xC0 == 0x80:             # jamais au milieu d'un caractère
            cut -= 1
        chunks.append(data[:cut])
        data = data[cut:]
    return b"\r\n ".join([*chunks, data]).decode("utf-8")


def name_of(line: str) -> str:
    return re.split(r"[:;]", line, maxsplit=1)[0].strip().upper()


def value_of(line: str) -> str:
    """Valeur d'une propriété : après le premier « : » hors guillemets."""
    quoted = False
    for i, char in enumerate(line):
        if char == '"':
            quoted = not quoted
        elif char == ":" and not quoted:
            return line[i + 1:].strip()
    return ""


def blocks(lines: list, wanted: set, inside: str | None = None) -> list:
    """[(type, lignes)] des composants `wanted` situés juste sous `inside` (ou au premier niveau). Un composant non fermé est abandonné."""
    stack, found, start = [], [], None
    for i, line in enumerate(lines):
        name = name_of(line)
        if name == "BEGIN":
            kind = value_of(line).upper()
            if start is None and kind in wanted and (stack[-1:] == [inside] if inside else True):
                start = (i, len(stack), kind)
            stack.append(kind)
            if len(stack) > 20:
                raise MigrationError("Fichier refusé : composants trop imbriqués")
        elif name == "END":
            kind = value_of(line).upper()
            if kind not in stack:
                continue
            while stack and stack.pop() != kind:
                pass
            if start and len(stack) <= start[1]:
                if kind == start[2] and len(stack) == start[1]:
                    found.append((kind, lines[start[0]:i + 1]))
                    if len(found) > COUNT_MAX:
                        raise MigrationError(f"Fichier refusé : plus de {COUNT_MAX} éléments")
                start = None
    return found


def object_name(uid: str, suffix: str) -> str:
    return f"import-{hashlib.sha1(uid.encode('utf-8'), usedforsecurity=False).hexdigest()}.{suffix}"


def parse_ics(text: str) -> tuple:
    """([(uid, contenu)], nombre d'éléments illisibles). Un rendez-vous répété et ses exceptions forment un seul objet."""
    lines = lines_of(text)
    if not any(name_of(line) == "BEGIN" and value_of(line).upper() == "VCALENDAR" for line in lines[:50]):
        raise MigrationError("Ce fichier n'est pas un agenda ICS")
    zones, groups, refused = {}, {}, 0
    for _, block in blocks(lines, {"VTIMEZONE"}, "VCALENDAR"):
        tzid = next((value_of(line) for line in block if name_of(line) == "TZID"), "")
        if tzid and len(zones) < 500:
            zones.setdefault(tzid, block)
    for kind, block in blocks(lines, {"VEVENT", "VTODO"}, "VCALENDAR"):
        depth, own = 0, {}
        for line in block[1:-1]:                    # propriétés du composant, pas celles de ses rappels
            name = name_of(line)
            depth += (name == "BEGIN") - (name == "END")
            if depth == 0 and name != "END":
                own.setdefault(name, value_of(line))
        if kind == "VEVENT" and not own.get("DTSTART"):
            refused += 1
            continue
        uid = own.get("UID", "")[:1000]
        if not uid:
            uid = "sans-uid-" + hashlib.sha256("\n".join(block).encode()).hexdigest()
            block = [block[0], f"UID:{uid}", *block[1:]]
        groups.setdefault((uid, kind), []).append(block)
    objects, done = [], set()
    for (uid, kind), items in groups.items():
        if uid in done:                             # une tâche et un rendez-vous de même identifiant : le premier l'emporte
            refused += 1
            continue
        used = {m for block in items for line in block for m in re.findall(r';TZID="?([^":;]+)"?', line)}
        body = ["BEGIN:VCALENDAR", "VERSION:2.0", f"PRODID:{PRODID}", *[x for t in sorted(used) for x in zones.get(t, [])],
                *[x for block in items for x in block], "END:VCALENDAR"]
        content = "\r\n".join(map(fold, body)) + "\r\n"
        if len(content) > OBJECT_MAX:
            refused += 1
            continue
        done.add(uid)
        objects.append((uid, content))
    return objects, refused


def vcard_line(line: str) -> str:
    """Ligne de vCard 2.1 -> 3.0 : texte « quoted-printable » décodé, types nommés."""
    head, _, value = line.partition(":")
    name, *params = head.split(";")
    kept, types, encoding, charset = [], [], "", "utf-8"
    for param in params:
        key, sep, val = param.partition("=")
        if not sep and key.upper() not in BARE_PARAMS:
            key, val = ("ENCODING", key) if key.upper() in ("QUOTED-PRINTABLE", "BASE64") else ("TYPE", key)
        if key.upper() == "TYPE":
            types += [t for t in val.split(",") if re.fullmatch(r"[A-Za-z0-9-]{1,30}", t)]
        elif key.upper() == "ENCODING":
            encoding = val.upper()
        elif key.upper() == "CHARSET":
            charset = val
        else:
            kept.append(param)
    if encoding == "QUOTED-PRINTABLE":
        raw = quopri.decodestring(value.encode("utf-8", "replace"))
        try:
            value = raw.decode(charset)
        except (LookupError, UnicodeDecodeError):
            value = raw.decode("utf-8", "replace")
        value = re.sub(r"\r\n|\n|\r", r"\\n", value)
    elif encoding in ("BASE64", "B"):
        kept.append("ENCODING=b")
    return ";".join([name, *kept, *([f"TYPE={','.join(types)}"] if types else [])]) + ":" + value


def parse_vcf(text: str) -> tuple:
    """([(uid, contenu)], nombre de fiches illisibles). Toutes les fiches ressortent en vCard 3.0, lue par SOGo et par les téléphones."""
    # En 2.1, une valeur « quoted-printable » continue sur la ligne suivante après un « = » final.
    text = re.sub(r"(?im)^([^:\r\n]*QUOTED-PRINTABLE[^:\r\n]*:(?:[^\r\n]*=\r?\n)+[^\r\n]*)", lambda m: re.sub(r"=\r?\n", "", m[1]), text[:FILE_MAX])
    lines = lines_of(text)
    found = blocks(lines, {"VCARD"})
    if not found:
        raise MigrationError("Ce fichier ne contient aucune fiche VCF")
    objects, refused, seen = [], 0, set()
    for _, block in found:
        version = next((value_of(line) for line in block if name_of(line) == "VERSION"), "")
        body = [line for line in block[1:-1] if name_of(line) != "VERSION" and ":" in line]
        if version.startswith("2"):
            body = [vcard_line(line) for line in body]
        names = {re.sub(r"^[^.]*\.", "", name_of(line)): line for line in reversed(body)}
        shown = value_of(names.get("FN", ""))
        if not shown:
            parts = [p for p in reversed(value_of(names.get("N", "")).split(";")[:2]) if p.strip()]
            shown = " ".join(parts) or value_of(names.get("ORG", "")).strip(";") or value_of(names.get("EMAIL", ""))
            if not shown:
                refused += 1
                continue
            body = [f"FN:{shown}", *[line for line in body if name_of(line) != "FN"]]
        if "N" not in names:
            body.append(f"N:{shown};;;;")
        uid = value_of(names.get("UID", ""))[:1000]
        if not uid:
            uid = "sans-uid-" + hashlib.sha256("\n".join(body).encode()).hexdigest()
            body.append(f"UID:{uid}")
        content = "\r\n".join(map(fold, ["BEGIN:VCARD", "VERSION:3.0", *body, "END:VCARD"])) + "\r\n"
        if uid in seen or len(content) > OBJECT_MAX:
            refused += 1
            continue
        seen.add(uid)
        objects.append((uid, content))
    return objects, refused


def parse(data: bytes) -> tuple:
    """(« ics » ou « vcf », objets, refusés) d'après le contenu, pas d'après le nom du fichier."""
    text = decode(data)
    head = text[:20000].upper()
    if "BEGIN:VCARD" in head and "BEGIN:VCALENDAR" not in head:
        return "vcf", *parse_vcf(text)
    return "ics", *parse_ics(text)


def native_ids(uid: str, psql) -> set:
    """Identifiants déjà présents dans l'agenda ou le carnet personnel, créés ou synchronisés par l'utilisateur : ils ne sont pas doublés."""
    out = psql("SELECT q.c_uid FROM sogo_quick_appointment q JOIN sogo_folder_info f ON f.c_folder_id = q.c_folder_id"
               f" WHERE f.c_path2 = '{uid}' AND f.c_path = '/Users/{uid}/Calendar/personal' AND q.c_name NOT LIKE 'import-%'"
               " UNION SELECT regexp_replace(q.c_name, '\\.vcf$', '') FROM sogo_quick_contact q JOIN sogo_folder_info f"
               f" ON f.c_folder_id = q.c_folder_id WHERE f.c_path2 = '{uid}' AND f.c_path = '/Users/{uid}/Contacts/personal'"
               " AND q.c_name NOT LIKE 'import-%';")
    return set(out.splitlines())


def import_objects(address: str, kind: str, objects: list, state: dict, psql, restore) -> dict:
    """Ajoute les objets au dossier personnel. `state` mémorise ce que l'import a écrit."""
    relative, display = FOLDERS[kind]
    count, notes = {"added": 0, "updated": 0, "removed": 0, "unchanged": 0, "kept": 0, "gone": 0}, []
    native, entries = native_ids(address, psql), []
    for uid, content in objects:
        if uid in native:
            count["unchanged"] += 1
            continue
        name = object_name(uid, kind)
        entries.append((name, name, hashlib.md5(content.encode("utf-8"), usedforsecurity=False).hexdigest(), content))
    present = {key for key, *_ in entries} | set(state.get(relative, {}))       # un second fichier ne « retire » pas le premier
    count, notes = migrate.sync_sogo(address, {relative: (display, entries)}, present, state, False, count, notes, psql, restore)
    return {**count, "notes": len(notes)}
