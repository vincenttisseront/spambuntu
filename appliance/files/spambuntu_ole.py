"""Lecture des fichiers composés Microsoft (OLE2 / CFB) et des macros VBA, sans dépendance ni exécution.

Écrit d'après les spécifications publiques [MS-CFB] (conteneur), [MS-OVBA] (projet VBA et sa compression) et [MS-XLS]
(feuilles de macros Excel 4.0). Tout est borné : une chaîne de secteurs qui boucle ou un fichier tronqué donne moins de
données, jamais une boucle infinie ni une exception autre que OleError.
"""
from __future__ import annotations

import codecs
import re
import struct
from dataclasses import dataclass, field

MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
MAX_ENTRIES = 20000
MAX_STREAM = 64 * 1024 * 1024
MAX_VBA = 8 * 1024 * 1024
END = 0xFFFFFFFA                # au-delà : fin de chaîne, secteur libre ou réservé


class OleError(Exception):
    """Ce n'est pas un fichier composé lisible."""


@dataclass
class Entry:
    name: str
    kind: int                   # 1 : dossier, 2 : flux, 5 : racine
    left: int
    right: int
    child: int
    clsid: str
    start: int
    size: int


class CompoundFile:
    def __init__(self, data: bytes):
        if data[:8] != MAGIC or len(data) < 512:
            raise OleError("signature absente")
        self.data = data
        shift, mini_shift = struct.unpack_from("<HH", data, 30)
        if shift not in (9, 12) or not 4 <= mini_shift <= 9:
            shift, mini_shift = 9, 6
        self.sector, self.mini = 1 << shift, 1 << mini_shift
        first_dir, _, self.cutoff, first_minifat, _, first_difat, _ = struct.unpack_from("<IIIIIII", data, 48)
        self.count = max(0, (len(data) - self.sector + self.sector - 1) // self.sector)
        self.fat = self._load_fat(first_difat)
        self.minifat = self._table(self._chain(first_minifat, MAX_STREAM))
        self.entries = self._load_directory(first_dir)
        if not self.entries:
            raise OleError("répertoire vide")
        self.root_clsid = self.entries[0].clsid
        self.ministream = self._chain(self.entries[0].start, MAX_STREAM)
        self.streams: dict = {}         # chemin -> Entry
        self.storages: dict = {}
        self._walk()

    def _sector(self, index: int) -> bytes:
        offset = (index + 1) * self.sector
        return self.data[offset:offset + self.sector]

    @staticmethod
    def _table(raw: bytes) -> tuple:
        return struct.unpack(f"<{len(raw) // 4}I", raw[: len(raw) // 4 * 4])

    def _load_fat(self, first_difat: int) -> tuple:
        sectors = list(struct.unpack_from("<109I", self.data, 76))
        seen, index = set(), first_difat
        while index < END and index not in seen and len(seen) < 5000:
            seen.add(index)
            block = self._table(self._sector(index))
            if len(block) < 2:
                break
            sectors += block[:-1]
            index = block[-1]
        raw = b"".join(self._sector(s) for s in sectors if s < self.count)
        return self._table(raw)

    def _chain(self, start: int, limit: int) -> bytes:
        out, seen, index, total = [], set(), start, 0
        while index < END and index not in seen and total < limit:
            seen.add(index)
            block = self._sector(index)
            if not block:
                break
            out.append(block)
            total += len(block)
            if index >= len(self.fat):
                break
            index = self.fat[index]
        return b"".join(out)

    def _load_directory(self, start: int) -> list:
        raw = self._chain(start, MAX_ENTRIES * 128)
        out = []
        for offset in range(0, len(raw) - 127, 128):
            size = min(64, struct.unpack_from("<H", raw, offset + 64)[0])
            name = raw[offset:offset + max(0, size - 2)].decode("utf-16-le", "replace")
            left, right, child = struct.unpack_from("<III", raw, offset + 68)
            c = raw[offset + 80:offset + 96]
            clsid = f"{c[3::-1].hex()}-{c[5:3:-1].hex()}-{c[7:5:-1].hex()}-{c[8:10].hex()}-{c[10:16].hex()}"
            begin, length = struct.unpack_from("<IQ", raw, offset + 116)
            out.append(Entry(name, raw[offset + 66], left, right, child, clsid, begin, length if self.sector == 4096 else length & 0xFFFFFFFF))
        return out

    def _walk(self) -> None:
        """Parcourt les arbres du répertoire ; les flux orphelins sont ajoutés (technique de dissimulation)."""
        seen = {0}
        stack = [(self.entries[0].child, "")]
        while stack:
            index, prefix = stack.pop()
            if index >= len(self.entries) or index in seen:
                continue
            seen.add(index)
            entry = self.entries[index]
            stack += [(entry.left, prefix), (entry.right, prefix)]
            path = f"{prefix}{entry.name}"
            if entry.kind == 2:
                self.streams.setdefault(path, entry)
            elif entry.kind == 1:
                self.storages.setdefault(path, entry)
                stack.append((entry.child, path + "/"))
        for index, entry in enumerate(self.entries):
            if index not in seen and entry.kind == 2 and entry.name and entry.size:
                self.streams.setdefault(f"(orphelin)/{entry.name}", entry)

    def top_names(self) -> list:
        return [p for p in (*self.streams, *self.storages) if "/" not in p]

    def read(self, path: str, limit: int = MAX_STREAM) -> bytes:
        entry = self.streams.get(path)
        if entry is None:
            return b""
        size = min(entry.size, limit)
        if entry.size >= self.cutoff:
            return self._chain(entry.start, size)[:size]
        out, seen, index = [], set(), entry.start
        while index < END and index not in seen and len(out) * self.mini < size:
            seen.add(index)
            block = self.ministream[index * self.mini:(index + 1) * self.mini]
            if not block:
                break
            out.append(block)
            if index >= len(self.minifat):
                break
            index = self.minifat[index]
        return b"".join(out)[:size]

    def find(self, name: str) -> list:
        """Chemins des flux portant ce nom (sans tenir compte de la casse), à toute profondeur."""
        name = name.lower()
        return [p for p in self.streams if p.rsplit("/", 1)[-1].lower() == name]


# --------------------------------------------------------------------------- VBA

def decompress(data: bytes, limit: int = MAX_VBA) -> bytes:
    """[MS-OVBA] 2.4.1 : décompression d'un conteneur VBA (LZ par blocs de 4096 octets)."""
    if data[:1] != b"\x01":
        raise OleError("conteneur VBA invalide")
    out, pos = bytearray(), 1
    while pos + 2 <= len(data) and len(out) < limit:
        header = struct.unpack_from("<H", data, pos)[0]
        if header >> 12 & 7 != 3:
            break
        end = min(len(data), pos + (header & 0x0FFF) + 3)
        pos += 2
        start = len(out)
        if not header & 0x8000:                             # bloc non compressé
            out += data[pos:pos + 4096]
            pos += 4096
            continue
        while pos < end:
            flags = data[pos]
            pos += 1
            for bit in range(8):
                if pos >= end:
                    break
                if not flags >> bit & 1:
                    out.append(data[pos])
                    pos += 1
                    continue
                if pos + 2 > end:
                    pos = end
                    break
                token = struct.unpack_from("<H", data, pos)[0]
                pos += 2
                bits = max((len(out) - start - 1).bit_length(), 4) if len(out) > start else 4
                length = (token & (0xFFFF >> bits)) + 3
                offset = (token >> (16 - bits)) + 1
                if offset > len(out) - start or bits > 12:
                    raise OleError("référence VBA invalide")
                for _ in range(length):                     # octet par octet : les zones peuvent se recouvrir
                    out.append(out[-offset])
        pos = end
    return bytes(out)


@dataclass
class VbaModule:
    name: str
    code: str
    pcode: bool = False         # du code compilé existe


@dataclass
class VbaProject:
    path: str
    modules: list = field(default_factory=list)

    @property
    def code(self) -> str:
        return "\n".join(m.code for m in self.modules)


def _dir_records(raw: bytes):
    pos = 0
    while pos + 6 <= len(raw):
        ident, size = struct.unpack_from("<HI", raw, pos)
        if ident == 0x0009:                                 # PROJECTVERSION : la taille annoncée (4) n'est pas la vraie (6)
            size = 6
        yield ident, raw[pos + 6:pos + 6 + size]
        pos += 6 + size


def vba_projects(cfb: CompoundFile) -> list:
    """Projets VBA et code source de leurs modules. Un « dir » illisible est remplacé par une recherche dans tous les flux."""
    out = []
    folders = {p.rsplit("/", 1)[0] for p in cfb.find("dir") if "/" in p}
    folders |= {p for p in cfb.storages if p.rsplit("/", 1)[-1].upper() == "VBA"}
    for folder in sorted(folders)[:20]:
        project, codepage, modules, current = VbaProject(folder), "cp1252", [], {}
        streams = {p.rsplit("/", 1)[-1].lower(): p for p in cfb.streams if p.startswith(folder + "/")}
        try:
            for ident, value in _dir_records(decompress(cfb.read(streams.get("dir", ""), MAX_VBA))):
                if ident == 0x0003 and len(value) >= 2:
                    codepage = f"cp{struct.unpack_from('<H', value)[0]}"
                elif ident == 0x0019:
                    current = {"name": value}
                    modules.append(current)
                elif ident == 0x001A:
                    current["stream"] = value
                elif ident == 0x0032:
                    current["unicode"] = value.decode("utf-16-le", "replace")
                elif ident == 0x0031 and len(value) >= 4:
                    current["offset"] = struct.unpack_from("<I", value)[0]
        except OleError:
            modules = []
        try:
            codepage = codecs.lookup({"cp10000": "mac_roman", "cp65001": "utf-8"}.get(codepage, codepage)).name
        except LookupError:
            codepage = "cp1252"
        used = set()
        for spec in modules[:500]:
            stream = spec.get("unicode") or spec.get("stream", b"").decode(codepage, "replace")
            path = streams.get(stream.lower())
            if not path or path in used:
                continue
            used.add(path)
            raw, offset = cfb.read(path), spec.get("offset", 0)
            code = _source(raw, offset)
            project.modules.append(VbaModule(spec["name"].decode(codepage, "replace"), code.decode(codepage, "replace"), offset > 0 and len(raw) > 0))
        for name, path in streams.items():
            if path not in used and name != "dir" and not name.startswith(("_vba_project", "__srp_")):
                code = _source(cfb.read(path), -1)
                if code:
                    project.modules.append(VbaModule(name, code.decode(codepage, "replace")))
        if project.modules or "dir" in streams:
            out.append(project)
    return out


def _source(raw: bytes, offset: int) -> bytes:
    """Code source d'un module : à l'adresse annoncée, sinon au premier conteneur qui commence par « Attribut »."""
    for start in (offset, _find_source(raw)):
        if 0 <= start < len(raw):
            try:
                code = decompress(raw[start:])
            except OleError:
                continue
            if code:
                return code
    return b""


def _find_source(raw: bytes) -> int:
    found = re.search(rb"\x01..\x00Attribut", raw, re.S)
    return found.start() if found else -1


# --------------------------------------------------------------------------- Excel 4.0 (BIFF)

def biff_records(raw: bytes, limit: int = 400000):
    pos = 0
    for _ in range(limit):
        if pos + 4 > len(raw):
            return
        ident, size = struct.unpack_from("<HH", raw, pos)
        yield pos, ident, raw[pos + 4:pos + 4 + size]
        pos += 4 + size


XLM_FUNCTIONS = {110: "EXEC", 149: "REGISTER", 150: "CALL", 267: "REGISTER.ID", 136: "FOPEN", 138: "FWRITELN", 96: "FORMULA", 53: "GOTO", 54: "HALT", 166: "CREATE.OBJECT",
                 260: "RUN", 171: "GET.WORKSPACE", 132: "ALERT"}


def xlm_info(raw: bytes) -> dict | None:
    """Feuilles de macros Excel 4.0 d'un flux Workbook : {"sheets", "hidden", "auto_open", "functions", "encrypted"} ; None sans macro."""
    sheets, auto_open, encrypted = [], False, False
    for _, ident, body in biff_records(raw):
        if ident == 0x0085 and len(body) >= 8:              # BOUNDSHEET
            start, state, kind = struct.unpack_from("<IBB", body)
            if kind == 1:
                sheets.append((start, state & 3))
        elif ident == 0x0018 and len(body) >= 15:           # LBL (nom défini)
            flags, length = struct.unpack_from("<HxB", body)
            name = body[15:15 + length]
            if (flags & 0x20 and name[:1] in (b"\x01", b"\x02")) or name.lower().startswith(b"auto_"):
                auto_open = True
        elif ident == 0x002F:                               # FILEPASS
            encrypted = True
            break
    if not sheets:
        return {"sheets": 0, "hidden": 0, "auto_open": False, "functions": [], "encrypted": True} if encrypted else None
    functions = set()
    for start, _ in sheets[:20]:
        depth = 0
        for _, ident, body in biff_records(raw[start:start + 4_000_000], 100000):
            if ident == 0x0809:
                depth += 1
            elif ident == 0x000A:
                depth -= 1
                if depth <= 0:
                    break
            elif ident == 0x0006:                           # FORMULA : jetons ptgFuncVar (22, 42, 62)
                for token in re.finditer(rb"[\x22\x42\x62].(..)", body[22:], re.S):
                    code = struct.unpack("<H", token.group(1))[0] & 0x7FFF
                    if code in XLM_FUNCTIONS:
                        functions.add(XLM_FUNCTIONS[code])
    return {"sheets": len(sheets), "hidden": sum(1 for _, s in sheets if s), "auto_open": auto_open, "functions": sorted(functions), "encrypted": encrypted}


# --------------------------------------------------------------------------- objets incorporés

def ole10_native(raw: bytes) -> tuple:
    """Flux \\x01Ole10Native (objet « Package ») -> (nom du fichier, contenu) ; ("", b"") s'il est illisible."""
    def text(pos):
        end = raw.find(b"\0", pos, pos + 1000)
        return (raw[pos:end].decode("cp1252", "replace"), end + 1) if end >= 0 else ("", -1)
    if len(raw) < 10:
        return "", b""
    label, pos = text(6)
    if pos < 0:
        return "", b""
    path, pos = text(pos)
    if pos < 0 or pos + 8 > len(raw):
        return "", b""
    pos += 4
    size = struct.unpack_from("<I", raw, pos)[0]
    pos += 4 + size                                         # chemin temporaire
    if size > 2000 or pos + 4 > len(raw):
        return "", b""
    length = struct.unpack_from("<I", raw, pos)[0]
    return re.split(r"[\\/]", label or path)[-1] or "objet", raw[pos + 4:pos + 4 + min(length, MAX_STREAM)]


def equation_exploit(raw: bytes) -> bool:
    """Flux « Equation Native » dont un nom de police déborde du tampon de 36 octets (CVE-2017-11882, CVE-2018-0802)."""
    start = raw.find(b"\x03\x01\x01\x03")                   # en-tête MTEF version 3
    body = raw[start + 5:start + 5 + 4096] if start >= 0 else raw[28:4124]
    for found in re.finditer(rb"\x08..", body[:16], re.S):         # enregistrement FONT : numéro de police, style, nom
        name = body[found.end():]
        end = name.find(b"\0")
        if (end < 0 and len(name) > 40) or end > 40:
            return True
    return False


def ole1_objects(raw: bytes) -> list:
    """Objets OLE 1.0 mis bout à bout dans un \\objdata RTF -> [(classe, contenu natif)]."""
    out, pos = [], 0
    for _ in range(20):
        if pos + 12 > len(raw):
            break
        _, kind, size = struct.unpack_from("<III", raw, pos)
        if kind not in (1, 2) or size > 200:
            break
        name = raw[pos + 12:pos + 12 + size].split(b"\0")[0].decode("latin-1")
        pos += 12 + size
        for _ in range(2):                                  # sujet, élément
            if pos + 4 > len(raw):
                return out + [(name, b"")]
            pos += 4 + min(struct.unpack_from("<I", raw, pos)[0], len(raw))
        if pos + 4 > len(raw):
            return out + [(name, b"")]
        length = struct.unpack_from("<I", raw, pos)[0]
        out.append((name, raw[pos + 4:pos + 4 + min(length, MAX_STREAM)]))
        pos += 4 + length
    return out
