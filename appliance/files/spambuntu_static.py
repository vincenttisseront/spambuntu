"""Analyse statique d'un fichier : macros, objets incorporés, scripts, liens cachés. Rien n'est jamais exécuté.

`examine(data, kind, name)` -> Report :
  findings   [{"code", "points", "text"}]     constats, expliqués en français ; les points s'additionnent (voir spambuntu_files)
  children   [(nom, contenu)]                 fichiers cachés à l'intérieur, analysés à leur tour
  texts      [(type, contenu)]                contenus décodés (macros, scripts, flux PDF) soumis aux règles YARA
  family     famille corrigée                 (document « avec macros », PDF « actif »…) ou ""
Entrées hostiles : chaque lecture est bornée, les expressions rationnelles sont linéaires, une erreur de format donne un constat.
"""
from __future__ import annotations

import base64
import binascii
import io
import re
import struct
import urllib.parse
import zipfile
import zlib
from dataclasses import dataclass, field

import spambuntu_filetypes as ft
import spambuntu_ole as ole

MB = 1024 * 1024
MAX_TEXT = 4 * MB
MAX_CHILDREN = 40


@dataclass
class Report:
    findings: list = field(default_factory=list)
    children: list = field(default_factory=list)
    texts: list = field(default_factory=list)
    family: str = ""

    def add(self, code: str, points: int, text: str) -> None:
        if not any(f["code"] == code for f in self.findings):
            self.findings.append({"code": code, "points": points, "text": text[:300]})

    def child(self, name: str, data: bytes) -> None:
        if data and len(self.children) < MAX_CHILDREN:
            self.children.append((name, data))


def _short(value: str, limit: int = 120) -> str:
    return ft.clean_name(value, limit)


def _words(found, limit: int = 5) -> str:
    return ", ".join(list(dict.fromkeys(found))[:limit])


# --------------------------------------------------------------------------- commandes et scripts (communs)

_LOLBINS = re.compile(r"\b(powershell|pwsh|cmd(?:\.exe)?\s*/[ckv]|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|msiexec|wmic|forfiles|installutil|regasm|"
                      r"msbuild|schtasks|conhost|curl(?:\.exe)?\s|finger(?:\.exe)?\s|ftp\s+-s|odbcconf|hh\.exe|explorer(?:\.exe)?\s+[\\/]{2}|at\.exe|ssh(?:\.exe)?\s)", re.I)
_DOWNLOAD = re.compile(r"downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|start-bitstransfer|net\.webclient|urldownloadtofile|"
                       r"msxml2\.(?:server)?xmlhttp|microsoft\.xmlhttp|winhttp|internetopen|httpwebrequest|-urlcache|/transfer\b|wget\s|curl\s", re.I)
_EXECUTE = re.compile(r"invoke-expression|\biex\b|start-process|wscript\.shell|shell\.application|shellexecute|\.run\s*\(|\.exec\s*\(|\bcreateobject\s*\(|activexobject|"
                      r"new-object|reflection\.assembly|winmgmts:|win32_process|\[scriptblock\]|\beval\s*\(|execute(?:global)?\s*\(?", re.I)
_HIDDEN = re.compile(r"-w(?:indowstyle)?\s+(?:h\w*|1)\b|-nop\b|-noprofile|-e(?:nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{20,}|-ex(?:ec|ecutionpolicy)?\s+bypass|frombase64string|vbhide", re.I)
_URL = re.compile(r"(?:https?|ftp)://[^\s\"'<>)\]};,]{4,300}|\\\\[\w.-]+(?:@\w+)?\\[\w$.-]+", re.I)


def decode_powershell(text: str) -> str:
    """Commandes PowerShell encodées en base64 (-EncodedCommand), décodées."""
    out = []
    for found in re.finditer(r"(?i)-e(?:nc|ncodedcommand|c)?\s+[\"']?([A-Za-z0-9+/=]{20,60000})", text):
        with_pad = found.group(1) + "=" * (-len(found.group(1)) % 4)
        try:
            out.append(base64.b64decode(with_pad).decode("utf-16-le", "replace"))
        except (ValueError, binascii.Error):
            continue
    return "\n".join(out)


def command_points(text: str, report: Report, origin: str) -> int:
    """Constats communs à toute ligne de commande ou tout script ; renvoie le total ajouté."""
    decoded = decode_powershell(text)
    if decoded:
        report.texts.append(("script", decoded.encode("utf-8", "replace")))
        text += "\n" + decoded
    before = sum(f["points"] for f in report.findings)
    tools = [m.group(1).split()[0].lower() for m in _LOLBINS.finditer(text)]
    if tools:
        report.add("command", 35, f"{origin} : lance {_words(tools)}")
    if _DOWNLOAD.search(text):
        report.add("download", 25, f"{origin} : télécharge un fichier ({_words(_short(u, 80) for u in _URL.findall(text)) or 'adresse masquée'})")
    if _EXECUTE.search(text):
        report.add("execute", 20, f"{origin} : exécute du code ou un programme")
    if _HIDDEN.search(text):
        report.add("hidden", 25, f"{origin} : fenêtre cachée, contrôles contournés ou commande encodée")
    return sum(f["points"] for f in report.findings) - before


def _obfuscation(text: str) -> str:
    """Motif d'obscurcissement d'un script ou d'une macro ; vide si le texte semble écrit normalement."""
    low = text.lower()
    chars = len(re.findall(r"chrw?\$?\s*\(|fromcharcode|\[char\]", low))
    if chars >= 12:
        return f"{chars} caractères assemblés un par un"
    if len(re.findall(r"\\x[0-9a-f]{2}|%[0-9a-f]{2}|&h[0-9a-f]{2}\b", low)) >= 60:
        return "texte codé en hexadécimal"
    joins = len(re.findall(r"[\"'][^\"'\n]{0,6}[\"']\s*[&+]\s*[\"']", text))
    if joins >= 15:
        return f"mots découpés en {joins} morceaux"
    if "strreverse" in low or "-join" in low and "[char" in low or ".split('').reverse()" in low:
        return "texte écrit à l'envers"
    if re.search(r"[A-Za-z0-9+/]{1500,}", text):
        return "long bloc encodé"
    if low.count("^") >= 12 and re.search(r"\w\^\w\^\w", low):
        return "commandes masquées par des accents circonflexes"
    if re.search(r"_0x[0-9a-f]{4,6}\b.{0,300}_0x[0-9a-f]{4,6}\b", low, re.S):
        return "script passé par un outil d'obscurcissement"
    return ""


def _script(data: bytes, kind: str, name: str, report: Report) -> None:
    if kind == "script-encoded" or b"#@~^" in data[:4096]:
        report.add("encoded_script", 60, "Script encodé (VBE ou JSE) : son contenu est volontairement illisible")
    text = ft.as_text(data, MAX_TEXT)
    report.texts.append(("script", text.encode("utf-8", "replace")))
    command_points(text, report, "Le script")
    reason = _obfuscation(text)
    if reason:
        report.add("obfuscated", 25, f"Le script est obscurci ({reason})")
    if kind == "slk" and re.search(r"(?im);E\s*(?:EXEC|CALL|REGISTER)\(", text):
        report.add("xlm_exec", 90, "Fichier SYLK qui lance un programme dans Excel")
    if ft.ext_of(name) == "iqy" and _URL.search(text):
        report.add("iqy", 60, f"Requête web Excel vers {_short(_URL.search(text).group(0))}")


# --------------------------------------------------------------------------- VBA

_AUTOEXEC = re.compile(r"(?im)^\s*(?:(?:private|public|friend|static)\s+)*(?:sub|function)\s+(auto_?open|auto_?exec|auto_?close|auto_?exit|auto_?new|document_(?:open|close|new|beforeclose)|"
                       r"new?document_open|workbook_(?:open|activate|beforeclose|close)|presentation_open|slideshow\w*|\w+_(?:layout|gotfocus|lostfocus|mousemove|mousehover|painted|resize|onconnecting|"
                       r"beforenavigate2|downloadcomplete|documentcomplete|statuschange|titlechange|progresschange))\b")
_VBA_EXEC = re.compile(r"\bshell\s*[(\"$ ]|wscript\.shell|shell\.application|shellexecute|winmgmts|win32_process|winexec|createprocess|\.exec(?:ute)?\s*\(|\.run[\s(]|powershell|"
                       r"cmd(?:\.exe)?\s*/c|mshta|rundll32|regsvr32|certutil|macscript|mscript|\.ddeinitiate|execute4macro", re.I)
_VBA_NET = re.compile(r"urldownloadtofile|xmlhttp|winhttp|internetopen|internetreadfile|https?://|\\\\\w+[@\\]|bitsadmin|webclient", re.I)
_VBA_WRITE = re.compile(r"adodb\.stream|savetofile|createtextfile|for\s+(?:binary|output)\b|filesystemobject|environ\$?\s*\(|filecopy|put\s*#", re.I)
_VBA_INJECT = re.compile(r"virtualalloc|rtlmovememory|createthread|callwindowproc|enumsystemlocales|enumdateformats|ntallocatevirtualmemory|writeprocessmemory|createremotethread|"
                         r"heapcreate|settimer.{0,80}addressof", re.I | re.S)


def simplify_vba(code: str) -> str:
    """Rend lisibles les chaînes découpées : "po" & "wer" -> "power", Chr(80) -> "P", StrReverse("cba") -> "abc"."""
    code = re.sub(r"[ \t]_\r?\n[ \t]*", " ", code)

    def char(found):
        value = int(found.group(1))
        return f'"{chr(value)}"' if 32 <= value < 127 and value != 34 else '""'
    code = re.sub(r"(?i)\bchr[wb]?\$?\s*\(\s*(\d{1,3})\s*\)", char, code)
    code = re.sub(r"\"[ \t]*[&+][ \t]*\"", "", code)
    code = re.sub(r"(?i)strreverse\s*\(\s*\"([^\"\n]{1,2000})\"\s*\)", lambda m: f'"{m.group(1)[::-1]}"', code)
    return re.sub(r"\"[ \t]*[&+][ \t]*\"", "", code)


def _vba(projects: list, report: Report) -> None:
    code = "\n".join(p.code for p in projects)[:MAX_TEXT]
    modules = [m for p in projects for m in p.modules]
    report.family = "office_macro"
    report.add("macro", 10, f"Contient des macros VBA ({len(modules)} module{'s' if len(modules) > 1 else ''})")
    if any(m.pcode and not m.code.strip() for m in modules):
        report.add("vba_stomping", 60, "Le code source d'une macro a été effacé en gardant sa version compilée (« VBA stomping »)")
    plain = simplify_vba(code)
    if plain.strip():
        report.texts.append(("vba", plain.encode("utf-8", "replace")))
    body = "\n".join(line for line in plain.splitlines() if not line.lstrip().startswith("'") and not line.startswith("Attribute "))
    auto = [m.group(1) for m in _AUTOEXEC.finditer(body)]
    execute, net, write, inject = _VBA_EXEC.search(body), _VBA_NET.search(body), _VBA_WRITE.search(body), _VBA_INJECT.search(body)
    if auto:
        report.add("macro_auto", 20, f"Une macro se lance toute seule ({_words(auto, 3)})")
    if execute:
        report.add("macro_exec", 30, f"Une macro lance un programme (« {_short(execute.group(0).strip(), 40)} »)")
    if net:
        report.add("macro_net", 20, f"Une macro utilise le réseau ({_words(_short(u, 80) for u in _URL.findall(body)) or _short(net.group(0), 40)})")
    if write:
        report.add("macro_write", 10, f"Une macro écrit ou lit des fichiers (« {_short(write.group(0), 40)} »)")
    if inject:
        report.add("macro_inject", 50, f"Une macro injecte du code en mémoire (« {_short(inject.group(0), 40)} »)")
    reason = _obfuscation(code)
    if reason:
        report.add("macro_obfuscated", 20, f"Le code des macros est obscurci ({reason})")


def _xlm(info: dict, report: Report) -> None:
    if info["encrypted"] and not info["sheets"]:
        report.add("xls_password", 20, "Classeur Excel chiffré : macros éventuelles invisibles")
        return
    report.family = "office_macro"
    text = f"Contient {info['sheets']} feuille(s) de macros Excel 4.0"
    report.add("xlm", 45, text + (", cachée(s)" if info["hidden"] else ""))
    if info["auto_open"]:
        report.add("xlm_auto", 20, "Les macros Excel 4.0 se lancent à l'ouverture")
    risky = [f for f in info["functions"] if f in ("EXEC", "CALL", "REGISTER", "REGISTER.ID", "CREATE.OBJECT")]
    if risky:
        report.add("xlm_exec", 40, f"Les macros Excel 4.0 appellent {_words(risky)}")


# --------------------------------------------------------------------------- Office

_EQUATION = ("0002ce02-0000-0000-c000-000000000046", "0002ce21-0000-0000-c000-000000000046")          # Equation.3 et Equation.2 (MathType : 0002ce03, non concerné)


def _dde(text: str, report: Report) -> None:
    found = re.search(r"(?i)\bDDE(?:AUTO)?\b\s+[\"\\\w]|=\s*\w{2,12}\|\s*'[^'\n]{1,200}'\s*!", text)
    if found:
        report.add("dde", 80, f"Lance une commande par un champ DDE (« {_short(text[found.start():found.start() + 90], 90)} »)")


def _ole_objects(cfb: ole.CompoundFile, report: Report, origin: str = "Le document") -> None:
    for path in cfb.streams:
        leaf = path.rsplit("/", 1)[-1].lower()
        if leaf == "\x01ole10native":
            name, content = ole.ole10_native(cfb.read(path))
            if content:
                report.add("package", 25, f"{origin} contient un fichier incorporé : {_short(name)}")
                report.child(name, content)
        elif leaf == "equation native":
            if ole.equation_exploit(cfb.read(path, 65536)):
                report.add("equation_exploit", 100, "Exploite une faille de l'éditeur d'équations d'Office (CVE-2017-11882)")
            else:
                report.add("equation", 30, "Objet de l'ancien éditeur d'équations d'Office, composant vulnérable retiré par Microsoft")
        elif leaf in ("package", "contents") and "/" in path or path.lower() == "package":
            report.child("objet incorporé", cfb.read(path))
    for storage in [cfb.entries[0], *cfb.storages.values()]:
        if storage.clsid in _EQUATION and not any(f["code"].startswith("equation") for f in report.findings):
            report.add("equation", 60, "Objet de l'éditeur d'équations d'Office au contenu anormal (faille CVE-2017-11882 probable)")


def _office_ole(data: bytes, kind: str, report: Report) -> None:
    try:
        cfb = ole.CompoundFile(data)
    except ole.OleError:
        report.add("damaged", 20, "Document Office abîmé ou volontairement déformé")
        return
    projects = ole.vba_projects(cfb)
    if projects:
        _vba(projects, report)
    for name in ("workbook", "book"):
        for path in cfb.find(name)[:2]:
            info = ole.xlm_info(cfb.read(path))
            if info:
                _xlm(info, report)
    if kind == "ole-word":
        body = cfb.read("WordDocument", 8 * MB)
        _dde(" ".join(re.findall(r"\x13([^\x13\x14\x15]{4,600})", body.replace(b"\0", b"").decode("latin-1"))), report)
        for path in cfb.find("1table") + cfb.find("0table"):
            template = re.search(rb"(?:h\0t\0t\0p\0s?\0?:\0/\0/\0)(?:[\x21-\x7e]\0){4,200}\.\0d\0o\0t", cfb.read(path, 8 * MB))
            if template:
                report.add("remote_template", 70, f"Charge un modèle depuis Internet ({_short(template.group(0).replace(bytes(1), b'').decode('latin-1'))}m)")
    _ole_objects(cfb, report)


_REL = re.compile(rb"<(?:\w+:)?Relationship\b([^>]{0,4000})>", re.I)
_PLAIN_PARTS = ("xml", "rels", "vml", "png", "jpg", "jpeg", "gif", "emf", "wmf", "tif", "tiff", "bmp", "svg", "wdp", "fntdata", "odttf", "psmdcp", "thmx", "wav", "mp3", "mp4", "m4a",
                "xhtml", "data", "json", "glb", "m4v", "ico", "webp", "eot", "ttf")


def _office_xml(data: bytes, kind: str, name: str, report: Report) -> None:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        infos = [i for i in zf.infolist() if not i.is_dir()][:4000]
    except (zipfile.BadZipFile, OSError, ValueError):
        report.add("damaged", 25, "Document Office abîmé ou volontairement déformé")
        return
    volume = 120 * MB

    def read(info, limit=20 * MB) -> bytes:
        nonlocal volume
        try:
            with zf.open(info) as fh:
                content = fh.read(max(0, min(limit, volume)))
        except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError, EOFError, ValueError, KeyError, zlib.error):
            report.add("damaged", 25, "Document Office abîmé ou volontairement déformé")
            return b""
        volume -= len(content)
        return content

    macro_sheets, strings = 0, []
    for info in infos:
        low = info.filename.replace("\\", "/").lower()
        leaf, ext = low.rsplit("/", 1)[-1], ft.ext_of(low)
        if ext == "bin" and ("vbaproject" in leaf or read(info, 8) == ole.MAGIC):
            blob = read(info)
            try:
                cfb = ole.CompoundFile(blob)
            except ole.OleError:
                if "vbaproject" in leaf:
                    report.family = "office_macro"
                    report.add("macro", 40, "Contient un projet de macros illisible")
                continue
            projects = ole.vba_projects(cfb)
            if projects:
                _vba(projects, report)
            _ole_objects(cfb, report)
        elif "/macrosheets/" in low and ext in ("xml", "bin") and "_rels" not in low:
            macro_sheets += 1
            strings.append(read(info, 4 * MB))
        elif ext == "rels":
            _relationships(read(info, 2 * MB), report)
        elif low in ("xl/workbook.xml", "xl/sharedstrings.xml", "xl/workbook.bin", "xl/sharedstrings.bin"):
            strings.append(read(info, 8 * MB))
        elif low.startswith("xl/externallinks/") and ext == "xml":
            body = read(info, MB)
            link = re.search(rb"<ddeLink[^>]*ddeService=\"([^\"]{1,60})\"[^>]*ddeTopic=\"([^\"]{1,300})\"", body, re.I)
            if link and link.group(1).lower() not in (b"excel",):
                report.add("dde", 80, f"Lance une commande par un lien DDE (« {_short((link.group(1) + b' ' + link.group(2)).decode('utf-8', 'replace'), 90)} »)")
        elif low.startswith("word/") and ext == "xml" and leaf.startswith(("document", "header", "footer", "footnotes", "endnotes", "comments")):
            body = read(info)
            fields = b"".join(re.findall(rb"<w:instrText[^>]{0,200}>([^<]{0,2000})<", body)) + b" " + b" ".join(re.findall(rb"w:instr=\"([^\"]{0,2000})\"", body))
            _dde(fields.decode("utf-8", "replace").replace("&quot;", '"'), report)
        elif ext not in _PLAIN_PARTS or low.startswith(("word/afchunk", "word/embeddings", "xl/embeddings", "ppt/embeddings")) and ext not in ("xml", "rels"):
            if ext == "bin" and ("printersettings" in low or low.startswith("xl/") and "/embeddings/" not in low and "/activex/" not in low):
                continue
            content = read(info)
            if content[:8] == ole.MAGIC or ft.kind_of(content, info.filename) != "unknown":
                report.child(info.filename.rsplit("/", 1)[-1], content)
    if macro_sheets:
        text = b"\n".join(strings)
        text = (text + text.replace(b"\0", b"")).decode("latin-1")
        report.family = "office_macro"
        report.add("xlm", 45, f"Contient {macro_sheets} feuille(s) de macros Excel 4.0")
        if re.search(r"(?i)auto_open", text):
            report.add("xlm_auto", 20, "Les macros Excel 4.0 se lancent à l'ouverture")
        calls = re.findall(r"(?i)\b(EXEC|CALL|REGISTER|URLDownloadToFile\w?|ShellExecute\w?|regsvr32|powershell|mshta|rundll32)\b", text)
        if calls:
            report.add("xlm_exec", 40, f"Les macros Excel 4.0 appellent {_words(calls)}")
    if kind.startswith("ooxml") and report.family == "office_macro" and ft.ext_of(name) in ("docx", "xlsx", "pptx", "doc", "xls", "ppt", "rtf"):
        report.add("macro_disguised", 25, f"Document à macros présenté comme un .{ft.ext_of(name)}")


def _relationships(body: bytes, report: Report) -> None:
    for found in _REL.finditer(body):
        attrs = dict(re.findall(r"(\w+)\s*=\s*[\"']([^\"']{0,2000})", found.group(1).decode("utf-8", "replace")))
        if attrs.get("TargetMode", "").lower() != "external":
            continue
        kind, target = attrs.get("Type", "").rsplit("/", 1)[-1].lower(), urllib.parse.unquote(attrs.get("Target", ""))
        # Un modèle ou un objet du disque de l'expéditeur (file:///C:\…) est courant et sans effet ici : seul le réseau compte.
        remote = re.match(r"(?i)https?:|ftp:|\\\\|//|file:(?://(?![/\\])|///(?:\\\\|//)|\\\\)|mhtml:|ms-\w+:|\w+script:", target)
        if not remote:
            continue
        if re.search(r"(?i)^mhtml:|!x-usc|ms-msdt:|ms-search:", target) or kind != "hyperlink" and "script:" in target.lower():
            report.add("remote_exploit", 95, f"Lien vers un gestionnaire de Windows détourné pour exécuter du code ({_short(target)})")
        elif kind == "attachedtemplate":
            report.add("remote_template", 70, f"Charge un modèle distant, qui peut contenir des macros ({_short(target)})")
        elif kind in ("oleobject", "frame", "subdocument", "afchunk", "control"):
            report.add("remote_object", 70, f"Charge un objet distant à l'ouverture ({_short(target)})")
        elif kind in ("externallink", "externallinkpath") and target.startswith(("\\\\", "//")):
            report.add("remote_link", 30, f"Se connecte à un partage réseau distant ({_short(target)})")


def _office_flat(data: bytes, report: Report) -> None:
    """Word 2003 XML, MHTML et ActiveMime : macros encodées en base64 dans le texte."""
    for found in re.finditer(rb"(?:QWN0aXZlTWltZ|0M8R4KGxGuE)[A-Za-z0-9+/=\s]{100,}", data[:32 * MB]):
        try:
            blob = base64.b64decode(re.sub(rb"[^A-Za-z0-9+/]", b"", found.group(0)) + b"===")
        except (ValueError, binascii.Error):
            continue
        _active_mime(blob, report)
    if b"ActiveMime" in data[:16]:
        _active_mime(data, report)
    fields = re.findall(r"(?i)instrText[^>]{0,100}>([^<]{0,500})|w:instr=\"([^\"]{0,500})\"", data[:MAX_TEXT].decode("utf-8", "replace"))
    _dde(" ".join(a + b for a, b in fields), report)


def _active_mime(blob: bytes, report: Report) -> None:
    if blob[:10] == b"ActiveMime":
        start = blob.find(b"\x78", 32, 200)
        blob = _inflate(blob[start:], 32 * MB) if start > 0 else b""
    if blob[:8] != ole.MAGIC:
        return
    try:
        cfb = ole.CompoundFile(blob)
    except ole.OleError:
        return
    projects = ole.vba_projects(cfb)
    if projects:
        _vba(projects, report)
    _ole_objects(cfb, report)


# --------------------------------------------------------------------------- RTF

_RTF_HEX = re.compile(rb"[0-9a-fA-F\s]+")
_RTF_WORD = re.compile(rb"\\(?:'[0-9a-fA-F]{2}|bin(\d{1,9}) ?|\*|[a-zA-Z]{1,40}-?\d{0,12} ?|.)", re.S)


def rtf_objects(data: bytes, limit: int = 30) -> list:
    """Contenu binaire des groupes \\objdata, malgré les procédés de brouillage (espaces, mots de contrôle, groupes vides)."""
    out, starts, steps = [], [m.end() for m in re.finditer(rb"\\objdata\b", data)][:limit + 1], 0
    for index, pos in enumerate(starts[:limit]):
        depth, digits = 0, bytearray()
        end = min(len(data), pos + 40 * MB, starts[index + 1] if index + 1 < len(starts) else len(data))
        while pos < end and steps < 400000:
            steps += 1
            clean = _RTF_HEX.match(data, pos, end)
            if clean:
                digits += clean.group(0)
                pos = clean.end()
                continue
            char = data[pos:pos + 1]
            if char == b"\\":
                word = _RTF_WORD.match(data, pos, end)
                if not word:
                    break
                pos = word.end()
                if word.group(1):
                    length = min(int(word.group(1)), len(data))
                    digits += binascii.hexlify(data[pos:pos + length])
                    pos += length
                continue
            if char == b"}" and depth == 0:
                break
            depth += {b"{": 1, b"}": -1}.get(char, 0)
            pos += 1
        raw = re.sub(rb"\s+", b"", bytes(digits))
        out.append(binascii.unhexlify(raw[: len(raw) // 2 * 2]))
    return out


def _rtf(data: bytes, report: Report) -> None:
    head = data.lstrip()[:8]
    if not re.match(rb"\{\\rtf\d?[\\\s{]", head):
        report.add("rtf_header", 20, "En-tête RTF anormal (procédé de contournement des antivirus)")
    if re.search(rb"\\objupdate\b", data):
        report.add("rtf_update", 30, "Un objet incorporé s'active tout seul à l'ouverture")
    template = re.search(rb"\\template[\s{]*([^}\\]{0,20}(?:https?|\\\\|\\u-?\d)[^}]{4,400})\}", data)
    if template:
        report.add("remote_template", 80, f"Charge un modèle depuis Internet ({_short(template.group(1).decode('latin-1'))})")
    for raw in rtf_objects(data):
        objects = ole.ole1_objects(raw)
        start = raw.find(ole.MAGIC)
        if start >= 0 and not any(ole.MAGIC in content[:8] for _, content in objects):
            objects.append(("", raw[start:]))
        for name, content in objects:
            low = name.lower()
            if low.startswith("equation") or low.startswith("0002ce02"):
                if content[:8] != ole.MAGIC and ole.equation_exploit(content):
                    report.add("equation_exploit", 100, "Exploite une faille de l'éditeur d'équations d'Office (CVE-2017-11882)")
                else:
                    report.add("equation", 60, "Objet de l'éditeur d'équations d'Office, composant visé par la faille CVE-2017-11882")
            elif low in ("ole2link", "htmlfile", "word.document.8link"):
                report.add("remote_object", 80, "Lien OLE qui charge un document distant (faille CVE-2017-0199)")
            if low == "package":
                inner, body = ole.ole10_native(struct.pack("<I", len(content)) + content)
                if body:
                    report.add("package", 25, f"Le document contient un fichier incorporé : {_short(inner)}")
                    report.child(inner, body)
            elif content[:8] == ole.MAGIC:
                try:
                    cfb = ole.CompoundFile(content)
                except ole.OleError:
                    continue
                _ole_objects(cfb, report)
                flat = b"".join(cfb.read(p, 65536) for p in cfb.streams if p.rsplit("/", 1)[-1].lower() in ("\x01ole", "ole"))
                url = re.search(r"https?://[^\s\x00]{4,300}", flat.replace(b"\0", b"").decode("latin-1"))
                if url:
                    report.add("remote_object", 80, f"Lien OLE qui charge un document distant ({_short(url.group(0))})")
                if cfb.top_names() and any(n.lower() in ("worddocument", "workbook") for n in cfb.top_names()):
                    report.child("document incorporé", content)
            elif content and ft.kind_of(content) not in ("unknown", "image", "text"):
                report.child(name or "objet incorporé", content)


# --------------------------------------------------------------------------- PDF

def _inflate(data: bytes, limit: int = 8 * MB) -> bytes:
    for wbits in (15, -15):
        try:
            engine = zlib.decompressobj(wbits)
            out = engine.decompress(data, limit)
            if out:
                return out
        except zlib.error:
            continue
    return b""


def _pdf_names(data: bytes) -> bytes:
    """Rétablit les noms codés en #xx (« /J#61vaScript » -> « /JavaScript »)."""
    return re.sub(rb"#([0-9a-fA-F]{2})", lambda m: bytes([int(m.group(1), 16)]), data)


def _pdf_decode(stream: bytes, header: bytes) -> bytes:
    names = re.findall(rb"/(FlateDecode|Fl|ASCIIHexDecode|AHx|ASCII85Decode|A85|LZWDecode|LZW|RunLengthDecode|RL|DCTDecode|JBIG2Decode|JPXDecode|CCITTFaxDecode)\b", header)
    for name in names[:5]:
        try:
            if name in (b"FlateDecode", b"Fl"):
                stream = _inflate(stream.lstrip(b"\r\n"))
            elif name in (b"ASCIIHexDecode", b"AHx"):
                digits = re.sub(rb"[^0-9a-fA-F]", b"", stream.split(b">")[0])
                stream = binascii.unhexlify(digits + b"0" * (len(digits) % 2))
            elif name in (b"ASCII85Decode", b"A85"):
                stream = base64.a85decode(re.sub(rb"\s", b"", stream).split(b"~>")[0].removeprefix(b"<~"))
            else:
                return b""
        except (ValueError, binascii.Error, struct.error):
            return b""
    return stream


_PDF_STREAM = re.compile(rb"stream\r?\n")


def pdf_streams(data: bytes, limit: int = 1500) -> list:
    """[(en-tête d'objet, début, fin)] des flux d'un PDF."""
    out, pos = [], 0
    while len(out) < limit:
        found = _PDF_STREAM.search(data, pos)
        if not found:
            break
        begin = max(pos, data.rfind(b"obj", max(0, found.start() - 4000), found.start()))
        header = _pdf_names(data[begin:found.start()])
        length = re.search(rb"/Length\s+(\d{1,9})(?!\s+\d+\s+R)", header)
        end = found.end() + int(length.group(1)) if length else -1
        if end < 0 or data[end:end + 20].lstrip()[:9] != b"endstream":
            end = data.find(b"endstream", found.end())
        if end < 0:                                         # flux jamais refermé : le reste du fichier en fait partie
            out.append((header, found.end(), len(data)))
            break
        out.append((header, found.end(), end))
        pos = end
    return out


def _pdf(data: bytes, report: Report) -> None:
    scripts, plain, outside, cursor, volume = [], [], [], 0, 60 * MB
    for header, start, end in pdf_streams(data):
        outside.append(data[cursor:start])
        stream, cursor = data[start:end], end
        embedded = b"/EmbeddedFile" in header
        if b"/Image" in header and not embedded:
            continue
        content = _pdf_decode(stream, header) if volume > 0 else b""
        volume -= len(content)
        if embedded:
            report.child("fichier incorporé", content or stream)
            continue
        if b"/ObjStm" in header or b"/XRef" not in header and (b"/JS" in content[:MB] or b"/URI" in content[:MB]):
            plain.append(content[:4 * MB])
        elif re.search(rb"(?i)\b(?:app|util|this)\.\w+\s*\(|\beval\s*\(|unescape\s*\(|function\s*\(|getField\s*\(", content[:200_000]) and b" Tf" not in content[:20000]:
            scripts.append(content[:MB])
    skeleton = b" ".join([*outside, data[cursor:]])         # le document sans ses flux : les octets compressés donneraient de faux mots-clés
    text = _pdf_names(skeleton[:20 * MB] + b"\n" + b"\n".join(plain)[:20 * MB])
    raw_names = set(re.findall(rb"/([A-Za-z]*#[0-9a-fA-F]{2}[A-Za-z#0-9]*)", skeleton[:5 * MB]))
    if any(re.match(rb"(JS|JavaScript|Launch|OpenAction|AA|EmbeddedFile)", _pdf_names(n)) for n in raw_names):
        report.add("pdf_hidden_names", 40, "Des mots-clés du PDF sont camouflés (codage #xx)")
    javascript = re.search(rb"/(?:JavaScript|JS)\b", text)
    launch = re.search(rb"/Launch\b", text)
    automatic = re.search(rb"/OpenAction\s*(?:<<|\d+\s+\d+\s+R)|/AA\s*<<", text)
    if javascript:
        report.family = "pdf_active"
        report.add("pdf_js", 25, "Contient du JavaScript")
        for found in re.finditer(rb"/JS\s*\(((?:[^()\\]|\\.|\([^()]{0,2000}\)){1,200000})\)", text, re.S):
            scripts.append(re.sub(rb"\\([()\\])", rb"\1", found.group(1)))
        for found in re.finditer(rb"/JS\s*<([0-9a-fA-F\s]{4,400000})>", text):
            digits = re.sub(rb"\s", b"", found.group(1))
            content = binascii.unhexlify(digits[: len(digits) // 2 * 2])
            scripts.append(content[2:].decode("utf-16-be", "replace").encode() if content[:2] == b"\xfe\xff" else content)
        code = b"\n".join(scripts)[:MAX_TEXT].decode("latin-1")
        if code:
            report.texts.append(("pdf-js", code.encode("latin-1")))
            # Les formulaires ordinaires utilisent util.printf, submitForm, getField… : seules les fonctions détournées comptent.
            risky = re.findall(r"(?i)Collab\.(?:collectEmailInfo|getIcon)|newplayer|spell\.customDictionaryOpen|unescape|\beval\b|fromCharCode|exportDataObject|importDataObject", code)
            if risky:
                report.add("pdf_js_risk", 40, f"Le JavaScript du PDF appelle {_words(risky)}")
            if re.search(r"(?i)launchURL|getURL\s*\(|openDoc", code):
                report.add("pdf_js_open", 15, "Le JavaScript du PDF ouvre une page ou un document")
            if _obfuscation(code):
                report.add("pdf_js_obfuscated", 25, f"Le JavaScript du PDF est obscurci ({_obfuscation(code)})")
        if automatic:
            report.add("pdf_auto", 15, "Le JavaScript peut s'exécuter dès l'ouverture")
    if launch:
        report.family = "pdf_active"
        command = b" ".join(re.findall(rb"/(?:F|P)\s*\(((?:[^()\\]|\\.){1,400})\)", text[max(0, launch.start() - 500):launch.start() + 2000], re.S))
        command = re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m.group(1), 8) & 255]), command).decode("latin-1")
        if not command or re.search(r"(?i)\.(?:exe|com|bat|cmd|scr|js|vbs|ps1|hta|lnk|msi)\b|\b(?:cmd|powershell|mshta|wscript|cscript|rundll32)\b|\\\\", command):
            report.add("pdf_launch", 80, f"Le PDF lance un programme ({_short(command) or 'cible masquée'})")
        else:
            report.add("pdf_launch", 25, f"Le PDF ouvre un autre fichier ({_short(command)})")
    if re.search(rb"/EmbeddedFiles?\b", text) and re.search(rb"/(?:Filespec|EF)\b", text):
        names = [n.decode("latin-1") for n in re.findall(rb"/U?F\s*\(([^)]{1,200})\)", text)]
        named = [_short(n) for n in names if "." in n]
        report.add("pdf_embedded", 10, f"Contient un fichier incorporé{f' ({_words(named, 3)})' if named else ''}")
        risky = [n for n in named if ft.EXT_FAMILY.get(ft.ext_of(n)) in (*ft.DANGEROUS, "office_macro", "html", "onenote")]
        if risky:
            report.family = "pdf_active"
            report.add("pdf_embedded_risk", 50, f"Le fichier incorporé au PDF est dangereux ({_words(risky, 3)})")
        elif not report.family and not re.search(rb"/AFRelationship\s*/(?:Data|Source|Alternative)", text):     # Factur-X : XML de facture, légitime
            report.family = "pdf_active"
        if named and report.children:
            report.children = [(named[min(i, len(named) - 1)], c) for i, (_, c) in enumerate(report.children)]
    if re.search(rb"/(?:GoToR|GoToE)\b[^>]{0,400}?\(\s*\\\\\\\\", text):
        report.add("pdf_unc", 60, "Le PDF se connecte à un partage réseau distant (vol d'empreinte de mot de passe)")
    if re.search(rb"/Encrypt\s+\d+\s+\d+\s+R|/Encrypt\s*<<", text):
        report.add("pdf_encrypted", 5, "PDF chiffré : une partie du contenu n'est pas visible")
    links = [u.decode("latin-1") for u in re.findall(rb"/URI\s*\(([^)]{4,1000})\)", text)]
    risky = [u for u in links if ft.EXT_FAMILY.get(ft.ext_of(urllib.parse.urlsplit(u[:900]).path if "[" not in u else "")) in (*ft.DANGEROUS, "archive")]
    if risky:
        report.add("pdf_link_file", 30, f"Le PDF renvoie vers le téléchargement d'un fichier ({_short(risky[0])})")


# --------------------------------------------------------------------------- raccourcis

def parse_lnk(data: bytes) -> dict:
    """Raccourci Windows [MS-SHLLINK] -> {"target", "arguments", "relative", "workdir", "icon", "name", "extra"}."""
    if len(data) < 76:
        raise ValueError("raccourci tronqué")
    flags = struct.unpack_from("<I", data, 20)[0]
    pos, info = 76, {"target": "", "arguments": "", "relative": "", "workdir": "", "icon": "", "name": "", "extra": 0}
    if flags & 1:                                           # LinkTargetIDList
        size = struct.unpack_from("<H", data, pos)[0]
        blob = data[pos + 2:pos + 2 + size]
        info["target"] = _idlist_path(blob)
        pos += 2 + size
    if flags & 2 and pos + 28 <= len(data):                 # LinkInfo
        size, header, present, _, local, _, _ = struct.unpack_from("<7I", data, pos)
        if present & 1 and header >= 28 and local < size:
            end = data.find(b"\0", pos + local, pos + size)
            info["target"] = data[pos + local:end if end >= 0 else pos + size].decode("cp1252", "replace") or info["target"]
        pos += max(size, 4)
    wide = bool(flags & 0x80)
    for bit, key in ((4, "name"), (8, "relative"), (16, "workdir"), (32, "arguments"), (64, "icon")):
        if flags & bit and pos + 2 <= len(data):
            count = struct.unpack_from("<H", data, pos)[0]
            size = count * (2 if wide else 1)
            info[key] = data[pos + 2:pos + 2 + size].decode("utf-16-le" if wide else "cp1252", "replace")
            pos += 2 + size
    while pos + 8 <= len(data):                             # ExtraData
        size, ident = struct.unpack_from("<II", data, pos)
        if size < 8 or pos + size > len(data):
            pos += 4 if size < 4 else 0
            break
        if ident == 0xA0000001 and size >= 0x314:
            info["target"] = data[pos + 268:pos + 268 + 520].decode("utf-16-le", "replace").split("\0")[0] or info["target"]
        pos += size
    info["extra"] = max(0, len(data) - pos)
    return info


def _idlist_path(blob: bytes) -> str:
    """Noms lisibles d'une liste d'éléments du shell (suffisant pour montrer la cible)."""
    parts, pos = [], 0
    while pos + 2 <= len(blob) and len(parts) < 40:
        size = struct.unpack_from("<H", blob, pos)[0]
        if size < 3:
            break
        item = blob[pos + 2:pos + size]
        if item[:1] == b"\x2f":
            parts.append(item[1:4].decode("latin-1").rstrip("\0\\"))
        elif item[0] & 0x70 == 0x30:
            names = re.findall(rb"(?:[\x20-\x7e]\0){3,}", item[12:])
            parts.append(names[0].decode("utf-16-le") if names else item[12:].split(b"\0")[0].decode("cp1252", "replace"))
        pos += size
    return "\\".join(p for p in parts if p)


def _lnk(data: bytes, report: Report) -> None:
    try:
        info = parse_lnk(data)
    except (ValueError, struct.error):
        report.add("lnk", 40, "Raccourci Windows illisible")
        return
    arguments = re.sub(r"\s+", " ", info["arguments"]).strip()
    target = info["target"] or info["relative"]
    command = f"{target} {arguments}".strip()
    report.add("lnk", 30, f"Raccourci Windows vers {_short(command, 200) or 'une cible masquée'}")
    report.texts.append(("lnk", command.encode("utf-8", "replace")))
    if re.search(r"(?i)(?:^|[\\/])(cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|msiexec|conhost|forfiles|certutil|curl|ssh|explorer)(?:\.exe)?$", target.strip()) and arguments:
        report.add("command", 40, f"Le raccourci lance {_short(target.rsplit(chr(92), 1)[-1])} avec une commande cachée")
    command_points(command, report, "Le raccourci")
    if len(info["arguments"]) - len(arguments) > 60:
        report.add("lnk_padding", 40, "La commande est repoussée hors de vue par des espaces")
    if re.match(r"\\\\|//", target) or re.search(r"(?i)\\\\[\w.-]+(?:@(?:ssl|\d+))?\\", arguments):
        report.add("lnk_remote", 40, "Le raccourci lance un fichier situé sur un serveur distant")
    if info["extra"] > 2048 or len(data) > 300_000:
        report.add("lnk_payload", 35, f"Des données ({max(info['extra'], len(data)) // 1024} Ko) sont cachées dans le raccourci")
        report.texts.append(("script", data[-MAX_TEXT:]))


def _url_file(data: bytes, report: Report) -> None:
    text = ft.as_text(data, 200_000)
    target = re.search(r"(?im)^[ \t]*(?:URL|BASEURL|IconFile|Command|full address:s|<url>|<string>)\s*[=:>]?\s*(.+)$", text)
    where = _short(target.group(1), 160) if target else ""
    report.add("url_shortcut", 20, f"Raccourci vers {where or 'une adresse masquée'}")
    if re.search(r"(?im)^[ \t]*URL\s*=\s*(?:file:|\\\\|mhtml:|ms-|search-ms:|javascript:|\w+script:)", text) or re.search(r"(?i)<url>\s*(?:file:|\\\\)|<simplelocation>", text):
        report.add("url_exec", 70, "Le raccourci ouvre un fichier d'un serveur distant sans avertissement de Windows")
    elif re.search(r"(?im)^[ \t]*(?:IconFile|WorkingDirectory)\s*=\s*(?:file:(?://)?)?(?:\\\\|//)(?!localhost)", text):
        report.add("url_leak", 60, "Le raccourci envoie l'empreinte du mot de passe Windows à un serveur distant")
    if "full address:s:" in text.lower():
        report.add("rdp", 40, "Fichier de connexion à un bureau distant")
        if re.search(r"(?im)^(?:drivestoredirect:s:\S|redirectclipboard:i:1|remoteapplicationmode:i:1)", text):
            report.add("rdp_share", 40, "La connexion partage les disques ou le presse-papiers du poste avec le serveur distant")


# --------------------------------------------------------------------------- HTML et SVG

_B64 = re.compile(r"[\"'`(,]([A-Za-z0-9+/]{160,}={0,2})[\"'`),]")
_DATA_URI = re.compile(r"data:([\w.+/-]{0,80})(?:;[\w=-]{0,40})*;base64,([A-Za-z0-9+/=%]{40,})", re.I)


def _unescape_js(text: str) -> str:
    """Textes cachés d'une page : unescape(), decodeURIComponent(), \\xNN, String.fromCharCode()."""
    out = []
    for found in re.finditer(r"(?:unescape|decodeURI(?:Component)?)\s*\(\s*[\"'`]([^\"'`]{20,2000000})[\"'`]", text):
        out.append(urllib.parse.unquote(re.sub(r"%u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), found.group(1)), errors="replace"))
    for found in re.finditer(r"[\"'`]((?:[^\"'`\\\n]{0,40}\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4})){20,20000}[^\"'`]{0,2000})[\"'`]", text):
        out.append(re.sub(r"\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1) or m.group(2), 16)), found.group(1)))
    for found in re.finditer(r"fromCharCode\s*\(\s*((?:\d{1,5}\s*,\s*){10,200000}\d{1,5})\s*\)", text):
        out.append("".join(chr(min(int(n), 0xFFFF)) for n in found.group(1).split(",")))
    return "\n".join(out)[:MAX_TEXT]


def _html(data: bytes, kind: str, name: str, report: Report, depth: int = 0) -> None:
    text = ft.as_text(data, MAX_TEXT)
    joined = re.sub(r"[\"']\s*\+\s*[\"']", "", text)
    low = joined.lower()
    has_script = "<script" in low or re.search(r"\bon(?:load|error|click|mouseover|begin|focus|pageshow)\s*=", low) is not None
    decoded = [_unescape_js(joined)]
    payloads = []
    candidates = [(m.group(1), m.group(2)) for m in _DATA_URI.finditer(joined)] + [("", m.group(1)) for m in _B64.finditer(joined)]
    for mime, blob in candidates[:60]:
        try:
            content = base64.b64decode(re.sub(r"[^A-Za-z0-9+/]", "", urllib.parse.unquote(blob)) + "===")
        except (ValueError, binascii.Error):
            continue
        found_kind = ft.kind_of(content)
        family = ft.KIND_FAMILY[found_kind]
        if family in (*ft.DANGEROUS, "archive", "archive_encrypted", "onenote", "office", "office_macro") or found_kind == "pdf" and "createobjecturl" in low:
            payloads.append((found_kind, content))
        elif family == "html" or (found_kind in ("text", "script") and re.search(rb"(?i)<script|<form|location|document\.|https?://", content[:200_000])):
            decoded.append(ft.as_text(content, MAX_TEXT))
    delivery = [k for k, needle in (("Blob", r"new\s+(?:blob|file)\s*\("), ("createObjectURL", r"createobjecturl"), ("msSaveOrOpenBlob", r"mssaveoropenblob"),
                                    ("download", r"\.download\s*=|\sdownload\s*="), ("clic automatique", r"\.click\s*\(\s*\)"), ("Uint8Array", r"uint8array")) if re.search(needle, low)]
    for found_kind, content in payloads[:10]:
        report.child(f"fichier caché dans la page.{ {'pe': 'exe', 'zip': 'zip', 'iso': 'iso', 'lnk': 'lnk'}.get(found_kind, 'bin') }", content)
    if payloads:
        label = _words(ft.FAMILIES[ft.KIND_FAMILY[k]][0].lower() for k, _ in payloads)
        report.add("html_smuggling", 90 if delivery else 60, f"La page cache un fichier ({label}) et le reconstitue sur le poste (« HTML smuggling »)")
    elif has_script and len(delivery) >= 3 and ("atob(" in low or "fromcharcode" in low or "uint8array" in low):
        report.add("html_smuggling", 65, f"La page fabrique un fichier à télécharger sur le poste ({_words(delivery)})")
    everything = low + "\n" + "\n".join(decoded).lower()
    hidden = "\n".join(decoded).strip()
    if hidden:
        report.texts.append(("html", hidden.encode("utf-8", "replace")))
        if "<" in hidden and re.search(r"(?i)<(?:form|script|input|iframe|html)", hidden):
            report.add("html_hidden", 30, "La page écrit une partie de son contenu à partir d'un texte encodé")
    password = re.search(r"type\s*=\s*[\\\"']*password", everything)
    exfil = re.search(r"<form[^>]{0,400}?action\s*=\s*[\\\"']*(https?://[^\s\"'>\\]{4,300})", everything) or \
        re.search(r"(?:fetch|\.open|\$\.(?:ajax|post)|sendbeacon)\s*\([^)]{0,300}(https?://[^\s\"'\\)]{4,300})", everything) or \
        re.search(r"(https?://api\.telegram\.org/bot[^\s\"'\\]{0,200})", everything) or re.search(r"url\s*:\s*[\\\"']+(https?://[^\s\"'\\]{4,300})", everything)
    if password and exfil:
        report.add("credential_form", 85, f"Faux formulaire de connexion qui envoie le mot de passe à {_short(exfil.group(1), 100)}")
    elif password:
        report.add("credential_field", 50, "La page demande un mot de passe")
    if re.search(r"(?i)api\.telegram\.org/bot", everything):
        report.add("telegram", 40, "La page envoie des données à un robot Telegram")
    redirect = re.search(r"<meta[^>]{0,200}http-equiv\s*=\s*[\"']?refresh[^>]{0,200}url\s*=\s*[\"']?((?:https?:)?//[^\s\"'>]{4,300})", everything) or \
        re.search(r"(?:window\.|document\.|top\.|self\.)?location(?:\.href|\.replace\s*\(|\.assign\s*\()?\s*[=(]\s*[\"'`]((?:https?:)?//[^\s\"'`]{4,300})", everything)
    if redirect and depth == 0:
        report.add("html_redirect", 45, f"La page redirige aussitôt vers {_short(redirect.group(1), 100)}")
    reason = _obfuscation(joined) if has_script else ""
    if reason:
        report.add("html_obfuscated", 25, f"Le script de la page est obscurci ({reason})")
    if kind == "svg":
        if has_script or "javascript:" in low:
            report.add("svg_script", 60, "L'image SVG contient un script")
            if re.search(r"location|atob\s*\(|eval\s*\(|fetch\s*\(|window\.open|fromcharcode|document\.write|import\s*\(|\.src\s*=", low):
                report.add("svg_active", 30, "Le script de l'image ouvre une page ou décode du contenu caché")
        if "<foreignobject" in low and re.search(r"<(?:iframe|embed|form|input|body)", low):
            report.add("svg_foreign", 50, "L'image SVG affiche une page web ou un formulaire")
    if kind == "mhtml":
        _office_flat(data, report)
    if kind == "hta" or "<hta:application" in low or re.search(r"language\s*=\s*[\"']?(?:vbscript|jscript)", low):
        report.family = "script"
        report.add("hta", 40, "Application HTML (HTA) : s'exécute avec les droits de l'utilisateur")
        _script(data, "script", name, report)


# --------------------------------------------------------------------------- autres formats

def _pe(data: bytes, report: Report) -> None:
    packers = {b"UPX0": "UPX", b"UPX1": "UPX", b".aspack": "ASPack", b".MPRESS1": "MPRESS", b"PEC2": "PECompact", b".themida": "Themida", b".vmp0": "VMProtect", b".enigma1": "Enigma"}
    head = data[:4096]
    found = [label for mark, label in packers.items() if mark in head]
    if found:
        report.add("packed", 30, f"Programme compressé ou protégé ({_words(found)})")
    if b"AutoIt" in data[:20 * MB] or b"AU3!EA06" in data:
        report.add("autoit", 30, "Programme fabriqué avec AutoIt, souvent employé pour cacher un logiciel malveillant")


def _odf(data: bytes, report: Report) -> None:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()[:3000]
            basic = [n for n in names if n.lower().startswith(("basic/", "scripts/")) and n.lower().endswith((".xml", ".py", ".js", ".bsh"))
                     and not n.lower().endswith(("script-lc.xml", "script-lb.xml"))]
            code = "\n".join(zf.open(n).read(MB).decode("utf-8", "replace") for n in basic[:30])
            content = b"".join(zf.open(n).read(8 * MB) for n in ("content.xml", "settings.xml") if n in names)
            objects = [(n, zf.open(n).read(16 * MB)) for n in names if n.startswith("Object ") and "/" not in n][:20]
    except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError, EOFError, ValueError, KeyError, zlib.error):
        report.add("damaged", 20, "Document abîmé ou volontairement déformé")
        return
    if basic:
        report.family = "office_macro"
        report.add("macro", 10, f"Contient des macros LibreOffice ({len(basic)} module(s))")
        report.texts.append(("vba", code.encode("utf-8", "replace")))
        if b"vnd.sun.star.script:" in content:
            report.add("macro_auto", 20, "Une macro est liée à un événement du document (ouverture, clic…)")
        if re.search(r"(?i)\bshell\s*\(|subprocess|os\.system|CreateUnoService\s*\(\s*.com\.sun\.star\.system\.SystemShellExecute", code.replace("&quot;", '"')):
            report.add("macro_exec", 50, "Une macro lance un programme")
    dde = re.search(rb"office:dde-application=\"([^\"]{1,60})\"", content)
    if dde and dde.group(1).lower() not in (b"soffice", b"excel"):
        report.add("dde", 80, f"Lance une commande par un lien DDE ({_short(dde.group(1).decode('utf-8', 'replace'))})")
    for name, blob in objects:
        report.child(name, blob)


def _text(data: bytes, name: str, report: Report) -> None:
    text = ft.as_text(data, MAX_TEXT)
    if ft.ext_of(name) in ("csv", "tsv", "txt", ""):
        found = re.search(r"(?m)(?:^|[,;\t\"])[ \t]{0,10}[=+\-@]\s{0,10}[\w.()+\-*/\"& ]{0,60}\|\s*'?[^'\n]{1,300}'?\s*!\s*\w", text)
        if found:
            report.add("dde", 80, f"Une cellule lance une commande à l'ouverture dans un tableur (« {_short(found.group(0), 90)} »)")


def examine(data: bytes, kind: str, name: str = "") -> Report:
    report = Report()
    try:
        if kind.startswith("ooxml") or kind == "xps":
            _office_xml(data, kind, name, report)
        elif kind.startswith("ole"):
            _office_ole(data, kind, report)
        elif kind == "office-xml":
            _office_flat(data, report)
        elif kind == "rtf":
            _rtf(data, report)
        elif kind == "odf":
            _odf(data, report)
        elif kind == "pdf":
            _pdf(data, report)
        elif kind == "lnk":
            _lnk(data, report)
        elif kind in ("url", "xml-shortcut"):
            _url_file(data, report)
        elif kind in ("html", "svg", "mhtml", "hta"):
            _html(data, kind, name, report)
        elif kind in ("script", "script-encoded", "slk"):
            _script(data, kind, name, report)
        elif kind in ("pe", "dos"):
            _pe(data, report)
        elif kind in ("text", "xml"):
            if b"ActiveMime" in data[:16]:
                _office_flat(data, report)
            _text(data, name, report)
        elif kind == "unknown" and b"ActiveMime" in data[:16]:
            _office_flat(data, report)
    except MemoryError:
        raise
    except Exception as exc:                                # noqa: BLE001 - un fichier piégé ne doit pas empêcher l'analyse des autres
        report.add("damaged", 20, f"Fichier au format anormal ({type(exc).__name__})")
    return report
