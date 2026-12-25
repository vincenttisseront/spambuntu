"""Nature réelle d'un fichier reçu en pièce jointe : signature du contenu d'abord, extension ensuite.

`identify(data, name)` -> (kind, family). `kind` est le format précis (« ooxml-word », « pe », « rar »…), `family` la
famille sur laquelle porte la politique de l'administrateur (voir FAMILIES). `name_tricks(name)` relève les noms trompeurs.
Règle en cas de désaccord : ce qui est dangereux l'emporte, que le danger vienne du contenu ou de l'extension (c'est
l'extension qui décide du programme lancé par Windows).
"""
from __future__ import annotations

import io
import re
import unicodedata
import zipfile

import spambuntu_ole as ole

# Familles, dans l'ordre d'affichage : (libellé, précision)
FAMILIES = {
    "executable": ("Programmes", "exe, dll, scr, msi, jar, apk, compléments Excel xll…"),
    "script": ("Scripts", "js, vbs, hta, ps1, bat, cmd, wsf, reg, chm, sh, py…"),
    "shortcut": ("Raccourcis", "lnk, url, scf, library-ms, search-ms, rdp…"),
    "disk_image": ("Images disque", "iso, img, vhd, vhdx, vmdk, dmg, wim…"),
    "office_macro": ("Documents Office avec macros", "VBA ou Excel 4.0, quelle que soit l'extension"),
    "office": ("Documents Office sans macro", "docx, xlsx, pptx, doc, xls, odt, rtf…"),
    "pdf_active": ("PDF actifs", "JavaScript, lancement de programme ou fichier incorporé"),
    "pdf": ("PDF ordinaires", "sans contenu actif"),
    "archive": ("Archives ouvertes et contrôlées", "zip, 7z, rar, tar, gz, cab… : leur contenu suit aussi cette politique"),
    "archive_encrypted": ("Archives et documents chiffrés", "aucun mot de passe trouvé dans le message : contenu invisible"),
    "archive_unreadable": ("Archives impossibles à contrôler", "trop imbriquées, trop volumineuses (bombe) ou abîmées"),
    "html": ("Pages HTML et images SVG", "peuvent contenir un script ou un faux formulaire"),
    "onenote": ("Blocs-notes OneNote", "peuvent cacher un fichier derrière un bouton"),
    "message": ("Messages joints", "eml, msg : leurs pièces jointes suivent aussi cette politique"),
    "media": ("Images, son et vidéo", "jpg, png, mp3, mp4…"),
    "text": ("Texte et données", "txt, csv, ics, vcf, xml, json…"),
    "unknown": ("Type inconnu", "ni le contenu ni l'extension ne sont reconnus"),
}

_EXTENSIONS = {
    "executable": "exe com scr pif cpl dll ocx sys drv msi msp mst msix msixbundle appx appxbundle appinstaller application jar apk ipa "
                  "deb rpm elf run dylib so gadget xll wll air bin.exe diagcab mde accde",
    "script": "js jse mjs vbs vbe vb wsf wsh wsc ws sct hta ps1 psm1 psd1 ps1xml ps2 psc1 bat cmd btm sh bash csh ksh zsh command py pyw pyc pyz pl rb "
              "php asp aspx jsp tcl ahk au3 reg inf chm hlp msc iqy slk ade adp",
    "shortcut": "lnk url scf library-ms search-ms searchconnector-ms settingcontent-ms rdp website webloc inetloc desktop theme themepack",
    "disk_image": "iso img vhd vhdx vmdk vdi qcow2 udf dmg wim swm esd toast nrg",
    "office_macro": "docm dotm xlsm xltm xlam xla xlm pptm potm ppsm ppam sldm accdb mdb accda mda",
    "office": "doc docx dot dotx xls xlsx xlsb xlt xltx ppt pptx pps ppsx pot potx rtf odt ods odp odg ott ots otp pub vsd vsdx mpp wps wri hwp pages numbers key xps",
    "pdf": "pdf fdf xfdf",
    "archive": "zip zipx rar 7z tar gz tgz bz2 tbz tbz2 xz txz lzma zst cab arj lzh lha ace z cpio xar jxl.zip epub kmz",
    "html": "html htm xhtml shtml xht mht mhtml svg svgz",
    "onenote": "one onepkg onetoc2",
    "message": "eml msg oft tnef",
    "media": "jpg jpeg jfif png gif bmp tif tiff webp ico heic heif avif psd emf wmf ai eps mp3 mp4 m4a m4v wav avi mov mkv mpg mpeg wma wmv ogg oga ogv opus flac aac amr 3gp webm",
    "text": "txt csv tsv log md json xml yaml yml ics ical vcf vcard ini conf asc sig p7s p7m p7c cer crt pem gpx kml dxf sql bib tex srt nfo",
}
EXT_FAMILY = {ext: family for family, exts in _EXTENSIONS.items() for ext in exts.split()}
DANGEROUS = ("executable", "script", "shortcut", "disk_image")
_DOCUMENT_EXT = {e for f in ("office", "office_macro", "pdf", "media", "text", "html") for e in _EXTENSIONS[f].split()}

KIND_FAMILY = {
    "pe": "executable", "dos": "executable", "elf": "executable", "macho": "executable", "java-class": "executable", "dex": "executable", "jar": "executable",
    "apk": "executable", "msix": "executable", "msi": "executable", "deb": "executable", "rpm": "executable",
    "script": "script", "script-encoded": "script", "chm": "script", "hta": "script", "slk": "script",
    "lnk": "shortcut", "url": "shortcut", "xml-shortcut": "shortcut",
    "iso": "disk_image", "udf": "disk_image", "vhd": "disk_image", "vhdx": "disk_image", "vmdk": "disk_image", "qcow": "disk_image", "vdi": "disk_image",
    "wim": "disk_image", "dmg": "disk_image", "fs-image": "disk_image", "squashfs": "disk_image",
    "ooxml-word": "office", "ooxml-excel": "office", "ooxml-powerpoint": "office", "ooxml-other": "office", "ole-word": "office", "ole-excel": "office",
    "ole-powerpoint": "office", "ole": "office", "rtf": "office", "odf": "office", "office-xml": "office", "xps": "office", "access": "office_macro",
    "office-encrypted": "archive_encrypted",
    "pdf": "pdf", "html": "html", "svg": "html", "mhtml": "html", "onenote": "onenote",
    "zip": "archive", "rar": "archive", "7z": "archive", "tar": "archive", "gzip": "archive", "bzip2": "archive", "xz": "archive", "zstd": "archive", "lzma": "archive",
    "cab": "archive", "arj": "archive", "lzh": "archive", "ace": "archive", "z": "archive", "cpio": "archive", "xar": "archive", "epub": "archive",
    "msg": "message", "eml": "message", "tnef": "message",
    "image": "media", "audio": "media", "video": "media", "font": "media",
    "text": "text", "xml": "text", "crypto": "text", "unknown": "unknown",
}
# Formats ouverts par 7-Zip (les autres conteneurs ont leur propre lecteur, voir spambuntu_unpack)
SEVENZIP_KINDS = {"zip", "rar", "7z", "tar", "gzip", "bzip2", "xz", "lzma", "cab", "arj", "lzh", "z", "cpio", "xar", "iso", "udf", "vhd", "vhdx", "vmdk", "qcow",
                  "vdi", "wim", "dmg", "fs-image", "squashfs", "chm", "epub", "deb"}

_MAGIC = (  # (décalage, octets, format)
    (0, b"\x7fELF", "elf"), (0, b"\xcf\xfa\xed\xfe", "macho"), (0, b"\xce\xfa\xed\xfe", "macho"), (0, b"\xfe\xed\xfa\xcf", "macho"), (0, b"dex\n03", "dex"),
    (0, b"L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F", "lnk"),
    (0, b"Rar!\x1a\x07", "rar"), (0, b"7z\xbc\xaf\x27\x1c", "7z"), (0, b"\x1f\x8b\x08", "gzip"), (0, b"BZh", "bzip2"), (0, b"\xfd7zXZ\x00", "xz"),
    (0, b"\x28\xb5\x2f\xfd", "zstd"), (0, b"MSCF\x00\x00\x00\x00", "cab"), (0, b"\x60\xea", "arj"), (0, b"\x1f\x9d", "z"), (7, b"**ACE**", "ace"),
    (257, b"ustar", "tar"), (0, b"xar!", "xar"), (0, b"070701", "cpio"), (0, b"070707", "cpio"), (0, b"!<arch>\ndebian-binary", "deb"), (0, b"\xed\xab\xee\xdb", "rpm"),
    (0x8001, b"CD001", "iso"), (0x8001, b"BEA01", "udf"), (0, b"conectix", "vhd"), (0, b"vhdxfile", "vhdx"), (0, b"KDMV", "vmdk"), (0, b"QFI\xfb", "qcow"),
    (64, b"\x7f\x10\xda\xbe", "vdi"), (0, b"MSWIM\x00\x00\x00", "wim"), (0, b"hsqs", "squashfs"), (3, b"NTFS    ", "fs-image"), (54, b"FAT1", "fs-image"),
    (82, b"FAT32", "fs-image"), (0, b"EFI PART", "fs-image"), (512, b"EFI PART", "fs-image"),
    (0, b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3", "onenote"), (0, b"\xa1\x2f\xff\x43\xd9\xef\x76\x4c\x9e\xe2\x10\xea\x57\x22\x76\x5f", "onenote"),
    (0, b"ITSF\x03\x00\x00\x00", "chm"), (0, b"\x78\x9f\x3e\x22", "tnef"), (0, b"\x00\x01\x00\x00Standard ACE DB", "access"), (0, b"\x00\x01\x00\x00Standard Jet DB", "access"),
    (0, b"#@~^", "script-encoded"),
    (0, b"\xff\xd8\xff", "image"), (0, b"\x89PNG\r\n\x1a\n", "image"), (0, b"GIF8", "image"), (0, b"II*\x00", "image"), (0, b"MM\x00*", "image"), (0, b"8BPS", "image"),
    (0, b"\x00\x00\x01\x00", "image"), (40, b" EMF", "image"), (0, b"\xd7\xcd\xc6\x9a", "image"), (0, b"%!PS", "image"),
    (0, b"ID3", "audio"), (0, b"OggS", "audio"), (0, b"fLaC", "audio"), (0, b"#!AMR", "audio"), (4, b"ftyp", "video"), (0, b"\x1aE\xdf\xa3", "video"),
    (0, b"\x30\x26\xb2\x75\x8e\x66\xcf\x11", "video"), (0, b"wOF2", "font"), (0, b"wOFF", "font"), (0, b"OTTO", "font"),
)
_TEXTUAL = ("script", "hta", "url", "xml-shortcut", "html", "svg", "mhtml", "office-xml")
_HTML_START = (b"<html", b"<!doctype html", b"<head", b"<body", b"<script", b"<title", b"<meta", b"<iframe", b"<table", b"<div", b"<form", b"<center", b"<style", b"<a ", b"<p>")
_CONTROL = bytes(set(range(9)) | {11, 12} | set(range(14, 27)) | set(range(28, 32)))


def ext_of(name: str) -> str:
    """Dernière extension, en minuscules, telle que Windows la comprend (espaces et points finaux ignorés)."""
    base = re.split(r"[\\/]", name or "")[-1].rstrip(" .\u00a0").lower()
    return base.rpartition(".")[2].strip() if "." in base else ""


def clean_name(name: str, limit: int = 120) -> str:
    """Nom affichable : ni caractère de contrôle, ni marque de sens d'écriture (rendue visible)."""
    out = []
    for char in (name or "")[: limit * 2]:
        if char in _BIDI:
            out.append("[RTL]")
        elif unicodedata.category(char) in ("Cc", "Cf", "Cs", "Co", "Zl", "Zp"):
            continue
        else:
            out.append(char)
    return re.sub(r"\s+", " ", "".join(out)).strip()[:limit]


_BIDI = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"


def name_tricks(name: str) -> list:
    """Procédés trompeurs du nom : [(code, explication)]. Codes : rtlo, double_extension."""
    out = []
    if any(c in name for c in _BIDI):
        out.append(("rtlo", "Le nom contient un caractère invisible qui inverse le sens de lecture pour cacher la vraie extension"))
    base = re.split(r"[\\/]", name or "")[-1].lower()
    chain = [part.strip() for part in base.rstrip(" .\u00a0").split(".")]
    if len(chain) >= 3 and EXT_FAMILY.get(chain[-1]) in DANGEROUS and chain[-2] in _DOCUMENT_EXT:
        out.append(("double_extension", f"Double extension : le fichier se présente comme un .{chain[-2]} mais c'est un .{chain[-1]}"))
    elif re.search(r"[ \u00a0\u2000-\u200b\u3000]{6,}\.\w{2,12}$", base) and EXT_FAMILY.get(chain[-1]) in DANGEROUS:
        out.append(("double_extension", f"La vraie extension (.{chain[-1]}) est repoussée hors de vue par des espaces"))
    return out


def as_text(data: bytes, limit: int = 4_000_000) -> str:
    """Texte d'un fichier d'encodage inconnu (UTF-16 reconnu avec ou sans marque)."""
    head = data[:limit]
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return head.decode("utf-16", "replace")
    sample = head[:400]
    if len(sample) >= 8:
        if sample[1::2].count(0) > len(sample) // 2 * 0.7 and sample[::2].count(0) == 0:
            return head.decode("utf-16-le", "replace")
        if sample[::2].count(0) > len(sample) // 2 * 0.7 and sample[1::2].count(0) == 0:
            return head.decode("utf-16-be", "replace")
    if head[:3] == b"\xef\xbb\xbf":
        head = head[3:]
    try:
        return head.decode("utf-8")
    except UnicodeDecodeError:
        return head.decode("latin-1")


def looks_textual(data: bytes) -> bool:
    sample = data[:4096]
    if not sample:
        return False
    if sample[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return True
    return len(sample.translate(None, _CONTROL)) >= len(sample) * 0.99 and b"\x00" not in sample


def _zip_kind(data: bytes, ext: str) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()[:5000]
            mimetype = zf.read("mimetype")[:100] if names[:1] == ["mimetype"] and zf.getinfo("mimetype").file_size < 200 else b""
    except (zipfile.BadZipFile, OSError, ValueError, KeyError, RuntimeError, NotImplementedError, EOFError, IndexError):
        return "zip"
    low = {n.replace("\\", "/").lower().lstrip("/") for n in names}
    if b"opendocument" in mimetype:
        return "odf"
    if b"epub" in mimetype:
        return "epub"
    if "[content_types].xml" in low:
        for prefix, kind in (("word/", "ooxml-word"), ("xl/", "ooxml-excel"), ("ppt/", "ooxml-powerpoint"), ("documents/", "xps"), ("visio/", "ooxml-other")):
            if any(n.startswith(prefix) for n in low):
                return kind
        if "appxmanifest.xml" in low or "appxmetadata/appxbundlemanifest.xml" in low:
            return "msix"
        return "ooxml-other" if EXT_FAMILY.get(ext) in ("office", "office_macro") else "zip"
    if "androidmanifest.xml" in low:
        return "apk"
    if "meta-inf/manifest.mf" in low and (ext == "jar" or any(n.endswith(".class") for n in low)):
        return "jar"
    return "zip"


def _ole_kind(data: bytes) -> str:
    try:
        cfb = ole.CompoundFile(data)
    except ole.OleError:
        return "ole"
    top = {name.lower() for name in cfb.top_names()}
    if "encryptedpackage" in top:
        return "office-encrypted"
    if "__properties_version1.0" in top or any(n.startswith("__substg1.0_") for n in top):
        return "msg"
    if cfb.root_clsid.startswith("000c108") or any("\u3800" <= name[:1] <= "\u4840" for name in top):
        return "msi"
    for stream, kind in (("worddocument", "ole-word"), ("workbook", "ole-excel"), ("book", "ole-excel"), ("powerpoint document", "ole-powerpoint")):
        if stream in top:
            return kind
    return "ole"


def _text_kind(data: bytes, ext: str) -> str:
    text = as_text(data, 65536)
    start = text.lstrip("\ufeff \t\r\n\x0c").lower()
    raw = start[:4000].encode("utf-8", "replace")
    if start.startswith("[internetshortcut]") or "\n[internetshortcut]" in start[:2000]:
        return "url"
    if re.match(r"(mime-version|content-type|from|subject|date|x-[\w-]+): ", start) and "mime-version:" in start[:4000] and "boundary=" in start[:8000] \
            and ("text/html" in start or "multipart/related" in start) and ext not in ("eml",) and "received:" not in start[:4000]:
        return "mhtml"
    if ext == "eml" or re.match(r"(return-path|received|delivered-to|mime-version|from|message-id|date|subject|to|x-[\w-]+):[ \t]", start) and \
            re.search(r"^(received|from|subject|message-id):", start[:8000], re.M) and re.search(r"^(date|to|mime-version|message-id):", start[:8000], re.M):
        return "eml"
    if "<svg" in start[:3000] and "<html" not in start[:1000]:
        return "svg"
    if "mso-application" in start[:1500] or "<w:worddocument" in start[:4000] or "<pkg:package" in start[:4000]:
        return "office-xml"
    if "<searchconnectordescription" in start[:3000] or "<librarydescription" in start[:3000] or "<pcsettings" in start[:3000]:
        return "xml-shortcut"
    if "<hta:application" in start or ext == "hta":
        return "hta"
    if raw.startswith(_HTML_START) or "<html" in start[:3000]:
        return "script" if EXT_FAMILY.get(ext) == "script" else "html"
    if start.startswith(("<job", "<package", "<scriptlet", "<component")) and "script" in start:
        return "script"
    if start.startswith("#!") or start.startswith("windows registry editor version") or start.startswith("regedit4"):
        return "script"
    if re.match(r"id;p\w", start) and "\nc;" in start.replace("\r", "\n"):
        return "slk"
    if start.startswith("-----begin "):
        return "crypto"
    family = EXT_FAMILY.get(ext)
    if family == "script":
        return "script"
    if family == "html":
        return "svg" if ext == "svg" else ("mhtml" if ext in ("mht", "mhtml") else "html")
    if family == "shortcut":
        return "url"
    if start.startswith("<?xml"):
        return "xml"
    return "text"


def kind_of(data: bytes, name: str = "") -> str:
    """Format d'après le contenu ; « unknown » s'il n'est pas reconnu."""
    ext = ext_of(name)
    if not data:
        return "unknown"
    if data[:2] == b"MZ" and len(data) > 64:
        offset = int.from_bytes(data[60:64], "little")
        return "pe" if data[offset:offset + 4] == b"PE\0\0" else "dos"
    if data[:8] == ole.MAGIC:
        return _ole_kind(data)
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08") or data[:6] == b"PK00PK":
        return _zip_kind(data, ext)
    if data[:4] == b"\xca\xfe\xba\xbe" and len(data) > 8:
        return "java-class" if int.from_bytes(data[4:8], "big") >= 45 else "macho"
    if ext in ("zip", "zipx") and data.rfind(b"PK\x05\x06", max(0, len(data) - 66000)) >= 0:
        return "zip"                                        # archive précédée d'octets parasites (faux en-tête d'image) : elle s'ouvre quand même
    for offset, magic, kind in _MAGIC:
        if data[offset:offset + len(magic)] == magic:
            return kind
    if data[:4] == b"RIFF":
        return {b"WEBP": "image", b"WAVE": "audio", b"AVI ": "video"}.get(data[8:12], "video")
    if data[:2] == b"BM" and int.from_bytes(data[2:6], "little") <= len(data) + 64 and data[6:10] == b"\0\0\0\0":
        return "image"
    if data[:2] in (b"\xff\xfb", b"\xff\xf3", b"\xff\xf1", b"\xff\xf9"):
        return "audio"
    if b"%PDF-" in data[:1024]:
        return "pdf"
    if re.match(rb"\s{0,64}\{\\rt", data[:80]):
        return "rtf"
    if data[2:5] in (b"-lh", b"-lz") and data[6:7] == b"-":
        return "lzh"
    if len(data) >= 512 and data[-512:-504] == b"conectix":
        return "vhd"
    if len(data) >= 512 and data[-512:-508] == b"koly":
        return "dmg"
    if data[510:512] == b"\x55\xaa" and ext in ("img", "iso", "vhd", "bin", "dd", "mbr", "fat", "ntfs", ""):
        return "fs-image"
    if data[:3] == b"\x5d\x00\x00" and ext in ("lzma", ""):
        return "lzma"
    if looks_textual(data) or data[:2] in (b"\xff\xfe", b"\xfe\xff") or (data[1:2] == b"\0" and looks_textual(data[::2])):
        return _text_kind(data, ext)
    return "unknown"


def identify(data: bytes, name: str = "") -> tuple:
    """(format, famille) d'un fichier."""
    kind = kind_of(data, name)
    family = KIND_FAMILY[kind]
    ext = ext_of(name)
    claimed = EXT_FAMILY.get(ext)
    if claimed in DANGEROUS and family not in DANGEROUS and not (ext == "com" and kind in ("text", "xml", "html", "image")):
        family = claimed
    elif kind == "unknown" and claimed:
        family = claimed
    elif kind in ("text", "xml") and claimed in ("office", "media", "message", "onenote") or claimed == "text" and kind in _TEXTUAL:
        family = "text"                                     # un script nommé .txt s'ouvre dans un éditeur : il ne s'exécute pas
    return kind, family


def mismatch(name: str, kind: str, family: str) -> str:
    """Explication si l'extension cache un contenu dangereux ou d'une autre nature ; vide sinon.
    Les écarts ordinaires (image .jpg au format png, export .xls au format HTML) ne sont pas signalés."""
    ext = ext_of(name)
    claimed = EXT_FAMILY.get(ext)
    actual = KIND_FAMILY[kind]
    if not claimed or kind == "unknown" or claimed == actual or claimed == "text" and kind in _TEXTUAL:
        return ""
    label = FAMILIES[actual][0].lower()
    if claimed in ("office", "office_macro", "pdf", "media", "text", "html", "archive", "message", "onenote"):
        if actual in DANGEROUS:
            return f"L'extension .{ext} cache un autre contenu ({label})"
        if actual in ("archive", "html", "onenote") and claimed in ("pdf", "media") and kind != "svg":
            return f"L'extension .{ext} cache un autre contenu ({label})"
        if actual in ("office", "pdf") and claimed == "media":
            return f"L'extension .{ext} cache un autre contenu ({label})"
    return ""
