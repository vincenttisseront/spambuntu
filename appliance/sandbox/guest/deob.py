"""Lecture statique du code : désobfuscation PowerShell, cmd, VBA et VBScript, reconnaissance des commandes à risque.

Rien n'est exécuté ici. Les transformations sont bornées (taille, nombre de passes) et ne prétendent pas être complètes :
elles défont les procédés courants (concaténation, codes de caractères, base64, inversion, opérateur -f, accents graves,
accents circonflexes, variables cmd). Utilisé par l'agent dans la microVM et par les tests.
"""
import base64
import binascii
import gzip
import re
import struct
import zlib

MAX_TEXT = 2_000_000
URL_RE = re.compile(r"(?:https?|ftp|hxxps?)://[^\s\"'<>()\[\]{}|\\^`,;]{4,400}", re.I)

# (comportement, motif) : appliqués à une commande ou à un script désobfusqué
PATTERNS = [(name, re.compile(rx, re.I | re.S)) for name, rx in (
    ("powershell_hidden", r"\b(?:powershell|pwsh)(?:\.exe)?\b.{0,400}?(?:\s-e(?:nc|ncodedcommand|c)?\s|-w(?:indowstyle)?\s+(?:h|1)|frombase64string)"),
    ("powershell", r"\b(?:powershell|pwsh)(?:\.exe)?\b"),
    ("lolbin", r"\b(?:mshta|regsvr32|rundll32|certutil|bitsadmin|installutil|msbuild|regasm|cmstp|forfiles|odbcconf|presentationhost)(?:\.exe)?\b"),
    ("lolbin", r"\bmsiexec(?:\.exe)?\b.{0,80}https?://"),
    ("wmi", r"win32_process\b|winmgmts:|\bwmic\b.{0,80}\bprocess\b|invoke-(?:wmi|cim)method"),
    ("download_exec", r"\b(?:curl|wget)\b[^\n;]{0,300}\|\s*(?:sudo\s+)?(?:ba|da|z|k)?sh\b|(?:iex|invoke-expression)\b.{0,300}(?:downloadstring|invoke-webrequest|\biwr\b|\birm\b)"
                      r"|(?:downloadstring|\biwr\b|\birm\b).{0,300}\|\s*(?:iex|invoke-expression)\b|\b(?:ba|da)?sh\s+(?:-c\s+)?[\"']?[<$]\(\s*(?:curl|wget)\b"),
    ("download", r"downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|start-bitstransfer|urldownloadtofile"
                 r"|certutil.{0,60}-urlcache|bitsadmin.{0,60}/transfer|\b(?:curl|wget)\b[^|;\n]{0,200}https?://|\burlopen\(|\burlretrieve\(|requests\.get\(|lwp::simple"),
    ("reverse_shell", r"/dev/(?:tcp|udp)/|\b(?:nc|ncat|netcat)\b[^\n;|]{0,120}\s(?:-\w*[ec]\w*\s+\S*(?:sh|cmd)|--exec)|net\.sockets\.tcpclient|\bdup2\b.{0,200}\bsocket\b|\bsocket\b.{0,300}\bdup2\b|pty\.spawn"),
    ("persistence_task", r"\bschtasks(?:\.exe)?\b.{0,40}/create|register-scheduledtask|new-scheduledtaskaction|schedule\.service"),
    ("persistence_registry", r"currentversion\\+run(?:once|services)?\b"),
    ("persistence_startup", r"start menu\\+programs\\+start-?up|\bspecialfolders\b.{0,20}startup"),
    ("persistence_service", r"\bsc(?:\.exe)?\s+create\b|new-service\b|systemctl\s+(?:--user\s+)?enable\b"),
    ("persistence_cron", r"\bcrontab\s+(?:-(?!l)|/|<)|/etc/cron|/var/spool/cron|\|\s*crontab\b"),
    ("persistence_ssh", r">>?\s*\S*authorized_keys"),
    ("persistence_shell", r">>?\s*\S*(?:\.bashrc|\.profile|\.bash_profile|\.zshrc|/etc/profile)"),
    ("deletes_backups", r"vssadmin.{0,40}delete\s+shadows|shadowcopy.{0,40}delete|bcdedit.{0,80}recoveryenabled|wbadmin\s+delete|resize\s+shadowstorage"),
    ("disables_security", r"set-mppreference.{0,200}-disable|add-mppreference.{0,80}-exclusion|netsh\s+(?:adv)?firewall.{0,80}(?:off|disable)"
                          r"|\bsc(?:\.exe)?\s+(?:stop|config|delete)\s+windefend|amsiutils|amsiinitfailed|amsiscanbuffer|wevtutil\s+cl\b|ufw\s+disable|iptables\s+-f\b|setenforce\s+0"
                          r"|enablevbatrust|accessvbom|vbawarnings"),
    ("reads_credentials", r"mimikatz|sekurlsa|lsass|\blogin data\b|\.aws/credentials|\bid_(?:rsa|ed25519|ecdsa)\b|/etc/shadow|vaultcmd|\bkey[34]\.db\b|logins\.json|wallet\.dat|cmdkey\s+/list"),
    ("process_injection", r"virtualallocex|writeprocessmemory|createremotethread|ntmapviewofsection|queueuserapc|rtlmovememory|process_vm_writev"),
    ("evasion_delay", r"start-sleep\s+(?:-s\w*\s+)?\d{3,}|\btimeout\s+/t\s+\d{3,}|\bping\s+-n\s+\d{2,}|\bsleep\s+\d{3,}|application\.wait"),
    ("evasion_check", r"\bvmware|virtualbox|vboxservice|\bqemu\b|sandboxie|wireshark|procmon|systemd-detect-virt|/sys/class/dmi|win32_computersystem|win32_bios"),
    ("system_discovery", r"\b(?:whoami|ipconfig|systeminfo|nltest|tasklist|hostname)(?:\.exe)?\b|\bnet\s+(?:user|group|view|localgroup)\b|\buname\s+-a|\bifconfig\b|\bip\s+a(?:ddr)?\b"),
    ("self_delete", r"\bdel\b[^\n]{0,60}%~f?0|remove-item.{0,60}myinvocation|\brm\s+(?:-\w+\s+)?[\"']?\$0|os\.remove\(\s*(?:sys\.argv\[0\]|__file__)"),
    ("ransom_note", r"your (?:files|data|documents)[^\n]{0,60}encrypted|vos (?:fichiers|données|documents)[^\n]{0,60}chiffrés|decrypt(?:ion)? (?:key|tool|your)[^\n]{0,120}(?:bitcoin|btc|monero|tor browser)"),
)]


def classify(text: str) -> list:
    """[(comportement, extrait)] pour une commande ou un script ; chaque comportement une fois."""
    out, seen = [], set()
    text = text[:MAX_TEXT]
    for name, rx in PATTERNS:
        if name in seen or (name == "powershell" and "powershell_hidden" in seen):
            continue
        m = rx.search(text)
        if m:
            seen.add(name)
            start = max(text.rfind("\n", 0, m.start()) + 1, m.start() - 120)          # la ligne en cause, sans la couper au milieu si possible
            end = text.find("\n", m.end())
            out.append((name, " ".join(text[start: min(end if end != -1 else len(text), m.end() + 160)].split())[:300]))
    return out


def urls_of(text: str, limit: int = 100) -> list:
    found = []
    for m in URL_RE.finditer(text[:MAX_TEXT]):
        url = re.sub(r"^hxxp", "http", m.group(0), flags=re.I).rstrip(".)'\"")
        if url not in found:
            found.append(url)
        if len(found) >= limit:
            break
    return found


def decode_text(data: bytes) -> str:
    """Texte d'un script : UTF-16 (avec ou sans marque), UTF-8, sinon Windows-1252."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    if data[:3] == b"\xef\xbb\xbf":
        return data[3:].decode("utf-8", "replace")
    if len(data) > 8 and data[1:40:2].count(0) >= len(data[1:40:2]) * 0.8:
        return data.decode("utf-16-le", "replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", "replace")


# --------------------------------------------------------------------------- base64

def _inflate(data: bytes) -> bytes:
    for opener in (lambda d: gzip.decompress(d), lambda d: zlib.decompress(d), lambda d: zlib.decompress(d, -15)):
        try:
            out = opener(data)
            if out:
                return out[:MAX_TEXT]
        except (OSError, EOFError, zlib.error, ValueError):
            continue
    return data


def b64(text: str) -> bytes:
    text = re.sub(r"\s", "", text)
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
    except (binascii.Error, ValueError):
        return b""


def readable(data: bytes) -> str:
    """Texte probable d'une donnée décodée (UTF-16 ou ASCII), ou ""."""
    if not data:
        return ""
    text = decode_text(data)
    printable = sum(1 for c in text[:2000] if c.isprintable() or c in "\r\n\t")
    return text if printable >= 0.9 * len(text[:2000]) else ""


# --------------------------------------------------------------------------- PowerShell et cmd

_STR = r"(?:'((?:[^']|'')*)'|\"((?:[^\"`]|`.)*)\")"
_STRN = r"(?:'(?:[^']|'')*'|\"(?:[^\"`]|`.)*\")"


def _q(m, first=1) -> str:
    return (m.group(first) if m.group(first) is not None else m.group(first + 1) or "").replace("''", "'")


def _lit(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def _format(m) -> str:
    args = [(a or b).replace("''", "'") for a, b in re.findall(_STR, m.group(3))]
    try:
        return _lit(re.sub(r"\{(\d+)\}", lambda k: args[int(k.group(1))], _q(m)))
    except IndexError:
        return m.group(0)


def powershell_pass(text: str) -> str:
    text = re.sub(r"`(?=[a-zA-Z(\-. ])", "", text)                                                      # accents graves
    text = re.sub(r"\[char\]\s*\(?\s*(0x[0-9a-f]+|\d{1,5})\s*\)?", lambda m: _lit(chr(int(m.group(1), 0) & 0xFFFF)), text, flags=re.I)
    text = re.sub(_STR + r"\s*-f\s*((?:" + _STRN + r"\s*,?\s*)+)", _format, text, flags=re.I)
    text = re.sub(_STR + r"\s*\+\s*" + _STR, lambda m: _lit(_q(m) + _q(m, 3)), text)                     # concaténation
    text = re.sub(_STR + r"\s*(?:\.replace\(|-c?replace\s*)\s*\(?" + _STR + r"\s*,\s*" + _STR + r"\s*\)?",
                  lambda m: _lit(_q(m).replace(_q(m, 3), _q(m, 5))) if _q(m, 3) else m.group(0), text, flags=re.I)
    text = re.sub(r"\(\s*(" + _STR + r")\s*\)", lambda m: m.group(1), text)
    return text


def powershell(text: str) -> list:
    """Couches successives d'un script ou d'une ligne de commande PowerShell, la première étant le texte simplifié."""
    layers, todo = [], [text[:MAX_TEXT]]
    while todo and len(layers) < 8:
        current = todo.pop(0)
        for _ in range(12):
            new = powershell_pass(current)
            if new == current or len(new) > MAX_TEXT:
                break
            current = new
        if current in layers:
            continue
        layers.append(current)
        for m in re.finditer(r"-e(?:nc|c|ncodedcommand|n|nco\w*)?\s+[\"']?([A-Za-z0-9+/=]{16,})", current, re.I):
            decoded = readable(b64(m.group(1)))
            if decoded:
                todo.append(decoded)
        for m in re.finditer(r"frombase64string\(\s*[\"']([A-Za-z0-9+/=\s]{12,})[\"']", current, re.I):
            decoded = readable(_inflate(b64(m.group(1))))
            if decoded:
                todo.append(decoded)
        for m in re.finditer(r"[\"']([^\"']{12,})[\"']\s*\[\s*-1\s*\.\.", current):                       # chaîne à l'envers
            todo.append(m.group(1)[::-1])
        for m in re.finditer(r"[\"']((?:\d{2,3}[ ,;:]){8,}\d{2,3})[\"']|\(((?:\s*(?:0x[0-9a-f]{2}|\d{2,3})\s*,){8,}\s*(?:0x[0-9a-f]{2}|\d{2,3})\s*)\)", current, re.I):
            codes = [int(n, 0) for n in re.findall(r"0x[0-9a-fA-F]+|\d+", m.group(1) or m.group(2))]
            if all(9 <= n < 256 for n in codes):
                todo.append("".join(map(chr, codes)))
    return layers


def batch(text: str) -> str:
    """cmd : accents circonflexes, variables définies par « set » et extraits de variables (%x:~2,3%)."""
    env = {"comspec": "C:\\Windows\\System32\\cmd.exe", "temp": "C:\\Users\\victime\\AppData\\Local\\Temp", "appdata": "C:\\Users\\victime\\AppData\\Roaming",
           "public": "C:\\Users\\Public", "systemroot": "C:\\Windows", "windir": "C:\\Windows", "programfiles": "C:\\Program Files"}

    def expand(line: str) -> str:
        def repl(m):
            value = env.get(m.group(1).lower())
            if value is None:
                return m.group(0)
            if m.group(2):
                start, count = int(m.group(2)), m.group(3)
                value = value[start:]
                if count:
                    value = value[: int(count)]
            elif m.group(4) is not None:
                value = value.replace(m.group(4), m.group(5) or "")
            return value
        return re.sub(r"%([^%:\s]{1,60})(?::~(-?\d+)(?:,(-?\d+))?|:([^=%]+)=([^%]*))?%", repl, line)

    out = []
    for line in text[:MAX_TEXT].splitlines()[:5000]:
        line = re.sub(r"\^(.)", r"\1", line)
        for _ in range(3):
            line = expand(line)
        for m in re.finditer(r"\bset\s+(?:/a\s+)?\"?([^=\"&|]{1,60})=([^&|\r\n]*)", line, re.I):
            env[m.group(1).strip().lower()] = m.group(2).rstrip('"').strip('"')
        out.append(line)
    return "\n".join(out)


# --------------------------------------------------------------------------- VBA et VBScript

def vba_decompress(data: bytes) -> bytes:
    """Décompression MS-OVBA (2.4.1) d'un conteneur ; s'arrête proprement sur une donnée abîmée."""
    if not data or data[0] != 1:
        return b""
    out, pos = bytearray(), 1
    while pos + 2 <= len(data) and len(out) < MAX_TEXT:
        header = struct.unpack_from("<H", data, pos)[0]
        size, compressed = (header & 0x0FFF) + 3, header >> 15
        end, pos, start = min(len(data), pos + size), pos + 2, len(out)
        if not compressed:
            out += data[pos: pos + 4096]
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
                    return bytes(out)
                token = struct.unpack_from("<H", data, pos)[0]
                pos += 2
                width = max(4, (len(out) - start - 1).bit_length())
                length = (token & (0xFFFF >> width)) + 3
                offset = (token >> (16 - width)) + 1
                if offset > len(out):
                    return bytes(out)
                for _ in range(length):
                    out.append(out[-offset])
    return bytes(out)


def vba_modules(stream: bytes) -> list:
    """Sources VBA présentes dans un flux OLE (repérées par leur première ligne « Attribute VB_… » compressée)."""
    out, pos = [], stream.find(b"\x00Attribut")
    while pos != -1 and len(out) < 50:
        if pos >= 3:
            text = vba_decompress(stream[pos - 3:]).decode("cp1252", "replace")
            if text.startswith("Attribut"):
                out.append("\n".join(line for line in text.splitlines() if not line.startswith("Attribute VB_")))
        pos = stream.find(b"\x00Attribut", pos + 9)
    return out


def visual_basic(text: str) -> str:
    """VBA/VBScript : codes de caractères, concaténations, inversions, remplacements, constantes simples."""
    text = re.sub(r"[ \t]_\r?\n[ \t]*", " ", text[:MAX_TEXT])
    number = r"(?:&H[0-9a-fA-F]+&?|\d{1,5})"

    def value(token: str) -> int:
        token = token.strip().rstrip("&")
        return int(token[2:], 16) if token[:2].upper() == "&H" else int(token)

    def quote(value_: str) -> str:
        return '"' + value_.replace('"', '""') + '"'

    def arith(m):
        a, op, b = value(m.group(1)), m.group(2), value(m.group(3))
        return f"Chr({abs({'+': a + b, '-': a - b, '*': a * b, 'xor': a ^ b}.get(op.lower().strip(), a))})"

    string = r'"((?:[^"]|"")*)"'
    names: dict = {}
    for _ in range(15):
        before = text
        text = re.sub(r"\bChr[WB]?\$?\(\s*(" + number + r")\s*(\+|-|\*|\bxor\b)\s*(" + number + r")\s*\)", arith, text, flags=re.I)
        text = re.sub(r"\bChr[WB]?\$?\(\s*(" + number + r")\s*\)", lambda m: quote(chr(value(m.group(1)) & 0xFFFF)), text, flags=re.I)
        text = re.sub(r"\bStrReverse\(\s*" + string + r"\s*\)", lambda m: quote(m.group(1).replace('""', '"')[::-1]), text, flags=re.I)
        text = re.sub(r"\bReplace\(\s*" + string + r"\s*,\s*" + string + r"\s*,\s*" + string + r"\s*\)",
                      lambda m: quote(m.group(1).replace(m.group(2), m.group(3))) if m.group(2) else m.group(0), text, flags=re.I)
        text = re.sub(string + r"\s*[&+]\s*" + string, lambda m: f'"{m.group(1)}{m.group(2)}"', text)
        for m in re.finditer(r"^[ \t]*(?:Const\s+|Set\s+)?([A-Za-z_]\w{0,40})(?:\s+As\s+String)?\s*=\s*" + string + r"[ \t]*$", text, re.I | re.M):
            name = m.group(1).lower()
            names[name] = None if name in names and names[name] != m.group(2) else m.group(2)
        known = {n: v for n, v in list(names.items())[:200] if v is not None}
        if known:                                                           # variables constantes : dans une concaténation ou après Shell
            group = "|".join(map(re.escape, sorted(known, key=len, reverse=True)))
            uses = re.compile(r"((?:[&+(,]|\bShell)\s*)\b(" + group + r")\b(?=\s*(?:[&+),]|$))", re.I)
            text = "\n".join(line if re.match(r"\s*(?:dim|redim|private|public|static)\b", line, re.I)
                             else uses.sub(lambda m: f'{m.group(1)}"{known[m.group(2).lower()]}"', line) for line in text.split("\n"))
        if text == before or len(text) > MAX_TEXT:
            break
    return text


VBA_AUTO = re.compile(r"\b(?:sub|function)\s+(auto_?open|auto_?close|autoexec|autonew|document_(?:open|close|new)|workbook_(?:open|activate|beforeclose)|"
                      r"\w+_(?:gotfocus|layout|painted|mousemove))\b", re.I)
VBA_RISK = re.compile(r"\bshell\b\s*[(\"]|\bshell\s+\w|createobject|getobject|\bdeclare\s+(?:ptrsafe\s+)?(?:function|sub)\b|environ\$?\(|urldownloadtofile|xmlhttp|"
                      r"adodb\.stream|wscript\.shell|\bcallbyname\b|\.run\b|shellexecute|macrooptions|\.savetofile", re.I)


def strings_of(data: bytes, minimum: int = 6, limit: int = 20000) -> list:
    """Chaînes ASCII et UTF-16 d'un binaire."""
    out = [m.group(0).decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{%d,400}" % minimum, data[:20_000_000])]
    out += [m.group(0).decode("utf-16-le") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,400}" % minimum, data[:20_000_000])]
    return out[:limit]
