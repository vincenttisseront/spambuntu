"""Rapport de détonation : schéma, catalogue des comportements, score et indicateurs.

Partagé par le worker (qui lit le disque rendu par la microVM) et la passerelle (qui reçoit le rapport du worker). Les
deux rejouent le même contrôle : ce que produit la microVM est une entrée HOSTILE, écrite par un système où un programme
malveillant vient de tourner. Tout est donc borné et typé ; un écart fait rejeter le rapport entier (ReportError).

La microVM ne donne ni score ni verdict : seulement des identifiants de comportement connus (CATALOG) et leurs preuves.
Les textes, les points et les techniques MITRE ATT&CK viennent d'ici.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import struct
import zlib

SCHEMA = 1
MAX_REPORT = 2 * 1024 * 1024            # JSON rendu par la microVM
MAX_PREVIEW = 1024 * 1024               # aperçu PNG de la première page
MAX_PIXELS = 4_000_000
REPORT_DISK = 8 * 1024 * 1024           # taille du disque d'écriture de la microVM : deux emplacements de 4 Mo
SLOT = REPORT_DISK // 2
MAGIC = b"SPBXRPT1"
HEADER = struct.Struct("<8sIIII32s")    # magie, numéro, taille JSON, taille PNG, fin (0/1), SHA-256 du contenu

VERDICTS = ("clean", "suspicious", "malicious")
VERDICT_LABELS = {"clean": "Rien d'anormal", "suspicious": "Suspect", "malicious": "Malveillant", "error": "Analyse impossible"}


class ReportError(Exception):
    """Rapport refusé (message pour le journal du worker ou de la passerelle)."""


# --------------------------------------------------------------------------- catalogue

# identifiant : (points, titre affiché, techniques ATT&CK)
CATALOG = {
    # Exécution
    "eicar": (100, "Contient le fichier de test antivirus EICAR", ()),
    "doc_spawns_process": (95, "Le document lance un programme", ("T1204.002", "T1059")),
    "download_exec": (100, "Télécharge un fichier puis l'exécute", ("T1105", "T1204.002")),
    "reverse_shell": (100, "Ouvre un accès distant à la machine (« reverse shell »)", ("T1059.004", "T1095")),
    "script_runs_command": (60, "Le script lance des commandes système", ("T1059",)),
    "script_windows_objects": (60, "Le script pilote Windows (WScript, ActiveX)", ("T1059.007",)),
    "powershell": (70, "Lance PowerShell", ("T1059.001",)),
    "powershell_hidden": (85, "Lance PowerShell de façon dissimulée (commande encodée ou fenêtre cachée)", ("T1059.001", "T1027.010")),
    "lolbin": (80, "Détourne un outil légitime de Windows (mshta, regsvr32, certutil…)", ("T1218",)),
    "wmi": (60, "Lance des commandes par WMI", ("T1047",)),
    "macro_auto": (25, "La macro démarre à l'ouverture ou à la fermeture du document", ("T1204.002",)),
    "macro_executed": (20, "Une macro s'est exécutée", ("T1059.005",)),
    "macro_risky": (60, "La macro appelle le système, le réseau ou du code externe", ("T1059.005", "T1106")),
    "dde": (80, "Utilise DDE pour lancer une commande", ("T1559.002",)),
    "remote_template": (80, "Charge un modèle ou un objet distant", ("T1221",)),
    "embedded_object": (35, "Contient un objet incorporé", ("T1027.009",)),
    "pdf_launch": (90, "Le PDF tente de lancer un programme", ("T1204.002",)),
    "pdf_script": (30, "Le PDF exécute du JavaScript", ("T1059.007",)),
    "pdf_exploit": (90, "Le JavaScript du PDF utilise une technique d'exploitation connue", ("T1203",)),
    "lnk_command": (85, "Le raccourci lance un interpréteur de commandes", ("T1204.002", "T1059.003")),
    "windows_program": (60, "Programme Windows en pièce jointe", ("T1204.002",)),
    "linux_program": (60, "Programme Linux en pièce jointe", ("T1204.002",)),
    "script_file": (35, "Script exécutable en pièce jointe", ("T1204.002",)),
    # Dépôt et téléchargement
    "download": (55, "Télécharge un fichier depuis internet", ("T1105",)),
    "drops_executable": (75, "Dépose un programme ou un script sur le disque", ("T1105",)),
    "html_smuggling": (90, "La page reconstruit un fichier et le fait enregistrer (« HTML smuggling »)", ("T1027.006",)),
    # Persistance
    "persistence_cron": (85, "S'installe dans les tâches planifiées (cron)", ("T1053.003",)),
    "persistence_shell": (80, "Modifie les scripts de démarrage de session", ("T1546.004",)),
    "persistence_service": (90, "S'installe comme service système", ("T1543.002",)),
    "persistence_ssh": (95, "Ajoute une clé SSH pour revenir sans mot de passe", ("T1098.004",)),
    "persistence_autostart": (85, "S'ajoute aux programmes lancés à l'ouverture de session", ("T1547.013",)),
    "persistence_registry": (85, "S'ajoute au démarrage de Windows (registre)", ("T1547.001",)),
    "persistence_startup": (85, "Se copie dans le dossier Démarrage de Windows", ("T1547.001",)),
    "persistence_task": (85, "Crée une tâche planifiée Windows", ("T1053.005",)),
    # Impact
    "encrypts_files": (100, "Chiffre les documents de l'utilisateur (rançongiciel)", ("T1486",)),
    "deletes_files": (85, "Supprime les documents de l'utilisateur", ("T1485",)),
    "deletes_backups": (100, "Supprime les sauvegardes du système (clichés instantanés)", ("T1490",)),
    "ransom_note": (90, "Dépose une demande de rançon", ("T1486",)),
    # Vol d'informations
    "reads_credentials": (80, "Lit des mots de passe, clés ou cookies enregistrés", ("T1552.001", "T1555")),
    "credential_form": (75, "Demande un mot de passe dans un formulaire envoyé ailleurs", ("T1056.003", "T1566.002")),
    "keylogger": (70, "Peut enregistrer les frappes au clavier", ("T1056.001",)),
    "system_discovery": (20, "Interroge la machine (système, utilisateur, réseau)", ("T1082", "T1033", "T1016")),
    # Dissimulation
    "obfuscation": (40, "Le code est obscurci", ("T1027",)),
    "encoded_script": (60, "Script encodé pour être illisible (JSE, VBE)", ("T1027.010",)),
    "packed": (45, "Programme compressé ou chiffré par un empaqueteur", ("T1027.002",)),
    "encrypted_archive": (40, "Archive protégée par mot de passe", ("T1027.013",)),
    "unopened": (45, "Contenu protégé par un mot de passe inconnu : non analysé", ("T1027.013",)),
    "password_in_mail": (30, "Le mot de passe de l'archive figure dans le message", ("T1027.013", "T1566.001")),
    "evasion_delay": (30, "Attend longtemps avant d'agir", ("T1497.003",)),
    "evasion_check": (50, "Cherche à savoir s'il est analysé (machine virtuelle, débogueur)", ("T1497.001",)),
    "self_delete": (60, "Supprime sa propre trace", ("T1070.004",)),
    "disables_security": (95, "Désactive une protection (antivirus, pare-feu, journal)", ("T1562.001",)),
    "process_injection": (90, "Injecte du code dans un autre programme", ("T1055",)),
    "type_mismatch": (70, "L'extension ne correspond pas au contenu réel", ("T1036.008",)),
    "double_extension": (80, "Double extension trompeuse", ("T1036.007",)),
    # Réseau
    "network_contact": (25, "Contacte un serveur sur internet", ("T1071.001",)),
    "network_unusual": (50, "Contacte un serveur sur un port inhabituel", ("T1571",)),
    "network_upload": (60, "Envoie des données vers un serveur", ("T1041",)),
    "redirects": (60, "Renvoie automatiquement vers une autre adresse", ("T1204.001",)),
    "remote_content": (15, "Charge du contenu depuis internet à l'ouverture", ("T1566.002",)),
    # Divers
    "resource_abuse": (40, "Consomme anormalement le processeur, la mémoire ou les processus", ("T1499",)),
    "no_end": (10, "N'avait pas terminé à la fin du temps imparti", ()),
}
KINDS = ("office", "pdf", "archive", "script", "lnk", "iso", "html", "executable", "rtf", "image", "other")
FILE_OPS = ("created", "modified", "deleted", "encrypted", "renamed", "simulated")
PROTOS = ("dns", "http", "https", "tcp", "udp", "simulated")

ATTACK_RE = re.compile(r"T\d{4}(\.\d{3})?")
SHA_RE = re.compile(r"[0-9a-f]{64}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]+")
_CONTROL_ML = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]+")


# --------------------------------------------------------------------------- contrôle strict

def _text(value, what: str, limit: int, multiline: bool = False) -> str:
    if not isinstance(value, str) or len(value) > limit:
        raise ReportError(f"{what} : texte de {limit} caractères au plus attendu")
    value = value.encode("utf-8", "replace").decode("utf-8")            # demi-codets isolés
    return (_CONTROL_ML if multiline else _CONTROL).sub(" ", value).strip()


def _int(value, what: str, high: int, low: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ReportError(f"{what} : entier entre {low} et {high} attendu")
    return value


def _list(value, what: str, limit: int) -> list:
    if not isinstance(value, list) or len(value) > limit:
        raise ReportError(f"{what} : liste de {limit} éléments au plus attendue")
    return value


def _dict(value, what: str, keys: set) -> dict:
    if not isinstance(value, dict) or set(value) - keys:
        raise ReportError(f"{what} : objet inattendu")
    return value


def _sha(value, what: str) -> str:
    if value in ("", None):
        return ""
    if not isinstance(value, str) or not SHA_RE.fullmatch(value):
        raise ReportError(f"{what} : empreinte invalide")
    return value


def _choice(value, what: str, choices) -> str:
    if value not in choices:
        raise ReportError(f"{what} : valeur inconnue")
    return value


DAY_MS = 86_400_000


def _behavior(b):
    b = _dict(b, "comportement", {"id", "t", "evidence", "member"})
    if b.get("id") not in CATALOG:
        raise ReportError("comportement inconnu")
    return {"id": b["id"], "t": _int(b.get("t", 0), "instant", DAY_MS),
            "evidence": [_text(e, "preuve", 400) for e in _list(b.get("evidence", []), "preuves", 10)],
            "member": _text(b.get("member", ""), "membre", 300)}


def _process(p):
    p = _dict(p, "processus", {"pid", "ppid", "cmd", "t", "ok", "simulated"})
    return {"pid": _int(p.get("pid"), "pid", 1 << 30), "ppid": _int(p.get("ppid", 0), "ppid", 1 << 30),
            "cmd": _text(p.get("cmd", ""), "commande", 1000), "t": _int(p.get("t", 0), "instant", DAY_MS), "ok": p.get("ok", True) is True, "simulated": p.get("simulated") is True}          # simulé : le code voulait le lancer, rien n'a été exécuté


def _file(f):
    f = _dict(f, "fichier", {"path", "op", "size", "sha256", "t"})
    return {"path": _text(f.get("path", ""), "chemin", 500), "op": _choice(f.get("op"), "opération", FILE_OPS),
            "size": _int(f.get("size", 0), "taille", 1 << 40), "sha256": _sha(f.get("sha256", ""), "fichier"),
            "t": _int(f.get("t", 0), "instant", DAY_MS)}


def _network(n):
    n = _dict(n, "réseau", {"proto", "host", "ip", "port", "detail", "t"})
    ip = n.get("ip", "")
    if ip:
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            raise ReportError("réseau : adresse invalide") from None
    return {"proto": _choice(n.get("proto"), "protocole", PROTOS), "host": _text(n.get("host", ""), "hôte", 255).lower(), "ip": ip,
            "port": _int(n.get("port", 0), "port", 65535), "detail": _text(n.get("detail", ""), "détail", 600),
            "t": _int(n.get("t", 0), "instant", DAY_MS)}


def _member(m):
    m = _dict(m, "membre", {"path", "kind", "size", "sha256", "scenario"})
    return {"path": _text(m.get("path", ""), "membre", 300), "kind": _choice(m.get("kind"), "nature", KINDS),
            "size": _int(m.get("size", 0), "taille", 1 << 40), "sha256": _sha(m.get("sha256", ""), "membre"),
            "scenario": _text(m.get("scenario", ""), "scénario", 60)}


def _code(c):
    c = _dict(c, "code", {"title", "language", "text"})
    return {"title": _text(c.get("title", ""), "titre", 200), "language": _text(c.get("language", ""), "langage", 30),
            "text": _text(c.get("text", ""), "code", 6000, multiline=True)}


FIELDS = {"behaviors": (_behavior, 80), "processes": (_process, 300), "files": (_file, 300), "network": (_network, 300),
          "members": (_member, 100), "code": (_code, 12)}


def clean(raw) -> dict:
    """Rapport de la microVM, contrôlé et normalisé. Lève ReportError au moindre écart."""
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > MAX_REPORT:
            raise ReportError("rapport trop gros")
        try:
            raw = json.loads(bytes(raw).decode("utf-8"))
        except (ValueError, RecursionError):
            raise ReportError("rapport illisible (JSON)") from None
    raw = _dict(raw, "rapport", {"schema", "agent", "complete", "timed_out", "duration_ms", "sample", "scenarios", "urls", "notes", *FIELDS})
    if raw.get("schema") != SCHEMA:
        raise ReportError("version de rapport inconnue")
    sample = _dict(raw.get("sample"), "échantillon", {"sha256", "size", "kind"})
    out = {"schema": SCHEMA, "agent": _text(raw.get("agent", ""), "agent", 40), "complete": raw.get("complete") is True,
           "timed_out": raw.get("timed_out") is True, "duration_ms": _int(raw.get("duration_ms", 0), "durée", DAY_MS),
           "sample": {"sha256": _sha(sample.get("sha256"), "échantillon"), "size": _int(sample.get("size", 0), "taille", 1 << 40),
                      "kind": _choice(sample.get("kind"), "nature", KINDS)},
           "scenarios": [_text(s, "scénario", 120) for s in _list(raw.get("scenarios", []), "scénarios", 40)],
           "urls": [_text(u, "adresse", 500) for u in _list(raw.get("urls", []), "adresses", 200)],
           "notes": [_text(n, "note", 400) for n in _list(raw.get("notes", []), "notes", 30)]}
    for name, (item, limit) in FIELDS.items():
        out[name] = [item(x) for x in _list(raw.get(name, []), name, limit)]
    return out


# --------------------------------------------------------------------------- score, verdict, indicateurs

def behaviors_of(report: dict) -> list:
    """Comportements avec leurs textes, les plus graves d'abord ; un même comportement n'est compté qu'une fois."""
    merged: dict = {}
    for b in report["behaviors"]:
        points, title, attack = CATALOG[b["id"]]
        entry = merged.setdefault(b["id"], {"id": b["id"], "points": points, "title": title, "attack": list(attack), "t": b["t"], "evidence": []})
        entry["t"] = min(entry["t"], b["t"])
        for e in b["evidence"]:
            text = f"{b['member']} : {e}" if b["member"] else e
            if text not in entry["evidence"] and len(entry["evidence"]) < 12:
                entry["evidence"].append(text)
        if not b["evidence"] and b["member"] and b["member"] not in entry["evidence"]:
            entry["evidence"].append(b["member"])
    return sorted(merged.values(), key=lambda b: (-b["points"], b["t"]))


def score_of(report: dict) -> int:
    """Comportement le plus grave, plus un quart des autres (plafonné à 100)."""
    points = sorted((CATALOG[i][0] for i in {b["id"] for b in report["behaviors"]}), reverse=True)
    return min(100, points[0] + round(sum(points[1:]) / 4)) if points else 0


def threat_of(report: dict | None) -> str:
    """« phish » si le fait le plus grave est un faux formulaire de connexion, « malware » sinon."""
    worst = max({b["id"] for b in (report or {}).get("behaviors", [])}, key=lambda i: (CATALOG[i][0], i != "credential_form"), default="")
    return "phish" if worst == "credential_form" else "malware"


def verdict_of(score: int, suspicious_at: int = 60, malicious_at: int = 95) -> str:
    return "malicious" if score >= malicious_at else "suspicious" if score >= suspicious_at else "clean"


def attack_of(report: dict) -> list:
    return sorted({t for b in report["behaviors"] for t in CATALOG[b["id"]][2]})


_HOST_RE = re.compile(r"(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}")
_URL_RE = re.compile(r"https?://([^/?#\s:@]+)(:\d+)?([/?][^\s\"'<>]*)?", re.I)
# Domaines présents dans tout document Office ou SVG : ce ne sont pas des indicateurs.
_NOISE = ("schemas.openxmlformats.org", "schemas.microsoft.com", "www.w3.org", "purl.org", "ns.adobe.com", "openoffice.org", "documentfoundation.org",
          "docs.oasis-open.org", "openxmlformats.org")


def _public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_reserved or ip.is_link_local)


def indicators(report: dict) -> dict:
    """Indicateurs exportables : domaines, adresses IP, adresses web, empreintes. Les IP du faux réseau n'y figurent pas."""
    domains, ips, urls, hashes = [], [], [], []

    def add(target, value):
        if value and value not in target and len(target) < 200:
            target.append(value)

    def host(value):
        value = value.lower().strip("[].")
        if value in _NOISE or value.endswith(tuple("." + n for n in _NOISE)):
            return False
        if _public_ip(value):
            add(ips, value)
        elif _HOST_RE.fullmatch(value) and not value.endswith((".local", ".internal", ".localhost")):
            add(domains, value)
        else:
            return False
        return True

    for n in report["network"]:
        if n["host"]:
            host(n["host"])
        elif n["ip"]:
            host(n["ip"])
        m = _URL_RE.search(n["detail"])
        if m and host(m.group(1)):
            add(urls, m.group(0)[:500])
    for u in report["urls"]:
        m = _URL_RE.match(u)
        if m and host(m.group(1)):
            add(urls, m.group(0)[:500])
    add(hashes, report["sample"]["sha256"])
    for f in report["files"]:
        if f["op"] in ("created", "simulated"):
            add(hashes, f["sha256"])
    for m in report["members"]:
        add(hashes, m["sha256"])
    return {"domains": domains, "ips": ips, "urls": urls, "sha256": hashes}


def explain(report: dict, limit: int = 3) -> str:
    """Motif court : les comportements les plus graves."""
    top = [b["title"] for b in behaviors_of(report) if b["points"] >= 20][:limit]
    return " ; ".join(top) if top else "Aucun comportement anormal observé"


# --------------------------------------------------------------------------- disque rendu par la microVM

def pack_slot(sequence: int, payload: bytes, png: bytes, final: bool) -> bytes:
    """Contenu d'un emplacement (écrit par l'agent : même format que guest/agent.py)."""
    digest = hashlib.sha256(payload + png).digest()
    return HEADER.pack(MAGIC, sequence, len(payload), len(png), int(final), digest) + payload + png


def read_header(blob: bytes):
    """(numéro, taille JSON, taille PNG, fin) d'un emplacement, ou None. N'interprète rien d'autre."""
    if len(blob) < HEADER.size:
        return None
    magic, sequence, size, png, final, _ = HEADER.unpack(blob[: HEADER.size])
    if magic != MAGIC or not 0 < size <= MAX_REPORT or png > MAX_PREVIEW or HEADER.size + size + png > SLOT:
        return None
    return sequence, size, png, final == 1


def unpack_disk(disk: bytes) -> tuple:
    """(JSON brut, PNG brut, terminé) du dernier emplacement intact. Lève ReportError si aucun ne l'est."""
    best = None
    for offset in (0, SLOT):
        blob = disk[offset: offset + SLOT]
        head = read_header(blob)
        if head is None:
            continue
        sequence, size, png, final = head
        body = blob[HEADER.size: HEADER.size + size + png]
        if len(body) != size + png or hashlib.sha256(body).digest() != HEADER.unpack(blob[: HEADER.size])[5]:
            continue
        if best is None or sequence > best[0]:
            best = (sequence, body[:size], body[size:], final)
    if best is None:
        raise ReportError("la microVM n'a rendu aucun rapport exploitable")
    return best[1], best[2], best[3]


# --------------------------------------------------------------------------- aperçu PNG

def _chunk(kind: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def clean_png(data: bytes) -> bytes:
    """PNG reconstruit à partir de ses seuls pixels (8 bits, gris ou couleurs, non entrelacé). b"" si l'image n'est pas exactement cela."""
    try:
        if not data or len(data) > MAX_PREVIEW or data[:8] != b"\x89PNG\r\n\x1a\n":
            return b""
        pos, header, idat = 8, None, []
        while pos + 12 <= len(data):
            size, kind = struct.unpack(">I4s", data[pos: pos + 8])
            if pos + 12 + size > len(data):
                return b""
            body = data[pos + 8: pos + 8 + size]
            if kind == b"IHDR":
                header = struct.unpack(">IIBBBBB", body)
            elif kind == b"IDAT":
                idat.append(body)
            elif kind == b"IEND":
                break
            pos += 12 + size
        if header is None:
            return b""
        width, height, depth, color, compression, filtering, interlace = header
        channels = {0: 1, 2: 3}.get(color)
        if channels is None or (depth, compression, filtering, interlace) != (8, 0, 0, 0) or not (0 < width <= 4000 and 0 < height <= 4000) \
                or width * height > MAX_PIXELS:
            return b""
        stride = width * channels + 1
        inflater = zlib.decompressobj()
        pixels = inflater.decompress(b"".join(idat), stride * height + 1)
        if len(pixels) != stride * height or any(pixels[i] > 4 for i in range(0, len(pixels), stride)):
            return b""
        return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", struct.pack(">IIBBBBB", *header)) + _chunk(b"IDAT", zlib.compress(pixels, 6)) + _chunk(b"IEND", b"")
    except (struct.error, zlib.error, ValueError):
        return b""


# --------------------------------------------------------------------------- transport worker -> passerelle

def envelope(guest: dict, png: bytes, engine: str, image: str, duration_ms: int) -> dict:
    return {"schema": SCHEMA, "engine": engine, "image": image, "duration_ms": duration_ms, "guest": guest,
            "preview": base64.b64encode(png).decode("ascii")}


ENGINES = {"firecracker": "Firecracker (KVM)", "qemu-kvm": "QEMU (KVM)", "qemu-tcg": "QEMU (émulation logicielle)"}


def open_envelope(raw) -> tuple:
    """(rapport contrôlé, PNG reconstruit, informations du worker). La passerelle ne fait pas plus confiance au worker qu'à la microVM."""
    raw = _dict(raw, "enveloppe", {"schema", "engine", "image", "duration_ms", "guest", "preview"})
    if raw.get("schema") != SCHEMA:
        raise ReportError("version d'enveloppe inconnue")
    info = {"engine": _choice(raw.get("engine"), "moteur", ENGINES), "image": _text(raw.get("image", ""), "image", 60),
            "duration_ms": _int(raw.get("duration_ms", 0), "durée", DAY_MS)}
    preview = raw.get("preview", "")
    if not isinstance(preview, str) or len(preview) > MAX_PREVIEW * 4 // 3 + 8:
        raise ReportError("aperçu trop gros")
    try:
        png = clean_png(base64.b64decode(preview, validate=True))
    except ValueError:
        raise ReportError("aperçu illisible") from None
    return clean(raw.get("guest")), png, info
