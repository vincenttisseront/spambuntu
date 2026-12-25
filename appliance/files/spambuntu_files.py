#!/usr/bin/env python3
"""Analyse des pièces jointes de Spambuntu : type réel, contenu des archives, macros, YARA, empreintes, politique.

  spambuntu-files analyze [--sender A] [--recipient B] < message.eml    verdict d'un message (JSON), sans rien conserver
  spambuntu-files scan FICHIER                                          verdict d'un fichier
  spambuntu-files show                                                  configuration active

Deux étapes séparées :
  1. `Analyzer.tree()` décrit chaque fichier et tout ce qu'il contient. Le résultat ne dépend que du contenu, des règles et
     des limites : il est mis en cache par empreinte SHA-256.
  2. `decide()` applique à cette description la politique de l'administrateur (familles, noms, tailles, listes, exceptions)
     et en tire des symboles. Ce moteur ne décide pas du sort du message : ce sont les règles de filtrage.

Le message est une entrée hostile : tout est borné (temps, volume, nombre, profondeur) et rien n'est exécuté.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
import sys
import time
import zlib
from fnmatch import fnmatchcase
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # exécuté avec python3 -I
import spambuntu_clamav as clam  # noqa: E402
import spambuntu_filetypes as ft  # noqa: E402
import spambuntu_static as static  # noqa: E402
import spambuntu_unpack as up  # noqa: E402
import spambuntu_yara as yr  # noqa: E402

CONF_DIR = Path(os.environ.get("SPAMBUNTU_FILES_CONF", "/etc/spambuntu-files"))
CACHE_PATH = os.path.join(up.STATE_DIR, "cache.db")
ANALYSIS_VERSION = 1                    # à augmenter quand l'analyse change : invalide le cache
MB = 1024 * 1024

ACTIONS = {"allow": "Autoriser", "tag": "Marquer", "strip": "Retirer la pièce et livrer", "quarantine": "Quarantaine", "reject": "Rejeter"}
RANK = {name: rank for rank, name in enumerate(ACTIONS)}
MALICIOUS_AT, SUSPICIOUS_AT = 80, 40    # points d'un fichier

ATTACHMENTS = {
    "enabled": True,
    "policy": {
        "executable": "quarantine", "script": "quarantine", "shortcut": "quarantine", "disk_image": "quarantine", "office_macro": "quarantine",
        "office": "allow", "pdf_active": "allow", "pdf": "allow", "archive": "allow", "archive_encrypted": "allow", "archive_unreadable": "allow",
        "html": "allow", "onenote": "allow", "message": "allow", "media": "allow", "text": "allow", "unknown": "allow",
    },
    "blocked_extensions": [], "blocked_extensions_action": "quarantine",
    "allowed_extensions": [],
    "blocked_names": [], "blocked_names_action": "quarantine",
    "max_size_mb": 0, "max_size_action": "quarantine",
    "max_count": 0, "max_count_action": "tag",
    "mismatch_action": "quarantine", "double_extension_action": "quarantine", "rtlo_action": "quarantine",
    "static_malicious": "quarantine", "static_suspicious": "signal",
    "exceptions": [],                   # [{"type": "sender" | "recipient", "value": "adresse" ou "domaine", "families": []}] ; [] : toutes
    "blocked_hashes": [], "blocked_hashes_action": "quarantine",        # [{"sha256": "", "note": ""}]
    "allowed_hashes": [],
    "open_passwords": True,
    "incomplete_action": "quarantine",  # le message lui-même empêche son analyse : trop de pièces, trop gros, trop long, fichier qui fait échouer l'analyse
    "service_down_action": "allow",     # service arrêté ou injoignable (« defer » : refus temporaire) ; appliqué par le module Lua
    "max_depth": 5, "max_files": 500, "max_file_mb": 30, "max_unpacked_mb": 200, "timeout_s": 15, "cache_hours": 24,
}
ENGINES = {                             # écrit par la section « antivirus »
    "yara": {"enabled": True, "malicious": "quarantine", "suspicious": "signal", "disabled": [], "custom": []},
    "clamav": {"enabled": False, "action": "quarantine"},
}
POLICY_SYMBOLS = {"reject": "SPAMBUNTU_POLICY_REJECT_ATT", "quarantine": "SPAMBUNTU_POLICY_QUARANTINE_ATT", "tag": "SPAMBUNTU_POLICY_TAG_ATT", "strip": "SPAMBUNTU_FILE_STRIP"}
RISKY = ("executable", "script", "shortcut", "disk_image", "office_macro")      # familles que le sandbox juge aussi sur leur seule nature
PHISH_CODES = {"credential_form", "telegram"}
FAMILY_SYMBOLS = {"executable": "EXECUTABLE", "script": "SCRIPT", "shortcut": "SHORTCUT", "disk_image": "DISK_IMAGE", "office_macro": "OFFICE_MACRO", "pdf_active": "PDF_ACTIVE",
                  "archive_encrypted": "ENCRYPTED", "archive_unreadable": "UNREADABLE", "html": "HTML", "onenote": "ONENOTE"}
# Contenus que ClamAV ne sait pas (toujours) ouvrir lui-même : ce qui en est extrait lui est soumis séparément.
_CLAM_BLIND = {"rar", "onenote", "tnef", "vhd", "vhdx", "vmdk", "vdi", "qcow", "fs-image", "wim", "html", "svg", "mhtml", "eml", "lzh", "z", "xz"}


def load_config(directory: Path = CONF_DIR) -> tuple:
    """(politique des pièces jointes, moteurs) ; un fichier absent ou abîmé donne les valeurs par défaut."""
    out = []
    for name, defaults in (("attachments", ATTACHMENTS), ("engines", ENGINES)):
        try:
            data = json.loads((Path(directory) / f"{name}.json").read_text(encoding="utf-8"))
            data = data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            data = {}
        merged = {**defaults, **{k: v for k, v in data.items() if k in defaults}}
        for key in ("policy", "yara", "clamav"):
            if key in defaults:
                merged[key] = {**defaults[key], **merged[key]}
        out.append(merged)
    return tuple(out)


def stamp(directory: Path = CONF_DIR) -> tuple:
    """Change dès que la configuration ou les règles fournies changent."""
    out = []
    for path in (*(Path(directory) / f"{n}.json" for n in ("attachments", "engines")), *sorted(yr.RULES_DIR.glob("*.yar"))):
        try:
            st = path.stat()
            out.append((path.name, st.st_mtime_ns, st.st_size))
        except OSError:
            out.append((path.name, 0, 0))
    return tuple(out)


# --------------------------------------------------------------------------- cache

class Cache:
    """Descriptions de fichiers par empreinte. Une panne du cache ne fait que ralentir l'analyse."""
    MAX_ROWS = 50000

    def __init__(self, path: str | None = CACHE_PATH):
        self.path = path

    def _run(self, call):
        if not self.path:
            return None
        try:
            conn = sqlite3.connect(self.path, timeout=2)
            try:
                with conn:
                    conn.execute("CREATE TABLE IF NOT EXISTS files (key TEXT PRIMARY KEY, expires INTEGER NOT NULL, value BLOB NOT NULL)")
                    return call(conn)
            finally:
                conn.close()
        except (sqlite3.Error, OSError, ValueError, zlib.error):
            return None

    def get(self, key: str) -> dict | None:
        def call(conn):
            row = conn.execute("SELECT value FROM files WHERE key = ? AND expires > ?", (key, int(time.time()))).fetchone()
            return json.loads(zlib.decompress(row[0])) if row else None
        return self._run(call)

    def put(self, key: str, node: dict, hours: int) -> None:
        def call(conn):
            now = int(time.time())
            conn.execute("INSERT OR REPLACE INTO files VALUES (?, ?, ?)", (key, now + hours * 3600, zlib.compress(json.dumps(node).encode())))
            if now % 23 == 0:
                conn.execute("DELETE FROM files WHERE expires <= ?", (now,))
                conn.execute("DELETE FROM files WHERE key IN (SELECT key FROM files ORDER BY expires DESC LIMIT -1 OFFSET ?)", (self.MAX_ROWS,))
        self._run(call)

    def count(self) -> int:
        return self._run(lambda conn: conn.execute("SELECT COUNT(*) FROM files").fetchone()[0]) or 0


# --------------------------------------------------------------------------- description des fichiers

class Analyzer:
    """Moteur prêt à l'emploi (règles compilées) pour une configuration donnée."""

    def __init__(self, attachments: dict, engines: dict, cache: Cache | None = None, clamd: str = clam.SOCKET):
        self.cfg, self.engines, self.cache, self.clamd = attachments, engines, cache or Cache(None), clamd
        self.yara = yr.Scanner(engines["yara"])
        rules = json.dumps([engines["yara"], [p.read_text(encoding="utf-8") for p in sorted(yr.RULES_DIR.glob("*.yar"))]], sort_keys=True)
        limits = json.dumps([ANALYSIS_VERSION, *(attachments[k] for k in ("max_depth", "max_files", "max_file_mb", "max_unpacked_mb")), engines["clamav"]["enabled"]])
        self.fingerprint = hashlib.sha256((limits + rules).encode()).hexdigest()[:16]
        self.budget = up.Budget()
        self.passwords: list = []
        self.clam_all = False           # essai depuis la console : ClamAV voit aussi les fichiers directs
        self.clam_error = ""

    def start(self, text: str = "", clam_all: bool = False) -> None:
        """Nouveau message : budget neuf, mots de passe trouvés dans le texte."""
        self.budget = up.Budget(self.cfg["timeout_s"], self.cfg["max_files"], self.cfg["max_unpacked_mb"] * MB)
        self.passwords = up.find_passwords(text) if self.cfg["open_passwords"] else []
        self.clam_all, self.clam_error = clam_all, ""

    def tree(self, data: bytes, name: str) -> dict:
        """Description d'une pièce jointe et de son contenu (depuis le cache si possible)."""
        digest = hashlib.sha256(data).hexdigest()
        key = f"{digest}:{ft.ext_of(name)}:{self.fingerprint}"
        node = None if self.clam_all else self.cache.get(key)
        if node:
            node["name"], node["cached"] = name[:300], True
            return node
        before = self.budget.exhausted
        node = self._node(data, name, 0, self.clam_all, digest)
        if not self.clam_all and not self.budget.exhausted and not self.budget.late and not before and not _any(node, lambda n: n.get("encrypted")):
            self.cache.put(key, node, self.cfg["cache_hours"])
        return node

    def _node(self, data: bytes, name: str, depth: int, scan_clam: bool, digest: str = "") -> dict:
        kind, family = ft.identify(data, name)
        node = {"name": name[:300], "size": len(data), "sha256": digest or hashlib.sha256(data).hexdigest(), "kind": kind, "family": family, "findings": [], "yara": [], "children": []}
        wrong = ft.mismatch(name, kind, family)
        if wrong:
            node["mismatch"] = wrong
        try:
            self.budget.check()
        except up.Exhausted:
            node["skipped"] = self.budget.exhausted
            return node
        if len(data) > self.cfg["max_file_mb"] * MB:
            text = f"plus de {self.cfg['max_file_mb']} Mo : contenu non analysé"
            if kind in ("image", "audio", "video") and ft.EXT_FAMILY.get(ft.ext_of(name)) == "media":     # reconnu à son contenu, rien à ouvrir : l'analyse n'est pas incomplète
                node["findings"].append({"code": "too_big", "points": 0, "text": text[0].upper() + text[1:]})
                return node
            node["skipped"] = text
            if family in ("archive", "disk_image"):
                node["family"] = "archive_unreadable" if family == "archive" else family
            return node
        report = static.examine(data, kind, name)
        node["findings"] = report.findings
        if report.family and node["family"] not in ft.DANGEROUS:
            node["family"] = report.family
        self._yara(node, data, kind, name, report.texts)
        if scan_clam and self.engines["clamav"]["enabled"] and data:
            self._clam(node, data)
        blind = scan_clam or kind in _CLAM_BLIND
        for child_name, content in report.children:
            if not self._child(node, content, child_name, depth, blind or kind in ("rtf", "script")):
                break
        if ft.KIND_FAMILY[kind] in ("archive", "disk_image", "message", "onenote") or kind == "chm":
            self._open(node, data, kind, name, depth, blind)
        return node

    def _child(self, node: dict, content: bytes, name: str, depth: int, scan_clam: bool) -> bool:
        try:
            self.budget.take(len(content))
        except up.Exhausted as exc:
            node["skipped"] = str(exc)
            return False
        node["children"].append(self._node(content, name, depth + 1, scan_clam))
        return True

    def _open(self, node: dict, data: bytes, kind: str, name: str, depth: int, blind: bool) -> None:
        container = node["family"] == "archive"
        if depth >= self.cfg["max_depth"]:
            node["findings"].append({"code": "too_deep", "points": 20, "text": f"Imbriqué à plus de {self.cfg['max_depth']} niveaux : contenu non analysé"})
            if container:
                node["family"] = "archive_unreadable"
                node["skipped"] = "archives trop imbriquées"
            return
        try:
            unpacked, text = up.unpack(data, kind, name, self.cfg, self.budget, self.passwords)
        except up.Exhausted as exc:
            node["skipped"] = str(exc)
            return
        if text and self.cfg["open_passwords"]:
            self.passwords = list(dict.fromkeys([*up.find_passwords(text), *self.passwords]))[:30]
        points = {"bomb": 40, "damaged": 5, "unsupported": 10}
        for code, message in unpacked.notes:
            node["findings"].append({"code": code, "points": points.get(code, 0), "text": message})
            if container and code in ("bomb", "unsupported", "damaged"):
                node["family"] = "archive_unreadable"
            if code == "bomb":                                  # limite de l'analyse, pas défaut du fichier : le reste n'a pas été vu
                node["skipped"] = message
                self.budget.late |= self.budget.left() < 1
        if unpacked.encrypted:
            node["encrypted"] = True
            if unpacked.password:
                node["findings"].append({"code": "password_opened", "points": 15, "text": "Archive chiffrée ouverte avec le mot de passe écrit dans le message"})
            else:
                node["family"] = "archive_encrypted" if container else node["family"]
                node["findings"].append({"code": "encrypted", "points": 0, "text": "Contenu chiffré : aucun mot de passe trouvé dans le message"})
                node["children"] += [{"name": n[:300], "size": 0, "sha256": "", "kind": "unknown", "family": ft.EXT_FAMILY.get(ft.ext_of(n), "unknown"), "closed": True,
                                      "findings": [], "yara": [], "children": []} for n in unpacked.names]
        for inner, content in unpacked.files:
            if not self._child(node, content, inner, depth, blind or bool(unpacked.password)):
                break

    def _yara(self, node: dict, data: bytes, kind: str, name: str, texts: list) -> None:
        seen = set()
        for filetype, content in ((kind, data), *texts[:12]):
            left, before = min(yr.SCAN_TIMEOUT, self.budget.left()), self.yara.timeouts
            if left <= 0.05:
                self.budget.late = True
                break
            hits = self.yara.scan(content, filetype, name, left)
            self.budget.late |= self.yara.timeouts > before
            for hit in hits:
                if hit["rule"] not in seen:
                    seen.add(hit["rule"])
                    node["yara"].append(hit)

    def _clam(self, node: dict, data: bytes) -> None:
        try:
            found = clam.instream(data, self.clamd, min(8.0, max(1.0, self.budget.left())))
        except clam.ClamError as exc:
            self.clam_error = str(exc)
            return
        node["clamav"] = found


def _any(node: dict, test) -> bool:
    return bool(test(node)) or any(_any(child, test) for child in node["children"])


def walk(node: dict, path: str = "", closed=frozenset()):
    """(chemin affichable, nœud) de tout l'arbre ; le contenu d'un fichier dont l'empreinte est dans `closed` n'est pas parcouru."""
    here = f"{path}{' › ' if path else ''}{ft.clean_name(node['name'], 100) or 'sans nom'}"
    yield here, node
    if node["sha256"] and node["sha256"] in closed:
        return
    for child in node["children"]:
        yield from walk(child, here, closed)


def score_of(node: dict) -> int:
    return min(100, sum(f["points"] for f in node["findings"]))


# --------------------------------------------------------------------------- politique

def _matches_address(entry: str, addresses: list) -> bool:
    entry = entry.lower().lstrip("@")
    if "@" in entry:
        return entry in addresses
    return any(a.rpartition("@")[2] == entry or a.rpartition("@")[2].endswith("." + entry) for a in addresses)


def exempted(cfg: dict, context: dict) -> set:
    """Familles dont la politique est levée pour ce message. Expéditeur : seulement s'il est authentifié. Destinataire : tous
    les destinataires doivent être couverts (le message est le même pour tous)."""
    out: set = set()
    recipients = [r.lower() for r in context.get("recipients", []) if r]
    per_family = {family: set() for family in ft.FAMILIES}
    for item in cfg["exceptions"]:
        families = item.get("families") or list(ft.FAMILIES)
        if item["type"] == "sender":
            if context.get("authenticated") and _matches_address(item["value"], [context.get("sender", "").lower()]):
                out.update(families)
        else:
            covered = {r for r in recipients if _matches_address(item["value"], [r])}
            for family in families:
                per_family[family] |= covered
    if recipients:
        out |= {family for family, covered in per_family.items() if covered >= set(recipients)}
    return out


def option(text: str, limit: int = 170) -> str:
    """Texte sûr comme option d'un symbole Rspamd (il finit dans un en-tête)."""
    return re.sub(r"\s+", " ", re.sub(r"[\[\](){};,\x00-\x1f\x7f]", " ", ft.clean_name(text, limit * 2))).strip()[:limit]


class Decision:
    def __init__(self):
        self.symbols: dict = {}
        self.action, self.reasons, self.strip = "allow", [], []
        self.verdict, self.score, self.threat, self.sha256 = "clean", 0, "", ""
        self.path, self.per_path = "", {}       # fichier en cours d'examen ; action la plus forte demandée pour chaque fichier

    def symbol(self, name: str, text: str = "") -> None:
        options = self.symbols.setdefault(name, [])
        text = option(text)
        if text and text not in options and len(options) < 4:
            options.append(text)

    def policy(self, action: str, reason: str, digest: str = "") -> None:
        """Enregistre une décision de politique. « Retirer » s'applique à la pièce entière ; impossible sans empreinte : quarantaine."""
        if action == "allow":
            return
        if action == "strip" and not digest:
            action = "quarantine"
        if action == "strip" and digest not in self.strip:
            self.strip.append(digest)
        self.reasons.append({"action": action, "text": reason})
        if RANK[action] > RANK[self.per_path.get(self.path, "allow")]:
            self.per_path[self.path] = action
        if RANK[action] > RANK[self.action]:
            self.action = action
        self.symbol(POLICY_SYMBOLS[action], reason)

    def threat_found(self, verdict: str, effect: str, strong: str, soft: str, reason: str, threat: str, node: dict, points: int = 100) -> None:
        """Verdict d'un moteur (statique, YARA, ClamAV, empreinte) : symbole, et décision si l'effet choisi en demande une."""
        rank = {"clean": 0, "suspicious": 1, "malicious": 2}
        if rank[verdict] > rank[self.verdict] or (verdict == self.verdict and points > self.score):
            self.verdict, self.score, self.threat, self.sha256 = verdict, points, threat, node["sha256"]
        self.symbol(strong if effect in ("signal", "quarantine", "reject") else soft, reason)
        if effect in ("tag", "quarantine", "reject"):
            self.policy(effect, reason)


def decide(roots: list, cfg: dict, engines: dict, context: dict | None = None) -> Decision:
    """Applique la politique à des descriptions de fichiers. `roots` : [{"node", "digest" (empreinte de la pièce ou ""), "inline"}]"""
    context, out = context or {}, Decision()
    free = exempted(cfg, context)
    blocked = {h["sha256"]: h.get("note", "") for h in cfg["blocked_hashes"]}
    allowed = {h["sha256"] for h in cfg["allowed_hashes"]}
    limit = cfg["max_size_mb"] * MB
    attached = [r for r in roots if not r.get("inline") and r["node"]["kind"] != "eml"]
    if cfg["max_count"] and len(attached) > cfg["max_count"] and len(free) < len(ft.FAMILIES):
        out.policy(cfg["max_count_action"], f"{len(attached)} pièces jointes, {cfg['max_count']} au plus")
    for root in roots:
        digest = root.get("digest", "")
        for path, node in walk(root["node"], closed=allowed):      # jamais d'après le chemin affiché : l'expéditeur choisit les noms
            out.path = path
            if node["sha256"] and node["sha256"] in allowed:
                out.symbol("SPAMBUNTU_HASH_ALLOWED", path)
                continue
            _judge(out, node, path, cfg, engines, free, blocked, digest)
        out.path = ft.clean_name(root["node"]["name"], 100) or "sans nom"
        if limit and root["node"]["size"] > limit and root["node"]["family"] not in free:
            out.policy(cfg["max_size_action"], f"{ft.clean_name(root['node']['name'], 60)} : {root['node']['size'] / MB:.1f} Mo ({cfg['max_size_mb']} Mo au plus)", digest)
    return out


def _judge(out: Decision, node: dict, path: str, cfg: dict, engines: dict, free: set, blocked: dict, digest: str) -> None:
    family, ext = node["family"], ft.ext_of(node["name"])
    if node["sha256"] and node["sha256"] in blocked:
        reason = f"{path} : empreinte interdite {blocked[node['sha256']]}".strip()
        action = cfg["blocked_hashes_action"]
        if action == "strip":
            out.symbol("SPAMBUNTU_FILE_OBSERVED", reason)
            out.policy("strip", reason, digest)
        else:
            out.threat_found("malicious", action, "SPAMBUNTU_HASH_BLOCKED", "SPAMBUNTU_FILE_OBSERVED", reason, "Empreinte interdite", node)
    # Déguisements : jamais levés par une exception d'expéditeur ou de destinataire.
    disguise = [("mismatch_action", node["mismatch"])] if node.get("mismatch") else []
    disguise += [("rtlo_action" if code == "rtlo" else "double_extension_action", text) for code, text in ft.name_tricks(node["name"])]
    for key, text in disguise:
        if cfg[key] != "allow":
            out.symbol("SPAMBUNTU_FILE_DISGUISED", f"{path} : {text}")
            out.policy(cfg[key], f"{path} : {text}", digest)
    if family in FAMILY_SYMBOLS:
        out.symbol(f"SPAMBUNTU_FILE_TYPE_{FAMILY_SYMBOLS[family]}", path)
    if family not in free:
        # L'extension autorisée ne vaut que pour un contenu de la même famille : pas pour un programme renommé, ni un .docx à macros.
        permitted = ext in cfg["allowed_extensions"] and not disguise and ft.EXT_FAMILY.get(ext, family) == family
        if not permitted:
            out.policy(cfg["policy"].get(family, "allow"), f"{path} : famille « {ft.FAMILIES[family][0]} »", digest)
        if ext and ext in cfg["blocked_extensions"]:
            out.policy(cfg["blocked_extensions_action"], f"{path} : extension .{ext} interdite", digest)
        lowered = node["name"].lower().replace("\\", "/").rsplit("/", 1)[-1]
        for pattern in cfg["blocked_names"]:
            if fnmatchcase(lowered, pattern.lower()):
                out.policy(cfg["blocked_names_action"], f"{path} : nom interdit ({pattern})", digest)
                break
    _threats(out, node, path, cfg, engines)


def _threats(out: Decision, node: dict, path: str, cfg: dict, engines: dict) -> None:
    points = score_of(node)
    if points >= SUSPICIOUS_AT:
        worst = sorted(node["findings"], key=lambda f: -f["points"])
        reason = f"{path} : {worst[0]['text']}"
        codes = {f["code"] for f in worst if f["points"] >= 30}
        if points >= MALICIOUS_AT:
            phish = codes & PHISH_CODES and not codes & {"html_smuggling", "command", "download"}
            out.threat_found("malicious", cfg["static_malicious"], "SPAMBUNTU_FILE_PHISHING" if phish else "SPAMBUNTU_FILE_MALICIOUS", "SPAMBUNTU_FILE_OBSERVED",
                             reason, worst[0]["text"], node, points)
        else:
            out.threat_found("suspicious", cfg["static_suspicious"], "SPAMBUNTU_FILE_SUSPICIOUS", "SPAMBUNTU_FILE_OBSERVED", reason, worst[0]["text"], node, points)
    for hit in node["yara"]:
        reason = f"{path} : {hit['rule']} {hit['text']}"
        if hit["severity"] == "observe":
            out.symbol("SPAMBUNTU_YARA_OBSERVED", reason)
        elif hit["severity"] == "malicious":
            out.threat_found("malicious", engines["yara"]["malicious"], "SPAMBUNTU_YARA_MALWARE", "SPAMBUNTU_YARA_OBSERVED", reason, f"YARA {hit['rule']}", node)
        else:
            out.threat_found("suspicious", engines["yara"]["suspicious"], "SPAMBUNTU_YARA_SUSPICIOUS", "SPAMBUNTU_YARA_OBSERVED", reason, f"YARA {hit['rule']}", node, 60)
    if node.get("clamav"):
        out.threat_found("malicious", engines["clamav"]["action"], "SPAMBUNTU_CLAMAV_MALWARE", "SPAMBUNTU_CLAMAV_OBSERVED", f"{path} : {node['clamav']}", node["clamav"], node)


# --------------------------------------------------------------------------- message complet

def analyze(raw: bytes, analyzer: Analyzer, context: dict | None = None, *, clam_all: bool = False) -> dict:
    """Analyse un message complet. `context` : {"sender", "recipients", "authenticated"}."""
    started, cfg = time.monotonic(), analyzer.cfg
    parts, text, truncated = up.read_mail(raw)
    small = " ".join(ft.as_text(p.data, 2000) for p in parts if 0 < len(p.data) <= 2000 and ft.ext_of(p.name) in ("txt", "text", ""))
    names = " ".join(p.name for p in parts)
    analyzer.start(f"{text}\n{small}\n{names}", clam_all)
    roots = []
    for part in parts:
        if part.content_type == "message/rfc822" and not part.data:
            roots.append({"node": {"name": part.name, "size": 0, "sha256": "", "kind": "eml", "family": "message", "findings": [], "yara": [], "children": []}, "inline": True})
        else:
            roots.append({"node": analyzer.tree(part.data, part.name), "digest": hashlib.sha256(part.data).hexdigest(), "inline": part.inline})
    return _result(roots, analyzer, decide(roots, cfg, analyzer.engines, context), started, "trop de pièces" if truncated else "")


def analyze_file(data: bytes, name: str, analyzer: Analyzer, text: str = "") -> dict:
    """Analyse un fichier isolé (essai depuis la console)."""
    started = time.monotonic()
    analyzer.start(text, True)
    roots = [{"node": analyzer.tree(data, name), "digest": hashlib.sha256(data).hexdigest()}]
    return _result(roots, analyzer, decide(roots, analyzer.cfg, analyzer.engines, {}), started, "")


def _result(roots: list, analyzer: Analyzer, decision: Decision, started: float, incomplete: str) -> dict:
    files = [{**_public(path, node), "action": decision.per_path.get(path, "allow")} for root in roots for path, node in walk(root["node"])]
    allowed = {h["sha256"] for h in analyzer.cfg["allowed_hashes"]}
    skipped = (n["skipped"] for root in roots for _, n in walk(root["node"], closed=allowed) if n.get("skipped") and n["sha256"] not in allowed)
    incomplete = incomplete or analyzer.budget.exhausted or (up.LATE if analyzer.budget.late else next(skipped, ""))
    late = analyzer.budget.late and RANK[decision.action] < RANK["quarantine"]            # seul le temps a manqué, et rien ne retient déjà le message
    if incomplete:
        decision.symbol("SPAMBUNTU_FILE_INCOMPLETE", incomplete)
        decision.policy(analyzer.cfg["incomplete_action"], f"analyse incomplète : {incomplete}")
    return {"ok": True, "verdict": decision.verdict, "score": decision.score, "threat": decision.threat, "sha256": decision.sha256, "action": decision.action,
            "reasons": decision.reasons[:20], "strip": decision.strip if decision.action != "reject" else [], **_accepted(roots, analyzer.cfg, decision),
            "symbols": [{"name": name, "options": options} for name, options in decision.symbols.items()], "files": files[:500], "count": len(files),
            "seen": list(dict.fromkeys(f["sha256"] for f in files if f["sha256"])),
            "cached": sum(1 for r in roots if r["node"].get("cached")), "incomplete": incomplete, "late": late, "clamav_error": analyzer.clam_error,
            "ms": int((time.monotonic() - started) * 1000)}


def _accepted(roots: list, cfg: dict, decision: Decision) -> dict:
    """Pièces que l'administrateur a acceptées, pour que le sandbox ne le contredise pas. « allowed » : empreinte autorisée, aucun
    contrôle ; « accepted » : contient un type sensible que la politique ou une exception laisse passer (son comportement reste jugé)."""
    allowed = {h["sha256"] for h in cfg["allowed_hashes"]}
    out: dict = {"allowed": [], "accepted": []}
    for root in roots:
        digest, nodes = root.get("digest", ""), list(walk(root["node"]))
        if digest and digest in allowed:
            out["allowed"].append(digest)
        elif digest and any(n["family"] in RISKY for _, n in nodes) and all(decision.per_path.get(path, "allow") == "allow" for path, _ in nodes):
            out["accepted"].append(digest)
    return out


def _public(path: str, node: dict) -> dict:
    points = score_of(node)
    return {"path": path, "depth": path.count(" › "), "name": ft.clean_name(node["name"]), "size": node["size"], "sha256": node["sha256"], "kind": node["kind"], "family": node["family"],
            "score": points, "verdict": "malicious" if points >= MALICIOUS_AT else "suspicious" if points >= SUSPICIOUS_AT else "clean",
            "findings": node["findings"], "yara": node["yara"],
            **{k: node[k] for k in ("clamav", "mismatch", "encrypted", "skipped", "closed", "cached") if k in node}}


# --------------------------------------------------------------------------- ligne de commande

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-files", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze", help="analyse un message lu sur l'entrée standard")
    a.add_argument("--sender", default="")
    a.add_argument("--recipient", action="append", default=[])
    a.add_argument("--authenticated", action="store_true", help="considère l'expéditeur comme authentifié")
    s = sub.add_parser("scan", help="analyse un fichier")
    s.add_argument("file")
    sub.add_parser("show", help="configuration active")
    args = ap.parse_args(argv)
    attachments, engines = load_config()
    if args.cmd == "show":
        print(json.dumps({"attachments": attachments, "engines": engines}, indent=2, ensure_ascii=False))
        return 0
    analyzer = Analyzer(attachments, engines)
    if args.cmd == "scan":
        try:
            data = Path(args.file).read_bytes()
        except OSError as exc:
            print(f"Lecture impossible : {exc.strerror}", file=sys.stderr)
            return 1
        result = analyze_file(data, os.path.basename(args.file), analyzer)
    else:
        result = analyze(sys.stdin.buffer.read(), analyzer, {"sender": args.sender, "recipients": args.recipient, "authenticated": args.authenticated}, clam_all=True)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
