"""Pièces jointes : politique par famille, noms, tailles, exceptions et empreintes. Lue par spambuntu-filed (sans rechargement), sauf
les deux réglages dont le module de Rspamd a besoin quand le service ne répond pas."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from spambuntu_config import ConfigError, File, Plan, as_bool, as_choice, as_domain, as_email, as_int, as_list, as_text, merge_defaults

sys.path.append(str(Path(__file__).resolve().parents[2] / "files"))
import spambuntu_files as files  # noqa: E402

NAME, TITLE = "attachments", "Pièces jointes"
DEFAULTS = files.ATTACHMENTS
PATH = "/etc/spambuntu-files/attachments.json"
RSPAMD = "/etc/rspamd/local.d/spambuntu-files.json"
MANAGED = (PATH, RSPAMD)
VERDICT_EFFECTS = {"observe": "Observer, sans effet", "signal": "Signaler (30 points)", "tag": "Marquer le message", "quarantine": "Quarantaine", "reject": "Rejeter"}
_LABELS = {"blocked_extensions_action": "Extensions interdites", "blocked_names_action": "Noms interdits", "max_size_action": "Taille maximale", "max_count_action": "Nombre maximal",
           "mismatch_action": "Extension trompeuse", "double_extension_action": "Double extension", "rtlo_action": "Nom inversé"}
_NUMBERS = {"max_size_mb": ("Taille maximale d'une pièce (Mo)", 0, 500), "max_count": ("Nombre maximal de pièces", 0, 200), "max_depth": ("Niveaux d'imbrication", 1, 10),
            "max_files": ("Fichiers analysés par message", 10, 5000), "max_file_mb": ("Taille analysée par fichier (Mo)", 1, 100), "max_unpacked_mb": ("Volume décompressé par message (Mo)", 10, 1000),
            "timeout_s": ("Durée d'analyse d'un message (s)", 3, 20), "cache_hours": ("Conservation des résultats (heures)", 1, 168)}


def _extension(value, label):
    text = as_text(value, label, max_len=20, empty=False).lower().lstrip("*").lstrip(".")
    if not re.fullmatch(r"[a-z0-9][a-z0-9_+-]{0,18}", text):
        raise ConfigError(f"{label} : extension invalide « {str(value)[:30]} » (exemple : exe)")
    return text


def _pattern(value, label):
    text = as_text(value, label, max_len=100, empty=False)
    if re.search(r"[/\\]", text) or not re.sub(r"[*?.\s]", "", text):
        raise ConfigError(f"{label} : motif invalide « {text[:40]} » (exemple : facture*.zip)")
    return text


def address(value, label) -> str:
    """Adresse complète ou domaine (« @domaine » accepté) : un domaine couvre aussi ses sous-domaines."""
    text = as_text(value, label, max_len=320, empty=False).lower()
    return as_email(text, label) if "@" in text.lstrip("@") else as_domain(text.lstrip("@"), label)


def _exception(value, label):
    if not isinstance(value, dict) or set(value) - {"type", "value", "families"}:
        raise ConfigError(f"{label} : entrée mal formée")
    as_choice(value.get("type"), f"{label} (type)", ("sender", "recipient"))
    families = value.get("families") or []
    if not isinstance(families, list):
        raise ConfigError(f"{label} : familles mal formées")
    for family in families:
        as_choice(family, f"{label} (famille)", files.ft.FAMILIES)
    return {"type": value["type"], "value": address(value.get("value", ""), label), "families": [f for f in files.ft.FAMILIES if f in families]}


def _hash(value, label):
    if not isinstance(value, dict) or set(value) - {"sha256", "note"}:
        raise ConfigError(f"{label} : entrée mal formée")
    digest = str(value.get("sha256", "")).strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ConfigError(f"{label} : « {digest[:40]} » n'est pas une empreinte SHA-256 (64 caractères hexadécimaux)")
    return {"sha256": digest, "note": as_text(value.get("note", ""), f"{label} (note)", max_len=100)}


def validate(raw) -> dict:
    cfg = merge_defaults(raw, DEFAULTS, TITLE)
    as_bool(cfg["enabled"], "Analyse des pièces jointes")
    as_bool(cfg["open_passwords"], "Ouverture des archives chiffrées")
    cfg["policy"] = merge_defaults(cfg["policy"], DEFAULTS["policy"], "Politique par famille")
    for family, action in cfg["policy"].items():
        as_choice(action, files.ft.FAMILIES[family][0], files.ACTIONS)
    for key, label in _LABELS.items():
        as_choice(cfg[key], label, files.ACTIONS)
    as_choice(cfg["static_malicious"], "Fichier malveillant", [e for e in VERDICT_EFFECTS if e != "signal"])
    as_choice(cfg["static_suspicious"], "Fichier suspect", VERDICT_EFFECTS)
    as_choice(cfg["incomplete_action"], "Analyse incomplète", ("allow", "tag", "quarantine"))
    as_choice(cfg["service_down_action"], "Service d'analyse arrêté", ("allow", "quarantine", "defer"))
    as_choice(cfg["blocked_hashes_action"], "Empreintes interdites", ("strip", "quarantine", "reject"))
    for key, (label, low, high) in _NUMBERS.items():
        cfg[key] = as_int(cfg[key], label, low, high)
    cfg["blocked_extensions"] = as_list(cfg["blocked_extensions"], "Extensions interdites", _extension, max_items=300)
    cfg["allowed_extensions"] = as_list(cfg["allowed_extensions"], "Extensions autorisées", _extension, max_items=300)
    both = set(cfg["blocked_extensions"]) & set(cfg["allowed_extensions"])
    if both:
        raise ConfigError(f"L'extension .{sorted(both)[0]} est à la fois interdite et autorisée")
    cfg["blocked_names"] = as_list(cfg["blocked_names"], "Noms interdits", _pattern, max_items=200)
    cfg["exceptions"] = as_list(cfg["exceptions"], "Exceptions", _exception, max_items=500)
    for key, label in (("blocked_hashes", "Empreintes interdites"), ("allowed_hashes", "Empreintes autorisées")):
        cfg[key] = as_list(cfg[key], label, _hash, max_items=5000)
        if len({h["sha256"] for h in cfg[key]}) != len(cfg[key]):
            seen: dict = {}
            for item in cfg[key]:
                seen.setdefault(item["sha256"], item)
            cfg[key] = list(seen.values())
    clash = {h["sha256"] for h in cfg["blocked_hashes"]} & {h["sha256"] for h in cfg["allowed_hashes"]}
    if clash:
        raise ConfigError(f"L'empreinte {sorted(clash)[0][:16]}… est à la fois interdite et autorisée")
    return cfg


def render(cfg: dict, ctx) -> Plan:
    return Plan(files={PATH: File(json.dumps(cfg, indent=1, ensure_ascii=False) + "\n", 0o640, "root:spambuntu-filed"),
                       RSPAMD: File(json.dumps({"service_down": cfg["service_down_action"], "incomplete": cfg["incomplete_action"]}) + "\n")})
