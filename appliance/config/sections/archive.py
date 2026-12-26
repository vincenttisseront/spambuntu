"""Section « archive » : copie des messages reçus et envoyés, périmètre, durée de conservation, place, horodatage par un tiers.

Désactivée par défaut. Le service (archive/spambuntu_archived.py) et l'outil root lisent /etc/spambuntu-archive/archive.json ; le module Rspamd n'est
actif que si son fichier existe. Désactiver l'archivage n'efface rien : ce qui est archivé reste lisible et s'efface à son échéance.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import spambuntu_mail as mailcfg
from spambuntu_config import ConfigError, File, Plan, as_bool, as_domain, as_email, as_int, as_list, as_text, merge_defaults

NAME, TITLE = "archive", "Archivage du courrier"
CONF, RSPAMD = "/etc/spambuntu-archive/archive.json", "/etc/rspamd/local.d/spambuntu-archive.json"
MANAGED = (RSPAMD,)
DEFAULTS = {
    "enabled": False,
    "acknowledged": False,          # l'administrateur a pris connaissance de ce que l'archive prouve et de ce que l'organisation doit faire (RGPD)
    "inbound": True, "outbound": True,
    "quarantined": True,            # messages mis en quarantaine : reçus, donc archivés
    "only": [],                     # domaines concernés ; vide : tous les domaines protégés
    "exclude": [],                  # personnes ou domaines jamais archivés (médecine du travail, représentants du personnel…)
    "days": 365,
    "max_gb": 50,                   # 0 : pas de plafond propre
    "min_free_gb": 5,               # place laissée au courrier : en dessous, l'archivage s'arrête, pas la messagerie
    "tsa_url": "", "tsa_ca": "",
}


def _excluded(value, label: str) -> str:
    text = str(value).strip().lower().lstrip("@") if isinstance(value, str) else value
    return as_email(text, label).lower() if isinstance(text, str) and "@" in text else as_domain(text, label)


def validate(raw) -> dict:
    cfg = merge_defaults(raw, DEFAULTS, TITLE)
    for key, label in (("enabled", "Archivage"), ("acknowledged", "Prise de connaissance"), ("inbound", "Messages reçus"), ("outbound", "Messages envoyés"), ("quarantined", "Messages en quarantaine")):
        as_bool(cfg[key], label)
    cfg["only"] = as_list(cfg["only"], "Domaines concernés", as_domain, max_items=mailcfg.MAX_DOMAINS)
    cfg["exclude"] = as_list(cfg["exclude"], "Jamais archivés", _excluded, max_items=2000)
    cfg["days"] = as_int(cfg["days"], "Durée de conservation (jours)", 1, 3660)
    cfg["max_gb"] = as_int(cfg["max_gb"], "Taille maximale (Go)", 0, 100_000)
    cfg["min_free_gb"] = as_int(cfg["min_free_gb"], "Espace laissé libre (Go)", 1, 10_000)
    cfg["tsa_url"] = as_text(cfg["tsa_url"], "Service d'horodatage", max_len=500, pattern=r"https?://[^\s\"'<>@]+")
    ca = cfg["tsa_ca"]
    if not isinstance(ca, str) or len(ca) > 20000 or ca.strip() and not re.fullmatch(r"(-----BEGIN CERTIFICATE-----\s[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----\s*)+", ca.strip().replace("\r", "") + "\n"):
        raise ConfigError("Certificat de l'autorité d'horodatage : certificats au format PEM attendus")
    cfg["tsa_ca"] = ca.strip().replace("\r", "")
    if cfg["enabled"]:
        if not cfg["acknowledged"]:
            raise ConfigError("Cochez la case qui confirme que votre organisation a traité les points listés (information des personnes, durée, accès)")
        if not cfg["inbound"] and not cfg["outbound"]:
            raise ConfigError("Choisissez au moins un sens : messages reçus ou messages envoyés")
    return cfg


def render(cfg, ctx) -> Plan:
    if cfg == DEFAULTS and not Path(CONF).exists():                 # jamais réglée : la passerelle se comporte comme avant
        return Plan()
    shared = {**{k: cfg[k] for k in DEFAULTS if k != "acknowledged"}, "domains": ctx.domains}
    files = {CONF: File(json.dumps(shared, ensure_ascii=False, indent=1) + "\n", 0o640, "root:spambuntu-archive")}
    if cfg["enabled"]:
        files[RSPAMD] = File(json.dumps({"enabled": True}) + "\n")
    return Plan(files=files)
