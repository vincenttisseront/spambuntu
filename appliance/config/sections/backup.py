"""Sauvegarde planifiée : fréquence, conservation, phrase secrète, copie vers un serveur SFTP. Exécution : admin/spambuntu_backup.py."""
from __future__ import annotations

import re

from spambuntu_config import ConfigError, Plan, as_bool, as_choice, as_host, as_int, as_text, merge_defaults

NAME, TITLE = "backup", "Sauvegarde planifiée"
SECRETS = ("passphrase",)
FREQUENCIES = {"daily": "Tous les jours", "weekly": "Toutes les semaines"}
WEEKDAYS = {str(i): n for i, n in enumerate(("Lundi", "Mardi", "Mercredi", "Jeudi", "Vendredi", "Samedi", "Dimanche"))}
TARGETS = {"local": "Sur l'appliance seulement", "sftp": "Sur l'appliance et un serveur SFTP"}
MIN_PASSPHRASE = 12
DEFAULTS = {"enabled": False, "frequency": "daily", "weekday": "6", "hour": 2, "keep": 14, "passphrase": "", "target": "local",
            "sftp_host": "", "sftp_port": 22, "sftp_user": "", "sftp_path": "", "sftp_host_key": ""}
HOST_KEY_RE = r"(ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|ssh-rsa) [A-Za-z0-9+/=]{40,1000}"


def check_passphrase(value) -> str:
    if not isinstance(value, str) or len(value) > 500 or re.search(r"[\x00-\x1f\x7f]", value):
        raise ConfigError("Phrase secrète : 500 caractères au plus, sur une seule ligne")
    if value and len(value) < MIN_PASSPHRASE:
        raise ConfigError(f"Phrase secrète : au moins {MIN_PASSPHRASE} caractères")
    return value


def validate(raw) -> dict:
    cfg = merge_defaults(raw, DEFAULTS, TITLE)
    as_bool(cfg["enabled"], "Sauvegarde planifiée")
    as_choice(cfg["frequency"], "Fréquence", FREQUENCIES)
    as_choice(cfg["weekday"], "Jour", WEEKDAYS)
    cfg["hour"] = as_int(cfg["hour"], "Heure", 0, 23)
    cfg["keep"] = as_int(cfg["keep"], "Sauvegardes conservées", 1, 365)
    check_passphrase(cfg["passphrase"])
    as_choice(cfg["target"], "Destination", TARGETS)
    cfg["sftp_host"] = as_host(cfg["sftp_host"], "Serveur SFTP") if cfg["sftp_host"] else ""
    cfg["sftp_port"] = as_int(cfg["sftp_port"], "Port SFTP", 1, 65535)
    cfg["sftp_user"] = as_text(cfg["sftp_user"], "Compte SFTP", max_len=64, pattern=r"[A-Za-z0-9_][A-Za-z0-9._@-]*")
    cfg["sftp_path"] = as_text(cfg["sftp_path"], "Répertoire distant", max_len=300, pattern=r"[A-Za-z0-9_./ -]+")
    cfg["sftp_host_key"] = as_text(cfg["sftp_host_key"], "Clé du serveur SFTP", max_len=1200, pattern=HOST_KEY_RE)
    if cfg["enabled"] and cfg["target"] == "sftp" and not (cfg["sftp_host"] and cfg["sftp_user"] and cfg["sftp_host_key"]):
        raise ConfigError("Copie SFTP : indiquez le serveur et le compte, puis acceptez la clé du serveur")
    return cfg


def render(cfg: dict, ctx) -> Plan:
    if cfg["enabled"] and not cfg["passphrase"]:
        raise ConfigError("Sauvegarde planifiée : choisissez une phrase secrète")
    return Plan()
