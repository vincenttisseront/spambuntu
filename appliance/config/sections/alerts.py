"""Alertes : à qui, à partir de quelle gravité, sur quoi, et quand se taire. Envoi : admin/spambuntu_alerts.py (toutes les minutes)."""
from __future__ import annotations

import json
import re
import urllib.parse

from spambuntu_config import ConfigError, Plan, as_bool, as_choice, as_email, as_int, as_list, as_text, merge_defaults

NAME, TITLE = "alerts", "Alertes"
SECRETS = ("webhook_url",)                      # l'adresse d'un webhook donne le droit d'y écrire
SEVERITIES = {"info": "Information", "warning": "Avertissement", "critical": "Critique"}
CHECKS = {
    "service": "Service arrêté ou tâche en échec", "queue": "File d'attente trop longue", "disk": "Disque presque plein", "memory": "Mémoire saturée",
    "clock": "Horloge non synchronisée", "signature": "Signatures antivirus trop anciennes", "certificate": "Certificat bientôt expiré",
    "malware": "Pic de logiciels malveillants", "rejected": "Pic de rejets", "external": "Serveur de messagerie ou DNS injoignable",
    "ai": "Analyse IA en panne", "worker": "Worker du sandbox muet", "siem": "Export SIEM interrompu", "backup": "Sauvegarde planifiée en échec",
    "login": "Échecs de connexion à la console", "audit": "Journal d'audit altéré", "update": "Mise à jour disponible",
    "compromise": "Compte d'un nœud Boîtes peut-être compromis",
}
RECENT_ITEMS = {"checks": ("compromise",)}      # ajouté après la 0.5.0, qui refuserait tout le fichier (spambuntu_config.store)
FORMATS = {"teams": "Microsoft Teams (Workflows)", "slack": "Slack", "mattermost": "Mattermost", "generic": "JSON générique", "custom": "Modèle personnalisé"}
PLACEHOLDERS = ("event", "severity", "host", "title", "text", "date")
DEFAULTS = {
    "enabled": False, "recipients": [], "sender": "", "min_severity": "warning", "group_minutes": 5, "reminder_hours": 24, "recovery": True,
    "quiet": False, "quiet_start": "22:00", "quiet_end": "07:00", "quiet_critical": True, "checks": list(CHECKS),
    "queue_max": 500, "disk_percent": 85, "signature_days": 3, "certificate_days": 21, "malware_hour": 50, "rejected_hour": 2000, "login_failures": 20,
    "webhook": False, "webhook_url": "", "webhook_format": "teams", "webhook_template": "",
}
TIME = r"([01]\d|2[0-3]):[0-5]\d"


def fill(template: str, values: dict) -> str:
    """Remplace {{champ}} dans un modèle JSON ; chaque valeur est échappée pour rester dans sa chaîne."""
    return re.sub(r"\{\{\s*(\w+)\s*\}\}", lambda m: json.dumps(str(values.get(m.group(1), "")), ensure_ascii=False)[1:-1], template)


def validate(raw) -> dict:
    cfg = merge_defaults(raw, DEFAULTS, TITLE)
    as_bool(cfg["enabled"], "Alertes par courriel")
    cfg["recipients"] = as_list(cfg["recipients"], "Destinataires", as_email, max_items=20)
    cfg["sender"] = as_email(cfg["sender"], "Expéditeur") if cfg["sender"] else ""
    as_choice(cfg["min_severity"], "Gravité minimale", SEVERITIES)
    cfg["group_minutes"] = as_int(cfg["group_minutes"], "Regroupement (minutes)", 0, 120)
    cfg["reminder_hours"] = as_int(cfg["reminder_hours"], "Rappel (heures)", 0, 168)
    for key, label in (("recovery", "Retour à la normale"), ("quiet", "Heures calmes"), ("quiet_critical", "Alertes critiques pendant les heures calmes"),
                       ("webhook", "Webhook")):
        as_bool(cfg[key], label)
    for key, label in (("quiet_start", "Début des heures calmes"), ("quiet_end", "Fin des heures calmes")):
        cfg[key] = as_text(cfg[key], label, max_len=5, empty=False, pattern=TIME)
    if cfg["quiet"] and cfg["quiet_start"] == cfg["quiet_end"]:
        raise ConfigError("Heures calmes : le début et la fin doivent être différents")
    cfg["checks"] = as_list(cfg["checks"], "Surveillances", lambda v, label: as_choice(v, label, CHECKS), max_items=len(CHECKS))
    cfg["checks"] = [c for c in CHECKS if c in cfg["checks"]]
    for key, label, low, high in (("queue_max", "Messages en attente", 1, 1000000), ("disk_percent", "Remplissage du disque (%)", 50, 99),
                                  ("signature_days", "Âge des signatures (jours)", 1, 60), ("certificate_days", "Expiration des certificats (jours)", 1, 90),
                                  ("malware_hour", "Logiciels malveillants par heure", 1, 1000000), ("rejected_hour", "Rejets par heure", 1, 10000000),
                                  ("login_failures", "Échecs de connexion par heure", 3, 10000)):
        cfg[key] = as_int(cfg[key], label, low, high)
    url = as_text(cfg["webhook_url"], "Adresse du webhook", max_len=2000)
    if url:
        try:
            parts = urllib.parse.urlsplit(url)
            good = parts.scheme == "https" and parts.hostname and not parts.username and (parts.port or 443) and re.fullmatch(r"[\x21-\x7e]+", url)
        except ValueError:
            good = False
        if not good:
            raise ConfigError("Adresse du webhook : une adresse https:// complète est attendue")
    cfg["webhook_url"] = url
    as_choice(cfg["webhook_format"], "Format du webhook", FORMATS)
    if not isinstance(cfg["webhook_template"], str) or len(cfg["webhook_template"]) > 20000:
        raise ConfigError("Modèle du webhook : 20 000 caractères au plus")
    cfg["webhook_template"] = cfg["webhook_template"].strip()
    if cfg["webhook_format"] == "custom" or cfg["webhook_template"]:
        unknown = set(re.findall(r"\{\{\s*(\w+)\s*\}\}", cfg["webhook_template"])) - set(PLACEHOLDERS)
        if unknown:
            raise ConfigError(f"Modèle du webhook : champ inconnu « {sorted(unknown)[0]} » (connus : {', '.join(PLACEHOLDERS)})")
        try:
            json.loads(fill(cfg["webhook_template"], {k: 'essai "x"\n' for k in PLACEHOLDERS}))
        except ValueError as exc:
            raise ConfigError(f"Modèle du webhook : ce n'est pas du JSON valide ({exc})") from None
    if cfg["enabled"] and not cfg["recipients"]:
        raise ConfigError("Alertes : indiquez au moins un destinataire")
    return cfg


def render(cfg: dict, ctx) -> Plan:
    if cfg["webhook"] and not cfg["webhook_url"]:
        raise ConfigError("Webhook : indiquez son adresse")
    return Plan()                                       # rien à écrire ailleurs : le programme d'alerte relit cette section
