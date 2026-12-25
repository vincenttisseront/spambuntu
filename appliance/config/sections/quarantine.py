"""Section « quarantine » : conservation des messages retenus et service interne de remise.

La remise d'une copie (libération pour un seul destinataire, résumé, copie à un analyste) passe par un service SMTP
privé de Postfix : un socket que seuls root et Postfix peuvent ouvrir, sans nouvelle analyse du message.
"""
from spambuntu_config import ConfigError, Plan, as_bool, as_int, as_text, merge_defaults

NAME, TITLE, ORDER = "quarantine", "Quarantaine", 90
DEFAULTS = {
    "purge": True,                      # nettoyage automatique
    "days": 30,                         # conservation, en jours : courrier ordinaire
    "reserved_days": 30,                # messages réservés à l'administrateur
    "folders": {},                      # {"spam": 14} : durée propre à un dossier
    "max_mb": 4096,                     # taille totale des messages retenus ; 0 : sans plafond
}
SERVICE = "spambuntu-inject"
OPTIONS = (
    "syslog_name=postfix/inject", "smtpd_milters=", "content_filter=", "smtpd_proxy_filter=",
    "receive_override_options=no_header_body_checks,no_unknown_recipient_checks,no_milters",
    "mynetworks=127.0.0.0/8", "smtpd_client_restrictions=permit_mynetworks,reject", "smtpd_helo_required=no", "smtpd_helo_restrictions=",
    "smtpd_sender_restrictions=", "smtpd_relay_restrictions=permit_mynetworks,reject", "smtpd_recipient_restrictions=permit_mynetworks,reject",
    "smtpd_data_restrictions=", "smtpd_end_of_data_restrictions=", "smtpd_tls_security_level=none", "smtpd_sasl_auth_enable=no",
    "smtpd_client_connection_count_limit=0", "smtpd_client_connection_rate_limit=0", "smtpd_client_message_rate_limit=0",
    "smtpd_client_recipient_rate_limit=0",
)


def validate(raw) -> dict:
    cfg = merge_defaults(raw, DEFAULTS, TITLE)
    as_bool(cfg["purge"], "Nettoyage automatique")
    cfg["days"] = as_int(cfg["days"], "Conservation du courrier ordinaire (jours)", 1, 365)
    cfg["reserved_days"] = as_int(cfg["reserved_days"], "Conservation des messages réservés (jours)", 1, 365)
    if not isinstance(cfg["folders"], dict) or len(cfg["folders"]) > 100:
        raise ConfigError("Conservation par dossier : 100 dossiers au plus")
    cfg["folders"] = {as_text(k, "Dossier", empty=False, max_len=30, pattern=r"[a-z0-9_]{1,30}"): as_int(v, f"Conservation du dossier {k} (jours)", 1, 365)
                      for k, v in cfg["folders"].items()}
    cfg["max_mb"] = as_int(cfg["max_mb"], "Taille maximale de la quarantaine (Mo)", 0, 10_000_000)
    if 0 < cfg["max_mb"] < 100:
        raise ConfigError("Taille maximale de la quarantaine : 100 Mo au moins, ou 0 pour ne pas la limiter")
    return cfg


def render(cfg, ctx) -> Plan:
    line = f"{SERVICE} unix y - n - 10 smtpd " + " ".join(f"-o {option}" for option in OPTIONS)
    return Plan(master={f"{SERVICE}/unix": line})
