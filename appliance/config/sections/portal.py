"""Section « portal » : portail des utilisateurs (adresse publique, port, pages ouvertes, listes personnelles).

Le portail ne lit que ce qui est écrit ici dans /etc/spambuntu-portal. Le certificat appartient à la section « tls ».
Les listes personnelles sont conservées par spambuntu-portalctl, qui les transmet aussi à Rspamd (spambuntu_users).
"""
import base64
import json
import re

import spambuntu_mail as mailcfg
from spambuntu_config import ConfigError, File, Plan, as_bool, as_domain, as_int, as_list, merge_defaults

NAME, TITLE, ORDER = "portal", "Portail des utilisateurs", 60
OWNER = "root:spambuntu-portal"
PAGES = ("messages", "lists", "preferences", "report")
DEFAULTS = {
    "enabled": True,
    "public_url": "",                   # https://quarantaine.exemple.fr:8445 ; vide : aucun lien ni accès des utilisateurs
    "port": 8445,
    "pages": {"messages": True, "lists": True, "preferences": True, "report": True},
    "request_link": True,               # page d'accueil : recevoir un lien d'accès par courriel
    "session_minutes": 30,
    "lists": {"safe": True, "block": True, "domains": True, "max_entries": 200, "forbidden": []},
    "generation": 1,                    # augmenter ce nombre invalide tous les liens et toutes les sessions en cours
}
MANAGED = ("/etc/spambuntu-portal/logo.png",)
RESERVED_PORTS = (25, 53, 465, 587, 6379, 8443, 8444, 11332, 11333, 11334, 11340, 11341, 11342, 11343, 11347)


def _url(value) -> str:
    if value == "":
        return ""
    text = value.strip().rstrip("/") if isinstance(value, str) else ""
    m = re.fullmatch(r"https://([^/:?#@\s]{1,253})(?::(\d{1,5}))?", text)
    if not m or not mailcfg.HOSTNAME_RE.fullmatch(m.group(1)) or (m.group(2) and not 1 <= int(m.group(2)) <= 65535):
        raise ConfigError("Adresse publique du portail : « https://nom[:port] » attendu, sans chemin")
    return text.lower()


def validate(raw) -> dict:
    cfg = merge_defaults(raw, DEFAULTS, TITLE)
    cfg["pages"] = merge_defaults(cfg["pages"], DEFAULTS["pages"], TITLE)
    cfg["lists"] = merge_defaults(cfg["lists"], DEFAULTS["lists"], TITLE)
    as_bool(cfg["enabled"], "Activation du portail")
    cfg["public_url"] = _url(cfg["public_url"])
    cfg["port"] = as_int(cfg["port"], "Port", 1, 65535)
    if cfg["port"] in RESERVED_PORTS:
        raise ConfigError(f"Port : {cfg['port']} est déjà utilisé par l'appliance")
    for name, value in cfg["pages"].items():
        as_bool(value, f"Page {name}")
    as_bool(cfg["request_link"], "Demande de lien par courriel")
    cfg["session_minutes"] = as_int(cfg["session_minutes"], "Durée d'une session (minutes)", 5, 480)
    lists = cfg["lists"]
    for name in ("safe", "block", "domains"):
        as_bool(lists[name], "Listes personnelles")
    lists["max_entries"] = as_int(lists["max_entries"], "Entrées par utilisateur", 1, 1000)
    lists["forbidden"] = as_list(lists["forbidden"], "Domaines qu'un utilisateur ne peut pas approuver", as_domain, max_items=500)
    cfg["generation"] = as_int(cfg["generation"], "Génération des liens", 1, 1_000_000_000)
    return cfg


def render(cfg, ctx) -> Plan:
    digest = ctx.sections.get("digest") or {}
    brand = digest.get("brand") or {}
    public = {
        "enabled": cfg["enabled"], "public_url": cfg["public_url"], "pages": cfg["pages"], "request_link": cfg["request_link"] and bool(cfg["public_url"]),
        "session_minutes": cfg["session_minutes"], "generation": cfg["generation"],
        "language": (digest.get("language") or {}).get("default", "fr"), "timezone": (digest.get("schedule") or {}).get("timezone", ""),
        "brand": {"name": brand.get("name", ""), "color": brand.get("color", ""), "logo": bool(brand.get("logo"))},
    }
    files = {
        "/etc/spambuntu-portal/portal.json": File(json.dumps(public, indent=2, ensure_ascii=False) + "\n", 0o640, OWNER),
        "/etc/spambuntu-portal/portal.env": File(f"# Géré par Spambuntu : ne pas modifier\nPORTAL_BIND=0.0.0.0:{cfg['port']}\n", 0o640, OWNER),
    }
    if brand.get("logo"):
        files["/etc/spambuntu-portal/logo.png"] = File(base64.b64decode(brand["logo"]).decode("utf-8", "surrogateescape"), 0o640, OWNER)
    return Plan(files=files, restart={"spambuntu-portal.service": ["/etc/spambuntu-portal/portal.env"]})


def after_apply(cfg) -> str | None:
    """Les listes personnelles suivent les nouveaux droits sans attendre le prochain passage de la minuterie."""
    import spambuntu_users as users
    users.publish_lists()
    return None
