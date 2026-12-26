"""Protection des liens : analyse, exploration, listes, réécriture et contrôle au clic (service spambuntu-linkd).

Cette section écrit aussi la configuration des bannières (section « banners ») : les deux sont appliquées par le même service,
en une seule modification du message.
"""
import hashlib
import hmac
import json
import re
import sys
import urllib.parse
from pathlib import Path

from spambuntu_config import ConfigError, File, Plan, as_bool, as_choice, as_domain, as_email, as_host, as_int, as_list, as_network, as_text, merge_defaults

NAME, TITLE = "links", "Protection des liens"
ORDER = 60                                               # après les sections dont elle lit les réglages (portail, annuaire)
SECRETS = ("proxy_auth",)
SECRET_TARGETS = {"proxy_auth": ("proxy",)}
LINKD_CONF, LINKD_KEY = "/etc/spambuntu-links/links.json", "/etc/spambuntu-links/links.key"
PORTAL_CONF, PORTAL_KEY = "/etc/spambuntu-portal/links.json", "/etc/spambuntu-portal/links.key"
RSPAMD_CONF = "/etc/rspamd/local.d/spambuntu-links.json"
GROUPS_CONF = "/etc/spambuntu-links/groups.json"
MANAGED = (LINKD_CONF, LINKD_KEY, GROUPS_CONF, PORTAL_CONF, PORTAL_KEY, RSPAMD_CONF)
MASTER_KEY = Path("/etc/spambuntu-portal/portal.key")
SHARED_KEY = Path("/etc/spambuntu-secours/links.key")     # passerelle de secours : ses liens s'ouvrent sur le portail de la principale

ACTIONS = ("none", "tag", "quarantine", "reject")
DEFAULTS = {
    "mode": "monitor",                                   # off, monitor (observation : aucun effet sur la livraison), enforce
    "policy": {"malicious": "quarantine", "suspicious": "none"},
    "scan_qr": True,
    "trusted": [], "blocked": [],
    "explore": {"enabled": False, "which": "unknown", "max_links": 5, "timeout": 8, "agent": "", "exclude": [], "max_file_mb": 10, "scan_files": True, "ai": False},
    "proxy": "", "proxy_auth": "", "deny_networks": [],
    "feeds": {"urls": [], "hours": 6, "private": False},
    "portal_url": "",                                    # vide : adresse réglée sur la page du portail
    "rewrite": {"enabled": False, "which": "untrusted", "exclude": [], "apply_to": "all", "apply_domains": [], "apply_groups": [], "exclude_recipients": [], "held": False},
    "rewrite_signed": False, "keep_invites": True,
    "click": {"explore": True, "timeout": 6, "suspicious": "warn", "malicious": "block", "allow_continue": True, "fallback": "warn",
              "log": "full", "log_ip": False, "keep_days": 90},
    "strip_failure": "defer",                            # pièce à retirer, service arrêté : différer le message ou le livrer entier
}


def as_portal_url(value, label: str = "Adresse du portail") -> str:
    value = as_text(value, label, max_len=300).rstrip("/")
    if not value:
        return ""
    try:
        parts = urllib.parse.urlsplit(value)
        port = parts.port
    except ValueError:
        raise ConfigError(f"{label} : port invalide") from None
    if parts.scheme != "https" or not parts.hostname or parts.path or parts.query or parts.fragment or parts.username:
        raise ConfigError(f"{label} : écrivez https://nom-du-portail ou https://nom-du-portail:port, sans chemin")
    return f"https://{as_host(parts.hostname, label)}" + (f":{port}" if port and port != 443 else "")


def as_feed(value, label: str) -> str:
    value = as_text(value, label, max_len=1000, empty=False)
    parts = urllib.parse.urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or not re.fullmatch(r"[\x21-\x7e]+", value):
        raise ConfigError(f"{label} : adresse http(s) attendue « {value[:80]} »")
    as_host(parts.hostname, label)
    return value


def as_target(value, label: str) -> str:
    """Adresse de courriel ou domaine."""
    return as_email(value, label) if isinstance(value, str) and "@" in value.strip().lstrip("@") else as_domain(str(value).strip().lstrip("@"), label)


def validate(raw):
    cfg = merge_defaults(raw, DEFAULTS, TITLE)
    for key in ("policy", "explore", "feeds", "rewrite", "click"):
        cfg[key] = merge_defaults(cfg[key], DEFAULTS[key], TITLE)
    as_choice(cfg["mode"], "Mode", ("off", "monitor", "enforce"))
    for verdict in ("malicious", "suspicious"):
        as_choice(cfg["policy"][verdict], "Politique", ACTIONS)
    for key, label in (("scan_qr", "Codes QR"), ("rewrite_signed", "Messages signés"), ("keep_invites", "Invitations")):
        as_bool(cfg[key], label)
    cfg["trusted"] = as_list(cfg["trusted"], "Domaines de confiance", as_domain, max_items=5000)
    cfg["blocked"] = as_list(cfg["blocked"], "Domaines bloqués", as_domain, max_items=20000)
    both = set(cfg["trusted"]) & set(cfg["blocked"])
    if both:
        raise ConfigError(f"Le domaine {sorted(both)[0]} est à la fois bloqué et de confiance : retirez-le de l'une des deux listes")

    e = cfg["explore"]
    for key in ("enabled", "scan_files", "ai"):
        as_bool(e[key], "Exploration")
    as_choice(e["which"], "Liens explorés", ("suspicious", "unknown", "all"))
    e["max_links"] = as_int(e["max_links"], "Liens explorés par message", 1, 20)
    e["timeout"] = as_int(e["timeout"], "Durée d'exploration", 2, 15)
    e["max_file_mb"] = as_int(e["max_file_mb"], "Taille des fichiers téléchargés", 1, 30)
    e["agent"] = as_text(e["agent"], "Navigateur annoncé", max_len=300, pattern=r"[\x20-\x7e]+")
    e["exclude"] = as_list(e["exclude"], "Sites jamais visités", as_domain)
    cfg["proxy"] = as_text(cfg["proxy"], "Proxy sortant", max_len=300)
    if cfg["proxy"]:
        try:
            parts = urllib.parse.urlsplit(cfg["proxy"])
            port = parts.port or 3128
        except ValueError:
            raise ConfigError("Proxy sortant : port invalide") from None
        if parts.scheme != "http" or parts.path.strip("/") or parts.username or parts.query:
            raise ConfigError("Proxy sortant : écrivez http://nom-ou-adresse:port (l'identifiant se saisit à part)")
        cfg["proxy"] = f"http://{as_host(parts.hostname or '', 'Proxy sortant')}:{port}"
    cfg["proxy_auth"] = as_text(cfg["proxy_auth"], "Identifiants du proxy", max_len=300)
    if cfg["proxy_auth"] and ":" not in cfg["proxy_auth"]:
        raise ConfigError("Identifiants du proxy : écrivez utilisateur:motdepasse")
    cfg["deny_networks"] = as_list(cfg["deny_networks"], "Réseaux jamais contactés", as_network, max_items=100)

    f = cfg["feeds"]
    f["urls"] = as_list(f["urls"], "Listes de menaces", as_feed, max_items=20)
    f["hours"] = as_int(f["hours"], "Actualisation des listes", 1, 168)
    as_bool(f["private"], "Miroir interne")

    cfg["portal_url"] = as_portal_url(cfg["portal_url"])
    r = cfg["rewrite"]
    as_bool(r["enabled"], "Réécriture")
    as_bool(r["held"], "Messages retenus")
    as_choice(r["which"], "Liens réécrits", ("all", "untrusted", "unknown"))
    as_choice(r["apply_to"], "Destinataires protégés", ("all", "selection"))
    r["exclude"] = as_list(r["exclude"], "Sites jamais réécrits", as_domain, max_items=5000)
    r["apply_domains"] = as_list(r["apply_domains"], "Destinataires protégés", as_target)
    r["exclude_recipients"] = as_list(r["exclude_recipients"], "Destinataires exclus", as_target)
    r["apply_groups"] = as_list(r["apply_groups"], "Groupes protégés", lambda v, label: as_text(v, label, max_len=100, empty=False), max_items=100)
    if r["enabled"] and r["apply_to"] == "selection" and not r["apply_domains"] and not r["apply_groups"]:
        raise ConfigError("Réécriture : indiquez au moins un domaine, une adresse ou un groupe à protéger")

    c = cfg["click"]
    for key in ("explore", "allow_continue", "log_ip"):
        as_bool(c[key], "Contrôle au clic")
    c["timeout"] = as_int(c["timeout"], "Durée du contrôle au clic", 2, 15)
    as_choice(c["suspicious"], "Clic sur un lien suspect", ("open", "warn", "block"))
    as_choice(c["malicious"], "Clic sur un lien dangereux", ("warn", "block"))
    as_choice(c["fallback"], "Service d'analyse arrêté", ("open", "warn", "block"))
    as_choice(c["log"], "Journal des clics", ("full", "anonymous", "off"))
    c["keep_days"] = as_int(c["keep_days"], "Conservation des clics", 1, 730)
    as_choice(cfg["strip_failure"], "Pièce à retirer, service arrêté", ("defer", "deliver"))
    return cfg


def effective_portal(cfg: dict, sections: dict) -> str:
    """Adresse publique du portail : celle de cette page, sinon celle de la section du portail."""
    if cfg["portal_url"]:
        return cfg["portal_url"]
    portal = sections.get("portal") or {}
    for key in ("public_url", "base_url", "url"):
        value = portal.get(key)
        if isinstance(value, str) and value:
            try:
                return as_portal_url(value)
            except ConfigError:
                return ""
    return ""


def link_key(master: Path | None = None) -> str:
    """Clé des liens, dérivée de celle du portail : le service qui lit des messages hostiles ne connaît pas la clé des autres jetons."""
    if master is None:
        try:
            shared = SHARED_KEY.read_text(encoding="ascii").strip()
            if re.fullmatch(r"[0-9a-f]{64}", shared):
                return shared
        except (OSError, ValueError):
            pass
    try:
        secret = bytes.fromhex(Path(master or MASTER_KEY).read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        return ""
    return hmac.new(secret, b"spambuntu-liens-v1", hashlib.sha256).hexdigest() if len(secret) >= 32 else ""


def group_members(groups: list) -> dict:
    """{groupe: membres (adresses ou domaines)} d'après l'annuaire. Réécrit par « spambuntu-links groups » quand l'annuaire change."""
    if not groups:
        return {}
    sys.path.append(str(Path(__file__).resolve().parents[2] / "common"))
    try:
        import spambuntu_directory as directory
    except ImportError:
        return {g: [] for g in groups}
    out = {}
    for group in groups:
        try:
            out[group] = sorted(m.lower() for m in directory.members(group))[:50000]
        except Exception:                                # noqa: BLE001 - annuaire illisible : groupe vide
            out[group] = []
    return out


def render(cfg, ctx):
    banners = ctx.sections.get("banners") or {}
    portal, key = effective_portal(cfg, ctx.sections), link_key()
    if cfg["rewrite"]["enabled"] and not portal:
        raise ConfigError("La réécriture des liens a besoin de l'adresse du portail : les destinataires doivent pouvoir l'ouvrir depuis leur poste")
    if cfg["rewrite"]["enabled"] and not key and MASTER_KEY.parent.exists():
        raise ConfigError("Clé du portail absente : relancez l'installation (install.sh --refresh)")
    service = {
        "mode": cfg["mode"], "policy": cfg["policy"], "scan_qr": cfg["scan_qr"], "trusted": cfg["trusted"], "blocked": cfg["blocked"],
        "explore": cfg["explore"], "proxy": cfg["proxy"], "proxy_auth": cfg["proxy_auth"], "deny_networks": cfg["deny_networks"], "feeds": cfg["feeds"],
        "portal_url": portal, "rewrite": cfg["rewrite"],
        "rewrite_signed": cfg["rewrite_signed"], "keep_invites": cfg["keep_invites"], "click": cfg["click"],
        "own_domains": ctx.domains, "brand_domains": ctx.mail["brand_domains"], "banners": banners,
    }
    engine = {
        "mode": cfg["mode"], "timeout": 12.0 + (cfg["explore"]["timeout"] if cfg["explore"]["enabled"] else 0) * 1.0, "max_mb": 40, "learn": cfg["mode"] != "off",
        "rewrite": cfg["rewrite"]["enabled"], "rewrite_held": cfg["rewrite"]["enabled"] and cfg["rewrite"]["held"], "banners": bool(banners.get("enabled")),
        "disclaimers": any(d["enabled"] for d in banners.get("disclaimers", ())), "strip_failure": cfg["strip_failure"],
    }
    page = {"fallback": cfg["click"]["fallback"], "allow_continue": cfg["click"]["allow_continue"], "timeout": cfg["click"]["timeout"]}
    dump = lambda data: json.dumps(data, indent=1, ensure_ascii=False) + "\n"  # noqa: E731
    files = {LINKD_CONF: File(dump(service), 0o640, "root:spambuntu-linkd"), RSPAMD_CONF: File(dump(engine)), PORTAL_CONF: File(dump(page), 0o640, "root:spambuntu-portal")}
    if cfg["rewrite"]["apply_groups"]:
        files[GROUPS_CONF] = File(dump(group_members(cfg["rewrite"]["apply_groups"])), 0o640, "root:spambuntu-linkd")
    if key:
        files[LINKD_KEY] = File(key + "\n", 0o640, "root:spambuntu-linkd")
        files[PORTAL_KEY] = File(key + "\n", 0o640, "root:spambuntu-portal")
    return Plan(files=files)
