"""Connexion SMTP : contrôles à la connexion (postscreen, HELO, nom inverse, expéditeur), limites, greylisting,
vérification des destinataires, routage vers plusieurs serveurs, relais sortant, file d'attente.

Un contrôle a un mode : désactivé, observation (symbole à 0 point dans l'analyse), points, différer (450) ou refuser (550).
« Observation » et « points » sont faits par Rspamd (spambuntu_reputation.lua), « différer » et « refuser » par Postfix avant
la réception du message. Les réseaux de confiance (page Messagerie) échappent à tous ces contrôles.
"""
from __future__ import annotations

import json
import re

import spambuntu_nodes as nodes
from spambuntu_config import (ConfigError, File, Plan, as_bool, as_choice, as_email, as_host, as_int, as_list, as_network, as_number,
                              as_text, mailcfg, merge_defaults)

NAME, TITLE, ORDER = "smtp", "Connexion SMTP", 40
SECRETS = ("relay_password",)
SECRET_TARGETS = {"relay_password": ("relay.host",)}

MODES = {"off": "Désactivé", "observe": "Observer", "score": "Ajouter des points", "defer": "Différer", "refuse": "Refuser"}
ALL = tuple(MODES)
# contrôle : (libellé, modes possibles, symbole Rspamd)
CHECKS = {
    "helo_missing": ("HELO absent", ("off", "observe", "score", "refuse"), "SPAMBUNTU_HELO_MISSING"),
    "helo_invalid": ("HELO invalide", ALL, "SPAMBUNTU_HELO_INVALID"),
    "helo_literal": ("HELO sous forme d'adresse IP", ALL, "SPAMBUNTU_HELO_LITERAL"),
    "helo_self": ("HELO qui se fait passer pour vous", ALL, "SPAMBUNTU_HELO_SELF"),
    "rdns_missing": ("Nom inverse absent", ALL, "SPAMBUNTU_RDNS_MISSING"),
    "rdns_mismatch": ("Nom inverse incohérent", ALL, "SPAMBUNTU_RDNS_MISMATCH"),
    "sender_domain": ("Domaine expéditeur inexistant", ALL, "SPAMBUNTU_SENDER_DOMAIN"),
    "blocked_ip": ("Adresse IP bloquée", ALL, "SPAMBUNTU_IP_BLOCKED"),
}
SCREEN_MODES = {"off": "Désactivé", "observe": "Observer", "refuse": "Refuser"}      # postscreen ne sait ni ajouter de points ni différer
SMUGGLING = {"off": "Désactivé", "normalize": "Normaliser", "reject": "Refuser"}
BLOCKING = ("defer", "refuse")
RECIPIENTS = {"": "Réglage d'origine (page Messagerie)", "none": "Aucune", "server": "Serveur de destination",
              "directory": "Annuaire", "both": "Annuaire, puis serveur de destination"}
ROUTE_MODES = {"failover": "Secours", "balance": "Répartition"}
ROUTE_TLS = {"may": "Si le serveur le propose", "encrypt": "Chiffrement exigé", "secure": "Certificat vérifié", "none": "Jamais"}
LIMITS = {"ip_messages": "Messages par adresse IP", "ip_recipients": "Destinataires par adresse IP",
          "sender_messages": "Messages par expéditeur", "recipient_messages": "Messages par destinataire"}

DEFAULTS = {
    "checks": {name: {"mode": "refuse" if name in ("helo_missing", "blocked_ip") else "off", "points": 2.0} for name in CHECKS},
    "allow": [], "block": [],                       # adresses ou réseaux
    "smuggling": "normalize",
    "screen_enabled": False,
    "screen_pregreet": "observe", "screen_wait": 6, "screen_deep": False,
    "screen_dnsbl": "observe", "screen_threshold": 3,
    "screen_sites": [{"zone": "zen.spamhaus.org", "codes": "127.0.0.[2..11]", "weight": 3},
                     {"zone": "bl.spamcop.net", "codes": "127.0.0.2", "weight": 2},
                     {"zone": "list.dnswl.org", "codes": "127.0.[0..255].[1..3]", "weight": -2}],
    "conn_concurrent": 50, "conn_per_minute": 0, "rcpt_per_message": 1000, "errors_soft": 10, "errors_hard": 20,
    "limit_mode": "defer", "limits": {name: 0 for name in LIMITS}, "limit_internal": False, "limit_exempt": [],
    "greylist": {"enabled": False, "min_score": 3.0, "delay": 300, "expire_days": 2, "exempt_ips": [], "exempt_domains": []},
    "recipient_check": "",
    "harvest": {"mode": "off", "threshold": 10, "window": 10, "block": 60},
    "routes": {},                                   # {"exemple.fr": {"servers": ["mx2.exemple.fr:25"], "mode": "failover", "tls": "may"}}
    "relay": {"host": "", "port": 587, "tls": "encrypt", "user": ""}, "relay_password": "",
    "banner": "", "max_message_mb": 0,              # 0 : valeur de mail.json
    "queue": {"lifetime": 5, "bounce_lifetime": 5, "retry_min": 5, "retry_max": 67, "delay_warning": 0, "min_free_mb": 0},
}
POSTFIX = str(mailcfg.POSTFIX_DIR)
RSPAMD_JSON = "/etc/rspamd/local.d/spambuntu-smtp.json"
GREYLIST_CONF = "/etc/rspamd/local.d/greylist.conf"
HARVEST_JSON = "/etc/spambuntu-rep/harvest.json"
SASL = f"{POSTFIX}/sasl_passwd"
MANAGED = (SASL, f"{POSTFIX}/transport_groups")
POLICY_PORT = 11346
MAX_IPS, MAX_SERVERS = 2000, 8


def profile(name: str) -> dict:
    """Réglages d'un profil : seulement les contrôles, les limites et le greylisting (jamais le routage ni les adresses)."""
    def checks(**modes):
        points = {"helo_self": 5.0, "helo_literal": 1.5, "helo_invalid": 2.0, "rdns_missing": 3.0, "rdns_mismatch": 1.0, "sender_domain": 4.0}
        return {n: {"mode": modes.get(n, DEFAULTS["checks"][n]["mode"]), "points": points.get(n, 2.0)} for n in CHECKS}
    observe = {n: "observe" for n in ("helo_invalid", "helo_literal", "helo_self", "rdns_missing", "rdns_mismatch", "sender_domain")}
    base = {"screen_enabled": True, "screen_wait": 6, "screen_deep": False, "screen_threshold": 3, "smuggling": "normalize", "limit_mode": "observe"}
    grey = DEFAULTS["greylist"]
    if name == "prudent":
        return {**base, "checks": checks(**observe), "screen_pregreet": "observe", "screen_dnsbl": "observe",
                "conn_concurrent": 50, "conn_per_minute": 0, "errors_soft": 10, "errors_hard": 20,
                "limits": {"ip_messages": 1000, "ip_recipients": 3000, "sender_messages": 300, "recipient_messages": 500},
                "greylist": {**grey, "enabled": False}, "harvest": {"mode": "observe", "threshold": 20, "window": 10, "block": 60}}
    if name == "equilibre":
        return {**base, "checks": checks(helo_invalid="score", helo_literal="score", helo_self="refuse", rdns_missing="score",
                                         rdns_mismatch="observe", sender_domain="defer"),
                "screen_pregreet": "refuse", "screen_dnsbl": "refuse", "conn_concurrent": 30, "conn_per_minute": 60, "errors_soft": 5,
                "errors_hard": 15, "limit_mode": "defer",
                "limits": {"ip_messages": 1000, "ip_recipients": 3000, "sender_messages": 300, "recipient_messages": 500},
                "greylist": {**grey, "enabled": False}, "harvest": {"mode": "defer", "threshold": 15, "window": 10, "block": 60}}
    if name == "strict":
        return {**base, "checks": checks(helo_invalid="refuse", helo_literal="refuse", helo_self="refuse", rdns_missing="refuse",
                                         rdns_mismatch="score", sender_domain="refuse"),
                "smuggling": "reject", "screen_pregreet": "refuse", "screen_dnsbl": "refuse", "screen_deep": True, "conn_concurrent": 15,
                "conn_per_minute": 30, "errors_soft": 3, "errors_hard": 8, "limit_mode": "defer",
                "limits": {"ip_messages": 300, "ip_recipients": 1000, "sender_messages": 100, "recipient_messages": 200},
                "greylist": {**grey, "enabled": True}, "harvest": {"mode": "refuse", "threshold": 8, "window": 10, "block": 240}}
    raise ConfigError(f"Profil inconnu « {str(name)[:20]} »")


PROFILES = {"prudent": "Prudent", "equilibre": "Équilibré", "strict": "Strict"}


# --------------------------------------------------------------------------- validation

def _sub(value, defaults: dict, label: str) -> dict:
    return merge_defaults(value, defaults, f"{TITLE}, {label}")


def as_codes(value, label: str) -> str:
    """Filtre de réponse DNS de postscreen : « 127.0.0.[2..11] ». Une erreur ici arrêterait le service : syntaxe contrôlée entièrement."""
    text = as_text(value, label, max_len=80)
    if not text:
        return ""
    parts = re.findall(r"\[[^\]]*\]|[^.\[\]]+", text)
    if len(parts) != 4 or ".".join(parts) != text:
        raise ConfigError(f"{label} : filtre invalide « {text[:40]} » (exemple : 127.0.0.[2..11])")
    for part in parts:
        for item in (part[1:-1].split(";") if part.startswith("[") else [part]):
            bounds = item.split("..") if part.startswith("[") else [item]
            if len(bounds) > 2 or not all(re.fullmatch(r"\d{1,3}", b) and int(b) <= 255 for b in bounds) or (len(bounds) == 2 and int(bounds[0]) >= int(bounds[1])):
                raise ConfigError(f"{label} : filtre invalide « {text[:40]} » (exemple : 127.0.0.[2..11])")
    return text


def _site(value, label: str) -> dict:
    if not isinstance(value, dict) or set(value) - {"zone", "codes", "weight"}:
        raise ConfigError(f"{label} : liste mal formée")
    zone = as_host(value.get("zone"), label)
    if not re.search(r"[a-z]", zone) or "." not in zone:
        raise ConfigError(f"{label} : zone DNS invalide « {zone[:40]} »")
    weight = as_int(value.get("weight", 1), f"{label}, poids de {zone}", -100, 100)
    if not weight:
        raise ConfigError(f"{label} : le poids de {zone} ne peut pas être nul")
    return {"zone": zone, "codes": as_codes(value.get("codes", ""), f"{label}, {zone}"), "weight": weight}


def as_server(value, label: str = "Serveur de destination") -> str:
    """« hôte[:port] » -> « hôte:port »."""
    try:
        return mailcfg._relay(value)
    except mailcfg.MailError as exc:
        raise ConfigError(f"{label} : {exc}") from None


def _exempt(value, label: str) -> str:
    """Adresse IP, réseau, adresse de messagerie ou domaine."""
    text = as_text(value, label, max_len=320, empty=False).lower()
    if "@" in text:
        return as_email(text, label)
    if re.fullmatch(r"[0-9a-f:.]+(/\d+)?", text) and (":" in text or re.match(r"\d+\.\d+\.", text)):
        return as_network(text, label)
    if not mailcfg.DOMAIN_RE.fullmatch(text):
        raise ConfigError(f"{label} : adresse IP, réseau, adresse ou domaine attendu « {text[:60]} »")
    return text


def _domain(value, label: str) -> str:
    text = as_text(value, label, max_len=253, empty=False).lower()
    if not mailcfg.DOMAIN_RE.fullmatch(text):
        raise ConfigError(f"{label} : domaine invalide « {text[:60]} »")
    return text


def validate(raw) -> dict:
    cfg = merge_defaults(raw, DEFAULTS, TITLE)
    given = cfg["checks"]
    if not isinstance(given, dict) or set(given) - set(CHECKS):
        raise ConfigError(f"{TITLE} : contrôle inconnu")
    checks = {}
    for name, (label, modes, _symbol) in CHECKS.items():
        item = _sub(given.get(name), DEFAULTS["checks"][name], label)
        checks[name] = {"mode": as_choice(item["mode"], label, modes), "points": as_number(item["points"], f"{label}, points", 0, 20)}
    rank = {"defer": 1, "refuse": 2}
    if rank.get(checks["rdns_mismatch"]["mode"], 0) > rank.get(checks["rdns_missing"]["mode"], 0):
        raise ConfigError("Un nom inverse incohérent ne peut pas être traité plus sévèrement qu'un nom inverse absent "
                          "(Postfix ne distingue pas les deux dans ce sens)")
    cfg["checks"] = checks
    cfg["allow"] = as_list(cfg["allow"], "Adresses toujours acceptées", as_network, max_items=MAX_IPS)
    cfg["block"] = as_list(cfg["block"], "Adresses bloquées", as_network, max_items=MAX_IPS)
    both = set(cfg["allow"]) & set(cfg["block"])
    if both:
        raise ConfigError(f"{sorted(both)[0]} est à la fois acceptée et bloquée")
    as_choice(cfg["smuggling"], "Fins de ligne non conformes", SMUGGLING)
    for key, label in (("screen_enabled", "Filtre d'entrée"), ("screen_deep", "Contrôles approfondis"), ("limit_internal", "Limites des envois internes")):
        as_bool(cfg[key], label)
    as_choice(cfg["screen_pregreet"], "Client qui parle trop tôt", SCREEN_MODES)
    as_choice(cfg["screen_dnsbl"], "Listes DNS à la connexion", SCREEN_MODES)
    cfg["screen_wait"] = as_int(cfg["screen_wait"], "Attente de la bannière", 1, 15)
    cfg["screen_threshold"] = as_int(cfg["screen_threshold"], "Seuil des listes DNS", 1, 100)
    cfg["screen_sites"] = as_list(cfg["screen_sites"], "Listes DNS à la connexion", _site, max_items=20)
    zones = [s["zone"] for s in cfg["screen_sites"]]
    if len(zones) != len(set(zones)):
        raise ConfigError("Listes DNS à la connexion : une zone est présente deux fois")
    cfg["conn_concurrent"] = as_int(cfg["conn_concurrent"], "Connexions simultanées par adresse IP", 1, 1000)
    cfg["conn_per_minute"] = as_int(cfg["conn_per_minute"], "Connexions par minute et par adresse IP", 0, 10000)
    cfg["rcpt_per_message"] = as_int(cfg["rcpt_per_message"], "Destinataires par message", 1, 10000)
    cfg["errors_soft"] = as_int(cfg["errors_soft"], "Erreurs avant ralentissement", 1, 100)
    cfg["errors_hard"] = as_int(cfg["errors_hard"], "Erreurs avant coupure", 2, 200)
    if cfg["errors_soft"] >= cfg["errors_hard"]:
        raise ConfigError("Le ralentissement doit intervenir avant la coupure (nombre d'erreurs plus petit)")
    as_choice(cfg["limit_mode"], "Dépassement d'une limite", ("observe", "defer"))
    limits = _sub(cfg["limits"], DEFAULTS["limits"], "limites")
    cfg["limits"] = {name: as_int(limits[name], label + " et par heure", 0, 1000000) for name, label in LIMITS.items()}
    cfg["limit_exempt"] = as_list(cfg["limit_exempt"], "Exemptions des limites", _exempt, max_items=1000)

    grey = _sub(cfg["greylist"], DEFAULTS["greylist"], "greylisting")
    cfg["greylist"] = {
        "enabled": as_bool(grey["enabled"], "Greylisting"),
        "min_score": as_number(grey["min_score"], "Score minimal du greylisting", -20, 50),
        "delay": as_int(grey["delay"], "Délai du greylisting (secondes)", 10, 3600),
        "expire_days": as_int(grey["expire_days"], "Durée de mémorisation (jours)", 1, 60),
        "exempt_ips": as_list(grey["exempt_ips"], "Exemptions du greylisting (adresses)", as_network, max_items=1000),
        "exempt_domains": as_list(grey["exempt_domains"], "Exemptions du greylisting (domaines)", _domain, max_items=1000),
    }
    as_choice(cfg["recipient_check"], "Vérification des destinataires", RECIPIENTS)
    harvest = _sub(cfg["harvest"], DEFAULTS["harvest"], "récolte d'adresses")
    cfg["harvest"] = {"mode": as_choice(harvest["mode"], "Récolte d'adresses", ("off", "observe", "defer", "refuse")),
                      "threshold": as_int(harvest["threshold"], "Destinataires inconnus avant blocage", 2, 1000),
                      "window": as_int(harvest["window"], "Période d'observation (minutes)", 1, 1440),
                      "block": as_int(harvest["block"], "Durée du blocage (minutes)", 1, 10080)}

    if not isinstance(cfg["routes"], dict) or len(cfg["routes"]) > mailcfg.MAX_DOMAINS:
        raise ConfigError("Routage invalide")
    routes = {}
    for domain, item in cfg["routes"].items():
        domain = _domain(domain, "Routage")
        route = _sub(item, {"servers": [], "mode": "failover", "tls": "may"}, domain)
        routes[domain] = {"servers": as_list(route["servers"], f"Serveurs de {domain}", as_server, max_items=MAX_SERVERS),
                          "mode": as_choice(route["mode"], f"Mode de {domain}", ROUTE_MODES),
                          "tls": as_choice(route["tls"], f"TLS vers {domain}", ROUTE_TLS)}
    cfg["routes"] = routes

    relay = _sub(cfg["relay"], DEFAULTS["relay"], "relais sortant")
    cfg["relay"] = {"host": as_host(relay["host"], "Relais sortant") if relay["host"] else "",
                    "port": as_int(relay["port"], "Port du relais sortant", 1, 65535),
                    "tls": as_choice(relay["tls"], "TLS vers le relais sortant", ROUTE_TLS),
                    "user": as_text(relay["user"], "Compte du relais sortant", max_len=200, pattern=r"[^\s:]+")}
    if ":" in cfg["relay"]["host"]:
        raise ConfigError("Relais sortant : indiquez un nom d'hôte ou une adresse IPv4")
    password = cfg["relay_password"]
    if not isinstance(password, str) or len(password) > 200 or re.search(r"[\x00-\x1f\x7f]", password) or password != password.strip():
        raise ConfigError("Mot de passe du relais sortant : 200 caractères au plus, sans saut de ligne ni espace au début ou à la fin")
    if cfg["relay"]["user"] and cfg["relay"]["tls"] not in ("encrypt", "secure"):
        raise ConfigError("Un relais sortant avec authentification demande une connexion chiffrée : le mot de passe circulerait en clair")

    cfg["banner"] = as_text(cfg["banner"], "Bannière", max_len=80, pattern=r"[A-Za-z0-9 ._,:()/-]+")
    cfg["max_message_mb"] = as_int(cfg["max_message_mb"], "Taille maximale des messages (Mo)", 0, 500)
    queue = _sub(cfg["queue"], DEFAULTS["queue"], "file d'attente")
    cfg["queue"] = {"lifetime": as_int(queue["lifetime"], "Durée de vie dans la file (jours)", 0, 30),
                    "bounce_lifetime": as_int(queue["bounce_lifetime"], "Durée de vie des avis de non-remise (jours)", 0, 30),
                    "retry_min": as_int(queue["retry_min"], "Premier nouvel essai (minutes)", 1, 1440),
                    "retry_max": as_int(queue["retry_max"], "Intervalle maximal entre deux essais (minutes)", 1, 1440),
                    "delay_warning": as_int(queue["delay_warning"], "Avis de retard (heures)", 0, 72),
                    "min_free_mb": as_int(queue["min_free_mb"], "Espace disque à garder libre (Mo)", 0, 1000000)}
    if cfg["queue"]["retry_min"] > cfg["queue"]["retry_max"]:
        raise ConfigError("Le premier nouvel essai ne peut pas dépasser l'intervalle maximal")
    return cfg


# --------------------------------------------------------------------------- rendu

def recipient_mode(cfg: dict, mail: dict) -> str:
    """Vérification réellement appliquée ; sans choix explicite, celle de mail.json (0.3.0)."""
    return cfg["recipient_check"] or ("server" if mail["verify_recipients"] else "none")


def servers_of(domain: dict, cfg: dict) -> list:
    """Serveurs d'un domaine, dans l'ordre : le serveur principal (page Messagerie), puis les autres."""
    route = cfg["routes"].get(domain["name"]) or {"servers": []}
    return list(dict.fromkeys([domain["relay"], *route["servers"]]))


def nexthop(server: str) -> str:
    host, port = server.rsplit(":", 1)
    return f"[{host}]:{port}"


def _transports(cfg: dict, ctx) -> tuple:
    """(remplacements de la table de transport, tables supplémentaires). En répartition, chaque message part d'un serveur tiré au
    sort, les autres servant de secours : une ligne par rotation de la liste."""
    maps, groups, extra = {}, [], []
    for number, domain in enumerate(ctx.mail["domains"]):
        servers = servers_of(domain, cfg)
        if len(servers) < 2:
            continue
        hops = [nexthop(s) for s in servers]
        if cfg["routes"][domain["name"]]["mode"] == "balance":
            keys = [f"g{number}r{i}" for i in range(len(hops))]
            groups += [f"{key} smtp:{', '.join(hops[i:] + hops[:i])}\n" for i, key in enumerate(keys)]
            extra.append("pipemap:{inline:{{%s=x}},randmap:{%s},texthash:%s/transport_groups}" % (domain["name"], ",".join(keys), POSTFIX))
        maps[domain["name"]] = f"smtp:{', '.join(hops)}"
    return maps, groups, extra


def _reply(mode: str, code: str, text: str) -> str:
    return f"{'450 4' if mode == 'defer' else '550 5'}.{code} {text}"


def helo_table(cfg: dict, names: list) -> str:
    """Table regexp de smtpd_helo_restrictions (« différer » et « refuser » seulement)."""
    mode, out = {n: c["mode"] for n, c in cfg["checks"].items()}, []
    if mode["helo_self"] in BLOCKING:
        for name in names:
            out.append(f"/^{re.escape(name)}\\.?$/ {_reply(mode['helo_self'], '7.1', 'You are not allowed to use this HELO name')}")
    literal = r"/^\[?([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|IPv6:.*|[0-9a-f]*:[0-9a-f:.]*)\]?$/"
    if mode["helo_literal"] in BLOCKING:
        out.append(f"{literal} {_reply(mode['helo_literal'], '7.1', 'HELO must be a host name, not an address')}")
    else:
        out.append(f"{literal} DUNNO")
    if mode["helo_invalid"] in BLOCKING:
        label = "[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?"
        out += [rf"/^{label}(\.{label})+\.?$/ DUNNO", f"/./ {_reply(mode['helo_invalid'], '5.2', 'HELO is not a fully qualified host name')}"]
    return "# Géré par Spambuntu : ne pas modifier\n" + "\n".join(out) + "\n"


def render(cfg: dict, ctx) -> Plan:
    mode = {n: c["mode"] for n, c in cfg["checks"].items()}
    hostname = cfg_hostname = ctx.mail["hostname"] or ctx.hostname
    files, post, master = {}, {}, {}

    # --- adresses acceptées ou bloquées, HELO, nom inverse, domaine expéditeur
    allow = "".join(f"{net} OK\n" for net in cfg["allow"])
    files[f"{POSTFIX}/client_allow.cidr"] = File(f"# Géré par Spambuntu : ne pas modifier\n{allow}")
    blocked = "".join(f"{net} {_reply(mode['blocked_ip'], '7.1', 'Access denied by local policy')}\n" for net in cfg["block"]) if mode["blocked_ip"] in BLOCKING else ""
    files[f"{POSTFIX}/client_block.cidr"] = File(f"# Géré par Spambuntu : ne pas modifier\n{blocked}")
    files[f"{POSTFIX}/helo.regexp"] = File(helo_table(cfg, list(dict.fromkeys([hostname, *ctx.domains]))))
    trusted = f"permit_mynetworks, check_client_access cidr:{POSTFIX}/client_allow.cidr"
    client = [trusted, f"check_client_access cidr:{POSTFIX}/client_block.cidr"]
    if mode["rdns_missing"] in BLOCKING:
        client.append("reject_unknown_client_hostname" if mode["rdns_mismatch"] == mode["rdns_missing"] else "reject_unknown_reverse_client_hostname")
        if mode["rdns_missing"] == "refuse" and mode["rdns_mismatch"] == "defer":
            client.append("check_client_access inline:{{unknown=450 4.7.25 Reverse host name does not match}}")
    # Nœuds Boîtes appairés : seuls clients de confiance qui n'envoient pas au nom de n'importe qui. Leur contrôle passe donc avant « permit_mynetworks ».
    linked = "smtpd_restriction_classes" in ctx.postconf        # posé par la section « nodes »
    from_node = f"check_client_access cidr:{nodes.CLIENTS}, " if linked else ""
    post.update({
        "smtpd_client_restrictions": ", ".join(client),
        "smtpd_helo_restrictions": f"{trusted}, check_helo_access regexp:{POSTFIX}/helo.regexp",
        "smtpd_sender_restrictions": from_node + trusted + (", reject_unknown_sender_domain" if mode["sender_domain"] in BLOCKING else ""),
        "smtpd_helo_required": "yes" if mode["helo_missing"] == "refuse" else "no",
        "unknown_client_reject_code": "550" if mode["rdns_missing"] == "refuse" else "450",
        "unknown_address_reject_code": "550" if mode["sender_domain"] == "refuse" else "450",
        "smtpd_forbid_bare_newline": {"off": "no", "normalize": "normalize", "reject": "reject"}[cfg["smuggling"]],
        "smtpd_forbid_bare_newline_reject_code": "550",
    })

    # --- vérification des destinataires, récolte d'adresses
    wanted, recipient = recipient_mode(cfg, ctx.mail), ["permit_mynetworks", "reject_non_fqdn_recipient", "reject_unauth_destination"]
    harvest = cfg["harvest"]
    policy = "check_policy_service { inet:127.0.0.1:%d, timeout=2s, try_limit=1, default_action=DUNNO, policy_context=%s }"
    if linked:                                           # destinataire connu d'un nœud Boîtes : accepté sans interroger personne
        recipient.append(f"check_recipient_access {nodes.KNOWN_MAP}")
    if wanted == "both":                                 # adresse connue de l'annuaire : acceptée d'emblée, elle ne compte pas comme un essai
        recipient.append(f"check_recipient_access texthash:{POSTFIX}/recipients_ok")
    if harvest["mode"] != "off":
        recipient.append(policy % (POLICY_PORT, "before"))
    if linked:                                           # inconnu d'un domaine dont la liste est à jour : refusé, et compté comme un essai
        recipient.append(f"check_recipient_access texthash:{nodes.DOMAINS}")
    if wanted in ("server", "both"):
        recipient.append("reject_unverified_recipient")
    if harvest["mode"] != "off":
        recipient += ["reject_unlisted_recipient", policy % (POLICY_PORT, "after")]
    post["smtpd_recipient_restrictions"] = ", ".join(recipient)
    post["relay_recipient_maps"] = (f"texthash:{POSTFIX}/recipients" + (f", {nodes.KNOWN_MAP}" if linked else "")) if wanted == "directory" else ""
    files[HARVEST_JSON] = File(json.dumps(harvest) + "\n", 0o644)

    # --- limites à la connexion
    post.update({
        "smtpd_client_connection_count_limit": str(cfg["conn_concurrent"]),
        "smtpd_client_connection_rate_limit": str(cfg["conn_per_minute"]),
        "smtpd_recipient_limit": str(cfg["rcpt_per_message"]),
        "smtpd_soft_error_limit": str(cfg["errors_soft"]),
        "smtpd_hard_error_limit": "${stress?{1}:{%d}}" % cfg["errors_hard"],
        "smtpd_client_event_limit_exceptions": ", ".join(["$mynetworks", *map(mailcfg.postfix_network, cfg["allow"])]),
    })

    # --- filtre d'entrée (postscreen)
    screen = cfg["screen_enabled"]
    actions = {"off": "ignore", "observe": "ignore", "refuse": "enforce"}
    # postscreen ne sait pas différer : un blocage « différer » est alors appliqué par smtpd, juste après.
    denied = "".join(f"{net} reject\n" for net in cfg["block"]) if mode["blocked_ip"] == "refuse" else ""
    access = "".join(f"{net} permit\n" for net in cfg["allow"]) + denied
    files[f"{POSTFIX}/postscreen_access.cidr"] = File(f"# Géré par Spambuntu : ne pas modifier\n{access}")
    sites = cfg["screen_sites"] if screen and cfg["screen_dnsbl"] != "off" else []
    deep = "yes" if screen and cfg["screen_deep"] else "no"
    post.update({
        "postscreen_access_list": f"permit_mynetworks, cidr:{POSTFIX}/postscreen_access.cidr",
        "postscreen_denylist_action": "enforce",
        "postscreen_greet_action": actions[cfg["screen_pregreet"]],
        "postscreen_greet_wait": "${stress?{2}:{%d}}s" % (cfg["screen_wait"] if cfg["screen_pregreet"] != "off" else 1),
        "postscreen_dnsbl_action": actions[cfg["screen_dnsbl"]],
        "postscreen_dnsbl_threshold": str(cfg["screen_threshold"]),
        "postscreen_dnsbl_sites": ", ".join(s["zone"] + (f"={s['codes']}" if s["codes"] else "") + f"*{s['weight']}" for s in sites),
        "postscreen_pipelining_enable": deep, "postscreen_non_smtp_command_enable": deep, "postscreen_bare_newline_enable": deep,
        "postscreen_bare_newline_action": "enforce",
    })
    master.update({
        "smtp/inet": "smtp inet n - y - 1 postscreen" if screen else "smtp inet n - y - - smtpd",
        "smtpd/pass": "smtpd pass - - y - - smtpd" if screen else None,
        "dnsblog/unix": "dnsblog unix - - y - 0 dnsblog" if screen else None,
        "tlsproxy/unix": "tlsproxy unix - - y - 0 tlsproxy" if screen else None,
    })

    # --- routage, relais sortant
    transports, groups, extra = _transports(cfg, ctx)
    if groups:
        files[f"{POSTFIX}/transport_groups"] = File("".join(groups))
    post["transport_maps"] = ", ".join([*extra, ctx.postconf.get("transport_maps", f"texthash:{POSTFIX}/transport")])
    relay = cfg["relay"]
    declared = (ctx.sections.get("auth") or {}).get("gateway_addresses", [])
    login = bool(relay["host"] and relay["user"] and cfg["relay_password"])
    if login:
        files[SASL] = File(f"[{relay['host']}]:{relay['port']} {relay['user']}:{cfg['relay_password']}\n", 0o600)
    post.update({
        "relayhost": f"[{relay['host']}]:{relay['port']}" if relay["host"] else "",
        "smtp_sasl_auth_enable": "yes" if login else "no",
        "smtp_sasl_password_maps": f"texthash:{SASL}" if login else "",
        "smtp_sasl_security_options": "noanonymous",
        # Adresses publiques déclarées (Authentification, Contrôle DNS) toutes en IPv4 : une sortie en IPv6 n'aurait ni SPF ni nom inverse vérifiés.
        "smtp_address_preference": "ipv4" if declared and all(":" not in a for a in declared) else "any",
    })

    # --- file d'attente, bannière, taille
    queue = cfg["queue"]
    size = (cfg["max_message_mb"] or ctx.mail["max_message_mb"]) * 1024 * 1024
    post.update({
        "smtpd_banner": "$myhostname ESMTP" + (f" {cfg['banner']}" if cfg["banner"] else ""),
        "message_size_limit": str(size),
        "maximal_queue_lifetime": f"{queue['lifetime']}d", "bounce_queue_lifetime": f"{queue['bounce_lifetime']}d",
        "minimal_backoff_time": f"{queue['retry_min']}m", "maximal_backoff_time": f"{queue['retry_max']}m",
        "queue_run_delay": f"{min(5, queue['retry_min'])}m", "delay_warning_time": f"{queue['delay_warning']}h",
        "queue_minfree": str(max(queue["min_free_mb"] * 1024 * 1024, int(size * 1.5) if queue["min_free_mb"] else 0)),
    })

    # --- Rspamd : contrôles en observation ou en points, limites horaires, greylisting
    exempt = cfg["limit_exempt"]
    rspamd = {
        "checks": {CHECKS[n][2]: {"kind": n, "points": c["points"] if c["mode"] == "score" else 0}
                   for n, c in cfg["checks"].items() if c["mode"] in ("observe", "score")},
        "names": list(dict.fromkeys([cfg_hostname, *ctx.domains])),
        "allow": cfg["allow"], "block": cfg["block"] if mode["blocked_ip"] in ("observe", "score") else [],
        "limits": {n: v for n, v in cfg["limits"].items() if v}, "limit_mode": cfg["limit_mode"], "limit_internal": cfg["limit_internal"],
        "exempt_ips": [e for e in exempt if "/" in e], "exempt_names": [e for e in exempt if "/" not in e],
        "greylist": cfg["greylist"]["enabled"], "greylist_exempt": cfg["greylist"]["exempt_domains"],
    }
    files[RSPAMD_JSON] = File(json.dumps(rspamd, indent=1, ensure_ascii=False) + "\n")
    grey, head = cfg["greylist"], "# Géré par Spambuntu : ne pas modifier\n"
    if grey["enabled"]:
        ips = ", ".join(f'"{ip}"' for ip in [*cfg["allow"], *grey["exempt_ips"]])
        files[GREYLIST_CONF] = File(f"{head}enabled = true;\ntimeout = {grey['delay']}s;\nexpire = {grey['expire_days']}d;\n"
                                    f"greylist_min_score = {grey['min_score']};\nmessage = \"Greylisted, please try again later\";\n"
                                    + (f"whitelisted_ip = [{ips}];\n" if ips else ""))
    else:
        files[GREYLIST_CONF] = File(head + "enabled = false;\n")
    return Plan(files=files, postconf=post, master=master, transport=transports)
