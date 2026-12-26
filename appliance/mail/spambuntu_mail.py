#!/usr/bin/env python3
"""Configuration de la passerelle de messagerie Spambuntu (Postfix + Rspamd).

  spambuntu-mail init                 crée la configuration par défaut si elle n'existe pas (root)
  spambuntu-mail apply                applique /etc/spambuntu/mail.json : rend les fichiers, recharge (root)
  spambuntu-mail apply --from-request applique la demande déposée par la console web (root)
  spambuntu-mail show                 affiche la configuration

La console web n'écrit jamais dans /etc : elle dépose une demande JSON, qu'une unité root valide
(à nouveau, intégralement) avant de l'installer. Toute valeur injectée dans la configuration de
Postfix ou de Rspamd passe d'abord par les validateurs de ce module.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import ipaddress
import json
import os
import re
import smtplib
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # exécuté avec python3 -I
import spambuntu_rules as rulescfg  # noqa: E402

CONF_PATH = Path("/etc/spambuntu/mail.json")
STATE_DIR = Path("/var/lib/spambuntu/mail")
POSTFIX_DIR = Path("/etc/postfix/spambuntu")
RSPAMD_DIR = Path("/etc/rspamd")
REQUEST_MAX_AGE = 600
REQUEST_MAX_BYTES = 8 * 1024 * 1024     # règles et listes nommées comprises
MAX_DOMAINS = 200
MAX_NETWORKS = 50

DEFAULTS = {
    "hostname": "",
    "domains": [],
    "thresholds": {"tag": 5.0, "quarantine": 8.0, "reject": 15.0},
    "quarantine_enabled": True,
    "verify_recipients": True,          # repris par la page « Connexion SMTP » tant qu'elle n'a pas été enregistrée
    "max_message_mb": 50,               # idem
    "trusted_networks": [],
    "digest_enabled": False,            # résumé quotidien de quarantaine envoyé aux destinataires
    "digest_from": "",                  # expéditeur du résumé (vide : quarantaine@<nom d'hôte>)
    "digest_base_url": "",              # https://hôte[:port] de la console, pour les liens de libération (vide : sans liens)
    "digest_release_max_score": 10.0,   # score au-delà duquel un message n'est pas libérable depuis le résumé
    "identity_enabled": True,           # détection des usurpations : dirigeants, domaines imitateurs, homoglyphes
    "vip": [],                          # dirigeants protégés : [{"name": "Jean Dupont", "address": "jean.dupont@exemple.fr"}]
    "brand_domains": [],                # domaines de marques à protéger en plus de la liste intégrée
    "rules": None,                      # règles de filtrage ordonnées (None : règles par défaut), voir spambuntu_rules
    "rules_out": None,                  # règles du courrier sortant (None : aucune)
    "rules_seen": None,                 # règles fournies déjà proposées à cette configuration (une règle supprimée ne revient pas)
    "lists": None,                      # listes de blocage et sûre : {"block": [...], "safe": [...]}, listes nommées (spambuntu_lists)
}
LEGACY_FIELDS = ("dmarc_action",)       # ancien réglage DMARC : sert seulement à initialiser la règle inbound_dmarc

# Marques et services les plus imités dans les campagnes d'hameçonnage (domaines légitimes à ne pas confondre avec une imitation).
BUILTIN_BRANDS = (
    "microsoft.com", "office.com", "outlook.com", "live.com", "google.com", "gmail.com", "apple.com", "icloud.com",
    "amazon.com", "paypal.com", "netflix.com", "facebook.com", "linkedin.com", "dropbox.com", "docusign.com", "adobe.com",
    "dhl.com", "fedex.com", "ups.com", "orange.fr", "free.fr", "sfr.fr", "laposte.fr", "colissimo.fr", "ameli.fr",
    "impots.gouv.fr", "service-public.fr", "ovhcloud.com", "ovh.com",
)
MAX_VIP = 200
MAX_BRANDS = 200

_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@" + _LABEL + r"(?:\." + _LABEL + r")+$")
VIP_NAME_RE = re.compile(r"^[^\x00-\x1f\x7f\"\\<>\[\];,]{3,80}$")
HOSTNAME_RE = re.compile(rf"^{_LABEL}(?:\.{_LABEL})*$")
DOMAIN_RE = re.compile(rf"^{_LABEL}(?:\.{_LABEL})+$")


class MailError(Exception):
    """Configuration invalide ou opération refusée (message destiné à l'administrateur)."""


# --------------------------------------------------------------------------- validation

def _hostname(value, what: str) -> str:
    if not isinstance(value, str) or len(value) > 253 or not HOSTNAME_RE.fullmatch(value):
        raise MailError(f"{what} invalide : {str(value)[:60]!r}")
    return value.lower()


def _relay(value) -> str:
    """« hôte » ou « hôte:port » (hôte = nom DNS ou IPv4). Retourne « hôte:port »."""
    if not isinstance(value, str):
        raise MailError("Serveur de destination invalide")
    host, sep, port = value.strip().partition(":")
    if sep and not port.isdigit():
        raise MailError(f"Port invalide dans « {value[:60]} »")
    port_n = int(port) if sep else 25
    if not 1 <= port_n <= 65535:
        raise MailError(f"Port hors limites dans « {value[:60]} »")
    try:
        ipaddress.IPv4Address(host)
    except ValueError:
        host = _hostname(host, "Nom du serveur de destination")
    return f"{host}:{port_n}"


def _number(value, what: str, low: float, high: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise MailError(f"{what} invalide")
    try:
        number = float(value)
    except ValueError:
        raise MailError(f"{what} invalide") from None
    if not low <= number <= high:
        raise MailError(f"{what} doit être compris entre {low:g} et {high:g}")
    return round(number, 2)


def _vip_list(value) -> list:
    if not isinstance(value, list) or len(value) > MAX_VIP:
        raise MailError(f"Liste de dirigeants invalide (maximum {MAX_VIP})")
    clean, seen = [], set()
    for item in value:
        if not isinstance(item, dict) or set(item) - {"name", "address"}:
            raise MailError("Dirigeant mal formé")
        name, address = item.get("name"), item.get("address")
        if not isinstance(name, str) or not VIP_NAME_RE.fullmatch(name.strip()) or len(name.split()) < 2:
            raise MailError(f"Nom de dirigeant invalide : {str(name)[:60]!r} (prénom et nom attendus)")
        if not isinstance(address, str) or not EMAIL_RE.fullmatch(address.strip()):
            raise MailError(f"Adresse de dirigeant invalide : {str(address)[:60]!r}")
        key = (" ".join(name.split()).lower(), address.strip().lower())
        if key in seen:
            continue
        seen.add(key)
        clean.append({"name": " ".join(name.split()), "address": address.strip().lower()})
    return clean


def _brand_list(value) -> list:
    if not isinstance(value, list) or len(value) > MAX_BRANDS:
        raise MailError(f"Liste de marques invalide (maximum {MAX_BRANDS})")
    clean = []
    for item in value:
        if not isinstance(item, str) or len(item) > 253 or not DOMAIN_RE.fullmatch(item.strip().lower()):
            raise MailError(f"Domaine de marque invalide : {str(item)[:60]!r}")
        domain = item.strip().lower()
        if domain not in clean:
            clean.append(domain)
    return clean


def validate(raw) -> dict:
    """Valide et normalise une configuration. Lève MailError ; ne renvoie que des valeurs sûres."""
    if not isinstance(raw, dict):
        raise MailError("Configuration illisible")
    unknown = set(raw) - set(DEFAULTS) - set(LEGACY_FIELDS)
    if unknown:
        raise MailError(f"Champ inconnu : {sorted(unknown)[0]}")
    legacy_dmarc = raw.get("dmarc_action", "reject")
    if legacy_dmarc not in ("reject", "quarantine", "score"):
        raise MailError("Action DMARC invalide (reject, quarantine ou score)")
    cfg = json.loads(json.dumps(DEFAULTS))
    cfg.update({k: v for k, v in raw.items() if k not in ("thresholds", *LEGACY_FIELDS)})

    cfg["hostname"] = _hostname(cfg["hostname"], "Nom d'hôte") if cfg["hostname"] else ""

    domains = cfg["domains"]
    if not isinstance(domains, list) or len(domains) > MAX_DOMAINS:
        raise MailError(f"Liste de domaines invalide (maximum {MAX_DOMAINS})")
    seen, clean = set(), []
    for item in domains:
        if not isinstance(item, dict) or set(item) - {"name", "relay"}:
            raise MailError("Domaine mal formé")
        name = item.get("name")
        if not isinstance(name, str) or len(name) > 253 or not DOMAIN_RE.fullmatch(name):
            raise MailError(f"Nom de domaine invalide : {str(name)[:60]!r}")
        name = name.lower()
        if name in seen:
            raise MailError(f"Domaine en double : {name}")
        seen.add(name)
        clean.append({"name": name, "relay": _relay(item.get("relay", ""))})
    cfg["domains"] = clean

    given = raw.get("thresholds", {})
    if not isinstance(given, dict) or set(given) - set(DEFAULTS["thresholds"]):
        raise MailError("Seuils invalides")
    thresholds = {**DEFAULTS["thresholds"], **given}
    tag = _number(thresholds["tag"], "Seuil de marquage", 0.5, 50)
    quarantine = _number(thresholds["quarantine"], "Seuil de quarantaine", 0.5, 50)
    reject = _number(thresholds["reject"], "Seuil de rejet", 0.5, 100)
    if not tag < quarantine < reject:
        raise MailError("Les seuils doivent être croissants : marquage < quarantaine < rejet")
    cfg["thresholds"] = {"tag": tag, "quarantine": quarantine, "reject": reject}

    if not isinstance(cfg["quarantine_enabled"], bool):
        raise MailError("Option de quarantaine invalide")
    if not isinstance(cfg["verify_recipients"], bool):
        raise MailError("Option de vérification des destinataires invalide")
    cfg["max_message_mb"] = int(_number(cfg["max_message_mb"], "Taille maximale des messages (Mo)", 1, 500))

    if not isinstance(cfg["digest_enabled"], bool):
        raise MailError("Option du résumé quotidien invalide")
    sender = cfg["digest_from"]
    if sender != "" and not (isinstance(sender, str) and re.fullmatch(r"[A-Za-z0-9._+-]{1,64}@" + _LABEL + r"(?:\." + _LABEL + r")+", sender)):
        raise MailError("Expéditeur du résumé invalide")
    base = cfg["digest_base_url"]
    if base != "":
        m = re.fullmatch(r"https://(" + _LABEL + r"(?:\." + _LABEL + r")*|\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?", base if isinstance(base, str) else "")
        if not m or (m.group(2) and not 1 <= int(m.group(2)) <= 65535):
            raise MailError("Adresse de la console invalide (https://hôte[:port])")
    cfg["digest_release_max_score"] = _number(cfg["digest_release_max_score"], "Score maximal de libération", 0, 100)

    if not isinstance(cfg["identity_enabled"], bool):
        raise MailError("Option de protection d'identité invalide")
    cfg["vip"] = _vip_list(cfg["vip"])
    cfg["brand_domains"] = _brand_list(cfg["brand_domains"])
    try:
        cfg["rules"] = rulescfg.validate_rules(rulescfg.free_reserved_names(cfg["rules"], cfg["rules_seen"]), legacy_dmarc)
        cfg["rules"], cfg["rules_seen"] = rulescfg.merge_provided(cfg["rules"], cfg["rules_seen"])
        cfg["rules_out"] = rulescfg.validate_outbound(cfg["rules_out"])
        rulescfg.check_together(cfg["rules"], cfg["rules_out"], [d["name"] for d in cfg["domains"]])
        cfg["lists"] = rulescfg.validate_lists(cfg["lists"])
    except rulescfg.RulesError as exc:
        raise MailError(str(exc)) from None

    networks = cfg["trusted_networks"]
    if not isinstance(networks, list) or len(networks) > MAX_NETWORKS:
        raise MailError("Réseaux de confiance invalides")
    nets = []
    for net in networks:
        try:
            parsed = ipaddress.ip_network(str(net).strip(), strict=False)
        except ValueError:
            raise MailError(f"Réseau invalide : {str(net)[:60]!r}") from None
        if parsed.prefixlen == 0:
            raise MailError("Un réseau de confiance ne peut pas être « tout internet »")
        nets.append(str(parsed))
    cfg["trusted_networks"] = nets
    return cfg


# --------------------------------------------------------------------------- rendu

TLS_DIR = Path("/etc/spambuntu/tls")


def postfix_network(net: str) -> str:
    """Réseau dans une liste de main.cf : « 2001:db8::/32 » s'y écrit « [2001:db8::]/32 »."""
    address, _, length = net.partition("/")
    return f"[{address}]/{length or 128}" if ":" in address else net


def render_identity(cfg: dict) -> dict:
    """Fichiers de la protection d'identité, du module DMARC et du moteur de règles. Configuration VALIDÉE uniquement."""
    th = cfg["thresholds"]
    # Une usurpation suspectée suffit à atteindre la quarantaine (ou le marquage si elle est désactivée), jamais le rejet.
    strong = th["quarantine"] if cfg["quarantine_enabled"] else th["tag"]
    strong = round(min(strong, th["reject"] - 0.1), 2)
    identity = {
        "enabled": cfg["identity_enabled"],
        "domains": [d["name"] for d in cfg["domains"]],
        "vip": cfg["vip"] if cfg["identity_enabled"] else [],
        "brands": list(dict.fromkeys([*BUILTIN_BRANDS, *cfg["brand_domains"]])) if cfg["identity_enabled"] else [],
        "score_identity": strong,
        "score_brand": round(min(2.5, th["tag"] - 0.1), 2),
        "score_image": round(min(2.0, th["tag"] - 0.1), 2),
    }
    # Le module DMARC ne décide plus : il ne fait qu'ajouter ses points. L'action (rejet, quarantaine...) est
    # celle de la règle « inbound_dmarc » du moteur de règles (page « Règles »).
    dmarc = "# Géré par Spambuntu : ne pas modifier\nactions = {\n}\n"
    rules = rulescfg.render(cfg["rules"], cfg["lists"], th, cfg["quarantine_enabled"], cfg["rules_out"])
    # « $ » : jamais interprété par le lecteur de configuration de Rspamd (variables). Compact : jusqu'à 400 règles et 10 000 entrées.
    rules_json = json.dumps(rules, ensure_ascii=False, separators=(",", ":")).replace("$", "\\u0024")
    return {"rspamd-identity.json": json.dumps(identity, indent=2, ensure_ascii=False) + "\n", "rspamd-dmarc.conf": dmarc,
            "rspamd-rules.json": rules_json + "\n"}


def render(cfg: dict, system_hostname: str = "localhost.localdomain", tls: bool = False) -> dict:
    """Retourne {"files": {nom: contenu}, "postconf": {clé: valeur}} pour une configuration VALIDÉE."""
    th = cfg["thresholds"]
    files = {
        "relay_domains": "".join(f"{d['name']} OK\n" for d in cfg["domains"]),
        "transport": "".join(
            f"{d['name']} smtp:[{d['relay'].rsplit(':', 1)[0]}]:{d['relay'].rsplit(':', 1)[1]}\n" for d in cfg["domains"]
        ),
        # Le fichier est inclus DANS la section « actions » de Rspamd : uniquement des clés.
        "rspamd-actions.conf": (
            "# Géré par Spambuntu : ne pas modifier\n"
            f"reject = {th['reject']};\n"
            # Marquage (en-tête X-Spam: Yes) < quarantaine (le milter demande à Postfix de garder le message
            # en attente, file « hold ») < rejet. Sans quarantaine, le niveau retombe sur le marquage.
            f"add_header = {th['tag']};\n"
            + (f"quarantine = {th['quarantine']};\n" if cfg["quarantine_enabled"] else "")
            + "greylist = null;\n"
        ),
        "rspamd-milter_headers.conf": (
            "# Géré par Spambuntu : ne pas modifier\n"
            'use = ["x-rspamd-action", "spam-header", "authentication-results", "x-spamd-result"];\n'
            'routines { "spam-header" { header = "X-Spam"; value = "Yes"; remove = 0; } }\n'
            "authenticated_headers = [];\n"
            "extended_spam_headers = false;\n"
            "skip_local = false;\n"
            "skip_authenticated = false;\n"
        ),
        # Les réseaux de confiance (serveurs internes) ne sont pas jugés comme des expéditeurs externes.
        # Délai d'analyse dépassé malgré tout (machine saturée) : refus temporaire, l'expéditeur réessaie ; jamais de livraison sans règle.
        # Taille : Postfix décide (500 Mo au plus, encodage compris). Au-delà de ses 50 Mo d'origine, Rspamd refusait la demande et le
        # message, accepté par la page Connexion SMTP, était différé sans fin.
        "rspamd-options.inc": "# Géré par Spambuntu : ne pas modifier\nsoft_reject_on_timeout = true;\nmax_message = 550M;\n"
        + (f"local_addrs = [{', '.join(chr(34) + n + chr(34) for n in cfg['trusted_networks'])}];\n"
           if cfg["trusted_networks"] else ""),
        "rspamd-redis.conf": '# Géré par Spambuntu : ne pas modifier\nservers = "127.0.0.1";\n',
    }
    files.update(render_identity(cfg))
    mynetworks = ["127.0.0.0/8", "[::1]/128", *map(postfix_network, cfg["trusted_networks"])]
    size = cfg["max_message_mb"] * 1024 * 1024
    postconf = {
        "myhostname": cfg["hostname"] or system_hostname,
        "inet_interfaces": "all",
        "mydestination": "",
        "mynetworks": ", ".join(mynetworks),
        "relay_domains": f"texthash:{POSTFIX_DIR}/relay_domains",
        # Valeur de Postfix sans « relay_domains » : seuls les domaines déclarés sont relayés. Sinon, le courrier de tout sous-domaine
        # (hébergé ailleurs ou inexistant) était accepté, puis envoyé à un tiers ou renvoyé à un faux expéditeur.
        "parent_domain_matches_subdomains": "debug_peer_list, fast_flush_domains, mynetworks, permit_mx_backup_networks, qmqpd_authorized_clients, smtpd_access_maps",
        "transport_maps": f"texthash:{POSTFIX_DIR}/transport",
        "relay_recipient_maps": "",
        "local_recipient_maps": "",
        "smtpd_helo_required": "yes",
        "smtpd_relay_restrictions": "permit_mynetworks, reject_unauth_destination",
        # Avec la vérification, Postfix demande au serveur de destination si le destinataire existe avant d'accepter
        # le message : un destinataire inconnu est refusé tout de suite (pas de rejet renvoyé à un faux expéditeur).
        "smtpd_recipient_restrictions": "permit_mynetworks, reject_non_fqdn_recipient, reject_unauth_destination"
        + (", reject_unverified_recipient" if cfg["verify_recipients"] else ""),
        "unverified_recipient_reject_code": "550",
        "address_verify_negative_cache": "yes",
        "smtpd_milters": "inet:127.0.0.1:11332",
        "non_smtpd_milters": "$smtpd_milters",
        "milter_default_action": "tempfail",
        "milter_protocol": "6",
        "milter_mail_macros": "i {mail_addr} {client_addr} {client_name} {auth_authen}",
        "header_checks": "",
        "message_size_limit": str(size),
        "smtp_tls_security_level": "may",
        "smtpd_tls_security_level": "may" if tls else "none",
        "smtpd_tls_cert_file": f"{TLS_DIR}/smtp.crt" if tls else "",
        "smtpd_tls_key_file": f"{TLS_DIR}/smtp.key" if tls else "",
        "smtpd_tls_protocols": "!SSLv2, !SSLv3, !TLSv1, !TLSv1.1",
        "smtpd_tls_loglevel": "1",
        "disable_vrfy_command": "yes",
        "smtpd_banner": "$myhostname ESMTP",
    }
    return {"files": files, "postconf": postconf}


# --------------------------------------------------------------------------- application

def _run(cmd, **kw):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=180, check=False, **kw)
    except subprocess.TimeoutExpired:                       # machine surchargée : un refus ordinaire, avec retour à l'état d'avant
        return subprocess.CompletedProcess(cmd, 124, "", f"« {' '.join(cmd)} » n'a pas répondu en 3 minutes")


def write_atomic(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape", newline="") as fh:
            fh.write(text)
            os.fchmod(fh.fileno(), mode)        # sur le fichier ouvert : dans un répertoire de la console, le nom peut désigner autre chose
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def read_json(path: Path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def load_config(conf: Path = CONF_PATH) -> dict:
    raw = read_json(conf, None)
    return validate(raw) if raw is not None else validate({})


def read_request(request: Path) -> dict:
    """Lit la demande de la console : fichier ordinaire, non lié symboliquement, récent."""
    try:
        fd = os.open(request, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise MailError(f"Demande illisible : {exc.strerror}") from None
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not os.path.isfile(request) or st.st_size > REQUEST_MAX_BYTES:
            raise MailError("Demande invalide")
        if time.time() - st.st_mtime > REQUEST_MAX_AGE:
            raise MailError("Demande périmée : renvoyez-la depuis la console")
        try:
            data = json.loads(fh.read().decode("utf-8"))
        except ValueError:
            raise MailError("Demande illisible") from None
    return data


class Applier:
    """Applique une configuration validée. `root` permet de tester dans un arbre factice ;
    `run` est injectable (tests)."""

    def __init__(self, root: Path | None = None, run=_run, reload: bool = True, overlay=None):
        self.root = Path(root) if root else None
        self.run = run
        self.reload = reload
        self.overlay = overlay          # sections (spambuntu_config.build_overlay) : fichiers et réglages ajoutés à la base

    def p(self, path: Path) -> Path:
        return self.root / str(path).lstrip("/") if self.root else Path(path)

    def _postconf_get(self, key: str) -> str:
        out = self.run(["postconf", "-h", key])
        return out.stdout.strip() if out.returncode == 0 else ""

    def apply(self, cfg: dict) -> None:
        system_hostname = (Path(self.p(Path("/etc/hostname"))).read_text().strip()
                           if self.p(Path("/etc/hostname")).is_file() else "localhost.localdomain") or "localhost.localdomain"
        tls = self.p(TLS_DIR / "smtp.crt").is_file() and self.p(TLS_DIR / "smtp.key").is_file()
        plan = render(cfg, system_hostname, tls)
        targets = {
            "relay_domains": self.p(POSTFIX_DIR / "relay_domains"),
            "transport": self.p(POSTFIX_DIR / "transport"),
            "rspamd-actions.conf": self.p(RSPAMD_DIR / "override.d" / "actions.conf"),
            "rspamd-milter_headers.conf": self.p(RSPAMD_DIR / "local.d" / "milter_headers.conf"),
            "rspamd-options.inc": self.p(RSPAMD_DIR / "local.d" / "options.inc"),
            "rspamd-redis.conf": self.p(RSPAMD_DIR / "local.d" / "redis.conf"),
            "rspamd-identity.json": self.p(RSPAMD_DIR / "local.d" / "spambuntu-identity.json"),
            "rspamd-dmarc.conf": self.p(RSPAMD_DIR / "local.d" / "dmarc.conf"),
            "rspamd-rules.json": self.p(RSPAMD_DIR / "local.d" / "spambuntu-rules.json"),
        }
        extra = self.overlay(cfg, plan, system_hostname, tls) if self.overlay else None
        owners: dict = {}
        master: dict = {}
        units: dict = {}
        if extra is not None:
            plan["postconf"].update(extra.postconf)
            lines = dict(line.split(" ", 1) for line in plan["files"]["transport"].splitlines())
            lines.update(extra.transport)                       # une section peut remplacer le serveur d'un domaine (plusieurs destinations)
            plan["files"]["transport"] = "".join(f"{addr} {hop}\n" for addr, hop in lines.items())
            for path, item in extra.files.items():
                if path in targets:
                    raise MailError(f"Fichier déjà géré : {path}")
                targets[path] = self.p(Path(path))
                plan["files"][path] = None if item is None else item.text
                if item is not None:
                    owners[path] = (item.mode, item.owner)
            master, units = extra.master, extra.restart
        before = {name: (path.read_bytes(), path.stat()) if path.is_file() else None for name, path in targets.items()}
        old_conf = {key: self._postconf_get(key) for key in plan["postconf"]}
        native = [self.p(Path("/etc/postfix/main.cf")), self.p(Path("/etc/postfix/master.cf"))]
        saved = {path: path.read_bytes() for path in native if path.is_file()}
        serving = self.reload and self._serving(3)              # le contrôle après rechargement n'a de sens que si le courrier circulait
        restarted: list = []
        try:
            for name, path in targets.items():
                if plan["files"][name] is None:
                    with contextlib.suppress(FileNotFoundError):
                        path.unlink()
                    continue
                mode, owner = owners.get(name, (0o644, ""))
                write_atomic(path, plan["files"][name], mode)
                self._own(path, owner)
            settings = [f"{k}={v}" for k, v in plan["postconf"].items()]
            res = self.run(["postconf", "-e", *settings])
            if res.returncode != 0:
                raise MailError(f"postconf a échoué : {res.stderr.strip()[:300]}")
            for service, line in master.items():
                res = self.run(["postconf", "-M", f"{service}={line}"] if line else ["postconf", "-MX", service])
                if res.returncode != 0:
                    raise MailError(f"postconf a échoué ({service}) : {res.stderr.strip()[:300]}")
            res = self.run(["postfix", "check"])
            if res.returncode != 0:
                raise MailError(f"Configuration Postfix refusée : {res.stderr.strip()[:300]}")
            for name, path in targets.items():                  # « postfix check » ne lit pas les tables : une erreur y couperait le service
                if plan["files"][name] and path.suffix in (".regexp", ".cidr") and str(POSTFIX_DIR) in str(path):
                    res = self.run(["postmap", "-q", "192.0.2.1", f"{path.suffix[1:]}:{path}"])
                    if res.stderr.strip():
                        raise MailError(f"Table Postfix refusée ({path.name}) : {res.stderr.strip()[:300]}")
            res = self.run(["rspamadm", "configtest"])
            if res.returncode != 0:
                raise MailError(f"Configuration Rspamd refusée : {(res.stdout + res.stderr).strip()[:300]}")
            if not self.reload:
                return
            for unit, paths in units.items():                   # avant Postfix et Rspamd : ils peuvent en dépendre (résolveur DNS)
                if any(self._changed(before.get(path), targets.get(path)) for path in paths):
                    restarted.append(unit)
                    res = self.run(["systemctl", "restart", unit])
                    if res.returncode != 0:
                        raise MailError(f"Redémarrage de {unit} impossible : {self._journal(unit) or res.stderr.strip()[:300]}")
            for unit in ("rspamd", "postfix"):
                restarted.append(unit)
                res = self.run(["systemctl", "reload-or-restart", unit])
                if res.returncode != 0:
                    raise MailError(f"Rechargement de {unit} impossible : {res.stderr.strip()[:300]}")
            if serving and not self._serving(20):
                raise MailError("La passerelle n'acceptait plus le courrier avec ces réglages : la configuration précédente a été rétablie")
        except Exception:
            self._restore(targets, before, old_conf, saved)
            for unit in restarted:                              # l'ancienne configuration reprend tout de suite le service
                self.run(["systemctl", "reload-or-restart" if unit in ("rspamd", "postfix") else "restart", unit])
            raise

    def _journal(self, unit: str) -> str:
        """Dernière ligne du journal d'une unité : la vraie cause, plutôt que « Job failed »."""
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            out = self.run(["journalctl", "-u", unit, "-n", "8", "-o", "cat", "--no-pager"]).stdout
            lines = [x for x in out.splitlines() if x.strip() and not re.match(r"(Start|Stopp|Finished|Failed to start|\S+\.service: )", x)]
            return lines[-1][:300] if lines else ""
        return ""

    def _serving(self, timeout: float) -> bool:
        """Postfix et Rspamd répondent-ils ? Dialogue SMTP local : un réglage illisible coupe la session, un milter absent donne 451 à MAIL."""
        if self.root:
            return False
        end = time.monotonic() + timeout
        while True:
            with contextlib.suppress(OSError, smtplib.SMTPException):
                with smtplib.SMTP("127.0.0.1", 25, local_hostname="localhost", timeout=8) as session:
                    if session.ehlo()[0] == 250 and session.mail("")[0] == 250:
                        return True
            if time.monotonic() >= end:
                return False
            time.sleep(0.5)

    def _own(self, path: Path, owner: str) -> None:
        if not owner or self.root or os.geteuid() != 0:
            return
        import grp
        import pwd
        user, _, group = owner.partition(":")
        try:
            os.chown(path, pwd.getpwnam(user).pw_uid, grp.getgrnam(group or user).gr_gid)
        except KeyError:
            raise MailError(f"Compte inconnu pour {path} : {owner}") from None

    @staticmethod
    def _changed(old, path: Path | None) -> bool:
        if path is None:
            return False
        new = path.read_bytes() if path.is_file() else None
        return (old[0] if old else None) != new

    def _restore(self, targets, before, old_conf, saved=None) -> None:
        for name, path in targets.items():
            if before[name] is None:
                with contextlib.suppress(OSError):
                    path.unlink()
            else:
                data, st = before[name]
                with contextlib.suppress(OSError):
                    write_atomic(path, data.decode("utf-8", "surrogateescape"), st.st_mode & 0o777)
                    if not self.root and os.geteuid() == 0:
                        os.chown(path, st.st_uid, st.st_gid)
        if old_conf:
            self.run(["postconf", "-e", *[f"{k}={v}" for k, v in old_conf.items()]])
        for path, data in (saved or {}).items():                # copie exacte : retire aussi les réglages ajoutés
            with contextlib.suppress(OSError):
                path.write_bytes(data)


def ensure_tls_certificate(tls_dir: Path = TLS_DIR, hostname: str = "", run=_run) -> bool:
    """Certificat auto-signé pour le TLS entrant de Postfix (jamais écrasé). Retourne True s'il en existe un."""
    crt, key = tls_dir / "smtp.crt", tls_dir / "smtp.key"
    if crt.is_file() and key.is_file():
        return True
    host = hostname or (Path("/etc/hostname").read_text().strip() if Path("/etc/hostname").is_file() else "") or "spambuntu"
    if not HOSTNAME_RE.fullmatch(host):
        host = "spambuntu"
    tls_dir.mkdir(parents=True, exist_ok=True)
    res = run(["openssl", "req", "-x509", "-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
               "-days", "3650", "-subj", f"/CN={host}", "-addext", f"subjectAltName=DNS:{host}",
               "-keyout", str(key), "-out", str(crt)])
    if res.returncode != 0:
        return False
    os.chmod(key, 0o600)        # lu par le processus maître de Postfix (root) uniquement
    os.chmod(crt, 0o644)
    return True


def write_status(state_dir: Path, ok: bool, message: str) -> None:
    write_atomic(state_dir / "user" / "mail-status.json",
                 json.dumps({"ok": ok, "message": message,
                             "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}, ensure_ascii=False))


def record_rules(state_dir: Path, cfg: dict, previous: dict | None = None) -> None:
    """Historique des règles (page « Règles », onglet Historique). Sans effet sur l'application en cas d'erreur.
    `previous` : configuration remplacée, enregistrée d'abord si l'historique est vide (première modification après une mise à jour)."""
    import spambuntu_rules_history as history
    path = state_dir / history.FILE_NAME
    with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
        known = history.load(path)
        if not known and previous:
            known = history.record([], previous, default="Avant la première modification")
        versions = history.record(known, cfg, read_json(state_dir / "user" / history.NOTE_NAME))
        if versions is not None:
            write_atomic(path, json.dumps(versions, ensure_ascii=False), 0o640)
            import grp
            os.chown(path, -1, grp.getgrnam("spambuntu").gr_gid)


def sections_overlay():
    """Rendu des sections (authentification, pièces jointes, digest...), ou None si le module n'est pas installé."""
    sys.path.insert(0, str(Path(os.path.abspath(__file__)).parent.parent / "config"))
    try:
        import spambuntu_config
    except ImportError:
        return None
    def overlay(*args):
        try:
            return spambuntu_config.build_overlay()(*args)
        except (spambuntu_config.ConfigError, spambuntu_config.mailcfg.MailError) as exc:
            raise MailError(str(exc)) from None         # ce module peut être chargé deux fois (programme et import)
    return overlay


@contextlib.contextmanager
def lock(path: str = "/run/spambuntu-config.lock"):
    """Une seule application de configuration à la fois (messagerie et sections). Dans /run, réservé à root : /run/lock est ouvert à
    tous les comptes, qui pourraient y bloquer le verrou, et n'existe pas encore pendant une installation par l'ISO."""
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_CLOEXEC, 0o600), "w") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        yield


def dump_config(cfg: dict) -> str:
    """Contenu de mail.json pour une configuration validée."""
    rules, seen = rulescfg.storable(cfg["rules"], cfg["rules_seen"])
    return json.dumps({**cfg, "rules": rules, "rules_seen": seen}, indent=2, ensure_ascii=False) + "\n"


def write_config(conf: Path, text: str) -> None:
    write_atomic(conf, text, 0o640)
    with contextlib.suppress(OSError, KeyError):
        import grp
        os.chown(conf, -1, grp.getgrnam("spambuntu").gr_gid)


def cmd_apply(args, applier: Applier | None = None, conf: Path = CONF_PATH, state_dir: Path = STATE_DIR) -> int:
    if applier is None:
        applier = Applier()
    if applier.overlay is None and not applier.root:
        applier.overlay = sections_overlay()
    previous = replaced = None
    try:
        if args.from_request:
            if os.geteuid() != 0 and not applier.root:
                raise MailError("Cette commande doit être exécutée en root")
            cfg = validate(read_request(state_dir / "user" / "mail-request.json"))
            with contextlib.suppress(MailError):
                previous = load_config(conf)
            with contextlib.suppress(OSError):
                replaced = conf.read_text(encoding="utf-8")
            write_config(conf, dump_config(cfg))
            with contextlib.suppress(OSError):
                (state_dir / "user" / "mail-request.json").unlink()
        else:
            cfg = load_config(conf)
        applier.apply(cfg)
    except MailError as exc:
        # Refusée par Postfix ou Rspamd : l'ancienne configuration revient aussi dans mail.json, sinon chaque réglage suivant
        # d'une autre page échouerait à son tour pour la même raison.
        if replaced is not None:
            write_config(conf, replaced)
        write_status(state_dir, False, str(exc))
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1
    write_status(state_dir, True, "Configuration appliquée")
    record_rules(state_dir, cfg, previous)
    print("Configuration de la messagerie appliquée")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-mail", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("init", help="créer la configuration par défaut")
    i.add_argument("--no-reload", action="store_true", help="ne pas recharger les services (installation, ISO)")
    a = sub.add_parser("apply", help="appliquer la configuration")
    a.add_argument("--from-request", action="store_true")
    sub.add_parser("show", help="afficher la configuration")
    args = ap.parse_args(argv)
    if args.cmd == "show":
        print(json.dumps(load_config(), indent=2, ensure_ascii=False))
        return 0
    if os.geteuid() != 0:
        print("Erreur : cette commande doit être exécutée en root", file=sys.stderr)
        return 1
    with lock():
        return _main_root(args)


def _main_root(args) -> int:
    if args.cmd == "init":
        if not CONF_PATH.exists():
            write_atomic(CONF_PATH, dump_config(validate({})), 0o640)
            with contextlib.suppress(OSError, KeyError):
                import grp
                os.chown(CONF_PATH, -1, grp.getgrnam("spambuntu").gr_gid)
        STATE_DIR.joinpath("user").mkdir(parents=True, exist_ok=True)
        ensure_tls_certificate()
        return cmd_apply(argparse.Namespace(from_request=False), applier=Applier(reload=not args.no_reload))
    return cmd_apply(args)


if __name__ == "__main__":
    sys.exit(main())
