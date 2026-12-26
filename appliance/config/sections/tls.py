"""TLS du courrier : niveaux et versions, politiques de remise par domaine, DANE et MTA-STS, certificat de l'appliance."""
from __future__ import annotations

import json
from pathlib import Path

import spambuntu_certs as certs
from spambuntu_config import (ConfigError, File, Plan, as_bool, as_choice, as_domain, as_list, as_text, mailcfg, merge_defaults)

NAME, TITLE, ORDER = "tls", "TLS", 45
SECRETS = ("key",)

PROFILES = {"compatible": "Compatible", "modern": "Moderne", "legacy": "Ancien"}
OUT_LEVELS = {"may": "Opportuniste", "dane": "DANE si publié", "encrypt": "Chiffrement exigé"}
POLICY_LEVELS = {"may": "Opportuniste", "encrypt": "Chiffrement exigé", "secure": "Certificat vérifié", "dane": "DANE si publié",
                 "dane-only": "DANE exigé", "none": "Jamais chiffré"}
TARGETS = {"smtp": "Courrier (SMTP)", "console": "Console d'administration", "portal": "Portail utilisateur"}
DEFAULTS = {
    "incoming": True, "profile": "compatible",
    "require_from": [],                              # domaines expéditeurs qui doivent chiffrer
    "outgoing": "may", "policies": [],               # {"domain": "banque.fr", "level": "secure", "match": "mx.banque.fr"}
    "mta_sts": False, "private_ca": "",
    "cert": "", "key": "", "cert_targets": [],
}
POSTFIX, TLS_DIR, PORTAL_DIR = str(mailcfg.POSTFIX_DIR), Path("/etc/spambuntu/tls"), Path("/etc/spambuntu-portal")
SECRETS_DIR = Path("/etc/spambuntu/secrets")
PENDING_KEY = SECRETS_DIR / "tls-pending.key"        # clé de la dernière demande de signature (spambuntu-smtpctl csr)
SYSTEM_CA = Path("/etc/ssl/certs/ca-certificates.crt")
CA_BUNDLE = "/etc/spambuntu/tls/ca-bundle.pem"
POLICY_FILE, SENDERS_FILE, STS_JSON = f"{POSTFIX}/tls_policy", f"{POSTFIX}/tls_senders", "/etc/spambuntu-rep/sts.json"
MANAGED = (CA_BUNDLE,)
STS_PORT = 11345
# service : (certificat, clé, mode de la clé, propriétaire de la clé, unité à redémarrer)
FILES = {"smtp": (TLS_DIR / "smtp.crt", TLS_DIR / "smtp.key", 0o600, "root:root", ""),
         "console": (TLS_DIR / "console.crt", TLS_DIR / "console.key", 0o640, "root:spambuntu", "spambuntu-webui.service"),
         "portal": (PORTAL_DIR / "portal.crt", PORTAL_DIR / "portal.pem", 0o640, "root:spambuntu-portal", "spambuntu-portal.service")}
AEAD = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:" \
       "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"


def _policy(value, label: str) -> dict:
    if not isinstance(value, dict) or set(value) - {"domain", "level", "match"}:
        raise ConfigError(f"{label} : politique mal formée")
    domain = as_text(value.get("domain"), label, max_len=254, empty=False).lower()
    if not mailcfg.DOMAIN_RE.fullmatch(domain.removeprefix(".")):
        raise ConfigError(f"{label} : domaine invalide « {domain[:60]} »")
    level = as_choice(value.get("level"), f"{label}, {domain}", POLICY_LEVELS)
    match = as_text(value.get("match", ""), f"{label}, nom attendu pour {domain}", max_len=254).lower()
    if match and (level != "secure" or not mailcfg.DOMAIN_RE.fullmatch(match.removeprefix("."))):
        raise ConfigError(f"{label}, {domain} : le nom attendu (exemple : mx.banque.fr ou .banque.fr) ne sert qu'avec « Certificat vérifié »")
    return {"domain": domain, "level": level, "match": match}


def validate(raw) -> dict:
    cfg = merge_defaults(raw, DEFAULTS, TITLE)
    as_bool(cfg["incoming"], "TLS entrant")
    as_choice(cfg["profile"], "Versions et suites", PROFILES)
    cfg["require_from"] = as_list(cfg["require_from"], "Expéditeurs qui doivent chiffrer", as_domain, max_items=1000)
    if cfg["require_from"] and not cfg["incoming"]:
        raise ConfigError("Exiger le chiffrement de certains expéditeurs demande d'activer TLS en réception")
    as_choice(cfg["outgoing"], "Remise vers l'extérieur", OUT_LEVELS)
    cfg["policies"] = as_list(cfg["policies"], "Politiques par domaine", _policy, max_items=1000)
    domains = [p["domain"] for p in cfg["policies"]]
    twice = next((d for d in domains if domains.count(d) > 1), None)
    if twice:
        raise ConfigError(f"Politiques par domaine : {twice} apparaît deux fois")
    as_bool(cfg["mta_sts"], "MTA-STS")
    cfg["cert_targets"] = as_list(cfg["cert_targets"], "Services", lambda v, label: as_choice(v, label, TARGETS), max_items=3)
    for field in ("private_ca", "cert", "key"):
        if not isinstance(cfg[field], str):
            raise ConfigError(f"{TITLE} : texte PEM attendu")
        cfg[field] = cfg[field].strip() and cfg[field].strip().replace("\r\n", "\n") + "\n"
    try:
        if cfg["private_ca"]:
            cfg["private_ca"] = certs.pem(certs.load_chain(cfg["private_ca"]))
        if cfg["cert"]:
            chain = certs.check_pair(cfg["cert"])[0]
            if cfg["key"]:
                key = certs.load_key(cfg["key"])
                if not certs.matches(certs.load_chain(chain)[0], key):
                    key = _pending(chain)                # certificat signé d'après la demande faite sur cette appliance
                if key is None:
                    raise ConfigError("La clé privée ne correspond pas à ce certificat")
                cfg["key"] = certs.key_pem(key)
            else:
                key = _pending(chain)
                cfg["key"] = certs.key_pem(key) if key else ""
            cfg["cert"] = chain
    except certs.CertError as exc:
        raise ConfigError(str(exc)) from None
    if cfg["cert_targets"] and not cfg["cert"]:
        raise ConfigError("Importez d'abord un certificat avant de choisir les services qui l'utilisent")
    return cfg


def _pending(chain: str):
    """Clé de la demande de signature en attente si elle correspond au certificat, sinon None (la console n'y a pas accès)."""
    try:
        key = certs.load_key(PENDING_KEY.read_text(encoding="ascii"))
    except (OSError, ValueError, certs.CertError):
        return None
    return key if certs.matches(certs.load_chain(chain)[0], key) else None


def _installed(path: Path) -> str:
    try:
        return path.read_text(encoding="ascii")
    except (OSError, ValueError):
        return ""


def render(cfg: dict, ctx) -> Plan:
    files, post = {}, {}
    head = "# Géré par Spambuntu : ne pas modifier\n"
    # --- certificat de chaque service
    restart = {}
    for name, (crt, key, mode, owner, unit) in FILES.items():
        if name in cfg["cert_targets"]:
            if not cfg["key"]:
                raise ConfigError("Aucune clé privée enregistrée pour ce certificat : importez-la, ou faites d'abord une demande de signature")
            pair = (cfg["cert"], cfg["key"])
        elif cfg["cert"] and _installed(crt) == cfg["cert"]:
            pair = certs.self_signed(ctx.mail["hostname"] or ctx.hostname)      # service retiré de la liste : retour à un certificat auto-signé
        else:
            continue
        files[str(crt)], files[str(key)] = File(pair[0], 0o644), File(pair[1], mode, owner)
        if unit:
            restart[unit] = [str(crt)]
    present = ctx.tls or str(FILES["smtp"][0]) in files

    # --- réception
    server = {"compatible": "!SSLv2, !SSLv3, !TLSv1, !TLSv1.1", "modern": ">=TLSv1.2", "legacy": ">=TLSv1"}[cfg["profile"]]
    grade = "high" if cfg["profile"] == "modern" else "medium"
    incoming = cfg["incoming"] and present
    post.update({
        "smtpd_tls_security_level": "may" if incoming else "none",
        "smtpd_tls_cert_file": str(FILES["smtp"][0]) if present else "", "smtpd_tls_key_file": str(FILES["smtp"][1]) if present else "",
        "smtpd_tls_protocols": server, "smtpd_tls_mandatory_protocols": server, "smtpd_tls_ciphers": grade, "smtpd_tls_mandatory_ciphers": grade,
        "smtpd_tls_received_header": "yes",
        "tls_preempt_cipherlist": "yes" if cfg["profile"] == "modern" else "no",
        "tls_high_cipherlist": AEAD if cfg["profile"] == "modern" else "aNULL:-aNULL:HIGH:!SEED:!IDEA:!3DES:!RC2:!RC4:!RC5:!kDH:!kECDH:!aDSS:!MD5:@STRENGTH",
        # Le niveau de sécurité 0 d'OpenSSL est nécessaire pour TLS 1.0 et 1.1 (désactivés par Ubuntu).
        "tls_medium_cipherlist": ("" if cfg["profile"] != "legacy" else "ALL:@SECLEVEL=0:") + "aNULL:-aNULL:HIGH:MEDIUM:!SEED:!IDEA:!3DES:!RC2:!RC4:!RC5:!kDH:!kECDH:!aDSS:!MD5:+RC4:@STRENGTH",
        "plaintext_reject_code": "550",
    })
    files[SENDERS_FILE] = File(head + "".join(f"{d} reject_plaintext_session\n.{d} reject_plaintext_session\n" for d in cfg["require_from"]))
    senders = ctx.postconf.get("smtpd_sender_restrictions", "permit_mynetworks")
    if cfg["require_from"]:                                     # le contrôle des nœuds Boîtes (section « smtp ») reste avant « permit_mynetworks »
        first, trusted, rest = senders.partition("permit_mynetworks")
        senders = f"{first}permit_mynetworks, check_sender_access texthash:{SENDERS_FILE}, {trusted}{rest}"
    post["smtpd_sender_restrictions"] = senders

    # --- remise : politique du domaine, puis MTA-STS, puis niveau général
    dns = ctx.sections.get("reputation", {}).get("dns", {})
    dane = cfg["outgoing"] == "dane" or any(p["level"].startswith("dane") for p in cfg["policies"])
    validating = dns.get("mode") == "local" and dns.get("postfix") and not any(z["zone"] == "." for z in dns.get("private", []))
    if dane and not validating:
        raise ConfigError("DANE demande un résolveur qui valide DNSSEC : choisissez d'abord, page Réputation, le résolveur local et son usage par Postfix")
    lines = {}
    for policy in cfg["policies"]:
        level = policy["level"]
        if level == "secure":
            lines[policy["domain"]] = f"secure match={policy['match']}" if policy["match"] else "secure match=nexthop:dot-nexthop:hostname"
        else:
            lines[policy["domain"]] = level
    smtp = ctx.sections.get("smtp") or {"routes": {}, "relay": {"host": ""}}
    strictness = ["none", "may", "encrypt", "secure"]

    def internal(server_name: str, level: str) -> None:
        """Niveau d'un serveur désigné ; s'il reçoit plusieurs domaines, l'exigence la plus forte l'emporte."""
        host, port = server_name.rsplit(":", 1)
        hop = f"[{host}]:{port}"
        level = max(level, lines.get(hop, "none").split()[0], key=strictness.index)
        if level == "secure" and not mailcfg.DOMAIN_RE.fullmatch(host) or level == "secure" and host.rsplit(".", 1)[-1].isdigit():
            raise ConfigError(f"Vérifier le certificat de {host} demande un nom d'hôte complet, pas une adresse IP")
        lines[hop] = "secure match=nexthop" if level == "secure" else level
    for domain in ctx.mail["domains"]:                   # serveurs de destination : toujours une ligne, le niveau général est pour l'extérieur
        route = smtp["routes"].get(domain["name"]) or {"servers": [], "tls": "may"}
        for server_name in [domain["relay"], *route["servers"]]:
            internal(server_name, route["tls"])
    if smtp["relay"]["host"]:
        internal(f"{smtp['relay']['host']}:{smtp['relay']['port']}", smtp["relay"]["tls"])
    files[POLICY_FILE] = File(head + "".join(f"{key} {value}\n" for key, value in lines.items()))
    maps = [f"texthash:{POLICY_FILE}"] + ([f"socketmap:inet:127.0.0.1:{STS_PORT}:sts"] if cfg["mta_sts"] else [])
    client = {"compatible": ">=TLSv1", "modern": ">=TLSv1.2", "legacy": ">=TLSv1"}[cfg["profile"]]
    bundle = str(SYSTEM_CA)
    if cfg["private_ca"]:
        files[CA_BUNDLE] = File(_installed(SYSTEM_CA) + cfg["private_ca"])
        bundle = CA_BUNDLE
    post.update({
        "smtp_tls_security_level": cfg["outgoing"], "smtp_tls_policy_maps": ", ".join(maps), "smtp_tls_CAfile": bundle, "smtp_tls_loglevel": "1",
        "smtp_dns_support_level": "dnssec" if dane else "",
        "smtp_tls_protocols": client, "smtp_tls_mandatory_protocols": ">=TLSv1.2" if cfg["profile"] != "legacy" else ">=TLSv1",
        "smtp_tls_ciphers": grade, "smtp_tls_mandatory_ciphers": grade,
    })
    files[STS_JSON] = File(json.dumps({"enabled": cfg["mta_sts"]}) + "\n")
    return Plan(files=files, postconf=post, restart=restart)
