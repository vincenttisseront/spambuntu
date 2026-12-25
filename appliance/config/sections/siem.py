"""Export SIEM : destination syslog, format, flux. L'envoi est fait par spambuntu-siem.service (admin/spambuntu_siem.py)."""
from __future__ import annotations

import json
import re
import subprocess

from spambuntu_config import ConfigError, File, Plan, as_bool, as_choice, as_host, as_int, as_list, merge_defaults

NAME, TITLE = "siem", "Export SIEM"
SECRETS = ("client_key",)
DIRECTORY = "/etc/spambuntu/siem"
CONFIG, CA, CERT, KEY = (f"{DIRECTORY}/{n}" for n in ("config.json", "ca.crt", "client.crt", "client.key"))
MANAGED = (CONFIG, CA, CERT, KEY)
TRANSPORTS = {"tls": "TCP chiffré (TLS)", "tcp": "TCP", "udp": "UDP"}
FORMATS = {"json": "Syslog RFC 5424, contenu JSON", "cef": "CEF (ArcSight, Microsoft Sentinel, QRadar)"}
FRAMINGS = {"octet": "Longueur en tête (RFC 5425 et 6587)", "newline": "Une ligne par événement"}
STREAMS = {"mail": "Décisions de courrier", "engines": "Moteurs d'analyse", "audit": "Journal d'audit de la console", "system": "Alertes système"}
FACILITIES = {str(16 + i): f"local{i}" for i in range(8)}
DEFAULTS = {"enabled": False, "host": "", "port": 6514, "transport": "tls", "format": "json", "framing": "octet", "facility": "16",
            "streams": list(STREAMS), "ca_pem": "", "client_cert": "", "client_key": ""}
CERT_RE = re.compile(r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----")
KEY_RE = re.compile(r"-----BEGIN (?:EC |RSA )?PRIVATE\sKEY-----[A-Za-z0-9+/=\s]+-----END (?:EC |RSA )?PRIVATE\sKEY-----")


def _openssl(args: list, text: str) -> bool:
    try:
        return subprocess.run(["openssl", *args], input=text, capture_output=True, text=True, timeout=15, check=False).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _certificates(value, label: str) -> str:
    if not isinstance(value, str) or len(value) > 100000:
        raise ConfigError(f"{label} : texte PEM attendu")
    if not value.strip():
        return ""
    found = CERT_RE.findall(value)
    if not found or CERT_RE.sub("", value).strip():
        raise ConfigError(f"{label} : collez un ou plusieurs certificats PEM, sans autre texte")
    for pem in found:
        if not _openssl(["x509", "-noout"], pem):
            raise ConfigError(f"{label} : certificat illisible")
    return "\n".join(re.sub(r"\r", "", pem) for pem in found) + "\n"


def validate(raw) -> dict:
    cfg = merge_defaults(raw, DEFAULTS, TITLE)
    as_bool(cfg["enabled"], "Export")
    cfg["host"] = as_host(cfg["host"], "Serveur") if cfg["host"] else ""
    cfg["port"] = as_int(cfg["port"], "Port", 1, 65535)
    for key, label, choices in (("transport", "Transport", TRANSPORTS), ("format", "Format", FORMATS), ("framing", "Découpage des messages", FRAMINGS), ("facility", "Catégorie syslog", FACILITIES)):
        as_choice(cfg[key], label, choices)
    cfg["streams"] = as_list(cfg["streams"], "Flux", lambda v, label: as_choice(v, label, STREAMS), max_items=len(STREAMS))
    cfg["streams"] = [s for s in STREAMS if s in cfg["streams"]]
    cfg["ca_pem"] = _certificates(cfg["ca_pem"], "Autorité de certification")
    cfg["client_cert"] = _certificates(cfg["client_cert"], "Certificat client")
    key = cfg["client_key"]
    if not isinstance(key, str) or len(key) > 20000:
        raise ConfigError("Clé du certificat client : texte PEM attendu")
    if key.strip():
        if not KEY_RE.fullmatch(key.strip()) or not _openssl(["pkey", "-noout"], key):
            raise ConfigError("Clé du certificat client : collez une clé privée PEM sans mot de passe")
        key = key.strip().replace("\r", "") + "\n"
    cfg["client_key"] = key
    if cfg["enabled"]:
        if not cfg["host"]:
            raise ConfigError("Export SIEM : indiquez le serveur de destination")
        if not cfg["streams"]:
            raise ConfigError("Export SIEM : choisissez au moins un flux")
    return cfg


def _matches(cert: str, key: str) -> bool:
    """Le certificat et la clé vont-ils ensemble ? (même clé publique)"""
    try:
        a = subprocess.run(["openssl", "x509", "-noout", "-pubkey"], input=cert, capture_output=True, text=True, timeout=15, check=True).stdout
        b = subprocess.run(["openssl", "pkey", "-pubout"], input=key, capture_output=True, text=True, timeout=15, check=True).stdout
        return a.strip() == b.strip()
    except (OSError, subprocess.SubprocessError):
        return False


def render(cfg: dict, ctx) -> Plan:
    restart = {"spambuntu-siem.service": list(MANAGED)}
    if not cfg["enabled"]:
        return Plan(restart=restart)
    tls = cfg["transport"] == "tls"
    if tls and bool(cfg["client_cert"]) != bool(cfg["client_key"]):
        raise ConfigError("Export SIEM : le certificat client et sa clé vont ensemble ; il manque l'un des deux")
    if tls and cfg["client_cert"] and not _matches(cfg["client_cert"], cfg["client_key"]):
        raise ConfigError("Export SIEM : la clé ne correspond pas au certificat client")
    settings = {k: cfg[k] for k in ("host", "port", "transport", "format", "framing", "facility", "streams")}
    settings.update(hostname=ctx.hostname, ca=CA if tls and cfg["ca_pem"] else "", cert=CERT if tls and cfg["client_cert"] else "", key=KEY if tls and cfg["client_cert"] else "")
    files = {CONFIG: File(json.dumps(settings, indent=1) + "\n", 0o600)}
    if settings["ca"]:
        files[CA] = File(cfg["ca_pem"], 0o644)
    if settings["cert"]:
        files[CERT], files[KEY] = File(cfg["client_cert"], 0o644), File(cfg["client_key"], 0o600)
    return Plan(files=files, restart=restart)
