"""Contrôle DNS lancé par la console : ce que la passerelle sait d'elle-même, puis spambuntu_dnscheck.
Partagé par la page Authentification (rapport) et par le relais sortant (passage à l'envoi direct)."""
from __future__ import annotations

import contextlib
from pathlib import Path

import spambuntu_dkim as dkimkeys
import spambuntu_dnscheck as dnscheck
import spambuntu_secours as secours
from kit import config

auth = config.get("auth")


def run(app, kit, **override) -> dict:
    """Lève DnsError si aucune requête n'est possible. `override` remplace une partie du contexte (voir dnscheck.run)."""
    mail, cfg = kit.mail_config(), kit.load("auth")
    names = [d["name"] for d in mail["domains"]]
    stats = kit.tool("spambuntu-dmarc", ["rates"], 10)
    hostname = mail["hostname"]
    if not hostname:
        with contextlib.suppress(OSError):
            hostname = Path("/etc/hostname").read_text(encoding="utf-8").strip().lower()
    ctx = {"hostname": hostname, "gateway_addresses": cfg["gateway_addresses"], "emits": bool(mail["trusted_networks"]), "relay": kit.load("smtp")["relay"]["host"],
           "keys": dkimkeys.load_keys(), "report_address": cfg["report_address"] if auth.receives(cfg, names) else "",
           "rates": stats.get("rates", {}) if stats.get("ok") else {}, "resolver": cfg["dns_resolver"],
           "backup": secours.link_info()["peer"] if secours.role() == "principal" else "", **override}
    return app.config.get("DNS_CHECKER", dnscheck.run)(names, ctx)
