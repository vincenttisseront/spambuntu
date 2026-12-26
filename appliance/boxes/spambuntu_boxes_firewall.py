#!/usr/bin/env python3
"""Pare-feu du nœud Boîtes (nftables).

  spambuntu-boxes-firewall render   affiche les règles
  spambuntu-boxes-firewall apply    écrit et charge les règles (root)

Le port 25 n'est ouvert qu'à la passerelle (champ « gateway » de /etc/spambuntu/boxes.json), et à sa passerelle de secours
si elle en annonce une ; tant qu'elle n'est
pas déclarée, il est fermé. Lancé au démarrage, puis à chaque changement de boxes.json
(spambuntu-boxes-firewall.path). Bibliothèque standard uniquement.

La console (port 8443) est fermée aux autres machines quand la passerelle administre ce nœud (« console » de /etc/spambuntu/link/link.json) ;
la machine elle-même la joint toujours, et SSH reste ouvert : c'est le secours. Au moindre doute sur cet état, elle est ouverte.
"""
from __future__ import annotations

import argparse
import fcntl
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
from pathlib import Path

BOXES_CONF = Path("/etc/spambuntu/boxes.json")
WEBUI_ENV = Path("/etc/spambuntu/webui.env")
BACKUP = Path("/etc/spambuntu/link/secours.json")                    # écrit par spambuntu-boxes-link
LINK_CONF = Path("/etc/spambuntu/link/link.json")
NFT_CONF = Path("/etc/spambuntu/boxes-nftables.conf")
DEFAULT_CONSOLE_PORT = 8443
SSH_PORT = 22
CLIENT_PORTS = (80, 443, 465, 587, 993)          # 80 : simple redirection vers 443
GATEWAY_MARK = "# passerelle : "
HOST_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")


class FirewallError(Exception):
    """Configuration inexploitable (message destiné à l'administrateur)."""


def read_gateway(conf: Path = BOXES_CONF) -> str:
    try:
        value = json.loads(conf.read_text(encoding="utf-8")).get("gateway") or ""
    except FileNotFoundError:
        return ""
    except (OSError, ValueError, AttributeError) as exc:
        raise FirewallError(f"{conf} illisible : {exc}") from None
    value = value.strip() if isinstance(value, str) else None
    if value is None or (value and not _is_ip(value) and not HOST_RE.fullmatch(value)):
        raise FirewallError("passerelle invalide dans boxes.json")
    return value


def read_backup(path: Path = BACKUP) -> str:
    """Adresse IPv4 de la passerelle de secours, "" s'il n'y en a pas ou si elle est illisible."""
    try:
        return str(ipaddress.IPv4Address(json.loads(path.read_text(encoding="utf-8"))["address"]))
    except (OSError, ValueError, KeyError, TypeError):
        return ""


def read_console_port(env: Path = WEBUI_ENV) -> int:
    """Port réel de la console : le changer dans webui.env ne doit pas la rendre injoignable."""
    port = DEFAULT_CONSOLE_PORT
    try:
        for line in env.read_text(encoding="utf-8").splitlines():
            m = re.match(r"\s*SPAMBUNTU_BIND\s*=\s*[\"']?\S*:(\d{1,5})[\"']?\s*$", line)
            if m and 1 <= int(m.group(1)) <= 65535:
                port = int(m.group(1))
    except OSError:
        pass
    return port


def console_closed(link: Path = LINK_CONF) -> bool:
    """Fermée seulement si la liaison est entière : illisible pour l'agent (spambuntu_boxes_link.read_link), aucun ordre ne pourrait la rouvrir."""
    try:
        data = json.loads(link.read_text(encoding="utf-8"))
        int(data["port"]), int(data["paired_at"])
        return data["console"] == "closed" and bool(HOST_RE.fullmatch(data["gateway"]))          # un nom ou une IPv4
    except (OSError, ValueError, KeyError, TypeError):
        return False


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _saved_addresses(gateway: str, saved: Path) -> list[str]:
    """Adresses des dernières règles écrites, si elles concernent la même passerelle."""
    try:
        text = saved.read_text(encoding="utf-8")
    except OSError:
        return []
    if f"{GATEWAY_MARK}{gateway}\n" not in text:
        return []
    return re.findall(r"^\s*ip6? saddr (\S+) tcp dport 25 accept$", text, re.M)


def gateway_addresses(gateway: str, saved: Path = NFT_CONF, resolver=socket.getaddrinfo) -> list[str]:
    """Adresses IP de la passerelle. Un nom est résolu ; au démarrage, le réseau n'est pas encore là :
    on garde alors les dernières adresses connues pour ce nom. Sans adresse, le port 25 reste fermé."""
    if not gateway:
        return []
    if _is_ip(gateway):
        return [str(ipaddress.ip_address(gateway))]
    try:
        found = {str(ipaddress.ip_address(info[4][0])) for info in resolver(gateway, None)}
    except (OSError, ValueError, UnicodeError):
        found = set()
    return sorted(found) or _saved_addresses(gateway, saved)


def render(gateway: str = "", addresses: list[str] | None = None, console_port: int | None = DEFAULT_CONSOLE_PORT, backup: str = "") -> str:
    """`console_port` None : console réservée à la machine elle-même."""
    ports = ", ".join(str(p) for p in sorted({SSH_PORT, *CLIENT_PORTS, *([console_port] if console_port else [])}))
    lines = [
        "# Géré par Spambuntu : ne pas modifier (spambuntu-boxes-firewall apply)",
        GATEWAY_MARK + gateway,
        "table inet spambuntu_boxes",                   # (re)création idempotente de NOTRE table seulement
        "delete table inet spambuntu_boxes",
        "table inet spambuntu_boxes {",
        "  chain input {",
        "    type filter hook input priority 0; policy drop;",
        "    ct state established,related accept",
        '    iifname "lo" accept',
        "    ip protocol icmp accept",
        "    meta l4proto ipv6-icmp accept",
        "    udp sport 67 udp dport 68 accept",             # bail DHCP (renouvellement)
        "    ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept",
        f"    tcp dport {{ {ports} }} accept",
    ]
    for address in addresses or []:
        ip = ipaddress.ip_address(address)
        lines.append(f"    {'ip6' if ip.version == 6 else 'ip'} saddr {ip} tcp dport 25 accept")
    if backup and addresses and backup not in addresses:        # jamais seule : sans passerelle, le port 25 reste fermé
        lines.append(f'    ip saddr {ipaddress.IPv4Address(backup)} tcp dport 25 accept comment "secours"')
    lines += ["  }", "}", ""]
    return "\n".join(lines)


def build(conf: Path = BOXES_CONF, env: Path = WEBUI_ENV, saved: Path = NFT_CONF, resolver=socket.getaddrinfo, link: Path = LINK_CONF,
          secours: Path = BACKUP) -> str:
    try:
        gateway = read_gateway(conf)
    except FirewallError as exc:
        # Filtrer sans passerelle vaut mieux que ne pas filtrer du tout.
        print(f"AVERTISSEMENT : {exc} ; port 25 fermé", file=sys.stderr)
        gateway = ""
    addresses = gateway_addresses(gateway, saved, resolver)
    if gateway and not addresses:
        print(f"AVERTISSEMENT : passerelle « {gateway} » introuvable ; port 25 fermé", file=sys.stderr)
    return render(gateway, addresses, None if console_closed(link) else read_console_port(env), read_backup(secours))


def apply(text: str, target: Path = NFT_CONF, run=subprocess.run) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.chmod(tmp, 0o600)
    res = run(["nft", "-f", str(tmp)], capture_output=True, text=True)      # transaction : tout ou rien
    if res.returncode != 0:
        tmp.unlink(missing_ok=True)
        raise FirewallError(f"règles nftables refusées : {res.stderr.strip()}")
    os.replace(tmp, target)


def reload(target: Path = NFT_CONF, run=subprocess.run, **sources) -> None:
    """Relit la configuration et charge les règles, une demande à la fois : l'agent, l'unité .path et l'installation peuvent se croiser. Lire sous le
    verrou évite aussi que la plus lente remette un état dépassé (console refermée juste après avoir été ouverte)."""
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target.with_suffix(".lock"), "w", encoding="ascii") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        apply(build(saved=target, **sources), target, run)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-boxes-firewall", description=__doc__.split("\n\n")[0])
    ap.add_argument("action", choices=["render", "apply"])
    args = ap.parse_args(argv)
    if args.action == "render":
        print(build(), end="")
        return 0
    if os.geteuid() != 0:
        print("Erreur : cette commande doit être exécutée en root.", file=sys.stderr)
        return 1
    try:
        reload()
    except (FirewallError, OSError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1
    print("Pare-feu du nœud Boîtes chargé")
    return 0


if __name__ == "__main__":
    sys.exit(main())
