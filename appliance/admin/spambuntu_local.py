#!/usr/bin/env python3
"""Cloisonnement des services locaux : chaque port de la machine n'est joignable que par les comptes qui en ont besoin.

  spambuntu-local apply     root : pose les règles (spambuntu-local.service, au démarrage, à l'installation et à la mise à jour)
  spambuntu-local remove    root : les retire
  spambuntu-local status    JSON : règles en place, absentes ou d'une autre version
  spambuntu-local show      règles de cette version, sans rien changer

Redis, le contrôleur de Rspamd et les moteurs écoutent sur 127.0.0.1 sans mot de passe : sans ces règles, n'importe quel compte de
la machine les commande, y compris celui du portail exposé à internet. Les droits viennent des manifestes (manifest.d) :
  port 11342 _rspamd,spambuntu    seuls ces comptes, et root, ouvrent une connexion vers ce port (« 11335/udp » pour UDP) ;
  confine spambuntu-portal        ce compte n'ouvre rien d'autre en local que les ports où il est cité, et le DNS.
Aucun compte de service ne parle au SMTP local (la machine y est de confiance), sauf Postfix, Rspamd et Dovecot (nœud Boîtes).

Seules les connexions qui commencent et restent dans la machine sont examinées (interface lo, adresse publique comprise). Table
nftables dédiée : ni ufw ni les règles de l'administrateur ne sont touchés. Un compte absent est ignoré. Sans nft, rien n'est
bloqué : le courrier passe, et la page Supervision le signale. Bibliothèque standard uniquement.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pwd
import re
import subprocess
import sys
from pathlib import Path

RELEASE = Path(os.path.abspath(__file__)).parent.parent
TABLE = "spambuntu_local"
UNIT = "spambuntu-local.service"
PORT_RE = re.compile(r"(\d{1,5})(?:/(tcp|udp))?")
SMTP = (25, 465, 587)
# Remise, rapports DMARC envoyés par l'outil de Rspamd ; nœud Boîtes : réponses d'absence et redirections Sieve (Dovecot, « vmail »).
SMTP_CLIENTS = ("postfix", "_rspamd", "vmail")
ROLE_FILE = Path("/etc/spambuntu/role")


class LocalError(Exception):
    """Règles impossibles à poser (message destiné à l'administrateur)."""


def declared(release: Path = RELEASE, role: str = "gateway") -> dict:
    """Manifestes -> {"ports": {(port, protocole): [comptes]}, "confined": [comptes], "accounts": [comptes de service]}."""
    ports: dict = {}
    confined, accounts = [], []
    for path in sorted((release / "manifest.d").glob("*.conf")):
        lines = [line.split() for line in path.read_text(encoding="utf-8").splitlines() if line.strip() and not line.lstrip().startswith("#")]
        if ["role", role] not in lines:
            continue
        for directive, *args in lines:
            if directive == "port":
                m = PORT_RE.fullmatch(args[0])
                if not m or not 1 <= int(m.group(1)) <= 65535 or len(args) != 2:
                    raise LocalError(f"{path.name} : port mal déclaré ({' '.join(args)})")
                found = ports.setdefault((int(m.group(1)), m.group(2) or "tcp"), [])
                found += [a for a in args[1].split(",") if a and a not in found]
            elif directive == "confine":
                confined.append(args[0])
            elif directive == "user":
                accounts.append(args[0])
    return {"ports": ports, "confined": list(dict.fromkeys(confined)), "accounts": list(dict.fromkeys([*accounts, *confined]))}


def machine_role() -> str:
    try:
        return ROLE_FILE.read_text(encoding="utf-8").strip() or "gateway"
    except OSError:
        return "gateway"


def uid_of(name: str) -> int | None:
    try:
        return pwd.getpwnam(name).pw_uid
    except KeyError:
        return None


def render(wanted: dict, uid=uid_of) -> str:
    """Jeu de règles, chargé d'un bloc. Les comptes y figurent par leur numéro : un nom inconnu ferait refuser tout le jeu."""
    def uids(names) -> list:
        return sorted({n for n in map(uid, names) if n is not None and n != 0})

    def group(values) -> str:
        return "{ " + ", ".join(str(v) for v in values) + " }"
    tcp, udp = [], []
    for (port, protocol), names in sorted(wanted["ports"].items()):
        rule = f"dport {port} meta skuid != {group([0, *uids(names)])} reject"
        if protocol == "tcp":
            tcp.append(f"tcp {rule} with tcp reset")
        else:
            udp.append(f"udp {rule}")
    services = [n for n in uids(wanted["accounts"]) if n not in uids(SMTP_CLIENTS)]
    if services:
        tcp.append(f"tcp dport {group(SMTP)} meta skuid {group(services)} reject with tcp reset")
    for name in wanted["confined"]:
        for number in uids([name]):
            for protocol, rules, end in (("tcp", tcp, "reject with tcp reset"), ("udp", udp, "reject")):
                own = sorted({53, *(p for (p, proto), names in wanted["ports"].items() if proto == protocol and name in names)})
                rules.append(f"meta skuid {number} {protocol} dport != {group(own)} {end}")
    body = ["    chain tcp_local {", *(f"        {r}" for r in tcp), "    }", "    chain udp_local {", *(f"        {r}" for r in udp), "    }",
            "    chain sortie {", "        type filter hook output priority filter; policy accept;",
            '        oifname "lo" tcp flags & (fin | syn | rst | ack) == syn jump tcp_local', '        oifname "lo" meta l4proto udp jump udp_local', "    }"]
    mark = hashlib.sha256("\n".join(body).encode()).hexdigest()[:12]
    return "\n".join(["# Géré par Spambuntu (spambuntu-local) : ne pas modifier", f"table inet {TABLE}", f"delete table inet {TABLE}", f"table inet {TABLE} {{",
                      *body, f"    chain version_{mark} {{", "    }", "}"]) + "\n"


def mark_of(rules: str) -> str:
    found = re.search(r"chain (version_[0-9a-f]{12})", rules)
    return found.group(1) if found else ""


def nft(args: list, text: str | None = None) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(["nft", *args], input=text, capture_output=True, text=True, timeout=30, check=False)
    except FileNotFoundError:
        raise LocalError("nftables n'est pas installé") from None
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise LocalError(f"nft ne répond pas ({type(exc).__name__})") from None


def apply(release: Path = RELEASE, run=nft) -> str:
    wanted = declared(release, machine_role())
    done = run(["-f", "-"], render(wanted))
    if done.returncode:
        raise LocalError(f"nft a refusé les règles : {' '.join(done.stderr.split())[:300]}")
    return f"{len(wanted['ports'])} ports réservés, {len(wanted['confined'])} comptes confinés"


def remove(run=nft) -> str:
    run(["delete", "table", "inet", TABLE])
    return "Règles retirées"


def status(release: Path = RELEASE, run=nft) -> dict:
    """État pour la page Supervision. Ne lève jamais."""
    open_ports = "les services locaux sont joignables par tous les comptes de la machine"
    try:
        wanted = declared(release, machine_role())
        loaded = run(["list", "table", "inet", TABLE])
        if loaded.returncode:
            return {"state": "error", "detail": f"Règles absentes : {open_ports}. Redémarrez ce service."}
        if mark_of(loaded.stdout) != mark_of(render(wanted)):
            return {"state": "warn", "detail": "Règles d'une autre version : redémarrez ce service"}
        return {"state": "ok", "detail": f"{len(wanted['ports'])} ports réservés, {len(wanted['confined'])} comptes confinés"}
    except (LocalError, OSError, ValueError) as exc:
        return {"state": "error", "detail": f"{exc} : {open_ports}"}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-local", description=__doc__.split("\n\n")[0])
    ap.add_argument("action", choices=("apply", "remove", "status", "show"))
    action = ap.parse_args(argv).action
    try:
        if action == "show":
            print(render(declared(role=machine_role())), end="")
            return 0
        if action == "status":
            found = status()
            print(json.dumps({"ok": True, **found}, ensure_ascii=False))
            return 0
        if os.geteuid() != 0:
            raise LocalError("Cette commande doit être exécutée en root")
        print(apply() if action == "apply" else remove())
        return 0
    except (LocalError, OSError, ValueError) as exc:
        print(f"AVERTISSEMENT : services locaux non cloisonnés, le courrier n'est pas affecté. {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
