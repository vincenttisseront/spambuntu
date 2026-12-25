#!/usr/bin/env python3
"""Outil de la console pour les liens (répond en JSON).

  spambuntu-links status                                         service, listes de menaces, outils disponibles
  spambuntu-links portal                                         le portail répond-il à son adresse publique ?
  spambuntu-links refresh                                        actualise les listes de menaces
  spambuntu-links clicks [--q T] [--verdict V] [--days N] [--limit N] [--offset N]
  spambuntu-links check --url ADRESSE [--explore]                analyse un lien
  spambuntu-links groups                                         root : relit l'annuaire pour les groupes protégés

Lancé en root par sudo (console), il abandonne ses droits avant de lire la base ou d'ouvrir une connexion.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import pwd
import socket
import ssl
import sys
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(os.path.dirname(HERE), "common")]     # exécuté avec python3 -I
import spambuntu_links as lk  # noqa: E402
import spambuntu_linkstore as ls  # noqa: E402

SERVICE = ("127.0.0.1", 11343)
ACCOUNT = "spambuntu-linkd"


def drop_privileges() -> None:
    if os.geteuid() == 0:
        account = pwd.getpwnam(ACCOUNT)
        os.setgroups([])
        os.setgid(account.pw_gid)
        os.setuid(account.pw_uid)


def call(method: str, path: str, data=None, timeout: float = 25) -> dict:
    conn = http.client.HTTPConnection(*SERVICE, timeout=timeout)
    try:
        conn.request(method, path, None if data is None else json.dumps(data).encode(), {"Content-Type": "application/json"} if data is not None else {})
        reply = json.loads(conn.getresponse().read(4 * 1024 * 1024))
        return reply if isinstance(reply, dict) else {"ok": False, "error": "réponse inattendue"}
    except (OSError, ValueError, http.client.HTTPException):
        return {"ok": False, "error": "Le service des liens ne répond pas (spambuntu-linkd)"}
    finally:
        conn.close()


def check_portal(url: str, timeout: float = 6) -> dict:
    """Ouvre l'adresse publique du portail comme le ferait un destinataire. Ce contrôle part de la passerelle : il ne prouve pas
    que le portail est joignable depuis internet ou depuis un poste."""
    if not url:
        return {"ok": True, "state": "unset", "message": "Aucune adresse de portail n'est réglée."}
    parts = urllib.parse.urlsplit(url)
    result = {"ok": True, "url": url}
    for verify in (True, False):
        context = ssl.create_default_context()
        if not verify:
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=timeout, context=context)
        try:
            conn.request("GET", "/healthz", headers={"User-Agent": "spambuntu-links"})
            reply = conn.getresponse()
            alive = reply.status == 200 and b'"ok"' in reply.read(1000)
            if not alive:
                return {**result, "state": "error", "message": f"Un autre service répond à {url} (code {reply.status}) : vérifiez l'adresse et le port."}
            if verify:
                return {**result, "state": "ready", "message": "Le portail répond et son certificat est valide."}
            return {**result, "state": "certificate", "message": "Le portail répond, mais son certificat n'est pas reconnu : les destinataires verront un avertissement de leur navigateur."}
        except ssl.SSLCertVerificationError:
            continue
        except socket.gaierror:
            return {**result, "state": "error", "message": f"Le nom {parts.hostname} n'existe pas dans le DNS."}
        except (OSError, http.client.HTTPException):
            return {**result, "state": "error", "message": f"Rien ne répond à {url} depuis la passerelle : vérifiez le DNS, le port et le pare-feu."}
        finally:
            conn.close()
    return {**result, "state": "error", "message": "Le portail ne répond pas."}


def clicks(args) -> dict:
    drop_privileges()
    try:
        store = ls.Store()
    except Exception as exc:                                       # noqa: BLE001
        return {"ok": False, "error": f"Journal des clics illisible ({type(exc).__name__})"}
    since = time.time() - args.days * 86400 if args.days else 0
    total, rows = store.clicks(q=args.q[:200], verdict=args.verdict, since=since, limit=min(max(args.limit, 1), 10000), offset=max(args.offset, 0))
    counts = dict(store.all("SELECT verdict, count(*) FROM clicks WHERE at >= ? GROUP BY verdict", since))
    return {"ok": True, "total": total, "clicks": rows, "counts": counts}


def refresh_groups() -> dict:
    """Lancé quand l'annuaire synchronisé change (spambuntu-links-groups.path)."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sys.path[:0] = [os.path.join(root, "config"), os.path.join(root, "mail")]
    import spambuntu_config as config
    section = config.get("links")
    groups = config.load("links")["rewrite"]["apply_groups"]
    if groups:
        config.mailcfg.write_atomic(config.Path(section.GROUPS_CONF), json.dumps(section.group_members(groups), ensure_ascii=False) + "\n", 0o640)
        os.chown(section.GROUPS_CONF, 0, pwd.getpwnam(ACCOUNT).pw_gid)
    return {"ok": True, "groups": len(groups)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-links", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("status", "portal", "refresh", "groups"):
        sub.add_parser(name)
    c = sub.add_parser("clicks")
    c.add_argument("--q", default="")
    c.add_argument("--verdict", default="", choices=("", *lk.VERDICTS))
    c.add_argument("--days", type=int, default=0)
    c.add_argument("--limit", type=int, default=50)
    c.add_argument("--offset", type=int, default=0)
    k = sub.add_parser("check")
    k.add_argument("--url", required=True)
    k.add_argument("--explore", action="store_true")
    args = ap.parse_args(argv)
    if args.cmd == "status":
        out = call("GET", "/status", timeout=5)
    elif args.cmd == "portal":
        url = lk.load_config().get("portal_url", "")
        drop_privileges()
        out = check_portal(url)
    elif args.cmd == "refresh":
        out = call("POST", "/refresh", {}, timeout=5)
    elif args.cmd == "groups":
        out = refresh_groups()
    elif args.cmd == "clicks":
        out = clicks(args)
    else:
        out = call("POST", "/check", {"url": args.url[:lk.MAX_URL], "explore": args.explore})
    print(json.dumps(out, ensure_ascii=False))
    return 0 if out.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
