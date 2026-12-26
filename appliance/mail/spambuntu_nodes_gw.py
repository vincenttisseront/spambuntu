#!/usr/bin/env python3
"""Service qui parle aux nœuds Boîtes (port 8446, TLS mutuel, compte dédié sans privilège).

Il n'écoute qu'à partir du premier code d'appairage. Une fois un nœud connu, il reste ouvert : un nœud dont l'appairage est rompu doit
l'apprendre. Les nœuds appellent la passerelle ; elle ne les joint que pour livrer le courrier.

  sans certificat   GET  /v1/ca          certificat de l'autorité (vérifié par le nœud grâce au code d'appairage)
                    POST /v1/pair        {code, csr, name, domains} -> {cert} : un code, un nœud, 15 minutes
  avec certificat   POST /v1/status      {report} -> {approved, waiting} : supervision et domaines hébergés
                    POST /v1/recipients  {hash} -> {need}, puis {addresses} : destinataires valides des domaines accordés
                    POST /v1/leave       le nœud rompt l'appairage

Ce service ne fait que déposer ces annonces dans son répertoire. Ce qu'elles changent est décidé par spambuntu-nodes, en root, d'après
ce que l'administrateur a accordé (voir spambuntu_nodes.py).
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
sys.path[:0] = [str(HERE), str(HERE.parent / "sandbox")]            # exécuté avec python3 -I
import spambuntu_mail as mailcfg  # noqa: E402
import spambuntu_nodes as nodes  # noqa: E402
import spambuntu_sandbox_gw as base  # noqa: E402
import spambuntu_sandbox_pki as pki  # noqa: E402
from spambuntu_sandbox_store import StoreError  # noqa: E402

BIND = ("0.0.0.0", nodes.PORT)
MAX_FAILURES = 10
MAX_REPORT = 1 << 20                    # un nœud peut héberger des milliers de domaines
LIST_EVERY = 10                         # secondes entre deux listes d'un même nœud : chacune fait recharger Postfix


def save(name: str, data) -> None:
    mailcfg.write_atomic(nodes.SPOOL / name, json.dumps(data, ensure_ascii=False, separators=(",", ":")), 0o600)


def wake() -> None:
    """Réveille spambuntu-nodes-sync (unité .path)."""
    save("changed", int(time.time()))


class Pairing:
    """Contrôle des codes. Un code ne se devine pas (60 bits), et dix erreurs ferment l'appairage jusqu'au code suivant."""

    def __init__(self):
        self.lock, self.grant, self.failures = threading.Lock(), "", 0

    def use(self, secret: str, address: str, now: float) -> dict:
        with self.lock:
            grant = nodes.load_state()["grant"]
            if not grant:
                raise StoreError("Aucun code d'appairage n'est en attente : générez-en un dans la console de la passerelle")
            if grant["hash"] != self.grant:
                self.grant, self.failures = grant["hash"], 0
            if self.failures >= MAX_FAILURES:
                raise StoreError("Trop de codes erronés : générez un nouveau code dans la console de la passerelle")
            if nodes.digest(secret) != grant["hash"]:
                self.failures += 1
                raise StoreError("Code d'appairage inconnu")
            if now >= grant["expires"]:
                raise StoreError("Ce code d'appairage a expiré (15 minutes)")
            if grant["address"] and address != grant["address"]:
                raise StoreError(f"Ce code est réservé au nœud {grant['address']}, la demande vient de {address}")
            try:                                                    # création exclusive : le même code ne sert jamais deux fois, même après un redémarrage
                os.close(os.open(nodes.SPOOL / f"used-{grant['hash']}.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
            except FileExistsError:
                raise StoreError("Ce code d'appairage a déjà servi") from None
            for name in nodes.spool_names("used"):
                if name != f"used-{grant['hash']}.json":
                    nodes.spool_drop(name)
            return grant


class Handler(base.Handler):
    server_version = "spambuntu-nodes"

    def node(self) -> dict | None:
        """Nœud authentifié par son certificat, ou None (réponse déjà envoyée)."""
        der = self.request.getpeercert(binary_form=True)
        mark = pki.fingerprint(der) if der else ""
        found = next((n for n in nodes.load_state()["nodes"] if n["fingerprint"] == mark), None) if der else None
        if found is None and der and any(nodes.spool_dict(name).get("fingerprint") == mark for name in nodes.spool_names("join")):
            self.reply(425, {"error": "La passerelle enregistre l'appairage"})
        elif found is None:
            self.reply(403 if der else 401, {"error": "Appairage rompu ou refusé par la passerelle" if der else "Certificat requis"})
        return found

    def do_GET(self):
        if self.path != "/v1/ca":
            return self.reply(404, {"error": "Inconnu"})
        return self.reply(200, {"ca": self.server.ca, "time": int(time.time())})

    def do_POST(self):
        try:
            if self.path == "/v1/pair":
                return self.pair()
            if self.path not in ("/v1/status", "/v1/recipients", "/v1/leave"):
                return self.reply(404, {"error": "Inconnu"})
            node = self.node()
            if node is None:
                return None
            data = self.body(nodes.MAX_LIST if self.path == "/v1/recipients" else MAX_REPORT)
            return getattr(self, "on_" + self.path[4:])(node, data)
        except StoreError as exc:
            return self.reply(409, {"error": str(exc)})
        except nodes.NodesError as exc:
            print(f"refusé : {exc}", file=sys.stderr, flush=True)
            return self.reply(409, {"error": str(exc)})

    def pair(self):
        data, address = self.body(MAX_REPORT), nodes.clean_address(self.client_address[0])
        code, csr = data.get("code"), data.get("csr")
        if not isinstance(code, str) or not isinstance(csr, str):
            raise StoreError("Demande invalide")
        grant = self.server.pairing.use(code, address, time.time())
        try:
            cert = pki.sign_request(csr.encode("ascii", "replace"), self.server.pki, "noeud")
        except pki.PkiError as exc:
            raise StoreError(str(exc)) from None
        mark = pki.fingerprint(cert)
        save(f"join-{mark[:32]}.json", {"grant": grant["hash"], "fingerprint": mark, "name": nodes.clean_name(data.get("name")), "address": address, "at": int(time.time()),
                                        "domains": nodes.clean_report({"domains": data.get("domains")})["domains"]})
        wake()
        print(f"demande d'appairage acceptée depuis {address}", flush=True)
        return self.reply(200, {"cert": cert.decode("ascii")})

    def on_status(self, node: dict, data: dict):
        report, before = nodes.clean_report(data.get("report")), nodes.last_report(node, time.time())[2]
        save(f"report-{node['id']}.json", {"at": int(time.time()), "address": self.client_address[0], "report": report})
        if set(report["domains"]) - set(before["domains"]):
            wake()
        return self.reply(200, {"approved": node["approved"], "waiting": [d for d in report["domains"] if d not in node["approved"]]})

    def on_recipients(self, node: dict, data: dict):
        now, name = int(time.time()), f"recipients-{node['id']}.json"
        with self.server.lists:                                     # une liste à la fois : elles pèsent jusqu'à 16 Mo
            if "addresses" not in data:
                stored = nodes.spool_dict(name, 2 * nodes.MAX_LIST).get("hash")
                if not stored or stored != data.get("hash"):
                    return self.reply(200, {"need": True})
                save(f"confirm-{node['id']}.json", {"hash": stored, "at": now})
                return self.reply(200, {"need": False})
            if now - self.server.last_list.get(node["id"], 0) < LIST_EVERY:
                return self.reply(429, {"error": "Liste envoyée trop tôt après la précédente"})
            if not isinstance(data["addresses"], list) or len(data["addresses"]) > nodes.MAX_RECIPIENTS:
                raise StoreError(f"Liste de destinataires invalide ({nodes.MAX_RECIPIENTS} adresses au plus)")
            self.server.last_list[node["id"]] = now
            addresses = nodes.clean_addresses(data["addresses"], node["approved"])
            mark = nodes.list_digest(addresses)
            save(name, {"hash": mark, "addresses": addresses})
            save(f"confirm-{node['id']}.json", {"hash": mark, "at": now})
        wake()
        return self.reply(200, {"need": False, "count": len(addresses)})

    def on_leave(self, node: dict, _data: dict):
        save(f"leave-{node['id']}.json", {"at": int(time.time())})
        wake()
        print(f"{node['name']} rompt l'appairage", flush=True)
        return self.reply(204)


class Server(base.Server):
    handler = Handler

    def __init__(self, bind=BIND, directory: Path | None = None):
        self.pairing, self.lists, self.last_list = Pairing(), threading.Lock(), {}
        super().__init__(bind, object(), directory or nodes.ETC / "pki")


def needed() -> bool:
    try:
        state = nodes.load_state()
    except nodes.NodesError as exc:
        raise OSError(str(exc)) from None                           # signalé une fois par la boucle commune
    return state["used"] or bool(state["grant"] and state["grant"]["expires"] > time.time())


def main(bind=BIND, stop: threading.Event | None = None, pause: float = 2) -> int:
    os.umask(0o077)
    return base.listen(needed, lambda: Server(bind), "aucun appairage en attente", stop, pause)


if __name__ == "__main__":
    sys.exit(main())
