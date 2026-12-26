#!/usr/bin/env python3
"""Service qui parle aux nœuds Boîtes (port 8446, TLS mutuel, compte dédié sans privilège).

Il n'écoute qu'à partir du premier code d'appairage. Une fois un nœud connu, il reste ouvert : un nœud dont l'appairage est rompu doit
l'apprendre. Les nœuds appellent la passerelle ; elle ne les joint que pour livrer le courrier.

  sans certificat   GET  /v1/ca          certificat de l'autorité et clé de root (vérifiés par le nœud grâce au code d'appairage)
                    POST /v1/pair        {code, csr, name, domains} -> {cert} : un code, un nœud, 15 minutes
  avec certificat   POST /v1/status      {report} -> {approved, waiting, filter} : supervision, domaines hébergés, domaines dont le
                                         courrier interne peut passer par ici
                    POST /v1/recipients  {hash} -> {need}, puis {addresses} : destinataires valides des domaines accordés
                    POST /v1/recalls     {results} -> {requests} : messages à retirer des boîtes ou à y remettre
                    GET  /v1/update      version de la passerelle, signée par root, et ce qu'elle voit de ce nœud
                    GET  /v1/update/bundle ?sha256= : l'archive de cette version
                    POST /v1/wait        {wait, protocol} -> {id, order, signature} ou 204 : le nœud attend un ordre, 25 secondes au plus
                    POST /v1/result      ?id= : la réponse à l'ordre qui l'attend
                    POST /v1/leave       le nœud rompt l'appairage

Ce service ne fait que déposer ces annonces dans son répertoire. Ce qu'elles changent est décidé par spambuntu-nodes, en root, d'après
ce que l'administrateur a accordé (voir spambuntu_nodes.py). De même, il transmet les ordres que root a signés et les réponses, sans pouvoir en
fabriquer, en modifier ni en rejouer un (voir spambuntu_nodes_orders.py).
"""
from __future__ import annotations

import contextlib
import json
import os
import socket
import sys
import threading
import time
import urllib.parse
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
sys.path[:0] = [str(HERE), str(HERE.parent / "sandbox")]            # exécuté avec python3 -I
import spambuntu_mail as mailcfg  # noqa: E402
import spambuntu_nodes as nodes  # noqa: E402
import spambuntu_recall as recall  # noqa: E402
import spambuntu_nodes_orders as orders  # noqa: E402
import spambuntu_sandbox_gw as base  # noqa: E402
import spambuntu_sandbox_pki as pki  # noqa: E402
from spambuntu_sandbox_store import StoreError  # noqa: E402

BIND = ("0.0.0.0", nodes.PORT)
MAX_FAILURES = 10                       # par adresse
MAX_GUESSES = 20_000                    # toutes adresses confondues : une chance sur 2^45 de tomber juste
MAX_STRANGERS, PER_STRANGER, PER_NODE = 24, 8, 5                    # connexions simultanées ; les 40 autres sont aux huit nœuds : une attente d'ordre, quatre annonces
STRANGER_SECONDS, NODE_SECONDS = 30, 180                            # durée totale d'une connexion, même si elle avance octet par octet
MAX_REPORT = 1 << 20                    # un nœud peut héberger des milliers de domaines
TICK = 0.2                              # secondes entre deux regards sur l'ordre attendu
LIST_EVERY = 10                         # secondes entre deux listes d'un même nœud, ou deux réveils par ses annonces : chacun fait travailler root


def save(name: str, data) -> None:
    mailcfg.write_atomic(nodes.SPOOL / name, json.dumps(data, ensure_ascii=False, separators=(",", ":")), 0o600)


def wake() -> None:
    """Réveille spambuntu-nodes-sync (unité .path)."""
    save("changed", int(time.time()))


class Pairing:
    """Contrôle des codes. Un code ne se devine pas (60 bits). Dix erreurs écartent l'adresse d'où elles viennent, elle seule : un inconnu ne doit
    pas pouvoir empêcher l'appairage du vrai nœud."""

    def __init__(self, book=nodes):
        self.lock, self.grant, self.failures = threading.Lock(), "", {}
        self.book = book                                        # spambuntu_nodes, ou spambuntu_secours (mêmes fonctions)

    def use(self, secret: str, address: str, now: float) -> dict:
        with self.lock:
            grant = self.book.load_state()["grant"]
            if not grant:
                raise StoreError("Aucun code d'appairage n'est en attente : générez-en un dans la console de la passerelle")
            if grant["hash"] != self.grant:
                self.grant, self.failures = grant["hash"], {}
            if self.failures.get(address, 0) >= MAX_FAILURES or sum(self.failures.values()) >= MAX_GUESSES:
                raise StoreError("Trop de codes erronés : générez un nouveau code dans la console de la passerelle")
            if self.book.digest(secret) != grant["hash"]:
                if grant["address"] in ("", address):           # d'ailleurs, même le bon code serait refusé
                    self.failures[address] = self.failures.get(address, 0) + 1
                raise StoreError("Code d'appairage inconnu")
            if now >= grant["expires"]:
                raise StoreError("Ce code d'appairage a expiré (15 minutes)")
            if grant["address"] and address != grant["address"]:
                raise StoreError(f"Ce code est réservé à la machine {grant['address']}, la demande vient de {address}")
            try:                                                    # création exclusive : le même code ne sert jamais deux fois, même après un redémarrage
                os.close(os.open(self.book.SPOOL / f"used-{grant['hash']}.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
            except FileExistsError:
                raise StoreError("Ce code d'appairage a déjà servi") from None
            for name in self.book.spool_names("used"):
                if name != f"used-{grant['hash']}.json":
                    self.book.spool_drop(name)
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

    def body(self, limit: int) -> dict:
        """Une demande à la fois est interprétée, et seulement si elle est faite comme une annonce : le service n'a que 512 Mo."""
        raw = self.raw_body(limit)
        if not nodes.simple(raw):
            raise StoreError("Demande invalide")
        with self.server.parsing:
            try:
                data = json.loads(raw)
            except (ValueError, RecursionError):
                raise StoreError("Demande illisible") from None
        if not isinstance(data, dict):
            raise StoreError("Demande invalide")
        return data

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path == "/v1/ca":
            return self.reply(200, {"ca": self.server.ca, "relay": pki.relay_key(self.server.pki).decode("ascii"), "time": int(time.time())})
        if url.path not in ("/v1/update", "/v1/update/bundle"):
            return self.reply(404, {"error": "Inconnu"})
        try:
            node = self.node()
            if node is None:
                return None
            if url.path == "/v1/update":
                now = time.time()
                seen, _, report = nodes.last_report(node, now)
                return self.send_offer(base.relay(self.server.relay), {"version": report["version"], "engine": "", "busy": 0, "age": int(now) - seen if seen else -1})
            self.request.spambuntu_timer.cancel()                   # liaison lente : le téléchargement a une demi-heure (base.LONGEST), pas trois minutes
            return self.send_version(url.query)
        except (StoreError, nodes.NodesError) as exc:
            return self.reply(409, {"error": str(exc)})
        except FileNotFoundError:                                   # la passerelle vient de changer de version
            return self.reply(410, {"error": "Fichier absent"})

    def do_POST(self):
        try:
            if self.path == "/v1/pair":
                return self.pair()
            path, _, query = self.path.partition("?id=")
            if path not in ("/v1/status", "/v1/recipients", "/v1/recalls", "/v1/leave", "/v1/wait", "/v1/result"):
                return self.reply(404, {"error": "Inconnu"})
            node = self.node()
            if node is None:
                return None
            if path == "/v1/result":
                return self.result(node, query)
            data = self.body({"/v1/recipients": nodes.MAX_LIST, "/v1/wait": 1024}.get(path, MAX_REPORT))
            return getattr(self, "on_" + path[4:])(node, data)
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
        if set(report["domains"]) - set(before["domains"]) and self.server.may_wake(("status", node["id"])):
            wake()                                              # sinon, le passage suivant (cinq minutes) s'en charge
        return self.reply(200, {"approved": node["approved"], "waiting": [d for d in report["domains"] if d not in node["approved"]],
                                "filter": nodes.returned_to(node), "backup": nodes.backup_address()})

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

    def on_recalls(self, node: dict, data: dict):
        results = recall.clean_results(data.get("results"))
        if results != recall.clean_results(nodes.spool_dict(f"recall-{node['id']}.json").get("results")):
            save(f"recall-{node['id']}.json", {"at": int(time.time()), "results": results})
            if self.server.may_wake(("recalls", node["id"])):
                wake()                                          # sinon, le passage suivant s'en charge
        return self.reply(200, {"requests": recall.todo_of(node)})

    def on_wait(self, node: dict, data: dict):
        """L'ordre dès qu'il est là, sinon rien. Une attente par nœud, la dernière arrivée : après une coupure, l'ancienne rend sa place."""
        ident, mine, limit = node["id"], object(), time.monotonic() + orders.POLL
        self.server.waits[ident] = mine
        save(f"waiting-{ident}.json", {"at": int(time.time()), "wait": str(data.get("wait"))[:64], "protocol": data.get("protocol")})
        while self.server.waits.get(ident) is mine and time.monotonic() < limit and not self.server.stopping.is_set():
            found = orders.pending(ident)
            if found and not (nodes.SPOOL / f"result-{found['id']}.json").exists():
                return self.reply(200, found)
            self.server.stopping.wait(TICK)
        return self.reply(204)

    def result(self, node: dict, ident: str):
        """Réponse d'un nœud, déposée telle quelle pour root. Acceptée seulement pour l'ordre qui l'attend, une fois : rien n'est lu sinon."""
        found, name = orders.pending(node["id"]), f"result-{ident}.json"
        with self.server.counting:
            free = found is not None and found["id"] == ident and node["id"] not in self.server.answering and not (nodes.SPOOL / name).exists()
            if free:
                self.server.answering.add(node["id"])
        if not free:
            raise StoreError("Aucun ordre n'attend cette réponse")
        try:
            raw = self.raw_body(orders.MAX_RESULT)
            if len(raw) != int(self.headers["Content-Length"]):     # coupée en route : le nœud la renverra
                raise StoreError("Réponse incomplète")
            mailcfg.write_atomic(nodes.SPOOL / name, raw.decode("utf-8"), 0o600)
        except UnicodeDecodeError:
            raise StoreError("Réponse illisible") from None
        finally:
            with self.server.counting:
                self.server.answering.discard(node["id"])
        return self.reply(204)

    def on_leave(self, node: dict, _data: dict):
        save(f"leave-{node['id']}.json", {"at": int(time.time())})
        if self.server.may_wake(("leave", node["id"])):
            wake()
        print(f"{node['name']} rompt l'appairage", flush=True)
        return self.reply(204)


class Server(base.Server):
    handler = Handler

    def __init__(self, bind=BIND, directory: Path | None = None):
        self.pairing, self.lists, self.last_list = Pairing(), threading.Lock(), {}
        self.parsing, self.counting, self.open, self.last_wake = threading.Lock(), threading.Lock(), {}, {}
        self.waits, self.answering = {}, set()                  # par nœud : attente en cours, réponse en cours de lecture
        super().__init__(bind, object(), directory or nodes.ETC / "pki")
        self.slots = threading.BoundedSemaphore(1000)           # les limites de ce service sont dans process_request

    def may_wake(self, key: tuple) -> bool:
        with self.counting:
            now = time.monotonic()
            if now - self.last_wake.get(key, -LIST_EVERY) < LIST_EVERY:
                return False
            self.last_wake[key] = now
            return True

    def known(self, address: str) -> bool:
        """Cette adresse est-elle celle d'une machine appairée ?"""
        try:
            return any(n["address"] == address for n in nodes.load_state()["nodes"])
        except nodes.NodesError:
            return False

    def process_request(self, request, client_address):
        """Des inconnus qui occupent le port ne doivent pas en priver les nœuds appairés."""
        address = client_address[0]
        known = self.known(address)
        with self.counting:
            mine = self.open.get(address, (0, known))[0]
            strangers = sum(count for count, friend in self.open.values() if not friend)
            full = mine >= PER_NODE if known else mine >= PER_STRANGER or strangers >= MAX_STRANGERS
            if not full:
                self.open[address] = (mine + 1, known)
        if full:
            self.shutdown_request(request)
            return
        request.spambuntu_limit = NODE_SECONDS if known else STRANGER_SECONDS
        try:
            super().process_request(request, client_address)
        except BaseException:                                   # fil impossible à créer
            self.released(address)
            raise

    def process_request_thread(self, request, client_address):
        # « socket.socket.shutdown » : coupe la connexion sans toucher à l'état TLS, dont l'autre fil se sert.
        timer = threading.Timer(request.spambuntu_limit, _cut, (request,))
        timer.daemon = True
        request.spambuntu_timer = timer
        timer.start()
        try:
            super().process_request_thread(request, client_address)
        finally:
            timer.cancel()
            self.released(client_address[0])

    def released(self, address: str) -> None:
        with self.counting:
            count, known = self.open.get(address, (0, False))
            if count > 1:
                self.open[address] = (count - 1, known)
            else:
                self.open.pop(address, None)


def _cut(request) -> None:
    with contextlib.suppress(OSError):
        socket.socket.shutdown(request, socket.SHUT_RDWR)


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
