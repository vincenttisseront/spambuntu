#!/usr/bin/env python3
"""Service qui parle à la passerelle de secours (port 8447, TLS mutuel, compte dédié sans privilège).

Il n'écoute qu'à partir du premier code d'appairage, puis reste ouvert : une passerelle de secours dont l'appairage est rompu doit l'apprendre.

  sans certificat   GET  /v1/ca          certificat de l'autorité (vérifié grâce au code d'appairage)
                    POST /v1/pair        {code, csr, name} -> {cert, signer} : un code, une passerelle, 15 minutes
  avec certificat   POST /v1/config      {kind, have} -> {same} ou {head, body, signature} : réglages, destinataires,
                                         ou « pulse », leurs empreintes signées chaque minute
                    POST /v1/status      {report} : état
                    POST /v1/messages    {held, journal} : derniers messages, pour consultation
                    POST /v1/leave       elle rompt l'appairage

Les réglages publiés sont chiffrés pour la passerelle de secours et signés par root (spambuntu_secours.py) : ce service les remet sans pouvoir les
lire ni les changer. Limites de connexions et contrôle des codes : ceux de la liaison avec les nœuds Boîtes (spambuntu_nodes_gw.py).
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
import spambuntu_nodes_gw as nodes_gw  # noqa: E402
import spambuntu_sandbox_gw as base  # noqa: E402
import spambuntu_sandbox_pki as pki  # noqa: E402
import spambuntu_secours as secours  # noqa: E402
from spambuntu_sandbox_store import StoreError  # noqa: E402

BIND = ("0.0.0.0", secours.PORT)


def save(name: str, data) -> None:
    mailcfg.write_atomic(secours.SPOOL / name, json.dumps(data, ensure_ascii=False, separators=(",", ":")), 0o600)


def wake() -> None:
    save("changed", int(time.time()))


class Handler(nodes_gw.Handler):
    server_version = "spambuntu-secours"

    def node(self) -> dict | None:
        """La passerelle de secours, authentifiée par son certificat, ou None (réponse déjà envoyée)."""
        der = self.request.getpeercert(binary_form=True)
        mark, peer = pki.fingerprint(der) if der else "", secours.load_state()["peer"]
        if der and peer and peer["fingerprint"] == mark:
            return peer
        if der and f"join-{mark[:32]}.json" in secours.spool_names("join"):
            self.reply(425, {"error": "La passerelle principale enregistre l'appairage"})
        else:
            self.reply(403 if der else 401, {"error": "Appairage rompu ou refusé par la passerelle principale" if der else "Certificat requis"})
        return None

    def do_GET(self):
        """Seulement l'autorité : ni version, ni ordre ne passent par cette liaison."""
        if self.path == "/v1/ca":
            return self.reply(200, {"ca": self.server.ca, "time": int(time.time())})
        return self.reply(404, {"error": "Inconnu"})

    def do_POST(self):
        try:
            if self.path == "/v1/pair":
                return self.pair()
            if self.path not in ("/v1/config", "/v1/status", "/v1/messages", "/v1/leave"):
                return self.reply(404, {"error": "Inconnu"})
            peer = self.node()
            return None if peer is None else getattr(self, "on_" + self.path[4:])(peer)
        except (StoreError, nodes.NodesError, secours.SecoursError) as exc:
            return self.reply(409, {"error": str(exc)})

    def small(self, limit: int = 1 << 20) -> dict:
        """Demande de la passerelle de secours : au plus quelques milliers d'objets."""
        raw = self.raw_body(limit)
        if raw.count(b"[") + raw.count(b"{") > 2000 or raw.count(b",") > 20_000:
            raise StoreError("Demande invalide")
        with self.server.parsing:
            try:
                data = json.loads(raw)
            except (ValueError, RecursionError):
                raise StoreError("Demande illisible") from None
        if not isinstance(data, dict):
            raise StoreError("Demande invalide")
        return data

    def pair(self):
        data, address = self.body(64 * 1024), nodes.clean_address(self.client_address[0])
        code, csr = data.get("code"), data.get("csr")
        if not isinstance(code, str) or not isinstance(csr, str):
            raise StoreError("Demande invalide")
        grant = self.server.pairing.use(code, address, time.time())
        try:
            cert = pki.sign_request(csr.encode("ascii", "replace"), self.server.pki, "secours")
        except pki.PkiError as exc:
            raise StoreError(str(exc)) from None
        mark = pki.fingerprint(cert)
        save(f"join-{mark[:32]}.json", {"grant": grant["hash"], "cert": cert.decode("ascii"), "name": nodes.clean_name(data.get("name")), "address": address, "at": int(time.time())})
        wake()
        print(f"demande d'appairage acceptée depuis {address}", flush=True)
        return self.reply(200, {"cert": cert.decode("ascii"), "signer": (self.server.pki / "signer.pub").read_text(encoding="ascii").strip()})

    def on_config(self, _peer: dict):
        data = self.small(4096)
        kind = data.get("kind")
        if kind not in ("config", "recipients", "pulse"):
            raise StoreError("Demande invalide")
        try:
            text = (secours.STATE_DIR / f"{kind}.json").read_text(encoding="utf-8")
            if json.loads(json.loads(text)["head"])["digest"] == data.get("have"):
                return self.reply(200, {"same": True})
            return self.reply(200, json.loads(text))
        except (OSError, ValueError, KeyError, TypeError):
            return self.reply(425, {"error": "La passerelle principale prépare ses réglages"})

    def on_status(self, _peer: dict):
        report = secours.clean_report(self.small().get("report"))
        save("report.json", {"at": int(time.time()), "address": self.client_address[0], "report": report})
        return self.reply(204)

    def on_messages(self, _peer: dict):
        save("messages.json", {"at": int(time.time()), "messages": secours.clean_messages(self.small())})
        return self.reply(204)

    def on_leave(self, peer: dict):
        save(f"leave-{peer['fingerprint'][:32]}.json", {"at": int(time.time())})
        if self.server.may_wake(("leave", "")):
            wake()
        print(f"{peer['name']} rompt l'appairage", flush=True)
        return self.reply(204)


class Server(nodes_gw.Server):
    handler = Handler

    def __init__(self, bind=BIND, directory: Path | None = None):
        super().__init__(bind, directory or secours.ETC / "pki")
        self.pairing = nodes_gw.Pairing(secours)

    def known(self, address: str) -> bool:
        try:
            peer = secours.load_state()["peer"]
        except secours.SecoursError:
            return False
        return bool(peer) and peer["address"] == address


def needed() -> bool:
    try:
        state = secours.load_state()
    except secours.SecoursError as exc:
        raise OSError(str(exc)) from None                           # signalé une fois par la boucle commune
    return state["used"] or bool(state["grant"] and state["grant"]["expires"] > time.time())


def main(bind=BIND, stop: threading.Event | None = None, pause: float = 2) -> int:
    os.umask(0o077)
    return base.listen(needed, lambda: Server(bind), "aucun appairage en attente", stop, pause)


if __name__ == "__main__":
    sys.exit(main())
