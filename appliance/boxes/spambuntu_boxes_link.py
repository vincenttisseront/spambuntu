#!/usr/bin/env python3
"""Liaison du nœud Boîtes avec sa passerelle : appairage en une étape, destinataires valides, supervision.

  spambuntu-boxes-link pair --gateway HÔTE --code CODE   appairage (code donné par la console de la passerelle)
  spambuntu-boxes-link pair < JSON                       même chose, pour la console {"gateway", "code", "actor", "ip"}
  spambuntu-boxes-link unpair [< JSON]                   rompt l'appairage, des deux côtés si la passerelle répond
  spambuntu-boxes-link report                            annonce l'état, les domaines et les destinataires (unité spambuntu-boxes-link)
  spambuntu-boxes-link show                              dernier état de la liaison ; ce qui serait transmis
  spambuntu-boxes-link console open|close                ouvre ou ferme la console de ce nœud aux autres machines (secours : passerelle en panne)

Le nœud appelle la passerelle (port 8446, TLS mutuel) ; elle n'ouvre aucune connexion vers lui en dehors du courrier. Le code contient
l'empreinte de l'autorité de la passerelle et de la clé qui signe ses ordres : elles sont vérifiées avant d'envoyer quoi que ce soit. La clé
privée est créée ici et n'en sort pas.

Transmis : version, état de la mise à jour (et le motif d'un échec), état des services, longueur de la file, remplissage des disques, date et résultat de la dernière sauvegarde, échéance des
certificats, état du filtrage interne, nombre de comptes à vérifier, noms des domaines, adresses des comptes et des alias des domaines accordés. Jamais : messages, objets, expéditeurs, mots de
passe, empreintes, noms des personnes. Les ordres de la passerelle passent par spambuntu_boxes_orders.py (liste fermée, signés par root) ; la mise de côté d'un message
qu'elle a elle-même remis, par spambuntu_boxes_recall.py, si l'administrateur du nœud l'accepte.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
sys.path[:0] = [str(HERE), *(str(HERE.parent / d) for d in ("admin", "sandbox", "mail", "config", "common"))]     # exécuté avec python3 -I
import spambuntu_boxes as boxes  # noqa: E402
import spambuntu_boxes_flow as flow  # noqa: E402
import spambuntu_sandbox_pki as pki  # noqa: E402

LINK_DIR = Path("/etc/spambuntu/link")
BACKUP_NAME = "secours.json"                                # passerelle de secours : le pare-feu lui ouvre le port 25 (spambuntu_boxes_firewall.py)
STATUS_NAME = "link-status.json"                            # dans boxes.STATE_DIR (root) : la console ne fait que le lire
TLS_DIR = Path("/etc/spambuntu/tls")
UPDATE_STATE = Path("/var/lib/spambuntu/update/node.json")      # écrit par root (updater/spambuntu_update_node.py)
SERVER_NAME = "passerelle.boites.spambuntu.internal"
PORT = 8446
UNITS = ("dovecot.service", "postfix.service", "sogo.service", "nginx.service", "postgresql.service", "spambuntu-boxes-cache.service", "spambuntu-webui.service",
         "spambuntu-boxes-agent.service")
DISKS = ("/", "/var", "/var/vmail", "/var/spool/postfix")
WAIT = 60                                                   # secondes laissées à la passerelle pour enregistrer l'appairage
FILES = ("link.json", "node.key", "node.crt", "gateway-ca.crt", "relay.pub", "serial", "update.json")        # tout ce que laisse un appairage
CONSOLE = ("auto", "open", "closed")                        # auto : ouverte jusqu'au premier ordre de la passerelle, qui prouve que le canal marche
FIREWALL = "spambuntu-boxes-firewall.service"


class LinkError(Exception):
    """Opération impossible (message destiné à l'administrateur)."""


class Refused(LinkError):
    """La passerelle ne reconnaît plus ce nœud."""


class NotListening(LinkError):
    """Rien n'écoute sur ce port."""


# --------------------------------------------------------------------------- client

class Client:
    """Client HTTPS de la passerelle. `ca` None : première lecture, avant la vérification de l'empreinte (rien n'est envoyé)."""

    server_name = SERVER_NAME                               # la liaison avec une passerelle de secours a le sien

    def __init__(self, host: str, port: int = PORT, ca: Path | None = None, cert: Path | None = None, key: Path | None = None):
        self.host, self.port = host, port
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        if ca is None:
            self.context.check_hostname, self.context.verify_mode = False, ssl.CERT_NONE
        else:
            self.context.load_verify_locations(str(ca))
        if cert:
            self.context.load_cert_chain(str(cert), str(key))

    def call(self, method: str, path: str, body: dict | None = None, timeout: float = 30, limit: int = 1 << 20) -> tuple:
        """(code, réponse). LinkError si la passerelle est injoignable ou répond n'importe quoi."""
        data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
        try:
            raw = socket.create_connection((self.host, self.port), timeout=min(timeout, 10))
            with self.context.wrap_socket(raw, server_hostname=self.server_name) as sock:
                sock.settimeout(timeout)
                conn = http.client.HTTPConnection(self.host, self.port)
                conn.sock = sock
                conn.request(method, path, data, {"Content-Type": "application/json"} if data else {})
                response = conn.getresponse()
                content = response.read(limit + 1)
        except ssl.SSLCertVerificationError as exc:
            raise LinkError(f"Certificat de la passerelle refusé ({exc.verify_message}). L'heure des deux machines est-elle juste ?") from None
        except ConnectionRefusedError:
            raise NotListening(f"La passerelle refuse la connexion sur le port {self.port}") from None
        except (OSError, http.client.HTTPException) as exc:
            raise LinkError(f"Passerelle injoignable sur le port {self.port} ({type(exc).__name__})") from None
        try:
            answer = json.loads(content) if content else {}
            if len(content) > limit or not isinstance(answer, dict):
                raise ValueError
        except (ValueError, RecursionError):
            raise LinkError("Cette adresse ne répond pas comme une passerelle Spambuntu") from None
        return response.status, answer


def said(answer: dict, code: int) -> str:
    return re.sub(r"[\x00-\x1f\x7f]", " ", str(answer.get("error") or f"réponse {code}"))[:250]


def ask(client: Client, path: str, body: dict, timeout: float = 30, limit: int = 1 << 20) -> dict:
    code, answer = client.call("POST", path, body, timeout, limit)
    if code in (401, 403):
        raise Refused(said(answer, code))
    if code not in (200, 204):
        raise LinkError(said(answer, code))
    return answer


def names(value) -> list:
    """Domaines cités par la passerelle : seulement pour l'affichage et pour choisir quelles adresses lui transmettre."""
    return [d for d in value[:1000] if isinstance(d, str) and len(d) <= 253 and boxes.DOMAIN_RE.fullmatch(d)] if isinstance(value, list) else []


# --------------------------------------------------------------------------- ce qui est transmis

def read_link() -> dict | None:
    try:
        link = json.loads((LINK_DIR / "link.json").read_text(encoding="utf-8"))
        return {"gateway": boxes._gateway(link["gateway"]), "port": int(link["port"]), "previous": str(link.get("previous", "")), "paired_at": int(link["paired_at"]),
                "console": link.get("console") if link.get("console") in CONSOLE else "auto"}
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError, boxes.BoxesError):
        raise LinkError("La liaison enregistrée est illisible : rompez l'appairage, puis recommencez") from None


SHARING_PATH = Path("/etc/spambuntu/sharing.json")      # listes de diffusion


def sharing_units() -> tuple:
    """Contrôle des envois : sans lui, plus aucun compte n'envoie. Seulement quand il sert."""
    import spambuntu_boxes_sharing as sharing
    try:
        return ("spambuntu-boxes-policy.service",) if sharing.active(sharing.load()) else ()
    except boxes.BoxesError:
        return ()


def update_state() -> dict:
    """Où en est la mise à jour de ce nœud vers la version de la passerelle, et la suit-il de lui-même ?"""
    def read(path: Path) -> dict:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}
    told, choice = read(UPDATE_STATE), read(LINK_DIR / "update.json")
    return {**{k: told.get(k, "") for k in ("state", "version", "message")}, "at": told.get("at", 0), "follow": choice.get("follow") is True}


@contextlib.contextmanager
def _lock():
    """link.json change de plusieurs côtés : agent, ligne de commande, console. Sans verrou, l'un ferait réapparaître ce que l'autre efface."""
    LINK_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    with open(LINK_DIR / ".lock", "w", encoding="ascii") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        yield


def firewall(run=boxes._run) -> None:
    """Recharge les règles, qui relisent link.json (spambuntu_boxes_firewall.py)."""
    result = run(["systemctl", "start", FIREWALL])
    if result.returncode != 0:
        raise LinkError(f"Le pare-feu n'a pas été mis à jour ({(result.stderr or '').strip()[:200] or FIREWALL}) : la console locale reste comme elle était")


def set_console(state: str, only: tuple = CONSOLE) -> bool:
    """Change l'accès à la console de ce nœud depuis les autres machines, s'il est dans l'un des états `only`. Faux si rien n'a changé."""
    with _lock():
        try:
            link = read_link()
        except LinkError:
            firewall()                                      # liaison illisible, donc aucun ordre possible : le pare-feu ouvre la console
            raise
        if link is None:
            raise LinkError("Ce nœud n'est pas appairé : sa console est le seul moyen de l'administrer, elle reste ouverte")
        if link["console"] not in only:
            return False
        if link["console"] != state:
            boxes.write_atomic(LINK_DIR / "link.json", json.dumps({**link, "console": state}), 0o600)
    firewall()                                              # même sans changement : redemander l'ouverture doit réparer un pare-feu resté fermé
    return link["console"] != state


def collect_report(cfg: dict) -> dict:
    """État du nœud. Des nombres et des mots connus : aucun message d'erreur, qui pourrait citer une adresse ou un chemin, sauf le motif d'une
    mise à jour qui échoue, écrit par le programme de mise à jour."""
    import spambuntu_health as health
    backup, state = {}, "never"
    with contextlib.suppress(OSError, ValueError, AttributeError):
        backup = json.loads((boxes.STATE_DIR / "backup-status.json").read_text(encoding="utf-8"))
        state = "failed" if not backup.get("ok") else "ok"
    last = backup.get("last") if isinstance(backup.get("last"), dict) else {}
    queue = health.queue_counts()
    version = HERE.parent / "VERSION"
    return {
        "version": version.read_text(encoding="utf-8").strip() if version.is_file() else "", "update": update_state(), "domains": cfg["domains"],
        "services": [{"unit": u, "state": health.show(u).get("ActiveState", "")} for u in (*UNITS, *sharing_units())],
        "queue": {k: queue[k] for k in ("waiting", "deferred", "oldest")},
        "disks": [{"path": d["path"], "percent": round(max(d["percent"], d["inodes"])), "free": d["free"], "total": d["total"]} for d in health.disks(DISKS)],
        "backup": {"state": state, "at": last.get("at", 0)},
        "certificates": [{"name": c["name"], "expires": c["expires"]} for c in health.certificate_states([(n, str(TLS_DIR / f"{n}.crt")) for n in ("mail", "console")])],
        "courrier": courrier(cfg),
    }


def courrier(cfg: dict) -> dict:
    """Protection du courrier : un mot connu et trois nombres. Ni compte ni destinataire."""
    inside, guard = flow.read_state(flow.STATUS_NAME), flow.read_state("guard-status.json")
    try:
        state = flow.decide(cfg["domains"], flow.load(), flow.read_state(STATUS_NAME))[0]
    except flow.FlowError:
        state = ""
    return {"internal": state, "waiting": inside.get("waiting", 0) if state == "active" else 0, "alerts": guard.get("open", 0), "held": guard.get("held", 0)}


def recipients(cfg: dict, approved: list) -> list:
    """Adresses qui reçoivent du courrier : comptes (même désactivés, leur courrier est gardé) et alias, des seuls domaines accordés. Une liste réservée
    à ses membres ou au domaine n'en est pas : la passerelle refuse alors le message d'un inconnu pendant la session, sans envoyer d'avis après coup."""
    lists = [item for item in cfg.get("lists", []) if item["senders"] == "all"]
    return sorted({item["address"] for item in [*cfg["accounts"], *cfg["aliases"], *lists] if item["address"].rsplit("@", 1)[1] in set(approved)})


# --------------------------------------------------------------------------- annonce

def in_service(cfg: dict) -> dict:
    """Comptes et alias servis : ceux de la console ET ceux de l'annuaire. Les omettre ferait refuser leur courrier à la passerelle.
    Annuaire illisible : aucune liste n'est envoyée, la passerelle revient à sa vérification générale au bout d'une heure."""
    import spambuntu_boxes_identity as identity
    try:
        return identity.load_effective(cfg=cfg)
    except (boxes.BoxesError, OSError) as exc:
        raise LinkError(f"Comptes de l'annuaire illisibles, liste des destinataires non envoyée : {exc}") from None


def write_status(state: str, message: str = "", **values) -> dict:
    """État lu par la console. Les domaines connus sont gardés quand la passerelle ne répond pas."""
    path = boxes.STATE_DIR / STATUS_NAME
    known = {}
    with contextlib.suppress(OSError, ValueError):
        known = json.loads(path.read_text(encoding="utf-8"))
    data = {**(known if isinstance(known, dict) else {}), "state": state, "message": message, "at": int(time.time()), **values}
    boxes.write_atomic(path, json.dumps(data, ensure_ascii=False))
    return data


def client_of(link: dict) -> Client:
    try:
        return Client(link["gateway"], link["port"], *(LINK_DIR / n for n in ("gateway-ca.crt", "node.crt", "node.key")))
    except (OSError, ssl.SSLError):
        raise LinkError("Le certificat de la liaison est illisible : rompez l'appairage, puis recommencez") from None


def send_report(link: dict, pause=time.sleep) -> dict:
    """Une annonce complète. Lève LinkError."""
    client, cfg = client_of(link), boxes.load_config()
    served = in_service(cfg)
    answer = ask(client, "/v1/status", {"report": collect_report(cfg)})
    approved, waiting = names(answer.get("approved")), names(answer.get("waiting"))
    # Domaines dont la passerelle rend vraiment le courrier à ce nœud ; None : version de la passerelle qui ne le dit pas.
    returned = names(answer["filter"]) if isinstance(answer.get("filter"), list) else None
    set_backup(answer.get("backup"))
    addresses = recipients(served, approved)
    mark = hashlib.sha256("\n".join(addresses).encode("utf-8")).hexdigest()
    if ask(client, "/v1/recipients", {"hash": mark}).get("need"):
        for attempt in range(3):                            # la passerelle espace les listes de dix secondes
            code, answer = client.call("POST", "/v1/recipients", {"addresses": addresses}, 120)
            if code != 429 or attempt == 2:
                break
            pause(11)
        if code != 200:
            raise LinkError(said(answer, code))
    status = write_status("ok", gateway=link["gateway"], paired_at=link["paired_at"], approved=[d for d in approved if d in cfg["domains"]], waiting=waiting,
                          served=returned, recipients=len(addresses), backup=backup_gateway(), ok_at=int(time.time()))
    follow()
    return status


def follow() -> None:
    """Le courrier interne passe ou non par la passerelle selon ce qu'elle vient de répondre. Un échec n'empêche ni l'annonce ni l'appairage : il est
    retenté chaque minute."""
    try:
        flow.refresh()
    except (flow.FlowError, boxes.BoxesError, OSError, subprocess.SubprocessError) as exc:
        print(f"Filtrage du courrier interne : {exc}", file=sys.stderr)


def backup_gateway() -> str:
    try:
        return str(json.loads((LINK_DIR / BACKUP_NAME).read_text(encoding="utf-8"))["address"])
    except (OSError, ValueError, KeyError, TypeError):
        return ""


def set_backup(value) -> None:
    """Passerelle de secours annoncée par la passerelle : une seule adresse IPv4, à qui le port 25 s'ouvre aussi. Elle ne fait que livrer :
    ni relais, ni courrier sortant. Une passerelle plus ancienne n'annonce rien."""
    path, address = LINK_DIR / BACKUP_NAME, ""
    with contextlib.suppress(ValueError):
        ip = ipaddress.IPv4Address(value if isinstance(value, str) else "")
        address = "" if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local or int(ip) == 0xFFFFFFFF else str(ip)
    if address != backup_gateway():
        boxes.write_atomic(path, json.dumps({"address": address}), 0o600)


def report() -> dict:
    link = read_link()
    if link is None:
        return {"ok": True, "message": "Ce nœud n'est pas appairé"}
    changed = None
    for _ in range(3):                                      # comptes ou mise à jour modifiés pendant l'envoi : systemd ne relancerait pas l'unité
        before = (_stamp(boxes.CONF_PATH), _stamp(SHARING_PATH), _stamp(UPDATE_STATE))
        if before == changed:
            break
        changed = before
        try:
            send_report(link)
        except (LinkError, boxes.BoxesError, OSError) as exc:
            write_status("refused" if isinstance(exc, Refused) else "error", str(exc)[:300], gateway=link["gateway"], paired_at=link["paired_at"])
            follow()
            raise LinkError(str(exc)) from None
    return {"ok": True, "message": "État transmis à la passerelle"}


def _stamp(path: Path):
    try:
        return os.stat(path).st_mtime_ns
    except OSError:
        return 0


# --------------------------------------------------------------------------- appairage

def audit(event: str, payload: dict, **detail) -> None:
    import spambuntu_audit as auditlog
    with contextlib.suppress(auditlog.AuditError, OSError):
        auditlog.Audit().append(event, str(payload.get("actor") or "root"), str(payload.get("ip") or ""), detail)


def set_gateway(gateway: str, applier=None) -> str:
    """Change la passerelle dans boxes.json et l'applique, comme la console. Renvoie l'ancienne valeur."""
    applier = applier or boxes.Applier()
    with boxes._lock(boxes.STATE_DIR):
        cfg = boxes.load_config()
        previous, new = cfg["gateway"], boxes.validate({**cfg, "gateway": gateway})
        if previous != gateway:
            boxes.install(new, applier, boxes.CONF_PATH)
    return previous


def fetch_ca(host: str, port: int, pause=time.sleep, signs: bool = True) -> tuple:
    """Autorité de la passerelle et clé qui signe ses ordres et ses versions, PAS ENCORE vérifiées. `signs` faux : liaison sans ordres ni versions
    (passerelle de secours), la clé est vide."""
    for attempt in range(3):                                # la passerelle ouvre le port dans les deux secondes qui suivent la création du code
        try:
            code, answer = Client(host, port).call("GET", "/v1/ca", timeout=15)
            break
        except NotListening:
            if attempt == 2:
                raise LinkError(f"La passerelle refuse la connexion sur le port {port} : un code d'appairage y est-il en attente ?") from None
            pause(2)
    ca, relay = answer.get("ca"), answer.get("relay") if signs else ""
    if code != 200 or not all(isinstance(v, str) and v.isascii() and mark in v and len(v) <= 16384 for v, mark in ((ca, "BEGIN CERTIFICATE"), (relay, "BEGIN PUBLIC KEY" if signs else ""))):
        raise LinkError("Cette adresse ne répond pas comme une passerelle Spambuntu")
    return ca.encode("ascii"), relay.encode("ascii")


def pair(payload: dict, port: int = PORT, applier=None, wait: float = WAIT, pause=time.sleep) -> dict:
    """Appairage complet. Rien ne change sur ce nœud tant que la passerelle n'a pas délivré le certificat ; un échec ensuite annule tout."""
    if read_link() is not None:
        raise LinkError("Ce nœud est déjà appairé : rompez d'abord l'appairage")
    cfg = boxes.load_config()
    host = str(payload.get("gateway") or "").strip().lower()
    boxes.validate({**cfg, "gateway": boxes._gateway(host)})        # même contrôle que la page Réglages, avant d'utiliser le code
    try:
        secret, mark = pki.read_code(str(payload.get("code") or "")[:200])
        ca, relay = fetch_ca(host, port, pause)
        if pki.ca_mark(pki.fingerprint(ca), relay) != mark:
            raise LinkError("Cette passerelle n'est pas celle qui a donné le code : mauvaise adresse, code mal recopié ou connexion interceptée. Rien ne lui a été envoyé.")
        with tempfile.TemporaryDirectory() as tmp:
            key, trusted = Path(tmp) / "node.key", Path(tmp) / "ca.crt"
            pki.new_key(key)
            trusted.write_bytes(ca)
            answer = ask(Client(host, port, trusted), "/v1/pair",
                         {"code": secret, "csr": pki.new_request(key).decode("ascii"), "name": cfg["hostname"] or socket.gethostname(), "domains": cfg["domains"]})
            cert = answer.get("cert")
            if not isinstance(cert, str) or not cert.isascii() or "BEGIN CERTIFICATE" not in cert or len(cert) > 16384:
                raise LinkError("Réponse d'appairage invalide")
            private = key.read_text(encoding="ascii")
    except (pki.PkiError, ssl.SSLError) as exc:
        raise LinkError(str(exc)) from None
    link = {"gateway": boxes._gateway(host), "port": port, "previous": cfg["gateway"], "paired_at": int(time.time())}
    try:
        LINK_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        (LINK_DIR / "serial").unlink(missing_ok=True)       # celui d'une autre passerelle ferait refuser les ordres de celle-ci
        for name, text in (("node.key", private), ("node.crt", cert), ("gateway-ca.crt", ca.decode("ascii")), ("relay.pub", relay.decode("ascii")),
                           ("link.json", json.dumps(link))):
            boxes.write_atomic(LINK_DIR / name, text, 0o600)
        set_gateway(link["gateway"], applier)
        limit = time.monotonic() + wait
        while True:                                         # la passerelle enregistre l'appairage dans une unité distincte
            try:
                status = send_report(link, pause)
                break
            except Refused as exc:
                raise LinkError(f"La passerelle n'a pas enregistré l'appairage ({exc}). Le motif est affiché dans sa page « Nœuds ».") from None
            except LinkError as exc:
                if time.monotonic() > limit:                # le reste se fera tout seul, à la prochaine annonce
                    status = write_status("error", str(exc)[:300], gateway=link["gateway"], paired_at=link["paired_at"], approved=[], waiting=[], recipients=0)
                    break
                pause(2)
    except (LinkError, boxes.BoxesError, OSError, subprocess.SubprocessError) as exc:
        with contextlib.suppress(LinkError):
            ask(client_of(link), "/v1/leave", {}, 10)
        forget()
        with contextlib.suppress(boxes.BoxesError, OSError, subprocess.SubprocessError):
            set_gateway(link["previous"], applier)
        raise LinkError(f"Appairage annulé : {exc}") from None
    flow.paired((applier or boxes.Applier()).group("spambuntu"))
    follow()
    audit("link.paired", payload, gateway=link["gateway"], authority=pki.fingerprint(ca)[:16], domains=status["approved"])
    message = f"Nœud appairé avec {link['gateway']}"
    if status["state"] != "ok":
        message += ". La passerelle termine l'enregistrement : l'état se mettra à jour dans quelques minutes"
    elif status["waiting"]:
        message += f". À accorder sur la passerelle, page « Nœuds » : {', '.join(status['waiting'][:10])}"
    return {"ok": True, "message": message}


def forget() -> None:
    with _lock():
        for path in (*(LINK_DIR / n for n in (*FILES, BACKUP_NAME)), boxes.STATE_DIR / STATUS_NAME):
            with contextlib.suppress(FileNotFoundError):
                path.unlink()
    with contextlib.suppress(LinkError, OSError, subprocess.SubprocessError):       # la console rouvre : c'est de nouveau le seul accès
        firewall()


def unpair(payload: dict, applier=None) -> dict:
    """Rompt l'appairage. La passerelle déclarée redevient celle d'avant : sans elle, le courrier sortant attend au lieu d'être refusé."""
    told, gateway, previous = "", "", ""
    try:
        link = read_link()
        if link is None:
            raise LinkError("Ce nœud n'est pas appairé")
        gateway, previous = link["gateway"], link["previous"]
        ask(client_of(link), "/v1/leave", {}, 15)
    except Refused:
        pass                                                # déjà rompu de l'autre côté
    except LinkError as exc:
        if not (LINK_DIR / "link.json").exists():
            raise
        told = f" La passerelle n'a pas pu être prévenue ({exc}) : rompez aussi l'appairage dans sa console, page « Nœuds »."
    forget()
    if previous != gateway or not gateway:
        set_gateway(previous if gateway else "", applier)
    follow()
    audit("link.unpaired", payload, gateway=gateway, told=not told)
    state = (f"La passerelle déclarée est de nouveau {previous} : elle refusera le courrier sortant de ce nœud si son adresse n'est pas dans ses "
             "réseaux de confiance.") if previous else "Le courrier sortant attend et le port 25 est fermé, jusqu'à ce qu'une passerelle soit déclarée."
    return {"ok": True, "message": f"Appairage rompu. {state}{told}"}


def show() -> dict:
    link, cfg, status = read_link(), boxes.load_config(), {}
    with contextlib.suppress(OSError, ValueError):
        status = json.loads((boxes.STATE_DIR / STATUS_NAME).read_text(encoding="utf-8"))
    return {"ok": True, "link": link, "status": status, "report": collect_report(cfg), "recipients": len(recipients(in_service(cfg), status.get("approved", [])))}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-boxes-link", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pair", help="appairer ce nœud avec une passerelle")
    p.add_argument("--gateway", help="nom ou adresse IPv4 de la passerelle")
    p.add_argument("--code", help="code affiché par la console de la passerelle")
    for name, text in (("unpair", "rompre l'appairage"), ("report", "transmettre l'état maintenant"), ("show", "état de la liaison et données transmises")):
        sub.add_parser(name, help=text)
    c = sub.add_parser("console", help="ouvrir ou fermer la console de ce nœud aux autres machines")
    c.add_argument("state", choices=("open", "close"))
    args = ap.parse_args(argv)
    try:
        if os.geteuid() != 0:
            raise LinkError("Cette commande doit être exécutée en root")
        if args.cmd in ("report", "show"):
            result = report() if args.cmd == "report" else show()
        elif args.cmd == "console":
            if set_console("open" if args.state == "open" else "closed"):
                audit("link.console", {}, state=args.state)
            result = {"ok": True, "message": "Console ouverte (port 8443)" if args.state == "open" else "Console fermée : accessible depuis ce nœud seulement (tunnel SSH)"}
        else:
            import spambuntu_audit as auditlog
            typed = getattr(args, "gateway", None)
            try:
                payload = {"gateway": typed, "code": args.code} if typed else {} if sys.stdin.isatty() else auditlog.read_stdin()
            except auditlog.AuditError as exc:
                raise LinkError(str(exc)) from None
            result = pair(payload) if args.cmd == "pair" else unpair(payload)
    except (LinkError, boxes.BoxesError, OSError, subprocess.SubprocessError) as exc:
        result = {"ok": False, "error": str(exc)}
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
