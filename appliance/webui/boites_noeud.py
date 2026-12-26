"""Le nœud Boîtes vu par ses pages : `Local` sur sa propre console, `Remote` sur celle de la passerelle (docs/noeuds.md).

Une page ne lit ni n'écrit rien elle-même : elle demande le nœud de la requête (`current()`) et s'en sert de la même façon des deux côtés.
  view()                 {"config": configuration sans empreinte, …}, lue une fois par requête HTTP ;
  edit(nom, valeurs)     une modification de boxes/spambuntu_boxes_edit.py ;
  order(commande, …)     le reste : « mobile », « migration »… ;
  apply_state()          application en cours sur le nœud lui-même ; à distance, la réponse dit déjà si c'est fait.
Tout refus lève BoxesError, avec un message à afficher ; à distance c'est une NodeError, dont `reason` dit ce qui n'a pas marché.

Local dépose la demande complète dans son répertoire et démarre l'unité root. Remote passe par « spambuntu-nodes order » : root vérifie le
ticket et le droit du compte, signe l'ordre, attend le résultat et l'inscrit au journal d'audit. Ce qu'un nœud répond est hostile : seuls
les champs connus passent, retypés et bornés (ORDERS), et le texte est nettoyé.
"""
from __future__ import annotations

import contextlib
import copy
import fcntl
import ipaddress
import json
import os
import re
import threading
import time
from pathlib import Path

from flask import current_app, g, request, session, url_for

import boites_liaison
import mobiles
import spambuntu_boxes as boxcfg
import spambuntu_boxes_edit as edits
import spambuntu_boxes_migrate as migration
import spambuntu_update as upd
from kit import changed_fields

UNIT = "spambuntu-boxes-apply.service"
MIGRATION_UNITS = {"plan": "spambuntu-boxes-migrate-plan.service", "import": "spambuntu-boxes-migrate.service"}
STUCK_AFTER = 20                    # secondes : une application dure bien moins ; au-delà, proposer de la relancer
TOOL, PROTOCOL = "spambuntu-nodes", 1
ORDER_TIMEOUT = 200                 # root répond toujours avant : 30 s d'attente de son tour, 150 s pour une modification
CERTIFICATES = tuple(label for _, label in mobiles.CERTIFICATES)
MAX_ITEMS = 200_000                 # comptes, alias : garde-fou, pas une limite d'utilisateurs
ID_RE = re.compile(r"[0-9a-f]{12}")
MOBILE_RE = re.compile(r"/mobile/[A-Za-z0-9._~-]{8,1000}")
HIDDEN = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\ud800-\udfff]")
# La console a peu de fils : un nœud lent n'en occupe jamais plus de deux par processus, les autres pages restent servies.
SLOTS, SLOT_WAIT = threading.BoundedSemaphore(2), 5


class NodeError(boxcfg.BoxesError):
    """Le nœud n'a pas fait ce qui lui était demandé. `reason` : refused, offline, timeout, version ou node (docs/noeuds.md) ; « gateway »
    si la demande n'est pas partie, « gone » si le nœud n'est plus appairé."""

    def __init__(self, message: str, reason: str = "node"):
        super().__init__(message)
        self.reason = reason


def refusal(exc: Exception) -> str:
    """Phrase affichée quand une modification n'a pas été faite. Un nœud muet n'a rien refusé."""
    return str(exc) if getattr(exc, "reason", "refused") != "refused" else f"Modification refusée : {exc}"


# --------------------------------------------------------------------------- réponses d'un nœud : champs connus, retypés, bornés

def text(value, limit: int = 300) -> str:
    """Texte venu d'un nœud : ni caractère de contrôle, ni marque invisible qui changerait le sens de lecture."""
    return HIDDEN.sub(" ", value[:limit * 2]).strip()[:limit] if isinstance(value, str) else ""


def number(value, high: int = 1 << 53) -> int:
    return value if type(value) is int and 0 <= value <= high else 0


def rows(value, limit: int) -> list:
    return [v for v in value[:limit] if isinstance(v, dict)] if isinstance(value, list) else []


def clean_config(raw, directory=None) -> dict:
    """La configuration annoncée repasse par le validateur du nœud lui-même : adresses, noms et nombres ont la forme attendue, ou rien n'est
    affiché. Les empreintes n'y sont jamais ; une valeur neutre prend leur place, le temps du contrôle. `directory` : boîtes de son annuaire que visent ses alias."""
    raw = raw if isinstance(raw, dict) else {}
    lists = {k: raw.get(k) for k in ("domains", "accounts", "aliases")}
    if any(not isinstance(v, list) or len(v) > MAX_ITEMS for v in lists.values()):
        raise NodeError("sa configuration est illisible")
    accounts = [{**{k: a.get(k) for k in ("address", "name", "quota_mb", "enabled")}, "password_hash": boxcfg.LOCKED_HASH} for a in rows(lists["accounts"], MAX_ITEMS)]
    aliases = [{k: a.get(k) for k in ("address", "targets")} for a in rows(lists["aliases"], MAX_ITEMS)]
    try:
        return boxcfg.public_view(boxcfg.validate({"hostname": raw.get("hostname", ""), "gateway": raw.get("gateway", ""), "domains": lists["domains"],
                                                   "accounts": accounts, "aliases": aliases},
                                                  {a for a in directory[:MAX_ITEMS] if isinstance(a, str)} if isinstance(directory, list) else set()))
    except boxcfg.BoxesError as exc:
        raise NodeError(f"sa configuration est illisible ({text(str(exc), 200)})") from None


def clean_backup(raw) -> dict:
    raw = raw if isinstance(raw, dict) else {}
    last = raw.get("last") if isinstance(raw.get("last"), dict) else {}
    return {"state": raw.get("state") if raw.get("state") in ("ok", "late", "failed") else "never", "at": number(raw.get("at"), 1 << 40), "message": text(raw.get("message")),
            "last": {k: number(last.get(k)) for k in ("at", "size")} if last else None, "same_volume": raw.get("same_volume") is True}


def clean_console(raw: dict) -> dict:
    return {"console": raw.get("console") if raw.get("console") in ("open", "closed") else ""}


def clean_view(raw: dict) -> dict:
    if raw.get("protocol") != PROTOCOL or type(raw["protocol"]) is not int:
        raise NodeError("", "version")
    version = raw.get("version")
    refused = raw.get("certificates") if isinstance(raw.get("certificates"), list) else []
    return {"config": clean_config(raw.get("config"), raw.get("directory")), **clean_console(raw), "protocol": PROTOCOL,
            "version": version if isinstance(version, str) and re.fullmatch(r"[0-9A-Za-z.+-]{1,60}", version) else "",
            "certificates": [name for name in CERTIFICATES if name in refused], "backup": clean_backup(raw.get("backup"))}


def clean_mobile(raw: dict) -> dict:
    path, hostname, expires = raw.get("path"), raw.get("hostname"), number(raw.get("expires"))
    if not isinstance(path, str) or not MOBILE_RE.fullmatch(path) or not isinstance(hostname, str) or len(hostname) > 253 or not boxcfg.HOSTNAME_RE.fullmatch(hostname):
        raise NodeError("le lien du profil est illisible")
    return {"path": path, "hostname": hostname.lower(), "expires": min(expires, int(time.time()) + 3600)}


def clean_migration(raw: dict) -> dict:
    """Rapport de reprise (spambuntu_boxes_migrate.py), {} tant qu'aucune n'a été lancée."""
    if raw.get("action") not in MIGRATION_UNITS:
        return {}
    def names(value) -> list:
        return [text(v, 320) for v in value[:MAX_ITEMS] if isinstance(v, str)] if isinstance(value, list) else []

    def added(value) -> dict | None:
        return {k: number(value.get(k)) for k in ("added", "updated")} if isinstance(value, dict) else None
    out = {"action": raw["action"], "running": raw.get("running") is True, "ok": raw.get("ok") is True, "finished": number(raw.get("finished"), 1 << 40),
           "message": text(raw.get("message"), 500), "progress": text(raw.get("progress"), 30), "source": text(raw.get("source"), 253), "created": text(raw.get("created"), 40),
           "accounts": [{"address": text(a.get("address"), 320), "error": text(a.get("error")), "mail": added(a.get("mail")), "sogo": added(a.get("sogo"))}
                        for a in rows(raw.get("accounts"), 1000)], "notes": [text(n) for n in names(raw.get("notes"))[:1000]]}
    summary = raw.get("summary")
    if isinstance(summary, dict):
        out["summary"] = {**{k: number(summary.get(k)) for k in ("mailboxes", "mail", "bytes", "event", "task", "contact", "shares", "delegates")},
                          **{k: names(summary.get(k)) for k in ("domains", "created", "existing", "aliases", "locked", "shared", "lists")}}
    return out


# Commandes du contrat (docs/noeuds.md) : ce qui est gardé de la réponse. Une commande absente d'ici ne peut pas être demandée.
ORDERS = {"view": clean_view, "edit": lambda raw: {}, "mobile": clean_mobile, "migration": clean_migration, "backup": lambda raw: {}, "update": lambda raw: {},
          "console": clean_console}


# --------------------------------------------------------------------------- console de la passerelle

class Remote:
    """Nœud appairé, administré depuis la passerelle. `entry` : id, nom et adresse retenus par la passerelle, jamais ceux que le nœud donne."""
    remote = True

    def __init__(self, kit, entry: dict):
        self.kit, self.id, self.name, self.address, self._view = kit, entry["id"], entry["name"], entry["address"], None

    def _error(self, reason: str, said: str, reading: bool) -> NodeError:
        who = f"Le nœud {self.name}"
        if reason == "refused":
            return NodeError(said or "le nœud n'a pas dit pourquoi", reason)
        if reason == "offline":
            return NodeError(f"{who} ne répond pas" + ("." if reading else " : rien n'a été modifié. Vérifiez qu'il est allumé, puis réessayez."), reason)
        if reason == "timeout":
            return NodeError((said or f"{who} n'a pas répondu à temps") + ".", reason)
        if reason == "version":
            return NodeError(f"{who} n'a pas la même version que la passerelle : mettez-le à jour pour l'administrer d'ici.", reason)
        if reason == "node":
            return NodeError(f"{who} signale une erreur : {said or 'réponse inattendue'}.", reason)
        return NodeError(said or "La passerelle n'a pas pu transmettre la demande.", "gateway")

    def order(self, command: str, values: dict | None = None) -> dict:
        clean, values = ORDERS[command], values or {}
        reading = command in ("view", "mobile") or (command, values.get("action")) == ("migration", "show")
        payload = {"id": self.id, "command": command, "args": values, "ticket": (self.kit.account() or {}).get("ticket", ""), "ip": request.remote_addr or ""}
        if not reading:
            g.audited = True                    # inscrit par le programme root ; un refus est signalé ici
        if not SLOTS.acquire(timeout=SLOT_WAIT):
            raise NodeError("La passerelle attend déjà la réponse d'un nœud. Réessayez dans un instant.", "gateway")
        try:
            result = self.kit.tool(TOOL, ["order"], ORDER_TIMEOUT, stdin=json.dumps(payload))
        finally:
            SLOTS.release()
        try:
            if result.get("ok") is not True:
                raise self._error(result.get("reason"), text(result.get("error")), reading)
            try:
                return clean(result.get("data") if isinstance(result.get("data"), dict) else {})
            except NodeError as exc:            # réponse illisible : même phrase que pour une erreur du nœud
                raise self._error(exc.reason, str(exc), reading) from None
        except NodeError as exc:
            if not reading and exc.reason in ("offline", "version", "gateway"):         # jamais parti : root n'en garde pas de trace
                self.kit.audit("console.action", action=f"nodes order {command}", node=self.name, refused=str(exc)[:200])
            raise

    def view(self) -> dict:
        if self._view is None:
            try:
                self._view = self.order("view")
            except NodeError as exc:
                self._view = exc                # l'échec aussi est retenu : un nœud muet n'est pas redemandé dans la même page
        if isinstance(self._view, NodeError):
            raise self._view
        return self._view

    def edit(self, name: str, values: dict) -> None:
        self._view = None
        self.order("edit", {"name": name, "args": values})

    def grant(self, domain: str) -> str:
        """Domaine créé d'ici : le confier au nœud va de soi, sauf s'il est aujourd'hui livré ailleurs, ce que l'administrateur doit décider en le voyant.
        Renvoie ce qu'il reste à faire, "" si le courrier arrive déjà au nœud."""
        relay = next((d["relay"] for d in self.kit.mail_config()["domains"] if d["name"] == domain), "")
        if relay and relay != f"{self.address}:25":
            return f"Son courrier est aujourd'hui livré à {relay} : accordez-le à ce nœud, dans « Nœuds », pour le basculer."
        if not self.kit.can("config.write"):
            return "Son courrier n'arrivera à ce nœud qu'une fois ce domaine accordé dans « Nœuds », par un compte qui peut modifier les réglages."
        payload = {"id": self.id, "domains": [domain], "actor": self.kit.actor(), "ip": request.remote_addr or ""}
        result = self.kit.tool(TOOL, ["approve"], ORDER_TIMEOUT, stdin=json.dumps(payload))
        return "" if result.get("ok") else f"Son courrier n'arrive pas encore à ce nœud : {text(result.get('error')) or 'la passerelle a refusé'}. Accordez-le dans « Nœuds »."

    @staticmethod
    def apply_state() -> dict:
        return {"pending": False, "stuck": False, "expired": False, "status": None}

    @staticmethod
    def said(done: str) -> str:
        return f"{done}."

    def bad_certificates(self, hostname: str) -> list:
        return self.view()["certificates"]


# --------------------------------------------------------------------------- console du nœud

def _user_dir() -> Path:
    return Path(current_app.config["BOXES_STATE"]) / "user"


@contextlib.contextmanager
def _lock():
    """Lecture, modification et dépôt d'un seul tenant : la console a plusieurs processus."""
    _user_dir().mkdir(parents=True, exist_ok=True)
    fd = os.open(_user_dir() / "console.lock", os.O_WRONLY | os.O_CREAT, 0o600)
    with os.fdopen(fd, "w") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        yield


def request_age() -> float | None:
    """Âge de la demande en attente, None s'il n'y en a pas."""
    try:
        return max(0.0, time.time() - (_user_dir() / boxcfg.REQUEST_NAME).stat().st_mtime)
    except OSError:
        return None


def working_config() -> dict:
    """Configuration de départ d'une modification : la demande en attente si elle existe, sinon la configuration
    installée. Une configuration illisible lève BoxesError : repartir de zéro supprimerait tous les comptes."""
    age = request_age()
    if age is not None and age <= boxcfg.REQUEST_MAX_AGE:
        pending = upd.read_json(_user_dir() / boxcfg.REQUEST_NAME, None)
        if pending is not None:         # None : l'unité vient de la traiter
            with contextlib.suppress(boxcfg.BoxesError):
                return boxcfg.validate(pending)
    return boxcfg.load_config(Path(current_app.config["BOXES_CONF"]))


def _named(cfg: dict) -> dict:
    """Pour le journal d'audit : comptes et alias repérés par leur adresse. Seuls des noms y sont écrits, jamais une empreinte."""
    names = {"accounts": "comptes", "aliases": "alias", "domains": "domaines", "hostname": "nom d'hôte", "gateway": "passerelle"}
    out = {names[k]: cfg[k] for k in names}
    for kind in ("comptes", "alias"):
        out[kind] = [{**item, "id": item["address"]} for item in out[kind]]
    out["domaines"] = [{"id": name} for name in out["domaines"]]
    return out


def apply_state() -> dict:
    """État de la dernière application, pour la bannière commune. Retire une demande restée sans suite."""
    age, expired = request_age(), False
    if age is not None and age > boxcfg.REQUEST_MAX_AGE:
        with _lock():
            age = request_age()
            if age is not None and age > boxcfg.REQUEST_MAX_AGE:
                (_user_dir() / boxcfg.REQUEST_NAME).unlink(missing_ok=True)
                age, expired = None, True
    return {"pending": age is not None, "stuck": age is not None and age > STUCK_AFTER, "expired": expired,
            "status": upd.read_json(_user_dir() / boxcfg.STATUS_NAME, None)}


class Local:
    """Cette machine est le nœud : la console dépose la configuration complète, l'unité root la valide à nouveau et l'applique."""
    remote, id, name, address = False, "", "", ""
    apply_state = staticmethod(apply_state)

    def __init__(self, kit):
        self.kit, self._view = kit, None

    def view(self) -> dict:
        if self._view is None:
            self._view = {"config": boxcfg.public_view(working_config()), "link": boites_liaison.link_state(), "version": self.kit.version, "protocol": PROTOCOL}
        return self._view

    def edit(self, name: str, values: dict) -> None:
        with _lock():
            cfg = working_config()
            before = copy.deepcopy(cfg)
            edits.apply_edit(cfg, name, values)
            new = boxcfg.validate(cfg)
            target = _user_dir() / boxcfg.REQUEST_NAME
            upd.write_json_atomic(target, new, mode=0o600)          # contient les empreintes : root et la console seulement
            ok, message = current_app.config["UNIT_STARTER"](UNIT)
            if not ok:
                target.unlink(missing_ok=True)
                raise boxcfg.BoxesError(f"application impossible : {message}")
        self._view = None
        self.kit.audit("config.update", section="boxes", fields=changed_fields(_named(before), _named(new)))

    def order(self, command: str, values: dict | None = None) -> dict:
        return {"view": self.view, "mobile": self._mobile, "migration": self._migration}[command](**(values or {}))

    def _mobile(self, address: str) -> dict:
        token = mobiles.make_token(current_app.config["SECRET_KEY"], address)
        return {"path": url_for("boites.mobile_profile", token=token), "hostname": self.view()["config"]["hostname"], "expires": time.time() + mobiles.LINK_TTL}

    def _migration(self, action: str) -> dict:
        status = upd.read_json(Path(current_app.config["BOXES_STATE"]) / migration.STATUS_NAME, None)
        status = status if isinstance(status, dict) else {}
        if action == "show":
            return status
        if status.get("running"):
            raise boxcfg.BoxesError("Une reprise est déjà en cours")
        ok, message = current_app.config["UNIT_STARTER"](MIGRATION_UNITS[action])
        if not ok:
            raise boxcfg.BoxesError(f"Lancement impossible : {message}")
        self.kit.audit("boxes.migration", action=action)
        return status

    @staticmethod
    def said(done: str) -> str:
        return f"{done} : application en cours…"

    @staticmethod
    def bad_certificates(hostname: str) -> list:
        return mobiles.untrusted_certificates(Path(current_app.config["TLS_DIR"]), hostname)


# --------------------------------------------------------------------------- nœud de la requête

def paired() -> list:
    """Nœuds Boîtes appairés à cette passerelle, d'après la vue tenue par root (spambuntu_nodes.publish_names). Lue une fois par requête, sans
    programme privilégié : elle sert au menu de chaque page."""
    if "boites_paired" not in g:
        raw, found = upd.read_json(Path(current_app.config.get("NODES_VIEW") or "/nonexistent"), {}), []
        for entry in rows(raw.get("nodes") if isinstance(raw, dict) else None, 50):
            with contextlib.suppress(ValueError):
                if isinstance(entry.get("id"), str) and ID_RE.fullmatch(entry["id"]):
                    found.append({"id": entry["id"], "name": text(entry.get("name"), 60) or "boites", "address": str(ipaddress.IPv4Address(entry.get("address") or ""))})
        g.boites_paired = found
    return g.boites_paired


def selected() -> str:
    """Nœud visé par les liens du menu : celui de la page ouverte, sinon le dernier consulté, sinon le premier."""
    if g.get("boites_id"):
        return g.boites_id
    known = [n["id"] for n in paired()]
    return session.get("boites") if session.get("boites") in known else (known or ["aucun"])[0]


def current():
    """Nœud de la requête en cours. Les pages n'appellent que lui."""
    if "boites_node" not in g:
        kit = current_app.extensions["spambuntu"]
        if kit.role == "boxes":
            g.boites_node = Local(kit)
        else:
            entry = next((n for n in paired() if n["id"] == g.get("boites_id")), None)
            if entry is None:
                raise NodeError("Ce nœud n'est plus appairé avec cette passerelle.", "gone")
            if len(paired()) > 1:
                session["boites"] = entry["id"]
            g.boites_node = Remote(kit, entry)
    return g.boites_node
