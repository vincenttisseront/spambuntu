"""Ordres de la passerelle à un nœud Boîtes (`spambuntu-nodes order`, root). Contrat : docs/noeuds.md ; exécution : boxes/spambuntu_boxes_orders.py.

Root vérifie le ticket du compte et son droit, signe l'ordre, le dépose dans ORDERS et attend la réponse. Le service exposé (spambuntu_nodes_gw.py)
lit ORDERS sans pouvoir y écrire : il transmet, c'est tout. La réponse, elle, passe par un répertoire qui lui appartient : le nœud la signe, pour
cet ordre-là, et ce service ne peut pas répondre à sa place. Elle vient d'un nœud qui a pu être compromis : taille bornée, puis relue champ par champ. Un texte libre du nœud (motif d'erreur, remarque) reste un texte : il s'affiche
échappé et ne sert jamais de chemin, d'adresse ni de commande.
"""
from __future__ import annotations

import base64
import contextlib
import fcntl
import json
import os
import re
import secrets
import sys
import time
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
sys.path[:0] = [str(HERE), *(str(HERE.parent / d) for d in ("admin", "sandbox", "boxes"))]
import spambuntu_boxes as boxes  # noqa: E402
import spambuntu_mail as mailcfg  # noqa: E402
import spambuntu_nodes as nodes  # noqa: E402
import spambuntu_sandbox_pki as pki  # noqa: E402

ORDERS = Path("/run/spambuntu-nodes")                       # root écrit, le service lit. En mémoire : un ordre peut porter l'empreinte d'un nouveau mot de passe
SERIALS = Path("/var/lib/spambuntu/nodes-serials")          # root seul : dernier numéro d'ordre de chaque nœud ; sert aussi de verrou
KEY = Path("/etc/spambuntu/secrets/relay.pem")
PREFIX = b"spambuntu-ordre\n"                               # une signature d'ordre ne vaut pour rien d'autre, et inversement (versions signées par la même clé)
SEAL = b"spambuntu-reponse\n"                             # réponse d'un nœud, signée avec la clé de son certificat
PROTOCOL = 1
POLL = 25                                                   # secondes d'une attente du nœud (service)
PRESENT = 60                                                # sans attente depuis ce délai, le nœud est réputé absent
LIFE = 120                                                  # validité d'un ordre
TURN = 30                                                   # attente de la fin d'un autre ordre pour le même nœud
ANSWER = {"edit": 150}                                      # attente de la réponse ; une application recharge les services
ANSWER_DEFAULT = 60
MAX_ORDER = 256 * 1024                                      # un alias de mille destinataires
MAX_RESULT = 8 * 1024 * 1024                                # des dizaines de milliers de comptes
# Changer le mot de passe d'une boîte permet de la lire : c'est un droit à part. Le reste suit les droits de la même action sur la passerelle.
READ, BOXES, SYSTEM = "config.read", "boxes.write", "system.write"
COMMANDS = {"view": READ, "mobile": READ, "edit": BOXES, "migration": BOXES, "backup": SYSTEM, "update": SYSTEM, "console": SYSTEM}
ANY_PROTOCOL = ("view", "update", "console")                # comprises d'une version à l'autre : elles servent à remettre un nœud à niveau
REASONS = ("refused", "version", "node")                    # motifs que peut donner un nœud ; « offline » et « timeout » viennent d'ici
SERVICE_CERTIFICATES = ("la messagerie", "la console")      # libellés de webui/mobiles.py
HIDDEN = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff]+")        # commandes, sens d'écriture inversé


class OrderError(nodes.NodesError):
    """Ordre non exécuté. `reason` : refused, offline, timeout, version ou node."""

    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason


# --------------------------------------------------------------------------- ce que dit un nœud

def _line(value, limit: int = 300) -> str:
    return HIDDEN.sub(" ", value)[:limit].strip() if isinstance(value, str) else ""


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _list(value, limit: int) -> list:
    return value[:limit] if isinstance(value, list) else []


def _match(pattern: str, value) -> str:
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise ValueError
    return value


def _directory(raw) -> list:
    """Boîtes de l'annuaire du nœud visées par ses alias : des adresses, rien d'autre."""
    return [a for a in _list(raw, 200_000) if isinstance(a, str) and len(a) <= 320 and boxes.LOCAL_RE.fullmatch(a.partition("@")[0]) and boxes.DOMAIN_RE.fullmatch(a.partition("@")[2])]


def _config(raw, directory=None) -> dict:
    """Configuration du nœud, contrôlée par le validateur du nœud lui-même. Une empreinte de mot de passe qu'il enverrait est perdue ici."""
    raw = {k: v for k, v in _dict(raw).items() if k in boxes.DEFAULTS}
    raw["accounts"] = [{**{k: v for k, v in _dict(a).items() if k in boxes.ACCOUNT_FIELDS}, "password_hash": boxes.LOCKED_HASH} for a in raw["accounts"]]
    return boxes.public_view(boxes.validate(raw, set(_directory(directory))))


def _view(raw: dict) -> dict:
    report = nodes.clean_report({k: raw.get(k) for k in ("version", "services")})
    disk, backup, link, last = _dict(raw.get("disk")), _dict(raw.get("backup")), _dict(raw.get("link")), _dict(_dict(raw.get("backup")).get("last"))
    config, protocol = None, nodes._int(raw.get("protocol"), 1000)
    try:
        config = _config(raw["config"], raw.get("directory"))
    except (KeyError, TypeError, ValueError, AttributeError, boxes.BoxesError):
        if protocol == PROTOCOL:                                # autre version : sa configuration peut nous échapper, pas son numéro
            raise
    return {
        "config": config, "directory": _directory(raw.get("directory")), "version": report["version"], "services": report["services"], "protocol": protocol,
        "disk": {**{k: nodes._int(disk.get(k)) for k in ("total", "free")}, "percent": min(nodes._int(disk.get("percent")), 100)} if disk else None,
        "backup": {"state": backup.get("state") if backup.get("state") in ("ok", "late", "failed") else "never", "at": nodes._int(backup.get("at")), "message": _line(backup.get("message")),
                   "last": {k: nodes._int(last.get(k)) for k in ("at", "size")} if last else None, "same_volume": backup.get("same_volume") is True},
        "certificates": [n for n in SERVICE_CERTIFICATES if n in _list(raw.get("certificates"), 5)], "console": "closed" if raw.get("console") == "closed" else "open",
        "link": {"state": link.get("state") if link.get("state") in ("ok", "error", "refused") else "", "ok_at": nodes._int(link.get("ok_at")),
                 "recipients": nodes._int(link.get("recipients")), **{k: nodes.clean_report({"domains": link.get(k)})["domains"] for k in ("approved", "waiting")}}}


def _mobile(raw: dict) -> dict:
    return {"path": _match(r"/mobile/[A-Za-z0-9._-]{20,600}", raw["path"]), "hostname": boxes._hostname(raw["hostname"], "Nom d'hôte"), "expires": nodes._int(raw["expires"])}


def _migration(raw: dict) -> dict:
    """Rapport de reprise (boxes/spambuntu_boxes_migrate.py), réduit à ce que la page affiche."""
    def counts(value) -> dict:
        return {k: nodes._int(v) for k, v in list(_dict(value).items())[:10] if re.fullmatch(r"[a-z_]{1,20}", k)}
    out = {**{k: raw.get(k) is True for k in ("running", "ok")}, **{k: nodes._int(raw.get(k)) for k in ("started", "finished")},
           **{k: _line(raw.get(k), 500) for k in ("source", "created", "message", "progress")}, "action": raw.get("action") if raw.get("action") in ("plan", "import") else "",
           "notes": [_line(n) for n in _list(raw.get("notes"), 200)], "accounts": [], "summary": None}
    for item in map(_dict, _list(raw.get("accounts"), 200)):
        out["accounts"].append({"address": _line(item.get("address")), **({"error": _line(item["error"])} if item.get("error") else {}),
                                **{k: {"added": 0, "updated": 0, **counts(item[k])} for k in ("mail", "sogo") if item.get(k)}})
    if summary := _dict(raw.get("summary")):
        out["summary"] = {**{k: nodes._int(summary.get(k)) for k in ("mailboxes", "bytes", "mail", "event", "task", "contact", "shares", "delegates")},
                          **{k: [_line(v) for v in _list(summary.get(k), 100_000)] for k in ("domains", "created", "existing", "locked", "aliases", "shared", "lists")}}
    return out


CLEAN = {"view": _view, "edit": lambda raw: {"config": _config(raw["config"], raw.get("directory")), "directory": _directory(raw.get("directory"))}, "mobile": _mobile, "migration": _migration, "backup": lambda raw: {"started": raw["started"] is True},
         "update": lambda raw: {"started": raw["started"] is True, "follow": raw["follow"] is True}, "console": lambda raw: {"console": _match("open|closed", raw["console"])}}


def bounded(raw: bytes) -> bool:
    """Un compte est un objet, un alias un objet et une liste. Huit mégaoctets de listes vides en coûteraient des centaines une fois lus."""
    return raw.count(b"[") + raw.count(b"{") <= 200_000 and raw.count(b",") <= 600_000


def opened(envelope, mark: str, ident: str) -> tuple:
    """(réponse, signée par le nœud de certificat `mark` pour l'ordre `ident` ?)."""
    try:
        text = envelope["answer"].encode("utf-8")
        signed = "signature" in envelope and pki.verify_as(base64.b64decode(envelope["certificate"], validate=True), mark, SEAL + ident.encode("ascii") + b"\n" + text, envelope["signature"])
        return json.loads(text) if bounded(text) else None, signed
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError):
        return None, False


def read_answer(name: str, command: str, mark: str, ident: str) -> dict:
    """Données de la réponse. OrderError si le nœud a refusé, échoué, ou répond n'importe quoi."""
    raw, signed = opened(nodes.spool_read(name, MAX_RESULT, check=bounded), mark, ident)
    if isinstance(raw, dict) and raw.get("ok") is False:
        said = _line(raw.get("error"), 600) or "Le nœud a refusé sans dire pourquoi"
        if not signed:                                          # il ne signe pas un ordre qu'il n'a pas pu vérifier ; ou ce n'est pas lui qui répond
            raise OrderError("node", f"Réponse non signée, à vérifier sur le nœud : {said}"[:600])
        raise OrderError(raw["reason"] if raw.get("reason") in REASONS else "node", said)
    try:
        if raw is not None and not signed:
            raise OrderError("node", "Cette réponse n'est pas signée par le nœud : elle est refusée" + (". La modification est peut-être faite" if command == "edit" else ""))
        if raw["ok"] is not True:
            raise ValueError
        return CLEAN[command](raw["data"])
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError, boxes.BoxesError):
        raise OrderError("node", "La réponse du nœud est illisible : ses données ont été refusées" + (". La modification est peut-être faite" if command == "edit" else "")) from None


# --------------------------------------------------------------------------- un ordre

def pending(ident: str) -> dict | None:
    """Ordre déposé pour ce nœud (lu par le service), ou None."""
    try:
        with open(ORDERS / f"{ident}.json", encoding="ascii") as fh:
            return json.loads(fh.read(4 * MAX_ORDER))
    except (OSError, ValueError):
        return None


@contextlib.contextmanager
def turn(ident: str):
    """Un ordre à la fois par nœud. Donne le fichier qui tient son dernier numéro."""
    SERIALS.mkdir(mode=0o700, parents=True, exist_ok=True)
    limit = time.monotonic() + TURN
    with os.fdopen(os.open(SERIALS / ident, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600), "r+", encoding="ascii") as fh:
        while True:
            try:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() > limit:
                    raise OrderError("timeout", "Un autre ordre est encore en cours sur ce nœud : réessayez dans un instant") from None
                time.sleep(0.1)
        yield fh


def next_serial(fh, now: float) -> int:
    """Strictement croissant, même si l'horloge recule ou si le fichier a été perdu."""
    last = fh.read(30)
    serial = max(int(now * 1000), int(last) + 1 if last.isdigit() else 0)
    fh.seek(0)
    fh.write(str(serial))
    fh.truncate()
    fh.flush()
    os.fsync(fh.fileno())
    return serial


def told(node: dict, command: str, args: dict) -> dict:
    """Ce qui est inscrit au journal d'audit : des champs connus, jamais une empreinte ni une valeur inattendue (ce pourrait être un mot de passe)."""
    inner = _dict(args.get("args")) if command == "edit" else args
    shown = {k: v for k, v in inner.items() if k in ("address", "name", "quota_mb", "enabled", "targets", "hostname", "action", "now", "follow", "open") and isinstance(v, (str, int, list))}
    return {"node": node["name"], "command": f"edit {str(args.get('name'))[:30]}" if command == "edit" else command, **shown, **({"mot de passe": "changé"} if "password_hash" in inner else {})}


def deposit(path: Path, data: dict) -> None:
    ORDERS.mkdir(mode=0o750, parents=True, exist_ok=True)
    gid = -1
    with contextlib.suppress(KeyError, ImportError):
        import grp
        gid = grp.getgrnam(nodes.ACCOUNT).gr_gid
    os.chmod(ORDERS, 0o750)
    tmp = ORDERS / f".{path.name}"
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640), "w", encoding="ascii") as fh:
        if os.geteuid() == 0:
            os.chown(ORDERS, 0, gid)
            os.fchown(fh.fileno(), 0, gid)
        os.fchmod(fh.fileno(), 0o640)
        json.dump(data, fh)
    os.replace(tmp, path)


def order(payload: dict) -> dict:
    """Exécute un ordre et renvoie les données de la réponse. Lève OrderError."""
    import spambuntu_accounts as accounts
    command, args = payload.get("command"), payload.get("args", {})
    if not isinstance(command, str) or command not in COMMANDS or not isinstance(args, dict):
        raise OrderError("refused", "Commande inconnue")
    right = READ if command == "migration" and args.get("action") == "show" else COMMANDS[command]
    try:
        actor = accounts.Store().holder(payload.get("ticket"), right)
    except accounts.AccountError as exc:
        raise OrderError("refused", str(exc)) from None
    ip = _line(payload.get("ip"), 45)
    node = nodes.find(nodes.load_state(), payload.get("id"))
    with turn(node["id"]) as serials:
        now, wait = time.time(), nodes.spool_dict(f"waiting-{node['id']}.json")
        if not now - PRESENT <= nodes._int(wait.get("at")) <= now + 5:
            raise OrderError("offline", f"{node['name']} n'attend pas d'ordre : il est arrêté, ne joint pas la passerelle (port {nodes.PORT}), ou sa version est trop ancienne")
        if wait.get("protocol") != PROTOCOL and command not in ANY_PROTOCOL:
            raise OrderError("version", f"{node['name']} n'est pas à la version de la passerelle : mettez-le à jour d'abord")
        ident, issued, path = secrets.token_hex(16), int(now), ORDERS / f"{node['id']}.json"
        text = json.dumps({"v": 1, "id": ident, "node": node["fingerprint"], "serial": next_serial(serials, now), "wait": _line(wait.get("wait"), 64), "issued": issued, "expires": issued + LIFE,
                           "actor": actor, "ip": ip, "command": command, "args": args}, sort_keys=True, separators=(",", ":"))
        try:
            signature = pki.sign_text(KEY, PREFIX + text.encode("ascii"))
        except pki.PkiError:
            raise OrderError("node", "La clé de la passerelle qui signe les ordres est absente ou illisible") from None
        trace = {"actor": actor, "ip": ip}
        if right != READ:                                      # avant le dépôt : un ordre parti laisse une trace, même si ce programme est arrêté
            nodes.audit("node.order", trace, **told(node, command, args))
        try:
            deposit(path, {"id": ident, "order": text, "signature": signature})
            return read_answer(answered(ident, command), command, node["fingerprint"], ident)
        except OrderError as exc:
            if right != READ:
                nodes.audit("node.order_failed", trace, **told(node, command, args), reason=exc.reason, error=str(exc)[:200])
            raise
        finally:
            path.unlink(missing_ok=True)                        # l'ordre d'abord : le service ne doit pas le proposer de nouveau
            nodes.spool_drop(f"result-{ident}.json")


def answered(ident: str, command: str) -> str:
    """Attend la réponse déposée par le service ; renvoie son nom."""
    name, limit = f"result-{ident}.json", time.monotonic() + ANSWER.get(command, ANSWER_DEFAULT)
    while not os.path.lexists(nodes.SPOOL / name):
        if time.monotonic() > limit:
            raise OrderError("timeout", "Le nœud n'a pas répondu à temps" + ("" if command in ("view", "mobile") else
                             " : l'action a pu être faite quand même. Rechargez la page avant de recommencer"))
        time.sleep(0.1)
    return name


def run(payload: dict) -> dict:
    """Réponse de `spambuntu-nodes order`. Ne lève rien d'attendu."""
    try:
        return {"ok": True, "data": order(payload)}
    except OrderError as exc:
        return {"ok": False, "error": str(exc), "reason": exc.reason}
    except nodes.NodesError as exc:
        return {"ok": False, "error": str(exc), "reason": "refused"}
    except (mailcfg.MailError, OSError) as exc:
        return {"ok": False, "error": f"Ordre impossible à transmettre : {exc}", "reason": "node"}
