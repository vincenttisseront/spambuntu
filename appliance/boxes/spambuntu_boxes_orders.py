#!/usr/bin/env python3
"""Ordres de la passerelle, exécutés sur le nœud Boîtes (unité spambuntu-boxes-agent, root). Contrat : docs/noeuds.md.

Le nœud garde une demande en attente chez la passerelle ; il n'ouvre aucun port. Un ordre n'est exécuté que si :
  - root l'a signé sur la passerelle, avec la clé que couvrait le code d'appairage (le service qui le transmet n'a pas cette clé) ;
  - il est destiné à CE nœud (empreinte de son certificat) ;
  - il répond à l'attente en cours ou à la précédente (`wait`, tiré au sort ici) : un ordre retenu en route n'a plus de valeur au bout de deux attentes ;
  - sa date convient, à cinq minutes près ;
  - son numéro dépasse le dernier reçu. Ce numéro est écrit sur le disque AVANT l'exécution : si le courant saute ou si la réponse se perd,
    l'ordre n'est jamais rejoué ; au pire il n'a pas été fait, et la passerelle le dit.

La réponse est signée avec la clé du nœud, et ne vaut que pour cet ordre : le service exposé de la passerelle ne peut pas répondre à sa place.
La liste des commandes est fermée : aucune ne reçoit de chemin, de nom d'unité ni d'argument de programme.
"""
from __future__ import annotations

import base64
import collections
import contextlib
import copy
import fcntl
import json
import os
import secrets
import shutil
import signal
import ssl
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
sys.path[:0] = [str(HERE), *(str(HERE.parent / d) for d in ("admin", "sandbox", "mail", "config", "common"))]     # exécuté avec python3 -I
sys.path.append(str(HERE.parent / "webui"))
import spambuntu_boxes as boxes  # noqa: E402
import spambuntu_boxes_edit as edits  # noqa: E402
import spambuntu_boxes_identity as identity  # noqa: E402
import spambuntu_boxes_link as link  # noqa: E402
import spambuntu_sandbox_pki as pki  # noqa: E402

PREFIX, PROTOCOL = b"spambuntu-ordre\n", 1                   # les mêmes que mail/spambuntu_nodes_orders.py
SEAL = b"spambuntu-reponse\n"
FIELDS = {"v": int, "id": str, "node": str, "serial": int, "wait": str, "issued": int, "expires": int, "actor": str, "ip": str, "command": str, "args": dict}
SKEW = 300                                                  # écart toléré entre les deux horloges
WAIT = 60                                                   # une attente dure 25 s ; au-delà d'une minute, la réponse n'est plus crue
MAX_RESULT = 8 * 1024 * 1024
PATIENCE = 40                                               # secondes laissées à une modification faite sur la console locale
SLOW, UNPAIRED = 30, 3                                      # secondes : pause la plus longue après des échecs ; entre deux regards sans appairage
WEBUI = Path("/etc/spambuntu/webui.json")
APPLY = "spambuntu-boxes-apply.service"
MIGRATION = {"plan": "spambuntu-boxes-migrate-plan.service", "import": "spambuntu-boxes-migrate.service"}
REPAIR = "spambuntu-boxes-repair.service"
BACKUP, UPDATE = "spambuntu-boxes-backup.service", "spambuntu-boxes-update.service"
BACKUP_LATE = 48 * 3600


class Refusal(Exception):
    """Ordre refusé (message destiné à l'administrateur). `reason` : refused, version ou node."""

    def __init__(self, message: str, reason: str = "refused"):
        super().__init__(message)
        self.reason, self.ident = reason, ""                # ident : ordre authentique que ce refus concerne


# --------------------------------------------------------------------------- outils des commandes

def _exact(given: dict, /, **kinds) -> None:
    """Les arguments attendus, du bon type, et aucun autre. Un type entre crochets est facultatif."""
    needed = {k: v for k, v in kinds.items() if not isinstance(v, list)}
    if set(needed) - set(given) or set(given) - set(kinds) or any(type(v) is not (kinds[k][0] if isinstance(kinds[k], list) else kinds[k]) for k, v in given.items()):
        raise Refusal("Demande mal formée")


def _read(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _start(unit: str, run) -> None:
    result = run(["systemctl", "start", "--no-block", unit])
    if result.returncode != 0:
        raise Refusal(f"Lancement impossible : {(result.stderr or '').strip()[:200] or unit}", "node")


@contextlib.contextmanager
def _held(path: Path, limit: float, busy: str):
    """Verrou partagé avec la console ou l'unité d'application, attendu sans dépasser `limit` : une fois la passerelle repartie, il serait trop tard
    pour appliquer. Le répertoire peut appartenir à la console : ni lien suivi, ni fichier de root laissé à sa place."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        fd, owner = os.open(path, os.O_RDONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600), os.stat(path.parent)
        os.fchown(fd, owner.st_uid, owner.st_gid)
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() > limit:
                    raise Refusal(busy, "node") from None
                time.sleep(0.1)
        yield
    finally:
        os.close(fd)


def _backup() -> dict:
    status = _read(boxes.STATE_DIR / "backup-status.json")
    last = status["last"] if isinstance(status.get("last"), dict) else None
    state = "failed" if status and not status.get("ok") else "never" if last is None else "late" if time.time() - last.get("at", 0) > BACKUP_LATE else "ok"
    return {"state": state, "at": status.get("at", 0), "message": status.get("message", ""), "last": last and {k: last.get(k, 0) for k in ("at", "size")}, "same_volume": status.get("same_volume") is True}


def _disk() -> dict | None:
    try:
        usage = shutil.disk_usage("/var/vmail")
    except OSError:
        return None
    return {"total": usage.total // 2**20, "free": usage.free // 2**20, "percent": round(100 * usage.used / max(usage.total, 1))}


# --------------------------------------------------------------------------- commandes

def _aimed(cfg: dict) -> list:
    """Boîtes de l'annuaire que visent des alias de la console : sans elles, la passerelle croirait la configuration incohérente."""
    own = {i["address"] for kind in ("accounts", "aliases") for i in cfg[kind]}
    return sorted({t for a in cfg["aliases"] for t in a["targets"]} - own)


def view(agent, args: dict) -> dict:
    import mobiles
    import spambuntu_health as health
    _exact(args)
    cfg, status, version = boxes.load_config(), _read(boxes.STATE_DIR / link.STATUS_NAME), HERE.parent / "VERSION"
    return {"config": boxes.public_view(cfg), "directory": _aimed(cfg), "version": version.read_text(encoding="utf-8").strip() if version.is_file() else "", "protocol": PROTOCOL,
            "services": [{"unit": u, "state": health.show(u).get("ActiveState", "")} for u in (*link.UNITS, *link.sharing_units())], "disk": _disk(), "backup": _backup(),
            "certificates": mobiles.untrusted_certificates(link.TLS_DIR, cfg["hostname"]) if cfg["hostname"] else [], "console": agent.console(),
            "link": {k: status.get(k) for k in ("state", "ok_at", "recipients", "approved", "waiting")}}


def edit(agent, args: dict) -> dict:
    """Une modification nommée, sous les mêmes verrous que la console locale et l'unité d'application : aucune n'efface l'autre."""
    _exact(args, name=str, args=dict)
    if args["name"] == "settings" and "gateway" in args["args"]:
        raise Refusal("La passerelle d'un nœud appairé ne se change qu'en rompant l'appairage")
    limit, user = time.monotonic() + PATIENCE, boxes.STATE_DIR / "user"
    busy = "La console de ce nœud est en train de modifier sa configuration : réessayez dans un instant"
    user.mkdir(parents=True, exist_ok=True)
    with _held(user / "console.lock", limit, busy):
        if _waiting(user):                                      # la demande locale porte toute la configuration : appliquée après, elle effacerait celle-ci
            _start(APPLY, agent.run)
            while _waiting(user):
                if time.monotonic() > limit:
                    raise Refusal("Une modification faite sur la console de ce nœud attend toujours d'être appliquée", "node")
                time.sleep(0.2)
        with _held(boxes.STATE_DIR / "apply.lock", limit, busy):
            cfg = copy.deepcopy(boxes.load_config())
            if args["name"] == "domain.delete" and any(i["address"].endswith(f"@{args['args'].get('name')}") for i in identity.load_effective(cfg=cfg)["accounts"]):
                raise Refusal(f"Des boîtes utilisent encore {str(args['args'].get('name'))[:80]}, dans la console ou dans l'annuaire : retirez-les d'abord")
            edits.apply_edit(cfg, args["name"], args["args"])
            new = boxes.validate(cfg)
            boxes.install(new, agent.applier, boxes.CONF_PATH)
    return {"config": boxes.public_view(new), "directory": _aimed(new)}


def _waiting(user: Path) -> bool:
    """Une demande de la console locale attend-elle ? Trop vieille, elle sera refusée : elle ne compte plus."""
    st = boxes.request_stat(user / boxes.REQUEST_NAME)
    return st is not None and time.time() - st.st_mtime < boxes.REQUEST_MAX_AGE


def mobile(agent, args: dict) -> dict:
    import mobiles
    _exact(args, address=str)
    cfg = identity.load_effective()                             # annuaire compris ; une boîte partagée n'a pas de connexion directe
    if mobiles.allowed_account(cfg, args["address"]) is None:
        raise Refusal("Un profil n'est délivré que pour un compte actif, sur un nœud dont le nom d'hôte est renseigné")
    token = mobiles.make_token(_read(WEBUI)["secret_key"], args["address"])
    return {"path": f"/mobile/{token}", "hostname": cfg["hostname"], "expires": int(time.time()) + mobiles.LINK_TTL}


def migration(agent, args: dict) -> dict:
    import spambuntu_boxes_migrate as migrate
    _exact(args, action=str)
    report, action = _read(boxes.STATE_DIR / migrate.STATUS_NAME), args["action"]
    if action != "show":
        if action not in MIGRATION:
            raise Refusal("Demande mal formée")
        if report.get("running"):
            raise Refusal("Une reprise est déjà en cours")
        _start(MIGRATION[action], agent.run)
        return {"action": action, "running": True}
    return {**report, **{k: v[:200] for k in ("accounts", "notes") if isinstance(v := report.get(k), list)}}


def backup(agent, args: dict) -> dict:
    _exact(args)
    _start(BACKUP, agent.run)
    return {"started": True}


def update(agent, args: dict) -> dict:
    _exact(args, now=bool, follow=[bool])
    path = link.LINK_DIR / "update.json"
    if "follow" in args:
        boxes.write_atomic(path, json.dumps({"follow": args["follow"]}), 0o600)
    if args["now"]:
        _start(UPDATE, agent.run)
    return {"started": args["now"], "follow": _read(path).get("follow") is True}


def console(agent, args: dict) -> dict:
    _exact(args, open=bool)
    link.set_console("open" if args["open"] else "closed")
    return {"console": agent.console()}


COMMANDS = {"view": view, "edit": edit, "mobile": mobile, "migration": migration, "backup": backup, "update": update, "console": console}


def described(order: dict) -> str:
    """Pour le journal d'audit de ce nœud : la commande et l'adresse ou le domaine concerné, rien d'autre."""
    args = order["args"]
    if order["command"] != "edit":
        return " ".join([order["command"], *(f"{k}={v}" for k, v in args.items() if isinstance(v, (bool, str)))])[:120]
    inner = args["args"] if isinstance(args.get("args"), dict) else {}
    return f"{str(args.get('name'))[:30]} {str(inner.get('address') or (inner.get('name') if str(args.get('name')).startswith('domain.') else '') or '')[:300]}".strip()


def sealed(ident: str, text: str) -> dict:
    """Réponse à l'ordre `ident`, signée par ce nœud."""
    certificate = ssl.PEM_cert_to_DER_cert((link.LINK_DIR / "node.crt").read_text(encoding="ascii"))
    return {"answer": text, "certificate": base64.b64encode(certificate).decode("ascii"),
            "signature": pki.sign_as(link.LINK_DIR / "node.key", SEAL + ident.encode("ascii", "replace") + b"\n" + text.encode("utf-8"))}


# --------------------------------------------------------------------------- agent

class Agent:
    def __init__(self, applier=None, run=boxes._run):
        self.applier, self.run = applier or boxes.Applier(confined=True), run
        self.stopping, self.busy = False, False                 # de simples drapeaux : un gestionnaire de signal ne doit prendre aucun verrou
        self.waits = collections.deque(maxlen=2)                # l'ordre a pu être signé juste avant la fin de l'attente précédente

    @staticmethod
    def console() -> str:
        return "closed" if (link.read_link() or {}).get("console") == "closed" else "open"

    def check(self, answer: dict) -> dict:
        """Ordre vérifié, son numéro retenu sur le disque. Lève Refusal."""
        text, signature = answer.get("order"), answer.get("signature")
        if not isinstance(text, str) or not text.isascii() or not isinstance(signature, str) or not pki.verify_text(link.LINK_DIR / "relay.pub", PREFIX + text.encode("ascii"), signature):
            raise Refusal("Cet ordre n'est pas signé par la clé reçue à l'appairage : il est refusé. Si la passerelle a été réinstallée, appairez de nouveau ce nœud")
        try:
            order = json.loads(text)
        except (ValueError, RecursionError):
            order = None
        try:
            return self.accept(order)
        except Refusal as exc:
            exc.ident = order["id"] if isinstance(order, dict) and isinstance(order.get("id"), str) else ""
            raise

    def accept(self, order) -> dict:
        """Ordre signé par la passerelle : est-il pour ce nœud, à temps, et nouveau ?"""
        if not isinstance(order, dict) or order.get("v") != 1 or set(order) != set(FIELDS) or any(type(order[k]) is not kind for k, kind in FIELDS.items()):
            raise Refusal("Cet ordre vient d'une autre version : mettez ce nœud à jour", "version")
        now, last = time.time(), self.serial()
        if order["node"] != pki.fingerprint((link.LINK_DIR / "node.crt").read_bytes()):
            raise Refusal("Cet ordre est destiné à un autre nœud")
        if order["serial"] <= last:
            raise Refusal("Cet ordre a déjà été reçu, il n'est pas exécuté une seconde fois. Rechargez la page pour voir s'il avait été fait", "node")
        if not order["issued"] - SKEW <= now <= order["expires"] + SKEW:
            raise Refusal(f"Cet ordre n'est plus valable : les horloges de la passerelle et de ce nœud ont {abs(int(now - order['issued'])) // 60} minutes d'écart, ou il a été retenu en route")
        if order["wait"] not in self.waits:
            raise Refusal("Cet ordre est arrivé trop tard : recommencez")
        boxes.write_atomic(link.LINK_DIR / "serial", str(order["serial"]), 0o600)
        fd = os.open(link.LINK_DIR, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)                                        # sans quoi une coupure de courant ferait revenir l'ancien numéro
        finally:
            os.close(fd)
        return order

    @staticmethod
    def serial() -> int:
        try:
            return int((link.LINK_DIR / "serial").read_text(encoding="ascii"))
        except FileNotFoundError:
            return 0
        except ValueError:
            raise Refusal("Le numéro du dernier ordre reçu est illisible : appairez de nouveau ce nœud", "node") from None

    def execute(self, order: dict) -> dict:
        """Réponse à un ordre vérifié. Ne lève rien."""
        if order["command"] != "console":                       # premier ordre valide : le canal marche, la console locale ne sert plus
            with contextlib.suppress(link.LinkError, OSError, subprocess.SubprocessError):
                link.set_console("closed", ("auto",))
        try:
            command = COMMANDS.get(order["command"])
            if command is None:
                raise Refusal("Ce nœud ne connaît pas cette commande : mettez-le à jour", "version")
            result = {"ok": True, "data": command(self, order["args"])}
        except Refusal as exc:
            result = {"ok": False, "reason": exc.reason, "error": str(exc)}
        except (boxes.BoxesError, link.LinkError) as exc:
            result = {"ok": False, "reason": "refused", "error": str(exc)}
        except Exception as exc:  # noqa: BLE001 - quelle que soit la cause, la passerelle l'affiche et l'agent continue
            result = {"ok": False, "reason": "node", "error": f"Erreur inattendue sur le nœud ({type(exc).__name__}) : {str(exc)[:300]}"}
        if not result["ok"]:
            result["error"] = result["error"].encode("utf-8", "replace").decode("utf-8")
        if order["command"] not in ("view", "mobile") and order["args"].get("action") != "show":
            link.audit("link.order", order, command=described(order), **({} if result["ok"] else {"refused": result["error"][:200]}))
        if len(json.dumps(json.dumps(result))) > MAX_RESULT - 4096:         # telle qu'elle part : un texte, sa signature et le certificat
            result = {"ok": False, "reason": "node", "error": ("La modification est faite, mais la" if result["ok"] and order["command"] == "edit" else "La") + " réponse est trop longue pour être transmise"}
        return result

    def answer(self, client, ident: str, result: dict, signed: bool = True) -> None:
        """Remet la réponse. Quelques essais, puis elle est perdue : l'ordre, lui, ne sera pas rejoué."""
        text = json.dumps(result, ensure_ascii=False)
        body = sealed(ident, text) if signed else {"answer": text}
        for pause in (1, 2, 4, 8, 15, 0):
            with contextlib.suppress(link.LinkError):
                code, _ = client.call("POST", f"/v1/result?id={ident}", body, 60)
                if code != 204:
                    print(f"réponse non prise par la passerelle (code {code}) : elle n'attendait plus", file=sys.stderr, flush=True)
                return
            if self.stopping:
                break
            time.sleep(pause)
        print("réponse perdue : passerelle injoignable", file=sys.stderr, flush=True)

    def repair(self) -> None:
        """Termine une application coupée net, d'où qu'elle vienne : cet agent est le seul programme du nœud qui repart toujours."""
        if boxes.unfinished(boxes.CONF_PATH).is_file():
            confined = getattr(self.applier, "confined", False)
            with contextlib.suppress(Refusal), _held(boxes.STATE_DIR / "apply.lock", time.monotonic(), ""):         # verrou pris : elle est en cours, pas coupée
                if not confined and boxes.repair(self.applier, boxes.CONF_PATH):
                    print("application coupée en route : terminée", flush=True)
            if confined and boxes.unfinished(boxes.CONF_PATH).is_file():        # hors du verrou, que l'unité prend à son tour
                if self.run(["systemctl", "start", REPAIR]).returncode != 0:
                    raise boxes.BoxesError(f"Application coupée en route, impossible à terminer : voir « journalctl -u {REPAIR} »")

    def turn(self) -> bool:
        """Une attente, et l'ordre s'il en vient un. Faux si le nœud n'est pas appairé. LinkError si la passerelle ne répond pas ou refuse."""
        paired = link.read_link()
        if paired is None:
            return False
        client, start = link.client_of(paired), time.monotonic()
        self.waits.append(secrets.token_hex(16))
        code, answer = client.call("POST", "/v1/wait", {"wait": self.waits[-1], "protocol": PROTOCOL}, 45)
        if code in (401, 403):                                  # appairage rompu par la passerelle : ce nœud redevient seul maître chez lui
            with contextlib.suppress(link.LinkError, OSError, subprocess.SubprocessError):
                link.set_console("auto", ("closed",))
            raise link.Refused(link.said(answer, code))
        if code == 204:
            return True
        ident = answer.get("id")
        if code != 200 or not isinstance(ident, str) or not ident.isalnum() or len(ident) > 64:
            raise link.LinkError(link.said(answer, code))
        if time.monotonic() - start > WAIT:
            raise link.LinkError("Ordre transmis trop lentement : ignoré")
        self.busy = True
        try:
            try:
                order = self.check(answer)
            except Refusal as exc:                          # signé seulement pour l'ordre refusé lui-même : ce refus-là est définitif
                self.answer(client, ident, {"ok": False, "reason": exc.reason, "error": str(exc)}, signed=exc.ident == ident)
                raise link.LinkError(f"ordre refusé : {exc}") from None
            print(f"ordre {order['serial']} : {order['command']} ({order['actor']})", flush=True)
            self.answer(client, order["id"], self.execute(order))
        finally:
            self.busy = False
        return True

    def terminate(self, *_) -> None:
        """Arrêt demandé : un ordre en cours se termine d'abord, une application interrompue laisserait des services à moitié réglés."""
        self.stopping = True
        if not self.busy:
            raise SystemExit(0)

    def loop(self) -> int:
        pause, said = 0, ""
        while not self.stopping:
            try:
                self.repair()
                pause, said = (0 if self.turn() else UNPAIRED), ""
            except (link.LinkError, boxes.BoxesError, pki.PkiError, OSError, ValueError, subprocess.SubprocessError) as exc:          # de 1 à 30 secondes : la passerelle redémarre, ou l'appairage est rompu
                pause = min(SLOW, max(1, 2 * pause))
                if str(exc) != said:
                    said = str(exc)
                    print(said, file=sys.stderr, flush=True)
            time.sleep(pause)
        return 0


def main() -> int:
    if os.geteuid() != 0:
        print("Erreur : ce programme doit être exécuté en root", file=sys.stderr)
        return 1
    os.umask(0o022)
    agent = Agent()
    signal.signal(signal.SIGTERM, agent.terminate)
    return agent.loop()


if __name__ == "__main__":
    sys.exit(main())
