"""Met un worker du sandbox (`Node`) ou un nœud Boîtes (`Boxes`) à la version de sa passerelle : `spambuntu-update node`, root, toutes les
deux minutes.

C'est la passerelle qui transmet le code. Son service, exposé au réseau, n'a qu'une copie préparée et signée par root
(`spambuntu-update relay`) ; la clé publique est reçue à l'appairage. Ici, dans l'ordre : signature de la déclaration, puis taille, puis
somme de l'archive, puis extraction contrôlée. L'installation est celle de la passerelle (install_tree) : hooks, bascule, contrôle de santé,
retour arrière.

Qui décide. Un worker suit la passerelle, si elle le lui dit. Un nœud Boîtes attend qu'on le lui demande (`--now`), parce qu'une mise à jour
ferme les sessions du webmail ; il suit de lui-même si `link/update.json` contient {"follow": true}. Il en va de même quand la passerelle
revient à une version plus ancienne.

Contrôle de santé. Le programme qui installe est encore l'ANCIENNE version : il sert de témoin. Il interroge lui-même la passerelle, qui
lui dit quelle version elle voit de cette machine.
  * la passerelle répond au témoin et voit la nouvelle version au travail : gagné ;
  * elle répond au témoin mais pas à la nouvelle version : celle-ci est en cause, retour arrière ;
  * elle ne répond pas au témoin non plus : coupure, ou passerelle elle-même en cours de mise à jour. Ce n'est pas la faute de la
    nouvelle version : elle reste, si ses services tournent, et le contrôle est repris au retour de la passerelle (`confirm`).
"""
from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, replace
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "sandbox")]             # exécuté avec python3 -I
import spambuntu_sandbox_worker as client  # noqa: E402
import spambuntu_update as upd  # noqa: E402

MAX_BYTES = 256 * 1024 * 1024               # une version pèse quelques Mo
SELF = "updater/spambuntu_update_node.py"
BACKOFF = (300, 900, 3600, 6 * 3600, 24 * 3600)      # secondes avant de retenter une version qui a échoué
DRAIN_MIN, DRAIN_MAX = 25, 900              # une demande de travail déjà partie peut encore rapporter une analyse pendant 20 s
STEP, STARTING, PATIENCE, SILENCE = 5, 60, 120, 600
REQUEST = 1800                              # une demande qui n'a pas encore pu être suivie (passerelle muette ou occupée) vaut une demi-heure
LOCK_WAIT = 60                              # au-delà, c'est une installation qui est en cours : la demande n'a plus d'objet
ANNOUNCE_EVERY, ANNOUNCE_WAIT = 15, 60      # nœud Boîtes : annonces demandées pendant une mise à jour ; attente de la première
UNREACHABLE = 3                             # code de sortie de « --probe » : la passerelle ne répond pas


@dataclass
class Offer:
    """Version de la passerelle, déclaration vérifiée, et ce que la passerelle sait de cette machine."""
    version: str
    sha256: str
    size: int
    serial: int
    install: bool
    requested: int
    worker: dict


class Untrusted(upd.UpdateError):
    """Déclaration refusée. `version` : celle qu'elle prétend annoncer, pour l'affichage seulement."""

    def __init__(self, message: str, version: str = ""):
        super().__init__(message)
        self.version = version


class Changed(client.WorkerError):
    """La version proposée n'est plus celle de la passerelle : rien n'a changé ici, le passage suivant verra."""


def _integer(value, low: int = 0, high: int = 1 << 40) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"entier attendu : {str(value)[:40]}")
    return value


class Node:
    """Worker du sandbox, et ce qui est commun aux deux rôles."""
    ME, FOLDER, CONF = "ce worker", "sandbox", "worker.json"
    CA, CERT, KEY, SERVER = "gateway-ca.crt", "worker.crt", "worker.key", client.SERVER_NAME
    UNITS = ("spambuntu-sandbox-vmm.service", "spambuntu-sandbox-worker.service")
    NEEDS = (SELF,)                                                 # sans quoi une version ne saurait plus en recevoir d'autre
    FRESH = 90                                                      # âge du dernier contact qui prouve que cette machine travaille

    def __init__(self, cfg: upd.Config, gateway: client.Gateway | None = None, sleep=time.sleep):
        self.cfg, self.sleep = cfg, sleep
        self.folder = cfg.config_dir / self.FOLDER
        self.key, self.path = self.folder / "relay.pub", cfg.state_dir / "node.json"
        self.state = {"state": "", "version": "", "message": "", "at": 0, "sha256": "", "failures": 0, "next": 0, "asked": 0, "unconfirmed": "", "doubts": 0,
                      "serial": 0, "pairing": "", "wanted": 0, "expects": [],
                      **(upd.read_json(self.path, None) or {})}
        if gateway is None:
            conf = json.loads((self.folder / self.CONF).read_text(encoding="utf-8"))
            gateway = client.Gateway(self.address(conf), int(conf["port"]), *(self.folder / name for name in (self.CA, self.CERT, self.KEY)), name=self.SERVER)
        self.gateway = gateway
        self.pairing = hashlib.sha256((self.folder / self.CERT).read_bytes()).hexdigest()          # nouveau à chaque appairage

    def save(self, **changes) -> None:
        """État lu par le service qui l'annonce à la passerelle. La date ne change qu'avec ce qui est affiché."""
        new = {**self.state, **changes}
        shown = any(new[k] != self.state[k] for k in ("state", "version", "message"))
        if shown:
            new["at"] = int(time.time())
        if new != self.state:
            self.state = new
            upd.write_json_atomic(self.path, new)
        if shown:
            self.announce()

    # ------------------------------------------------------------------ ce qui dépend du rôle (voir Boxes)

    def address(self, conf: dict) -> str:
        return conf["address"]

    def announce(self) -> None:
        """Fait transmettre l'état tout de suite. Le service du worker, qui tourne sans cesse, n'en a pas besoin."""

    def follows(self) -> bool:
        """Prend-il de lui-même la version de la passerelle ? Pour un worker, c'est elle qui le dit (`Offer.install`)."""
        return True

    def wanted(self) -> bool:
        """Une demande faite sur cette machine attend-elle d'être suivie ?"""
        return False

    def occupied(self) -> str:
        """Travail à ne pas interrompre, qui remet la mise à jour à plus tard."""
        return ""

    def expected(self, seen: dict) -> list:
        """Ce qui marche avant la mise à jour, donc devra marcher après."""
        return ["engine"] if seen["worker"]["engine"] else []

    def trouble(self, version: str) -> tuple:
        """(ce qui ne marche pas sur cette machine, vu d'ici ; secondes laissées pour que cela s'arrange). Motif vide si tout va bien."""
        stopped = self.stopped(self.UNITS)
        return (f"{stopped[0]} ne démarre pas en version {upd.version_label(version)}" if stopped else ""), STARTING

    def at_work(self, told: dict, version: str, since: float) -> bool:
        """La passerelle voit-elle cette machine au travail, dans cette version, depuis moins de `since` secondes ?"""
        return told["version"] == version and 0 <= told["age"] <= since and bool(told["engine"] or "engine" not in self.state["expects"])

    def blame(self, told: dict, version: str) -> str:
        return ("Aucun moteur d'analyse ne démarre avec cette version" if told["version"] == version and not told["engine"] and "engine" in self.state["expects"] else
                f"La passerelle répond, mais n'a aucun contact avec {self.ME} en version {upd.version_label(version)}")

    # ------------------------------------------------------------------ dialogue avec la passerelle

    def look(self) -> dict | None:
        """Réponse brute de la passerelle, ou None si elle n'a pas de version à transmettre. WorkerError si elle est injoignable."""
        code, content = self.gateway.request("GET", "/v1/update", timeout=30, limit=1 << 16)
        if code in (204, 404):                          # 404 : passerelle d'une version qui ne connaît pas cette demande
            return None
        try:
            data = json.loads(content)
            told = data["worker"]
            data["worker"] = {"version": str(told["version"]), "engine": str(told["engine"]), "busy": _integer(told["busy"]), "age": _integer(told["age"], -1)}
            if code != 200:
                raise ValueError(code)
            return data
        except (ValueError, KeyError, TypeError, RecursionError):
            raise client.WorkerError("Réponse illisible de la passerelle") from None

    def ask(self) -> Offer | None:
        data = self.look()
        if data is None:
            return None
        text, claimed = str(data.get("statement", "")), ""
        if found := re.search(r'"version":"([0-9A-Za-z.+-]{1,60})"', text):
            claimed = found.group(1)
        if not self.key.is_file():
            raise Untrusted(f"C{self.ME[1:]} n'a pas la clé qui signe les versions de la passerelle : appairez-le de nouveau", claimed)
        try:
            with tempfile.TemporaryDirectory(prefix="spambuntu-node-") as work:
                statement, signature = Path(work, "s"), Path(work, "s.sig")
                statement.write_bytes(text.encode("utf-8"))
                signature.write_bytes(base64.b64decode(str(data.get("signature", "")), validate=True))
                upd.verify_signature(replace(self.cfg, pubkey=self.key), statement, signature)
        except (upd.UpdateError, ValueError):
            raise Untrusted(f"La version annoncée n'est pas signée par la clé reçue à l'appairage : elle est refusée. Si la passerelle a été réinstallée, appairez {self.ME} de nouveau", claimed) from None
        try:
            said = json.loads(text)
            if said["format"] != 1 or not re.fullmatch(r"[0-9A-Za-z.+-]{1,60}", said["version"]) or not re.fullmatch(r"[0-9a-f]{64}", said["sha256"]):
                raise ValueError
            upd.version_key(said["version"])
            offer = Offer(said["version"], said["sha256"], _integer(said["size"], 1, MAX_BYTES), _integer(said.get("serial", 0)), data.get("install") is True, _integer(data.get("requested", 0)), data["worker"])
        except (ValueError, KeyError, TypeError):
            raise Untrusted("Déclaration de version illisible : cette passerelle est trop récente ou trop ancienne", claimed) from None
        if self.state["pairing"] == self.pairing and offer.serial < self.state["serial"]:           # la passerelle peut revenir en arrière, pas être imitée
            raise Untrusted(f"La passerelle présente une déclaration plus ancienne que la dernière reçue : elle est refusée. Si la passerelle a été réinstallée, appairez {self.ME} de nouveau", claimed)
        return offer

    # ------------------------------------------------------------------ passage périodique

    def run(self, now: bool = False) -> int:
        current = upd.current_version(self.cfg)
        tried, cut = self.state["version"], (upd.read_status(self.cfg) or {}).get("incomplete")
        if self.state["state"] == "updating" and (tried == current or cut):       # machine arrêtée après la bascule : hooks peut-être incomplets
            # Avant de demander quoi que ce soit : c'est peut-être cette installation incomplète qui empêche de joindre la passerelle.
            return self.go_back(tried, f"L'installation de la version {upd.version_label(tried)} a été interrompue", None if tried == current else upd.current_dir(self.cfg))
        try:
            offer = self.ask()
        except Untrusted as exc:
            self.save(state="failed", version=exc.version, message=str(exc), wanted=0)
            print(str(exc), file=sys.stderr)
            return 1
        if offer is None:
            return 0
        self.save(serial=offer.serial, pairing=self.pairing)
        if self.state["unconfirmed"] == current:
            return self.confirm(offer, current)
        if offer.version == current:
            self.save(state="current", version=current, message=self.state["message"] if self.state["state"] == "current" else "", failures=0, next=0, wanted=0)
            return 0
        tried, asked = self.state["failures"] if self.state["sha256"] == offer.sha256 else 0, now or self.wanted()
        if not offer.install or not (asked or self.follows()):
            if not tried or self.wanted():
                self.save(state="pending", version=offer.version, message="La passerelle est en train de changer de version : la mise à jour suivra" if self.wanted() else "")
            return 0
        if tried and not asked and time.time() < self.state["next"] and offer.requested <= self.state["asked"]:
            return 0
        if reason := self.occupied():
            self.save(state="pending", version=offer.version, message=f"{reason} : la mise à jour attend sa fin", wanted=int(time.time()) if self.wanted() else 0)
            return 0
        return self.update(offer, current, tried)

    def update(self, offer: Offer, current: str, tried: int) -> int:
        p = upd.Progress(self.cfg, "node", current, offer.version)
        self.save(sha256=offer.sha256, failures=tried, asked=offer.requested, unconfirmed="", doubts=0)
        try:
            upd.check_space(self.cfg, offer.size)
            with upd.workspace(self.cfg, offer.version) as (work, staging):
                top = self.fetch(p, offer, work, staging)
                self.drain(p, offer)
                self.save(state="updating", version=offer.version, message="Installation en cours")
                upd.install_tree(self.cfg, p, top, offer.version, healthy=self.healthy, older=upd.version_key(offer.version) < upd.version_key(current))
        except client.WorkerError as exc:                 # coupure avant l'installation : rien n'a changé, ce n'est pas un échec de cette version
            p.finish("failed", str(exc))
            self.save(state="pending", version=offer.version, message=f"{exc}. Nouvel essai dans quelques minutes")
            return 0
        except Exception as exc:  # noqa: BLE001 - quelle que soit la cause, elle est annoncée et cette version n'est pas retentée en boucle
            p.finish("rolled_back" if isinstance(exc, upd.RolledBack) else "failed", upd.explain(exc))
            self.failed(offer.version, upd.explain(exc))
            return 1
        doubt = self.state["unconfirmed"]
        message = f"Passé de la version {upd.version_label(current)} à la version {upd.version_label(offer.version)}" + (" ; contrôle à finir, la passerelle ne répondait pas" if doubt else "")
        p.finish("success", message)
        self.save(state="current", version=offer.version, message=message, failures=0, next=0, wanted=0)
        return 0

    def failed(self, version: str, message: str) -> None:
        failures = self.state["failures"] + 1
        self.save(state="failed", version=version, message=message[:600], failures=failures, next=int(time.time()) + BACKOFF[min(failures, len(BACKOFF)) - 1], unconfirmed="", doubts=0, wanted=0)

    def fetch(self, p: upd.Progress, offer: Offer, work: Path, staging: Path) -> Path:
        """Archive reçue, vérifiée et extraite. WorkerError : coupure ; UpdateError : contenu refusé."""
        p.step("download", 8, f"Téléchargement de la version {upd.version_label(offer.version)} depuis la passerelle…")
        bundle = work / "version.tar.gz"
        try:
            with open(bundle, "wb") as out:
                self.gateway.receive(f"/v1/update/bundle?sha256={offer.sha256}", out, offer.size)
        except ValueError as exc:
            raise upd.UpdateError(f"L'archive envoyée par la passerelle n'est pas celle qui est signée ({exc})") from None
        p.step("verify", 62, "Contrôle de l'archive…")
        with open(bundle, "rb") as fh:
            if hashlib.file_digest(fh, "sha256").hexdigest() != offer.sha256:
                raise upd.UpdateError("L'archive envoyée par la passerelle n'est pas celle qui est signée (somme de contrôle différente)")
        p.log("Signature de la passerelle et somme de contrôle valides")
        p.step("extract", 68, "Extraction de l'archive…")
        upd.safe_extract(bundle, staging)
        top = staging / f"spambuntu-{offer.version}"
        if not all((top / name).is_file() for name in self.NEEDS):
            raise upd.UpdateError(f"La version {upd.version_label(offer.version)} ne sait pas suivre celle de la passerelle : {self.ME} garde la sienne pour ne pas rester bloqué")
        for name in upd.REQUIRED:
            if not (top / name).is_file():
                raise upd.UpdateError(f"Fichier attendu absent de l'archive : {name}")
        return top

    def look_again(self, offer: Offer) -> dict:
        """Nouvel échange, juste avant d'installer : cette version est-elle toujours celle de la passerelle ?"""
        seen = self.look()
        if seen is None or f'"sha256":"{offer.sha256}"' not in str(seen.get("statement")) or seen.get("install") is not True:
            raise Changed("La passerelle a changé d'avis pendant la préparation")
        return seen

    def drain(self, p: upd.Progress, offer: Offer) -> None:
        """Le service du worker, prévenu par l'état « updating », ne prend plus de travail ; attend la fin de l'analyse en cours. Se termine
        toujours par un échange réussi : on n'installe rien sans passerelle, le contrôle de santé n'aurait pas de témoin."""
        p.step("drain", 70, "Plus de nouvelle analyse ; attente de la fin de celle en cours s'il y en a une…")
        self.save(state="updating", version=offer.version, message="Ne prend plus d'analyse, puis s'installe")
        start = time.monotonic()
        while True:
            try:
                seen, reachable = self.look_again(offer), True
            except (client.Refused, Changed):
                raise
            except client.WorkerError:
                seen, reachable = None, False
            waited = time.monotonic() - start
            if reachable and seen["worker"]["busy"]:
                self.save(message="Attend la fin de l'analyse en cours")
            if reachable and (seen["worker"]["busy"] == 0 and waited >= DRAIN_MIN or waited >= DRAIN_MAX):
                self.save(expects=self.expected(seen))
                if seen["worker"]["busy"]:
                    p.log("Une analyse dure depuis plus de 15 minutes : elle est interrompue, la passerelle la confiera de nouveau à un worker")
                return
            if waited >= DRAIN_MAX:
                raise client.WorkerError("La passerelle ne répond plus : mise à jour remise à plus tard")
            self.sleep(STEP)

    # ------------------------------------------------------------------ contrôle de santé

    def stopped(self, units) -> list:
        """Unités qui ne tournent pas."""
        out = []
        for unit in units:
            try:
                r = subprocess.run([*self.cfg.systemctl, "is-active", "--quiet", unit], capture_output=True, timeout=30)
                if r.returncode:
                    out.append(unit)
            except (OSError, subprocess.TimeoutExpired):
                out.append(unit)
        return out

    def probe_new(self) -> int:
        """La version en place sait-elle encore demander une mise à jour ? Sinon, plus rien ne pourrait la corriger sans intervention."""
        try:
            r = subprocess.run([sys.executable, "-I", str(self.cfg.current_link / "updater/spambuntu_update.py"), "node", "--probe"], capture_output=True, text=True, timeout=90)
        except (OSError, subprocess.TimeoutExpired):
            return 1
        return r.returncode

    def healthy(self, cfg: upd.Config, p: upd.Progress, version: str) -> None:
        start = last = time.monotonic()
        answered = 0.0                                              # temps pendant lequel la passerelle répondait au témoin sans voir la nouvelle version
        self.save(unconfirmed="")
        self.announce()
        announced = start
        while True:
            trouble, allowed = self.trouble(version)
            if time.monotonic() - announced > ANNOUNCE_EVERY:
                self.announce()
                announced = time.monotonic()
            try:
                seen = self.look()
            except client.WorkerError:
                seen = None
            now = time.monotonic()
            if trouble and now - start > allowed:
                raise upd.UpdateError(trouble)
            if seen is None:
                if now - start > SILENCE and not trouble:
                    if self.probe_new() not in (0, UNREACHABLE):
                        raise upd.UpdateError(f"La version {upd.version_label(version)} ne sait plus demander de mise à jour")
                    p.log("La passerelle ne répond pas : les services tournent, le contrôle sera fini à son retour")
                    self.save(unconfirmed=version)
                    return
            elif not trouble:                                       # sinon, c'est ce trouble qui sera dit, pas le silence qu'il explique
                told = seen["worker"]
                if self.at_work(told, version, now - start + STEP):
                    code = self.probe_new()
                    if code == 0:
                        p.log(f"La passerelle voit {self.ME} au travail en version {upd.version_label(version)}")
                        return
                    if code != UNREACHABLE:
                        raise upd.UpdateError(f"La version {upd.version_label(version)} ne sait plus demander de mise à jour")
                answered += now - last
                if answered > PATIENCE:
                    raise upd.UpdateError(self.blame(told, version))
            last = now
            self.sleep(STEP)

    def confirm(self, offer: Offer, current: str) -> int:
        """Fin d'un contrôle de santé fait sans la passerelle : elle est de retour, voit-elle cette machine ?"""
        if self.at_work(offer.worker, current, self.FRESH):
            self.save(state="current", version=current, message=f"Version {upd.version_label(current)} confirmée par la passerelle", unconfirmed="", doubts=0)
            return 0
        self.save(doubts=self.state["doubts"] + 1)
        self.announce()
        if self.state["doubts"] < 3:
            return 0
        return self.go_back(current, f"La passerelle est revenue, mais n'a aucun contact avec {self.ME} en version {upd.version_label(current)}")

    def go_back(self, current: str, message: str, back_in_place: Path | None = None) -> int:
        """Quitte la version `current`. `back_in_place` : version où le lien est déjà revenu, dont il reste à remettre les fichiers système."""
        previous = back_in_place or upd.previous_dir(self.cfg)
        if not previous:
            self.failed(current, message)
            return 1
        back = (previous / "VERSION").read_text(encoding="utf-8").strip()
        self.save(state="updating", version=current, message="Retour à la version précédente")         # coupé en route, il sera repris (voir run)
        p = upd.Progress(self.cfg, "node", current, back)
        try:
            upd.rollback_to(self.cfg, p, previous, None, failed_dir=None if back_in_place else upd.current_dir(self.cfg), healthy=self.healthy)
            p.finish("rolled_back", f"{message}. Retour automatique à la version {upd.version_label(back)}.")
            self.failed(current, f"{message}. Retour automatique à la version {upd.version_label(back)}.")
        except Exception as exc:  # noqa: BLE001
            p.finish("failed", f"{message} ; échec du retour arrière : {upd.explain(exc)}")
            self.failed(current, f"{message} ; échec du retour arrière : {upd.explain(exc)}")
        return 1


# --------------------------------------------------------------------------- nœud Boîtes

class Boxes(Node):
    """Nœud Boîtes : console et services de messagerie au lieu d'un moteur d'analyse, annonces espacées de cinq minutes, et un administrateur
    qui choisit le moment."""
    ME, FOLDER, CONF = "ce nœud", "link", "link.json"
    CERT, KEY, SERVER = "node.crt", "node.key", "passerelle.boites.spambuntu.internal"
    UNITS = ("dovecot.service", "postfix.service", "sogo.service", "nginx.service", "postgresql.service", "spambuntu-boxes-cache.service", "spambuntu-webui.service",
             "spambuntu-boxes-agent.service")
    ANNOUNCE = "spambuntu-boxes-link.service"
    NEEDS = (SELF, "systemd/spambuntu-boxes-update.service", "boxes/spambuntu_boxes_link.py")
    FRESH = 400
    LOCKS = {"migration.lock": "Une reprise de messages est en cours", "backup.lock": "Une sauvegarde ou une restauration est en cours"}

    def address(self, conf: dict) -> str:
        return conf["gateway"]

    def announce(self) -> None:
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            subprocess.run([*self.cfg.systemctl, "start", "--no-block", self.ANNOUNCE], capture_output=True, timeout=30)

    def follows(self) -> bool:
        choice = upd.read_json(self.folder / "update.json", None)
        return isinstance(choice, dict) and choice.get("follow") is True

    def wanted(self) -> bool:
        return 0 <= time.time() - self.state["wanted"] < REQUEST

    def occupied(self) -> str:
        for name, reason in self.LOCKS.items():
            with contextlib.suppress(FileNotFoundError), open(self.cfg.state_dir.parent / "boxes" / name, "rb") as fh:
                try:
                    fcntl.flock(fh, fcntl.LOCK_SH | fcntl.LOCK_NB)       # rendu à la fermeture
                except BlockingIOError:
                    return reason
        return ""

    def run(self, now: bool = False) -> int:
        """Une demande est retenue : si la passerelle est muette, occupée, ou si une sauvegarde est en cours, le prochain passage la suivra."""
        if now:
            self.save(wanted=int(time.time()))
        return super().run()

    def drain(self, p: upd.Progress, offer: Offer) -> None:
        """Les annonces de ce nœud arrivent-elles à la passerelle ? Si oui, il faudra que la nouvelle version en fasse autant. Sinon, la mise à
        jour a lieu quand même : c'est peut-être elle qui réparera la liaison."""
        p.step("drain", 70, "Contrôle de la liaison avec la passerelle…")
        self.save(state="updating", version=offer.version, message="Contrôle de la liaison avant l'installation")
        current, start = upd.current_version(self.cfg), time.monotonic()
        while True:
            if reason := self.occupied():
                raise client.WorkerError(reason)
            seen, waited = self.look_again(offer), time.monotonic() - start
            told = seen["worker"]
            heard = told["version"] == current and 0 <= told["age"] <= waited + STEP
            if heard or waited >= ANNOUNCE_WAIT:
                break
            self.sleep(STEP)
        if not heard:
            p.log("La passerelle ne reçoit pas les annonces de ce nœud : le contrôle de santé se passera d'elles")
        stopped = self.stopped(self.UNITS)
        self.save(expects=[u for u in self.UNITS if u not in stopped] + (["announce"] if heard else []))

    def trouble(self, version: str) -> tuple:
        """Services de messagerie, puis console : ceux qui marchaient avant doivent marcher après. Les premiers sont déjà relancés quand ce contrôle
        commence ; la console vient de l'être, et peut mettre plus longtemps sur une petite machine."""
        stopped = self.stopped([u for u in self.UNITS if u in self.state["expects"]])
        if stopped:
            return f"{stopped[0]} ne démarre pas en version {upd.version_label(version)}", STARTING
        url = self.cfg.resolve_health_url()
        error = upd.console_error(url, version) if url else ""
        return (f"La console de ce nœud ne répond pas en version {upd.version_label(version)} ({error})" if error else ""), 3 * STARTING

    def at_work(self, told: dict, version: str, since: float) -> bool:
        return "announce" not in self.state["expects"] or told["version"] == version and 0 <= told["age"] <= since

    def blame(self, told: dict, version: str) -> str:
        return f"La passerelle répond, mais ne reçoit plus les annonces de ce nœud en version {upd.version_label(version)}"


# --------------------------------------------------------------------------- commandes

ROLES = {"sandbox": Node, "boxes": Boxes}


def paired(cfg: upd.Config):
    """Classe qui met cette machine à jour, ou None si elle n'est pas appairée à une passerelle."""
    try:
        kind = ROLES.get((cfg.config_dir / "role").read_text(encoding="ascii").strip())
    except (OSError, UnicodeDecodeError):
        return None
    return kind if kind and (cfg.config_dir / kind.FOLDER / kind.CONF).is_file() else None


def run(cfg: upd.Config, now: bool = False) -> int:
    kind = paired(cfg)
    if not kind:
        raise upd.UpdateError("Cette machine n'est ni un worker, ni un nœud Boîtes appairé à une passerelle")
    start = time.monotonic()
    while True:
        try:
            lock = upd.acquire_lock(cfg)
            break
        except upd.UpdateError as exc:
            if not now or time.monotonic() - start > LOCK_WAIT:
                print(exc)
                return 0
            time.sleep(1)                                           # demande arrivée pendant un passage de la minuterie : quelques secondes
    try:
        return kind(cfg).run(now)
    except (client.WorkerError, OSError, ValueError, KeyError) as exc:          # passerelle muette, certificat révoqué : le prochain passage réessaie
        print(f"Pas de mise à jour possible pour l'instant : {exc}", file=sys.stderr)
        return 0
    finally:
        lock.close()


def probe(cfg: upd.Config) -> int:
    try:
        (paired(cfg) or Node)(cfg).ask()
        return 0
    except client.WorkerError as exc:
        print(exc, file=sys.stderr)
        return UNREACHABLE
    except Exception as exc:  # noqa: BLE001
        print(upd.explain(exc), file=sys.stderr)
        return 1
