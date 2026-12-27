#!/usr/bin/env python3
"""Journal d'audit de la console : qui a fait quoi, quand, depuis où. En ajout seul et chaîné.

  spambuntu-audit append < JSON     ajoute un événement {"event", "actor", "ip", "detail"}
  spambuntu-audit list < JSON       événements filtrés, du plus récent au plus ancien
  spambuntu-audit verify            contrôle toute la chaîne
  spambuntu-audit prune --months N  supprime les fichiers plus vieux que N mois (tâche quotidienne)

Exécuté en root : la console (compte « spambuntu ») peut seulement ajouter un événement ou les lire, jamais modifier
le passé. Un fichier par mois, une ligne JSON par événement :
  n (numéro), t (secondes), event, actor, ip, detail, prev (empreinte précédente), hash (empreinte de cette ligne)
L'empreinte est un HMAC-SHA256 dont la clé n'est lisible que par root : une ligne modifiée, retirée ou insérée rompt la
chaîne, et head.json (dernier numéro, premier numéro conservé, eux aussi signés) révèle une fin ou un début coupés.
Limite : un attaquant devenu root peut recalculer la chaîne. L'export SIEM garde alors une copie hors de l'appliance.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import time
from pathlib import Path

DIRECTORY = Path("/var/lib/spambuntu/audit")
KEY_PATH = Path("/etc/spambuntu/secrets/audit.key")
MAX_INPUT = 64 * 1024
MAX_LIST = 5000
FILE_RE = re.compile(r"\d{4}-\d{2}\.jsonl")
EVENT_RE = re.compile(r"[a-z][a-z0-9_]{1,20}\.[a-z][a-z0-9_]{1,30}")
ACTOR_RE = re.compile(r"[A-Za-z0-9@._+-]{1,120}")
SECRET_KEY_RE = re.compile(r"passw|secret|token|passphrase|private|recovery", re.I)
ZERO = "0" * 64

# Libellés affichés par la console. Un événement inconnu s'affiche par son identifiant.
LABELS = {
    "login.ok": "Connexion", "login.fail": "Échec de connexion", "login.blocked": "Connexion bloquée après trop d'échecs",
    "login.refused": "Connexion refusée", "login.totp_fail": "Code de double authentification refusé",
    "login.recovery": "Connexion avec un code de secours", "login.logout": "Déconnexion",
    "session.close": "Session fermée à distance", "access.denied": "Action refusée (droit insuffisant)",
    "access.network": "Accès refusé (réseau non autorisé)",
    "account.create": "Compte créé", "account.update": "Compte modifié", "account.disable": "Compte désactivé",
    "account.enable": "Compte réactivé", "account.delete": "Compte supprimé", "account.password": "Mot de passe changé",
    "account.reset": "Mot de passe réinitialisé", "account.totp_on": "Double authentification activée",
    "account.totp_off": "Double authentification retirée", "account.recovery": "Codes de secours renouvelés",
    "account.imported": "Compte repris de la configuration existante", "account.rescue": "Compte réparé en ligne de commande",
    "role.save": "Rôle enregistré", "role.delete": "Rôle supprimé", "policy.update": "Règles d'accès modifiées",
    "token.create": "Jeton d'API créé", "token.delete": "Jeton d'API révoqué",
    "config.update": "Réglages modifiés", "boxes.migration": "Migration grommunio lancée", "boxes.imap": "Migration IMAP ou fichiers : action", "boxes.backup": "Sauvegarde du nœud : action", "boxes.sharing": "Partage modifié", "boxes.holder": "Titulaire d'une adresse déjà utilisée", "ai.iban_decide": "IBAN vérifié ou refusé", "ai.senders_clear": "Base des expéditeurs effacée", "quarantine.release": "Message libéré", "quarantine.delete": "Message supprimé",
    "console.action": "Action dans la console", "service.start": "Tâche système lancée", "service.restart": "Service redémarré",
    "queue.flush": "File d'attente relancée", "queue.retry": "Messages en attente relancés", "queue.hold": "Messages en attente retenus",
    "queue.release": "Messages en attente relâchés", "queue.delete": "Messages en attente supprimés",
    "system.reboot": "Redémarrage de la machine", "system.poweroff": "Arrêt de la machine", "system.diagnostic": "Diagnostic créé",
    "system.update": "Mise à jour lancée", "system.update_source": "Source des mises à jour modifiée", "system.rollback": "Retour à la version précédente lancé",
    "network.try": "Réglage du réseau mis à l'essai", "network.confirm": "Réglage du réseau gardé", "network.abandon": "Retour à l'ancien réseau demandé", "network.revert": "Ancien réglage du réseau remis",
    "backup.create": "Sauvegarde créée", "backup.download": "Sauvegarde téléchargée", "backup.open": "Sauvegarde ouverte",
    "backup.open_fail": "Sauvegarde illisible", "backup.restore": "Sauvegarde restaurée", "backup.delete": "Sauvegarde supprimée",
    "node.code": "Code d'appairage créé (nœud Boîtes)", "node.paired": "Nœud Boîtes appairé", "node.refused": "Appairage d'un nœud Boîtes refusé",
    "node.approve": "Domaines accordés à un nœud Boîtes", "node.domains": "Domaines dirigés vers un nœud Boîtes", "node.address": "Adresse d'un nœud Boîtes changée",
    "node.revoke": "Appairage rompu avec un nœud Boîtes", "node.left": "Appairage rompu par le nœud Boîtes",
    "flow.internal": "Filtrage du courrier interne changé", "flow.waiting": "Courrier interne en attente de la passerelle",
    "recall.request": "Retrait d'un message demandé", "recall.auto": "Retrait d'un message demandé après un verdict tardif", "recall.result": "Retrait d'un message : réponse du nœud",
    "recall.restore": "Remise d'un message retiré demandée", "recall.withdrawn": "Message retiré des boîtes", "recall.restored": "Message retiré remis dans les boîtes",
    "recall.refused": "Retrait de message refusé",
    "guard.alert": "Compte peut-être compromis", "guard.hold": "Envois d'un compte mis en attente", "guard.release": "Envois d'un compte relâchés",
    "guard.delete": "Envois en attente d'un compte supprimés", "guard.ack": "Alerte sur un compte traitée", "guard.accept": "Filtre de courrier accepté",
    "secours.code": "Code d'appairage créé (passerelle de secours)", "secours.paired": "Passerelle de secours appairée", "secours.refused": "Appairage d'une passerelle de secours refusé",
    "secours.options": "Réglages de la passerelle de secours modifiés", "secours.address": "Adresse de la passerelle de secours modifiée",
    "secours.revoke": "Appairage rompu avec la passerelle de secours", "secours.left": "Appairage rompu par la passerelle de secours",
    "secours.joined": "Cette passerelle est devenue une passerelle de secours", "secours.applied": "Réglages recopiés de la passerelle principale",
    "secours.leave": "Cette passerelle n'est plus une passerelle de secours", "secours.takeover": "Relais pris : la passerelle principale ne répond plus",
    "secours.back": "Fin du relais : la passerelle principale répond de nouveau",
    "node.order": "Ordre donné à un nœud Boîtes", "node.order_failed": "Ordre à un nœud Boîtes non exécuté",
    "link.order": "Ordre reçu de la passerelle", "link.console": "Console locale ouverte ou fermée",
    "link.paired": "Appairage avec la passerelle", "link.unpaired": "Appairage avec la passerelle rompu",
    "archive.search": "Archive : recherche", "archive.view": "Archive : message lu", "archive.export": "Archive : export", "archive.hold": "Archive : gel ouvert",
    "archive.release": "Archive : gel levé", "archive.purge": "Archive : messages effacés à échéance",
    "awareness.create": "Exercice d'hameçonnage créé", "awareness.stop": "Exercice d'hameçonnage arrêté", "awareness.delete": "Exercice d'hameçonnage supprimé",
    "boxes.unblock": "Adresse débloquée (nœud Boîtes)", "boxes.factor_reset": "Second facteur d'une boîte réinitialisé",
    "boxes.app_create": "Mot de passe d'application créé", "boxes.app_revoke": "Mot de passe d'application retiré",
    "alert.test": "Alerte d'essai envoyée", "siem.test": "Essai de l'export SIEM", "audit.export": "Journal d'audit exporté",
    "audit.prune": "Anciens événements purgés", "links.clicks_export": "Clics exportés",
    "sandbox.submit": "Fichier déposé au sandbox", "sandbox.rerun": "Analyse du sandbox relancée", "sandbox.pair": "Code d'appairage d'un worker généré",
    "sandbox.revoke": "Worker du sandbox révoqué", "sandbox.forget": "Worker du sandbox retiré de la liste", "sandbox.update_worker": "Mise à jour d'un worker demandée",
}


class AuditError(Exception):
    """Journal illisible ou demande invalide (message destiné à l'administrateur)."""


def clean(value, limit: int = 300, depth: int = 0):
    """Valeur bornée, sans caractère de contrôle. Une clé qui ressemble à un secret n'est jamais enregistrée."""
    if isinstance(value, str):
        return re.sub(r"[\x00-\x1f\x7f]+", " ", value)[:limit]
    if isinstance(value, bool) or value is None or isinstance(value, (int, float)):
        return value
    if isinstance(value, dict) and depth < 2:
        return {str(k)[:40]: ("(masqué)" if SECRET_KEY_RE.search(str(k)) and isinstance(v, str) else clean(v, 200, depth + 1))
                for k, v in list(value.items())[:30]}
    if isinstance(value, (list, tuple, set)) and depth < 2:
        return [clean(v, 120, depth + 1) for v in list(value)[:100]]
    return str(value)[:limit]


class Audit:
    def __init__(self, directory: Path = DIRECTORY, key_path: Path = KEY_PATH):
        self.dir, self.key_path = Path(directory), Path(key_path)

    # ------------------------------------------------------------------ clé, verrou, empreintes

    def _key(self) -> bytes:
        try:
            return bytes.fromhex(self.key_path.read_text(encoding="ascii").strip())
        except FileNotFoundError:
            self.key_path.parent.mkdir(parents=True, exist_ok=True)
            with contextlib.suppress(FileExistsError):
                fd = os.open(self.key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w", encoding="ascii") as fh:
                    fh.write(secrets.token_hex(32) + "\n")
            return bytes.fromhex(self.key_path.read_text(encoding="ascii").strip())
        except (OSError, ValueError) as exc:
            raise AuditError(f"Clé du journal d'audit illisible ({type(exc).__name__})") from None

    @contextlib.contextmanager
    def _lock(self):
        self.dir.mkdir(parents=True, exist_ok=True)
        with open(self.dir / ".lock", "a", encoding="ascii") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            yield

    @staticmethod
    def _canonical(entry: dict) -> bytes:
        return json.dumps({k: entry[k] for k in ("n", "t", "event", "actor", "ip", "detail", "prev")},
                          ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def _hash(self, key: bytes, entry: dict) -> str:
        return hmac.new(key, self._canonical(entry), hashlib.sha256).hexdigest()

    def _head_mac(self, key: bytes, head: dict) -> str:
        text = "|".join(str(head.get(k)) for k in ("n", "hash", "first", "base"))
        return hmac.new(key, b"head|" + text.encode(), hashlib.sha256).hexdigest()

    def _read_head(self):
        try:
            head = json.loads((self.dir / "head.json").read_text(encoding="utf-8"))
            return head if isinstance(head, dict) and isinstance(head.get("n"), int) else {}
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            return {}

    def _write_head(self, key: bytes, n: int, digest: str, first: int, base: str) -> None:
        head = {"n": n, "hash": digest, "first": first, "base": base}
        head["mac"] = self._head_mac(key, head)
        tmp = self.dir / ".head.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            os.fchmod(fh.fileno(), 0o600)
            json.dump(head, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.dir / "head.json")

    def files(self) -> list:
        return sorted(p for p in self.dir.glob("*.jsonl") if FILE_RE.fullmatch(p.name))

    @staticmethod
    def _last_line(path: Path):
        """Dernière ligne complète et lisible du fichier, ou None."""
        try:
            with open(path, "rb") as fh:
                size = fh.seek(0, os.SEEK_END)
                fh.seek(max(0, size - 256 * 1024))
                for line in reversed(fh.read().splitlines()):
                    with contextlib.suppress(ValueError):
                        entry = json.loads(line)
                        if isinstance(entry, dict) and isinstance(entry.get("n"), int) and isinstance(entry.get("hash"), str):
                            return entry
        except OSError:
            pass
        return None

    # ------------------------------------------------------------------ écriture

    def append(self, event: str, actor: str = "", ip: str = "", detail: dict | None = None, now: float | None = None) -> dict:
        if not isinstance(event, str) or not EVENT_RE.fullmatch(event):
            raise AuditError("Événement invalide")
        actor = actor if isinstance(actor, str) and ACTOR_RE.fullmatch(actor) else (clean(str(actor), 60) or "inconnu")
        if detail is not None and not isinstance(detail, dict):
            raise AuditError("Détail invalide")
        now = now or time.time()
        with self._lock():
            key, head = self._key(), self._read_head()
            last = next((e for e in (self._last_line(p) for p in reversed(self.files())) if e), None)
            # head.json en avance sur le fichier : la fin a été coupée. On repart du dernier numéro connu, le trou restera visible.
            if head and head.get("n", 0) > (last or {}).get("n", 0):
                n, prev = head["n"], str(head.get("hash", ZERO))
            elif last:
                n, prev = last["n"], last["hash"]
            else:
                n, prev = 0, ZERO
            entry = {"n": n + 1, "t": round(now, 3), "event": event, "actor": actor, "ip": clean(str(ip or ""), 45),
                     "detail": clean(detail or {}), "prev": prev}
            entry["hash"] = self._hash(key, entry)
            path = self.dir / (time.strftime("%Y-%m", time.localtime(now)) + ".jsonl")
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            first, base = (head.get("first", 1), head.get("base", ZERO)) if head else (1, ZERO)
            self._write_head(key, entry["n"], entry["hash"], first, base)
        return entry

    def prune(self, months: int, now: float | None = None) -> int:
        """Supprime les fichiers mensuels plus anciens que `months` mois et l'inscrit dans le journal."""
        t = time.localtime(now or time.time())
        index = t.tm_year * 12 + t.tm_mon - 1 - max(1, months)
        limit = f"{index // 12:04d}-{index % 12 + 1:02d}.jsonl"
        with self._lock():
            old = [p for p in self.files() if p.name < limit]
            keep = [p for p in self.files() if p.name >= limit]
            if not old or not keep:
                return 0
            last, key, head = self._last_line(old[-1]), self._key(), self._read_head() or {}
            for path in old:
                path.unlink()
            if last:
                self._write_head(key, head.get("n", last["n"]), str(head.get("hash", ZERO)), last["n"] + 1, last["hash"])
        self.append("audit.prune", "systeme", detail={"files": [p.name for p in old], "months": months}, now=now)
        return len(old)

    # ------------------------------------------------------------------ lecture

    def entries(self, reverse: bool = False, since: float = 0):
        """(fichier, numéro de ligne, événement ou None si illisible)."""
        files = self.files()
        for path in reversed(files) if reverse else files:
            try:
                if since and path.stat().st_mtime < since:
                    continue
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            numbered = list(enumerate(lines, 1))
            for number, line in reversed(numbered) if reverse else numbered:
                try:
                    entry = json.loads(line)
                except ValueError:
                    entry = None
                yield path.name, number, entry if isinstance(entry, dict) else None

    def search(self, *, since: float = 0, until: float = 0, actor: str = "", event: str = "", text: str = "", limit: int = MAX_LIST) -> dict:
        found, actors = [], set()
        actor, text = actor.lower(), text.lower()
        for _, _, e in self.entries(reverse=True, since=since):
            if e is None or not isinstance(e.get("t"), (int, float)):
                continue
            if since and e["t"] < since:
                continue
            actors.add(str(e.get("actor", "")))
            if until and e["t"] > until or actor and actor != str(e.get("actor", "")).lower():
                continue
            if event and not (e.get("event") == event or str(e.get("event", "")).startswith(event + ".")):
                continue
            if text and text not in (json.dumps(e.get("detail"), ensure_ascii=False) + " " + str(e.get("ip")) + " "
                                     + str(e.get("actor")) + " " + LABELS.get(e.get("event"), "")).lower():
                continue
            if len(found) >= limit:
                return {"entries": found, "truncated": True, "actors": sorted(actors)}
            found.append({k: e.get(k) for k in ("n", "t", "event", "actor", "ip", "detail", "hash")})
        return {"entries": found, "truncated": False, "actors": sorted(actors)}

    def verify(self) -> dict:
        """Recalcule toute la chaîne. {"ok", "count", "first", "last", "errors": [{"n", "file", "line", "message"}]}"""
        with self._lock():
            head = self._read_head()
            if not self.key_path.exists():                                  # aucun événement n'a encore été écrit... ou la clé a disparu
                empty = head is None and not self.files()
                return {"ok": empty, "count": 0, "first": None, "last": None, "errors": [] if empty else [
                    {"n": None, "file": self.key_path.name, "line": 0, "message": "La clé du journal a été supprimée : la chaîne n'est plus vérifiable"}]}
            key = self._key()
            errors, count, first, previous = [], 0, None, None

            def problem(message, n=None, file="", line=0):
                if len(errors) < 50:
                    errors.append({"n": n, "file": file, "line": line, "message": message})

            if head is not None and not hmac.compare_digest(str(head.get("mac", "")), self._head_mac(key, head)):
                problem("Le repère de tête du journal a été modifié ou n'est pas lisible", file="head.json")
                head = {}
            expected_n, expected_prev = (head or {}).get("first", 1), (head or {}).get("base", ZERO)
            known_start = bool(head)
            for name, line, e in self.entries():
                if e is None or not all(k in e for k in ("n", "t", "event", "actor", "ip", "detail", "prev", "hash")) or not isinstance(e["n"], int):
                    problem("Ligne illisible", None, name, line)
                    continue
                count += 1
                first = first or e
                if not hmac.compare_digest(str(e["hash"]), self._hash(key, e)):
                    problem(f"L'événement n° {e['n']} a été modifié", e["n"], name, line)
                if previous is None and not known_start:
                    pass                                                    # début inconnu : head.json déjà signalé
                elif e["n"] > expected_n:
                    gap = f"n° {expected_n}" if e["n"] == expected_n + 1 else f"n° {expected_n} à {e['n'] - 1}"
                    problem(f"Événement(s) manquant(s) : {gap}", expected_n, name, line)
                elif e["n"] < expected_n:
                    problem(f"L'événement n° {e['n']} n'est pas à sa place", e["n"], name, line)
                elif e["prev"] != expected_prev:
                    problem(f"L'événement n° {e['n']} ne suit pas le précédent", e["n"], name, line)
                previous, expected_n, expected_prev = e, e["n"] + 1, str(e["hash"])
            if head and expected_n - 1 < head.get("n", 0):
                problem(f"Fin du journal coupée : événements n° {expected_n} à {head['n']} manquants", expected_n, "head.json")
            elif head is None:
                problem("Le repère de tête du journal a été supprimé" if count else "Le journal d'audit a été supprimé", file="head.json")
            return {"ok": not errors, "count": count, "errors": errors, "first": first and {"n": first["n"], "t": first["t"]},
                    "last": previous and {"n": previous["n"], "t": previous["t"], "hash": previous["hash"]}}


def read_stdin(limit: int = MAX_INPUT) -> dict:
    raw = sys.stdin.buffer.read(limit + 1)
    if len(raw) > limit:
        raise AuditError("Demande trop longue")
    try:
        data = json.loads(raw or b"{}")
    except ValueError:
        raise AuditError("Demande illisible") from None
    if not isinstance(data, dict):
        raise AuditError("Demande illisible")
    return data


def dispatch(audit: Audit, command: str, payload: dict) -> dict:
    """Commandes ouvertes à la console. Utilisé par le programme root et, dans les tests, directement."""
    try:
        return _dispatch(audit, command, payload)
    except (AuditError, OSError) as exc:
        return {"ok": False, "error": str(exc)}


def _dispatch(audit: Audit, command: str, payload: dict) -> dict:
    if command == "append" and "entries" in payload:
        entries = payload["entries"]
        if not isinstance(entries, list) or not 0 < len(entries) <= 100 or not all(isinstance(e, dict) for e in entries):
            raise AuditError("Demande invalide")
        for e in entries:
            entry = audit.append(e.get("event"), e.get("actor") or "console", e.get("ip") or "", e.get("detail"))
        return {"ok": True, "n": entry["n"]}
    if command == "append":
        entry = audit.append(payload.get("event"), payload.get("actor") or "console", payload.get("ip") or "", payload.get("detail"))
        return {"ok": True, "n": entry["n"]}
    if command == "list":
        def number(key):
            value = payload.get(key) or 0
            return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0.0
        texts = {k: clean(payload.get(k) or "", 100) for k in ("actor", "event", "text") if isinstance(payload.get(k) or "", str)}
        limit = int(min(max(number("limit") or MAX_LIST, 1), 50000))
        out = {"ok": True, **audit.search(since=number("since"), until=number("until"), limit=limit, **texts)}
        if payload.get("verify"):
            out["chain"] = audit.verify()
        return out
    if command == "verify":
        result = audit.verify()
        return {"ok": True, "intact": result.pop("ok"), **result}
    raise AuditError("Commande inconnue")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-audit", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("append", "list", "verify"):
        sub.add_parser(name)
    p = sub.add_parser("prune")
    p.add_argument("--months", type=int, default=24)
    args = ap.parse_args(argv)
    try:
        if os.geteuid() != 0:
            raise AuditError("Cette commande doit être exécutée en root")
        if args.cmd == "prune":
            result = {"ok": True, "removed": Audit().prune(max(1, min(args.months, 120)))}
        else:
            result = dispatch(Audit(), args.cmd, read_stdin() if args.cmd != "verify" else {})
    except (AuditError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
