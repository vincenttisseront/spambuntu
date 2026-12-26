#!/usr/bin/env python3
"""Seconds facteurs du nœud Boîtes : codes à 6 chiffres (TOTP), codes de secours, mots de passe d'application.

Base /var/lib/spambuntu/sso/acces.db, propriété du compte du service de connexion (0600). Les mots de passe d'application (100 bits d'aléa) et les codes de
secours n'y figurent que par leur empreinte ; les secrets TOTP y sont lisibles, il faut les connaître pour vérifier un code.

  spambuntu_boxes_twofactor.py list | reset | app | revoke | purge | export | import     lancé sous le compte « spambuntu-sso » par
      spambuntu-boxes-access (root) : root n'ouvre jamais lui-même une base qu'un compte moins privilégié peut écrire. Demande et réponse en JSON.

À chaque changement, le fichier « changement » réveille root (spambuntu-boxes-access converge), qui demande quels comptes ont un second facteur et quelles
connexions fermer, puis verrouille le mot de passe principal de ces comptes dans Dovecot et dans SOGo.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
from pathlib import Path
from urllib.parse import quote

HERE = Path(os.path.abspath(__file__)).parent
if str(HERE.parent / "admin") not in sys.path:
    sys.path.append(str(HERE.parent / "admin"))
from spambuntu_accounts import new_recovery_codes, recovery_hash, totp_counter  # noqa: E402

DATA_DIR = Path("/var/lib/spambuntu/sso")
DB_NAME, SIGNAL_NAME = "acces.db", "changement"
MAX_APPS, MAX_LABEL = 20, 60
PLACES_DAYS = 90


class FactorError(Exception):
    """Demande refusée (message destiné à la personne ou à l'administrateur)."""


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode()


def otpauth(address: str, secret: str, hostname: str) -> str:
    issuer = quote(f"Messagerie {hostname}".strip())
    return f"otpauth://totp/{issuer}:{quote(address)}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits=6&period=30"


def label_of(value) -> str:
    text = " ".join("".join(c if c.isprintable() else " " for c in value).split()) if isinstance(value, str) else ""
    if not text or len(text) > MAX_LABEL:
        raise FactorError(f"Donnez un nom à l'appareil ou au logiciel ({MAX_LABEL} caractères au plus)")
    return text


def app_hash(address: str, password: str) -> str:
    """"" si ce n'est pas la forme d'un mot de passe d'application."""
    raw = re.sub(r"[\s-]", "", password).lower() if len(password) <= 64 else ""
    return hashlib.sha256(f"application|{address}|{raw}".encode()).hexdigest() if re.fullmatch(r"[a-z2-7]{20}", raw) else ""


def holder_of(account: dict) -> str:
    """À qui est la boîte : clé du registre des titulaires (spambuntu_boxes_holders.key). Un compte de la console rattaché à l'annuaire garde la sienne ;
    une adresse supprimée puis recréée, ou donnée à quelqu'un d'autre, en change."""
    if not account["holder"]:
        raise KeyError("holder")                # titulaire inconnu : rien ne s'ouvre, rien ne s'enregistre
    return account["holder"]


class Factors:
    SCHEMA = """
    CREATE TABLE IF NOT EXISTS facteurs (adresse TEXT PRIMARY KEY, titulaire TEXT NOT NULL, secret TEXT NOT NULL, dernier INTEGER NOT NULL, depuis INTEGER NOT NULL, secours TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS applications (id INTEGER PRIMARY KEY AUTOINCREMENT, adresse TEXT NOT NULL, titulaire TEXT NOT NULL, nom TEXT NOT NULL, empreinte TEXT NOT NULL UNIQUE,
        cree INTEGER NOT NULL, utilise INTEGER NOT NULL DEFAULT 0, par TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS applications_adresse ON applications (adresse);
    CREATE TABLE IF NOT EXISTS coupures (adresse TEXT PRIMARY KEY, date REAL NOT NULL);
    CREATE TABLE IF NOT EXISTS lieux (adresse TEXT NOT NULL, reseau TEXT NOT NULL, date INTEGER NOT NULL, PRIMARY KEY (adresse, reseau)) WITHOUT ROWID;
    """

    def __init__(self, folder: Path = DATA_DIR):
        self.folder, self.lock = folder, threading.RLock()
        self.db = sqlite3.connect(folder / DB_NAME, check_same_thread=False, isolation_level=None, timeout=10)
        os.chmod(folder / DB_NAME, 0o600)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(self.SCHEMA)

    def run(self, sql: str, *args) -> list:
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    @contextlib.contextmanager
    def change(self):
        """Lecture puis écriture sans que rien ne s'intercale, même depuis un autre programme."""
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                yield
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            self.db.execute("COMMIT")

    def state(self) -> dict:
        """Ce que root applique : des adresses et des dates."""
        return {"enrolled": [r["adresse"] for r in self.run("SELECT adresse FROM facteurs ORDER BY adresse")],
                "cuts": {r["adresse"]: r["date"] for r in self.run("SELECT * FROM coupures")}}

    def publish(self) -> None:
        """Réveille root (spambuntu-boxes-access.path), qui demande alors l'état."""
        (self.folder / SIGNAL_NAME).write_text(f"{time.time()}\n", encoding="ascii")

    # ------------------------------------------------------------------ codes

    def factor(self, address: str, holder: str):
        rows = self.run("SELECT * FROM facteurs WHERE adresse = ?", address)
        return rows[0] if rows and rows[0]["titulaire"] == holder else None

    def enrol(self, address: str, holder: str, secret: str, code: str, now: float | None = None) -> list | None:
        """Codes de secours, ou None si le code est faux. Ne remplace jamais un second facteur en place."""
        counter = totp_counter(secret, code, 0, now)
        if counter is None:
            return None
        codes, hashes = new_recovery_codes()
        with self.change():
            if self.factor(address, holder):
                raise FactorError("La double authentification est déjà active")
            self.run("INSERT OR REPLACE INTO facteurs VALUES (?,?,?,?,?,?)", address, holder, secret, counter, int(now or time.time()), json.dumps(hashes))
        self.publish()
        return codes

    def verify(self, address: str, holder: str, code: str, now: float | None = None) -> str:
        """« code », « secours » ou « ». Un code ne sert qu'une fois, un code de secours aussi."""
        with self.change():
            row = self.factor(address, holder)
            if row is None:
                return ""
            counter = totp_counter(row["secret"], code, row["dernier"], now)
            if counter is not None:
                self.run("UPDATE facteurs SET dernier = ? WHERE adresse = ?", counter, address)
                return "code"
            left, digest = json.loads(row["secours"]), recovery_hash(code)
            if len(re.sub(r"[^a-z2-7]", "", code.lower())) == 16 and digest in left:
                left.remove(digest)
                self.run("UPDATE facteurs SET secours = ? WHERE adresse = ?", json.dumps(left), address)
                return "secours"
        return ""

    def new_codes(self, address: str) -> list:
        codes, hashes = new_recovery_codes()
        self.run("UPDATE facteurs SET secours = ? WHERE adresse = ?", json.dumps(hashes), address)
        return codes

    def remove(self, address: str, apps: bool = True, cut: bool = False) -> None:
        with self.change():
            self.run("DELETE FROM facteurs WHERE adresse = ?", address)
            self.run("DELETE FROM lieux WHERE adresse = ?", address)
            if apps:
                self.run("DELETE FROM applications WHERE adresse = ?", address)
            if cut:
                self._cut(address)
        self.publish()

    # ------------------------------------------------------------------ sessions et lieux

    def _cut(self, address: str) -> None:
        self.run("INSERT OR REPLACE INTO coupures VALUES (?,?)", address, time.time())

    def cut(self, address: str) -> None:
        """Ferme toutes les sessions ouvertes avant maintenant."""
        self._cut(address)
        self.publish()

    def cut_at(self, address: str) -> float:
        rows = self.run("SELECT date FROM coupures WHERE adresse = ?", address)
        return rows[0]["date"] if rows else 0.0

    def place(self, address: str, network: str) -> bool:
        """La personne a-t-elle déjà donné un bon code depuis ce réseau ?"""
        return bool(self.run("SELECT 1 FROM lieux WHERE adresse = ? AND reseau = ? AND date > ?", address, network, int(time.time()) - PLACES_DAYS * 86400))

    def remember(self, address: str, network: str) -> None:
        now = int(time.time())
        with self.change():
            self.run("INSERT OR REPLACE INTO lieux VALUES (?,?,?)", address, network, now)
            self.run("DELETE FROM lieux WHERE adresse = ? AND reseau NOT IN (SELECT reseau FROM lieux WHERE adresse = ? AND date > ? ORDER BY date DESC LIMIT 50)", address, address, now - PLACES_DAYS * 86400)

    # ------------------------------------------------------------------ mots de passe d'application

    def add_app(self, address: str, holder: str, label, by: str = "personne") -> str:
        label = label_of(label)
        raw = base64.b32encode(secrets.token_bytes(13)).decode().lower()[:20]
        with self.change():
            if len(self.apps(address, holder)) >= MAX_APPS:
                raise FactorError(f"{MAX_APPS} mots de passe d'application au plus : retirez ceux qui ne servent plus")
            self.run("INSERT INTO applications (adresse, titulaire, nom, empreinte, cree, par) VALUES (?,?,?,?,?,?)", address, holder, label, app_hash(address, raw), int(time.time()), by)
        return "-".join(raw[i:i + 4] for i in range(0, 20, 4))

    def apps(self, address: str, holder: str) -> list:
        return [{"id": r["id"], "label": r["nom"], "created": r["cree"], "used": r["utilise"], "by": r["par"]}
                for r in self.run("SELECT * FROM applications WHERE adresse = ? ORDER BY id", address) if r["titulaire"] == holder]

    def check_app(self, address: str, holder: str, password: str) -> bool:
        digest = app_hash(address, password)
        rows = self.run("SELECT id, utilise, titulaire FROM applications WHERE empreinte = ? AND adresse = ?", digest, address) if digest else []
        if not rows or rows[0]["titulaire"] != holder:
            return False
        now = int(time.time())
        if now - rows[0]["utilise"] > 600:
            self.run("UPDATE applications SET utilise = ? WHERE id = ?", now, rows[0]["id"])
        return True

    def revoke_app(self, address: str, ident: int) -> bool:
        """Ferme aussi les connexions ouvertes : rien ne dit laquelle utilisait ce mot de passe."""
        done = bool(self.run("DELETE FROM applications WHERE adresse = ? AND id = ? RETURNING 1", address, ident))
        if done:
            self.publish_kick(address)
        return done

    def publish_kick(self, address: str) -> None:
        """Connexions IMAP seulement : la session du webmail d'où vient la demande reste ouverte (clé distincte des coupures)."""
        self.run("INSERT OR REPLACE INTO coupures VALUES (?,?)", f"imap:{address}", time.time())
        self.publish()

    # ------------------------------------------------------------------ administration

    def purge(self, holders: dict) -> int:
        """Retire ce qui appartenait à un compte supprimé ou à un ancien titulaire de l'adresse : recréée pour quelqu'un d'autre, une boîte ne doit pas
        s'ouvrir avec les mots de passe d'application du précédent."""
        gone, taken = 0, set()
        with self.change():
            for table in ("facteurs", "applications"):
                for row in self.run(f"SELECT DISTINCT adresse, titulaire FROM {table}"):
                    if holders.get(row["adresse"]) != row["titulaire"]:
                        self.run(f"DELETE FROM {table} WHERE adresse = ? AND titulaire = ?", row["adresse"], row["titulaire"])
                        gone += 1
                        taken.add(row["adresse"])
            for address in taken & set(holders):            # adresse passée à quelqu'un d'autre : connexions et réseaux connus de l'ancien aussi
                self.run("DELETE FROM lieux WHERE adresse = ?", address)
                self._cut(address)
            for table in ("coupures", "lieux"):
                for row in self.run(f"SELECT DISTINCT adresse FROM {table}"):
                    if row["adresse"].removeprefix("imap:") not in holders:
                        self.run(f"DELETE FROM {table} WHERE adresse = ?", row["adresse"])
        if gone:
            self.publish()
        return gone

    def summary(self) -> dict:
        out: dict = {}
        for r in self.run("SELECT adresse, depuis, secours FROM facteurs"):
            out[r["adresse"]] = {"since": r["depuis"], "codes": len(json.loads(r["secours"])), "apps": []}
        for r in self.run("SELECT * FROM applications ORDER BY id"):
            out.setdefault(r["adresse"], {"since": 0, "codes": 0, "apps": []})["apps"].append({"id": r["id"], "label": r["nom"], "created": r["cree"], "used": r["utilise"], "by": r["par"]})
        return out

    TABLES = {"facteurs": 6, "applications": 8}

    def export(self) -> dict:
        return {"format": 1, **{t: [list(r) for r in self.run(f"SELECT * FROM {t}")] for t in self.TABLES}}

    def restore(self, data: dict) -> None:
        """Remplace tout par une sauvegarde. Toutes les sessions en cours tombent."""
        if data.get("format") != 1:
            raise FactorError("Sauvegarde des seconds facteurs illisible")
        with self.change():
            for table, width in self.TABLES.items():
                rows = data.get(table)
                if not isinstance(rows, list) or not all(isinstance(r, list) and len(r) == width and all(isinstance(v, (str, int)) for v in r) for r in rows):
                    raise FactorError("Sauvegarde des seconds facteurs illisible")
                self.run(f"DELETE FROM {table}")
                for row in rows:
                    self.run(f"INSERT INTO {table} VALUES ({','.join('?' * width)})", *row)
            self.run("DELETE FROM lieux")
        self.publish()


def command(factors: Factors, name: str, data: dict) -> dict:
    if name == "list":
        return {"accounts": factors.summary()}
    if name == "purge":
        return {"removed": factors.purge(data["holders"]), **factors.state()}
    if name == "export":
        return {"data": factors.export()}
    if name == "import":
        factors.restore(data["data"])
        return {}
    address, holder = data["address"], data["holder"]
    if name == "reset":
        factors.remove(address, apps=data.get("apps") is not False, cut=True)
        return {}
    if name == "app":
        return {"password": factors.add_app(address, holder, data.get("label"), "administrateur")}
    if name == "revoke":
        if not factors.revoke_app(address, int(data["id"])):
            raise FactorError("Ce mot de passe d'application n'existe plus")
        return {}
    raise FactorError("Commande inconnue")


def main(argv=None) -> int:
    os.umask(0o077)
    try:
        name = (argv or sys.argv[1:])[0]
        text = sys.stdin.read()
        result = {"ok": True, **command(Factors(), name, json.loads(text) if text.strip() else {})}
    except FactorError as exc:
        result = {"ok": False, "error": str(exc)}
    except (sqlite3.Error, OSError, ValueError, KeyError, TypeError, IndexError) as exc:
        result = {"ok": False, "error": f"Seconds facteurs : erreur inattendue ({type(exc).__name__})"}
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
