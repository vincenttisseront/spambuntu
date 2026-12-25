"""Index SQLite de la quarantaine : évite de relire chaque message retenu (un `postcat` par message) à chaque affichage.

La file « hold » de Postfix reste la seule source de vérité. À chaque lecture, `sync` compare la liste des fichiers de la
file à l'index (quelques millisecondes), lit par lots les seuls messages nouveaux et oublie ceux qui sont partis.
Les décisions prises ici (reclassement par un moteur ou un administrateur, notes d'analyse, destinataires déjà servis)
sont dans des tables à part, conservées quand la partie recalculable de l'index est refaite.
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import sqlite3
import time
from pathlib import Path

import spambuntu_held as admin_held

DB_PATH = Path("/var/lib/spambuntu/quarantine/index.db")
HOLD_DIR = Path("/var/spool/postfix/hold")
BATCH = 200                             # messages lus par processus postcat
KEEP_DECISIONS = 30 * 86400             # notes et décisions gardées après le départ du message
QUEUE_ID_RE = re.compile(r"[0-9A-Za-z]{6,25}")
ENVELOPE_RE = re.compile(rb"^\*\*\* ENVELOPE RECORDS (?:[^\n]*/)?([0-9A-Za-z]{6,25}) \*\*\*$", re.M)
SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS messages (qid TEXT PRIMARY KEY, mtime REAL NOT NULL, arrived INTEGER NOT NULL, size INTEGER NOT NULL, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS messages_arrived ON messages (arrived);
CREATE TABLE IF NOT EXISTS state (qid TEXT PRIMARY KEY, folder TEXT NOT NULL DEFAULT '', access TEXT NOT NULL DEFAULT '', reasons TEXT NOT NULL DEFAULT '[]',
  actor TEXT NOT NULL DEFAULT '', at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY AUTOINCREMENT, qid TEXT NOT NULL, at REAL NOT NULL, actor TEXT NOT NULL, text TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS notes_qid ON notes (qid);
CREATE TABLE IF NOT EXISTS served (qid TEXT NOT NULL, rcpt TEXT NOT NULL, action TEXT NOT NULL, at REAL NOT NULL, actor TEXT NOT NULL, PRIMARY KEY (qid, rcpt));
"""


class Index:
    """`read_batch(ids)` rend {identifiant: dictionnaire à indexer} ; `version` change quand ce calcul change."""

    def __init__(self, read_batch, version: str, path: Path | None = None, hold_dir: Path | None = None):
        self.read_batch, self.version = read_batch, version
        self.path, self.hold_dir = Path(path or DB_PATH), Path(hold_dir or HOLD_DIR)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = self._open()

    def _open(self):
        try:
            return self._connect()
        except sqlite3.DatabaseError as exc:
            if isinstance(exc, sqlite3.OperationalError):       # base occupée ou disque plein : ce n'est pas une corruption
                raise
        # Index abîmé : refait à neuf. Les décisions prises sur les messages déjà là sont perdues, d'où `rebuilt_at`
        # (l'appelant réserve ces messages à l'administrateur).
        with contextlib.suppress(OSError):
            os.replace(self.path, self.path.with_suffix(".corrompu"))
        for suffix in ("-wal", "-shm"):
            with contextlib.suppress(OSError):
                os.unlink(str(self.path) + suffix)
        db = self._connect()
        db.execute("INSERT OR REPLACE INTO meta VALUES ('rebuilt_at', ?)", (str(time.time()),))
        return db

    def _connect(self):
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
        os.close(fd)
        db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        try:
            db.execute("PRAGMA journal_mode = WAL")
            db.execute("PRAGMA synchronous = NORMAL")
            db.executescript(SCHEMA)
            db.execute("SELECT COUNT(*) FROM messages").fetchone()
            if self._meta(db, "version") != self.version:
                db.execute("DELETE FROM messages")
                db.execute("INSERT OR REPLACE INTO meta VALUES ('version', ?)", (self.version,))
        except sqlite3.DatabaseError:
            db.close()
            raise
        return db

    @staticmethod
    def _meta(db, key: str, default: str = "") -> str:
        row = db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row[0] if row else default

    def meta(self, key: str, default: str = "") -> str:
        return self._meta(self.db, key, default)

    def set_meta(self, key: str, value) -> None:
        self.db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, str(value)))

    def close(self) -> None:
        self.db.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # ------------------------------------------------------------------ synchronisation

    def _spool(self) -> dict:
        """{identifiant: date de modification} des messages retenus. La file peut être répartie en sous-répertoires."""
        out, stack = {}, [(self.hold_dir, 0)]
        while stack:
            folder, depth = stack.pop()
            with contextlib.suppress(FileNotFoundError), os.scandir(folder) as entries:
                for entry in entries:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if depth < 2 and len(entry.name) == 1:
                                stack.append((Path(entry.path), depth + 1))
                        elif QUEUE_ID_RE.fullmatch(entry.name):
                            out[entry.name] = entry.stat(follow_symlinks=False).st_mtime
                    except OSError:
                        continue
        for ident in admin_held.ids():              # retenus depuis la page Supervision : ce n'est pas de la quarantaine
            out.pop(ident, None)
        return out

    def sync(self) -> dict:
        """Met l'index à jour. Renvoie {"added", "removed", "total"}. PermissionError si la file est illisible."""
        added, removed, wanted = self._diff()
        if not added and not removed:
            return {"added": 0, "removed": 0, "total": len(wanted)}
        with open(self.path.with_suffix(".lock"), "a", encoding="utf-8") as lock:      # un seul remplissage à la fois
            fcntl.flock(lock, fcntl.LOCK_EX)
            added, removed, wanted = self._diff()
            if removed:
                self._forget(removed)
            for start in range(0, len(added), BATCH):
                chunk = added[start:start + BATCH]
                found = self.read_batch(chunk)
                self.db.execute("BEGIN IMMEDIATE")
                self.db.executemany("INSERT OR REPLACE INTO messages VALUES (?, ?, ?, ?, ?)",
                                    [(qid, wanted[qid], int(d["arrived"]), int(d["size"]), json.dumps(d, ensure_ascii=False)) for qid, d in found.items() if qid in wanted])
                # Postfix réutilise ses identifiants : les décisions prises sur un message parti ne valent pas pour celui qui porte son numéro.
                for table in ("state", "notes", "served"):
                    self.db.executemany(f"DELETE FROM {table} WHERE qid = ? AND at < ?", [(qid, int(d["arrived"])) for qid, d in found.items()])
                self.db.execute("COMMIT")
        return {"added": len(added), "removed": len(removed), "total": len(wanted)}

    def _diff(self) -> tuple:
        wanted = self._spool()
        known = dict(self.db.execute("SELECT qid, mtime FROM messages"))
        added = [q for q, mtime in wanted.items() if known.get(q) != mtime]
        return added, [q for q in known if q not in wanted], wanted

    def _forget(self, qids) -> None:
        self.db.execute("BEGIN IMMEDIATE")
        self.db.executemany("DELETE FROM messages WHERE qid = ?", [(q,) for q in qids])
        self.db.execute("COMMIT")

    def prune(self, now: float | None = None) -> None:
        """Oublie les notes et décisions des messages partis depuis longtemps."""
        old = (now or time.time()) - KEEP_DECISIONS
        for table in ("state", "notes", "served"):
            self.db.execute(f"DELETE FROM {table} WHERE at < ? AND qid NOT IN (SELECT qid FROM messages)", (old,))

    # ------------------------------------------------------------------ lecture

    def all(self) -> list:
        """Tous les messages, les plus récents d'abord, avec les décisions prises : clés `state` et `served` ajoutées."""
        states = {r[0]: r[1:] for r in self.db.execute("SELECT qid, folder, access, reasons, actor, at FROM state")}
        served: dict = {}
        for qid, rcpt, action in self.db.execute("SELECT qid, rcpt, action FROM served"):
            served.setdefault(qid, {})[rcpt] = action
        noted = {r[0]: r[1] for r in self.db.execute("SELECT qid, COUNT(*) FROM notes GROUP BY qid")}
        out = []
        for qid, data in self.db.execute("SELECT qid, data FROM messages ORDER BY arrived DESC, qid"):
            out.append(self._merge(qid, json.loads(data), states.get(qid), served.get(qid, {}), noted.get(qid, 0)))
        return out

    def get(self, qid: str):
        row = self.db.execute("SELECT data FROM messages WHERE qid = ?", (qid,)).fetchone()
        if not row:
            return None
        state = self.db.execute("SELECT folder, access, reasons, actor, at FROM state WHERE qid = ?", (qid,)).fetchone()
        served = dict(self.db.execute("SELECT rcpt, action FROM served WHERE qid = ?", (qid,)))
        return self._merge(qid, json.loads(row[0]), state, served, self.db.execute("SELECT COUNT(*) FROM notes WHERE qid = ?", (qid,)).fetchone()[0])

    @staticmethod
    def _merge(qid: str, data: dict, state, served: dict, notes: int) -> dict:
        data["id"], data["served"], data["notes"] = qid, served, notes
        data["state"] = {"folder": state[0], "access": state[1], "reasons": json.loads(state[2]), "actor": state[3], "at": state[4]} if state else None
        return data

    # ------------------------------------------------------------------ décisions

    def set_state(self, qid: str, folder: str, access: str, reasons: list, actor: str, now: float | None = None) -> None:
        self.db.execute("INSERT OR REPLACE INTO state VALUES (?, ?, ?, ?, ?, ?)", (qid, folder, access, json.dumps(reasons, ensure_ascii=False), actor, now or time.time()))

    def add_note(self, qid: str, actor: str, text: str, now: float | None = None) -> None:
        self.db.execute("INSERT INTO notes (qid, at, actor, text) VALUES (?, ?, ?, ?)", (qid, now or time.time(), actor, text))

    def notes(self, qid: str) -> list:
        return [{"id": r[0], "at": r[1], "actor": r[2], "text": r[3]} for r in self.db.execute("SELECT id, at, actor, text FROM notes WHERE qid = ? ORDER BY at", (qid,))]

    def serve(self, qid: str, rcpts, action: str, actor: str, now: float | None = None) -> None:
        """Ces destinataires ont reçu (« released ») ou écarté (« deleted ») le message ; il reste retenu pour les autres."""
        self.db.executemany("INSERT OR REPLACE INTO served VALUES (?, ?, ?, ?, ?)", [(qid, r.lower(), action, now or time.time(), actor) for r in rcpts])


def split_batch(output: bytes) -> dict:
    """Sortie de `postcat -qeh ID ID…` -> {identifiant: octets de ce message}. Les noms affichés viennent de Postfix : une
    ligne d'en-tête du message ne peut pas commencer par « *** » (elle mettrait fin aux en-têtes)."""
    marks = [(m.start(), m.end(), m.group(1).decode()) for m in ENVELOPE_RE.finditer(output)]
    return {qid: output[end:marks[i + 1][0] if i + 1 < len(marks) else len(output)] for i, (_, end, qid) in enumerate(marks)}


RECORD_RE = re.compile(r"^(message_size|message_arrival_time|sender|recipient|done_recipient): *(.*)$")


def parse_envelope(chunk: bytes) -> tuple:
    """(enveloppe, en-têtes bruts) d'un message, à partir de la sortie de `postcat -qeh`."""
    head, _, rest = chunk.partition(b"*** MESSAGE CONTENTS")
    headers = rest.partition(b"\n")[2]
    headers = headers.partition(b"\n*** HEADER EXTRACTED")[0]
    env = {"sender": "", "recipients": [], "size": 0, "arrived": 0}
    for line in (head + rest.partition(b"\n*** HEADER EXTRACTED")[2]).decode("utf-8", "replace").splitlines():
        m = RECORD_RE.match(line)
        if not m:
            continue
        key, value = m.group(1), m.group(2).strip()
        if key == "sender":
            env["sender"] = value
        elif key == "recipient" and value and value not in env["recipients"]:
            env["recipients"].append(value)
        elif key == "message_size":
            env["size"] = int(value.split()[0]) if value and value.split()[0].isdigit() else 0
        elif key == "message_arrival_time":
            with contextlib.suppress(ValueError):
                env["arrived"] = int(time.mktime(time.strptime(value, "%a %b %d %H:%M:%S %Y")))
    return env, headers
