"""File d'attente du sandbox sur la passerelle : analyses, échantillons, workers, messages liés (SQLite).

Partagée par trois programmes sans privilège : `spambuntu-sandboxd` (reçoit les messages de Rspamd et dépose),
`spambuntu-sandbox-gw` (parle aux workers) et `spambuntu-sandboxd-verdict` (rend les verdicts, libère les messages).
Le répertoire appartient au groupe spambuntu-sandbox-gw (setgid) : les fichiers créés par l'un sont lisibles par les autres.

Vie d'une analyse : attente -> cours (bail d'un worker) -> rapport (rendu, à juger) -> fini | échec.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import secrets
import sqlite3
import time
import zlib
from pathlib import Path

ROOT = Path("/var/lib/spambuntu/sandbox-gw")
LEASE = 90                              # secondes ; prolongé par le worker pendant l'analyse
MAX_ATTEMPTS = 3
ALIVE = 90                              # un worker silencieux depuis plus longtemps est considéré absent
PAIRING_TTL = 15 * 60
MAX_QUEUE = 500                         # analyses en attente
MAX_STORE = 4 * 1024**3                 # échantillons conservés
RETRY_FAILED = 3600                     # un échantillon dont l'analyse a échoué n'est pas retenté avant ce délai
ACTIVE = ("attente", "cours", "rapport")
SHA_RE = re.compile(r"[0-9a-f]{64}")

SCHEMA = """
CREATE TABLE IF NOT EXISTS workers (id INTEGER PRIMARY KEY, name TEXT NOT NULL, fingerprint TEXT NOT NULL UNIQUE, created INTEGER NOT NULL,
  last_seen INTEGER NOT NULL DEFAULT 0, revoked INTEGER NOT NULL DEFAULT 0, info TEXT NOT NULL DEFAULT '{}', address TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS retired (fingerprint TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS updates (worker INTEGER PRIMARY KEY, version TEXT NOT NULL, at INTEGER NOT NULL, actor TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS pairing (code TEXT PRIMARY KEY, created INTEGER NOT NULL, expires INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0, actor TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS pairing_failures (t INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS analyses (id INTEGER PRIMARY KEY AUTOINCREMENT, sha256 TEXT NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL, size INTEGER NOT NULL,
  source TEXT NOT NULL, actor TEXT NOT NULL DEFAULT '', state TEXT NOT NULL, priority INTEGER NOT NULL DEFAULT 0, passwords TEXT NOT NULL DEFAULT '[]',
  created INTEGER NOT NULL, started INTEGER NOT NULL DEFAULT 0, finished INTEGER NOT NULL DEFAULT 0, attempts INTEGER NOT NULL DEFAULT 0,
  worker INTEGER, lease TEXT NOT NULL DEFAULT '', lease_until INTEGER NOT NULL DEFAULT 0, engine TEXT NOT NULL DEFAULT '', image TEXT NOT NULL DEFAULT '',
  duration_ms INTEGER NOT NULL DEFAULT 0, score INTEGER, verdict TEXT NOT NULL DEFAULT '', summary TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT '', ai TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS analyses_sha ON analyses (sha256, id);
CREATE INDEX IF NOT EXISTS analyses_state ON analyses (state, priority, id);
CREATE TABLE IF NOT EXISTS reports (analysis INTEGER PRIMARY KEY, report TEXT NOT NULL, preview BLOB NOT NULL DEFAULT x'');
CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY AUTOINCREMENT, qid TEXT NOT NULL, created INTEGER NOT NULL, sender TEXT NOT NULL DEFAULT '',
  rcpts TEXT NOT NULL DEFAULT '[]', mid TEXT NOT NULL DEFAULT '', state TEXT NOT NULL DEFAULT 'livré', deadline INTEGER NOT NULL DEFAULT 0, closed INTEGER NOT NULL DEFAULT 0,
  reason TEXT NOT NULL DEFAULT '', alerted INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS messages_qid ON messages (qid, id);
CREATE INDEX IF NOT EXISTS messages_state ON messages (state);
CREATE TABLE IF NOT EXISTS parts (message INTEGER NOT NULL, analysis INTEGER NOT NULL, name TEXT NOT NULL, PRIMARY KEY (message, analysis, name));
CREATE INDEX IF NOT EXISTS parts_analysis ON parts (analysis);
"""
SCHEMA_MARK = zlib.crc32(SCHEMA.encode()) & 0x7FFFFFFF        # change avec le schéma : une base créée par une version précédente reçoit les nouvelles tables
# États d'un message : prêt (Rspamd n'a pas encore dit ce qu'il en fait), livré, quarantaine ou rejeté (décision des règles),
# retenu (attend un verdict), libéré, gardé, traité (sorti de la quarantaine à la main pendant l'analyse).


def _extension(name: str) -> str:
    return re.split(r"[\\/]", name)[-1].lower().rstrip(" .").rpartition(".")[2]


class StoreError(Exception):
    """Opération refusée (message affichable)."""


UPDATE_STATES = ("", "current", "pending", "updating", "failed")


def clean_update(told) -> dict:
    """État de mise à jour annoncé par une autre machine (updater/spambuntu_update_node.py) : champs connus, bornés. Le message est un texte
    libre : à échapper à l'affichage."""
    told = told if isinstance(told, dict) else {}
    said = {k: told[k] if isinstance(told.get(k), str) else "" for k in ("state", "version", "message")}
    at = told.get("at")
    return {"state": said["state"] if said["state"] in UPDATE_STATES else "", "version": re.sub(r"[^0-9A-Za-z.+-]", "", said["version"])[:60],
            "message": re.sub(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff]", " ", said["message"])[:600],
            "at": at if type(at) is int and 0 <= at < 1 << 40 else 0}


def update_view(info: dict, version: str, now: float | None = None, follow: bool = True, asked: int = 0, busy: int = 0, who: str = "Ce worker") -> dict:
    """Où en est un worker ou un nœud par rapport à la version de la passerelle : « current », « pending », « updating » ou « failed ».
    `asked` : heure de la dernière demande de la console pour cette version. `update_due` : il la prendra sans qu'on lui demande rien de plus."""
    now, mine = now or time.time(), info.get("version", "")
    told = info.get("update") or {}
    about, at = told.get("version") == version, told.get("at", 0)
    out = {"version": mine, "update_message": told.get("message", "") if about else "", "updated_at": at, "update_due": bool(follow or asked)}
    if about and told["state"] == "updating":
        if now - at < 3600:
            return {**out, "update": "updating"}
        return {**out, "update": "failed", "update_message": f"La mise à jour a été interrompue : {who[0].lower()}{who[1:]} réessaiera de lui-même"}
    if mine == version:
        return {**out, "update": "current"}
    if about and told["state"] == "failed" and asked <= at:
        return {**out, "update": "failed"}
    if not mine:
        out["update_message"] = f"{who} ne s'est pas encore connecté"
    elif not told.get("state"):
        out["update_message"] = f"{who} n'a encore jamais demandé de mise à jour à la passerelle"
    elif about and told["state"] == "pending" and out["update_message"]:
        pass                                                        # il a dit lui-même ce qu'il attend
    elif out["update_due"]:
        out["update_message"] = f"{who} finit son analyse avant de prendre cette version" if busy else f"{who} prendra cette version dans les deux minutes"
    else:
        out["update_message"] = f"{who} attend votre demande"
    return {**out, "update": "pending"}


def clean_workers(raw) -> list:
    """Liste de workers venue d'une sauvegarde : contrôlée champ par champ. StoreError si elle ne convient pas."""
    if not isinstance(raw, list) or len(raw) > 1000:
        raise StoreError("Liste de workers invalide")
    out = {}
    for w in raw:
        date = lambda key: isinstance(w.get(key), int) and not isinstance(w[key], bool) and 0 <= w[key] < 1 << 40      # noqa: E731, B023
        if not isinstance(w, dict) or set(w) != {"name", "fingerprint", "created", "revoked"} or not date("created") or not date("revoked") \
                or not isinstance(w["name"], str) or not re.fullmatch(r"[^\x00-\x1f\x7f]{1,60}", w["name"]) \
                or not isinstance(w["fingerprint"], str) or not SHA_RE.fullmatch(w["fingerprint"]):
            raise StoreError("Liste de workers invalide")
        out[w["fingerprint"]] = w
    return list(out.values())


class Store:
    def __init__(self, root: Path = ROOT):
        self.root = Path(root)
        self.samples = self.root / "echantillons"
        self.path = self.root / "file.db"

    @contextlib.contextmanager
    def db(self, write: bool = False):
        fresh = not self.path.exists()
        conn = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA trusted_schema = OFF")
            conn.execute("PRAGMA synchronous = NORMAL")
            if fresh:
                with contextlib.suppress(OSError):
                    os.chmod(self.path, 0o660)
                conn.execute("PRAGMA journal_mode = WAL")
            if conn.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_MARK:
                conn.executescript(SCHEMA)
                conn.execute(f"PRAGMA user_version = {SCHEMA_MARK}")
            if write:
                conn.execute("BEGIN IMMEDIATE")
            yield conn
            if write:
                conn.execute("COMMIT")
        except BaseException:
            if write and conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    # ------------------------------------------------------------------ échantillons

    def sample_path(self, sha256: str) -> Path:
        if not SHA_RE.fullmatch(sha256):
            raise StoreError("Empreinte invalide")
        return self.samples / sha256[:2] / sha256

    def _put_sample(self, data: bytes, sha256: str) -> None:
        path = self.sample_path(sha256)
        if path.is_file():
            os.utime(path)
            return
        used = sum(p.stat().st_size for p in self.samples.glob("*/*") if p.is_file()) if self.samples.is_dir() else 0
        if used + len(data) > MAX_STORE:
            raise StoreError("Espace des échantillons plein")
        for directory in (self.samples, path.parent):
            if not directory.is_dir():
                directory.mkdir(exist_ok=True)
                with contextlib.suppress(OSError):
                    os.chmod(directory, 0o2770)
        tmp = path.with_name(f".{secrets.token_hex(6)}")
        with open(tmp, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, 0o640)
        os.replace(tmp, path)

    # ------------------------------------------------------------------ dépôt

    @staticmethod
    def _same(db, sha256: str, states: str, name: str, kind: str):
        """Analyse la plus récente du même contenu ouvert de la même façon : une page .html rejouée en .hta est un autre fichier."""
        rows = db.execute(f"SELECT * FROM analyses WHERE sha256 = ? AND state IN {states} ORDER BY id DESC LIMIT 20", (sha256,)).fetchall()
        return next((r for r in rows if r["kind"] == kind and _extension(r["name"]) == _extension(name)), None)

    def known(self, sha256: str, report_days: int, name: str, kind: str, passwords=(), now: float | None = None) -> dict | None:
        """Dernière analyse terminée de cet échantillon, encore valable."""
        now = now or time.time()
        with self.db() as db:
            row = self._same(db, sha256, "('fini', 'échec')", name, kind)
            report = db.execute("SELECT report FROM reports WHERE analysis = ?", (row["id"],)).fetchone() if row is not None and passwords else None
        if report is not None:                                  # archive restée fermée, dont ce message donne enfin le mot de passe
            seen = {b["id"] for b in json.loads(report["report"]).get("behaviors", [])}
            if "encrypted_archive" in seen and "password_in_mail" not in seen:
                return None
        if row is None or row["state"] == "échec" and not row["attempts"] or row["finished"] < now - (report_days * 86400 if row["state"] == "fini" else RETRY_FAILED):
            return None
        return dict(row)

    def submit(self, data: bytes, name: str, kind: str, *, source: str = "courrier", actor: str = "", passwords=(), priority: int = 0,
               report_days: int = 90, force: bool = False, now: float | None = None) -> dict:
        """Dépose un échantillon. Renvoie l'analyse : une déjà terminée (jamais rejouée sans `force`), une en cours, ou une nouvelle."""
        now = int(now or time.time())
        sha256 = hashlib.sha256(data).hexdigest()
        if not force:
            done = self.known(sha256, report_days, name, kind, passwords, now)
            if done:
                return done
        with self.db(write=True) as db:
            row = self._same(db, sha256, "('attente', 'cours', 'rapport')", name, kind)
            if row:
                merged = list(dict.fromkeys([*json.loads(row["passwords"]), *passwords]))[:10]
                if row["state"] == "attente" and passwords:
                    db.execute("UPDATE analyses SET passwords = ? WHERE id = ?", (json.dumps(merged, ensure_ascii=False), row["id"]))
                if priority > row["priority"]:
                    db.execute("UPDATE analyses SET priority = ? WHERE id = ?", (priority, row["id"]))
                return dict(row)
            if db.execute("SELECT count(*) FROM analyses WHERE state = 'attente'").fetchone()[0] >= MAX_QUEUE:
                raise StoreError("File d'attente du sandbox pleine")
            self._put_sample(data, sha256)
            cur = db.execute("INSERT INTO analyses (sha256, name, kind, size, source, actor, state, priority, passwords, created) VALUES (?,?,?,?,?,?,'attente',?,?,?)",
                             (sha256, name[:200], kind, len(data), source, actor[:64], priority, json.dumps(list(passwords)[:10], ensure_ascii=False), now))
            return dict(db.execute("SELECT * FROM analyses WHERE id = ?", (cur.lastrowid,)).fetchone())

    def refuse(self, data: bytes, name: str, kind: str, error: str, now: float | None = None) -> dict:
        """Trace d'un échantillon que la file n'a pas pu prendre : une analyse échouée sans aucun essai, que le prochain dépôt retente."""
        now, sha256 = int(now or time.time()), hashlib.sha256(data).hexdigest()
        with self.db(write=True) as db:
            row = self._same(db, sha256, "('échec')", name, kind)
            if row and not row["attempts"] and row["finished"] > now - RETRY_FAILED:
                return dict(row)
            cur = db.execute("INSERT INTO analyses (sha256, name, kind, size, source, state, created, finished, error) VALUES (?,?,?,?,'courrier','échec',?,?,?)",
                             (sha256, name[:200], kind, len(data), now, now, error[:300]))
            return dict(db.execute("SELECT * FROM analyses WHERE id = ?", (cur.lastrowid,)).fetchone())

    def rerun(self, analysis: int, actor: str, now: float | None = None) -> int:
        old = self.get(analysis)
        if old is None:
            raise StoreError("Analyse introuvable")
        try:
            data = self.sample_path(old["sha256"]).read_bytes()
        except OSError:
            raise StoreError("L'échantillon n'est plus conservé : déposez de nouveau le fichier") from None
        return self.submit(data, old["name"], old["kind"], source="relance", actor=actor, priority=5, force=True, now=now)["id"]

    # ------------------------------------------------------------------ messages liés

    def link(self, qid: str, sender: str, rcpts: list, mid: str, parts: list, now: float | None = None) -> int:
        """Rattache un message à ses analyses. `parts` : [(identifiant d'analyse, nom de la pièce)]. Son sort est connu à `settle`."""
        now = int(now or time.time())
        with self.db(write=True) as db:
            cur = db.execute("INSERT INTO messages (qid, created, sender, rcpts, mid, state) VALUES (?,?,?,?,?,?)",
                             (qid, now, sender[:320], json.dumps(rcpts[:50], ensure_ascii=False), mid[:300], "prêt"))
            db.executemany("INSERT OR IGNORE INTO parts VALUES (?,?,?)", [(cur.lastrowid, a, n[:200]) for a, n in parts])
            return cur.lastrowid

    def settle(self, qid: str, action: str, hold: bool, minutes: int, now: float | None = None) -> bool:
        """Rspamd annonce la décision des règles pour un message rattaché à une analyse. True : il doit être retenu, et
        ce service répond désormais de sa libération."""
        now = int(now or time.time())
        passing = action in ("no action", "add header")
        state = "retenu" if passing and hold else {"reject": "rejeté", "quarantine": "quarantaine", "soft reject": "différé", "greylist": "différé"}.get(action, "livré")
        with self.db(write=True) as db:
            row = db.execute("SELECT id FROM messages WHERE qid = ? AND state = 'prêt' AND created > ? ORDER BY id DESC LIMIT 1", (qid, now - 600)).fetchone()
            if row is None:
                return False
            db.execute("UPDATE messages SET state = ?, deadline = ? WHERE id = ?", (state, now + minutes * 60 if state == "retenu" else 0, row["id"]))
            if state == "retenu":
                db.execute("UPDATE analyses SET priority = 10 WHERE state = 'attente' AND id IN (SELECT analysis FROM parts WHERE message = ?)", (row["id"],))
        return state == "retenu"

    def messages(self, state: str) -> list:
        with self.db() as db:
            rows = [dict(r) for r in db.execute("SELECT * FROM messages WHERE state = ? ORDER BY id LIMIT 1000", (state,))]
            for row in rows:
                row["analyses"] = [dict(r) for r in db.execute(
                    "SELECT a.id, a.state, a.verdict, a.score, a.summary, a.error, a.sha256, p.name FROM parts p JOIN analyses a ON a.id = p.analysis WHERE p.message = ?", (row["id"],))]
                row["rcpts"] = json.loads(row["rcpts"])
        return rows

    def close_message(self, ident: int, state: str, reason: str = "", now: float | None = None) -> None:
        with self.db(write=True) as db:
            db.execute("UPDATE messages SET state = ?, reason = ?, closed = ? WHERE id = ?", (state, reason[:400], int(now or time.time()), ident))

    def late(self, since: float) -> list:
        """Messages déjà livrés dont une pièce vient d'être jugée dangereuse, pas encore signalés."""
        with self.db() as db:
            rows = [dict(r) for r in db.execute(
                "SELECT m.id, m.qid, m.sender, m.rcpts, m.mid, a.id AS analysis, a.verdict, a.score, a.summary, a.sha256, p.name FROM messages m JOIN parts p ON p.message = m.id "
                "JOIN analyses a ON a.id = p.analysis WHERE m.alerted = 0 AND m.state IN ('livré', 'libéré') AND a.state = 'fini' AND a.verdict IN ('suspicious', 'malicious') "
                "AND a.finished >= m.created AND m.created > ? ORDER BY a.score DESC LIMIT 500", (int(since),))]
        for r in rows:
            r["rcpts"] = json.loads(r["rcpts"])
        return rows

    def alerted(self, ident: int) -> None:
        with self.db(write=True) as db:
            db.execute("UPDATE messages SET alerted = 1 WHERE id = ?", (ident,))

    # ------------------------------------------------------------------ travail des workers

    def reap(self, now: float | None = None) -> int:
        """Baux expirés : l'analyse retourne dans la file, ou échoue après MAX_ATTEMPTS essais."""
        now = int(now or time.time())
        with self.db(write=True) as db:
            rows = db.execute("SELECT id, attempts FROM analyses WHERE state = 'cours' AND lease_until < ?", (now,)).fetchall()
            for r in rows:
                if r["attempts"] >= MAX_ATTEMPTS:
                    db.execute("UPDATE analyses SET state = 'échec', finished = ?, error = ?, lease = '', passwords = '[]' WHERE id = ?",
                               (now, f"Le worker n'a pas rendu de rapport ({r['attempts']} essais)", r["id"]))
                else:
                    db.execute("UPDATE analyses SET state = 'attente', lease = '', worker = NULL WHERE id = ?", (r["id"],))
        return len(rows)

    def lease(self, worker: int, now: float | None = None) -> dict | None:
        now = int(now or time.time())
        self.reap(now)
        with self.db(write=True) as db:
            row = db.execute("SELECT * FROM analyses WHERE state = 'attente' ORDER BY priority DESC, id LIMIT 1").fetchone()
            if row is None:
                return None
            token = secrets.token_hex(16)
            db.execute("UPDATE analyses SET state = 'cours', worker = ?, lease = ?, lease_until = ?, attempts = attempts + 1, started = ? WHERE id = ?",
                       (worker, token, now + LEASE, now, row["id"]))
            return {**dict(row), "lease": token}

    def _leased(self, db, worker: int, analysis: int, token: str):
        row = db.execute("SELECT * FROM analyses WHERE id = ? AND state = 'cours' AND worker = ?", (analysis, worker)).fetchone()
        if row is None or not token or not secrets.compare_digest(row["lease"], token):
            raise StoreError("Cette analyse n'est plus confiée à ce worker")
        return row

    def extend(self, worker: int, analysis: int, token: str, now: float | None = None) -> None:
        with self.db(write=True) as db:
            self._leased(db, worker, analysis, token)
            db.execute("UPDATE analyses SET lease_until = ? WHERE id = ?", (int(now or time.time()) + LEASE, analysis))

    def leased_sample(self, worker: int, analysis: int, token: str) -> Path:
        with self.db() as db:
            return self.sample_path(self._leased(db, worker, analysis, token)["sha256"])

    def report(self, worker: int, analysis: int, token: str, guest: dict, preview: bytes, info: dict) -> None:
        with self.db(write=True) as db:
            row = self._leased(db, worker, analysis, token)
            if guest["sample"]["sha256"] != row["sha256"]:
                raise StoreError("Le rapport porte sur un autre échantillon")
            db.execute("INSERT OR REPLACE INTO reports VALUES (?,?,?)", (analysis, json.dumps(guest, ensure_ascii=False), preview))
            db.execute("UPDATE analyses SET state = 'rapport', lease = '', engine = ?, image = ?, duration_ms = ? WHERE id = ?",
                       (info["engine"], info["image"], info["duration_ms"], analysis))

    def fail(self, worker: int, analysis: int, token: str, reason: str, final: bool, now: float | None = None) -> None:
        now = int(now or time.time())
        with self.db(write=True) as db:
            row = self._leased(db, worker, analysis, token)
            if final or row["attempts"] >= MAX_ATTEMPTS:
                db.execute("UPDATE analyses SET state = 'échec', finished = ?, error = ?, lease = '', passwords = '[]' WHERE id = ?", (now, reason[:300], analysis))
            else:                                               # nouvel essai après une courte pause (le bail sert de minuterie)
                db.execute("UPDATE analyses SET error = ?, lease = '', lease_until = ? WHERE id = ?", (reason[:300], now + 15 * row["attempts"], analysis))

    # ------------------------------------------------------------------ verdicts

    def reported(self) -> list:
        with self.db() as db:
            return [dict(r) for r in db.execute("SELECT * FROM analyses WHERE state = 'rapport' ORDER BY priority DESC, id LIMIT 50")]

    def finish(self, analysis: int, verdict: str, score: int, summary: str, ai: dict | None, now: float | None = None) -> None:
        with self.db(write=True) as db:
            db.execute("UPDATE analyses SET state = 'fini', finished = ?, verdict = ?, score = ?, summary = ?, ai = ?, error = '', passwords = '[]' WHERE id = ?",
                       (int(now or time.time()), verdict, score, summary[:400], json.dumps(ai, ensure_ascii=False) if ai else "", analysis))

    def get(self, analysis: int) -> dict | None:
        with self.db() as db:
            row = db.execute("SELECT * FROM analyses WHERE id = ?", (analysis,)).fetchone()
        return dict(row) if row else None

    def get_report(self, analysis: int) -> tuple:
        """(rapport, aperçu PNG) ou (None, b"")."""
        with self.db() as db:
            row = db.execute("SELECT report, preview FROM reports WHERE analysis = ?", (analysis,)).fetchone()
        return (json.loads(row["report"]), bytes(row["preview"])) if row else (None, b"")

    def links(self, analysis: int, limit: int = 50) -> list:
        with self.db() as db:
            rows = [dict(r) for r in db.execute("SELECT m.qid, m.created, m.sender, m.rcpts, m.state, m.reason, m.closed, p.name FROM parts p JOIN messages m ON m.id = p.message "
                                                "WHERE p.analysis = ? ORDER BY m.id DESC LIMIT ?", (analysis, limit))]
        for r in rows:
            r["rcpts"] = json.loads(r["rcpts"])
        return rows

    def lookup(self, qid: str = "", around: float = 0, hashes=()) -> list:
        """Analyses d'un message (Postfix réutilise ses identifiants : `around` est son heure d'arrivée) ou, pour chaque empreinte, la dernière terminée."""
        columns = "a.id, a.sha256, a.name, a.state, a.verdict, a.score, a.summary"
        with self.db() as db:
            if qid:
                rows = db.execute(f"SELECT DISTINCT {columns} FROM messages m JOIN parts p ON p.message = m.id JOIN analyses a ON a.id = p.analysis "
                                  "WHERE m.qid = ? AND abs(m.created - ?) <= 1800 ORDER BY a.score DESC, a.id LIMIT 30", (qid, int(around))).fetchall()
            else:
                marks = ",".join("?" * len(hashes))
                rows = db.execute(f"SELECT {columns} FROM analyses a WHERE a.id IN (SELECT max(id) FROM analyses WHERE state = 'fini' AND sha256 IN ({marks}) GROUP BY sha256)", list(hashes)).fetchall()
        return [dict(r) for r in rows]

    def search(self, *, verdict: str = "", text: str = "", since: float = 0, state: str = "", offset: int = 0, limit: int = 50) -> tuple:
        """(lignes, total). `state` : « actif » (en attente ou en cours) ou vide."""
        where, args = ["a.created >= ?"], [int(since)]
        if verdict == "error":
            where.append("a.state = 'échec'")
        elif verdict:
            where.append("a.verdict = ?")
            args.append(verdict)
        if state == "actif":
            where.append("a.state IN ('attente', 'cours', 'rapport')")
        if text:
            like = "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            where.append("(a.name LIKE ? ESCAPE '\\' OR a.sha256 LIKE ? ESCAPE '\\' OR a.summary LIKE ? ESCAPE '\\' OR EXISTS (SELECT 1 FROM parts p JOIN messages m ON m.id = p.message "
                         "WHERE p.analysis = a.id AND (m.qid LIKE ? ESCAPE '\\' OR m.sender LIKE ? ESCAPE '\\' OR m.rcpts LIKE ? ESCAPE '\\')))")
            args += [like] * 6
        clause = " AND ".join(where)
        with self.db() as db:
            total = db.execute(f"SELECT count(*) FROM analyses a WHERE {clause}", args).fetchone()[0]
            rows = [dict(r) for r in db.execute(
                "SELECT a.id, a.sha256, a.name, a.kind, a.size, a.source, a.state, a.created, a.started, a.finished, a.duration_ms, a.engine, a.score, a.verdict, a.summary, a.error, "
                "(SELECT count(*) FROM parts p WHERE p.analysis = a.id) AS links, "
                "(SELECT m.sender FROM parts p JOIN messages m ON m.id = p.message WHERE p.analysis = a.id ORDER BY m.id DESC LIMIT 1) AS sender, "
                "(SELECT m.state FROM parts p JOIN messages m ON m.id = p.message WHERE p.analysis = a.id ORDER BY m.id DESC LIMIT 1) AS message_state "
                f"FROM analyses a WHERE {clause} ORDER BY a.id DESC LIMIT ? OFFSET ?", [*args, max(1, min(limit, 200)), max(0, offset)])]
        return rows, total

    def counts(self, since: float) -> dict:
        with self.db() as db:
            out = {r["k"]: r["n"] for r in db.execute(
                "SELECT CASE WHEN state = 'fini' THEN verdict WHEN state = 'échec' THEN 'error' ELSE 'active' END AS k, count(*) AS n FROM analyses "
                "WHERE created >= ? OR state IN ('attente', 'cours', 'rapport') GROUP BY k", (int(since),))}
            out["held"] = db.execute("SELECT count(*) FROM messages WHERE state = 'retenu'").fetchone()[0]
            out["late"] = db.execute("SELECT count(*) FROM messages WHERE alerted = 1 AND created >= ?", (int(since),)).fetchone()[0]
        return {k: out.get(k, 0) for k in ("clean", "suspicious", "malicious", "error", "active", "held", "late")}

    # ------------------------------------------------------------------ workers

    def workers(self) -> list:
        with self.db() as db:
            rows = [dict(r) for r in db.execute("SELECT w.*, (SELECT count(*) FROM analyses a WHERE a.worker = w.id AND a.state = 'fini') AS done, "
                                                "(SELECT count(*) FROM analyses a WHERE a.worker = w.id AND a.state = 'cours') AS busy FROM workers w ORDER BY w.revoked, w.id")]
        for r in rows:
            r["info"] = json.loads(r["info"])
        return rows

    def alive(self, now: float | None = None) -> int:
        """Workers capables de travailler maintenant."""
        now = int(now or time.time())
        with self.db() as db:
            rows = db.execute("SELECT info FROM workers WHERE revoked = 0 AND last_seen > ?", (now - ALIVE,)).fetchall()
        return sum(1 for r in rows if json.loads(r["info"]).get("engine"))

    def worker_by_fingerprint(self, fingerprint: str) -> dict | None:
        with self.db() as db:
            row = db.execute("SELECT * FROM workers WHERE fingerprint = ? AND revoked = 0", (fingerprint,)).fetchone()
        return dict(row) if row else None

    def seen(self, worker: int, address: str, info: dict | None = None, now: float | None = None) -> None:
        with self.db(write=True) as db:
            db.execute("UPDATE workers SET last_seen = ?, address = ? WHERE id = ?", (int(now or time.time()), address, worker))
            if info is not None:
                db.execute("UPDATE workers SET info = ? WHERE id = ?", (json.dumps(info, ensure_ascii=False), worker))

    def revoke(self, worker: int, now: float | None = None) -> None:
        """Le certificat est refusé dès la requête suivante ; les analyses en cours repartent dans la file."""
        with self.db(write=True) as db:
            if not db.execute("UPDATE workers SET revoked = ? WHERE id = ? AND revoked = 0", (int(now or time.time()), worker)).rowcount:
                raise StoreError("Worker introuvable ou déjà révoqué")
            db.execute("UPDATE analyses SET state = 'attente', worker = NULL, lease = '' WHERE worker = ? AND state = 'cours'", (worker,))

    def forget(self, worker: int) -> None:
        with self.db(write=True) as db:
            row = db.execute("SELECT fingerprint FROM workers WHERE id = ? AND revoked != 0", (worker,)).fetchone()
            if row is None:
                raise StoreError("Révoquez d'abord ce worker")
            db.execute("INSERT OR IGNORE INTO retired VALUES (?)", (row["fingerprint"],))          # restaurer une ancienne sauvegarde ne lui rend pas l'accès
            db.execute("DELETE FROM workers WHERE id = ?", (worker,))
            db.execute("DELETE FROM updates WHERE worker = ?", (worker,))

    # ------------------------------------------------------------------ version des workers

    def request_update(self, worker: int, version: str, actor: str = "", now: float | None = None) -> None:
        """Demande de la console : ce worker doit passer à cette version, tout de suite s'il vient d'échouer."""
        with self.db(write=True) as db:
            if not db.execute("SELECT 1 FROM workers WHERE id = ? AND revoked = 0", (worker,)).fetchone():
                raise StoreError("Worker introuvable ou révoqué")
            db.execute("INSERT OR REPLACE INTO updates VALUES (?,?,?,?)", (worker, version[:60], int(now or time.time()), actor[:64]))

    def requested_update(self, worker: int, version: str) -> int:
        """Heure de la demande qui porte sur cette version, ou 0."""
        with self.db() as db:
            row = db.execute("SELECT at FROM updates WHERE worker = ? AND version = ?", (worker, version)).fetchone()
        return row["at"] if row else 0

    def worker_status(self, worker: int, now: float | None = None) -> dict:
        """Ce que la passerelle sait de ce worker : version et moteur annoncés, secondes depuis son dernier contact, analyses en cours."""
        with self.db() as db:
            row = db.execute("SELECT info, last_seen FROM workers WHERE id = ?", (worker,)).fetchone()
            busy = db.execute("SELECT count(*) FROM analyses WHERE worker = ? AND state = 'cours'", (worker,)).fetchone()[0]
        info = json.loads(row["info"]) if row else {}
        return {"version": info.get("version", ""), "engine": info.get("engine", ""), "busy": busy, "age": max(0, int(now or time.time()) - row["last_seen"]) if row else -1}

    # Ce qu'une sauvegarde garde des workers : de quoi les reconnaître. Leur état (dernier contact, moteur) revient à la première connexion.
    def export_workers(self) -> list:
        with self.db() as db:
            return [dict(r) for r in db.execute("SELECT name, fingerprint, created, revoked FROM workers ORDER BY fingerprint")]

    def import_workers(self, raw, replace: bool = False) -> int:
        """Reprend les workers d'une sauvegarde ; renvoie le nombre d'ajouts. Un worker révoqué ici le reste, même si la sauvegarde est plus
        ancienne. `replace` : l'autorité a changé avec la restauration, les workers absents de la sauvegarde ne peuvent plus se connecter."""
        workers, added = clean_workers(raw), 0
        with self.db(write=True) as db:
            retired = {r["fingerprint"] for r in db.execute("SELECT fingerprint FROM retired")}
            for w in workers:
                if w["fingerprint"] in retired:
                    continue
                known = db.execute("UPDATE workers SET name = ?, revoked = CASE WHEN revoked != 0 THEN revoked ELSE ? END WHERE fingerprint = ?",
                                   (w["name"], w["revoked"], w["fingerprint"])).rowcount
                if not known:
                    db.execute("INSERT INTO workers (name, fingerprint, created, revoked) VALUES (?,?,?,?)", (w["name"], w["fingerprint"], w["created"], w["revoked"]))
                    added += 1
            if replace:
                keep = {w["fingerprint"] for w in workers}
                for r in db.execute("SELECT id, fingerprint FROM workers").fetchall():
                    if r["fingerprint"] not in keep:
                        db.execute("UPDATE analyses SET state = 'attente', worker = NULL, lease = '' WHERE worker = ? AND state = 'cours'", (r["id"],))
                        db.execute("DELETE FROM workers WHERE id = ?", (r["id"],))
        return added

    # ------------------------------------------------------------------ appairage

    @staticmethod
    def _digest(secret: str) -> str:
        return hashlib.sha256(b"spambuntu-pairing|" + secret.encode("ascii", "replace")).hexdigest()

    def new_pairing(self, secret: str, actor: str, now: float | None = None) -> int:
        """Enregistre un code (seulement son empreinte). Un nouveau code annule les précédents. Renvoie l'heure d'expiration."""
        now = int(now or time.time())
        with self.db(write=True) as db:
            db.execute("DELETE FROM pairing")
            db.execute("DELETE FROM pairing_failures")
            db.execute("INSERT INTO pairing (code, created, expires, actor) VALUES (?,?,?,?)", (self._digest(secret), now, now + PAIRING_TTL, actor[:64]))
        return now + PAIRING_TTL

    def pairing_state(self, now: float | None = None) -> dict | None:
        now = int(now or time.time())
        with self.db() as db:
            row = db.execute("SELECT created, expires, used FROM pairing ORDER BY created DESC LIMIT 1").fetchone()
        return {"expires": row["expires"], "used": bool(row["used"]), "valid": not row["used"] and row["expires"] > now} if row else None

    def use_pairing(self, secret: str, now: float | None = None) -> None:
        """Consomme un code. Dix erreurs en 15 minutes bloquent l'appairage : un code ne se devine pas."""
        now, error = int(now or time.time()), ""
        with self.db(write=True) as db:
            db.execute("DELETE FROM pairing_failures WHERE t < ?", (now - PAIRING_TTL,))
            if db.execute("SELECT count(*) FROM pairing_failures").fetchone()[0] >= 10:
                error = "Trop de codes erronés : générez un nouveau code dans la console"
            else:
                row = db.execute("SELECT * FROM pairing WHERE code = ?", (self._digest(secret),)).fetchone()
                if row is None:
                    db.execute("INSERT INTO pairing_failures VALUES (?)", (now,))
                    error = "Code d'appairage inconnu"
                elif row["used"]:
                    error = "Ce code d'appairage a déjà servi"
                elif row["expires"] <= now:
                    error = "Ce code d'appairage a expiré (15 minutes)"
                else:
                    db.execute("UPDATE pairing SET used = 1 WHERE code = ?", (row["code"],))
        if error:
            raise StoreError(error)

    def add_worker(self, name: str, fingerprint: str, address: str, now: float | None = None) -> int:
        with self.db(write=True) as db:
            return db.execute("INSERT INTO workers (name, fingerprint, created, address) VALUES (?,?,?,?)", (name[:60], fingerprint, int(now or time.time()), address)).lastrowid

    # ------------------------------------------------------------------ rétention

    def purge(self, report_days: int, sample_days: int, now: float | None = None) -> dict:
        """Supprime les rapports et échantillons périmés. Un échantillon en attente d'analyse n'est jamais supprimé."""
        now = int(now or time.time())
        with self.db(write=True) as db:
            limit = now - report_days * 86400
            gone = db.execute("DELETE FROM analyses WHERE state IN ('fini', 'échec') AND finished < ?", (limit,)).rowcount
            db.execute("DELETE FROM reports WHERE analysis NOT IN (SELECT id FROM analyses)")
            db.execute("DELETE FROM parts WHERE analysis NOT IN (SELECT id FROM analyses)")
            db.execute("UPDATE messages SET state = 'livré' WHERE state = 'prêt' AND created < ?", (now - 600,))
            db.execute("DELETE FROM messages WHERE state != 'retenu' AND (created < ? OR id NOT IN (SELECT message FROM parts))", (limit,))
            busy = {r["sha256"] for r in db.execute("SELECT DISTINCT sha256 FROM analyses WHERE state IN ('attente', 'cours', 'rapport')")}
        files = 0
        for path in self.samples.glob("*/*") if self.samples.is_dir() else ():
            with contextlib.suppress(OSError):
                if path.name not in busy and path.stat().st_mtime < now - sample_days * 86400 - 60:
                    path.unlink()
                    files += 1
        return {"analyses": gone, "samples": files}

    def has_sample(self, sha256: str) -> bool:
        return self.sample_path(sha256).is_file()
