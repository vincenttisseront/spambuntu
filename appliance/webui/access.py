"""Accès à la console : sessions, limitation des tentatives, comptes et droits de la requête en cours.

État propre à la console, partagé par ses processus : une base SQLite (/var/lib/spambuntu/console/console.db) avec les
sessions ouvertes, les échecs de connexion et les blocages. Aucun secret : ni mot de passe, ni code, seulement des
condensés d'identifiants de session. Les comptes, eux, appartiennent à root (admin/spambuntu_accounts.py) ; la console
en lit une vue sans secret, relue dès qu'elle change : une session est fermée partout dès que root change le compte.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import secrets
import sqlite3
import time
from pathlib import Path

import spambuntu_accounts as accounts

WINDOW = 300                                    # fenêtre de comptage des échecs (secondes)
MAX_FAILURES = 8                                # échecs d'une même adresse avant blocage
MAX_USER_FAILURES = 20                          # échecs sur un même compte, toutes adresses confondues
BLOCKS = (60, 300, 900, 3600)                   # durée des blocages successifs
FORGET = 86400                                  # au-delà, le prochain blocage repart de la plus courte durée
PENDING_TTL, PENDING_TRIES = 300, 5
SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, user TEXT, gen INTEGER, ticket TEXT, created REAL, seen REAL, ip TEXT, agent TEXT);
CREATE TABLE IF NOT EXISTS pending(id TEXT PRIMARY KEY, user TEXT, challenge TEXT, created REAL, tries INTEGER);
CREATE TABLE IF NOT EXISTS failures(scope TEXT, t REAL);
CREATE INDEX IF NOT EXISTS failures_scope ON failures(scope, t);
CREATE TABLE IF NOT EXISTS blocks(scope TEXT PRIMARY KEY, level INTEGER, until REAL, last REAL);
CREATE TABLE IF NOT EXISTS known(user TEXT, ip TEXT, last REAL, PRIMARY KEY(user, ip));
CREATE TABLE IF NOT EXISTS calls(token TEXT, minute INTEGER, n INTEGER, PRIMARY KEY(token, minute));
CREATE TABLE IF NOT EXISTS used(token TEXT PRIMARY KEY, last REAL, ip TEXT);
"""


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def network_of(ip: str) -> str:
    """Adresse comptée pour la limitation : une IPv6 compte pour son /64 (un poste en a des milliards)."""
    import ipaddress
    try:
        address = ipaddress.ip_address(str(ip).split("%")[0])
    except ValueError:
        return "?"
    address = getattr(address, "ipv4_mapped", None) or address
    return str(address) if address.version == 4 else str(ipaddress.ip_network(f"{address}/64", strict=False))


class ConsoleState:
    """Base partagée par les processus de la console."""

    def __init__(self, path: Path):
        self.path = Path(path)

    @contextlib.contextmanager
    def db(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        new = not self.path.exists()
        con = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        try:
            con.row_factory = sqlite3.Row
            con.executescript("PRAGMA synchronous=NORMAL;" + SCHEMA)
            if new:
                with contextlib.suppress(OSError):
                    os.chmod(self.path, 0o600)
            self._unlock(con)
            con.execute("BEGIN IMMEDIATE")
            try:
                yield con
                con.execute("COMMIT")
            except BaseException:
                con.execute("ROLLBACK")
                raise
        finally:
            con.close()

    def _unlock(self, con) -> None:
        """« spambuntu-passwd » dépose un repère : les blocages en cours sont levés."""
        marker = self.path.parent / "unlock"
        if marker.exists():
            con.execute("DELETE FROM blocks")
            con.execute("DELETE FROM failures")
            with contextlib.suppress(OSError):
                marker.unlink()

    # ------------------------------------------------------------------ sessions

    def open_session(self, user: str, gen: int, ticket: str, ip: str, agent: str, now: float | None = None) -> str:
        now, sid = now or time.time(), secrets.token_urlsafe(32)
        with self.db() as con:
            con.execute("DELETE FROM sessions WHERE created < ? OR seen < ?", (now - 86400, now - 86400))
            con.execute("INSERT INTO sessions VALUES(?,?,?,?,?,?,?,?)", (digest(sid), user, gen, ticket, now, now, ip[:45], agent[:200]))
            con.execute("INSERT OR REPLACE INTO known VALUES(?,?,?)", (user, network_of(ip), now))
            con.execute("DELETE FROM known WHERE last < ?", (now - 90 * 86400,))
        return sid

    def session(self, sid: str, policy: dict, now: float | None = None):
        """Session valide -> dictionnaire, sinon None. `seen` n'est réécrit que toutes les 30 secondes."""
        now = now or time.time()
        with self.db() as con:
            row = con.execute("SELECT * FROM sessions WHERE id = ?", (digest(sid),)).fetchone()
            if row is None:
                return None
            if now - row["created"] > policy["session_hours"] * 3600 or now - row["seen"] > policy["idle_minutes"] * 60:
                con.execute("DELETE FROM sessions WHERE id = ?", (row["id"],))
                return None
            if now - row["seen"] > 30:
                con.execute("UPDATE sessions SET seen = ? WHERE id = ?", (now, row["id"]))
            return dict(row)

    def renew(self, sid: str, gen: int, ticket: str) -> None:
        with self.db() as con:
            con.execute("UPDATE sessions SET gen = ?, ticket = ? WHERE id = ?", (gen, ticket, digest(sid)))

    def sessions(self, policy: dict, view: dict, user: str = "", now: float | None = None) -> list:
        """Sessions encore valables, de la plus récente à la plus ancienne."""
        now = now or time.time()
        with self.db() as con:
            rows = [dict(r) for r in con.execute("SELECT * FROM sessions ORDER BY seen DESC")]
        known = view["accounts"]
        return [{k: r[k] for k in ("id", "user", "created", "seen", "ip", "agent")} for r in rows
                if (not user or r["user"] == user) and now - r["created"] <= policy["session_hours"] * 3600
                and now - r["seen"] <= policy["idle_minutes"] * 60 and known.get(r["user"], {}).get("enabled") and known[r["user"]]["gen"] == r["gen"]]

    def close(self, *, sid: str = "", ident: str = "", user: str = "", keep: str = "") -> int:
        """Ferme une session (jeton ou condensé), ou toutes celles d'un compte sauf `keep`. Renvoie le nombre fermé."""
        with self.db() as con:
            if user:
                return con.execute("DELETE FROM sessions WHERE user = ? AND id != ?", (user, digest(keep) if keep else "")).rowcount
            return con.execute("DELETE FROM sessions WHERE id = ?", (ident or digest(sid),)).rowcount

    # ------------------------------------------------------------------ second facteur en attente

    def begin(self, user: str, challenge: str, now: float | None = None) -> str:
        now, ident = now or time.time(), secrets.token_urlsafe(24)
        with self.db() as con:
            con.execute("DELETE FROM pending WHERE created < ?", (now - PENDING_TTL,))
            con.execute("INSERT INTO pending VALUES(?,?,?,?,0)", (digest(ident), user, challenge, now))
        return ident

    def pending(self, ident: str, use: bool = False, now: float | None = None):
        """Connexion qui attend son code. `use` compte un essai ; après PENDING_TRIES essais il faut recommencer."""
        now = now or time.time()
        with self.db() as con:
            row = con.execute("SELECT * FROM pending WHERE id = ? AND created >= ? AND tries < ?",
                              (digest(ident or ""), now - PENDING_TTL, PENDING_TRIES)).fetchone()
            if row is not None and use:
                con.execute("UPDATE pending SET tries = tries + 1 WHERE id = ?", (row["id"],))
            return dict(row) if row else None

    def forget(self, ident: str) -> None:
        with self.db() as con:
            con.execute("DELETE FROM pending WHERE id = ?", (digest(ident),))

    # ------------------------------------------------------------------ limitation des tentatives

    def blocked(self, ip: str, user: str = "", now: float | None = None) -> int:
        """Secondes de blocage restantes. Le blocage d'un compte épargne les adresses d'où il s'est déjà connecté :
        un attaquant ne peut donc pas empêcher l'administrateur d'entrer."""
        now, net = now or time.time(), network_of(ip)
        with self.db() as con:
            scopes = [f"ip:{net}"]
            if user and con.execute("SELECT 1 FROM known WHERE user = ? AND ip = ?", (user, net)).fetchone() is None:
                scopes.append(f"user:{user}")
            row = con.execute(f"SELECT MAX(until) AS until FROM blocks WHERE scope IN ({','.join('?' * len(scopes))})", scopes).fetchone()
        return max(0, int((row["until"] or 0) - now + 0.999))

    def fail(self, ip: str, user: str = "", now: float | None = None, limit: int = MAX_FAILURES) -> int:
        """Compte un échec. Renvoie la durée du blocage qu'il déclenche (0 sinon)."""
        now, started = now or time.time(), 0
        with self.db() as con:
            con.execute("DELETE FROM failures WHERE t < ?", (now - WINDOW,))
            for scope, maximum in ((f"ip:{network_of(ip)}", limit), (f"user:{user}", MAX_USER_FAILURES)):
                if scope == "user:":
                    continue
                con.execute("INSERT INTO failures VALUES(?,?)", (scope, now))
                if con.execute("SELECT COUNT(*) FROM failures WHERE scope = ?", (scope,)).fetchone()[0] < maximum:
                    continue
                row = con.execute("SELECT level, last FROM blocks WHERE scope = ?", (scope,)).fetchone()
                level = min(row["level"] + 1, len(BLOCKS)) if row and now - row["last"] < FORGET else 1
                con.execute("INSERT OR REPLACE INTO blocks VALUES(?,?,?,?)", (scope, level, now + BLOCKS[level - 1], now))
                con.execute("DELETE FROM failures WHERE scope = ?", (scope,))
                started = max(started, BLOCKS[level - 1])
        return started

    def succeed(self, ip: str, user: str) -> None:
        with self.db() as con:
            for scope in (f"ip:{network_of(ip)}", f"user:{user}"):
                con.execute("DELETE FROM failures WHERE scope = ?", (scope,))
            con.execute("DELETE FROM blocks WHERE scope = ?", (f"ip:{network_of(ip)}",))

    def count_call(self, token: str, limit: int, ip: str = "", now: float | None = None) -> bool:
        """Appels d'API par minute et par jeton. Faux si la limite est dépassée."""
        now = now or time.time()
        minute = int(now // 60)
        with self.db() as con:
            con.execute("INSERT OR REPLACE INTO used VALUES(?,?,?)", (token, now, ip[:45]))
            con.execute("DELETE FROM calls WHERE minute < ?", (minute - 1,))
            con.execute("INSERT INTO calls VALUES(?,?,1) ON CONFLICT(token, minute) DO UPDATE SET n = n + 1", (token, minute))
            return con.execute("SELECT n FROM calls WHERE token = ? AND minute = ?", (token, minute)).fetchone()[0] <= limit

    def token_uses(self) -> dict:
        """{jeton: (dernier appel, adresse)}."""
        with self.db() as con:
            return {r["token"]: (r["last"], r["ip"]) for r in con.execute("SELECT * FROM used")}


class AccountsView:
    """Vue publique des comptes, relue quand le fichier change."""
    EMPTY = {"accounts": {}, "roles": {}, "policy": accounts.POLICY, "tokens": {}, "directory": False}

    def __init__(self, path: Path):
        self.path, self._mark, self._data = Path(path), None, self.EMPTY

    def get(self) -> dict:
        try:
            st = self.path.stat()
            mark = (st.st_mtime_ns, st.st_size, st.st_ino)
            if mark != self._mark:
                data = json.loads(self.path.read_text(encoding="utf-8"))
                self._data, self._mark = {**self.EMPTY, **data, "policy": accounts.validate_policy(data.get("policy", {}))}, mark
        except FileNotFoundError:
            self._mark, self._data = None, self.EMPTY
        except (OSError, ValueError, accounts.AccountError):
            self._mark, self._data = None, self.EMPTY          # illisible : personne n'est connecté
        return self._data


def browser_name(agent: str) -> str:
    """« Mozilla/5.0 (Windows NT 10.0…) … Firefox/128 » -> « Firefox, Windows »."""
    agent = agent or ""
    browser = next((name for mark, name in (("Edg/", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"), ("Chrome/", "Chrome"), ("Safari/", "Safari"),
                                            ("curl/", "curl"), ("python", "Python")) if mark.lower() in agent.lower()), "Navigateur inconnu")
    system = next((name for mark, name in (("Windows", "Windows"), ("Android", "Android"), ("iPhone", "iPhone"), ("iPad", "iPad"), ("Mac OS", "macOS"),
                                           ("Linux", "Linux")) if mark in agent), "")
    return f"{browser}, {system}" if system else browser
