"""Mémoire du service des liens (SQLite) : verdicts, listes de menaces, clics, messages, correspondants habituels.

Une seule base, un seul programme qui écrit (spambuntu-linkd). Les adresses des listes de menaces sont rangées par empreinte :
une liste d'un million d'entrées tient en quelques dizaines de mégaoctets et se consulte en microsecondes.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
import sqlite3
import threading
import time
from pathlib import Path

import spambuntu_links as lk

DB_PATH = Path("/var/lib/spambuntu/links/links.db")
MAX_ENTRIES = 2_000_000
MAX_CLICKS = 200_000
MAX_ROWS = 400_000                                    # adresses et messages mémorisés au plus : la base reste sous quelques centaines de mégaoctets
KEEP_URLS = 90 * 86400
SHARED = lk.SHORTENERS | lk.FREE_HOSTS | lk.FORM_HOSTS | {d for _, domains in lk.BUILTIN_BRANDS.values() for d in domains} | {"docs.google.com", "drive.google.com", "www.google.com", "github.com", "raw.githubusercontent.com"}
KEEP_CONTACTS = 400 * 86400
SCHEMA = """
CREATE TABLE IF NOT EXISTS urls(h BLOB PRIMARY KEY, host TEXT, first REAL, last REAL, seen INTEGER, codes TEXT, explored REAL DEFAULT 0, page TEXT DEFAULT '[]', final TEXT DEFAULT '', note TEXT DEFAULT '') WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS urls_last ON urls(last);
CREATE TABLE IF NOT EXISTS bad(h BLOB PRIMARY KEY, at REAL, reason TEXT) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS domains(domain TEXT PRIMARY KEY, first REAL, last REAL, seen INTEGER, bad INTEGER DEFAULT 0) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS contacts(h BLOB PRIMARY KEY, first REAL, last REAL, seen INTEGER) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS messages(qid TEXT PRIMARY KEY, mid TEXT, sender TEXT, rcpts TEXT, at REAL) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS messages_at ON messages(at);
CREATE TABLE IF NOT EXISTS longurls(id TEXT PRIMARY KEY, url TEXT, at REAL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS clicks(id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL, qid TEXT, sender TEXT, rcpt TEXT, others INTEGER, url TEXT, host TEXT, verdict TEXT, action TEXT, reasons TEXT, ip TEXT);
CREATE INDEX IF NOT EXISTS clicks_at ON clicks(at);
CREATE TABLE IF NOT EXISTS feeds(id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT UNIQUE, tried REAL DEFAULT 0, fetched REAL DEFAULT 0, count INTEGER DEFAULT 0, error TEXT DEFAULT '', etag TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS entries(h BLOB, feed INTEGER, PRIMARY KEY(h, feed)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID;
"""


class Store:
    def __init__(self, path: Path | str = DB_PATH, now=time.time):
        self.now, self.lock = now, threading.RLock()
        self.db = sqlite3.connect(str(path), check_same_thread=False, timeout=10, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.execute("PRAGMA cache_size=-16000")
        self.db.executescript(SCHEMA)
        self.db.execute("INSERT OR IGNORE INTO meta VALUES('created', ?)", (str(now()),))

    def one(self, sql: str, *args):
        with self.lock:
            return self.db.execute(sql, args).fetchone()

    def all(self, sql: str, *args) -> list:
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def run(self, sql: str, *args) -> None:
        with self.lock:
            self.db.execute(sql, args)

    # ------------------------------------------------------------------ verdicts et habitudes

    def record_links(self, links: list) -> None:
        """Mémorise les liens d'un message : leurs signaux seront repris au moment du clic."""
        now = self.now()
        with self.lock:
            self.db.execute("BEGIN")
            try:
                domains = {}
                for link in links:
                    if link.url is None:
                        continue
                    self.db.execute("""INSERT INTO urls(h, host, first, last, seen, codes) VALUES(?,?,?,?,1,?)
                                       ON CONFLICT(h) DO UPDATE SET last=excluded.last, seen=seen+1, codes=CASE WHEN length(excluded.codes) > length(codes) THEN excluded.codes ELSE codes END""",
                                    (lk.url_key(link.url), link.url.host, now, now, json.dumps(lasting(link.codes), ensure_ascii=False)))
                    reg = lk.registrable(link.url.host)
                    domains[reg] = domains.get(reg, 0) or int(link.verdict == "malicious")
                for domain, bad in domains.items():
                    self.db.execute("INSERT INTO domains VALUES(?,?,?,1,?) ON CONFLICT(domain) DO UPDATE SET last=excluded.last, seen=seen+1, bad=bad+excluded.bad", (domain, now, now, bad))
            finally:
                self.db.execute("COMMIT")

    def known(self, url: lk.Url) -> dict:
        """Ce que l'on sait déjà d'une adresse : signaux relevés dans les messages, dernière exploration."""
        row = self.one("SELECT codes, explored, page, final, note, seen FROM urls WHERE h=?", lk.url_key(url))
        if not row:
            return {"codes": [], "explored": 0, "page": [], "final": "", "note": "", "seen": 0}
        return {"codes": json.loads(row[0] or "[]"), "explored": row[1], "page": json.loads(row[2] or "[]"), "final": row[3], "note": row[4], "seen": row[5]}

    def record_page(self, url: lk.Url, codes: list, final: str = "", note: str = "") -> None:
        now = self.now()
        self.run("""INSERT INTO urls(h, host, first, last, seen, codes, explored, page, final, note) VALUES(?,?,?,?,0,'[]',?,?,?,?)
                    ON CONFLICT(h) DO UPDATE SET explored=excluded.explored, page=excluded.page, final=excluded.final, note=excluded.note""",
                 lk.url_key(url), url.host, now, now, now, json.dumps(codes, ensure_ascii=False), final[:2000], note[:200])

    def mark_bad(self, url: lk.Url, reason: str, family: bool = False) -> None:
        """Adresse reconnue dangereuse, pour tous les messages. `family` : la même page avec d'autres paramètres aussi (un par victime) ;
        jamais pour une redirection, dont la page sert à tout le monde (« google.com/url »)."""
        keys = [lk.url_key(url)] + ([lk.digest(f"{url.netloc}{url.path}")] if family and len(url.path) > 1 and url.query and not lk.redirect_target(url) else [])
        for h in keys:
            self.run("INSERT OR REPLACE INTO bad VALUES(?,?,?)", h, self.now(), reason[:200])

    def is_bad(self, url: lk.Url) -> bool:
        return bool(self.one("SELECT 1 FROM bad WHERE h IN (?,?)", lk.url_key(url), lk.digest(f"{url.netloc}{url.path}")))

    def familiar(self, host: str, min_days: float = 30, min_seen: int = 5) -> bool:
        """Domaine habituel : vu depuis longtemps, dans plusieurs messages, jamais jugé dangereux."""
        row = self.one("SELECT first, seen, bad FROM domains WHERE domain=?", lk.registrable(host))
        return bool(row and row[2] == 0 and row[1] >= min_seen and self.now() - row[0] >= min_days * 86400)

    def contact(self, sender: str, rcpts: list, learn: bool = True) -> bool:
        """Premier contact : aucun des destinataires n'a encore reçu de message de cet expéditeur."""
        now, first = self.now(), True
        for rcpt in rcpts[:100]:
            h = lk.digest(f"{sender.lower()}\0{rcpt.lower()}")
            if self.one("SELECT 1 FROM contacts WHERE h=?", h):
                first = False
            if learn:
                self.run("INSERT INTO contacts VALUES(?,?,?,1) ON CONFLICT(h) DO UPDATE SET last=excluded.last, seen=seen+1", h, now, now)
        return first and bool(rcpts)

    def age_days(self) -> float:
        row = self.one("SELECT v FROM meta WHERE k='created'")
        return (self.now() - float(row[0])) / 86400 if row else 0.0

    # ------------------------------------------------------------------ messages et adresses longues

    def record_message(self, qid: str, mid: str, sender: str, rcpts: list) -> None:
        if qid:
            self.run("INSERT OR REPLACE INTO messages VALUES(?,?,?,?,?)", qid, mid[:200], sender[:200], json.dumps(rcpts[:200]), self.now())

    def message(self, qid: str) -> dict:
        row = self.one("SELECT mid, sender, rcpts, at FROM messages WHERE qid=?", qid)
        return {"mid": row[0], "sender": row[1], "rcpts": json.loads(row[2]), "at": row[3]} if row else {}

    def keep_long(self, url: str) -> str:
        ident = lk.digest(url).hex()
        self.run("INSERT INTO longurls VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET at=excluded.at", ident, url, self.now())
        return ident

    def long(self, ident: str) -> str:
        row = self.one("SELECT url FROM longurls WHERE id=?", ident)
        return row[0] if row else ""

    # ------------------------------------------------------------------ clics

    def record_click(self, **c) -> None:
        self.run("INSERT INTO clicks(at, qid, sender, rcpt, others, url, host, verdict, action, reasons, ip) VALUES(?,?,?,?,?,?,?,?,?,?,?)", self.now(), c.get("qid", ""), c.get("sender", ""),
                 c.get("rcpt", ""), int(c.get("others", 0)), c.get("url", "")[:2000], c.get("host", ""), c.get("verdict", ""), c.get("action", ""), json.dumps(c.get("reasons", []), ensure_ascii=False), c.get("ip", ""))

    def clicks(self, *, q: str = "", verdict: str = "", since: float = 0, limit: int = 50, offset: int = 0) -> tuple:
        where, args = ["at >= ?"], [since]
        if verdict:
            where.append("verdict = ?")
            args.append(verdict)
        if q:
            where.append("(url LIKE ? ESCAPE '!' OR rcpt LIKE ? ESCAPE '!' OR sender LIKE ? ESCAPE '!' OR qid = ?)")
            like = "%" + re.sub(r"([%_!])", r"!\1", q) + "%"
            args += [like, like, like, q]
        condition = " AND ".join(where)
        total = self.one(f"SELECT count(*) FROM clicks WHERE {condition}", *args)[0]
        rows = self.all(f"SELECT at, qid, sender, rcpt, others, url, host, verdict, action, reasons, ip FROM clicks WHERE {condition} ORDER BY id DESC LIMIT ? OFFSET ?", *args, limit, offset)
        names = ("at", "qid", "sender", "rcpt", "others", "url", "host", "verdict", "action", "reasons", "ip")
        return total, [{**dict(zip(names, r)), "reasons": json.loads(r[9] or "[]")} for r in rows]

    # ------------------------------------------------------------------ listes de menaces

    def feed_hit(self, url: lk.Url) -> str:
        """Nom de la liste qui contient cette adresse, son site, ou l'un de ses domaines parents ; chaîne vide sinon."""
        keys = [lk.digest(k) for k in feed_keys(url)]
        marks = ",".join("?" * len(keys))
        row = self.one(f"SELECT feeds.url FROM entries JOIN feeds ON feeds.id = entries.feed WHERE entries.h IN ({marks}) LIMIT 1", *keys)
        return feed_name(row[0]) if row else ""

    def sync_feeds(self, urls: list) -> None:
        """Aligne les listes suivies sur les réglages : une liste retirée disparaît avec ses entrées."""
        with self.lock:
            for ident, url in self.all("SELECT id, url FROM feeds"):
                if url not in urls:
                    self.run("DELETE FROM entries WHERE feed=?", ident)
                    self.run("DELETE FROM feeds WHERE id=?", ident)
            for url in urls:
                self.run("INSERT OR IGNORE INTO feeds(url) VALUES(?)", url)

    def feeds(self) -> list:
        return [dict(zip(("url", "tried", "fetched", "count", "error", "etag"), r)) for r in self.all("SELECT url, tried, fetched, count, error, etag FROM feeds ORDER BY id")]

    def replace_feed(self, url: str, entries, etag: str = "") -> int:
        """Remplace le contenu d'une liste en une transaction : la version précédente sert jusqu'au bout.
        Un grand service partagé entre tous (google.com, bit.ly...) n'est jamais bloqué en entier par une liste : seules ses adresses précises comptent."""
        row = self.one("SELECT id FROM feeds WHERE url=?", url)
        if not row:
            return 0
        keys = list({lk.digest(e) for e in entries if e not in SHARED})
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self.db.execute("DELETE FROM entries WHERE feed=?", (row[0],))
                self.db.executemany("INSERT OR IGNORE INTO entries VALUES(?,?)", ((k, row[0]) for k in sorted(keys)))
                self.db.execute("UPDATE feeds SET fetched=?, tried=?, count=?, error='', etag=? WHERE id=?", (self.now(), self.now(), len(keys), etag[:200], row[0]))
                self.db.execute("COMMIT")
            except sqlite3.Error:
                self.db.execute("ROLLBACK")
                raise
        return len(keys)

    def feed_failed(self, url: str, error: str) -> None:
        self.run("UPDATE feeds SET tried=?, error=? WHERE url=?", self.now(), error[:200], url)

    def feed_unchanged(self, url: str) -> None:
        self.run("UPDATE feeds SET tried=?, fetched=?, error='' WHERE url=?", self.now(), self.now(), url)

    # ------------------------------------------------------------------ entretien

    def purge(self, clicks_days: int) -> None:
        now = self.now()
        self.run("DELETE FROM urls WHERE last < ?", now - KEEP_URLS)
        self.run("DELETE FROM bad WHERE at < ?", now - KEEP_URLS)
        self.run("DELETE FROM messages WHERE at < ?", now - KEEP_URLS)
        self.run("DELETE FROM longurls WHERE at < ?", now - KEEP_CONTACTS)
        self.run("DELETE FROM contacts WHERE last < ?", now - KEEP_CONTACTS)
        self.run("DELETE FROM domains WHERE last < ?", now - KEEP_CONTACTS)
        for table, column in (("urls", "last"), ("messages", "at")):
            self.run(f"DELETE FROM {table} WHERE {column} < coalesce((SELECT {column} FROM {table} ORDER BY {column} DESC LIMIT 1 OFFSET ?), 0)", MAX_ROWS)
        self.run("DELETE FROM clicks WHERE at < ? OR id <= (SELECT max(id) FROM clicks) - ?", now - clicks_days * 86400, MAX_CLICKS)


def lasting(codes: list) -> list:
    """Signaux propres à l'adresse ou au message d'origine, à reprendre au clic (les listes, elles, sont relues à chaque fois)."""
    return [c for c in codes if c[0] not in ("feed", "known_bad", "blocked")]


# --------------------------------------------------------------------------- lecture d'une liste de menaces

def feed_name(url: str) -> str:
    """Nom court d'une liste, sans son adresse complète (elle peut contenir une clé d'accès)."""
    u = lk.parse_url(url)
    return f"{u.host}/{u.path.rsplit('/', 1)[-1]}".rstrip("/")[:80] if u else url[:40]


def feed_keys(url: lk.Url) -> list:
    """Écritures sous lesquelles une adresse peut figurer dans une liste : adresse exacte, sans paramètres, site, domaines parents."""
    labels = url.host.split(".")
    reg = lk.registrable(url.host)
    parents = [".".join(labels[i:]) for i in range(len(labels))]
    parents = [p for p in parents if p == url.host or p.endswith(reg)] if not lk._is_ip(url.host) else [url.host]
    path = url.path.rstrip("/")
    return list(dict.fromkeys([f"{url.netloc}{url.target}", f"{url.netloc}{path}?{url.query}", f"{url.netloc}{path}", *parents]))


def parse_feed(text: str, limit: int = MAX_ENTRIES):
    """Entrées d'une liste : une adresse ou un domaine par ligne, fichier hosts, ou CSV (la première colonne utile est retenue)."""
    count, column = 0, None
    for line in io.StringIO(text):
        line = line.strip().lstrip("\ufeff")
        if not line or line[0] in "#!;" or line.startswith("//"):
            continue
        entry = _entry(line)
        if entry is None:
            parts = line.split()
            if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1", "::", "::1"):          # fichier hosts
                entry = _entry(parts[1])
            elif any(sep in line for sep in ",;\t|"):
                cells = _cells(line)
                if column is not None and column < len(cells):
                    entry = _entry(cells[column])
                if entry is None:
                    column = next((i for i, c in enumerate(cells) if "://" in c and _entry(c)), None)
                    if column is None:
                        column = next((i for i, c in enumerate(cells) if _entry(c)), None)
                    entry = _entry(cells[column]) if column is not None else None
        if entry:
            yield entry
            count += 1
            if count >= limit:
                return


def _cells(line: str) -> list:
    sep = "\t" if "\t" in line else ";" if line.count(";") > line.count(",") else "|" if "|" in line and "," not in line else ","
    try:
        return [c.strip() for c in next(csv.reader([line], delimiter=sep))]
    except (csv.Error, StopIteration):
        return [c.strip().strip('"') for c in line.split(sep)]


def _entry(value: str) -> str | None:
    value = value.strip().strip('"\'').lower() if "://" not in value else value.strip().strip('"\'')
    if not value or len(value) > lk.MAX_URL or " " in value:
        return None
    if "://" in value:
        url = lk.parse_url(value)
        if url is None:
            return None
        if url.path == "/" and not url.query:
            return url.netloc
        return f"{url.netloc}{url.path.rstrip('/')}" + (f"?{url.query}" if url.query else "")
    value = value.removeprefix("*.").removeprefix("||").rstrip("^.")
    host = lk._ascii(value)
    if re.fullmatch(r"(?=.{4,253}$)[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_-]{1,63})+", host or "") and not re.fullmatch(r"[\d.]+", host):
        rules, _ = lk.suffixes()
        return None if host in rules or host in ("localhost.localdomain", "local.host") else host        # « com » bloquerait tout
    try:
        return str(ipaddress.IPv4Address(value)) if value not in ("0.0.0.0", "127.0.0.1") else None
    except ValueError:
        return None
