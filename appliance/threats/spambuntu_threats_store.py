"""Base des menaces : agrégats et métadonnées tirés du journal de Rspamd, des événements des moteurs et des empreintes.

Le journal ne garde que quelques jours ; la base conserve les métadonnées des messages (aucun contenu, aucun objet) et
des totaux horaires aussi longtemps que l'administrateur le demande (section « threats »). Elle est alimentée par une
minuterie, et complétée au moment d'une consultation : seules les lignes nouvelles sont relues.

  messages   un message analysé : enveloppe, score, règle, symboles (numérotés), type de menace, moteurs, sort final
  targets    destinataire d'une menace, pondéré par sa gravité       hourly   totaux par heure
  events     événements des moteurs (common/spambuntu_events.py)     clusters messages semblables (campagnes)
  alerts     messages livrés puis reconnus dangereux                 prints   empreintes en attente de rapprochement
"""
from __future__ import annotations

import contextlib
import fcntl
import gzip
import hashlib
import json
import os
import re
import sqlite3
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "mail"), str(HERE.parent / "common")]
import spambuntu_logs as logs  # noqa: E402
import spambuntu_similarity as similar  # noqa: E402
import spambuntu_threatmodel as model  # noqa: E402

STATE_DIR = Path("/var/lib/spambuntu/threats")
EVENTS_ROOT = Path("/var/log/spambuntu")
PRINTS = Path("/var/lib/spambuntu/ai/prints.jsonl")
QUARANTINE_LOG = Path("/var/log/spambuntu/quarantine.log")
CONF_FILE = Path("/etc/spambuntu/conf.d/threats.json")
SETTINGS = {"messages_days": 90, "aggregates_days": 400, "campaign_window_days": 14, "campaign_min": 3, "campaign_similarity": 60, "keep_subjects": True}
BATCH = 5000
LATE = 10                                   # s après l'analyse : un verdict arrivé plus tard est « a posteriori »
MATCH_WINDOW = 1800                         # s entre l'empreinte d'un message et sa ligne de journal
CAT_CODE = {name: i for i, name in enumerate(model.CATEGORIES)}
MAX_IOCS = 40
HOLD = "SPAMBUNTU_SANDBOX_HOLD"             # mise en attente par le sandbox : ni arrêté, ni livré tant que l'analyse n'est pas finie
AUTOMATIC = ("sandbox",)                    # acteurs dont une libération n'est pas l'avis d'une personne

SCHEMA = """
CREATE TABLE IF NOT EXISTS messages(
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, key INTEGER NOT NULL, qid TEXT, mid TEXT, ip TEXT, sender TEXT, domain TEXT, rcpts TEXT, category INTEGER, action TEXT,
  score REAL, lim REAL, size INTEGER, ms INTEGER, rule TEXT, folder TEXT, country TEXT, classes TEXT, symbols TEXT, options TEXT, threat TEXT, engines TEXT,
  cluster INTEGER, outcome TEXT, outcome_by TEXT, outcome_at INTEGER, UNIQUE(ts, key));
CREATE INDEX IF NOT EXISTS messages_qid ON messages(qid);
CREATE INDEX IF NOT EXISTS messages_mid ON messages(mid);
CREATE INDEX IF NOT EXISTS messages_threat ON messages(ts, threat) WHERE threat IS NOT NULL;
CREATE INDEX IF NOT EXISTS messages_cluster ON messages(cluster) WHERE cluster IS NOT NULL;
CREATE TABLE IF NOT EXISTS symbols(id INTEGER PRIMARY KEY, name TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS targets(ts INTEGER, rcpt TEXT, message INTEGER, weight INTEGER, stopped INTEGER);
CREATE INDEX IF NOT EXISTS targets_ts ON targets(ts, rcpt, weight, stopped);
CREATE INDEX IF NOT EXISTS targets_message ON targets(message);
CREATE TABLE IF NOT EXISTS hourly(h INTEGER, kind TEXT, name TEXT, n INTEGER, PRIMARY KEY(h, kind, name)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, t REAL, key INTEGER UNIQUE, engine TEXT, kind TEXT, qid TEXT, mid TEXT, sender TEXT, rcpts TEXT, verdict TEXT, score INTEGER,
  threat TEXT, sha256 TEXT, url TEXT, ms INTEGER, detail TEXT, message INTEGER);
CREATE INDEX IF NOT EXISTS events_t ON events(t);
CREATE INDEX IF NOT EXISTS events_qid ON events(qid) WHERE qid IS NOT NULL;
CREATE INDEX IF NOT EXISTS events_mid ON events(mid) WHERE mid IS NOT NULL;
CREATE TABLE IF NOT EXISTS prints(id INTEGER PRIMARY KEY, t INTEGER, qid TEXT, mid TEXT, data TEXT);
CREATE INDEX IF NOT EXISTS prints_qid ON prints(qid);
CREATE TABLE IF NOT EXISTS evidence(id INTEGER PRIMARY KEY, t INTEGER, qid TEXT, mid TEXT, data TEXT);
CREATE INDEX IF NOT EXISTS evidence_qid ON evidence(qid);
CREATE TABLE IF NOT EXISTS clusters(id INTEGER PRIMARY KEY, first INTEGER, last INTEGER, n INTEGER, threats INTEGER, severe INTEGER, subject TEXT, fp TEXT, links TEXT, files TEXT);
CREATE INDEX IF NOT EXISTS clusters_last ON clusters(last);
CREATE TABLE IF NOT EXISTS cluster_keys(k TEXT, id INTEGER, PRIMARY KEY(k, id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, message INTEGER, t INTEGER, reason TEXT, engine TEXT, detail TEXT, state TEXT, acked_by TEXT, acked_at INTEGER, UNIQUE(message, reason));
CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY, message INTEGER, t INTEGER, kind TEXT, actor TEXT, data TEXT);
CREATE INDEX IF NOT EXISTS notes_message ON notes(message);
CREATE TABLE IF NOT EXISTS positions(name TEXT PRIMARY KEY, inode INTEGER, offset INTEGER) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID;
"""


class StoreError(Exception):
    """Opération impossible (message destiné à l'administrateur)."""


def settings(path: Path = CONF_FILE) -> dict:
    """Réglages de la section « threats » (déjà validés par la console et par root) ; valeurs par défaut s'ils manquent."""
    data = {}
    with contextlib.suppress(OSError, ValueError):
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    return {k: data[k] if isinstance(data, dict) and isinstance(data.get(k), type(v)) else v for k, v in SETTINGS.items()}


def _key(text: str) -> int:
    return int.from_bytes(hashlib.blake2b(text.encode("utf-8", "replace"), digest_size=8).digest(), "big", signed=True)


class Store:
    def __init__(self, directory: Path | None = None, cfg: dict | None = None, now=time.time, readonly: bool = False):
        self.dir, self.now = Path(directory or STATE_DIR), now
        self.cfg = {**SETTINGS, **(cfg if cfg is not None else settings())}
        path = self.dir / "threats.db"
        fresh = not path.exists()
        self.db = sqlite3.connect(path, timeout=15, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        if fresh:
            os.chmod(path, 0o600)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.execute("PRAGMA cache_size=-32000")
        if not readonly:
            self.db.executescript(SCHEMA)
        self._symbols = {r["name"]: r["id"] for r in self.db.execute("SELECT id, name FROM symbols")}
        self._names = {v: k for k, v in self._symbols.items()}

    def close(self) -> None:
        self.db.close()

    @contextlib.contextmanager
    def write(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.execute("COMMIT")
        except BaseException:
            with contextlib.suppress(sqlite3.Error):
                self.db.execute("ROLLBACK")
            raise

    def one(self, sql: str, args=()):
        return self.db.execute(sql, args).fetchone()

    def all(self, sql: str, args=()) -> list:
        return self.db.execute(sql, args).fetchall()

    def meta(self, key: str, value: str | None = None):
        if value is not None:
            self.db.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (key, value))
            return value
        row = self.one("SELECT v FROM meta WHERE k=?", (key,))
        return row["v"] if row else None

    # ------------------------------------------------------------------ lecture suivie d'un journal

    def follow(self, name: str, path: Path):
        """Lignes nouvelles d'un journal, rotation comprise : renvoie des lots (lignes, position à enregistrer).

        La position est (inode, octet). Après une rotation par renommage, la fin de l'ancien fichier est lue avant le
        nouveau ; après une copie suivie d'une troncature, la fin est lue dans la copie. Un fichier déjà compressé est relu
        en entier : les doublons sont écartés par la clé de chaque ligne."""
        path = Path(path)
        saved = self.one("SELECT inode, offset FROM positions WHERE name=?", (name,))
        rotated = []
        for p in path.parent.glob(path.name + "[.-]*"):
            with contextlib.suppress(OSError):
                rotated.append((p.stat().st_mtime, p.stat().st_ino, p))
        rotated.sort()
        try:
            st = path.stat()
        except OSError:
            st = None
        todo: list = []
        if saved is None:
            todo = [(p, 0) for _, _, p in rotated]
        elif st is None or st.st_ino != saved["inode"]:
            index = next((i for i, r in enumerate(rotated) if r[1] == saved["inode"]), None)
            if index is None:
                todo = [(p, 0) for _, _, p in rotated[-2:]]
            else:
                todo = [(rotated[index][2], saved["offset"])] + [(p, 0) for _, _, p in rotated[index + 1:]]
        elif st.st_size < saved["offset"]:
            todo = [(rotated[-1][2], saved["offset"])] if rotated and rotated[-1][2].suffix != ".gz" else [(p, 0) for _, _, p in rotated[-1:]]
        if st is not None:
            todo.append((path, saved["offset"] if saved is not None and st.st_ino == saved["inode"] and st.st_size >= saved["offset"] else 0))
        for p, start in todo:
            yield from self._chunks(p, start)

    @staticmethod
    def _chunks(path: Path, start: int):
        packed = path.suffix == ".gz"
        try:
            with (gzip.open(path, "rb") if packed else open(path, "rb")) as fh:
                inode = os.fstat(fh.fileno()).st_ino
                if start:
                    fh.seek(start)
                position, lines = start, []
                for raw in fh:
                    if not raw.endswith(b"\n"):
                        break                                    # ligne en cours d'écriture : au prochain passage
                    position += len(raw)
                    lines.append(raw)
                    if len(lines) >= BATCH * 4:
                        yield lines, (inode, position)
                        lines = []
                yield lines, (inode, position)
        except (OSError, EOFError):
            return

    def _at(self, name: str, position: tuple) -> None:
        self.db.execute("INSERT OR REPLACE INTO positions VALUES(?,?,?)", (name, *position))

    # ------------------------------------------------------------------ collecte

    def sync(self, log_file: Path | None = None, events_root: Path | None = None, prints: Path | None = None, quarantine_log: Path | None = None, wait: float = 0.0) -> dict:
        """Intègre ce qui est nouveau. Un seul collecteur à la fois : sinon, renvoie {"busy": True} sans attendre au-delà de `wait`."""
        out = {"messages": 0, "events": 0, "busy": False}
        with open(self.dir / ".lock", "a", encoding="ascii") as handle:
            limit = time.monotonic() + wait
            while True:
                try:
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    if time.monotonic() >= limit:
                        return {**out, "busy": True}
                    time.sleep(0.1)
            self._read_prints(prints or PRINTS)
            out["messages"] = self._read_log(log_file or logs.LOG_FILE)
            self._read_decisions(quarantine_log or QUARANTINE_LOG)
            out["events"] = self._read_events(events_root or EVENTS_ROOT)         # après les décisions : un message libéré a été livré
            self._cluster()
            self.meta("synced_at", str(int(self.now())))
            if self.now() - float(self.meta("purged_at") or 0) > 6 * 3600:
                self.purge()
                self.meta("purged_at", str(int(self.now())))
        return out

    def _symbol(self, name: str) -> int:
        found = self._symbols.get(name)
        if found is None:
            self.db.execute("INSERT OR IGNORE INTO symbols(name) VALUES(?)", (name,))
            found = self._symbols[name] = self.one("SELECT id FROM symbols WHERE name=?", (name,))["id"]
            self._names[found] = name
        return found

    def _read_log(self, path: Path) -> int:
        added = 0
        for lines, position in self.follow("rspamd", path):
            hourly: dict = {}
            with self.write():
                for raw in lines:
                    if b"rspamd_task_write_log" not in raw:
                        continue
                    line = raw.decode("utf-8", "replace")
                    record = logs.parse_line(line)
                    local = record and record["ip"] in ("", "127.0.0.1", "::1") and record["qid"] in ("", "undef")
                    if record and not local and not any(s["name"] == "SPAMBUNTU_RESCAN" for s in record["sym_all"]):      # une nouvelle analyse n'est pas un message reçu
                        added += self._insert(record, _key(line), hourly)
                self._bump(hourly)
                self._at("rspamd", position)
        return added

    def _bump(self, hourly: dict) -> None:
        self.db.executemany("INSERT INTO hourly VALUES(?,?,?,?) ON CONFLICT DO UPDATE SET n=n+excluded.n", [(*k, n) for k, n in hourly.items()])

    def _insert(self, r: dict, key: int, hourly: dict) -> int:
        weights = {s["name"]: s["score"] for s in r["sym_all"]}
        waiting = r["category"] == "quarantined" and next((s["options"] for s in r["sym_all"] if s["name"] == HOLD), None)
        # En attente du sandbox : jugé comme s'il était livré ; `_sandbox` corrige quand le verdict tombe.
        judged = r["category"] if waiting in (False, None) else "tagged" if waiting.startswith("marquer") else "delivered"
        threat, engines = model.classify(weights, judged, r["rule"], r["class_scores"])
        country = ""
        options = {}
        for s in r["sym_all"]:
            if s["name"] == "ASN":
                found = re.search(r"country:([A-Z]{2})", s["options"])
                country = found.group(1) if found else ""
            elif (threat or s["name"] == HOLD) and s["options"] and s["name"] != "SPAMBUNTU_RULE":
                options[self._symbol(s["name"])] = s["options"]
        packed = " " + " ".join(f"{self._symbol(n)}:{w:g}" for n, w in weights.items()) + " "
        cur = self.db.execute(
            "INSERT OR IGNORE INTO messages(ts, key, qid, mid, ip, sender, domain, rcpts, category, action, score, lim, size, ms, rule, folder, country, classes, symbols, options, threat, engines) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                r["ts"],
                key,
                r["qid"] if r["qid"] != "undef" else "",
                r["mid"],
                r["ip"],
                r["sender"],
                r["sender"].rpartition("@")[2].lower(),
                " ".join(r["rcpts"]),
                CAT_CODE[r["category"]],
                r["action"],
                r["score"],
                r["limit"],
                r["size"],
                int(r["time_ms"]),
                r["rule"],
                r["folder"],
                country or None,
                json.dumps({k: v for k, v in r["class_scores"].items() if v}, separators=(",", ":")) if any(r["class_scores"].values()) else None,
                packed,
                json.dumps(options, ensure_ascii=False, separators=(",", ":")) if options else None,
                threat or None,
                " ".join(engines) or None,
            ),
        )
        if not cur.rowcount:
            return 0
        hour, stopped = r["ts"] // 3600, judged in model.STOPPED

        def bump(kind, name):
            hourly[(hour, kind, name)] = hourly.get((hour, kind, name), 0) + 1
        bump("cat", r["category"])
        if r["rule"]:
            bump("rule", r["rule"])
        if threat:
            bump("threat", threat)
            if stopped:
                bump("stop", threat)
            for engine in engines:
                bump("engine", engine)
            if len(engines) == 1:
                bump("alone", engines[0])
            for name, weight in weights.items():
                if weight >= 1:
                    bump("symbol", name)
            weight = model.SEVERITY[threat]
            self.db.executemany("INSERT INTO targets VALUES(?,?,?,?,?)", [(r["ts"], rcpt.lower()[:254], cur.lastrowid, weight, int(stopped)) for rcpt in r["rcpts"]])
        return 1

    # ------------------------------------------------------------------ événements des moteurs

    def _read_events(self, root: Path) -> int:
        added = 0
        for path in sorted(Path(root).glob("*/events.jsonl")):
            engine = path.parent.name
            for lines, position in self.follow("events:" + engine, path):
                with self.write():
                    for raw in lines:
                        with contextlib.suppress(ValueError, KeyError, TypeError, AttributeError, sqlite3.InterfaceError, OverflowError):
                            added += self._event(json.loads(raw), _key(raw.decode("utf-8", "replace")), engine)
                    self._at("events:" + engine, position)
        return added

    def _event(self, e: dict, key: int, engine: str) -> int:
        text = lambda k, n=300: str(e[k])[:n] if e.get(k) not in (None, "") else None              # noqa: E731
        integer = lambda k: int(e[k]) if isinstance(e.get(k), (int, float)) and not isinstance(e[k], bool) else None      # noqa: E731
        t = float(e["t"])
        if not 0 < t < self.now() + 86400:
            raise ValueError("date invalide")
        rcpts = " ".join(str(r) for r in e["rcpts"][:20]) if isinstance(e.get("rcpts"), list) else None
        detail = json.dumps(e["detail"], ensure_ascii=False)[:4000] if isinstance(e.get("detail"), dict) else None
        found = self.find_message(text("qid", 25) or "", text("mid") or "", t)
        cur = self.db.execute(
            "INSERT OR IGNORE INTO events(t, key, engine, kind, qid, mid, sender, rcpts, verdict, score, threat, sha256, url, ms, detail, message) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                t,
                key,
                engine,
                text("kind", 40) or "",
                text("qid", 25),
                text("mid"),
                text("sender", 254),
                rcpts,
                text("verdict", 20),
                integer("score"),
                text("threat", 120),
                text("sha256", 64),
                text("url"),
                integer("ms"),
                detail,
                found["id"] if found else None,
            ),
        )
        if not cur.rowcount:
            return 0
        if not found:
            return 1
        after = engine == "sandbox" and e.get("kind") == "late_verdict"               # le sandbox sait déjà que le message est parti
        if engine == "sandbox":
            self._sandbox(found, str(e.get("kind")), e.get("verdict"), "phish" if isinstance(e.get("detail"), dict) and e["detail"].get("class") == "phish" else "malware")
        arrived = model.CATEGORIES[found["category"]] in ("delivered", "tagged") or after and (found["outcome"] == "released" or isinstance(e.get("detail"), dict) and e["detail"].get("delivered") is True)
        if arrived and (after or e.get("verdict") == "malicious" and t > found["ts"] + LATE):
            click = is_click(engine, e)
            self.alert(found["id"], "click" if click else "late", engine, text("threat", 120) or text("url") or "", int(t))
        return 1

    def _sandbox(self, row, kind: str, verdict, threat: str) -> None:
        """Suite d'une analyse : le message mis en attente est finalement livré, ou une pièce se révèle dangereuse (`threat` : de quelle nature)."""
        counts: dict = {}
        mark, category = str(self._symbol(HOLD)), model.CATEGORIES[row["category"]]

        def bump(name, value, n=1):
            counts[(row["ts"] // 3600, name, value)] = counts.get((row["ts"] // 3600, name, value), 0) + n
        if kind == "release" and category == "quarantined" and f" {mark}:" in (row["symbols"] or ""):
            after = "tagged" if json.loads(row["options"] or "{}").get(mark, "").startswith("marquer") else "delivered"
            self.db.execute("UPDATE messages SET category=? WHERE id=?", (CAT_CODE[after], row["id"]))
            bump("cat", category, -1)
            bump("cat", after)
        elif kind in ("keep", "late_verdict") and verdict in ("suspicious", "malicious") and row["threat"] not in model.SEVERE:
            before, stopped, old = (row["engines"] or "").split(), kind == "keep", row["threat"]
            engines = sorted({*before, "sandbox"})
            self.db.execute("UPDATE messages SET threat=?, engines=? WHERE id=?", (threat, " ".join(engines), row["id"]))
            if old:
                bump("threat", old, -1)
                if category in model.STOPPED and f" {mark}:" not in (row["symbols"] or ""):
                    bump("stop", old, -1)
                if len(before) == 1:
                    bump("alone", before[0], -1)
            for engine in engines if not old else {"sandbox"} - set(before):          # les autres moteurs sont déjà comptés
                bump("engine", engine)
            if len(engines) == 1:
                bump("alone", engines[0])
            bump("threat", threat)
            if stopped:
                bump("stop", threat)
            self.db.execute("DELETE FROM targets WHERE message=?", (row["id"],))
            self.db.executemany("INSERT INTO targets VALUES(?,?,?,?,?)",
                                [(row["ts"], rcpt.lower()[:254], row["id"], model.SEVERITY[threat], int(stopped)) for rcpt in (row["rcpts"] or "").split()])
            if row["cluster"]:
                self.db.execute("UPDATE clusters SET threats=threats+?, severe=severe+1 WHERE id=?", (int(not old), row["cluster"]))
                self._look_back(row["cluster"])
        self._bump(counts)

    def find_message(self, qid: str, mid: str = "", around: float | None = None):
        """Message le plus récent qui porte cet identifiant, reçu avant `around` (un identifiant de file peut resservir)."""
        limit = (around if around is not None else self.now()) + MATCH_WINDOW
        if qid:
            row = self.one("SELECT * FROM messages WHERE qid=? AND ts<=? ORDER BY ts DESC LIMIT 1", (qid, limit))
            if row:
                return row
        return self.one("SELECT * FROM messages WHERE mid=? AND ts<=? ORDER BY ts DESC LIMIT 1", (mid, limit)) if mid else None

    def alert(self, message: int, reason: str, engine: str, detail: str, t: int) -> bool:
        return bool(self.db.execute("INSERT OR IGNORE INTO alerts(message, t, reason, engine, detail, state) VALUES(?,?,?,?,?,'open')", (message, t, reason, engine, detail[:200])).rowcount)

    # ------------------------------------------------------------------ décisions prises en quarantaine

    DECISION_RE = re.compile(r"^(\S+) (.+) (release|delete) ([0-9A-Za-z]{6,25}) ok$")

    def _read_decisions(self, path: Path) -> None:
        import datetime
        for lines, position in self.follow("quarantine", path):
            with self.write():
                for raw in lines:
                    m = self.DECISION_RE.match(raw.decode("utf-8", "replace").strip())
                    if not m or m.group(3) == "release" and m.group(2) in AUTOMATIC:
                        continue
                    try:
                        when = int(datetime.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S%z").timestamp())
                    except ValueError:
                        continue
                    row = self.one("SELECT id FROM messages WHERE qid=? AND ts<=? ORDER BY ts DESC LIMIT 1", (m.group(4), when + 60))
                    if row:
                        self.db.execute(
                            "UPDATE messages SET outcome=?, outcome_by=?, outcome_at=? WHERE id=?",
                            ("released" if m.group(3) == "release" else "deleted", m.group(2)[:80], when, row["id"]),
                        )
                self._at("quarantine", position)

    # ------------------------------------------------------------------ regroupement en campagnes

    def _read_prints(self, path: Path) -> None:
        for lines, position in self.follow("prints", path):
            with self.write():
                for raw in lines:
                    with contextlib.suppress(ValueError, KeyError, TypeError, AttributeError):
                        e = json.loads(raw)
                        ident = (int(e["t"]), str(e.get("qid") or "")[:25], str(e.get("mid") or "")[:250])
                        if "evidence" in e:
                            data = [{"text": str(x)[:200], "cited": bool(c)} for x, c in zip(e["evidence"][:5], [*e.get("cited", []), *[False] * 5], strict=False)]
                            self.db.execute("INSERT INTO evidence(t, qid, mid, data) VALUES(?,?,?,?)", (*ident, json.dumps(data, ensure_ascii=False)))
                        else:
                            self.db.execute("INSERT INTO prints(t, qid, mid, data) VALUES(?,?,?,?)", (*ident, raw.decode("utf-8", "replace")))
                self._at("prints", position)

    def _cluster(self) -> None:
        """Rattache chaque message récent au groupe dont il est le plus proche, ou en ouvre un."""
        touched: set = set()
        while True:
            rows = self.all(
                "SELECT p.id pid, p.data, m.id, m.ts, m.threat, m.country FROM prints p JOIN messages m ON m.qid=p.qid AND p.qid<>'' AND m.ts BETWEEN p.t-30 AND p.t+? AND m.cluster IS NULL "
                "UNION ALL SELECT p.id, p.data, m.id, m.ts, m.threat, m.country FROM prints p JOIN messages m ON m.mid=p.mid AND p.qid='' AND p.mid<>'' AND m.ts BETWEEN p.t-30 AND p.t+? AND m.cluster IS NULL "
                "ORDER BY 1 LIMIT ?",
                (MATCH_WINDOW, MATCH_WINDOW, BATCH),
            )
            if not rows:
                break
            with self.write():
                for row in rows:
                    with contextlib.suppress(ValueError, KeyError, TypeError):
                        data = json.loads(row["data"])
                        cid = self._join(row, data, similar.unpack(data["fp"]))
                        if row["threat"] in model.SEVERE:
                            touched.add(cid)
                        elif not row["threat"]:
                            touched.add(cid)
                        if not row["country"] and data.get("country"):
                            self.db.execute("UPDATE messages SET country=? WHERE id=?", (str(data["country"])[:2], row["id"]))
                    self.db.execute("DELETE FROM prints WHERE id=?", (row["pid"],))
        if touched:
            with self.write():
                for cid in touched:
                    self._look_back(cid)

    def _join(self, row, data: dict, fp: dict) -> int:
        wanted, threshold = similar.keys(fp), self.cfg["campaign_similarity"] / 100
        best, best_score = None, 0.0
        if wanted:
            since = row["ts"] - self.cfg["campaign_window_days"] * 86400
            for c in self.all(
                f"SELECT DISTINCT c.id, c.fp, c.links, c.files, c.subject FROM cluster_keys k JOIN clusters c ON c.id=k.id WHERE k.k IN ({','.join('?' * len(wanted))}) AND c.last>=? "
                "ORDER BY c.last DESC LIMIT 50",
                (*wanted, since),
            ):
                score = similar.similarity(fp, similar.unpack(json.loads(c["fp"])))
                if score >= threshold and score > best_score:
                    best, best_score = c, score
        severe, threat = int(row["threat"] in model.SEVERE), int(bool(row["threat"]))
        links = json.loads(best["links"]) if best else {}
        files = json.loads(best["files"]) if best else {}
        for domain in fp["l"]:
            if domain in links or len(links) < MAX_IOCS:
                links[domain] = links.get(domain, 0) + 1
        for sha, kind, size in [f for f in data.get("files", []) if isinstance(f, list) and len(f) == 3][:10]:
            if sha in files or len(files) < MAX_IOCS:
                files[str(sha)[:64]] = [str(kind)[:60], int(size), (files.get(sha) or [0, 0, 0])[2] + 1]
        if best:
            cid = best["id"]
            self.db.execute("UPDATE clusters SET first=min(first,?), last=max(last,?), n=n+1, threats=threats+?, severe=severe+?, links=?, files=? WHERE id=?",
                            (row["ts"], row["ts"], threat, severe, json.dumps(links), json.dumps(files), cid))
            if len(fp["f"]) and best_score == 1.0:
                self.db.executemany("INSERT OR IGNORE INTO cluster_keys VALUES(?,?)", [(k, cid) for k in wanted if k[0] in "fs"])
        else:
            cid = self.db.execute("INSERT INTO clusters(first, last, n, threats, severe, subject, fp, links, files) VALUES(?,?,1,?,?,?,?,?,?)",
                                  (row["ts"], row["ts"], threat, severe, "", json.dumps(similar.pack(fp)), json.dumps(links), json.dumps(files))).lastrowid
            self.db.executemany("INSERT OR IGNORE INTO cluster_keys VALUES(?,?)", [(k, cid) for k in wanted])
        # L'objet (déjà anonymisé) n'est gardé que pour un groupe qui contient une menace.
        if threat and self.cfg["keep_subjects"] and data.get("subject") and not (best and best["subject"]):
            self.db.execute("UPDATE clusters SET subject=? WHERE id=?", (str(data["subject"])[:120], cid))
        self.db.execute("UPDATE messages SET cluster=? WHERE id=?", (cid, row["id"]))
        return cid

    def _look_back(self, cid: int) -> None:
        """Des messages d'un groupe reconnu dangereux ont-ils été livrés avant (ou malgré) cette reconnaissance ?"""
        stopped = {r["threat"]: r["n"] for r in self.all(
            f"SELECT threat, count(*) n FROM messages WHERE cluster=? AND threat IN ({','.join('?' * len(model.SEVERE))}) AND category IN (2,3) "
            "AND coalesce(outcome,'')<>'released' GROUP BY threat", (cid, *model.SEVERE))}
        bad = sum(stopped.values())
        if bad < 2:
            return
        # Un logiciel malveillant est dans une pièce jointe : le même texte livré sans pièce ne transporte pas la menace.
        only_files, marker = bad - stopped.get("malware", 0) < 2, self._symbols.get("HAS_ATTACHMENT")
        for m in self.all("SELECT id, symbols FROM messages WHERE cluster=? AND category IN (0,1) LIMIT 200", (cid,)):
            if not only_files or f" {marker}:" in (m["symbols"] or ""):
                self.alert(m["id"], "campaign", "campaign", f"{cid}:{bad}", int(self.now()))

    # ------------------------------------------------------------------ rétention

    def purge(self) -> None:
        now = int(self.now())
        old, window = now - self.cfg["messages_days"] * 86400, now - self.cfg["campaign_window_days"] * 86400
        with self.write():
            self.db.execute("DELETE FROM targets WHERE ts<?", (old,))
            self.db.execute("DELETE FROM alerts WHERE message IN (SELECT id FROM messages WHERE ts<?)", (old,))
            self.db.execute("DELETE FROM notes WHERE message IN (SELECT id FROM messages WHERE ts<?)", (old,))
            self.db.execute("DELETE FROM messages WHERE ts<?", (old,))
            self.db.execute("DELETE FROM events WHERE t<?", (old,))
            self.db.execute("DELETE FROM evidence WHERE t<?", (old,))
            self.db.execute("DELETE FROM prints WHERE t<?", (now - 86400,))
            self.db.execute("DELETE FROM hourly WHERE h<?", ((now - self.cfg["aggregates_days"] * 86400) // 3600,))
            # Un groupe d'un seul message ne sert plus après trois jours ; une campagne vit autant que ses messages.
            self.db.execute("DELETE FROM clusters WHERE last<? OR (last<? AND threats=0) OR (last<? AND n=1)", (old, window, now - 3 * 86400))
            self.db.execute("DELETE FROM cluster_keys WHERE id NOT IN (SELECT id FROM clusters) OR id IN (SELECT id FROM clusters WHERE last<?)", (window,))

    # ------------------------------------------------------------------ restitution d'un message

    def record(self, row, detail: bool = False) -> dict:
        """Ligne de la base -> enregistrement au format de spambuntu_logs (listes et fiche)."""
        weights = []
        for item in (row["symbols"] or "").split():
            sid, _, weight = item.partition(":")
            weights.append((self._names.get(int(sid), "?"), float(weight)))
        out = {
            "id": row["id"],
            "ts": row["ts"],
            "action": row["action"],
            "category": model.CATEGORIES[row["category"]],
            "score": row["score"],
            "qid": row["qid"] or "",
            "ip": row["ip"] or "",
            "user": "",
            "sender": row["sender"] or "",
            "rcpts": (row["rcpts"] or "").split(),
            "size": row["size"],
            "mid": row["mid"] or "",
            "symbols": [n for n, w in weights if abs(w) >= 1][:10],
            "rule": row["rule"] or "",
            "folder": row["folder"] or "",
            "class_scores": json.loads(row["classes"]) if row["classes"] else {},
            "threat": row["threat"] or "",
            "engines": (row["engines"] or "").split(),
            "country": row["country"] or "",
            "outcome": row["outcome"] or "",
            "campaign": row["cluster"],
        }
        if detail:
            options = {int(k): v for k, v in json.loads(row["options"]).items()} if row["options"] else {}
            out.update(limit=row["lim"], time_ms=row["ms"], outcome_by=row["outcome_by"] or "", outcome_at=row["outcome_at"],
                       sym_all=[{"name": n, "score": w, "options": options.get(self._symbols.get(n), "")} for n, w in weights])
        return out


def is_click(engine: str, event: dict) -> bool:
    return engine == "links" and "cli" in str(event.get("kind", "")).lower()


def available(directory: Path | None = None) -> bool:
    return os.access(directory or STATE_DIR, os.W_OK)
