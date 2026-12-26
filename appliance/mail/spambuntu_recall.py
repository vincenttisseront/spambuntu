#!/usr/bin/env python3
"""Retirer des boîtes un message déjà livré : la passerelle le désigne, le nœud Boîtes appairé vient chercher la demande et déplace le message.

  spambuntu-recall request < JSON      demande de l'administrateur {"qid", "ts", "sender", "mid", "reason", "actor", "ip"}
  spambuntu-recall restore < JSON      remet le message {"id", "actor", "ip"}
  spambuntu-recall list                demandes et leur état (JSON)
  spambuntu-recall auto                root, minuterie : registre à jour, réponses des nœuds, verdicts tardifs si le réglage le demande

Ce que la passerelle peut désigner : seulement un message qu'elle a remis à ce nœud, par le repère tiré au hasard qu'elle lui a donné
(X-Spambuntu-Id, mail/rspamd/spambuntu_trace.lua) et qu'elle retrouve dans son registre. Jamais par Message-ID, objet ou expéditeur : ceux-là se
copient, et un expéditeur ferait retirer le message d'un autre. Un verdict tardif ne vaut que pour le message de la file (identifiant ET
Message-ID) sur lequel le moteur l'a rendu.

Le service des nœuds (compte sans privilège) lit todo.json et dépose les réponses dans son répertoire ; ce programme les contrôle, en root.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import os
import re
import secrets
import sqlite3
import sys
import time
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
sys.path[:0] = [str(HERE), *(str(HERE.parent / d) for d in ("config", "common", "admin", "threats"))]     # exécuté avec python3 -I
import spambuntu_nodes as nodes  # noqa: E402
from spambuntu_threats_store import Store  # noqa: E402

DIRECTORY = Path("/var/lib/spambuntu/recall")               # root écrit ; le service des nœuds n'y lit que todo.json
RELAYED_LOG = Path("/var/log/spambuntu/relais/messages.jsonl")
TOKEN_RE, ID_RE = re.compile(r"[0-9a-f]{32}"), re.compile(r"[0-9a-f]{16}")
QID_RE = re.compile(r"[0-9A-Za-z]{6,25}")
KEEP_DAYS = 90                                              # registre des messages remis
SEARCH = 25 * 3600                                          # le nœud cherche encore pendant un jour : le message peut attendre dans une file
GIVE_UP = 7 * 86400                                         # nœud qui ne répond pas
AUTO_WINDOW = 7 * 86400                                     # ancienneté maximale d'un message retiré sans l'avis de personne
AUTO_HOUR = 50                                              # retraits automatiques par heure : un moteur qui se trompe ne vide pas les boîtes
MAX_TODO = 100                                              # demandes transmises à un nœud à la fois
STATES = {"asked": "Demandé", "searching": "En cours", "done": "Terminé", "refused": "Refusé par le nœud", "restoring": "Remise demandée", "restored": "Remis", "gone": "Sans réponse"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS relayed(token TEXT PRIMARY KEY, t INTEGER, qid TEXT, mid TEXT, sender TEXT, rcpts TEXT) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS relayed_qid ON relayed(qid, t);
CREATE INDEX IF NOT EXISTS relayed_t ON relayed(t);
CREATE TABLE IF NOT EXISTS recalls(id TEXT PRIMARY KEY, token TEXT, node TEXT, node_name TEXT, rcpts TEXT, state TEXT, created INTEGER, actor TEXT, auto INTEGER, reason TEXT, asked_at INTEGER,
  answered_at INTEGER, found INTEGER, moved INTEGER, read INTEGER, note TEXT);
CREATE INDEX IF NOT EXISTS recalls_token ON recalls(token);
CREATE TABLE IF NOT EXISTS positions(name TEXT PRIMARY KEY, inode INTEGER, offset INTEGER) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID;
"""


class RecallError(Exception):
    """Demande refusée (message destiné à l'administrateur)."""


def plain(value, limit: int = 200) -> str:
    """Texte comparable : le même Message-ID passe par plusieurs programmes, qui remplacent les caractères de contrôle et coupent à des longueurs différentes."""
    return re.sub(r"[\x00-\x20\x7f]+", " ", value if isinstance(value, str) else "").strip()[:limit]


class Register:
    """Registre des messages remis et des demandes. Reprend de la base des menaces la lecture suivie d'un journal tourné."""
    one, all, meta, write, follow, _chunks, _at = Store.one, Store.all, Store.meta, Store.write, Store.follow, staticmethod(Store._chunks), Store._at

    def __init__(self, directory: Path | None = None):
        self.dir = Path(directory or DIRECTORY)
        path = self.dir / "recall.db"
        fresh = not path.exists()
        self.db = sqlite3.connect(path, timeout=15, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        if fresh:
            os.chmod(path, 0o600)
        self.db.executescript(SCHEMA)

    def ingest(self, path: Path | None = None) -> int:
        """Messages remis depuis le dernier passage."""
        added = 0
        for lines, position in self.follow("relayed", path or RELAYED_LOG):
            with self.write():
                for raw in lines:
                    with contextlib.suppress(ValueError, KeyError, TypeError, RecursionError, sqlite3.InterfaceError, OverflowError):
                        e = json.loads(raw)
                        if not TOKEN_RE.fullmatch(e["id"]) or not QID_RE.fullmatch(e["qid"]) or not isinstance(e["rcpts"], list):
                            continue
                        rcpts = [r for r in e["rcpts"][:1000] if isinstance(r, str) and len(r) <= 320]
                        added += self.db.execute("INSERT OR IGNORE INTO relayed VALUES(?,?,?,?,?,?)", (e["id"], int(e["t"]), e["qid"], plain(e.get("mid")), plain(e.get("sender"), 320),
                                                                                                 json.dumps(rcpts))).rowcount
                self._at("relayed", position)
        return added

    def purge(self, now: float) -> None:
        self.db.execute("DELETE FROM relayed WHERE t<? AND token NOT IN (SELECT token FROM recalls)", (int(now) - KEEP_DAYS * 86400,))

    def match(self, qid: str, mid: str, before: float, after: float = 0):
        """Message remis sous cet identifiant de file dans cet intervalle, s'il porte bien ce Message-ID. Un identifiant de file ressert : sans ce
        contrôle, un clic sur un vieux lien pourrait désigner le message d'un autre."""
        row = self.one("SELECT * FROM relayed WHERE qid=? AND t<=? AND t>=? ORDER BY t DESC LIMIT 1", (qid, int(before), int(after))) if QID_RE.fullmatch(qid or "") else None
        return row if row and row["mid"] == plain(mid) else None


@contextlib.contextmanager
def locked():
    with open(DIRECTORY / ".lock", "a", encoding="ascii") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        yield


# --------------------------------------------------------------------------- demandes

def create(reg: Register, row, state: dict, actor: str, reason: str, auto: bool, now: float) -> list:
    """Une demande par nœud qui a reçu ce message."""
    rcpts, made, known = json.loads(row["rcpts"]), [], False
    for node in state["nodes"]:
        mine = [r for r in rcpts if r.rpartition("@")[2] in node["approved"]]
        if not mine:
            continue
        if reg.one("SELECT 1 FROM recalls WHERE token=? AND node=? AND state NOT IN ('restored','gone','refused')", (row["token"], node["id"])):
            known = True
            continue
        ident = secrets.token_hex(8)
        reg.db.execute("INSERT INTO recalls VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       (ident, row["token"], node["id"], node["name"], json.dumps(mine), "asked", int(now), actor, int(auto), reason[:200], int(now), 0, 0, 0, 0, ""))
        made.append({"id": ident, "node": node["name"], "recipients": len(mine)})
    if not made:
        raise RecallError("Le retrait de ce message est déjà demandé" if known else "Aucun nœud Boîtes appairé n'a reçu ce message")
    return made


def request(payload: dict, now: float | None = None) -> dict:
    """Décision de l'administrateur, prise sur la fiche d'un message : file, date, expéditeur et Message-ID doivent tous être ceux du registre."""
    now = now or time.time()
    qid, ts = payload.get("qid"), payload.get("ts")
    if not isinstance(qid, str) or not QID_RE.fullmatch(qid) or isinstance(ts, bool) or not isinstance(ts, int):
        raise RecallError("Message mal désigné")
    reg, state = Register(), nodes.load_state()
    reg.ingest()
    row = reg.match(qid, str(payload.get("mid") or ""), ts + 300, ts - 900)
    if row is None or row["sender"].lower() != plain(payload.get("sender"), 320).lower():
        raise RecallError("La passerelle n'a pas remis ce message à un nœud Boîtes, ou l'a fait avant de savoir le retirer")
    actor = str(payload.get("actor") or "root")[:120]
    made = create(reg, row, state, actor, plain(payload.get("reason")) or "Décision de l'administrateur", False, now)
    publish(reg, state, now)
    nodes.audit("recall.request", payload, qid=qid, sender=row["sender"], mid=row["mid"], requests=made)
    return {"ok": True, "message": "Retrait demandé. Le nœud vient chercher la demande chaque minute ; son résultat s'affichera ici.", "requests": made}


def restore(payload: dict, now: float | None = None) -> dict:
    now, ident = now or time.time(), payload.get("id")
    reg = Register()
    row = reg.one("SELECT * FROM recalls WHERE id=?", (ident,)) if isinstance(ident, str) and ID_RE.fullmatch(ident) else None
    if row is None:
        raise RecallError("Ce retrait n'existe plus")
    if row["state"] not in ("searching", "done"):
        raise RecallError("Le nœud n'a encore rien retiré" if row["state"] == "asked" else "Ce message est déjà remis, ou sa remise est demandée")
    reg.db.execute("UPDATE recalls SET state='restoring', asked_at=? WHERE id=?", (int(now), ident))
    publish(reg, nodes.load_state(), now)
    nodes.audit("recall.restore", payload, id=ident, node=row["node_name"])
    return {"ok": True, "message": "Remise demandée. Le message reviendra dans les boîtes d'ici une à deux minutes."}


def expire(reg: Register, now: float) -> None:
    reg.db.execute("UPDATE recalls SET state='gone' WHERE state IN ('asked','restoring') AND asked_at<?", (int(now) - GIVE_UP,))
    reg.db.execute("UPDATE recalls SET state='done' WHERE state='searching' AND asked_at<?", (int(now) - 2 * SEARCH,))


def publish(reg: Register, state: dict, now: float) -> None:
    """Ce que chaque nœud doit faire, dans un fichier que le service peut lire. Écrit seulement s'il change."""
    todo: dict = {}
    for r in reg.all("SELECT r.*, m.t FROM recalls r JOIN relayed m ON m.token=r.token WHERE r.state IN ('asked','searching','restoring') ORDER BY r.asked_at"):
        items = todo.setdefault(r["node"], [])
        if len(items) < MAX_TODO:
            items.append({"id": r["id"], "action": "restore" if r["state"] == "restoring" else "withdraw", "token": r["token"], "recipients": json.loads(r["rcpts"]), "relayed": r["t"],
                          "asked": r["asked_at"]})
    known = {n["id"] for n in state["nodes"]}
    text, path = json.dumps({k: v for k, v in todo.items() if k in known}) + "\n", DIRECTORY / "todo.json"
    if not path.is_file() or path.read_text(encoding="utf-8") != text:
        nodes.mailcfg.write_atomic(path, text, 0o640)
        with contextlib.suppress(OSError, KeyError, ImportError):
            import grp
            os.chown(path, 0, grp.getgrnam(nodes.ACCOUNT).gr_gid)


def todo_of(node: dict) -> list:
    """Demandes à transmettre à ce nœud (lu par le service, sans privilège)."""
    try:
        data = json.loads((DIRECTORY / "todo.json").read_text(encoding="utf-8"))
        return data.get(node["id"], [])
    except (OSError, ValueError, AttributeError):
        return []


# --------------------------------------------------------------------------- réponses des nœuds

ANSWERS = ("searching", "done", "refused", "restored", "failed")


def clean_results(raw) -> list:
    """Réponses d'un nœud : identifiant d'une demande, mot connu, trois nombres. Aucun texte libre."""
    out = []
    for item in raw[:MAX_TODO] if isinstance(raw, list) else []:
        if isinstance(item, dict) and isinstance(item.get("id"), str) and ID_RE.fullmatch(item["id"]) and item.get("state") in ANSWERS:
            out.append({"id": item["id"], "state": item["state"], **{k: nodes._int(item.get(k), 1_000_000) for k in ("found", "moved", "read")}})
    return out


def absorb(reg: Register, state: dict, now: float) -> int:
    """Réponses déposées par le service. Un nœud ne répond que des demandes qui lui sont adressées."""
    changed = 0
    for node in state["nodes"]:
        for r in clean_results(nodes.spool_dict(f"recall-{node['id']}.json").get("results")):
            row = reg.one("SELECT * FROM recalls WHERE id=? AND node=?", (r["id"], node["id"]))
            back = row is not None and row["state"] == "restoring"
            alone = r["state"] == "restored" and r["moved"] > 0 and not back                     # remis par l'administrateur du nœud, de lui-même
            if row is None or row["state"] not in ("asked", "searching", "restoring", *(("done",) if alone else ())):
                continue
            if back != (r["state"] in ("restored", "failed")) and not alone and r["state"] != "refused":        # réponse à la demande précédente
                continue
            after, note = {"failed": "done"}.get(r["state"], r["state"]), "La remise a échoué : voir la console du nœud" if r["state"] == "failed" else ""
            values = (after, r["found"], r["moved"], r["read"], note) if not back else (after, row["found"], row["moved"], row["read"], note)
            if values == (row["state"], row["found"], row["moved"], row["read"], row["note"]):
                continue
            reg.db.execute("UPDATE recalls SET state=?, found=?, moved=?, read=?, note=?, answered_at=? WHERE id=?", (*values, int(now), r["id"]))
            nodes.audit("recall.result", None, id=r["id"], node=node["name"], state=after, moved=values[2], read=values[3])
            changed += 1
    return changed


# --------------------------------------------------------------------------- verdicts tardifs

def settings() -> dict:
    import spambuntu_config as config
    try:
        return config.load("recall")
    except config.ConfigError:
        return config.get("recall").validate({})


def late_verdicts(reg: Register, threats, state: dict, enabled: bool, now: float) -> list:
    """Verdicts « dangereux » rendus après la livraison : sandbox, ou page ouverte par un destinataire. Les autres signes (message semblable à une
    campagne, signalement) restent une alerte : c'est l'administrateur qui tranche."""
    last = reg.meta("events")
    top = threats.one("SELECT coalesce(max(id),0) n FROM events")["n"]
    if last is None or not enabled or int(last) > top:       # activer le réglage ne reprend pas l'historique
        reg.meta("events", str(top))
        return []
    made = []
    for e in threats.all("SELECT id, t, engine, kind, qid, mid, threat FROM events WHERE id>? AND id<=? AND verdict='malicious' AND engine IN ('sandbox','links') ORDER BY id", (int(last), top)):
        if e["kind"] not in ("late_verdict", "click"):
            continue
        row = reg.match(e["qid"] or "", e["mid"] or "", e["t"] + 60, max(e["t"], now) - AUTO_WINDOW)
        if row is None:
            continue
        if reg.one("SELECT 1 FROM recalls WHERE token=?", (row["token"],)):        # déjà demandé, ou remis par l'administrateur : sa décision l'emporte
            continue
        if reg.one("SELECT count(*) n FROM recalls WHERE auto=1 AND created>?", (int(now) - 3600,))["n"] >= AUTO_HOUR:
            if reg.meta("limited") != str(int(now) // 3600):
                reg.meta("limited", str(int(now) // 3600))
                nodes.audit("recall.auto", None, limited=AUTO_HOUR)
            continue                                        # l'alerte après livraison reste ouverte, à l'administrateur de juger
        reason = ("Sandbox : " if e["engine"] == "sandbox" else "Lien ouvert : ") + plain(e["threat"], 120)
        with contextlib.suppress(RecallError):
            found = create(reg, row, state, "systeme", reason, True, now)
            nodes.audit("recall.auto", None, qid=row["qid"], sender=row["sender"], mid=row["mid"], reason=reason, requests=found)
            made += found
    reg.meta("events", str(top))
    return made


def auto(now: float | None = None) -> dict:
    now, state = now or time.time(), nodes.load_state()
    if not state["used"]:
        return {"ok": True, "message": "Aucun nœud appairé"}
    reg, made = Register(), []
    seen = reg.ingest()
    absorb(reg, state, now)
    with contextlib.suppress(sqlite3.Error, OSError):       # base des menaces absente ou occupée : au passage suivant
        threats = Store()
        try:
            made = late_verdicts(reg, threats, state, settings()["auto"], now)
        finally:
            threats.close()
    expire(reg, now)
    reg.purge(now)
    publish(reg, state, now)
    return {"ok": True, "message": f"{seen} message(s) inscrit(s), {len(made)} retrait(s) demandé(s)"}


def answers(now: float | None = None) -> None:
    """Appelé par « spambuntu-nodes sync » dès qu'un nœud a répondu."""
    now, state = now or time.time(), nodes.load_state()
    if (DIRECTORY / "recall.db").exists():
        with locked():
            reg = Register()
            if absorb(reg, state, now):
                publish(reg, state, now)


def listing(limit: int = 200) -> dict:
    reg, out = Register(), []
    for r in reg.all("SELECT r.*, m.t, m.qid, m.mid, m.sender FROM recalls r LEFT JOIN relayed m ON m.token=r.token ORDER BY r.created DESC LIMIT ?", (limit,)):
        rcpts = json.loads(r["rcpts"])
        out.append({**{k: r[k] for k in ("id", "node_name", "state", "created", "actor", "reason", "answered_at", "found", "moved", "read", "note", "qid", "mid", "sender")}, "auto": bool(r["auto"]),
                    "ts": r["t"], "label": STATES[r["state"]], "recipients": rcpts[:20], "count": len(rcpts)})
    return {"ok": True, "recalls": out, "paired": bool(nodes.load_state()["nodes"])}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-recall", description=__doc__.split("\n\n")[0])
    ap.add_argument("cmd", choices=("request", "restore", "list", "auto"))
    cmd = ap.parse_args(argv).cmd
    try:
        if os.geteuid() != 0:
            raise RecallError("Cette commande doit être exécutée en root")
        import spambuntu_audit as auditlog
        payload = auditlog.read_stdin() if cmd in ("request", "restore") else {}
        with locked():
            result = {"request": lambda: request(payload), "restore": lambda: restore(payload), "list": listing, "auto": auto}[cmd]()
    except (RecallError, nodes.NodesError) as exc:
        result = {"ok": False, "error": str(exc)}
    except Exception as exc:                                 # noqa: BLE001 - la console attend toujours une réponse lisible
        result = {"ok": False, "error": f"Registre des retraits indisponible ({type(exc).__name__})"}
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
