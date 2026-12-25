"""Contexte de l'expéditeur : ce que la passerelle a déjà vu de lui, sans conserver ni adresse ni contenu.

Base SQLite locale (/var/lib/spambuntu/ai/senders.db). Adresses, noms, domaines, identifiants de message et IBAN n'y
figurent que sous forme d'empreintes HMAC-SHA256 tronquées, avec un sel propre à la passerelle (0600) : sans lui, la
base ne dit pas qui écrit à qui. Un message n'enrichit la base qu'une fois livré (`commit`) : un message retenu ou rejeté
n'apprend rien, un attaquant ne se fabrique donc pas une habitude.

Signaux déterministes (`observe`), calculés avant l'IA et transmis au moteur de règles :
  FIRST_CONTACT      jamais vu d'échange entre cette adresse et ce destinataire
  NAME_NEW_ADDRESS   nom d'affichage habituellement lié à une autre adresse
  REPLYTO_CHANGED    adresse de réponse inhabituelle, dans un autre domaine
  AUTH_BREAK         expéditeur d'ordinaire authentifié, plus cette fois
  HABIT_BREAK        au moins deux habitudes rompues (pays, logiciel, heure, signature)
  FAKE_REPLY         « Re: » sans aucun message d'origine, d'un expéditeur peu connu
  THREAD_HIJACK      réponse à un échange connu, envoyée par quelqu'un qui n'y participait pas
  NEW_IBAN           ce partenaire communique un IBAN qu'il n'avait jamais utilisé
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
import time
from pathlib import Path

DB_NAME = "senders.db"
SALT_NAME = "salt"
CODES = ("FIRST_CONTACT", "NAME_NEW_ADDRESS", "REPLYTO_CHANGED", "AUTH_BREAK", "HABIT_BREAK", "FAKE_REPLY", "THREAD_HIJACK", "NEW_IBAN")
ESTABLISHED = 5                             # messages livrés à partir desquels une habitude compte
MAX_DISTINCT = 12                           # valeurs différentes gardées par habitude
MAX_RCPTS = 50
IBAN_PROBATION = 7 * 86400
FREEMAIL = frozenset(("gmail.com", "outlook.com", "hotmail.com", "hotmail.fr", "outlook.fr", "live.fr", "live.com", "yahoo.com", "yahoo.fr", "orange.fr", "wanadoo.fr",
                      "free.fr", "sfr.fr", "laposte.net", "icloud.com", "me.com", "proton.me", "protonmail.com", "gmx.com", "gmx.fr", "bbox.fr", "aol.com"))
REPLY_RE = re.compile(r"^\s*(?:re|ré|rép|aw|sv|antw)\s*(?:\[\d+\])?\s*:", re.I)
BANK_CHANGE_RE = re.compile(
    r"(?:nouve(?:au|lles?)|chang(?:é|er|ement|ed|e)|mise? à jour|modifi\w+|new|updated?)\b[^.\n]{0,60}\b(?:rib|iban|coordonnées bancaires|compte bancaire|bank(?:ing)? (?:details|account|information))"
    r"|\b(?:rib|iban|coordonnées bancaires|bank(?:ing)? (?:details|account))\b[^.\n]{0,60}\b(?:nouve(?:au|lles?)|chang(?:é|er|ement|ed)|modifi\w+|mise? à jour|new|updated)",
    re.I,
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS senders(k BLOB PRIMARY KEY, d BLOB, first INTEGER, last INTEGER, n INTEGER, auth INTEGER, habits TEXT) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS domains(k BLOB PRIMARY KEY, first INTEGER, last INTEGER, n INTEGER, auth INTEGER) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS relations(s BLOB, r BLOB, first INTEGER, last INTEGER, n INTEGER, PRIMARY KEY(s, r)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS names(k BLOB, s BLOB, last INTEGER, n INTEGER, PRIMARY KEY(k, s)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS threads(m BLOB, p BLOB, t INTEGER, PRIMARY KEY(m, p)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ibans(d BLOB, i BLOB, first INTEGER, last INTEGER, n INTEGER, PRIMARY KEY(d, i)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS senders_last ON senders(last);
CREATE INDEX IF NOT EXISTS relations_last ON relations(last);
CREATE INDEX IF NOT EXISTS threads_t ON threads(t);
"""


def _salt(path: Path) -> bytes:
    """Sel de la passerelle, créé au premier usage (0600)."""
    with contextlib.suppress(FileExistsError):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(os.urandom(32))
    data = path.read_bytes()
    if len(data) < 32:
        raise OSError("sel illisible")
    return data


def _domain(address: str) -> str:
    return address.rpartition("@")[2].lower()


def signature_style(text: str) -> str:
    """Forme de la fin du message (longueurs de lignes grossières, ponctuation), sans son contenu."""
    lines = [x.strip() for x in text.strip().splitlines() if x.strip()][-4:]
    return "|".join(f"{min(len(x) // 12, 6)}{'t' if re.search(r'[0-9]{2}[ .]?[0-9]{2}', x) else ''}{'@' if '@' in x else ''}{'-' if x[:1] in '-–—_' else ''}" for x in lines)


class SenderBase:
    """Accès protégé par un verrou : le service répond à plusieurs messages à la fois."""

    def __init__(self, directory: Path, now=time.time):
        self.dir, self.now = Path(directory), now
        self.dir.mkdir(parents=True, exist_ok=True)
        self.salt = _salt(self.dir / SALT_NAME)
        self.lock = threading.Lock()
        path = self.dir / DB_NAME
        self.db = sqlite3.connect(path, timeout=5, check_same_thread=False, isolation_level=None)
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.executescript(SCHEMA)
        self.db.execute("INSERT OR IGNORE INTO meta VALUES('since', ?)", (str(int(self.now())),))

    def close(self) -> None:
        with self.lock:
            self.db.close()

    def _h(self, kind: str, value: str) -> bytes:
        return hmac.new(self.salt, f"{kind}\x1f{value.strip().lower()}".encode("utf-8", "replace"), hashlib.sha256).digest()[:12]

    def _one(self, sql: str, args=()):
        return self.db.execute(sql, args).fetchone()

    @staticmethod
    def _name(value: str) -> str:
        """Nom d'affichage comparable : mots triés, sans titre ni ponctuation ; "" s'il n'identifie personne."""
        words = sorted(w for w in re.findall(r"[^\W\d_]{2,}", value.lower()) if w not in ("mr", "mme", "monsieur", "madame", "dr", "via", "par"))
        return " ".join(words) if 2 <= len(words) <= 5 else ""

    # ------------------------------------------------------------------ observation

    def observe(self, meta: dict, parts: dict, warmup_days: int = 14) -> dict:
        """Compare un message entrant à la base, sans la modifier : {"signals": [{code, text}], "facts": [...], "warm", "known"}.

        `meta` : from_addr, rcpts, auth (bool), country, hour. `parts` : résultat de spambuntu_ai_text.extract."""
        from spambuntu_ai_text import ibans
        now, address = int(self.now()), (meta.get("from_addr") or parts.get("from_addr") or "").lower()
        out = {"signals": [], "facts": [], "warm": False, "known": 0, "domain_known": 0}
        if "@" not in address:
            return out
        domain, sender = _domain(address), self._h("a", address)
        # Un domaine de messagerie gratuite ne désigne pas un partenaire : la relation se lit sur l'adresse.
        partner = self._h("a" if domain in FREEMAIL else "d", address if domain in FREEMAIL else domain)
        rcpts = [r.lower() for r in meta.get("rcpts", []) if "@" in r][:MAX_RCPTS]
        auth = bool(meta.get("auth"))
        signal = lambda code, text: out["signals"].append({"code": code, "text": text})      # noqa: E731
        with self.lock:
            since = int((self._one("SELECT v FROM meta WHERE k='since'") or (now,))[0])
            warm = out["warm"] = now - since >= warmup_days * 86400
            row = self._one("SELECT n, auth, habits, first FROM senders WHERE k=?", (sender,))
            count, authed, habits, first = (row[0], row[1], json.loads(row[2]), row[3]) if row else (0, 0, {}, 0)
            dom = self._one("SELECT n, auth FROM domains WHERE k=?", (self._h("d", domain),)) or (0, 0)
            out["known"], out["domain_known"] = count, dom[0]
            relations = {r: self._one("SELECT n FROM relations WHERE s=? AND r=?", (sender, self._h("a", r))) for r in rcpts}
            strangers = [r for r, n in relations.items() if not n]
            if rcpts and len(strangers) == len(rcpts):
                if warm:
                    signal("FIRST_CONTACT", "Premier message de cette adresse à ce destinataire" if count else "Première fois que cette adresse écrit à votre organisation")
                out["facts"].append(
                    "Premier contact entre cet expéditeur et ce destinataire."
                    if warm
                    else "La passerelle apprend encore les habitudes : l'ancienneté de l'expéditeur est inconnue."
                )
                if count:
                    out["facts"].append(f"L'expéditeur est connu d'autres destinataires de l'organisation ({_about(count)}).")
            elif rcpts:
                total = max(n[0] for n in relations.values() if n)
                out["facts"].append(f"Expéditeur habituel de ce destinataire ({_about(total)}).")
            name = self._name(parts.get("from_name", ""))
            if name and count < 2:
                known = self.db.execute("SELECT s, n FROM names WHERE k=? AND s<>? AND n>=2 ORDER BY n DESC LIMIT 5", (self._h("n", name), sender)).fetchall()
                if known and not auth_same_domain(self, known, domain):
                    signal("NAME_NEW_ADDRESS", "Le nom affiché est celui d'un correspondant connu, mais l'adresse est nouvelle")
                    out["facts"].append("Le nom affiché est celui d'un correspondant connu, qui utilise d'habitude une autre adresse.")
            reply = parts.get("reply_addr", "")
            if reply and "@" in reply and _domain(reply) != domain:
                usual = habits.get("reply", {})
                if self._h("a", reply).hex()[:12] not in usual and count >= 2:
                    signal("REPLYTO_CHANGED", "Adresse de réponse inhabituelle pour cet expéditeur, dans un autre domaine")
                out["facts"].append("Les réponses partiraient vers un autre domaine que celui de l'expéditeur.")
            if count >= ESTABLISHED and authed / count >= 0.8 and not auth:
                signal("AUTH_BREAK", "Expéditeur d'ordinaire authentifié (SPF, DKIM ou DMARC) : ce message ne l'est pas")
                out["facts"].append("Cet expéditeur est d'ordinaire authentifié ; ce message ne l'est pas.")
            broken = self._broken_habits(habits, count, meta, parts)
            if len(broken) >= 2:
                signal("HABIT_BREAK", "Habitudes rompues : " + ", ".join(broken))
            if broken:
                out["facts"].append("Changement d'habitude de l'expéditeur : " + ", ".join(broken) + ".")
            self._thread(parts, address, domain, rcpts, count, auth, signal, out)
            self._bank(parts, ibans(parts.get("full_text") or parts.get("text", "")), partner, dom[0] if domain not in FREEMAIL else count, signal, out)
        return out

    def _broken_habits(self, habits: dict, count: int, meta: dict, parts: dict) -> list:
        if count < ESTABLISHED:
            return []
        broken = []
        country = meta.get("country") or ""
        if country and habits.get("country") and country not in habits["country"]:
            broken.append(f"pays d'envoi inédit ({country})")
        client = client_family(parts.get("client", ""))
        if client and habits.get("client") and client not in habits["client"]:
            broken.append("logiciel de messagerie différent")
        hours = habits.get("hours") or [0] * 24
        hour = meta.get("hour")
        if isinstance(hour, int) and count >= 20 and not any(hours[(hour + d) % 24] for d in range(-2, 3)):
            broken.append("heure inhabituelle")
        style = signature_style(parts.get("text", ""))
        if (
            count >= 10
            and habits.get("sign")
            and style
            and self._h("g", style).hex()[:8] not in habits["sign"]
            and max(habits["sign"].values()) / max(1, sum(habits["sign"].values())) >= 0.8
        ):
            broken.append("signature différente")
        return broken

    def _thread(self, parts, address, domain, rcpts, count, auth, signal, out) -> None:
        parents = [p for p in dict.fromkeys([parts.get("in_reply_to", ""), *parts.get("references", [])]) if p][:12]
        if not parents:
            if REPLY_RE.match(parts.get("subject", "")) and count < 2:
                signal("FAKE_REPLY", "L'objet annonce une réponse, mais le message ne se rattache à aucun échange")
                out["facts"].append("L'objet commence par « Re: » mais le message ne se rattache à aucun échange antérieur.")
            return
        people, seen = set(), False
        for parent in parents:
            rows = [r[0] for r in self.db.execute("SELECT p FROM threads WHERE m=?", (self._h("m", parent),))]
            seen = seen or bool(rows)
            people.update(rows)
        if not seen:
            return
        # Participants : adresses ou domaines (un collègue peut prendre le relais).
        if self._h("a", address) in people or (domain not in FREEMAIL and self._h("d", domain) in people):
            out["facts"].append("Réponse dans un échange connu, d'un de ses participants.")
            return
        signal("THREAD_HIJACK", "Réponse à un échange connu, envoyée par une adresse étrangère à cet échange")
        out["facts"].append("Le message reprend un échange connu, mais son expéditeur n'y participait pas.")

    def _bank(self, parts, found, partner, seen, signal, out) -> None:
        announced = bool(BANK_CHANGE_RE.search(f"{parts.get('subject', '')}\n{parts.get('full_text') or parts.get('text', '')}"[:20000]))
        if found:
            # Un nouvel IBAN reste « nouveau » pendant sept jours, même après une première livraison : le temps de vérifier.
            seen_ibans = dict(self.db.execute("SELECT i, first FROM ibans WHERE d=?", (partner,)).fetchall())
            origin, limit = min(seen_ibans.values(), default=0), int(self.now()) - IBAN_PROBATION
            known = {i for i, first in seen_ibans.items() if first <= max(origin, limit)}
            fresh = [i for i in found if self._h("i", i) not in known]
            countries = sorted({i[:2] for i in found})
            if fresh and known:
                signal("NEW_IBAN", "IBAN différent de ceux que ce partenaire a déjà communiqués")
                out["facts"].append(f"IBAN différent de ceux déjà communiqués par ce partenaire (pays du compte : {', '.join(countries)}).")
            elif fresh and announced:
                signal("NEW_IBAN", "Changement de coordonnées bancaires annoncé, avec un IBAN jamais vu")
                out["facts"].append(f"Changement de coordonnées bancaires annoncé, IBAN jamais vu (pays du compte : {', '.join(countries)}).")
            elif not fresh:
                out["facts"].append("L'IBAN cité est déjà connu pour ce partenaire.")
        elif announced:
            out["facts"].append("Le message parle d'un changement de coordonnées bancaires.")

    # ------------------------------------------------------------------ apprentissage

    def commit(self, meta: dict, parts: dict) -> None:
        """Mémorise un message livré (entrant), ou un message sortant (meta["internal"])."""
        from spambuntu_ai_text import ibans
        now, address = int(self.now()), (meta.get("from_addr") or parts.get("from_addr") or "").lower()
        rcpts = [r.lower() for r in meta.get("rcpts", []) if "@" in r][:MAX_RCPTS]
        if "@" not in address:
            return
        domain, sender = _domain(address), self._h("a", address)
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                if meta.get("internal"):
                    # Courrier sortant : le destinataire externe devient un correspondant connu de son auteur.
                    for r in rcpts:
                        self._relation(self._h("a", r), sender, now)
                else:
                    self._sender(sender, domain, meta, parts, now)
                    for r in rcpts:
                        self._relation(sender, self._h("a", r), now)
                    partner = self._h("a" if domain in FREEMAIL else "d", address if domain in FREEMAIL else domain)
                    for iban in ibans(parts.get("full_text") or parts.get("text", "")):
                        self.db.execute("INSERT INTO ibans VALUES(?,?,?,?,1) ON CONFLICT DO UPDATE SET last=excluded.last, n=n+1", (partner, self._h("i", iban), now, now))
                if parts.get("mid"):
                    people = {self._h("a", address), *(self._h("a", r) for r in rcpts), *(self._h("a", a) for _, a in parts.get("people", []) if "@" in a)}
                    people |= {self._h("d", d) for d in {domain, *(_domain(a) for _, a in parts.get("people", []) if "@" in a)} if d and d not in FREEMAIL}
                    self.db.executemany("INSERT OR IGNORE INTO threads VALUES(?,?,?)", [(self._h("m", parts["mid"]), p, now) for p in list(people)[:80]])
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def _relation(self, s: bytes, r: bytes, now: int) -> None:
        self.db.execute("INSERT INTO relations VALUES(?,?,?,?,1) ON CONFLICT DO UPDATE SET last=excluded.last, n=n+1", (s, r, now, now))

    def _sender(self, key: bytes, domain: str, meta: dict, parts: dict, now: int) -> None:
        auth = int(bool(meta.get("auth")))
        row = self._one("SELECT habits FROM senders WHERE k=?", (key,))
        habits = json.loads(row[0]) if row else {}

        def note(kind: str, value: str) -> None:
            if value:
                table = habits.setdefault(kind, {})
                table[value] = table.get(value, 0) + 1
                if len(table) > MAX_DISTINCT:
                    del table[min(table, key=table.get)]
        note("country", (meta.get("country") or "")[:2])
        note("client", client_family(parts.get("client", "")))
        style = signature_style(parts.get("text", ""))
        note("sign", self._h("g", style).hex()[:8] if style else "")
        if "@" in parts.get("reply_addr", ""):
            note("reply", self._h("a", parts["reply_addr"]).hex()[:12])
        hours = habits.setdefault("hours", [0] * 24)
        if isinstance(meta.get("hour"), int) and 0 <= meta["hour"] < 24:
            hours[meta["hour"]] += 1
        dkey = self._h("d", domain)
        self.db.execute("INSERT INTO senders VALUES(?,?,?,?,1,?,?) ON CONFLICT DO UPDATE SET last=excluded.last, n=n+1, auth=auth+excluded.auth, habits=excluded.habits",
                        (key, dkey, now, now, auth, json.dumps(habits, separators=(",", ":"))))
        self.db.execute("INSERT INTO domains VALUES(?,?,?,1,?) ON CONFLICT DO UPDATE SET last=excluded.last, n=n+1, auth=auth+excluded.auth", (dkey, now, now, auth))
        name = self._name(parts.get("from_name", ""))
        if name:
            self.db.execute("INSERT INTO names VALUES(?,?,?,1) ON CONFLICT DO UPDATE SET last=excluded.last, n=n+1", (self._h("n", name), key, now))

    # ------------------------------------------------------------------ entretien

    def purge(self, retention_days: int) -> int:
        """Oublie ce qui n'a pas servi depuis `retention_days` jours. Les fils de conversation sont gardés 90 jours au plus."""
        limit = int(self.now()) - retention_days * 86400
        removed = 0
        with self.lock:
            for table, column in (("senders", "last"), ("domains", "last"), ("relations", "last"), ("names", "last"), ("ibans", "last")):
                removed += self.db.execute(f"DELETE FROM {table} WHERE {column}<?", (limit,)).rowcount
            removed += self.db.execute("DELETE FROM threads WHERE t<?", (max(limit, int(self.now()) - 90 * 86400),)).rowcount
        return removed

    def clear(self) -> None:
        """Efface tout, y compris le sel : les empreintes précédentes deviennent définitivement inutilisables."""
        with self.lock:
            for table in ("senders", "domains", "relations", "names", "threads", "ibans"):
                self.db.execute(f"DELETE FROM {table}")
            self.db.execute("INSERT OR REPLACE INTO meta VALUES('since', ?)", (str(int(self.now())),))
            self.db.execute("VACUUM")
            (self.dir / SALT_NAME).unlink(missing_ok=True)
            self.salt = _salt(self.dir / SALT_NAME)

    def stats(self) -> dict:
        with self.lock:
            count = lambda table: self._one(f"SELECT count(*) FROM {table}")[0]              # noqa: E731
            size = sum(p.stat().st_size for p in self.dir.glob(DB_NAME + "*"))
            return {"since": int(self._one("SELECT v FROM meta WHERE k='since'")[0]), "senders": count("senders"), "domains": count("domains"),
                    "relations": count("relations"), "ibans": count("ibans"), "bytes": size}


def auth_same_domain(base: SenderBase, known: list, domain: str) -> bool:
    """Le nom connu est-il lié au même domaine ? (changement d'adresse à l'intérieur d'une même organisation)"""
    if domain in FREEMAIL:
        return False
    key = base._h("d", domain)
    return any((base._one("SELECT d FROM senders WHERE k=?", (s,)) or (None,))[0] == key for s, _ in known)


def client_family(value: str) -> str:
    """« Mozilla Thunderbird 128.5.0 » -> « mozilla thunderbird » : une mise à jour n'est pas un changement d'habitude."""
    return " ".join(re.findall(r"[a-z]{3,}", value.lower())[:3])


def _about(count: int) -> str:
    return "1 message" if count == 1 else f"{count} messages" if count < 10 else "plus de 10 messages" if count < 50 else "plus de 50 messages"
