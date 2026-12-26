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
  THREAD_LOOKALIKE   la même chose, depuis un domaine qui ressemble à celui d'un participant
  THREAD_NAME        la même chose, sous le nom d'un participant mais avec une autre adresse
  NEW_IBAN           ce partenaire communique un IBAN qu'il n'avait jamais utilisé
  IBAN_LOOKALIKE     IBAN inconnu, envoyé par une adresse qui imite un correspondant connu

Mémoire des IBAN. Elle ne retient que des empreintes, et seulement d'un message authentifié, livré sans marquage. Le premier IBAN d'un
partenaire sert de référence ; un autre n'est cru qu'une fois confirmé par l'administrateur, ou après `iban_trust_days` jours sans que
personne ne l'ait refusé. L'IBAN d'une adresse imitatrice n'est jamais appris de lui-même.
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

import spambuntu_bank as bank
import spambuntu_visual as visual
from spambuntu_dnscheck import org_domain

DB_NAME = "senders.db"
SALT_NAME = "salt"
CODES = ("FIRST_CONTACT", "NAME_NEW_ADDRESS", "REPLYTO_CHANGED", "AUTH_BREAK", "HABIT_BREAK", "FAKE_REPLY", "THREAD_HIJACK", "THREAD_LOOKALIKE", "THREAD_NAME", "NEW_IBAN",
         "IBAN_LOOKALIKE")
IBAN_CODES, THREAD_CODES = ("NEW_IBAN", "IBAN_LOOKALIKE"), ("THREAD_LOOKALIKE", "THREAD_NAME")
# Un message livré avec l'un de ces signaux et un marquage est trop douteux pour devenir une habitude.
STRONG = ("THREAD_HIJACK", "NAME_NEW_ADDRESS", *IBAN_CODES, *THREAD_CODES)
ESTABLISHED = 5                             # messages livrés à partir desquels une habitude compte
MAX_DISTINCT = 12                           # valeurs différentes gardées par habitude
MAX_RCPTS = 50
IBAN_TRUST_DAYS = 30
MANY_IBANS = 6                              # plateforme de facturation, affacturage : un IBAN de plus n'y veut rien dire
ALERT_DAYS, MAX_ALERTS = 180, 5000
MAX_ALERTED = 60                             # par message : tous (voir spambuntu_bank.MAX_IBANS), sinon le vrai se cacherait derrière dix leurres
# Rang de chaque alerte chez son expéditeur : un seul qui en déclenche des milliers ne chasse ni ne cache celles des autres.
FAIR = "SELECT *, row_number() OVER (PARTITION BY d, state ORDER BY last DESC) AS rank FROM alerts"
MAX_LOOKS = 2_000_000                       # formes de noms de domaine gardées (une trentaine par correspondant)
FREEMAIL = frozenset(("gmail.com", "outlook.com", "hotmail.com", "hotmail.fr", "outlook.fr", "live.fr", "live.com", "yahoo.com", "yahoo.fr", "orange.fr", "wanadoo.fr",
                      "free.fr", "sfr.fr", "laposte.net", "icloud.com", "me.com", "proton.me", "protonmail.com", "gmx.com", "gmx.fr", "bbox.fr", "aol.com",
                      "neuf.fr", "cegetel.net", "club-internet.fr", "numericable.fr", "aliceadsl.fr", "mailo.com", "netc.fr", "netcourrier.com", "mac.com", "pm.me", "web.de", "t-online.de",
                      "mail.ru", "libero.it", "skynet.be", "telenet.be", "bluewin.ch", "mail.com", "zoho.com", "tutanota.com", "fastmail.com", "comcast.net"))
FREEMAIL_NAMES = frozenset(("gmail", "googlemail", "hotmail", "outlook", "live", "msn", "yahoo", "ymail", "gmx", "yandex", "protonmail"))    # une extension par pays
SHARED_PARENTS = frozenset(("onmicrosoft.com",))        # absent de la liste des suffixes publics
TOPIC, AUTHOR, US = b"T", b"A", b"\0" * 12              # marques d'un échange dans « threads » (treize octets, une empreinte en a douze)
REPLY_RE = re.compile(r"^\s*(?:re|ré|rép|aw|sv|antw)\s*(?:\[\d+\])?\s*:", re.I)
BANK_CHANGE_RE = re.compile(
    r"(?:nouve(?:au|lles?)|chang(?:é|er|ement|ed|e)|mise? à jour|modifi\w{1,10}|new|updated?)\b[^.\n]{0,60}\b(?:rib|iban|coordonnées bancaires|compte bancaire|bank(?:ing)? (?:details|account|information))"
    r"|\b(?:rib|iban|coordonnées bancaires|bank(?:ing)? (?:details|account))\b[^.\n]{0,60}\b(?:nouve(?:au|lles?)|chang(?:é|er|ement|ed)|modifi\w{1,10}|mise? à jour|new|updated)",
    re.I,
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS senders(k BLOB PRIMARY KEY, d BLOB, first INTEGER, last INTEGER, n INTEGER, auth INTEGER, habits TEXT) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS domains(k BLOB PRIMARY KEY, first INTEGER, last INTEGER, n INTEGER, auth INTEGER) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS relations(s BLOB, r BLOB, first INTEGER, last INTEGER, n INTEGER, PRIMARY KEY(s, r)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS names(k BLOB, s BLOB, last INTEGER, n INTEGER, PRIMARY KEY(k, s)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS threads(m BLOB, p BLOB, t INTEGER, PRIMARY KEY(m, p)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ibans(d BLOB, i BLOB, first INTEGER, last INTEGER, n INTEGER, PRIMARY KEY(d, i)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS correspondents(k BLOB PRIMARY KEY, first INTEGER, last INTEGER, n INTEGER) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS looks(v BLOB, d BLOB, PRIMARY KEY(v, d)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS own_ibans(i BLOB PRIMARY KEY, t INTEGER) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS alerts(ref TEXT PRIMARY KEY, d BLOB, i BLOB, t INTEGER, last INTEGER, n INTEGER, code TEXT, country TEXT, sender TEXT, qid TEXT,
  state TEXT, decided INTEGER) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS senders_last ON senders(last);
CREATE INDEX IF NOT EXISTS relations_last ON relations(last);
CREATE INDEX IF NOT EXISTS threads_t ON threads(t);
CREATE INDEX IF NOT EXISTS looks_d ON looks(d);
"""
TABLES = ("senders", "domains", "relations", "names", "threads", "ibans", "correspondents", "looks", "own_ibans", "alerts")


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


def _freemail(domain: str) -> bool:
    """Messagerie où chacun ouvre une boîte : deux adresses n'y sont pas le même correspondant."""
    return domain in FREEMAIL or org_domain(domain).split(".", 1)[0] in FREEMAIL_NAMES


def _org(domain: str) -> str:
    """Domaine de l'organisation. Sous un domaine partagé (onmicrosoft.com), chaque sous-domaine est un client différent."""
    labels = domain.lower().strip(".").split(".")
    return ".".join(labels[-3:]) if ".".join(labels[-2:]) in SHARED_PARENTS and len(labels) > 2 else org_domain(domain)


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
        self._load_salt()
        self.lock = threading.Lock()
        path = self.dir / DB_NAME
        self.db = sqlite3.connect(path, timeout=5, check_same_thread=False, isolation_level=None)
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.executescript(SCHEMA)
        if "ok" not in {r[1] for r in self.db.execute("PRAGMA table_info(ibans)")}:          # base d'une version précédente
            with contextlib.suppress(sqlite3.OperationalError):                              # ajoutée au même instant par l'autre programme
                self.db.execute("ALTER TABLE ibans ADD COLUMN ok INTEGER DEFAULT 0")
        self.db.execute("INSERT OR IGNORE INTO meta VALUES('since', ?)", (str(int(self.now())),))

    def _load_salt(self) -> None:
        self.salt = _salt(self.dir / SALT_NAME)
        self._salt_seen = (self.dir / SALT_NAME).stat().st_ino, (self.dir / SALT_NAME).stat().st_mtime_ns

    def _follow_salt(self) -> None:
        """La console efface la base par un autre programme, qui renouvelle le sel : le service doit suivre."""
        with contextlib.suppress(OSError):
            stat = (self.dir / SALT_NAME).stat()
            if (stat.st_ino, stat.st_mtime_ns) != self._salt_seen:
                self._load_salt()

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

    def _partner(self, address: str, domain: str) -> bytes:
        """À qui rattacher un IBAN. Un domaine de messagerie gratuite ne désigne pas un partenaire : la relation se lit sur l'adresse."""
        return self._h("a", address) if _freemail(domain) else self._h("d", _org(domain))

    def _since(self, domain: str, default: int) -> int:
        """Depuis quand ce domaine est connu. La table des correspondants est plus récente que celle des domaines : après une mise à jour, un
        partenaire de longue date passerait sinon pour l'imitateur d'un domaine qui a écrit avant lui ce jour-là."""
        keys = {self._h("d", domain), self._h("d", _org(domain))}
        found = [r[0] for k in keys for table in ("correspondents", "domains") for r in self.db.execute(f"SELECT first FROM {table} WHERE k=?", (k,))]    # noqa: S608
        return min([default, *found])

    def _imitated(self, domain: str) -> set:
        """Correspondants connus dont le nom de domaine ressemble à celui-ci, et qui étaient là avant lui."""
        if _freemail(domain):
            return set()
        org = _org(domain)
        own, (exact, near) = self._h("d", org), visual.variants(org)
        keys = [self._h("v", v) for v in exact | visual.words(org)] + [self._h("w", v) for v in near]
        if not keys:
            return set()
        first = self._since(domain, int(self.now()) + 1)
        rows = self.db.execute(f"SELECT DISTINCT d FROM looks JOIN correspondents ON k=d WHERE v IN ({','.join('?' * len(keys))}) AND d<>? AND first<? LIMIT 20",  # noqa: S608
                               (*keys, own, first))
        return {r[0] for r in rows}

    def _namesakes(self, name: str, sender: bytes, domain: str, first: int) -> set:
        """Correspondants établis qui portent ce nom avec une autre adresse, hors de ce domaine, et connus avant celui-ci."""
        out = set()
        if name:
            rows = self.db.execute("SELECT names.s, senders.d, senders.first FROM names JOIN senders ON senders.k=names.s WHERE names.k=? AND names.s<>? AND names.n>=2"
                                   " ORDER BY names.n DESC LIMIT 10", (self._h("n", name), sender)).fetchall()
            for other, dom, since in rows:
                if (_freemail(domain) or dom != self._h("d", domain)) and (not first or since < first):
                    out |= {other, dom}                      # l'IBAN connu est rangé sous l'adresse (messagerie gratuite) ou sous le domaine
        return out

    def observe(self, meta: dict, parts: dict, warmup_days: int = 14, trust_days: int = IBAN_TRUST_DAYS) -> dict:
        """Compare un message entrant à la base, sans la modifier : {"signals": [{code, text}], "facts": [...], "warm", "known", "alerts"}.

        `meta` : from_addr, rcpts, auth (bool), country, hour. `parts` : résultat de spambuntu_ai_text.extract."""
        self._follow_salt()
        now, address = int(self.now()), (meta.get("from_addr") or parts.get("from_addr") or "").lower()
        out = {"signals": [], "facts": [], "warm": False, "known": 0, "domain_known": 0, "alerts": []}
        if "@" not in address:
            return out
        domain, sender = _domain(address), self._h("a", address)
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
            imitated = self._imitated(domain)
            self._thread(parts, address, domain, name, imitated, count, signal, out)
            self._bank(parts, address, domain, imitated | self._namesakes(name, sender, domain, first), trust_days, signal, out)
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

    def _parents(self, parts: dict) -> list:
        """Ce que la base sait de chaque message auquel celui-ci répond (voir _join)."""
        cited = [p for p in dict.fromkeys([parts.get("in_reply_to", ""), *parts.get("references", [])]) if p][:12]
        rows = [{r[0] for r in self.db.execute("SELECT p FROM threads WHERE m=?", (self._h("m", parent),))} for parent in cited]
        return [r for r in rows if r]

    def _selves(self, address: str, domain: str) -> set:
        """Sous quelles empreintes un expéditeur figure parmi les participants : lui, ou un collègue du même domaine."""
        return {self._h("a", address)} | (set() if _freemail(domain) else {self._h("d", domain), self._h("d", _org(domain))})

    @staticmethod
    def _joined(known: list, mine: set) -> bool:
        """L'expéditeur participe-t-il à l'échange ? Les identifiants cités sont choisis par lui : un message qu'il a envoyé avant, sans rapport avec
        l'échange, ne prouve rien. Il doit figurer dans un message de CHAQUE échange cité."""
        seen = [p for p in known if p & mine]
        topics = {x for p in seen for x in p if x[:1] == TOPIC and len(x) == 13}
        return bool(seen) and all(p & mine or p & topics or not any(len(x) == 13 for x in p) for p in known)      # sans marque : base d'avant

    def _thread(self, parts, address, domain, name, imitated, count, signal, out) -> None:
        if not (parts.get("in_reply_to") or parts.get("references")):
            if REPLY_RE.match(parts.get("subject", "")) and count < 2:
                signal("FAKE_REPLY", "L'objet annonce une réponse, mais le message ne se rattache à aucun échange")
                out["facts"].append("L'objet commence par « Re: » mais le message ne se rattache à aucun échange antérieur.")
            return
        known, mine = self._parents(parts), self._selves(address, domain)
        people, targets = set().union(*known), set()
        for present in known:
            if not present & mine:
                targets |= present & imitated
            elif not any(len(x) == 13 for x in present) or present & {AUTHOR + US, *(AUTHOR + i for i in present & imitated)}:
                # Les deux domaines réunis par nous ou par le correspondant imité : deux vrais participants. L'imitateur, lui, peut
                # citer qui il veut dans ses propres messages.
                imitated = imitated - present
        targets &= imitated
        if not people:
            return
        # Vérifié même pour un participant : la victime a pu répondre une première fois à l'imitateur.
        if targets:
            signal("THREAD_LOOKALIKE", "Réponse à un échange connu, depuis un domaine qui ressemble à celui d'un participant")
            out["facts"].append("Le message reprend un échange connu depuis un domaine qui imite celui d'un participant.")
        # Participants : adresses ou domaines (un collègue peut prendre le relais).
        if self._joined(known, mine):
            if not targets:
                out["facts"].append("Réponse dans un échange connu, d'un de ses participants.")
            return
        # Le nom figurait dans l'échange, ou c'est celui sous lequel un participant écrit d'habitude.
        if name and (self._h("t", name) in people or any(r[0] in people for r in self.db.execute("SELECT s FROM names WHERE k=? LIMIT 50", (self._h("n", name),)))):
            signal("THREAD_NAME", "Réponse à un échange connu, sous le nom d'un participant mais avec une autre adresse")
            out["facts"].append("Le message porte le nom d'un participant de l'échange, avec une autre adresse que la sienne.")
        signal("THREAD_HIJACK", "Réponse à un échange connu, envoyée par une adresse étrangère à cet échange")
        out["facts"].append("Le message reprend un échange connu, mais son expéditeur n'y participait pas.")

    # ------------------------------------------------------------------ IBAN

    @staticmethod
    def ibans_of(parts: dict) -> list:
        """IBAN du message : ceux que le service a lus (texte et documents), sinon ceux du texte."""
        found = parts.get("ibans")
        return found if isinstance(found, list) else bank.find(f"{parts.get('subject', '')}\n{parts.get('full_text') or parts.get('text', '')}")

    def _bank(self, parts, address, domain, imitated, trust_days, signal, out) -> None:
        announced = bool(BANK_CHANGE_RE.search(f"{parts.get('subject', '')}\n{parts.get('full_text') or parts.get('text', '')}"[:20000]))
        ours = {r[0] for r in self.db.execute("SELECT i FROM own_ibans")}
        found = {self._h("i", i): i[:2] for i in self.ibans_of(parts)}
        found = {h: country for h, country in found.items() if h not in ours}
        if not found:
            if announced:
                out["facts"].append("Le message parle d'un changement de coordonnées bancaires.")
            return
        partner = self._partner(address, domain)
        old = partner if _freemail(domain) else self._h("d", domain)                  # `old` : clé des versions précédentes (sous-domaine)
        refused = {r[0] for r in self.db.execute("SELECT i FROM alerts WHERE state='refused'")}
        known, confirmed = self._trusted({partner, old}, trust_days)
        theirs = set()
        for other in imitated - {partner, old}:
            theirs |= self._trusted({other}, trust_days)[0]
        if imitated - {partner, old}:
            fresh = [h for h in found if h not in confirmed | theirs]
            code, text = "IBAN_LOOKALIKE", "IBAN inconnu, envoyé par une adresse qui ressemble à celle d'un correspondant connu"
            fact = "L'expéditeur ressemble à un correspondant connu sans être lui, et communique un IBAN jamais vu"
        else:
            fresh = [h for h in found if h not in known]
            code, text, fact = "NEW_IBAN", "IBAN différent de ceux que ce partenaire a déjà communiqués", "IBAN différent de ceux déjà communiqués par ce partenaire"
            if fresh and len(known) >= MANY_IBANS and not refused & set(found):
                out["facts"].append("Cet expéditeur communique d'ordinaire beaucoup d'IBAN différents.")
                return
            if fresh and not known and not refused & set(found):
                if not announced:
                    return
                text, fact = "Changement de coordonnées bancaires annoncé, avec un IBAN jamais vu", "Changement de coordonnées bancaires annoncé, IBAN jamais vu"
        if refused & set(found):                         # quel que soit l'expéditeur : l'escroc change de nom, pas toujours de compte
            fresh = list(dict.fromkeys([*fresh, *(refused & set(found))]))
            text, fact = "IBAN que l'administrateur a refusé", "IBAN déjà refusé par l'administrateur"
        if not fresh:
            out["facts"].append("L'IBAN cité est déjà connu pour ce partenaire.")
            return
        signal(code, text)
        out["facts"].append(f"{fact} (pays du compte : {', '.join(sorted({found[h] for h in fresh}))}).")
        out["alerts"] = [{"ref": self._ref(partner, h), "d": partner, "i": h, "code": code, "country": found[h], "sender": address} for h in fresh[:MAX_ALERTED]]

    @staticmethod
    def _ref(partner: bytes, iban: bytes) -> str:
        return hashlib.sha256(partner + iban).hexdigest()[:16]

    def _trusted(self, partners: set, trust_days: int) -> tuple:
        """(IBAN crus, dont ceux que l'administrateur a confirmés). Le premier vu d'un partenaire sert de référence, sauf s'il a été signalé."""
        limit = int(self.now()) - trust_days * 86400 if trust_days else -1            # 0 : jamais sans confirmation
        known, confirmed = set(), set()
        for d in partners:
            state = dict(self.db.execute("SELECT i, state FROM alerts WHERE d=?", (d,)))
            rows = self.db.execute("SELECT i, first, ok FROM ibans WHERE d=?", (d,)).fetchall()
            origin = min((first for _, first, _ in rows), default=0)
            for i, first, ok in rows:
                if ok > 0:
                    confirmed.add(i)
                elif state.get(i) != "refused" and (first <= limit or first <= origin and not ok and i not in state):
                    known.add(i)
        return known | confirmed, confirmed

    def note_alerts(self, alerts: list, qid: str = "") -> None:
        """Garde trace des IBAN signalés, pour que l'administrateur les confirme ou les refuse. Seule table où l'expéditeur est lisible."""
        now = int(self.now())
        with self.lock:
            for a in alerts:
                self.db.execute("INSERT INTO alerts VALUES(?,?,?,?,?,1,?,?,?,?,'',0) ON CONFLICT DO UPDATE SET last=excluded.last, n=n+1, qid=excluded.qid, code=excluded.code, sender=excluded.sender",
                                (a["ref"], a["d"], a["i"], now, now, a["code"], a["country"], a["sender"][:254], qid[:25]))
            self.db.execute(f"DELETE FROM alerts WHERE state='' AND ref IN (SELECT ref FROM ({FAIR}) WHERE state='' ORDER BY rank, last DESC LIMIT -1 OFFSET ?)", (MAX_ALERTS,))  # noqa: S608

    def alerts(self, limit: int = 100) -> list:
        """IBAN signalés, ceux qui attendent une décision d'abord, à tour de rôle entre expéditeurs."""
        fields = ("ref", "t", "last", "n", "code", "country", "sender", "qid", "state", "decided")
        with self.lock:
            return [dict(zip(fields, r, strict=True)) for r in self.db.execute(
                f"SELECT {', '.join(fields)} FROM ({FAIR}) ORDER BY state<>'', rank, last DESC LIMIT ?", (limit,))]          # noqa: S608

    def decide(self, ref: str, verdict: str, iban: str = "") -> None:
        """`partner` : IBAN vérifié auprès du correspondant ; `own` : l'un de nos comptes ; `refused` : fraude ou erreur ; `reset`.
        Une confirmation exige de saisir l'IBAN vérifié : il doit être celui qui a été signalé. Lève ValueError."""
        now = int(self.now())
        with self.lock:
            row = self._one("SELECT d, i FROM alerts WHERE ref=?", (ref,))
            if row is None:
                raise ValueError("Cet IBAN n'est plus dans la liste")
            if verdict in ("partner", "own"):
                typed = bank.find(iban)
                if len(typed) != 1:
                    raise ValueError("IBAN incomplet ou mal recopié : sa clé de contrôle est fausse")
                if self._h("i", typed[0]) != row[1]:
                    raise ValueError("Cet IBAN n'est pas celui du message : ne payez pas, le message est probablement frauduleux")
            elif verdict not in ("refused", "reset"):
                raise ValueError("Décision inconnue")
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self.db.execute("DELETE FROM own_ibans WHERE i=?", (row[1],))
                if verdict != "refused":                 # sinon gardé : l'IBAN suivant ne doit pas passer pour le premier
                    self.db.execute("DELETE FROM ibans WHERE d=? AND i=?", row)
                if verdict == "partner":
                    self.db.execute("INSERT INTO ibans(d, i, first, last, n, ok) VALUES(?,?,?,?,1,1)", (*row, now, now))
                elif verdict == "own":
                    self.db.execute("INSERT INTO own_ibans VALUES(?,?)", (row[1], now))
                self.db.execute("UPDATE alerts SET state=?, decided=? WHERE ref=?", ("" if verdict == "reset" else verdict, 0 if verdict == "reset" else now, ref))
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    # ------------------------------------------------------------------ apprentissage

    def commit(self, meta: dict, parts: dict, signals=(), clean: bool = True) -> None:
        """Mémorise un message livré (entrant), ou un message sortant (meta["internal"]). `signals` : codes levés à son arrivée ;
        `clean` : livré sans marquage. Un IBAN ou un correspondant n'est retenu que d'un message authentifié et livré sans marquage."""
        self._follow_salt()
        now, address = int(self.now()), (meta.get("from_addr") or parts.get("from_addr") or "").lower()
        rcpts = [r.lower() for r in meta.get("rcpts", []) if "@" in r][:MAX_RCPTS]
        if "@" not in address:
            return
        domain, sender = _domain(address), self._h("a", address)
        proven, hijack = bool(meta.get("auth")) and clean, "THREAD_HIJACK" in signals or "THREAD_LOOKALIKE" in signals
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                if meta.get("internal"):
                    # Courrier sortant : le destinataire externe devient un correspondant connu de son auteur.
                    for r in rcpts:
                        self._relation(self._h("a", r), sender, now)
                    for d in {_domain(r) for r in rcpts}:
                        self._correspondent(d, now)
                else:
                    self._sender(sender, domain, meta, parts, now)
                    for r in rcpts:
                        self._relation(sender, self._h("a", r), now)
                    if proven:
                        self._correspondent(domain, now)
                    if proven and "IBAN_LOOKALIKE" not in signals:
                        partner = self._partner(address, domain)
                        for iban in self.ibans_of(parts):
                            self.db.execute("INSERT INTO ibans(d, i, first, last, n, ok) VALUES(?,?,?,?,1,?) ON CONFLICT DO UPDATE SET last=excluded.last, n=n+1",
                                            (partner, self._h("i", iban), now, now, -1 if "NEW_IBAN" in signals else 0))
                if parts.get("mid"):
                    self._join(meta, parts, address, domain, sender, rcpts, hijack, now)
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def _join(self, meta, parts, address, domain, sender, rcpts, hijack, now) -> None:
        """Retient les participants d'un message, l'échange auquel il appartient (TOPIC) et son auteur s'il est prouvé (AUTHOR)."""
        mid = self._h("m", parts["mid"])
        present = {r[0] for r in self.db.execute("SELECT p FROM threads WHERE m=?", (mid,))}
        if present and not meta.get("internal"):
            # Même message, autres destinataires. Un message déjà vu ne change plus : son identifiant repris par un autre n'y ajoute personne.
            if not hijack and present & self._selves(address, domain):
                self.db.executemany("INSERT OR IGNORE INTO threads VALUES(?,?,?)", [(mid, self._h("a", r), now) for r in rcpts])
            return
        known = self._parents(parts)
        cited = [(n, a) for n, a in parts.get("people", []) if "@" in a]
        if hijack or not (meta.get("internal") or meta.get("auth")):       # il ne fait entrer personne : ni lui, ni les complices mis en copie
            people = set().union(*known)
            cited = [(n, a) for n, a in cited if self._h("a", a) in people and not (hijack and (a.lower() == address or _domain(a) == domain))]
        topics = set() if hijack else {x for p in known for x in p if x[:1] == TOPIC and len(x) == 13}
        author = US if meta.get("internal") else self._h("d", _org(domain)) if meta.get("auth") and not hijack else b"?" * 12
        rows = [*sorted(topics)[:20], TOPIC + mid, AUTHOR + author]
        if not hijack:
            rows += [sender, *self._selves(address, domain)]
        rows += [self._h("a", a) for a in [*rcpts, *(a for _, a in cited)]]
        rows += [self._h("d", x) for d in {_domain(a) for a in [*rcpts, *(a for _, a in cited)]} if d and not _freemail(d) for x in (d, _org(d))]
        rows += [self._h("t", n) for n in (self._name(n) for n, _ in cited) if n]
        self.db.executemany("INSERT OR IGNORE INTO threads VALUES(?,?,?)", [(mid, p, now) for p in list(dict.fromkeys(rows))[:200]])

    def _correspondent(self, domain: str, now: int) -> None:
        """Retient un domaine avec qui l'organisation échange, et les formes qui permettront de reconnaître son imitation."""
        if not domain or _freemail(domain):
            return
        org = _org(domain)
        key, (exact, near) = self._h("d", org), visual.variants(org)
        fresh = self._one("SELECT 1 FROM correspondents WHERE k=?", (key,)) is None
        self.db.execute("INSERT INTO correspondents VALUES(?,?,?,1) ON CONFLICT DO UPDATE SET last=excluded.last, n=n+1", (key, self._since(domain, now), now))
        if fresh:
            self.db.executemany("INSERT OR IGNORE INTO looks VALUES(?,?)", [(self._h("v", v), key) for v in exact] + [(self._h("w", v), key) for v in near])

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
            for table, column in (("senders", "last"), ("domains", "last"), ("relations", "last"), ("names", "last"), ("ibans", "last"), ("correspondents", "last")):
                if table == "ibans":                     # une vérification faite par l'administrateur ne s'oublie pas aussi vite
                    removed += self.db.execute("DELETE FROM ibans WHERE last<? AND (ok<=0 OR last<?)", (limit, limit - 730 * 86400)).rowcount
                    continue
                removed += self.db.execute(f"DELETE FROM {table} WHERE {column}<?", (limit,)).rowcount
            # Un domaine vu une seule fois n'est pas un correspondant : oublié au bout de 90 jours.
            self.db.execute("DELETE FROM correspondents WHERE n<2 AND last<?", (int(self.now()) - 90 * 86400,))
            if self._one("SELECT count(*) FROM looks")[0] > MAX_LOOKS:
                self.db.execute("DELETE FROM correspondents WHERE k IN (SELECT k FROM correspondents ORDER BY n, last LIMIT (SELECT count(*)/4 FROM correspondents))")
            self.db.execute("DELETE FROM looks WHERE d NOT IN (SELECT k FROM correspondents)")
            old = int(self.now()) - ALERT_DAYS * 86400
            self.db.execute("DELETE FROM alerts WHERE state<>'refused' AND last<?", (old,))
            self.db.execute("UPDATE alerts SET sender='', qid='' WHERE last<? AND sender<>''", (old,))        # refusé : l'empreinte suffit à le reconnaître
            removed += self.db.execute("DELETE FROM threads WHERE t<?", (max(limit, int(self.now()) - 90 * 86400),)).rowcount
        return removed

    def clear(self) -> None:
        """Efface tout, y compris le sel : les empreintes précédentes deviennent définitivement inutilisables."""
        with self.lock:
            for table in TABLES:
                self.db.execute(f"DELETE FROM {table}")
            self.db.execute("INSERT OR REPLACE INTO meta VALUES('since', ?)", (str(int(self.now())),))
            self.db.execute("VACUUM")
            (self.dir / SALT_NAME).unlink(missing_ok=True)
            self._load_salt()

    def stats(self) -> dict:
        with self.lock:
            count = lambda table: self._one(f"SELECT count(*) FROM {table}")[0]              # noqa: E731
            size = sum(p.stat().st_size for p in self.dir.glob(DB_NAME + "*"))
            return {"since": int(self._one("SELECT v FROM meta WHERE k='since'")[0]), "senders": count("senders"), "domains": count("domains"),
                    "relations": count("relations"), "ibans": count("ibans"), "correspondents": count("correspondents"),
                    "waiting": self._one("SELECT count(*) FROM alerts WHERE state=''")[0], "bytes": size}


def auth_same_domain(base: SenderBase, known: list, domain: str) -> bool:
    """Le nom connu est-il lié au même domaine ? (changement d'adresse à l'intérieur d'une même organisation)"""
    if _freemail(domain):
        return False
    key = base._h("d", domain)
    return any((base._one("SELECT d FROM senders WHERE k=?", (s,)) or (None,))[0] == key for s, _ in known)


def client_family(value: str) -> str:
    """« Mozilla Thunderbird 128.5.0 » -> « mozilla thunderbird » : une mise à jour n'est pas un changement d'habitude."""
    return " ".join(re.findall(r"[a-z]{3,}", value.lower())[:3])


def _about(count: int) -> str:
    return "1 message" if count == 1 else f"{count} messages" if count < 10 else "plus de 10 messages" if count < 50 else "plus de 50 messages"
