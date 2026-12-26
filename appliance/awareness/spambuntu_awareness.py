#!/usr/bin/env python3
"""Exercices d'hameçonnage pour sensibiliser les utilisateurs de l'organisation, et eux seuls (root).

  spambuntu-awareness list|create|stop|delete < JSON     demandes de la console
  spambuntu-awareness click < JSON                       un lien d'exercice a été ouvert (portail)
  spambuntu-awareness tick                               minuterie : envois prévus, fin et anonymisation

Garde-fous. Ils sont ici, dans le programme root, et rejoués pour CHAQUE message juste avant sa remise (`guard`) ; aucun réglage ne les lève :
  * destinataires : domaines hébergés par cette passerelle (page Messagerie), relus au moment de l'envoi ;
  * expéditeur : domaine hébergé, adresse fixée par le modèle, refusée si elle appartient à quelqu'un ;
  * texte : uniquement les modèles de spambuntu_awareness_models, sans pièce jointe ni contenu libre ;
  * liens : uniquement la page de sensibilisation du portail de cette passerelle, qui dit tout de suite que c'est un exercice et n'a aucun champ de saisie ;
  * une personne ne reçoit pas plus d'un exercice par semaine ; chaque message porte l'en-tête X-Spambuntu-Simulation.
Le droit « awareness.manage » est vérifié avec le ticket signé du compte connecté, et chaque campagne est inscrite au journal d'audit avant d'exister.

Résultats : des totaux. En mode agrégé (par défaut), rien ne relie une adresse à un clic, même dans la base : le jeton d'un lien est tiré au hasard à l'envoi et l'adresse
est oubliée. Le mode nominatif se choisit à la création, avec un motif ; la page de sensibilisation le dit alors à la personne, et les noms sont effacés après 90 jours.
"""
from __future__ import annotations

import argparse
import contextlib
import email.header
import email.headerregistry
import email.message
import email.policy
import email.utils
import fcntl
import hashlib
import html
import json
import os
import re
import secrets
import socket
import sqlite3
import sys
import time
import urllib.parse
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
sys.path[:0] = [str(HERE), *(str(HERE.parent / d) for d in ("admin", "mail", "config", "common"))]
import spambuntu_accounts as accounts  # noqa: E402
import spambuntu_audit as auditlog  # noqa: E402
import spambuntu_awareness_models as models  # noqa: E402
import spambuntu_inject as injector  # noqa: E402
import spambuntu_mail as mailcfg  # noqa: E402
import spambuntu_tokens as tokens  # noqa: E402

DIRECTORY = Path("/var/lib/spambuntu/awareness")
RIGHT = "awareness.manage"
DAY = 86400
MIN_PEOPLE = 5                                  # en dessous, un total désigne quelqu'un
MAX_PEOPLE = 20000
REST_DAYS = 7                                   # délai minimal entre deux exercices pour une même personne
NAMES_DAYS, KEEP_DAYS = 90, 400
BATCH = 300                                     # messages par passage de la minuterie
MAX_INPUT = 2 * 1024 * 1024
# Ni « % » ni « ! » : « victime%dehors.fr@exemple.fr » demande à un serveur ancien de faire suivre à dehors.fr.
ADDRESS_RE = re.compile(r"[a-z0-9._+=&'~-]{1,64}@[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+")
URL_RE = re.compile(r"[a-z][a-z0-9+.-]*://[^\s\"'<>]+", re.I)
SCHEMA = """
CREATE TABLE IF NOT EXISTS campaigns(id TEXT PRIMARY KEY, name TEXT, model TEXT, domain TEXT, author TEXT, created INTEGER, start INTEGER, spread INTEGER, end INTEGER,
  names INTEGER, reason TEXT, state TEXT, people INTEGER, sent INTEGER DEFAULT 0, skipped INTEGER DEFAULT 0, failed INTEGER DEFAULT 0, reported INTEGER DEFAULT 0, note TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS waiting(campaign TEXT, address TEXT, due INTEGER, PRIMARY KEY(campaign, address)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS links(campaign TEXT, person TEXT, clicked INTEGER DEFAULT 0, reported INTEGER DEFAULT 0, address TEXT, PRIMARY KEY(campaign, person)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS rest(address TEXT PRIMARY KEY, day INTEGER) WITHOUT ROWID;
"""


class AwarenessError(Exception):
    """Demande refusée (message destiné à l'administrateur)."""


# --------------------------------------------------------------------------- ce que la passerelle héberge

def hosted() -> dict:
    """Configuration de messagerie appliquée, lue dans /etc à chaque appel. Illisible : aucun domaine, donc aucun envoi."""
    try:
        return mailcfg.load_config(mailcfg.CONF_PATH)
    except mailcfg.MailError as exc:
        raise AwarenessError(f"Configuration de la messagerie illisible : {exc}") from None


def domains_of(mail: dict) -> set:
    return {d["name"].lower() for d in mail["domains"]}


def portal_base(mail: dict, conf_dir: Path = tokens.KEY_PATH.parent) -> str:
    """Adresse publique du portail. Elle doit appartenir à l'organisation : un portail réglé vers l'extérieur ne sert pas aux exercices."""
    try:
        conf = json.loads((Path(conf_dir) / "portal.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        conf = {}
    base = str(conf.get("public_url") or "").rstrip("/")
    if not conf.get("enabled") or not base:
        raise AwarenessError("Le portail n'a pas d'adresse publique : réglez-la d'abord (Digest et portail, Portail). Les liens des exercices y mènent")
    parts = urllib.parse.urlsplit(base)
    host = (parts.hostname or "").lower()
    names = {mail["hostname"].lower(), socket.getfqdn().lower()} - {""}
    if parts.scheme != "https" or parts.path or not (host in names or any(host == d or host.endswith("." + d) for d in domains_of(mail))):
        raise AwarenessError(f"L'adresse du portail ({host or base}) n'est ni le nom de cette passerelle, ni dans un domaine hébergé : les exercices y sont refusés")
    return base


def known_people() -> set:
    """Adresses que la passerelle connaît : annuaire, et destinataires annoncés par les nœuds Boîtes appairés."""
    import spambuntu_users as users
    found = {str(a).lower() for a in users.directory()["users"]}
    with contextlib.suppress(Exception):        # noqa: BLE001 - un nœud muet n'empêche pas de saisir des adresses
        import spambuntu_nodes as nodes
        for node in nodes.load_state()["nodes"]:
            found.update(str(a).lower() for a in nodes.recipients_of(node, node["approved"], time.time())[0])
    return {a for a in found if ADDRESS_RE.fullmatch(a)}


# --------------------------------------------------------------------------- message

def compose(model: dict, sender_domain: str, to: str, token: str, base: str, now: float) -> email.message.EmailMessage:
    url = f"{base}{models.PATH}{token}"
    msg = email.message.EmailMessage()
    msg["From"] = email.headerregistry.Address(model["name"], model["local"], sender_domain)
    msg["To"] = to
    msg["Subject"] = model["subject"]
    msg["Date"] = email.utils.formatdate(now, localtime=False)
    msg["Message-ID"] = email.utils.make_msgid(domain=sender_domain)
    msg[models.HEADER] = token
    msg["Auto-Submitted"] = "auto-generated"
    msg["X-Auto-Response-Suppress"] = "All"
    msg.set_content("\n\n".join([*model["text"], f"{model['link']} : {url}"]) + "\n")
    body = "".join(f"<p>{html.escape(p)}</p>" for p in model["text"])
    msg.add_alternative(f'<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>{html.escape(model["subject"])}</title></head>'
                        f'<body style="font-family:Arial,sans-serif;font-size:15px;color:#1f2937">{body}<p><a href="{html.escape(url)}">{html.escape(model["link"])}</a></p></body></html>\n', subtype="html")
    return msg


def guard(msg: email.message.EmailMessage, to: str, mail: dict, base: str) -> None:
    """Dernier contrôle avant la remise, sur le message tel qu'il part. Une seule anomalie : rien n'est envoyé."""
    allowed = domains_of(mail)
    if not ADDRESS_RE.fullmatch(to) or to.rpartition("@")[2] not in allowed or str(msg["To"]).lower() != to or msg["Cc"] or msg["Bcc"]:
        raise AwarenessError(f"Destinataire hors des domaines hébergés : {to[:120]}")
    sender = email.utils.parseaddr(str(msg["From"]))[1].lower()
    model = next((m for m in models.MODELS.values() if m["local"] == sender.partition("@")[0]), None)
    if model is None or sender.rpartition("@")[2] not in allowed or str(msg["Subject"]) != model["subject"] or msg["Reply-To"]:
        raise AwarenessError("Expéditeur ou objet hors des modèles")
    if not msg[models.HEADER] or [p.get_content_type() for p in msg.walk()] != ["multipart/alternative", "text/plain", "text/html"]:
        raise AwarenessError("Un exercice ne contient ni pièce jointe ni autre contenu qu'un modèle")
    wanted = f"{base}{models.PATH}{msg[models.HEADER]}"
    for part in msg.iter_parts():
        text = part.get_content()
        if {html.unescape(u) for u in URL_RE.findall(text)} != {wanted} or re.search(r"<\s*(form|input|script|iframe|img|object|embed|link|base|meta\s+http)", text, re.I):
            raise AwarenessError("Lien ou contenu interdit dans un exercice")


# --------------------------------------------------------------------------- base

class Store:
    def __init__(self, directory: Path | None = None):
        self.dir = Path(directory or DIRECTORY)
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.db = sqlite3.connect(self.dir / "awareness.db", timeout=30, isolation_level=None)
        os.chmod(self.dir / "awareness.db", 0o600)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA secure_delete=ON")          # une adresse oubliée l'est aussi dans le fichier
        self.db.executescript(SCHEMA)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.db.close()

    @contextlib.contextmanager
    def transaction(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        self.db.execute("COMMIT")

    def campaign(self, ident) -> sqlite3.Row:
        row = self.db.execute("SELECT * FROM campaigns WHERE id=?", (str(ident),)).fetchone()
        if row is None:
            raise AwarenessError("Cette campagne n'existe plus")
        return row

    # ------------------------------------------------------------------ création

    def create(self, asked: dict, actor: str, now: float | None = None, people=None, audit=None) -> dict:
        now, mail = now or time.time(), hosted()
        allowed = domains_of(mail)
        base = portal_base(mail)
        name = words(asked.get("name"), "Nom de la campagne", 2, 80)
        if asked.get("model") not in models.MODELS:
            raise AwarenessError("Choisissez un modèle de la liste")
        model, domain = models.MODELS[asked["model"]], str(asked.get("domain") or "").lower()
        if domain not in allowed:
            raise AwarenessError("L'expéditeur doit être dans un domaine hébergé par cette passerelle")
        people = known_people() if people is None else people
        if f"{model['local']}@{domain}" in people:
            raise AwarenessError(f"{model['local']}@{domain} est l'adresse de quelqu'un : choisissez un autre modèle ou un autre domaine")
        if asked.get("informed") is not True:
            raise AwarenessError("Confirmez que les utilisateurs et leurs représentants sont informés de l'existence de ces exercices")
        names = asked.get("names") is True
        reason = words(asked.get("reason"), "Motif du suivi nominatif", 10, 300) if names else ""
        chosen = self.recipients(asked, people, allowed)
        persons, known = {person_of(a) for a in chosen}, {person_of(a) for a in people if a.rpartition("@")[2] in allowed}
        if len(persons) < MIN_PEOPLE:
            raise AwarenessError(f"Une campagne s'adresse à {MIN_PEOPLE} personnes au moins : en dessous, un total désignerait quelqu'un")
        if known and len(persons & known) < MIN_PEOPLE:         # des adresses inventées autour d'une vraie : le total la désignerait
            raise AwarenessError(f"Une campagne s'adresse à {MIN_PEOPLE} personnes connues de la passerelle au moins (annuaire, nœud Boîtes)")
        start, spread, days = start_of(asked.get("start"), now), number(asked.get("spread"), "Étalement (heures)", 0, 72), number(asked.get("days"), "Durée (jours)", 1, 30)
        if self.db.execute("SELECT COUNT(*) FROM campaigns WHERE state='open'").fetchone()[0] >= 5:
            raise AwarenessError("Cinq campagnes en cours au plus")
        ident, end = secrets.token_hex(8), int(start + spread * 3600 + days * DAY)
        # Inscrit d'abord : sans journal d'audit, pas de campagne.
        (auditlog.Audit() if audit is None else audit).append("awareness.create", actor, str(asked.get("ip") or "")[:45], {"id": ident, "name": name, "model": asked["model"], "domain": domain, "count": len(persons),
                                                                                                      "names": names, "reason": reason})
        order = sorted({person_of(a): a for a in sorted(chosen, reverse=True)}.values())       # une personne, un message
        secrets.SystemRandom().shuffle(order)
        with self.transaction():
            self.db.execute("INSERT INTO campaigns(id, name, model, domain, author, created, start, spread, end, names, reason, state, people) VALUES(?,?,?,?,?,?,?,?,?,?,?,'open',?)",
                            (ident, name, asked["model"], domain, actor, int(now), int(start), spread, end, int(names), reason, len(order)))
            self.db.executemany("INSERT INTO waiting VALUES(?,?,?)", [(ident, a, int(start + spread * 3600 * i / len(order))) for i, a in enumerate(order)])
        return {"ok": True, "id": ident, "people": len(order), "base": base}

    @staticmethod
    def recipients(asked: dict, people: set, allowed: set) -> set:
        """Personnes visées. Une seule adresse extérieure fait refuser toute la demande : une faute de frappe ne passe pas en silence."""
        raw, scope = asked.get("addresses"), asked.get("scope")
        if scope == "all":
            found = {a for a in people if a.rpartition("@")[2] in allowed}
            if not found:
                raise AwarenessError("La passerelle ne connaît pas vos utilisateurs (ni annuaire, ni nœud Boîtes appairé) : saisissez les adresses")
        elif scope == "list" and isinstance(raw, list):
            found = {str(a).strip().lower() for a in raw if str(a).strip()}
        else:
            raise AwarenessError("Choisissez les destinataires")
        excluded = {str(a).strip().lower() for a in asked.get("exclude") or [] if str(a).strip()} if isinstance(asked.get("exclude"), list) else set()
        for address in found | excluded:
            if not ADDRESS_RE.fullmatch(address):
                raise AwarenessError(f"Adresse invalide : « {address[:80]} »")
        outside = sorted(a for a in found if a.rpartition("@")[2] not in allowed)
        if outside:
            raise AwarenessError(f"{outside[0]} n'est pas dans un domaine hébergé par cette passerelle : les exercices ne partent jamais à l'extérieur")
        if len(found) > MAX_PEOPLE:
            raise AwarenessError(f"{MAX_PEOPLE} destinataires au plus")
        return found - excluded

    # ------------------------------------------------------------------ envois

    def send_due(self, now: float | None = None, deliver=injector.deliver, limit: int = BATCH) -> int:
        """Remet les messages prévus. Domaines et adresse du portail sont relus maintenant : un domaine retiré depuis ne reçoit plus rien."""
        now, sent = now or time.time(), 0
        rows = self.db.execute("SELECT w.address, w.due, c.* FROM waiting w JOIN campaigns c ON c.id=w.campaign WHERE c.state='open' AND w.due<=? ORDER BY w.due LIMIT ?", (int(now), limit)).fetchall()
        if not rows:
            return 0
        try:
            mail = hosted()
            base, key = portal_base(mail), tokens.load_key()
        except (AwarenessError, tokens.TokenError) as exc:
            self.db.execute("UPDATE campaigns SET note=? WHERE state='open'", (f"Envois suspendus : {exc}"[:300],))
            return 0
        for row in rows:
            to, ident, person = row["address"], row["id"], secrets.token_hex(12)
            rested = self.db.execute("SELECT day FROM rest WHERE address=?", (digest(to),)).fetchone()
            if rested and now - rested["day"] * DAY < REST_DAYS * DAY:
                self.forget(ident, to, "skipped")
                continue
            token = tokens.sign(key, models.SCOPE, [ident, person, row["model"], row["names"]], int(max(row["end"] - now, 0)) + 30 * DAY, now)
            msg = compose(models.MODELS[row["model"]], row["domain"], to, token, base, now)
            try:
                guard(msg, to, mail, base)
                if not self.record(ident, to, person, bool(row["names"]), now):
                    continue
                deliver("", [to], msg.as_bytes(policy=email.policy.SMTP.clone(max_line_length=900)))
            except AwarenessError as exc:
                self.forget(ident, to, "failed", str(exc))
                continue
            except injector.InjectError as exc:             # Postfix absent : on réessaie au prochain passage
                self.unrecord(ident, to, person, row["due"])
                self.db.execute("UPDATE campaigns SET note=? WHERE id=?", (str(exc)[:300], ident))
                if "refuse" in str(exc):
                    self.forget(ident, to, "failed", str(exc))
                    continue
                break
            sent += 1
        return sent

    def record(self, ident: str, to: str, person: str, named: bool, now: float) -> bool:
        """Inscrit l'envoi AVANT la remise : si la base ou la machine lâche ensuite, un exercice manque, il n'est jamais envoyé en boucle. False : campagne arrêtée."""
        with self.transaction():
            if not self.db.execute("DELETE FROM waiting WHERE campaign=? AND address=?", (ident, to)).rowcount:
                return False
            self.db.execute("INSERT INTO links(campaign, person, address) VALUES(?,?,?)", (ident, person, to if named else None))
            self.db.execute("INSERT OR REPLACE INTO rest VALUES(?,?)", (digest(to), int(now // DAY)))
            self.db.execute("UPDATE campaigns SET sent=sent+1, note='' WHERE id=?", (ident,))
        return True

    def unrecord(self, ident: str, to: str, person: str, due: int) -> None:
        """Postfix n'a pas pris le message : il reste à envoyer, si la campagne court toujours."""
        with self.transaction():
            self.db.execute("DELETE FROM links WHERE campaign=? AND person=?", (ident, person))
            self.db.execute("DELETE FROM rest WHERE address=?", (digest(to),))
            self.db.execute("UPDATE campaigns SET sent=sent-1 WHERE id=?", (ident,))
            if self.db.execute("SELECT 1 FROM campaigns WHERE id=? AND state='open'", (ident,)).fetchone():
                self.db.execute("INSERT OR IGNORE INTO waiting VALUES(?,?,?)", (ident, to, due))

    def forget(self, ident: str, address: str, counter: str, note: str = "") -> None:
        assert counter in ("skipped", "failed")
        with self.transaction():
            self.db.execute("DELETE FROM waiting WHERE campaign=? AND address=?", (ident, address))
            self.db.execute(f"UPDATE campaigns SET {counter}={counter}+1, note=? WHERE id=?", (note[:300], ident))

    def tidy(self, now: float | None = None) -> None:
        """Fin des campagnes, effacement des noms puis des campagnes anciennes."""
        now = int(now or time.time())
        with self.transaction():
            self.db.execute("DELETE FROM waiting WHERE campaign IN (SELECT id FROM campaigns WHERE state='open' AND end<=?)", (now,))
            self.db.execute("UPDATE campaigns SET state='done' WHERE state='open' AND end<=?", (now,))
            self.db.execute("UPDATE links SET address=NULL WHERE address IS NOT NULL AND campaign IN (SELECT id FROM campaigns WHERE end<=?)", (now - NAMES_DAYS * DAY,))
            self.db.execute("DELETE FROM rest WHERE day<?", (now // DAY - REST_DAYS - 1,))
            for (ident,) in self.db.execute("SELECT id FROM campaigns WHERE end<=?", (now - KEEP_DAYS * DAY,)).fetchall():
                self.erase(ident)

    def erase(self, ident: str) -> None:
        for table, column in (("waiting", "campaign"), ("links", "campaign"), ("campaigns", "id")):
            self.db.execute(f"DELETE FROM {table} WHERE {column}=?", (ident,))

    # ------------------------------------------------------------------ résultats

    def mark(self, token: str, column: str) -> dict:
        """Clic ou signalement, d'après un jeton signé par cette passerelle. Compté une fois par message, sans date."""
        assert column in ("clicked", "reported")
        ident, person, _, _ = tokens.verify(tokens.load_key(), models.SCOPE, token, 4)
        done = self.db.execute(f"UPDATE links SET {column}=1 WHERE campaign=? AND person=? AND {column}=0", (ident, person)).rowcount
        return {"ok": True, "counted": bool(done)}

    def results(self) -> list:
        out = []
        for row in self.db.execute("SELECT * FROM campaigns ORDER BY created DESC LIMIT 200").fetchall():
            clicked, reported = self.db.execute("SELECT COALESCE(SUM(clicked),0), COALESCE(SUM(reported),0) FROM links WHERE campaign=?", (row["id"],)).fetchone()
            item = {**dict(row), "names": bool(row["names"]), "clicked": clicked, "reported": reported, "waiting": self.db.execute("SELECT COUNT(*) FROM waiting WHERE campaign=?", (row["id"],)).fetchone()[0]}
            if row["sent"] < MIN_PEOPLE and not row["names"]:       # trop peu d'envois encore : un total désignerait quelqu'un
                item.update(clicked=None, reported=None)
            item["who"] = [r[0] for r in self.db.execute("SELECT address FROM links WHERE campaign=? AND clicked=1 AND address IS NOT NULL ORDER BY address", (row["id"],))] if row["names"] else []
            out.append(item)
        return out


def person_of(address: str) -> str:
    """« jean+devis@exemple.fr » et « jean@exemple.fr » arrivent à la même personne."""
    local, _, domain = address.rpartition("@")
    return f"{local.partition('+')[0] or local}@{domain}"


def digest(address: str) -> str:
    return hashlib.sha256(b"repos|" + tokens.load_key() + person_of(address).encode()).hexdigest()[:32]


def words(value, label: str, low: int, high: int) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if re.search(r"[\x00-\x1f\x7f<>]", text) or not low <= len(text) <= high:
        raise AwarenessError(f"{label} : {low} à {high} caractères, sans < ni >")
    return text


def number(value, label: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not re.fullmatch(r"\d{1,6}", str(value if value is not None else "").strip()) or not low <= int(value) <= high:
        raise AwarenessError(f"{label} : nombre entre {low} et {high}")
    return int(value)


def start_of(value, now: float) -> float:
    if not value:
        return now
    try:
        start = time.mktime(time.strptime(str(value), "%Y-%m-%dT%H:%M"))
    except (ValueError, OverflowError):
        raise AwarenessError("Début : date et heure attendues") from None
    if not now - 3600 <= start <= now + 90 * DAY:
        raise AwarenessError("Le début doit être dans les 90 prochains jours")
    return max(start, now)


# --------------------------------------------------------------------------- signalement par courriel (spambuntu_reports)

TOKEN = rb"[A-Za-z0-9_-]{8,900}\.[A-Za-z0-9_-]{22}"


def exercise_in(raw: bytes) -> str:
    """Jeton d'exercice d'un message transféré à l'adresse de signalement, ou « ». Le jeton est vérifié ensuite par `mark`."""
    msg = email.message_from_bytes(raw[:1024 * 1024])
    with contextlib.suppress(ValueError, LookupError):          # un en-tête long a pu être coupé ou codé par la messagerie qui transfère
        header = re.sub(r"\s", "", str(email.header.make_header(email.header.decode_header(str(msg.get(models.HEADER, ""))))))
        if re.fullmatch(TOKEN.decode(), header):
            return header
    for index, part in enumerate(msg.walk()):
        if index > 30:
            break
        if part.get_content_maintype() == "text":
            found = re.search(re.escape(models.PATH).encode() + b"(" + TOKEN + b")", part.get_payload(decode=True) or b"")
            if found:
                return found.group(1).decode()
    return ""


def only_exercise(raw: bytes) -> bool:
    """Ce message est-il l'exercice lui-même, sans rien d'autre ? Un jeton se recopie : un vrai hameçonnage qui en porterait un doit être analysé."""
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    try:
        model = next((m for m in models.MODELS.values() if str(msg["Subject"] or "").strip() == m["subject"]), None)
        parts = [p for p in msg.walk() if not p.is_multipart()]
        if model is None or not parts or [p.get_content_type() for p in parts] not in (["text/plain"], ["text/html"], ["text/plain", "text/html"]) or any(p.get_filename() for p in parts):
            return False
        for part in parts:
            text = part.get_content()
            if part.get_content_subtype() == "html":
                if re.search(r"<\s*(form|input|script|iframe|img|object|embed|base|svg)", text, re.I) or len(re.findall(r"\bhref\s*=", text, re.I)) > 1:
                    return False
                text = html.unescape(re.sub(r"<[^>]*>", " ", re.sub(r"(?is)<(head|title|style)\b.*?</\1>", " ", text)))
                links = URL_RE.findall(part.get_content())
            else:
                links = URL_RE.findall(text)
                text = re.sub(URL_RE, " ", text)
            if not links or not all(re.search(re.escape(models.PATH) + TOKEN.decode() + "$", html.unescape(u)) for u in links):
                return False
            squeeze = lambda t: re.sub(r"[\s:]", "", t)  # noqa: E731
            if squeeze(text) != squeeze("".join(model["text"]) + model["link"]):
                return False
    except (LookupError, ValueError, TypeError, AttributeError, RecursionError):
        return False
    return True


def reported(raw: bytes) -> bool:
    """Compte le signalement d'un exercice. True : ce n'est que l'exercice, inutile de l'analyser. Autour du moindre autre contenu : False, le signalement suit son cours."""
    if not (DIRECTORY / "awareness.db").is_file():
        return False
    token = exercise_in(raw)
    if not token:
        return False
    try:
        with Store() as store:
            store.mark(token, "reported")
    except (tokens.TokenError, sqlite3.Error, OSError):
        return False
    return only_exercise(raw)


# --------------------------------------------------------------------------- commandes

def authorize(payload: dict) -> str:
    store = accounts.Store()
    with store.open() as data:
        actor = store._verify(data, "ticket", payload.get("ticket"), time.time())["u"]
        allowed = RIGHT in store.permissions_of(data, actor)
    if not allowed:
        auditlog.Audit().append("access.denied", actor, str(payload.get("ip") or "")[:45], {"permission": RIGHT})
        raise AwarenessError("Votre rôle ne permet pas de gérer les exercices")
    return actor


def cmd_list(payload: dict) -> dict:
    authorize(payload)
    mail, problem, base = hosted(), "", ""
    try:
        base = portal_base(mail)
    except AwarenessError as exc:
        problem = str(exc)
    with Store() as store:
        return {"ok": True, "campaigns": store.results(), "domains": sorted(domains_of(mail)), "known": len({a for a in known_people() if a.rpartition("@")[2] in domains_of(mail)}),
                "portal": base, "problem": problem, "limits": {"people": MIN_PEOPLE, "rest": REST_DAYS, "names": NAMES_DAYS}}


def cmd_create(payload: dict) -> dict:
    actor = authorize(payload)
    with Store() as store:
        return store.create(payload, actor)


def cmd_stop(payload: dict) -> dict:
    actor = authorize(payload)
    with Store() as store:
        row = store.campaign(payload.get("id"))
        auditlog.Audit().append("awareness.stop", actor, str(payload.get("ip") or "")[:45], {"id": row["id"], "name": row["name"]})
        with store.transaction():
            store.db.execute("DELETE FROM waiting WHERE campaign=?", (row["id"],))
            store.db.execute("UPDATE campaigns SET state='stopped' WHERE id=? AND state='open'", (row["id"],))
    return {"ok": True}


def cmd_delete(payload: dict) -> dict:
    actor = authorize(payload)
    with Store() as store:
        row = store.campaign(payload.get("id"))
        auditlog.Audit().append("awareness.delete", actor, str(payload.get("ip") or "")[:45], {"id": row["id"], "name": row["name"]})
        with store.transaction():
            store.erase(row["id"])
    return {"ok": True}


def cmd_tick() -> dict:
    if not (DIRECTORY / "awareness.db").is_file():          # jamais utilisé
        return {"ok": True, "sent": 0}
    with open(DIRECTORY / ".lock", "a", encoding="ascii") as fh:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"ok": True, "sent": 0}
        with Store() as store:
            store.tidy()
            return {"ok": True, "sent": store.send_due()}


def cmd_click(token: str) -> dict:
    if not re.fullmatch(r"[A-Za-z0-9_.-]{20,1000}", token) or not (DIRECTORY / "awareness.db").is_file():
        raise AwarenessError("Lien inconnu")
    with Store() as store:
        return store.mark(token, "clicked")


PAYLOAD = {"click": lambda p: cmd_click(str(p.get("token") or "")), "list": cmd_list, "create": cmd_create, "stop": cmd_stop, "delete": cmd_delete}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-awareness", description=__doc__.split("\n\n")[0])
    ap.add_argument("command", choices=("tick", *PAYLOAD))
    args = ap.parse_args(argv)
    try:
        if os.geteuid() != 0:
            raise AwarenessError("Cette commande doit être exécutée en root")
        if args.command in PAYLOAD:
            payload = json.loads(sys.stdin.read(MAX_INPUT))
            if not isinstance(payload, dict):
                raise AwarenessError("Demande invalide")
            result = PAYLOAD[args.command](payload)
        else:
            result = cmd_tick()
    except (AwarenessError, accounts.AccountError, auditlog.AuditError, tokens.TokenError) as exc:
        result = {"ok": False, "error": str(exc)}
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
        result = {"ok": False, "error": f"Exercices : opération impossible ({type(exc).__name__})"}
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
