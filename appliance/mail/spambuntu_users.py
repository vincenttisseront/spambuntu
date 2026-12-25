"""Espace personnel des destinataires : préférences, listes sûre et bloquée, demandes, liens déjà utilisés, envois du résumé.

Module des programmes root (spambuntu-quarantine, spambuntu-digest, spambuntu-portalctl) ; ni la console ni le portail
n'ouvrent ces fichiers eux-mêmes.
  /var/lib/spambuntu/portal/state.db     préférences, demandes, liens utilisés, historique (SQLite, 0600)
  /var/lib/spambuntu/portal/lists.json   {"adresse": {"safe": [], "block": []}}
  /var/lib/spambuntu/userlists/lists.tsv les mêmes listes pour le module Rspamd (relu par lui quand le fichier change)
"""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import sys
import time
from pathlib import Path
from types import SimpleNamespace

HERE = Path(os.path.abspath(__file__)).parent
for folder in (HERE, HERE.parent / "config", HERE.parent / "common"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))
import spambuntu_config as config  # noqa: E402

mailcfg = config.mailcfg
STATE_DIR = Path("/var/lib/spambuntu/portal")
LISTS_OUT = Path("/var/lib/spambuntu/userlists/lists.tsv")
ADDRESS_RE = re.compile(r"[A-Za-z0-9._%+=&'~-]{1,64}@[A-Za-z0-9.-]{1,253}")
KINDS = ("safe", "block")
HISTORY_DAYS = 90
# Liens d'accès, par heure. Le plafond général ne concerne que les adresses jamais vues (sans annuaire, on peut en inventer à l'infini) :
# personne ne peut l'épuiser pour priver de lien les destinataires connus.
LINKS_PER_HOUR = 3                      # envoyés à une même boîte
LINKS_PER_CLIENT, LINKS_PER_LAN = 30, 100       # demandés depuis une même adresse IP ; privée : souvent un proxy pour tout le monde
LINKS_UNKNOWN_PER_HOUR = 300
MAX_USERS = 20000
FREQUENCIES = ("all", "daily", "weekly", "never")

# Domaines partagés par des inconnus : une adresse précise peut être approuvée, jamais le domaine entier.
SHARED_DOMAINS = frozenset("""
gmail.com googlemail.com outlook.com outlook.fr hotmail.com hotmail.fr live.com live.fr msn.com yahoo.com yahoo.fr ymail.com icloud.com me.com
mac.com aol.com gmx.com gmx.fr gmx.net mail.com proton.me protonmail.com pm.me orange.fr wanadoo.fr free.fr sfr.fr neuf.fr bbox.fr laposte.net
numericable.fr zoho.com yandex.com yandex.ru mail.ru qq.com 163.com
co.uk org.uk ac.uk gov.uk com.au net.au co.jp co.nz com.br com.cn com.mx co.za co.in com.tr gouv.fr asso.fr com.fr nom.fr
onmicrosoft.com sharepoint.com amazonaws.com herokuapp.com github.io web.app
""".split())


class UserError(Exception):
    """Action refusée (message destiné à l'utilisateur ou à l'administrateur)."""


# --------------------------------------------------------------------------- réglages

def load_settings(conf_dir: Path | None = None, mail_conf: Path | None = None) -> SimpleNamespace:
    """Sections digest, portal et quarantine, et configuration de messagerie. Une section jamais enregistrée reprend les
    anciens champs `digest_*` de mail.json."""
    conf_dir = Path(conf_dir or config.CONF_DIR)
    mail = mailcfg.load_config(Path(mail_conf or mailcfg.CONF_PATH))
    module = config.get("digest")
    if (conf_dir / "digest.json").is_file():
        digest = config.load("digest", conf_dir)
    else:
        digest = module.validate(module.from_mail(mail))
    return SimpleNamespace(mail=mail, digest=digest, portal=config.load("portal", conf_dir), quarantine=config.load("quarantine", conf_dir),
                           domains={d["name"] for d in mail["domains"]}, conf_dir=conf_dir)


def directory():
    """Annuaire (contrat du chantier « regles ») : {"users", "groups"}, vide s'il n'est pas installé."""
    try:
        import spambuntu_directory
        data = spambuntu_directory.load()
        return {"users": dict(data.get("users") or {}), "groups": dict(data.get("groups") or {})}
    except Exception:       # noqa: BLE001 - un annuaire absent ou abîmé ne doit bloquer ni le résumé ni le portail
        return {"users": {}, "groups": {}}


def group_members(identifier: str) -> set:
    try:
        import spambuntu_directory
        return {str(m).lower() for m in spambuntu_directory.members(identifier)}
    except Exception:       # noqa: BLE001 - voir directory()
        return set()


class People:
    """Adresses d'une même personne : les alias de l'annuaire sont rattachés à l'adresse principale."""

    def __init__(self, data: dict | None = None):
        users = (data if data is not None else directory())["users"]
        self.known, self._primary, self._aliases = set(), {}, {}
        for address, info in users.items():
            address = str(address).lower()
            self.known.add(address)
            aliases = [str(a).lower() for a in (info or {}).get("aliases") or [] if ADDRESS_RE.fullmatch(str(a))]
            self._aliases[address] = aliases
            for alias in aliases:
                self._primary.setdefault(alias, address)
        self._groups: dict = {}

    def primary(self, address: str) -> str:
        address = address.lower()
        return address if address in self.known else self._primary.get(address, address)

    def addresses(self, address: str) -> set:
        """Toutes les adresses de la même personne, y compris celle qui est donnée."""
        main = self.primary(address)
        return {address.lower(), main, *self._aliases.get(main, ())}

    def matches(self, address: str, target: str) -> bool:
        """`target` : adresse, domaine ou « groupe:identifiant »."""
        if target.startswith("groupe:"):
            members = self._groups.get(target)
            if members is None:
                members = self._groups[target] = group_members(target[7:])
            return bool(self.addresses(address) & members)
        if "@" in target:
            return target in self.addresses(address)
        return address.lower().rsplit("@", 1)[-1] == target


def language_of(address: str, digest: dict, people: People, preference: str = "") -> str:
    """Langue choisie par l'utilisateur, sinon celle de son domaine ou groupe, sinon la langue par défaut."""
    if preference in ("fr", "en"):
        return preference
    for rule in digest["language"]["rules"]:
        if people.matches(address, rule["target"]):
            return rule["lang"]
    return digest["language"]["default"]


# --------------------------------------------------------------------------- base d'état

SCHEMA = """
CREATE TABLE IF NOT EXISTS used (token TEXT PRIMARY KEY, at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS prefs (rcpt TEXT PRIMARY KEY, lang TEXT NOT NULL DEFAULT '', freq TEXT NOT NULL DEFAULT '', at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS actions (at REAL NOT NULL, rcpt TEXT NOT NULL, action TEXT NOT NULL, qid TEXT NOT NULL, sender TEXT NOT NULL DEFAULT '', via TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS actions_rcpt ON actions (rcpt, action, at);
CREATE TABLE IF NOT EXISTS requests (id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, rcpt TEXT NOT NULL, qid TEXT NOT NULL, kind TEXT NOT NULL,
  sender TEXT NOT NULL DEFAULT '', subject TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending', actor TEXT NOT NULL DEFAULT '',
  decided REAL, comment TEXT NOT NULL DEFAULT '', notified INTEGER NOT NULL DEFAULT 0, approve INTEGER NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX IF NOT EXISTS requests_open ON requests (rcpt, qid) WHERE status = 'pending';
CREATE TABLE IF NOT EXISTS links (at REAL NOT NULL, rcpt TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS link_clients (at REAL NOT NULL, client TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS link_clients_client ON link_clients (client);
CREATE TABLE IF NOT EXISTS links_unknown (at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS seen (rcpt TEXT NOT NULL, qid TEXT NOT NULL, at REAL NOT NULL, PRIMARY KEY (rcpt, qid));
CREATE TABLE IF NOT EXISTS digests (rcpt TEXT PRIMARY KEY, at REAL NOT NULL, slot REAL NOT NULL, messages INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS runs (at REAL NOT NULL, kind TEXT NOT NULL, slot REAL, recipients INTEGER NOT NULL, messages INTEGER NOT NULL, failed INTEGER NOT NULL, detail TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


def client_key(ip: str) -> tuple:
    """(adresse comptée, demandes permises par heure). Une IPv6 compte pour son /64 : un poste en a des milliards."""
    try:
        address = ipaddress.ip_address(str(ip).split("%")[0])
    except ValueError:
        return "?", LINKS_PER_LAN
    address = getattr(address, "ipv4_mapped", None) or address
    key = str(address) if address.version == 4 else str(ipaddress.ip_network(f"{address}/64", strict=False))
    return key, LINKS_PER_CLIENT if address.is_global else LINKS_PER_LAN


class Store:
    """État de l'espace personnel. À utiliser avec `with Store() as store:`."""

    def __init__(self, path: Path | None = None):
        self.path = Path(path or STATE_DIR / "state.db")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
        os.close(fd)
        self.db = sqlite3.connect(self.path, timeout=15, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.db.close()

    def rows(self, sql: str, *args) -> list:
        return [dict(r) for r in self.db.execute(sql, args)]

    def value(self, sql: str, *args):
        row = self.db.execute(sql, args).fetchone()
        return row[0] if row else None

    def get_meta(self, key: str, default: str = "") -> str:
        found = self.value("SELECT value FROM meta WHERE key = ?", key)
        return default if found is None else found

    def set_meta(self, key: str, value) -> None:
        self.db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, str(value)))

    # ------------------------------------------------------------------ liens à usage unique

    def consume(self, token: str, now: float | None = None) -> None:
        """Marque un lien comme utilisé ; UserError s'il l'était déjà. Seule l'empreinte du jeton est conservée."""
        try:
            self.db.execute("INSERT INTO used VALUES (?, ?)", (self._digest(token), now or time.time()))
        except sqlite3.IntegrityError:
            raise UserError("Ce lien a déjà été utilisé") from None

    def give_back(self, token: str) -> None:
        """L'action a échoué : le lien reste utilisable."""
        self.db.execute("DELETE FROM used WHERE token = ?", (self._digest(token),))

    @staticmethod
    def _digest(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    # ------------------------------------------------------------------ préférences

    def prefs(self, rcpt: str) -> dict:
        row = self.db.execute("SELECT lang, freq FROM prefs WHERE rcpt = ?", (rcpt.lower(),)).fetchone()
        return {"lang": row["lang"], "freq": row["freq"]} if row else {"lang": "", "freq": ""}

    def all_prefs(self) -> dict:
        return {r["rcpt"]: {"lang": r["lang"], "freq": r["freq"]} for r in self.db.execute("SELECT rcpt, lang, freq FROM prefs")}

    def set_prefs(self, rcpt: str, lang: str | None = None, freq: str | None = None, digest: dict | None = None, now: float | None = None) -> dict:
        current = self.prefs(rcpt)
        if lang is not None:
            if lang not in ("", "fr", "en"):
                raise UserError("Langue inconnue")
            current["lang"] = lang
        if freq is not None:
            if freq not in ("", *FREQUENCIES):
                raise UserError("Fréquence inconnue")
            allowed = (digest or {}).get("recipients", {})
            if freq == "never" and not allowed.get("unsubscribe", True):
                raise UserError("Votre administrateur n'autorise pas la désinscription")
            if freq in ("daily", "weekly") and not allowed.get("frequency", True):
                raise UserError("Votre administrateur a fixé la fréquence du résumé")
            current["freq"] = freq
        self.db.execute("INSERT OR REPLACE INTO prefs VALUES (?, ?, ?, ?)", (rcpt.lower(), current["lang"], current["freq"], now or time.time()))
        return current

    # ------------------------------------------------------------------ actions des utilisateurs

    def record(self, rcpt: str, action: str, qid: str, sender: str = "", via: str = "", now: float | None = None) -> None:
        self.db.execute("INSERT INTO actions VALUES (?, ?, ?, ?, ?, ?)", (now or time.time(), rcpt.lower(), action, qid, sender[:200], via[:20]))

    def count_since(self, rcpt: str, action: str, since: float) -> int:
        return self.value("SELECT COUNT(*) FROM actions WHERE rcpt = ? AND action = ? AND at >= ?", rcpt.lower(), action, since)

    # ------------------------------------------------------------------ demandes à l'administrateur

    def request(self, rcpt: str, qid: str, kind: str, sender: str, subject: str, approve: bool = False, now: float | None = None) -> bool:
        """Dépose une demande. False si elle est déjà en attente (elle n'est pas dédoublée)."""
        if kind not in ("release", "reserved"):
            raise ValueError(kind)
        if self.value("SELECT COUNT(*) FROM requests WHERE status = 'pending'") >= 5000:
            raise UserError("Trop de demandes en attente : contactez votre administrateur")
        cur = self.db.execute("INSERT OR IGNORE INTO requests (at, rcpt, qid, kind, sender, subject, approve) VALUES (?, ?, ?, ?, ?, ?, ?)",
                              (now or time.time(), rcpt.lower(), qid, kind, sender[:200], subject[:200], int(approve)))
        return cur.rowcount == 1

    def requests(self, status: str = "pending", limit: int = 200) -> list:
        order = "at ASC" if status == "pending" else "decided DESC"
        where = "status = 'pending'" if status == "pending" else "status != 'pending'"
        return self.rows(f"SELECT * FROM requests WHERE {where} ORDER BY {order} LIMIT ?", limit)

    def pending_requests(self, rcpt: str) -> set:
        return {r["qid"] for r in self.db.execute("SELECT qid FROM requests WHERE rcpt = ? AND status = 'pending'", (rcpt.lower(),))}

    def close_request(self, number: int, status: str, actor: str, comment: str = "", now: float | None = None) -> None:
        self.db.execute("UPDATE requests SET status = ?, actor = ?, comment = ?, decided = ? WHERE id = ? AND status = 'pending'",
                        (status, actor[:64], comment[:300], now or time.time(), number))

    def close_requests_of(self, qids, status: str, actor: str, now: float | None = None) -> None:
        for qid in qids:
            self.db.execute("UPDATE requests SET status = ?, actor = ?, decided = ? WHERE qid = ? AND status = 'pending'", (status, actor[:64], now or time.time(), qid))

    # ------------------------------------------------------------------ demandes de lien par courriel

    def allow_client(self, ip: str, now: float | None = None) -> bool:
        """Une demande de plus depuis cette adresse IP. Comptée avant de regarder la boîte demandée : la réponse ne révèle rien sur elle."""
        now, (key, limit) = now or time.time(), client_key(ip)
        self.db.execute("DELETE FROM link_clients WHERE at < ?", (now - 3600,))
        if self.value("SELECT COUNT(*) FROM link_clients WHERE client = ?", key) >= limit:
            return False
        self.db.execute("INSERT INTO link_clients VALUES (?, ?)", (now, key))
        return True

    def familiar(self, rcpt: str) -> bool:
        """Boîte qui a déjà reçu un résumé ou utilisé son espace."""
        return any(self.value(f"SELECT 1 FROM {table} WHERE rcpt = ? LIMIT 1", rcpt.lower()) for table in ("digests", "prefs", "actions"))

    def allow_link(self, rcpt: str, now: float | None = None, known: bool = False) -> bool:
        """`known` : boîte de l'annuaire."""
        now = now or time.time()
        for table in ("links", "links_unknown"):
            self.db.execute(f"DELETE FROM {table} WHERE at < ?", (now - 3600,))
        if self.value("SELECT COUNT(*) FROM links WHERE rcpt = ?", rcpt.lower()) >= LINKS_PER_HOUR:
            return False
        if not known and not self.familiar(rcpt):
            if self.value("SELECT COUNT(*) FROM links_unknown") >= LINKS_UNKNOWN_PER_HOUR:
                return False
            self.db.execute("INSERT INTO links_unknown VALUES (?)", (now,))
        self.db.execute("INSERT INTO links VALUES (?, ?)", (now, rcpt.lower()))
        return True

    # ------------------------------------------------------------------ ménage

    def prune(self, now: float | None = None) -> None:
        now = now or time.time()
        old = now - HISTORY_DAYS * 86400
        for sql in ("DELETE FROM used WHERE at < ?", "DELETE FROM actions WHERE at < ?", "DELETE FROM runs WHERE at < ?", "DELETE FROM seen WHERE at < ?",
                    "DELETE FROM requests WHERE status != 'pending' AND decided < ?"):
            self.db.execute(sql, (old,))


# --------------------------------------------------------------------------- listes personnelles

@contextlib.contextmanager
def _locked(directory_path: Path):
    directory_path.mkdir(parents=True, exist_ok=True)
    with open(directory_path / "lists.lock", "a", encoding="utf-8") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        yield


def read_lists(state_dir: Path | None = None) -> dict:
    """{adresse: {"safe": [], "block": []}} ; un fichier abîmé est ignoré (aucune liste appliquée, rien n'est écrasé)."""
    path = Path(state_dir or STATE_DIR) / "lists.json"
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise UserError(f"Listes personnelles illisibles ({exc.strerror})") from None
    with os.fdopen(fd, encoding="utf-8") as fh:
        try:
            raw = json.load(fh)
        except ValueError:
            raise UserError("Listes personnelles abîmées : restaurez lists.json") from None
    out = {}
    for rcpt, lists in raw.items() if isinstance(raw, dict) else ():
        if isinstance(lists, dict):
            out[str(rcpt).lower()] = {k: [str(e) for e in lists.get(k) or [] if isinstance(e, str)] for k in KINDS}
    return out


def normalize_entry(text: str) -> str:
    """Adresse ou domaine, en minuscules. Une adresse IP n'a pas de sens dans une liste personnelle."""
    entry = str(text or "").strip().lower()
    if entry.startswith("@"):
        entry = entry[1:]
    if "@" in entry:
        if len(entry) <= 320 and ADDRESS_RE.fullmatch(entry) and mailcfg.DOMAIN_RE.fullmatch(entry.rsplit("@", 1)[1]):
            return entry
    elif len(entry) <= 253 and mailcfg.DOMAIN_RE.fullmatch(entry) and not entry.rsplit(".", 1)[-1].isdigit():
        return entry
    raise UserError(f"« {str(text)[:60]} » n'est ni une adresse ni un domaine")


def _under(domain: str, parents) -> bool:
    labels = domain.split(".")
    return any(".".join(labels[i:]) in parents for i in range(len(labels)))


def check_entry(kind: str, entry: str, settings) -> str:
    """Entrée normalisée si l'utilisateur a le droit de l'ajouter, sinon UserError."""
    if kind not in KINDS:
        raise UserError("Liste inconnue")
    rules = settings.portal["lists"]
    if not rules[kind]:
        raise UserError("Votre administrateur n'a pas ouvert cette liste")
    entry = normalize_entry(entry)
    whole_domain = "@" not in entry
    domain = entry.rsplit("@", 1)[-1]
    if whole_domain and not rules["domains"]:
        raise UserError("Indiquez une adresse complète : votre administrateur n'autorise pas les domaines entiers")
    if _under(domain, settings.domains):
        raise UserError(f"« {domain} » est un domaine de votre organisation : il ne peut pas figurer dans vos listes")
    if kind == "safe":
        if whole_domain and entry in SHARED_DOMAINS:
            raise UserError(f"« {entry} » est partagé par de nombreux expéditeurs : approuvez une adresse précise")
        if _under(domain, set(rules["forbidden"])):
            raise UserError(f"Votre administrateur n'autorise pas l'approbation de « {domain} »")
    return entry


def change_list(rcpt: str, kind: str, entry: str, add: bool, settings, state_dir: Path | None = None, out: Path | None = None, people: People | None = None) -> str:
    """Ajoute ou retire une entrée puis transmet les listes à Rspamd. Renvoie l'entrée normalisée."""
    state_dir, rcpt = Path(state_dir or STATE_DIR), rcpt.lower()
    entry = check_entry(kind, entry, settings) if add else str(entry).strip().lower()
    with _locked(state_dir):
        lists = read_lists(state_dir)
        mine = lists.setdefault(rcpt, {"safe": [], "block": []})
        if add:
            if entry in mine[kind]:
                return entry
            if len(mine[kind]) >= settings.portal["lists"]["max_entries"]:
                raise UserError(f"Votre liste est pleine ({settings.portal['lists']['max_entries']} entrées) : retirez-en d'abord")
            if len(lists) > MAX_USERS:
                raise UserError("Trop de listes personnelles sur cette appliance")
            other = "block" if kind == "safe" else "safe"
            mine[other] = [e for e in mine[other] if e != entry]            # une entrée n'est jamais dans les deux listes
            mine[kind] = sorted([*mine[kind], entry])
        else:
            if kind not in KINDS or entry not in mine[kind]:
                raise UserError("Cette entrée n'est plus dans votre liste")
            mine[kind].remove(entry)
        if not mine["safe"] and not mine["block"]:
            del lists[rcpt]
        mailcfg.write_atomic(state_dir / "lists.json", json.dumps(lists, indent=1, ensure_ascii=False, sort_keys=True) + "\n", 0o600)
        _write_rspamd(lists, settings, out, people)
    return entry


def _write_rspamd(lists: dict, settings, out: Path | None, people: People | None) -> bool:
    rules, people = settings.portal["lists"], people or People()
    lines = []
    for rcpt, mine in sorted(lists.items()):
        for address in sorted(people.addresses(rcpt)):
            if not ADDRESS_RE.fullmatch(address):
                continue
            for kind in KINDS:
                if not rules[kind]:
                    continue
                for entry in mine[kind]:
                    # Droits rejoués ici : une règle durcie par l'administrateur s'applique aussi aux entrées déjà enregistrées.
                    with contextlib.suppress(UserError):
                        lines.append(f"{address}\t{kind[0]}\t{check_entry(kind, entry, settings)}\n")
    path = Path(out or LISTS_OUT)
    text = "# Géré par Spambuntu : destinataire, s (sûre) ou b (bloquée), adresse ou domaine\n" + "".join(lines)
    with contextlib.suppress(OSError):
        if path.read_text(encoding="utf-8") == text:
            return False
    mailcfg.write_atomic(path, text, 0o640)
    with contextlib.suppress(OSError, KeyError, ImportError):
        import grp
        os.chown(path, 0, grp.getgrnam("_rspamd").gr_gid)
    return True


def publish_lists(settings=None, state_dir: Path | None = None, out: Path | None = None, people: People | None = None) -> bool:
    """Régénère le fichier lu par Rspamd (réglages ou annuaire modifiés). True s'il a changé."""
    settings = settings or load_settings()
    state_dir = Path(state_dir or STATE_DIR)
    with _locked(state_dir):
        return _write_rspamd(read_lists(state_dir), settings, out, people)
