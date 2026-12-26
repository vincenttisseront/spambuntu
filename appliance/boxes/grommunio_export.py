#!/usr/bin/env python3
"""Export d'un serveur grommunio vers un nœud Boîtes de Spambuntu.

À copier et à lancer EN ROOT SUR LE SERVEUR GROMMUNIO (aucune installation, bibliothèque standard de Python 3.6 ou plus) :

  python3 grommunio_export.py --out /var/tmp/export-grommunio
  python3 grommunio_export.py --out /var/tmp/export-grommunio --domain exemple.fr --user jean@exemple.fr

Le serveur grommunio n'est pas modifié : lecture seule de MySQL et des bases SQLite des boîtes (ouvertes avec les droits de leur
propriétaire, pour ne jamais créer un fichier que grommunio ne pourrait pas relire), conversion par les outils de gromox
(gromox-exm2eml, gromox-exm2ical, gromox-exm2vcf). Aucun mot de passe d'utilisateur n'est nécessaire.

Relancer la commande sur le même répertoire ne reprend que ce qui a changé. Le paquet produit contient le courrier et les
empreintes des mots de passe : il est créé lisible par root seul. Transférez-le par un canal chiffré (scp, rsync sur SSH),
puis supprimez-le après la migration.
"""
import argparse
import codecs
import concurrent.futures
import io
import json
import os
import re
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
import time
import urllib.parse

FORMAT, VERSION = "spambuntu-migration", 1
MYSQL_CONFIG = "/etc/gromox/mysql_adaptor.cfg"

# Étiquettes de propriétés MAPI (identifiant << 16 | type).
PR_MESSAGE_CLASS = 0x001A001F
PR_CLIENT_SUBMIT_TIME = 0x00390040
PR_MESSAGE_FLAGS = 0x0E070003
PR_MESSAGE_DELIVERY_TIME = 0x0E060040
PR_ICON_INDEX = 0x10800003
PR_FLAG_STATUS = 0x10900003
PR_ATTR_HIDDEN = 0x10F4000B
PR_DISPLAY_NAME = 0x3001001F
PR_CREATION_TIME = 0x30070040
PR_LAST_MODIFICATION_TIME = 0x30080040
PR_CONTAINER_CLASS = 0x3613001F
PR_DISPLAY_TYPE_EX = 0x39050003
PR_STORAGE_QUOTA_LIMIT = 0x3FF50003
PR_PROHIBIT_RECEIVE_QUOTA = 0x666A0003

MESSAGE_TAGS = (PR_MESSAGE_CLASS, PR_CLIENT_SUBMIT_TIME, PR_MESSAGE_FLAGS, PR_MESSAGE_DELIVERY_TIME, PR_ICON_INDEX,
                PR_FLAG_STATUS, PR_CREATION_TIME, PR_LAST_MODIFICATION_TIME)

# Dossiers standard d'une boîte grommunio (numéros fixes).
FID_IPM_SUBTREE = 0x9
ROLES = {0xd: "inbox", 0xa: "sent", 0xb: "trash", 0xe: "drafts", 0x17: "junk", 0x1e: "archive"}
# Jamais repris : boîte d'envoi, journal, erreurs de synchronisation, listes internes d'Outlook.
SKIPPED_FIDS = {0xc: "Boîte d'envoi", 0x10: "Journal", 0x14: "", 0x15: "", 0x16: "", 0x19: "", 0x1a: "", 0x1b: "", 0x1c: "",
                0x1d: "", 0x1f: "Historique des conversations", 0x20: ""}
MID_RE = re.compile(r"[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)?")
CRYPT_PREFIX = "$6$"
# Droits sur un dossier (gromox, mapidefs.h) ; « propriétaire » sur la racine visible vaut accès à toute la boîte.
RIGHT_READ, RIGHT_OWNER, RIGHT_BUSY = 0x1, 0x100, 0x1800
# mlists.list_privilege -> qui peut écrire à la liste
LIST_SENDERS = {0: "all", 1: "members", 2: "domain", 3: "chosen", 4: "all"}


class ExportError(Exception):
    pass


def warn(message):
    print("  ! " + message, file=sys.stderr, flush=True)


# --------------------------------------------------------------------------- MySQL

def mysql_config(path):
    values = {"mysql_host": "localhost", "mysql_port": "3306", "mysql_username": "root", "mysql_password": "", "mysql_dbname": "email"}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                key, sep, value = line.strip().partition("=")
                if sep and not key.startswith("#"):
                    values[key.strip()] = value.strip()
    except OSError as exc:
        raise ExportError("Configuration MySQL de grommunio illisible ({}) : {}".format(path, exc.strerror))
    return values


class Database:
    """Base « grommunio », lue avec le client en ligne de commande (aucun module Python à installer)."""

    def __init__(self, config):
        self.config = config
        self.client = shutil.which("mariadb") or shutil.which("mysql")
        if not self.client:
            raise ExportError("Client MariaDB introuvable (commande « mariadb » ou « mysql »)")

    def _run(self, sql):
        c = self.config
        command = [self.client, "--batch", "--raw", "--skip-column-names", "--default-character-set=utf8mb4",
                   "-u", c["mysql_username"], c["mysql_dbname"], "-e", sql]
        if c["mysql_host"] not in ("", "localhost"):
            command[1:1] = ["-h", c["mysql_host"], "-P", c["mysql_port"]]
        env = dict(os.environ, MYSQL_PWD=c["mysql_password"])       # jamais en argument : /proc est lisible par tous
        res = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8", errors="replace", env=env)
        if res.returncode != 0:
            raise ExportError("MySQL : " + (res.stderr.strip().splitlines() or ["erreur inconnue"])[-1][:300])
        return res.stdout

    def columns(self, table):
        return [line.split("\t")[0] for line in self._run("SHOW COLUMNS FROM `{}`".format(table)).splitlines() if line]

    def tables(self):
        return set(self._run("SHOW TABLES").split())

    def rows(self, table, wanted):
        """Lignes d'une table, réduites aux colonnes demandées qui existent (le schéma varie selon les versions)."""
        have = set(self.columns(table))
        fields = ", ".join("'{0}', `{0}`".format(name) for name in wanted if name in have)
        out = self._run("SELECT JSON_OBJECT({}) FROM `{}`".format(fields, table))
        return [json.loads(line) for line in out.splitlines() if line]


# --------------------------------------------------------------------------- comptes

def user_status(row):
    status = int(row.get("address_status") or 0)
    if status & 0x30:                       # domaine suspendu ou supprimé
        return "suspended"
    return {0: "user", 1: "suspended", 3: "deleted", 4: "shared", 5: "contact"}.get(status & 0x0F, "suspended")


def directory(db, only_domains, only_users):
    """Comptes, alias et listes de diffusion à partir de MySQL."""
    tables = db.tables()
    domains = {int(r["id"]): r for r in db.rows("domains", ("id", "domainname", "homedir", "domain_status"))}
    wanted = {d.lower() for d in only_domains}
    known = {r["domainname"].lower() for r in domains.values()}
    if wanted - known:
        raise ExportError("Domaine inconnu sur ce serveur : " + ", ".join(sorted(wanted - known)))
    keep = {i for i, r in domains.items() if not wanted or r["domainname"].lower() in wanted}

    users = db.rows("users", ("id", "username", "password", "domain_id", "maildir", "address_status", "externid"))
    properties = {}
    for row in db.rows("user_properties", ("user_id", "proptag", "order_id", "propval_str")):
        properties.setdefault(int(row["user_id"]), {}).setdefault(int(row["proptag"]), row.get("propval_str"))
    lists = db.rows("mlists", ("id", "listname", "domain_id", "list_type", "list_privilege")) if "mlists" in tables else []
    list_names = {r["listname"].lower() for r in lists}

    accounts, notes = [], []
    for row in users:
        address = (row.get("username") or "").lower()
        if int(row.get("domain_id") or 0) not in keep or "@" not in address or address in list_names:
            continue
        if "/" in address or address.startswith((".", "-")):
            notes.append("Adresse non exportable, compte ignoré : {}".format(address[:100]))
            continue
        status = user_status(row)
        if status in ("deleted", "contact"):
            continue
        props = properties.get(int(row["id"]), {})
        quota = next((int(props[t]) for t in (PR_PROHIBIT_RECEIVE_QUOTA, PR_STORAGE_QUOTA_LIMIT)
                      if str(props.get(t) or "").isdigit() and int(props[t]) > 0), None)
        password = row.get("password") or ""
        accounts.append({
            "address": address,
            "name": props.get(PR_DISPLAY_NAME) or address.split("@")[0],
            "password_hash": "{SHA512-CRYPT}" + password if password.startswith(CRYPT_PREFIX) else None,
            "external_auth": bool(row.get("externid")),
            "status": status,
            "quota_kb": quota,
            "maildir": row.get("maildir") or "",
        })
    accounts.sort(key=lambda a: a["address"])
    by_address = {a["address"]: a for a in accounts}

    aliases = {}

    def add_alias(alias, target):
        alias, target = alias.lower(), target.lower()
        if alias != target and alias not in by_address and target in by_address:
            aliases.setdefault(alias, [])
            if target not in aliases[alias]:
                aliases[alias].append(target)

    if "aliases" in tables:
        for row in db.rows("aliases", ("aliasname", "mainname")):
            add_alias(row["aliasname"], row["mainname"])
    ids = {int(r["id"]): (r.get("username") or "").lower() for r in users}
    local = {domains[i]["domainname"].lower() for i in keep}
    if "altnames" in tables:
        for row in db.rows("altnames", ("user_id", "altname")):
            name = (row.get("altname") or "").lower()
            if name.partition("@")[2] in local:
                add_alias(name, ids.get(int(row["user_id"]), ""))

    associations = {}
    if "associations" in tables:
        for row in db.rows("associations", ("list_id", "username")):
            associations.setdefault(int(row["list_id"]), []).append(row["username"].lower())
    chosen = {}
    if "specifieds" in tables:
        for row in db.rows("specifieds", ("list_id", "username")):
            chosen.setdefault(int(row["list_id"]), []).append((row.get("username") or "").lower())
    distribution = []
    for row in lists:
        if int(row.get("domain_id") or 0) not in keep:
            continue
        name, kind = row["listname"].lower(), int(row.get("list_type") or 0)
        if kind == 0:
            members = associations.get(int(row["id"]), [])
        elif kind == 2:                     # tous les comptes du domaine
            members = [a["address"] for a in accounts if a["address"].endswith("@" + name.partition("@")[2])
                       and a["status"] == "user"]
        else:
            notes.append("Liste {} (groupe ou classe) non reprise : recréez-la sur le nœud Boîtes".format(name))
            continue
        reachable = set(by_address) | list_names
        outside = sorted(m for m in members if m not in reachable)
        if outside:
            notes.append("Liste {} : membres non repris (externes ou non exportés) : {}".format(name, ", ".join(outside)))
        senders, allowed = LIST_SENDERS.get(int(row.get("list_privilege") or 0), "members"), []
        if senders == "chosen":
            named = sorted(set(chosen.get(int(row["id"]), [])))
            allowed = [w for w in named if w in reachable]
            refused = [w for w in named if w not in reachable]
            if refused:
                notes.append("Liste {} : expéditeurs autorisés non repris (domaine entier, ou adresse extérieure que rien ne prouve) : {}".format(name, ", ".join(refused)))
            if not allowed:
                senders = "members"
                notes.append("Liste {} : aucun expéditeur autorisé repris, seuls ses membres pourront y écrire".format(name))
        inside = sorted({m for m in members if m in reachable and m != name})
        if inside:
            distribution.append({"address": name, "members": inside, "senders": senders, "allowed": allowed})

    if "forwards" in tables:
        for row in db.rows("forwards", ("username", "forward_type", "destination")):
            if row["username"].lower() in by_address:
                kind = "redirection" if int(row.get("forward_type") or 0) else "copie"
                notes.append("{} : transfert ({}) vers {} non repris : les transferts automatiques sont désactivés sur le nœud Boîtes".format(
                    row["username"].lower(), kind, row.get("destination")))
    for account in accounts:
        if account["password_hash"] is None and account["status"] != "shared":          # une boîte partagée s'ouvre par ses membres
            why = ("authentification externe (LDAP)" if account["external_auth"] else "empreinte non reprise")
            notes.append("{} : mot de passe à définir sur le nœud Boîtes ({})".format(account["address"], why))
    return {
        "domains": sorted(local),
        "accounts": accounts,
        "aliases": [{"address": a, "targets": t} for a, t in sorted(aliases.items())],
        "lists": distribution,
        "groups": {(r["listname"] or "").lower(): associations.get(int(r["id"]), []) for r in lists},
        "notes": notes,
    }


# --------------------------------------------------------------------------- lecture d'une boîte

class AsOwner:
    """Lit une base SQLite avec les droits de son propriétaire : en root, SQLite pourrait créer des fichiers -wal ou -shm
    que grommunio ne saurait plus ouvrir."""

    def __init__(self, path):
        self.path = path

    def __enter__(self):
        if os.geteuid() == 0:
            st = os.stat(self.path)
            os.setegid(st.st_gid)
            os.seteuid(st.st_uid)

    def __exit__(self, *exc):
        if os.getuid() == 0:
            os.seteuid(0)
            os.setegid(0)


def open_readonly(path):
    db = sqlite3.connect("file:{}?mode=ro".format(urllib.parse.quote(path)), uri=True, timeout=30, isolation_level=None)
    db.text_factory = lambda raw: raw.decode("utf-8", "replace")
    return db


def filetime(value):
    try:
        seconds = int(value) // 10**7 - 11644473600
    except (TypeError, ValueError):
        return None
    return seconds if 0 < seconds < 2**33 else None


def folder_kind(container):
    container = (container or "").lower()
    for prefix, kind in (("ipf.appointment", "calendar"), ("ipf.task", "tasks"), ("ipf.contact", "contacts"),
                         ("ipf.stickynote", "notes"), ("ipf.journal", None)):
        if container == prefix or container.startswith(prefix + "."):
            return kind
    return "mail"


def item_kind(folder, message_class):
    """Nature d'un élément d'après son dossier et sa classe ; None s'il n'est pas repris."""
    cls = (message_class or "IPM.Note").lower()
    if folder == "calendar":
        return "event" if cls.startswith("ipm.appointment") else None
    if folder == "tasks":
        return "task" if cls.startswith("ipm.task") else None
    if folder == "contacts":
        return "contact" if cls.startswith("ipm.contact") else None
    if cls.startswith(("ipm.appointment", "ipm.contact", "ipm.distlist", "ipm.task")) and not cls.startswith("ipm.taskrequest"):
        return None
    return "mail"


def read_mailbox(maildir):
    """Dossiers et éléments d'une boîte, lus d'un bloc (transaction courte), sans leur contenu."""
    path = os.path.join(maildir, "exmdb", "exchange.sqlite3")
    with AsOwner(path):
        db = open_readonly(path)
        try:
            db.execute("BEGIN")
            folders = {row[0]: row[1:] for row in db.execute("SELECT folder_id, parent_id, is_search, is_deleted FROM folders")}
            fprops = {}
            for fid, tag, value in db.execute(
                    "SELECT folder_id, proptag, propval FROM folder_properties WHERE proptag IN (?,?,?)",
                    (PR_DISPLAY_NAME, PR_CONTAINER_CLASS, PR_ATTR_HIDDEN)):
                fprops.setdefault(fid, {})[tag] = value
            messages = db.execute(
                "SELECT message_id, parent_fid, change_number, read_state, message_size, mid_string FROM messages "
                "WHERE parent_fid IS NOT NULL AND is_deleted=0 AND is_associated=0 ORDER BY message_id").fetchall()
            marks = ",".join("?" * len(MESSAGE_TAGS))
            mprops = {}
            for mid, tag, value in db.execute(
                    "SELECT message_id, proptag, propval FROM message_properties WHERE proptag IN ({})".format(marks), MESSAGE_TAGS):
                mprops.setdefault(mid, {})[tag] = value
            extras = {}
            for label, sql in (("rules", "SELECT count(*) FROM rules"), ("permissions", "SELECT folder_id, username, permission FROM permissions ORDER BY folder_id, username")):
                try:
                    rows = db.execute(sql).fetchall()
                except sqlite3.Error:
                    rows = []
                extras[label] = rows if label == "permissions" else (rows[0][0] if rows else 0)
            db.execute("COMMIT")
        finally:
            db.close()
    flags = {}
    midb = os.path.join(maildir, "exmdb", "midb.sqlite3")       # drapeaux posés par les clients IMAP
    if os.path.isfile(midb):
        try:
            with AsOwner(midb):
                db = open_readonly(midb)
                try:
                    for mid, flagged, replied, forwarded in db.execute("SELECT message_id, flagged, replied, forwarded FROM messages"):
                        flags[mid] = (flagged, replied, forwarded)
                finally:
                    db.close()
        except sqlite3.Error:
            pass
    return folders, fprops, messages, mprops, flags, extras


def select_folders(folders, fprops):
    """Dossiers visibles sous la racine de la boîte, chacun avec son dossier parent. Retourne (dossiers, ignorés)."""
    children = {}
    for fid, (parent, is_search, is_deleted) in folders.items():
        if not is_search and not is_deleted:
            children.setdefault(parent, []).append(fid)
    result, skipped = [], []

    def walk(fid, parent, kind, seen):
        for child in sorted(children.get(fid, ())):
            props = fprops.get(child, {})
            if child in seen or props.get(PR_ATTR_HIDDEN):
                continue
            if child in SKIPPED_FIDS:
                if SKIPPED_FIDS[child]:
                    skipped.append((child, SKIPPED_FIDS[child]))
                continue
            name = str(props.get(PR_DISPLAY_NAME) or "Dossier {}".format(child))
            container = props.get(PR_CONTAINER_CLASS)
            own = folder_kind(container) if container else kind
            if own is None:
                skipped.append((child, name))
                continue
            key = "f{}".format(child)
            result.append({"key": key, "parent": parent, "kind": own, "role": ROLES.get(child), "name": name, "fid": child})
            walk(child, key, own, seen | {child})

    walk(FID_IPM_SUBTREE, None, "mail", {FID_IPM_SUBTREE})
    return result, skipped


def mail_flags(folder, read_state, props, midb):
    flags = set()
    if read_state:
        flags.add("S")
    flagged, replied, forwarded = midb or (0, 0, 0)
    if props.get(PR_FLAG_STATUS) == 2 or flagged:
        flags.add("F")
    icon = props.get(PR_ICON_INDEX)
    if icon == 261 or replied:
        flags.add("R")
    if icon == 262 or forwarded:
        flags.add("P")
    if folder["role"] == "drafts" or int(props.get(PR_MESSAGE_FLAGS) or 0) & 0x8:
        flags.add("D")
    return "".join(sorted(flags))


# --------------------------------------------------------------------------- contenu

def cached_original(maildir, mid_string):
    """Message d'origine conservé par gromox (octet pour octet pour un message reçu), ou None."""
    if not mid_string or not MID_RE.fullmatch(mid_string) or ".." in mid_string:
        return None
    path = os.path.join(maildir, "eml", mid_string)
    base = os.path.realpath(os.path.join(maildir, "eml"))
    if not os.path.realpath(path).startswith(base + os.sep):
        return None
    try:
        owner = os.stat(os.path.join(maildir, "exmdb", "exchange.sqlite3")).st_uid
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        # Lu en root : un lien posé dans la boîte ne doit pas faire exporter un fichier d'un autre (/etc/shadow…).
        if not stat.S_ISREG(st.st_mode) or st.st_uid != owner:
            return None
        return fh.read() or None


def convert(tool, address, message_id):
    path = shutil.which(tool) or os.path.join("/usr/sbin", tool)
    res = subprocess.run([path, "-u", address, str(message_id)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600)
    if res.returncode != 0 or not res.stdout:
        detail = res.stderr.decode("utf-8", "replace").strip().splitlines()
        raise ExportError("{} : {}".format(tool, (detail or ["aucune donnée"])[-1][:200]))
    return res.stdout


def clean_ical(data):
    """Un objet rangé dans un agenda CalDAV ne porte pas de METHOD (réservé aux invitations)."""
    return re.sub(rb"^METHOD:[^\r\n]*\r?\n", b"", data, flags=re.MULTILINE)


def vcard3(data):
    """vCard 4.0 de gromox vers 3.0, que SOGo affiche et modifie sans perte."""
    lines = re.sub(rb"\r?\n[ \t]", b"", data).decode("utf-8", "replace").splitlines()
    out = []
    for line in lines:
        head, sep, value = line.partition(":")
        name = head.split(";")[0].upper()
        if name == "VERSION":
            line = "VERSION:3.0"
        elif name in ("PROFILE", "KIND"):
            continue
        elif name == "TEL" and value.lower().startswith("tel:"):
            line = head.replace(";VALUE=uri", "").replace(";VALUE=URI", "") + ":" + value[4:]
        elif name in ("PHOTO", "LOGO") and value.startswith("data:"):
            match = re.match(r"data:image/([A-Za-z0-9.+-]+);base64,(.*)", value)
            if match:
                line = "{};ENCODING=b;TYPE={}:{}".format(name, match.group(1).upper(), match.group(2))
        elif name in ("ANNIVERSARY", "GENDER"):
            line = "X-" + line
        out.append(line)
    return ("\r\n".join(out) + "\r\n").encode("utf-8")


def fetch(address, maildir, item, mid_string, draft):
    if item["kind"] == "mail":
        if not draft:                       # un brouillon modifié peut avoir un cache périmé
            original = cached_original(maildir, mid_string)
            if original is not None:
                return original
        return convert("gromox-exm2eml", address, item["id"])
    if item["kind"] == "contact":
        return vcard3(convert("gromox-exm2vcf", address, item["id"]))
    return clean_ical(convert("gromox-exm2ical", address, item["id"]))


def write_file(path, data):
    with open(path + ".tmp", "wb") as fh:
        fh.write(data)
    os.replace(path + ".tmp", path)


def read_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def autoreply_enabled(maildir):
    try:
        with open(os.path.join(maildir, "config", "autoreply.cfg"), encoding="utf-8", errors="replace") as fh:
            return bool(re.search(r"^\s*oof_state\s*=\s*[12]\s*$", fh.read(65536), re.MULTILINE))
    except OSError:
        return False


def named_people(maildir, name):
    """Adresses de config/delegates.txt (envoi de la part de, accordé par le titulaire) ou config/sendas.txt (envoi en tant que)."""
    try:
        with open(os.path.join(maildir, "config", name), encoding="utf-8", errors="replace") as fh:
            return sorted({line.strip().lower() for line in fh.read(1024 * 1024).splitlines() if "@" in line})
    except OSError:
        return []


def read_shares(address, maildir, selected, permissions, groups):
    """Partages d'une boîte : {"folders": [...], "delegates": [...], "sendas": [...]}, et remarques. Un groupe est déplié : ses membres d'aujourd'hui."""
    by_fid = {f["fid"]: f for f in selected}
    notes, rights = [], {}

    def people(name):
        if name in groups:
            notes.append("{} : partage accordé au groupe {}, repris pour ses membres actuels".format(address, name))
            return [m for m in groups[name] if m not in groups]
        return [name]

    for fid, user, value in permissions:
        user, value = (user or "").lower(), int(value or 0)
        folder = {"key": "store", "name": "toute la boîte", "kind": "store"} if fid == FID_IPM_SUBTREE else by_fid.get(fid)
        if folder is None or user in ("", "anonymous", address):
            continue
        if user == "default":
            if value & RIGHT_READ and folder["key"] != "store":
                notes.append("{} : le dossier « {} » était ouvert à tout le monde, à partager avec des personnes nommées".format(address, folder["name"]))
            continue
        if folder["key"] == "store" and not value & RIGHT_OWNER:
            continue                        # la racine seule ne contient rien
        if not value & (RIGHT_READ | RIGHT_BUSY | RIGHT_OWNER):
            continue
        for person in people(user):
            if "@" in person and person != address:
                rights[(folder["key"], person)] = rights.get((folder["key"], person), 0) | value
    folders = [{"folder": key, "user": user, "rights": value} for (key, user), value in sorted(rights.items())]
    delegates, sendas = [sorted({p for name in named_people(maildir, f) for p in people(name) if p != address}) for f in ("delegates.txt", "sendas.txt")]
    return {"folders": folders, "delegates": delegates, "sendas": sendas}, sorted(set(notes))


def export_mailbox(account, out, jobs, groups=None):
    """Écrit la boîte d'un compte dans out/accounts/<adresse>/. Retourne (compteurs, remarques). Ses partages sont mis dans account["shares"]."""
    address, maildir = account["address"], account["maildir"]
    folders, fprops, messages, mprops, midb, extras = read_mailbox(maildir)
    selected, skipped = select_folders(folders, fprops)
    by_fid = {f["fid"]: f for f in selected}
    base = os.path.join(out, "accounts", address)
    for sub in ("mail", "cal", "card"):
        os.makedirs(os.path.join(base, sub), mode=0o700, exist_ok=True)
    previous = {item["id"]: item for item in (read_json(os.path.join(base, "index.json")) or {}).get("items", [])}

    items, wanted, notes, ignored = [], [], [], 0
    for message_id, parent, change, read_state, size, mid_string in messages:
        folder = by_fid.get(parent)
        if folder is None:
            continue
        props = mprops.get(message_id, {})
        kind = item_kind(folder["kind"], props.get(PR_MESSAGE_CLASS))
        if kind is None:
            ignored += 1
            continue
        sub, suffix = {"mail": ("mail", "eml"), "contact": ("card", "vcf")}.get(kind, ("cal", "ics"))
        item = {"id": message_id, "folder": folder["key"], "kind": kind, "cn": change,
                "file": "{}/{}.{}".format(sub, message_id, suffix)}
        if kind == "mail":
            item["flags"] = mail_flags(folder, read_state, props, midb.get(message_id))
            item["date"] = next((t for t in (filetime(props.get(tag)) for tag in (
                PR_MESSAGE_DELIVERY_TIME, PR_CLIENT_SUBMIT_TIME, PR_CREATION_TIME, PR_LAST_MODIFICATION_TIME)) if t), int(time.time()))
        target = os.path.join(base, item["file"])
        old = previous.get(message_id)
        if old and old.get("cn") == change and old.get("file") == item["file"] and os.path.isfile(target) \
                and os.path.getsize(target) == old.get("size"):
            item["size"] = old["size"]
        else:
            wanted.append((item, target, mid_string, "D" in item.get("flags", "")))
        items.append(item)

    failed = set()
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
        futures = {pool.submit(fetch, address, maildir, item, mid_string, draft): (item, target)
                   for item, target, mid_string, draft in wanted}
        for future in concurrent.futures.as_completed(futures):
            item, target = futures[future]
            try:
                data = future.result()
                write_file(target, data)
                item["size"] = len(data)
            except (ExportError, OSError, subprocess.SubprocessError) as exc:
                failed.add(item["id"])
                notes.append("{} : élément {} non exporté ({})".format(address, item["id"], exc))
    items = [i for i in items if i["id"] not in failed]
    # Les fichiers d'éléments supprimés depuis le passage précédent ne restent pas dans le paquet.
    kept = {i["file"] for i in items}
    for sub in ("mail", "cal", "card"):
        for name in os.listdir(os.path.join(base, sub)):
            if "{}/{}".format(sub, name) not in kept:
                os.unlink(os.path.join(base, sub, name))

    for fid, name in skipped:
        count = sum(1 for m in messages if m[1] == fid)
        if count:
            notes.append("{} : dossier « {} » non repris ({} élément(s))".format(address, name, count))
    if ignored:
        notes.append("{} : {} élément(s) d'un type non repris (listes de contacts Outlook, par exemple)".format(address, ignored))
    if extras["rules"]:
        notes.append("{} : {} règle(s) de boîte à recréer (webmail, Préférences, Courrier, Filtres)".format(address, extras["rules"]))
    account["shares"], more = read_shares(address, maildir, selected, extras["permissions"], groups or {})
    notes.extend(more)
    if autoreply_enabled(maildir):
        notes.append("{} : réponse d'absence active, à recréer dans le webmail".format(address))
    index = {"address": address,
             "folders": [{k: f[k] for k in ("key", "parent", "kind", "role", "name")} for f in selected],
             "items": items, "failed": sorted(failed)}
    write_file(os.path.join(base, "index.json"), json.dumps(index, ensure_ascii=False).encode("utf-8"))
    counts = {kind: sum(1 for i in items if i["kind"] == kind) for kind in ("mail", "event", "task", "contact")}
    counts.update(failed=len(failed), bytes=sum(i["size"] for i in items))
    return counts, notes


# --------------------------------------------------------------------------- programme

def private_directory(path):
    """Crée le répertoire du paquet, ou refuse celui qu'un autre pourrait modifier : ce script écrit en root, dedans,
    des empreintes de mots de passe et tout le courrier."""
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    except FileNotFoundError:
        raise ExportError("Le dossier parent de {} n'existe pas".format(path))
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022:
        raise ExportError("{} existe et n'est pas un dossier réservé à {} : choisissez-en un autre".format(
            path, "root" if os.geteuid() == 0 else "votre compte"))
    os.chmod(path, 0o700)


def export(args, db):
    data = directory(db, args.domain, args.user)
    only = {u.lower() for u in args.user}
    unknown = only - {a["address"] for a in data["accounts"]}
    if unknown:
        raise ExportError("Compte introuvable : " + ", ".join(sorted(unknown)))
    out = os.path.abspath(args.out)
    if os.path.isdir(out) and os.listdir(out) and read_json(os.path.join(out, "manifest.json")) is None \
            and not os.path.isdir(os.path.join(out, "accounts")):
        raise ExportError("{} n'est pas vide et n'est pas un export précédent".format(out))
    private_directory(out)
    private_directory(os.path.join(out, "accounts"))

    failures = 0
    for number, account in enumerate(data["accounts"], 1):
        if only and account["address"] not in only:
            continue
        maildir = account.pop("maildir")
        account["maildir"] = maildir
        if not maildir or not os.path.isfile(os.path.join(maildir, "exmdb", "exchange.sqlite3")):
            data["notes"].append("{} : boîte introuvable sur ce serveur, compte exporté sans message".format(account["address"]))
            continue
        try:
            counts, notes = export_mailbox(account, out, args.jobs, data["groups"])
        except (OSError, sqlite3.Error) as exc:
            failures += 1
            data["notes"].append("{} : boîte non exportée ({})".format(account["address"], exc))
            warn("{} : boîte non exportée ({})".format(account["address"], exc))
            continue
        failures += counts["failed"]
        data["notes"].extend(notes)
        print("[{}/{}] {} : {} message(s), {} événement(s), {} tâche(s), {} contact(s), {:.1f} Mo".format(
            number, len(data["accounts"]), account["address"], counts["mail"], counts["event"], counts["task"],
            counts["contact"], counts["bytes"] / 2**20), flush=True)

    accounts = [{k: v for k, v in a.items() if k != "maildir"} for a in data["accounts"]]
    for account in accounts:
        account["exported"] = os.path.isfile(os.path.join(out, "accounts", account["address"], "index.json"))
    manifest = {"format": FORMAT, "version": VERSION, "source": socket.getfqdn(),
                "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "domains": data["domains"], "accounts": accounts, "aliases": data["aliases"], "lists": data["lists"], "notes": data["notes"]}
    write_file(os.path.join(out, "manifest.json"), json.dumps(manifest, ensure_ascii=False, indent=1).encode("utf-8"))
    print("\nPaquet prêt : {}".format(out))
    if data["notes"]:
        print("{} remarque(s) à lire, reprises dans le rapport d'import".format(len(data["notes"])))
    return 2 if failures else 0


def utf8_locale():
    """Python 3.6 lancé sous la locale « C » ne sait ni écrire les accents ni transmettre un mot de passe accentué :
    le script se relance sous C.UTF-8, et écrit de toute façon ses messages en UTF-8."""
    if codecs.lookup(sys.getfilesystemencoding()).name == "ascii" and not os.environ.get("SPAMBUNTU_UTF8"):
        os.environ.update(SPAMBUNTU_UTF8="1", LC_ALL="C.UTF-8")
        os.execv(sys.executable, [sys.executable] + sys.argv)
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name)
        if codecs.lookup(stream.encoding or "ascii").name == "ascii":
            setattr(sys, name, io.TextIOWrapper(stream.buffer, "utf-8", "replace", line_buffering=True))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Exporte un serveur grommunio vers un nœud Boîtes de Spambuntu.")
    parser.add_argument("--out", required=True, help="répertoire du paquet (réutilisé aux passages suivants)")
    parser.add_argument("--domain", action="append", default=[], help="limiter à un domaine (répétable)")
    parser.add_argument("--user", action="append", default=[], help="n'exporter que la boîte de ce compte (répétable)")
    parser.add_argument("--jobs", type=int, default=4, choices=range(1, 17), metavar="N", help="conversions en parallèle")
    parser.add_argument("--mysql-config", default=MYSQL_CONFIG)
    args = parser.parse_args(argv)
    os.umask(0o077)
    if os.geteuid() != 0:
        print("Erreur : lancez ce script en root sur le serveur grommunio", file=sys.stderr)
        return 1
    try:
        return export(args, Database(mysql_config(args.mysql_config)))
    except ExportError as exc:
        print("Erreur : {}".format(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    utf8_locale()
    sys.exit(main())
