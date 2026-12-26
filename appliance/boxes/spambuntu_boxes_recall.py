#!/usr/bin/env python3
"""Retrait de messages livrés, à la demande de la passerelle appairée ; remise dans les boîtes.

  spambuntu-boxes-recall run               va chercher les demandes et les traite (unité spambuntu-boxes-watch, chaque minute)
  spambuntu-boxes-recall list              messages retirés (JSON)
  spambuntu-boxes-recall restore < JSON    remet les messages d'un retrait {"id", "actor", "ip"}

Un message n'est jamais détruit : il est copié dans /var/vmail/<domaine>/<utilisateur>/retraits/, hors de portée du logiciel de messagerie, puis ôté
de sa boîte. La sauvegarde le reprend avec les messages. L'état des retraits est dans /etc/spambuntu/retraits/, repris lui aussi.

Une demande ne désigne qu'un repère tiré au hasard par la passerelle (X-Spambuntu-Id) et des destinataires. Avant de toucher à un message, ce programme
vérifie que la passerelle l'a bien remis : le repère doit être SOUS une ligne « Received » écrite par ce nœud pour l'adresse de la passerelle.
Un repère recopié dans un message écrit ici ne compte pas. La passerelle ne peut ni lire une boîte, ni chercher par objet ou expéditeur.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
sys.path[:0] = [str(HERE), *(str(HERE.parent / d) for d in ("admin", "common"))]     # exécuté avec python3 -I
import spambuntu_boxes as boxes  # noqa: E402
import spambuntu_boxes_firewall as firewall  # noqa: E402
import spambuntu_boxes_flow as flow  # noqa: E402
import spambuntu_boxes_holders as holders  # noqa: E402
import spambuntu_boxes_identity as identity  # noqa: E402
import spambuntu_boxes_link as link  # noqa: E402
import spambuntu_boxes_sieve as sieve  # noqa: E402

VMAIL, VMAIL_ID = Path("/var/vmail"), 5000
STATE = Path("/etc/spambuntu/retraits")
ASIDE = "retraits"                                          # dans le dossier du compte, à côté de Maildir
HEADER = "X-Spambuntu-Id"
TOKEN_RE, ID_RE = re.compile(r"[0-9a-f]{32}"), re.compile(r"[0-9a-f]{16}")
GUID_RE, UID_RE = re.compile(r"[0-9a-f]{32}"), re.compile(r"[1-9]\d{0,9}")
# Un message peut encore attendre dans une file (boîte pleine, nœud arrêté) au moment de la demande : on cherche de nouveau pendant un jour.
RETRY = (300, 1800, 7200, 43200, 86400)
GIVE_UP = 2 * 86400                                         # Dovecot en panne : on insiste jusque-là
MAX_HOUR = 200                                              # nouvelles demandes traitées par heure : le reste attend
MAX_FOUND = 50                                              # exemplaires d'un même message dans une boîte
MAX_ACCOUNTS = 5000
LABELS = {"searching": "En cours", "done": "Terminé", "refused": "Refusé", "restored": "Remis", "failed": "Remise incomplète"}


class RecallError(Exception):
    """Opération impossible (message destiné à l'administrateur)."""


# --------------------------------------------------------------------------- état

def load(ident: str) -> dict | None:
    try:
        return json.loads((STATE / f"{ident}.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise RecallError(f"État du retrait {ident} illisible ({type(exc).__name__})") from None


def save(entry: dict) -> None:
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    boxes.write_atomic(STATE / f"{entry['id']}.json", json.dumps(entry, ensure_ascii=False), 0o600)


def entries() -> list:
    out = []
    with contextlib.suppress(FileNotFoundError):
        for path in STATE.glob("*.json"):
            if ID_RE.fullmatch(path.stem):
                with contextlib.suppress(RecallError):
                    out.append(load(path.stem))
    return sorted((e for e in out if isinstance(e, dict)), key=lambda e: -e["first"])


def result(entry: dict) -> dict:
    items = entry["items"]
    return {"id": entry["id"], "state": entry["state"], "found": len(items), "moved": sum(i["moved"] for i in items), "read": sum(i["read"] for i in items)}


# --------------------------------------------------------------------------- demandes de la passerelle

def clean_requests(raw) -> list:
    """Demandes bien formées ; le reste est écarté."""
    out = []
    for item in raw[:200] if isinstance(raw, list) else []:
        if not isinstance(item, dict) or item.get("action") not in ("withdraw", "restore"):
            continue
        ident, token, rcpts, relayed = (item.get(k) for k in ("id", "token", "recipients", "relayed"))
        if (isinstance(ident, str) and ID_RE.fullmatch(ident) and isinstance(token, str) and TOKEN_RE.fullmatch(token) and isinstance(rcpts, list) and len(rcpts) <= 1000
                and isinstance(relayed, int) and not isinstance(relayed, bool) and 0 < relayed < 1 << 40):
            out.append({"id": ident, "action": item["action"], "token": token, "relayed": relayed, "recipients": [r.lower() for r in rcpts if isinstance(r, str) and len(r) <= 320]})
    return out


def accounts_of(cfg: dict, recipients) -> list:
    """Comptes qui ont pu recevoir le message : destinataires sans leur extension, alias développés, puis comptes locaux vers lesquels leur filtre redirige."""
    accounts, aliases = {a["address"] for a in cfg["accounts"]}, {a["address"]: a["targets"] for a in cfg["aliases"]}
    todo, seen, out = list(recipients), set(), []
    while todo and len(out) < MAX_ACCOUNTS:
        local, _, domain = todo.pop(0).partition("@")
        address = f"{local.partition('+')[0]}@{domain}"
        if address in seen:
            continue
        seen.add(address)
        if address in aliases:
            todo += aliases[address]
        elif address in accounts:
            out.append(address)
            script = sieve.read_active(str(home(address)))
            todo += sieve.redirects(script)[:20] if script else []
    return out


def home(address: str) -> Path:
    local, _, domain = address.partition("@")
    if not boxes.LOCAL_RE.fullmatch(local) or not boxes.DOMAIN_RE.fullmatch(domain):
        raise RecallError("Adresse de compte invalide")
    return VMAIL / domain / local


# --------------------------------------------------------------------------- Dovecot

def doveadm(*args, data: bytes | None = None, timeout: int = 120):
    return subprocess.run(["doveadm", *args], input=data, stdin=None if data is not None else subprocess.DEVNULL, capture_output=True, timeout=timeout, check=False, cwd="/")


def find(address: str, token: str, since: int, run=doveadm) -> list:
    """Exemplaires de ce message dans la boîte, tous dossiers compris."""
    day = time.strftime("%Y-%m-%d", time.localtime(since - 86400))
    res = run("-f", "json", "fetch", "-u", address, "uid mailbox-guid mailbox guid date.received.unixtime flags size.physical", "mailbox", "*", "HEADER", HEADER, token, "SAVEDSINCE", day)
    if res.returncode == 67:                                # compte inconnu de Dovecot : supprimé entre-temps
        return []
    try:
        found = json.loads(res.stdout or b"[]")
        if res.returncode or not isinstance(found, list):
            raise ValueError
        out = []
        for m in found[:MAX_FOUND]:
            if not UID_RE.fullmatch(m["uid"]) or not GUID_RE.fullmatch(m["mailbox-guid"]):
                raise ValueError
            out.append({"uid": m["uid"], "box": m["mailbox-guid"], "mailbox": m["mailbox"], "guid": m["guid"], "received": int(m["date.received.unixtime"]), "flags": m["flags"].split(),
                        "size": int(m["size.physical"])})
        return out
    except (ValueError, KeyError, TypeError, AttributeError):
        raise RecallError(f"Dovecot n'a pas pu chercher dans la boîte de {address}") from None


def read(address: str, m: dict, run=doveadm) -> bytes:
    res = run("fetch", "-u", address, "text", "mailbox-guid", m["box"], "uid", m["uid"])
    raw = res.stdout[6:] if res.stdout.startswith(b"text:\n") else b""
    if res.returncode or len(raw) != m["size"]:
        raise RecallError(f"Lecture d'un message de {address} impossible")
    return raw


RECEIVED_RE = re.compile(r"from [^\s()\[\]]+ \([^()\[\]]*\[(?:IPv6:)?([0-9A-Fa-f.:]+)\]\)\s.*?\bwith (E?SMTPS?|LMTP)\b(?!A)", re.S)


def from_gateway(raw: bytes, token: str, gateway) -> bool:
    """Ce message est-il arrivé ici par la passerelle, avec ce repère ? Les en-têtes s'empilent : on lit du plus récent au plus ancien et on n'admet, avant la
    ligne écrite pour la passerelle, que la remise locale (LMTP) et une redirection Sieve (port 25 local, sans authentification)."""
    # Lignes coupées au seul saut de ligne : l'expéditeur choisit les autres caractères, et la longueur de ses en-têtes.
    head = re.split(rb"\r?\n\r?\n", raw, maxsplit=1)[0].decode("latin-1")
    lines, passed = re.sub(r"\r?\n(?=[ \t])", " ", head).split("\n"), False
    for line in lines:
        name, _, value = line.partition(":")
        name, value = name.lower(), value.strip()
        if not passed and name == "received":
            if re.match(r"from \S+\s+by \S+\s+with LMTP\s", value):
                continue
            m = RECEIVED_RE.match(value)
            if m and m[1] in gateway:
                passed = True
            elif not m or m[1] not in ("127.0.0.1", "::1"):
                return False
        elif name == HEADER.lower():
            return passed and value == token
    return False


# --------------------------------------------------------------------------- dossier des messages retirés

@contextlib.contextmanager
def aside(address: str):
    """Descripteur du dossier « retraits » du compte. Ces dossiers appartiennent à « vmail » : root n'y suit aucun lien."""
    opened = []
    try:
        fd = os.open(VMAIL, os.O_RDONLY | os.O_DIRECTORY)
        opened.append(fd)
        local, _, domain = address.partition("@")
        for name in (domain, local):
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            opened.append(fd)
        with contextlib.suppress(FileExistsError):
            os.mkdir(ASIDE, 0o700, dir_fd=fd)
        fd = os.open(ASIDE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        opened.append(fd)
        yield fd
    except OSError as exc:
        raise RecallError(f"Dossier des messages retirés de {address} inaccessible ({exc.strerror})") from None
    finally:
        for fd in reversed(opened):
            os.close(fd)


def put(address: str, name: str, raw: bytes) -> None:
    with aside(address) as folder:
        with contextlib.suppress(FileNotFoundError):        # reste d'un passage interrompu avant l'enregistrement de l'état
            os.unlink(name, dir_fd=folder)
        with os.fdopen(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=folder), "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.fsync(folder)


def get(address: str, item: dict) -> bytes:
    with aside(address) as folder:
        with os.fdopen(os.open(item["file"], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder), "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                raise RecallError("Le message retiré a été remplacé")
            raw = fh.read(item["size"] + 1)
    if hashlib.sha256(raw).hexdigest() != item["sha256"]:
        raise RecallError("Le message retiré a été modifié depuis : il n'est pas remis")
    return raw


# --------------------------------------------------------------------------- retrait

def withdraw(entry: dict, cfg: dict, gateway, now: float, run=doveadm) -> None:
    """Cherche et retire. L'état est enregistré après chaque copie, avant d'ôter l'original : une coupure ne perd rien."""
    trouble = False
    for address in accounts_of(cfg, entry["recipients"]):
        try:
            for m in find(address, entry["token"], entry["relayed"], run):
                item = next((i for i in entry["items"] if i["account"] == address and i["guid"] == m["guid"] and i["mailbox"] == m["mailbox"]), None)
                if item is None:
                    raw = read(address, m, run)
                    if not from_gateway(raw, entry["token"], gateway):
                        entry["foreign"] = entry.get("foreign", 0) + 1
                        continue
                    item = {"account": address, "mailbox": m["mailbox"], "guid": m["guid"], "file": f"{entry['id']}-{len(entry['items'])}.eml", "size": len(raw),
                            "sha256": hashlib.sha256(raw).hexdigest(), "received": m["received"], "flags": m["flags"], "read": "\\Seen" in m["flags"], "at": int(now), "moved": False,
                            "holder": holder_of(address)}
                    put(address, item["file"], raw)
                    entry["items"].append(item)
                    save(entry)
                if run("expunge", "-u", address, "mailbox-guid", m["box"], "uid", m["uid"]).returncode:
                    raise RecallError(f"Dovecot n'a pas pu ôter le message de la boîte de {address}")
                item["moved"] = True
                save(entry)
        except (RecallError, boxes.BoxesError, OSError, subprocess.SubprocessError) as exc:
            trouble = True
            print(f"Retrait {entry['id']} : {exc}", file=sys.stderr)
    entry["trouble"] = trouble


def handle(req: dict, cfg: dict, settings: dict, gateway, now: float, run=doveadm) -> dict:
    entry = load(req["id"])
    if entry and entry["token"] != req["token"]:            # un numéro de demande ne change jamais de message
        return {**entry, "state": "refused"}
    if req["action"] == "restore":
        if entry is None:
            return {"id": req["id"], "state": "failed", "items": []}
        return entry if entry["state"] == "restored" else give_back(entry, {"actor": "passerelle"}, now, run)
    if entry is None:
        entry = {"id": req["id"], "token": req["token"], "recipients": req["recipients"], "relayed": req["relayed"], "first": int(now), "tries": 0, "next": 0, "items": [], "state": "searching"}
        if not settings["recall"]:
            entry["state"] = "refused"
            flow.audit("recall.refused", {"actor": "passerelle"}, id=entry["id"], reason="retraits désactivés")
        elif sum(e["first"] > now - 3600 for e in entries()) >= MAX_HOUR:
            return entry                                    # non enregistrée : reprise à un prochain passage
        save(entry)
    if entry["state"] != "searching" or now < entry["next"]:
        return entry
    before = sum(i["moved"] for i in entry["items"])
    withdraw(entry, cfg, gateway, now, run)
    moved = sum(i["moved"] for i in entry["items"])
    if entry["trouble"] and now - entry["first"] < GIVE_UP:         # une recherche qui a échoué ne compte pas
        entry["next"] = int(now) + RETRY[0]
    elif entry["tries"] < len(RETRY):
        entry["next"] = int(now) + RETRY[entry["tries"]]
        entry["tries"] += 1
    else:
        entry["state"] = "done"
    save(entry)
    if moved > before:
        flow.audit("recall.withdrawn", {"actor": "passerelle"}, id=entry["id"], messages=moved, accounts=sorted({i["account"] for i in entry["items"]})[:20])
    elif entry["state"] == "done" and not moved:
        flow.audit("recall.withdrawn", {"actor": "passerelle"}, id=entry["id"], messages=0, foreign=entry.get("foreign", 0))
    return entry


# --------------------------------------------------------------------------- remise

def folder_name(mailbox: str) -> str:
    """Nom du dossier dans un Maildir++ : « Projets/Été » -> « .Projets.&AMk-t&AOk- » (UTF-7 modifié d'IMAP)."""
    import base64
    if mailbox == "INBOX":
        return ""
    if "\0" in mailbox or "." in mailbox or not mailbox or len(mailbox) > 200 or any(p in ("", "..") for p in mailbox.split("/")):
        return ""                                           # nom qu'un Maildir ne sait pas porter : le message revient dans la boîte de réception

    def pack(m):
        return "&" + base64.b64encode(m[0].encode("utf-16-be")).decode().rstrip("=").replace("/", ",") + "-"
    return "." + re.sub(r"[^\x20-\x7e]+", pack, mailbox.replace("&", "&-")).replace("/", ".")


def own(path) -> None:
    os.chown(path, VMAIL_ID, VMAIL_ID, follow_symlinks=False)


def put_back(address: str, entry: dict, items: list, run=doveadm) -> None:
    """Remet des messages dans leurs dossiers, avec leur date et leurs marques : Dovecot les importe depuis un Maildir temporaire. Il est préparé dans un
    dossier de root, pas dans celui du compte : « vmail » pourrait y glisser un lien pendant que root écrit. Il ne lui est donné qu'une fois complet."""
    base = Path(tempfile.mkdtemp(prefix="remise-", dir=boxes.STATE_DIR))
    letters = {"\\Draft": "D", "\\Flagged": "F", "\\Answered": "R", "\\Seen": "S", "\\Deleted": "T"}
    try:
        for n, item in enumerate(items):
            raw, folder = get(address, item), base / folder_name(item["mailbox"])
            for path in (base, folder):
                for sub in ("cur", "new", "tmp"):
                    (path / sub).mkdir(parents=True, exist_ok=True)
            flags = "".join(sorted(letters[x] for x in item["flags"] if x in letters and x != "\\Deleted"))
            target = folder / "cur" / f"{item['received']}.{entry['id']}{n}.spambuntu:2,{flags}"
            target.write_bytes(raw)
            os.utime(target, (item["received"], item["received"]))
        for root, _, files in os.walk(base, topdown=False):         # « base » en dernier : fermé à « vmail » jusque-là
            for path in (*(os.path.join(root, x) for x in files), root):
                own(path)
        res = run("import", "-u", address, f"maildir:{base}", "", "ALL")
        back = find(address, entry["token"], entry["relayed"], run) if not res.returncode else []
        if len(back) < len(items):
            raise RecallError(f"Dovecot n'a pas repris le message dans la boîte de {address}")
    finally:
        shutil.rmtree(base, ignore_errors=True)


def holder_of(address: str) -> str:
    """Titulaire de l'adresse d'après le registre installé ; vide s'il n'existe pas encore."""
    return ((holders.load() or {}).get(address) or {}).get("id", "")


def since(address: str) -> int:
    """Depuis quand le titulaire actuel a l'adresse (message retiré avant que le registre n'existe)."""
    return ((holders.load() or {}).get(address) or {}).get("since", 0)


def give_back(entry: dict, payload: dict, now: float, run=doveadm) -> dict:
    """Remet tout ce que ce retrait a déplacé. La copie n'est supprimée qu'une fois le message revenu dans la boîte."""
    errors, count = [], 0
    for address in dict.fromkeys(i["account"] for i in entry["items"]):
        items = [i for i in entry["items"] if i["account"] == address and i["moved"] and not i.get("restored")]
        if not items:
            continue
        try:
            if any(i["holder"] != holder_of(address) if i.get("holder") else since(address) > i.get("at", 0) for i in items):
                raise RecallError(f"{address} a changé de titulaire depuis le retrait : le message de l'ancien n'est pas remis au nouveau")
            put_back(address, entry, items, run)
        except (RecallError, boxes.BoxesError, OSError, subprocess.SubprocessError) as exc:
            errors.append(str(exc))
            continue
        for item in items:
            item["restored"], count = int(now), count + 1
        save(entry)
        with contextlib.suppress(RecallError, OSError), aside(address) as folder:
            for item in items:
                os.unlink(item["file"], dir_fd=folder)
    entry["state"], entry["error"] = "failed" if errors else "restored", "; ".join(errors)[:300]
    save(entry)
    flow.audit("recall.restored", payload, id=entry["id"], messages=count, failed=len(errors))
    return entry


# --------------------------------------------------------------------------- liaison

def poll(now: float | None = None, run=doveadm) -> dict:
    """Un échange avec la passerelle : ce qu'elle demande, ce qui a été fait."""
    now, paired = now or time.time(), link.read_link()
    if paired is None:
        return {"ok": True, "message": "Ce nœud n'est pas appairé"}
    client, cfg, settings = link.client_of(paired), identity.load_effective(cfg=boxes.load_config()), flow.load()
    recent = [result(e) for e in entries() if e["state"] == "restored" and max((i.get("restored", 0) for i in e["items"]), default=0) > now - 2 * 86400][:50]
    code, answer = client.call("POST", "/v1/recalls", {"results": recent})
    if code == 404:
        return {"ok": True, "message": "La passerelle ne connaît pas encore cette fonction"}
    if code != 200:
        raise link.LinkError(link.said(answer, code))
    done, requests = [], clean_requests(answer.get("requests"))
    gateway = firewall.gateway_addresses(paired["gateway"]) if requests else []
    for req in requests:
        done.append(result(handle(req, cfg, settings, gateway, now, run)))
    if done:
        code, answer = client.call("POST", "/v1/recalls", {"results": (done + [r for r in recent if r["id"] not in {d["id"] for d in done}])[:100]})
        if code != 200:
            raise link.LinkError(link.said(answer, code))
    return {"ok": True, "message": f"{len(done)} demande(s) en cours"}


def listing(limit: int = 200) -> dict:
    out = []
    for e in entries()[:limit]:
        items = [{k: i[k] for k in ("account", "mailbox", "size", "received", "read", "moved")} | {"restored": i.get("restored", 0)} for i in e["items"]]
        out.append({**result(e), "label": LABELS.get(e["state"], e["state"]), "first": e["first"], "relayed": e["relayed"], "recipients": e["recipients"][:20], "items": items[:50],
                    "error": e.get("error", ""), "restorable": any(i["moved"] and not i["restored"] for i in items)})
    return {"ok": True, "recalls": out}


def restore(payload: dict, now: float | None = None, run=doveadm) -> dict:
    ident = payload.get("id")
    entry = load(ident) if isinstance(ident, str) and ID_RE.fullmatch(ident) else None
    if entry is None or not any(i["moved"] and not i.get("restored") for i in entry["items"]):
        raise RecallError("Il n'y a rien à remettre pour ce retrait")
    entry = give_back(entry, payload, now or time.time(), run)
    if entry["state"] == "failed":
        raise RecallError(f"Remise incomplète : {entry['error']}")
    return {"ok": True, "message": f"{sum(1 for i in entry['items'] if i.get('restored'))} message(s) remis dans leur dossier"}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-boxes-recall", description=__doc__.split("\n\n")[0])
    ap.add_argument("cmd", choices=("run", "list", "restore"))
    cmd = ap.parse_args(argv).cmd
    try:
        if os.geteuid() != 0:
            raise RecallError("Cette commande doit être exécutée en root")
        import fcntl

        import spambuntu_audit as auditlog
        payload = auditlog.read_stdin() if cmd == "restore" else {}
        STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
        with open(boxes.STATE_DIR / "recall.lock", "a", encoding="ascii") as lock:
            if cmd != "list":
                fcntl.flock(lock, fcntl.LOCK_EX)
            answer = listing() if cmd == "list" else poll() if cmd == "run" else restore(payload)
    except Exception as exc:                                # noqa: BLE001 - la console attend toujours une réponse lisible
        known = isinstance(exc, (RecallError, link.LinkError, flow.FlowError, boxes.BoxesError, auditlog.AuditError))
        answer = {"ok": False, "error": str(exc) if known else f"Erreur inattendue ({type(exc).__name__})"}
    print(json.dumps(answer, ensure_ascii=False))
    return 0 if answer["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
