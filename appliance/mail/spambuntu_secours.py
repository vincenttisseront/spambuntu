#!/usr/bin/env python3
"""Passerelle de secours : une seconde passerelle (second MX) qui filtre comme la principale et garde le courrier quand un serveur ne répond plus.

  spambuntu-secours list                état de la liaison, des deux côtés (JSON)
  spambuntu-secours messages            principale : derniers messages vus et retenus par la passerelle de secours
  spambuntu-secours dns                 principale : enregistrements MX publiés, comparés à ce qui est attendu
  spambuntu-secours code < JSON         principale : code d'appairage {"address": "", "keep_days": 14, "actor", "ip"}
  spambuntu-secours options < JSON      principale : {"keep_days"}
  spambuntu-secours readdress < JSON    principale : adopte la nouvelle adresse de la passerelle de secours {"address"}
  spambuntu-secours revoke < JSON       principale : rompt l'appairage
  spambuntu-secours join < JSON         secours : appairage {"gateway", "code"} ; ou --gateway HÔTE --code CODE
  spambuntu-secours leave < JSON        secours : cesse d'en être une {"keep": garder les réglages recopiés, "force"}
  spambuntu-secours tick                root, chaque minute : publie les réglages (principale) ; surveille, recopie, annonce (secours)
  spambuntu-secours init                root : crée l'autorité interne si elle n'existe pas

Sens unique. La passerelle de secours appelle la principale (port 8447, TLS mutuel) et recopie ses réglages ; elle ne lui transmet que son état.
La principale ne l'appelle jamais, ne lui fait confiance pour rien et ne reçoit pas de courrier d'elle : le courrier sain part directement vers les
serveurs de messagerie. Un message n'est donc accepté que par une seule des deux, et livré par elle.

Jamais une porte plus faible que la principale :
  - mêmes domaines, mêmes règles, mêmes listes ; un réglage changé sur place est remis à la minute suivante ;
  - aucun réseau de confiance : elle ne relaie que vers les domaines de la principale, pour personne d'autre ;
  - une adresse privée n'y est pas tenue pour interne, et un récolteur d'adresses y est bloqué comme sur la principale ;
  - un serveur de messagerie qui refuse cette machine fait différer le courrier, jamais le refuser pour de bon ;
  - un destinataire inconnu est refusé d'après les mêmes listes. Quand le serveur de messagerie est injoignable, seules les adresses déjà
    vérifiées par la principale sont acceptées ; les autres sont différées, jamais acceptées à l'aveugle.

Ce que le service du port 8447 (compte « spambuntu-secours », sans privilège) transmet est chiffré pour la passerelle de secours et signé par root :
il ne peut ni lire les secrets, ni modifier un réglage, ni taire longtemps un changement (« pulse », signé chaque minute).
"""
from __future__ import annotations

import argparse
import base64
import concurrent.futures
import contextlib
import fnmatch
import hashlib
import json
import os
import re
import smtplib
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
sys.path[:0] = [str(HERE), *(str(HERE.parent / d) for d in ("config", "common", "sandbox", "admin", "ai", "boxes"))]     # exécuté avec python3 -I
import spambuntu_mail as mailcfg  # noqa: E402
import spambuntu_nodes as nodes  # noqa: E402

ETC = Path("/etc/spambuntu-secours")                        # root écrit ; le service ne lit que state.json et pki/
STATE_DIR = Path("/var/lib/spambuntu/secours-etat")         # root : réglages publiés ou reçus, état du relais
SPOOL = Path("/var/lib/spambuntu/secours")                  # le service écrit ; root lit, sans rien croire
ACCOUNT = "spambuntu-secours"
SERVER_NAME = "principale.secours.spambuntu.internal"
PORT = 8447
CODE_TTL = 900
SILENT = 15 * 60                                            # elle donne signe de vie chaque minute
MAX_BLOB = 64 * 1024 * 1024
MAX_ADDRESSES = 500_000
KEEP_DAYS = (5, 30)                                         # durée de conservation dans la file ; Postfix garde 5 jours par défaut
RETRY_MAX = 15                                              # minutes : le courrier gardé repart vite quand le serveur revient
REFRESH = 600                                               # destinataires republiés au plus tard toutes les dix minutes
RECENT_EVERY = 300                                          # derniers messages transmis à la principale
MAX_RECENT = 100
FAILS = 2                                                   # essais manqués de suite avant de considérer que la principale ne répond plus
LATE = 30 * 60
HEX64 = re.compile(r"[0-9a-f]{64}")
POSTFIX = str(mailcfg.POSTFIX_DIR)
KNOWN, NODE, SEEN, CLOSED, STRIP, REFUSED = (f"{POSTFIX}/{n}" for n in ("secours_known", "secours_nodes", "secours_seen", "secours_closed.regexp", "secours_address.regexp", "secours_refused.regexp"))
VALID = "secours_valid"                                     # classe de restrictions : destinataire reconnu, l'essai ne compte pas comme une récolte d'adresses
RECHECK = 300                                               # un serveur qui répond est réinterrogé toutes les cinq minutes : accepte-t-il notre courrier ?
HEAD = "# Géré par Spambuntu : ne pas modifier\n"
UNITS = {"postfix.service": "Transport du courrier (Postfix)", "rspamd.service": "Analyse du courrier (Rspamd)", "redis-server.service": "Mémoire des moteurs (Redis)",
         "spambuntu-webui.service": "Console"}

# Ce qui est recopié. Chaque section est ici ou dans LOCAL (tests/test_secours.py) : un oubli ferait de la passerelle de secours une porte plus faible.
# {section: champs propres à chaque machine, jamais recopiés}
SHARED = {
    "alerts": (), "antivirus": (), "attachments": (), "banners": (), "groups": (), "links": (), "quarantine": (), "reputation": (), "sandbox": (), "threats": (),
    "auth": ("gateway_addresses", "report_in", "report_address", "report_retention_days", "report_out", "report_out_from", "report_out_org"),
    "smtp": ("relay", "relay_password", "banner"),
    "tls": ("cert", "key", "cert_targets"),
    "portal": ("enabled", "public_url", "port", "pages", "request_link", "session_minutes", "generation"),       # seulement les droits sur les listes personnelles
}
LOCAL = {
    "backup": "chaque machine se sauvegarde elle-même", "siem": "export propre à chaque machine", "digest": "le résumé renvoie au portail de la machine qui retient le message",
    "directory": "la liste qui en résulte est transmise, pas le mot de passe de l'annuaire", "dkim": "elle n'envoie pas de courrier sortant", "reports": "les signalements viennent des utilisateurs, par la principale",
    "archive": "chaque machine a ses clés et sa place : l'archivage s'active sur chacune", "recall": "les nœuds Boîtes ne prennent leurs demandes de retrait que de la principale",
    "nodes": "les nœuds Boîtes s'appairent avec la principale", "secours": "la liaison elle-même",
}
MAIL_LOCAL = ("hostname", "trusted_networks", "digest_enabled", "digest_from", "digest_base_url", "digest_release_max_score")


class SecoursError(Exception):
    """Demande refusée (message destiné à l'administrateur)."""


# --------------------------------------------------------------------------- état

def _match(pattern, value) -> str:
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise ValueError
    return value


def clean_state(raw) -> dict:
    """STATE relu en entier. Une configuration abîmée ne passe jamais pour « pas de liaison » : la passerelle de secours perdrait ses contrôles."""
    try:
        role = _match(r"|principal|secours", raw.get("role", ""))
        state = {"role": role, "used": bool(raw.get("used")), "error": str(raw.get("error", ""))[:300],
                 "keep_days": min(max(int(raw.get("keep_days", 14)), KEEP_DAYS[0]), KEEP_DAYS[1]), "grant": None, "peer": None, "primary": None}
        if raw.get("grant"):
            g = raw["grant"]
            state["grant"] = {"hash": _match(HEX64, g["hash"]), "created": int(g["created"]), "expires": int(g["expires"]),
                              "address": nodes.clean_address(g["address"]) if g["address"] else ""}
        if role == "principal":
            p = raw["peer"]
            state["peer"] = {"fingerprint": _match(HEX64, p["fingerprint"]), "cert": _match(r"[A-Za-z0-9+/=\s-]{100,8000}", p["cert"]), "name": nodes.clean_name(p["name"]),
                             "address": nodes.clean_address(p["address"]), "created": int(p["created"])}
        if role == "secours":
            p = raw["primary"]
            state["primary"] = {"host": clean_host(p["host"]), "port": int(p["port"]), "paired_at": int(p["paired_at"])}
        return state
    except (KeyError, TypeError, ValueError, AttributeError, nodes.NodesError, SecoursError):
        raise SecoursError(f"État de la passerelle de secours illisible ({ETC / 'state.json'})") from None


def load_state() -> dict:
    try:
        raw = json.loads((ETC / "state.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        raw = {}
    except (OSError, ValueError):
        raise SecoursError(f"État de la passerelle de secours illisible ({ETC / 'state.json'})") from None
    return clean_state(raw)


def _group(path: Path, group: str = ACCOUNT) -> None:
    with contextlib.suppress(OSError, KeyError, ImportError):
        import grp
        os.chown(path, 0, grp.getgrnam(group).gr_gid)


def write_state(state: dict) -> None:
    state = clean_state(state)
    ETC.mkdir(mode=0o755, parents=True, exist_ok=True)
    mailcfg.write_atomic(ETC / "state.json", json.dumps(state, indent=1, ensure_ascii=False) + "\n", 0o640)
    _group(ETC / "state.json")
    # Pour la console, qui n'a rien à lire d'autre : quel rôle, et avec qui.
    peer = (state["peer"] or {}).get("name") or (state["primary"] or {}).get("host") or ""
    mailcfg.write_atomic(ETC / "role.json", json.dumps({"role": state["role"], "peer": peer}), 0o644)
    share_address(state)


def share_address(state: dict) -> None:
    """Les nœuds Boîtes appairés à la principale ouvrent leur port 25 à la passerelle de secours : ils apprennent son adresse à leur annonce suivante."""
    path, address = nodes.ETC / "secours.json", (state["peer"] or {}).get("address", "")
    if address and nodes.ETC.is_dir():
        mailcfg.write_atomic(path, json.dumps({"address": address}), 0o640)
        _group(path, nodes.ACCOUNT)
    else:
        with contextlib.suppress(OSError):
            path.unlink()


def link_info() -> dict:
    """{"role", "peer"}, lisible par la console."""
    data = mailcfg.read_json(ETC / "role.json", {})
    data = data if isinstance(data, dict) else {}
    return {"role": data.get("role") if data.get("role") in ("principal", "secours") else "", "peer": str(data.get("peer", ""))[:253]}


def role() -> str:
    return link_info()["role"]


def rspamd_options() -> str:
    """Complément de « options.inc » sur une passerelle de secours (écrit par la section « reputation »). Rspamd tient d'origine toute adresse privée
    (10.0.0.0/8…) pour interne et lui épargne l'essentiel de ses contrôles : ici, seule la machine elle-même est interne."""
    return 'local_addrs = ["127.0.0.0/8", "::1"];\n' if role() == "secours" else ""


def locked(section: str, fields) -> bool:
    """Ces réglages viennent-ils de la principale ? `fields` : noms donnés par kit.changed_fields (« relay.host », « rules : modifié x »)."""
    if role() != "secours" or section != "mail" and section not in SHARED and section not in ("ai", "directory"):
        return False
    own = MAIL_LOCAL if section == "mail" else SHARED.get(section, ())
    return any(re.split(r"[. :]", f, maxsplit=1)[0] not in own or f.startswith("trusted_networks") for f in fields)


def clean_host(value) -> str:
    text = str(value or "").strip().lower()
    try:
        return nodes.clean_address(text)
    except nodes.NodesError:
        pass
    if len(text) > 253 or not mailcfg.HOSTNAME_RE.fullmatch(text) or text.rsplit(".", 1)[-1].isdigit() or text == "localhost":
        raise SecoursError(f"Passerelle principale invalide : « {text[:60]} » (nom ou adresse IPv4)")
    return text


def keep_days(value) -> int:
    try:
        days = int(str(value).strip())
    except ValueError:
        days = 0
    if not KEEP_DAYS[0] <= days <= KEEP_DAYS[1]:
        raise SecoursError(f"Conservation du courrier : entre {KEEP_DAYS[0]} et {KEEP_DAYS[1]} jours")
    return days


def digest(value) -> str:
    """Empreinte d'un code, ou d'un contenu JSON."""
    data = value if isinstance(value, str) else json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(b"spambuntu-secours|" + data.encode("utf-8", "replace")).hexdigest()


def spool_names(prefix: str) -> list:
    return nodes.spool_names(prefix, SPOOL)


def spool_drop(*names: str) -> None:
    for name in names:
        with contextlib.suppress(OSError):
            (SPOOL / name).unlink()


def spool_dict(name: str, limit: int = 1 << 20) -> dict:
    data = nodes.spool_read(name, limit, SPOOL)
    return data if isinstance(data, dict) else {}


def live() -> dict:
    data = mailcfg.read_json(STATE_DIR / "live.json", {})
    return data if isinstance(data, dict) else {}


def _store(name: str, data) -> None:
    mailcfg.write_atomic(STATE_DIR / name, json.dumps(data, ensure_ascii=False), 0o600)


def audit(event: str, payload: dict | None, **detail) -> None:
    import spambuntu_audit as auditlog
    payload = payload or {}
    with contextlib.suppress(auditlog.AuditError, OSError):
        auditlog.Audit().append(event, str(payload.get("actor") or "systeme"), str(payload.get("ip") or ""), detail)


def hostname(mail: dict) -> str:
    return mail["hostname"] or socket.gethostname().lower()


# --------------------------------------------------------------------------- contenu recopié

def shared_config() -> dict:
    """Réglages communs, lus sur cette machine. Sert aux deux : ce que la principale envoie, et ce que la passerelle de secours compare chez elle."""
    import spambuntu_ai as aicfg
    import spambuntu_config as config
    import spambuntu_users as users
    mail = mailcfg.load_config()
    out = {"mail": {k: v for k, v in mail.items() if k not in MAIL_LOCAL}, "sections": {}}
    for name, own in SHARED.items():
        cfg = config.load(name, secrets_dir=config.SECRETS_DIR)
        out["sections"][name] = {k: v for k, v in cfg.items() if k not in own}
    try:
        ai = aicfg.load_config(aicfg.CONF_PATH)
        ca = Path(ai["ca_file"]).read_text(encoding="ascii") if ai["ca_file"] else ""
        out["ai"] = {"config": {**ai, "ca_file": str(aicfg.CA_PATH) if ca else ""}, "token": aicfg.read_token(aicfg.TOKEN_PATH), "ca": ca}
    except (aicfg.AIError, OSError, ValueError) as exc:
        raise SecoursError(f"Réglages de l'analyse IA illisibles ({type(exc).__name__})") from None
    try:
        out["lists"] = users.read_lists()
    except users.UserError as exc:
        raise SecoursError(str(exc)) from None
    import spambuntu_directory as directory
    import spambuntu_ldap as ldapdir
    found = mailcfg.read_json(directory.LDAP_PATH, {}) or {}
    out["directory"] = {**ldapdir.merge({"users": found.get("users") or {}, "groups": found.get("groups") or {}}, []), "synced_at": 0}
    return out


def loopback_domains(mail: dict, smtp: dict) -> list:
    """Domaines livrés à un serveur que la passerelle de secours ne pourrait pas joindre : « 127.0.0.1 » y désignerait elle-même."""
    import spambuntu_config as config
    servers = config.get("smtp").servers_of
    return [d["name"] for d in mail["domains"] if any(s.rsplit(":", 1)[0] == "localhost" or s.startswith("127.") for s in servers(d, smtp))]


def bundle(state: dict) -> dict:
    """Principale : tout ce que la passerelle de secours doit appliquer."""
    import spambuntu_config as config
    content, mail = shared_config(), mailcfg.load_config()
    links, smtp, conf = config.get("links"), config.get("smtp"), content["sections"]
    conf["smtp"]["recipient_check"] = smtp.recipient_mode(conf["smtp"], mail)
    conf["links"]["portal_url"] = links.effective_portal(conf["links"], {"portal": config.load("portal")})
    return {"v": 1, **content, "links_key": links.link_key(), "keep_days": state["keep_days"]}


def verified(domains, run=mailcfg._run) -> list:
    """Adresses que le serveur de messagerie a déjà confirmées à Postfix (reject_unverified_recipient). Lues dans une copie : le service
    « verify » garde sa base verrouillée."""
    found, wanted = set(), set(domains)
    kind, _, path = run(["postconf", "-xh", "address_verify_map"]).stdout.strip().partition(":")
    source = next((p for p in (Path(path + ".db"), Path(path + ".lmdb"), Path(path)) if path and p.is_file()), None)
    if kind not in ("btree", "hash", "lmdb") or source is None:
        return []
    with tempfile.TemporaryDirectory() as tmp:
        with contextlib.suppress(OSError):
            data = source.read_bytes()
            (Path(tmp) / ("copie" + source.suffix)).write_bytes(data)
            for line in run(["postmap", "-s", f"{kind}:{tmp}/copie"]).stdout.splitlines():
                address, _, value = line.partition("\t")
                address = address.strip().lower()
                if value.startswith("0:") and address.rpartition("@")[2] in wanted:         # 0 : livrable
                    found.add(address)
    return sorted(clean_addresses(found, wanted))


def clean_addresses(value, domains) -> list:
    import spambuntu_ldap as ldapdir
    wanted = set(domains)
    return sorted({a for a in list(value)[:MAX_ADDRESSES] if isinstance(a, str) and len(a) <= 320 and ldapdir.ADDRESS_RE.fullmatch(a) and a.rsplit("@", 1)[1] in wanted})


def recipients(now: float, run=mailcfg._run) -> dict:
    """Principale : adresses valides, et domaines dont la liste suffit à refuser ("closed" : heure jusqu'à laquelle elle fait foi, 0 : sans limite)."""
    import spambuntu_config as config
    import spambuntu_ldap as ldapdir
    mail, smtp = mailcfg.load_config(), config.load("smtp")
    names, mode = [d["name"] for d in mail["domains"]], config.get("smtp").recipient_mode(smtp, mail)
    out = {"known": [], "node": [], "seen": [], "closed": {}}
    if mode in ("directory", "both"):
        directory = config.load("directory")
        data = ldapdir.merge(ldapdir.load_source() if directory["enabled"] else None, directory["recipients"])
        table = ldapdir.recipient_tables(names, data)[1]
        out["known"] = [line.split(" ", 1)[0] for line in table.splitlines() if not line.startswith("#")]
        if mode == "directory":
            out["closed"] = {a.rsplit("@", 1)[1]: 0 for a in out["known"]}
    if mode in ("server", "both"):
        out["seen"] = verified(names, run)
    for node in nodes.load_state()["nodes"]:
        served = nodes.served(node, mail)
        addresses, fresh = nodes.recipients_of(node, served, now)
        out["node"] += addresses
        confirmed = nodes._int(nodes.spool_dict(f"confirm-{node['id']}.json").get("at"))
        for name in {a.rsplit("@", 1)[1] for a in addresses} if fresh else ():
            out["closed"][name] = confirmed + nodes.STALE
    # La liste d'un nœud l'emporte sur ce que Postfix a vérifié autrefois : un compte supprimé depuis serait accepté pendant une panne, puis renvoyé.
    out["seen"] = [a for a in out["seen"] if a.rsplit("@", 1)[1] not in out["closed"]]
    return out


def inputs() -> list:
    """Date des listes dont dépendent les destinataires : un compte créé est transmis à la minute suivante, pas dix minutes plus tard."""
    import spambuntu_config as config
    import spambuntu_ldap as ldapdir
    out = []
    for path in (ldapdir.STATE_DIR / "source.json", config.CONF_DIR / "directory.json", *(nodes.SPOOL / n for n in nodes.spool_names("recipients"))):
        with contextlib.suppress(OSError):
            out.append([path.name, os.lstat(path).st_mtime_ns])
    return out


# --------------------------------------------------------------------------- transport : chiffré pour le destinataire, signé par root

def _crypto():
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature, InvalidTag
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from types import SimpleNamespace
    return SimpleNamespace(x509=x509, bad=(InvalidSignature, InvalidTag), hashes=hashes, ser=serialization, ec=ec, ed=ed25519, aes=AESGCM, hkdf=HKDF)


def _key(c, shared: bytes, kind: str) -> bytes:
    return c.hkdf(algorithm=c.hashes.SHA256(), length=32, salt=None, info=b"spambuntu-secours|" + kind.encode()).derive(shared)


def seal(kind: str, content: dict, peer: dict, signer: Path, now: float) -> dict:
    c = _crypto()
    data = json.dumps(content, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ephemeral = c.ec.generate_private_key(c.ec.SECP256R1())
    target = c.x509.load_pem_x509_certificate(peer["cert"].encode("ascii")).public_key()
    head = json.dumps({"kind": kind, "at": int(now), "digest": digest(content), "to": peer["fingerprint"]}, sort_keys=True)
    public = ephemeral.public_key().public_bytes(c.ser.Encoding.X962, c.ser.PublicFormat.UncompressedPoint)
    nonce = os.urandom(12)
    body = public + nonce + c.aes(_key(c, ephemeral.exchange(c.ec.ECDH(), target), kind)).encrypt(nonce, zlib.compress(data, 6), head.encode())
    key = c.ser.load_pem_private_key(signer.read_bytes(), None)
    return {"head": head, "body": base64.b64encode(body).decode(), "signature": base64.b64encode(key.sign(head.encode() + b"\n" + body)).decode()}


def unseal(kind: str, sealed: dict, link: Path, after: float) -> tuple:
    """(contenu, heure). Refuse ce que root n'a pas signé sur la principale, ce qui est destiné à une autre machine, ou plus ancien que `after`."""
    import spambuntu_sandbox_pki as pki
    c = _crypto()
    try:
        head, body, signature = sealed["head"], base64.b64decode(sealed["body"], validate=True), base64.b64decode(sealed["signature"], validate=True)
        c.ed.Ed25519PublicKey.from_public_bytes(bytes.fromhex((link / "signer.pub").read_text(encoding="ascii").strip())).verify(signature, head.encode() + b"\n" + body)
        info = json.loads(head)
        if info["kind"] != kind or info["to"] != pki.fingerprint((link / "node.crt").read_bytes()) or int(info["at"]) < after:
            raise ValueError
        private = c.ser.load_pem_private_key((link / "node.key").read_bytes(), None)
        shared = private.exchange(c.ec.ECDH(), c.ec.EllipticCurvePublicKey.from_encoded_point(c.ec.SECP256R1(), body[:65]))
        unpack = zlib.decompressobj()
        data = unpack.decompress(c.aes(_key(c, shared, kind)).decrypt(body[65:77], body[77:], head.encode()), MAX_BLOB)
        content = json.loads(data) if unpack.eof else None
        if not isinstance(content, dict) or digest(content) != info["digest"]:
            raise ValueError
        return content, int(info["at"])
    except (KeyError, TypeError, ValueError, AttributeError, OSError, RecursionError, zlib.error, pki.PkiError, *c.bad):
        raise SecoursError("Réglages reçus refusés : ils ne portent pas la signature de la passerelle principale") from None


# --------------------------------------------------------------------------- principale

def init() -> None:
    import spambuntu_sandbox_pki as pki
    ETC.mkdir(mode=0o755, parents=True, exist_ok=True)
    os.chmod(ETC, 0o755)                                        # l'unité systemd restreint les nouveaux répertoires (UMask)
    directory = ETC / "pki"
    try:
        pki.init(directory, ACCOUNT, SERVER_NAME, "Secours Spambuntu")
    except (pki.PkiError, OSError) as exc:
        raise SecoursError(f"Autorité interne impossible à créer : {exc}") from None
    key, public = directory / "signer.key", directory / "signer.pub"
    if not key.is_file() or not public.is_file():
        c = _crypto()
        private = c.ed.Ed25519PrivateKey.generate()
        mailcfg.write_atomic(key, private.private_bytes(c.ser.Encoding.PEM, c.ser.PrivateFormat.PKCS8, c.ser.NoEncryption()).decode(), 0o600)     # root seul
        mailcfg.write_atomic(public, private.public_key().public_bytes(c.ser.Encoding.Raw, c.ser.PublicFormat.Raw).hex() + "\n", 0o644)


def new_code(payload: dict, now: float | None = None) -> dict:
    import spambuntu_config as config
    import spambuntu_sandbox_pki as pki
    now, state = int(now or time.time()), load_state()
    if state["role"] == "secours":
        raise SecoursError("Cette passerelle est déjà une passerelle de secours : le code se crée sur la principale")
    mail = mailcfg.load_config()
    if not mail["domains"]:
        raise SecoursError("Déclarez d'abord vos domaines dans la page Messagerie : la passerelle de secours les reprendra")
    lost = loopback_domains(mail, config.load("smtp"))
    if lost:
        raise SecoursError(f"Le serveur de {', '.join(lost[:5])} est indiqué par une adresse locale (127.0.0.1) : donnez, page Messagerie, une adresse que les deux passerelles peuvent joindre")
    address = nodes.clean_address(payload["address"]) if payload.get("address") else ""
    days = keep_days(payload.get("keep_days", state["keep_days"]))
    init()
    code, secret = pki.new_code(pki.fingerprint((ETC / "pki" / "ca.crt").read_bytes()))
    state.update(grant={"hash": digest(secret), "created": now, "expires": now + CODE_TTL, "address": address}, keep_days=days, error="")
    write_state(state)
    audit("secours.code", payload, address=address, keep_days=days)
    return {"ok": True, "code": code, "expires": now + CODE_TTL, "address": address}


def accept_join(state: dict, name: str, now: float) -> dict:
    """Demande reçue par le service -> nouvelle passerelle de secours. Le code a été vérifié par le service, sa validité l'est de nouveau ici."""
    import spambuntu_sandbox_pki as pki
    data, grant = spool_dict(name), state["grant"]
    if not grant or data.get("grant") != grant["hash"]:
        raise SecoursError("aucun code en attente ne correspond")
    at = nodes._int(data.get("at"))
    if not grant["created"] - 5 <= at <= grant["expires"] or not at - 5 <= now < grant["expires"] + 600:
        raise SecoursError("le code avait expiré")
    address = nodes.clean_address(data.get("address"))
    if grant["address"] and address != grant["address"]:
        raise SecoursError(f"demande venue de {address} au lieu de {grant['address']}")
    cert = data.get("cert")
    try:
        mark = pki.fingerprint(cert.encode("ascii"))
    except (AttributeError, UnicodeEncodeError, pki.PkiError):
        raise SecoursError("certificat inattendu") from None
    return {"fingerprint": mark, "cert": cert, "name": nodes.clean_name(data.get("name")), "address": address, "created": int(now)}


def tick_principal(now: float, run=mailcfg._run) -> str:
    """Prend en compte les annonces, puis publie réglages et destinataires s'ils ont changé."""
    done = []
    for name in spool_names("leave"):
        state = load_state()
        if state["peer"] and name == f"leave-{state['peer']['fingerprint'][:32]}.json":
            peer = state["peer"]
            state.update(role="", peer=None, error=f"{peer['name']} n'est plus une passerelle de secours, à la demande de son administrateur : retirez son enregistrement MX s'il est encore publié.")
            write_state(state)
            unpublish()
            audit("secours.left", None, name=peer["name"], address=peer["address"])
            done.append("Appairage rompu par la passerelle de secours")
        spool_drop(name)
    for name in spool_names("join"):
        state = load_state()
        try:
            peer = accept_join(state, name, now)
            state.update(role="principal", used=True, peer=peer, grant=None, error="")
            write_state(state)
            unpublish()
            audit("secours.paired", None, name=peer["name"], address=peer["address"])
            done.append(f"{peer['name']} ({peer['address']}) appairée")
        except (SecoursError, nodes.NodesError) as exc:
            state = load_state()
            state.update(grant=None, error=f"Dernier appairage refusé : {exc}")
            write_state(state)
            audit("secours.refused", None, reason=str(exc))
            done.append(state["error"])
        spool_drop(name)
    state = load_state()
    if state["role"] == "principal" and publish(state, now, run):
        done.append("Réglages publiés")
    return " ; ".join(done)


def unpublish() -> None:
    for name in ("config.json", "recipients.json", "pulse.json", "published.json"):
        with contextlib.suppress(OSError):
            (STATE_DIR / name).unlink()
    spool_drop("report.json", "messages.json")


def publish(state: dict, now: float, run=mailcfg._run) -> bool:
    known, changed = mailcfg.read_json(STATE_DIR / "published.json", {}) or {}, False
    # Toujours croissante, même si l'horloge recule : la passerelle de secours refuse ce qui est plus ancien que ce qu'elle a reçu.
    at, stamp = max(int(now), nodes._int(known.get("at")) + 1), inputs()

    def put(kind: str, content: dict) -> None:
        path = STATE_DIR / f"{kind}.json"
        mailcfg.write_atomic(path, json.dumps(seal(kind, content, state["peer"], ETC / "pki" / "signer.key", at)), 0o640)
        _group(path)
    for kind, build in (("config", lambda: bundle(state)), ("recipients", lambda: recipients(now, run))):
        fresh = 0 <= now - nodes._int(known.get("recipients_at")) < REFRESH and known.get("inputs") == stamp
        if kind == "recipients" and fresh and not changed and (STATE_DIR / "recipients.json").is_file():
            continue
        content = build()
        mark = digest(content)
        if known.get(kind) != mark or not (STATE_DIR / f"{kind}.json").is_file():
            put(kind, content)
            changed = True
        known.update({kind: mark, f"{kind}_at": int(now)})
    # Signée chaque minute : sans elle, un service compromis pourrait taire indéfiniment les nouveaux réglages en répondant « rien de changé ».
    put("pulse", {k: known[k] for k in ("config", "recipients")})
    known.update(at=at, inputs=stamp)
    _store("published.json", known)
    return changed


def options(payload: dict) -> dict:
    state = load_state()
    if state["role"] != "principal":
        raise SecoursError("Aucune passerelle de secours n'est appairée")
    before, state["keep_days"] = state["keep_days"], keep_days(payload.get("keep_days"))
    write_state(state)
    audit("secours.options", payload, before=before, after=state["keep_days"])
    return {"ok": True, "message": f"La passerelle de secours gardera le courrier {state['keep_days']} jours ; elle reprend ce réglage dans les deux minutes"}


def readdress(payload: dict) -> dict:
    state = load_state()
    address = nodes.clean_address(payload.get("address"))
    if state["role"] != "principal" or last_report(time.time())[1] != address:
        raise SecoursError("La passerelle de secours ne se présente plus avec cette adresse : rechargez la page")
    before, state["peer"]["address"] = state["peer"]["address"], address
    write_state(state)
    audit("secours.address", payload, before=before, after=address)
    return {"ok": True, "message": f"Adresse {address} adoptée"}


def revoke(payload: dict) -> dict:
    state = load_state()
    if state["role"] != "principal":
        raise SecoursError("Aucune passerelle de secours n'est appairée")
    peer = state["peer"]
    state.update(role="", peer=None, error="")
    write_state(state)
    unpublish()
    audit("secours.revoke", payload, name=peer["name"], address=peer["address"])
    return {"ok": True, "message": f"Appairage avec {peer['name']} rompu : elle ne reçoit plus vos réglages. Elle filtre encore avec les derniers reçus tant que son enregistrement MX "
                                   "est publié : retirez-le, attendez la durée de vie du DNS, puis rompez aussi l'appairage dans sa console."}


# --------------------------------------------------------------------------- ce que la passerelle de secours dit d'elle

def clean_text(value, limit: int = 200) -> str:
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069]+", " ", value)[:limit].strip() if isinstance(value, str) else ""


def _rows(raw, key: str, limit: int) -> list:
    value = raw.get(key)
    return [v for v in value[:limit] if isinstance(v, dict)] if isinstance(value, list) else []


def clean_report(raw) -> dict:
    raw = raw if isinstance(raw, dict) else {}
    number = nodes._int
    queue, conf = (raw.get(k) if isinstance(raw.get(k), dict) else {} for k in ("queue", "config"))
    version = raw.get("version")
    return {
        "version": version if isinstance(version, str) and re.fullmatch(r"[0-9A-Za-z.+-]{1,30}", version) else "",
        "hostname": raw["hostname"].lower() if isinstance(raw.get("hostname"), str) and len(raw["hostname"]) <= 253 and mailcfg.HOSTNAME_RE.fullmatch(raw["hostname"]) else "",
        "console": number(raw.get("console"), 65535), "relay_since": number(raw.get("relay_since")), "held": number(raw.get("held")), "day": number(raw.get("day")),
        "services": [{"unit": s["unit"], "state": s["state"]} for s in _rows(raw, "services", 10) if s.get("unit") in tuple(UNITS) and s.get("state") in nodes.UNIT_STATES],
        "queue": {k: number(queue.get(k)) for k in ("waiting", "deferred", "oldest")},
        "disks": [{"path": clean_text(d.get("path"), 60), "percent": min(number(d.get("percent")), 100), "free": number(d.get("free"))} for d in _rows(raw, "disks", 8)],
        "relays": [{"relay": clean_text(r.get("relay"), 260), "ok": r.get("ok") is True, "since": number(r.get("since")), "refused": clean_text(r.get("refused"))} for r in _rows(raw, "relays", 50)],
        "config": {"digest": conf["digest"] if isinstance(conf.get("digest"), str) and HEX64.fullmatch(conf["digest"]) else "", "at": number(conf.get("at")), "error": clean_text(conf.get("error"), 300)},
        "takeovers": [{k: number(t.get(k)) for k in ("from", "to", "messages")} for t in _rows(raw, "takeovers", 20)],
    }


def clean_messages(raw) -> dict:
    """Derniers messages : texte hostile par nature (objets, adresses), borné, sans caractère de contrôle ni d'inversion du sens."""
    raw = raw if isinstance(raw, dict) else {}

    def row(m: dict, *texts: str) -> dict:
        score = m.get("score")
        return {"at": nodes._int(m.get("at")), "sender": clean_text(m.get("sender")), "rcpts": [clean_text(r) for r in m.get("rcpts", [])[:5]] if isinstance(m.get("rcpts"), list) else [],
                "score": round(float(score), 1) if isinstance(score, (int, float)) and not isinstance(score, bool) and abs(score) < 1e6 else None, **{k: clean_text(m.get(k)) for k in texts}}
    return {"held": [row(m, "subject", "folder") for m in _rows(raw, "held", MAX_RECENT)], "journal": [row(m, "action") for m in _rows(raw, "journal", MAX_RECENT)]}


def last_report(now: float) -> tuple:
    """(dernier signe de vie, adresse vue, rapport nettoyé)."""
    data, address = spool_dict("report.json"), ""
    seen = nodes._int(data.get("at"))
    with contextlib.suppress(nodes.NodesError):
        address = nodes.clean_address(data.get("address"))
    return (seen if seen <= now + 60 else 0), address, clean_report(data.get("report"))


def collect_report(current: dict, now: float) -> dict:
    import spambuntu_boxes_firewall as firewall
    import spambuntu_health as health
    version, queue = HERE.parent / "VERSION", health.queue_counts()
    return {
        "version": version.read_text(encoding="utf-8").strip() if version.is_file() else "", "hostname": hostname(mailcfg.load_config()), "console": firewall.read_console_port(),
        "relay_since": current.get("relay_since", 0), "held": queue["quarantine"], "day": current.get("day", 0),
        "services": [{"unit": u, "state": health.show(u).get("ActiveState", "")} for u in UNITS], "queue": {k: queue[k] for k in ("waiting", "deferred", "oldest")},
        "disks": [{"path": d["path"], "percent": round(max(d["percent"], d["inodes"])), "free": d["free"]} for d in health.disks()],
        "relays": [{"relay": r, **v} for r, v in sorted(current.get("relays", {}).items())][:50], "config": current.get("config", {}), "takeovers": current.get("takeovers", [])[-20:],
    }


def collect_messages(now: float) -> tuple:
    """(messages récents, nombre de messages analysés en 24 heures)."""
    import spambuntu_logs as logs
    import spambuntu_quarantine as quarantine
    held, records = [], []
    with contextlib.suppress(Exception):                    # noqa: BLE001 - un index illisible ne doit pas couper la liaison
        with quarantine.open_index() as index:
            held = quarantine.listing(limit=MAX_RECENT, index=index)
    with contextlib.suppress(Exception):                    # noqa: BLE001
        records = logs.read_records(24, now)
    return {"held": [{"at": m["arrived"], "sender": m["sender"], "rcpts": m["recipients"][:5], "score": m["score"], "subject": m["subject"], "folder": m["folder_name"]} for m in held],
            "journal": [{"at": r["ts"], "sender": r["sender"], "rcpts": r["rcpts"][:5], "score": r["score"], "action": r["category"]} for r in reversed(records[-MAX_RECENT:])]}, len(records)


# --------------------------------------------------------------------------- passerelle de secours : application des réglages

def _paths() -> list:
    """Fichiers remplacés par l'appairage, gardés pour revenir en arrière."""
    import spambuntu_ai as aicfg
    import spambuntu_config as config
    import spambuntu_directory as directory
    import spambuntu_ldap as ldapdir
    import spambuntu_users as users
    out = [mailcfg.CONF_PATH, aicfg.CONF_PATH, aicfg.TOKEN_PATH, aicfg.CA_PATH, aicfg.EXCLUDED_PATH, users.STATE_DIR / "lists.json", directory.LDAP_PATH,
           ldapdir.STATE_DIR / "source.json", ETC / "links.key"]
    for name in (*SHARED, "directory"):
        out += [config.CONF_DIR / f"{name}.json", config.CONF_DIR / f"{name}.secrets", config.SECRETS_DIR / f"{name}.json"]
    return out


def snapshot() -> dict:
    out = {}
    for path in _paths():
        try:
            data, st = path.read_bytes(), path.stat()
            out[str(path)] = {"data": base64.b64encode(data).decode(), "mode": st.st_mode & 0o777, "uid": st.st_uid, "gid": st.st_gid}
        except FileNotFoundError:
            out[str(path)] = None
    return out


def put_back(saved: dict) -> None:
    allowed = {str(p) for p in _paths()}
    for name, item in saved.items():
        path = Path(name)
        if name not in allowed:
            continue
        if item is None:
            path.unlink(missing_ok=True)
            continue
        mailcfg.write_atomic(path, base64.b64decode(item["data"]).decode("utf-8", "surrogateescape"), item["mode"])
        with contextlib.suppress(OSError):
            os.chown(path, item["uid"], item["gid"])


def adapt(payload: dict) -> tuple:
    """(messagerie, sections) validées pour cette machine. Rien n'est repris sans repasser par les validateurs."""
    import spambuntu_config as config
    if payload.get("v") != 1:
        raise SecoursError("La passerelle principale a une version plus récente : mettez cette passerelle à jour")
    local = mailcfg.load_config()
    mail = mailcfg.validate({**{k: v for k, v in payload["mail"].items() if k not in MAIL_LOCAL}, **{k: local[k] for k in MAIL_LOCAL}, "trusted_networks": []})
    cfgs = {}
    for name, own in SHARED.items():
        module, mine = config.get(name), config.load(name, secrets_dir=config.SECRETS_DIR)
        raw = {**{k: v for k, v in payload["sections"][name].items() if k not in own}, **{k: mine[k] for k in own}}
        if name == "smtp":
            raw["recipient_check"] = "none" if raw["recipient_check"] == "none" else "server"       # l'annuaire de la principale arrive par « recipients »
            queue = raw["queue"]
            raw["queue"] = {**queue, "lifetime": max(queue["lifetime"], keep_days(payload["keep_days"])), "retry_max": min(queue["retry_max"], RETRY_MAX), "retry_min": min(queue["retry_min"], RETRY_MAX)}
        cfgs[name] = module.validate(raw)
    lost = loopback_domains(mail, cfgs["smtp"])
    if lost:
        raise SecoursError(f"Le serveur de {', '.join(lost[:5])} est une adresse locale de la principale (127.0.0.1) : cette passerelle ne peut pas le joindre")
    return mail, cfgs


def install(payload: dict, apply=None) -> None:
    """Applique les réglages reçus, ou rien. À appeler sous mailcfg.lock()."""
    import spambuntu_ai as aicfg
    import spambuntu_config as config
    import spambuntu_directory as directory
    import spambuntu_ldap as ldapdir
    import spambuntu_users as users
    before = snapshot()
    try:
        mail, cfgs = adapt(payload)
        ai = payload["ai"]
        ai_cfg = aicfg.validate(ai["config"])
        if ai_cfg["ca_file"] not in ("", str(aicfg.CA_PATH)) or ai["ca"] and not aicfg.PEM_RE.fullmatch(ai["ca"].strip()) or ai["token"] and not aicfg.TOKEN_RE.fullmatch(ai["token"]):
            raise ValueError
        people = ldapdir.merge({k: payload["directory"][k] for k in ("users", "groups")}, [])
        lists = {str(a).lower(): {k: [str(e) for e in v.get(k, [])] for k in users.KINDS} for a, v in payload["lists"].items() if users.ADDRESS_RE.fullmatch(str(a).lower())}
        links_key = _match(HEX64, payload["links_key"]) if payload["links_key"] else ""

        mailcfg.write_config(mailcfg.CONF_PATH, json.dumps(mail, indent=2, ensure_ascii=False) + "\n")
        for name, cfg in cfgs.items():
            config.store(name, cfg, config.CONF_DIR, config.SECRETS_DIR)
        config.store("directory", config.get("directory").validate({}), config.CONF_DIR, config.SECRETS_DIR)        # la synchronisation reste à la principale
        ldapdir._write(directory.LDAP_PATH, people)
        with users._locked(Path(users.STATE_DIR)):
            mailcfg.write_atomic(Path(users.STATE_DIR) / "lists.json", json.dumps(lists, indent=1, ensure_ascii=False, sort_keys=True) + "\n", 0o600)
        for path, text, mode, owner in ((aicfg.CA_PATH, ai["ca"], 0o644, None), (aicfg.TOKEN_PATH, ai["token"] and ai["token"] + "\n", 0o600, (aicfg.SERVICE_USER, aicfg.SERVICE_USER)),
                                        (aicfg.CONF_PATH, json.dumps(ai_cfg, indent=2, ensure_ascii=False) + "\n", 0o644, None), (ETC / "links.key", links_key and links_key + "\n", 0o600, None)):
            if text:
                aicfg._write(path, text, mode, owner)
            else:
                path.unlink(missing_ok=True)
        (apply or nodes.apply_all)()
        aicfg.expand_groups(ai_cfg)
        users.publish_lists()
    except BaseException as exc:
        put_back(before)
        if isinstance(exc, (mailcfg.MailError, config.ConfigError, aicfg.AIError, users.UserError, SecoursError)):
            raise SecoursError(f"Réglages de la principale refusés par cette passerelle : {str(exc).removeprefix('Réglages de la principale refusés par cette passerelle : ')}") from None
        if isinstance(exc, (KeyError, TypeError, ValueError, AttributeError)):
            raise SecoursError("Réglages de la principale illisibles : les deux passerelles ont-elles la même version ?") from None
        raise


# --------------------------------------------------------------------------- passerelle de secours : Postfix

def refusing(mail: dict, smtp: dict, relays: dict) -> list:
    """Domaines dont le serveur répond, mais refuse le courrier de cette passerelle (son adresse n'y est pas autorisée)."""
    import spambuntu_config as config
    out = []
    for d in mail["domains"]:
        up = [bool(relays[s].get("refused")) for s in config.get("smtp").servers_of(d, smtp) if relays.get(s, {}).get("ok")]
        if any(up) if (smtp["routes"].get(d["name"]) or {}).get("mode") == "balance" else up[:1] == [True]:         # secours : seul le premier qui répond compte
            out.append(d["name"])
    return out


def tables(mail: dict, smtp: dict, now: float | None = None) -> dict:
    """Tables de Postfix {chemin: contenu}."""
    import spambuntu_config as config
    now, names = now or time.time(), [d["name"] for d in mail["domains"]]
    data, relays = mailcfg.read_json(STATE_DIR / "received-recipients.json", {}) or {}, live().get("relays", {})
    servers = config.get("smtp").servers_of
    # Serveur injoignable : on ne peut plus lui demander si le destinataire existe. Seules les adresses qu'il a déjà confirmées sont acceptées.
    down = [d["name"] for d in mail["domains"] if all(relays.get(s, {}).get("ok") is False for s in servers(d, smtp))]
    lines = []
    for name, until in sorted((data.get("closed") or {}).items()):
        if name in names:                                   # liste trop ancienne : on interroge le serveur au lieu de refuser
            lines.append(f"{nodes._exactly(name)} " + ("550 5.1.1 User unknown" if until == 0 or now < until else "reject_unverified_recipient") + "\n")
    valid = VALID if smtp["harvest"]["mode"] != "off" else "OK"
    known = {path: HEAD + "".join(f"{a} {result}\n" for a in clean_addresses(data.get(key) or [], wanted))
             for path, key, wanted, result in ((KNOWN, "known", names, valid), (NODE, "node", names, "OK"), (SEEN, "seen", down, valid))}
    # Un serveur qui nous refuse répondrait 550 à tout : ce serait un refus définitif pour l'expéditeur. Différé, il s'adresse à la principale.
    refused = "".join(f"{nodes._exactly(name)} 450 4.3.5 Mail server does not accept this gateway yet, try again later\n" for name in refusing(mail, smtp, relays))
    return {**known, CLOSED: HEAD + "".join(lines), STRIP: HEAD + "/^([^+@]+)(\\+[^@]*)?@([^@]+)$/ ${1}@${3}\n", REFUSED: HEAD + refused}


def restrictions(current: str) -> dict:
    """Contrôle des destinataires de la section « smtp », complété par les listes de la principale. Toujours après « reject_unauth_destination », et
    après le blocage des récolteurs d'adresses pour tout ce que la principale y soumet."""
    if "reject_unauth_destination" not in current:
        raise SecoursError("Contrôle des destinataires inattendu")
    first = f"check_recipient_access regexp:{REFUSED}, check_recipient_access pipemap:{{regexp:{STRIP},texthash:{NODE}}}"
    known = f"check_recipient_access texthash:{KNOWN}, check_recipient_access texthash:{SEEN}"
    out, post = current.replace("reject_unauth_destination", f"reject_unauth_destination, {first}", 1), {}
    before, after = (re.search(r"check_policy_service \{[^{}]*policy_context=" + when + r" *\}", out) for when in ("before", "after"))
    if before and after:
        out = out.replace(before.group(), f"{before.group()}, {known}", 1)
        post[VALID] = f"{after.group()}, permit"
    else:
        out = out.replace(first, f"{first}, {known}", 1)
    closed = f"check_recipient_access regexp:{CLOSED}"
    mark = next((m for m in (", reject_unverified_recipient", ", reject_unlisted_recipient") if m in out), None)
    return {**post, "smtpd_recipient_restrictions": out.replace(mark, f", {closed}{mark}", 1) if mark else f"{out}, {closed}"}


def refresh_tables(run=mailcfg._run) -> bool:
    import spambuntu_config as config
    changed = False
    for name, text in tables(mailcfg.load_config(), config.load("smtp")).items():
        path = Path(name)
        if not path.is_file() or path.read_text(encoding="utf-8", errors="replace") != text:
            mailcfg.write_atomic(path, text)
            changed = True
    if changed:
        run(["systemctl", "reload", "postfix"])
    return changed


# --------------------------------------------------------------------------- passerelle de secours : liaison et surveillance

def _link():
    import spambuntu_boxes_link as link
    return link


def client_of(primary: dict):
    link = _link()

    class Client(link.Client):
        server_name = SERVER_NAME
    try:
        return Client(primary["host"], primary["port"], *(ETC / "link" / n for n in ("gateway-ca.crt", "node.crt", "node.key")))
    except (OSError, ValueError):                           # ssl.SSLError est une OSError
        raise SecoursError("Le certificat de la liaison est illisible : rompez l'appairage, puis recommencez") from None


def probe(host: str, port: int, wait: float = 15) -> bool:
    """Un serveur de messagerie répond-il ? La bannière complète est attendue : une passerelle dont Postfix est figé ne reçoit plus rien."""
    end = time.monotonic() + wait
    try:
        with socket.create_connection((host, port), 5) as sock:
            data = b""
            while len(data) < 4096:
                sock.settimeout(max(0.1, end - time.monotonic()))
                chunk = sock.recv(512)
                if not chunk:
                    return False
                data += chunk
                if re.search(rb"(?:^|\n)220[ \r\n]", data):
                    with contextlib.suppress(OSError):
                        sock.sendall(b"QUIT\r\n")
                        sock.recv(64)
                    return True
    except (OSError, UnicodeError, ValueError):
        pass
    return False


def refusal(host: str, port: int, name: str, rcpts: list, wait: float = 8) -> str:
    """Ce serveur accepterait-il notre courrier ? Sa réponse s'il refuse cette machine, "" sinon (ou s'il ne répond pas : probe() s'en charge).
    Le dialogue s'arrête avant DATA. Un destinataire inconnu n'est pas un refus de la machine : une adresse a pu être supprimée."""
    def said(answer) -> str:
        return clean_text(f"{answer[0]} {answer[1].decode('utf-8', 'replace')}")
    refused = ""
    try:
        with smtplib.SMTP(host, port, local_hostname=name, timeout=wait) as session:
            session.ehlo_or_helo_if_needed()
            if session.has_extn("starttls"):                # comme Postfix en livraison : chiffré si possible. Rien de confidentiel n'est envoyé.
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
                session.starttls(context=context)
                session.ehlo()
            answer = session.mail(f"double-bounce@{name}")       # l'expéditeur des vérifications de Postfix
            refused = said(answer) if answer[0] >= 500 else ""
            for rcpt in [] if refused else rcpts[:3]:
                answer = session.rcpt(rcpt)
                if answer[0] < 500:
                    refused = ""
                    break
                if not re.match(rb"5\.[12]\.", answer[1]):
                    refused = said(answer)
    except smtplib.SMTPResponseException as exc:            # bannière ou EHLO refusés
        if exc.smtp_code >= 500 and not refused:
            refused = said((exc.smtp_code, exc.smtp_error if isinstance(exc.smtp_error, bytes) else str(exc.smtp_error).encode()))
    except (OSError, ValueError, smtplib.SMTPException):    # coupure en plein dialogue : ce qui a déjà été dit compte
        pass
    return refused


def samples(mail: dict, smtp: dict) -> dict:
    """{serveur: adresses valides connues de ses domaines, au plus trois}. À défaut, « postmaster », que tout domaine doit accepter."""
    import spambuntu_config as config
    data, by_domain, out = mailcfg.read_json(STATE_DIR / "received-recipients.json", {}) or {}, {}, {}
    for key in ("seen", "node", "known"):
        for address in data.get(key) or []:
            found = by_domain.setdefault(str(address).rpartition("@")[2], [])
            if len(found) < 3:
                found.append(address)
    for d in mail["domains"]:
        for server in config.get("smtp").servers_of(d, smtp):
            out[server] = [*out.get(server, []), *clean_addresses(by_domain.get(d["name"], []), [d["name"]])][:3]
            out.setdefault(f"postmaster {server}", [f"postmaster@{d['name']}"])
    return {s: v or out[f"postmaster {s}"] for s, v in out.items() if not s.startswith("postmaster ")}


def count_since(start: float, now: float) -> int:
    import spambuntu_logs as logs
    with contextlib.suppress(Exception):                    # noqa: BLE001 - un simple compteur
        return sum(r["ts"] >= start for r in logs.read_records(int((now - start) // 3600) + 1, now))
    return 0


def watch(state: dict, current: dict, now: float, prober=probe, asker=refusal) -> list:
    """Essaie la principale et les serveurs de messagerie. Met `current` à jour ; renvoie les serveurs revenus."""
    import spambuntu_config as config
    mail, smtp = mailcfg.load_config(), config.load("smtp")
    servers = sorted({s for d in mail["domains"] for s in config.get("smtp").servers_of(d, smtp)})[:100]
    with concurrent.futures.ThreadPoolExecutor(16) as pool:
        first = pool.submit(prober, state["primary"]["host"], 25)
        found = dict(zip(servers, pool.map(lambda s: prober(s.rsplit(":", 1)[0], int(s.rsplit(":", 1)[1])), servers)))
        up = first.result()
        old, ask = current.get("relays", {}), samples(mail, smtp)
        due = [s for s, ok in found.items() if ok and (not old.get(s, {}).get("ok") or old[s].get("refused") or not 0 <= now - old[s].get("asked", 0) < RECHECK)]
        answers = dict(zip(due, pool.map(lambda s: asker(s.rsplit(":", 1)[0], int(s.rsplit(":", 1)[1]), hostname(mail), ask[s]), due)))
    back, current["relays"] = [], {}
    for server, ok in found.items():
        same = old.get(server, {}).get("ok") is ok
        current["relays"][server] = {"ok": ok, "since": old[server].get("since", int(now)) if same else int(now)}
        if ok:
            current["relays"][server].update(refused=answers.get(server, ""), asked=int(now) if server in answers else old[server].get("asked", 0))
        if ok and not current["relays"][server]["refused"] and (old.get(server, {}).get("ok") is False or old.get(server, {}).get("refused")):
            back.append(server)
    if up:
        current.update(fails=0, primary_ok=int(now))
        if current.get("relay_since"):
            last = {"from": current["relay_since"], "to": int(now), "messages": count_since(current["relay_since"], now)}
            current.update(relay_since=0, takeovers=[*current.get("takeovers", []), last][-20:])
            audit("secours.back", None, principale=state["primary"]["host"], minutes=int((now - last["from"]) // 60), messages=last["messages"])
    else:
        current["fails"] = min(current.get("fails", 0) + 1, 1000)
        if current["fails"] == 1:
            current["failing"] = int(now)
        if current["fails"] >= FAILS and not current.get("relay_since"):
            current["relay_since"] = current.get("failing") or int(now)
            audit("secours.takeover", None, principale=state["primary"]["host"])
    return back


def fetch(client, kind: str, have: str, after: int) -> tuple | None:
    """(contenu, heure) publié par la principale, None s'il n'a pas changé."""
    answer = _link().ask(client, "/v1/config", {"kind": kind, "have": have}, 60, MAX_BLOB)
    return None if answer.get("same") is True else unseal(kind, answer, ETC / "link", after)


def exchange(state: dict, current: dict, now: float) -> None:
    """Échange avec la principale : réglages d'abord, puis état. Les erreurs sont notées, jamais propagées : le filtrage continue."""
    link, client = _link(), None
    try:
        client = client_of(state["primary"])
        for kind in ("config", "recipients"):
            stored = mailcfg.read_json(STATE_DIR / f"received-{kind}.json", {}) or {}
            known = current.setdefault("received", {}).get(kind, {}) if stored else {}
            fresh = fetch(client, kind, known.get("digest", ""), known.get("at", 0))
            if fresh:
                _store(f"received-{kind}.json", fresh[0])
                current["received"][kind] = {"digest": digest(fresh[0]), "at": fresh[1]}
        content, at = fetch(client, "pulse", "", current.get("pulse", {}).get("at", 0))
        if at > current.get("pulse", {}).get("at", 0) and all(content.get(k) == current.get("received", {}).get(k, {}).get("digest") for k in ("config", "recipients")):
            current["pulse"] = {"at": at, "seen": int(now)}
        current.update(link_ok=int(now), link_error="", refused=False)
    except link.Refused as exc:
        current.update(link_error=str(exc)[:300], refused=True)
    except (link.LinkError, SecoursError) as exc:
        current["link_error"] = str(exc)[:300]


def settle(current: dict, now: float, apply=None) -> bool:
    """Applique les réglages reçus s'ils ont changé, ou si quelqu'un a modifié ceux de cette machine. Sous mailcfg.lock()."""
    if load_state()["role"] != "secours":                   # rompu pendant l'échange
        return False
    conf, mark = current.setdefault("config", {}), current.get("received", {}).get("config", {}).get("digest", "")
    payload = mailcfg.read_json(STATE_DIR / "received-config.json", None)
    if not mark or not isinstance(payload, dict):
        return False
    try:
        # Un réseau de confiance ajouté sur place échapperait aux contrôles de connexion : il est retiré comme le reste.
        here = "" if mailcfg.load_config()["trusted_networks"] else digest(shared_config())
    except Exception:                                       # noqa: BLE001 - réglages abîmés sur place : ceux de la principale les remplacent
        here = ""
    if conf.get("digest") == mark and conf.get("local") == here:
        conf.update(at=int(now), error="")
        return False
    if conf.get("failed") == mark and now - conf.get("tried", 0) < REFRESH:
        return False
    drift = conf.get("digest") == mark
    try:
        install(payload, apply)
        current["config"] = {"digest": mark, "local": digest(shared_config()), "at": int(now), "error": ""}
        audit("secours.applied", None, reason="réglages modifiés sur place" if drift else "nouveaux réglages")
        return True
    except SecoursError as exc:
        conf.update(error=str(exc)[:300], failed=mark, tried=int(now))
        return False


def tick_secours(now: float, prober=probe, apply=None, run=mailcfg._run, asker=refusal) -> str:
    state, current = load_state(), live()
    back = watch(state, current, now, prober, asker)
    exchange(state, current, now)
    with mailcfg.lock():
        if load_state()["primary"] != state["primary"]:     # rompu, ou appairée à une autre, pendant l'échange
            return "Appairage rompu"
        _store("live.json", current)                        # les tables dépendent de l'état des serveurs
        changed = settle(current, now, apply)
        refresh_tables(run)
        _store("live.json", current)
    if back:
        run(["postqueue", "-f"])                            # un serveur est revenu : son courrier part tout de suite
    link = _link()
    messages = None
    if now - current.get("recent_at", 0) >= RECENT_EVERY:
        messages, current["day"] = collect_messages(now)
        current["recent_at"] = int(now)
    if not current.get("refused"):
        with contextlib.suppress(link.LinkError, SecoursError):
            client = client_of(state["primary"])
            link.ask(client, "/v1/status", {"report": collect_report(current, now)})
            if messages is not None:
                link.ask(client, "/v1/messages", messages)
    _store("live.json", current)
    return "Réglages de la principale appliqués" if changed else "En ordre" if not current.get("link_error") else current["link_error"]


def join(payload: dict, port: int = PORT, apply=None, wait: float = 60, pause=time.sleep) -> dict:
    """Cette passerelle devient passerelle de secours. Ses réglages d'avant sont gardés ; un échec les remet."""
    import spambuntu_sandbox_pki as pki
    link, state = _link(), load_state()
    if state["role"]:
        raise SecoursError("Cette passerelle est déjà appairée : rompez d'abord l'appairage")
    if nodes.load_state()["nodes"]:
        raise SecoursError("Des nœuds Boîtes sont appairés à cette passerelle : elle ne peut pas servir de secours à une autre. Rompez d'abord ces appairages.")
    host = clean_host(payload.get("gateway"))
    primary = {"host": host, "port": port, "paired_at": int(time.time())}
    name = hostname(mailcfg.load_config())
    where = ETC / "link"
    try:
        secret, mark = pki.read_code(str(payload.get("code") or "")[:200])
        ca, _ = link.fetch_ca(host, port, pause, signs=False)
        if pki.ca_mark(pki.fingerprint(ca)) != mark:
            raise SecoursError("Cette passerelle n'est pas celle qui a donné le code : mauvaise adresse, code mal recopié ou connexion interceptée. Rien ne lui a été envoyé.")
        with tempfile.TemporaryDirectory() as tmp:
            key, trusted = Path(tmp) / "node.key", Path(tmp) / "ca.crt"
            pki.new_key(key)
            trusted.write_bytes(ca)

            class Client(link.Client):
                server_name = SERVER_NAME
            answer = link.ask(Client(host, port, trusted), "/v1/pair", {"code": secret, "csr": pki.new_request(key).decode("ascii"), "name": name})
            private = key.read_text(encoding="ascii")
        cert, signer = answer.get("cert"), answer.get("signer")
        if not isinstance(cert, str) or not cert.isascii() or "BEGIN CERTIFICATE" not in cert or len(cert) > 16384 or not isinstance(signer, str) or not HEX64.fullmatch(signer):
            raise SecoursError("Réponse d'appairage invalide")
    except (pki.PkiError, link.LinkError, OSError) as exc:
        raise SecoursError(str(exc)) from None
    before = None
    try:
        where.mkdir(mode=0o700, parents=True, exist_ok=True)
        for file, text in (("node.key", private), ("node.crt", cert), ("gateway-ca.crt", ca.decode("ascii")), ("signer.pub", signer + "\n")):
            mailcfg.write_atomic(where / file, text, 0o600)
        client, limit, received = client_of(primary), time.monotonic() + wait, {}
        for kind in ("config", "recipients"):
            while True:                                     # la principale enregistre l'appairage et publie ses réglages dans une unité distincte
                try:
                    content, at = fetch(client, kind, "", 0)
                    break
                except link.Refused as exc:
                    raise SecoursError(f"La passerelle principale n'a pas enregistré l'appairage ({exc}). Le motif est affiché dans sa page « Passerelle de secours ».") from None
                except link.LinkError as exc:
                    if time.monotonic() > limit:
                        raise SecoursError(f"La passerelle principale n'a pas transmis ses réglages à temps ({exc})") from None
                    pause(2)
            _store(f"received-{kind}.json", content)
            received[kind] = {"digest": digest(content), "at": at}
        with mailcfg.lock():
            before, now = snapshot(), int(time.time())
            write_state({**state, "role": "secours", "primary": primary, "error": ""})
            _store("live.json", {"received": received, "link_ok": now, "primary_ok": now})
            install(mailcfg.read_json(STATE_DIR / "received-config.json"), apply)
            mailcfg.write_atomic(ETC / "avant.json", json.dumps(before), 0o600)
            _store("live.json", {"received": received, "link_ok": now, "primary_ok": now, "config": {"digest": received["config"]["digest"], "local": digest(shared_config()), "at": now, "error": ""}})
    except (SecoursError, link.LinkError, mailcfg.MailError, OSError, subprocess.SubprocessError) as exc:
        with contextlib.suppress(link.LinkError, SecoursError):
            link.ask(client_of(primary), "/v1/leave", {}, 10)
        with mailcfg.lock():
            write_state(state)
            if before is not None:                          # échec après l'écriture des réglages : fichiers et services reviennent ensemble
                put_back(before)
                with contextlib.suppress(mailcfg.MailError, OSError, subprocess.SubprocessError):
                    (apply or nodes.apply_all)()
        forget()
        raise SecoursError(f"Appairage annulé, rien n'a changé ici : {exc}") from None
    audit("secours.joined", payload, principale=host, authority=pki.fingerprint(ca)[:16])
    with contextlib.suppress(OSError):
        mailcfg._run(["systemctl", "start", "--no-block", "spambuntu-secours-sync.service"])
    return {"ok": True, "message": f"Cette passerelle est maintenant la passerelle de secours de {host}. Ses réglages ont été recopiés. Publiez son enregistrement MX : la page « Passerelle de secours » "
                                   "de la principale donne la ligne exacte."}


def forget() -> None:
    for path in (*(ETC / "link" / n for n in ("node.key", "node.crt", "gateway-ca.crt", "signer.pub")), ETC / "avant.json",
                 *(STATE_DIR / n for n in ("live.json", "received-config.json", "received-recipients.json"))):
        with contextlib.suppress(OSError):
            path.unlink()


def still_published(mail: dict, resolver=None) -> list:
    """Domaines dont un MX désigne encore cette machine. Sans réponse du DNS, aucun : le contrôle aide, il ne bloque pas."""
    import spambuntu_dnscheck as dnscheck
    out, name = [], hostname(mail)
    with contextlib.suppress(dnscheck.DnsError, OSError):
        resolver = resolver or dnscheck.Resolver(total=15)
        for d in mail["domains"][:50]:
            if any(v.split()[-1].rstrip(".").lower() == name for v in resolver.query(d["name"], "MX")):
                out.append(d["name"])
    return out


def leave(payload: dict, apply=None, resolver=None) -> dict:
    """Fin du secours : revenir aux réglages d'avant, ou garder ceux de la principale pour la remplacer."""
    import spambuntu_health as health
    link, state, keep = _link(), load_state(), payload.get("keep") is True
    if state["role"] != "secours":
        raise SecoursError("Cette passerelle n'est pas une passerelle de secours")
    if not keep and payload.get("force") is not True:
        names = still_published(mailcfg.load_config(), resolver)
        if names:
            raise SecoursError(f"Le MX de {', '.join(names[:5])} désigne encore cette passerelle : elle refuserait définitivement ce courrier. Retirez d'abord l'enregistrement, attendez sa durée "
                               "de vie dans le DNS, puis recommencez (ou cochez « rompre quand même »).")
        waiting = health.queue_counts()["waiting"]
        if waiting:
            raise SecoursError(f"{waiting} message(s) attendent encore d'être livrés par cette passerelle. Attendez qu'ils partent, ou cochez « rompre quand même » : ils suivraient alors les MX publiés.")
    before = mailcfg.read_json(ETC / "avant.json", None)
    if not keep and not isinstance(before, dict):
        raise SecoursError("Les réglages d'avant l'appairage sont introuvables : choisissez de garder les réglages recopiés")
    told = ""
    try:
        link.ask(client_of(state["primary"]), "/v1/leave", {}, 15)
    except link.Refused:
        pass                                                # déjà rompu de l'autre côté
    except (link.LinkError, SecoursError) as exc:
        told = f" La principale n'a pas pu être prévenue ({exc}) : rompez aussi l'appairage dans sa console."
    current = snapshot()
    write_state({**state, "role": "", "primary": None, "error": ""})
    try:
        if not keep:
            put_back(before)
        (apply or nodes.apply_all)()
    except (mailcfg.MailError, OSError, ValueError, KeyError) as exc:
        put_back(current)
        write_state(state)
        raise SecoursError(f"La configuration a été refusée, rien n'a changé : {exc}") from None
    forget()
    import spambuntu_users as users
    with contextlib.suppress(users.UserError, OSError, mailcfg.MailError):
        users.publish_lists()
    audit("secours.leave", payload, principale=state["primary"]["host"], keep=keep, told=not told)
    done = ("Cette passerelle garde les réglages recopiés et devient autonome. Reste à faire ici : les réseaux de confiance (page Messagerie), l'annuaire, les clés DKIM, l'adresse du portail "
            "et l'appairage des nœuds Boîtes."
            if keep else "Appairage rompu : les réglages d'avant sont revenus. Les messages en quarantaine restent consultables ici.")
    return {"ok": True, "message": done + told}


# --------------------------------------------------------------------------- supervision et page

def _ago(seconds: float) -> str:
    minutes = int(seconds // 60)
    return f"{minutes} minute(s)" if minutes < 120 else f"{minutes // 60} heures"


def _clock(at: float) -> str:
    return time.strftime("%d/%m à %H:%M", time.localtime(at))


def problems(now: float | None = None, limits: dict | None = None) -> list:
    """Problèmes de la liaison, pour les alertes : [{"check", "key", "severity", "title", "detail"}]. Ne lève jamais."""
    now, out = now or time.time(), []

    def add(check, key, severity, title, detail=""):
        out.append({"check": check, "key": key, "severity": severity, "title": title, "detail": detail})
    try:
        state = load_state()
    except SecoursError as exc:
        add("external", "etat", "critical", "Passerelle de secours : état illisible", str(exc))
        return out
    if state["role"] == "secours":
        host, current = state["primary"]["host"], live()
        if current.get("relay_since"):
            add("external", "relais", "critical", f"La passerelle principale {host} ne répond plus : la passerelle de secours a pris le relais",
                f"Depuis le {_clock(current['relay_since'])}. Le courrier est filtré ici et livré directement aux serveurs de messagerie ; il attend si eux non plus ne répondent pas.")
        elif current.get("refused"):
            add("external", "liaison", "warning", f"La passerelle principale {host} a rompu l'appairage", "Cette passerelle filtre avec les derniers réglages reçus. Retirez son enregistrement MX, puis rompez l'appairage ici.")
        elif now - current.get("link_ok", state["primary"]["paired_at"]) > SILENT:
            add("external", "liaison", "warning", f"Les réglages de {host} ne sont plus recopiés", f"{current.get('link_error') or 'Pas de réponse'}. Port {PORT} ouvert vers la principale ?")
        elif now - current.get("pulse", {}).get("seen", state["primary"]["paired_at"]) > SILENT:
            add("external", "liaison", "warning", f"{host} répond, mais ne confirme plus que ses réglages sont à jour", "Cette passerelle filtre peut-être avec d'anciens réglages. Sur la principale, voyez l'état du "
                "service « Passerelle de secours, contrôle » ; s'il fonctionne, le service du port 8447 est peut-être compromis.")
        for server, r in sorted(current.get("relays", {}).items()):
            if r.get("refused"):
                add("external", f"refus-{server}", "critical", f"Le serveur {server} refuse le courrier de cette passerelle", f"« {r['refused']} ». Autorisez-y son adresse comme celle de la principale. Ses domaines sont différés d'ici là.")
        if current.get("config", {}).get("error"):
            add("external", "reglages", "warning", "Les derniers réglages de la principale n'ont pas pu être appliqués", current["config"]["error"])
        return out
    if state["role"] != "principal":
        return out
    peer = state["peer"]
    name, (seen, _, report) = f"Passerelle de secours {peer['name']}", last_report(now)
    if now - (seen or peer["created"]) > SILENT:
        add("external", "muette", "warning", f"{name} muette depuis {_ago(now - (seen or peer['created']))}", "Si la principale s'arrêtait maintenant, le courrier attendrait chez les expéditeurs.")
        return out
    if not seen:
        return out
    if report["relay_since"]:
        add("external", "relais", "critical", f"{name} a pris le relais", f"Depuis le {_clock(report['relay_since'])}, elle ne joint plus le port 25 de cette passerelle : internet est sans doute dans le même cas.")
    for r in report["relays"]:
        if not r["ok"] and now - r["since"] > 180:
            add("external", f"serveur-{r['relay']}", "warning", f"{name} ne joint pas le serveur {r['relay']}", "Le courrier qu'elle reçoit attendrait. Autorisez son adresse sur le port 25 de ce serveur.")
        if r["refused"]:
            add("external", f"refus-{r['relay']}", "critical", f"{name} est refusée par le serveur {r['relay']}", f"« {r['refused']} ». Autorisez-y l'adresse {peer['address']} comme celle de cette passerelle. D'ici là, elle diffère le courrier au lieu de le prendre.")
    for s in report["services"]:
        if s["state"] in ("failed", "inactive"):
            add("service", s["unit"], "warning", f"{name} : service « {UNITS[s['unit']]} » arrêté", "Voir sa console.")
    if limits is None:
        import spambuntu_config as config
        try:
            limits = config.load("alerts")
        except config.ConfigError:
            limits = config.get("alerts").DEFAULTS
    if report["queue"]["waiting"] > limits["queue_max"]:
        add("queue", "file", "warning", f"{name} : {report['queue']['waiting']} messages en attente de livraison", f"Seuil : {limits['queue_max']}.")
    for d in report["disks"]:
        if d["percent"] >= limits["disk_percent"]:
            add("disk", f"disque-{d['path']}", "critical" if d["percent"] >= 95 else "warning", f"{name} : le disque de {d['path']} est plein à {d['percent']} %")
    if report["config"]["error"]:
        add("external", "reglages", "warning", f"{name} n'applique plus vos réglages", report["config"]["error"])
    elif report["config"]["at"] and now - report["config"]["at"] > LATE:
        add("external", "reglages", "warning", f"{name} n'a pas repris vos réglages depuis {_ago(now - report['config']['at'])}")
    return out


def connections(now: float | None = None) -> list:
    """Ligne de la rubrique « Connexions » de la page Supervision."""
    now = now or time.time()
    try:
        state = load_state()
    except SecoursError:
        return []
    if not state["role"]:
        return []
    row = {"ms": 0, "at": int(now)}
    if state["role"] == "secours":
        since = live().get("relay_since", 0)
        return [{**row, "key": "secours:principale", "name": "Passerelle principale", "target": state["primary"]["host"], "state": "error" if since else "ok",
                 "detail": f"Ne répond plus depuis le {_clock(since)} : relais en cours" if since else "Répond"}]
    seen, peer = last_report(now)[0], state["peer"]
    waiting = not seen and now - peer["created"] < SILENT
    ok = bool(seen) and now - seen < SILENT
    return [{**row, "key": "secours:secondaire", "name": "Passerelle de secours", "target": f"{peer['name']} ({peer['address']})", "state": "ok" if ok else "warn" if waiting else "error",
             "detail": "Active" if ok else "Vient d'être appairée" if waiting else f"Muette depuis {_ago(now - (seen or peer['created']))}"}]


def view(now: float | None = None) -> dict:
    """Tout ce qu'affiche la page. Ni secret, ni empreinte de code."""
    import spambuntu_config as config
    now, state, mail = now or time.time(), load_state(), mailcfg.load_config()
    grant = state["grant"]
    out = {"ok": True, "role": state["role"], "error": state["error"], "port": PORT, "keep_days": state["keep_days"], "keep_range": KEEP_DAYS, "hostname": hostname(mail), "domains": [d["name"] for d in mail["domains"]],
           "problems": problems(now), "grant": {k: grant[k] for k in ("expires", "address")} if grant and grant["expires"] > now else None}
    if state["role"] == "secours":
        current = live()
        out.update(primary=state["primary"], relay_since=current.get("relay_since", 0), primary_ok=current.get("primary_ok", 0), link_ok=current.get("link_ok", 0), refused=bool(current.get("refused")),
                   link_error=current.get("link_error", ""), config={k: current.get("config", {}).get(k) for k in ("at", "error")}, takeovers=list(reversed(current.get("takeovers", []))),
                   relays=[{"relay": r, **v} for r, v in sorted(current.get("relays", {}).items())], restorable=(ETC / "avant.json").is_file(),
                   lifetime=config.load("smtp")["queue"]["lifetime"])
    if state["role"] == "principal":
        seen, address, report = last_report(now)
        published = mailcfg.read_json(STATE_DIR / "published.json", {}) or {}
        alerts, smtp = config.load("alerts"), config.load("smtp")
        out.update(peer={k: state["peer"][k] for k in ("name", "address", "created")}, seen=seen, online=bool(seen) and now - seen < SILENT, moved=address if address and address != state["peer"]["address"] else "",
                   report={**report, "takeovers": list(reversed(report["takeovers"]))}, current=bool(report["config"]["digest"]) and report["config"]["digest"] == published.get("config"),
                   alerts=bool(alerts["enabled"] or alerts["webhook"]), blind=config.get("smtp").recipient_mode(smtp, mail) == "none")
    return out


def mx_records(resolver=None) -> dict:
    """MX publiés et attendus, domaine par domaine."""
    import spambuntu_dnscheck as dnscheck
    state, mail = load_state(), mailcfg.load_config()
    if state["role"] != "principal":
        raise SecoursError("Aucune passerelle de secours n'est appairée")
    report = last_report(time.time())[2]
    first, second, rows, notes = hostname(mail), report["hostname"] or state["peer"]["name"], [], []
    resolver = resolver or dnscheck.Resolver(total=40)
    try:
        if not resolver.addresses(second):
            notes.append(f"{second} n'a pas d'adresse dans le DNS : créez son enregistrement A avec l'adresse publique de la passerelle de secours.")
    except dnscheck.DnsError as exc:
        notes.append(f"{second} : {exc}")
    for d in mail["domains"]:
        name, records = d["name"], []
        try:
            for value in resolver.query(name, "MX"):
                priority, _, host = value.partition(" ")
                records.append((int(priority) if priority.isdigit() else 0, host.strip().rstrip(".").lower()))
            records.sort()
            hosts = {h: p for p, h in records}
            best = min([p for p, h in records if h != second], default=None)
            if second not in hosts:
                level, text = "warn", "Passerelle de secours absente : elle ne recevra rien."
            elif best is None:
                level, text = "error", "Seule la passerelle de secours est publiée : ajoutez la principale."
            elif hosts[second] <= best:
                level, text = "error", "La passerelle de secours doit avoir un nombre plus grand que la principale (priorité plus basse)."
            else:
                level, text = "ok", "En ordre."
            if resolver.txt(f"_mta-sts.{name}", "v=STSv1"):
                patterns = [line.split(":", 1)[1].strip().lower() for line in dnscheck.fetch_policy(name, resolver).splitlines() if line.lower().startswith("mx:")]
                if second in hosts and not any(p == second or p.startswith("*.") and fnmatch.fnmatch(second, p) and second.count(".") == p.count(".") for p in patterns):
                    level, text = "error", f"{text} Votre politique MTA-STS ne cite pas {second} : ajoutez-y « mx: {second} »."
        except (dnscheck.DnsError, OSError) as exc:
            level, text = "warn", f"Non vérifié : {exc}"
        rows.append({"domain": name, "found": [f"{p} {h}" for p, h in records], "level": level, "text": text})
    return {"ok": True, "primary": first, "secondary": second, "rows": rows, "notes": notes}


def messages() -> dict:
    if load_state()["role"] != "principal":
        raise SecoursError("Aucune passerelle de secours n'est appairée")
    data = spool_dict("messages.json", 4 << 20)
    return {"ok": True, "at": nodes._int(data.get("at")), **clean_messages(data.get("messages"))}


# --------------------------------------------------------------------------- ligne de commande

def tick() -> dict:
    current = load_state()["role"]
    if current == "secours":
        return {"ok": True, "message": tick_secours(time.time())}
    if current == "principal" or spool_names("join") or spool_names("leave"):
        with mailcfg.lock():
            return {"ok": True, "message": tick_principal(time.time()) or "Rien de nouveau"}
    return {"ok": True, "message": "Pas de passerelle de secours"}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-secours", description=__doc__.split("\n\n")[0])
    ap.add_argument("cmd", choices=("list", "messages", "dns", "code", "options", "readdress", "revoke", "join", "leave", "tick", "init"))
    ap.add_argument("--gateway", help="join : nom ou adresse IPv4 de la passerelle principale")
    ap.add_argument("--code", help="join : code affiché par sa console")
    args = ap.parse_args(argv)
    cmd = args.cmd
    try:
        if os.geteuid() != 0:
            raise SecoursError("Cette commande doit être exécutée en root")
        import spambuntu_audit as auditlog
        import spambuntu_config as config
        try:
            if cmd in ("list", "messages", "dns", "tick"):
                result = {"list": view, "messages": messages, "dns": mx_records, "tick": tick}[cmd]()
            elif cmd == "init":
                init()
                result = {"ok": True}
            elif cmd == "join":                             # le verrou n'est pris que pour appliquer : l'attente réseau peut durer une minute
                result = join({"gateway": args.gateway, "code": args.code, "actor": "root"} if args.gateway else auditlog.read_stdin())
            else:
                payload = auditlog.read_stdin()
                with mailcfg.lock():
                    result = {"code": new_code, "options": options, "readdress": readdress, "revoke": revoke, "leave": leave}[cmd](payload)
        except (mailcfg.MailError, config.ConfigError, auditlog.AuditError, nodes.NodesError, OSError) as exc:
            raise SecoursError(str(exc)) from None
        if cmd in ("options", "revoke"):
            mailcfg._run(["systemctl", "start", "--no-block", "spambuntu-secours-sync.service"])
    except SecoursError as exc:
        result = {"ok": False, "error": str(exc)}
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.modules.setdefault("spambuntu_secours", sys.modules[__name__])      # les sections importent ce module-ci, pas une copie
    sys.exit(main())
