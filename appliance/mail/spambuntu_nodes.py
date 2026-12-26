#!/usr/bin/env python3
"""Nœuds Boîtes appairés à cette passerelle : qui ils sont, ce que l'administrateur leur a accordé, ce qu'ils annoncent.

  spambuntu-nodes list                 nœuds, domaines en attente, supervision (JSON)
  spambuntu-nodes pair < JSON          code d'appairage {"domains": [...], "address": "", "actor", "ip"} (15 minutes, une fois)
  spambuntu-nodes approve < JSON       accorde des domaines {"id", "domains", "actor", "ip"}
  spambuntu-nodes readdress < JSON     adopte la nouvelle adresse IP du nœud {"id", "address", "actor", "ip"}
  spambuntu-nodes revoke < JSON        rompt l'appairage {"id", "actor", "ip"}
  spambuntu-nodes order < JSON         ordre signé à un nœud {"id", "command", "args", "ticket", "ip"} (spambuntu_nodes_orders.py)
  spambuntu-nodes sync                 root : prend en compte ce que les nœuds ont annoncé (unité spambuntu-nodes-sync)
  spambuntu-nodes init                 root : crée l'autorité interne si elle n'existe pas

Deux moitiés, une frontière. Le service qui parle aux nœuds (spambuntu_nodes_gw.py, compte « spambuntu-nodes ») n'écrit que dans SPOOL.
Ce programme, en root, décide seul d'après STATE, que le service ne peut pas modifier : une annonce ne vaut que pour les domaines
accordés par l'administrateur de la passerelle, et pour l'adresse IP retenue à l'appairage. Un nœud compromis, ou même le service
lui-même, ne peut donc ni ajouter un domaine, ni changer une destination, ni élargir les réseaux de confiance.

Ce que la liaison ouvre, et rien d'autre :
  - le courrier des domaines accordés part vers le nœud (mail.json : domaine et serveur de destination) ;
  - la liste de ses adresses valides sert à refuser les destinataires inconnus de CES domaines ;
  - son adresse IP entre dans les réseaux de confiance, mais n'envoie qu'au nom de CES domaines (classe Postfix dédiée, et signature DKIM
    limitée à eux) : ce n'est pas un relais ouvert.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import ipaddress
import json
import os
import re
import secrets
import stat
import sys
import time
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
sys.path[:0] = [str(HERE), *(str(HERE.parent / d) for d in ("config", "common", "sandbox", "admin"))]     # exécuté avec python3 -I
import spambuntu_mail as mailcfg  # noqa: E402

ETC = Path("/etc/spambuntu-nodes")                          # root écrit ; le service lit
SPOOL = Path("/var/lib/spambuntu/nodes")                    # le service écrit ; root lit, sans rien croire
ACCOUNT = "spambuntu-nodes"
SERVER_NAME = "passerelle.boites.spambuntu.internal"
PORT = 8446
CODE_TTL = 900
MAX_NODES = 8                                               # une classe Postfix par nœud
MAX_DOMAINS = 200
MAX_RECIPIENTS = 200_000
MAX_LIST = 16 * 1024 * 1024
SILENT = 15 * 60                                            # un nœud donne signe de vie toutes les 5 minutes
STALE = 3600                                                # au-delà, la liste ne sert plus à refuser (un compte créé depuis serait perdu)
BACKUP_LATE = 48 * 3600
HEX64 = re.compile(r"[0-9a-f]{64}")
ID_RE = re.compile(r"[0-9a-f]{12}")
# Adresses que peut porter un compte ou un alias du nœud (boxes/spambuntu_boxes.py) : ni espace, ni caractère actif dans une table Postfix.
ADDRESS_RE = re.compile(r"[a-z0-9_][a-z0-9_.-]{0,63}@([a-z0-9.-]{1,253})")
POSTFIX = str(mailcfg.POSTFIX_DIR)
RECIPIENTS, DOMAINS, STRIP, CLIENTS = (f"{POSTFIX}/{n}" for n in ("node_recipients", "node_domains.regexp", "node_address.regexp", "node_clients.cidr"))
HEAD = "# Géré par Spambuntu : ne pas modifier\n"
UNITS = {"dovecot.service": "Lecture du courrier (Dovecot)", "postfix.service": "Transport du courrier (Postfix)", "sogo.service": "Webmail et agendas (SOGo)",
         "nginx.service": "Accès web (nginx)", "postgresql.service": "Base de données (PostgreSQL)", "spambuntu-boxes-cache.service": "Cache du webmail",
         "spambuntu-boxes-policy.service": "Contrôle des envois (partage)",
         "spambuntu-webui.service": "Console du nœud", "spambuntu-boxes-agent.service": "Ordres de la passerelle"}
DISKS = ("/", "/var", "/var/vmail", "/var/spool/postfix")            # ceux que le nœud annonce (boxes/spambuntu_boxes_link.py)
UNIT_STATES = ("active", "activating", "reloading", "deactivating", "inactive", "failed")
INTERNAL = {"active": "Filtré par cette passerelle", "off": "Non filtré : à activer dans la console du nœud, page « Protection »", "domains": "Non filtré : accordez d'abord au nœud tous ses domaines",
            "old": "Non filtré", "refused": "Non filtré", "unpaired": "Non filtré"}
CERTIFICATES = {"mail": "messagerie et webmail", "console": "console"}
CONSOLE_VIEW = "console-nodes.json"                         # à côté de mail.json, lisible par la console


class NodesError(Exception):
    """Demande refusée (message destiné à l'administrateur)."""


# --------------------------------------------------------------------------- validation

def clean_domains(value, what: str = "Domaines") -> list:
    if not isinstance(value, list) or len(value) > MAX_DOMAINS:
        raise NodesError(f"{what} : liste invalide ({MAX_DOMAINS} au plus)")
    out = []
    for item in value:
        if not isinstance(item, str) or len(item) > 253 or not mailcfg.DOMAIN_RE.fullmatch(item) or item.rsplit(".", 1)[-1].isdigit():
            raise NodesError(f"{what} : nom invalide « {str(item)[:60]} »")
        if item.lower() not in out:
            out.append(item.lower())
    return out


def clean_address(value) -> str:
    """Adresse IPv4 d'un nœud : une seule machine, jamais la passerelle elle-même."""
    try:
        ip = ipaddress.IPv4Address(value if isinstance(value, str) else "")
    except ValueError:
        raise NodesError(f"Adresse du nœud invalide : « {str(value)[:60]} » (IPv4 attendue)") from None
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local or int(ip) == 0xFFFFFFFF:
        raise NodesError(f"L'adresse {ip} ne peut pas être celle d'un nœud Boîtes")
    return str(ip)


def clean_name(value) -> str:
    return re.sub(r"[^A-Za-z0-9.-]", "", value if isinstance(value, str) else "")[:60] or "boites"


def clean_state(raw) -> dict:
    """STATE relu et contrôlé en entier. Lève NodesError : une configuration abîmée ne doit jamais passer pour « aucun nœud », la restriction
    d'expéditeur disparaîtrait alors que l'adresse resterait de confiance."""
    try:
        state = {"used": bool(raw["used"]), "error": str(raw.get("error", ""))[:300], "grant": None, "nodes": []}
        if raw.get("grant"):
            g = raw["grant"]
            state["grant"] = {"hash": _match(HEX64, g["hash"]), "created": int(g["created"]), "expires": int(g["expires"]), "domains": clean_domains(g["domains"]),
                              "address": clean_address(g["address"]) if g["address"] else "", "actor": str(g.get("actor", ""))[:120]}
        for n in raw["nodes"]:
            state["nodes"].append({"id": _match(ID_RE, n["id"]), "slot": int(n["slot"]), "name": clean_name(n["name"]), "fingerprint": _match(HEX64, n["fingerprint"]),
                                   "address": clean_address(n["address"]), "created": int(n["created"]), "approved": clean_domains(n["approved"]),
                                   "routed": clean_domains(n["routed"]), "failed": clean_domains(n.get("failed", []))})
    except (KeyError, TypeError, ValueError, AttributeError):
        raise NodesError(f"Liste des nœuds Boîtes illisible ({ETC / 'nodes.json'})") from None
    nodes = state["nodes"]
    domains = [d for n in nodes for d in n["approved"]]
    if (len(nodes) > MAX_NODES or any(not 1 <= n["slot"] <= MAX_NODES for n in nodes) or len(set(domains)) != len(domains)
            or any(len({n[k] for n in nodes}) != len(nodes) for k in ("id", "slot", "address", "fingerprint"))):
        raise NodesError("Liste des nœuds Boîtes incohérente")
    return state


def _match(pattern, value) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError
    return value


def load_state() -> dict:
    try:
        raw = json.loads((ETC / "nodes.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        raw = {"used": False, "nodes": []}
    except (OSError, ValueError):
        raise NodesError(f"Liste des nœuds Boîtes illisible ({ETC / 'nodes.json'})") from None
    return clean_state(raw)


def write_state(state: dict) -> None:
    path = ETC / "nodes.json"
    mailcfg.write_atomic(path, json.dumps(clean_state(state), indent=1, ensure_ascii=False) + "\n", 0o640)
    with contextlib.suppress(OSError, KeyError, ImportError):
        import grp
        os.chown(path, 0, grp.getgrnam(ACCOUNT).gr_gid)
    publish_names(state)


def publish_names(state: dict) -> None:
    """Nœuds appairés, pour le menu de la console (id, nom, adresse : rien d'autre) : elle l'affiche sur chaque page et ne lance pas un programme
    root à chaque fois. Même principe que console-accounts.json. Jamais relu par root."""
    with contextlib.suppress(OSError):
        path = mailcfg.CONF_PATH.with_name(CONSOLE_VIEW)
        mailcfg.write_atomic(path, json.dumps({"nodes": [{k: n[k] for k in ("id", "name", "address")} for n in state["nodes"]]}, ensure_ascii=False) + "\n", 0o640)
        with contextlib.suppress(KeyError, ImportError):
            import grp
            os.chown(path, 0, grp.getgrnam("spambuntu").gr_gid)


def digest(secret: str) -> str:
    return hashlib.sha256(b"spambuntu-node|" + secret.encode("ascii", "replace")).hexdigest()


def list_digest(addresses) -> str:
    return hashlib.sha256("\n".join(sorted(addresses)).encode("utf-8")).hexdigest()


def _int(value, high: int = 1 << 53) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= high else 0


def clean_report(raw) -> dict:
    """Ce qu'un nœud dit de lui : des champs connus, des nombres et des mots choisis dans une liste. Un seul texte libre, borné et sans caractère
    de commande : le motif de sa mise à jour (`update.message`), à échapper à l'affichage."""
    raw = raw if isinstance(raw, dict) else {}

    def entries(key: str, limit: int) -> list:
        value = raw.get(key)
        return [v for v in value[:limit] if isinstance(v, dict)] if isinstance(value, list) else []

    def pick(value, pattern: str) -> str:
        return value if isinstance(value, str) and re.fullmatch(pattern, value) else ""
    domains = []
    for name in raw["domains"][:MAX_DOMAINS] if isinstance(raw.get("domains"), list) else []:
        with contextlib.suppress(NodesError):
            domains += [d for d in clean_domains([name]) if d not in domains]
    queue, backup, courrier, update = (raw.get(k) if isinstance(raw.get(k), dict) else {} for k in ("queue", "backup", "courrier", "update"))
    inside = courrier.get("internal")
    import spambuntu_sandbox_store as store
    return {
        "version": pick(raw.get("version"), r"[0-9A-Za-z.+-]{1,60}"), "domains": domains,
        "update": {**store.clean_update(update), "follow": update.get("follow") is True},
        "services": [{"unit": s["unit"], "state": s["state"]} for s in entries("services", 20)
                     if isinstance(s.get("unit"), str) and s["unit"] in UNITS and isinstance(s.get("state"), str) and s["state"] in UNIT_STATES],
        "queue": {k: _int(queue.get(k)) for k in ("waiting", "deferred", "oldest")},
        "disks": [{"path": d["path"], "percent": min(_int(d.get("percent")), 100), "free": _int(d.get("free")), "total": _int(d.get("total"))}
                  for d in entries("disks", len(DISKS)) if d.get("path") in DISKS],
        "courrier": {"internal": inside if isinstance(inside, str) and inside in INTERNAL else "", **{k: _int(courrier.get(k), 1_000_000) for k in ("waiting", "alerts", "held")}},
        "backup": {"state": backup.get("state") if backup.get("state") in ("ok", "failed", "never") else "", "at": _int(backup.get("at"))},
        "certificates": [{"name": c["name"], "expires": _int(c.get("expires"))} for c in entries("certificates", 4) if isinstance(c.get("name"), str) and c["name"] in CERTIFICATES],
    }


def clean_addresses(value, domains) -> list:
    """Adresses valides des domaines accordés ; le reste est écarté sans bruit."""
    allowed, out = set(domains), set()
    for item in value[:MAX_RECIPIENTS] if isinstance(value, list) else []:
        found = ADDRESS_RE.fullmatch(item) if isinstance(item, str) else None
        if found and found.group(1) in allowed:
            out.add(item)
    return sorted(out)


# --------------------------------------------------------------------------- annonces du service (répertoire qui ne nous appartient pas)

def simple(raw: bytes) -> bool:
    """Une annonce honnête contient peu d'objets. Seize mégaoctets de listes vides en coûteraient des centaines une fois lus."""
    return raw.count(b"[") + raw.count(b"{") <= 100 and raw.count(b",") <= MAX_RECIPIENTS + 1000


def spool_read(name: str, limit: int = 1 << 20, directory: Path | None = None, check=simple):
    """JSON déposé par le service, ou None. Fichier ordinaire, jamais un lien ni un tube, taille bornée."""
    try:
        fd = os.open((directory or SPOOL) / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                return None
            data = fh.read(limit + 1)
        return json.loads(data) if len(data) <= limit and check(data) else None
    except (OSError, ValueError, RecursionError):
        return None


def spool_dict(name: str, limit: int = 1 << 20) -> dict:
    data = spool_read(name, limit)
    return data if isinstance(data, dict) else {}


def spool_names(prefix: str, directory: Path | None = None) -> list:
    try:
        return sorted(p.name for p in (directory or SPOOL).iterdir() if re.fullmatch(prefix + r"-[0-9a-f]{12,64}\.json", p.name))
    except OSError:
        return []


def spool_drop(*names: str) -> None:
    for name in names:
        with contextlib.suppress(OSError):
            (SPOOL / name).unlink()


def backup_address() -> str:
    """Adresse de la passerelle de secours, écrite par root (spambuntu_secours.py) ; "" s'il n'y en a pas. Les nœuds lui ouvrent leur port 25."""
    try:
        return clean_address(json.loads((ETC / "secours.json").read_text(encoding="utf-8"))["address"])
    except (OSError, ValueError, KeyError, TypeError, NodesError):
        return ""


def last_report(node: dict, now: float) -> tuple:
    """(heure du dernier signe de vie, adresse vue, rapport nettoyé)."""
    data = spool_dict(f"report-{node['id']}.json")
    seen = _int(data.get("at"))
    address = ""
    with contextlib.suppress(NodesError):
        address = clean_address(data.get("address"))
    return (seen if seen <= now + 60 else 0), address, clean_report(data.get("report"))


def recipients_of(node: dict, domains, now: float) -> tuple:
    """(adresses valides, liste récente ?). La liste reste utile quand le nœud se tait : ses destinataires connus sont acceptés et leur
    courrier attend dans la file. Mais elle ne sert plus à refuser."""
    data, seen = spool_dict(f"recipients-{node['id']}.json", 2 * MAX_LIST), spool_dict(f"confirm-{node['id']}.json")
    fresh = seen.get("hash") == data.get("hash") and 0 <= now - _int(seen.get("at")) + 60 < STALE
    return clean_addresses(data.get("addresses"), domains), fresh


# --------------------------------------------------------------------------- effets sur la passerelle

def served(node: dict, mail: dict) -> list:
    """Domaines accordés dont le courrier part réellement vers ce nœud. Un domaine que l'administrateur a retiré de la page Messagerie, ou
    envoyé ailleurs, n'est plus concerné par la liaison."""
    relays = {d["name"]: d["relay"] for d in mail["domains"]}
    return [d for d in node["approved"] if relays.get(d) == f"{node['address']}:25"]


def returned(mail: dict, state: dict, shared=()) -> dict:
    """{identifiant du nœud: domaines dont tout le courrier lui revient}. Le nœud s'en sert pour faire passer son courrier interne par ici : un
    domaine partagé entre plusieurs serveurs (`shared`, page Connexion SMTP) partirait parfois ailleurs, il n'en fait pas partie."""
    return {n["id"]: [d for d in served(n, mail) if d not in shared] for n in state["nodes"]}


def returned_to(node: dict) -> list:
    """Ce que la dernière application a retenu pour ce nœud (fichier de root, lu par le service)."""
    try:
        data = json.loads((ETC / "served.json").read_text(encoding="utf-8"))
        return [d for d in clean_domains(data.get(node["id"], [])) if d in node["approved"]]
    except (OSError, ValueError, AttributeError, NodesError):
        return []


def tables(mail: dict, state: dict, now: float | None = None) -> dict:
    """Tables de Postfix {chemin: contenu}."""
    now = now or time.time()
    known, closed, clients, out = [], [], [], {}
    for node in state["nodes"]:
        domains = served(node, mail)
        addresses, fresh = recipients_of(node, domains, now)
        known += [f"{a} OK\n" for a in addresses]
        covered = {a.rsplit("@", 1)[1] for a in addresses}
        # Un domaine sans aucune adresse garde la vérification générale : mieux vaut cela que refuser tout son courrier.
        closed += [f"{_exactly(d)} 550 5.1.1 User unknown\n" for d in domains if fresh and d in covered]
        clients.append(f"{node['address']}/32 {sender_class(node)}\n")
        out[senders_path(node["slot"])] = HEAD + "".join(f"{_exactly(d)} OK\n" for d in domains) + "/^<>$/ OK\n"
    # « jean+factures@ » : le nœud retire l'extension, la passerelle doit chercher l'adresse sans elle.
    out |= {RECIPIENTS: HEAD + "".join(known), DOMAINS: HEAD + "".join(closed), CLIENTS: HEAD + "".join(clients),
            STRIP: HEAD + "/^([^+@]+)(\\+[^@]*)?@([^@]+)$/ ${1}@${3}\n"}
    return out


def _exactly(domain: str) -> str:
    """Motif des adresses de ce domaine. Pas de table « domaine » : Postfix l'appliquerait aussi à ses sous-domaines (smtpd_access_maps), qui
    peuvent appartenir à un autre serveur."""
    return "/@" + domain.replace(".", "\\.") + "$/"


def sender_class(node: dict) -> str:
    return f"spambuntu_node_{node['slot']}"


def senders_path(slot: int) -> str:
    return f"{POSTFIX}/node_senders_{slot}.regexp"


def class_settings(state: dict) -> dict:
    """Classes de restriction : un nœud n'envoie qu'au nom des domaines accordés (et les avis sans expéditeur)."""
    out = {"smtpd_restriction_classes": ", ".join(sender_class(n) for n in state["nodes"])}
    for n in state["nodes"]:
        out[sender_class(n)] = f"check_sender_access regexp:{senders_path(n['slot'])}, check_sender_access static:{{550 5.7.1 Sender domain not granted to this node}}"
    return out


KNOWN_MAP = f"pipemap:{{regexp:{STRIP},texthash:{RECIPIENTS}}}"


def signing_limits(mail: dict, state: dict) -> dict:
    """{adresse IP: domaines qu'elle peut faire signer}. L'adresse affichée (From) n'est pas contrôlée par Postfix : sans cette limite, un nœud
    compromis obtiendrait la signature d'un domaine d'un autre serveur."""
    return {n["address"]: served(n, mail) for n in state["nodes"]}


def refresh_tables(run=mailcfg._run) -> bool:
    """Réécrit les tables qui ont changé et recharge Postfix. Sans effet tant qu'aucun nœud n'a été appairé."""
    state = load_state()
    if not state["used"]:
        return False
    changed = False
    for name, text in tables(mailcfg.load_config(), state).items():
        path = Path(name)
        if not path.is_file() or path.read_text(encoding="utf-8", errors="replace") != text:
            mailcfg.write_atomic(path, text)
            changed = True
    if changed:
        run(["systemctl", "reload", "postfix"])
    return changed


def apply_all() -> None:
    """Même transaction que la console : rend tout, contrôle Postfix et Rspamd, recharge."""
    import spambuntu_config as config
    applier = mailcfg.Applier()
    applier.overlay = config.build_overlay()
    applier.apply(mailcfg.load_config())


def commit(state: dict, mail: dict | None = None, apply=None) -> None:
    """Installe l'état des nœuds et la configuration de messagerie ensemble, ou rien."""
    import spambuntu_config as config
    paths = (ETC / "nodes.json", mailcfg.CONF_PATH)
    before = [p.read_text(encoding="utf-8") if p.is_file() else None for p in paths]
    try:
        if mail is not None:
            mail = mailcfg.validate(mail)
        write_state(state)
        if mail is not None:
            mailcfg.write_config(mailcfg.CONF_PATH, json.dumps(mail, indent=2, ensure_ascii=False) + "\n")
        (apply or apply_all)()
    except (mailcfg.MailError, config.ConfigError, OSError) as exc:
        if before[0] is None:
            paths[0].unlink(missing_ok=True)
        else:
            write_state(json.loads(before[0]))
        if mail is not None and before[1] is not None:
            mailcfg.write_config(mailcfg.CONF_PATH, before[1])
        raise NodesError(f"La configuration de la passerelle a refusé ce changement : {exc}") from None


def route(mail: dict, node: dict, domains) -> dict:
    """Dirige ces domaines vers le nœud dans `mail` (modifié sur place). Renvoie {domaine: ancienne destination} pour ceux qui en avaient une autre."""
    replaced, target = {}, f"{node['address']}:25"
    for name in domains:
        entry = next((d for d in mail["domains"] if d["name"] == name), None)
        if entry is None:
            mail["domains"].append({"name": name, "relay": target})
        elif entry["relay"] != target:
            replaced[name], entry["relay"] = entry["relay"], target
    return replaced


def trust(mail: dict, address: str) -> None:
    if f"{address}/32" not in mail["trusted_networks"]:
        mail["trusted_networks"].append(f"{address}/32")


def distrust(mail: dict, address: str) -> str:
    """Retire l'adresse des réseaux de confiance. Renvoie le réseau plus large qui la couvre encore, s'il y en a un."""
    mail["trusted_networks"] = [n for n in mail["trusted_networks"] if n != f"{address}/32"]
    ip = ipaddress.ip_address(address)
    return next((n for n in mail["trusted_networks"] if ip in ipaddress.ip_network(n)), "")


# --------------------------------------------------------------------------- opérations

def audit(event: str, payload: dict | None, **detail) -> None:
    import spambuntu_audit as auditlog
    payload = payload or {}
    with contextlib.suppress(auditlog.AuditError, OSError):
        auditlog.Audit().append(event, str(payload.get("actor") or "systeme"), str(payload.get("ip") or ""), detail)


def find(state: dict, ident) -> dict:
    node = next((n for n in state["nodes"] if n["id"] == ident), None)
    if node is None:
        raise NodesError("Ce nœud n'est plus appairé")
    return node


def new_code(payload: dict, now: float | None = None) -> dict:
    """Code à usage unique. Seule son empreinte est gardée ; un nouveau code annule le précédent."""
    import spambuntu_sandbox_pki as pki
    import spambuntu_secours as secours
    if secours.role() == "secours":
        raise NodesError("Cette passerelle est une passerelle de secours : appairez le nœud avec la passerelle principale")
    now = int(now or time.time())
    state = load_state()
    domains = clean_domains(payload.get("domains", []), "Domaines accordés")
    address = clean_address(payload["address"]) if payload.get("address") else ""
    if len(state["nodes"]) >= MAX_NODES and address not in [n["address"] for n in state["nodes"]]:
        raise NodesError(f"{MAX_NODES} nœuds sont déjà appairés : rompez d'abord un appairage")
    init()
    code, secret = pki.new_code(pki.fingerprint((ETC / "pki" / "ca.crt").read_bytes()), pki.relay_key(ETC / "pki"))     # root vient d'écrire les deux
    state["grant"] = {"hash": digest(secret), "created": now, "expires": now + CODE_TTL, "domains": domains, "address": address, "actor": str(payload.get("actor") or "root")}
    state["error"] = ""
    write_state(state)
    audit("node.code", payload, domains=domains, address=address)
    return {"ok": True, "code": code, "expires": now + CODE_TTL, "domains": domains, "address": address}


def approve(payload: dict, apply=None) -> dict:
    state, mail = load_state(), mailcfg.load_config()
    node, wanted = find(state, payload.get("id")), clean_domains(payload.get("domains", []))
    if not wanted:
        raise NodesError("Choisissez au moins un domaine")
    for other in state["nodes"]:                                # un domaine n'a qu'un nœud
        if other is not node:
            for key in ("approved", "routed", "failed"):
                other[key] = [d for d in other[key] if d not in wanted]
    replaced = route(mail, node, wanted)
    node["approved"] = clean_domains([*node["approved"], *wanted])
    node["routed"] = clean_domains([*node["routed"], *wanted])
    node["failed"], state["error"] = [], ""
    commit(state, mail, apply)
    audit("node.approve", payload, node=node["name"], domains=wanted, replaced=replaced)
    return {"ok": True, "message": f"{', '.join(wanted)} : courrier dirigé vers {node['name']}"}


def readdress(payload: dict, apply=None) -> dict:
    """Le nœud a changé d'adresse : c'est l'administrateur qui le confirme, jamais le nœud."""
    state, mail, now = load_state(), mailcfg.load_config(), time.time()
    node, address = find(state, payload.get("id")), clean_address(payload.get("address"))
    if last_report(node, now)[1] != address or address == node["address"]:
        raise NodesError("Le nœud ne se présente plus avec cette adresse : rechargez la page")
    if any(n["address"] == address for n in state["nodes"]):
        raise NodesError("Cette adresse est celle d'un autre nœud")
    old, domains = node["address"], served(node, mail)
    distrust(mail, old)
    node["address"] = address
    route(mail, node, domains)
    trust(mail, address)
    commit(state, mail, apply)
    audit("node.address", payload, node=node["name"], before=old, after=address)
    return {"ok": True, "message": f"{node['name']} : adresse {address} adoptée"}


def remove(state: dict, node: dict, mail: dict) -> str:
    state["nodes"].remove(node)
    return distrust(mail, node["address"])


def revoke(payload: dict, apply=None) -> dict:
    state, mail = load_state(), mailcfg.load_config()
    node = find(state, payload.get("id"))
    kept, wider = served(node, mail), remove(state, node, mail)
    state["error"] = ""
    commit(state, mail, apply)
    purge(state)
    audit("node.revoke", payload, node=node["name"], address=node["address"], domains=kept)
    message = f"Appairage avec {node['name']} rompu : son certificat est refusé et il ne peut plus envoyer par cette passerelle."
    if wider:
        message += f" Attention : son adresse reste couverte par le réseau de confiance {wider} (page Messagerie)."
    if kept:
        message += f" Le courrier de {', '.join(kept)} part toujours vers {node['address']} : changez sa destination dans la page Messagerie si besoin."
    return {"ok": True, "message": message}


def accept_join(state: dict, mail: dict, name: str, now: float) -> tuple:
    """Demande d'appairage reçue par le service -> (nœud, détail pour l'audit). Le code a été vérifié par le service, il l'est de nouveau ici."""
    data, grant = spool_dict(name), state["grant"]
    if not grant or data.get("grant") != grant["hash"]:
        raise NodesError("aucun code en attente ne correspond")
    at = _int(data.get("at"))
    if not grant["created"] - 5 <= at <= grant["expires"] or not at - 5 <= now < grant["expires"] + 600:
        raise NodesError("le code avait expiré")
    address = clean_address(data.get("address"))
    if grant["address"] and address != grant["address"]:
        raise NodesError(f"demande venue de {address} au lieu de {grant['address']}")
    fingerprint = data.get("fingerprint")
    if not isinstance(fingerprint, str) or not HEX64.fullmatch(fingerprint) or any(n["fingerprint"] == fingerprint for n in state["nodes"]):
        raise NodesError("certificat inattendu")
    for old in [n for n in state["nodes"] if n["address"] == address]:              # réappairage du même nœud
        state["nodes"].remove(old)
    free = [s for s in range(1, MAX_NODES + 1) if s not in [n["slot"] for n in state["nodes"]]]
    if not free:
        raise NodesError(f"{MAX_NODES} nœuds sont déjà appairés")
    for other in state["nodes"]:
        for key in ("approved", "routed", "failed"):
            other[key] = [d for d in other[key] if d not in grant["domains"]]
    node = {"id": secrets.token_hex(6), "slot": free[0], "name": clean_name(data.get("name")), "fingerprint": fingerprint, "address": address, "created": int(now),
            "approved": grant["domains"], "routed": [], "failed": []}
    state["nodes"].append(node)
    state.update(grant=None, used=True, error="")
    trust(mail, address)
    offered = clean_report({"domains": data.get("domains")})["domains"]
    node["routed"] = [d for d in grant["domains"] if d in offered]
    return node, {"node": node["name"], "address": address, "domains": node["routed"], "replaced": route(mail, node, node["routed"])}


def sync(now: float | None = None, apply=None, run=mailcfg._run) -> dict:
    """Prend en compte les annonces : appairages, départs, domaines déjà accordés, listes de destinataires."""
    now, done = now or time.time(), []
    for name in spool_names("leave"):
        state, mail = load_state(), mailcfg.load_config()
        node = next((n for n in state["nodes"] if name == f"leave-{n['id']}.json"), None)
        if node:
            kept, wider = {**node}, remove(state, node, mail)
            if wider:
                # Sans cela, un nœud compromis se libérerait lui-même de sa restriction : ce réseau de confiance lui permettrait d'envoyer au nom de
                # n'importe qui. Il reste donc connu, sans aucun domaine, jusqu'à ce que l'administrateur rompe l'appairage ou l'appaire de nouveau.
                state["nodes"].append({**kept, "approved": [], "routed": [], "failed": []})
                state["error"] = (f"{node['name']} a rompu l'appairage, mais son adresse {node['address']} fait aussi partie du réseau de confiance {wider}. Son courrier "
                                  "sortant reste refusé : rompez l'appairage ici aussi pour lever ce blocage.")
            if not wider or node["approved"] or f"{node['address']}/32" in mailcfg.load_config()["trusted_networks"]:       # sinon déjà fait : rien à réappliquer
                commit(state, mail, apply)
                audit("node.left", None, node=node["name"], address=node["address"], **({"restricted": True} if wider else {}))
                done.append(f"{node['name']} a rompu l'appairage")
        spool_drop(name)
    for name in spool_names("join"):
        state, mail = load_state(), mailcfg.load_config()
        try:
            node, detail = accept_join(state, mail, name, now)
            commit(state, mail, apply)
            audit("node.paired", None, **detail)
            done.append(f"{node['name']} ({node['address']}) appairé")
        except NodesError as exc:
            state = load_state()
            state.update(grant=None, error=f"Dernier appairage refusé : {exc}")
            write_state(state)
            audit("node.refused", None, reason=str(exc))
            done.append(state["error"])
        spool_drop(name)
    state = load_state()
    for ident in [n["id"] for n in state["nodes"]]:             # domaine accordé d'avance, que le nœud héberge depuis
        state, mail = load_state(), mailcfg.load_config()
        node = find(state, ident)
        offered = last_report(node, now)[2]["domains"]
        todo = [d for d in node["approved"] if d in offered and d not in node["routed"] and d not in node["failed"]]
        if not todo:
            continue
        try:
            replaced = route(mail, node, todo)
            node["routed"] += todo
            commit(state, mail, apply)
            audit("node.domains", None, node=node["name"], domains=todo, replaced=replaced)
            done.append(f"{', '.join(todo)} : dirigé vers {node['name']}")
        except NodesError as exc:                               # pas de nouvel essai toutes les cinq minutes : l'administrateur décide
            state = load_state()
            find(state, ident)["failed"] += todo
            state["error"] = str(exc)
            write_state(state)
            done.append(state["error"])
    if refresh_tables(run):
        done.append("Destinataires mis à jour")
    import spambuntu_recall as recall                           # retraits de messages : réponses des nœuds
    recall.answers(now)
    purge(load_state())
    return {"ok": True, "message": " ; ".join(done) or "Rien de nouveau"}


def sync_all() -> dict:
    """systemd ne relance pas une unité déjà en cours : une annonce arrivée pendant le passage est reprise tout de suite."""
    def mark() -> int:
        with contextlib.suppress(OSError):
            return os.lstat(SPOOL / "changed").st_mtime_ns
        return 0
    messages = []
    for _ in range(5):
        before = mark()
        messages.append(sync()["message"])
        if mark() == before:
            break
    return {"ok": True, "message": " ; ".join(messages)}


def purge(state: dict) -> None:
    """Fichiers de nœuds qui ne sont plus appairés ; ordres et réponses que plus personne n'attend (programme root arrêté net)."""
    import spambuntu_nodes_orders as orders
    known = {n["id"] for n in state["nodes"]}
    spool_drop(*(name for kind in ("report", "recipients", "confirm", "recall", "waiting") for name in spool_names(kind) if name.split("-", 1)[1][:-5] not in known))
    for path in (*(SPOOL / n for n in spool_names("result")), *orders.ORDERS.glob("*.json")):
        with contextlib.suppress(OSError):
            if time.time() - os.lstat(path).st_mtime > 600:
                path.unlink()


# --------------------------------------------------------------------------- supervision

def supervision(now: float | None = None) -> list:
    """État annoncé par chaque nœud, pour la page Supervision et les alertes. Ne lève jamais."""
    now, out = now or time.time(), []
    try:
        state = load_state()
    except NodesError:
        return []
    for node in state["nodes"]:
        seen, address, report = last_report(node, now)
        out.append({"id": node["id"], "name": node["name"], "address": node["address"], "address_seen": address, "created": node["created"], "last_seen": seen,
                    "online": bool(seen) and now - seen < SILENT, **report})
    return out


def connections(now: float | None = None) -> list:
    """Lignes de la rubrique « Connexions » de la page Supervision."""
    now, out = now or time.time(), []
    for n in supervision(now):
        minutes = int((now - (n["last_seen"] or n["created"])) // 60)
        waiting = not n["last_seen"] and minutes * 60 < SILENT
        update = update_of(n, now)
        late = n["online"] and update["state"] == "failed"
        detail = (f"Mise à jour en échec : {update['message'][:160]}" if late else "Actif" if n["online"] else "Vient d'être appairé" if waiting else
                  f"Muet depuis {minutes} minutes")
        out.append({"key": f"node:{n['id']}", "name": "Nœud Boîtes", "target": f"{n['name']} ({n['address']})", "ms": 0, "at": int(now),
                    "state": "warn" if late or waiting and not n["online"] else "ok" if n["online"] else "error", "detail": detail})
    return out


def problems(node: dict, limits: dict, now: float) -> list:
    """Problèmes annoncés par un nœud : [(surveillance, clé, gravité, titre, détail)], avec les seuils des alertes de la passerelle. Un nœud
    muet n'en a qu'un, signalé par la rubrique « Connexions » : son dernier état connu ne dit plus rien."""
    if not node["online"]:
        return []
    out, name = [], f"Nœud Boîtes {node['name']}"
    for s in node["services"]:
        if s["state"] in ("failed", "inactive"):
            out.append(("service", s["unit"], "critical" if s["unit"] in ("dovecot.service", "postfix.service") else "warning",
                        f"{name} : service « {UNITS[s['unit']]} » arrêté", "Voir la page « Nœuds » de la console."))
    if node["queue"]["waiting"] > limits["queue_max"]:
        out.append(("queue", "length", "warning", f"{name} : {node['queue']['waiting']} messages en attente d'envoi", f"Seuil : {limits['queue_max']}."))
    for d in node["disks"]:
        if d["percent"] >= limits["disk_percent"]:
            out.append(("disk", d["path"], "critical" if d["percent"] >= 95 else "warning", f"{name} : le disque de {d['path']} est plein à {d['percent']} %", ""))
    for c in node["certificates"]:
        days = int((c["expires"] - now) // 86400)
        if days < limits["certificate_days"]:
            when = "expiré" if days < 0 else f"expire dans {days} jour(s)"
            out.append(("certificate", c["name"], "critical" if days <= 3 else "warning", f"{name} : certificat ({CERTIFICATES[c['name']]}) {when}", ""))
    courrier = node["courrier"]
    if courrier["alerts"] or courrier["held"]:
        held = f"{courrier['held']} compte(s) dont les envois attendent. " if courrier["held"] else ""
        out.append(("compromise", "accounts", "critical" if courrier["held"] else "warning", f"{name} : {courrier['alerts']} alerte(s) sur des comptes peut-être compromis",
                    f"{held}Voir la console du nœud, page « Protection », « Comptes surveillés »."))
    backup = node["backup"]
    if backup["state"] == "failed":
        out.append(("backup", "last", "warning", f"{name} : la dernière sauvegarde a échoué", "Le motif est affiché dans la page de ce nœud, rubrique « Nœuds »."))
    elif now - max(backup["at"], node["created"]) > BACKUP_LATE and backup["state"]:
        out.append(("backup", "last", "warning", f"{name} : aucune sauvegarde réussie depuis plus de 48 heures", ""))
    return out


def installed_version() -> str:
    try:
        return (HERE.parent / "VERSION").read_text(encoding="utf-8").strip()[:60]
    except (OSError, UnicodeDecodeError):
        return ""


def update_of(node: dict, now: float) -> dict:
    """Où en est un nœud par rapport à la version de la passerelle : `state` (« current », « pending », « updating », « failed »), `version` visée,
    `message`, `at`, `follow` (suit-il de lui-même ?)."""
    import spambuntu_sandbox_store as store
    mine, follow = installed_version(), node["update"]["follow"]
    seen = store.update_view({"version": node["version"], "update": node["update"]}, mine, now, follow, who="Ce nœud")
    return {"state": seen["update"], "version": mine, "message": seen["update_message"], "at": seen["updated_at"], "follow": follow}


def view(now: float | None = None) -> dict:
    """Tout ce qu'affiche la page « Nœuds ». Ni empreinte de code, ni adresse de destinataire."""
    import spambuntu_config as config
    import spambuntu_dkim as dkimkeys
    import spambuntu_nodes_orders as orders
    now, state, mail = now or time.time(), load_state(), mailcfg.load_config()
    try:
        limits = config.load("alerts")
    except config.ConfigError:
        limits = config.get("alerts").validate({})
    live, out = {n["id"]: n for n in supervision(now)}, []
    relays = {d["name"]: d["relay"] for d in mail["domains"]}
    for node in state["nodes"]:
        domains, info = served(node, mail), live[node["id"]]
        addresses, fresh = recipients_of(node, domains, now)
        signed = dkimkeys.active_keys(domains) if domains else {}
        out.append({**info, "listening": now - _int(spool_dict(f"waiting-{node['id']}.json").get("at")) <= orders.PRESENT, "update": update_of(info, now),
                    "domains": [{"name": d, "recipients": sum(a.endswith("@" + d) for a in addresses), "signed": d in signed} for d in domains],
                    "waiting": [{"name": d, "relay": relays.get(d, "")} for d in info["domains"] if d not in domains],
                    "absent": [d for d in node["approved"] if d not in domains and d not in info["domains"]], "fresh": fresh,
                    "moved": info["online"] and info["address_seen"] not in ("", node["address"]),
                    "trusted": f"{node['address']}/32" in mail["trusted_networks"],
                    "problems": [{"severity": p[2], "title": p[3], "detail": p[4]} for p in problems(info, limits, now)]})
    grant = state["grant"]
    return {"ok": True, "nodes": out, "error": state["error"], "port": PORT, "max": MAX_NODES, "version": installed_version(),
            "grant": {k: grant[k] for k in ("expires", "domains", "address")} if grant and grant["expires"] > now else None}


# --------------------------------------------------------------------------- ligne de commande

def init() -> None:
    import spambuntu_sandbox_pki as pki
    ETC.mkdir(mode=0o750, parents=True, exist_ok=True)
    try:
        import spambuntu_nodes_orders as orders
        pki.init(ETC / "pki", ACCOUNT, SERVER_NAME, "Boites Spambuntu")
        public = pki.signing_key(orders.KEY)                        # le service l'annonce aux nœuds, le code d'appairage la garantit
        if pki.relay_key(ETC / "pki") != public:
            mailcfg.write_atomic(ETC / "pki" / "relay.pub", public.decode("ascii"))
    except (pki.PkiError, OSError) as exc:
        raise NodesError(f"Autorité interne impossible à créer : {exc}") from None
    with contextlib.suppress(NodesError):                       # après une restauration ou une mise à jour
        publish_names(load_state())


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-nodes", description=__doc__.split("\n\n")[0])
    ap.add_argument("cmd", choices=("list", "pair", "approve", "readdress", "revoke", "order", "sync", "init"))
    cmd = ap.parse_args(argv).cmd
    try:
        if os.geteuid() != 0:
            raise NodesError("Cette commande doit être exécutée en root")
        import spambuntu_audit as auditlog
        import spambuntu_config as config
        try:
            if cmd == "list":
                result = view()
            elif cmd == "init":
                init()
                result = {"ok": True}
            elif cmd == "order":                                    # hors du verrou de configuration : il peut attendre un nœud deux minutes
                import spambuntu_nodes_orders as orders
                result = orders.run(auditlog.read_stdin(orders.MAX_ORDER))
            else:
                payload = {} if cmd == "sync" else auditlog.read_stdin()
                with mailcfg.lock():                            # jamais pendant une application de la configuration
                    result = sync_all() if cmd == "sync" else {"pair": new_code, "approve": approve, "readdress": readdress, "revoke": revoke}[cmd](payload)
        except (mailcfg.MailError, config.ConfigError, auditlog.AuditError, OSError) as exc:
            raise NodesError(str(exc)) from None
    except NodesError as exc:
        result = {"ok": False, "error": str(exc)}
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.modules.setdefault("spambuntu_nodes", sys.modules[__name__])        # les sections importent ce module-ci, pas une copie
    sys.exit(main())
