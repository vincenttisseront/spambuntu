#!/usr/bin/env python3
"""Synchronisation de l'annuaire (LDAP, Active Directory) et table des destinataires valides. Sortie : JSON.

  spambuntu-directory sync [--if-due]        lit l'annuaire et met à jour les destinataires (root)
  spambuntu-directory accept                 accepte une synchronisation retenue par le garde-fou (root)
  spambuntu-directory test                   essaie les réglages déposés par la console, sans rien changer (root)
  spambuntu-directory status                 dernier état

Fichiers, dans /var/lib/spambuntu/directory (lisible par la console) :
  ldap.json         ce que lisent les règles et les autres composants : utilisateurs et groupes (annuaire + saisie manuelle)
  source.json       dernier contenu accepté de l'annuaire ; pending.json : contenu retenu par le garde-fou ; state.json : état

Garde-fou : une réponse vide, une erreur ou une forte baisse ne remplace jamais la liste précédente. Sinon une panne de l'annuaire
ferait refuser tout le courrier.
"""
from __future__ import annotations

import argparse
import collections
import contextlib
import json
import os
import re
import ssl
import sys
import time
import unicodedata
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
sys.path[:0] = [str(HERE), str(HERE.parent / "config"), str(HERE.parent / "common")]
import spambuntu_events as events  # noqa: E402
import spambuntu_mail as mailcfg  # noqa: E402

STATE_DIR = Path("/var/lib/spambuntu/directory")
TEST_REQUEST = Path("/var/lib/spambuntu/conf/user/directory-test.json")
SYSTEM_CA = "/etc/ssl/certs/ca-certificates.crt"
MAX_ENTRIES, MAX_GROUPS, MAX_DEPTH = 200000, 10000, 10
CONNECT_TIMEOUT, READ_TIMEOUT = 8, 30
# Plus large que l'adresse saisie dans la console : un annuaire contient des adresses comme « o'brien@ ».
ADDRESS_RE = re.compile(r"[a-z0-9!$%&'*+/=?^_`{|}~.-][a-z0-9!#$%&'*+/=?^_`{|}~.-]{0,63}@[a-z0-9-]+(?:\.[a-z0-9-]+)+")
ATTRIBUTES_ID = ("uid", "sAMAccountName")


class DirectoryError(Exception):
    """Annuaire injoignable, réponse refusée (message destiné à l'administrateur)."""


# --------------------------------------------------------------------------- lecture et fusion (sans réseau)

def load_source(directory: Path | None = None) -> dict | None:
    data = mailcfg.read_json(Path(directory or STATE_DIR) / "source.json", None)
    return data if isinstance(data, dict) and isinstance(data.get("users"), dict) else None


def merge(source: dict | None, manual: list) -> dict:
    """Contenu commun : {"synced_at", "users", "groups"}. Un destinataire saisi à la main l'emporte sur l'annuaire."""
    source = source or {}
    users = {a: {"name": u.get("name", ""), "aliases": list(u.get("aliases", []))} for a, u in source.get("users", {}).items()}
    for item in manual:
        users[item["address"]] = {"name": item["name"], "aliases": list(item["aliases"])}
    groups = {gid: {"name": g.get("name", gid), "members": list(g.get("members", [])), **({"addresses": g["addresses"]} if g.get("addresses") else {})}
              for gid, g in source.get("groups", {}).items()}
    return {"synced_at": int(source.get("synced_at", 0)), "users": users, "groups": groups}


def addresses(data: dict) -> set:
    """Toutes les adresses valides : utilisateurs, alias, groupes."""
    out = set()
    for address, user in data["users"].items():
        out.update((address, *user["aliases"]))
    for group in data["groups"].values():
        out.update(group.get("addresses", []))
    return {a for a in out if ADDRESS_RE.fullmatch(a)}


def recipient_tables(domains: list, data: dict) -> tuple:
    """(table stricte, table des adresses connues) pour Postfix. Un domaine sans aucune adresse connue reste entièrement accepté dans
    la table stricte : un annuaire qui ne le couvre pas ne doit pas faire refuser son courrier."""
    wanted, by_domain = set(domains), {}
    for address in addresses(data):
        domain = address.rsplit("@", 1)[1]
        if domain in wanted:
            by_domain.setdefault(domain, set()).add(address)
    head, strict, known = "# Géré par Spambuntu : ne pas modifier\n", [], []
    for domain in sorted(wanted):
        found = by_domain.get(domain)
        if not found:
            strict.append(f"@{domain} OK\n")
            continue
        lines = [f"{a} OK\n" for a in sorted(found | {f"postmaster@{domain}"})]
        strict += lines
        known += lines
    return head + "".join(strict), head + "".join(known)


def slug(name: str) -> str:
    text = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", "-", text).strip("-")[:48] or "groupe"


def held_back(new: int, old: int, max_drop: int) -> str:
    """Motif de refus d'une synchronisation, ou "" si elle est acceptable."""
    if new == 0:
        return "L'annuaire n'a renvoyé aucune adresse"
    lost = old - new
    if lost > max(2, old * max_drop / 100):
        return f"L'annuaire ne contient plus que {new} utilisateurs au lieu de {old} (baisse de {round(100 * lost / old)} %)"
    return ""


def installed_table() -> str:
    try:
        return (mailcfg.POSTFIX_DIR / "recipients").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def sharp_drop(old: str, new: str, max_drop: int) -> str:
    """Un changement de réglage (annuaire désactivé, saisie effacée) ferait-il perdre d'un coup les adresses d'un domaine ?"""
    def count(table: str) -> collections.Counter:
        return collections.Counter(line.split(" ", 1)[0].rsplit("@", 1)[-1] for line in table.splitlines() if "@" in line and not line.startswith(("#", "@")))
    before, after = count(old), count(new)
    for domain, had in before.items():
        if after[domain] and had - after[domain] > max(2, had * max_drop / 100):
            return f"{had - after[domain]} adresses de {domain} ne seraient plus connues"
    return ""


# --------------------------------------------------------------------------- LDAP

def _connect(cfg: dict, host: str):
    import ldap3
    tls = None
    if cfg["security"] != "none":
        extra = {"ca_certs_data": Path(SYSTEM_CA).read_text(encoding="ascii", errors="ignore") + cfg["private_ca"]} if cfg["private_ca"] else {"ca_certs_file": SYSTEM_CA}
        tls = ldap3.Tls(validate=ssl.CERT_REQUIRED if cfg["verify"] else ssl.CERT_NONE, **extra)
    server = ldap3.Server(host, port=cfg["port"] or (636 if cfg["security"] == "ldaps" else 389), use_ssl=cfg["security"] == "ldaps", tls=tls,
                          connect_timeout=CONNECT_TIMEOUT, get_info=ldap3.NONE)
    conn = ldap3.Connection(server, user=cfg["bind_dn"] or None, password=cfg["bind_password"] or None, read_only=True, auto_referrals=False,
                            receive_timeout=READ_TIMEOUT, auto_range=True, raise_exceptions=True)
    conn.open()
    if cfg["security"] == "starttls":
        conn.start_tls()
    conn.bind()
    return conn


def _explain(exc: Exception) -> str:
    """Message court et sans secret pour une erreur ldap3."""
    name, text = type(exc).__name__, re.sub(r"\s+", " ", str(exc))[:200]
    known = {"LDAPInvalidCredentialsResult": "compte ou mot de passe refusé", "LDAPNoSuchObjectResult": "la base de recherche n'existe pas",
             "LDAPInvalidFilterError": "filtre invalide", "LDAPInsufficientAccessRightsResult": "droits insuffisants pour ce compte",
             "LDAPOperationsErrorResult": "l'annuaire demande une authentification", "LDAPStrongerAuthRequiredResult": "l'annuaire exige une connexion chiffrée",
             "LDAPSocketReceiveError": "l'annuaire ne répond plus", "LDAPResponseTimeoutError": "l'annuaire ne répond plus", "LDAPInvalidDnError": "nom distinctif invalide"}
    if name in known:
        return known[name]
    if "CERTIFICATE_VERIFY_FAILED" in text or "certificate" in text.lower():
        return "certificat du serveur refusé : importez l'autorité qui l'a signé, ou vérifiez le nom du serveur"
    if "SocketOpenError" in name or "timed out" in text or "refused" in text:
        return "connexion impossible (serveur, port ou pare-feu)"
    return f"{name} : {text}"


def _values(entry: dict, attribute: str) -> list:
    raw = entry.get("raw_attributes") or {}
    found = next((v for k, v in raw.items() if k.lower() == attribute.lower()), [])
    return [v.decode("utf-8", "replace") for v in (found if isinstance(found, list) else [found]) if isinstance(v, bytes)]


def _mail(value: str) -> str:
    """Adresse d'une valeur « SMTP:marie@exemple.fr », « smtp:… » ou « marie@exemple.fr » ; "" pour x500:, sip:…"""
    prefix, sep, rest = value.strip().partition(":")
    if sep:
        if prefix.lower() != "smtp":
            return ""
        value = rest
    value = value.strip()
    if not value.isascii():                              # le signe Kelvin s'abaisserait en « k » : ce serait l'adresse de quelqu'un d'autre
        return ""
    value = value.lower()
    return value if ADDRESS_RE.fullmatch(value) else ""


def _search(conn, cfg: dict, filter_text: str, attributes: list, limit: int):
    count = 0
    for entry in conn.extend.standard.paged_search(cfg["base_dn"], filter_text, search_scope="SUBTREE", attributes=attributes, paged_size=500, generator=True):
        if entry.get("type") != "searchResEntry":
            continue                                     # renvoi vers un autre serveur : jamais suivi
        count += 1
        if count > limit:
            raise DirectoryError(f"Plus de {limit} entrées : affinez le filtre ou la base de recherche")
        yield entry
    # ldap3 ne signale pas une réponse tronquée : elle ferait refuser le courrier des personnes manquantes.
    code = (conn.result or {}).get("result", 0)
    if code in (3, 4, 11):
        raise DirectoryError(f"L'annuaire a tronqué sa réponse à {count} entrées (limite de nombre ou de durée) : relevez la limite accordée au compte de lecture")
    if code not in (0, 10):
        raise DirectoryError(f"L'annuaire a interrompu la recherche ({(conn.result or {}).get('description', code)})")


def read_directory(cfg: dict, conn, extra: tuple = ()) -> dict:
    """Utilisateurs et groupes : {"synced_at", "users", "groups", "ignored"}. `extra` : attributs supplémentaires à rendre bruts, avec le DN,
    dans « raw » (nœud Boîtes : identifiant permanent, état du compte)."""
    users, by_dn, by_id, ignored = {}, {}, {}, 0
    wanted = list(dict.fromkeys([cfg["name_attribute"], cfg["mail_attribute"], *cfg["alias_attributes"], *ATTRIBUTES_ID, *extra]))
    for entry in _search(conn, cfg, cfg["user_filter"], wanted, MAX_ENTRIES):
        proxies = [v for attribute in cfg["alias_attributes"] for v in _values(entry, attribute)]
        primary = next((m for m in map(_mail, _values(entry, cfg["mail_attribute"])) if m), "")
        primary = primary or next((m for v in proxies if v.startswith("SMTP:") and (m := _mail(v))), "") or next((m for m in map(_mail, proxies) if m), "")
        if not primary:
            ignored += 1
            continue
        aliases = sorted({m for m in map(_mail, [*proxies, *_values(entry, cfg["mail_attribute"])]) if m and m != primary})
        name = re.sub(r"[\x00-\x1f\x7f]+", " ", (_values(entry, cfg["name_attribute"]) or [""])[0]).strip()[:120]
        info = {"name": name, "aliases": aliases[:200]}
        if extra:
            raw = {k.lower(): v if isinstance(v, list) else [v] for k, v in (entry.get("raw_attributes") or {}).items()}
            info["raw"] = {"dn": entry["dn"], **{a: raw.get(a.lower(), []) for a in (*ATTRIBUTES_ID, *extra)}}
        if users.setdefault(primary, info) is not info and extra:
            users[primary].setdefault("rivals", []).append(info)        # même adresse sur deux entrées : l'appelant tranche
        by_dn[entry["dn"].lower()] = primary
        for attribute in ATTRIBUTES_ID:
            for value in _values(entry, attribute):
                by_id[value.lower()] = primary
    raw_groups = {}
    if cfg["group_filter"]:
        attributes = list(dict.fromkeys(["cn", cfg["mail_attribute"], *cfg["alias_attributes"], cfg["member_attribute"]]))
        for entry in _search(conn, cfg, cfg["group_filter"], attributes, MAX_GROUPS):
            mails = {m for m in map(_mail, [*_values(entry, cfg["mail_attribute"]), *(v for a in cfg["alias_attributes"] for v in _values(entry, a))]) if m}
            raw_groups[entry["dn"].lower()] = {"name": (_values(entry, "cn") or [entry["dn"]])[0][:120], "addresses": sorted(mails),
                                               "raw": [v.lower() for v in _values(entry, cfg["member_attribute"])]}

    def members(dn: str, seen: set, depth: int) -> set:
        out = set()
        for value in raw_groups[dn]["raw"]:
            if value in by_dn or value in by_id:
                out.add(by_dn.get(value) or by_id[value])
            elif value in raw_groups and value not in seen and depth < MAX_DEPTH:
                seen.add(value)
                out |= members(value, seen, depth + 1)
        return out

    groups: dict = {}
    for dn in sorted(raw_groups):
        group, found = raw_groups[dn], sorted(members(dn, {dn}, 0))
        if not found and not group["addresses"]:
            continue
        gid = base = slug(group["name"])
        number = 2
        while gid in groups:                             # deux groupes de même nom dans des unités différentes
            gid, number = f"{base}-{number}", number + 1
        groups[gid] = {"name": group["name"], "members": found, "addresses": group["addresses"]}
    return {"synced_at": int(time.time()), "users": users, "groups": groups, "ignored": ignored}


def fetch(cfg: dict, connect=_connect, extra: tuple = ()) -> tuple:
    """(contenu, serveur utilisé) ; essaie les serveurs dans l'ordre."""
    errors = []
    for host in cfg["servers"]:
        conn = None
        try:
            conn = connect(cfg, host)
            return read_directory(cfg, conn, extra), host
        except DirectoryError:
            raise
        except ImportError:
            raise DirectoryError("Le paquet python3-ldap3 n'est pas installé") from None
        except Exception as exc:                         # ldap3 lève des dizaines de types d'exceptions ; aucune ne doit arrêter la minuterie
            errors.append(f"{host} : {_explain(exc)}")
        finally:
            if conn is not None:
                with contextlib.suppress(Exception):
                    conn.unbind()
    raise DirectoryError(" ; ".join(errors) or "Aucun serveur LDAP indiqué")


# --------------------------------------------------------------------------- synchronisation

def _write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    mailcfg.write_atomic(path, json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n", 0o640)
    with contextlib.suppress(OSError, KeyError, ImportError):
        import grp
        os.chown(path, -1, grp.getgrnam("spambuntu").gr_gid)


def publish(cfg: dict, directory: Path | None = None) -> dict:
    """Écrit ldap.json (annuaire accepté + saisie manuelle)."""
    directory = Path(directory or STATE_DIR)
    data = merge(load_source(directory) if cfg["enabled"] else None, cfg["recipients"])
    _write(directory / "ldap.json", data)
    return data


def _save_state(directory: Path, **values) -> dict:
    state = {**(mailcfg.read_json(directory / "state.json", {}) or {}), **values}
    _write(directory / "state.json", state)
    return state


def _install_tables(data: dict, run=mailcfg._run) -> bool:
    """Met à jour les tables de Postfix si elles changent. Renvoie True si elles ont changé."""
    domains = [d["name"] for d in mailcfg.load_config()["domains"]]
    changed = False
    for name, text in zip(("recipients", "recipients_ok"), recipient_tables(domains, data)):
        path = mailcfg.POSTFIX_DIR / name
        if not path.is_file() or path.read_text(encoding="utf-8", errors="replace") != text:
            mailcfg.write_atomic(path, text)
            changed = True
    if changed:
        run(["systemctl", "reload", "postfix"])
    return changed


def sync(cfg: dict, *, directory: Path | None = None, reader=fetch, install=_install_tables, now: float | None = None) -> dict:
    """Une synchronisation complète. Ne lève jamais : le résultat est dans l'état renvoyé et enregistré."""
    directory, now = Path(directory or STATE_DIR), int(now or time.time())
    if not cfg["enabled"]:
        return {"ok": False, "error": "La synchronisation avec un annuaire n'est pas activée"}
    old = load_source(directory)
    try:
        new, host = reader(cfg)
    except DirectoryError as exc:
        return _save_state(directory, ok=False, at=now, message=f"{exc}. La liste précédente reste utilisée." if old else str(exc), held=False)
    reason = held_back(len(new["users"]), len(old["users"]) if old else 0, cfg["max_drop"])
    if reason:
        if new["users"]:
            _write(directory / "pending.json", new)
        return _save_state(directory, ok=False, at=now, message=reason + ". " + ("La liste précédente reste utilisée." if old else "Vérifiez le filtre et la base."),
                           held=bool(new["users"]), held_users=len(new["users"]))
    return _accept(cfg, new, directory, install, now, host)


def _accept(cfg: dict, new: dict, directory: Path, install, now: int, host: str = "") -> dict:
    _write(directory / "source.json", new)
    with contextlib.suppress(OSError):
        (directory / "pending.json").unlink()
    data = publish(cfg, directory)
    install(data)
    return _save_state(directory, ok=True, at=now, message=f"{len(new['users'])} utilisateurs et {len(new['groups'])} groupes", held=False, success_at=now,
                       users=len(new["users"]), groups=len(new["groups"]), addresses=len(addresses(data)), ignored=new.get("ignored", 0), server=host)


def due(cfg: dict, directory: Path | None = None, now: float | None = None) -> bool:
    state = mailcfg.read_json(Path(directory or STATE_DIR) / "state.json", {}) or {}
    return cfg["enabled"] and (now or time.time()) - state.get("at", 0) >= cfg["interval"] * 60 - 60


def preview(data: dict, host: str) -> dict:
    return {"ok": True, "server": host, "users": len(data["users"]), "groups": len(data["groups"]), "ignored": data["ignored"],
            "sample": [{"address": a, "name": u["name"], "aliases": u["aliases"][:5]} for a, u in list(data["users"].items())[:12]],
            "group_sample": [{"id": gid, "name": g["name"], "members": len(g["members"])} for gid, g in list(data["groups"].items())[:8]]}


SAME_SERVER = ("servers", "port", "security", "verify", "bind_dn", "private_ca")


def test_request(path: Path | None = None, reader=fetch) -> dict:
    """Essaie les réglages déposés par la console. Le mot de passe enregistré n'est réutilisé que vers le même serveur : sinon un
    essai suffirait à l'envoyer ailleurs."""
    import spambuntu_config as config
    path = Path(path or TEST_REQUEST)
    try:
        raw = mailcfg.read_request(path)
    finally:
        with contextlib.suppress(OSError):
            path.unlink()
    stored = config.load("directory", secrets_dir=config.SECRETS_DIR)
    cfg = config.get("directory").validate({**raw, "enabled": True})
    if not cfg["bind_password"] and cfg["bind_dn"]:
        if any(cfg[key] != stored[key] for key in SAME_SERVER) or not stored["bind_password"]:
            raise DirectoryError("Saisissez le mot de passe du compte de lecture : le serveur ou le compte a changé")
        cfg["bind_password"] = stored["bind_password"]
    data, host = reader(cfg)
    return preview(data, host)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-directory", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sync", help="synchroniser maintenant")
    s.add_argument("--if-due", action="store_true", help="seulement si l'intervalle est écoulé (minuterie)")
    sub.add_parser("accept", help="accepter la synchronisation retenue")
    sub.add_parser("test", help="essayer les réglages déposés par la console")
    sub.add_parser("status", help="dernier état")
    args = ap.parse_args(argv)
    if args.cmd == "status":
        print(json.dumps({"ok": True, "state": mailcfg.read_json(STATE_DIR / "state.json", None)}, ensure_ascii=False))
        return 0
    if os.geteuid() != 0:
        print(json.dumps({"ok": False, "error": "Cette commande doit être exécutée en root"}, ensure_ascii=False))
        return 1
    import spambuntu_config as config
    try:
        if args.cmd == "test":
            result = test_request()
        else:
            cfg = config.load("directory", secrets_dir=config.SECRETS_DIR)
            if args.cmd == "sync" and args.if_due and not due(cfg):
                return 0

            def install(data):
                with mailcfg.lock():                     # jamais pendant une application de la configuration
                    _install_tables(data)
            if args.cmd == "sync":
                result = sync(cfg, install=install)
                if not result["ok"] and cfg["enabled"]:  # pour les alertes et l'export
                    events.emit("directory", "held" if result.get("held") else "sync_failed", detail={"message": result.get("message", "")})
            else:
                pending = mailcfg.read_json(STATE_DIR / "pending.json", None)
                if not isinstance(pending, dict) or not pending.get("users"):
                    raise DirectoryError("Aucune synchronisation n'est en attente")
                result = _accept(cfg, pending, STATE_DIR, install, int(time.time()))
    except (DirectoryError, config.ConfigError, mailcfg.MailError) as exc:
        result = {"ok": False, "error": str(exc)}
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result.get("ok") or args.cmd == "test" else 1


if __name__ == "__main__":
    sys.exit(main())
