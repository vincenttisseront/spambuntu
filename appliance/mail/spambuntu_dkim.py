#!/usr/bin/env python3
"""Clés DKIM de l'appliance : création, import, activation, rotation, suppression.

  spambuntu-dkim list                                                   clés connues (jamais les clés privées)
  spambuntu-dkim generate --domain D --selector S --type rsa2048        nouvelle clé, en attente de publication
  spambuntu-dkim import --domain D --selector S --upload ID             clé déposée par la console
  spambuntu-dkim check --domain D --selector S                          compare l'enregistrement DNS à la clé
  spambuntu-dkim activate --domain D --selector S [--force]             signe avec cette clé ; l'ancienne est retirée
  spambuntu-dkim delete --domain D --selector S [--force]
  spambuntu-dkim tick                                                   minuterie : DNS, activation, fin de recouvrement

Programme root : la console ne l'appelle que par sudo, sous-commande par sous-commande, et ne voit que des clés publiques.
Les clés privées sont dans KEY_DIR, en 0640 root:_rspamd. L'état (keys.json) y est lisible par tous : il ne contient rien
de secret. Une clé est « pending » (à publier), « active » (elle signe), « retired » (l'ancienne, gardée quelques jours
pour pouvoir y revenir) puis « expired » (clé privée effacée, l'enregistrement DNS peut être retiré).
Un domaine peut avoir une clé active par famille : RSA (acceptée partout) et Ed25519 (en complément).
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import json
import os
import re
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "config"), str(HERE.parent / "common")]
import spambuntu_dnscheck as dnscheck  # noqa: E402
import spambuntu_events as events  # noqa: E402
import spambuntu_mail as mailcfg  # noqa: E402

KEY_DIR = Path("/var/lib/spambuntu/dkim")
UPLOAD_DIR = Path("/var/lib/spambuntu/conf/user")
KEY_GROUP = "_rspamd"
TYPES = {"rsa2048": ("rsa", 2048), "rsa3072": ("rsa", 3072), "rsa4096": ("rsa", 4096), "ed25519": ("ed25519", 256)}
STATES = ("pending", "active", "retired", "expired")
MAX_KEYS = 400
MAX_PER_DOMAIN = 10
UPLOAD_RE = re.compile(r"[0-9a-f]{32}")
UPLOAD_MAX = 32 * 1024


class DkimError(Exception):
    """Opération refusée (message destiné à l'administrateur)."""


# --------------------------------------------------------------------------- état

def key_path(domain: str, selector: str) -> Path:
    """Le trait de soulignement n'existe ni dans un domaine ni dans un sélecteur : le nom est sans ambiguïté."""
    return KEY_DIR / f"{domain}_{selector}.key"


def load_keys(directory: Path | None = None) -> list:
    """Clés connues. Fichier absent ou abîmé : aucune (la signature s'arrête, le courrier continue de passer)."""
    data = mailcfg.read_json((directory or KEY_DIR) / "keys.json", {})
    keys = data.get("keys") if isinstance(data, dict) else None
    out = []
    for k in keys if isinstance(keys, list) else []:
        if (isinstance(k, dict) and k.get("state") in STATES and k.get("type") in ("rsa", "ed25519") and isinstance(k.get("public"), str)
                and re.fullmatch(r"[A-Za-z0-9+/=]{40,1200}", k["public"]) and mailcfg.DOMAIN_RE.fullmatch(str(k.get("domain")))
                and dnscheck.SELECTOR_RE.fullmatch(str(k.get("selector")))):
            out.append(k)
    return out


def _save(keys: list) -> None:
    mailcfg.write_atomic(KEY_DIR / "keys.json", json.dumps({"version": 1, "keys": keys}, indent=1, ensure_ascii=False) + "\n", 0o644)


def active_keys(domains, directory: Path | None = None) -> dict:
    """{domaine: [clés qui signent]} pour les domaines demandés ; RSA d'abord."""
    out: dict = {}
    for key in sorted(load_keys(directory), key=lambda k: k["type"] != "rsa"):
        if key["state"] == "active" and key["domain"] in domains:
            out.setdefault(key["domain"], []).append(key)
    return out


def find(keys: list, domain: str, selector: str) -> dict:
    for key in keys:
        if key["domain"] == domain and key["selector"] == selector:
            return key
    raise DkimError(f"Aucune clé « {selector} » pour {domain}")


def check_name(domain: str, selector: str, domains=None) -> tuple:
    domain, selector = str(domain).strip().lower(), str(selector).strip().lower()
    if len(domain) > 253 or not mailcfg.DOMAIN_RE.fullmatch(domain):
        raise DkimError("Domaine invalide")
    if domains is not None and domain not in domains:
        raise DkimError(f"{domain} n'est pas un domaine protégé : ajoutez-le d'abord dans la page Messagerie")
    if len(selector) > 63 or not dnscheck.SELECTOR_RE.fullmatch(selector):
        raise DkimError("Sélecteur invalide : lettres, chiffres, tirets (63 caractères au plus)")
    return domain, selector


# --------------------------------------------------------------------------- clés

def _crypto():
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
    except ImportError:
        raise DkimError("Le paquet python3-cryptography manque : relancez la mise à jour de l'appliance") from None
    return serialization, rsa, ed25519


def new_key(kind: str) -> tuple:
    """(type, bits, clé publique base64, contenu du fichier de clé privée)."""
    if kind not in TYPES:
        raise DkimError("Type de clé inconnu")
    _, rsa, ed25519 = _crypto()
    family, bits = TYPES[kind]
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits) if family == "rsa" else ed25519.Ed25519PrivateKey.generate()
    return export(key)


def export(key) -> tuple:
    """Formats attendus par Rspamd : PEM pour RSA, graine de 32 octets en base64 pour Ed25519."""
    ser, rsa, ed25519 = _crypto()
    if isinstance(key, rsa.RSAPrivateKey):
        if not 1024 <= key.key_size <= 4096:
            raise DkimError(f"Clé RSA de {key.key_size} bits : de 1024 à 4096 bits attendus")
        public = key.public_key().public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)
        private = key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()).decode()
        return "rsa", key.key_size, base64.b64encode(public).decode(), private
    if isinstance(key, ed25519.Ed25519PrivateKey):
        public = key.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
        seed = key.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
        return "ed25519", 256, base64.b64encode(public).decode(), base64.b64encode(seed).decode() + "\n"
    raise DkimError("Type de clé non pris en charge : RSA ou Ed25519 attendu")


def read_private(data: bytes) -> tuple:
    """Clé importée : PEM (PKCS#1, PKCS#8), DER en base64, ou graine Ed25519 en base64."""
    ser, _, ed25519 = _crypto()
    text = data.strip()
    if b"ENCRYPTED" in text:
        raise DkimError("Cette clé est protégée par un mot de passe : exportez-la sans mot de passe")
    try:
        if text.startswith(b"-----BEGIN"):
            if b"PRIVATE KEY" not in text.split(b"\n", 1)[0]:
                raise DkimError("Ce fichier ne contient pas de clé privée")
            return export(ser.load_pem_private_key(text, None))
        raw = base64.b64decode(b"".join(text.split()), validate=True)
        if len(raw) in (32, 64):
            return export(ed25519.Ed25519PrivateKey.from_private_bytes(raw[:32]))
        return export(ser.load_der_private_key(raw, None))
    except DkimError:
        raise
    except Exception:  # noqa: BLE001 (la bibliothèque lève des erreurs variées ; ne rien révéler du contenu)
        raise DkimError("Clé privée illisible : fichier PEM (RSA ou Ed25519) attendu") from None


def write_private(path: Path, text: str) -> None:
    """0640 root:_rspamd, sans jamais passer par des droits plus larges."""
    tmp = path.with_name(f".{path.name}.tmp")
    with contextlib.suppress(FileNotFoundError):
        tmp.unlink()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            if os.geteuid() == 0:
                import grp
                with contextlib.suppress(KeyError):
                    os.fchown(fh.fileno(), 0, grp.getgrnam(KEY_GROUP).gr_gid)
            os.fchmod(fh.fileno(), 0o640)
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


def read_upload(ident: str) -> bytes:
    """Clé déposée par la console : lue une fois, effacée aussitôt."""
    if not UPLOAD_RE.fullmatch(ident or ""):
        raise DkimError("Dépôt invalide")
    path = UPLOAD_DIR / f"dkim-upload-{ident}"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        raise DkimError("Clé déposée introuvable : recommencez l'import") from None
    try:
        with os.fdopen(fd, "rb") as fh:
            data = fh.read(UPLOAD_MAX + 1)
    finally:
        with contextlib.suppress(OSError):
            path.unlink()
    if len(data) > UPLOAD_MAX:
        raise DkimError("Fichier trop gros pour une clé DKIM")
    return data


# --------------------------------------------------------------------------- opérations

class Manager:
    """Opérations sur les clés. `apply` recharge la configuration (remplaçable dans les tests)."""

    def __init__(self, domains: list, settings: dict, apply=None, resolver=None, now=None):
        self.domains, self.settings = domains, settings
        self.apply = apply or apply_configuration
        self._resolver = resolver
        self.now = int(now or time.time())
        self.keys = load_keys()

    @property
    def resolver(self):
        if self._resolver is None:
            self._resolver = dnscheck.Resolver(self.settings.get("dns_resolver", ""), total=60)
        return self._resolver

    def commit(self, reload: bool) -> None:
        """Enregistre l'état, puis applique. Si Rspamd refuse, l'état précédent est rétabli."""
        before = load_keys()
        _save(self.keys)
        if not reload:
            return
        try:
            self.apply()
        except Exception as exc:
            _save(before)
            self.keys = before
            raise DkimError(f"Configuration refusée, rien n'a changé : {exc}") from exc

    def add(self, domain: str, selector: str, material: tuple, imported: bool) -> dict:
        domain, selector = check_name(domain, selector, self.domains)
        same = [k for k in self.keys if k["domain"] == domain]
        if any(k["selector"] == selector for k in same):
            raise DkimError(f"Le sélecteur « {selector} » existe déjà pour {domain} : choisissez-en un autre")
        if len(same) >= MAX_PER_DOMAIN or len(self.keys) >= MAX_KEYS:
            raise DkimError("Trop de clés : supprimez celles qui ne servent plus")
        kind, bits, public, private = material
        if any(k["public"] == public for k in same):
            raise DkimError("Cette clé est déjà enregistrée pour ce domaine")
        write_private(key_path(domain, selector), private)
        key = {"domain": domain, "selector": selector, "type": kind, "bits": bits, "public": public, "state": "pending", "created": self.now,
               "activated": None, "retired": None, "imported": imported, "dns": None}
        self.keys.append(key)
        self.commit(False)
        self.log("dkim_key_added", key)
        return key

    def check(self, domain: str, selector: str) -> dict:
        key = find(self.keys, *check_name(domain, selector))
        self._check(key)
        self.commit(False)
        return key

    def _check(self, key: dict) -> str:
        state, detail = dnscheck.compare_dkim(key["domain"], key["selector"], key["type"], key["public"], self.resolver)
        key["dns"] = {"state": state, "detail": detail, "at": self.now}
        return state

    def activate(self, domain: str, selector: str, force: bool = False) -> dict:
        key = find(self.keys, *check_name(domain, selector, self.domains))
        if key["state"] == "active":
            raise DkimError("Cette clé signe déjà")
        if key["state"] == "expired" or not key_path(key["domain"], key["selector"]).is_file():
            raise DkimError("La clé privée n'existe plus : créez une nouvelle clé")
        if self._check(key) != "ok" and not force:
            self.commit(False)
            raise DkimError(f"Activation refusée : {key['dns']['detail']} Publiez l'enregistrement, attendez sa propagation, puis réessayez.")
        self._switch(key)
        self.commit(True)
        self.log("dkim_key_activated", key)
        return key

    def _switch(self, key: dict) -> None:
        for other in self.keys:
            if other is not key and other["domain"] == key["domain"] and other["type"] == key["type"] and other["state"] == "active":
                other.update(state="retired", retired=self.now)
        key.update(state="active", activated=self.now, retired=None)

    def delete(self, domain: str, selector: str, force: bool = False) -> None:
        key = find(self.keys, *check_name(domain, selector))
        if key["state"] == "active" and not force:
            raise DkimError("Cette clé signe le courrier sortant : confirmez la suppression")
        self.keys = [k for k in self.keys if k is not key]
        self.commit(key["state"] == "active")
        with contextlib.suppress(FileNotFoundError):
            key_path(key["domain"], key["selector"]).unlink()
        self.log("dkim_key_deleted", key)

    def tick(self) -> list:
        """Passage horaire : vérifie le DNS, active les clés publiées, efface les anciennes clés après le recouvrement."""
        done, switched = [], False
        keep = self.settings.get("keep_days", 7) * 86400
        for key in list(self.keys):
            name = f"{key['selector']}._domainkey.{key['domain']}"
            if key["state"] in ("pending", "active") and key["domain"] in self.domains:
                before = (key.get("dns") or {}).get("state")
                state = self._check(key)
                if key["state"] == "pending" and state == "ok" and self.settings.get("auto_activate"):
                    self._switch(key)
                    switched = True
                    self.log("dkim_key_activated", key)
                    done.append(f"{name} : activée")
                elif key["state"] == "active" and state in ("missing", "mismatch") and before != state:
                    self.log("dkim_dns_lost", key, verdict="suspicious")
                    done.append(f"{name} : {key['dns']['detail']}")
            elif key["state"] == "retired" and self.now - (key["retired"] or 0) >= keep:
                with contextlib.suppress(FileNotFoundError):
                    key_path(key["domain"], key["selector"]).unlink()
                key.update(state="expired")
                done.append(f"{name} : clé privée effacée, l'enregistrement DNS peut être retiré")
            elif key["state"] == "expired":
                if self._check(key) == "missing":
                    self.keys = [k for k in self.keys if k is not key]
                    done.append(f"{name} : enregistrement retiré, clé oubliée")
        self.commit(switched)
        return done

    @staticmethod
    def log(kind: str, key: dict, verdict: str | None = None) -> None:
        events.emit("auth", kind, verdict=verdict, detail={"domain": key["domain"], "selector": key["selector"], "type": key["type"]})


def apply_configuration() -> None:
    """Rend toute la configuration (sections comprises) et recharge les services. Le verrou est déjà tenu."""
    import spambuntu_config as config
    applier = mailcfg.Applier()
    applier.overlay = config.build_overlay()
    applier.apply(mailcfg.load_config())


def public_view(key: dict, domains: list, settings: dict) -> dict:
    keep = settings.get("keep_days", 7) * 86400
    return {**key, "bits": key.get("bits"), "declared": key["domain"] in domains, "record": dnscheck.dkim_record(key["type"], key["public"]),
            "name": f"{key['selector']}._domainkey.{key['domain']}", "until": (key["retired"] + keep) if key.get("retired") else None,
            "missing_file": key["state"] in ("pending", "active", "retired") and not key_path(key["domain"], key["selector"]).is_file()}


def settings() -> tuple:
    """(domaines protégés, réglages utiles des sections dkim et auth)."""
    import spambuntu_config as config
    domains = [d["name"] for d in mailcfg.load_config()["domains"]]
    return domains, {**config.load("dkim"), "dns_resolver": config.load("auth")["dns_resolver"]}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-dkim", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    sub.add_parser("tick")
    for name in ("generate", "import", "check", "activate", "delete"):
        p = sub.add_parser(name)
        p.add_argument("--domain", required=True)
        p.add_argument("--selector", required=True)
        if name == "generate":
            p.add_argument("--type", required=True, choices=TYPES)
        if name == "import":
            p.add_argument("--upload", required=True)
        if name in ("activate", "delete"):
            p.add_argument("--force", action="store_true")
    args = ap.parse_args(argv)
    try:
        if os.geteuid() != 0:
            raise DkimError("Cette commande doit être exécutée en root")
        domains, conf = settings()
        if args.cmd == "list":
            print(json.dumps({"ok": True, "keys": [public_view(k, domains, conf) for k in load_keys()]}, ensure_ascii=False))
            return 0
        with mailcfg.lock():
            manager = Manager(domains, conf)
            if args.cmd == "tick":
                print(json.dumps({"ok": True, "done": manager.tick()}, ensure_ascii=False))
                return 0
            if args.cmd == "generate":
                key = manager.add(args.domain, args.selector, new_key(args.type), False)
            elif args.cmd == "import":
                key = manager.add(args.domain, args.selector, read_private(read_upload(args.upload)), True)
            elif args.cmd == "check":
                key = manager.check(args.domain, args.selector)
            elif args.cmd == "activate":
                key = manager.activate(args.domain, args.selector, args.force)
            else:
                manager.delete(args.domain, args.selector, args.force)
                key = None
            print(json.dumps({"ok": True, "key": public_view(key, domains, conf) if key else None}, ensure_ascii=False))
        return 0
    except (DkimError, mailcfg.MailError, dnscheck.DnsError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 1
    except Exception as exc:  # noqa: BLE001 (ConfigError peut venir d'un module chargé deux fois)
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__} : {exc}"}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    sys.exit(main())
