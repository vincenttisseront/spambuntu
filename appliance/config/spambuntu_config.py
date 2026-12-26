#!/usr/bin/env python3
"""Configuration par sections de Spambuntu : un module par domaine (authentification, pièces jointes, digest...).

  spambuntu-config list                       sections disponibles
  spambuntu-config show SECTION               configuration active (sans les secrets)
  spambuntu-config validate SECTION < JSON    valide sans rien appliquer
  spambuntu-config apply                      root : rend et applique toute la configuration
  spambuntu-config apply --from-request       root : traite les demandes déposées par la console

Principe : la console n'écrit jamais dans /etc. Elle dépose `<section>-request.json` dans CONSOLE_DIR puis démarre
`spambuntu-config-apply.service` (root), qui revalide tout, écrit les fichiers, contrôle Postfix et Rspamd et
revient en arrière si l'un des deux refuse. La transaction (écriture, contrôle, retour arrière, rechargement) est
celle de spambuntu_mail.Applier : messagerie et sections passent par le même chemin et ne peuvent pas se contredire.

Écrire une section : voir docs/developpement.md. Une section est un module `sections/<nom>.py` qui définit
  NAME, TITLE, DEFAULTS, validate(raw) -> dict, render(cfg, ctx) -> Plan
et, au besoin, ORDER (50), SECRETS (champs jamais lisibles par la console), SECRET_TARGETS ({secret: champs qui disent à
quel serveur il est envoyé}), MANAGED (fichiers supprimés quand la section ne les produit plus).
"""
from __future__ import annotations

import argparse
import contextlib
import copy
import importlib.util
import ipaddress
import json
import os
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mail"))
sys.path.insert(0, str(HERE))
import spambuntu_mail as mailcfg  # noqa: E402

# Lancé comme programme, ce module s'appelle « __main__ » : les sections doivent importer celui-ci, pas une seconde copie
# (File, Plan et ConfigError seraient sinon deux classes différentes).
sys.modules.setdefault("spambuntu_config", sys.modules[__name__])

CONF_DIR = Path("/etc/spambuntu/conf.d")                # <section>.json, 0640 root:spambuntu (lisible par la console)
OFF = "_retires"                                         # suffixe, dans le fichier : choix récents que l'administrateur a retirés (RECENT_ITEMS)
SECRETS_DIR = Path("/etc/spambuntu/secrets")            # <section>.json, 0600 root
CONSOLE_DIR = Path("/var/lib/spambuntu/conf/user")      # demandes et états, inscriptible par la console
SECTIONS_DIR = HERE / "sections"
NAME_RE = re.compile(r"[a-z][a-z0-9_]{1,30}")
CONSOLE_GROUP = "spambuntu"


class ConfigError(Exception):
    """Réglage invalide ou opération refusée (message destiné à l'administrateur)."""


# --------------------------------------------------------------------------- modèle

@dataclass
class File:
    """Fichier à écrire. `owner` : « utilisateur:groupe » (ignoré hors root ou si le compte n'existe pas)."""
    text: str
    mode: int = 0o644
    owner: str = "root:root"


@dataclass
class Plan:
    """Ce qu'une section veut installer. Chemins absolus ; tout est écrit dans une seule transaction."""
    files: dict = field(default_factory=dict)           # {"/etc/...": File ou str}
    postconf: dict = field(default_factory=dict)        # {"smtpd_tls_security_level": "may"} : écrase la valeur de base
    master: dict = field(default_factory=dict)          # {"smtps/inet": "smtps inet n - y - - smtpd"} ; None retire le service
    transport: dict = field(default_factory=dict)       # {"adresse@domaine": "transport:"} : ajouté à transport_maps
    restart: dict = field(default_factory=dict)         # {"clamav-daemon.service": ["/etc/clamav/clamd.conf"]} : si un de ces fichiers change


@dataclass
class Context:
    """Ce qu'une section peut lire en rendant sa configuration."""
    mail: dict                                          # configuration de messagerie validée (mail.json)
    sections: dict                                      # {nom: configuration validée} de toutes les sections, secrets compris
    postconf: dict                                      # réglages Postfix déjà décidés (base + sections précédentes)
    hostname: str = "localhost.localdomain"
    tls: bool = False                                   # certificat STARTTLS présent

    @property
    def domains(self) -> list:
        return [d["name"] for d in self.mail["domains"]]


# --------------------------------------------------------------------------- aides à la validation

def merge_defaults(raw, defaults: dict, title: str) -> dict:
    """Copie des valeurs par défaut complétée par `raw` ; refuse toute clé inconnue."""
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ConfigError(f"{title} : objet JSON attendu")
    unknown = set(raw) - set(defaults)
    if unknown:
        raise ConfigError(f"{title} : réglage inconnu « {str(sorted(unknown)[0])[:40]} »")
    return {**copy.deepcopy(defaults), **copy.deepcopy(raw)}


def as_bool(value, label: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{label} : oui ou non attendu")
    return value


def as_choice(value, label: str, choices) -> str:
    if value not in tuple(choices):
        raise ConfigError(f"{label} : valeur inconnue « {str(value)[:40]} »")
    return value


def as_number(value, label: str, low: float, high: float, *, integer: bool = False):
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise ConfigError(f"{label} : nombre attendu")
    try:
        number = float(str(value).strip().replace(",", "."))
    except ValueError:
        raise ConfigError(f"{label} : nombre attendu") from None
    if number != number or not low <= number <= high:
        raise ConfigError(f"{label} : valeur entre {low:g} et {high:g} attendue")
    if integer:
        if number != int(number):
            raise ConfigError(f"{label} : nombre entier attendu")
        return int(number)
    return int(number) if number == int(number) else round(number, 3)


def as_int(value, label: str, low: int, high: int) -> int:
    return as_number(value, label, low, high, integer=True)


def as_text(value, label: str, *, max_len: int = 200, empty: bool = True, pattern: str | None = None) -> str:
    """Texte sur une ligne, sans caractère de contrôle (jamais de saut de ligne : ces valeurs finissent dans des fichiers)."""
    if not isinstance(value, str):
        raise ConfigError(f"{label} : texte attendu")
    value = value.strip()
    if not value:
        if empty:
            return ""
        raise ConfigError(f"{label} : valeur obligatoire")
    if len(value) > max_len or re.search(r"[\x00-\x1f\x7f]", value):
        raise ConfigError(f"{label} : {max_len} caractères au plus, sur une seule ligne")
    if pattern and not re.fullmatch(pattern, value):
        raise ConfigError(f"{label} : format invalide « {value[:60]} »")
    return value


def as_domain(value, label: str) -> str:
    if not isinstance(value, str) or len(value) > 253 or not mailcfg.DOMAIN_RE.fullmatch(value.strip()):
        raise ConfigError(f"{label} : domaine invalide « {str(value)[:60]} »")
    return value.strip().lower()


def as_host(value, label: str) -> str:
    """Nom d'hôte ou adresse IP."""
    text = str(value).strip() if isinstance(value, str) else ""
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    if not text or len(text) > 253 or not mailcfg.HOSTNAME_RE.fullmatch(text) or text.rsplit(".", 1)[-1].isdigit():
        raise ConfigError(f"{label} : nom d'hôte invalide « {str(value)[:60]} »")
    return text.lower()


def as_email(value, label: str) -> str:
    if not isinstance(value, str) or not mailcfg.EMAIL_RE.fullmatch(value.strip()):
        raise ConfigError(f"{label} : adresse invalide « {str(value)[:60]} »")
    return value.strip().lower()


def as_network(value, label: str) -> str:
    try:
        net = ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError:
        raise ConfigError(f"{label} : adresse ou réseau invalide « {str(value)[:60]} »") from None
    if net.prefixlen == 0:
        raise ConfigError(f"{label} : « tout internet » est refusé")
    return str(net)


def as_list(value, label: str, item, *, max_items: int = 1000) -> list:
    """Liste validée élément par élément avec `item(valeur, label)`, sans doublon, ordre conservé."""
    if not isinstance(value, list) or len(value) > max_items:
        raise ConfigError(f"{label} : liste de {max_items} éléments au plus attendue")
    out = []
    for entry in value:
        clean = item(entry, label)
        if clean not in out:
            out.append(clean)
    return out


def ucl_string(value: str) -> str:
    """Chaîne littérale pour un fichier de configuration Rspamd (UCL)."""
    return json.dumps(str(value), ensure_ascii=False).replace("$", "\\u0024")


# --------------------------------------------------------------------------- registre

_CACHE: dict = {}


def sections(directory: Path = SECTIONS_DIR) -> dict:
    """{nom: module}, triées par ORDER puis par nom."""
    key = str(directory)
    if key not in _CACHE:
        found = []
        for path in sorted(Path(directory).glob("*.py")):
            if path.name.startswith("_") or not NAME_RE.fullmatch(path.stem):
                continue
            spec = importlib.util.spec_from_file_location(f"spambuntu_section_{path.stem}", path)
            module = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = module
            spec.loader.exec_module(module)
            if module.NAME != path.stem:
                raise ConfigError(f"Section mal nommée : {path.name}")
            found.append(module)
        found.sort(key=lambda m: (getattr(m, "ORDER", 50), m.NAME))
        _CACHE[key] = {m.NAME: m for m in found}
    return _CACHE[key]


def get(name: str):
    module = sections().get(name) if isinstance(name, str) else None
    if module is None:
        raise ConfigError(f"Section inconnue : « {str(name)[:40]} »")
    return module


def read_back(module, raw: dict) -> dict:
    """Réglages d'un fichier enregistré -> tels que `validate` les attend : remet les choix RECENT_ITEMS laissés de côté par store(). Un fichier d'une version
    précédente, qui ne les connaissait pas, les reçoit aussi."""
    raw = dict(raw)
    for key, items in getattr(module, "RECENT_ITEMS", {}).items():
        off = raw.pop(f"{key}{OFF}", [])
        if isinstance(raw.get(key), list):
            raw[key] = [*raw[key], *(i for i in items if i not in raw[key] and not (isinstance(off, list) and i in off))]
    return raw


def load(name: str, conf_dir: Path | None = None, secrets_dir: Path | None = None) -> dict:
    """Configuration validée d'une section. Sans `secrets_dir`, les champs secrets restent vides (vue de la console).
    Fichier absent : valeurs par défaut. Fichier abîmé : ConfigError."""
    module = get(name)
    path = Path(conf_dir or CONF_DIR) / f"{name}.json"
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raw = {}
    except (OSError, ValueError) as exc:
        raise ConfigError(f"{module.TITLE} : configuration illisible ({type(exc).__name__})") from None
    if secrets_dir is not None and getattr(module, "SECRETS", ()):
        stored = mailcfg.read_json(Path(secrets_dir) / f"{name}.json", {}) or {}
        raw = {**raw, **{k: stored[k] for k in module.SECRETS if k in stored}}
    if not isinstance(raw, dict):
        raise ConfigError(f"{module.TITLE} : objet JSON attendu")
    return module.validate(read_back(module, raw))


def secrets_set(name: str, conf_dir: Path | None = None) -> list:
    """Noms des secrets enregistrés (la console les affiche comme « enregistré », sans jamais les lire)."""
    data = mailcfg.read_json(Path(conf_dir or CONF_DIR) / f"{name}.secrets", [])
    return [k for k in data if isinstance(k, str)] if isinstance(data, list) else []


# --------------------------------------------------------------------------- rendu et application

def build_overlay(conf_dir: Path | None = None, secrets_dir: Path | None = None, override: dict | None = None, only=None):
    """Fonction passée à mailcfg.Applier : ajoute les fichiers et réglages de toutes les sections à ceux de la messagerie.

    `override` : {section: configuration validée} en cours d'essai (pas encore écrite)."""
    conf_dir, secrets_dir = Path(conf_dir or CONF_DIR), Path(secrets_dir or SECRETS_DIR)

    def overlay(mail_cfg: dict, base: dict, hostname: str, tls: bool) -> Plan:
        modules = {n: m for n, m in sections().items() if only is None or n in only}
        cfgs = {}
        for name in modules:
            cfgs[name] = (override or {}).get(name) or load(name, conf_dir, secrets_dir)
        ctx = Context(mail=mail_cfg, sections=cfgs, postconf=dict(base["postconf"]), hostname=hostname, tls=tls)
        total = Plan()
        for name, module in modules.items():
            try:
                plan = module.render(cfgs[name], ctx) or Plan()
            except (KeyError, TypeError, ValueError, AttributeError) as exc:
                raise mailcfg.MailError(f"{module.TITLE} : rendu impossible ({type(exc).__name__}: {exc})") from exc
            files = {str(p): (f if isinstance(f, File) else File(f)) for p, f in plan.files.items()}
            clash = set(files) & set(total.files)
            if clash:
                raise mailcfg.MailError(f"{module.TITLE} : fichier déjà géré par une autre section ({sorted(clash)[0]})")
            for managed in getattr(module, "MANAGED", ()):
                files.setdefault(str(managed), None)                 # None : à supprimer s'il existe
            total.files.update(files)
            total.postconf.update(plan.postconf)
            ctx.postconf.update(plan.postconf)
            total.master.update(plan.master)
            total.transport.update(plan.transport)
            for unit, paths in plan.restart.items():
                total.restart.setdefault(unit, []).extend(str(p) for p in paths)
        return total
    return overlay


def _chgrp(path: Path, group: str = CONSOLE_GROUP) -> None:
    with contextlib.suppress(OSError, KeyError, ImportError):
        import grp
        os.chown(path, -1, grp.getgrnam(group).gr_gid)


def store(name: str, cfg: dict, conf_dir: Path, secrets_dir: Path) -> None:
    """Écrit la configuration publique et, à part, les secrets."""
    module = get(name)
    keys = tuple(getattr(module, "SECRETS", ()))
    recent = getattr(module, "RECENT", ())                      # laissés de côté à leur valeur d'origine : la version précédente refuserait tout le fichier
    public = {k: v for k, v in cfg.items() if k not in keys and not (k in recent and v == module.DEFAULTS[k])}
    for key, items in getattr(module, "RECENT_ITEMS", {}).items():          # de même pour un choix ajouté à une liste ; seul son retrait est écrit
        off = [i for i in items if i not in public[key]]
        public[key] = [i for i in public[key] if i not in items]
        if off:
            public[f"{key}{OFF}"] = off
    path = conf_dir / f"{name}.json"
    mailcfg.write_atomic(path, json.dumps(public, indent=2, ensure_ascii=False) + "\n", 0o640)
    _chgrp(path)
    if keys:
        kept = {k: cfg[k] for k in keys if cfg.get(k)}
        mailcfg.write_atomic(secrets_dir / f"{name}.json", json.dumps(kept, ensure_ascii=False) + "\n", 0o600)
        marker = conf_dir / f"{name}.secrets"
        mailcfg.write_atomic(marker, json.dumps(sorted(kept)) + "\n", 0o640)
        _chgrp(marker)


def write_status(console_dir: Path, name: str, ok: bool, message: str) -> None:
    mailcfg.write_atomic(console_dir / f"{name}-status.json",
                         json.dumps({"ok": ok, "message": message, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())},
                                    ensure_ascii=False))


def target_of(module, key: str, cfg: dict) -> list:
    """À quel serveur le secret `key` est envoyé (SECRET_TARGETS) ; vide s'il n'est lié à aucun serveur."""
    out = []
    for path in getattr(module, "SECRET_TARGETS", {}).get(key, ()):
        value = cfg
        for part in path.split("."):
            value = value[part]
        out.append(value)
    return out


def apply_section(name: str, raw: dict, applier=None, conf_dir: Path | None = None, secrets_dir: Path | None = None,
                  mail_conf: Path | None = None) -> str:
    """Valide `raw`, applique l'ensemble de la configuration avec cette section, puis l'enregistre. Renvoie un message.

    Secrets : un champ secret absent ou vide garde la valeur enregistrée, sauf si le serveur qui le reçoit a changé
    (SECRET_TARGETS) ; `"__clear__": ["champ"]` l'efface."""
    conf_dir, secrets_dir = Path(conf_dir or CONF_DIR), Path(secrets_dir or SECRETS_DIR)
    module = get(name)
    if not isinstance(raw, dict):
        raise ConfigError("Demande illisible")
    raw = dict(raw)
    clear = raw.pop("__clear__", [])
    keys, kept = tuple(getattr(module, "SECRETS", ())), []
    if keys:
        stored = mailcfg.read_json(secrets_dir / f"{name}.json", {}) or {}
        for key in keys:
            if key in clear:
                raw.pop(key, None)
            elif not raw.get(key) and stored.get(key):
                raw[key] = stored[key]
                kept.append(key)
    cfg = module.validate(raw)
    # Un secret enregistré ne suit jamais un changement de serveur : il suffirait sinon de changer l'adresse pour se le faire envoyer.
    moved = [key for key in kept if target_of(module, key, cfg) != target_of(module, key, load(name, conf_dir))]
    gone = [key for key in moved if not target_of(module, key, cfg)[0]]                 # plus de serveur : le secret est oublié
    if gone:
        cfg = module.validate({**raw, **dict.fromkeys(gone, "")})
    if len(gone) < len(moved):
        raise ConfigError(f"{module.TITLE} : le serveur a changé, saisissez de nouveau son mot de passe (ou effacez celui qui est enregistré)")
    applier = applier or mailcfg.Applier()
    applier.overlay = build_overlay(conf_dir, secrets_dir, {name: cfg})
    applier.apply(mailcfg.load_config(mail_conf or mailcfg.CONF_PATH))
    store(name, cfg, conf_dir, secrets_dir)
    hook = getattr(module, "after_apply", None)
    note = hook(cfg) if hook and not applier.root else None
    return note or "Configuration appliquée"


def pending(console_dir: Path) -> list:
    names = []
    for path in sorted(Path(console_dir).glob("*-request.json")):
        name = path.name[: -len("-request.json")]
        if name in sections():
            names.append(name)
    return names


def process_requests(console_dir: Path | None = None, applier_factory=None, **paths) -> int:
    """Traite les demandes en attente, y compris celles déposées pendant le traitement. 0 si toutes ont réussi."""
    console_dir = Path(console_dir or CONSOLE_DIR)
    failed, rounds = 0, 0
    while rounds < 20:
        names = pending(console_dir)
        if not names:
            break
        for name in names:
            rounds += 1
            request, applying = console_dir / f"{name}-request.json", console_dir / f"{name}-applying.json"
            try:
                raw = mailcfg.read_request(request)
                # Avant l'application : une demande déposée entre-temps reste à traiter. La demande en cours reste visible de
                # la console, qui part d'elle pour la modification suivante (sinon deux enregistrements rapprochés s'écrasent).
                with contextlib.suppress(OSError):
                    os.replace(request, applying)
                message = apply_section(name, raw, (applier_factory or mailcfg.Applier)(), **paths)
                write_status(console_dir, name, True, message)
                print(f"{name} : {message}")
            except (ConfigError, mailcfg.MailError) as exc:
                with contextlib.suppress(OSError):
                    if not applying.exists():
                        request.unlink()
                failed += 1
                write_status(console_dir, name, False, str(exc))
                print(f"{name} : {exc}", file=sys.stderr)
            finally:
                with contextlib.suppress(OSError):
                    applying.unlink()
    return 1 if failed else 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-config", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="sections disponibles")
    s = sub.add_parser("show", help="configuration active d'une section")
    s.add_argument("section")
    v = sub.add_parser("validate", help="valide une configuration lue sur l'entrée standard")
    v.add_argument("section")
    a = sub.add_parser("apply", help="applique la configuration (root)")
    a.add_argument("--from-request", action="store_true")
    a.add_argument("--no-reload", action="store_true", help="ne pas recharger les services (installation, ISO)")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "list":
            for name, module in sections().items():
                print(f"{name:16} {module.TITLE}")
            return 0
        if args.cmd == "show":
            print(json.dumps(load(args.section), indent=2, ensure_ascii=False))
            return 0
        if args.cmd == "validate":
            print(json.dumps(get(args.section).validate(json.loads(sys.stdin.read(1024 * 1024))), indent=2, ensure_ascii=False))
            return 0
        if os.geteuid() != 0:
            raise ConfigError("Cette commande doit être exécutée en root")
        with mailcfg.lock():
            if args.from_request:
                return process_requests()
            applier = mailcfg.Applier(reload=not args.no_reload)
            applier.overlay = build_overlay()
            applier.apply(mailcfg.load_config())
        print("Configuration appliquée")
        return 0
    except (ConfigError, mailcfg.MailError, ValueError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
