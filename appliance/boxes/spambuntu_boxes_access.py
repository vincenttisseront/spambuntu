#!/usr/bin/env python3
"""Protection des accès du nœud Boîtes : réglages et opérations (root). Sortie : JSON ; demandes sur l'entrée standard.

  spambuntu-boxes-access apply     enregistre et applique les réglages {"settings": {…}}
  spambuntu-boxes-access read      {"what": "blocks"} ou {"what": "journal", "user": "", "failed": false, "page": 1}
                                   ou {"what": "factors"} : seconds facteurs et mots de passe d'application, sans secret
  spambuntu-boxes-access act       {"action": "unblock", "network": "203.0.113.5"}, ou "reset", "app", "revoke" avec "address"
  spambuntu-boxes-access converge  verrouille le mot de passe principal des comptes qui viennent d'activer un second facteur (unité, minuterie)
  spambuntu-boxes-access status    réglages, état du service et adresses bloquées
  spambuntu-boxes-access reset ADRESSE       retire le second facteur et les mots de passe d'application (téléphone perdu, compte compromis)
  spambuntu-boxes-access unblock ADRESSE     même chose que « act », à la main (la console est peut-être bloquée elle aussi : SSH ne l'est jamais)

Réglages : /etc/spambuntu/access.json (0640 root:spambuntu, aucun secret). « spambuntu-boxes apply » en tire /etc/spambuntu-guard/, lu par le
service de surveillance (spambuntu_boxes_guard.py), et la politique d'authentification de Dovecot. Tout est désactivé à l'installation.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.client
import ipaddress
import json
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import spambuntu_boxes as boxes  # noqa: E402

SETTINGS_PATH = Path("/etc/spambuntu/access.json")
GUARD_DIR = Path("/etc/spambuntu-guard")
GUARD_ACCOUNT, GUARD_UNIT, GUARD_PORT = "spambuntu-guard", "spambuntu-boxes-guard.service", 11351
MAX_STDIN = 1024 * 1024
MAX_EXCEPTIONS = 200
DEFAULTS = {
    "guard": {"enabled": False, "failures": 10, "window": 10, "block_minutes": 15, "exceptions": [], "notify_user": True, "admin_email": "",
              "retention_days": 90},
    # required : personne (chacun choisit), tous, ou les comptes de la liste.
    "two_factor": {"enabled": False, "required": "none", "accounts": []},
}
# Comptes qui ont eux-mêmes activé un second facteur : copie de root, sans laquelle une base perdue rouvrirait IMAP au mot de passe seul.
ENROLLED_PATH = Path("/etc/spambuntu/access-enrolled.json")
EXPORT_PATH = Path("/etc/spambuntu/secrets/access-factors.json")        # écrit et retiré par la sauvegarde
CUTS_NAME = "access-cuts.json"                                          # dans boxes.STATE_DIR : coupures déjà faites
WEBMAIL_USERS = Path("/etc/dovecot/spambuntu/webmail.principal")
SSO_ACCOUNT = "spambuntu-sso"
FACTORS_DB, FACTORS_SIGNAL = Path("/var/lib/spambuntu/sso/acces.db"), Path("/var/lib/spambuntu/sso/changement")
EMAIL_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._+-]{0,63}@" + boxes.DOMAIN_RE.pattern)


class AccessError(boxes.BoxesError):
    """Réglage refusé ou opération impossible (message destiné à l'administrateur)."""


# --------------------------------------------------------------------------- réglages

def _section(raw: dict, name: str) -> dict:
    value = raw.get(name, {})
    if not isinstance(value, dict) or set(value) - set(DEFAULTS[name]):
        raise AccessError("Réglages mal formés")
    return {**DEFAULTS[name], **value}


def _flag(cfg: dict, *names) -> None:
    if not all(isinstance(cfg[name], bool) for name in names):
        raise AccessError("Réglages mal formés : case à cocher attendue")


def _integer(value, label: str, low: int, high: int) -> int:
    try:
        number = int(value) if not isinstance(value, bool) else None
    except (TypeError, ValueError):
        number = None
    if number is None or not low <= number <= high:
        raise AccessError(f"{label} : nombre entre {low} et {high} attendu")
    return number


def network(value, label: str = "Réseau") -> str:
    """Réseau normalisé. Une exception trop large désactiverait la protection sans le dire."""
    try:
        found = ipaddress.ip_network(value.strip(), strict=False)
    except (ValueError, AttributeError):
        raise AccessError(f"{label} invalide : {str(value)[:60]!r} (exemples : 203.0.113.5, 10.0.0.0/8, 2001:db8::/32)") from None
    if found.prefixlen < (8 if found.version == 4 else 16):
        raise AccessError(f"{label} trop large : {found} (au plus /8 en IPv4, /16 en IPv6)")
    return str(found)


def _guard(raw: dict) -> dict:
    cfg = _section(raw, "guard")
    _flag(cfg, "enabled", "notify_user")
    for name, label, low, high in (("failures", "Mots de passe différents avant blocage", 5, 100), ("window", "Période observée (minutes)", 1, 60),
                                   ("block_minutes", "Durée du premier blocage (minutes)", 1, 1440), ("retention_days", "Conservation du journal (jours)", 7, 365)):
        cfg[name] = _integer(cfg[name], label, low, high)
    if not isinstance(cfg["exceptions"], list) or len(cfg["exceptions"]) > MAX_EXCEPTIONS:
        raise AccessError(f"Exceptions : {MAX_EXCEPTIONS} réseaux au plus")
    cfg["exceptions"] = list(dict.fromkeys(network(n, "Exception") for n in cfg["exceptions"]))
    email = cfg["admin_email"].strip() if isinstance(cfg["admin_email"], str) else None
    if email is None or len(email) > 254 or (email and not EMAIL_RE.fullmatch(email)):
        raise AccessError("Adresse de l'administrateur invalide")
    cfg["admin_email"] = email
    return cfg


def _two_factor(raw: dict) -> dict:
    cfg = _section(raw, "two_factor")
    _flag(cfg, "enabled")
    if cfg["required"] not in ("none", "all", "list"):
        raise AccessError("Double authentification : choix inconnu")
    accounts = cfg["accounts"]
    if not isinstance(accounts, list) or len(accounts) > 100000 or not all(isinstance(a, str) and len(a) <= 254 and EMAIL_RE.fullmatch(a.strip()) for a in accounts):
        raise AccessError("Double authentification : une adresse de compte par ligne")
    cfg["accounts"] = sorted({a.strip().lower() for a in accounts})
    if cfg["enabled"] and cfg["required"] == "list" and not cfg["accounts"]:
        raise AccessError("Double authentification : indiquez au moins un compte, ou choisissez « Personne »")
    return cfg


def validate(raw) -> dict:
    if not isinstance(raw, dict) or set(raw) - set(DEFAULTS):
        raise AccessError("Réglages mal formés")
    return {"guard": _guard(raw), "two_factor": _two_factor(raw)}


def required(settings: dict, address: str) -> bool:
    cfg = settings["two_factor"]
    return cfg["enabled"] and (cfg["required"] == "all" or cfg["required"] == "list" and address in cfg["accounts"])


def protected(settings: dict, address: str, enrolled) -> bool:
    """Le mot de passe principal de ce compte n'ouvre plus que le webmail, avec un second facteur."""
    return settings["two_factor"]["enabled"] and (required(settings, address) or address in enrolled)


def load_enrolled(p=Path) -> frozenset:
    path = p(ENROLLED_PATH)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, list) or not all(isinstance(a, str) for a in data):
            raise ValueError
        return frozenset(data)
    except FileNotFoundError:
        return frozenset()
    except (OSError, ValueError, RecursionError) as exc:                # « vide » rouvrirait IMAP au mot de passe seul
        raise AccessError(f"Liste des comptes à double authentification illisible ({path}, {type(exc).__name__})") from None


def active(settings: dict) -> bool:
    """Le service de connexion devient la porte d'entrée du webmail et des agendas : lui seul connaît le compte ET l'adresse du visiteur."""
    return any(section["enabled"] for section in settings.values())


def load(p=Path) -> dict:
    path = p(SETTINGS_PATH)
    try:
        return validate(json.loads(path.read_text(encoding="utf-8")))
    except FileNotFoundError:
        return validate({})
    except (OSError, ValueError, RecursionError) as exc:
        raise AccessError(f"Réglages de la protection des accès illisibles ({path}, {type(exc).__name__})") from None


# --------------------------------------------------------------------------- rendu (identity.plan)

GUARD_FILES = (GUARD_DIR / "config.json", GUARD_DIR / "comptes.json")
DOVECOT_POLICY = """# Chaque essai de connexion (IMAP, envoi, webmail) est annoncé au service de surveillance, qui peut refuser un essai. S'il ne répond pas,
# Dovecot décide seul. Un mot de passe n'y est représenté que par 12 bits d'une empreinte : assez pour reconnaître un logiciel qui répète le même.
auth_policy_server_url = http://127.0.0.1:@PORT@/politique
auth_policy_hash_nonce = @NONCE@
auth_policy_hash_mech = sha256
auth_policy_hash_truncate = 12
auth_policy_check_before_auth = yes
auth_policy_check_after_auth = no
auth_policy_report_after_auth = yes
# D'origine, Dovecot fait attendre jusqu'à 15 secondes TOUTES les connexions d'une adresse après des échecs : un seul téléphone mal réglé ralentirait
# tout un bureau. La surveillance décide à sa place, compte par compte.
service anvil {
  unix_listener anvil-auth-penalty {
    mode = 0
  }
}
"""


def nonce(relay_secret: str) -> str:
    return hashlib.sha256(f"politique|{relay_secret}".encode()).hexdigest()[:32]


DOVECOT_WEBMAIL = """# Double authentification : mot de passe principal des comptes protégés, pour la page de connexion du webmail seulement. IMAP et envoi cherchent
# « imap.principal » ou « smtp.principal », qui n'existent pas.
passdb principal {
  driver = passwd-file
  passwd_file_path = /etc/dovecot/spambuntu/%{protocol}.principal
}
"""


def dovecot_policy(settings: dict, relay_secret: str) -> str:
    if not settings["guard"]["enabled"]:
        return ""
    return DOVECOT_POLICY.replace("@PORT@", str(GUARD_PORT)).replace("@NONCE@", nonce(relay_secret))


def sso_config(settings: dict, relay_secret: str) -> dict | None:
    """Ce dont le service de connexion a besoin pour annoncer ce qu'il voit au service de surveillance."""
    return {"enabled": settings["guard"]["enabled"], "port": GUARD_PORT, "nonce": nonce(relay_secret)} if active(settings) else None


def guard_files(settings: dict, cfg: dict) -> dict:
    """{chemin: (contenu, droits, groupe) ou None}. `cfg` : comptes en service, ceux de l'annuaire compris."""
    if not active(settings):
        return dict.fromkeys(GUARD_FILES)
    import spambuntu_boxes_firewall as firewall
    config = {**settings["guard"], "gateway": cfg["gateway"], "hostname": cfg["hostname"],
              # Ni 22 (SSH, dernier recours de l'administrateur), ni 25 (la passerelle).
              "ports": sorted({*firewall.CLIENT_PORTS, firewall.read_console_port()} - {22, 25})}
    accounts = sorted(a["address"] for a in cfg["accounts"])
    return dict(zip(GUARD_FILES, ((json.dumps(config, ensure_ascii=False) + "\n", 0o640, GUARD_ACCOUNT), (json.dumps(accounts) + "\n", 0o640, GUARD_ACCOUNT))))


def reload_guard(changed: set, check, p=Path) -> None:
    """Les comptes sont relus par le service ; seuls ses réglages demandent une relance."""
    if GUARD_FILES[0] in changed:
        action = ["restart", GUARD_UNIT] if p(GUARD_FILES[0]).is_file() else ["stop", GUARD_UNIT, GUARD_UNIT.replace(".service", ".socket")]
        check(["systemctl", *action], "Service de surveillance des connexions impossible à relancer")


# --------------------------------------------------------------------------- opérations (root)

def ask_guard(method: str, path: str, body: dict | None = None, timeout: float = 10) -> dict:
    conn = http.client.HTTPConnection("127.0.0.1", GUARD_PORT, timeout=timeout)
    try:
        conn.request(method, path, json.dumps(body) if body is not None else None, {"Content-Type": "application/json"} if body is not None else {})
        data = json.loads(conn.getresponse().read(8 * 1024 * 1024))
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise AccessError(f"Le service de surveillance ne répond pas ({type(exc).__name__})") from None
    finally:
        conn.close()
    if not isinstance(data, dict):
        raise AccessError("Réponse inattendue du service de surveillance")
    return data


def ask_factors(command: str, data: dict | None = None, run=None) -> dict:
    """Programme des seconds facteurs, sous le compte du service de connexion : root n'ouvre pas une base qu'un autre compte peut écrire."""
    done = (run or subprocess.run)(["runuser", "-u", SSO_ACCOUNT, "--", "/usr/bin/python3", "-I", str(HERE / "spambuntu_boxes_twofactor.py"), command],
                                   input=json.dumps(data or {}), capture_output=True, text=True, timeout=60, check=False, cwd="/")
    try:
        answer = json.loads(done.stdout)
    except (ValueError, RecursionError):
        answer = None
    if not isinstance(answer, dict):
        raise AccessError("Le programme des seconds facteurs ne répond pas")
    if not answer.get("ok"):
        raise AccessError(str(answer.get("error") or "Seconds facteurs : opération impossible")[:300])
    return answer


def in_service() -> list:
    import spambuntu_boxes_identity as identity
    return [a["address"] for a in identity.load_effective(cfg=boxes.load_config())["accounts"]]


def holder_keys() -> dict:
    """{adresse: clé du titulaire} des comptes en service, d'après le registre écrit par la dernière application."""
    import spambuntu_boxes_holders as holders
    register = holders.load()
    if register is None:                                                # ne rien effacer ni donner sans savoir à qui sont les boîtes
        raise AccessError("Registre des titulaires absent : lancez « spambuntu-boxes apply »")
    return {a: holders.key(e) for a, e in register.items() if not e["gone"]}


def after_apply() -> None:
    """Un compte supprimé emporte aussitôt son second facteur et ses mots de passe d'application. Sans effet sur le résultat de l'application."""
    # Fonction désactivée : la base est gardée, donc nettoyée aussi. Sinon, réactivée, elle rendrait la boîte recréée à son ancien titulaire.
    if not load()["two_factor"]["enabled"] and not FACTORS_DB.exists():
        return
    try:
        ask_factors("purge", {"holders": holder_keys()})
    except (AccessError, OSError, subprocess.SubprocessError) as exc:
        print(f"ATTENTION : {exc}. Nouvel essai dans cinq minutes.", file=sys.stderr)


def _signal() -> int:
    try:
        return os.lstat(FACTORS_SIGNAL).st_mtime_ns
    except OSError:
        return 0


def cmd_converge() -> dict:
    """systemd ne voit pas un changement fait pendant que l'unité tourne : elle recommence d'elle-même."""
    for _ in range(10):
        before = _signal()
        result = _converge()
        if _signal() == before:
            break
    return result


def _converge() -> dict:
    """Aligne Dovecot et SOGo sur les seconds facteurs activés ou retirés par les personnes. Recommence tant que l'état change."""
    if not load()["two_factor"]["enabled"]:
        after_apply()
        return {"ok": True, "changed": False}
    changed, cuts_path = False, boxes.STATE_DIR / CUTS_NAME
    for _ in range(5):
        with boxes._lock(boxes.STATE_DIR):
            known = holder_keys()
            state = ask_factors("purge", {"holders": known})
            now = frozenset(a for a in state["enrolled"] if a in known)
            before = load_enrolled()
            if now == before & set(known):
                if now != before:           # comptes supprimés : recréée, leur adresse ne doit pas naître verrouillée
                    boxes.write_atomic(ENROLLED_PATH, json.dumps(sorted(now)) + "\n", 0o640, "spambuntu")
                break
            previous = ENROLLED_PATH.read_text(encoding="utf-8") if ENROLLED_PATH.is_file() else None
            boxes.write_atomic(ENROLLED_PATH, json.dumps(sorted(now)) + "\n", 0o640, "spambuntu")
            try:
                boxes.Applier().apply(boxes.load_config())
            except BaseException:
                if previous is None:
                    ENROLLED_PATH.unlink(missing_ok=True)
                else:
                    boxes.write_atomic(ENROLLED_PATH, previous, 0o640, "spambuntu")
                raise
            changed = True
    try:
        done = json.loads(cuts_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        done = {}
    cuts = {k: v for k, v in state["cuts"].items() if isinstance(v, (int, float)) and k.removeprefix("imap:") in known}
    fresh = sorted({k.removeprefix("imap:") for k, v in cuts.items() if done.get(k) != v})
    for address in fresh:
        subprocess.run(["doveadm", "kick", address], capture_output=True, timeout=60, check=False)      # échoue s'il n'y a pas de session
    if fresh:
        import spambuntu_boxes_sogo as sogo
        sogo.flush_cache()
        boxes.write_atomic(cuts_path, json.dumps(cuts), 0o600)
    return {"ok": True, "changed": changed, "closed": len(fresh)}


def cmd_apply(payload: dict) -> dict:
    import spambuntu_boxes_identity as identity
    settings = validate(payload.get("settings"))
    with boxes._lock(boxes.STATE_DIR):
        if settings["two_factor"]["enabled"] and payload.get("confirm") is not True:
            before, enrolled = load(), load_enrolled()
            newly = sum(1 for a in in_service() if protected(settings, a, enrolled) and not protected(before, a, enrolled))
            if newly:
                raise AccessError(f"{newly} compte(s) ne pourront plus utiliser leur mot de passe dans Outlook, un téléphone ou un agenda, jusqu'à ce que la personne crée un mot de passe "
                                  "d'application : cochez la confirmation si c'est voulu")
        previous = SETTINGS_PATH.read_text(encoding="utf-8") if SETTINGS_PATH.is_file() else None
        identity.ensure_relay_secret()
        boxes.write_atomic(SETTINGS_PATH, json.dumps(settings, indent=2, ensure_ascii=False) + "\n", 0o640, "spambuntu")
        try:
            boxes.Applier().apply(boxes.load_config())
        except BaseException:
            if previous is None:
                SETTINGS_PATH.unlink(missing_ok=True)
            else:
                boxes.write_atomic(SETTINGS_PATH, previous, 0o640, "spambuntu")
            raise
    return {"ok": True}


def cmd_read(payload: dict) -> dict:
    from urllib.parse import urlencode
    what = payload.get("what")
    if what == "blocks":
        return {"ok": True, **ask_guard("GET", "/blocages")}
    if what == "journal":
        query = {"user": str(payload.get("user") or "")[:254], "failed": "1" if payload.get("failed") is True else "", "page": _integer(payload.get("page", 1), "Page", 1, 100000)}
        return {"ok": True, **ask_guard("GET", "/journal?" + urlencode(query))}
    if what == "factors":
        return {"ok": True, "accounts": ask_factors("list")["accounts"]}
    raise AccessError("Demande inconnue")


def cmd_act(payload: dict) -> dict:
    if payload.get("action") == "unblock":
        try:
            target = str(ipaddress.ip_network(str(payload.get("network") or "").strip(), strict=False))
        except ValueError:
            raise AccessError("Adresse invalide") from None
        done = ask_guard("POST", "/deblocage", {"network": target})
        return {"ok": bool(done.get("ok")), "message": f"{target} débloquée", **({"error": f"{target} n'est pas bloquée"} if not done.get("ok") else {})}
    address = str(payload.get("address") or "").strip().lower()
    if not load()["two_factor"]["enabled"]:
        raise AccessError("La double authentification n'est pas activée")
    known = holder_keys()
    if address not in known:
        raise AccessError("Ce compte n'existe pas")
    data = {"address": address, "holder": known[address]}
    if payload.get("action") == "reset":
        ask_factors("reset", {**data, "apps": payload.get("apps") is not False})
        tell_person("retrait", address)
        cmd_converge()
        return {"ok": True, "message": f"Second facteur de {address} retiré, sessions fermées"}
    if payload.get("action") == "app":
        if not protected(load(), address, load_enrolled()):
            raise AccessError("Ce compte n'a pas de double authentification : son mot de passe habituel convient")
        password = ask_factors("app", {**data, "label": payload.get("label")})["password"]
        tell_person("application", address)
        return {"ok": True, "password": password}
    if payload.get("action") == "revoke":
        ask_factors("revoke", {**data, "id": _integer(payload.get("id"), "Numéro", 1, 2 ** 53)})
        cmd_converge()
        return {"ok": True, "message": "Mot de passe d'application retiré, connexions du compte fermées"}
    raise AccessError("Action inconnue")


def tell_person(kind: str, address: str) -> None:
    with contextlib.suppress(AccessError):
        ask_guard("POST", "/avis", {"kind": kind, "login": address, "by": "administrateur"})


def cmd_status() -> dict:
    settings, blocks = load(), None
    if active(settings):
        with contextlib.suppress(AccessError):
            blocks = ask_guard("GET", "/blocages")["blocks"]
    return {"ok": True, "settings": settings, "service": blocks is not None, "blocks": blocks or []}


def export_factors(p=Path) -> bool:
    """Sauvegarde : copie des seconds facteurs parmi les secrets de root. L'appelant la retire ensuite."""
    p(EXPORT_PATH).unlink(missing_ok=True)      # reste d'une sauvegarde arrêtée net : il n'entre pas dans celle-ci
    if not load(p)["two_factor"]["enabled"]:
        return False
    boxes.write_atomic(p(EXPORT_PATH), json.dumps(ask_factors("export")["data"]) + "\n", 0o600)
    return True


def import_factors(p=Path) -> bool:
    """Restauration : reprend la copie, puis la retire."""
    path = p(EXPORT_PATH)
    if not path.is_file():
        return False
    ask_factors("import", {"data": json.loads(path.read_text(encoding="utf-8"))})
    path.unlink()
    return True


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-boxes-access", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("apply", "read", "act", "status", "converge"):
        sub.add_parser(name)
    sub.add_parser("reset").add_argument("address")
    sub.add_parser("unblock").add_argument("network")
    args = ap.parse_args(argv)
    try:
        if os.geteuid() != 0:
            raise AccessError("Cette commande doit être exécutée en root")
        if args.cmd == "status":
            result = cmd_status()
        elif args.cmd == "converge":
            result = cmd_converge()
        elif args.cmd == "reset":
            result = cmd_act({"action": "reset", "address": args.address})
        elif args.cmd == "unblock":
            result = cmd_act({"action": "unblock", "network": args.network})
        else:
            text = sys.stdin.read(MAX_STDIN + 1)
            payload = json.loads(text) if len(text) <= MAX_STDIN else None
            if not isinstance(payload, dict):
                raise AccessError("Demande illisible")
            result = {"apply": cmd_apply, "read": cmd_read, "act": cmd_act}[args.cmd](payload)
    except (boxes.BoxesError, OSError, ValueError, KeyError, RecursionError, subprocess.SubprocessError) as exc:
        result = {"ok": False, "error": str(exc) if isinstance(exc, boxes.BoxesError) else f"Erreur inattendue ({type(exc).__name__})"}
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.modules["spambuntu_boxes_access"] = sys.modules["__main__"]
    sys.exit(main())
