#!/usr/bin/env python3
"""Protection des accès du nœud Boîtes : réglages et opérations (root). Sortie : JSON ; demandes sur l'entrée standard.

  spambuntu-boxes-access apply     enregistre et applique les réglages {"settings": {…}}
  spambuntu-boxes-access read      {"what": "blocks"} ou {"what": "journal", "user": "", "failed": false, "page": 1}
  spambuntu-boxes-access act       {"action": "unblock", "network": "203.0.113.5"}
  spambuntu-boxes-access status    réglages, état du service et adresses bloquées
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
}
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


def validate(raw) -> dict:
    if not isinstance(raw, dict) or set(raw) - set(DEFAULTS):
        raise AccessError("Réglages mal formés")
    return {"guard": _guard(raw)}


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


def cmd_apply(payload: dict) -> dict:
    import spambuntu_boxes_identity as identity
    settings = validate(payload.get("settings"))
    with boxes._lock(boxes.STATE_DIR):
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
    raise AccessError("Demande inconnue")


def cmd_act(payload: dict) -> dict:
    if payload.get("action") == "unblock":
        try:
            target = str(ipaddress.ip_network(str(payload.get("network") or "").strip(), strict=False))
        except ValueError:
            raise AccessError("Adresse invalide") from None
        done = ask_guard("POST", "/deblocage", {"network": target})
        return {"ok": bool(done.get("ok")), "message": f"{target} débloquée", **({"error": f"{target} n'est pas bloquée"} if not done.get("ok") else {})}
    raise AccessError("Action inconnue")


def cmd_status() -> dict:
    settings, blocks = load(), None
    if active(settings):
        with contextlib.suppress(AccessError):
            blocks = ask_guard("GET", "/blocages")["blocks"]
    return {"ok": True, "settings": settings, "service": blocks is not None, "blocks": blocks or []}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-boxes-access", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("apply", "read", "act", "status"):
        sub.add_parser(name)
    sub.add_parser("unblock").add_argument("network")
    args = ap.parse_args(argv)
    try:
        if os.geteuid() != 0:
            raise AccessError("Cette commande doit être exécutée en root")
        if args.cmd == "status":
            result = cmd_status()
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
