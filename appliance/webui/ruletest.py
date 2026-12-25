"""Essai d'un message : analyse complète par le Rspamd de l'appliance, sans livraison ni apprentissage, et lecture du résultat.

Le message part au service d'analyse local (127.0.0.1:11333, le même travail que pour un vrai message) avec l'en-tête de requête
« X-Spambuntu-Test » : le module des règles y répond par le détail de chaque règle, et rien n'est écrit dans le journal ni appris.
Les moteurs appelés pendant l'analyse (sandbox, IA...) le sont aussi pour un essai.
"""
from __future__ import annotations

import email
import email.policy
import email.utils
import http.client
import ipaddress
import json
import re
import socket
import threading

import spambuntu_lists as listcfg
import spambuntu_rules as rulescfg
import spambuntu_symbols as symdoc

MAX_MESSAGE = 12 * 1024 * 1024
TIMEOUT = 26                                 # sous la limite de 30 s des processus de la console
UNKNOWN_IP = "192.0.2.1"                     # adresse de documentation : ne désigne aucun serveur réel
HOST_RE = re.compile(r"[A-Za-z0-9_.\[\]:-]{1,253}")
USER_RE = re.compile(r"[A-Za-z0-9._%+@-]{1,254}")


class TestError(Exception):
    """Essai impossible (message destiné à l'administrateur)."""


def _address(text: str, what: str, empty: bool = False) -> str:
    text = text.strip().strip("<>").lower()
    if not text and empty:
        return ""
    if len(text) > 254 or not listcfg.ADDRESS_RE.fullmatch(text):
        raise TestError(f"{what} : adresse invalide « {text[:60]} »")
    return text


def reverse_name(ip: str, wait: float = 3.0) -> str:
    """Nom du serveur, confirmé dans les deux sens comme le fait Postfix ; vide s'il n'existe pas ou si le DNS tarde."""
    found: list = []

    def look():
        try:
            name = socket.gethostbyaddr(ip)[0]
            if ip in {info[4][0] for info in socket.getaddrinfo(name, None)}:
                found.append(name)
        except (OSError, UnicodeError):
            pass
    thread = threading.Thread(target=look, daemon=True)
    thread.start()
    thread.join(wait)
    return found[0].rstrip(".").lower() if found and HOST_RE.fullmatch(found[0]) else ""


def envelope(message: bytes, given: dict, reverse=reverse_name) -> tuple:
    """(enveloppe, [champs déduits du message]) : ce qui n'est pas saisi est repris des en-têtes."""
    try:
        head = email.message_from_bytes(message[:262144], policy=email.policy.compat32)
        header = lambda name: str(head.get(name) or "")                                    # noqa: E731
        received = " ".join(head.get_all("Received") or [])[:20000]
    except (ValueError, LookupError, TypeError):
        header, received = (lambda name: ""), ""
    guessed = []

    def take(key, value):
        if given.get(key, "").strip():
            return given[key].strip()
        if value:
            guessed.append(key)
        return value

    public = ""
    for found in re.findall(r"\[(?:IPv6:)?([0-9A-Fa-f.:]{3,45})\]", received):
        try:
            if ipaddress.ip_address(found).is_global:
                public = found
                break
        except ValueError:
            continue
    ip = take("ip", public)
    if not ip:
        ip = UNKNOWN_IP
        guessed.append("ip")
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        raise TestError(f"Adresse IP invalide « {ip[:60]} »") from None
    sender = take("sender", email.utils.parseaddr(header("Return-Path"))[1] or email.utils.parseaddr(header("From"))[1])
    rcpts = take("rcpts", " ".join(a for _, a in email.utils.getaddresses([header("Delivered-To") or header("To")]) if a))
    rcpts = [_address(r, "Destinataire") for r in re.split(r"[,;\s]+", rcpts) if r][:50]
    if not rcpts:
        raise TestError("Indiquez au moins un destinataire")
    out = {"ip": ip, "sender": _address(sender, "Expéditeur", empty=True), "rcpts": rcpts, "helo": given.get("helo", "").strip(), "hostname": given.get("hostname", "").strip(),
           "user": given.get("user", "").strip()}
    for key, pattern, label in (("helo", HOST_RE, "Nom HELO"), ("hostname", HOST_RE, "Nom du serveur"), ("user", USER_RE, "Compte authentifié")):
        if out[key] and not pattern.fullmatch(out[key]):
            raise TestError(f"{label} invalide « {out[key][:60]} »")
    if not out["hostname"] and ip != UNKNOWN_IP:
        out["hostname"] = reverse(ip)
    out["helo"] = out["helo"] or out["hostname"]
    return out, guessed


def scan(message: bytes, env: dict, host: str = "127.0.0.1", port: int = 11333) -> dict:
    """Réponse JSON de Rspamd."""
    conn = http.client.HTTPConnection(host, port, timeout=TIMEOUT)
    try:
        conn.putrequest("POST", "/checkv2", skip_accept_encoding=True)
        headers = [("Content-Length", str(len(message))), ("X-Spambuntu-Test", "1"), ("Flags", "no_log"), ("IP", env["ip"]), ("From", env["sender"] or "<>")]
        headers += [("Rcpt", r) for r in env["rcpts"]]
        headers += [(name, env[key]) for name, key in (("Helo", "helo"), ("Hostname", "hostname"), ("User", "user")) if env[key]]
        for name, value in headers:
            conn.putheader(name, value)
        conn.endheaders(message)
        response = conn.getresponse()
        data = json.loads(response.read(8 * 1024 * 1024))
    except TimeoutError:
        raise TestError(f"L'analyse a dépassé {TIMEOUT} secondes : un moteur (IA, sandbox) met trop de temps à répondre") from None
    except (OSError, http.client.HTTPException):
        raise TestError("Le service d'analyse (Rspamd) ne répond pas") from None
    except ValueError:
        raise TestError("Réponse illisible du service d'analyse") from None
    if response.status != 200 or not isinstance(data, dict) or "symbols" not in data:
        raise TestError(f"Le service d'analyse a refusé ce message ({str(data.get('error', response.status))[:120] if isinstance(data, dict) else response.status})")
    return data


def trace_of(data: dict) -> dict:
    """Détail des règles inséré par spambuntu_rules.lua."""
    raw = (data.get("messages") or {}).get("spambuntu_rules")
    try:
        trace = json.loads(raw) if isinstance(raw, str) else raw
    except ValueError:
        trace = None
    if not isinstance(trace, dict) or not isinstance(trace.get("rules"), list):
        return {}
    return trace


STATES = {   # état d'une règle -> (libellé, style, explication)
    "decides": ("Décide", "ok", "Première règle satisfaite : c'est elle qui fixe le sort du message."),
    "applies": ("S'applique", "ok", "Satisfaite : ses effets s'ajoutent, l'évaluation continue."),
    "watched": ("Observée", "warn", "Satisfaite, mais en observation : comptée, sans effet."),
    "no": ("Non", "off", "Ses conditions ne sont pas remplies."),
    "after": ("Vraie, non atteinte", "off", "Ses conditions sont remplies, mais une règle précédente a déjà décidé."),
    "off": ("Désactivée", "off", "Règle désactivée : évaluée ici à titre d'information."),
    "loop": ("Ignorée", "warn", "Ce message a déjà été redirigé par cette passerelle : il ne l'est pas une deuxième fois."),
}


def _conditions(described: list, results: list, names: dict) -> list:
    """Associe chaque condition décrite en français à son résultat (même ordre des deux côtés)."""
    out = []
    for cond, result in zip(described, results):
        result = result if isinstance(result, dict) else {}
        if rulescfg.is_group(cond):
            out.append({"ok": bool(result.get("ok")), "joiner": "OU" if cond["match"] == "any" else "ET", "inner": _conditions(cond["conditions"], result.get("conditions") or [], names)})
        else:
            out.append({"ok": bool(result.get("ok")), "text": rulescfg.describe_condition(cond, names), "seen": str(result.get("seen") or "")[:300]})
    return out


def report(data: dict, cfg: dict, names: dict) -> dict:
    """Tout ce que la page affiche, à partir de la réponse de Rspamd et des règles configurées."""
    trace = trace_of(data)
    out = trace.get("direction") == "out"
    by_id = {r["id"]: r for r in cfg["rules_out" if out else "rules"]}
    results = {r.get("id"): r for r in trace.get("rules", []) if isinstance(r, dict)}
    rules = []
    for rule_id, rule in by_id.items():                                     # ordre de la page « Règles », règles désactivées à leur place
        r = results.get(rule_id)
        if r is None:
            continue
        label, style, why = STATES.get(r.get("state"), STATES["no"])
        rules.append({"rule": rule, "state": r.get("state"), "label": label, "style": style, "why": why, "ok": bool(r.get("ok")), "joiner": "ET" if rule["match"] == "all" else "OU",
                      "conditions": _conditions(rule["conditions"], r.get("conditions") or [], names),
                      "actions": [a for a in rulescfg.describe_actions(rule) if not a.startswith("Ajouter les en-têtes X-Spambuntu")]})
    symbols = []
    for name, s in (data.get("symbols") or {}).items():
        if name.startswith("SPAMBUNTU_RULE") or not isinstance(s, dict):
            continue
        category, text = symdoc.describe(name)
        symbols.append({"name": name, "score": float(s.get("score") or 0), "category": category, "text": text, "options": ", ".join(str(o) for o in s.get("options") or [])[:200]})
    symbols.sort(key=lambda s: (-abs(s["score"]), s["name"]))
    final = by_id.get(trace.get("final") or "")
    scores = trace.get("scores") if isinstance(trace.get("scores"), dict) else {}
    return {"known": bool(trace), "out": out, "final": final, "decision": decision(final, data, trace), "scores": scores, "rules": rules, "stale": bool(trace) and set(results) != set(by_id),
            "symbols": symbols, "score": float(data.get("score") or 0), "limit": float(data.get("required_score") or 0), "seconds": float(data.get("time_real") or 0),
            "effects": [a for r in rules if r["state"] in ("applies", "decides") for a in r["actions"][:-1]]}


ACTION_TEXT = {"no action": ("Livré", "cat-delivered"), "add header": ("Livré et marqué comme indésirable", "cat-tagged"), "rewrite subject": ("Livré, objet modifié", "cat-tagged"),
               "quarantine": ("Mis en quarantaine", "cat-quarantined"), "reject": ("Rejeté", "cat-rejected"), "soft reject": ("Différé", "cat-deferred"), "greylist": ("Différé (liste grise)", "cat-deferred")}


def decision(final: dict | None, data: dict, trace: dict) -> dict:
    text, style = ACTION_TEXT.get(data.get("action"), (str(data.get("action")), "fam"))
    if final and final["disposition"] == "discard":
        text = "Supprimé sans prévenir"
    elif final and final["disposition"] == "redirect":
        text = f"Redirigé vers {', '.join(final['redirect'])}"
    elif final and data.get("action") == "quarantine":
        text += f", dossier « {final['folder']} »"
    elif final and final["disposition"] == "quarantine" and not trace.get("quarantine_enabled", True):
        text += " (quarantaine désactivée)"
    return {"text": text, "style": style}
