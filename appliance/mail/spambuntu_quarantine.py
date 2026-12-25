#!/usr/bin/env python3
"""Gestion de la quarantaine (file « hold » de Postfix) : console, portail, résumé et moteurs d'analyse.

  spambuntu-quarantine list [--filter JSON] [--limit N]            messages retenus (filtrés et paginés, ou tous)
  spambuntu-quarantine list --recipient ADRESSE [--max-score N]    messages d'un destinataire
  spambuntu-quarantine show ID [--recipient ADRESSE] [--max-score N]
  spambuntu-quarantine release ID [--to ADRESSE]… [--actor NOM] [--learn] [--confirm-danger] [--if-folder DOSSIER]
  spambuntu-quarantine delete  ID [--actor NOM] [--learn]
  spambuntu-quarantine release|delete ID --recipient ADRESSE [--max-score N]    action d'un utilisateur
  spambuntu-quarantine hold     ID --folder DOSSIER --reason TEXTE [--actor NOM]    retient un message encore en file
  spambuntu-quarantine classify ID [--folder DOSSIER] [--access admin|user] [--reason TEXTE]… [--confirm-danger] [--actor NOM]
  spambuntu-quarantine note ID --text TEXTE [--actor NOM]
  spambuntu-quarantine export ID [--actor NOM]                      message original (base64)
  spambuntu-quarantine forward ID --to ADRESSE [--confirm-danger] [--actor NOM]
  spambuntu-quarantine purge [--dry-run]                            applique la durée de conservation et le plafond
  spambuntu-quarantine status                                       nombre, taille, prochaine expiration

Deux classes de messages retenus : « user » (courrier indésirable ordinaire, gérable par son destinataire) et
« admin » (programme malveillant, hameçonnage, fraude, usurpation, score très élevé, analyse impossible :
examinable par l'administrateur seulement). Avec --recipient, l'action est celle d'un utilisateur : elle est
refusée pour la classe « admin » et soumise aux limites de la section « digest » (score, dossiers, nombre par jour,
validation). Un administrateur doit confirmer (--confirm-danger) la libération d'un message de la classe « admin ».
En cas de doute (en-têtes illisibles, pas de score), le message est classé « admin ».

Exécuté en root via sudo par la console : tout argument est donc validé strictement ici (identifiant
de file Postfix, nom d'acteur), et une action ne vise que des messages réellement en quarantaine.
Sortie : JSON sur la sortie standard. Chaque action est journalisée.
"""
from __future__ import annotations

import argparse
import base64
import email
import email.header
import email.message
import email.utils
import hashlib
import html.parser
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
sys.path[:0] = [str(HERE), str(HERE.parent / "common")]                # exécuté avec python3 -I
import spambuntu_engines as engines  # noqa: E402
import spambuntu_events as events  # noqa: E402
import spambuntu_held as admin_held  # noqa: E402
import spambuntu_holds as holds  # noqa: E402  (motif réel d'un message gardé par le sandbox)
import spambuntu_inject as injector  # noqa: E402
import spambuntu_message as msgs  # noqa: E402
import spambuntu_qindex as qindex  # noqa: E402

LOG_FILE = Path("/var/log/spambuntu/quarantine.log")
FEEDBACK_FILE = Path("/var/lib/spambuntu/mail/feedback.jsonl")
RCPT_RE = re.compile(r"[^\s<>\"',;()\[\]\\]{1,64}@[A-Za-z0-9.-]{1,255}")
QUEUE_ID_RE = re.compile(r"[0-9A-Za-z]{6,25}")
ACTOR_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
MAX_LIST = 500                             # sans index (repli)
MAX_RECIPIENTS = 1000
HEADER_BYTES = 1024 * 1024                 # X-Spamd-Result vient après les en-têtes de l'expéditeur (2 000 destinataires : 80 Ko à eux seuls)
EXPORT_MAX = 40 * 1024 * 1024
PER_PAGE = 50
PERIODS = {"24h": 86400, "7j": 7 * 86400, "30j": 30 * 86400, "tout": None}
GRACE = 7 * 86400                          # messages déjà retenus quand le nettoyage commence : gardés au moins 7 jours de plus
CAP_MIN_AGE = 86400                        # le plafond de taille ne supprime jamais un message de moins de 24 heures
EXTRA_FOLDERS = holds.FOLDER_NAMES                  # dossiers posés par un moteur, sans règle associée
PREVIEW_MAX_BYTES = 5 * 1024 * 1024        # au-delà, pas d'aperçu du contenu
PREVIEW_CHARS = 4000
USER_PREVIEW_CHARS = 600
SPAMD_SYMBOL_RE = re.compile(r"([A-Z][A-Z0-9_]{2,})\((-?\d+(?:\.\d+)?)\)(?:\[([^\]]*)\])?")
URL_RE = re.compile(r"https?://[^\s<>\"'()\[\]]{4,300}", re.I)


class QuarantineError(Exception):
    pass


def _run(cmd, data: bytes | None = None):
    return subprocess.run(cmd, capture_output=True, text=False, timeout=120, check=False, **({"input": data} if data is not None else {"stdin": subprocess.DEVNULL}))


def decode_header(value: str, limit: int = 200) -> str:
    """Décode un en-tête MIME (RFC 2047) en texte brut inoffensif et borné."""
    try:
        parts = email.header.decode_header(value)
        text = "".join(p.decode(enc or "utf-8", "replace") if isinstance(p, bytes) else p for p, enc in parts)
    except (ValueError, LookupError):
        text = value
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", text).strip()
    return text[:limit]


def headers_of(raw: bytes) -> dict:
    """Extrait quelques en-têtes d'une sortie `postcat -qh` (déjà tronquée à HEADER_BYTES)."""
    text = raw[:HEADER_BYTES].decode("utf-8", "replace")
    found, current = {}, None
    for line in text.splitlines():
        if line[:1] in " \t" and current:
            found[current] += " " + line.strip()
        elif ":" in line:
            name, _, value = line.partition(":")
            current = name.strip().lower()
            if current in ("subject", "x-spamd-result", "from", "x-rspamd-action", "message-id") and current not in found:
                found[current] = value.strip()
            else:
                current = None
    return found


def score_of(spamd_result: str):
    m = re.search(r"\[(-?\d+(?:\.\d+)?) / (\d+(?:\.\d+)?)\]", spamd_result or "")
    return float(m.group(1)) if m else None


def symbols_of(spamd_result: str, limit: int = 12) -> list:
    return re.findall(r"([A-Z][A-Z0-9_]{2,})\(", spamd_result or "")[:limit]


def ai_explanation(spamd_result: str) -> str:
    """Explication de l'analyse IA, si elle a contribué (option de la règle SPAMBUNTU_AI)."""
    m = re.search(r"SPAMBUNTU_AI\((-?\d+(?:\.\d+)?)\)\[([^\]]*)\]", spamd_result or "")
    return re.sub(r"\s+", " ", m.group(2)).strip()[:200] if m else ""


RULE_RE = re.compile(r"SPAMBUNTU_RULE\(-?\d+(?:\.\d+)?\)\[([^\]]*)\]")
RULE_ID_RE = re.compile(r"[a-z][a-z0-9_]{2,39}")
FOLDER_ID_RE = re.compile(r"[a-z0-9_]{1,30}")


def rule_of(spamd_result: str) -> dict:
    """Règle de filtrage appliquée au message (symbole SPAMBUNTU_RULE) : {"id", "folder", "access", "scores"} ou {}. Voir rule_options."""
    found = dict.fromkeys(RULE_RE.findall(spamd_result or ""))
    if not found:
        return {}
    opts = [o.strip() for o in next(iter(found)).split(",")]
    if len(opts) < 2 or not RULE_ID_RE.fullmatch(opts[0]):
        return {}
    named = engines.rule_options(opts)
    if len(found) > 1:                              # le moteur n'en pose qu'une : l'autre vient d'un texte du message
        named["access"] = "admin"
    scores = {name: int(named[name]) for name in ("spam", "malware", "phish", "impostor", "bulk")
              if named.get(name, "").isdigit() and int(named[name]) <= 100}
    return {"id": opts[0], "folder": named["folder"] if FOLDER_ID_RE.fullmatch(named.get("folder", "")) else "",
            "access": named["access"] if named.get("access") in ("user", "admin") else "", "scores": scores}


def folder_names() -> dict:
    """{identifiant de dossier: nom affiché}, d'après les règles configurées (vide si la configuration est illisible)."""
    try:
        import spambuntu_mail as mailcfg
        import spambuntu_rules as rulescfg
        cfg = mailcfg.load_config()
        return {**EXTRA_FOLDERS, **{f["id"]: f["name"] for f in rulescfg.folders([*cfg["rules"], *cfg["rules_out"]])}}
    except Exception:       # noqa: BLE001 - un nom de dossier absent ne doit jamais empêcher de lister la quarantaine
        return dict(EXTRA_FOLDERS)


DANGER_SCORE = 12.0
AI_DANGER = {  # drapeaux de l'analyse IA qui rendent un message « admin », avec leur libellé
    "phishing": "Hameçonnage", "bec": "Fraude au président ou à la facture", "malware_lure": "Leurre de logiciel malveillant",
    "scam": "Escroquerie", "impersonation": "Usurpation d'identité", "credentials": "Demande d'identifiants",
    "payment": "Demande de paiement", "gift_cards": "Demande de cartes cadeaux", "invoice_change": "Changement de coordonnées bancaires",
    "prompt_injection": "Tentative de manipulation de l'IA",
}
DANGER_SYMBOLS = (  # (motif de règle Rspamd, libellé)
    (re.compile(r"VIRUS|MALWARE|TROJAN|RANSOM|EXPLOIT"), "Programme malveillant"),
    (re.compile(r"PHISH"), "Hameçonnage"),
    (re.compile(r"MACRO|EXECUTABLE|BAD_EXTENSION|ARCHIVE_IN_ARCHIVE|ENCRYPTED"), "Pièce jointe dangereuse"),
    (re.compile(r"DMARC_POLICY_REJECT"), "Usurpation de domaine"),
    (re.compile(r"SPAMBUNTU_VIP_SPOOF|SPOOF_DISPLAY_NAME"), "Usurpation d'un dirigeant ou d'un nom d'affichage"),
    (re.compile(r"SPAMBUNTU_LOOKALIKE|SPAMBUNTU_IDN_HOMOGLYPH"), "Domaine imitateur"),
)


def classify(symbols: list, ai_flags: list, score, rule: dict | None = None, names: dict | None = None) -> tuple:
    """(classe, motifs) : « admin » dès qu'un signal de danger est présent ou que l'analyse est incomplète.
    Une règle peut seulement RESTREINDRE : un dossier « administrateur » rend le message « admin », mais un dossier
    accessible à l'utilisateur ne retire jamais un signal de danger."""
    reasons = [AI_DANGER[f] for f in ai_flags if f in AI_DANGER]
    for pattern, label in DANGER_SYMBOLS:
        if any(pattern.search(sym) for sym in symbols):
            reasons.append(label)
    declared = engines.declared()
    reasons += [declared[sym]["danger"] for sym in symbols if declared.get(sym, {}).get("danger")]
    if score is None:
        reasons.append("Analyse impossible")
    elif score >= DANGER_SCORE:
        reasons.append("Score très élevé")
    if not reasons and rule and rule.get("access") == "admin" and rule.get("folder"):
        reasons.append(f"Dossier « {(names or {}).get(rule['folder'], rule['folder'])} » réservé à l'administrateur")
    reasons = list(dict.fromkeys(reasons))
    return ("admin" if reasons else "user"), reasons


def held(run=_run, limit: int = MAX_LIST) -> list:
    """Messages retenus d'après `postqueue -j` : repli quand l'index n'est pas utilisable."""
    res = run(["postqueue", "-j"])
    if res.returncode != 0:
        raise QuarantineError("Lecture de la file Postfix impossible")
    items, elsewhere = [], admin_held.ids()             # retenus depuis la page Supervision : ce n'est pas de la quarantaine
    for line in res.stdout.decode("utf-8", "replace").splitlines():
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if d.get("queue_name") != "hold" or not QUEUE_ID_RE.fullmatch(str(d.get("queue_id", ""))) or d["queue_id"] in elsewhere:
            continue
        items.append(d)
    items.sort(key=lambda d: d.get("arrival_time", 0), reverse=True)
    return items[:limit]


# --------------------------------------------------------------------------- description d'un message

def ai_flags_of(symbols: list) -> list:
    return [x[len("SPAMBUNTU_AI_"):].lower() for x in symbols if x.startswith("SPAMBUNTU_AI_")]


def address_of(header: str) -> str:
    """Adresse du premier expéditeur d'un en-tête From, en minuscules ; vide si elle est illisible."""
    address = email.utils.parseaddr(header or "")[1].strip().lower()
    return address if RCPT_RE.fullmatch(address) else ""


def is_authenticated(symbols: list, from_addr: str, sender: str) -> bool:
    """Expéditeur affiché prouvé : DMARC conforme, ou SPF valide avec un domaine d'enveloppe aligné (mêmes critères que la
    liste sûre du moteur de règles)."""
    if "DMARC_POLICY_ALLOW" in symbols:
        return True
    a, b = from_addr.rsplit("@", 1)[-1], sender.lower().rsplit("@", 1)[-1]
    return "R_SPF_ALLOW" in symbols and bool(a and b) and (a == b or a.endswith("." + b) or b.endswith("." + a))


def record_of(env: dict, raw_head: bytes) -> dict:
    """Ce que l'index conserve d'un message. Rien ici ne dépend des réglages (nom des dossiers, décisions) : voir `view`."""
    h = headers_of(raw_head)
    spamd = h.get("x-spamd-result", "")
    every = symbols_of(spamd, 200)
    flags, score, rule = ai_flags_of(every), score_of(spamd), rule_of(spamd)
    if holds.SYMBOL in every and not rule.get("folder"):          # aucune règle n'a parlé (courrier sortant, surtout) : le sandbox le retient quand même
        rule = {**rule, "folder": holds.PENDING, "access": "admin"}
    sender_header = decode_header(h.get("from", ""))
    from_addr = address_of(sender_header)
    return {
        "arrived": env["arrived"], "size": env["size"], "sender": str(env["sender"])[:320],
        "recipients": [str(r)[:320] for r in env["recipients"]][:MAX_RECIPIENTS],
        "subject": decode_header(h.get("subject", "")), "from": sender_header, "from_addr": from_addr, "mid": decode_header(h.get("message-id", ""), 200),
        "score": score, "danger": classify(every, flags, score)[1], "rule": rule.get("id", ""), "folder": rule.get("folder", ""), "access": rule.get("access", ""),
        "symbols": [x for x in every[:14] if not x.startswith(("SPAMBUNTU_AI", "SPAMBUNTU_RULE"))][:12],
        "ai": ai_explanation(spamd), "ai_flags": flags, "auth": is_authenticated(every, from_addr, str(env["sender"])), "why": user_reasons(spamd),
    }


USER_REASONS = tuple((re.compile(pattern), code) for pattern, code in (     # traduits par spambuntu_digest_mail.REASONS
    (r"^SPAMBUNTU_USER_BLOCK$", "blocked"), (r"^(BULK_HEADER|MAILLIST|PRECEDENCE_BULK|HAS_LIST_UNSUB)$", "bulk"), (r"^(URIBL_|SURBL_|DBL_|SEM_URIBL|HTML_SHORT_LINK)", "links"),
    (r"^(RBL_|FUZZY_|IP_SCORE|SPAMBUNTU_POLICY_\w+_REP)", "reputation"), (r"^BAYES_SPAM$", "bayes"), (r"^(SPAMBUNTU_IMAGE_ONLY|R_SUSPICIOUS_IMAGES|ZERO_FONT|R_MIXED_CHARSET)$", "hidden"),
    (r"^(R_SPF_(SOFT)?FAIL|R_DKIM_REJECT|DMARC_POLICY_|VIOLATED_DIRECT_SPF|AUTH_NA)", "identity"), (r"^(FORGED_|SPOOF|REPLYTO_|FREEMAIL_REPLYTO|FROM_NEQ)", "sender"),
    (r"^(HFILTER_|RDNS_|RCVD_|MISSING_|DATE_IN|INVALID_)", "server"), (r"^(SUBJ|BODY_|MIME_HTML_ONLY|HTML_|MANY_|PHONE)", "content"),
))


def user_reasons(spamd_result: str) -> list:
    """Raisons compréhensibles par un destinataire, la plus importante d'abord. Le blocage qu'il a demandé passe en premier."""
    out = []
    for sym in spamd_symbols(spamd_result):
        if sym["score"] > 0 or sym["name"] == "SPAMBUNTU_USER_BLOCK":
            code = next((c for pattern, c in USER_REASONS if pattern.search(sym["name"])), "")
            if code and code not in out:
                out.append(code)
    out.sort(key=lambda c: c != "blocked")
    return out[:3]


def view(rec: dict, names: dict, rebuilt_at: float = 0) -> dict:
    """Message tel qu'on l'affiche et qu'on le juge : décisions prises depuis l'arrivée, nom du dossier, classe."""
    state = rec.get("state") or {}
    folder = state.get("folder") or rec["folder"]
    access = state.get("access") or rec["access"]
    reasons = [r for r in rec["danger"] if r != holds.PENDING_REASON or folder == holds.PENDING]        # l'analyse n'est plus en cours une fois le message reclassé
    if state.get("access") == "clear":                   # danger levé explicitement après analyse
        reasons, access = [], "user"
    else:                                                # motifs donnés par un moteur : un simple changement de dossier ne les efface pas
        reasons = [*state.get("reasons", []), *reasons]
    if rec["arrived"] < rebuilt_at:
        reasons.append("Décisions antérieures perdues : à vérifier")
    if not reasons and access == "admin" and (folder or state):
        reasons.append(f"Dossier « {names.get(folder, folder) or 'sans nom'} » réservé à l'administrateur")
    out = {k: v for k, v in rec.items() if k not in ("state", "access")}
    out.update({"class": "admin" if reasons else "user", "danger": list(dict.fromkeys(reasons)), "folder": folder, "folder_name": names.get(folder, folder),
                "folder_access": access, "served": rec.get("served", {}), "notes": rec.get("notes", 0),
                "decided_by": state.get("actor", ""), "single": len(rec["recipients"]) == 1})
    return out


def waiting(item: dict) -> list:
    """Destinataires pour qui le message est encore retenu."""
    return [r for r in item["recipients"] if r.lower() not in item.get("served", {})]


def undecided(item: dict) -> bool:
    """Retenu le temps d'une analyse du sandbox : son sort n'est pas décidé, le destinataire n'a rien à en savoir."""
    return item.get("folder", "") == holds.PENDING


# --------------------------------------------------------------------------- index

def _version() -> str:
    """Change dès que la description d'un message changerait : le code de ce module ou les symboles déclarés par les moteurs."""
    digest = hashlib.sha256(json.dumps(engines.declared(), sort_keys=True).encode())
    for path in (Path(__file__), HERE / "spambuntu_qindex.py"):
        digest.update(path.read_bytes())
    return digest.hexdigest()[:16]


def read_batch(ids: list, run=_run) -> dict:
    """Lit plusieurs messages en un seul processus. Un message parti ou illisible n'arrête pas les autres."""
    out, left = {}, list(ids)
    while left:
        res = run(["postcat", "-qeh", *left])
        chunks = qindex.split_batch(res.stdout)
        for qid, chunk in chunks.items():
            env, head = qindex.parse_envelope(chunk)
            if env["arrived"]:
                out[qid] = record_of(env, head[:HEADER_BYTES])
        if res.returncode == 0:
            break
        # postcat s'arrête au premier message introuvable (libéré entre-temps) : on reprend après lui.
        done = [i for i, qid in enumerate(left) if qid in chunks]
        left = left[(done[-1] if done else 0) + (2 if done else 1):]
    return out


def open_index(path: Path | None = None, hold_dir: Path | None = None, run=_run) -> qindex.Index:
    return qindex.Index(lambda ids: read_batch(ids, run), _version(), path, hold_dir)


def listing(run=_run, limit: int | None = MAX_LIST, index: qindex.Index | None = None) -> list:
    """Messages retenus, les plus récents d'abord. Avec `index`, tous les messages sans relire les fichiers déjà connus."""
    names = folder_names()
    if index is not None:
        index.sync()
        rebuilt = float(index.meta("rebuilt_at", "0"))
        items = [view(rec, names, rebuilt) for rec in index.all()]
        return items[:limit] if limit else items
    out = []
    for d in held(run, limit or MAX_LIST):
        head = run(["postcat", "-qh", d["queue_id"]])
        out.append({"id": d["queue_id"], **view(record_of(_envelope(d), head.stdout[:HEADER_BYTES] if head.returncode == 0 else b""), names)})
    return out


def _envelope(d: dict) -> dict:
    return {"sender": d.get("sender", ""), "recipients": [str(r.get("address", "")) for r in d.get("recipients", [])],
            "size": int(d.get("message_size", 0)), "arrived": int(d.get("arrival_time", 0))}


def lookup(queue_id: str, run=_run, index: qindex.Index | None = None) -> dict:
    """Un message retenu, décrit comme dans `listing`. QuarantineError s'il n'est plus en quarantaine."""
    if not QUEUE_ID_RE.fullmatch(queue_id):
        raise QuarantineError("Identifiant de message invalide")
    names = folder_names()
    if index is not None:
        index.sync()
        rec = index.get(queue_id)
        if rec is not None:
            return view(rec, names, float(index.meta("rebuilt_at", "0")))
        raise QuarantineError("Ce message n'est plus en quarantaine")
    d = next((d for d in held(run) if d["queue_id"] == queue_id), None)
    if d is None:
        raise QuarantineError("Ce message n'est plus en quarantaine")
    head = run(["postcat", "-qh", queue_id])
    return {"id": queue_id, **view(record_of(_envelope(d), head.stdout[:HEADER_BYTES] if head.returncode == 0 else b""), names)}


# --------------------------------------------------------------------------- filtres de la console

def _haystack(m: dict) -> str:
    return " ".join(str(v) for v in (m.get("from"), m.get("sender"), m.get("subject"), m.get("id"), m.get("mid"), *m.get("recipients", [])) if v).lower()


def filter_messages(messages: list, f: dict, now: float | None = None) -> list:
    """Messages qui satisfont les filtres de la console (valeurs déjà nettoyées par webui/listing.py), triés."""
    now = now or time.time()
    text = lambda key: str(f.get(key) or "").lower()  # noqa: E731
    needle, dest, exp, motif, regle, dossier = (text(k) for k in ("q", "dest", "exp", "motif", "regle", "dossier"))
    horizon, smin, smax, vue = PERIODS.get(f.get("periode")), f.get("smin"), f.get("smax"), f.get("vue", "tout")
    out = []
    for m in messages:
        risky = m.get("class") != "user"
        if vue == "risque" and not risky or vue == "ordinaire" and risky:
            continue
        if needle and needle.strip("<>") not in _haystack(m):
            continue
        if dest and not any(dest in r.lower() for r in m.get("recipients", [])):
            continue
        if exp and exp not in (str(m.get("sender", "")) + " " + str(m.get("from", ""))).lower():
            continue
        if motif and motif not in [d.lower() for d in m.get("danger", [])]:
            continue
        if regle and not any(regle in s.lower() for s in (*m.get("symbols", []), m.get("rule") or "")):
            continue
        if dossier and m.get("folder", "") != dossier:
            continue
        score = m.get("score")
        if smin is not None and (score is None or score < smin) or smax is not None and (score is None or score > smax):
            continue
        if horizon and int(m.get("arrived", 0)) < now - horizon:
            continue
        out.append(m)
    sort = f.get("tri") or ("risque" if vue == "tout" else "date")
    if sort == "score":
        out.sort(key=lambda m: -(m.get("score") if m.get("score") is not None else 1e9))
    elif sort == "risque":
        out.sort(key=lambda m: (m.get("class") == "user", -int(m.get("arrived", 0))))
    elif sort == "taille":
        out.sort(key=lambda m: -int(m.get("size", 0)))
    else:
        out.sort(key=lambda m: -int(m.get("arrived", 0)))
    return out


def select(messages: list, f: dict, now: float | None = None) -> dict:
    """Une page de la liste, avec ce que la console affiche autour : nombres par vue, dossiers, motifs."""
    folders: dict = {}
    for m in messages:
        if m.get("folder"):
            entry = folders.setdefault(m["folder"], {"id": m["folder"], "name": m.get("folder_name") or m["folder"], "count": 0, "risk": 0})
            entry["count"] += 1
            entry["risk"] += m.get("class") != "user"
    found = filter_messages(messages, f, now)
    pages = max(1, -(-len(found) // PER_PAGE))
    page = max(1, min(int(f.get("page") or 1), pages))
    start = (page - 1) * PER_PAGE
    chunk = []
    for m in found[start:start + PER_PAGE]:
        rcpts = m.get("recipients", [])
        chunk.append({**{k: v for k, v in m.items() if k not in ("why", "auth", "mid")}, "recipients": rcpts[:5], "more_recipients": max(0, len(rcpts) - 5)})
    admin = sum(1 for m in messages if m.get("class") != "user")
    return {
        "messages": chunk, "counts": {"admin": admin, "user": len(messages) - admin},
        "reasons": sorted({d for m in messages for d in m.get("danger", [])})[:60], "folders": sorted(folders.values(), key=lambda x: (-x["count"], x["name"].lower())),
        "bytes": sum(int(m.get("size", 0)) for m in messages),
        "pager": {"page": page, "pages": pages, "total": len(found), "first": start + 1 if found else 0, "last": start + len(chunk)},
    }


def listing_for_user(recipient: str, run=_run, limit: int | None = MAX_LIST, max_score=None, index: qindex.Index | None = None) -> dict:
    """Vue d'un destinataire : uniquement ses messages de classe « user », sans détail technique ; les autres
    sont seulement comptés (l'utilisateur sait qu'un message a été bloqué, pas ce qu'il contient)."""
    if not RCPT_RE.fullmatch(recipient):
        raise QuarantineError("Destinataire invalide")
    wanted = recipient.lower()
    messages, blocked = [], 0
    for m in listing(run, limit, index):
        if wanted not in {r.lower() for r in waiting(m)} or undecided(m):
            continue
        if not releasable(m, max_score):
            blocked += 1
            continue
        messages.append({"id": m["id"], "from": m["from"] or m["sender"], "subject": m["subject"], "arrived": m["arrived"],
                         "size": m["size"], "single": len(m["recipients"]) == 1})
    return {"messages": messages, "blocked": blocked}


def releasable(item: dict, max_score=None, blocked_folders=()) -> bool:
    """Message que son destinataire peut gérer lui-même."""
    if item.get("class") != "user" or item.get("folder", "") in blocked_folders:
        return False
    return max_score is None or (item.get("score") is not None and item["score"] <= max_score)


def spamd_symbols(spamd_result: str, limit: int = 80) -> list:
    """Toutes les règles de l'en-tête X-Spamd-Result : [{"name", "score", "options"}], les plus lourdes d'abord."""
    out = []
    for name, score, options in SPAMD_SYMBOL_RE.findall(spamd_result or ""):
        out.append({"name": name, "score": float(score), "options": re.sub(r"[\x00-\x1f\x7f]+", " ", options).strip()[:200]})
    out.sort(key=lambda x: (-abs(x["score"]), x["name"]))
    return out[:limit]


class _Text(html.parser.HTMLParser):
    """Texte visible et adresses des liens d'un message HTML (jamais rendu : aperçu en texte brut seulement)."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text, self.links, self._skip = [], [], 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "head"):
            self._skip += 1
        elif tag in ("br", "p", "div", "tr", "li"):
            self.text.append("\n")
        if tag == "a":
            href = dict(attrs).get("href") or ""
            if URL_RE.match(href):
                self.links.append(href)

    def handle_endtag(self, tag):
        if tag in ("script", "style", "head") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip:
            self.text.append(data)


def defang(url: str) -> str:
    """Adresse affichée de façon inoffensive (non cliquable, schéma neutralisé)."""
    return re.sub(r"^http", "hxxp", url[:200], flags=re.I)


def content_preview(raw: bytes, chars: int, with_links: bool = True) -> dict:
    """Aperçu borné du contenu : texte brut, pièces jointes, liens neutralisés. Aucun contenu actif n'est conservé."""
    out = {"text": "", "truncated": False, "attachments": [], "links": []}
    try:
        msg = msgs.parse(raw, msgs.MODERN)
        body = msg.get_body(preferencelist=("plain", "html"))
        text, links = "", []
        if body is not None:
            content = body.get_content()
            if body.get_content_type() == "text/html":
                parser = _Text()
                parser.feed(content[:200000])
                text, links = "".join(parser.text), parser.links
            else:
                text = content
        links = links + URL_RE.findall(text[:200000])
        text = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", re.sub(r"\n{3,}", "\n\n", text)).strip()
        out["truncated"] = len(text) > chars
        out["text"] = text[:chars]
        if with_links:
            out["links"] = [defang(u) for u in dict.fromkeys(links)][:20]
        for part in msg.iter_attachments():
            payload = part.get_payload(decode=True) or b""
            out["attachments"].append({"name": decode_header(part.get_filename() or "", 120) or "(sans nom)",
                                       "type": part.get_content_type()[:80], "size": len(payload)})
            if len(out["attachments"]) >= 20:
                break
    except (ValueError, LookupError, TypeError, AttributeError, KeyError):
        out["text"] = ""
    return out


def show(queue_id: str, run=_run, index: qindex.Index | None = None) -> dict:
    """Vue d'analyse complète d'un message retenu (administrateur)."""
    item = lookup(queue_id, run, index)
    head = run(["postcat", "-qh", queue_id])
    if head.returncode != 0:
        raise QuarantineError("Lecture du message impossible")
    raw_head = head.stdout[:HEADER_BYTES]
    spamd = headers_of(raw_head).get("x-spamd-result", "")
    limit = re.search(r"\[-?\d+(?:\.\d+)? / (\d+(?:\.\d+)?)\]", spamd)
    parsed = email.message_from_bytes(raw_head)
    header = lambda name, n=300: decode_header(str(parsed.get(name, "")), n)  # noqa: E731
    size = item["size"]
    preview = {"text": "", "truncated": False, "attachments": [], "links": [], "skipped": size > PREVIEW_MAX_BYTES}
    if not preview["skipped"]:
        body = run(["postcat", "-qb", queue_id])
        if body.returncode == 0:
            preview.update(content_preview(raw_head + b"\n" + body.stdout[:PREVIEW_MAX_BYTES], PREVIEW_CHARS))
    return {
        "id": queue_id, "class": item["class"], "danger": item["danger"], "sandbox_analysis": holds.analysis_of(queue_id, item["arrived"]), "score": item["score"], "reject_limit": float(limit.group(1)) if limit else None,
        "sender": item["sender"], "from_addr": item["from_addr"], "auth": item["auth"],
        "recipients": item["recipients"][:200], "served": item["served"], "decided_by": item["decided_by"],
        "size": size, "arrived": item["arrived"],
        "headers": {"from": header("from"), "to": header("to"), "reply_to": header("reply-to"), "subject": header("subject"),
                    "date": header("date", 80), "message_id": header("message-id", 200), "return_path": header("return-path", 200)},
        "symbols": [x for x in spamd_symbols(spamd) if x["name"] != "SPAMBUNTU_RULE"], "ai": item["ai"], "ai_flags": item["ai_flags"],
        "rule": item["rule"], "folder": item["folder"], "folder_name": item["folder_name"], "folder_access": item["folder_access"],
        "class_scores": rule_of(spamd).get("scores", {}),
        "notes": index.notes(queue_id) if index is not None else [],
        "preview": preview,
    }


def show_for_user(queue_id: str, recipient: str, run=_run, max_score=None, index: qindex.Index | None = None, chars: int = USER_PREVIEW_CHARS) -> dict:
    """Détail d'un message ordinaire pour son destinataire : expéditeur, objet, court extrait ; rien de technique."""
    if not RCPT_RE.fullmatch(recipient):
        raise QuarantineError("Destinataire invalide")
    item = lookup(queue_id, run, index)
    if recipient.lower() not in {r.lower() for r in waiting(item)} or not releasable(item, max_score):
        raise QuarantineError("Ce message n'est pas accessible depuis votre espace")
    return {"id": queue_id, "from": item["from"] or item["sender"], "subject": item["subject"], "arrived": item["arrived"], "size": item["size"],
            "single": item["single"], "excerpt": excerpt(queue_id, item["size"], run, chars)["text"]}


def excerpt(queue_id: str, size: int, run=_run, chars: int = USER_PREVIEW_CHARS) -> dict:
    """Début du message en texte seul, sans lien ni contenu actif, et noms des pièces jointes."""
    if size <= PREVIEW_MAX_BYTES:
        head, body = run(["postcat", "-qh", queue_id]), run(["postcat", "-qb", queue_id])
        if head.returncode == 0 and body.returncode == 0:
            found = content_preview(head.stdout[:HEADER_BYTES] + b"\n" + body.stdout[:PREVIEW_MAX_BYTES], chars, with_links=False)
            return {"text": URL_RE.sub(lambda m: defang(m.group(0)), found["text"]), "truncated": found["truncated"], "attachments": found["attachments"]}
    return {"text": "", "truncated": False, "attachments": []}


def raw_message(queue_id: str, run=_run) -> bytes:
    """Message original, octet pour octet."""
    res = run(["postcat", "-qhb", queue_id])
    if res.returncode != 0 or not res.stdout:
        raise QuarantineError("Lecture du message impossible")
    return res.stdout


def audit(actor: str, action: str, queue_id: str, ok: bool, log_file: Path = LOG_FILE) -> None:
    try:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        with open(log_file, "a", encoding="utf-8") as fh:
            fh.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S%z')} {actor} {action} {queue_id} {'ok' if ok else 'échec'}\n")
    except OSError:
        pass


def _feed_rspamd(label: str, message: bytes) -> bool:
    try:
        res = subprocess.run(["rspamc", "-h", "127.0.0.1:11334", "learn_ham" if label == "ham" else "learn_spam"],
                             input=message, capture_output=True, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return res.returncode == 0


def learn(label: str, queue_id: str, run, feedback_file: Path, score, symbols, feed=_feed_rspamd) -> bool:
    """Apprentissage : le retour de l'utilisateur entraîne le filtre bayésien de Rspamd et alimente le corpus de référence."""
    head, body = run(["postcat", "-qh", queue_id]), run(["postcat", "-qb", queue_id])
    ok = head.returncode == 0 and body.returncode == 0 and feed(label, head.stdout + b"\n" + body.stdout)
    try:
        feedback_file.parent.mkdir(parents=True, exist_ok=True)
        with open(feedback_file, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"t": int(time.time()), "label": label, "score": score, "symbols": symbols[:15], "learned": ok}) + "\n")
    except OSError:
        pass
    return ok


def emit(kind: str, item: dict, actor: str, **detail) -> None:
    """Journal d'événements commun (vues Menaces, export SIEM). Jamais d'objet ni de contenu."""
    events.emit("quarantine", kind, qid=item.get("id", ""), mid=item.get("mid", ""), sender=item.get("sender", ""), rcpts=item.get("recipients", [])[:20],
                detail={"actor": actor, "folder": item.get("folder", ""), "class": item.get("class", ""), **detail})


def _all_served(item: dict, more=()) -> bool:
    done = {*item.get("served", {}), *(r.lower() for r in more)}
    return all(r.lower() in done for r in item["recipients"])


def deliver_to(item: dict, targets: list, actor: str, run=_run, index: qindex.Index | None = None, inject=injector.deliver):
    """Libère le message pour certains destinataires. Les autres gardent leur exemplaire en quarantaine.

    Postfix ne sait pas retirer un destinataire d'un message en file : une copie identique est remise aux seuls
    destinataires choisis, et l'index retient qu'ils l'ont reçue."""
    if len(targets) == len(item["recipients"]) and not item.get("served"):
        res = run(["postsuper", "-H", item["id"]])
        return res if res.returncode else run(["postqueue", "-i", item["id"]])
    try:
        inject(item["sender"], targets, raw_message(item["id"], run))
    except injector.InjectError as exc:
        raise QuarantineError(str(exc)) from None
    if index is not None:
        index.serve(item["id"], targets, "released", actor)
    if _all_served(item, targets):
        return run(["postsuper", "-d", item["id"], "hold"])
    return subprocess.CompletedProcess([], 0, b"", b"")


def act(action: str, queue_id: str, actor: str = "console", run=_run, log_file: Path = LOG_FILE, *, do_learn: bool = False,
        recipient: str = "", max_score=None, feedback_file: Path = FEEDBACK_FILE, feed=_feed_rspamd,
        confirm_danger: bool = False, index: qindex.Index | None = None, to=(), only_folder: str = "", inject=injector.deliver) -> str:
    """Libère ou supprime un message. `recipient` : action d'un utilisateur (limitée à son exemplaire) ; `to` : destinataires
    choisis par l'administrateur ; `only_folder` : n'agir que si le message est encore dans ce dossier (moteurs)."""
    if not ACTOR_RE.fullmatch(actor):
        raise QuarantineError("Nom d'acteur invalide")
    if any(not RCPT_RE.fullmatch(r) for r in ([recipient] if recipient else []) + list(to)):
        raise QuarantineError("Destinataire invalide")
    if action not in ("release", "delete"):
        raise QuarantineError("Action inconnue")
    who = actor + (f" ({recipient})" if recipient else "")
    try:
        item = lookup(queue_id, run, index)
    except QuarantineError:
        if QUEUE_ID_RE.fullmatch(queue_id):
            audit(actor, action, queue_id, False, log_file)
        raise
    if only_folder and item["folder"] != only_folder:
        raise QuarantineError(f"Ce message n'est plus dans le dossier « {only_folder} »")
    everyone = {r.lower(): r for r in item["recipients"]}
    targets = waiting(item)
    if recipient:
        if recipient.lower() not in {r.lower() for r in targets}:
            audit(actor, action, queue_id, False, log_file)
            raise QuarantineError("Ce message n'est pas destiné à cette adresse")
        if item["class"] != "user":
            audit(who, action, queue_id, False, log_file)
            raise QuarantineError("Ce message est examiné par l'administrateur : il ne peut pas être géré depuis votre espace")
        if action == "delete" and len(everyone) != 1:
            raise QuarantineError("Ce message est destiné à plusieurs personnes : il sera purgé automatiquement")
        do_learn = False                      # l'apprentissage est réservé à l'administrateur
        targets = [everyone[recipient.lower()]]
    elif item["class"] == "admin" and action == "release" and not confirm_danger:
        raise QuarantineError("Message à risque : confirmez la libération après analyse")
    if to:
        chosen = [r.lower() for r in to]
        if action != "release" or any(r not in {t.lower() for t in targets} for r in chosen):
            raise QuarantineError("Ce destinataire n'attend pas ce message")
        targets = [everyone[r] for r in dict.fromkeys(chosen)]
    if max_score is not None and (item["score"] is None or item["score"] > max_score):
        audit(actor, action, queue_id, False, log_file)
        raise QuarantineError("Ce message est trop suspect pour être libéré depuis le résumé : contactez l'administrateur")
    if do_learn:
        learn("ham" if action == "release" else "spam", queue_id, run, feedback_file, item["score"], item["symbols"], feed)
    if action == "release":
        res = deliver_to(item, targets, who, run, index, inject)
        message = "Message libéré et remis en livraison" if len(targets) == len(everyone) else f"Message libéré pour {', '.join(targets[:3])}{'…' if len(targets) > 3 else ''}"
    else:
        res = run(["postsuper", "-d", queue_id, "hold"])
        message = "Message supprimé"
    ok = res.returncode == 0
    audit(who, action, queue_id, ok, log_file)
    if not ok:
        raise QuarantineError("L'opération a échoué (voir les journaux de Postfix)")
    if index is not None:
        emit("released" if action == "release" else "deleted", item, who, rcpts=",".join(targets[:5]))
    return message


# --------------------------------------------------------------------------- moteurs : retenir, reclasser

def _label(text: str) -> str:
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(text)).strip()
    if not text or len(text) > 200:
        raise QuarantineError("Motif invalide : 1 à 200 caractères")
    return text


def classify_message(queue_id: str, *, folder: str = "", access: str = "", reasons=(), actor: str, index: qindex.Index, clear_danger: bool = False,
                     run=_run, log_file: Path = LOG_FILE, now: float | None = None) -> dict:
    """Change le dossier ou la classe d'un message retenu. Fonction stable pour les moteurs (sandbox, menaces).

    access « admin » : réservé à l'administrateur, avec `reasons` comme motifs ; « user » : dossier accessible au
    destinataire, mais les signaux de danger relevés à l'arrivée ou donnés ensuite par un moteur (sandbox) continuent de le
    réserver, sauf `clear_danger`. Un message déplacé avant le verdict du sandbox reste réservé.
    Vide : accès du dossier s'il est connu des règles, sinon inchangé."""
    if not ACTOR_RE.fullmatch(actor):
        raise QuarantineError("Nom d'acteur invalide")
    if folder and not FOLDER_ID_RE.fullmatch(folder) or access not in ("", "admin", "user"):
        raise QuarantineError("Dossier ou accès invalide")
    reasons = [_label(r) for r in reasons][:5]
    item = lookup(queue_id, run, index)
    if not access and folder:
        access = {True: "user", False: "admin"}.get(folder_access().get(folder), "admin")
    if clear_danger and access != "user":
        raise QuarantineError("Lever le danger n'a de sens que pour rendre un message au destinataire")
    if not folder and not access and not reasons:
        raise QuarantineError("Indiquez un dossier, un accès ou un motif")
    if clear_danger:
        access = "clear"
    else:
        if item["folder"] == holds.PENDING and folder not in ("", holds.PENDING) and not reasons:
            reasons = [holds.MOVED_REASON]                       # son verdict ne s'appliquera plus : seul un responsable peut le rendre
        known = (index.get(queue_id) or {}).get("state") or {}
        reasons = list(dict.fromkeys([*reasons, *(r for r in known.get("reasons") or [] if r != holds.PENDING_REASON)]))[:10]
    index.set_state(queue_id, folder or item["folder"], access or "admin", reasons, actor, now)
    audit(actor, f"classify:{folder or '-'}:{access or '-'}", queue_id, True, log_file)
    new = lookup(queue_id, run, index)
    emit("reclassified", new, actor, before=item["folder"], reasons=" | ".join(reasons))
    return new


def folder_access() -> dict:
    """{identifiant de dossier: accessible au destinataire} d'après les règles."""
    try:
        import spambuntu_mail as mailcfg
        import spambuntu_rules as rulescfg
        return {f["id"]: bool(f["user_access"]) for f in rulescfg.folders(mailcfg.load_config()["rules"])}
    except Exception:       # noqa: BLE001 - configuration illisible : tout dossier est réservé
        return {}


def hold(queue_id: str, *, folder: str, reasons, actor: str, index: qindex.Index, access: str = "admin", run=_run, log_file: Path = LOG_FILE) -> dict:
    """Retient un message encore dans la file de Postfix (en attente de remise), puis le classe. Fonction stable pour les
    moteurs. QuarantineError s'il a déjà été remis : la remise ne se rattrape pas."""
    if not QUEUE_ID_RE.fullmatch(queue_id):
        raise QuarantineError("Identifiant de message invalide")
    if not reasons:
        raise QuarantineError("Indiquez un motif")
    if run(["postsuper", "-h", queue_id]).returncode != 0:
        raise QuarantineError("Postfix n'a pas pu retenir ce message")
    try:
        return classify_message(queue_id, folder=folder, access=access, reasons=reasons, actor=actor, index=index, run=run, log_file=log_file)
    except QuarantineError as exc:
        audit(actor, "hold", queue_id, False, log_file)
        raise QuarantineError("Ce message n'est plus en file : il a déjà été remis ou supprimé" if "plus en quarantaine" in str(exc) else str(exc)) from None


# --------------------------------------------------------------------------- analyste : original, copie, notes

def note(queue_id: str, text: str, actor: str, index: qindex.Index, run=_run) -> str:
    if not ACTOR_RE.fullmatch(actor):
        raise QuarantineError("Nom d'acteur invalide")
    text = re.sub(r"[\x00-\x09\x0b-\x1f\x7f]", " ", str(text).replace("\r\n", "\n")).strip()
    if not text or len(text) > 2000:
        raise QuarantineError("Note vide ou trop longue (2000 caractères au plus)")
    lookup(queue_id, run, index)
    if len(index.notes(queue_id)) >= 50:
        raise QuarantineError("50 notes au plus par message")
    index.add_note(queue_id, actor, text)
    return "Note enregistrée"


def export(queue_id: str, actor: str, index: qindex.Index | None = None, run=_run, log_file: Path = LOG_FILE) -> bytes:
    item = lookup(queue_id, run, index)
    if item["size"] > EXPORT_MAX:
        raise QuarantineError(f"Message trop volumineux pour être téléchargé ({EXPORT_MAX // 1024 // 1024} Mo au plus)")
    data = raw_message(queue_id, run)
    audit(actor, "export", queue_id, True, log_file)
    emit("exported", item, actor)
    return data


def forward(queue_id: str, to: str, actor: str, domains, sender: str, index: qindex.Index | None = None, confirm_danger: bool = False,
            run=_run, inject=injector.deliver, log_file: Path = LOG_FILE) -> str:
    """Envoie l'original en pièce jointe à une adresse d'un domaine protégé (analyste, autre service). Le message reste retenu."""
    if not RCPT_RE.fullmatch(to) or to.lower().rsplit("@", 1)[-1] not in domains:
        raise QuarantineError("La copie ne peut partir que vers une adresse de vos domaines")
    item = lookup(queue_id, run, index)
    if item["class"] == "admin" and not confirm_danger:
        raise QuarantineError("Message à risque : confirmez l'envoi de la copie")
    if item["size"] > EXPORT_MAX:
        raise QuarantineError("Message trop volumineux pour être transmis")
    msg = email.message.EmailMessage()
    msg["From"], msg["To"] = sender, to
    msg["Subject"] = f"[Quarantaine] Copie du message {queue_id}"
    msg["Date"], msg["Message-ID"] = email.utils.formatdate(localtime=False), email.utils.make_msgid(domain=sender.rsplit("@", 1)[-1])
    msg["Auto-Submitted"] = "auto-generated"
    lines = [f"Copie d'un message retenu par la passerelle, transmise par {actor}.", "", f"De : {item['from'] or item['sender']}",
             f"Objet : {item['subject'] or '(sans objet)'}", f"Destinataires : {', '.join(item['recipients'][:10])}", f"Score : {item['score'] if item['score'] is not None else 'inconnu'}"]
    if item["danger"]:
        lines += [f"Risque : {', '.join(item['danger'])}", "", "ATTENTION : la pièce jointe est l'original, avec ses liens et ses pièces jointes actifs."]
    msg.set_content("\n".join(defang_text(x) for x in lines))
    msg.add_attachment(raw_message(queue_id, run), maintype="application", subtype="octet-stream", filename=f"{queue_id}.eml")
    try:
        inject(sender, [to], msg.as_bytes())
    except injector.InjectError as exc:
        audit(actor, f"forward:{to}", queue_id, False, log_file)
        raise QuarantineError(str(exc)) from None
    audit(actor, f"forward:{to}", queue_id, True, log_file)
    emit("forwarded", item, actor, to=to)
    return f"Copie envoyée à {to}"


def defang_text(text: str) -> str:
    return URL_RE.sub(lambda m: defang(m.group(0)), text)


# --------------------------------------------------------------------------- conservation

def expiry_of(item: dict, rules: dict, since: float) -> float:
    """Date de suppression automatique. `since` : début du nettoyage automatique sur cette appliance."""
    days = rules["folders"].get(item.get("folder", ""), rules["reserved_days"] if item.get("class") != "user" else rules["days"])
    return max(item["arrived"] + days * 86400, since + GRACE)


def purge_since(index: qindex.Index, rules: dict, now: float) -> float:
    """Début du nettoyage automatique, mémorisé à sa première exécution (0 tant qu'il est désactivé)."""
    if not rules["purge"]:
        index.set_meta("purge_since", 0)
        return 0.0
    since = float(index.meta("purge_since", "0"))
    if not since:
        since = now
        index.set_meta("purge_since", since)
    return since


def purge(index: qindex.Index, rules: dict, now: float | None = None, run=_run, dry_run: bool = False, log_file: Path = LOG_FILE) -> dict:
    """Supprime les messages expirés, puis les plus anciens si la quarantaine dépasse sa taille maximale (le courrier
    ordinaire d'abord, jamais un message de moins de 24 heures)."""
    now = now or time.time()
    items = listing(index=index, limit=None)
    if not rules["purge"]:
        purge_since(index, rules, now)
        return {"expired": 0, "capped": 0, "kept": len(items), "bytes": sum(m["size"] for m in items), "ids": []}
    since = purge_since(index, rules, now)
    expired = [m for m in items if expiry_of(m, rules, since) <= now]
    gone = {m["id"] for m in expired}
    kept = [m for m in items if m["id"] not in gone]
    total, cap, capped = sum(m["size"] for m in kept), rules["max_mb"] * 1024 * 1024, []
    if cap and total > cap:
        for m in sorted(kept, key=lambda m: (m["class"] != "user", m["arrived"])):
            if total <= cap:
                break
            if now - m["arrived"] >= CAP_MIN_AGE:
                capped.append(m)
                total -= m["size"]
    ids = [m["id"] for m in [*expired, *capped]]
    if ids and not dry_run:
        res = run(["postsuper", "-d", "-", "hold"], "".join(f"{i}\n" for i in ids).encode())
        if res.returncode != 0:
            raise QuarantineError("Postfix a refusé la suppression des messages expirés")
        for m in expired:
            audit("systeme", "expire", m["id"], True, log_file)
        for m in capped:
            audit("systeme", "plafond", m["id"], True, log_file)
        events.emit("quarantine", "purged", detail={"expired": len(expired), "capped": len(capped)})
        index.sync()
        index.prune(now)
    return {"expired": len(expired), "capped": len(capped), "kept": len(items) - len(ids), "bytes": total, "over": bool(cap and total > cap), "ids": ids}


# --------------------------------------------------------------------------- actions d'un utilisateur (résumé, portail, anciens liens)

USER_ACTIONS = ("release", "approve", "block", "delete", "report", "request")


def user_actions(item: dict, settings, reports: bool = False) -> list:
    """Actions permises à un destinataire sur ce message, d'après les réglages du résumé et du portail."""
    enabled, limits, lists = settings.digest["actions"], settings.digest["limits"], settings.portal["lists"]
    if not releasable(item, limits["max_score"], limits["blocked_folders"]):
        return ["request"] if enabled["request"] else []
    known = bool(item.get("from_addr"))                  # sans adresse lisible, rien à mettre dans une liste
    allowed = {"release": enabled["release"], "approve": enabled["release"] and enabled["approve"] and lists["safe"] and known,
               "block": enabled["block"] and lists["block"] and known, "delete": enabled["delete"], "report": enabled["report"] and reports}
    return [action for action, ok in allowed.items() if ok]


def user_act(action: str, queue_id: str, recipient: str, *, index: qindex.Index, store, settings, people, via: str = "portail", token: str = "",
             reports=None, run=_run, inject=injector.deliver, log_file: Path = LOG_FILE, now: float | None = None) -> dict:
    """Action demandée par un destinataire. Toutes les limites sont vérifiées ici, en root, quel que soit le chemin (lien du
    résumé, portail, ancien lien de la console). `token` : lien à usage unique, rendu réutilisable si l'action échoue."""
    import spambuntu_schedule as schedule
    import spambuntu_users as users
    now = now or time.time()
    if action not in USER_ACTIONS or not ACTOR_RE.fullmatch(via):
        raise QuarantineError("Action inconnue")
    if not RCPT_RE.fullmatch(recipient):
        raise QuarantineError("Destinataire invalide")
    me = people.primary(recipient)
    if token:
        store.consume(token, now)
    try:
        item = lookup(queue_id, run, index)
        mine = [r for r in waiting(item) if r.lower() in people.addresses(recipient)]
        if not mine:
            audit(f"{via} ({me})", action, queue_id, False, log_file)
            raise QuarantineError("Ce message n'est pas destiné à cette adresse, ou vous l'avez déjà traité")
        if action not in user_actions(item, settings, reports is not None):
            audit(f"{via} ({me})", action, queue_id, False, log_file)
            raise QuarantineError("Ce message est examiné par l'administrateur : il ne peut pas être géré depuis votre espace" if item["class"] != "user"
                                  else "Ce message est trop suspect pour être géré depuis votre espace" if not releasable(item, settings.digest["limits"]["max_score"], settings.digest["limits"]["blocked_folders"])
                                  else "Votre administrateur n'autorise pas cette action")
        limits, sender = settings.digest["limits"], item["from_addr"] or item["sender"]
        name = sender or "l'expéditeur"
        if action == "request" or (action in ("release", "approve") and limits["approval"] == "all"):
            kind = "reserved" if action == "request" else "release"
            fresh = store.request(me, queue_id, kind, item["from"] or item["sender"], item["subject"], action == "approve", now)
            store.record(me, "request", queue_id, sender, via, now)
            emit("requested", item, f"{via} ({me})")
            return {"message": "Votre demande a été transmise à l'administrateur" if fresh else "Votre demande est déjà en attente chez l'administrateur", "requested": True}
        if action in ("release", "approve"):
            since = schedule.day_start(now, settings.digest["schedule"]["timezone"])
            if limits["daily"] and store.count_since(me, "release", since) >= limits["daily"]:
                raise QuarantineError(f"Vous avez atteint le nombre de libérations autorisées aujourd'hui ({limits['daily']})")
            if action == "approve":
                users.check_entry("safe", item["from_addr"], settings)              # refusé avant de libérer
            _release_for(item, mine, via, me, run, index, inject, log_file)
            store.record(me, "release", queue_id, sender, via, now)
            store.close_requests_of([queue_id] if item["single"] else [], "done", via, now)
            if action == "approve":
                users.change_list(me, "safe", item["from_addr"], True, settings, people=people, **_list_paths(store))
                return {"message": f"Message libéré. {name} est ajouté à votre liste sûre" + ("" if item["auth"] else
                                   ", mais son domaine n'est pas authentifié : ses prochains messages pourront encore être retenus")}
            return {"message": "Message libéré : il va vous être remis"}
        if action == "report":
            result = reports(me, queue_id)
            store.record(me, "report", queue_id, sender, via, now)
            return {"message": result or "Message signalé à l'administrateur"}
        if action == "block":
            users.change_list(me, "block", item["from_addr"], True, settings, people=people, **_list_paths(store))
            store.record(me, "block", queue_id, sender, via, now)
        _discard_for(item, mine, via, me, run, index, log_file)
        store.record(me, "delete", queue_id, sender, via, now)
        return {"message": f"{name} est bloqué et ce message est supprimé" if action == "block" else "Message supprimé"}
    except Exception:
        if token:
            store.give_back(token)
        raise


def _list_paths(store) -> dict:
    """Les listes personnelles sont à côté de la base d'état (chemins de test compris)."""
    import spambuntu_users as users
    default = store.path.parent == users.STATE_DIR
    return {} if default else {"state_dir": store.path.parent, "out": store.path.parent / "lists.tsv"}


def _release_for(item: dict, mine: list, via: str, me: str, run, index, inject, log_file: Path) -> None:
    res = deliver_to(item, mine, f"{via} ({me})", run, index, inject)
    audit(f"{via} ({me})", "release", item["id"], res.returncode == 0, log_file)
    if res.returncode != 0:
        raise QuarantineError("La libération a échoué : réessayez dans quelques minutes")
    emit("released", item, f"{via} ({me})", rcpts=",".join(mine[:5]))


def _discard_for(item: dict, mine: list, via: str, me: str, run, index, log_file: Path) -> None:
    """Un message à plusieurs destinataires disparaît seulement de l'espace de celui qui le supprime."""
    index.serve(item["id"], mine, "deleted", f"{via} ({me})")
    if _all_served(item, mine):
        res = run(["postsuper", "-d", item["id"], "hold"])
        if res.returncode != 0:
            raise QuarantineError("La suppression a échoué : réessayez dans quelques minutes")
    audit(f"{via} ({me})", "delete", item["id"], True, log_file)
    emit("deleted", item, f"{via} ({me})", rcpts=",".join(mine[:5]))


# --------------------------------------------------------------------------- ligne de commande

FILTERS = {"vue": str, "q": str, "dest": str, "exp": str, "motif": str, "regle": str, "dossier": str, "periode": str, "tri": str,
           "smin": (int, float), "smax": (int, float), "page": int}


def read_filter(text: str) -> dict:
    try:
        raw = json.loads(text)
        if not isinstance(raw, dict) or len(text) > 4000 or any(k not in FILTERS or v is not None and (not isinstance(v, FILTERS[k]) or isinstance(v, bool)) for k, v in raw.items()):
            raise ValueError
    except ValueError:
        raise QuarantineError("Filtre invalide") from None
    return raw


def _user_cli(args, index) -> dict:
    """Action d'un utilisateur par les anciens liens de la console : mêmes contrôles que le portail."""
    import spambuntu_users as users
    settings = users.load_settings()
    if args.max_score is not None:
        settings.digest["limits"]["max_score"] = min(args.max_score, settings.digest["limits"]["max_score"])
    # Ces pages n'ont que « libérer » et « supprimer », avec leur propre interrupteur : le résumé de la 0.3.0.
    settings.digest["actions"].update(release=True, delete=True)
    try:
        with users.Store() as store:
            return user_act(args.cmd, args.queue_id, args.recipient, index=index, store=store, settings=settings, people=users.People(), via=args.actor)
    except users.UserError as exc:
        raise QuarantineError(str(exc)) from None


def run_command(args) -> dict:
    import spambuntu_users as users
    with open_index() as index:
        if args.cmd == "list":
            if args.recipient:
                if args.max_score is None:
                    args.max_score = users.load_settings().digest["limits"]["max_score"]
                return listing_for_user(args.recipient, limit=None, max_score=args.max_score, index=index)
            if args.filter:
                found = select(listing(index=index, limit=None), read_filter(args.filter))
                rules = users.load_settings().quarantine
                since = float(index.meta("purge_since", "0"))
                for m in found["messages"]:
                    m["expires"] = expiry_of(m, rules, since) if rules["purge"] else None
                return {**found, "requests": _pending(users)}
            return {"messages": listing(index=index, limit=max(1, min(args.limit, 100000)))}
        if args.cmd == "show":
            if args.recipient:
                return {"message": show_for_user(args.queue_id, args.recipient, max_score=args.max_score, index=index)}
            item, rules = show(args.queue_id, index=index), users.load_settings().quarantine
            item["expires"] = expiry_of(item, rules, float(index.meta("purge_since", "0"))) if rules["purge"] else None
            return {"message": item}
        if args.cmd in ("release", "delete"):
            if args.recipient:
                return _user_cli(args, index)
            message = act(args.cmd, args.queue_id, args.actor, do_learn=args.learn, max_score=args.max_score, confirm_danger=getattr(args, "confirm_danger", False),
                          to=getattr(args, "to", None) or (), only_folder=getattr(args, "if_folder", ""), index=index)
            with users.Store() as store:
                if not (getattr(args, "to", None)):
                    store.close_requests_of([args.queue_id], "accepted" if args.cmd == "release" else "refused", args.actor)
            return {"message": message}
        if args.cmd == "hold":
            return {"message": "Message retenu", "item": _brief(hold(args.queue_id, folder=args.folder, reasons=args.reason, actor=args.actor, index=index, access=args.access or "admin"))}
        if args.cmd == "classify":
            item = lookup(args.queue_id, index=index)
            if args.access == "user" and item["class"] == "admin" and not args.confirm_danger and any(d for d in item["danger"] if not d.startswith("Dossier «")):
                raise QuarantineError("Message à risque : confirmez que vous l'avez analysé avant de le rendre au destinataire")
            new = classify_message(args.queue_id, folder=args.folder, access=args.access, reasons=args.reason or (), actor=args.actor, index=index,
                                   clear_danger=args.access == "user" and args.confirm_danger)
            return {"message": f"Message déplacé dans « {new['folder_name'] or 'sans dossier'} »" if args.folder else "Classement enregistré", "item": _brief(new)}
        if args.cmd == "note":
            return {"message": note(args.queue_id, args.text, args.actor, index)}
        if args.cmd == "export":
            data = export(args.queue_id, args.actor, index)
            return {"data": base64.b64encode(data).decode(), "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
        settings = users.load_settings()
        if args.cmd == "forward":
            sender = settings.digest["sender"]["address"] or f"quarantaine@{settings.mail['hostname'] or socket.getfqdn()}"
            return {"message": forward(args.queue_id, args.to, args.actor, settings.domains, sender, index, args.confirm_danger)}
        if args.cmd == "purge":
            report = purge(index, settings.quarantine, dry_run=args.dry_run)
            with users.Store() as store:
                held_now = {m["id"] for m in index.all()}
                store.close_requests_of([r["qid"] for r in store.requests("pending", 5000) if r["qid"] not in held_now], "expired", "systeme")
                store.prune()
            return {**report, "ids": report["ids"][:20]}
        items = listing(index=index, limit=None)
        since = float(index.meta("purge_since", "0"))
        dates = sorted(expiry_of(m, settings.quarantine, since) for m in items) if settings.quarantine["purge"] else []
        return {"requests": _pending(users), "count": len(items), "bytes": sum(m["size"] for m in items), "next_expiry": dates[0] if dates else None,
                "expiring": sum(1 for d in dates if d < time.time() + 3 * 86400), "since": since}


def _pending(users) -> int:
    with users.Store() as store:
        return store.value("SELECT COUNT(*) FROM requests WHERE status = 'pending'")


def _brief(item: dict) -> dict:
    return {k: item[k] for k in ("id", "class", "danger", "folder", "folder_name", "folder_access", "score")}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-quarantine", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    ls = sub.add_parser("list")
    ls.add_argument("--limit", type=int, default=200)
    ls.add_argument("--filter", default="")
    ls.add_argument("--recipient", default="")
    ls.add_argument("--max-score", type=float, default=None)
    sh = sub.add_parser("show")
    sh.add_argument("queue_id")
    sh.add_argument("--recipient", default="")
    sh.add_argument("--max-score", type=float, default=None)
    for name in ("release", "delete"):
        p = sub.add_parser(name)
        p.add_argument("queue_id")
        p.add_argument("--actor", default="console")
        p.add_argument("--learn", action="store_true")
        p.add_argument("--recipient", default="")
        p.add_argument("--max-score", type=float, default=None)
        if name == "release":
            p.add_argument("--confirm-danger", action="store_true")
            p.add_argument("--to", action="append")
            p.add_argument("--if-folder", default="")
    for name in ("hold", "classify", "note", "export", "forward"):
        p = sub.add_parser(name)
        p.add_argument("queue_id")
        p.add_argument("--actor", default="console")
        if name in ("hold", "classify"):
            p.add_argument("--folder", default="", required=name == "hold")
            p.add_argument("--access", choices=("admin", "user"), default="")
            p.add_argument("--reason", action="append", required=name == "hold")
        if name in ("classify", "forward"):
            p.add_argument("--confirm-danger", action="store_true")
        if name == "note":
            p.add_argument("--text", required=True)
        if name == "forward":
            p.add_argument("--to", required=True)
    pg = sub.add_parser("purge")
    pg.add_argument("--dry-run", action="store_true")
    sub.add_parser("status")
    args = ap.parse_args(argv)
    try:
        data = run_command(args)
    except (QuarantineError, OSError, sqlite3.Error) as exc:
        data = {"ok": False, "error": str(exc) if isinstance(exc, QuarantineError) else f"Quarantaine illisible ({type(exc).__name__})"}
    except Exception as exc:       # noqa: BLE001 - la console attend toujours une réponse JSON ; le détail va dans le journal
        print(f"spambuntu-quarantine : {type(exc).__name__}: {exc}", file=sys.stderr)
        data = {"ok": False, "error": str(exc) if type(exc).__name__ in ("UserError", "ConfigError", "MailError") else "Erreur interne de la quarantaine"}
    print(json.dumps({"ok": True, **data}, ensure_ascii=False))
    return 0 if data.get("ok", True) else 1


if __name__ == "__main__":
    sys.exit(main())
