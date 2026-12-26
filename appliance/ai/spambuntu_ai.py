#!/usr/bin/env python3
"""Analyse approfondie des messages par un LLM (Ollama distant), avec garde-fous.

  spambuntu-ai analyze [--symbols A,B] [--score N] [--force] < message.eml   verdict JSON
  spambuntu-ai check | models                    teste le point d'accès, liste les modèles du serveur
  spambuntu-ai show                              configuration active
  spambuntu-ai example                           message fictif avant et après anonymisation, tel qu'il partirait
  spambuntu-ai corrections | correct --category C [--note N] < message.eml | forget ID     exemples de l'administrateur
  spambuntu-ai note < faits.json                 note de synthèse à partir de faits (aucun contenu)
  spambuntu-ai evaluate --from-request | evaluation     qualité des modèles sur des messages étiquetés
  spambuntu-ai senders [--clear]                 base du contexte des expéditeurs
  spambuntu-ai iban-alerts                       IBAN signalés, à confirmer ou à refuser
  spambuntu-ai iban-decide --ref REF --as partner|own|refused|reset < IBAN vérifié
  spambuntu-ai apply --from-request              root : demande déposée par la console

Principes de sécurité (le message est une entrée hostile, le serveur LLM est un tiers) :
  * rien ne part sans anonymisation : adresses, noms connus ou reconnus, IBAN, cartes, téléphones, IP, chemins d'URL ;
  * certains messages ne partent jamais : domaines, adresses et groupes exclus, mots de l'objet, mention « confidentiel » ;
  * le contenu est isolé dans un bloc délimité par un jeton aléatoire, l'instruction d'ignorer toute consigne
    qu'il contiendrait est donnée au modèle, et les tentatives d'injection sont elles-mêmes un signal de risque ;
  * la réponse doit être un JSON strict à champs énumérés ; tout le reste est rejeté (repli sur Rspamd seul) ;
  * le LLM ne peut qu'AJOUTER du risque : un verdict « sain » ne retire qu'un point au maximum, et rien si un fait établi
    par la passerelle est défavorable ;
  * TLS vérifié, pas de redirection, jeton d'API dans un fichier 0600, serveur unique, taille et durée totales bornées ;
  * budget horaire d'appels (un même expéditeur n'en consomme qu'une part), disjoncteur, mode « fantôme » ;
  * journal d'audit de ce qui est envoyé (volumes, compteurs d'anonymisation, empreinte) sans le contenu.
Appelé en root par la console (sudo), le programme abandonne ses droits au profit du compte spambuntu-ai avant tout
traitement ou accès au réseau (sauf `apply`). Bibliothèque standard uniquement.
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
import socket
import sqlite3
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "common"), os.path.join(HERE, "..", "mail")]     # exécuté avec python3 -I
import spambuntu_engines as engines  # noqa: E402
import spambuntu_similarity as similar  # noqa: E402
import spambuntu_symbols as symdoc  # noqa: E402
from spambuntu_ai_schema import (  # noqa: E402,F401 - noms publics de ce module
    CATEGORIES, CATEGORY_INFO, CATEGORY_WEIGHT, FAMILY, INTENT_INFO, INTENTS, MAX_EVIDENCE, NOTE_PROMPT, NOTE_SCHEMA, RESPONSE_SCHEMA, RISKY,
    SYSTEM_PROMPT, TECHNIQUE_INFO, AIError, build_messages, combine, parse_note, parse_verdict, risk_points)
from spambuntu_ai_text import CONTROL_RE, INJECTION_PATTERNS, Redactor, extract, injection_hits, redactor_for  # noqa: E402,F401

CONF_PATH = Path("/etc/spambuntu-ai/ai.json")
TOKEN_PATH = Path("/etc/spambuntu-ai/ai.token")
EXCLUDED_PATH = Path("/etc/spambuntu-ai/excluded.json")     # adresses des groupes exclus, développées en root
IDENTITY_PATH = Path("/etc/rspamd/local.d/spambuntu-identity.json")     # domaines protégés et dirigeants (lisible par tous)
STATE_DIR = Path("/var/lib/spambuntu/ai")
AUDIT_LOG = Path("/var/log/spambuntu/ai/ai.log")
CA_PATH = Path("/etc/spambuntu-ai/ca.pem")
CONSOLE_DIR = Path("/var/lib/spambuntu/aiconf")          # seul répertoire inscriptible par la console
SERVICE_USER = "spambuntu-ai"
REQUEST_MAX_AGE = 600
TOKEN_RE = re.compile(r"[\x21-\x7e]{1,500}")
PEM_RE = re.compile(r"(-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----\s*){1,5}")

TRIGGERS = {                                # déclencheurs hors de la fenêtre de score : libellé affiché
    "first_contact": "Premier contact entre l'expéditeur et le destinataire",
    "vip": "Dirigeant visé ou imité",
    "payment": "Message qui parle de paiement, de facture ou de coordonnées bancaires",
    "auth_fail": "Échec d'authentification (SPF, DKIM ou DMARC)",
    "suspicious": "Lien ou pièce jointe jugé suspect par un autre moteur",
    "habit": "Habitude rompue, fil détourné ou nouveau RIB",
}
DEFAULTS = {
    "mode": "off",                      # off | shadow (journal sans effet) | active
    "endpoint": "",                     # https://hôte[:port]
    "ca_file": "",                      # autorité privée éventuelle (chemin)
    "model_fast": "llama3.2:3b",
    "model_deep": "",                   # vide : pas de seconde lecture
    "deep_when": "doubt",               # doubt (soupçon ou doute du premier modèle) | always
    "vote": "deep",                     # deep (le second décide) | consensus | severe
    "ambiguous_min": 3.0,               # fenêtre de score Rspamd où l'IA est consultée
    "ambiguous_max": 12.0,
    "triggers": {name: True for name in TRIGGERS},
    "max_calls_per_hour": 300,
    "max_parallel": 4,                  # demandes simultanées au serveur
    "timeout_s": 20,                    # durée totale par message, les deux lectures comprises
    "max_chars": 6000,
    "max_message_kb": 2048,             # au-delà, seul le début du message est lu
    "max_add": 6.0,                     # points ajoutables au maximum
    "min_confidence": 0.5,              # certitude à partir de laquelle la catégorie est transmise au moteur de règles
    "similar_hours": 24,                # réutilisation du verdict d'un message quasi identique (0 : jamais)
    "internal_domains": [],             # pseudonymisés dans les adresses envoyées (en plus des domaines protégés)
    "exclude_domains": [],              # jamais envoyés au LLM : domaine de l'expéditeur
    "exclude_addresses": [],            # jamais envoyés au LLM : expéditeur ou destinataire
    "exclude_groups": [],               # jamais envoyés au LLM : membres de ces groupes de l'annuaire
    "exclude_words": [],                # jamais envoyés au LLM : mots de l'objet ou du nom des pièces jointes
    "respect_sensitivity": True,        # jamais envoyés au LLM : en-tête « Sensitivity: private / confidential »
    "use_corrections": True,            # joindre à la demande des exemples corrigés par l'administrateur
    "sender_mode": "observe",           # off | observe (signaux journalisés) | active (signaux transmis aux règles)
    "sender_retention_days": 365,
    "sender_warmup_days": 14,           # apprentissage avant de signaler un premier contact
    "iban_action": "signal",            # observe (imitations au journal seulement) | signal (selon sender_mode) | banner (publié même en observation) | quarantine
    "thread_action": "signal",          # idem, pour un fil repris par un imitateur
    "iban_trust_days": 30,              # délai au bout duquel un nouvel IBAN non contesté est cru ; 0 : jamais sans confirmation
}
FRAUD_ACTIONS = ("observe", "signal", "banner", "quarantine")
MAX_DEADLINE = 60                       # s : le délai de Rspamd (section « threats ») doit rester au-dessus
BREAKER_FAILURES = 5
BREAKER_PAUSE = 300
HOST_RE = re.compile(r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*")
MODEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}")
ADDRESS_RE = re.compile(r"[^\s<>\"',;()\[\]\\\x00-\x1f]{1,64}@[A-Za-z0-9.-]{1,253}")
GROUP_RE = re.compile(r"[\w][\w .@=,-]{0,199}")
WORD_RE = re.compile(r"[^\x00-\x1f\x7f<>]{3,60}")

PAYMENT_RE = re.compile(r"\b(?:virements?|iban|rib|swift|bic|factures?|avoirs?|règlements?|reglements?|paiements?|payer|coordonnées bancaires|relevé d'identité|"
                        r"acomptes?|échéances?|wire|bank (?:transfer|details|account)|invoices?|payments?|overdue|remittance|purchase orders?|"
                        r"cartes?[- ]cadeaux?|gift ?cards?|itunes|google play|bitcoins?|btc|usdt|crypto\w*|remboursements?|refunds?)\b", re.I)
AUTH_FAIL = frozenset(("R_SPF_FAIL", "R_SPF_SOFTFAIL", "R_DKIM_REJECT", "DMARC_POLICY_REJECT", "DMARC_POLICY_QUARANTINE", "DMARC_POLICY_SOFTFAIL", "VIOLATED_DIRECT_SPF"))
SUSPECT_RE = re.compile(r"VIRUS|MALWARE|PHISH|MACRO|BAD_EXTENSION|ENCRYPTED_ARCHIVE|OBFUSCATED_ARCHIVE|ARCHIVE_IN_ARCHIVE|SHORT_LINK|META_REFRESH|URIBL_|SURBL_|DBL_|ZERO_FONT|"
                        r"^SPAMBUNTU_(?:LOOKALIKE|IDN_HOMOGLYPH|BRAND_IN_DOMAIN|VIP_SPOOF)$")


# ----------------------------------------------------------------------------- configuration

def _words(value, label: str, pattern, limit: int = 500) -> list:
    if not isinstance(value, list) or len(value) > limit or not all(isinstance(v, str) for v in value):
        raise AIError(f"{label} : liste de {limit} éléments au plus attendue")
    out = []
    for item in (v.strip() for v in value):
        if not pattern.fullmatch(item):
            raise AIError(f"{label} : valeur invalide « {item[:60]} »")
        out.append(item)
    return list(dict.fromkeys(out))


def validate(raw: dict) -> dict:
    cfg = json.loads(json.dumps(DEFAULTS))
    cfg.update({k: v for k, v in raw.items() if k in DEFAULTS})
    if "triggers" not in raw and raw.get("mode") in ("shadow", "active"):
        # Réglages d'une version précédente, IA déjà en service : une mise à jour n'élargit pas ce qui est envoyé au serveur.
        cfg["triggers"] = {name: False for name in TRIGGERS}
    if cfg["mode"] not in ("off", "shadow", "active"):
        raise AIError("Mode inconnu (off, shadow ou active)")
    if cfg["mode"] != "off" or cfg["endpoint"]:
        try:
            url = urllib.parse.urlsplit(str(cfg["endpoint"]))
            host = url.hostname or ""
        except ValueError:
            raise AIError("Adresse du serveur invalide") from None
        if url.scheme != "https":
            raise AIError("Le point d'accès doit être en https")
        if url.username or url.password or url.query or url.fragment or url.path not in ("", "/"):
            raise AIError("Point d'accès invalide : seul https://hôte[:port] est accepté")
        if not host or not (HOST_RE.fullmatch(host) or _is_ip(host)):
            raise AIError("Nom d'hôte invalide")
        if _is_ip(host) and (ipaddress.ip_address(host).is_link_local or ipaddress.ip_address(host).is_unspecified):
            raise AIError("Adresse interdite")
        try:
            if url.port is not None and not 1 <= url.port <= 65535:
                raise ValueError
        except ValueError:
            raise AIError("Port invalide") from None
    for key in ("model_fast", "model_deep"):
        if cfg[key] and not MODEL_RE.fullmatch(str(cfg[key])):
            raise AIError(f"Nom de modèle invalide ({key})")
    if cfg["mode"] != "off" and not cfg["model_fast"]:
        raise AIError("Un modèle rapide est requis")
    if cfg["ca_file"] and not str(cfg["ca_file"]).startswith("/"):
        raise AIError("Le fichier d'autorité doit être un chemin absolu")
    for key, choices in (("deep_when", ("doubt", "always")), ("vote", ("deep", "consensus", "severe")), ("sender_mode", ("off", "observe", "active")),
                         ("iban_action", FRAUD_ACTIONS), ("thread_action", FRAUD_ACTIONS)):
        if cfg[key] not in choices:
            raise AIError(f"Valeur inconnue : {key}")
    for key, lo, hi in (("ambiguous_min", -20, 100), ("ambiguous_max", -20, 100), ("max_add", 0, 20), ("min_confidence", 0, 1)):
        if not isinstance(cfg[key], (int, float)) or isinstance(cfg[key], bool) or not lo <= cfg[key] <= hi:
            raise AIError(f"Valeur invalide : {key}")
    if cfg["ambiguous_min"] >= cfg["ambiguous_max"]:
        raise AIError("La fenêtre d'analyse est vide")
    for key, lo, hi in (("max_calls_per_hour", 1, 100000), ("max_parallel", 1, 32), ("timeout_s", 2, 120), ("max_chars", 500, 20000), ("max_message_kb", 16, 4096),
                        ("similar_hours", 0, 168), ("sender_retention_days", 30, 1095), ("sender_warmup_days", 0, 60), ("iban_trust_days", 0, 365)):
        if not isinstance(cfg[key], int) or isinstance(cfg[key], bool) or not lo <= cfg[key] <= hi:
            raise AIError(f"Valeur invalide : {key}")
    triggers = cfg["triggers"]
    if not isinstance(triggers, dict) or set(triggers) - set(TRIGGERS) or not all(isinstance(v, bool) for v in triggers.values()):
        raise AIError("Déclencheurs invalides")
    cfg["triggers"] = {name: triggers.get(name, False) for name in TRIGGERS}
    for key in ("respect_sensitivity", "use_corrections"):
        if not isinstance(cfg[key], bool):
            raise AIError(f"Valeur invalide : {key}")
    for key, label in (("internal_domains", "Domaines internes"), ("exclude_domains", "Domaines exclus")):
        domains = cfg[key]
        if not isinstance(domains, list) or len(domains) > 200 or not all(isinstance(d, str) and HOST_RE.fullmatch(d) for d in domains):
            raise AIError(f"{label} invalides")
        cfg[key] = sorted({d.lower() for d in domains})
    cfg["exclude_addresses"] = [a.lower() for a in _words(cfg["exclude_addresses"], "Adresses exclues", ADDRESS_RE)]
    cfg["exclude_groups"] = _words(cfg["exclude_groups"], "Groupes exclus", GROUP_RE, 50)
    cfg["exclude_words"] = _words(cfg["exclude_words"], "Mots exclus", WORD_RE, 100)
    return cfg


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def load_config(path: Path = CONF_PATH) -> dict:
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        raw = {}
    except (OSError, ValueError) as exc:
        raise AIError(f"Configuration illisible : {exc}") from None
    raw = raw if isinstance(raw, dict) else {}
    if raw.get("sender_mode") == "active":              # mode actif choisi avant ces contrôles : ils n'ont pas à retenir du courrier sans décision
        raw = {"iban_action": "observe", "thread_action": "observe", **raw}
    return validate(raw)


def _read_json(path: Path, default):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return data if isinstance(data, type(default)) else default
    except (OSError, ValueError):
        return default


def protected(path: Path | None = None) -> dict:
    """Domaines protégés et dirigeants connus de la passerelle : {"domains": [...], "vip": [{"name", "address"}]}."""
    data = _read_json(path or IDENTITY_PATH, {})
    vip = [v for v in data.get("vip", []) if isinstance(v, dict)] if isinstance(data.get("vip"), list) else []
    return {"domains": [d for d in data.get("domains", []) if isinstance(d, str)], "vip": vip}


def read_token(path: Path = TOKEN_PATH) -> str:
    try:
        st = path.stat()
    except FileNotFoundError:
        return ""
    if st.st_mode & 0o077:
        raise AIError("Le fichier du jeton d'API doit être en 0600")
    token = path.read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"[\x21-\x7e]{1,500}", token):
        raise AIError("Jeton d'API invalide")
    return token


# ----------------------------------------------------------------------------- transport

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _call(cfg: dict, token: str, path: str, payload: dict | None, limit: int) -> dict:
    """Requête HTTPS vers le serveur configuré, et lui seul : TLS vérifié, sans redirection, taille et durée TOTALES bornées."""
    headers = {"Content-Type": "application/json", "User-Agent": "spambuntu-ai"}
    if token:
        headers["Authorization"] = "Bearer " + token
    deadline = time.monotonic() + cfg["timeout_s"]
    try:
        ctx = ssl.create_default_context(cafile=cfg["ca_file"] or None)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect, urllib.request.HTTPSHandler(context=ctx))
        body = None if payload is None else json.dumps(payload).encode()
        request = urllib.request.Request(cfg["endpoint"].rstrip("/") + path, data=body, headers=headers, method="GET" if payload is None else "POST")
        with opener.open(request, timeout=cfg["timeout_s"]) as resp:
            data = b""
            while len(data) <= limit:
                chunk = resp.read1(65536)
                if not chunk:
                    break
                data += chunk
                if time.monotonic() > deadline:             # réponse distillée octet par octet
                    raise AIError("Appel impossible : TimeoutError")
    except urllib.error.HTTPError as exc:
        raise AIError(f"Le serveur répond une erreur HTTP {exc.code}") from None
    except (urllib.error.URLError, OSError, ssl.SSLError, socket.timeout, ValueError) as exc:
        reason = getattr(exc, "reason", None)
        raise AIError(f"Appel impossible : {type(reason if isinstance(reason, Exception) else exc).__name__}") from None
    if len(data) > limit:
        raise AIError("Réponse trop volumineuse")
    try:
        parsed = json.loads(data)
    except (ValueError, RecursionError):
        raise AIError("Réponse inattendue du serveur") from None
    if not isinstance(parsed, dict):
        raise AIError("Réponse inattendue du serveur")
    return parsed


def ollama_chat(cfg: dict, token: str, model: str, messages: list, schema: dict | None = None, num_predict: int = 600) -> str:
    """Appel Ollama /api/chat, sortie contrainte par `schema` (celui des verdicts par défaut). Renvoie le texte du modèle."""
    payload = _call(cfg, token, "/api/chat", {"model": model, "messages": messages, "stream": False, "format": schema or RESPONSE_SCHEMA,
                                              "options": {"temperature": 0, "num_predict": num_predict}}, 262144)
    try:
        return payload["message"]["content"]
    except (KeyError, TypeError):
        raise AIError("Réponse inattendue du serveur") from None


def ollama_models(cfg: dict, token: str) -> list:
    """Modèles installés sur le serveur : [{"name", "size", "parameters"}]."""
    models = _call(cfg, token, "/api/tags", None, 1024 * 1024).get("models")
    out = []
    for item in models if isinstance(models, list) else []:
        name = item.get("name") if isinstance(item, dict) else None
        if isinstance(name, str) and MODEL_RE.fullmatch(name):
            details = item.get("details") if isinstance(item.get("details"), dict) else {}
            size = item.get("size")
            out.append({"name": name, "size": size if isinstance(size, int) else 0, "parameters": str(details.get("parameter_size") or "")[:12]})
    return sorted(out, key=lambda m: m["name"])[:200]


# ----------------------------------------------------------------------------- état : budget et disjoncteur

class State:
    """Budget horaire et disjoncteur, partagés entre le service et la ligne de commande par un fichier."""
    _lock = threading.Lock()

    def __init__(self, directory: Path = STATE_DIR):
        self.path = Path(directory) / "state.json"

    def _load(self) -> dict:
        return _read_json(self.path, {})

    def _save(self, data: dict) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError:
            pass

    def allow(self, limit: int, now: float | None = None, key: str = "") -> tuple:
        """`key` : domaine de l'expéditeur. Un même domaine ne consomme qu'un quart du budget : une rafale ne doit pas priver
        d'analyse les messages des autres."""
        now = now or time.time()
        with self._lock:
            data = self._load()
            if data.get("open_until", 0) > now:
                return False, "disjoncteur ouvert"
            hour = int(now // 3600)
            if data.get("hour") != hour:
                data["hour"], data["calls"], data["by_key"] = hour, 0, {}
            if data.get("calls", 0) >= limit:
                return False, "budget horaire atteint"
            by_key = data.get("by_key") if isinstance(data.get("by_key"), dict) else {}
            if key:
                digest = hashlib.sha256(key.lower().encode()).hexdigest()[:12]
                if by_key.get(digest, 0) >= max(5, limit // 4):
                    return False, "part du budget atteinte pour cet expéditeur"
                if digest in by_key or len(by_key) < 2000:
                    by_key[digest] = by_key.get(digest, 0) + 1
            data["calls"], data["by_key"] = data.get("calls", 0) + 1, by_key
            self._save(data)
            return True, ""

    def report(self, ok: bool, now: float | None = None) -> None:
        now = now or time.time()
        with self._lock:
            data = self._load()
            if ok:
                data["failures"] = 0
            else:
                data["failures"] = data.get("failures", 0) + 1
                if data["failures"] >= BREAKER_FAILURES:
                    data["open_until"], data["failures"] = now + BREAKER_PAUSE, 0
            self._save(data)

    def status(self, now: float | None = None) -> dict:
        now, data = now or time.time(), self._load()
        return {"calls": data.get("calls", 0) if data.get("hour") == int(now // 3600) else 0, "breaker_until": int(data.get("open_until", 0)) if data.get("open_until", 0) > now else 0}


def audit(entry: dict, log_file: Path = AUDIT_LOG) -> None:
    try:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        with open(log_file, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"t": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **entry}, ensure_ascii=False) + "\n")
    except OSError:
        pass


# ----------------------------------------------------------------------------- verdicts de messages quasi identiques

class SimilarCache:
    """Évite de renvoyer au LLM les variantes d'une campagne.

    Un verdict de risque est réutilisé pour un message très proche dont l'expéditeur a le même statut (`bucket` : inconnu,
    ou partenaire établi précis) : la copie d'une vraie notification ne condamne donc pas l'original. Un verdict favorable
    demande bien plus : même domaine expéditeur, mêmes domaines de liens, mêmes pièces jointes, texte presque identique."""
    MAX_ROWS = 20000

    def __init__(self, path: Path, now=time.time):
        self.now, self.lock, self.pending = now, threading.Lock(), []
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, timeout=5, check_same_thread=False, isolation_level=None)
        self.db.executescript("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;"
                              "CREATE TABLE IF NOT EXISTS verdicts(id INTEGER PRIMARY KEY, t INTEGER, bucket TEXT, domain TEXT, fp TEXT, verdict TEXT, model TEXT, hits INTEGER);"
                              "CREATE TABLE IF NOT EXISTS keys(k TEXT, id INTEGER, PRIMARY KEY(k, id)) WITHOUT ROWID; CREATE INDEX IF NOT EXISTS verdicts_t ON verdicts(t);")

    def find(self, fp: dict, bucket: str, domain: str, max_age: float) -> dict | None:
        with self.lock:
            return self._find(fp, bucket, domain, max_age)

    def _find(self, fp, bucket, domain, max_age):
        wanted = similar.keys(fp)
        if not wanted:
            return None
        rows = self.db.execute(f"SELECT id, domain, fp, verdict, model FROM verdicts WHERE t>=? AND bucket=? AND id IN (SELECT id FROM keys WHERE k IN ({','.join('?' * len(wanted))})) "
                               "ORDER BY t DESC LIMIT 60", (int(self.now() - max_age), bucket, *wanted)).fetchall()
        for rid, dom, stored, verdict, model in rows:
            try:
                other, found = similar.unpack(json.loads(stored)), json.loads(verdict)
            except (ValueError, TypeError):
                continue
            score = similar.similarity(fp, other)
            risky = CATEGORY_WEIGHT.get(found.get("category"), 0) >= 0.6
            same = fp["n"] >= 8 and (score >= 0.72 if risky else score >= 0.92 and dom == domain and set(fp["l"]) == set(other["l"]) and set(fp["f"]) == set(other["f"]))
            if same:
                self.db.execute("UPDATE verdicts SET hits=hits+1 WHERE id=?", (rid,))
                return {"verdict": found, "model": model, "similarity": score}
        return None

    def join(self, fp: dict, bucket: str, wait: float) -> bool:
        """Un message semblable est-il en cours d'analyse ? Si oui, attend sa réponse. Sinon, prend sa place (voir `leave`)."""
        with self.lock:
            other = next((p for p in self.pending if p["bucket"] == bucket and similar.similarity(fp, p["fp"]) >= 0.72), None)
            if other is None:
                self.pending.append({"fp": fp, "bucket": bucket, "done": threading.Event()})
                return False
        other["done"].wait(max(0.0, wait))
        return True

    def leave(self, fp: dict) -> None:
        with self.lock:
            for p in [p for p in self.pending if p["fp"] is fp]:
                self.pending.remove(p)
                p["done"].set()

    def store(self, fp: dict, bucket: str, domain: str, verdict: dict, model: str) -> None:
        with self.lock:
            cur = self.db.execute("INSERT INTO verdicts(t, bucket, domain, fp, verdict, model, hits) VALUES(?,?,?,?,?,?,0)",
                                  (int(self.now()), bucket, domain, json.dumps(similar.pack(fp)), json.dumps(verdict, ensure_ascii=False), model))
            self.db.executemany("INSERT OR IGNORE INTO keys VALUES(?,?)", [(k, cur.lastrowid) for k in similar.keys(fp)])

    def purge(self, max_age: float) -> None:
        with self.lock:
            self.db.execute("DELETE FROM verdicts WHERE t<? OR id <= (SELECT max(id) FROM verdicts) - ?", (int(self.now() - max_age), self.MAX_ROWS))
            self.db.execute("DELETE FROM keys WHERE id NOT IN (SELECT id FROM verdicts)")

    def clear(self) -> None:
        with self.lock:
            self.db.executescript("DELETE FROM verdicts; DELETE FROM keys;")


# ----------------------------------------------------------------------------- faut-il analyser ? avec quels faits ?

def excluded(cfg: dict, parts: dict, rcpts=(), group_members=()) -> str:
    """Motif pour lequel ce message ne doit JAMAIS être envoyé au LLM, ou ""."""
    sender = parts.get("from_addr", "")
    domain = sender.rpartition("@")[2]
    if any(domain == d or domain.endswith("." + d) for d in cfg["exclude_domains"]):
        return "domaine exclu"
    people = {sender, *(str(r).lower() for r in rcpts), *(a for _, a in parts.get("people", []))}
    if people & set(cfg["exclude_addresses"]):
        return "adresse exclue"
    if people & {str(m).lower() for m in group_members}:
        return "groupe exclu"
    if cfg["respect_sensitivity"] and re.match(r"personal|private|company-confidential|confidential", parts.get("sensitivity", "")):
        return "message marqué confidentiel"
    haystack = " ".join([parts.get("subject", ""), *parts.get("attachments", [])]).casefold()
    if any(w.casefold() in haystack for w in cfg["exclude_words"]):
        return "mot exclu dans l'objet"
    return ""


def pick_trigger(cfg: dict, score, symbols, parts: dict, context: dict) -> str:
    """Raison d'analyser ce message : « window », un déclencheur, ou "" (pas d'analyse)."""
    if score is None or cfg["ambiguous_min"] <= score <= cfg["ambiguous_max"]:
        return "window"
    if score > cfg["ambiguous_max"]:
        return ""                                   # déjà assez de points : l'IA ne changerait rien
    on, names, signals = cfg["triggers"], set(symbols), set(context.get("signals", ()))
    vip = {str(v.get("address", "")).lower() for v in context.get("vip", ())}
    if on["habit"] and signals - {"FIRST_CONTACT"}:
        return "habit"
    if on["vip"] and ("SPAMBUNTU_VIP_SPOOF" in names or vip & {str(r).lower() for r in context.get("rcpts", ())}):
        return "vip"
    if on["suspicious"] and any(SUSPECT_RE.search(n) or engines.declared().get(n, {}).get("signals") for n in names if not n.startswith("SPAMBUNTU_AI")):
        return "suspicious"
    if on["auth_fail"] and names & AUTH_FAIL:
        return "auth_fail"
    if on["payment"] and PAYMENT_RE.search(f"{parts.get('subject', '')}\n{parts.get('text', '')}"):
        return "payment"
    if on["first_contact"] and "FIRST_CONTACT" in signals:
        return "first_contact"
    return ""


_FACT_CATEGORIES = ("Authentification", "Identité", "Pièces jointes", "Liens", "Sandbox")
_QUIET = frozenset(("ARC_NA", "R_DKIM_NA", "MIME_GOOD", "FREEMAIL_FROM"))


def facts_of(symbols, weights: dict | None = None, context: dict | None = None, parts: dict | None = None) -> list:
    """Faits établis transmis au modèle, en français : aucune donnée du message, aucune option de règle."""
    facts, weights = [], weights or {}
    for name in symbols:
        category, text = symdoc.describe(name)
        if not text or category not in _FACT_CATEGORIES or name in _QUIET or name.startswith("SPAMBUNTU_SENDER"):
            continue
        if category == "Authentification" or weights.get(name, 1) > 0 or engines.declared().get(name, {}).get("signals"):
            facts.append(f"{category} : {text}.")
    facts += [str(f) for f in (context or {}).get("facts", ())]
    parts = parts or {}
    if parts.get("hidden"):
        facts.append("Le message contient du texte invisible pour le lecteur.")
    if parts.get("forms"):
        facts.append("Le message contient un formulaire de saisie.")
    if parts.get("bulk"):
        facts.append("Le message est un envoi en liste, avec lien de désinscription.")
    return list(dict.fromkeys(facts))[:18]


def cited(verdict: dict, safe: dict, facts) -> list:
    """Pour chaque preuve : figure-t-elle vraiment dans ce que le modèle a lu ? (une citation inventée affaiblit le verdict)"""
    squash = lambda t: re.sub(r"[\W_]+", " ", t.casefold()).strip()          # noqa: E731
    source = squash(" ".join([safe["from"], safe["reply_to"], safe["subject"], safe["text"], safe.get("hidden", ""), *safe["attachments"], *facts]))
    return [bool(squash(e)) and squash(e) in source for e in verdict["evidence"]]


# ----------------------------------------------------------------------------- analyse complète

_SLOTS: dict = {}
_SLOTS_LOCK = threading.Lock()


def _slot(count: int) -> threading.BoundedSemaphore:
    with _SLOTS_LOCK:
        return _SLOTS.setdefault(count, threading.BoundedSemaphore(count))


def analyze(raw: bytes, cfg: dict, rspamd_score=None, rspamd_symbols=(), token: str = "", state: State | None = None,
            chat=ollama_chat, audit_log: Path = AUDIT_LOG, now: float | None = None, *, context: dict | None = None,
            cache: SimilarCache | None = None, force: bool = False, parts: dict | None = None) -> dict:
    """Retourne toujours un dictionnaire : `used` indique si l'IA a contribué ; jamais d'exception pour un échec IA.

    `context` (facultatif) : {"facts", "signals", "weights", "rcpts", "vip", "domains", "members", "bucket", "examples", "queue_id"}.
    `force` : analyse demandée par l'administrateur (ni fenêtre de score ni déclencheur ; les exclusions restent valables)."""
    result = {"used": False, "mode": cfg["mode"], "points": 0.0, "symbols": [], "reason": "", "trigger": "", "cached": False}
    context = context or {}
    if cfg["mode"] == "off":
        result["reason"] = "désactivé"
        return result
    if parts is None:
        parts = extract(raw[:cfg["max_message_kb"] * 1024], cfg["max_chars"])
    trigger = "request" if force else pick_trigger(cfg, rspamd_score, rspamd_symbols, parts, context)
    if not trigger:
        result["reason"] = "score hors de la fenêtre ambiguë"
        return result
    why = excluded(cfg, parts, context.get("rcpts", ()), context.get("members", ()))
    result["trigger"] = trigger
    fingerprint = hashlib.sha256(raw).hexdigest()[:16]
    if why:
        result["reason"] = f"jamais envoyé à l'IA : {why}"
        audit({"event": "excluded", "id": fingerprint, "reason": why}, audit_log)
        return result

    injected = injection_hits("\n".join([parts["subject"], parts["full_text"][:cfg["max_chars"] * 3], parts["hidden"]])) > 0
    facts = facts_of(rspamd_symbols, context.get("weights"), context, parts)
    domain = parts["from_addr"].rpartition("@")[2]
    fp = similar.fingerprint(parts["subject"], parts["full_text"], parts["tags"], parts["hosts"], [f["sha256"] for f in parts["files"] if f["size"] >= 1024])
    bucket = str(context.get("bucket", ""))
    reuse = cache is not None and cfg["similar_hours"] > 0 and not force
    started = time.time()
    deadline = started + min(cfg["timeout_s"], MAX_DEADLINE)
    hit = cache.find(fp, bucket, domain, cfg["similar_hours"] * 3600) if reuse else None
    if reuse and hit is None and cache.join(fp, bucket, deadline - time.time()):
        hit, reuse = cache.find(fp, bucket, domain, cfg["similar_hours"] * 3600), False        # l'autre message n'a peut-être rien donné
    try:
        if hit:
            verdict, used_model, readings, sent, counts = hit["verdict"], hit["model"], [], 0, {}
        else:
            verdict, used_model, readings, sent, counts = _ask(cfg, token, parts, rspamd_symbols, rspamd_score, facts, context, state or State(), chat, audit_log,
                                                               now, deadline, fingerprint, domain)
            if cache is not None and cfg["similar_hours"] > 0:
                cache.store(fp, bucket, domain, verdict, used_model)
    except _Skip as exc:
        result["reason"] = str(exc)
        audit({"event": "skip", "reason": str(exc)}, audit_log)
        return result
    except AIError as exc:
        result.update(reason=f"échec IA : {exc}", failed=True)
        return result
    finally:
        if reuse:
            cache.leave(fp)

    lenient = not (set(rspamd_symbols) & AUTH_FAIL or set(context.get("signals", ())) - {"FIRST_CONTACT"})
    points, symbols = risk_points(verdict, cfg["max_add"], injected, cfg["min_confidence"], lenient)
    if hit:
        symbols = [*symbols, "SPAMBUNTU_AI_SIMILAR"]
    ms = int((time.time() - started) * 1000)
    result.update(used=True, model=used_model, verdict=verdict, injection=injected, explanation=verdict["summary"], evidence=verdict["evidence"],
                  cached=bool(hit), readings=readings, facts=facts, ms=ms, assessment={"points": points, "symbols": symbols})
    if cfg["mode"] == "active":
        result.update(points=points, symbols=symbols)
    else:
        result["shadow"] = {"points": points, "symbols": symbols}
    audit({"event": "analysis", "id": fingerprint, "mode": cfg["mode"], "model": used_model, "trigger": trigger, "category": verdict["category"],
           "confidence": verdict["confidence"], "points": points, "injection": injected, "cached": bool(hit), "sent_chars": sent,
           "redacted": counts, "ms": ms}, audit_log)
    return result


class _Skip(Exception):
    """Message non analysé sans que le serveur soit en cause."""


def _ask(cfg, token, parts, symbols, score, facts, context, state, chat, audit_log, now, deadline, fingerprint, domain) -> tuple:
    """Une ou deux lectures par le LLM : (verdict, modèle retenu, lectures, caractères envoyés, compteurs d'anonymisation)."""
    ok, why = state.allow(cfg["max_calls_per_hour"], now, domain)
    if not ok:
        raise _Skip(why)
    slot = _slot(cfg["max_parallel"])
    if not slot.acquire(timeout=max(0.1, deadline - time.time())):
        raise _Skip("serveur d'IA occupé")
    try:
        redactor = redactor_for(parts, {*cfg["internal_domains"], *context.get("domains", ())}, [v.get("name", "") for v in context.get("vip", ())], context.get("rcpts", ()))
        safe = {k: redactor.redact(parts[k]) for k in ("text", "from", "reply_to", "subject", "hidden")}
        safe["attachments"] = [redactor.redact(a) for a in parts["attachments"]]
        facts = [redactor.redact(f) for f in facts]
        messages, _ = build_messages(safe, list(symbols), score, facts=facts, examples=context.get("examples", ()) if cfg["use_corrections"] else ())
        sent = sum(len(m["content"]) for m in messages)
        readings = []

        def read(model: str) -> dict:
            remaining = deadline - time.time()
            if remaining < 1:
                raise AIError("Appel impossible : délai épuisé")
            began = time.time()
            verdict = parse_verdict(chat({**cfg, "timeout_s": remaining}, token, model, messages))
            readings.append({"model": model, "category": verdict["category"], "confidence": verdict["confidence"], "ms": int((time.time() - began) * 1000)})
            return verdict
        try:
            verdict, model = read(cfg["model_fast"]), cfg["model_fast"]
        except AIError as exc:
            state.report(False, now)
            audit({"event": "error", "id": fingerprint, "error": str(exc), "sent_chars": sent, "redacted": redactor.counts}, audit_log)
            raise
        state.report(True, now)
        # Le second modèle n'est sollicité que si le premier soupçonne ou doute (ou toujours, au choix) ; s'il échoue, le premier verdict reste.
        doubt = not (FAMILY[verdict["category"]] == "legitimate" and verdict["confidence"] >= 0.8)
        if cfg["model_deep"] and (doubt or cfg["deep_when"] == "always") and state.allow(cfg["max_calls_per_hour"], now)[0]:
            try:
                deep = read(cfg["model_deep"])
                sent *= 2
                verdict, which = combine(verdict, deep, cfg["vote"])
                model = (cfg["model_fast"], cfg["model_deep"])[which]
            except AIError as exc:
                audit({"event": "deep_failed", "id": fingerprint, "error": str(exc)}, audit_log)
        checks = cited(verdict, safe, facts)
        verdict = {**verdict, "cited": checks}
        if checks and not any(checks):
            verdict["confidence"] = round(verdict["confidence"] * 0.8, 3)      # aucune preuve retrouvée dans le message
        return verdict, model, readings, sent, redactor.counts
    finally:
        slot.release()


# ----------------------------------------------------------------------------- corrections de l'administrateur

MAX_CORRECTIONS = 40
MAX_EXAMPLES = 4


class Corrections:
    """Exemples corrigés par l'administrateur : extraits courts et anonymisés, joints aux demandes proches."""

    def __init__(self, directory: Path = STATE_DIR):
        self.path = Path(directory) / "corrections.json"

    def load(self) -> list:
        return [c for c in _read_json(self.path, []) if isinstance(c, dict) and c.get("category") in CATEGORIES and isinstance(c.get("text"), str)][:MAX_CORRECTIONS]

    def _save(self, items: list) -> None:
        _write(self.path, json.dumps(items, ensure_ascii=False), 0o600)

    def add(self, raw: bytes, category: str, note: str = "", domains=(), names=(), rcpts=()) -> dict:
        if category not in CATEGORIES:
            raise AIError("Catégorie inconnue")
        parts = extract(raw, 4000)
        if injection_hits(f"{parts['subject']}\n{parts['full_text']}\n{note}"):
            raise AIError("Ce message contient des consignes destinées à l'IA : il ne peut pas servir d'exemple")
        redactor = redactor_for(parts, domains, names, rcpts)
        text = f"Objet : {redactor.redact(parts['subject'])}\n{redactor.redact(parts['text'])}"[:480]
        if len(text) < 30:
            raise AIError("Message trop court pour servir d'exemple")
        item = {"id": secrets.token_hex(4), "t": int(time.time()), "category": category, "note": redactor.redact(CONTROL_RE.sub(" ", note))[:160], "text": text,
                "fp": similar.pack(similar.fingerprint(parts["subject"], parts["full_text"]))}
        self._save([item, *self.load()][:MAX_CORRECTIONS])
        return item

    def forget(self, ident: str) -> bool:
        items = self.load()
        kept = [c for c in items if c.get("id") != ident]
        if len(kept) != len(items):
            self._save(kept)
        return len(kept) != len(items)

    def nearest(self, parts: dict) -> list:
        """Les exemples les plus proches du message, complétés par les plus récents : au plus MAX_EXAMPLES."""
        items = self.load()
        if len(items) > MAX_EXAMPLES:
            fp = similar.fingerprint(parts["subject"], parts["full_text"])

            def closeness(item):
                try:
                    return similar.similarity(fp, similar.unpack(item.get("fp") or {}))
                except (ValueError, TypeError, KeyError):
                    return 0.0
            items = sorted(items, key=lambda c: (-closeness(c), -c.get("t", 0)))
        return [{"category": c["category"], "note": str(c.get("note", ""))[:160], "text": c["text"][:480]} for c in items[:MAX_EXAMPLES]]


# ----------------------------------------------------------------------------- exemple de ce qui est envoyé

SAMPLE = """From: "Jean Dupont" <jean.dupont.direction@messagerie-gratuite.example>
To: Marie Bernard <marie.bernard@{domain}>
Reply-To: jean.dupont@reponse-rapide.example
Subject: Virement urgent et confidentiel
Message-ID: <exemple@messagerie-gratuite.example>
Content-Type: text/plain; charset=utf-8

Bonjour Marie,

Je suis en réunion et injoignable au 06 12 34 56 78. Merci de faire partir aujourd'hui un virement de 48 500 euros
vers le compte FR76 3000 6000 0112 3456 7890 189 de notre nouveau partenaire, 12 rue de la Paix, 75002 Paris.
Le détail est ici : https://documents.example/dossier/7f3a?compte=marie.bernard
N'en parlez à personne pour le moment.

Cordialement,
Jean Dupont
"""


def example(cfg: dict, known: dict | None = None) -> dict:
    """Message fictif avant et après anonymisation, avec les faits joints et les exemples : exactement ce que recevrait le serveur."""
    known = known or protected()
    domain = (known["domains"] or cfg["internal_domains"] or ["exemple.fr"])[0]
    raw = SAMPLE.format(domain=domain)
    parts = extract(raw.encode(), cfg["max_chars"])
    redactor = redactor_for(parts, {*cfg["internal_domains"], domain}, [], [])
    safe = {k: redactor.redact(parts[k]) for k in ("text", "from", "reply_to", "subject", "hidden")}
    safe["attachments"] = [redactor.redact(a) for a in parts["attachments"]]
    facts = facts_of(["R_SPF_ALLOW", "DMARC_NA", "SPOOF_REPLYTO"], {}, {"facts": ["Premier contact entre cet expéditeur et ce destinataire."]}, parts)
    messages, _ = build_messages(safe, [], 4.2, facts=facts)
    return {"before": raw, "system": messages[0]["content"], "user": messages[1]["content"], "redacted": redactor.counts}


# ----------------------------------------------------------------------------- application depuis la console (root)

def read_request(path: Path) -> dict:
    """Demande déposée par la console : fichier ordinaire, non lié symboliquement, récent, de taille bornée."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise AIError(f"Demande illisible : {exc.strerror}") from None
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not os.path.isfile(path) or st.st_size > 64 * 1024:
            raise AIError("Demande invalide")
        if time.time() - st.st_mtime > REQUEST_MAX_AGE:
            raise AIError("Demande périmée : renvoyez-la depuis la console")
        try:
            data = json.loads(fh.read().decode("utf-8"))
        except ValueError:
            raise AIError("Demande illisible") from None
    if not isinstance(data, dict):
        raise AIError("Demande invalide")
    return data


def _write(path: Path, data: str, mode: int, owner: tuple | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".tmp-{secrets.token_hex(4)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
            os.fchmod(fh.fileno(), mode)        # sur le fichier ouvert, jamais par son nom (répertoire de la console)
            if owner:
                try:
                    import grp
                    import pwd
                    os.fchown(fh.fileno(), pwd.getpwnam(owner[0]).pw_uid, grp.getgrnam(owner[1]).gr_gid)
                except (KeyError, OSError):
                    pass
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _server(endpoint: str) -> tuple:
    """Serveur à qui le jeton est envoyé : un jeton enregistré ne suit jamais un changement d'adresse."""
    parts = urllib.parse.urlsplit(endpoint)
    return parts.scheme, parts.hostname, parts.port


def apply_request(request: Path, conf: Path = CONF_PATH, token_path: Path = TOKEN_PATH, ca_path: Path = CA_PATH,
                  status: Path | None = None, checker=None) -> dict:
    """Valide la demande, écrit configuration / jeton / autorité, puis teste la connexion (sous le compte du service)."""
    status = status or CONSOLE_DIR / "ai-status.json"
    try:
        raw = read_request(request)
        token = raw.pop("token", "")
        clear_token = bool(raw.pop("clear_token", False))
        ca_pem = raw.pop("ca_pem", "")
        if not isinstance(token, str) or not isinstance(ca_pem, str):
            raise AIError("Demande invalide")
        if token and not TOKEN_RE.fullmatch(token):
            raise AIError("Jeton d'API invalide (caractères ASCII visibles, 500 au plus)")
        if ca_pem.strip():
            if not PEM_RE.fullmatch(ca_pem.strip()):
                raise AIError("Certificat d'autorité invalide (format PEM attendu)")
            try:
                ssl.create_default_context(cadata=ca_pem.strip())
            except (ssl.SSLError, ValueError):
                raise AIError("Certificat d'autorité illisible") from None
            raw["ca_file"] = str(ca_path)
        elif raw.get("ca_file") not in ("", None, str(ca_path)):
            raise AIError("Le fichier d'autorité ne peut pas être choisi depuis la console")
        cfg = validate(raw)
        clear_token = clear_token or not token and not cfg["endpoint"]                  # plus de serveur : son jeton est oublié
        if token_path.exists() and not token and not clear_token and _server(cfg["endpoint"]) != _server(load_config(conf)["endpoint"]):
            raise AIError("Le serveur a changé : saisissez de nouveau le jeton d'accès, ou effacez celui qui est enregistré")
    except AIError as exc:
        result = {"ok": False, "message": str(exc)}
        _status(status, result)
        return result
    if ca_pem.strip():
        _write(ca_path, ca_pem.strip() + "\n", 0o644)
    if clear_token:
        try:
            token_path.unlink()
        except FileNotFoundError:
            pass
    elif token:
        _write(token_path, token + "\n", 0o600, ("spambuntu-ai", "spambuntu-ai"))
    _write(conf, json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", 0o644)
    try:
        request.unlink()
    except OSError:
        pass
    expand_groups(cfg)
    message = "Configuration enregistrée"
    ok = True
    if cfg["mode"] != "off":
        ok, detail = (checker or _check_as_service)()
        message += " ; connexion au serveur d'IA : " + ("réussie" if ok else f"échec ({detail})")
    result = {"ok": ok, "message": message}
    _status(status, result)
    return result


def _check_as_service() -> tuple:
    import subprocess
    try:
        r = subprocess.run(["runuser", "-u", "spambuntu-ai", "--", "/usr/local/sbin/spambuntu-ai", "check"],
                           capture_output=True, text=True, timeout=90, check=False)
        data = json.loads(r.stdout or "{}")
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return False, "test impossible"
    return bool(data.get("ok")), str(data.get("error", ""))[:200]


def _status(path: Path, result: dict) -> None:
    try:
        _write(path, json.dumps({**result, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}, ensure_ascii=False), 0o644)
    except OSError:
        pass


# ----------------------------------------------------------------------------- groupes exclus (root)

def expand_groups(cfg: dict, path: Path = EXCLUDED_PATH) -> int:
    """Développe les groupes exclus en adresses, dans un fichier lisible par le service (qui ne lit pas l'annuaire)."""
    members: set = set()
    if cfg["exclude_groups"]:
        try:
            import spambuntu_directory as directory
            for group in cfg["exclude_groups"]:
                members |= {str(a).lower() for a in directory.members(group)}
        except Exception as exc:                 # noqa: BLE001 - annuaire absent ou abîmé : l'ancienne liste reste en vigueur
            print(f"groupes exclus : annuaire illisible ({type(exc).__name__})", file=sys.stderr)
            return -1
    if sorted(members) != _read_json(path, []):
        _write(path, json.dumps(sorted(members)), 0o644)
    return len(members)


def drop_privileges(user: str = SERVICE_USER) -> None:
    """Appelé en root par la console : le traitement du message et le réseau sont laissés au compte du service."""
    if os.geteuid() != 0:
        return
    import pwd
    try:
        account = pwd.getpwnam(user)
    except KeyError:
        raise AIError(f"Compte {user} absent") from None
    os.setgroups([])
    os.setgid(account.pw_gid)
    os.setuid(account.pw_uid)
    os.umask(0o077)
    os.environ.clear()
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-ai", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze")
    a.add_argument("--score", type=float)
    a.add_argument("--symbols", default="")
    a.add_argument("--rcpt", action="append", default=[])
    a.add_argument("--force", action="store_true", help="ignorer la fenêtre de score et les déclencheurs")
    for name in ("check", "models", "show", "example", "corrections", "note", "evaluation"):
        sub.add_parser(name)
    c = sub.add_parser("correct")
    c.add_argument("--category", required=True)
    c.add_argument("--note", default="")
    f = sub.add_parser("forget")
    f.add_argument("ident")
    s = sub.add_parser("senders")
    s.add_argument("--clear", action="store_true")
    sub.add_parser("iban-alerts")
    d = sub.add_parser("iban-decide")
    d.add_argument("--ref", required=True)
    d.add_argument("--as", dest="verdict", required=True, choices=("partner", "own", "refused", "reset"))
    for name in ("apply", "evaluate"):
        p = sub.add_parser(name)
        p.add_argument("--from-request", action="store_true", required=True)
    args = ap.parse_args(argv)
    out = lambda data: print(json.dumps(data, ensure_ascii=False))            # noqa: E731
    if args.cmd == "apply":
        if os.geteuid() != 0:
            out({"ok": False, "error": "Cette commande doit être exécutée en root"})
            return 1
        result = apply_request(CONSOLE_DIR / "ai-request.json")
        out(result)
        return 0 if result["ok"] else 1
    try:
        evaluation = None
        if args.cmd == "evaluate":                       # la demande n'est lisible que par root et la console
            evaluation = read_request(CONSOLE_DIR / "eval-request.json")
            with contextlib.suppress(OSError):
                (CONSOLE_DIR / "eval-request.json").unlink()
        cfg = load_config()
        drop_privileges()
        if args.cmd == "show":
            out({"ok": True, "config": cfg})
            return 0
        if args.cmd == "example":
            out({"ok": True, **example(cfg)})
            return 0
        if args.cmd == "senders":
            import spambuntu_senders as senders
            base = senders.SenderBase(STATE_DIR)
            if args.clear:
                base.clear()
            out({"ok": True, **base.stats()})
            return 0
        if args.cmd in ("iban-alerts", "iban-decide"):
            import spambuntu_senders as senders
            base = senders.SenderBase(STATE_DIR)
            if args.cmd == "iban-decide":                # l'IBAN arrive par l'entrée standard : une ligne de commande se lit dans la liste des processus
                base.decide(args.ref, args.verdict, sys.stdin.buffer.read(200).decode("utf-8", "replace") if args.verdict in ("partner", "own") else "")
            out({"ok": True, "alerts": base.alerts()})
            return 0
        if args.cmd == "corrections":
            out({"ok": True, "corrections": [{k: v for k, v in c.items() if k != "fp"} for c in Corrections().load()], "budget": State().status()})
            return 0
        if args.cmd == "forget":
            if not Corrections().forget(args.ident):
                raise AIError("Exemple introuvable")
            out({"ok": True})
            return 0
        if args.cmd == "evaluation":
            import spambuntu_ai_eval as evaluator
            out({"ok": True, **evaluator.stored()})
            return 0
        known = protected()
        if args.cmd == "correct":
            item = Corrections().add(
                sys.stdin.buffer.read(4 * 1024 * 1024), args.category, args.note, {*cfg["internal_domains"], *known["domains"]}, [v.get("name", "") for v in known["vip"]]
            )
            out({"ok": True, "id": item["id"]})
            return 0
        token = read_token()
        if cfg["mode"] == "off" and not cfg["endpoint"]:
            raise AIError("Aucun serveur d'IA n'est configuré")
        if args.cmd == "models":
            out({"ok": True, "models": ollama_models({**cfg, "timeout_s": min(cfg["timeout_s"], 10)}, token)})
            return 0
        if args.cmd == "check":
            content = ollama_chat(cfg, token, cfg["model_fast"],
                                  [{"role": "user", "content": "Réponds uniquement par le JSON demandé : message de test sans risque."}])
            parse_verdict(content)
            out({"ok": True})
            return 0
        if args.cmd == "evaluate":
            import spambuntu_ai_eval as evaluator
            evaluator.run_request(evaluation, cfg, token)
            return 0
        if args.cmd == "note":
            facts = json.loads(sys.stdin.buffer.read(65536))
            if not isinstance(facts, list) or not all(isinstance(x, str) for x in facts):
                raise AIError("Faits invalides")
            redactor = Redactor({*cfg["internal_domains"], *known["domains"]}, [v.get("name", "") for v in known["vip"]])
            ok, why = State().allow(cfg["max_calls_per_hour"])
            if not ok:
                raise AIError(why)
            model = cfg["model_deep"] or cfg["model_fast"]
            content = ollama_chat(cfg, token, model, [{"role": "system", "content": NOTE_PROMPT},
                                                      {"role": "user", "content": "\n".join("- " + redactor.redact(x)[:300] for x in facts[:40])}], NOTE_SCHEMA)
            out({"ok": True, "model": model, **parse_note(content)})
            return 0
        symbols = [s for s in args.symbols.split(",") if re.fullmatch(r"[A-Z0-9_]{2,63}", s)]
        raw = sys.stdin.buffer.read(4 * 1024 * 1024)
        parts = extract(raw, cfg["max_chars"])
        context = {"rcpts": args.rcpt[:50], "vip": known["vip"], "domains": known["domains"], "members": _read_json(EXCLUDED_PATH, []),
                   "examples": Corrections().nearest(parts)}
        out({"ok": True, **analyze(raw, cfg if cfg["mode"] != "off" else {**cfg, "mode": "shadow"}, args.score, symbols, token, context=context, force=args.force, parts=parts)})
        return 0
    except (AIError, OSError, ValueError, sqlite3.Error) as exc:
        out({"ok": False, "error": str(exc) or type(exc).__name__})
        return 1


if __name__ == "__main__":
    sys.exit(main())
