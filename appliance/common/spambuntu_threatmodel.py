"""Vocabulaire des vues « Menaces » : types de menace, moteurs, gravité, et classement d'un message analysé.

Fonctions pures, partagées par le collecteur (root) et la console. Le classement reprend les scores par classe du moteur
de règles ; il ne décide de rien, il décrit ce que la passerelle a vu et fait.
"""
from __future__ import annotations

import functools

import spambuntu_rules as rules
import spambuntu_symbols as symbols

# type : (libellé, gravité de 1 à 10, icône)
THREATS = {
    "malware": ("Logiciel malveillant", 10, "bug"),
    "impostor": ("Usurpation et fraude", 9, "fingerprint"),
    "phish": ("Hameçonnage", 8, "link"),
    "blocked": ("Liste de blocage", 2, "ban"),
    "bulk": ("Courrier en masse", 1, "mail"),
    "spam": ("Spam", 1, "mail-warning"),
}
SEVERE = ("malware", "impostor", "phish")
LABELS = {k: v[0] for k, v in THREATS.items()}
SEVERITY = {k: v[1] for k, v in THREATS.items()}
STOPPED = ("quarantined", "rejected")
CATEGORIES = ("delivered", "tagged", "quarantined", "rejected", "deferred")

ENGINES = {
    "auth": "Authentification", "identity": "Usurpation d'identité", "sender": "Contexte de l'expéditeur", "reputation": "Réputation",
    "content": "Contenu", "attachments": "Pièces jointes", "antivirus": "Antivirus", "links": "Liens", "sandbox": "Sandbox",
    "learning": "Apprentissage", "ai": "Analyse IA",
}
# Journaux d'événements qui ne sont pas des moteurs de détection.
SOURCES = {**ENGINES, "files": "Pièces jointes", "quarantine": "Quarantaine", "reputation": "Réputation", "regles": "Règles", "directory": "Annuaire", "tls": "Chiffrement"}
_BY_CATEGORY = {"Authentification": "auth", "Identité": "identity", "Réputation": "reputation", "Contenu": "content", "Pièces jointes": "attachments",
                "Liens": "links", "Sandbox": "sandbox", "Apprentissage": "learning", "IA": "ai"}
_BLOCK_RULES = ("inbound_blocked", "user_block")
_INFORMATIVE = ("SPAMBUNTU_RULE", "SPAMBUNTU_POLICY_", "SPAMBUNTU_AI_SHADOW", "SPAMBUNTU_AI_ERROR", "SPAMBUNTU_AI_SIMILAR", "SPAMBUNTU_SENDER_MONITOR", "SPAMBUNTU_SENDER_FIRST_CONTACT",
                "SPAMBUNTU_SANDBOX_MONITOR", "SPAMBUNTU_SANDBOX_CLEAN", "SPAMBUNTU_SANDBOX_ERROR")


@functools.lru_cache(maxsize=4096)
def engine_of(name: str) -> str:
    """Moteur à l'origine d'un symbole ; "" s'il n'est rattaché à aucun."""
    if name.startswith("SPAMBUNTU_SENDER"):
        return "sender"
    if name.startswith("SPAMBUNTU_AI"):
        return "ai"
    if any(k in name for k in ("CLAM", "VIRUS", "ANTIVIRUS")):
        return "antivirus"
    return _BY_CATEGORY.get(symbols.describe(name)[0], "")


@functools.lru_cache(maxsize=1)
def _signals() -> tuple:
    exact, contains = {}, []
    for cls, items in rules.all_signals().items():
        for kind, name, points in items:
            if kind == "exact":
                exact.setdefault(name, {})[cls] = points
            else:
                contains.append((name, cls, points))
    return exact, contains


@functools.lru_cache(maxsize=4096)
def signal_points(name: str) -> dict:
    """Points de classe apportés par un symbole : {"phish": 85}."""
    exact, contains = _signals()
    out = dict(exact.get(name, {}))
    for part, cls, points in contains:
        if part in name:
            out[cls] = max(out.get(cls, 0), points)
    return out


def class_scores(names) -> dict:
    total: dict = {}
    for name in names:
        for cls, points in signal_points(name).items():
            total[cls] = min(100, total.get(cls, 0) + points)
    return total


def detects(name: str, weight: float) -> bool:
    """Ce symbole compte-t-il comme une détection (et non comme une simple information) ?"""
    if name.startswith(_INFORMATIVE):
        return False
    return weight >= 1.0 or any(cls != "bulk" and points >= 20 for cls, points in signal_points(name).items())


def classify(weights: dict, category: str, rule: str = "", classes: dict | None = None) -> tuple:
    """(type de menace ou "", moteurs qui l'ont vue). `weights` : {symbole: points} ; `classes` : scores du moteur de règles."""
    scores = {**class_scores(weights), **{k: v for k, v in (classes or {}).items() if k != "spam"}}
    engines = sorted({engine_of(n) for n, w in weights.items() if detects(n, w)} - {""})
    if rule.startswith(_BLOCK_RULES):
        return "blocked", engines
    need = 60 if category != "delivered" else 80          # livré : seulement si un moteur est affirmatif
    severe = {"malware": scores.get("malware", 0) >= min(need, 50 if need == 60 else 80), "impostor": scores.get("impostor", 0) >= need, "phish": scores.get("phish", 0) >= need}
    found = [t for t in SEVERE if severe[t]]
    if found:
        return ("malware" if "malware" in found else max(found, key=lambda t: (scores.get(t, 0), t == "phish"))), engines
    if category in ("tagged", "quarantined", "rejected"):
        return ("bulk" if scores.get("bulk", 0) >= 80 else "spam"), engines
    return "", engines
