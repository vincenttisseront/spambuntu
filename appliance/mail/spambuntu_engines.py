"""Règles Rspamd déclarées par les moteurs d'analyse de Spambuntu (`symbols.d/*.json`).

Un moteur décrit ses symboles dans SON fichier ; le reste suit sans autre modification :
  * libellé et catégorie dans les vues d'analyse (spambuntu_symbols) ;
  * points dans les classes du moteur de règles : spam est calculé sur le score, malware / phish / impostor / bulk
    additionnent les points des signaux déclenchés, plafonnés à 100 (spambuntu_rules) ;
  * motif de danger : le message retenu est alors réservé à l'administrateur (spambuntu_quarantine).

Format : {"SPAMBUNTU_YARA_MALWARE": {"category": "Pièces jointes", "text": "Explication affichée",
                                     "signals": {"malware": 100}, "danger": "Programme malveillant"}}
`signals` et `danger` sont facultatifs. Le nom complet doit correspondre au symbole inséré dans Rspamd.
"""
from __future__ import annotations

import functools
import json
import re
from pathlib import Path

DIRECTORY = Path(__file__).resolve().parent / "symbols.d"
CATEGORIES = ("Identité", "Authentification", "Réputation", "Contenu", "Pièces jointes", "Liens", "Sandbox", "Apprentissage", "IA", "Autre")
SIGNAL_CLASSES = ("malware", "phish", "impostor", "bulk")
NAME_RE = re.compile(r"[A-Z][A-Z0-9_]{2,63}")


class EngineError(Exception):
    """Déclaration invalide (erreur de développement : détectée par les tests)."""


def parse(data: dict, origin: str) -> dict:
    out = {}
    for name, spec in data.items():
        if not NAME_RE.fullmatch(name) or not isinstance(spec, dict) or set(spec) - {"category", "text", "signals", "danger"}:
            raise EngineError(f"{origin} : déclaration invalide ({name})")
        if spec.get("category") not in CATEGORIES or not isinstance(spec.get("text"), str) or not spec["text"].strip():
            raise EngineError(f"{origin} : catégorie ou texte invalide ({name})")
        signals = spec.get("signals", {})
        if set(signals) - set(SIGNAL_CLASSES) or not all(isinstance(p, int) and 0 < p <= 100 for p in signals.values()):
            raise EngineError(f"{origin} : signaux invalides ({name})")
        out[name] = {"category": spec["category"], "text": spec["text"].strip(), "signals": dict(signals), "danger": str(spec.get("danger", "")).strip()}
    return out


def rule_options(options: list) -> dict:
    """Options du symbole SPAMBUNTU_RULE -> {"id", "folder", "access", "do", "dir", "spam", "malware"...} (textes, non validés).

    Depuis la 0.4.0 les options sont nommées (« folder:spam », « access:user », « spam:60 ») : Rspamd retire les options identiques d'un
    symbole, leur position ne veut donc rien dire. La 0.3.0 écrivait « règle, dossier, accès, spam:60… », avec « - » pour un champ
    vide ; un « - » répété, ou un dossier nommé comme l'accès, disparaissait. Les deux formes se lisent ici (journaux, messages en file)."""
    out = {"id": options[0].strip() if options else ""}
    legacy = []
    for option in options[1:]:
        name, sep, value = option.strip().partition(":")
        if sep:
            out.setdefault(name, value)
        elif name:
            legacy.append(name)
    if legacy and "folder" not in out:
        out["folder"] = "" if legacy[0] == "-" else legacy[0]
        access = legacy[1] if len(legacy) > 1 else legacy[0]
        out["access"] = access if access in ("user", "admin") else ""
    return out


@functools.lru_cache(maxsize=4)
def declared(directory: Path = DIRECTORY) -> dict:
    """{symbole: déclaration} de tous les moteurs. Un symbole n'est déclaré qu'une fois."""
    out: dict = {}
    for path in sorted(Path(directory).glob("*.json")):
        found = parse(json.loads(path.read_text(encoding="utf-8")), path.name)
        twice = set(found) & set(out)
        if twice:
            raise EngineError(f"{path.name} : symbole déjà déclaré ({sorted(twice)[0]})")
        out.update(found)
    return out
