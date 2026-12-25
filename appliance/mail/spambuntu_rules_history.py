"""Historique des règles : les 20 dernières versions appliquées, pour comparer et revenir en arrière.

Écrit par le programme root qui installe la configuration (spambuntu-mail apply), donc seulement pour ce qui a réellement été
appliqué ; lu par la console. La console dépose à côté de sa demande une note (qui, quoi), reprise si elle décrit bien cette version.
Une version contient les règles entrantes et sortantes, pas le contenu des listes ni des groupes.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path

import spambuntu_rules as rulescfg

MAX_VERSIONS = 20
FILE_NAME = "rules-history.json"            # dans /var/lib/spambuntu/mail : 0640 root:spambuntu
NOTE_NAME = "rules-note.json"               # dans /var/lib/spambuntu/mail/user : écrit par la console
MAX_BYTES = 32 * 1024 * 1024


def digest(cfg: dict) -> str:
    text = json.dumps([cfg["rules"], cfg["rules_out"]], sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def load(path: Path) -> list:
    """Versions, de la plus récente à la plus ancienne : [{"id", "at", "actor", "summary", "rules", "rules_out"}]."""
    try:
        if path.stat().st_size > MAX_BYTES:
            return []
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    good = lambda v: isinstance(v, dict) and all(isinstance(v.get(k), t) for k, t in (("id", str), ("at", int), ("rules", list), ("rules_out", list)))   # noqa: E731
    return [v for v in data if good(v)][:MAX_VERSIONS] if isinstance(data, list) else []


def note(notes, cfg: dict, actor: str, summary: str) -> list:
    """Notes de la console, la plus récente d'abord. Les dernières sont gardées : deux modifications rapides ne s'effacent pas."""
    return [{"digest": digest(cfg), "actor": actor, "summary": summary}, *(notes if isinstance(notes, list) else [])][:10]


def _text(value, limit: int) -> str:
    return re.sub(r"[\x00-\x1f\x7f<>]+", " ", value).strip()[:limit] if isinstance(value, str) else ""


def record(versions: list, cfg: dict, notes=None, now: float | None = None, default: str = "Configuration appliquée") -> list | None:
    """Nouvelle liste de versions, ou None si les règles n'ont pas changé. `notes` : notes de la console, retrouvées par empreinte."""
    ident = digest(cfg)
    if versions and digest(versions[0]) == ident:
        return None
    said = next((n for n in (notes if isinstance(notes, list) else []) if isinstance(n, dict) and n.get("digest") == ident), {})
    version = {"id": f"{int(now or time.time())}-{ident[:6]}", "at": int(now or time.time()), "actor": _text(said.get("actor"), 64) or "système",
               "summary": _text(said.get("summary"), 200) or default, "rules": cfg["rules"], "rules_out": cfg["rules_out"]}
    return [version, *versions][:MAX_VERSIONS]


FIELD_LABELS = {"enabled": "Active", "description": "Description", "disposition": "Action", "folder": "Dossier", "user_access": "Accès du destinataire",
                "headers": "En-têtes ajoutés", "explain": "En-têtes X-Spambuntu-*", "observe": "Observation", "message": "Message renvoyé", "redirect": "Redirection",
                "bcc": "Copie cachée", "notify": "Alerte", "external": "Envoi hors de mes domaines", "subject_prefix": "Préfixe d'objet", "banner": "Bannière",
                "strip": "Pièces retirées", "remove_headers": "En-têtes retirés"}


def _shown(key: str, value) -> str:
    if value is True or value is False:
        return "oui" if value else "non"
    if key == "disposition":
        return rulescfg.DISPOSITION_SHORT.get(value, str(value))
    if key == "headers":
        return ", ".join(f"{h['name']}: {h['value']}" for h in value) or "(aucun)"
    if value == "all":
        return "toutes"
    return ", ".join(value) if isinstance(value, list) else str(value or "(vide)")


def compare(old: list, new: list, names: dict | None = None) -> list:
    """Différences entre deux listes de règles : [{"id", "kind": added|removed|changed|moved, "text", "changes": [(libellé, avant, après)]}]."""
    before, after = {r["id"]: r for r in old}, {r["id"]: r for r in new}
    out = [{"id": i, "kind": "removed", "text": rulescfg.describe_rule(before[i], names), "changes": []} for i in before if i not in after]
    kept_old, kept_new = [i for i in before if i in after], [i for i in after if i in before]
    moved = _moved(kept_old, kept_new)
    for ident, rule in after.items():
        if ident not in before:
            out.append({"id": ident, "kind": "added", "text": rulescfg.describe_rule(rule, names), "changes": []})
            continue
        was, changes = before[ident], []
        if (was["match"], was["conditions"]) != (rule["match"], rule["conditions"]):
            changes.append(("Conditions", rulescfg.describe_conditions(was, names), rulescfg.describe_conditions(rule, names)))
        for key, label in FIELD_LABELS.items():
            blank = [] if key in ("headers", "redirect", "bcc", "notify", "remove_headers") else False if key in ("observe", "external") else ""
            if was.get(key, blank) != rule.get(key, blank):
                changes.append((label, _shown(key, was.get(key, blank)), _shown(key, rule.get(key, blank))))
        if ident in moved:
            changes.append(("Position", str(list(before).index(ident) + 1), str(list(after).index(ident) + 1)))
        if changes:
            out.append({"id": ident, "kind": "moved" if len(changes) == 1 and ident in moved else "changed", "text": "", "changes": changes})
    return out


def _moved(old: list, new: list) -> set:
    """Règles déplacées : celles qui ne font pas partie de la plus longue suite restée dans le même ordre."""
    rank = {ident: i for i, ident in enumerate(new)}
    best: list = []                                            # best[i] : plus longue suite croissante terminée par old[i]
    for i, ident in enumerate(old):
        size, prev = 1, None
        for j in range(i):
            if rank[old[j]] < rank[ident] and best[j][0] + 1 > size:
                size, prev = best[j][0] + 1, j
        best.append((size, prev))
    keep, at = set(), max(range(len(best)), key=lambda i: best[i][0]) if best else None
    while at is not None:
        keep.add(old[at])
        at = best[at][1]
    return set(old) - keep
