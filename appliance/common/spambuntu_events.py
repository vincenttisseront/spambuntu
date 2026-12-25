"""Journal d'événements des moteurs d'analyse : une ligne JSON par événement, sans contenu de message ni secret.

Chaque moteur écrit dans SON répertoire (/var/log/spambuntu/<moteur>/events.jsonl), avec son propre compte. Les vues
« Menaces » et l'export SIEM relisent tous les moteurs avec `read` (programmes root).

Champs communs : t (secondes), engine, kind ; et, quand ils sont connus : qid (file Postfix), mid (Message-ID sans
chevrons), sender, rcpts (liste), verdict (clean | suspicious | malicious | error), score (0-100), threat (nom court de
la menace), sha256, url (neutralisée : hxxp), ms (durée). Le reste va dans `detail` (petit dictionnaire plat).
"""
from __future__ import annotations

import gzip
import json
import re
import time
from pathlib import Path

ROOT = Path("/var/log/spambuntu")
ENGINE_RE = re.compile(r"[a-z][a-z0-9_-]{1,30}")
FIELDS = ("qid", "mid", "sender", "rcpts", "verdict", "score", "threat", "sha256", "url", "ms", "detail")
VERDICTS = ("clean", "suspicious", "malicious", "error")


def _clean(value, limit: int = 300):
    if isinstance(value, str):
        return re.sub(r"[\x00-\x1f\x7f]+", " ", value)[:limit]
    if isinstance(value, (list, tuple)):
        return [_clean(v, 200) for v in list(value)[:20]]
    if isinstance(value, dict):
        return {str(k)[:40]: _clean(v, 200) for k, v in list(value.items())[:20]}
    return value if isinstance(value, (int, float, bool)) or value is None else str(value)[:limit]


def emit(engine: str, kind: str, root: Path = ROOT, now: float | None = None, **fields) -> None:
    """Ajoute un événement. Ne lève jamais pour une erreur d'écriture : un journal plein ne bloque pas le courrier."""
    unknown = set(fields) - set(FIELDS)
    if not ENGINE_RE.fullmatch(engine) or unknown or fields.get("verdict") not in (None, *VERDICTS):
        raise ValueError(f"événement invalide : {engine} {sorted(unknown)}")
    entry = {"t": round(now or time.time(), 3), "engine": engine, "kind": kind[:40]}
    entry.update({k: _clean(v) for k, v in fields.items() if v not in (None, "", [], {})})
    try:
        path = Path(root) / engine / "events.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass


def read(since: float, until: float | None = None, engines=None, root: Path = ROOT, limit: int = 100000) -> list:
    """Événements de tous les moteurs sur la période, triés par date (fichiers tournés compris)."""
    until, out = until or time.time() + 60, []
    for path in sorted(Path(root).glob("*/events.jsonl*")):
        if engines and path.parent.name not in engines:
            continue
        try:
            if path.stat().st_mtime < since:
                continue
            opener = gzip.open if path.suffix == ".gz" else open
            with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    try:
                        entry = json.loads(line)
                        if isinstance(entry, dict) and since <= float(entry["t"]) <= until:
                            out.append(entry)
                    except (ValueError, KeyError, TypeError):
                        continue
        except OSError:
            continue
    out.sort(key=lambda e: e["t"])
    return out[-limit:]
