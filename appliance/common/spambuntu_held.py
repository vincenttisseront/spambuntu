"""Messages retenus par un administrateur depuis la page Supervision.

Ils sont dans la file « hold » de Postfix, comme la quarantaine, mais n'en font pas partie : tout programme qui lit cette file
pour montrer la quarantaine doit les ignorer, sinon un message légitime en attente apparaîtrait à son destinataire.
"""
from __future__ import annotations

import json
from pathlib import Path

PATH = Path("/var/lib/spambuntu/health/held.json")


def ids(path: Path | None = None) -> set:
    try:
        data = json.loads(Path(path or PATH).read_text(encoding="utf-8"))
        return {q for q in data if isinstance(q, str)} if isinstance(data, list) else set()
    except (OSError, ValueError):
        return set()
