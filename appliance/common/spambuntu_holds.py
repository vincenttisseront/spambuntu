"""Messages retenus par le sandbox : dossiers, et analyse à l'origine de la décision.

Le motif et le dossier d'un message gardé sont dans l'index de la quarantaine (spambuntu_quarantine.classify_message). Ici, seulement
le numéro de l'analyse, pour ouvrir son rapport depuis la quarantaine : /var/lib/spambuntu/mail/holds/<identifiant>.json (root).
L'heure d'arrivée évite de confondre deux messages : Postfix réutilise ses identifiants.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import time
from pathlib import Path

DIRECTORY = Path("/var/lib/spambuntu/mail/holds")
SYMBOL = "SPAMBUNTU_SANDBOX_HOLD"
PENDING, KEPT = "analyse", "sandbox"
FOLDER_NAMES = {PENDING: "Analyse en cours", KEPT: "Retenu par le sandbox"}
PENDING_REASON = "Analyse du sandbox en cours"              # motif du symbole SPAMBUNTU_SANDBOX_HOLD : sans objet une fois la décision prise
MOVED_REASON = "Déplacé avant la fin de l'analyse du sandbox"
_ID = re.compile(r"[0-9A-Za-z]{6,25}")


def write(queue_id: str, arrival: int, analysis: int, directory: Path | None = None) -> None:
    directory = Path(directory or DIRECTORY)
    directory.mkdir(parents=True, exist_ok=True)
    for path in directory.glob("*.json"):                       # ménage : un message ne reste pas des mois en quarantaine
        with contextlib.suppress(OSError):
            if path.stat().st_mtime < time.time() - 60 * 86400:
                path.unlink()
    tmp = directory / f".{queue_id}.tmp"
    tmp.write_text(json.dumps({"arrival": arrival, "analysis": analysis}), encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, directory / f"{queue_id}.json")


def analysis_of(queue_id: str, arrival: int, directory: Path | None = None) -> int:
    """Numéro de l'analyse du sandbox qui a fait garder ce message ; 0 s'il n'y en a pas."""
    if not _ID.fullmatch(queue_id):
        return 0
    try:
        note = json.loads((Path(directory or DIRECTORY) / f"{queue_id}.json").read_text(encoding="utf-8"))
        return int(note["analysis"]) if note["arrival"] == arrival else 0
    except (OSError, ValueError, KeyError, TypeError):
        return 0
