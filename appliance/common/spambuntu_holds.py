"""Motifs des messages retenus après coup (sandbox) : un message gardé en quarantaine ne peut plus changer d'en-têtes, son
vrai motif est donc noté à part, dans /var/lib/spambuntu/mail/holds/<identifiant>.json (écrit et lu par root).

`apply` complète une entrée de la quarantaine. L'heure d'arrivée évite de confondre deux messages : Postfix réutilise ses identifiants.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import time
from pathlib import Path

DIRECTORY = Path("/var/lib/spambuntu/mail/holds")
PENDING_SYMBOL = "SPAMBUNTU_SANDBOX_HOLD"
FOLDER = "sandbox"
FOLDER_NAMES = {"analyse": "Analyse en cours", FOLDER: "Retenu par le sandbox"}
_ID = re.compile(r"[0-9A-Za-z]{6,25}")


def write(queue_id: str, arrival: int, reason: str, analysis: int = 0, directory: Path = DIRECTORY) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    for path in directory.glob("*.json"):                       # ménage : un message ne reste pas des mois en quarantaine
        with contextlib.suppress(OSError):
            if path.stat().st_mtime < time.time() - 60 * 86400:
                path.unlink()
    tmp = directory / f".{queue_id}.tmp"
    tmp.write_text(json.dumps({"arrival": arrival, "reason": reason, "analysis": analysis}, ensure_ascii=False), encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, directory / f"{queue_id}.json")


def read(queue_id: str, arrival: int, directory: Path = DIRECTORY) -> dict:
    if not _ID.fullmatch(queue_id):
        return {}
    try:
        note = json.loads((directory / f"{queue_id}.json").read_text(encoding="utf-8"))
        return note if note["arrival"] == arrival else {}
    except (OSError, ValueError, KeyError, TypeError):
        return {}


def apply(entry: dict, directory: Path = DIRECTORY) -> dict:
    """Entrée de liste ou vue détaillée de la quarantaine ({"id", "arrived", "danger", "folder", "folder_name"…}) : motif et dossier réels."""
    if entry.get("folder") in FOLDER_NAMES:
        entry["folder_name"] = FOLDER_NAMES[entry["folder"]]
    if entry.get("folder") != "analyse":
        return entry
    note = read(entry["id"], entry.get("arrived", 0), directory)
    if note:
        others = [d for d in entry.get("danger", []) if "en cours" not in d]
        entry.update(danger=[str(note["reason"])[:300], *others], folder=FOLDER, folder_name=FOLDER_NAMES[FOLDER], sandbox_analysis=note.get("analysis", 0))
    return entry
