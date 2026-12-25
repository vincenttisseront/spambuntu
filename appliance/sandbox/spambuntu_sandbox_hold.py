#!/usr/bin/env python3
"""Libère ou garde un message retenu par le sandbox (root ; appelé par le service des verdicts, sudoers/spambuntu-sandbox).

  spambuntu-sandbox-hold release IDENTIFIANT
  spambuntu-sandbox-hold keep IDENTIFIANT --reason TEXTE [--analysis N]

N'agit que sur un message réellement en quarantaine ET retenu par le sandbox (symbole SPAMBUNTU_SANDBOX_HOLD dans l'en-tête
ajouté par Rspamd) : ce programme ne peut pas servir à libérer un message bloqué pour une autre raison. « keep » note le vrai
motif, que les vues de la quarantaine affichent (common/spambuntu_holds.py). Sortie : JSON.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "mail"), str(ROOT / "common")]           # exécuté avec python3 -I
import spambuntu_holds as holds  # noqa: E402
import spambuntu_quarantine as quarantine  # noqa: E402

SYMBOL = "SPAMBUNTU_SANDBOX_HOLD"


class NotHeld(Exception):
    pass


def held_by_us(queue_id: str, run) -> dict:
    item = next((d for d in quarantine.held(run) if d["queue_id"] == queue_id), None)
    if item is None:
        raise NotHeld("absent")
    head = run(["postcat", "-qh", queue_id])
    result = quarantine.headers_of(head.stdout[:quarantine.HEADER_BYTES]).get("x-spamd-result", "") if head.returncode == 0 else ""
    if SYMBOL not in quarantine.symbols_of(result, 300):
        raise NotHeld("autre motif")
    return item


def act(action: str, queue_id: str, reason: str = "", analysis: int = 0, run=quarantine._run, directory: Path = holds.DIRECTORY, log=quarantine.LOG_FILE) -> dict:
    if not quarantine.QUEUE_ID_RE.fullmatch(queue_id):
        return {"ok": False, "error": "Identifiant invalide"}
    try:
        item = held_by_us(queue_id, run)
    except NotHeld as exc:
        return {"ok": False, "missing": str(exc) == "absent", "error": f"Message non libérable ({exc})"}
    except quarantine.QuarantineError as exc:
        return {"ok": False, "error": str(exc)}
    if action == "keep":
        reason = re.sub(r"[\x00-\x1f\x7f]+", " ", reason).strip()[:300] or "Pièce jointe dangereuse"
        holds.write(queue_id, int(item.get("arrival_time", 0)), reason, analysis, directory)
        quarantine.audit("sandbox", "garde", queue_id, True, log)
        return {"ok": True}
    ok = run(["postsuper", "-H", queue_id]).returncode == 0 and run(["postqueue", "-i", queue_id]).returncode == 0
    quarantine.audit("sandbox", "release", queue_id, ok, log)
    return {"ok": ok} if ok else {"ok": False, "error": "Postfix a refusé la libération"}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-sandbox-hold", description=__doc__.split("\n\n")[0])
    ap.add_argument("action", choices=["release", "keep"])
    ap.add_argument("queue_id")
    ap.add_argument("--reason", default="")
    ap.add_argument("--analysis", type=int, default=0)
    args = ap.parse_args(argv)
    result = act(args.action, args.queue_id, args.reason, args.analysis)
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
