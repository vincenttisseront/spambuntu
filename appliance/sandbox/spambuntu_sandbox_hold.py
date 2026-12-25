#!/usr/bin/env python3
"""Libère ou garde un message retenu par le sandbox (root ; appelé par le service des verdicts, sudoers/spambuntu-sandbox).

  spambuntu-sandbox-hold release IDENTIFIANT
  spambuntu-sandbox-hold keep IDENTIFIANT --reason TEXTE [--analysis N]
  spambuntu-sandbox-hold sweep release|keep --older MINUTES [--known ID,ID…]     messages que plus aucune analyse ne suit

N'agit que sur un message réellement en quarantaine ET retenu par le sandbox (symbole SPAMBUNTU_SANDBOX_HOLD dans l'en-tête
ajouté par Rspamd) et encore dans le dossier « Analyse en cours » : ce programme ne peut pas servir à libérer un message bloqué pour
une autre raison, ni revenir sur la décision d'un administrateur. « keep » le range avec son vrai motif. Sortie : JSON.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "mail"), str(ROOT / "common")]           # exécuté avec python3 -I
import spambuntu_holds as holds  # noqa: E402
import spambuntu_quarantine as quarantine  # noqa: E402

SYMBOL = "SPAMBUNTU_SANDBOX_HOLD"


# La politique retire une pièce que la réécriture n'a pas retrouvée : le message ne doit pas partir avec elle.
UNSTRIPPED = re.compile(r"SPAMBUNTU_REWRITE_ERROR\([^)]*\)\[[^\]]*introuvable")
UNSTRIPPED_REASON = "Une pièce à retirer n'a pas pu l'être"
LOST_REASON = "Analyse du sandbox interrompue : pièce jointe non vérifiée"


class NotHeld(Exception):
    """« absent » : pas (ou plus) en quarantaine. Tout autre motif est définitif : le message n'est plus du ressort du sandbox."""


def held_by_us(queue_id: str, run, index) -> dict:
    try:
        item = quarantine.lookup(queue_id, run, index)
    except quarantine.QuarantineError:
        raise NotHeld("absent") from None
    head = run(["postcat", "-qh", queue_id])
    result = quarantine.headers_of(head.stdout[:quarantine.HEADER_BYTES]).get("x-spamd-result", "") if head.returncode == 0 else ""
    if SYMBOL not in quarantine.symbols_of(result, 300):
        raise NotHeld("autre motif")
    if item["folder"] != holds.PENDING:
        raise NotHeld("déjà classé par un administrateur")
    return {**item, "unstripped": bool(UNSTRIPPED.search(result))}


def act(action: str, queue_id: str, reason: str = "", analysis: int = 0, *, index, run=quarantine._run, directory: Path | None = None,
        log: Path = quarantine.LOG_FILE) -> dict:
    if not quarantine.QUEUE_ID_RE.fullmatch(queue_id):
        return {"ok": False, "error": "Identifiant invalide"}
    try:
        item = held_by_us(queue_id, run, index)
        if action == "keep" or item["unstripped"]:
            reason = re.sub(r"[\x00-\x1f\x7f]+", " ", reason).strip()[:200] or "Pièce jointe dangereuse"
            reasons = [*([reason] if action == "keep" else []), *([UNSTRIPPED_REASON] if item["unstripped"] else [])]
            quarantine.classify_message(queue_id, folder=holds.KEPT, access="admin", reasons=reasons, actor="sandbox", index=index, run=run, log_file=log)
            if analysis:
                holds.write(queue_id, item["arrived"], analysis, directory)
            return {"ok": True, **({"kept": True, "reasons": reasons} if item["unstripped"] else {})}
        quarantine.act("release", queue_id, "sandbox", run, log, index=index, confirm_danger=True, only_folder=holds.PENDING)
    except NotHeld as exc:
        return {"ok": False, "missing": str(exc) == "absent", "final": str(exc) != "absent", "why": str(exc), "error": f"Message non libérable ({exc})"}
    except quarantine.QuarantineError as exc:
        return {"ok": False, "error": str(exc)}
    return {"ok": True}


def sweep(action: str, known, older: int, *, index, run=quarantine._run, now: float | None = None, **kw) -> dict:
    """Messages « Analyse en cours » que la file du sandbox ne connaît plus (base perdue ou restaurée) : sans ce passage, ils y resteraient
    pour toujours, sans que personne ne soit prévenu. Traités comme au terme du délai, selon le réglage de l'administrateur."""
    limit, done = (now or time.time()) - older * 60, []
    for item in quarantine.listing(run, None, index):
        if item["folder"] == holds.PENDING and item["id"] not in known and item["arrived"] < limit:
            if act(action, item["id"], LOST_REASON, index=index, run=run, **kw)["ok"]:
                done.append(item["id"])
    return {"ok": True, "done": done, "reason": LOST_REASON}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-sandbox-hold", description=__doc__.split("\n\n")[0])
    ap.add_argument("action", choices=["release", "keep", "sweep"])
    ap.add_argument("target", help="identifiant du message ; pour « sweep » : release ou keep")
    ap.add_argument("--reason", default="")
    ap.add_argument("--analysis", type=int, default=0)
    ap.add_argument("--known", default="")
    ap.add_argument("--older", type=int, default=120)
    args = ap.parse_args(argv)
    if args.action != "sweep":
        result = act(args.action, args.target, args.reason, args.analysis, index=quarantine.open_index())
    elif args.target in ("release", "keep") and 5 <= args.older <= 1440:
        result = sweep(args.target, set(args.known.split(",")), args.older, index=quarantine.open_index())
    else:
        ap.error("sweep : release ou keep, et une durée de 5 à 1440 minutes")
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
