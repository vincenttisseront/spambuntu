#!/usr/bin/env python3
"""Service des verdicts du sandbox (`spambuntu-sandboxd-verdict`, compte `spambuntu-sandboxd`).

  * juge les rapports rendus par les workers : score du catalogue, avis de l'IA (qui ne peut qu'ajouter du risque), seuils ;
  * libère ou garde les messages retenus, au verdict ou au terme du délai ;
  * signale les messages déjà livrés dont une pièce se révèle dangereuse ;
  * applique la durée de conservation.

Il ne reçoit rien du réseau. Deux commandes seulement lui sont permises par sudo : le résumé IA, sous le compte
`spambuntu-ai`, et spambuntu-sandbox-hold, qui ne touche qu'aux messages retenus par le sandbox.
"""
from __future__ import annotations

import json
import os
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT), str(ROOT.parent / "common")]             # exécuté avec python3 -I
import spambuntu_events as events  # noqa: E402
import spambuntu_sandbox as sb  # noqa: E402
import spambuntu_sandbox_report as reports  # noqa: E402
import spambuntu_sandbox_store as storage  # noqa: E402

LATE_WINDOW = 7 * 86400                 # un verdict tardif est signalé pour les messages des sept derniers jours
RESUME = 180                            # secondes laissées aux workers pour revenir après un arrêt de la passerelle
RANK = {"clean": 0, "suspicious": 1, "malicious": 2}


def ask_ai(request: dict) -> dict:
    try:
        r = subprocess.run(["sudo", "-n", "-u", "spambuntu-ai", "/usr/local/sbin/spambuntu-sandbox-ai"], input=json.dumps(request, ensure_ascii=False).encode(),
                           capture_output=True, timeout=180, check=False)
        data = json.loads(r.stdout)
        return data if isinstance(data, dict) else {"used": False}
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {"used": False, "reason": "analyse IA indisponible"}


def hold_tool(action: str, qid: str, reason: str = "", analysis: int = 0, extra=()) -> dict:
    extra = ["--reason", reason, "--analysis", str(analysis)] if action == "keep" else list(extra)
    try:
        r = subprocess.run(["sudo", "-n", "/usr/local/sbin/spambuntu-sandbox-hold", action, qid, *extra], capture_output=True, timeout=120, check=False)
        data = json.loads(r.stdout)
        return data if isinstance(data, dict) else {"ok": False}
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {"ok": False, "error": "programme de libération indisponible"}


class Verdicts:
    def __init__(self, store: storage.Store | None = None, config=sb.load_config, ai=ask_ai, hold=hold_tool, emit=events.emit):
        self.store, self.config, self.ai, self.hold_tool, self.emit = store or storage.Store(), config, ai, hold, emit
        self.started = time.time()

    # ------------------------------------------------------------------ rapports

    def judge(self, analysis: dict, cfg: dict) -> dict:
        report, _ = self.store.get_report(analysis["id"])
        score, summary, opinion = reports.score_of(report), reports.explain(report), None
        if cfg["ai_summary"] and any(reports.CATALOG[b["id"]][0] >= 20 for b in report["behaviors"]):      # rien d'observé : rien à résumer
            answer = self.ai({"name": analysis["name"], "kind": analysis["kind"], "score": score, "report": report})
            if answer.get("used"):
                opinion, before = answer, reports.verdict_of(score, cfg["suspicious_at"], cfg["malicious_at"])
                score = min(100, score + max(0, min(30, int(answer.get("points", 0)))))
                if reports.verdict_of(score, cfg["suspicious_at"], cfg["malicious_at"]) != before:
                    summary += " ; aggravé par l'avis de l'IA"
        verdict = reports.verdict_of(score, cfg["suspicious_at"], cfg["malicious_at"])
        self.store.finish(analysis["id"], verdict, score, summary, opinion)
        self.emit("sandbox", "detonation", verdict=verdict, score=score, threat=summary if verdict != "clean" else None, sha256=analysis["sha256"], ms=analysis["duration_ms"],
                  detail={"analysis": analysis["id"], "file": analysis["name"], "type": analysis["kind"], "engine": analysis["engine"], "source": analysis["source"],
                          **({"class": reports.threat_of(report)} if verdict != "clean" else {})})
        return {"verdict": verdict, "score": score}

    def judge_all(self) -> int:
        cfg, rows = self.config(), self.store.reported()
        for row in rows:
            self.judge(row, cfg)
        return len(rows)

    # ------------------------------------------------------------------ messages retenus

    @staticmethod
    def decide(message: dict, cfg: dict, now: float) -> tuple:
        """("release" | "keep" | "", motif, analyse)."""
        done = [a for a in message["analyses"] if a["state"] == "fini"]
        bad = max((a for a in done if RANK[a["verdict"]] >= RANK[cfg["hold_keep"]]), key=lambda a: a["score"], default=None)
        if bad:
            word = "malveillante" if bad["verdict"] == "malicious" else "suspecte"
            return "keep", f"Pièce jointe {word} (sandbox) : {bad['summary']} ({bad['name']})", bad["id"]
        failed = next((a for a in message["analyses"] if a["state"] == "échec"), None)
        if any(a["state"] in storage.ACTIVE for a in message["analyses"]):
            if now < message["deadline"]:
                return "", "", 0
            why = "Analyse du sandbox non terminée dans le délai"
        elif failed:
            why = f"Le sandbox n'a pas pu analyser {failed['name']}" + (f" : {failed['error']}" if failed["error"] else "")
        else:
            return "release", "Rien d'anormal", 0
        return ("keep" if cfg["hold_expired"] == "keep" else "release"), why, 0

    @staticmethod
    def _worst(message: dict) -> str:
        return max((a["verdict"] for a in message["analyses"] if a["verdict"]), key=lambda v: RANK[v], default="error")

    @staticmethod
    def _threat(message: dict, analysis: int) -> str:
        return next((a["summary"] for a in message["analyses"] if a["id"] == analysis), "")

    def _class(self, analysis: int) -> str:
        """Nature de la menace, pour la page Menaces : hameçonnage ou logiciel malveillant."""
        return reports.threat_of(self.store.get_report(analysis)[0])

    def messages(self, now: float | None = None) -> int:
        cfg, now, count = self.config(), now or time.time(), 0
        for m in self.store.messages("retenu"):
            if m["created"] < self.started:                                # le temps où la passerelle était arrêtée ne compte pas dans le délai
                m["deadline"] = max(m["deadline"], self.started + min(RESUME, cfg["hold_minutes"] * 60))
            action, reason, analysis = self.decide(m, cfg, now)
            if not action:
                continue
            result = self.hold_tool(action, m["qid"], reason, analysis)
            if not result.get("ok"):
                if result.get("final"):                                      # décision prise ailleurs : elle l'emporte sur le verdict
                    self.store.close_message(m["id"], "traité", str(result.get("why", ""))[:200].capitalize())
                elif result.get("missing") and now - m["created"] > 120:       # sorti de la quarantaine à la main, ou supprimé
                    self.store.close_message(m["id"], "traité", "Libéré ou supprimé à la main pendant l'analyse")
                    if action == "keep" and analysis:                         # peut-être livré : la page Menaces le sait et alerte
                        self.emit("sandbox", "late_verdict", qid=m["qid"], mid=m["mid"], sender=m["sender"], rcpts=m["rcpts"], verdict=self._worst(m), threat=self._threat(m, analysis),
                                  detail={"analysis": analysis, "by_hand": True, "class": self._class(analysis)})
                elif not result.get("missing"):
                    print(f"{m['qid']} : {action} impossible ({result.get('error', '?')})", file=sys.stderr, flush=True)
                continue                                                   # sinon : Postfix n'a pas fini de le mettre en attente, on réessaie
            if result.get("kept"):                                         # une pièce à retirer est restée dans le message
                action, reason = "keep", " ; ".join(map(str, result.get("reasons", [])))[:300]
            count += 1
            self.store.close_message(m["id"], "gardé" if action == "keep" else "libéré", reason)
            worst = self._worst(m)
            self.emit("sandbox", action, qid=m["qid"], mid=m["mid"], sender=m["sender"], rcpts=m["rcpts"], verdict=worst if action == "keep" or worst != "error" else None,
                      threat=self._threat(m, analysis) or reason if action == "keep" else None, detail={"reason": reason, "waited_s": int(now - m["created"]), **({"analysis": analysis, "class": self._class(analysis)} if analysis else {})})
        return count

    def orphans(self) -> int:
        """Messages encore « en cours d'analyse » dont cette base ne sait rien (perdue, ou restaurée d'une sauvegarde)."""
        cfg = self.config()
        action = "keep" if cfg["hold_expired"] == "keep" else "release"
        known = ",".join(m["qid"] for m in self.store.messages("retenu"))
        result = self.hold_tool("sweep", action, extra=["--older", str(cfg["hold_minutes"] + 15), f"--known={known}"])
        for qid in result.get("done", []):
            self.emit("sandbox", action, qid=qid, verdict="error", threat=result.get("reason") if action == "keep" else None, detail={"reason": result.get("reason", "")})
        return len(result.get("done", []))

    def late(self, now: float | None = None) -> int:
        """« Livrer puis alerter » : messages remis avant que leur pièce soit jugée dangereuse."""
        seen = set()
        for r in self.store.late((now or time.time()) - LATE_WINDOW):
            if r["id"] in seen:
                continue
            seen.add(r["id"])
            self.emit("sandbox", "late_verdict", qid=r["qid"], mid=r["mid"], sender=r["sender"], rcpts=r["rcpts"], verdict=r["verdict"], score=r["score"], threat=r["summary"],
                      sha256=r["sha256"], detail={"analysis": r["analysis"], "file": r["name"], "delivered": True, "class": self._class(r["analysis"])})
            self.store.alerted(r["id"])
        return len(seen)

    # ------------------------------------------------------------------ boucles

    def run(self, stop: threading.Event) -> None:
        def forever(step, pause):
            said = ""
            while not stop.is_set():
                try:
                    step()
                    said = ""
                except (sqlite3.Error, OSError, ValueError, KeyError, TypeError) as exc:      # une panne passagère n'arrête pas les libérations
                    if str(exc) != said:
                        said = str(exc)
                        print(f"{step.__name__} : {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
                stop.wait(pause)

        def upkeep():
            cfg = self.config()
            self.store.purge(cfg["report_days"], cfg["sample_days"])

        def follow():
            self.store.reap()
            self.messages()
            self.late()
        # L'avis de l'IA peut prendre du temps : il ne doit pas retarder la libération des autres messages.
        for step, pause in ((self.judge_all, 1), (upkeep, 3600), (self.orphans, 900)):
            threading.Thread(target=forever, args=(step, pause), daemon=True).start()
        forever(follow, 2)


def main() -> int:
    os.umask(0o007)
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    Verdicts().run(stop)
    return 0


if __name__ == "__main__":
    sys.exit(main())
