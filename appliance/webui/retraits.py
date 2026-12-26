"""Menaces, onglet « Retraits » : messages livrés que l'administrateur, ou un verdict tardif, fait retirer des boîtes d'un nœud Boîtes appairé.

Tout passe par le programme root spambuntu-recall, qui retrouve le message dans son registre et s'inscrit lui-même au journal d'audit."""
from __future__ import annotations

import json

from flask import g, redirect, request, url_for

from kit import config, form_bool, form_text

TOOL = "spambuntu-recall"
LEVELS = {"asked": "warn", "searching": "warn", "restoring": "warn", "done": "ok", "restored": "off", "refused": "error", "gone": "error"}


def recalls(kit) -> dict:
    """{"paired", "recalls"} ; vide si aucun nœud n'est appairé ou si le programme ne répond pas (la page doit s'afficher quand même)."""
    data = kit.tool(TOOL, ["list"])
    items = data.get("recalls") if data.get("ok") and isinstance(data.get("recalls"), list) else []
    return {"paired": bool(data.get("paired")), "recalls": [{**r, "level": LEVELS.get(r.get("state"), "warn")} for r in items], "error": None if data.get("ok") else data.get("error")}


def of_message(found: dict, qid: str, mid: str) -> list:
    return [r for r in found["recalls"] if qid and r.get("qid") == qid and (r.get("mid") or "") == " ".join((mid or "").split())[:200]]


def register(app, kit, show) -> None:
    def run(command: str, payload: dict, back: str):
        g.audited = True                        # inscrit par le programme root ; un refus est signalé ici
        result = kit.tool(TOOL, [command], 120, stdin=json.dumps({**payload, "actor": kit.actor(), "ip": request.remote_addr or ""}))
        if not result.get("ok"):
            kit.audit("console.action", action=f"recall {command}", refused=str(result.get("error") or "échec")[:200])
        kit.flash("success" if result.get("ok") else "error", str(result.get("message") or result.get("error") or "Échec"))
        return redirect(back)

    @app.get("/menaces/retraits")
    @kit.require("dashboard.read")
    def threat_recalls():
        found = recalls(kit)
        return show("menaces_retraits.html", "recalls", **found, cfg=kit.load("recall"), state=kit.state("recall"))

    @app.post("/menaces/retraits")
    @kit.require("quarantine.act")
    def threat_recall():
        if request.form.get("confirm") != "on":
            kit.flash("error", "Cochez la case de confirmation pour retirer le message")
            return redirect(url_for("threat_alerts"))
        ts = form_text(request.form, "ts")
        payload = {"qid": form_text(request.form, "qid")[:25], "ts": int(ts) if ts.isascii() and ts.isdigit() and len(ts) < 12 else 0, "sender": (request.form.get("sender") or "")[:400],
                   "mid": (request.form.get("mid") or "")[:1000], "reason": form_text(request.form, "reason")[:200]}
        return run("request", payload, url_for("threat_recalls"))

    @app.post("/menaces/retraits/<ident>/remettre")
    @kit.require("quarantine.act")
    def threat_recall_restore(ident):
        if request.form.get("confirm") != "on":
            kit.flash("error", "Cochez la case de confirmation pour remettre le message")
            return redirect(url_for("threat_recalls"))
        return run("restore", {"id": ident[:40]}, url_for("threat_recalls"))

    @app.post("/menaces/retraits/reglages")
    @kit.require("config.write")
    def threat_recall_settings():
        try:
            kit.submit("recall", {"auto": form_bool(request.form, "auto")})
        except config.ConfigError as exc:
            kit.flash("error", str(exc))
        return redirect(url_for("threat_recalls"))
