"""Exercices d'hameçonnage pour les utilisateurs de l'organisation. La page ne fait que transmettre des choix : modèles, destinataires permis et liens sont fixés et contrôlés
par le programme root (awareness/spambuntu_awareness.py), avec le ticket du compte connecté."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from flask import abort, g, redirect, render_template, request, url_for

from kit import form_bool, form_lines, form_text

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "awareness"))
import spambuntu_awareness_models as models  # noqa: E402

RIGHT = "awareness.manage"
PROGRAM = "spambuntu-awareness"
STATES = {"open": ("ok", "En cours"), "done": ("off", "Terminée"), "stopped": ("warn", "Arrêtée")}


def register(app, kit):
    kit.nav("Menaces", "awareness", "Sensibilisation", "mail-warning", "awareness_page", order=40, permission=RIGHT)

    def call(command: str, **payload) -> dict:
        return kit.tool(PROGRAM, [command], 120, stdin=json.dumps({"ticket": kit.account()["ticket"], "ip": request.remote_addr or "", **payload}))

    def page(typed=None, error=None, status=200):
        data = call("list")
        return kit.no_store(render_template("sensibilisation.html", active="awareness", data=data, typed=typed or {}, error=error, models=models.MODELS, states=STATES,
                                            domain_choices=[(d, d) for d in data.get("domains", [])]), status)

    @app.get("/sensibilisation")
    @kit.require(RIGHT)
    def awareness_page():
        return page()

    @app.post("/sensibilisation")
    @kit.require(RIGHT)
    def awareness_create():
        typed = {k: form_text(request.form, k)[:300] for k in ("name", "model", "domain", "scope", "start", "spread", "days", "reason")}
        typed.update({k: form_lines(request.form, k) for k in ("addresses", "exclude")}, names=form_bool(request.form, "names"), informed=form_bool(request.form, "informed"))
        result = call("create", **typed)
        if not result.get("ok"):
            return page(typed, result.get("error") or "Campagne impossible", 422)
        g.audited = True                                        # inscrit par le programme root, avant la création
        kit.flash("success", f"Campagne créée : {result['people']} personnes. Les envois commencent dans les cinq minutes qui suivent l'heure choisie.")
        return redirect(url_for("awareness_page"))

    @app.post("/sensibilisation/<ident>/<action>")
    @kit.require(RIGHT)
    def awareness_action(ident, action):
        command = {"arreter": "stop", "supprimer": "delete"}.get(action)
        if command is None or not re.fullmatch(r"[0-9a-f]{16}", ident):
            abort(404)
        if command == "delete" and not form_bool(request.form, "confirm"):
            kit.flash("error", "Cochez la case de confirmation")
            return redirect(url_for("awareness_page"))
        result = call(command, id=ident)
        g.audited = bool(result.get("ok"))
        kit.flash("success" if result.get("ok") else "error", {"stop": "Campagne arrêtée : plus aucun message ne part.", "delete": "Campagne et résultats supprimés."}[command]
                  if result.get("ok") else str(result.get("error") or "Échec"))
        return redirect(url_for("awareness_page"))
