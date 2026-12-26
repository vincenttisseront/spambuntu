"""Passerelle de secours : appairage de deux passerelles, état du relais, enregistrements MX à publier, derniers messages vus par la seconde.

Tout passe par le programme root spambuntu-secours, qui revalide la demande et l'inscrit lui-même au journal d'audit."""
from __future__ import annotations

import json
import re

from flask import abort, g, redirect, render_template, request, url_for

import spambuntu_secours as secours
from kit import form_bool, form_text

ACTIONS = {"adresse": "readdress", "conservation": "options", "rompre": "revoke", "quitter": "leave"}
CATEGORIES = {"delivered": "Livré", "tagged": "Marqué", "quarantined": "Retenu", "rejected": "Rejeté", "deferred": "Différé"}


def register(app, kit):
    kit.nav("Configuration", "secours", "Passerelle de secours", "shield-check", "secours_page", order=16)

    @app.context_processor
    def backup():
        """Bandeau de toutes les pages d'une passerelle de secours."""
        def backup_of() -> str:
            info = secours.link_info()
            return info["peer"] if info["role"] == "secours" and kit.can("config.read") else ""
        return {"backup_of": backup_of}

    def run(command: str, payload: dict) -> dict:
        g.audited = True                        # inscrit par le programme root ; un refus est signalé ici
        result = kit.tool("spambuntu-secours", [command], 300, stdin=json.dumps({**payload, "actor": kit.actor(), "ip": request.remote_addr or ""}))
        if not result.get("ok"):
            kit.audit("console.action", action=f"secours {command}", refused=str(result.get("error") or "échec")[:200])
        return result

    def page(code=None, error=None, typed=None, dns=None, choice="", status=200):
        result = kit.tool("spambuntu-secours", ["list"])
        host = request.host.split("]")[0] + "]" if request.host.startswith("[") else re.sub(r":\d+$", "", request.host)
        return kit.no_store(render_template("secours.html", active="secours", data=result, code=code, gateway=host, error=error, typed=typed or {}, dns=dns, choice=choice,
                                            units=secours.UNITS, port=secours.PORT), status)

    @app.get("/secours")
    @kit.require("config.read")
    def secours_page():
        return page()

    @app.post("/secours/code")
    @kit.require("config.write")
    def secours_code():
        typed = {"address": form_text(request.form, "address"), "keep_days": form_text(request.form, "keep_days", "14")}
        result = run("code", typed)
        if not result.get("ok"):
            return page(error=f"Code non généré : {result.get('error', 'échec')}", typed=typed, choice="principal", status=422)
        return page(code=result)                # affiché une seule fois : seule son empreinte est conservée

    @app.post("/secours/rejoindre")
    @kit.require("config.write")
    def secours_join():
        typed = {"gateway": form_text(request.form, "gateway")[:253], "code": form_text(request.form, "code")[:200]}
        if request.form.get("confirm") != "on":
            return page(error="Confirmez que les réglages de cette passerelle seront remplacés", typed=typed, choice="secours", status=422)
        result = run("join", typed)
        if not result.get("ok"):
            return page(error=str(result.get("error") or "Échec"), typed={**typed, "code": ""}, choice="secours", status=422)
        kit.flash("success", result["message"])
        return redirect(url_for("secours_page"))

    @app.post("/secours/dns")
    @kit.require("config.read")
    def secours_dns():
        g.audited = True                        # simple lecture du DNS
        return page(dns=kit.tool("spambuntu-secours", ["dns"], 90))

    @app.get("/secours/messages")
    @kit.require("quarantine.read")
    def secours_messages():
        data = kit.tool("spambuntu-secours", ["messages"])
        state = kit.tool("spambuntu-secours", ["list"])
        return kit.no_store(render_template("secours_messages.html", active="secours", data=data, state=state, categories=CATEGORIES))

    @app.post("/secours/<action>")
    @kit.require("config.write")
    def secours_action(action):
        if action not in ACTIONS:
            abort(404)
        form = request.form
        if action != "conservation" and form.get("confirm") != "on":
            kit.flash("error", "Cochez la case de confirmation")
            return redirect(url_for("secours_page"))
        payload = {"adresse": {"address": form_text(form, "address")}, "conservation": {"keep_days": form_text(form, "keep_days")}, "rompre": {},
                   "quitter": {"keep": form.get("after") == "keep", "force": form_bool(form, "force")}}[action]
        result = run(ACTIONS[action], payload)
        kit.flash("success" if result.get("ok") else "error", str(result.get("message") or result.get("error") or "Échec"))
        return redirect(url_for("secours_page"))
