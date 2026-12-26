"""Nœuds Boîtes : appairage en une étape, domaines accordés, état annoncé par chaque nœud.

Tout passe par le programme root spambuntu-nodes, qui revalide la demande et l'inscrit lui-même au journal d'audit."""
from __future__ import annotations

import json
import re

from flask import abort, g, redirect, render_template, request, url_for

import spambuntu_nodes as nodes
from kit import form_lines, form_text

ACTIONS = {"accorder": "approve", "adresse": "readdress", "rompre": "revoke"}


def register(app, kit):
    kit.nav("Configuration", "nodes", "Nœuds Boîtes", "server", "nodes_page", order=15)

    def run(command: str, payload: dict) -> dict:
        g.audited = True                        # inscrit par le programme root ; un refus est signalé ici
        result = kit.tool("spambuntu-nodes", [command], 240, stdin=json.dumps({**payload, "actor": kit.actor(), "ip": request.remote_addr or ""}))
        if not result.get("ok"):
            kit.audit("console.action", action=f"nodes {command}", refused=str(result.get("error") or "échec")[:200])
        return result

    def page(code=None, error=None, typed=None, status=200):
        result = kit.tool("spambuntu-nodes", ["list"])
        host = request.host.split("]")[0] + "]" if request.host.startswith("[") else re.sub(r":\d+$", "", request.host)
        return kit.no_store(render_template("noeuds.html", active="nodes", data=result, code=code, gateway=host, error=error, typed=typed or {}, units=nodes.UNITS,
                                            certificates=nodes.CERTIFICATES, internal=nodes.INTERNAL, port=nodes.PORT), status)

    @app.get("/noeuds")
    @kit.require("config.read")
    def nodes_page():
        return page()

    @app.post("/noeuds/code")
    @kit.require("config.write")
    def nodes_pair():
        typed = {"domains": form_lines(request.form, "domains"), "address": form_text(request.form, "address")}
        result = run("pair", typed)
        if not result.get("ok"):
            return page(error=f"Code non généré : {result.get('error', 'échec')}", typed=typed, status=422)
        return page(code=result)                # affiché une seule fois : seule son empreinte est conservée

    @app.post("/noeuds/<ident>/<action>")
    @kit.require("config.write")
    def nodes_action(ident, action):
        if action not in ACTIONS or not nodes.ID_RE.fullmatch(ident):
            abort(404)
        if action != "accorder" and request.form.get("confirm") != "on":
            kit.flash("error", "Cochez la case de confirmation")
            return redirect(url_for("nodes_page"))
        payload = {"id": ident, "domains": request.form.getlist("domains"), "address": form_text(request.form, "address")}
        result = run(ACTIONS[action], payload)
        kit.flash("success" if result.get("ok") else "error", str(result.get("message") or result.get("error") or "Échec"))
        return redirect(url_for("nodes_page"))
