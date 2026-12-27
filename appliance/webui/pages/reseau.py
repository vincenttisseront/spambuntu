"""Réseau de cette machine : état réel, réglage par carte, essai avec retour automatique. Console de la passerelle et du nœud Boîtes, chacune pour sa machine.

Rien n'est décidé ici : spambuntu-reseau (admin/spambuntu_reseau.py, root) vérifie le ticket du compte et la demande, dit ce qui dépend de l'adresse, tient le
délai et inscrit chaque étape au journal d'audit."""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

from flask import abort, g, jsonify, redirect, render_template, request, url_for

from kit import form_bool, form_lines, form_text

PROGRAM, READ, WRITE = "spambuntu-reseau", "system.read", "system.write"
MARK = "/run/spambuntu-reseau.json"
DELAY = 300                                              # comme dans admin/spambuntu_reseau.py ; un test les compare
RECENT = 14 * 86400                                      # ce qu'il reste à faire après un changement reste affiché deux semaines


def register(app, kit):
    kit.nav("Configuration", "network", "Réseau", "network", "network_page", order=12, permission=READ)
    app.config.setdefault("NETWORK_MARK", MARK)

    def mark() -> dict | None:
        """Essai en cours, d'après le fichier que root tient à jour : le bandeau est sur toutes les pages, sans lancer de programme."""
        try:
            data = json.loads(Path(app.config["NETWORK_MARK"]).read_text(encoding="utf-8"))
            return {"state": str(data["state"]), "interface": str(data["interface"]), "remaining": max(0, int(data["start"] + DELAY - time.monotonic()))}
        except (OSError, ValueError, KeyError, TypeError):
            return None

    @app.context_processor
    def trial():
        return {"network_trial": lambda: mark() if kit.can(WRITE) else None}

    def run(command: str, payload: dict) -> dict:
        g.audited = True                                 # inscrit par le programme root
        return kit.tool(PROGRAM, [command], 90, stdin=json.dumps({**payload, "ticket": kit.account()["ticket"], "ip": request.remote_addr or ""}))

    def state() -> dict:
        found = kit.tool(PROGRAM, ["state"], 60)
        return {"interfaces": [], "others": [], "routes": [], "dns": {"servers": [], "search": []}, "files": [], "raw": "", "trial": None, "last": None, "obstacle": "", **found}

    def current_host() -> str:
        return re.sub(r":\d+$", "", request.host).strip("[]")

    @app.get("/reseau")
    @kit.require(READ)
    def network_page():
        data = state()
        last = data["last"]
        recent = last if last and time.time() - last.get("at", 0) < RECENT else None
        return kit.no_store(render_template("reseau.html", active="network", data=data, last=recent, host=current_host()))

    @app.get("/api/reseau")
    @kit.require(READ)
    def network_status():
        found = mark()
        return jsonify(trial=found is not None, **(found or {}))

    def form(name: str, typed=None, error=None, plan=None, status: int = 200):
        data = state()
        card = next((c for c in data["interfaces"] if c["name"] == name), None)
        if card is None:
            abort(404)
        if data["trial"] or data["obstacle"] or not card.get("model") or card.get("member"):
            return redirect(url_for("network_page"))
        return kit.no_store(render_template("reseau_carte.html", active="network", card=card, data=data, v=typed or card["model"], error=error, plan=plan, host=current_host()), status)

    @app.get("/reseau/<name>")
    @kit.require(WRITE)
    def network_card(name):
        return form(name)

    @app.post("/reseau/<name>")
    @kit.require(WRITE)
    def network_save(name):
        sent = request.form
        typed = {f"ipv{n}": {"mode": sent.get(f"mode{n}", ""), **{k: form_text(sent, f"{k}{n}")[:100] for k in ("address", "prefix", "gateway")}} for n in (4, 6)}
        typed["dns"] = {"servers": form_lines(sent, "servers")[:50], "search": form_lines(sent, "search")[:50]}
        wanted = {"interface": name, **typed}
        plan = run("check", wanted)
        if not plan.get("ok"):
            return form(name, typed, plan.get("error") or "Le réglage n'a pas pu être contrôlé.", status=422)
        if plan["same"]:
            kit.flash("info", "Ce sont déjà les réglages en place : rien n'a changé.")
            return redirect(url_for("network_page"))
        # L'accord porte sur ce que la page a montré : l'empreinte change si la saisie ou les fichiers de la machine ont changé depuis.
        agreed = form_bool(sent, "confirm") and sent.get("mark") == plan["mark"] and (not plan["lost"] or form_bool(sent, "replace"))
        if not agreed:
            return form(name, typed, plan=plan)
        result = run("try", {**wanted, "mark": plan["mark"], "replace": form_bool(sent, "replace")})
        if not result.get("ok"):
            return form(name, typed, result.get("error") or "L'essai n'a pas pu commencer.", status=422)
        return redirect(url_for("network_page"))

    @app.post("/reseau/essai/<action>")
    @kit.require(WRITE)
    def network_decide(action):
        if action not in ("garder", "revenir"):
            abort(404)
        result = run("confirm" if action == "garder" else "abandon", {"id": form_text(request.form, "id")[:16]})
        if not result.get("ok"):
            kit.flash("error", result.get("error") or "Le programme du réseau ne répond pas : sans confirmation, l'ancien réglage reviendra à la fin du délai.")
        elif action == "garder":
            kit.flash("success", "Réglage gardé. Il survivra au redémarrage de la machine.")
        else:
            kit.flash("info", "L'ancien réglage revient dans quelques secondes. Si l'adresse change, reconnectez-vous à la précédente.")
        return redirect(url_for("network_page"))
