"""Nœuds : vue d'ensemble des machines (cette passerelle, nœuds Boîtes, workers du sandbox), ajout avec un code, page d'un nœud Boîtes.

Appairage, domaines et rupture passent par le programme root spambuntu-nodes ; sauvegarde, mise à jour et console locale sont des ordres signés
envoyés au nœud (boites_noeud.Remote). Les deux s'inscrivent eux-mêmes au journal d'audit. Ce qu'un nœud annonce est relu et borné par root ; un
nœud muet n'empêche jamais d'afficher ces pages, qui reposent sur ce que la passerelle sait déjà."""
from __future__ import annotations

import json
import re
import socket
import time

from flask import abort, g, jsonify, redirect, render_template, request, url_for

import boites_noeud as noeud
import spambuntu_nodes as nodes
import spambuntu_sandbox_store as workers
import spambuntu_update as upd
from kit import form_bool, form_lines, form_text

ACTIONS = {"accorder": "approve", "adresse": "readdress", "rompre": "revoke"}
UPDATES = {"current": ("ok", "À jour"), "pending": ("warn", "À mettre à jour"), "updating": ("warn", "Mise à jour en cours"), "failed": ("error", "Échec de la mise à jour")}
ROLES = {"boites": nodes.CODE_TTL, "sandbox": workers.PAIRING_TTL}              # durée d'un code : l'heure de sa création s'en déduit
UNKNOWN = {"state": "", "version": "", "message": "", "at": 0, "follow": False}


def update_of(row: dict) -> dict:
    return {**UNKNOWN, **(row.get("update") if isinstance(row.get("update"), dict) else {})}


def box_state(n: dict) -> tuple:
    if not n["online"]:
        return ("error", "Ne répond pas") if n["last_seen"] else ("warn", "Première annonce attendue")
    if n["problems"]:
        return ("error" if any(p["severity"] == "critical" for p in n["problems"]) else "warn"), f"{len(n['problems'])} problème{'s' if len(n['problems']) > 1 else ''}"
    if n["waiting"]:
        return "warn", f"{len(n['waiting'])} domaine{'s' if len(n['waiting']) > 1 else ''} à accorder"
    return "ok", "En ordre"


def worker_state(w: dict) -> tuple:
    if not w.get("online"):
        return ("error", "Ne répond pas") if w.get("last_seen") else ("warn", "Première connexion attendue")
    if not (w.get("info") or {}).get("engine"):
        return "error", "Ne peut pas analyser"
    return "ok", "Analyse en cours" if w.get("busy") else "Disponible"


def register(app, kit):
    kit.nav("", "nodes", "Nœuds", "server", "nodes_page", order=10)

    def run(command: str, payload: dict) -> dict:
        g.audited = True                        # inscrit par le programme root ; un refus est signalé ici
        result = kit.tool("spambuntu-nodes", [command], 240, stdin=json.dumps({**payload, "actor": kit.actor(), "ip": request.remote_addr or ""}))
        if not result.get("ok"):
            kit.audit("console.action", action=f"nodes {command}", refused=str(result.get("error") or "échec")[:200])
        return result

    def listed() -> dict:
        return kit.tool("spambuntu-nodes", ["list"])

    def host() -> str:
        """Adresse par laquelle l'administrateur joint cette console, sans le port : la meilleure proposition pour le nœud."""
        return request.host.split("]")[0] + "]" if request.host.startswith("[") else re.sub(r":\d+$", "", request.host)

    def find(ident: str) -> tuple:
        """(réponse de root, nœud). 404 s'il n'est plus appairé."""
        if not nodes.ID_RE.fullmatch(ident):
            abort(404)
        data = listed()
        node = next((n for n in data.get("nodes") or [] if n["id"] == ident), None)
        if node is None and data.get("ok"):
            abort(404)
        return data, node

    # ------------------------------------------------------------------ vue d'ensemble

    @app.get("/noeuds")
    @kit.require("config.read")
    def nodes_page():
        boxes, sandbox = listed(), kit.tool("spambuntu-sandboxctl", ["workers"], 20)
        check = upd.read_check(kit.update_conf())
        rows = [{"name": socket.gethostname(), "role": "Passerelle", "address": host(), "version": upd.version_label(kit.version), "level": "ok", "state": "En service", "seen": 0,
                 "update": ("warn", "Nouvelle version disponible") if check["update_available"] else ("ok", "À jour") if check.get("checked_at") else ("off", "Pas encore recherchée"),
                 "href": url_for("update_page") if kit.can("system.read") else "", "action": "Mises à jour"}]
        for n in boxes.get("nodes") or []:
            level, state = box_state(n)
            rows.append({"name": n["name"], "role": "Boîtes", "address": n["address"], "version": upd.version_label(n["version"]), "level": level, "state": state, "seen": n["last_seen"],
                         "update": UPDATES.get(update_of(n)["state"], ("off", "Inconnue")), "href": url_for("nodes_detail", ident=n["id"]), "action": "Gérer"})
        for w in sandbox.get("workers") or []:
            if w.get("revoked"):
                continue
            level, state = worker_state(w)
            rows.append({"name": str(w.get("name") or "worker")[:60], "role": "Sandbox", "address": str(w.get("address") or "")[:60], "version": upd.version_label(str(w.get("version") or "")[:60]),
                         "level": level, "state": state, "seen": w.get("last_seen"), "update": UPDATES.get(w.get("update"), ("off", "Inconnue")),
                         "href": url_for("sandbox_workers"), "action": "Gérer"})
        errors = [f"{label} : {data.get('error') or 'ne répond pas'}" for label, data in (("Nœuds Boîtes", boxes), ("Workers du sandbox", sandbox)) if not data.get("ok")]
        return kit.no_store(render_template("noeuds.html", active="nodes", rows=rows, errors=errors, notice=boxes.get("error") if boxes.get("ok") else "", now=time.time()))

    # ------------------------------------------------------------------ ajouter un nœud

    def add_page(role="", code=None, error=None, typed=None, status=200):
        data = listed() if role == "boites" else kit.tool("spambuntu-sandboxctl", ["workers"], 20) if role == "sandbox" else {"ok": True}
        grant = data.get("grant") if role == "boites" else data.get("pairing")
        cfg = kit.load("sandbox") if role == "sandbox" else {}
        return kit.no_store(render_template("noeuds_ajouter.html", active="nodes", role=role, code=code, since=code["expires"] - ROLES[role] if code else 0, gateway=host(), error=error or ("" if data.get("ok") else data.get("error") or "Le programme des nœuds ne répond pas."),
                                            typed=typed or {}, grant=grant if grant and grant.get("valid", True) else None, port=nodes.PORT,
                                            closed=role == "sandbox" and (not cfg["detonation"] or cfg["mode"] == "off")), status)

    @app.get("/noeuds/ajouter")
    @kit.require("config.read")
    def nodes_add():
        role = request.args.get("role", "")
        return add_page(role if role in ROLES else "")

    @app.post("/noeuds/code")
    @kit.require("config.write")
    def nodes_pair():
        if request.form.get("role") == "sandbox":
            result = kit.tool("spambuntu-sandboxctl", ["pair", "--actor", kit.actor()])
            if result.get("ok"):
                kit.audit("sandbox.pair")
            return add_page("sandbox", code=result) if result.get("ok") else add_page("sandbox", error=f"Code non généré : {result.get('error', 'échec')}", status=422)
        typed = {"domains": form_lines(request.form, "domains"), "address": form_text(request.form, "address")}
        result = run("pair", typed)
        if not result.get("ok"):
            return add_page("boites", error=f"Code non généré : {result.get('error', 'échec')}", typed=typed, status=422)
        return add_page("boites", code=result)          # affiché une seule fois : seule son empreinte est conservée

    @app.get("/api/noeuds/arrivee/<role>")
    @kit.require("config.read")
    def nodes_arrival(role):
        """La machine attendue est-elle arrivée ? Interrogée par la page du code (static/nodes.js), à partir de l'heure où il a été créé."""
        since = request.args.get("depuis", "")
        if role not in ROLES or not re.fullmatch(r"\d{1,11}", since):
            abort(404)
        since, sandbox = int(since), role == "sandbox"
        data = kit.tool("spambuntu-sandboxctl", ["workers"], 20) if sandbox else listed()
        if not data.get("ok"):
            return jsonify(state="unknown", text="La passerelle ne sait pas répondre pour l'instant. Nouvel essai dans quelques secondes.")
        found = max((n for n in data.get("workers" if sandbox else "nodes") or [] if n["created"] >= since and not n.get("revoked")), key=lambda n: n["created"], default=None)
        if found:
            return jsonify(state="arrived", text=f"{str(found['name'])[:60]} ({str(found['address'])[:60]}) a rejoint cette passerelle.",
                           url=url_for("sandbox_workers") if sandbox else url_for("nodes_detail", ident=found["id"]))
        if data.get("error"):
            return jsonify(state="refused", text=f"{data['error']}. Générez un nouveau code.")
        grant = data.get("pairing") if sandbox else data.get("grant")
        if not grant or not grant.get("valid", True):
            return jsonify(state="expired", text="Le code a expiré ou a été remplacé. Générez-en un autre.")
        return jsonify(state="waiting", text="En attente de la nouvelle machine")

    # ------------------------------------------------------------------ un nœud Boîtes

    @app.get("/noeuds/<ident>")
    @kit.require("config.read")
    def nodes_detail(ident):
        data, node = find(ident)
        if node is None:
            return kit.no_store(render_template("noeud.html", active="nodes", n=None, error=data.get("error") or "Le programme des nœuds ne répond pas."))
        for p in node["problems"]:                  # la page parle déjà de ce nœud : son nom n'est utile que dans une alerte
            title = p["title"].removeprefix(f"Nœud Boîtes {node['name']} : ")
            p["title"] = title[:1].upper() + title[1:]
        return kit.no_store(render_template("noeud.html", active="nodes", n=node, error=data.get("error"), units=nodes.UNITS, certificates=nodes.CERTIFICATES, internal=nodes.INTERNAL,
                                            update=update_of(node), updates=UPDATES, state=box_state(node), label=upd.version_label, now=time.time(),
                                            gateway_version=upd.version_label(str(data.get("version") or kit.version))))

    @app.get("/noeuds/<ident>/direct")
    @kit.require("config.read")
    def nodes_live(ident):
        """Ce que seul le nœud peut dire à l'instant (sauvegarde, console), chargé à part par static/nodes.js : s'il tarde, sa page est déjà là."""
        node = paired(ident)
        try:
            live, trouble = noeud.Remote(kit, node).view(), None
        except noeud.NodeError as exc:
            live, trouble = None, exc
        return kit.no_store(render_template("_noeud_direct.html", n=node, live=live, trouble=trouble))

    def paired(ident: str) -> dict:
        return next((n for n in noeud.paired() if n["id"] == ident), None) or abort(404)

    def order(node: dict, action: str) -> tuple:
        """(commande, valeurs, message) d'un ordre donné depuis la page du nœud."""
        if action == "sauvegarder":
            return "backup", {}, "Sauvegarde lancée. Son résultat s'affiche ici dès qu'elle est terminée."
        if action == "mettre-a-jour":
            return "update", {"now": True}, "Mise à jour lancée. Le nœud redémarre ses services : le webmail demandera une nouvelle connexion."
        if action == "suivre":
            follow = form_bool(request.form, "follow")
            return "update", {"now": False, "follow": follow}, f"{node['name']} suivra {'automatiquement les versions de la passerelle' if follow else 'une nouvelle version seulement à votre demande'}."
        opened = request.form.get("open") == "on"
        return "console", {"open": opened}, f"Console du nœud {'ouverte' if opened else 'fermée'}."

    @app.post("/noeuds/<ident>/<action>")
    @kit.require("config.write")
    def nodes_action(ident, action):
        if action not in ACTIONS or not nodes.ID_RE.fullmatch(ident):
            abort(404)
        back = redirect(url_for("nodes_detail", ident=ident))
        if action != "accorder" and request.form.get("confirm") != "on":
            kit.flash("error", "Cochez la case de confirmation")
            return back
        result = run(ACTIONS[action], {"id": ident, "domains": request.form.getlist("domains"), "address": form_text(request.form, "address")})
        kit.flash("success" if result.get("ok") else "error", str(result.get("message") or result.get("error") or "Échec"))
        return redirect(url_for("nodes_page")) if action == "rompre" and result.get("ok") else back

    @app.post("/noeuds/<ident>/machine/<action>")
    @kit.require("system.write")
    def nodes_order(ident, action):
        """Ce qui touche la machine elle-même demande le même droit que sur la passerelle."""
        if action not in ("sauvegarder", "mettre-a-jour", "suivre", "console") or not nodes.ID_RE.fullmatch(ident):
            abort(404)
        node = paired(ident)
        command, values, done = order(node, action)
        try:
            noeud.Remote(kit, node).order(command, values)
            kit.flash("success", done)
        except noeud.NodeError as exc:
            kit.flash("error", noeud.refusal(exc).replace("Modification refusée", "Demande refusée", 1))
        return redirect(url_for("nodes_detail", ident=ident))
