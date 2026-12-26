"""Mises à jour de l'appliance : version installée, modifications disponibles, machines, source."""
from __future__ import annotations

import json
import time

from flask import g, jsonify, redirect, render_template, request, url_for

import spambuntu_update as upd


REQUEST_TTL = 120      # secondes avant de considérer qu'une demande n'a jamais été prise en charge
APPLY_UNIT = "spambuntu-update-apply.service"
ROLLBACK_UNIT = "spambuntu-update-rollback.service"
NODE_STATES = {"current": ("ok", "À jour"), "pending": ("warn", "En attente"), "updating": ("warn", "Mise à jour en cours"), "failed": ("error", "Échec")}


def register(app, kit):
    kit.nav("Système", "update", "Mises à jour", "update", "update_page", order=90, permission="system.read")
    cfg, version = kit.update_conf, kit.version

    def tabs():
        return [("installer", "Installer", url_for("update_page")), ("source", "Source", url_for("update_source"))]

    @app.get("/system/update")
    @kit.require("system.read")
    def update_page():
        c = cfg()
        return render_template("update.html", active="update", tabs=tabs(), tab="installer", source=c, role=kit.role)

    # ------------------------------------------------------------------ source des mises à jour

    def source_view(values: dict, error=None, status=200):
        return kit.no_store(render_template("update_source.html", active="update", tabs=tabs(), tab="source", v=values, repo=cfg().repo, error=error, gateway=kit.role == "gateway"), status)

    @app.get("/system/update/source")
    @kit.require("system.read")
    def update_source():
        c = cfg()
        return source_view({"source": c.source, "beta": c.channel == "beta", "branch": c.branch})

    @app.post("/system/update/source")
    @kit.require("admin.users")
    def update_source_save():
        form = request.form
        values = {"source": form.get("source", ""), "beta": form.get("beta") == "on", "branch": form.get("branch", "").strip()}
        if busy(build_status(cfg())):
            return source_view(values, "Une opération est en cours : attendez sa fin.", 409)
        old = cfg()
        result = kit.tool("spambuntu-update", ["source-request"], timeout=90, stdin=json.dumps({
            "ticket": kit.account()["ticket"], "ip": request.remote_addr or "", "source": values["source"], "channel": "beta" if values["beta"] else "stable", "branch": values["branch"] or old.branch}))
        if not result.get("ok"):
            return source_view(values, result.get("error") or "La source n'a pas été enregistrée.", 422)
        g.audited = True                                                 # inscrit au journal d'audit par le programme root
        kit.flash("success", "Source enregistrée.")
        upd.check(cfg())
        return redirect(url_for("update_page"))

    @app.get("/api/update/branches")
    @kit.require("admin.users")
    def api_branches():
        try:
            return jsonify(branches=upd.list_branches(cfg()))
        except upd.UpdateError as exc:
            return jsonify(error=str(exc)), 502

    # ------------------------------------------------------------------ état et actions

    def build_status(c: upd.Config) -> dict:
        apply = upd.read_status(c)
        request_file = c.user_dir / "apply-request.json"
        try:
            age = int(time.time() - request_file.stat().st_mtime)
        except OSError:
            age = None
        if age is not None:
            if age <= REQUEST_TTL:
                data = upd.read_json(request_file, {}) or {}
                apply = {"action": "update", "state": "queued", "step": "queued", "percent": 0,
                         "message": "Démarrage de la mise à jour…", "to": data.get("version"),
                         "started_at": None, "finished_at": None}
            else:  # demande jamais consommée : on la retire pour qu'elle ne soit pas exécutée plus tard
                request_file.unlink(missing_ok=True)
                apply = {"action": "update", "state": "failed", "step": "queued", "percent": 0,
                         "message": "Le service de mise à jour ne s'est pas lancé (demande expirée)",
                         "started_at": upd.now_iso(), "finished_at": upd.now_iso()}
        previous = upd.previous_dir(c)
        before = ""
        if previous:
            try:
                before = upd.version_label((previous / "VERSION").read_text().strip())
            except OSError:
                before = previous.name
        current = upd.current_version(c)
        return {
            "running_version": version,
            "current": current,
            "current_label": upd.version_label(current),
            "source": {"kind": c.source, "branch": c.branch, "channel": c.channel, "repo": c.repo},
            "check": upd.read_check(c),
            "apply": apply,
            "log": upd.log_tail(c, 40),
            "can_rollback": previous is not None,
            "previous_label": before,
        }

    def busy(status: dict) -> bool:
        return bool(status["apply"]) and status["apply"].get("state") in ("queued", "running")

    @app.get("/api/update/status")
    @kit.require("system.read")
    def api_status():
        return jsonify(build_status(cfg()))

    @app.get("/api/update/nodes")
    @kit.require("system.read")
    def api_nodes():
        """Workers du sandbox et nœuds Boîtes. Ce qu'ils annoncent vient d'une autre machine : texte seulement, borné."""
        current, out = upd.current_version(cfg()), []
        if kit.role != "gateway":
            return jsonify(nodes=out)

        def add(role, ident, name, shown, state, online, message):
            level, text = NODE_STATES[state] if online else ("off", "Ne répond pas")
            out.append({"id": ident, "role": role, "name": str(name or "")[:60], "version": upd.version_label(shown) or "inconnue", "level": level, "state": text,
                        "message": str(message or "")[:300]})
        for n in kit.tool("spambuntu-nodes", ["list"], timeout=20).get("nodes") or []:
            update = n.get("update") if isinstance(n.get("update"), dict) else {}
            shown = str(n.get("version") or "")[:60]
            state = update.get("state") if update.get("state") in NODE_STATES else ("current" if shown == current else "pending")
            add("Nœud Boîtes", n.get("id"), n.get("name"), shown, state, n.get("online"), update.get("message"))
        for w in kit.tool("spambuntu-sandboxctl", ["workers"], timeout=20).get("workers") or []:
            if w.get("revoked"):
                continue
            info = w.get("info") if isinstance(w.get("info"), dict) else {}
            shown = str(w.get("version") or info.get("version") or "")[:60]
            state = w.get("update") if w.get("update") in NODE_STATES else ("current" if shown == current else "pending")
            add("Worker du sandbox", w.get("id"), w.get("name"), shown, state, w.get("online"), w.get("update_message"))
        return jsonify(nodes=out)

    @app.post("/api/update/check")
    @kit.require("system.write")
    def api_check():
        c = cfg()
        if busy(build_status(c)):
            return jsonify(error="Une opération est en cours"), 409
        upd.check(c)
        return jsonify(build_status(c))

    @app.post("/api/update/apply")
    @kit.require("system.write")
    def api_apply():
        c = cfg()
        status = build_status(c)
        if busy(status):
            return jsonify(error="Une opération est déjà en cours"), 409
        latest = status["check"].get("latest") or {}
        body = request.get_json(silent=True)
        wanted = body.get("version") if isinstance(body, dict) else None
        if not status["check"].get("update_available") or wanted != latest.get("version"):
            return jsonify(error="Aucune mise à jour correspondante : relancez la recherche"), 400
        request_file = c.user_dir / "apply-request.json"
        upd.write_json_atomic(request_file, {"version": latest["version"]})
        ok, message = app.config["UNIT_STARTER"](APPLY_UNIT)
        if not ok:
            request_file.unlink(missing_ok=True)
            return jsonify(error=f"Impossible de lancer la mise à jour : {message}"), 500
        kit.audit("system.update", version=latest["version"], **({"branch": latest.get("branch"), "commit": latest.get("commit")} if latest.get("kind") == "branch" else {}))
        return jsonify(ok=True), 202

    @app.post("/api/update/rollback")
    @kit.require("system.write")
    def api_rollback():
        c = cfg()
        status = build_status(c)
        if busy(status):
            return jsonify(error="Une opération est déjà en cours"), 409
        if not status["can_rollback"]:
            return jsonify(error="Aucune version précédente disponible"), 400
        ok, message = app.config["UNIT_STARTER"](ROLLBACK_UNIT)
        if not ok:
            return jsonify(error=f"Impossible de lancer le retour arrière : {message}"), 500
        kit.audit("system.rollback")
        return jsonify(ok=True), 202
