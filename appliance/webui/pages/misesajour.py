"""Mises à jour de l'appliance."""
from __future__ import annotations

import time

from flask import jsonify, render_template, request

import spambuntu_update as upd


REQUEST_TTL = 120      # secondes avant de considérer qu'une demande n'a jamais été prise en charge
APPLY_UNIT = "spambuntu-update-apply.service"
ROLLBACK_UNIT = "spambuntu-update-rollback.service"


def register(app, kit):
    kit.nav("Système", "update", "Mises à jour", "update", "update_page", order=90, permission="system.read")

    @app.get("/system/update")
    @kit.require("system.read")
    def update_page():
        return render_template("update.html", active="update")

    cfg, version = kit.update_conf, kit.version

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
        return {
            "running_version": version,
            "current": upd.current_version(c),
            "check": upd.read_check(c),
            "apply": apply,
            "log": upd.log_tail(c, 40),
            "can_rollback": upd.previous_dir(c) is not None,
        }

    def busy(status: dict) -> bool:
        return bool(status["apply"]) and status["apply"].get("state") in ("queued", "running")

    @app.get("/api/update/status")
    @kit.require("system.read")
    def api_status():
        return jsonify(build_status(cfg()))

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
        wanted = (request.get_json(silent=True) or {}).get("version")
        if not status["check"].get("update_available") or wanted != latest.get("version"):
            return jsonify(error="Aucune mise à jour correspondante : relancez la recherche"), 400
        request_file = c.user_dir / "apply-request.json"
        upd.write_json_atomic(request_file, {"version": latest["version"]})
        ok, message = app.config["UNIT_STARTER"](APPLY_UNIT)
        if not ok:
            request_file.unlink(missing_ok=True)
            return jsonify(error=f"Impossible de lancer la mise à jour : {message}"), 500
        kit.audit("system.update", version=latest["version"])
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

