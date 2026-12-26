"""Nœud Boîtes : appairage avec la passerelle (page Réglages). Tout est fait par le programme root spambuntu-boxes-link, qui écrit
lui-même au journal d'audit ; la console ne voit que l'état qu'il publie, sans clé ni certificat."""
from __future__ import annotations

import contextlib
import json
import time
from pathlib import Path

from flask import current_app, g, redirect, request, url_for

import spambuntu_boxes as boxcfg
import spambuntu_update as upd

TOOL = "spambuntu-boxes-link"
GATEWAY_PORT = 8443
LATE = 20 * 60                                  # une annonce toutes les cinq minutes


def link_state() -> dict | None:
    """État de la liaison, None si le nœud n'est pas appairé."""
    data = upd.read_json(Path(current_app.config["BOXES_STATE"]) / "link-status.json", None)
    if not isinstance(data, dict) or not data.get("gateway"):
        return None
    late = data.get("state") == "ok" and time.time() - data.get("at", 0) > LATE
    return {"approved": [], "waiting": [], "recipients": 0, "ok_at": 0, "message": "", **data, "state": "late" if late else data.get("state")}


def gateway_url() -> str:
    """Console de la passerelle, d'où ce nœud s'administre une fois appairé ; "" si l'appairage est rompu."""
    link = link_state()
    if not link or link["state"] == "refused":
        return ""
    with contextlib.suppress(boxcfg.BoxesError):
        return f"https://{boxcfg._gateway(link['gateway'])}:{GATEWAY_PORT}"
    return ""


def routes(bp, kit) -> None:
    def run(command: str, **payload):
        g.audited = True                        # inscrit par le programme root, réussite comprise ; un refus est signalé ici
        result = kit.tool(TOOL, [command], 240, stdin=json.dumps({**payload, "actor": kit.actor(), "ip": request.remote_addr or ""}))
        if not result.get("ok"):
            kit.audit("console.action", action=f"boxes-link {command}", refused=str(result.get("error") or "échec")[:200])
        kit.flash("success" if result.get("ok") else "error", str(result.get("message") or result.get("error") or "Échec"))
        return redirect(url_for("boites.settings_page"))

    @bp.post("/reglages/appairage")
    @kit.require("config.write")
    def link_pair():
        return run("pair", gateway=(request.form.get("gateway") or "").strip()[:253], code=(request.form.get("code") or "").strip()[:200])

    @bp.post("/reglages/appairage/rompre")
    @kit.require("config.write")
    def link_unpair():
        if request.form.get("confirm") != "on":
            kit.flash("error", "Cochez la case de confirmation pour rompre l'appairage")
            return redirect(url_for("boites.settings_page"))
        return run("unpair")
