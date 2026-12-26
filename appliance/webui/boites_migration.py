"""Page « Migration » du nœud Boîtes : reprise d'un serveur grommunio.

La console ne lit jamais le paquet (réservé à root) et ne choisit aucune option : elle lance l'une des deux unités root
d'analyse ou d'import (spambuntu_boxes_migrate.py) et affiche le rapport que celle-ci écrit. Les routes rejoignent le
blueprint de boites.py, chargé seulement sur un nœud Boîtes.
"""
from __future__ import annotations

import time
from pathlib import Path

from flask import abort, current_app, redirect, render_template, send_file, url_for

import boites_imap
import spambuntu_boxes_migrate as migration
import spambuntu_update as upd

UNITS = {"plan": "spambuntu-boxes-migrate-plan.service", "import": "spambuntu-boxes-migrate.service"}
SHOWN = 200         # lignes du rapport affichées : la suite se lit avec « spambuntu-boxes-migrate status »


def report() -> dict:
    status = upd.read_json(Path(current_app.config["BOXES_STATE"]) / migration.STATUS_NAME, None)
    return status if isinstance(status, dict) else {}


def when(seconds) -> str:
    return time.strftime("%d/%m/%Y %H:%M", time.localtime(seconds)) if isinstance(seconds, int) else ""


def routes(bp, kit) -> None:
    @bp.get("/migration")
    @kit.require("config.read")
    def migration_page():
        status = report()
        return render_template("boites_migration.html", active="migration", status=status, tabs=boites_imap.tabs(), summary=status.get("summary"),
                               finished=when(status.get("finished")), package=str(migration.PACKAGE_DIR),
                               accounts=status.get("accounts", [])[:SHOWN], notes=status.get("notes", [])[:SHOWN])

    @bp.post("/migration/<action>")
    @kit.require("config.write")
    def migration_start(action):
        unit = UNITS.get(action) or abort(404)
        if report().get("running"):
            kit.flash("info", "Une reprise est déjà en cours")
        else:
            ok, message = current_app.config["UNIT_STARTER"](unit)
            if ok:
                current_app.extensions["spambuntu"].audit("boxes.migration", action=action)
                kit.flash("success", "Analyse lancée" if action == "plan" else "Import lancé")
            else:
                kit.flash("error", f"Lancement impossible : {message}")
        return redirect(url_for("boites.migration_page"))

    @bp.get("/migration/grommunio_export.py")
    @kit.require("config.read")
    def migration_script():
        return send_file(Path(migration.__file__).with_name("grommunio_export.py"), mimetype="text/x-python",
                         as_attachment=True, download_name="grommunio_export.py")
