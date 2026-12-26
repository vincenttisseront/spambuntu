"""Page « Migration » du nœud Boîtes : reprise d'un serveur grommunio.

La console ne lit jamais le paquet (réservé à root) et ne choisit aucune option : elle demande au nœud (boites_noeud.py) l'analyse ou
l'import (spambuntu_boxes_migrate.py), et affiche le rapport que le nœud en garde.
"""
from __future__ import annotations

import time
from pathlib import Path

from flask import abort, redirect, render_template, send_file, url_for

import boites_imap
import boites_noeud as noeud
import spambuntu_boxes as boxcfg
import spambuntu_boxes_migrate as migration

STARTED = {"plan": "Analyse lancée", "import": "Import lancé"}
SHOWN = 200         # lignes du rapport affichées : la suite se lit avec « spambuntu-boxes-migrate status »


def when(seconds) -> str:
    return time.strftime("%d/%m/%Y %H:%M", time.localtime(seconds)) if isinstance(seconds, int) else ""


def routes(bp, kit) -> None:
    @bp.get("/migration")
    @kit.require("config.read")
    def migration_page():
        status = noeud.current().order("migration", {"action": "show"})
        return render_template("boites_migration.html", active="migration", status=status, tabs=[] if noeud.current().remote else boites_imap.tabs(), summary=status.get("summary"),
                               finished=when(status.get("finished")), package=str(migration.PACKAGE_DIR),
                               accounts=status.get("accounts", [])[:SHOWN], notes=status.get("notes", [])[:SHOWN])

    @bp.post("/migration/<action>")
    @kit.require("boxes.write")
    def migration_start(action):
        if action not in STARTED:
            abort(404)
        try:
            noeud.current().order("migration", {"action": action})
            kit.flash("success", STARTED[action])
        except boxcfg.BoxesError as exc:
            kit.flash("error", str(exc))
        return redirect(url_for("boites.migration_page"))

    @bp.get("/migration/grommunio_export.py")
    @kit.require("config.read")
    def migration_script():
        return send_file(Path(migration.__file__).with_name("grommunio_export.py"), mimetype="text/x-python",
                         as_attachment=True, download_name="grommunio_export.py")
