"""Page « Sauvegardes » du nœud Boîtes : clé de secours, liste, restauration d'une boîte, d'un dossier ou d'un message.

Tout est fait par le programme root spambuntu-boxes-backup, qui valide à nouveau chaque demande. La console ne désigne une sauvegarde que par
son nom. La clé de secours n'y passe qu'une fois, à sa création, dans la page qui l'affiche : ni session, ni journal, ni nouvel affichage.
Parcourir une sauvegarde montre des expéditeurs et des objets : il faut le droit « system.write », et chaque consultation est inscrite au journal.
"""
from __future__ import annotations

import json
from pathlib import Path

from flask import abort, current_app, redirect, render_template, request, url_for

import listing
import spambuntu_update as upd
from kit import form_bool

TOOL = "spambuntu-boxes-backup"
SCOPES = (("mail", "Messages"), ("calendars", "Agendas et tâches"), ("contacts", "Contacts"))


def routes(bp, kit) -> None:
    def ask(action: str, timeout: int = 120, **payload) -> dict:
        return kit.tool(TOOL, ["console"], timeout, stdin=json.dumps({"action": action, **payload}))

    def last_restore() -> dict:
        data = upd.read_json(Path(current_app.config["BOXES_STATE"]) / "restore-status.json", None)
        return data if isinstance(data, dict) else {}

    def home():
        return redirect(url_for("boites.backups_page"))

    def report(result: dict, success: str) -> None:
        kit.flash("success" if result.get("ok") else "error", success if result.get("ok") else str(result.get("error") or "Échec"))

    @bp.get("/sauvegardes")
    @kit.require("system.read")
    def backups_page():
        return render_template("boites_sauvegardes.html", active="backups", data=ask("list"), last=last_restore())

    @bp.post("/sauvegardes/creer")
    @kit.require("system.write")
    def backup_create():
        report(ask("create"), "Sauvegarde lancée : elle apparaît dans la liste une fois terminée")
        kit.audit("boxes.backup", action="create")
        return home()

    @bp.post("/sauvegardes/cle")
    @kit.require("system.write")
    def backup_key():
        result = ask("key-create")
        kit.audit("boxes.backup", action="key-create", key=str(result.get("id", "")))
        if not result.get("ok"):
            report(result, "")
            return home()
        return render_template("boites_sauvegarde_cle.html", active="backups", key=result["key"])

    @bp.post("/sauvegardes/cle/confirmer")
    @kit.require("system.write")
    def backup_key_confirm():
        result = ask("key-confirm", tail=(request.form.get("tail") or "")[:200])
        kit.audit("boxes.backup", action="key-confirm", key=str(result.get("id", "")), ok=bool(result.get("ok")))
        report(result, "Clé confirmée : les prochaines sauvegardes sont chiffrées")
        return home()

    @bp.post("/sauvegardes/<name>/lister")
    @kit.require("system.write")
    def backup_index(name):
        report(ask("index", backup=name, accept_clear=form_bool(request.form, "accept_clear")), "Lecture de la sauvegarde lancée")
        kit.audit("boxes.backup", action="index", backup=name[:40])
        return home()

    @bp.get("/sauvegardes/<name>")
    @kit.require("system.write")
    def backup_browse(name):
        account, folder, search = (request.args.get(k, "")[:1000] for k in ("compte", "dossier", "q"))
        data = ask("browse", backup=name, account=account, folder=folder, search=search[:100], page=listing.page_arg(request.args))
        if not data.get("ok"):
            report(data, "")
            return home()
        if not data.get("indexed"):
            kit.flash("info", "Faites d'abord lire cette sauvegarde (bouton « Lire le contenu »)")
            return home()
        if account:
            kit.audit("boxes.backup", action="browse", backup=name[:40], account=account[:320])
        return render_template("boites_sauvegarde.html", active="backups", name=name, data=data, account=account, folder=folder, q=search, scopes=SCOPES)

    @bp.post("/sauvegardes/<name>/restaurer")
    @kit.require("system.write")
    def backup_restore(name):
        form = request.form
        account, what = (form.get("account") or "")[:320], form.get("what")
        payload = {"account": account, **{k: form_bool(form, k) for k in ("apart", "recreate", "other_holder", "replace", "accept_clear")}}
        if what == "messages":
            payload["messages"] = form.getlist("message")[:1000]
        elif what == "folder":
            payload["folder"] = (form.get("folder") or "")[:1000]
        elif what == "account":
            payload["scopes"] = [s for s in form.getlist("scope") if s in dict(SCOPES)]
        else:
            abort(400)
        if what != "account" and not payload.get("messages") and not payload.get("folder"):
            kit.flash("error", "Cochez au moins un message")
            return redirect(url_for("boites.backup_browse", name=name, compte=account, dossier=form.get("folder") or None))
        if payload["recreate"] and not kit.can("boxes.write"):
            kit.flash("error", "Recréer un compte supprimé demande aussi le droit « Gérer les boîtes aux lettres et leurs mots de passe »")
            return redirect(url_for("boites.backup_browse", name=name, compte=account))
        result = ask("extract", backup=name, **payload)
        kit.audit("boxes.backup", action="extract", backup=name[:40], account=account, what=what, count=len(payload.get("messages", ())), other_holder=payload["other_holder"],
                  ok=bool(result.get("ok")))
        report(result, "Restauration lancée")
        return home()
