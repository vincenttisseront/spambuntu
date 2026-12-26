"""Page « Migration », onglets « Serveur IMAP, Exchange, Microsoft 365 » et « Agendas et contacts ».

Tout est fait par le programme root spambuntu-boxes-imap, qui valide à nouveau la demande. Les mots de passe ne font que traverser la console : ils
partent par l'entrée standard du programme, qui les garde en mémoire vive, et ne reviennent jamais (ni page, ni session, ni journal).
"""
from __future__ import annotations

import base64
import json
from pathlib import Path

from flask import current_app, redirect, render_template, request, url_for

import boites_migration
import spambuntu_update as upd
from kit import form_bool, form_lines, form_text

TOOL = "spambuntu-boxes-imap"
FILES_MAX = 40 * 1024 * 1024
MODES = (("password", "Un mot de passe par compte"), ("master", "Un compte administrateur ouvre toutes les boîtes"), ("m365", "Microsoft 365 (application enregistrée)"))
EMPTY = {"mode": "password", "host": "", "port": 993, "security": "tls", "ca": "", "master_user": "", "login": "", "tenant": "", "client_id": "",
         "accounts": [], "exclude": [], "create": False, "keep": False}


def tabs() -> list:
    return [("grommunio", "grommunio", url_for("boites.migration_page")), ("imap", "Serveur IMAP, Exchange, Microsoft 365", url_for("boites.imap_page")),
            ("files", "Agendas et contacts", url_for("boites.imap_files_page"))]


def parse_accounts(text: str) -> list:
    """Une ligne par compte : « identifiant ; adresse sur ce nœud ; mot de passe ». Le mot de passe peut contenir des « ; »."""
    accounts = []
    for line in text.splitlines():
        if not line.strip():
            continue
        user, address, password = (line.split(";", 2) + ["", ""])[:3]
        accounts.append({"user": user.strip(), "address": address.strip(), "password": password.strip()})
    return accounts


def routes(bp, kit) -> None:
    def ask(action: str, timeout: int = 60, **payload) -> dict:
        return kit.tool(TOOL, ["console"], timeout, stdin=json.dumps({"action": action, **payload}))

    def report() -> dict:
        status = upd.read_json(Path(current_app.config["BOXES_STATE"]) / "imap-status.json", None)
        return status if isinstance(status, dict) else {}

    def page(source: dict | None = None, error: str | None = None, code: int = 200):
        data, status = ask("show"), report()
        shown = {**EMPTY, **(source or data.get("source") or {})}
        text = "\n".join(a["user"] if a["address"] in ("", a["user"].lower()) else f"{a['user']} ; {a['address']}" for a in shown["accounts"])
        return render_template("boites_imap.html", active="migration", tabs=tabs(), cfg=shown, accounts_text=text, modes=MODES, saved=bool(data.get("source")),
                               missing=data.get("missing") or [], error=error or (None if data.get("ok") else data.get("error")), status=status,
                               finished=boites_migration.when(status.get("finished")), results=status.get("accounts", [])[:boites_migration.SHOWN]), code

    @bp.get("/migration/imap")
    @kit.require("config.read")
    def imap_page():
        return page()

    @bp.post("/migration/imap")
    @kit.require("config.write")
    def imap_save():
        form = request.form
        source = {k: form_text(form, k) for k in ("mode", "host", "port", "security", "ca", "master_user", "login", "tenant", "client_id")}
        source.update(accounts=parse_accounts(form.get("accounts") or ""), exclude=form_lines(form, "exclude"), create=form_bool(form, "create"),
                      keep=form_bool(form, "keep"))
        secrets = {"master_password": form.get("master_password") or "", "client_secret": form.get("client_secret") or ""}
        result = ask("configure", source={**source, **secrets})
        kit.audit("boxes.imap", action="configure", host=source["host"][:253], count=len(source["accounts"]), ok=bool(result.get("ok")))
        if not result.get("ok"):
            return page(source, f"{result.get('error')}. Ressaisissez les mots de passe avant de réessayer.", 422)
        kit.flash("success", "Serveur et comptes enregistrés : lancez l'analyse")
        return redirect(url_for("boites.imap_page"))

    @bp.post("/migration/imap/<any(plan, import, forget):action>")
    @kit.require("config.write")
    def imap_run(action):
        if action != "forget" and report().get("running"):
            kit.flash("info", "Une reprise est déjà en cours")
            return redirect(url_for("boites.imap_page"))
        result = ask(action)
        kit.audit("boxes.imap", action=action, ok=bool(result.get("ok")))
        kit.flash("success" if result.get("ok") else "error",
                  {"plan": "Analyse lancée", "import": "Import lancé", "forget": "Identifiants effacés"}[action] if result.get("ok") else str(result.get("error")))
        return redirect(url_for("boites.imap_page"))

    # ------------------------------------------------------------------ fichiers ICS et VCF

    def files_page_with(error: str | None = None, address: str = "", code: int = 200):
        data = ask("show")
        return render_template("boites_imap_fichiers.html", active="migration", tabs=tabs(), deposit=data.get("deposit"), address=address,
                               error=error or (None if data.get("ok") else data.get("error"))), code

    @bp.get("/migration/fichiers")
    @kit.require("config.read")
    def imap_files_page():
        return files_page_with()

    @bp.post("/migration/fichiers")
    @kit.require("config.write")
    def imap_files_send():
        address, contents, total = form_text(request.form, "address")[:320], [], 0
        for item in request.files.getlist("files")[:21]:
            data = item.stream.read(FILES_MAX - total + 1)
            total += len(data)
            if total > FILES_MAX:
                return files_page_with("Ces fichiers dépassent 40 Mo : envoyez-les en plusieurs fois", address, 422)
            if data:
                contents.append(base64.b64encode(data).decode())
        result = ask("files", 120, address=address, files=contents)
        kit.audit("boxes.imap", action="files", account=address, count=len(contents), ok=bool(result.get("ok")))
        if not result.get("ok"):
            return files_page_with(str(result.get("error")), address, 422)
        return redirect(url_for("boites.imap_files_page"))

    @bp.post("/migration/fichiers/<any(importer, annuler):action>")
    @kit.require("config.write")
    def imap_files_run(action):
        result = ask("files-import", 600) if action == "importer" else ask("files-cancel")
        kit.audit("boxes.imap", action=f"files-{action}", ok=bool(result.get("ok")))
        kit.flash("success" if result.get("ok") else "error", str(result.get("text") or "Fichiers écartés") if result.get("ok") else str(result.get("error")))
        return redirect(url_for("boites.imap_files_page"))
