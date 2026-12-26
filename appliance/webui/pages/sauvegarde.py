"""Sauvegarde : exporter la configuration chiffrée, la restaurer en tout ou partie, la planifier.

La console ne lit jamais les secrets : le programme root produit une archive déjà chiffrée, et ouvre lui-même celles qu'on lui envoie."""
from __future__ import annotations

import json
import os
import re
import secrets
from pathlib import Path

from flask import g, redirect, render_template, request, url_for

import spambuntu_update as upd
from kit import config, form_bool, form_text

RIGHT = "system.write"
PROGRAM = "spambuntu-backup"
RESTORE_UNIT = "spambuntu-restore.service"
MAX_UPLOAD = 64 * 1024 * 1024
GROUPS = (("mail", "Messagerie, règles et listes"), ("sections", "Réglages des pages, avec leurs secrets"), ("ai", "Analyse IA, avec son jeton"), ("dkim", "Clés DKIM"),
          ("portal", "Portail et listes personnelles des utilisateurs"), ("sandbox", "Workers du sandbox et autorité interne"), ("tls", "Certificats"),
          ("archive", "Clés de l'archive du courrier (pas les messages)"),
          ("accounts", "Comptes de la console"), ("system", "Fichiers de l'appliance (écoute de la console, mises à jour)"))
SENSITIVE = {"accounts", "system", "archive"}
STATES = {"same": ("off", "Identique"), "changed": ("warn", "Différent"), "new": ("ok", "Absent ici")}


def register(app, kit):
    kit.nav("Système", "backup", "Sauvegarde", "archive", "backup_page", order=50, permission=RIGHT)

    def user_dir() -> Path:
        return Path(app.config.get("BACKUP_DIR", "/var/lib/spambuntu/backup/user"))

    def call(command: str, timeout: int = 120, **payload) -> dict:
        account = kit.account()
        return kit.tool(PROGRAM, [command], timeout=timeout, stdin=json.dumps({"ticket": account["ticket"], "ip": request.remote_addr or "", **payload}))

    def tabs():
        return [("sauver", "Sauvegarder", url_for("backup_page")), ("restaurer", "Restaurer", url_for("restore_page")), ("planifier", "Planifier", url_for("backup_plan"))]

    def render(template, tab, status=200, **ctx):
        return kit.no_store(render_template(template, active="backup", tabs=tabs(), tab=tab, **ctx), status)

    # ------------------------------------------------------------------ sauvegarder

    def save_view(error=None, status=200, chosen=None):
        groups = [(k, label, k in SENSITIVE and not kit.can("admin.users")) for k, label in GROUPS]
        return render("sauvegarde.html", "sauver", status, groups=groups, chosen=chosen or [k for k, _, locked in groups if not locked], error=error,
                      minimum=config.get("backup").MIN_PASSPHRASE)

    @app.get("/sauvegarde")
    @kit.require(RIGHT)
    def backup_page():
        return save_view()

    @app.post("/sauvegarde")
    @kit.require(RIGHT)
    def backup_create():
        chosen, phrase = request.form.getlist("groups"), request.form.get("passphrase", "")
        if phrase != request.form.get("again", ""):
            return save_view("Les deux saisies de la phrase secrète diffèrent.", 422, chosen)
        result = call("create", passphrase=phrase, groups=chosen)
        if not result.get("ok"):
            return save_view(result.get("error") or "La sauvegarde a échoué", 422, chosen)
        g.audited = True                                        # inscrit par le programme root
        return redirect(url_for("download_file", name=result["file"]))

    # ------------------------------------------------------------------ restaurer

    def restore_view(error=None, status=200):
        return render("sauvegarde_restaurer.html", "restaurer", status, local=kit.tool(PROGRAM, ["list"]), error=error,
                      last=upd.read_json(user_dir() / "restore-status.json", None))

    @app.get("/sauvegarde/restaurer")
    @kit.require(RIGHT)
    def restore_page():
        return restore_view()

    @app.post("/sauvegarde/ouvrir")
    @kit.require(RIGHT)
    def restore_open():
        name, phrase = request.form.get("name", ""), request.form.get("passphrase", "")
        upload = request.files.get("file")
        if not name:
            if upload is None or not upload.filename:
                return restore_view("Choisissez un fichier de sauvegarde (.sbk).", 422)
            name = f"upload-{secrets.token_hex(8)}.sbk"
            path, size = user_dir() / name, 0
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as out:
                while chunk := upload.stream.read(1024 * 1024):
                    size += len(chunk)
                    if size > MAX_UPLOAD:
                        break
                    out.write(chunk)
            if size > MAX_UPLOAD:
                path.unlink(missing_ok=True)
                return restore_view("Ce fichier est trop gros pour une sauvegarde de Spambuntu (64 Mo au plus).", 422)
        result = call("open", file=name, passphrase=phrase)
        g.audited = True
        if not result.get("ok"):
            return restore_view(result.get("error") or "Sauvegarde illisible", 422)
        return redirect(url_for("restore_preview", ident=result["id"]))

    @app.get("/sauvegarde/contenu/<ident>")
    @kit.require(RIGHT)
    def restore_preview(ident, error=None, status=200):
        result = call("preview", id=ident) if re.fullmatch(r"[a-f0-9]{24}", ident) else {}
        if not result.get("ok"):
            kit.flash("error", result.get("error") or "Cette sauvegarde n'est plus ouverte : recommencez")
            return redirect(url_for("restore_page"))
        return render("sauvegarde_contenu.html", "restaurer", status, b=result, states=STATES, can_admin=kit.can("admin.users"), error=error)

    @app.post("/sauvegarde/restaurer/<ident>")
    @kit.require(RIGHT)
    def restore_apply(ident):
        items = request.form.getlist("items")[:200]
        if not re.fullmatch(r"[a-f0-9]{24}", ident) or not all(re.fullmatch(r"(section:)?[a-z][a-z0-9_]{1,30}", i) for i in items):
            return redirect(url_for("restore_page"))
        if not items:
            return restore_preview(ident, "Choisissez au moins un élément à restaurer.", 422)
        if not form_bool(request.form, "confirm"):
            return restore_preview(ident, "Cochez la case de confirmation : les réglages choisis seront remplacés.", 422)
        account = kit.account()
        status, path = user_dir() / "restore-status.json", user_dir() / "restore-request.json"
        upd.write_json_atomic(status, {"state": "queued", "message": "Restauration demandée…", "at": upd.now_iso()})
        upd.write_json_atomic(path, {"id": ident, "items": items, "ticket": account["ticket"], "ip": request.remote_addr or ""}, mode=0o600)
        ok, message = app.config["UNIT_STARTER"](RESTORE_UNIT)
        if not ok:
            path.unlink(missing_ok=True)
            status.unlink(missing_ok=True)
            kit.flash("error", f"La restauration n'a pas pu démarrer : {message}")
            return redirect(url_for("restore_page"))
        kit.audit("service.start", unit=RESTORE_UNIT)
        return redirect(url_for("restore_progress"))

    @app.get("/sauvegarde/progression")
    @kit.require(RIGHT)
    def restore_progress():
        status = upd.read_json(user_dir() / "restore-status.json", None) or {"state": "none", "message": "Aucune restauration n'a été demandée."}
        return render("sauvegarde_progression.html", "restaurer", r=status)

    @app.post("/sauvegarde/fichier")
    @kit.require(RIGHT)
    def backup_file():
        name, action = request.form.get("name", ""), request.form.get("action", "")
        if action not in ("fetch", "delete"):
            return redirect(url_for("restore_page"))
        result = call(action, name=name)
        if not result.get("ok"):
            kit.flash("error", result.get("error") or "Échec")
            return redirect(url_for("restore_page"))
        if action == "fetch":
            g.audited = True                                    # le téléchargement lui-même est inscrit par la page des fichiers
            return redirect(url_for("download_file", name=result["file"]))
        kit.flash("success", "Sauvegarde supprimée.")
        return redirect(url_for("restore_page"))

    # ------------------------------------------------------------------ planifier

    def plan_view(cfg, error=None, status=200, scanned=None):
        key = kit.tool(PROGRAM, ["sftp-key"]) if cfg.get("target") == "sftp" or scanned else {}
        return render("sauvegarde_planifier.html", "planifier", status, cfg=cfg, m=config.get("backup"), state=kit.state("backup"), error=error, scanned=scanned, key=key,
                      local=kit.tool(PROGRAM, ["list"]))

    @app.get("/sauvegarde/planifier")
    @kit.require(RIGHT)
    def backup_plan():
        return plan_view(kit.load("backup"))

    @app.post("/sauvegarde/planifier")
    @kit.require("config.write")
    def backup_plan_save():
        form = request.form
        raw = {k: form_text(form, k) for k in ("frequency", "weekday", "hour", "keep", "target", "sftp_host", "sftp_port", "sftp_user", "sftp_path", "sftp_host_key")}
        raw.update(enabled=form_bool(form, "enabled"), passphrase=form.get("passphrase", ""))
        shown = {**config.get("backup").validate({}), **{k: v for k, v in raw.items() if k != "passphrase"}}
        old = kit.load("backup")
        moved = (raw["sftp_host"].lower(), raw["sftp_port"]) != (old["sftp_host"], str(old["sftp_port"])) and raw["sftp_host_key"] == old["sftp_host_key"]
        if moved or form_bool(form, "renew_key"):
            raw["sftp_host_key"] = shown["sftp_host_key"] = ""          # autre serveur : l'ancienne clé acceptée ne vaut plus
        if raw["target"] == "sftp" and raw["sftp_host"] and not raw["sftp_host_key"]:
            scan = kit.tool(PROGRAM, ["sftp-scan"], stdin=json.dumps({"host": raw["sftp_host"], "port": raw["sftp_port"]}))
            if not scan.get("ok"):
                return plan_view(shown, f"Serveur SFTP : {scan.get('error')}", 422)
            return plan_view(shown, None, 200, scan)
        try:
            if raw["enabled"] and not raw["passphrase"] and "passphrase" not in kit.state("backup")["secrets"]:
                raise config.ConfigError("Choisissez une phrase secrète : les sauvegardes planifiées sont toujours chiffrées")
            kit.submit("backup", raw)
        except config.ConfigError as exc:
            return plan_view(shown, str(exc), 422)
        return redirect(url_for("backup_plan"))

    @app.post("/sauvegarde/maintenant")
    @kit.require(RIGHT)
    def backup_now():
        result = kit.tool(PROGRAM, ["scheduled", "--now"], timeout=300)
        kit.flash("success" if result.get("ok") else "error", f"Sauvegarde faite. {result.get('message', '')}." if result.get("ok") else result.get("error") or "Échec")
        return redirect(url_for("backup_plan"))
