"""Pages « Annuaire » et « Connexion unique » du nœud Boîtes.

La console n'écrit rien et ne voit aucun secret enregistré : elle transmet les réglages au programme root spambuntu-boxes-identity, qui
les valide, les applique et répond en JSON. Les routes rejoignent le blueprint de boites.py.
"""
from __future__ import annotations

import base64
import json
from pathlib import Path

from flask import current_app, redirect, render_template, request, url_for

import spambuntu_boxes as boxcfg
import spambuntu_boxes_identity as identity
import spambuntu_update as upd
from formrows import lines
from kit import changed_fields, form_bool, form_text

TOOL = "spambuntu-boxes-identity"
SHOWN = 100
MAX_KEYTAB = 64 * 1024


def path_of(path) -> Path:
    """Chemins de l'appliance, ou d'une arborescence d'essai (IDENTITY_ROOT)."""
    root = current_app.config.get("IDENTITY_ROOT")
    return Path(root) / str(path).lstrip("/") if root else Path(path)


def effective(cfg: dict) -> tuple:
    """(comptes et alias en service, {adresse: entrée} des comptes vérifiés par l'annuaire, remarques)."""
    return identity.effective(cfg, identity.load(path_of), identity.load_source(path_of))


def stored_secrets() -> list:
    data = upd.read_json(path_of(identity.SETTINGS_PATH), {})
    return data.get("stored", []) if isinstance(data, dict) else []


def routes(bp, kit, working_config) -> None:
    def submit(action: str, settings: dict, secrets: dict, timeout: int = 90, **more) -> dict:
        return kit.tool(TOOL, [action], timeout=timeout, stdin=json.dumps({"settings": settings, "secrets": secrets, **more}))

    def directory_page_for(section: dict, error=None, status=200, **extra):
        settings = identity.load(path_of)
        _, managed, notes = effective(boxcfg.public_view(working_config()))
        state = upd.read_json(path_of(identity.STATE_DIR / "state.json"), None)
        return render_template("boites_annuaire.html", active="directory", cfg=section, error=error, sync=state if isinstance(state, dict) else None,
                               enabled=settings["directory"]["enabled"], managed=len(managed), presets=identity.PRESETS,
                               notes=list(dict.fromkeys([*((state or {}).get("notes") or []), *notes]))[:SHOWN] if settings["directory"]["enabled"] else [],
                               stored=stored_secrets(), max_quota=boxcfg.MAX_QUOTA_MB, **extra), status

    @bp.get("/annuaire")
    @kit.require("config.read")
    def directory_page():
        section, kind = identity.load(path_of)["directory"], request.args.get("modele")
        if kind in identity.PRESETS:                    # remplit filtres et attributs sans rien enregistrer
            return directory_page_for({**section, **identity.PRESETS[kind], "kind": kind}, preset=kind)
        return directory_page_for(section)

    def parse_directory(form) -> dict:
        raw = {name: form_bool(form, name) for name in ("enabled", "adopt_local", "group_aliases")}
        raw.update({name: form_text(form, name) for name in ("kind", "port", "security", "bind_dn", "base_dn", "user_filter", "group_filter", "name_attribute",
                                                             "mail_attribute", "member_attribute", "interval", "max_drop", "quota_mb")})
        raw["servers"] = [s for _, s in lines(form, "servers")]
        raw["alias_attributes"] = form.get("alias_attributes", "").replace(",", " ").split()
        raw["private_ca"] = form.get("private_ca", "")
        return raw

    @bp.post("/annuaire")
    @kit.require("boxes.write")
    def directory_save():
        raw, current = parse_directory(request.form), identity.load(path_of)
        password = request.form.get("bind_password", "")
        testing = "test" in request.form
        try:
            checked = identity.validate({**current, "directory": raw})
        except boxcfg.BoxesError as exc:
            return directory_page_for({**current["directory"], **raw}, str(exc), 422)
        if testing:
            trial = submit("test", checked, {"bind_password": password}, timeout=150)
            return directory_page_for(checked["directory"], trial=trial, typed_password=bool(password))
        result = submit("apply", checked, {"bind_password": password}, confirm=form_bool(request.form, "confirm"))
        if not result.get("ok"):
            return directory_page_for(checked["directory"], str(result.get("error") or "Réglages refusés"), 422, ask_confirm="confirmation" in str(result.get("error")))
        current_app.extensions["spambuntu"].audit("config.update", section="annuaire", fields=changed_fields(current["directory"], checked["directory"]))
        kit.flash("success", "Annuaire enregistré : la synchronisation démarre." if checked["directory"]["enabled"] else "Réglages enregistrés")
        return redirect(url_for("boites.directory_page"))

    # ------------------------------------------------------------------ connexion unique

    def sso_page_for(section: dict, error=None, status=200, **extra):
        hostname = working_config()["hostname"]
        settings = identity.load(path_of)
        about = upd.read_json(path_of(identity.SETTINGS_PATH), {}).get("keytab")
        return render_template("boites_sso.html", active="sso", cfg=section, windows=extra.pop("windows", settings["kerberos"]), keytab=about if isinstance(about, dict) else None,
                               directory=settings["directory"]["enabled"], error=error, hostname=hostname, stored=stored_secrets(),
                               redirect_uri=identity.redirect_uri(hostname or "NOM-D-HÔTE"), **extra), status

    @bp.get("/connexion-unique")
    @kit.require("config.read")
    def sso_page():
        return sso_page_for(identity.load(path_of)["oidc"])

    @bp.post("/connexion-unique")
    @kit.require("boxes.write")
    def sso_save():
        form, current = request.form, identity.load(path_of)
        raw = {**{name: form_bool(form, name) for name in ("enabled", "require_verified", "auto", "password_form", "client_tokens")},
               **{name: form_text(form, name) for name in ("issuer", "client_id", "scopes", "claim", "label")}, "private_ca": form.get("private_ca", "")}
        secret = form.get("client_secret", "")
        try:
            checked = identity.validate({**current, "oidc": raw})
        except boxcfg.BoxesError as exc:
            return sso_page_for({**current["oidc"], **raw}, str(exc), 422)
        if "test" in form:
            return sso_page_for(checked["oidc"], trial=submit("test", checked, {"client_secret": secret}, what="oidc"), typed_password=bool(secret))
        result = submit("apply", checked, {"client_secret": secret})
        if not result.get("ok"):
            return sso_page_for(checked["oidc"], str(result.get("error") or "Réglages refusés"), 422)
        current_app.extensions["spambuntu"].audit("config.update", section="connexion-unique", fields=changed_fields(current["oidc"], checked["oidc"]))
        kit.flash("success", "Réglages appliqués. Le webmail redémarre : comptez une vingtaine de secondes.")
        return redirect(url_for("boites.sso_page"))

    @bp.post("/connexion-unique/windows")
    @kit.require("boxes.write")
    def windows_save():
        current = identity.load(path_of)
        raw = {"enabled": form_bool(request.form, "enabled"), "networks": [n for _, n in lines(request.form, "networks")]}
        upload = request.files.get("keytab")
        data = upload.read(MAX_KEYTAB + 1) if upload and upload.filename else b""
        error = "Keytab : 64 Ko au plus" if len(data) > MAX_KEYTAB else None
        if error is None:
            try:
                checked = identity.validate({**current, "kerberos": raw})
                result = submit("apply", checked, {"keytab": base64.b64encode(data).decode()} if data else {})
                error = None if result.get("ok") else str(result.get("error") or "Réglages refusés")
            except boxcfg.BoxesError as exc:
                error = str(exc)
        if error:
            return sso_page_for(current["oidc"], error, 422, windows=raw, windows_error=True)
        current_app.extensions["spambuntu"].audit("config.update", section="connexion-windows", fields=[*changed_fields(current["kerberos"], checked["kerberos"]), *(["keytab"] if data else [])])
        kit.flash("success", "Réglages appliqués. Le webmail redémarre : comptez une vingtaine de secondes.")
        return redirect(url_for("boites.sso_page"))

    @bp.post("/annuaire/synchroniser")
    @kit.require("boxes.write")
    def directory_sync():
        ok, message = current_app.config["UNIT_STARTER"]("spambuntu-boxes-directory.service")
        kit.flash("info" if ok else "error", "Synchronisation lancée : rechargez la page dans quelques secondes." if ok else f"Synchronisation impossible : {message}")
        return redirect(url_for("boites.directory_page"))

    @bp.post("/annuaire/accepter")
    @kit.require("boxes.write")
    def directory_accept():
        result = kit.tool(TOOL, ["accept"], timeout=150)
        if result.get("ok"):
            current_app.extensions["spambuntu"].audit("directory.accept")
        kit.flash("success" if result.get("ok") else "error", result.get("message") or result.get("error") or "Échec")
        return redirect(url_for("boites.directory_page"))
