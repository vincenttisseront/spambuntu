"""Pages « Protection des accès » du nœud Boîtes : blocages, double authentification et journal des connexions.

La console n'écrit rien et ne lit pas le journal elle-même : tout passe par le programme root spambuntu-boxes-access, qui valide la demande et
interroge le service de surveillance. Les routes rejoignent le blueprint de boites.py.
"""
from __future__ import annotations

import json

from flask import current_app, redirect, render_template, request, url_for

import spambuntu_boxes_access as access
from boites_identite import path_of
from formrows import lines
from kit import changed_fields, form_bool, form_text
from listing import page_arg, text_arg

TOOL = "spambuntu-boxes-access"
SERVICES = {"imap": "Courrier (IMAP)", "smtp": "Envoi", "webmail": "Webmail", "dav": "Agendas, contacts", "console": "Console"}
METHODS = {"motdepasse": "mot de passe", "application": "mot de passe d'application", "code": "code de vérification", "secours": "code de secours",
           "oidc": "compte de l'entreprise", "windows": "session Windows"}


SHOWN = 200


def routes(bp, kit, service_config) -> None:
    def tool(action: str, payload: dict, timeout: int = 30) -> dict:
        return kit.tool(TOOL, [action], timeout=timeout, stdin=json.dumps(payload))

    def tabs() -> list:
        return [("blocages", "Force brute", url_for("boites.access_page")), ("double", "Double authentification", url_for("boites.factors_page")), ("connexions", "Connexions", url_for("boites.access_journal"))]

    def page(section: dict, error=None, status=200):
        settings = access.load(path_of)
        blocks = tool("read", {"what": "blocks"}) if settings["guard"]["enabled"] else None
        return render_template("boites_acces.html", active="access", tabs=tabs(), cfg=section, error=error, enabled=settings["guard"]["enabled"], blocks=blocks,
                               client=request.remote_addr), status

    @bp.get("/acces")
    @kit.require("config.read")
    def access_page():
        return page(access.load(path_of)["guard"])

    @bp.post("/acces")
    @kit.require("config.write")
    def access_save():
        form, current = request.form, access.load(path_of)
        raw = {**{n: form_bool(form, n) for n in ("enabled", "notify_user")}, **{n: form_text(form, n) for n in ("failures", "window", "block_minutes", "retention_days", "admin_email")},
               "exceptions": [n for _, n in lines(form, "exceptions")]}
        try:
            checked = access.validate({**current, "guard": raw})
        except access.AccessError as exc:
            return page({**current["guard"], **raw}, str(exc), 422)
        result = tool("apply", {"settings": checked}, 120)
        if not result.get("ok"):
            return page(checked["guard"], str(result.get("error") or "Réglages refusés"), 422)
        current_app.extensions["spambuntu"].audit("config.update", section="protection-acces", fields=changed_fields(current["guard"], checked["guard"]))
        restarted = access.active(current) != access.active(checked)
        kit.flash("success", "Réglages appliqués." + (" Le webmail redémarre : comptez une vingtaine de secondes." if restarted else ""))
        return redirect(url_for("boites.access_page"))

    @bp.post("/acces/debloquer")
    @kit.require("config.write")
    def access_unblock():
        network = form_text(request.form, "network")
        result = tool("act", {"action": "unblock", "network": network})
        if result.get("ok"):
            current_app.extensions["spambuntu"].audit("boxes.unblock", network=network[:60])
        kit.flash("success" if result.get("ok") else "error", str(result.get("message") if result.get("ok") else result.get("error") or "Échec"))
        return redirect(url_for("boites.access_page"))

    @bp.get("/acces/connexions")
    @kit.require("journal.read")
    def access_journal():
        user, failed, number = text_arg(request.args, "compte", 254).lower(), bool(request.args.get("echecs")), page_arg(request.args)
        enabled = access.active(access.load(path_of))
        found = tool("read", {"what": "journal", "user": user, "failed": failed, "page": number}) if enabled else {"ok": True, "rows": []}
        return render_template("boites_acces_journal.html", active="access", tabs=tabs(), enabled=enabled, found=found, mailbox=user, failed=failed, number=number,
                               services=SERVICES, methods=METHODS)

    # ------------------------------------------------------------------ double authentification

    def factors(section: dict, error=None, status=200, **extra):
        settings, q = access.load(path_of), text_arg(request.args, "compte", 254).lower()
        enabled = settings["two_factor"]["enabled"]
        found = tool("read", {"what": "factors"}) if enabled else {"ok": True, "accounts": {}}
        known = found.get("accounts") if isinstance(found.get("accounts"), dict) else {}
        addresses = sorted(a["address"] for a in service_config()["accounts"] if a["enabled"])
        rows = [{"address": a, "required": access.required(settings, a), "since": 0, "codes": 0, "apps": [], **known.get(a, {})} for a in addresses] if enabled else []
        shown = [r for r in rows if q in r["address"]] if q else [r for r in rows if r["required"] or r["since"]]
        return render_template("boites_acces_double.html", active="access", tabs=tabs(), cfg=section, error=error, enabled=enabled, found=found, rows=shown[:SHOWN], total=len(shown), q=q,
                               protected=sum(1 for r in rows if r["since"]), waiting=sum(1 for r in rows if r["required"] and not r["since"]),
                               hostname=service_config()["hostname"], **extra), status

    @bp.get("/acces/double")
    @kit.require("config.read")
    def factors_page():
        return factors(access.load(path_of)["two_factor"])

    @bp.post("/acces/double")
    @kit.require("config.write")
    def factors_save():
        form, current = request.form, access.load(path_of)
        raw = {"enabled": form_bool(form, "enabled"), "required": form_text(form, "required"), "accounts": [a for _, a in lines(form, "accounts")]}
        try:
            checked = access.validate({**current, "two_factor": raw})
        except access.AccessError as exc:
            return factors({**current["two_factor"], **raw}, str(exc), 422)
        result = tool("apply", {"settings": checked, "confirm": form_bool(form, "confirm")}, 120)
        if not result.get("ok"):
            message = str(result.get("error") or "Réglages refusés")
            return factors(checked["two_factor"], message, 422, ask_confirm="confirmation" in message)
        current_app.extensions["spambuntu"].audit("config.update", section="double-authentification", fields=changed_fields(current["two_factor"], checked["two_factor"]))
        restarted = access.active(current) != access.active(checked)
        kit.flash("success", "Réglages appliqués." + (" Le webmail redémarre : comptez une vingtaine de secondes." if restarted else ""))
        return redirect(url_for("boites.factors_page"))

    @bp.post("/acces/double/<action>")
    @kit.require("config.write")
    def factors_act(action):
        address = form_text(request.form, "address")[:254].lower()
        payload = {"reinitialiser": {"action": "reset", "apps": form_bool(request.form, "apps")}, "creer": {"action": "app", "label": form_text(request.form, "label")},
                   "retirer": {"action": "revoke", "id": form_text(request.form, "id")}}.get(action)
        if payload is None:
            return redirect(url_for("boites.factors_page"))
        result = tool("act", {**payload, "address": address}, 120)
        if not result.get("ok"):
            kit.flash("error", str(result.get("error") or "Échec"))
        else:
            current_app.extensions["spambuntu"].audit({"reset": "boxes.factor_reset", "app": "boxes.app_create", "revoke": "boxes.app_revoke"}[payload["action"]], user=address)
            if payload["action"] == "app":                      # montré une fois, jamais dans la session ni dans une adresse
                return factors(access.load(path_of)["two_factor"], created=result.get("password"), created_for=address)
            kit.flash("success", str(result.get("message") or "Fait"))
        return redirect(url_for("boites.factors_page", compte=address))
