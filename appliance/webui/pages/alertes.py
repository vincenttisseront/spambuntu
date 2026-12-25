"""Alertes et export : alertes par courriel et webhook (section « alerts »), export syslog vers un SIEM (section « siem »)."""
from __future__ import annotations

from flask import redirect, render_template, request, url_for

from kit import config, form_bool, form_lines, form_text

RIGHT = "system.read"


def register(app, kit):
    kit.nav("Système", "alerts", "Alertes et export", "bell", "alerts_page", order=40, permission=RIGHT)

    def tabs():
        return [("alertes", "Alertes", url_for("alerts_page")), ("siem", "Export SIEM", url_for("siem_page"))]

    def render(template, tab, status=200, **ctx):
        return kit.no_store(render_template(template, active="alerts", tabs=tabs(), tab=tab, **ctx), status)

    # ------------------------------------------------------------------ alertes

    def alerts_view(cfg, error=None, status=200):
        module, state = config.get("alerts"), kit.tool("spambuntu-alerts", ["state"])
        return render("alertes.html", "alertes", status, cfg=cfg, m=module, state=kit.state("alerts"), live=state, error=error)

    @app.get("/alertes")
    @kit.require(RIGHT)
    def alerts_page():
        return alerts_view(kit.load("alerts"))

    @app.post("/alertes")
    @kit.require("config.write")
    def alerts_save():
        form, module = request.form, config.get("alerts")
        raw = {k: form_bool(form, k) for k in ("enabled", "recovery", "quiet", "quiet_critical", "webhook")}
        raw.update({k: form_text(form, k) for k in ("sender", "min_severity", "group_minutes", "reminder_hours", "quiet_start", "quiet_end", "queue_max", "disk_percent",
                                                    "signature_days", "certificate_days", "malware_hour", "rejected_hour", "login_failures", "webhook_url", "webhook_format")})
        raw.update(recipients=form_lines(form, "recipients"), checks=form.getlist("checks"), webhook_template=form.get("webhook_template", ""))
        shown = {k: v for k, v in raw.items() if k != "webhook_url"}
        if form_bool(form, "clear_webhook_url"):
            raw["__clear__"] = ["webhook_url"]
        stored = "webhook_url" in kit.state("alerts")["secrets"] and not raw.get("__clear__")
        try:
            if raw["webhook"] and not raw["webhook_url"] and not stored:
                raise config.ConfigError("Webhook : indiquez son adresse")
            kit.submit("alerts", raw)
        except config.ConfigError as exc:
            return alerts_view({**module.validate({}), **shown}, str(exc), 422)
        return redirect(url_for("alerts_page"))

    @app.post("/alertes/essai")
    @kit.require("config.write")
    def alerts_test():
        result = kit.tool("spambuntu-alerts", ["test"])
        kit.audit("alert.test", **({} if result.get("ok") else {"refused": str(result.get("error"))[:120]}))
        if not result.get("ok"):
            kit.flash("error", result.get("error") or "L'essai a échoué")
        else:
            names = {"mail": f"courriel à {', '.join(result.get('recipients', []))}", "webhook": "webhook"}
            failed = [f"{names[c]} : {error}" for c, error in result["results"].items() if error]
            sent = [names[c] for c, error in result["results"].items() if not error]
            text = (f"Alerte d'essai envoyée ({' et '.join(sent)}). " if sent else "") + (f"Échec : {' ; '.join(failed)}" if failed else "")
            kit.flash("error" if failed else "success", text)
        return redirect(url_for("alerts_page"))

    # ------------------------------------------------------------------ export SIEM

    def siem_view(cfg, error=None, status=200):
        module = config.get("siem")
        shown = request.args.get("exemple", "") if request.args.get("exemple", "") in module.FORMATS else (cfg["format"] if cfg.get("format") in module.FORMATS else "json")
        return render("siem.html", "siem", status, cfg=cfg, m=module, state=kit.state("siem"), error=error, live=kit.tool("spambuntu-siem", ["status"]),
                      preview=kit.tool("spambuntu-siem", ["preview", "--format", shown]), shown=shown)

    @app.get("/alertes/siem")
    @kit.require(RIGHT)
    def siem_page():
        return siem_view(kit.load("siem"))

    @app.post("/alertes/siem")
    @kit.require("config.write")
    def siem_save():
        form = request.form
        raw = {k: form_text(form, k) for k in ("host", "port", "transport", "format", "framing", "facility")}
        raw.update(enabled=form_bool(form, "enabled"), streams=form.getlist("streams"), ca_pem=form.get("ca_pem", ""), client_cert=form.get("client_cert", ""),
                   client_key=form.get("client_key", ""))
        shown = {k: v for k, v in raw.items() if k != "client_key"}
        if form_bool(form, "clear_client_key"):
            raw["__clear__"] = ["client_key"]
        try:
            kit.submit("siem", raw)
        except config.ConfigError as exc:
            return siem_view({**config.get("siem").validate({}), **shown}, str(exc), 422)
        return redirect(url_for("siem_page"))

    @app.post("/alertes/siem/essai")
    @kit.require("config.write")
    def siem_test():
        result = kit.tool("spambuntu-siem", ["test"])
        kit.audit("siem.test", **({} if result.get("ok") else {"refused": str(result.get("error"))[:120]}))
        if result.get("ok"):
            kit.flash("success", f"{result['message']}{' (' + result['peer'] + ')' if result.get('peer') else ''}")
        else:
            kit.flash("error", f"Essai de l'export : {result.get('error')}")
        return redirect(url_for("siem_page"))
