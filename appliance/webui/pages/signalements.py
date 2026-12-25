"""Signalements : file de tri, fiche, décision, réponse au signalant, réglages."""
from __future__ import annotations

from flask import abort, redirect, render_template, request, url_for

import charts
import spambuntu_ai_schema as schema
import spambuntu_reports as reports
from kit import config, form_bool, form_lines, form_text
from pages.menaces import block_entries

TOOL = "spambuntu-reports"
SOURCES = {"portail": "Portail", "banniere": "Bannière", "courriel": "Courriel"}
TEMPLATES = (("reply_phishing", "Hameçonnage confirmé"), ("reply_spam", "Spam"), ("reply_legitimate", "Légitime"))


def register(app, kit):
    kit.nav("Menaces", "reports", "Signalements", "flag", "reports_page", order=30, permission="quarantine.read")

    def show(template, tab, status=200, **data):
        tabs = [("new", "À trier", url_for("reports_page")), ("done", "Traités", url_for("reports_page", etat="traites"))]
        if kit.can("config.read"):
            tabs.append(("settings", "Réglages", url_for("reports_settings")))
        return kit.no_store(render_template(template, active="reports", tab=tab, tabs=tabs, sources=SOURCES, decisions=reports.DECISIONS, **data), status)

    @app.get("/signalements")
    @kit.require("quarantine.read")
    def reports_page():
        state = "done" if request.args.get("etat") == "traites" else "new"
        data = kit.tool(TOOL, ["list", "--state", state])
        stats = data.get("stats") or {}
        decisions = [{"key": k, "name": name, "n": (stats.get("decisions") or {}).get(k, 0)} for k, name in reports.DECISIONS.items()]
        return show(
            "signalements.html",
            state,
            error=None if data.get("ok") else data.get("error"),
            items=data.get("reports", []),
            stats=stats,
            split=charts.bars(decisions),
            cfg=kit.load("reports"),
        )

    @app.get("/signalements/<int:rid>")
    @kit.require("quarantine.read")
    def report_detail(rid):
        data = kit.tool(TOOL, ["show", rid])
        if not data.get("ok"):
            kit.flash("error", data.get("error") or "Signalement introuvable")
            return redirect(url_for("reports_page"))
        return show("signalement.html", "done" if data["report"]["state"] == "done" else "new", r=data["report"], reply=data["reply"], info=schema)

    @app.post("/signalements/<int:rid>/analyser")
    @kit.require("quarantine.read")
    def report_analyze(rid):
        result = kit.tool(TOOL, ["analyze", rid, "--actor", kit.actor()], timeout=240)
        if not result.get("ok"):
            kit.flash("error", result.get("error") or "Analyse impossible")
        elif result.get("ai_error"):
            kit.flash("warning", f"Moteurs relus ; l'IA n'a pas répondu : {result['ai_error']}")
        else:
            kit.flash("success", "Analyse terminée")
        return redirect(url_for("report_detail", rid=rid))

    @app.post("/signalements/<int:rid>/decider")
    @kit.require("quarantine.act")
    def report_decide(rid):
        decision = request.form.get("decision", "")
        if decision not in reports.DECISIONS:
            abort(400)
        shown = kit.tool(TOOL, ["show", rid])
        args = ["decide", rid, "--decision", decision, "--actor", kit.actor(), "--comment", form_text(request.form, "comment")[:300]]
        result = kit.tool(TOOL, args if form_bool(request.form, "reply") else [*args, "--no-reply"], timeout=120)
        if not result.get("ok"):
            kit.flash("error", result.get("error") or "Décision impossible")
            return redirect(url_for("report_detail", rid=rid))
        kit.audit("report.decide", report=rid, decision=decision)
        text, kind = [f"Signalement classé : {reports.DECISIONS[decision].lower()}", *result.get("done", [])], "success"
        block = request.form.get("block", "")
        sender = (shown.get("report") or {}).get("sender", "")
        if decision != "legitimate" and block in ("sender", "domain") and "@" in sender and kit.can("config.write"):
            added, error = block_entries(kit, [sender if block == "sender" else sender.rpartition("@")[2]])
            text.append(error or ("expéditeur bloqué" if added else "expéditeur déjà bloqué"))
            kind = "warning" if error else kind
        kit.flash(kind, " ; ".join(text))
        return (
            redirect(url_for("threat_campaign", cid=result["campaign"]))
            if decision == "phishing" and result.get("campaign") and request.form.get("then") == "campaign"
            else redirect(url_for("reports_page"))
        )

    # ------------------------------------------------------------------ réglages

    def settings_page(cfg, error=None, status=200):
        domains = [d["name"] for d in kit.mail_config()["domains"]]
        orphans = [a for a in cfg["addresses"] if isinstance(a, str) and a.rpartition("@")[2] not in domains] if isinstance(cfg["addresses"], list) else []
        return show("signalements_reglages.html", "settings", status, cfg=cfg, state=kit.state("reports"), error=error, domains=domains, orphans=orphans, templates=TEMPLATES)

    @app.get("/signalements/reglages")
    @kit.require("config.read")
    def reports_settings():
        return settings_page(kit.load("reports"))

    @app.post("/signalements/reglages")
    @kit.require("config.write")
    def reports_settings_save():
        form = request.form
        raw = {
            "addresses": form_lines(form, "addresses"),
            "reply_from": form_text(form, "reply_from"),
            **{k: form.get(k, "") for k in ("max_per_sender_hour", "max_per_hour", "keep_days", *(t[0] for t in TEMPLATES))},
            **{k: form_bool(form, k) for k in ("accept_external", "auto_analyze", "learn", "reply_enabled")},
        }
        domains = {d["name"] for d in kit.mail_config()["domains"]}
        try:
            config.get("reports").validate(raw)
            stray = next((a for a in raw["addresses"] if a.rpartition("@")[2].lower() not in domains), None)
            if stray:
                raise config.ConfigError(f"{stray} n'appartient à aucun de vos domaines protégés")
            kit.submit("reports", raw)
        except config.ConfigError as exc:
            return settings_page({**kit.load("reports"), **raw}, str(exc), 422)
        return redirect(url_for("reports_settings"))
