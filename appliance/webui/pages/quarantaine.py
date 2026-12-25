"""Quarantaine : liste, analyse d'un message, libération et suppression."""
from __future__ import annotations

from flask import abort, redirect, render_template, request, url_for

import listing
import spambuntu_quarantine as quarantine
import spambuntu_rules as rulescfg
import spambuntu_symbols as symdoc


def register(app, kit):
    kit.nav("Courrier", "quarantine", "Quarantaine", "inbox", "quarantine_page", order=10, permission="quarantine.read")

    @app.get("/quarantaine")
    @kit.require("quarantine.read")
    def quarantine_page():
        f = listing.quarantine_filters(request.args)
        base = dict(active="quarantine", f=f, params=lambda **over: listing.url_params(f, **over), periods=listing.PERIOD_NAMES,
                    sorts=listing.QUARANTINE_SORTS, thresholds=kit.thresholds(),
                    has_filters=bool(set(listing.url_params(f, page=1)) - {"vue"}))
        result = kit.quarantine(["list"])
        if not result.get("ok"):
            return render_template("quarantaine.html", messages=[], error=result.get("error"), counts={"admin": 0, "user": 0},
                                   pager=listing.paginate([], 1)[1], reasons=[], folder_list=[], **base)
        everything = result.get("messages", [])
        counts = {"admin": sum(1 for m in everything if m.get("class") != "user"),
                  "user": sum(1 for m in everything if m.get("class") == "user")}
        reasons = sorted({d for m in everything for d in m.get("danger", [])})
        folder_list = sorted({(m.get("folder"), m.get("folder_name") or m.get("folder")) for m in everything if m.get("folder")}, key=lambda x: x[1].lower())
        page_items, pager = listing.paginate(listing.filter_quarantine(everything, f), f["page"])
        return render_template("quarantaine.html", messages=page_items, error=None, counts=counts, pager=pager, reasons=reasons,
                               folder_list=folder_list, **base)

    @app.get("/quarantaine/message/<queue_id>")
    @kit.require("quarantine.read")
    def quarantine_detail(queue_id):
        if not quarantine.QUEUE_ID_RE.fullmatch(queue_id):
            abort(404)
        f = listing.quarantine_filters(request.args)
        result = kit.quarantine(["show", queue_id])
        if not result.get("ok"):
            kit.flash("error", result.get("error") or "Message introuvable")
            return redirect(url_for("quarantine_page", **listing.url_params(f)))
        m = result["message"]
        rows = []
        for sym in m.get("symbols", []):
            category, text = symdoc.describe(sym["name"])
            rows.append({**sym, "category": category, "text": text})
        th = kit.thresholds()
        return render_template("quarantaine_detail.html", active="quarantine", m=m, th=th, gauge=listing.gauge(m.get("score"), th), classes=rulescfg.CLASSES,
                               weighted=[r for r in rows if r["score"] != 0], neutral=[r for r in rows if r["score"] == 0],
                               f=f, back=listing.url_params(f))

    @app.post("/quarantaine/lot")
    @kit.require("quarantine.act")
    def quarantine_bulk():
        action = request.form.get("action", "")
        ids = list(dict.fromkeys(request.form.getlist("queue_id")))[:100]
        back = listing.url_params(listing.quarantine_filters(request.form))
        if action not in ("release", "delete") or not ids or not all(quarantine.QUEUE_ID_RE.fullmatch(i) for i in ids):
            kit.flash("error", "Sélectionnez au moins un message")
            return redirect(url_for("quarantine_page", **back))
        done, errors = 0, []
        for queue_id in ids:
            args = [action, queue_id, "--actor", kit.actor()]
            if request.form.get("learn") == "1":
                args.append("--learn")
            result = kit.quarantine(args)
            if result.get("ok"):
                done += 1
            else:
                errors.append(result.get("error") or "Échec")
        verb = "libéré(s)" if action == "release" else "supprimé(s)"
        if errors:
            kit.flash("error", f"{done} message(s) {verb}, {len(errors)} refusé(s) : {errors[0]}")
        else:
            kit.flash("success", f"{done} message(s) {verb}")
        return redirect(url_for("quarantine_page", **back))

    @app.post("/quarantaine/<action>")
    @kit.require("quarantine.act")
    def quarantine_action(action):
        if action not in ("release", "delete"):
            abort(404)
        queue_id = request.form.get("queue_id", "")
        if not quarantine.QUEUE_ID_RE.fullmatch(queue_id):
            kit.flash("error", "Identifiant de message invalide")
            return redirect(url_for("quarantine_page"))
        args = [action, queue_id, "--actor", kit.actor()]
        if request.form.get("learn") == "1":
            args.append("--learn")
        if action == "release" and request.form.get("confirm") == "on":
            args.append("--confirm-danger")
        result = kit.quarantine(args)
        kit.flash("success" if result.get("ok") else "error", result.get("message") or result.get("error") or "Échec")
        return redirect(url_for("quarantine_page", **listing.url_params(listing.quarantine_filters(request.form))))
