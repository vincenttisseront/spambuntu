"""Réputation : listes DNS, résolveur, pays et réseaux, domaines récents, premier contact, apprentissage."""
from __future__ import annotations

from flask import abort, redirect, render_template, request, url_for

import spambuntu_learn as learning
from formrows import lines, rows
from kit import config, form_bool, form_lines, form_text

TABS = (("listes", "Listes DNS"), ("resolveur", "Résolveur DNS"), ("origine", "Pays et réseaux"), ("domaines", "Domaines et correspondants"), ("apprentissage", "Apprentissage"))


def _lists(form, section) -> dict:
    custom = [{**r, "codes": [c for c in r["codes"].replace(",", " ").split() if c]} for r in rows(form, "custom", ("zone", "kind", "points", "codes"), "zone")]
    return {"lists": {name: {"enabled": form_bool(form, f"on-{name}"), "weight": form.get(f"weight-{name}", "1")} for name in section.LISTS},
            "custom": custom, "dqs_enabled": form_bool(form, "dqs_enabled")}


def _resolver(form, section) -> dict:
    private = []
    for number, text in lines(form, "private"):
        zone, *servers = text.replace(",", " ").split()
        if not servers:
            raise config.ConfigError(f"Domaines internes, ligne {number} : format attendu « corp.exemple.fr 10.0.0.53 »")
        private.append({"zone": zone, "servers": servers})
    return {"dns": {"mode": form.get("mode", ""), "servers": form_lines(form, "servers"), "private": private, "postfix": form_bool(form, "postfix")}}


def _origin(form, section) -> dict:
    return {"countries": rows(form, "country", ("value", "mode", "points"), "value"), "asns": rows(form, "asn", ("value", "mode", "points"), "value")}


def _domains(form, section) -> dict:
    return {"age": {"mode": form.get("age_mode", ""), "wait": form.get("age_wait", ""), "links": form_bool(form, "age_links"), "tiers": rows(form, "tier", ("days", "points"), "days"),
                    "action": form.get("age_action", ""), "action_days": form.get("age_action_days", ""), "exempt": form_lines(form, "age_exempt"), "server": form_text(form, "age_server")},
            "first_contact": {"enabled": form_bool(form, "contact_enabled"), "days": form.get("contact_days", ""), "warmup": form.get("contact_warmup", "")}}


def _learning(form, section) -> dict:
    return {"bayes": {"enabled": form_bool(form, "bayes_enabled"), "autolearn": form_bool(form, "autolearn"),
                      **{k: form.get(k, "") for k in ("weight", "min_learns", "spam_threshold", "ham_threshold", "expire_days")}},
            "fuzzy": {"public": form_bool(form, "fuzzy_public"), "local": form_bool(form, "fuzzy_local"), "weight": form.get("fuzzy_weight", "")}, "neural": form_bool(form, "neural")}


PARSERS = {"listes": _lists, "resolveur": _resolver, "origine": _origin, "domaines": _domains, "apprentissage": _learning}


def register(app, kit):
    kit.nav("Protection", "reputation", "Réputation", "radar", "reputation_page", order=50)
    section = config.get("reputation")
    app.config.setdefault("LEARNER", learning.learn)
    app.jinja_env.filters.setdefault("private_line", lambda z: " ".join([z["zone"], *z["servers"]]))

    def page(tab, cfg=None, error=None, status=200, **extra):
        cfg = cfg if cfg is not None else kit.load("reputation")
        tabs = [(key, label, url_for("reputation_page") if key == "listes" else url_for("reputation_tab", tab=key)) for key, label in TABS]
        base = dict(active="reputation", tab=tab, tabs=tabs, cfg=cfg, error=error, state=kit.state("reputation"), rep=section, applied=kit.load("reputation"))
        if tab == "apprentissage":
            base["bayes"] = kit.tool("spambuntu-smtpctl", ["bayes"], timeout=60)
        return render_template(f"reputation_{tab}.html", **{**base, **extra}), status

    @app.get("/reputation")
    @kit.require("config.read")
    def reputation_page():
        return page("listes")

    @app.get("/reputation/<tab>")
    @kit.require("config.read")
    def reputation_tab(tab):
        if tab not in dict(TABS) or tab == "listes":
            abort(404)
        return page(tab)

    @app.post("/reputation/<tab>")
    @kit.require("config.write")
    def reputation_save(tab):
        if tab not in PARSERS:
            abort(404)
        current, raw = kit.load("reputation"), None
        try:
            raw = {**current, **PARSERS[tab](request.form, section)}
            raw.pop("dqs_key", None)
            if tab == "listes":
                raw["dqs_key"] = form_text(request.form, "dqs_key")
                if form_bool(request.form, "clear_dqs_key"):
                    raw["__clear__"] = ["dqs_key"]
                if raw["dqs_enabled"] and not raw["dqs_key"] and ("__clear__" in raw or "dqs_key" not in kit.state("reputation")["secrets"]):
                    raise config.ConfigError("Saisissez la clé Spamhaus DQS pour utiliser ce service")
            kit.submit("reputation", raw)
        except config.ConfigError as exc:
            return page(tab, {**current, **(raw or {})}, str(exc), 422, typed=request.form)
        return redirect(url_for("reputation_page") if tab == "listes" else url_for("reputation_tab", tab=tab))

    @app.post("/reputation/listes/diagnostic")
    @kit.require("config.read")
    def reputation_check():
        which = request.form.get("resolver", "active")
        if which not in ("active", "system", "local"):
            abort(400)
        report = kit.tool("spambuntu-smtpctl", ["lists", "--resolver", which], timeout=60)
        rows_by_id = {r["id"]: r for r in report.get("rows", [])}
        return page("listes", report=report, found=rows_by_id, chosen=which)

    @app.post("/reputation/apprentissage/messages")
    @kit.require("config.write")
    def reputation_learn():
        kind = request.form.get("kind", "")
        try:
            messages = [m for upload in request.files.getlist("messages") if upload.filename for m in learning.split(upload.read(learning.MAX_TOTAL + 1))]
            result = app.config["LEARNER"](messages, kind, kit.load("reputation")["fuzzy"]["local"])
        except learning.LearnError as exc:
            return page("apprentissage", learn_error=str(exc), status=422)
        kit.audit("bayes.learn", kind=kind, **{k: result[k] for k in ("learned", "known", "failed")})
        return page("apprentissage", learned=result, kind=kind)

    @app.post("/reputation/apprentissage/effacer")
    @kit.require("config.write")
    def reputation_reset():
        if not form_bool(request.form, "confirm"):
            return page("apprentissage", reset_error="Cochez la case pour confirmer : l'apprentissage effacé ne peut pas être récupéré.", status=422)
        result = kit.tool("spambuntu-smtpctl", ["bayes-reset"], timeout=120)
        kit.audit("bayes.reset")
        kit.flash("success" if result.get("ok") else "error", "Filtre bayésien remis à zéro." if result.get("ok") else result.get("error", "La remise à zéro a échoué"))
        return redirect(url_for("reputation_tab", tab="apprentissage"))
