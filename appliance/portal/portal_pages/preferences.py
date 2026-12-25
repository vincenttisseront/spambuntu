"""Mes préférences : langue, fréquence du résumé, désinscription si l'administrateur l'autorise."""
from __future__ import annotations

from flask import g, redirect, request, url_for


def register(app, kit):

    def page(found, error=None, status=200):
        if not found.get("ok"):
            return kit.page("portail_erreur.html", 502, error=found.get("error") or "Le service ne répond pas")
        return kit.page("portail_preferences.html", status, active="preferences", profile=g.profile, error=error)

    @app.get("/preferences")
    @kit.member("preferences")
    def preferences():
        return page(kit.user("prefs", g.rcpt))

    @app.post("/preferences")
    @kit.member("preferences")
    def preferences_save():
        args = []
        for name, option, allowed in (("langue", "--lang", ("", "fr", "en")), ("frequence", "--freq", ("", "all", "daily", "weekly", "never"))):
            value = request.form.get(name)
            if value is not None and value in allowed:
                args += [option, value]
        result = kit.user("prefs", g.rcpt, *args)
        if not result.get("ok"):
            return page(kit.user("prefs", g.rcpt), result.get("error"), 422)
        kit.flash("success", kit.t("Préférences enregistrées"))
        return redirect(url_for("preferences"))
