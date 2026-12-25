"""Mes listes : expéditeurs approuvés et bloqués par l'utilisateur."""
from __future__ import annotations

from flask import g, redirect, request, url_for


def register(app, kit):

    @app.get("/listes")
    @kit.member("lists")
    def lists():
        found = kit.user("lists", g.rcpt)
        if not found.get("ok"):
            return kit.page("portail_erreur.html", 502, error=found.get("error") or "Le service ne répond pas")
        return kit.page("portail_listes.html", active="lists", lists=found["lists"], limit=found["max_entries"], profile=g.profile, error=None, entry="", kind="")

    @app.post("/listes")
    @kit.member("lists")
    def lists_save():
        kind, entry, remove = request.form.get("liste", ""), (request.form.get("entree") or "").strip()[:320], request.form.get("operation") == "retirer"
        if kind not in ("safe", "block") or not entry:
            return redirect(url_for("lists"))
        result = kit.user("lists", g.rcpt, "--remove" if remove else "--add", kind, "--entry", entry)
        if result.get("ok"):
            kit.flash("success", f"{kit.t('Expéditeur retiré' if remove else 'Expéditeur ajouté')} : {result.get('entry') or entry}")
            return redirect(url_for("lists"))
        # La saisie n'est jamais perdue : la page est réaffichée avec l'erreur et la valeur refusée.
        found = kit.user("lists", g.rcpt)
        return kit.page("portail_listes.html", 422, active="lists", lists=found.get("lists", {"safe": [], "block": []}), limit=found.get("max_entries", 0),
                        profile=getattr(g, "profile", {"rights": {}}), error=result.get("error") or "Le service ne répond pas", entry=entry, kind=kind)
