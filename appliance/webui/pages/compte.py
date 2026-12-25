"""Mon compte : mot de passe, double authentification, codes de secours, sessions ouvertes. Accessible à tout compte connecté."""
from __future__ import annotations

from flask import redirect, render_template, request, session, url_for

import access
import qrsvg


def register(app, kit):
    kit.title("account", "Mon compte")

    def page(error=None, form="", status=200, **extra):
        account, view = kit.account(), kit.view.get()
        rows = kit.access.sessions(view["policy"], view, account["user"])
        for row in rows:
            row.update(current=row["id"] == access.digest(session.get("sid", "")), browser=access.browser_name(row["agent"]))
        return kit.no_store(render_template("compte.html", active="account", error=error, form=form, policy=view["policy"], sessions=rows, **extra), status)

    @app.get("/compte")
    @kit.require("account.self")
    def account_page():
        return page()

    @app.post("/compte/profil")
    @kit.require("account.self")
    def account_profile():
        result = kit.accounts("self", action="profile", name=request.form.get("name", ""), email=request.form.get("email", ""))
        if not result.get("ok"):
            return page(result.get("error"), "profile", 422)
        kit.flash("success", "Profil enregistré.")
        return redirect(url_for("account_page"))

    @app.post("/compte/mot-de-passe")
    @kit.require("account.self")
    def account_password():
        user, ip = kit.actor(), request.remote_addr or ""
        if kit.access.blocked(ip, user):
            return page("Trop de tentatives : réessayez plus tard.", "password", 429)
        if request.form.get("new", "") != request.form.get("again", ""):
            return page("Les deux saisies du nouveau mot de passe diffèrent.", "password", 422)
        result = kit.accounts("self", action="password", password=request.form.get("password", ""), new=request.form.get("new", ""))
        if not result.get("ok"):
            if result.get("code") == "credentials":
                kit.access.fail(ip, user)
            return page(result.get("error"), "password", 422)
        # Les autres sessions du compte sont fermées : elles portent l'ancien numéro de version du compte.
        kit.access.renew(session["sid"], result["gen"], result["ticket"])
        kit.access.close(user=user, keep=session["sid"])
        kit.flash("success", "Mot de passe changé. Vos autres sessions sont fermées.")
        return redirect(url_for("account_page"))

    @app.route("/compte/double-authentification", methods=["GET", "POST"])
    @kit.require("account.self")
    def account_totp():
        if request.method == "POST":
            result = kit.accounts("self", action="totp_confirm", code=request.form.get("code", ""))
            if result.get("ok"):
                return kit.no_store(render_template("compte_codes.html", active="account", codes=result["codes"], first=True))
            error = result.get("error")
        else:
            error = None
            if kit.account()["totp"]:
                return redirect(url_for("account_page"))
        started = kit.accounts("self", action="totp_begin")
        if not started.get("ok"):
            kit.flash("error", started.get("error"))
            return redirect(url_for("account_page"))
        secret = started["secret"]
        return kit.no_store(render_template("compte_totp.html", active="account", error=error, qr=qrsvg.modules(started["uri"]),
                                            secret=" ".join(secret[i:i + 4] for i in range(0, len(secret), 4))), 422 if error else 200)

    @app.post("/compte/double-authentification/<action>")
    @kit.require("account.self")
    def account_totp_action(action):
        if action not in ("retirer", "codes"):
            return redirect(url_for("account_page"))
        user, ip = kit.actor(), request.remote_addr or ""
        if kit.access.blocked(ip, user):
            return page("Trop de tentatives : réessayez plus tard.", "totp", 429)
        result = kit.accounts("self", action="totp_off" if action == "retirer" else "recovery", password=request.form.get("password", ""))
        if not result.get("ok"):
            if result.get("code") == "credentials":
                kit.access.fail(ip, user)
            return page(result.get("error"), "totp", 422)
        if action == "codes":
            return kit.no_store(render_template("compte_codes.html", active="account", codes=result["codes"], first=False))
        kit.flash("success", "Double authentification retirée.")
        return redirect(url_for("account_page"))

    @app.post("/compte/sessions")
    @kit.require("account.self")
    def account_sessions():
        ident, user = request.form.get("id", ""), kit.actor()
        if ident:
            view = kit.view.get()
            if any(s["id"] == ident for s in kit.access.sessions(view["policy"], view, user)):
                kit.access.close(ident=ident)
                kit.audit("session.close", user=user, count=1)
                kit.flash("success", "Session fermée.")
        else:
            count = kit.access.close(user=user, keep=session["sid"])
            kit.audit("session.close", user=user, count=count)
            kit.flash("success", f"{count} autre(s) session(s) fermée(s).")
        return redirect(url_for("account_page"))
