"""Anciens liens personnels du résumé (0.3.0), servis par la console : libération et « Mes messages retenus » (sans session).

Ils restent valables jusqu'à leur expiration, et servent encore tant que l'adresse publique du portail n'est pas renseignée.
Le programme de quarantaine applique à ces actions les mêmes limites qu'au portail (score, dossiers, nombre par jour, validation).
"""
from __future__ import annotations

import time
from pathlib import Path

from flask import abort, redirect, render_template, request, url_for

import listing
import spambuntu_digest as digest
import spambuntu_mail as mailcfg
import spambuntu_quarantine as quarantine


def register(app, kit):
    kit.public("digest_release", "user_action")         # sans session : protégés par le jeton signé du lien


    flash, secret = kit.flash, kit.secret

    def digest_page(status: int, **ctx):
        response = app.make_response((render_template("digest.html", **ctx), status))
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/digest/<token>")
    def digest_confirm(token):
        try:
            _, rcpt = digest.verify_token(secret, token)
        except digest.DigestError as exc:
            return digest_page(400, error=str(exc))
        return digest_page(200, rcpt=rcpt, token=token)

    @app.post("/digest/<token>")
    def digest_release(token):
        try:
            queue_id, rcpt = digest.verify_token(secret, token)
        except digest.DigestError as exc:
            return digest_page(400, error=str(exc))
        result = kit.quarantine(["release", queue_id, "--actor", "digest", "--recipient", rcpt, "--max-score", str(user_limit())])
        if result.get("ok"):
            return digest_page(200, done=True, requested=result.get("requested"))
        return digest_page(400, error=result.get("error") or "Échec")

    # ------------------------------------------------------------------ espace utilisateur (lien signé du résumé)

    def user_limit() -> float:
        """Score maximal libérable : section « digest », ou ancien réglage tant qu'elle n'a pas été enregistrée."""
        if (Path(app.config["CONF_DIR"]) / "digest.json").is_file():
            return float(kit.load("digest")["limits"]["max_score"])
        try:
            return float(mailcfg.load_config(Path(app.config["MAIL_CONF"]))["digest_release_max_score"])
        except mailcfg.MailError:
            return 0.0

    def user_page(status: int, **ctx):
        response = app.make_response((render_template("espace_utilisateur.html", **ctx), status))
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/mes-messages/<token>")
    def user_messages(token):
        try:
            _, rcpt = digest.verify_token(secret, token, scope="l")
        except digest.DigestError as exc:
            return user_page(400, error=str(exc), messages=[], blocked=0, rcpt="", token="")
        result = kit.quarantine(["list", "--recipient", rcpt, "--max-score", str(user_limit())])
        if not result.get("ok"):
            return user_page(502, error="Impossible de lire vos messages pour le moment.", messages=[], blocked=0, rcpt=rcpt, token=token)
        f = {"q": listing.text_arg(request.args, "q"), "periode": request.args.get("periode", "tout"), "page": listing.page_arg(request.args)}
        if f["periode"] not in listing.PERIODS:
            f["periode"] = "tout"
        needle, horizon = f["q"].lower(), listing.PERIODS[f["periode"]]
        mine = [m for m in result.get("messages", [])
                if (not needle or needle in (str(m.get("from", "")) + " " + str(m.get("subject", ""))).lower())
                and (not horizon or int(m.get("arrived", 0)) >= time.time() - horizon)]
        mine.sort(key=lambda m: -int(m.get("arrived", 0)))
        page_items, pager = listing.paginate(mine, f["page"])
        params = lambda **over: {k: v for k, v in {**f, **over}.items() if v not in ("", None) and {"periode": "tout", "page": 1}.get(k) != v}  # noqa: E731
        return user_page(200, error=None, messages=page_items, total_all=len(result.get("messages", [])), blocked=int(result.get("blocked", 0)),
                         rcpt=rcpt, token=token, f=f, pager=pager, params=params, periods=listing.PERIOD_NAMES)

    @app.get("/mes-messages/<token>/message/<queue_id>")
    def user_message(token, queue_id):
        try:
            _, rcpt = digest.verify_token(secret, token, scope="l")
        except digest.DigestError as exc:
            return user_page(400, error=str(exc), messages=[], blocked=0, rcpt="", token="", f={}, pager=None, params=None, periods=(), total_all=0)
        if not quarantine.QUEUE_ID_RE.fullmatch(queue_id):
            abort(404)
        result = kit.quarantine(["show", queue_id, "--recipient", rcpt, "--max-score", str(user_limit())])
        if not result.get("ok"):
            flash("error", "Ce message n'est plus disponible dans votre espace")
            return redirect(url_for("user_messages", token=token))
        response = app.make_response(render_template("espace_message.html", m=result["message"], rcpt=rcpt, token=token))
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.post("/mes-messages/<token>/<action>")
    def user_action(token, action):
        if action not in ("release", "delete"):
            abort(404)
        try:
            _, rcpt = digest.verify_token(secret, token, scope="l")
        except digest.DigestError as exc:
            return user_page(400, error=str(exc), messages=[], blocked=0, rcpt="", token="")
        queue_id = request.form.get("queue_id", "")
        if not quarantine.QUEUE_ID_RE.fullmatch(queue_id):
            flash("error", "Identifiant de message invalide")
            return redirect(url_for("user_messages", token=token))
        args = [action, queue_id, "--actor", "utilisateur", "--recipient", rcpt]
        if action == "release":
            args += ["--max-score", str(user_limit())]
        result = kit.quarantine(args)
        flash("success" if result.get("ok") else "error", result.get("message") or result.get("error") or "Échec")
        return redirect(url_for("user_messages", token=token))
