"""Entrée du portail : lien personnel reçu par courriel, demande de lien, déconnexion."""
from __future__ import annotations

import re

from flask import redirect, request, url_for

import spambuntu_tokens as tokens
from portal_app import SESSION_COOKIE

ADDRESS_RE = re.compile(r"[^\s<>\"',;()\[\]\\]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z0-9-]{2,63}")
PAGES = {"messages": "messages", "preferences": "preferences"}


def register(app, kit):
    notices = {"session": "Votre session est terminée. Demandez un nouveau lien, ou ouvrez celui de votre dernier résumé.", "sortie": "Vous êtes déconnecté."}

    def first_page() -> str:
        for page, endpoint in (("messages", "messages"), ("lists", "lists"), ("preferences", "preferences")):
            if kit.is_open(page):
                return endpoint
        return ""

    @app.get("/")
    def home():
        target = first_page()
        if kit.session() and target and "motif" not in request.args:
            return redirect(url_for(target))
        return kit.page("portail_accueil.html", closed=not kit.is_open(), notice=notices.get(request.args.get("motif", "")), sent=False, error=None, address="")

    @app.post("/lien")
    def ask_link():
        """Réponse identique que l'adresse existe ou non, dans le même délai (spambuntu-portalctl le garantit)."""
        conf = kit.conf("portal")
        if not kit.is_open() or not conf.get("request_link"):
            return kit.page("portail_accueil.html", 403, closed=not kit.is_open(), notice=None, sent=False, error=None, address="")
        address = (request.form.get("adresse") or "").strip()[:320]
        error, status = None, 200
        if not ADDRESS_RE.fullmatch(address):
            error, status = "Saisissez une adresse de messagerie complète, par exemple marie@exemple.fr", 422
        elif not kit.allow("lien", 6, 600):
            error, status = "Trop de demandes : patientez quelques minutes puis recommencez.", 429
        elif kit.user("link", address, "--client", request.remote_addr or "").get("slow"):
            error, status = "Trop de demandes : patientez quelques minutes puis recommencez.", 429
        return kit.page("portail_accueil.html", status, closed=False, notice=None, sent=not error, error=error, address=address if error else "")

    @app.get("/e/<token>")
    def enter(token):
        if not kit.is_open():
            return kit.page("portail_accueil.html", 403, closed=True, notice=None, sent=False, error=None, address="")
        generation, rcpt, page = tokens.verify(kit.key(), "entree", token, 3)
        if generation != kit.generation():
            raise tokens.TokenError("Ce lien a expiré")
        target = PAGES.get(page, "messages")
        if not kit.is_open(target):
            target = first_page()
        if not target:
            return kit.page("portail_erreur.html", 403, error="Votre administrateur n'a pas ouvert cette page.")
        return kit.open_session(redirect(url_for(target)), rcpt)            # l'adresse avec le jeton quitte la barre du navigateur

    @app.post("/sortie")
    def leave():
        response = redirect(url_for("home", motif="sortie"))
        response.delete_cookie(SESSION_COOKIE)
        return response
