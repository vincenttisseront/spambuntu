"""Liens d'action du résumé : une page de confirmation, puis l'action. Un simple GET (aperçu, antivirus de liens) ne fait rien."""
from __future__ import annotations

import hashlib

from flask import g

import spambuntu_tokens as tokens

ACTIONS = {
    "release": ("Confirmer : libérer ce message", "Vous le recevez dans votre boîte.", "Oui, libérer"),
    "approve": ("Confirmer : libérer et approuver l'expéditeur", "Vous le recevez, et les prochains messages de cet expéditeur ne seront plus retenus comme indésirables.", "Oui, libérer et approuver"),
    "block": ("Confirmer : bloquer l'expéditeur", "Ce message est supprimé, et les prochains de cet expéditeur seront retenus.", "Oui, bloquer"),
    "delete": ("Confirmer : supprimer ce message", "Ce message est supprimé tout de suite.", "Oui, supprimer"),
    "report": ("Confirmer : signaler ce message", "Vous prévenez l'administrateur que ce message est dangereux ou trompeur.", "Oui, signaler"),
    "request": ("Confirmer : demander à l'administrateur", "L'administrateur décide s'il peut vous être remis.", "Oui, demander"),
}


def register(app, kit):

    def read(token: str) -> tuple:
        generation, action, qid, rcpt = tokens.verify(kit.key(), "resume", token, 4)
        if generation != kit.generation():
            raise tokens.TokenError("Ce lien a expiré")
        if action not in ACTIONS or not kit.is_open():
            raise tokens.TokenError("Ce lien n'est pas valide")
        g.rcpt = rcpt
        return action, qid, rcpt

    def show(token, action, status=200, **ctx):
        title, effect, button = ACTIONS[action]
        session = kit.session()
        return kit.page("portail_confirmation.html", status, token=token, action=action, title=title, effect=effect, button=button,
                        member=bool(session and session[0] == g.rcpt), **{"message": None, "done": None, "error": None, **ctx})

    @app.get("/a/<token>")
    def confirm_action(token):
        action, qid, rcpt = read(token)
        if not kit.allow("resume", 60):
            return kit.page("portail_erreur.html", 429, error="Trop de demandes : patientez quelques minutes puis recommencez.")
        found = kit.user("message", rcpt, "--id", qid)
        if not found.get("ok") and action != "request":
            return show(token, action, 410, error=found.get("error") or "Le service ne répond pas")
        return show(token, action, message=found.get("message"))

    @app.post("/a/<token>")
    def do_action(token):
        action, qid, rcpt = read(token)
        if not kit.allow("action", 60):
            return kit.page("portail_erreur.html", 429, error="Trop de demandes : patientez quelques minutes puis recommencez.")
        # Usage unique : le programme root retient l'empreinte du lien. Le jeton lui-même ne paraît ni dans les processus ni dans les journaux.
        used = hashlib.sha256(token.encode()).hexdigest()
        result = kit.user("act", rcpt, "--id", qid, "--action", action, "--via", "resume", "--token", used)
        if not result.get("ok"):
            return show(token, action, 409, error=result.get("error") or "Le service ne répond pas")
        return show(token, action, done=result.get("message"))
