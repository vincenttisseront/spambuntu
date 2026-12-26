"""Page d'arrivée d'un exercice d'hameçonnage : elle dit tout de suite que c'en est un, et explique ce qui aurait pu alerter.

Aucun champ de saisie, aucun formulaire, aucun bouton, aucun lien : il n'y a rien à remplir ni à craindre. Le jeton signé dit quel modèle a été reçu ; l'adresse de la personne n'y figure pas.
Le clic est compté par spambuntu-awareness (root). S'il ne répond pas, la page s'affiche quand même."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from flask import request

import spambuntu_tokens as tokens

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "awareness"))
import spambuntu_awareness_models as models  # noqa: E402


def register(app, kit):
    @app.get(models.PATH + "<token>")
    def awareness_landing(token):
        _, _, model, names = tokens.verify(kit.key(), models.SCOPE, token, 4)
        if request.method == "HEAD":                                    # aperçu d'une messagerie : ce n'est pas un clic
            return "", 204
        if kit.allow("sensibilisation", 30):
            kit.tool("spambuntu-awareness", ["click"], 20, stdin=json.dumps({"token": token}))
        found = models.MODELS.get(model)                                # modèle retiré depuis : la page reste utile sans ses indices
        return kit.page("sensibilisation.html", model=found, names=names == "1")
