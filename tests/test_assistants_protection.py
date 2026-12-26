"""Pages de protection : leurs formulaires de saisie sont des assistants, et chaque genre de liste demandé existe dans wizard.js."""
import re
from pathlib import Path

import pytest

WEBUI = Path(__file__).resolve().parent.parent / "appliance/webui"
PAGES = ("regle_edit", "regles_liste", "regles_listes", "regles_essai", "regles_historique", "auth_politiques", "auth_dkim", "auth_dns", "auth_exceptions", "auth_rapports", "pieces_jointes",
         "antivirus", "antivirus_regles", "liens", "liens_listes", "liens_test", "banniere_edit", "bannieres", "bannieres_mentions", "bannieres_objet", "reputation_apprentissage",
         "reputation_domaines", "reputation_listes", "reputation_origine", "reputation_resolveur", "ia", "ia_evaluation", "ia_expediteurs", "ia_fraude", "sandbox_reglages",
         "menaces_reglages", "signalements_reglages", "signalement", "quarantaine_conservation")
FIELD = re.compile(r"f\.(?:text|number|select|lines|secret)\(|<(?:select|textarea)\b")


def forms(name):
    return re.findall(r"<form\b.*?</form>", (WEBUI / f"templates/{name}.html").read_text(), re.S)


@pytest.mark.parametrize("name", PAGES)
def test_saisie_en_assistant(name):
    posts = [form for form in forms(name) if 'method="post"' in form]
    assert any("data-wizard=" in form for form in posts)
    for form in posts:
        if "data-wizard=" in form:
            assert ("f.step(" in form or "data-step=" in form) and ("f.save(" in form or "form-actions" in form)
        else:
            assert len(FIELD.findall(form)) < 2, form[:200]


def test_genres_de_listes_connus():
    source = (WEBUI / "static/wizard.js").read_text()
    kinds = set(re.findall(r"^    (\w+): (?:\{|single\()", source, re.M))
    used = {kind for page in (WEBUI / "templates").glob("*.html") for kind in re.findall(r"\blist='(\w+)'", page.read_text())}
    assert used - {"route"} and used <= kinds, used - kinds
