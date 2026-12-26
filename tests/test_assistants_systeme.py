"""Rubriques Configuration et Système : les formulaires de plusieurs champs sont des assistants, et ce qu'ils déclarent existe."""
import re
from pathlib import Path

import pytest

WEBUI = Path(__file__).resolve().parents[1] / "appliance/webui"
SCRIPT = (WEBUI / "static/wizard.js").read_text()
# Page -> nombre d'assistants. Les autres formulaires de ces pages sont des actions, des filtres ou l'ajout d'un seul champ.
PAGES = {"smtp_controles": 1, "smtp_limites": 1, "smtp_destinataires": 1, "smtp_routage": 3, "smtp_file": 1, "smtp_tls": 1, "smtp_certificats": 2,
         "digest_planification": 1, "digest_contenu": 1, "digest_presentation": 2, "digest_destinataires": 1, "digest_limites": 1, "digest_portail": 1, "digest_utilisateurs": 1,
         "groupe_edit": 1, "annuaire_ldap": 1, "annuaire_saisie": 1, "administrateur": 1, "administrateurs_acces": 1, "administrateurs_annuaire": 1, "administrateurs_jetons": 1,
         "administrateurs_roles": 1, "compte": 2, "sauvegarde": 1, "sauvegarde_restaurer": 1, "sauvegarde_planifier": 1, "siem": 1, "alertes": 1}


@pytest.mark.parametrize("name,count", PAGES.items())
def test_pages(name, count):
    text = (WEBUI / f"templates/{name}.html").read_text()
    forms = [form for form in re.findall(r"<form .*?</form>", text, re.S) if "data-wizard=" in form]
    assert len(forms) == count
    for form in forms:
        assert len(re.findall(r"call f\.step\(", form)) >= 2
        assert "f.save(" in form or "form-actions" in form                    # sans quoi wizard.js ne trouve pas le bouton d'envoi
        assert "<h2" not in form.split("call f.step(", 1)[1]                   # le titre d'une étape est sa légende
    for kind in re.findall(r"""(?:\blist=|data-list=)['"](\w+)""", text):
        assert re.search(rf"^    {kind}: ", SCRIPT, re.M), kind
    for check in re.findall(r"check='(\w+)'", text):
        assert re.search(rf"CHECKS = {{[^}}]*\b{check}\b", SCRIPT), check


def test_un_seul_vocabulaire():
    """Un attribut par mécanisme : les anciens doublons des deux lots ne reviennent pas, et chaque valeur de data-review est connue."""
    for page in (WEBUI / "templates").glob("*.html"):
        text = page.read_text()
        assert not re.search(r"data-(?:more|need-one|lines)\b|card fold", text), page.name
        assert set(re.findall(r'data-review="([^"]*)"', text)) <= {"row", "rows", "off"}, page.name
    kinds = re.findall(r"^    (\w+): (?:\{|single\()", SCRIPT, re.M)
    assert len(kinds) == len(set(kinds))
