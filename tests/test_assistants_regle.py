"""Règle de la console : un formulaire où l'on saisit au moins deux informations est un assistant (static/wizard.js).

Tous les modèles sont lus, macros comprises. Un formulaire qui n'est pas un assistant figure dans EXCEPTIONS, avec sa raison ; une exception devenue
inutile fait échouer le test."""
import re
from pathlib import Path

import pytest

WEBUI = Path(__file__).resolve().parents[1] / "appliance/webui"
TEMPLATES = sorted((WEBUI / "templates").glob("*.html"))
SCRIPT = (WEBUI / "static/wizard.js").read_text()

# (page, cible du formulaire) -> pourquoi il reste simple. « même page » : formulaire GET sans action.
EXCEPTIONS = {
    ("login.html", "login"): "connexion : identifiant et mot de passe se saisissent ensemble, les gestionnaires de mots de passe en dépendent",
    # Recherches et filtres : rien n'est enregistré, tous les critères sont facultatifs et se combinent d'un coup d'œil.
    ("archive_recherche.html", "archive_search"): "recherche ; en POST pour que le motif et les adresses n'entrent pas dans l'URL",
    ("audit.html", "audit_page"): "filtres du journal d'audit",
    ("auth_rapports.html", "auth_reports"): "filtres des rapports DMARC : domaine et période",
    ("boites_acces_journal.html", "même page"): "recherche dans le journal des connexions",
    ("boites_sauvegarde.html", "même page"): "recherche d'un message dans une sauvegarde : dossier et mots",
    ("espace_utilisateur.html", "user_messages"): "recherche dans la quarantaine d'une personne",
    ("journal.html", "journal_page"): "filtres du journal des messages",
    ("liens_clics.html", "links_clicks"): "filtres des clics",
    ("quarantaine.html", "quarantine_page"): "filtres de la quarantaine",
    ("regles_liste.html", "même page"): "recherche dans une liste",
    ("sandbox.html", "sandbox_page"): "filtres des analyses",
    ("supervision_journaux.html", "logs_page"): "choix du journal système à lire",
    ("banniere_edit.html", "banners_preview"): "aperçu : format et langue changent l'image affichée à côté, rien n'est enregistré",
    # Décisions sur ce que la page montre : l'action est le bouton ; les cases la précisent ou la confirment.
    ("archive_gels.html", "archive_release"): "levée d'un gel : un motif et sa case de confirmation, sous le gel concerné",
    ("quarantaine_demandes.html", "quarantine_decide"): "réponse à une demande : accepter ou refuser, commentaire facultatif",
    ("quarantaine_detail.html", "quarantine_action"): "libération du message affiché : tous les destinataires par défaut, confirmation si danger",
    ("quarantaine_detail.html", "quarantine_classify"): "déplacement du message affiché : un dossier, et l'accord pour lever le danger",
    ("quarantaine_detail.html", "quarantine_forward"): "envoi d'une copie : une adresse et sa case de confirmation",
    ("supervision_file.html", "queue_action"): "action sur les messages cochés dans la file d'attente, avec sa case de confirmation",
    # Tableau
    ("regles_liste.html", "rules_list_edit"): "tableau d'entrées existantes corrigées sur place, cinquante par page : l'ajout, lui, est un assistant",
}

MACRO = re.compile(r"{%-?\s*macro\s+(\w+)\(([^)]*)\)\s*-?%}(.*?){%-?\s*endmacro\s*-?%}", re.S)
CALL = re.compile(r"{{-?\s*(?:\w+\.)?(\w+)\(((?:'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|[^'\"}])*?)\)\s*-?}}")
FORM = re.compile(r"<form\b((?:{{.*?}}|{%.*?%}|[^>])*)>(.*?)</form>", re.S)
INPUT = re.compile(r"<(input|select|textarea)\b((?:{{.*?}}|{%.*?%}|[^>])*)>", re.S)


def read(page: Path) -> str:
    return re.sub(r"{#.*?#}", "", page.read_text(), flags=re.S)


SHARED = {name: body for page in TEMPLATES if page.name.startswith("_") for name, _, body in MACRO.findall(read(page))}


def expand(text: str, macros: dict, depth: int = 4) -> str:
    """Remplace les appels de macros par leur contenu ; le premier argument littéral y devient `name`."""
    def one(call):
        body = macros.get(call[1])
        if body is None:
            return call[0]
        first = re.match(r"\s*'([^']*)'", call[2])
        return expand(body.replace("{{ name }}", first[1]) if first else body, macros, depth - 1) if depth else ""
    return CALL.sub(one, text)


def fields(html: str) -> set:
    """Noms des champs saisis ; les cases d'une même question partagent leur nom et comptent pour une."""
    found = set()
    for tag, attributes in INPUT.findall(html):
        kind, name = re.search(r'\btype="([^"]*)"', attributes), re.search(r'\bname="([^"]*)"', attributes)
        if name and not (tag == "input" and kind and kind[1] in ("hidden", "submit", "button", "reset", "image")):
            found.add(name[1])
    return found


def forms(text: str) -> list:
    """[(cible, attributs, contenu, champs saisis)] d'un modèle."""
    macros = {**SHARED, **{name: body for name, _, body in MACRO.findall(text)}}
    out = []
    for attributes, body in FORM.findall(text):
        full = expand(body, macros)
        names, ident = fields(full), re.search(r'\bid="([^"{]+)"', attributes)
        if ident:                                                         # champs rattachés de loin : <input form="…">
            names |= fields("".join(m[0] for m in INPUT.finditer(expand(text, macros)) if f'form="{ident[1]}"' in m[0]))
        target = re.search(r"action=\"{{\s*url_for\('([\w.]+)'", attributes)
        out.append((target[1] if target else "même page", attributes, full, names))
    return out


def offenders(page: str, text: str) -> set:
    return {(page, target) for target, attributes, _, names in forms(text) if len(names) >= 2 and "data-wizard=" not in attributes}


def test_tout_formulaire_de_saisie_est_un_assistant():
    found = set().union(*(offenders(page.name, read(page)) for page in TEMPLATES))
    assert not found - set(EXCEPTIONS), "formulaires à convertir en assistants (docs/developpement.md), ou à justifier ici"
    assert not set(EXCEPTIONS) - found, "exceptions devenues inutiles"
    assert all(len(reason) > 15 for reason in EXCEPTIONS.values())


def test_aucun_formulaire_n_echappe_a_la_lecture():
    for page in TEMPLATES:
        text = read(page)
        assert len(FORM.findall(text)) == len(re.findall(r"<form\b", text)), page.name


@pytest.mark.parametrize("html,count", [
    ("""<form method="post" action="{{ url_for('x') }}">{{ f.csrf() }}{{ f.text('a', 'A') }}{{ f.toggle('b', 'B', c) }}</form>""", 1),
    ("""<form method="post">{{ f.text('a', "L'un (deux)") }}<input type="hidden" name="b"><button name="c">ok</button></form>""", 0),
    ("""<form>{% for d in x %}<input type="checkbox" name="d" value="{{ d }}">{% endfor %}</form>""", 0),
    ("""{% macro m() %}<input name="a"><input name="b">{% endmacro %}<form>{{ m() }}</form>""", 1),
    ("""<form id="z"><input name="a"></form><select name="b" form="z"></select>""", 1),
    ("""<form {% if a > 1 %}class="b"{% endif %}><input name="a" {% if a > 1 %}checked{% endif %}><textarea name="b"></textarea></form>""", 1),
    ("""<form data-wizard="edit"><input name="a"><input name="b"></form>""", 0),
])
def test_la_lecture_elle_meme(html, count):
    assert len(offenders("essai.html", html)) == count


@pytest.mark.parametrize("page", [p for p in TEMPLATES if "data-wizard=" in p.read_text()], ids=lambda p: p.stem)
def test_chaque_assistant_fonctionne(page):
    text = read(page)
    for target, attributes, full, _ in forms(text):
        if "data-wizard=" not in attributes:
            continue
        raw = full + "".join(body for name, _, body in MACRO.findall(text) if f"{name}()" in text)
        assert "f.step(" in raw or "data-step=" in raw, target
        assert "form-actions" in raw, target                              # sans quoi wizard.js ne trouve pas le bouton d'envoi
    for kind in re.findall(r"""(?:\blist=|data-list=)['"](\w+)['"]""", text):
        if f'id="{kind}"' not in text:                                    # list="…" d'une <datalist>
            assert re.search(rf"^    {kind}: ", SCRIPT, re.M), kind
    for check in re.findall(r"""\b(?:data-)?check=['"](\w+)['"]""", text):
        assert re.search(rf"CHECKS = {{[^}}]*\b{check}\b", SCRIPT), check
