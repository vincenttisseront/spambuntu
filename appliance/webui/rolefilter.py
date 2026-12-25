"""Ce qu'un rôle ne peut pas faire ne lui est pas proposé, sur toutes les pages, y compris celles qui n'ont rien prévu.

La protection réelle est `kit.require`, côté serveur. Ici on accorde seulement l'affichage : chaque formulaire et chaque lien de la page
est rapproché de la vue qu'il appelle. Si le compte n'en a pas le droit, le lien disparaît, et le formulaire reste lisible mais
inactif, sans bouton : un compte en lecture seule voit les réglages sans croire qu'il peut les changer.
"""
from __future__ import annotations

import html
import re
import urllib.parse

from werkzeug.exceptions import HTTPException

FORM_RE = re.compile(r"(<form\b[^>]*>)(.*?)(</form>)", re.S | re.I)
LINK_RE = re.compile(r"<a\b[^>]*>", re.I)
ATTRIBUTE_RE = re.compile(r"""\b(method|action|href)\s*=\s*"([^"]*)\"""", re.I)
FIELD_RE = re.compile(r"""<(?:textarea|select|input(?![^>]*type="hidden"))\b""", re.I)
NOTE = '<p class="muted small readonly-note">Votre rôle permet de consulter cette page, pas de la modifier.</p>'


def allowed(app, can, url: str, method: str) -> bool:
    """Le compte peut-il ouvrir cette adresse de la console ? Une adresse externe ou inconnue n'est pas concernée."""
    parts = urllib.parse.urlsplit(html.unescape(url))
    if parts.scheme or parts.netloc or not parts.path.startswith("/"):
        return True
    try:
        endpoint, _ = app.url_map.bind("").match(parts.path, method=method)
    except HTTPException:
        return True
    permission = getattr(app.view_functions.get(endpoint), "permission", None)
    return permission is None or can(permission)


def adapt(app, can, page: str) -> str:
    seen: dict = {}

    def check(url, method):
        if (url, method) not in seen:
            seen[(url, method)] = allowed(app, can, url, method)
        return seen[(url, method)]

    def form(m):
        opening, content, closing = m.groups()
        attributes = {k.lower(): v for k, v in ATTRIBUTE_RE.findall(opening)}
        if attributes.get("method", "get").lower() != "post" or not attributes.get("action") or check(attributes["action"], "POST"):
            return m.group(0)
        note = NOTE if FIELD_RE.search(content) else ""
        return f'{opening}<fieldset class="readonly" disabled>{note}{content}</fieldset>{closing}'

    def link(m):
        found = next((v for k, v in ATTRIBUTE_RE.findall(m.group(0)) if k.lower() == "href"), "")
        return m.group(0) if not found or check(found, "GET") else m.group(0)[:-1] + " hidden>"
    return LINK_RE.sub(link, FORM_RE.sub(form, page))
