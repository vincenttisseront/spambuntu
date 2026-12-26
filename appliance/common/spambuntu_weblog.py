"""Journaux de la console et du portail sans jeton : un lien personnel recopié d'un journal ouvrirait la boîte de son destinataire.

`gunicorn.conf.py` de chaque application utilise `journal` : accès (méthode, chemin, code ; ni paramètres ni page d'origine) et erreurs.
`FILTER` fait de même pour les erreurs que Flask écrit lui-même (« Exception on /a/<jeton> [GET] »).
"""
from __future__ import annotations

import logging
import re
import urllib.parse

HIDDEN = "[jeton]"
_START = r"(?<![\w./-])"                                                          # début d'une adresse, pas le milieu d'un chemin de fichier
PATHS = re.compile(_START + r"(/(?:digest|mes-messages|a|e|signaler|mobile|sensibilisation)/)[^/\s\]\"']+")   # le jeton est le premier élément
LINKS = re.compile(_START + r"(/l/)[^\s\]\"']+")                                        # site visité, puis jeton
SIGNED = re.compile(r"[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{22,}(?![\w.-])")                # tout jeton signé, où qu'il soit


def mask(text: str) -> str:
    return SIGNED.sub(HIDDEN, LINKS.sub(r"\1" + HIDDEN, PATHS.sub(r"\1" + HIDDEN, str(text))))


def clean_atoms(atoms: dict, environ: dict) -> dict:
    """Champs du journal d'accès de gunicorn, sans jeton, sans paramètre de recherche (adresses, objets) et sur une seule ligne."""
    path = mask(urllib.parse.quote(environ.get("PATH_INFO") or "/", safe="/@:+,=~"))
    return {**atoms, "r": f"{environ.get('REQUEST_METHOD', '-')} {path} {environ.get('SERVER_PROTOCOL', '-')}", "U": path, "q": "", "f": "-"}


class _Filter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg, record.args = mask(record.getMessage()), ()
        return True


FILTER = _Filter()


def journal():
    """Classe de journal pour gunicorn (`logger_class = journal`)."""
    from gunicorn.glogging import Logger

    class Journal(Logger):
        def setup(self, cfg):
            super().setup(cfg)
            self.error_log.addFilter(FILTER)

        def atoms(self, resp, req, environ, request_time):
            return clean_atoms(super().atoms(resp, req, environ, request_time), environ)
    return Journal
