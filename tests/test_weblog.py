"""Journaux de la console et du portail : aucun jeton, aucun paramètre, une ligne par requête."""
import logging
import re
import runpy
import sys
import types
from pathlib import Path

import pytest

import portal_app
import spambuntu_digest as digest
import spambuntu_tokens as tokens
import spambuntu_weblog as weblog
from test_webui import auth, web  # noqa: F401

APPLIANCE = Path(__file__).resolve().parents[1] / "appliance"
KEY = b"k" * 32
OLD = digest.make_token("k" * 32, "ABCDEF123", "marie@exemple.fr")
NEW = tokens.sign(KEY, "resume", [1, "release", "ABCDEF123", "marie@exemple.fr"], 3600)


@pytest.mark.parametrize("path, shown", [
    (f"/digest/{OLD}", "/digest/[jeton]"), (f"/mes-messages/{OLD}/message/ABCDEF123", "/mes-messages/[jeton]/message/ABCDEF123"), (f"/a/{NEW}", "/a/[jeton]"),
    (f"/e/{NEW}", "/e/[jeton]"), (f"/signaler/{NEW}", "/signaler/[jeton]"), (f"/l/banque.fr/{NEW}", "/l/[jeton]"), (f"/l/{NEW}", "/l/[jeton]"), ("/e/court", "/e/[jeton]"),
    (f"/autre/{NEW}", "/autre/[jeton]"), ("/quarantaine/message/ABCDEF123", "/quarantaine/message/ABCDEF123"), ("/static/style.css", "/static/style.css"),
    ("/supervision/fichiers/sauvegarde-passerelle-20261225-020000.sbk", "/supervision/fichiers/sauvegarde-passerelle-20261225-020000.sbk"),
])
def test_access_log_keeps_the_page_not_the_token(path, shown):
    atoms = weblog.clean_atoms({"r": f"GET {path}?q=secret HTTP/1.1", "q": "q=secret", "f": f"https://x{path}", "h": "192.0.2.1"},
                               {"PATH_INFO": path, "REQUEST_METHOD": "GET", "SERVER_PROTOCOL": "HTTP/1.1", "QUERY_STRING": "q=secret"})
    assert atoms["r"] == f"GET {shown} HTTP/1.1" and atoms["U"] == shown and atoms["h"] == "192.0.2.1"
    assert "secret" not in str(atoms) and OLD not in str(atoms) and NEW not in str(atoms)


def test_a_path_cannot_forge_a_second_line():
    line = weblog.clean_atoms({}, {"PATH_INFO": "/x\n192.0.2.9 - - GET /login \x1b[31m", "REQUEST_METHOD": "GET"})["r"]
    assert "\n" not in line and "\x1b" not in line


def test_errors_of_both_applications_hide_the_token(web, tmp_path, caplog, monkeypatch):  # noqa: F811
    portal = portal_app.create_app(str(tmp_path))
    for application, path in ((web.app, f"/mes-messages/{OLD}"), (portal, f"/a/{NEW}")):
        application.config.update(TESTING=False, PROPAGATE_EXCEPTIONS=False)
        endpoint = {"/m": "user_messages", "/a": "confirm_action"}[path[:2]]
        monkeypatch.setitem(application.view_functions, endpoint, lambda **kw: 1 / 0)
        caplog.clear()
        monkeypatch.setattr(application.logger, "propagate", True)
        assert application.test_client().get(path).status_code == 500
        text = " ".join(r.getMessage() for r in caplog.records)
        assert "Exception on" in text and "[jeton]" in text and OLD not in text and NEW not in text, text


@pytest.mark.parametrize("name", ["webui", "portal"])
def test_gunicorn_uses_the_masked_log(name, monkeypatch):
    class Logger:
        def __init__(self):
            self.error_log = logging.getLogger("essai.gunicorn." + name)

        def setup(self, cfg):
            pass

        def atoms(self, resp, req, environ, request_time):
            return {"r": "GET " + environ["PATH_INFO"]}
    module = types.ModuleType("gunicorn.glogging")
    module.Logger = Logger
    monkeypatch.setitem(sys.modules, "gunicorn", types.ModuleType("gunicorn"))
    monkeypatch.setitem(sys.modules, "gunicorn.glogging", module)
    made = runpy.run_path(str(APPLIANCE / name / "gunicorn.conf.py"))["logger_class"]()
    log = made()
    log.setup(None)
    assert NEW not in log.atoms(None, None, {"PATH_INFO": f"/e/{NEW}"}, None)["r"] and weblog.FILTER in log.error_log.filters
    unit = (APPLIANCE / "systemd" / f"spambuntu-{name}.service").read_text(encoding="utf-8")
    assert re.search(rf"^WorkingDirectory=/opt/spambuntu/current/{name}$", unit, re.M) and "--config" not in unit and " -c " not in unit      # fichier lu d'office
