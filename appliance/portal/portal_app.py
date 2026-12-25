"""Portail Spambuntu destiné aux utilisateurs : messages retenus, préférences, contrôle des liens au clic.

Séparé de la console d'administration : autre port, autre compte système, autre clé, aucune page d'administration.
C'est la seule application à exposer aux utilisateurs (et à internet si les liens sont contrôlés au clic).

Lancement : gunicorn "portal_app:create_app()" depuis le répertoire portal de la release active. Chaque page est un
module de `portal_pages/` qui définit `register(app, kit)`. Sa configuration est écrite par les sections de
spambuntu-config dans CONF_DIR ; le portail ne lit rien d'autre.
"""
from __future__ import annotations

import hmac
import importlib
import json
import pkgutil
import secrets
import subprocess
import sys
import time
from pathlib import Path

from flask import Flask, jsonify, render_template, request

RELEASE_DIR = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(RELEASE_DIR / d) for d in ("portal", "common")]
import portal_pages  # noqa: E402
import spambuntu_tokens as tokens  # noqa: E402

CONF_DIR = Path("/etc/spambuntu-portal")
TOOL_DIR = "/usr/local/sbin/"
CSRF_COOKIE = "portail_csrf"

try:
    VERSION = (RELEASE_DIR / "VERSION").read_text().strip()
except OSError:
    VERSION = "dev"


def run_json_via_sudo(program: str, args: list, timeout: int = 60) -> dict:
    """Programme root autorisé dans sudoers/spambuntu-portal. Retourne son JSON, sans jamais lever."""
    try:
        r = subprocess.run(["sudo", "-n", TOOL_DIR + program, *args], capture_output=True, text=True, timeout=timeout)
        data = json.loads(r.stdout)
        return data if isinstance(data, dict) else {"ok": False, "error": "Réponse inattendue"}
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return {"ok": False, "error": "Le service ne répond pas"}


class PortalKit:
    def __init__(self, app, conf_dir: Path):
        self.app, self.conf_dir = app, Path(conf_dir)
        self._windows: dict = {}

    def conf(self, name: str) -> dict:
        """Contenu de CONF_DIR/<name>.json, relu à chaque appel (un réglage s'applique sans redémarrage)."""
        try:
            data = json.loads((self.conf_dir / f"{name}.json").read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def key(self) -> bytes:
        return tokens.load_key(self.conf_dir / "portal.key")

    def tool(self, program: str, args: list, timeout: int = 60) -> dict:
        return self.app.config["TOOL_RUNNER"](program, [str(a) for a in args], timeout)

    def page(self, template: str, status: int = 200, **ctx):
        response = self.app.make_response((render_template(template, **ctx), status))
        response.headers["Cache-Control"] = "no-store"
        return response

    def allow(self, bucket: str, limit: int, window: int = 60) -> bool:
        """Limite de débit par adresse IP et par usage (en mémoire, par processus)."""
        now, key = time.time(), (bucket, request.remote_addr or "?")
        recent = [t for t in self._windows.get(key, []) if now - t < window]
        if len(self._windows) > 20000:
            self._windows.clear()
        self._windows[key] = [*recent, now]
        return len(recent) < limit


def create_app(conf_dir: str | None = None) -> Flask:
    app = Flask(__name__, static_folder=str(RELEASE_DIR / "webui" / "static"))
    app.config.update(TOOL_RUNNER=run_json_via_sudo, MAX_CONTENT_LENGTH=256 * 1024)
    kit = PortalKit(app, Path(conf_dir) if conf_dir else CONF_DIR)
    app.extensions["portail"] = kit

    def csrf_token() -> str:
        token = request.cookies.get(CSRF_COOKIE) or getattr(request, "_csrf", "")
        if not token:
            token = request._csrf = secrets.token_hex(16)
        return token

    @app.before_request
    def protect():
        """Les actions exigent un jeton signé dans l'adresse ET un jeton de formulaire lié au navigateur."""
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            expected, sent = request.cookies.get(CSRF_COOKIE, ""), request.form.get("csrf_token", "")
            if not expected or not hmac.compare_digest(sent.encode(), expected.encode()):
                return kit.page("portail_erreur.html", 403, error="La page a expiré : rechargez-la puis recommencez.")
        return None

    @app.after_request
    def headers(response):
        if getattr(request, "_csrf", ""):
            response.set_cookie(CSRF_COOKIE, request._csrf, max_age=86400, httponly=True, samesite="Strict", secure=request.is_secure)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Robots-Tag"] = "noindex, nofollow"
        response.headers["Content-Security-Policy"] = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                                                       "frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
        return response

    @app.context_processor
    def template_globals():
        return {"csrf_token": csrf_token(), "version": VERSION, "brand": kit.conf("portal").get("brand", {})}

    @app.errorhandler(404)
    def not_found(_exc):
        return kit.page("portail_erreur.html", 404, error="Cette page n'existe pas.")

    @app.errorhandler(tokens.TokenError)
    def bad_token(exc):
        return kit.page("portail_erreur.html", 400, error=str(exc))

    @app.get("/healthz")
    def healthz():
        return jsonify(status="ok", version=VERSION)

    for info in sorted(pkgutil.iter_modules(portal_pages.__path__), key=lambda i: i.name):
        importlib.import_module(f"portal_pages.{info.name}").register(app, kit)
    return app
