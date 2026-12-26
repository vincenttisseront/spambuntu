"""Portail Spambuntu destiné aux utilisateurs : messages retenus, listes, préférences, contrôle des liens au clic.

Séparé de la console d'administration : autre port, autre compte système, autre clé, aucune page d'administration.
C'est la seule application à exposer aux utilisateurs (et à internet si les liens sont contrôlés au clic).

Lancement : gunicorn "portal_app:create_app()" depuis le répertoire portal de la release active. Chaque page est un
module de `portal_pages/` qui définit `register(app, kit)`. Sa configuration est écrite par les sections de
spambuntu-config dans CONF_DIR ; le portail ne lit rien d'autre.

Accès : un lien signé reçu par courriel ouvre une session courte, limitée à une boîte (cookie signé, sans état côté
serveur). Une page réservée à un utilisateur porte `@kit.member` et lit `g.rcpt` ; une action du résumé porte son propre
jeton. Le portail ne décide de rien : chaque lecture et chaque action passe par `spambuntu-portalctl`, en root, qui
vérifie les droits et les limites.
"""
from __future__ import annotations

import hmac
import importlib
import json
import pkgutil
import re
import secrets
import subprocess
import sys
import time
from datetime import datetime
from functools import wraps
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from flask import Flask, Response, abort, g, jsonify, redirect, render_template, request, send_file, url_for

RELEASE_DIR = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(RELEASE_DIR / d) for d in ("portal", "common")]
import portal_pages  # noqa: E402
import spambuntu_tokens as tokens  # noqa: E402
import spambuntu_weblog as weblog  # noqa: E402
from portal_i18n import translate  # noqa: E402

CONF_DIR = Path("/etc/spambuntu-portal")
TOOL_DIR = "/usr/local/sbin/"
CSRF_COOKIE = "portail_csrf"
SESSION_COOKIE = "portail_session"
SESSION_MAX = 12 * 3600             # une session prolongée par l'activité ne dépasse jamais 12 heures

try:
    VERSION = (RELEASE_DIR / "VERSION").read_text().strip()
except OSError:
    VERSION = "dev"


def run_json_via_sudo(program: str, args: list, timeout: int = 60, stdin: str | None = None) -> dict:
    """Programme root autorisé dans sudoers/spambuntu-portal. Retourne son JSON, sans jamais lever."""
    try:
        r = subprocess.run(["sudo", "-n", TOOL_DIR + program, *args], capture_output=True, text=True, timeout=timeout, **({"input": stdin} if stdin is not None else {}))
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

    def tool(self, program: str, args: list, timeout: int = 60, stdin: str | None = None) -> dict:
        """`stdin` : pour ce que sudo ne doit pas écrire dans son journal avec la ligne de commande."""
        return self.app.config["TOOL_RUNNER"](program, [str(a) for a in args], timeout, **({"stdin": stdin} if stdin is not None else {}))

    def page(self, template: str, status: int = 200, **ctx):
        response = self.app.make_response((render_template(template, **ctx), status))
        response.headers["Cache-Control"] = "no-store"
        return response

    # ------------------------------------------------------------------ langue

    def lang(self) -> str:
        """Langue de l'utilisateur (g.lang, donnée par spambuntu-portalctl), sinon celle du navigateur, sinon celle de l'organisation."""
        default = self.conf("portal").get("language", "fr")
        return getattr(g, "lang", "") or request.accept_languages.best_match(["fr", "en"], default=default) or "fr"

    def t(self, text: str) -> str:
        """Texte dans la langue de l'utilisateur ; en français, espace insécable avant « : ; ? ! »."""
        lang = self.lang()
        return re.sub(r" (?=[:;?!»](?:\s|$))|(?<=«) ", "\u00a0", text) if lang == "fr" else translate(text, lang)

    # ------------------------------------------------------------------ session d'un utilisateur

    def generation(self) -> str:
        return str(self.conf("portal").get("generation", 1))

    def is_open(self, page: str = "") -> bool:
        conf = self.conf("portal")
        return bool(conf.get("enabled")) and (not page or bool(conf.get("pages", {}).get(page)))

    def open_session(self, response, rcpt: str, started: float | None = None):
        """Pose le cookie de session. Il ne contient que l'adresse, déjà prouvée par le lien reçu par courriel."""
        minutes = int(self.conf("portal").get("session_minutes", 30))
        value = tokens.sign(self.key(), "session", [self.generation(), rcpt, int(started or time.time())], minutes * 60)
        response.set_cookie(SESSION_COOKIE, value, max_age=minutes * 60, httponly=True, samesite="Lax", secure=request.is_secure)
        return response

    def session(self):
        """(adresse, début) de la session en cours, ou None."""
        try:
            generation, rcpt, started = tokens.verify(self.key(), "session", request.cookies.get(SESSION_COOKIE, ""), 3)
            if generation != self.generation() or time.time() - int(started) > SESSION_MAX:
                return None
            return rcpt, int(started)
        except (tokens.TokenError, ValueError):
            return None

    def member(self, page: str):
        """Décorateur : page réservée à une session ouverte. `g.rcpt` contient l'adresse ; la session est prolongée."""
        def decorate(view):
            @wraps(view)
            def wrapper(*args, **kwargs):
                if not self.is_open(page):
                    return self.page("portail_erreur.html", 403, error="Votre administrateur n'a pas ouvert cette page.")
                found = self.session()
                if not found:
                    return redirect(url_for("home", motif="session"))
                g.rcpt, g.started = found
                return self.open_session(self.app.make_response(view(*args, **kwargs)), g.rcpt, g.started)
            return wrapper
        return decorate

    def user(self, what: str, rcpt: str, *args, timeout: int = 90) -> dict:
        """Programme root de l'espace personnel, toujours pour un seul destinataire."""
        result = self.tool("spambuntu-portalctl", ["user", what, "--recipient", rcpt, *args], timeout)
        if isinstance(result.get("user"), dict):
            g.lang, g.profile = result["user"].get("lang", "fr"), result["user"]
        return result

    def flash(self, kind: str, text: str) -> None:
        """Message affiché une fois sur la page suivante (cookie court, le portail n'a pas d'état)."""
        g.flash = (kind, text[:300])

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
    app.logger.addFilter(weblog.FILTER)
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
            # « Lax » : le cookie est renvoyé quand un second lien du résumé est ouvert depuis une messagerie web ; avec « Strict »,
            # il serait remplacé et la première page, encore ouverte, serait refusée au moment de confirmer.
            response.set_cookie(CSRF_COOKIE, request._csrf, max_age=86400, httponly=True, samesite="Lax", secure=request.is_secure)
        if getattr(g, "flash", None):
            response.set_cookie("portail_avis", g.flash[0] + "|" + tokens._b64(g.flash[1].encode()), max_age=60, httponly=True, samesite="Lax", secure=request.is_secure)
        elif getattr(g, "flash_shown", False):
            response.delete_cookie("portail_avis")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Robots-Tag"] = "noindex, nofollow"
        response.headers["Content-Security-Policy"] = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                                                       "frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
        return response

    @app.context_processor
    def template_globals():
        conf = kit.conf("portal")
        pages = [(key, endpoint, label) for key, endpoint, label in (("messages", "messages", "Mes messages"), ("lists", "lists", "Mes listes"), ("preferences", "preferences", "Préférences"))
                 if conf.get("pages", {}).get(key)]
        return {"csrf_token": csrf_token(), "version": VERSION, "brand": conf.get("brand", {}), "t": kit.t, "lang": kit.lang(), "portal_pages": pages,
                "rcpt": getattr(g, "rcpt", ""), "can_request_link": bool(conf.get("enabled") and conf.get("request_link")), "flash": pop_flash()}

    def pop_flash():
        kind, _, text = request.cookies.get("portail_avis", "").partition("|")
        if kind in ("success", "error") and text:
            g.flash_shown = True
            try:
                return {"kind": kind, "text": tokens._unb64(text).decode("utf-8")[:300]}
            except ValueError:
                return None
        return None

    @app.template_filter("size")
    def size_filter(value):
        n, units = int(value or 0), ("o", "Ko", "Mo") if kit.lang() == "fr" else ("B", "KB", "MB")
        return f"{n} {units[0]}" if n < 1024 else (f"{n / 1024:.0f} {units[1]}" if n < 1048576 else f"{n / 1048576:.1f} {units[2]}")

    def local(value) -> datetime:
        """Heure du fuseau réglé pour le résumé (celui de l'appliance à défaut) : les deux affichent la même heure."""
        try:
            zone = ZoneInfo(str(kit.conf("portal").get("timezone") or "")) if kit.conf("portal").get("timezone") else None
        except (ZoneInfoNotFoundError, ValueError, OSError):
            zone = None
        return datetime.fromtimestamp(int(value or 0), zone)

    @app.template_filter("when")
    def when_filter(value):
        return local(value).strftime("%d/%m/%Y %H:%M" if kit.lang() == "fr" else "%Y-%m-%d %H:%M")

    @app.template_filter("day")
    def day_filter(value):
        return local(value).strftime("%d/%m/%Y" if kit.lang() == "fr" else "%Y-%m-%d")

    @app.template_filter("decimal")
    def decimal_filter(value):
        return "?" if value is None else (f"{value:.1f}".replace(".", ",") if kit.lang() == "fr" else f"{value:.1f}")

    # ------------------------------------------------------------------ marque de l'organisation

    @app.get("/marque.css")
    def brand_css():
        """Couleur de l'organisation. Une feuille à part : la CSP interdit les styles en ligne."""
        color = str(kit.conf("portal").get("brand", {}).get("color", ""))
        css = ""
        if re.fullmatch(r"#[0-9A-Fa-f]{6}", color):
            light = 0.2126 * int(color[1:3], 16) + 0.7152 * int(color[3:5], 16) + 0.0722 * int(color[5:7], 16) > 150
            css = f":root {{ --brand: {color}; }}\n"
            if not light:                    # en thème sombre, la couleur d'accent de la console reste plus lisible
                rule = f"{{ --accent: {color}; --accent-ink: {color}; --accent-text: #ffffff; }}"
                css += f"@media (prefers-color-scheme: light) {{ :root:not([data-theme=dark]) {rule} }}\n:root[data-theme=light] {rule}\n"
        return Response(css, mimetype="text/css", headers={"Cache-Control": "max-age=300"})

    @app.get("/marque/logo.png")
    def brand_logo():
        path = kit.conf_dir / "logo.png"
        if not kit.conf("portal").get("brand", {}).get("logo") or not path.is_file():
            abort(404)
        return send_file(path, mimetype="image/png", max_age=300)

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
