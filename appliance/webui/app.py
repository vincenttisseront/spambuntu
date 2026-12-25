"""Console web Spambuntu (Flask).

Lancement : gunicorn "app:create_app()" depuis le répertoire webui de la release active.
La console tourne sous un utilisateur non privilégié : elle ne fait que déposer des demandes puis démarrer une unité
systemd dédiée via sudo. Tout ce qui touche au système est fait par ces unités, en root, après une nouvelle validation.

Ce module ne contient que le socle (session, CSRF, en-têtes, connexion). Chaque page est un module de `pages/`,
chargé automatiquement ; voir kit.py et docs/developpement.md.
"""
from __future__ import annotations

import calendar
import hmac
import importlib
import json
import os
import pkgutil
import secrets
import subprocess
import sys
import time
from datetime import timedelta
from pathlib import Path

from flask import Flask, abort, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash

RELEASE_DIR = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(RELEASE_DIR / d) for d in ("webui", "config", "sandbox", "ai", "mail", "updater", "common")]
import spambuntu_ai as aicfg  # noqa: E402
import spambuntu_update as upd  # noqa: E402

import pages  # noqa: E402
from kit import Kit, run_json_via_sudo  # noqa: E402

try:
    VERSION = (RELEASE_DIR / "VERSION").read_text().strip()
except OSError:
    VERSION = "dev"

LOGIN_WINDOW = 300     # fenêtre de limitation des tentatives de connexion (secondes)
LOGIN_MAX_FAILURES = 8
ACTION_LABELS = {"delivered": "Livré", "tagged": "Marqué", "quarantined": "Quarantaine", "rejected": "Rejeté", "deferred": "Différé"}


def start_unit_via_sudo(unit: str):
    """Démarre une unité systemd autorisée par sudoers. Retourne (ok, message)."""
    try:
        r = subprocess.run(["sudo", "-n", "/usr/bin/systemctl", "start", "--no-block", unit],
                           capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
    return r.returncode == 0, (r.stderr or r.stdout).strip()


def run_stats_via_sudo(args: list) -> dict:
    """Programme root de statistiques (lecture seule du journal de Rspamd). Retourne son JSON."""
    return run_json_via_sudo("spambuntu-mailstats", args, error="Le service de statistiques ne répond pas")


def run_quarantine_via_sudo(args: list) -> dict:
    """Programme root de quarantaine (sudoers n'autorise que ses sous-commandes). Retourne son JSON."""
    return run_json_via_sudo("spambuntu-quarantine", args, error="Le service de quarantaine ne répond pas")


def create_app(conf_path: str | None = None, update_conf: str | None = None) -> Flask:
    app = Flask(__name__)
    conf_path = conf_path or os.environ.get("SPAMBUNTU_WEBUI_CONF", "/etc/spambuntu/webui.json")
    try:
        conf = json.loads(Path(conf_path).read_text(encoding="utf-8"))
        admin_user, password_hash, secret = conf["admin_user"], conf["password_hash"], conf["secret_key"]
    except (OSError, ValueError, KeyError) as exc:
        raise RuntimeError(
            f"Configuration de la console illisible ({conf_path}) : {exc}. "
            "Créez-la avec « spambuntu-passwd --random »."
        ) from exc

    app.config.update(
        SECRET_KEY=secret,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=bool(conf.get("cookie_secure", False)),
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
        UPDATE_CONF=update_conf,
        UNIT_STARTER=start_unit_via_sudo,
        QUARANTINE_RUNNER=run_quarantine_via_sudo,
        STATS_RUNNER=run_stats_via_sudo,
        MAIL_CONF=os.environ.get("SPAMBUNTU_MAIL_CONF", "/etc/spambuntu/mail.json"),
        MAIL_STATE=os.environ.get("SPAMBUNTU_MAIL_STATE", "/var/lib/spambuntu/mail"),
        AI_CONF=os.environ.get("SPAMBUNTU_AI_CONF", str(aicfg.CONF_PATH)),
        AI_TOKEN=os.environ.get("SPAMBUNTU_AI_TOKEN", str(aicfg.TOKEN_PATH)),
        AI_STATE=os.environ.get("SPAMBUNTU_AI_STATE", str(aicfg.CONSOLE_DIR)),
    )
    failures: dict = {}

    kit = Kit(app, secret)
    kit.version = VERSION
    app.extensions["spambuntu"] = kit

    # ------------------------------------------------------------------ sécurité

    def csrf_token() -> str:
        if not session.get("csrf"):
            session["csrf"] = secrets.token_hex(16)
        return session["csrf"]

    @app.before_request
    def protect_against_csrf():
        if request.endpoint in kit.public_endpoints:
            return
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            expected = session.get("csrf") or ""
            sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
            if not expected or not hmac.compare_digest(sent.encode(), expected.encode()):
                abort(403)

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
        )
        if request.path.startswith("/api/") or request.path in ("/login", "/healthz"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.template_filter("action_label")
    def action_label_filter(value):
        return ACTION_LABELS.get(value, value)

    @app.template_filter("shortdate")
    def shortdate_filter(value):
        return time.strftime("%d/%m %H:%M", time.localtime(int(value))) if value else "?"

    @app.template_filter("size")
    def size_filter(value):
        n = int(value or 0)
        return f"{n} o" if n < 1024 else (f"{n / 1024:.0f} Ko" if n < 1024 * 1024 else f"{n / 1024 / 1024:.1f} Mo")

    @app.template_filter("timestamp")
    def timestamp_filter(value):
        return time.strftime("%d/%m/%Y %H:%M", time.localtime(int(value))) if value else "?"

    @app.template_filter("isodate")
    def isodate_filter(value):
        """« 2026-12-25T10:00:00Z » -> « 25/12/2026 à 11:00 » (heure locale de l'appliance)."""
        try:
            return time.strftime("%d/%m/%Y à %H:%M", time.localtime(calendar.timegm(time.strptime(str(value), "%Y-%m-%dT%H:%M:%SZ"))))
        except ValueError:
            return str(value)

    @app.context_processor
    def template_globals():
        return {"csrf_token": csrf_token(), "version": VERSION, "user": session.get("user"), "can": kit.can,
                "nav_groups": kit.nav_groups, "nav_title": kit.title_of, "flash": session.pop("flash", None)}

    @app.errorhandler(upd.UpdateError)
    def handle_update_error(exc):
        return jsonify(error=str(exc)), 500

    @app.errorhandler(403)
    def forbidden(_exc):
        if request.path.startswith("/api/"):
            return jsonify(error="Jeton CSRF invalide : rechargez la page"), 403
        return render_template("login.html", error="Session expirée : réessayez."), 403

    # ------------------------------------------------------------------ pages

    @app.get("/healthz")
    def healthz():
        """Sonde utilisée par le moteur de mise à jour après redémarrage."""
        return jsonify(status="ok", version=VERSION)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            ip = request.remote_addr or "?"
            now = time.time()
            recent = [t for t in failures.get(ip, []) if now - t < LOGIN_WINDOW]
            if len(recent) >= LOGIN_MAX_FAILURES:
                return render_template("login.html", error="Trop de tentatives : réessayez dans quelques minutes."), 429
            user_ok = hmac.compare_digest(request.form.get("username", "").encode(), admin_user.encode())
            pass_ok = check_password_hash(password_hash, request.form.get("password", ""))
            if user_ok and pass_ok:
                failures.pop(ip, None)
                session.clear()
                session["user"] = admin_user
                session["csrf"] = secrets.token_hex(16)
                session.permanent = True
                return redirect(url_for("index"))
            if len(failures) > 1000:
                failures.clear()
            failures[ip] = recent + [now]
            return render_template("login.html", error="Identifiant ou mot de passe incorrect."), 401
        return render_template("login.html", error=None)

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    for info in sorted(pkgutil.iter_modules(pages.__path__), key=lambda i: i.name):
        importlib.import_module(f"pages.{info.name}").register(app, kit)
    return app
