"""Console web Spambuntu (Flask).

Lancement : gunicorn "app:create_app()" depuis le répertoire webui de la release active.
La console tourne sous un utilisateur non privilégié : elle ne fait que déposer des demandes puis démarrer une unité
systemd dédiée via sudo. Tout ce qui touche au système est fait par ces unités, en root, après une nouvelle validation.

Ce module ne contient que le socle (session, CSRF, en-têtes, connexion). Chaque page est un module de `pages/`,
chargé automatiquement (nœud Boîtes : BOXES_PAGES et boites.py) ; voir kit.py et docs/developpement.md. Sessions et limitation des tentatives : access.py.
Les comptes appartiennent à root : la console ne lit pas leurs secrets (admin/spambuntu_accounts.py).
"""
from __future__ import annotations

import calendar
import hmac
import importlib
import json
import os
import pkgutil
import re
import secrets
import subprocess
import sys
import time
from datetime import timedelta
from pathlib import Path

from flask import Flask, Request, abort, current_app, g, jsonify, redirect, render_template, request, session, url_for

RELEASE_DIR = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(RELEASE_DIR / d) for d in ("webui", "admin", "config", "sandbox", "ai", "mail", "updater", "common", "boxes")]
import spambuntu_accounts as accounts  # noqa: E402
import spambuntu_ai as aicfg  # noqa: E402
import spambuntu_audit as auditlog  # noqa: E402
import spambuntu_update as upd  # noqa: E402
import spambuntu_weblog as weblog  # noqa: E402

import pages  # noqa: E402
import rolefilter  # noqa: E402
from kit import PERMISSIONS, Kit, run_json_via_sudo  # noqa: E402

try:
    VERSION = (RELEASE_DIR / "VERSION").read_text().strip()
except OSError:
    VERSION = "dev"

DEFAULT_CONF = "/etc/spambuntu/webui.json"
ROLE_FILE = "/etc/spambuntu/role"
# Nœud Boîtes : les seules pages communes. Celles de la passerelle n'y sont pas chargées, donc n'y existent pas.
BOXES_PAGES = ("administrateurs", "audit", "compte", "misesajour", "reseau")
CONSOLE_STATE = Path("/var/lib/spambuntu/console")         # sessions et blocages : seul répertoire propre à la console
ANONYMOUS_MAX = 64 * 1024                                   # taille d'une requête sans session
LOGIN_MAX_FAILURES = 8                                      # échecs d'une même adresse avant blocage (access.py)
ACTION_LABELS = {"delivered": "Livré", "tagged": "Marqué", "quarantined": "Quarantaine", "rejected": "Rejeté", "deferred": "Différé"}


class ConsoleRequest(Request):
    """Taille des requêtes. Sans compte connecté, un formulaire de connexion suffit : un inconnu ne fait pas remplir la mémoire
    de la console. Avec un compte, les fichiers vont sur le disque (MAX_CONTENT_LENGTH) ; les champs de texte restent bornés."""
    max_form_memory_size = 20 * 1024 * 1024

    @property
    def max_content_length(self):
        if not g.get("account"):
            return ANONYMOUS_MAX
        return current_app.config["MAX_CONTENT_LENGTH"] if self.mimetype == "multipart/form-data" else self.max_form_memory_size


def read_role(path: str | None = None) -> str:
    """Rôle de la machine. Fichier absent (installation antérieure aux rôles) ou illisible : passerelle."""
    try:
        return Path(path or os.environ.get("SPAMBUNTU_ROLE_FILE", ROLE_FILE)).read_text(encoding="utf-8").strip() or "gateway"
    except (OSError, ValueError):
        return "gateway"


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


def run_accounts_via_sudo(command: str, payload: dict) -> dict:
    return run_json_via_sudo("spambuntu-accounts", [command], 60, "Le service des comptes ne répond pas", json.dumps(payload))


def run_audit_via_sudo(command: str, payload: dict) -> dict:
    return run_json_via_sudo("spambuntu-audit", [command], 60, "Le journal d'audit ne répond pas", json.dumps(payload))


def account_runners(etc: Path) -> tuple:
    """Hors de /etc/spambuntu (tests, installation dans un répertoire) : mêmes programmes, appelés directement."""
    store = accounts.Store(etc, accounts.audit_for(etc), accounts.load_directory(etc))
    return (lambda command, payload: accounts.dispatch(store, command, payload),
            lambda command, payload: auditlog.dispatch(store.audit, command, payload))


def duration(seconds: float) -> str:
    seconds = int(seconds)
    if seconds < 60:
        return f"{max(seconds, 1)} s"
    if seconds < 7200:
        return f"{(seconds + 59) // 60} min"
    return f"{(seconds + 3599) // 3600} h" if seconds < 2 * 86400 else f"{seconds // 86400} jours"


def create_app(conf_path: str | None = None, update_conf: str | None = None, role: str | None = None) -> Flask:
    app = Flask(__name__)
    app.request_class = ConsoleRequest
    app.logger.addFilter(weblog.FILTER)
    conf_path = conf_path or os.environ.get("SPAMBUNTU_WEBUI_CONF", DEFAULT_CONF)
    try:
        conf = json.loads(Path(conf_path).read_text(encoding="utf-8"))
        secret = conf["secret_key"]
        if not conf["admin_user"] or not conf["password_hash"]:
            raise KeyError("password_hash")
    except (OSError, ValueError, KeyError) as exc:
        raise RuntimeError(
            f"Configuration de la console illisible ({conf_path}) : {exc}. "
            "Créez-la avec « spambuntu-passwd --random »."
        ) from exc

    etc = Path(conf_path).parent
    installed = str(conf_path) == DEFAULT_CONF
    accounts_runner, audit_runner = (run_accounts_via_sudo, run_audit_via_sudo) if installed else account_runners(etc)
    app.config.update(
        SECRET_KEY=secret,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=bool(conf.get("cookie_secure", False)),
        PERMANENT_SESSION_LIFETIME=timedelta(hours=24),          # borne du cookie ; la vraie durée est celle des règles d'accès
        ACCOUNTS_RUNNER=accounts_runner,
        AUDIT_RUNNER=audit_runner,
        ACCOUNTS_VIEW=str(etc / "console-accounts.json"),
        NODES_VIEW=str(etc / "console-nodes.json"),
        CONSOLE_DB=str((CONSOLE_STATE if installed else etc / "console") / "console.db"),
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
    refused: dict = {}                                       # adresses hors réseau autorisé déjà inscrites au journal

    kit = Kit(app, secret, role or read_role())
    kit.version = VERSION
    app.extensions["spambuntu"] = kit

    # ------------------------------------------------------------------ sécurité

    def csrf_token() -> str:
        if not session.get("csrf"):
            session["csrf"] = secrets.token_hex(16)
        return session["csrf"]

    def is_console(endpoint) -> bool:
        """Connexion et pages à droits, par opposition aux liens personnels signés, à la sonde et aux fichiers statiques."""
        return endpoint == "login" or hasattr(app.view_functions.get(endpoint), "permission")

    @app.before_request
    def identify():
        g.account = None
        if not is_console(request.endpoint) and request.endpoint != "logout":
            return None
        ip = request.remote_addr or ""
        if not accounts.network_allowed(ip, kit.view.get()["policy"]["allowed_networks"]):
            if time.time() - refused.get(ip, 0) > 300:
                if len(refused) > 1000:
                    refused.clear()
                refused[ip] = time.time()
                kit.audit("access.network", path=request.path)
            session.clear()
            if request.path.startswith("/api/"):
                return jsonify(error="Accès refusé depuis ce réseau"), 403
            return render_template("login.html", step="refused", error="La console n'est pas accessible depuis votre réseau."), 403
        g.account = kit.load_account()
        return None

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
    def trace_action(response):
        """Une action sans appel à kit.audit est inscrite quand même, sous une forme générique."""
        account = kit.account()
        if account and request.method in ("POST", "PUT", "PATCH", "DELETE") and response.status_code < 400 and not g.get("audited"):
            kit.audit("console.action", page=request.endpoint, path=request.path)
        kit.flush_audit()
        return response

    @app.teardown_request
    def flush_audit(_exc):
        kit.flush_audit()                                    # une vue en erreur ne perd pas ce qui a déjà été fait

    @app.after_request
    def respect_role(response):
        """Masque les actions interdites au rôle, sur toutes les pages (rolefilter.py)."""
        account = kit.account()
        if account and not account["restricted"] and response.mimetype == "text/html" and not response.direct_passthrough and len(account["permissions"]) < len(PERMISSIONS):
            response.set_data(rolefilter.adapt(app, kit.can, response.get_data(as_text=True)))
        return response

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
        elif kit.account():                                  # courrier, réglages : rien ne reste dans le navigateur après la déconnexion
            response.headers.setdefault("Cache-Control", "no-store")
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
        if n < 1024:
            return f"{n} o"
        return f"{n / 1024:.0f} Ko" if n < 1024 ** 2 else (f"{n / 1024 ** 2:.1f} Mo" if n < 1024 ** 3 else f"{n / 1024 ** 3:.1f} Go").replace(".", ",")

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

    app.template_filter("duration")(duration)

    @app.context_processor
    def template_globals():
        account = kit.account()
        return {"csrf_token": csrf_token(), "version": upd.version_label(VERSION).replace(", modification ", " "), "user": account["user"] if account else None, "account": account, "me": account, "can": kit.can,
                "nav_groups": kit.nav_groups, "nav_title": kit.title_of, "flash": session.pop("flash", None)}

    @app.errorhandler(upd.UpdateError)
    def handle_update_error(exc):
        return jsonify(error=str(exc)), 500

    @app.errorhandler(413)
    def too_large(_exc):
        if not kit.account():
            return render_template("login.html", error="Requête trop volumineuse, ou session expirée : reconnectez-vous."), 413
        return "Requête trop volumineuse", 413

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

    def after_login() -> str:
        """Page demandée avant la connexion (adresse locale seulement), sinon l'accueil du compte."""
        wanted = session.pop("suite", "")
        # Ni « // » ni « \\ », ni caractère de contrôle : une tabulation est retirée de l'adresse, et « /<tab>/site » mène ailleurs.
        return wanted if re.fullmatch(r"/(?!/)[^\x00-\x20\x7f\\]*", wanted) else kit.home()

    def login_page(status: int = 200, error: str | None = None):
        step = "code" if kit.access.pending(session.get("pending", "")) else "password"
        return render_template("login.html", error=error, step=step), status

    def start_session(result: dict):
        """Ouvre la session : nouvel identifiant, jamais celui d'avant la connexion."""
        suite = session.get("suite", "")
        user, ip = result["user"], request.remote_addr or ""
        kit.access.succeed(ip, user)
        sid = kit.access.open_session(user, result["gen"], result["ticket"], ip, request.headers.get("User-Agent", ""))
        session.clear()
        session.update(sid=sid, user=user, csrf=secrets.token_hex(16), suite=suite)
        session.permanent = True
        g.account = kit.load_account()
        return redirect(after_login())

    def login_failed(result: dict, user: str, status: int = 401):
        if result.get("code") not in ("credentials", "code"):
            return login_page(503 if result.get("code") != "expired" else 401, result.get("error"))
        seconds = kit.access.fail(request.remote_addr or "", user, limit=LOGIN_MAX_FAILURES)
        if seconds:
            kit.audit("login.blocked", user=user, seconds=seconds)
        return login_page(status, result["error"])

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            if kit.account():
                return redirect(kit.home())
            if request.args.get("suite"):
                session["suite"] = request.args["suite"][:300]
            if request.args.get("recommencer"):
                kit.access.forget(session.pop("pending", ""))
            return login_page()
        ip, waiting = request.remote_addr or "", session.get("pending", "")
        if request.form.get("step") == "code":
            row = kit.access.pending(waiting, use=True)
            if row is None:
                session.pop("pending", None)
                return login_page(401, "La demande a expiré : saisissez de nouveau votre mot de passe.")
            wait = kit.access.blocked(ip, row["user"])
            if wait:
                return login_page(429, f"Trop de tentatives : réessayez dans {duration(wait)}.")
            result = kit.accounts("code", challenge=row["challenge"], code=request.form.get("code", ""))
            if not result.get("ok"):
                return login_failed(result, row["user"])
            kit.access.forget(waiting)
            return start_session(result)
        user = request.form.get("username", "").strip().lower()[:64]
        wait = kit.access.blocked(ip, user)
        if wait:
            return login_page(429, f"Trop de tentatives : réessayez dans {duration(wait)}.")
        result = kit.accounts("login", user=user, password=request.form.get("password", ""))
        if not result.get("ok"):
            return login_failed(result, user)
        if result.get("step") == "code":
            session["pending"] = kit.access.begin(result["user"], result["challenge"])
            return redirect(url_for("login"))
        return start_session(result)

    @app.post("/logout")
    def logout():
        if kit.account():
            kit.audit("login.logout")
            kit.access.close(sid=session.get("sid", ""))
        session.clear()
        return redirect(url_for("login"))

    boxes = kit.role == "boxes"
    for name in sorted(BOXES_PAGES if boxes else (info.name for info in pkgutil.iter_modules(pages.__path__))):
        importlib.import_module(f"pages.{name}").register(app, kit)
    # Les pages des boîtes aux lettres : à la racine sur le nœud lui-même, sous /boites/<nœud> sur la passerelle, qui l'administre à distance.
    mailboxes = importlib.import_module("boites")
    (mailboxes.register if boxes else mailboxes.register_gateway)(app, kit)
    return app
