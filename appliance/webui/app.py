"""Console web Spambuntu (Flask).

Lancement : gunicorn "app:create_app()" depuis le répertoire webui de la release active.
La console tourne sous un utilisateur non privilégié : elle ne fait que déposer une demande
(apply-request.json) puis démarrer une unité systemd dédiée via sudo. L'installation elle-même
est faite par cette unité, en root, par le moteur de mise à jour.
"""
from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import subprocess
import sys
import time
from datetime import timedelta
from functools import wraps
from pathlib import Path

from flask import Flask, abort, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash

RELEASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RELEASE_DIR / "updater"))
sys.path.insert(0, str(RELEASE_DIR / "mail"))
sys.path.insert(0, str(RELEASE_DIR / "ai"))
import spambuntu_ai as aicfg  # noqa: E402
import spambuntu_digest as digest  # noqa: E402
import spambuntu_mail as mailcfg  # noqa: E402
import spambuntu_quarantine as quarantine  # noqa: E402
import spambuntu_rules as rulescfg  # noqa: E402
import spambuntu_send as sendcheck  # noqa: E402
import spambuntu_symbols as symdoc  # noqa: E402
import listing  # noqa: E402
import spambuntu_update as upd  # noqa: E402

try:
    VERSION = (RELEASE_DIR / "VERSION").read_text().strip()
except OSError:
    VERSION = "dev"

REQUEST_TTL = 120      # secondes avant de considérer qu'une demande n'a jamais été prise en charge
LOGIN_WINDOW = 300     # fenêtre de limitation des tentatives de connexion (secondes)
LOGIN_MAX_FAILURES = 8
APPLY_UNIT = "spambuntu-update-apply.service"
ROLLBACK_UNIT = "spambuntu-update-rollback.service"
MAIL_UNIT = "spambuntu-mail-apply.service"
AI_UNIT = "spambuntu-ai-apply.service"
QUARANTINE_BIN = "/usr/local/sbin/spambuntu-quarantine"
STATS_BIN = "/usr/local/sbin/spambuntu-mailstats"
STATS_WINDOWS = {"24": 24, "72": 72, "168": 168}
JOURNAL_CATEGORIES = ("delivered", "tagged", "quarantined", "rejected", "deferred")
ACTION_LABELS = {"delivered": "Livré", "tagged": "Marqué", "quarantined": "Quarantaine", "rejected": "Rejeté", "deferred": "Différé"}
ROLE_FILE = "/etc/spambuntu/role"
# Nœud Boîtes : seules ces pages communes restent servies, en plus de celles du module « boites ».
BOXES_ENDPOINTS = {"static", "healthz", "login", "logout", "index", "update_page",
                   "api_status", "api_check", "api_apply", "api_rollback"}
JOURNAL_QUERY_RE = re.compile(r"[\w@.+\-:\[\] ]{1,100}")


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
    """Appelle le programme root de statistiques (lecture seule du journal de Rspamd). Retourne son JSON."""
    try:
        r = subprocess.run(["sudo", "-n", STATS_BIN, *args], capture_output=True, text=True, timeout=60)
        data = json.loads(r.stdout)
        return data if isinstance(data, dict) else {"ok": False, "error": "Réponse inattendue"}
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return {"ok": False, "error": "Le service de statistiques ne répond pas"}


def chart_bars(summary: dict, width: int = 720, height: int = 140) -> list:
    """Géométrie d'un histogramme empilé (SVG généré côté serveur : la CSP interdit les styles en ligne)."""
    buckets = summary.get("timeline") or []
    if not buckets:
        return []
    peak = max(sum(b.get(c, 0) for c in ("delivered", "tagged", "quarantined", "rejected", "deferred")) for b in buckets) or 1
    slot = width / len(buckets)
    bars = []
    for i, b in enumerate(buckets):
        y = height
        for cat in ("delivered", "tagged", "deferred", "quarantined", "rejected"):
            h = round(b.get(cat, 0) / peak * (height - 4), 2)
            if h <= 0:
                continue
            y = round(y - h, 2)
            bars.append({"x": round(i * slot + 1, 2), "y": y, "w": round(max(slot - 2, 1), 2), "h": h, "cat": cat,
                         "tip": f"{time.strftime('%d/%m %H:%M', time.localtime(b['start']))} · {cat} : {b.get(cat, 0)}"})
    return bars


def run_quarantine_via_sudo(args: list) -> dict:
    """Appelle le programme root de quarantaine (sudoers n'autorise que ses sous-commandes). Retourne son JSON."""
    try:
        r = subprocess.run(["sudo", "-n", QUARANTINE_BIN, *args], capture_output=True, text=True, timeout=60)
        data = json.loads(r.stdout)
        return data if isinstance(data, dict) else {"ok": False, "error": "Réponse inattendue"}
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return {"ok": False, "error": "Le service de quarantaine ne répond pas"}


def parse_ai_form(form) -> dict:
    """Formulaire de l'analyse IA -> demande brute (validation stricte par spambuntu_ai)."""
    def number(name, cast):
        try:
            return cast(form.get(name, "").strip().replace(",", "."))
        except ValueError:
            raise aicfg.AIError(f"Valeur numérique invalide : {name}") from None

    data = {
        "mode": form.get("mode", "off"), "endpoint": (form.get("endpoint") or "").strip(),
        "model_fast": (form.get("model_fast") or "").strip(), "model_deep": (form.get("model_deep") or "").strip(),
        "ambiguous_min": number("ambiguous_min", float), "ambiguous_max": number("ambiguous_max", float),
        "max_add": number("max_add", float), "max_calls_per_hour": number("max_calls_per_hour", int),
        "timeout_s": number("timeout_s", int),
        "internal_domains": [d.strip() for d in (form.get("internal_domains") or "").replace(",", "\n").splitlines() if d.strip()],
        "ca_pem": (form.get("ca_pem") or "").strip(), "token": form.get("token") or "",
        "clear_token": form.get("clear_token") == "on",
    }
    if data["ca_pem"] == "":
        data["ca_file"] = form.get("ca_file", "")
    return data


def parse_mail_form(form) -> dict:
    """Transforme le formulaire en configuration brute (la validation stricte est faite par spambuntu_mail)."""
    domains = []
    for number, line in enumerate((form.get("domains") or "").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2:
            raise mailcfg.MailError(f"Ligne {number} : format attendu « domaine.tld serveur[:port] »")
        domains.append({"name": parts[0], "relay": parts[1]})
    networks = [n.strip() for n in (form.get("trusted_networks") or "").replace(",", "\n").splitlines() if n.strip()]
    vip = []
    for number, line in enumerate((form.get("vip") or "").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name, sep, address = line.rpartition(";")
        if not sep:
            raise mailcfg.MailError(f"Dirigeant, ligne {number} : format attendu « Prénom Nom ; adresse@domaine »")
        vip.append({"name": name.strip(), "address": address.strip()})
    brands = [b.strip() for b in (form.get("brand_domains") or "").replace(",", "\n").splitlines() if b.strip()]
    return {
        "hostname": (form.get("hostname") or "").strip(),
        "domains": domains,
        "thresholds": {"tag": form.get("tag", ""), "quarantine": form.get("quarantine", ""), "reject": form.get("reject", "")},
        "quarantine_enabled": form.get("quarantine_enabled") == "on",
        "verify_recipients": form.get("verify_recipients") == "on",
        "max_message_mb": form.get("max_message_mb", ""),
        "trusted_networks": networks,
        "digest_enabled": form.get("digest_enabled") == "on",
        "digest_from": (form.get("digest_from") or "").strip(),
        "digest_base_url": (form.get("digest_base_url") or "").strip().rstrip("/"),
        "digest_release_max_score": form.get("digest_release_max_score") or "10",
        "identity_enabled": form.get("identity_enabled") == "on",
        "vip": vip,
        "brand_domains": brands,
    }


def create_app(conf_path: str | None = None, update_conf: str | None = None, role: str | None = None) -> Flask:
    app = Flask(__name__)
    is_boxes = (role or read_role()) == "boxes"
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
        SEND_CHECKER=sendcheck.run_checks,
        MAIL_CONF=os.environ.get("SPAMBUNTU_MAIL_CONF", "/etc/spambuntu/mail.json"),
        MAIL_STATE=os.environ.get("SPAMBUNTU_MAIL_STATE", "/var/lib/spambuntu/mail"),
        AI_CONF=os.environ.get("SPAMBUNTU_AI_CONF", str(aicfg.CONF_PATH)),
        AI_TOKEN=os.environ.get("SPAMBUNTU_AI_TOKEN", str(aicfg.TOKEN_PATH)),
        AI_STATE=os.environ.get("SPAMBUNTU_AI_STATE", str(aicfg.CONSOLE_DIR)),
    )
    failures: dict = {}

    def cfg() -> upd.Config:
        return upd.Config.load(app.config["UPDATE_CONF"])

    # ------------------------------------------------------------------ sécurité

    def csrf_token() -> str:
        if not session.get("csrf"):
            session["csrf"] = secrets.token_hex(16)
        return session["csrf"]

    @app.before_request
    def protect_against_csrf():
        if request.endpoint in ("digest_release", "user_action"):
            return          # sans session : protégé par le jeton signé du lien
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            expected = session.get("csrf") or ""
            sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
            if not expected or not hmac.compare_digest(sent.encode(), expected.encode()):
                abort(403)

    @app.before_request
    def hide_gateway_pages():
        """Sur un nœud Boîtes, les pages de la passerelle n'existent pas (liens publics de quarantaine compris)."""
        if is_boxes and request.endpoint not in BOXES_ENDPOINTS and request.blueprint != "boites":
            abort(404)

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

    @app.context_processor
    def template_globals():
        return {"csrf_token": csrf_token(), "version": VERSION, "user": session.get("user"), "is_boxes": is_boxes}

    def login_required(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if not session.get("user"):
                if request.path.startswith("/api/"):
                    return jsonify(error="Authentification requise"), 401
                return redirect(url_for("login"))
            return view(*args, **kwargs)
        return wrapper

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

    @app.get("/")
    @login_required
    def index():
        if is_boxes:
            return boites.dashboard(upd.read_check(cfg()))
        stats = app.config["STATS_RUNNER"](["summary", "--hours", "24"])
        return render_template("index.html", active="index", check=upd.read_check(cfg()),
                               stats=stats if stats.get("ok") else None, bars=chart_bars(stats) if stats.get("ok") else [])

    @app.get("/journal")
    @login_required
    def journal_page():
        category = request.args.get("action", "")
        hours = request.args.get("hours", "24")
        if hours not in STATS_WINDOWS:
            hours = "24"
        if category and category not in JOURNAL_CATEGORIES:
            category = ""
        f = {"q": listing.text_arg(request.args, "q"), "sender": listing.text_arg(request.args, "sender"),
             "rcpt": listing.text_arg(request.args, "rcpt"), "ip": listing.text_arg(request.args, "ip", 45),
             "symbol": listing.text_arg(request.args, "regle", 60), "filtre": listing.text_arg(request.args, "filtre", 40), "smin": listing.number_arg(request.args, "smin"),
             "smax": listing.number_arg(request.args, "smax"), "action": category, "hours": hours, "page": listing.page_arg(request.args)}
        error = None
        for key in ("q", "sender", "rcpt", "ip", "symbol"):
            if f[key] and not JOURNAL_QUERY_RE.fullmatch(f[key]):
                error, f[key] = "Recherche invalide : lettres, chiffres et @ . + - : uniquement.", ""
        if f["filtre"] and not rulescfg.RULE_ID_RE.fullmatch(f["filtre"]):
            f["filtre"] = ""
        args = ["search", "--hours", hours, "--limit", "500"]
        for key, flag in (("q", "--q"), ("sender", "--sender"), ("rcpt", "--rcpt"), ("ip", "--ip"), ("symbol", "--symbol"), ("filtre", "--rule"), ("action", "--action")):
            if f[key]:
                args += [flag, f[key]]
        for key, flag in (("smin", "--min-score"), ("smax", "--max-score")):
            if f[key] is not None:
                args += [flag, str(f[key])]
        result = app.config["STATS_RUNNER"](args)
        if not result.get("ok"):
            error = error or result.get("error")
        records, pager = listing.paginate(result.get("records", []), f["page"])
        defaults = {"hours": "24", "page": 1}
        keep = lambda **over: {k: v for k, v in {**f, **over}.items() if v not in (None, "") and defaults.get(k) != v}  # noqa: E731
        return render_template("journal.html", active="journal", records=records, error=error, f=f, pager=pager, keep=keep,
                               categories=JOURNAL_CATEGORIES, windows=STATS_WINDOWS,
                               rule_ids=[r["id"] for r in working_config()["rules"]])

    @app.get("/journal/trace")
    @login_required
    def journal_trace():
        ident = (request.args.get("id") or "").strip()
        if not re.fullmatch(r"[\w.@+\-=%$#/!*]{3,200}", ident):
            abort(404)
        result = app.config["STATS_RUNNER"](["trace", ident])
        error = None if result.get("ok") else (result.get("error") or "Trace indisponible")
        verdicts = result.get("verdicts", []) if not error else []
        for verdict in verdicts:
            for sym in verdict.get("sym_all", []):
                sym["category"], sym["text"] = symdoc.describe(sym["name"])
        return render_template("journal_trace.html", active="journal", ident=ident, error=error, verdicts=verdicts, classes=rulescfg.CLASSES,
                               delivery=result.get("delivery", []) if not error else [])

    @app.get("/system/update")
    @login_required
    def update_page():
        return render_template("update.html", active="update")

    # ------------------------------------------------------------------ messagerie

    def flash(kind: str, text: str) -> None:
        session["flash"] = {"kind": kind, "text": text}

    @app.context_processor
    def flash_global():
        return {"flash": session.pop("flash", None)}

    if is_boxes:
        # Module chargé seulement ici : la console d'une passerelle ne dépend pas du code du nœud Boîtes.
        if str(RELEASE_DIR / "boxes") not in sys.path:
            sys.path.insert(0, str(RELEASE_DIR / "boxes"))
        import boites
        app.config.update(
            BOXES_CONF=os.environ.get("SPAMBUNTU_BOXES_CONF", str(boites.boxcfg.CONF_PATH)),
            BOXES_STATE=os.environ.get("SPAMBUNTU_BOXES_STATE", str(boites.boxcfg.STATE_DIR)),
            PASSWORD_HASHER=boites.boxcfg.hash_password,
            SERVICE_STATES=boites.service_states,
            NODE_ADDRESS=boites.node_address,
            TLS_DIR="/etc/spambuntu/tls",
        )
        app.register_blueprint(boites.create_blueprint(flash))

    def mail_state_dir() -> Path:
        return Path(app.config["MAIL_STATE"]) / "user"

    @app.get("/messagerie")
    @login_required
    def mail_page():
        try:
            current = mailcfg.load_config(Path(app.config["MAIL_CONF"]))
        except mailcfg.MailError:
            current = mailcfg.validate({})
        status = upd.read_json(mail_state_dir() / "mail-status.json", None)
        pending = (mail_state_dir() / "mail-request.json").exists()
        return render_template("messagerie.html", active="mail", cfg=current, status=status, pending=pending,
                               domains_text="\n".join(f"{d['name']} {d['relay']}" for d in current["domains"]),
                               networks_text="\n".join(current["trusted_networks"]),
                               vip_text="\n".join(f"{v['name']} ; {v['address']}" for v in current["vip"]),
                               brands_text="\n".join(current["brand_domains"]), builtin_brands=mailcfg.BUILTIN_BRANDS)

    def working_config() -> dict:
        """Configuration de départ d'une modification : la demande encore en attente si elle existe (deux clics rapides ne
        doivent pas s'écraser), sinon la configuration appliquée. Toujours revalidée."""
        pending = upd.read_json(mail_state_dir() / "mail-request.json", None)
        if pending is not None:
            try:
                return mailcfg.validate(pending)
            except mailcfg.MailError:
                pass
        try:
            return mailcfg.load_config(Path(app.config["MAIL_CONF"]))
        except mailcfg.MailError:
            return mailcfg.validate({})

    def submit_mail_config(new: dict, success: str) -> bool:
        request_file = mail_state_dir() / "mail-request.json"
        upd.write_json_atomic(request_file, new)
        ok, message = app.config["UNIT_STARTER"](MAIL_UNIT)
        if not ok:
            request_file.unlink(missing_ok=True)
            flash("error", f"Impossible d'appliquer la configuration : {message}")
            return False
        flash("success", success)
        return True

    @app.post("/messagerie")
    @login_required
    def mail_save():
        try:
            raw = parse_mail_form(request.form)
            base = working_config()
            for kept in ("rules", "lists", "direct_send", "public_ip", "dkim_selector"):    # absents du formulaire : conservés
                raw[kept] = base[kept]
            new = mailcfg.validate(raw)
        except mailcfg.MailError as exc:
            flash("error", f"Configuration refusée : {exc}")
            return redirect(url_for("mail_page"))
        submit_mail_config(new, "Configuration envoyée : application en cours…")
        return redirect(url_for("mail_page"))

    # ------------------------------------------------------------------ envoi direct

    def send_view(cfg: dict, results: list | None = None):
        keys = sendcheck.read_public_keys(Path(app.config["MAIL_STATE"]),
                                          [d["name"] for d in cfg["domains"]], cfg["dkim_selector"])
        return render_template("envoi.html", active="send", cfg=cfg, records=sendcheck.records(cfg, keys),
                               results=results, **rules_view_state())

    def send_checks(cfg: dict) -> list:
        keys = sendcheck.read_public_keys(Path(app.config["MAIL_STATE"]),
                                          [d["name"] for d in cfg["domains"]], cfg["dkim_selector"])
        return app.config["SEND_CHECKER"](cfg, keys)

    def send_ready(cfg: dict) -> bool:
        return bool(cfg["domains"] and cfg["hostname"] and cfg["public_ip"] and cfg["dkim_selector"])

    def change_send(changes: dict, success: str) -> None:
        try:
            new = mailcfg.validate({**working_config(), **changes})
        except mailcfg.MailError as exc:
            flash("error", f"Configuration refusée : {exc}")
            return
        submit_mail_config(new, success)

    @app.get("/envoi")
    @login_required
    def send_page():
        return send_view(working_config())

    @app.post("/envoi/preparer")
    @login_required
    def send_prepare():
        if working_config()["direct_send"]:
            flash("error", "Désactivez l'envoi direct avant de modifier ces réglages")
        else:
            change_send({name: (request.form.get(name) or "").strip() for name in ("hostname", "public_ip", "dkim_selector")},
                        "Réglages envoyés : création des clés en cours…")
        return redirect(url_for("send_page"))

    @app.post("/envoi/verifier")
    @login_required
    def send_check():
        cfg = working_config()
        if not send_ready(cfg):
            flash("error", "Terminez d'abord l'étape 1")
            return redirect(url_for("send_page"))
        return send_view(cfg, send_checks(cfg))

    @app.post("/envoi/activer")
    @login_required
    def send_enable():
        cfg = working_config()
        if not send_ready(cfg):
            flash("error", "Terminez d'abord l'étape 1")
            return redirect(url_for("send_page"))
        results = send_checks(cfg)
        if sendcheck.blocking(results):
            return send_view(cfg, results)
        change_send({"direct_send": True}, "Activation de l'envoi direct en cours…")
        return redirect(url_for("send_page"))

    @app.post("/envoi/desactiver")
    @login_required
    def send_disable():
        change_send({"direct_send": False}, "Désactivation en cours…")
        return redirect(url_for("send_page"))

    # ------------------------------------------------------------------ règles de filtrage

    def rules_view_state() -> dict:
        status = upd.read_json(mail_state_dir() / "mail-status.json", None)
        return {"pending": (mail_state_dir() / "mail-request.json").exists(), "status": status}

    def change_rules(change, success: str) -> bool:
        """Applique `change(règles) -> règles` à la configuration de départ, valide l'ensemble, puis dépose la demande."""
        base = working_config()
        try:
            new = mailcfg.validate({**base, "rules": change(base["rules"])})
        except (rulescfg.RulesError, mailcfg.MailError) as exc:
            flash("error", f"Modification refusée : {exc}")
            return False
        return submit_mail_config(new, success)

    @app.get("/regles")
    @login_required
    def rules_page():
        base = working_config()
        stats = app.config["STATS_RUNNER"](["summary", "--hours", "24"])
        hits = stats.get("rule_hits", {}) if stats.get("ok") else None
        rules = base["rules"]
        rows = [{"rule": r, "conditions": rulescfg.describe_conditions(r), "actions": rulescfg.describe_actions(r),
                 "cond_lines": [rulescfg.describe_condition(c) for c in r["conditions"]], "joiner": "ET" if r["match"] == "all" else "OU",
                 "hits": None if hits is None else hits.get(r["id"], 0), "protected": r["id"] in rulescfg.PROTECTED,
                 "last": r["id"] == rulescfg.LAST_RULE, "first": i == 0, "bottom": i == len(rules) - 2}
                for i, r in enumerate(rules)]
        lists = base["lists"]
        return render_template("regles.html", active="rules", rows=rows, hits_known=hits is not None,
                               quarantine_enabled=base["quarantine_enabled"], counts={"block": len(lists["block"]), "safe": len(lists["safe"])},
                               **rules_view_state())

    def parse_rule_form(form, original_id: str | None) -> dict:
        """Formulaire -> règle brute. La validation stricte est faite par spambuntu_rules."""
        locked = rulescfg.LOCKED_CONDITIONS.get(original_id or "")
        conditions = []
        for n in range(rulescfg.MAX_CONDITIONS):
            field = (form.get(f"cond_field_{n}") or "").strip()
            if not field:
                continue
            op, value = (form.get(f"cond_op_{n}") or "").strip(), (form.get(f"cond_value_{n}") or "").strip()
            if op in ("is:true", "is:false"):
                op, value = "is", op.endswith("true")
            conditions.append({"field": field, "op": op, "value": value})
        headers = []
        for n in range(rulescfg.MAX_HEADERS):
            name, value = (form.get(f"hdr_name_{n}") or "").strip(), (form.get(f"hdr_value_{n}") or "").strip()
            if name or value:
                headers.append({"name": name, "value": value})
        return {
            "id": original_id if original_id in rulescfg.PROTECTED else (form.get("id") or "").strip(),
            "enabled": form.get("enabled") == "on" or original_id == rulescfg.LAST_RULE,
            "description": form.get("description") or "", "match": form.get("match") or "all",
            "conditions": [dict(c) for c in locked] if locked else conditions,
            "disposition": form.get("disposition") or "", "folder": form.get("folder") or "",
            "user_access": form.get("user_access") == "on", "headers": headers, "explain": form.get("explain") == "on",
        }

    def form_condition(cond: dict) -> dict:
        """Condition validée ou brute -> valeurs des champs du formulaire."""
        op, value = cond.get("op", ""), cond.get("value", "")
        if op == "is":
            op, value = f"is:{'true' if value is True else 'false'}", ""
        return {"field": cond.get("field", ""), "op": op, "value": value}

    def rule_form_page(rule: dict, original_id: str | None, error: str | None = None, status: int = 200):
        base = working_config()
        locked = original_id in rulescfg.LOCKED_CONDITIONS
        conditions = [form_condition(c) for c in rule.get("conditions", [])] or [{"field": "spam", "op": ">=", "value": 50}]
        allowed = rulescfg.LOCKED_DISPOSITIONS.get(original_id or "")
        dispositions = [(k, v) for k, v in rulescfg.DISPOSITIONS.items() if not allowed or k in allowed]
        slots = lambda items, count, blank: (list(items) + [blank] * count)[:count]  # noqa: E731
        page = render_template(
            "regle_edit.html", active="rules", rule=rule, original_id=original_id, error=error, locked=locked,
            protected=original_id in rulescfg.PROTECTED, always_on=original_id == rulescfg.LAST_RULE,
            conditions=slots(conditions, rulescfg.MAX_CONDITIONS, {"field": "", "op": "", "value": ""}),
            headers=slots(rule.get("headers", []), rulescfg.MAX_HEADERS, {"name": "", "value": ""}),
            fields=[(k, rulescfg.FIELD_SHORT[k], v["type"]) for k, v in rulescfg.FIELDS.items()],
            dispositions=dispositions, known_folders=[f["name"] for f in rulescfg.folders(base["rules"])],
            known_symbols=symdoc.known_names(), quarantine_enabled=base["quarantine_enabled"],
            description_text=rulescfg.describe_conditions(rule) if locked and rule.get("conditions") else "")
        response = app.make_response((page, status))
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/regles/nouvelle")
    @login_required
    def rule_new():
        rule = {"id": "", "enabled": True, "description": "", "match": "all", "conditions": [{"field": "spam", "op": ">=", "value": 50}],
                "disposition": "quarantine", "folder": "", "user_access": False, "headers": [], "explain": True}
        return rule_form_page(rule, None)

    @app.post("/regles/nouvelle")
    @login_required
    def rule_create():
        raw = parse_rule_form(request.form, None)
        base = working_config()
        try:
            rule = rulescfg.validate_rule(raw)
            new = mailcfg.validate({**base, "rules": rulescfg.upsert(base["rules"], rule, None)})
        except (rulescfg.RulesError, mailcfg.MailError) as exc:
            return rule_form_page(raw, None, str(exc), 422)
        if submit_mail_config(new, f"Règle « {rule['id']} » ajoutée : application en cours…"):
            warnings = rulescfg.rule_warnings(rule)
            if warnings:
                flash("warning", f"Règle « {rule['id']} » ajoutée. Attention : {' '.join(warnings)}")
        return redirect(url_for("rules_page"))

    @app.get("/regles/<rule_id>/modifier")
    @login_required
    def rule_edit(rule_id):
        rule = next((r for r in working_config()["rules"] if r["id"] == rule_id), None)
        if rule is None:
            abort(404)
        return rule_form_page(rule, rule_id)

    @app.post("/regles/<rule_id>/modifier")
    @login_required
    def rule_update(rule_id):
        base = working_config()
        if not any(r["id"] == rule_id for r in base["rules"]):
            abort(404)
        raw = parse_rule_form(request.form, rule_id)
        try:
            rule = rulescfg.validate_rule(raw)
            new = mailcfg.validate({**base, "rules": rulescfg.upsert(base["rules"], rule, rule_id)})
        except (rulescfg.RulesError, mailcfg.MailError) as exc:
            return rule_form_page(raw, rule_id, str(exc), 422)
        if submit_mail_config(new, f"Règle « {rule['id']} » enregistrée : application en cours…"):
            warnings = rulescfg.rule_warnings(rule)
            if warnings:
                flash("warning", f"Règle « {rule['id']} » enregistrée. Attention : {' '.join(warnings)}")
        return redirect(url_for("rules_page"))

    @app.post("/regles/<rule_id>/<action>")
    @login_required
    def rule_action(rule_id, action):
        if action not in ("activer", "monter", "descendre", "cloner", "supprimer") or not rulescfg.RULE_ID_RE.fullmatch(rule_id):
            abort(404)
        if action == "cloner":
            created = []

            def do_clone(rules):
                new_rules, new_id = rulescfg.clone(rules, rule_id)
                created.append(new_id)
                return new_rules
            if change_rules(do_clone, "Règle clonée (désactivée) : modifiez-la puis activez-la."):
                return redirect(url_for("rule_edit", rule_id=created[0]))
        elif action == "activer":
            change_rules(lambda rules: rulescfg.toggle(rules, rule_id), "Règle mise à jour : application en cours…")
        elif action in ("monter", "descendre"):
            change_rules(lambda rules: rulescfg.move(rules, rule_id, -1 if action == "monter" else 1), "Ordre modifié : application en cours…")
        else:
            change_rules(lambda rules: rulescfg.delete(rules, rule_id), f"Règle « {rule_id} » supprimée : application en cours…")
        return redirect(url_for("rules_page"))

    def parse_list(text: str) -> list:
        entries = []
        for line in (text or "").replace(",", "\n").replace(";", "\n").splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                entries.append(line)
        return entries

    @app.get("/regles/listes")
    @login_required
    def rules_lists():
        lists = working_config()["lists"]
        return render_template("regles_listes.html", active="rules", block_text="\n".join(lists["block"]), safe_text="\n".join(lists["safe"]),
                               max_entries=rulescfg.MAX_LIST, **rules_view_state())

    @app.post("/regles/listes")
    @login_required
    def rules_lists_save():
        base = working_config()
        try:
            lists = rulescfg.validate_lists({"block": parse_list(request.form.get("block")), "safe": parse_list(request.form.get("safe"))})
            new = mailcfg.validate({**base, "lists": lists})
        except (rulescfg.RulesError, mailcfg.MailError) as exc:
            flash("error", f"Listes refusées : {exc}")
            return redirect(url_for("rules_lists"))
        submit_mail_config(new, "Listes enregistrées : application en cours…")
        return redirect(url_for("rules_lists"))

    def digest_page(status: int, **ctx):
        response = app.make_response((render_template("digest.html", **ctx), status))
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/digest/<token>")
    def digest_confirm(token):
        try:
            _, rcpt = digest.verify_token(secret, token)
        except digest.DigestError as exc:
            return digest_page(400, error=str(exc))
        return digest_page(200, rcpt=rcpt, token=token)

    @app.post("/digest/<token>")
    def digest_release(token):
        try:
            queue_id, rcpt = digest.verify_token(secret, token)
        except digest.DigestError as exc:
            return digest_page(400, error=str(exc))
        try:
            limit = mailcfg.load_config(Path(app.config["MAIL_CONF"]))["digest_release_max_score"]
        except mailcfg.MailError:
            limit = 0
        result = app.config["QUARANTINE_RUNNER"](["release", queue_id, "--actor", "digest", "--recipient", rcpt,
                                                    "--max-score", str(limit)])
        if result.get("ok"):
            return digest_page(200, done=True)
        return digest_page(400, error=result.get("error") or "Échec")

    # ------------------------------------------------------------------ espace utilisateur (lien signé du résumé)

    def user_limit() -> float:
        try:
            return mailcfg.load_config(Path(app.config["MAIL_CONF"]))["digest_release_max_score"]
        except mailcfg.MailError:
            return 0.0

    def user_page(status: int, **ctx):
        response = app.make_response((render_template("espace_utilisateur.html", **ctx), status))
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/mes-messages/<token>")
    def user_messages(token):
        try:
            _, rcpt = digest.verify_token(secret, token, scope="l")
        except digest.DigestError as exc:
            return user_page(400, error=str(exc), messages=[], blocked=0, rcpt="", token="")
        result = app.config["QUARANTINE_RUNNER"](["list", "--recipient", rcpt, "--max-score", str(user_limit())])
        if not result.get("ok"):
            return user_page(502, error="Impossible de lire vos messages pour le moment.", messages=[], blocked=0, rcpt=rcpt, token=token)
        f = {"q": listing.text_arg(request.args, "q"), "periode": request.args.get("periode", "tout"), "page": listing.page_arg(request.args)}
        if f["periode"] not in listing.PERIODS:
            f["periode"] = "tout"
        needle, horizon = f["q"].lower(), listing.PERIODS[f["periode"]]
        mine = [m for m in result.get("messages", [])
                if (not needle or needle in (str(m.get("from", "")) + " " + str(m.get("subject", ""))).lower())
                and (not horizon or int(m.get("arrived", 0)) >= time.time() - horizon)]
        mine.sort(key=lambda m: -int(m.get("arrived", 0)))
        page_items, pager = listing.paginate(mine, f["page"])
        params = lambda **over: {k: v for k, v in {**f, **over}.items() if v not in ("", None) and {"periode": "tout", "page": 1}.get(k) != v}  # noqa: E731
        return user_page(200, error=None, messages=page_items, total_all=len(result.get("messages", [])), blocked=int(result.get("blocked", 0)),
                         rcpt=rcpt, token=token, f=f, pager=pager, params=params, periods=listing.PERIOD_NAMES)

    @app.get("/mes-messages/<token>/message/<queue_id>")
    def user_message(token, queue_id):
        try:
            _, rcpt = digest.verify_token(secret, token, scope="l")
        except digest.DigestError as exc:
            return user_page(400, error=str(exc), messages=[], blocked=0, rcpt="", token="", f={}, pager=None, params=None, periods=(), total_all=0)
        if not quarantine.QUEUE_ID_RE.fullmatch(queue_id):
            abort(404)
        result = app.config["QUARANTINE_RUNNER"](["show", queue_id, "--recipient", rcpt, "--max-score", str(user_limit())])
        if not result.get("ok"):
            flash("error", "Ce message n'est plus disponible dans votre espace")
            return redirect(url_for("user_messages", token=token))
        response = app.make_response(render_template("espace_message.html", m=result["message"], rcpt=rcpt, token=token))
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.post("/mes-messages/<token>/<action>")
    def user_action(token, action):
        if action not in ("release", "delete"):
            abort(404)
        try:
            _, rcpt = digest.verify_token(secret, token, scope="l")
        except digest.DigestError as exc:
            return user_page(400, error=str(exc), messages=[], blocked=0, rcpt="", token="")
        queue_id = request.form.get("queue_id", "")
        if not quarantine.QUEUE_ID_RE.fullmatch(queue_id):
            flash("error", "Identifiant de message invalide")
            return redirect(url_for("user_messages", token=token))
        args = [action, queue_id, "--actor", "utilisateur", "--recipient", rcpt]
        if action == "release":
            args += ["--max-score", str(user_limit())]
        result = app.config["QUARANTINE_RUNNER"](args)
        flash("success" if result.get("ok") else "error", result.get("message") or result.get("error") or "Échec")
        return redirect(url_for("user_messages", token=token))

    @app.get("/ia")
    @login_required
    def ai_page():
        try:
            current = aicfg.load_config(Path(app.config["AI_CONF"]))
        except aicfg.AIError:
            current = aicfg.validate({})
        state = Path(app.config["AI_STATE"])
        return render_template("ia.html", active="ai", cfg=current, status=upd.read_json(state / "ai-status.json", None),
                               pending=(state / "ai-request.json").exists(),
                               token_set=Path(app.config["AI_TOKEN"]).exists(),
                               ca_set=bool(current["ca_file"]), domains_text="\n".join(current["internal_domains"]))

    @app.post("/ia")
    @login_required
    def ai_save():
        try:
            new = parse_ai_form(request.form)
            check = {k: v for k, v in new.items() if k not in ("token", "clear_token", "ca_pem")}
            if new["ca_pem"]:
                check["ca_file"] = str(aicfg.CA_PATH)
            aicfg.validate(check)
        except aicfg.AIError as exc:
            flash("error", f"Configuration refusée : {exc}")
            return redirect(url_for("ai_page"))
        state = Path(app.config["AI_STATE"])
        request_file = state / "ai-request.json"
        upd.write_json_atomic(request_file, new, mode=0o600)       # peut contenir le jeton
        ok, message = app.config["UNIT_STARTER"](AI_UNIT)
        if not ok:
            request_file.unlink(missing_ok=True)
            flash("error", f"Impossible d'appliquer la configuration : {message}")
        else:
            flash("success", "Configuration envoyée : application et test de connexion en cours…")
        return redirect(url_for("ai_page"))

    def mail_thresholds() -> dict:
        try:
            return mailcfg.load_config(Path(app.config["MAIL_CONF"]))["thresholds"]
        except mailcfg.MailError:
            return dict(mailcfg.DEFAULTS["thresholds"])

    @app.get("/quarantaine")
    @login_required
    def quarantine_page():
        f = listing.quarantine_filters(request.args)
        base = dict(active="quarantine", f=f, params=lambda **over: listing.url_params(f, **over), periods=listing.PERIOD_NAMES,
                    sorts=listing.QUARANTINE_SORTS, thresholds=mail_thresholds(),
                    has_filters=bool(set(listing.url_params(f, page=1)) - {"vue"}))
        result = app.config["QUARANTINE_RUNNER"](["list"])
        if not result.get("ok"):
            return render_template("quarantaine.html", messages=[], error=result.get("error"), counts={"admin": 0, "user": 0},
                                   pager=listing.paginate([], 1)[1], reasons=[], folder_list=[], **base)
        everything = result.get("messages", [])
        counts = {"admin": sum(1 for m in everything if m.get("class") != "user"),
                  "user": sum(1 for m in everything if m.get("class") == "user")}
        reasons = sorted({d for m in everything for d in m.get("danger", [])})
        folder_list = sorted({(m.get("folder"), m.get("folder_name") or m.get("folder")) for m in everything if m.get("folder")}, key=lambda x: x[1].lower())
        page_items, pager = listing.paginate(listing.filter_quarantine(everything, f), f["page"])
        return render_template("quarantaine.html", messages=page_items, error=None, counts=counts, pager=pager, reasons=reasons,
                               folder_list=folder_list, **base)

    @app.get("/quarantaine/message/<queue_id>")
    @login_required
    def quarantine_detail(queue_id):
        if not quarantine.QUEUE_ID_RE.fullmatch(queue_id):
            abort(404)
        f = listing.quarantine_filters(request.args)
        result = app.config["QUARANTINE_RUNNER"](["show", queue_id])
        if not result.get("ok"):
            flash("error", result.get("error") or "Message introuvable")
            return redirect(url_for("quarantine_page", **listing.url_params(f)))
        m = result["message"]
        rows = []
        for sym in m.get("symbols", []):
            category, text = symdoc.describe(sym["name"])
            rows.append({**sym, "category": category, "text": text})
        th = mail_thresholds()
        return render_template("quarantaine_detail.html", active="quarantine", m=m, th=th, gauge=listing.gauge(m.get("score"), th), classes=rulescfg.CLASSES,
                               weighted=[r for r in rows if r["score"] != 0], neutral=[r for r in rows if r["score"] == 0],
                               f=f, back=listing.url_params(f))

    @app.post("/quarantaine/lot")
    @login_required
    def quarantine_bulk():
        action = request.form.get("action", "")
        ids = list(dict.fromkeys(request.form.getlist("queue_id")))[:100]
        back = listing.url_params(listing.quarantine_filters(request.form))
        if action not in ("release", "delete") or not ids or not all(quarantine.QUEUE_ID_RE.fullmatch(i) for i in ids):
            flash("error", "Sélectionnez au moins un message")
            return redirect(url_for("quarantine_page", **back))
        done, errors = 0, []
        for queue_id in ids:
            args = [action, queue_id, "--actor", session.get("user", "console")]
            if request.form.get("learn") == "1":
                args.append("--learn")
            result = app.config["QUARANTINE_RUNNER"](args)
            if result.get("ok"):
                done += 1
            else:
                errors.append(result.get("error") or "Échec")
        verb = "libéré(s)" if action == "release" else "supprimé(s)"
        if errors:
            flash("error", f"{done} message(s) {verb}, {len(errors)} refusé(s) : {errors[0]}")
        else:
            flash("success", f"{done} message(s) {verb}")
        return redirect(url_for("quarantine_page", **back))

    @app.post("/quarantaine/<action>")
    @login_required
    def quarantine_action(action):
        if action not in ("release", "delete"):
            abort(404)
        queue_id = request.form.get("queue_id", "")
        if not quarantine.QUEUE_ID_RE.fullmatch(queue_id):
            flash("error", "Identifiant de message invalide")
            return redirect(url_for("quarantine_page"))
        args = [action, queue_id, "--actor", session.get("user", "console")]
        if request.form.get("learn") == "1":
            args.append("--learn")
        if action == "release" and request.form.get("confirm") == "on":
            args.append("--confirm-danger")
        result = app.config["QUARANTINE_RUNNER"](args)
        flash("success" if result.get("ok") else "error", result.get("message") or result.get("error") or "Échec")
        return redirect(url_for("quarantine_page", **listing.url_params(listing.quarantine_filters(request.form))))

    # ------------------------------------------------------------------ API des mises à jour

    def build_status(c: upd.Config) -> dict:
        apply = upd.read_status(c)
        request_file = c.user_dir / "apply-request.json"
        try:
            age = int(time.time() - request_file.stat().st_mtime)
        except OSError:
            age = None
        if age is not None:
            if age <= REQUEST_TTL:
                data = upd.read_json(request_file, {}) or {}
                apply = {"action": "update", "state": "queued", "step": "queued", "percent": 0,
                         "message": "Démarrage de la mise à jour…", "to": data.get("version"),
                         "started_at": None, "finished_at": None}
            else:  # demande jamais consommée : on la retire pour qu'elle ne soit pas exécutée plus tard
                request_file.unlink(missing_ok=True)
                apply = {"action": "update", "state": "failed", "step": "queued", "percent": 0,
                         "message": "Le service de mise à jour ne s'est pas lancé (demande expirée)",
                         "started_at": upd.now_iso(), "finished_at": upd.now_iso()}
        return {
            "running_version": VERSION,
            "current": upd.current_version(c),
            "check": upd.read_check(c),
            "apply": apply,
            "log": upd.log_tail(c, 40),
            "can_rollback": upd.previous_dir(c) is not None,
        }

    def busy(status: dict) -> bool:
        return bool(status["apply"]) and status["apply"].get("state") in ("queued", "running")

    @app.get("/api/update/status")
    @login_required
    def api_status():
        return jsonify(build_status(cfg()))

    @app.post("/api/update/check")
    @login_required
    def api_check():
        c = cfg()
        if busy(build_status(c)):
            return jsonify(error="Une opération est en cours"), 409
        upd.check(c)
        return jsonify(build_status(c))

    @app.post("/api/update/apply")
    @login_required
    def api_apply():
        c = cfg()
        status = build_status(c)
        if busy(status):
            return jsonify(error="Une opération est déjà en cours"), 409
        latest = status["check"].get("latest") or {}
        wanted = (request.get_json(silent=True) or {}).get("version")
        if not status["check"].get("update_available") or wanted != latest.get("version"):
            return jsonify(error="Aucune mise à jour correspondante : relancez la recherche"), 400
        request_file = c.user_dir / "apply-request.json"
        upd.write_json_atomic(request_file, {"version": latest["version"]})
        ok, message = app.config["UNIT_STARTER"](APPLY_UNIT)
        if not ok:
            request_file.unlink(missing_ok=True)
            return jsonify(error=f"Impossible de lancer la mise à jour : {message}"), 500
        return jsonify(ok=True), 202

    @app.post("/api/update/rollback")
    @login_required
    def api_rollback():
        c = cfg()
        status = build_status(c)
        if busy(status):
            return jsonify(error="Une opération est déjà en cours"), 409
        if not status["can_rollback"]:
            return jsonify(error="Aucune version précédente disponible"), 400
        ok, message = app.config["UNIT_STARTER"](ROLLBACK_UNIT)
        if not ok:
            return jsonify(error=f"Impossible de lancer le retour arrière : {message}"), 500
        return jsonify(ok=True), 202

    return app
