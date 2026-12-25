"""Boîte à outils des pages de la console : navigation, accès, messages, configuration, appels privilégiés.

Chaque page est un module `pages/<nom>.py` qui définit `register(app, kit)` ; app.py les charge tous. Une page
n'écrit jamais dans /etc et n'exécute rien en root elle-même :
  * réglages d'une section     kit.load("digest"), kit.submit("digest", brut, "message") ;
  * réglages de la messagerie  kit.working_config(), kit.submit_mail_config(nouveau, "message") ;
  * lecture ou action en root  kit.tool("spambuntu-quarantine", ["show", id]) : un programme de /usr/local/sbin
    autorisé dans sudoers, qui valide lui-même ses arguments et répond en JSON.
Voir docs/developpement.md.
"""
from __future__ import annotations

import json
import subprocess
import time
from dataclasses import dataclass
from functools import wraps
from pathlib import Path

from flask import abort, current_app, jsonify, redirect, render_template, request, session, url_for

import spambuntu_config as config
import spambuntu_mail as mailcfg
import spambuntu_update as upd

CONFIG_UNIT = "spambuntu-config-apply.service"
MAIL_UNIT = "spambuntu-mail-apply.service"
TOOL_DIR = "/usr/local/sbin/"

# Droits : une page demande un droit, jamais un rôle. Les rôles (pages d'administration) sont des ensembles de droits.
PERMISSIONS = {
    "dashboard.read": "Voir le tableau de bord et les menaces",
    "quarantine.read": "Consulter la quarantaine",
    "quarantine.act": "Libérer ou supprimer un message",
    "quarantine.danger": "Libérer un message dangereux",
    "journal.read": "Rechercher dans le journal",
    "config.read": "Voir les réglages",
    "config.write": "Modifier les réglages",
    "system.read": "Voir l'état du système",
    "system.write": "Mettre à jour, sauvegarder, redémarrer",
    "admin.users": "Gérer les administrateurs et le journal d'audit",
}

# Ordre des rubriques de la barre latérale. La première n'a pas de titre.
NAV_GROUPS = ("", "Courrier", "Menaces", "Protection", "Configuration", "Système")


@dataclass(frozen=True)
class NavItem:
    group: str
    key: str            # valeur de `active` passée au modèle
    label: str
    icon: str           # nom dans templates/_icons.html
    endpoint: str
    order: int = 50
    permission: str = "config.read"


def run_json_via_sudo(program: str, args: list, timeout: int = 60, error: str = "Le service ne répond pas") -> dict:
    """Appelle un programme root autorisé dans sudoers et lit son JSON. Ne lève jamais."""
    try:
        r = subprocess.run(["sudo", "-n", TOOL_DIR + program, *args], capture_output=True, text=True, timeout=timeout)
        data = json.loads(r.stdout)
        return data if isinstance(data, dict) else {"ok": False, "error": "Réponse inattendue"}
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return {"ok": False, "error": error}


class Kit:
    def __init__(self, app, secret: str):
        self.app = app
        self.secret = secret
        self.version = "dev"
        self._nav: list = []
        self.public_endpoints: set = set()          # vues POST sans session (jeton signé) : exemptées du contrôle CSRF
        app.config.setdefault("TOOL_RUNNER", run_json_via_sudo)
        app.config.setdefault("CONF_DIR", str(config.CONF_DIR))
        app.config.setdefault("CONSOLE_DIR", str(config.CONSOLE_DIR))

    # ------------------------------------------------------------------ navigation

    def nav(self, group: str, key: str, label: str, icon: str, endpoint: str, order: int = 50, permission: str = "config.read") -> None:
        if group not in NAV_GROUPS:
            raise ValueError(f"rubrique inconnue : {group}")
        self._nav.append(NavItem(group, key, label, icon, endpoint, order, permission))

    def nav_groups(self) -> list:
        """[(titre, [entrées visibles])] pour l'utilisateur courant."""
        out = []
        for group in NAV_GROUPS:
            items = sorted((i for i in self._nav if i.group == group and self.can(i.permission)), key=lambda i: (i.order, i.label))
            if items:
                out.append((group, items))
        return out

    def title_of(self, key: str) -> str:
        return next((i.label for i in self._nav if i.key == key), "")

    # ------------------------------------------------------------------ accès

    def can(self, permission: str) -> bool:
        """L'utilisateur connecté a-t-il ce droit ? (un seul compte administrateur : tous les droits)"""
        if permission not in PERMISSIONS:
            raise ValueError(f"droit inconnu : {permission}")
        return bool(session.get("user"))

    def require(self, permission: str):
        """Décorateur : page réservée aux comptes qui ont ce droit. À placer sous @app.get / @app.post."""
        if permission not in PERMISSIONS:
            raise ValueError(f"droit inconnu : {permission}")

        def decorate(view):
            @wraps(view)
            def wrapper(*args, **kwargs):
                if not session.get("user"):
                    if request.path.startswith("/api/"):
                        return jsonify(error="Authentification requise"), 401
                    return redirect(url_for("login"))
                if not self.can(permission):
                    if request.path.startswith("/api/"):
                        return jsonify(error="Droits insuffisants"), 403
                    return render_template("refus.html", permission=PERMISSIONS[permission]), 403
                return view(*args, **kwargs)
            wrapper.permission = permission
            return wrapper
        return decorate

    def actor(self) -> str:
        """Nom à inscrire dans les journaux pour l'action en cours."""
        return session.get("user") or "console"

    def audit(self, event: str, **details) -> None:
        """Trace une action d'administration. Jamais de secret ni de contenu de message dans `details`."""
        hook = self.app.config.get("AUDIT_HOOK")
        if hook:
            hook(event, self.actor(), details)

    def public(self, *endpoints: str) -> None:
        """Déclare des vues sans session. Elles DOIVENT vérifier elles-mêmes un jeton signé."""
        self.public_endpoints.update(endpoints)

    def update_conf(self) -> upd.Config:
        return upd.Config.load(self.app.config["UPDATE_CONF"])

    # ------------------------------------------------------------------ messages

    @staticmethod
    def flash(kind: str, text: str) -> None:
        """Message affiché une fois sur la page suivante. kind : success, error, warning, info."""
        session["flash"] = {"kind": kind, "text": text}

    # ------------------------------------------------------------------ sections (spambuntu_config)

    def _console_dir(self) -> Path:
        return Path(self.app.config["CONSOLE_DIR"])

    def _waiting(self, section: str) -> dict | None:
        """Demande pas encore appliquée : déposée, ou en cours d'application (ignorée si elle est restée après un arrêt brutal)."""
        for suffix in ("request", "applying"):
            path = self._console_dir() / f"{section}-{suffix}.json"
            try:
                fresh = time.time() - path.stat().st_mtime < mailcfg.REQUEST_MAX_AGE
            except OSError:
                continue
            data = upd.read_json(path, None) if fresh or suffix == "request" else None
            if isinstance(data, dict):
                return data
        return None

    def load(self, section: str) -> dict:
        """Réglages à afficher : la demande encore en attente si elle existe, sinon la configuration appliquée."""
        module = config.get(section)
        waiting = self._waiting(section)
        if waiting is not None:
            try:
                return module.validate({k: v for k, v in waiting.items() if k != "__clear__" and k not in getattr(module, "SECRETS", ())})
            except config.ConfigError:
                pass
        try:
            return config.load(section, self.app.config["CONF_DIR"])
        except config.ConfigError:
            return module.validate({})

    def state(self, section: str) -> dict:
        """À passer au modèle pour la macro `config_state` : {"pending", "status", "secrets"}."""
        return {"pending": self._waiting(section) is not None,
                "status": upd.read_json(self._console_dir() / f"{section}-status.json", None),
                "secrets": config.secrets_set(section, self.app.config["CONF_DIR"])}

    def submit(self, section: str, raw: dict, success: str = "Réglages enregistrés : application en cours…") -> bool:
        """Valide, dépose la demande et démarre l'unité root. Lève ConfigError si `raw` est invalide (à afficher dans le formulaire)."""
        module = config.get(section)
        secrets = tuple(getattr(module, "SECRETS", ()))
        clear = [k for k in raw.pop("__clear__", []) if k in secrets]
        module.validate(raw)
        path = self._console_dir() / f"{section}-request.json"
        upd.write_json_atomic(path, {**raw, **({"__clear__": clear} if clear else {})}, mode=0o600)
        ok, message = self.app.config["UNIT_STARTER"](CONFIG_UNIT)
        if not ok:
            path.unlink(missing_ok=True)
            self.flash("error", f"Impossible d'appliquer les réglages : {message}")
            return False
        self.audit("config.update", section=section)
        self.flash("success", success)
        return True

    # ------------------------------------------------------------------ messagerie (mail.json : domaines, seuils, règles)

    def mail_state_dir(self) -> Path:
        return Path(self.app.config["MAIL_STATE"]) / "user"

    def mail_config(self) -> dict:
        """Configuration de messagerie appliquée."""
        try:
            return mailcfg.load_config(Path(self.app.config["MAIL_CONF"]))
        except mailcfg.MailError:
            return mailcfg.validate({})

    def working_config(self) -> dict:
        """Configuration de départ d'une modification : la demande encore en attente si elle existe (deux clics rapides ne
        doivent pas s'écraser), sinon la configuration appliquée. Toujours revalidée."""
        waiting = upd.read_json(self.mail_state_dir() / "mail-request.json", None)
        if waiting is not None:
            try:
                return mailcfg.validate(waiting)
            except mailcfg.MailError:
                pass
        return self.mail_config()

    def mail_state(self) -> dict:
        return {"pending": (self.mail_state_dir() / "mail-request.json").exists(),
                "status": upd.read_json(self.mail_state_dir() / "mail-status.json", None)}

    def submit_mail_config(self, new: dict, success: str) -> bool:
        request_file = self.mail_state_dir() / "mail-request.json"
        upd.write_json_atomic(request_file, new)
        ok, message = self.app.config["UNIT_STARTER"](MAIL_UNIT)
        if not ok:
            request_file.unlink(missing_ok=True)
            self.flash("error", f"Impossible d'appliquer la configuration : {message}")
            return False
        self.audit("config.update", section="mail")
        self.flash("success", success)
        return True

    def thresholds(self) -> dict:
        return self.mail_config()["thresholds"]

    # ------------------------------------------------------------------ programmes privilégiés

    def tool(self, program: str, args: list, timeout: int = 60) -> dict:
        """Programme root autorisé dans sudoers -> dictionnaire JSON avec « ok ». Remplaçable dans les tests (TOOL_RUNNER)."""
        return self.app.config["TOOL_RUNNER"](program, [str(a) for a in args], timeout)

    def quarantine(self, args: list) -> dict:
        return self.app.config["QUARANTINE_RUNNER"](args)

    def stats(self, args: list) -> dict:
        return self.app.config["STATS_RUNNER"](args)

    # ------------------------------------------------------------------ réponses

    def no_store(self, page, status: int = 200):
        response = current_app.make_response((page, status))
        response.headers["Cache-Control"] = "no-store"
        return response


# --------------------------------------------------------------------------- lecture des formulaires

def form_bool(form, name: str) -> bool:
    return form.get(name) == "on"


def form_text(form, name: str, default: str = "") -> str:
    return (form.get(name) or default).strip()


def form_lines(form, name: str) -> list:
    """Zone de texte, une valeur par ligne (virgules acceptées) ; « # » commence un commentaire."""
    out = []
    for line in (form.get(name) or "").replace(",", "\n").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.append(line)
    return out


__all__ = ["Kit", "NavItem", "PERMISSIONS", "abort", "config", "form_bool", "form_lines", "form_text", "mailcfg"]
