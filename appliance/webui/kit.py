"""Boîte à outils des pages de la console : navigation, accès, messages, configuration, appels privilégiés.

Chaque page est un module `pages/<nom>.py` qui définit `register(app, kit)` ; app.py les charge tous. Une page
n'écrit jamais dans /etc et n'exécute rien en root elle-même :
  * réglages d'une section     kit.load("digest"), kit.submit("digest", brut, "message") ;
  * réglages de la messagerie  kit.working_config(), kit.submit_mail_config(nouveau, "message") ;
  * lecture ou action en root  kit.tool("spambuntu-quarantine", ["show", id]) : un programme de /usr/local/sbin
    autorisé dans sudoers, qui valide lui-même ses arguments et répond en JSON. Un secret ou une longue demande passe
    par `stdin=` (texte), jamais par les arguments, visibles de tous les processus ;
  * droits                     @kit.require("config.write") sur chaque vue, can("...") dans les modèles ;
  * journal d'audit            kit.audit("domaine.action", champ=...). Une action (POST) sans appel est inscrite quand même,
    sous une forme générique : rien n'échappe au journal.
Voir docs/developpement.md.
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from dataclasses import dataclass
from functools import wraps
from pathlib import Path

from flask import abort, current_app, g, has_request_context, jsonify, redirect, render_template, request, session, url_for

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "admin"))
import access
import spambuntu_config as config
import spambuntu_mail as mailcfg
import spambuntu_secours as secours
import spambuntu_update as upd
from spambuntu_accounts import ALWAYS, PERMISSIONS

CONFIG_UNIT = "spambuntu-config-apply.service"
MAIL_UNIT = "spambuntu-mail-apply.service"
TOOL_DIR = "/usr/local/sbin/"

# Ordre des rubriques de la barre latérale. La première n'a pas de titre.
NAV_GROUPS = ("", "Courrier", "Boîtes aux lettres", "Menaces", "Protection", "Configuration", "Système")


@dataclass(frozen=True)
class NavItem:
    group: str
    key: str            # valeur de `active` passée au modèle
    label: str
    icon: str           # nom dans templates/_icons.html
    endpoint: str
    order: int = 50
    permission: str = "config.read"
    when: object = None     # fonction : l'entrée n'apparaît que si elle répond vrai (rubrique qui dépend d'un nœud appairé)


def run_json_via_sudo(program: str, args: list, timeout: int = 60, error: str = "Le service ne répond pas", stdin: str | None = None) -> dict:
    """Appelle un programme root autorisé dans sudoers et lit son JSON. Ne lève jamais."""
    try:
        r = subprocess.run(["sudo", "-n", TOOL_DIR + program, *args], capture_output=True, text=True, timeout=timeout,
                           **({"input": stdin} if stdin is not None else {"stdin": subprocess.DEVNULL}))
        data = json.loads(r.stdout)
        return data if isinstance(data, dict) else {"ok": False, "error": "Réponse inattendue"}
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return {"ok": False, "error": error}


class Kit:
    def __init__(self, app, secret: str, role: str = "gateway"):
        self.app = app
        self.role = role                            # « gateway », ou « boxes » (nœud Boîtes)
        self.secret = secret
        self.version = "dev"
        self._nav: list = []
        self._titles: dict = {}
        self.public_endpoints: set = set()          # vues POST sans session (jeton signé) : exemptées du contrôle CSRF
        app.config.setdefault("TOOL_RUNNER", run_json_via_sudo)
        app.config.setdefault("CONF_DIR", str(config.CONF_DIR))
        app.config.setdefault("CONSOLE_DIR", str(config.CONSOLE_DIR))
        self.view = access.AccountsView(Path(app.config["ACCOUNTS_VIEW"]))
        self.access = access.ConsoleState(Path(app.config["CONSOLE_DB"]))

    # ------------------------------------------------------------------ navigation

    def nav(self, group: str, key: str, label: str, icon: str, endpoint: str, order: int = 50, permission: str = "config.read", when=None) -> None:
        if group not in NAV_GROUPS:
            raise ValueError(f"rubrique inconnue : {group}")
        self._nav.append(NavItem(group, key, label, icon, endpoint, order, permission, when))

    def nav_groups(self) -> list:
        """[(titre, [entrées visibles])] pour l'utilisateur courant."""
        out = []
        for group in NAV_GROUPS:
            items = sorted((i for i in self._nav if i.group == group and self.can(i.permission) and (i.when is None or i.when())), key=lambda i: (i.order, i.label))
            if items:
                out.append((group, items))
        return out

    def title(self, key: str, label: str) -> None:
        """Titre d'une page absente du menu (« Mon compte »)."""
        self._titles[key] = label

    def title_of(self, key: str) -> str:
        return next((i.label for i in self._nav if i.key == key), self._titles.get(key, ""))

    def home(self) -> str:
        """Première page que le compte connecté peut ouvrir. Jamais celle d'un nœud, qui peut ne pas répondre."""
        if self.can("dashboard.read"):
            return url_for("index")
        return next((url_for(item.endpoint) for _, items in self.nav_groups() for item in items if item.when is None), url_for("account_page"))

    # ------------------------------------------------------------------ accès

    def load_account(self):
        """Compte de la requête en cours, d'après la session et la vue des comptes tenue par root. Appelé une fois par requête."""
        sid = session.get("sid")
        if not sid:
            return None
        view = self.view.get()
        row = self.access.session(sid, view["policy"])
        account = view["accounts"].get(row["user"]) if row else None
        if not account or not account["enabled"] or account["gen"] != row["gen"]:
            session.clear()
            if row:
                self.access.close(sid=sid)
            self.flash("info", "Votre session a expiré ou a été fermée : reconnectez-vous.")
            return None
        role, policy = view["roles"].get(account["role"]) or {"name": "Aucun rôle", "permissions": []}, view["policy"]
        aged = account["source"] == "local" and policy["max_age_days"] and time.time() - account["changed_at"] > policy["max_age_days"] * 86400
        restricted = "password" if account["must_change"] or aged else ("totp" if policy["require_totp"] and not account["totp"] else "")
        return {**account, "user": row["user"], "role_name": role["name"], "ticket": row["ticket"], "restricted": restricted, "aged": bool(aged),
                "permissions": set(ALWAYS) if restricted else set(role["permissions"]) | ALWAYS}

    @staticmethod
    def account() -> dict | None:
        return g.get("account") if has_request_context() else None

    def can(self, permission: str) -> bool:
        """L'utilisateur connecté a-t-il ce droit ?"""
        if permission not in PERMISSIONS:
            raise ValueError(f"droit inconnu : {permission}")
        account = self.account()
        return bool(account) and permission in account["permissions"]

    def require(self, permission: str):
        """Décorateur : page réservée aux comptes qui ont ce droit. À placer sous @app.get / @app.post."""
        if permission not in PERMISSIONS:
            raise ValueError(f"droit inconnu : {permission}")

        def decorate(view):
            @wraps(view)
            def wrapper(*args, **kwargs):
                account, api = self.account(), request.path.startswith("/api/")
                if not account:
                    if api:
                        return jsonify(error="Authentification requise"), 401
                    return redirect(url_for("login", **({"suite": request.full_path.rstrip("?")} if request.method == "GET" and request.path != "/" else {})))
                if self.can(permission):
                    return view(*args, **kwargs)
                if account["restricted"]:                               # mot de passe à changer, double authentification à activer
                    return (jsonify(error="Terminez d'abord la configuration de votre compte"), 403) if api else redirect(url_for("account_page"))
                self.audit("access.denied", permission=permission, path=request.path, method=request.method)
                if api:
                    return jsonify(error="Droits insuffisants"), 403
                return render_template("refus.html", permission=PERMISSIONS[permission]), 403
            wrapper.permission = permission
            return wrapper
        return decorate

    def actor(self) -> str:
        """Nom à inscrire dans les journaux pour l'action en cours."""
        account = self.account()
        return account["user"] if account else "console"

    def accounts(self, command: str, **payload) -> dict:
        """Programme root des comptes (admin/spambuntu_accounts.py). Ajoute l'adresse et le ticket de la session."""
        account = self.account()
        payload.setdefault("ip", request.remote_addr or "")
        if account:
            payload.setdefault("ticket", account["ticket"])
        g.audited = True                                                # ce programme inscrit lui-même ce qu'il fait
        return self.app.config["ACCOUNTS_RUNNER"](command, payload)

    # ------------------------------------------------------------------ journal d'audit

    def audit(self, event: str, **details) -> None:
        """Trace une action d'administration. Jamais de secret ni de contenu de message dans `details`.
        L'écriture se fait en une fois, à la fin de la requête (voir flush_audit)."""
        entry = {"event": event, "actor": self.actor(), "ip": (request.remote_addr or "") if has_request_context() else "", "detail": details}
        if not has_request_context():
            self._write_audit([entry])
            return
        g.setdefault("audit_queue", []).append(entry)
        g.audited = True

    def flush_audit(self) -> None:
        queue = g.pop("audit_queue", None) if has_request_context() else None
        if queue:
            self._write_audit(queue)

    def _write_audit(self, entries: list) -> None:
        hook = self.app.config.get("AUDIT_HOOK")
        if hook:
            for e in entries:
                hook(e["event"], e["actor"], e["detail"])
            return
        result = self.app.config["AUDIT_RUNNER"]("append", {"entries": entries})
        if not result.get("ok"):
            self.app.logger.error("Journal d'audit indisponible (%s) : %s", result.get("error"), json.dumps(entries, ensure_ascii=False)[:2000])

    def public(self, *endpoints: str) -> None:
        """Déclare des vues sans session. Elles DOIVENT vérifier elles-mêmes un jeton signé."""
        self.public_endpoints.update(endpoints)

    LOCKED = "Cette passerelle est une passerelle de secours : ce réglage vient de la passerelle principale. Modifiez-le là-bas, il sera recopié ici dans les deux minutes."

    @staticmethod
    def locked(section: str, fields) -> bool:
        """Passerelle de secours : ces réglages (noms de changed_fields) sont-ils recopiés de la principale, donc non modifiables ici ?"""
        return secours.locked(section, fields)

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
        public = lambda cfg: {k: v for k, v in cfg.items() if k not in secrets}  # noqa: E731
        fields = changed_fields(public(self.load(section)), public(module.validate(raw)))
        given = [k for k in secrets if raw.get(k)]
        if self.locked(section, [*fields, *given, *clear]):
            raise config.ConfigError(self.LOCKED)
        path = self._console_dir() / f"{section}-request.json"
        upd.write_json_atomic(path, {**raw, **({"__clear__": clear} if clear else {})}, mode=0o600)
        ok, message = self.app.config["UNIT_STARTER"](CONFIG_UNIT)
        if not ok:
            path.unlink(missing_ok=True)
            self.flash("error", f"Impossible d'appliquer les réglages : {message}")
            return False
        self.audit("config.update", section=section, fields=fields, **({"secrets": given} if given else {}), **({"cleared": clear} if clear else {}))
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
        fields = changed_fields(self.working_config(), new)
        if self.locked("mail", fields):
            self.flash("error", self.LOCKED)
            return False
        upd.write_json_atomic(request_file, new)
        ok, message = self.app.config["UNIT_STARTER"](MAIL_UNIT)
        if not ok:
            request_file.unlink(missing_ok=True)
            self.flash("error", f"Impossible d'appliquer la configuration : {message}")
            return False
        self.audit("config.update", section="mail", fields=fields)
        self.flash("success", success)
        return True

    def thresholds(self) -> dict:
        return self.mail_config()["thresholds"]

    # ------------------------------------------------------------------ programmes privilégiés

    def tool(self, program: str, args: list, timeout: int = 60, stdin: str | None = None) -> dict:
        """Programme root autorisé dans sudoers -> dictionnaire JSON avec « ok ». Remplaçable dans les tests (TOOL_RUNNER)."""
        return self.app.config["TOOL_RUNNER"](program, [str(a) for a in args], timeout, **({"stdin": stdin} if stdin is not None else {}))

    def quarantine(self, args: list) -> dict:
        """Programme de quarantaine. Le droit « quarantine.danger » et le journal d'audit sont gérés ici, pour toutes les pages :
        sans ce droit, un message dangereux ne peut être ni libéré ni supprimé."""
        run, account = self.app.config["QUARANTINE_RUNNER"], self.account()
        if not account or not args or args[0] not in ("release", "delete"):
            return run(args)
        action, ident = args[0], str(args[1]) if len(args) > 1 else ""
        result = None
        if not self.can("quarantine.danger"):
            shown = {} if action == "release" and "--confirm-danger" not in args else run(["show", ident])
            if "--confirm-danger" in args or (shown.get("ok") and (shown.get("message") or {}).get("class") != "user"):
                result = {"ok": False, "error": "Ce message est dangereux : votre rôle ne permet pas de le traiter. Demandez à un responsable de la sécurité."}
        result = result or run(args)
        detail = {"ids": [ident], "learn": "--learn" in args, "danger": "--confirm-danger" in args}
        if not result.get("ok"):
            detail["refused"] = str(result.get("error") or "échec")[:120]
        queue = g.setdefault("audit_queue", [])
        same = queue[-1] if queue else None
        if same and same["event"] == f"quarantine.{action}" and {**same["detail"], "ids": 0} == {**detail, "ids": 0}:
            same["detail"]["ids"].append(ident)                         # traitement par lot : un seul événement
        else:
            self.audit(f"quarantine.{action}", **detail)
        return result

    def stats(self, args: list) -> dict:
        return self.app.config["STATS_RUNNER"](args)

    # ------------------------------------------------------------------ réponses

    def no_store(self, page, status: int = 200):
        response = current_app.make_response((page, status))
        response.headers["Cache-Control"] = "no-store"
        return response


# --------------------------------------------------------------------------- journal d'audit : ce qui a changé

def changed_fields(old, new, prefix: str = "", depth: int = 0) -> list:
    """Noms des réglages qui diffèrent (jamais leurs valeurs) : « enabled », « thresholds.reject », « rules: modifiée x »."""
    out = []
    for key in [k for k in new if k not in old or old[k] != new[k]] + [k for k in old if k not in new]:
        a, b, name = old.get(key), new.get(key), f"{prefix}{key}"
        if isinstance(a, dict) and isinstance(b, dict) and depth < 2:
            out += changed_fields(a, b, f"{name}.", depth + 1)
        elif isinstance(a, list) and isinstance(b, list) and all(isinstance(x, dict) and x.get("id") for x in [*a, *b]):
            before, after = {x["id"]: x for x in a}, {x["id"]: x for x in b}
            changes = [f"ajouté {i}" for i in after if i not in before] + [f"supprimé {i}" for i in before if i not in after]
            changes += [f"modifié {i}" for i in after if i in before and after[i] != before[i]]
            if not changes:
                changes = ["ordre modifié"]
            out += [f"{name} : {c}" for c in changes[:10]]
        else:
            out.append(name)
    return out[:40]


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


__all__ = ["Kit", "NavItem", "PERMISSIONS", "changed_fields", "abort", "config", "form_bool", "form_lines", "form_text", "mailcfg"]
