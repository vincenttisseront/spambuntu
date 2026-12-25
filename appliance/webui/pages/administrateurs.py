"""Administrateurs : comptes, rôles, sessions ouvertes, règles d'accès, jetons d'API.

Rien n'est écrit ici : chaque changement est demandé au programme root des comptes, qui vérifie le ticket de la session,
le droit et les invariants (il reste toujours un administrateur), puis l'inscrit dans le journal d'audit."""
from __future__ import annotations

from flask import abort, redirect, render_template, request, session, url_for

import access
import spambuntu_accounts as accounts
from kit import form_bool, form_lines, form_text

RIGHT = "admin.users"


def register(app, kit):
    kit.nav("Système", "admins", "Administrateurs", "users", "admins_page", order=10, permission=RIGHT)

    def tabs():
        found = [("comptes", "Comptes", url_for("admins_page")), ("roles", "Rôles", url_for("roles_page")), ("sessions", "Sessions ouvertes", url_for("sessions_page")),
                 ("acces", "Règles d'accès", url_for("access_page"))]
        return found if kit.role == "boxes" else [*found, ("annuaire", "Annuaire", url_for("login_directory_page")), ("jetons", "Jetons d'API", url_for("tokens_page"))]

    def render(template, tab, status=200, **ctx):
        view = kit.view.get()
        return kit.no_store(render_template(template, active="admins", tabs=tabs(), tab=tab, view=view, roles=view["roles"], **ctx), status)

    def manage(action, **payload):
        return kit.accounts("manage", action=action, **payload)

    # ------------------------------------------------------------------ comptes

    @app.get("/administrateurs")
    @kit.require(RIGHT)
    def admins_page():
        view = kit.view.get()
        opened = {}
        for s in kit.access.sessions(view["policy"], view):
            opened[s["user"]] = opened.get(s["user"], 0) + 1
        rows = [{"user": u, **a, "role_name": (view["roles"].get(a["role"]) or {}).get("name", "Rôle supprimé"), "sessions": opened.get(u, 0)}
                for u, a in sorted(view["accounts"].items(), key=lambda x: (not x[1]["enabled"], x[0]))]
        return render("administrateurs.html", "comptes", rows=rows)

    def edit_page(user=None, form=None, error=None, status=200, given=None):
        account = kit.view.get()["accounts"].get(user) if user else None
        if user and account is None:
            abort(404)
        values = form or account or {"name": "", "email": "", "role": "reader", "user": "", "enabled": True}
        return render("administrateur.html", "comptes", status, target=user, a=account, v=values, error=error, given=given, me=kit.actor())

    @app.get("/administrateurs/nouveau")
    @kit.require(RIGHT)
    def admin_new():
        return edit_page()

    @app.post("/administrateurs/nouveau")
    @kit.require(RIGHT)
    def admin_create():
        raw = {k: form_text(request.form, k) for k in ("user", "name", "email", "role")}
        result = manage("create", **raw)
        if not result.get("ok"):
            return edit_page(None, raw, result.get("error"), 422)
        return edit_page(result["user"], given={"password": result["password"], "new": True})

    @app.get("/administrateurs/compte/<user>")
    @kit.require(RIGHT)
    def admin_edit(user):
        return edit_page(user)

    @app.post("/administrateurs/compte/<user>")
    @kit.require(RIGHT)
    def admin_save(user):
        raw = {k: form_text(request.form, k) for k in ("name", "email", "role")}
        result = manage("update", user=user, **raw)
        if not result.get("ok"):
            current = kit.view.get()["accounts"].get(user)
            return edit_page(user, {**current, **raw} if current else None, result.get("error"), 422)
        kit.flash("success", f"Compte « {user} » enregistré.")
        return redirect(url_for("admin_edit", user=user))

    ACTIONS = {"activer": ("enable", "Compte réactivé."), "desactiver": ("disable", "Compte désactivé : ses sessions sont fermées."),
               "supprimer": ("delete", "Compte supprimé."), "reinitialiser": ("reset", ""), "exiger": ("require_change", "Ce compte devra choisir un nouveau mot de passe."),
               "double": ("totp_reset", "Double authentification retirée : le compte peut se reconnecter avec son seul mot de passe, puis la réactiver.")}

    @app.post("/administrateurs/compte/<user>/<action>")
    @kit.require(RIGHT)
    def admin_action(user, action):
        if action == "fermer":
            count = kit.access.close(user=user, keep=session["sid"] if user == kit.actor() else "")
            kit.audit("session.close", user=user, count=count)
            kit.flash("success", f"{count} session(s) de « {user} » fermée(s).")
            return redirect(url_for("admin_edit", user=user))
        if action not in ACTIONS:
            abort(404)
        if action == "supprimer" and not form_bool(request.form, "confirm"):
            return edit_page(user, error="Cochez la case de confirmation pour supprimer ce compte.", status=422)
        name, text = ACTIONS[action]
        result = manage(name, user=user)
        if not result.get("ok"):
            return edit_page(user, error=result.get("error"), status=422)
        if name in ("disable", "delete", "reset", "totp_reset"):
            kit.access.close(user=user, keep=session["sid"] if user == kit.actor() else "")
        if name == "reset":
            return edit_page(user, given={"password": result["password"], "new": False})
        kit.flash("success", text)
        return redirect(url_for("admins_page") if name == "delete" else url_for("admin_edit", user=user))

    # ------------------------------------------------------------------ rôles

    def roles_view(error=None, status=200, edit=None):
        view = kit.view.get()
        used = {}
        for a in view["accounts"].values():
            used[a["role"]] = used.get(a["role"], 0) + 1
        rights = [(k, v) for k, v in accounts.PERMISSIONS.items() if k not in accounts.ALWAYS]
        return render("administrateurs_roles.html", "roles", status, used=used, rights=rights, error=error, edit=edit)

    @app.get("/administrateurs/roles")
    @kit.require(RIGHT)
    def roles_page():
        wanted = request.args.get("role", "")
        role = kit.view.get()["roles"].get(wanted)
        edit = {"id": "" if role["builtin"] else wanted, "name": f"{role['name']} (copie)" if role["builtin"] else role["name"],
                "description": "" if role["builtin"] else role["description"], "permissions": role["permissions"]} if role else None
        return roles_view(edit=edit)

    @app.post("/administrateurs/roles")
    @kit.require(RIGHT)
    def role_save():
        raw = {"role": form_text(request.form, "role"), "name": form_text(request.form, "name"), "description": form_text(request.form, "description"),
               "permissions": request.form.getlist("permissions")}
        result = manage("role_save", **raw)
        if not result.get("ok"):
            return roles_view(result.get("error"), 422, {**raw, "id": raw["role"]})
        kit.flash("success", f"Rôle « {raw['name']} » enregistré : il s'applique aussitôt aux comptes connectés.")
        return redirect(url_for("roles_page"))

    @app.post("/administrateurs/roles/supprimer")
    @kit.require(RIGHT)
    def role_delete():
        result = manage("role_delete", role=request.form.get("role", ""))
        kit.flash("success" if result.get("ok") else "error", "Rôle supprimé." if result.get("ok") else result.get("error"))
        return redirect(url_for("roles_page"))

    # ------------------------------------------------------------------ sessions

    @app.get("/administrateurs/sessions")
    @kit.require(RIGHT)
    def sessions_page():
        view = kit.view.get()
        rows = kit.access.sessions(view["policy"], view)
        for row in rows:
            row.update(current=row["id"] == access.digest(session.get("sid", "")), browser=access.browser_name(row["agent"]))
        return render("administrateurs_sessions.html", "sessions", rows=rows)

    @app.post("/administrateurs/sessions")
    @kit.require(RIGHT)
    def sessions_close():
        view, ident = kit.view.get(), request.form.get("id", "")
        row = next((s for s in kit.access.sessions(view["policy"], view) if s["id"] == ident), None)
        if row is None:
            kit.flash("info", "Cette session était déjà fermée.")
        else:
            kit.access.close(ident=ident)
            kit.audit("session.close", user=row["user"], count=1)
            kit.flash("success", f"Session de « {row['user']} » fermée.")
        return redirect(url_for("sessions_page"))

    # ------------------------------------------------------------------ règles d'accès

    def policy_view(values=None, error=None, status=200):
        policy = values or kit.view.get()["policy"]
        without = [u for u, a in kit.view.get()["accounts"].items() if a["enabled"] and not a["totp"]]
        return render("administrateurs_acces.html", "acces", status, p=policy, error=error, without=without, my_ip=request.remote_addr)

    @app.get("/administrateurs/acces")
    @kit.require(RIGHT)
    def access_page():
        return policy_view()

    @app.post("/administrateurs/acces")
    @kit.require(RIGHT)
    def access_save():
        raw = {k: form_text(request.form, k) for k in accounts.POLICY_LIMITS}
        raw.update(require_totp=form_bool(request.form, "require_totp"), allowed_networks=form_lines(request.form, "allowed_networks"))
        result = manage("policy", policy=raw)
        if not result.get("ok"):
            return policy_view(raw, result.get("error"), 422)
        kit.flash("success", "Règles d'accès enregistrées.")
        return redirect(url_for("access_page"))

    if kit.role == "boxes":                     # ni annuaire LDAP, ni API de supervision sur ce nœud
        return

    # ------------------------------------------------------------------ connexion par annuaire

    def directory_view(error=None, status=200, form=None, tried=None):
        view = kit.view.get()
        access = form or {"enabled": False, "attribute": "sAMAccountName", "mapping": [], **view["directory"]}
        slots = (access["mapping"] + [{"group": "", "role": ""}] * 30)[:max(5, min(30, len(access["mapping"]) + 2))]
        return render("administrateurs_annuaire.html", "annuaire", status, d=access, slots=slots, error=error, tried=tried, live=manage("directory_state"))

    @app.get("/administrateurs/annuaire")
    @kit.require(RIGHT)
    def login_directory_page():
        return directory_view()

    @app.post("/administrateurs/annuaire")
    @kit.require(RIGHT)
    def login_directory_save():
        pairs = zip(request.form.getlist("group"), request.form.getlist("role"))
        raw = {"enabled": form_bool(request.form, "enabled"), "attribute": form_text(request.form, "attribute"),
               "mapping": [{"group": g.strip(), "role": r} for g, r in pairs if g.strip()][:30]}
        result = manage("directory", **raw)
        if not result.get("ok"):
            return directory_view(result.get("error"), 422, raw)
        kit.flash("success", "Connexion par annuaire enregistrée." if raw["enabled"] else "Connexion par annuaire désactivée.")
        return redirect(url_for("login_directory_page"))

    @app.post("/administrateurs/annuaire/essai")
    @kit.require(RIGHT)
    def login_directory_try():
        user = form_text(request.form, "user").lower()
        return directory_view(tried={"user": user, **manage("directory_lookup", user=user)})

    # ------------------------------------------------------------------ jetons d'API

    API_RIGHTS = ("dashboard.read", "system.read")

    def tokens_view(error=None, status=200, form=None, given=None):
        return render("administrateurs_jetons.html", "jetons", status, error=error, v=form or {"name": "", "days": "365", "permissions": ["dashboard.read", "system.read"]},
                      given=given, uses=kit.access.token_uses(), rights=[(k, accounts.PERMISSIONS[k]) for k in API_RIGHTS])

    @app.get("/administrateurs/jetons")
    @kit.require(RIGHT)
    def tokens_page():
        return tokens_view()

    @app.post("/administrateurs/jetons")
    @kit.require(RIGHT)
    def token_create():
        raw = {"name": form_text(request.form, "name"), "days": form_text(request.form, "days", "0"), "permissions": request.form.getlist("permissions")}
        result = manage("token_create", **raw)
        if not result.get("ok"):
            return tokens_view(result.get("error"), 422, raw)
        return tokens_view(given=result["token"])

    @app.post("/administrateurs/jetons/supprimer")
    @kit.require(RIGHT)
    def token_delete():
        result = manage("token_delete", id=request.form.get("id", ""))
        kit.flash("success" if result.get("ok") else "error", "Jeton révoqué : il ne fonctionne plus." if result.get("ok") else result.get("error"))
        return redirect(url_for("tokens_page"))
