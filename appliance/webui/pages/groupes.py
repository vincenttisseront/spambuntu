"""Groupes d'adresses et de domaines, utilisés par les règles ; groupes de l'annuaire LDAP en lecture seule."""
from __future__ import annotations

import re

from flask import abort, redirect, render_template, request, url_for

import listing
import ruleforms
import spambuntu_directory as directory
import spambuntu_lists as listcfg
import spambuntu_rules as rulescfg
from kit import config

SHOWN = 1000


def parse_members(text: str) -> list:
    """Liste collée : une valeur par ligne ou séparées par des virgules, points-virgules ou tabulations ; « Nom <adresse> » accepté."""
    out = []
    for part in re.split(r"[\n\r,;\t]+", text or ""):
        part = part.split("#", 1)[0].strip()
        inside = re.search(r"<\s*([^<>\s]+@[^<>\s]+)\s*>", part)
        out += [inside.group(1)] if inside else [w for w in part.strip("\"' ").split() if w]
    return out


def register(app, kit):
    kit.nav("Configuration", "groups", "Groupes", "users", "groups_page", order=30)

    def usage() -> dict:
        cfg = kit.working_config()
        return rulescfg.references([*cfg["rules"], *cfg["rules_out"]], "group")

    def submit(groups: list, success: str):
        """Dépose la section ; renvoie le message d'erreur, ou None."""
        try:
            kit.submit("groups", {"groups": groups}, success)
        except config.ConfigError as exc:
            return str(exc)
        return None

    @app.get("/groupes")
    @kit.require("config.read")
    def groups_page():
        known, used = ruleforms.mail_directory(kit), usage()
        descriptions = {g["id"]: g["description"] for g in kit.load("groups")["groups"]}
        rows = [{"id": i, **g, "description": descriptions.get(i, ""), "used": used.get(i, [])} for i, g in known["groups"].items()]
        rows.sort(key=lambda r: (r["source"] != "local", r["name"].lower()))
        return render_template("groupes.html", active="groups", rows=rows, missing={i: r for i, r in used.items() if i not in known["groups"]}, synced=known["synced_at"], users=len(known["users"]),
                               state=kit.state("groups"))

    def edit_page(group: dict, creating: bool, error: str | None = None, status: int = 200):
        return render_template("groupe_edit.html", active="groups", group=group, creating=creating, error=error, used=usage().get(group.get("id"), []), state=kit.state("groups")), status

    def from_form(ident: str, current: list) -> dict:
        members = parse_members(request.form.get("members"))
        added = parse_members(request.form.get("add"))
        return {"id": ident, "name": (request.form.get("name") or "").strip(), "description": (request.form.get("description") or "").strip(), "members": [*members, *added]}

    @app.get("/groupes/nouveau")
    @kit.require("config.write")
    def group_new():
        return edit_page({"id": "", "name": "", "description": "", "members": []}, True)

    @app.post("/groupes/nouveau")
    @kit.require("config.write")
    def group_create():
        groups = kit.load("groups")["groups"]
        group = from_form("", groups)
        group["id"] = listcfg.slug(group["name"], {*ruleforms.mail_directory(kit)["groups"], *(g["id"] for g in groups)}).replace("liste_", "groupe_")
        error = submit([*groups, group], f"Groupe « {group['name']} » créé : application en cours…")
        return edit_page(group, True, error, 422) if error else redirect(url_for("groups_page"))

    @app.get("/groupes/<ident>/modifier")
    @kit.require("config.read")
    def group_edit(ident):
        group = next((g for g in kit.load("groups")["groups"] if g["id"] == ident), None) or abort(404)
        return edit_page(group, False)

    @app.post("/groupes/<ident>/modifier")
    @kit.require("config.write")
    def group_update(ident):
        groups = kit.load("groups")["groups"]
        if not any(g["id"] == ident for g in groups):
            abort(404)
        group = from_form(ident, groups)
        error = submit([group if g["id"] == ident else g for g in groups], f"Groupe « {group['name']} » enregistré : application en cours…")
        return edit_page(group, False, error, 422) if error else redirect(url_for("groups_page"))

    @app.post("/groupes/<ident>/supprimer")
    @kit.require("config.write")
    def group_delete(ident):
        groups, used = kit.load("groups")["groups"], usage().get(ident)
        if used:
            kit.flash("error", f"Ce groupe est utilisé par {', '.join(used)} : modifiez d'abord ces règles.")
            return redirect(url_for("group_edit", ident=ident))
        if not any(g["id"] == ident for g in groups):
            abort(404)
        error = submit([g for g in groups if g["id"] != ident], "Groupe supprimé : application en cours…")
        if error:
            kit.flash("error", error)
        return redirect(url_for("groups_page"))

    @app.get("/groupes/annuaire")
    @kit.require("config.read")
    def group_ldap():
        """Membres d'un groupe de l'annuaire (lecture seule)."""
        known, ident, q = ruleforms.mail_directory(kit), request.args.get("id", ""), listing.text_arg(request.args, "q").lower()
        group = known["groups"].get(ident)
        if not group or group["source"] != "ldap":
            abort(404)
        members = [{"address": m, "name": known["users"].get(m, {}).get("name", "")} for m in group["members"]]
        found = [m for m in members if q in m["address"] or q in m["name"].lower()]
        return render_template("groupe_annuaire.html", active="groups", ident=ident, group=group, members=found[:SHOWN], found=len(found), q=q, used=usage().get(ident, []), synced=known["synced_at"])
