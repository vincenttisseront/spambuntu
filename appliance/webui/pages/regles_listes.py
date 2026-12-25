"""Listes de blocage et sûre, listes nommées : saisie rapide, entrées avec commentaire et expiration, recherche, CSV."""
from __future__ import annotations

import re
import time

from flask import Response, abort, redirect, render_template, request, url_for

import listing
import ruleforms
import spambuntu_lists as listcfg
import spambuntu_mail as mailcfg
import spambuntu_rulefields as rf
import spambuntu_rules as rulescfg

PER_PAGE = 100
MAX_UPLOAD = 2 * 1024 * 1024


def register(app, kit):
    working_config = kit.working_config

    def save(change, success: str) -> bool:
        """`change(listes) -> listes` puis dépôt de la demande. Une erreur s'affiche, rien n'est modifié."""
        base = working_config()
        try:
            new = mailcfg.validate({**base, "lists": rulescfg.validate_lists(change(base["lists"]))})
        except (rulescfg.RulesError, mailcfg.MailError) as exc:
            kit.flash("error", f"Listes refusées : {exc}")
            return False
        return kit.submit_mail_config(new, success)

    def usage(cfg: dict) -> dict:
        return rulescfg.references([*cfg["rules"], *cfg["rules_out"]], "list")

    @app.get("/regles/listes")
    @kit.require("config.read")
    def rules_lists():
        cfg = working_config()
        used = {**usage(cfg), "block": ["inbound_blocked"], "safe": ["inbound_safe"]}
        items = [{**x, "expired": sum(listcfg.expired(e) for e in x["entries"]), "used": used.get(x["id"], []), "kind_label": listcfg.KINDS.get(x["kind"], "Adresses, domaines, réseaux IP")}
                 for x in listcfg.catalogue(cfg["lists"])]
        return render_template("regles_listes.html", active="rules", tab="lists", tabs=ruleforms.tabs(url_for), lists=items, kinds=rf.LIST_KINDS, state=kit.mail_state(),
                               block_text="\n".join(cfg["lists"]["block"]), safe_text="\n".join(cfg["lists"]["safe"]), max_entries=listcfg.MAX_LIST)

    @app.post("/regles/listes")
    @kit.require("config.write")
    def rules_lists_save():
        """Saisie rapide des deux listes d'expéditeurs ; les commentaires et expirations des entrées gardées sont conservés."""
        values = {key: [e["value"] for e in listcfg.parse_lines(request.form.get(key))] for key in listcfg.BUILTIN}
        save(lambda lists: {**lists, **values}, "Listes enregistrées : application en cours…")
        return redirect(url_for("rules_lists"))

    @app.post("/regles/listes/nouvelle")
    @kit.require("config.write")
    def rules_list_create():
        name, kind = (request.form.get("name") or "").strip(), request.form.get("kind") or ""
        taken = {x["id"] for x in listcfg.catalogue(working_config()["lists"])}
        ident = listcfg.slug(name, taken)
        created = save(lambda lists: {**lists, "named": [*lists.get("named", []), {"id": ident, "name": name, "kind": kind, "entries": []}]}, f"Liste « {name} » créée : ajoutez ses entrées.")
        return redirect(url_for("rules_list", ident=ident) if created else url_for("rules_lists"))

    def item_or_404(ident: str) -> tuple:
        cfg = working_config()
        try:
            return cfg, listcfg.find(cfg["lists"], ident)
        except rulescfg.RulesError:
            abort(404)

    @app.get("/regles/listes/<ident>")
    @kit.require("config.read")
    def rules_list(ident):
        cfg, item = item_or_404(ident)
        q, only = listing.text_arg(request.args, "q"), request.args.get("etat") == "expirees"
        wanted = rf.fold(q)
        found = [{**e, "expired": listcfg.expired(e)} for e in item["entries"] if (not wanted or wanted in rf.fold(e["value"] + " " + e["comment"])) and (not only or listcfg.expired(e))]
        pages = max(1, (len(found) + PER_PAGE - 1) // PER_PAGE)
        page = min(listing.page_arg(request.args), pages)
        return render_template("regles_liste.html", active="rules", tab="lists", tabs=ruleforms.tabs(url_for), item=item, q=q, only=only, found=len(found), page=page, pages=pages,
                               entries=found[(page - 1) * PER_PAGE: page * PER_PAGE], used=usage(cfg).get(ident, []) if not item["builtin"] else [f"inbound_{'blocked' if ident == 'block' else 'safe'}"],
                               kind_label=listcfg.KINDS.get(item["kind"], "Adresses, domaines et réseaux IP"), state=kit.mail_state(), today=time.strftime("%Y-%m-%d"),
                               max_entries=listcfg.MAX_LIST if item["builtin"] else listcfg.MAX_ENTRIES)

    def merged(old: list, new: list) -> list:
        """Ajoute des entrées ; une valeur déjà présente prend le nouveau commentaire et la nouvelle date s'ils sont donnés."""
        out = {e["value"]: dict(e) for e in old}
        for e in new:
            key = next((k for k in (e["value"], e["value"].lower()) if k in out), e["value"])
            kept = out.get(key, {"value": e["value"], "comment": "", "expires": ""})
            out[key] = {"value": kept["value"], "comment": e["comment"] or kept["comment"], "expires": e["expires"] or kept["expires"]}
        return list(out.values())

    @app.post("/regles/listes/<ident>/ajouter")
    @kit.require("config.write")
    def rules_list_add(ident):
        _, item = item_or_404(ident)
        new = listcfg.parse_lines(request.form.get("entries"))
        for e in new:
            e.update(comment=e["comment"] or (request.form.get("comment") or "").strip(), expires=(request.form.get("expires") or "").strip())
        if not new:
            kit.flash("error", "Saisissez au moins une entrée")
        else:
            save(lambda lists: listcfg.replace(lists, ident, merged(item["entries"], new)), f"{len(new)} entrée(s) enregistrée(s) : application en cours…")
        return redirect(url_for("rules_list", ident=ident))

    @app.post("/regles/listes/<ident>/modifier")
    @kit.require("config.write")
    def rules_list_edit(ident):
        """Commentaires, dates et suppressions des entrées affichées sur la page."""
        _, item = item_or_404(ident)
        changes = {}
        for n in range(PER_PAGE):
            value = request.form.get(f"value_{n}")
            if value is not None:
                changes[value] = None if request.form.get(f"del_{n}") else {"value": value, "comment": (request.form.get(f"comment_{n}") or "").strip(), "expires": (request.form.get(f"expires_{n}") or "").strip()}
        entries = [changes.get(e["value"], e) for e in item["entries"]]
        removed = sum(1 for v in changes.values() if v is None)
        save(lambda lists: listcfg.replace(lists, ident, [e for e in entries if e]), (f"{removed} entrée(s) retirée(s) : " if removed else "Entrées enregistrées : ") + "application en cours…")
        return redirect(url_for("rules_list", ident=ident, q=request.args.get("q") or None, page=request.args.get("page") or None))

    @app.post("/regles/listes/<ident>/purger")
    @kit.require("config.write")
    def rules_list_purge(ident):
        _, item = item_or_404(ident)
        kept = [e for e in item["entries"] if not listcfg.expired(e)]
        save(lambda lists: listcfg.replace(lists, ident, kept), f"{len(item['entries']) - len(kept)} entrée(s) expirée(s) retirée(s) : application en cours…")
        return redirect(url_for("rules_list", ident=ident))

    @app.post("/regles/listes/<ident>/importer")
    @kit.require("config.write")
    def rules_list_import(ident):
        _, item = item_or_404(ident)
        data = request.files["file"].read(MAX_UPLOAD + 1) if "file" in request.files else b""
        try:
            if not data or len(data) > MAX_UPLOAD:
                raise rulescfg.RulesError("choisissez un fichier CSV de 2 Mo au plus")
            new = listcfg.from_csv(data)
            if not new:
                raise rulescfg.RulesError("ce fichier ne contient aucune entrée")
        except rulescfg.RulesError as exc:
            kit.flash("error", f"Import refusé : {exc}")
            return redirect(url_for("rules_list", ident=ident))
        entries = new if request.form.get("mode") == "replace" else merged(item["entries"], new)
        save(lambda lists: listcfg.replace(lists, ident, entries), f"{len(new)} entrée(s) importée(s) : application en cours…")
        return redirect(url_for("rules_list", ident=ident))

    @app.get("/regles/listes/<ident>/export.csv")
    @kit.require("config.read")
    def rules_list_export(ident):
        _, item = item_or_404(ident)
        name = re.sub(r"[^a-z0-9_]+", "_", ident)
        return Response(listcfg.to_csv(item["entries"]), mimetype="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="spambuntu-liste-{name}.csv"', "Cache-Control": "no-store"})

    @app.post("/regles/listes/<ident>/supprimer")
    @kit.require("config.write")
    def rules_list_delete(ident):
        cfg, item = item_or_404(ident)
        used = usage(cfg).get(ident)
        if item["builtin"] or used:
            kit.flash("error", f"Cette liste est utilisée par {', '.join(used)} : modifiez d'abord ces règles." if used else "Cette liste est fournie avec l'appliance : videz-la plutôt que de la supprimer.")
            return redirect(url_for("rules_list", ident=ident))
        save(lambda lists: {**lists, "named": [n for n in lists.get("named", []) if n["id"] != ident]}, f"Liste « {item['name']} » supprimée : application en cours…")
        return redirect(url_for("rules_lists"))
