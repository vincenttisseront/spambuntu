"""Pages « Partage et listes » du nœud Boîtes : boîtes partagées, listes de diffusion, partages entre utilisateurs.

Deux moitiés, pour que ces pages puissent servir ailleurs que sur le nœud :
  LocalNode   les opérations : lire l'état, demander une modification. Ici, le programme root spambuntu-boxes-sharing, qui valide tout. Un autre
              transport (la liaison avec la passerelle) n'a que ces deux méthodes à fournir ;
  le reste    formulaires et affichage, qui ne connaissent que le dictionnaire rendu par read().
"""
from __future__ import annotations

import json

from flask import abort, redirect, render_template, request, url_for

import listing
import spambuntu_boxes as boxcfg
import spambuntu_boxes_sharing as sharing
from boites_identite import path_of
from formrows import lines, rows
from kit import form_bool, form_text

TOOL = "spambuntu-boxes-sharing"
ACCESS = (("write-send", "Lire, classer et envoyer"), ("write", "Lire et classer"), ("read-send", "Lire et envoyer"), ("read", "Lire seulement"))
SENDERS = (("members", "Ses membres"), ("domain", "Toute personne du domaine"), ("chosen", "Des personnes choisies"), ("all", "Tout le monde, internet compris"))
MAX_LINES = 5000


class LocalNode:
    def __init__(self, kit):
        self.kit = kit

    def read(self) -> dict:
        """{"settings", "rights", "boxes", "shares", "error"} : voir spambuntu_boxes_sharing.cmd_show()."""
        state = self.kit.tool(TOOL, ["show"], timeout=60)
        if not state.get("ok"):
            raise sharing.SharingError(str(state.get("error") or "Partage illisible"))
        return state

    def change(self, op: str, args: dict) -> str:
        """Une opération de sharing.OPERATIONS, ou « share.revoke ». Retourne le message de réussite, lève SharingError."""
        result = self.kit.tool(TOOL, ["change"], timeout=170, stdin=json.dumps({"op": op, "args": args}))
        if not result.get("ok"):
            raise sharing.SharingError(str(result.get("error") or "Modification refusée"))
        return str(result.get("message") or "Modification appliquée")


# --------------------------------------------------------------------------- formulaires

def marked(cfg: dict) -> dict:
    """Comptes en service, les boîtes partagées signalées (« shared »)."""
    try:
        return sharing.overlay(cfg, sharing.load(path_of))
    except boxcfg.BoxesError:
        return cfg


def in_use() -> bool:
    try:
        return sharing.active(sharing.load(path_of))
    except boxcfg.BoxesError:
        return True


def access_of(member: dict) -> str:
    return ("write" if member["write"] else "read") + ("-send" if member["send"] else "")


def parse_members(form) -> list:
    """Membres affichés (accès modifié ou « retirer »), puis ceux de la zone d'ajout."""
    known = dict(ACCESS)
    found = [(r["who"].lower(), r["access"]) for r in rows(form, "member", ("who", "access"), "who") if r["access"] != "remove"]
    added = [(who.lower(), form.get("add_access", "")) for _, who in lines(form, "add")]
    members: dict = {}
    for who, access in [*found, *added]:
        if access not in known:
            raise sharing.SharingError("Choisissez l'accès de chaque membre")
        members[who] = {"who": who, "write": access.startswith("write"), "send": access.endswith("-send")}
    return list(members.values())


def parse_box(form, address: str = "") -> dict:
    quota = (form.get("quota_mb") or "").strip()
    args = {"address": address or f"{form_text(form, 'local')}@{form_text(form, 'domain')}", "members": parse_members(form)}
    if "name" in form:
        args["name"] = form_text(form, "name")
    if quota:
        if not quota.isdigit() or len(quota) > 9:
            raise sharing.SharingError("Quota invalide : nombre entier de Mo attendu")
        args["quota_mb"] = int(quota)
    return args


def parse_list(form, address: str = "") -> dict:
    senders = form.get("senders", "")
    return {"address": address or f"{form_text(form, 'local')}@{form_text(form, 'domain')}", "name": form_text(form, "name"), "senders": senders,
            "members": [who for _, who in lines(form, "members")][:MAX_LINES + 1], "allowed": [who for _, who in lines(form, "allowed")][:MAX_LINES + 1] if senders == "chosen" else []}


# --------------------------------------------------------------------------- pages

def routes(bp, kit, node=None) -> None:
    node = node or LocalNode(kit)

    def show(template: str, tab: str, state: dict, status: int = 200, **values):
        return render_template(template, active="sharing", tab=tab, state=state, settings=state["settings"], access=ACCESS, senders=SENDERS, access_of=access_of, **values), status

    def change(op: str, args: dict, **about) -> None:
        message = node.change(op, args)
        kit.audit("boxes.sharing", action=op, **about)
        kit.flash("success", message)

    def attempt(op: str, args: dict, endpoint: str, **about):
        try:
            change(op, args, **about)
        except boxcfg.BoxesError as exc:
            kit.flash("error", str(exc))
        return redirect(url_for(endpoint))

    def one(state: dict, kind: str, address: str) -> dict:
        return next((i for i in state["settings"][kind] if i["address"] == address), None) or abort(404)

    def domains() -> list:
        from boites import working_config
        return working_config()["domains"]

    def changes(old: list, new: list) -> dict:
        """Pour le journal d'audit : qui entre, qui sort."""
        return {"added": sorted(set(new) - set(old))[:50], "removed": sorted(set(old) - set(new))[:50]}

    # ------------------------------------------------------------------ boîtes partagées

    @bp.get("/partage")
    @kit.require("config.read")
    def shared_page():
        state, q = node.read(), listing.text_arg(request.args, "q")
        found = sorted((b for b in state["settings"]["shared"] if q.lower() in f"{b['address']} {state['boxes'].get(b['address'], {}).get('name', '')}".lower()),
                       key=lambda b: b["address"].split("@")[::-1])
        items, pager = listing.paginate(found, listing.page_arg(request.args))
        return show("boites_partage.html", "shared", state, items=items, pager=pager, q=q)

    @bp.post("/partage/reglages")
    @kit.require("config.write")
    def sharing_settings():
        args = {name: form_bool(request.form, name) for name in ("enabled", "delegation")}
        return attempt("settings", args, "boites.shared_page", **args)

    def box_form(state: dict, box: dict, existing: bool, error=None, status=200, **values):
        info = state["boxes"].get(box["address"], {})
        typed = values.get("typed")                 # saisie refusée : rien n'est perdu
        chosen = {r["who"]: r["access"] for r in rows(typed, "member", ("who", "access"), "who")} if typed else {}
        return show("boites_partage_boite.html", "shared", state, status, chosen=chosen, box={**info, **box}, existing=existing, error=error, domains=domains(), max_quota=boxcfg.MAX_QUOTA_MB,
                    max_name=boxcfg.MAX_NAME, rights=state["rights"]["shared"].get(box["address"], {}), **values)

    @bp.get("/partage/boites/nouvelle")
    @kit.require("config.read")
    def shared_new():
        state = node.read()
        if not state["settings"]["enabled"]:
            kit.flash("error", "Activez d'abord le partage")
            return redirect(url_for("boites.shared_page"))
        return box_form(state, {"address": "", "name": "", "quota_mb": boxcfg.DEFAULT_QUOTA_MB, "members": []}, False, create="new")

    @bp.post("/partage/boites/nouvelle")
    @kit.require("config.write")
    def shared_create():
        from boites import hand_over, used_before
        form, create, reused = request.form, "convert" if request.form.get("create") == "convert" else "new", False
        try:
            args = parse_box(form, form_text(form, "existing") or "?" if create == "convert" else "")
            if create == "convert":
                args = {k: args[k] for k in ("address", "members")}
            else:
                sharing._shared({k: args[k] for k in ("address", "members")})       # avant de toucher à l'ancien courrier
                reused = used_before(args["address"].lower())
                if reused:
                    hand_over(kit, args["address"].lower(), form.get("holder"), "Cette adresse a déjà servi : dites à qui va son ancien courrier")
            change("shared.save", {**args, "create": create}, address=args["address"].lower(), **changes([], [m["who"] for m in args["members"]]))
        except boxcfg.BoxesError as exc:
            box = {"address": "", "name": form.get("name", ""), "quota_mb": form.get("quota_mb", ""), "members": []}
            return box_form(node.read(), box, False, str(exc), 422, create=create, typed=form, reused=reused)
        return redirect(url_for("boites.shared_page"))

    @bp.get("/partage/boites/<address>")
    @kit.require("config.read")
    def shared_edit(address):
        state = node.read()
        return box_form(state, one(state, "shared", address), True)

    @bp.post("/partage/boites/<address>")
    @kit.require("config.write")
    def shared_update(address):
        state = node.read()
        old = one(state, "shared", address)
        try:
            args = parse_box(request.form, address)
            change("shared.save", args, address=address, **changes([f"{m['who']} ({access_of(m)})" for m in old["members"]], [f"{m['who']} ({access_of(m)})" for m in args["members"]]))
        except boxcfg.BoxesError as exc:
            return box_form(state, old, True, str(exc), 422, typed=request.form)
        return redirect(url_for("boites.shared_edit", address=address))

    @bp.post("/partage/boites/<address>/retirer")
    @kit.require("config.write")
    def shared_remove(address):
        if not form_bool(request.form, "confirm"):
            kit.flash("error", "Cochez la case de confirmation")
            return redirect(url_for("boites.shared_edit", address=address))
        return attempt("shared.remove", {"address": address}, "boites.shared_page", address=address)

    # ------------------------------------------------------------------ listes de diffusion

    @bp.get("/partage/listes")
    @kit.require("config.read")
    def lists_page():
        state, q = node.read(), listing.text_arg(request.args, "q")
        found = sorted((i for i in state["settings"]["lists"] if q.lower() in f"{i['address']} {i['name']}".lower()), key=lambda i: i["address"].split("@")[::-1])
        items, pager = listing.paginate(found, listing.page_arg(request.args))
        return show("boites_listes.html", "lists", state, items=items, pager=pager, q=q)

    def list_form(state: dict, item: dict, existing: bool, error=None, status=200):
        return show("boites_liste.html", "lists", state, status, item=item, existing=existing, error=error, domains=domains(), max_name=boxcfg.MAX_NAME,
                    served=state["rights"]["lists"].get(item["address"]))

    @bp.get("/partage/listes/nouvelle")
    @kit.require("config.read")
    def list_new():
        if not domains():
            kit.flash("error", "Déclarez d'abord un domaine")
            return redirect(url_for("boites.domains_page"))
        return list_form(node.read(), {"address": "", "name": "", "members": [], "allowed": [], "senders": "members"}, False)

    @bp.post("/partage/listes/nouvelle")
    @kit.require("config.write")
    def list_create():
        args = parse_list(request.form)
        try:
            change("list.save", {**args, "create": True}, address=args["address"].lower(), senders=args["senders"], **changes([], args["members"]))
        except boxcfg.BoxesError as exc:
            return list_form(node.read(), {**args, "local": form_text(request.form, "local"), "domain": form_text(request.form, "domain")}, False, str(exc), 422)
        return redirect(url_for("boites.lists_page"))

    @bp.get("/partage/listes/<address>")
    @kit.require("config.read")
    def list_edit(address):
        state = node.read()
        return list_form(state, one(state, "lists", address), True)

    @bp.post("/partage/listes/<address>")
    @kit.require("config.write")
    def list_update(address):
        state, args = node.read(), parse_list(request.form, address)
        old = one(state, "lists", address)
        try:
            change("list.save", args, address=address, senders=args["senders"], **changes(old["members"], [w.lower() for w in args["members"]]))
        except boxcfg.BoxesError as exc:
            return list_form(state, args, True, str(exc), 422)
        return redirect(url_for("boites.list_edit", address=address))

    @bp.post("/partage/listes/<address>/supprimer")
    @kit.require("config.write")
    def list_remove(address):
        return attempt("list.remove", {"address": address}, "boites.lists_page", address=address)

    # ------------------------------------------------------------------ partages entre utilisateurs

    @bp.get("/partage/utilisateurs")
    @kit.require("config.read")
    def shares_page():
        state, q = node.read(), listing.text_arg(request.args, "q").lower()
        kinds = {"mail": "Dossiers de courrier", "Calendar": "Agenda", "Contacts": "Carnet", "delegates": "Envoi en son nom"}
        pairs: dict = {}
        for kind, items in state["shares"].items():
            for s in items:
                label = kinds.get(s["kind"], s["kind"]) + f" « {s['folder']} »" if kind == "dav" else kinds[kind]
                pairs.setdefault((s["owner"], s["user"]), []).append(label)
        found = [{"owner": o, "user": u, "what": what} for (o, u), what in sorted(pairs.items()) if q in o.lower() or q in u.lower()]
        items, pager = listing.paginate(found, listing.page_arg(request.args))
        return show("boites_partages.html", "shares", state, items=items, pager=pager, q=q, total=len(pairs))

    @bp.post("/partage/utilisateurs/retirer")
    @kit.require("config.write")
    def share_revoke():
        args = {name: form_text(request.form, name) for name in ("owner", "user")}
        return attempt("share.revoke", args, "boites.shares_page", **args)
