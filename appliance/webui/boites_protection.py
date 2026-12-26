"""Nœud Boîtes, page « Protection » : courrier interne filtré par la passerelle, messages retirés après livraison, comptes surveillés. Les réglages sont écrits et appliqués par le programme root
spambuntu-boxes-flow, qui les revalide et les inscrit au journal d'audit ; la console ne lit que des états sans contenu de message."""
from __future__ import annotations

import datetime
import json
import re
import time
from pathlib import Path

from flask import current_app, g, redirect, render_template, request, url_for

import spambuntu_boxes_flow as flow
import spambuntu_update as upd

STALE = 10 * 60                                 # l'état est réécrit chaque minute


def settings() -> tuple:
    """(réglages, erreur) : un fichier illisible s'affiche comme tel, jamais comme « tout désactivé »."""
    try:
        return flow.load(Path(current_app.config["COURRIER_CONF"])), ""
    except flow.FlowError as exc:
        return flow.validate({}), str(exc)


def state(name: str) -> dict:
    data = upd.read_json(Path(current_app.config["BOXES_STATE"]) / name, {})
    return data if isinstance(data, dict) else {}


def internal_state(cfg: dict, domains: list) -> dict:
    """État du filtrage interne, calculé avec les mêmes règles que le programme root ; l'attente vient de son dernier passage."""
    decided, missing = flow.decide(domains, cfg, state("link-status.json"))
    last = state(flow.STATUS_NAME)
    fresh = time.time() - last.get("at", 0) < STALE
    return {"state": decided, "label": flow.STATES[decided], "missing": missing, "waiting": last.get("waiting", 0) if fresh and decided == "active" else 0,
            "oldest": last.get("oldest", 0), "late": bool(last.get("late")) and fresh and decided == "active"}


def warnings(cfg: dict, domains: list) -> list:
    """Ce que le tableau de bord doit montrer sans attendre : [(gravité, texte)]."""
    out, inside = [], internal_state(cfg, domains)
    if inside["late"]:
        out.append(("error", f"{inside['waiting']} message(s) entre boîtes attendent la passerelle. Rien n'est perdu : ils partiront dès son retour."))
    elif cfg["internal"] and inside["state"] != "active":
        out.append(("warning", "Le courrier interne n'est pas filtré. " + inside["label"] + "."))
    guard = state("guard-status.json")
    if guard.get("held"):
        out.append(("error", f"Envois mis en attente pour {guard['held']} compte(s) : relâchez-les ou supprimez-les."))
    if guard.get("open"):
        out.append(("error" if guard.get("held") else "warning", f"{guard['open']} alerte(s) sur des comptes peut-être compromis."))
    return out


def number(value: str) -> int:
    """Nombre saisi ; une saisie invalide devient -1, que le programme root refuse avec son explication."""
    value = (value or "").strip()
    return int(value) if re.fullmatch(r"[0-9]{1,9}", value) else -1


def register(app, kit) -> None:
    app.config.setdefault("COURRIER_CONF", str(flow.CONF_PATH))
    kit.nav("Protection", "protection", "Protection", "shield-check", "boites.protection_page", order=10)


TABS = (("internal", "Courrier interne", "boites.protection_page"), ("guard", "Comptes surveillés", "boites.guard_page"), ("recalls", "Messages retirés", "boites.recalls_page"))


def routes(bp, kit, working_config) -> None:
    def show(template: str, tab: str, **data):
        return render_template(template, active="protection", tab=tab, tabs=[(key, label, url_for(endpoint)) for key, label, endpoint in TABS], **data)

    def run(program: str, command: str, payload: dict, back: str):
        g.audited = True                        # inscrit par le programme root, réussite comprise ; un refus est signalé ici
        result = kit.tool(program, [command], 240, stdin=json.dumps({**payload, "actor": kit.actor(), "ip": request.remote_addr or ""}))
        if not result.get("ok"):
            kit.audit("console.action", action=f"{program} {command}", refused=str(result.get("error") or "échec")[:200])
        kit.flash("success" if result.get("ok") else "error", str(result.get("message") or result.get("error") or "Échec"))
        return redirect(url_for(back))

    @bp.get("/protection")
    @kit.require("config.read")
    def protection_page():
        cfg, error = settings()
        boxes = working_config()
        return show("boites_protection.html", "internal", cfg=cfg, error=error, inside=internal_state(cfg, boxes["domains"]),
                               choices=[(a, a) for a in sorted(a["address"] for a in boxes["accounts"] if a["enabled"])])

    @bp.post("/protection")
    @kit.require("config.write")
    def protection_save():
        return run("spambuntu-boxes-flow", "set", {"internal": request.form.get("internal") == "on", "notify": (request.form.get("notify") or "").strip()[:320]},
                   "boites.protection_page")

    # ------------------------------------------------------------------ messages retirés

    @bp.get("/protection/retraits")
    @kit.require("config.read")
    def recalls_page():
        cfg, error = settings()
        data = kit.tool("spambuntu-boxes-recall", ["list"])
        return show("boites_retraits.html", "recalls", cfg=cfg, error=error or (None if data.get("ok") else data.get("error")), recalls=data.get("recalls", []),
                    linked=bool(state("link-status.json").get("gateway")))

    @bp.post("/protection/retraits/reglages")
    @kit.require("config.write")
    def recalls_save():
        return run("spambuntu-boxes-flow", "set", {"recall": request.form.get("recall") == "on"}, "boites.recalls_page")

    @bp.post("/protection/retraits/remettre")
    @kit.require("config.write")
    def recalls_restore():
        if request.form.get("confirm") != "on":
            kit.flash("error", "Cochez la case de confirmation pour remettre le message")
            return redirect(url_for("boites.recalls_page"))
        return run("spambuntu-boxes-recall", "restore", {"id": (request.form.get("id") or "")[:40]}, "boites.recalls_page")

    # ------------------------------------------------------------------ comptes surveillés

    @bp.get("/protection/comptes")
    @kit.require("config.read")
    def guard_page():
        cfg, error = settings()
        data = kit.tool("spambuntu-boxes-guard", ["list"]) if cfg["guard"]["enabled"] or state("guard-status.json").get("held") else {"ok": True}
        accounts = sorted(a["address"] for a in working_config()["accounts"])
        allow = [{**a, "over": bool(a["until"]) and a["until"] < time.time()} for a in cfg["guard"]["allow"]]
        return show("boites_surveillance.html", "guard", cfg=cfg["guard"], error=error or (None if data.get("ok") else data.get("error")), data=data, allow=allow, known=set(accounts),
                    choices=[(a, a) for a in accounts])

    @bp.post("/protection/comptes")
    @kit.require("config.write")
    def guard_save():
        form = request.form
        return run("spambuntu-boxes-flow", "set", {"guard": {"enabled": form.get("enabled") == "on", "hold": form.get("hold") == "on", "recipients_hour": number(form.get("recipients_hour")),
                                                             "rejects_hour": number(form.get("rejects_hour"))}}, "boites.guard_page")

    @bp.post("/protection/comptes/autoriser")
    @kit.require("config.write")
    def guard_allow():
        """Envoi en nombre annoncé : le compte, jusqu'à un jour compris, et un plafond."""
        cfg, error = settings()
        form, until = request.form, 0
        if (form.get("until") or "").strip():
            try:
                until = int((datetime.datetime.strptime(form["until"].strip(), "%Y-%m-%d") + datetime.timedelta(days=1)).timestamp())
            except (ValueError, OverflowError, OSError):
                error = error or "Date invalide"
        if error:
            kit.flash("error", error)
            return redirect(url_for("boites.guard_page"))
        account = (form.get("account") or "").strip()[:320]
        item = {"account": account, "until": until, "limit": number(form.get("limit") or "0"), "note": (form.get("note") or "").strip()[:200]}
        return run("spambuntu-boxes-flow", "set", {"guard": {"allow": [*(a for a in cfg["guard"]["allow"] if a["account"] != account), item]}}, "boites.guard_page")

    @bp.post("/protection/comptes/retirer")
    @kit.require("config.write")
    def guard_disallow():
        cfg, error = settings()
        if error:
            kit.flash("error", error)
            return redirect(url_for("boites.guard_page"))
        return run("spambuntu-boxes-flow", "set", {"guard": {"allow": [a for a in cfg["guard"]["allow"] if a["account"] != request.form.get("account")]}}, "boites.guard_page")

    @bp.post("/protection/comptes/decider")
    @kit.require("config.write")
    def guard_decide():
        action, ident = request.form.get("action"), request.form.get("id") or ""
        if action not in ("ack", "hold", "release", "delete"):
            kit.flash("error", "Action inconnue")
            return redirect(url_for("boites.guard_page"))
        if action == "delete" and request.form.get("confirm") != "on":
            kit.flash("error", "Cochez la case de confirmation : ces messages seront perdus")
            return redirect(url_for("boites.guard_page"))
        return run("spambuntu-boxes-guard", "decide", {"action": action, "id": number(ident), "account": (request.form.get("account") or "")[:320]}, "boites.guard_page")
