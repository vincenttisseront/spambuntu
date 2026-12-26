"""Menaces : vue d'ensemble, campagnes, fiche d'un message, alertes après livraison, conservation."""
from __future__ import annotations

import re

from flask import Response, abort, redirect, render_template, request, url_for

import charts
import retraits
import spambuntu_ai_schema as schema
import spambuntu_mail as mailcfg
import spambuntu_quarantine as quarantine
import spambuntu_rules as rulescfg
import spambuntu_threatmodel as model
from kit import config, form_bool, form_text
from pages.tableau import PERIOD_OF, period

TOOL = "spambuntu-threats"
IDENT_RE = re.compile(r"[\w.@+\-=%$#/!*]{3,200}")
SEVERE_SERIES = (("phish", "Hameçonnage", "c-1"), ("impostor", "Usurpation et fraude", "c-2"), ("malware", "Logiciel malveillant", "c-3"))
MAX_BULK = 200


def block_entries(kit, entries: list) -> tuple:
    """Ajoute des adresses, domaines ou IP à la liste de blocage. Renvoie (nombre ajouté, erreur)."""
    current = kit.working_config()
    lists = current["lists"]
    fresh = [e.lower() for e in dict.fromkeys(entries) if e and e.lower() not in lists["block"]]
    if not fresh:
        return 0, ""
    own = {d["name"] for d in current["domains"]}
    if any(e in own or e.rpartition("@")[2] in own for e in fresh):
        return 0, "Un de vos propres domaines ne peut pas être bloqué : le message l'imite. Renforcez plutôt la politique DMARC."
    try:
        new = mailcfg.validate({**current, "lists": {**lists, "block": [*lists["block"], *fresh]}})
    except (mailcfg.MailError, rulescfg.RulesError) as exc:
        return 0, str(exc)
    return (len(fresh), "") if kit.submit_mail_config(new, "") else (0, "La liste de blocage n'a pas pu être appliquée")


def register(app, kit):
    kit.nav("Menaces", "threats", "Menaces", "shield-alert", "threats_page", order=10, permission="dashboard.read")

    def tabs(alerts=None):
        items = [("overview", "Vue d'ensemble", url_for("threats_page")), ("campaigns", "Campagnes", url_for("threat_campaigns")),
                 ("alerts", "Alertes après livraison" + (f" ({alerts})" if alerts else ""), url_for("threat_alerts")),
                 ("recalls", "Retraits", url_for("threat_recalls"))]
        if kit.can("config.read"):
            items.append(("settings", "Conservation", url_for("threat_settings")))
        return items

    def show(template, tab, status=200, **data):
        return kit.no_store(render_template(template, active="threats", tab=tab, tabs=tabs(data.get("open_alerts")), labels=model.LABELS, threats=model.THREATS, **data), status)

    @app.get("/menaces")
    @kit.require("dashboard.read")
    def threats_page():
        hours = period(request.args)
        data = kit.tool(TOOL, ["overview", "--hours", hours])
        if not data.get("ok"):
            return show("menaces.html", "overview", error=data.get("error") or "Vue indisponible", data=None, hours=hours, periods=PERIOD_OF)
        types = [
            {
                **t,
                "pct": round(t["stopped"] / t["seen"] * 100) if t["seen"] else None,
                "trend": charts.trend(t["seen"], t["previous"], data["since"] and data["since"] < data["timeline"][0]["start"] - hours * 1800),
            }
            for t in data["types"]
            if t["seen"] or t["key"] in model.SEVERE
        ]
        return show(
            "menaces.html",
            "overview",
            error=None,
            data=data,
            hours=hours,
            periods=PERIOD_OF,
            types=types,
            chart=charts.columns(data["timeline"], SEVERE_SERIES, data["step"]),
            open_alerts=data["alerts"],
            people=charts.bars(data["people"], "weight"),
            engines=charts.bars(data["engines"], "detections"),
            domains=charts.bars(data["domains"]),
            senders=charts.bars(data["senders"]),
            countries=charts.bars(data["countries"]),
        )

    # ------------------------------------------------------------------ campagnes

    @app.get("/menaces/campagnes")
    @kit.require("dashboard.read")
    def threat_campaigns():
        hours, kind = period(request.args) if "periode" in request.args else 168, request.args.get("type", "")
        kind = kind if kind in model.THREATS else ""
        data = kit.tool(TOOL, ["campaigns", "--hours", hours, *(["--threat", kind] if kind else [])])
        return show(
            "menaces_campagnes.html",
            "campaigns",
            error=None if data.get("ok") else data.get("error"),
            campaigns=data.get("campaigns", []),
            minimum=data.get("minimum", 3),
            hours=hours,
            periods=PERIOD_OF,
            kind=kind,
        )

    def load_campaign(cid):
        data = kit.tool(TOOL, ["campaign", cid])
        if not data.get("ok"):
            kit.flash("error", data.get("error") or "Campagne introuvable")
            return None
        return data["campaign"]

    @app.get("/menaces/campagnes/<int:cid>")
    @kit.require("dashboard.read")
    def threat_campaign(cid):
        c = load_campaign(cid)
        if c is None:
            return redirect(url_for("threat_campaigns"))
        points = c["timeline"]
        # Chronologie horaire, trous compris ; au-delà de deux jours, par jour.
        span = points[-1]["start"] - points[0]["start"] if points else 0
        step = 3600 if span <= 47 * 3600 else 86400
        slots: dict = {}
        for p in points:
            slots[p["start"] // step] = slots.get(p["start"] // step, 0) + p["n"]
        first, last = (min(slots), max(slots)) if slots else (0, 0)
        while last - first < 11:                              # une campagne d'une heure ne remplit pas toute la largeur
            first, last = first - 1, last + (last - first < 10)
        chart = charts.columns([{"start": s * step, "n": slots.get(s, 0)} for s in range(first, last + 1)], [("n", "Messages", "c-1")], step)
        blocked = set(kit.working_config()["lists"]["block"])
        return show("menaces_campagne.html", "campaigns", c=c, chart=chart, kinds=dict(KINDS), blocked=blocked)

    @app.post("/menaces/campagnes/<int:cid>/bloquer")
    @kit.require("config.write")
    def threat_campaign_block(cid):
        c = load_campaign(cid)
        if c is None:
            return redirect(url_for("threat_campaigns"))
        wanted = {(i["kind"], i["value"]) for i in c["indicators"] if i["kind"] in ("sender", "domain", "ip")}
        chosen = [v.partition(":")[2] for v in request.form.getlist("indicator") if tuple(v.partition(":")[::2]) in wanted][:MAX_BULK]
        if not chosen:
            kit.flash("error", "Sélectionnez au moins un expéditeur, un domaine ou une adresse IP")
        else:
            added, error = block_entries(kit, chosen)
            if error:
                kit.flash("error", f"Blocage refusé : {error}")
            else:
                kit.audit("threat.block", campaign=cid, entries=chosen[:20])
                kit.flash("success", f"{added} élément(s) ajouté(s) à la liste de blocage" if added else "Ces éléments étaient déjà bloqués")
        return redirect(url_for("threat_campaign", cid=cid))

    @app.post("/menaces/campagnes/<int:cid>/supprimer")
    @kit.require("quarantine.act")
    def threat_campaign_delete(cid):
        c = load_campaign(cid)
        if c is None:
            return redirect(url_for("threat_campaigns"))
        if request.form.get("confirm") != "on":
            kit.flash("error", "Cochez la case de confirmation avant de supprimer")
            return redirect(url_for("threat_campaign", cid=cid))
        ids, done, failed = [m["qid"] for m in c["messages"] if m["held"] and quarantine.QUEUE_ID_RE.fullmatch(m["qid"])][:MAX_BULK], 0, 0
        for i, qid in enumerate(ids):
            # Un seul exemplaire suffit à l'apprentissage : les autres sont ses variantes.
            result = kit.quarantine(["delete", qid, "--actor", kit.actor(), *(["--learn"] if i < 3 else [])])
            done, failed = done + bool(result.get("ok")), failed + (not result.get("ok"))
        kit.audit("threat.delete", campaign=cid, count=done)
        kit.flash(
            "error" if failed or not ids else "success",
            f"{done} message(s) supprimé(s) de la quarantaine" + (f", {failed} en échec" if failed else "")
            if ids
            else "Aucun message de cette campagne n'est encore en quarantaine",
        )
        return redirect(url_for("threat_campaign", cid=cid))

    @app.get("/menaces/campagnes/<int:cid>/indicateurs.<kind>")
    @kit.require("dashboard.read")
    def threat_export(cid, kind):
        if kind not in ("csv", "json", "stix"):
            abort(404)
        data = kit.tool(TOOL, ["export", cid, "--format", kind])
        if not data.get("ok"):
            kit.flash("error", data.get("error") or "Export impossible")
            return redirect(url_for("threat_campaigns"))
        return Response(data["content"], content_type=data["mime"], headers={"Content-Disposition": f'attachment; filename="{data["filename"]}"', "Cache-Control": "no-store"})

    # ------------------------------------------------------------------ fiche d'un message

    @app.get("/menaces/message")
    @kit.require("dashboard.read")
    def threat_message():
        ident = (request.args.get("ident") or "").strip()
        if not IDENT_RE.fullmatch(ident):
            abort(404)
        data = kit.tool(TOOL, ["message", ident])
        if not data.get("ok"):
            return show("menaces_message.html", "overview", 404, error=data.get("error") or "Message introuvable", ident=ident, d=None)
        ai, found = ai_reading(data), retraits.recalls(kit)
        return show(
            "menaces_message.html",
            "overview",
            error=None,
            ident=ident,
            d=data,
            m=data["message"],
            ai=ai,
            timeline=timeline(data),
            recalls=retraits.of_message(found, data["message"]["qid"], data["message"]["mid"]) if found["paired"] else None,
            info=schema,
            classes=rulescfg.CLASSES,
            categories=[(k, v[2]) for k, v in schema.CATEGORY_INFO.items()],
        )

    def message_action(command, success, *extra, timeout=150):
        ident = (request.form.get("ident") or "").strip()
        if not IDENT_RE.fullmatch(ident):
            abort(404)
        result = kit.tool(TOOL, [command, ident, "--actor", kit.actor(), *extra], timeout=timeout)
        kit.flash("success" if result.get("ok") else "error", success if result.get("ok") else result.get("error") or "Opération impossible")
        kit.audit("threat." + command, ident=ident, ok=bool(result.get("ok")))
        return redirect(url_for("threat_message", ident=ident) + "#ia")

    @app.post("/menaces/message/analyser")
    @kit.require("quarantine.read")
    def threat_analyze():
        return message_action("analyze", "Analyse terminée")

    @app.post("/menaces/message/note")
    @kit.require("quarantine.read")
    def threat_note():
        return message_action("note", "Note de synthèse rédigée")

    @app.post("/menaces/message/corriger")
    @kit.require("quarantine.act")
    def threat_correct():
        category = request.form.get("category", "")
        if category not in schema.CATEGORIES:
            abort(400)
        extra = ["--category", category, "--note", form_text(request.form, "note")[:160]]
        return message_action("correct", "Verdict corrigé", *extra, *(["--example"] if form_bool(request.form, "example") else []))

    # ------------------------------------------------------------------ alertes après livraison

    @app.get("/menaces/alertes")
    @kit.require("dashboard.read")
    def threat_alerts():
        state = "done" if request.args.get("etat") == "traitees" else "open"
        data, found = kit.tool(TOOL, ["alerts", "--state", state]), retraits.recalls(kit)
        alerts = [{**a, "recalls": retraits.of_message(found, a.get("qid", ""), a.get("mid", ""))} for a in data.get("alerts", [])]
        return show("menaces_alertes.html", "alerts", error=None if data.get("ok") else data.get("error"), alerts=alerts, state=state, paired=found["paired"])

    retraits.register(app, kit, show)

    @app.post("/menaces/alertes/<int:aid>")
    @kit.require("quarantine.act")
    def threat_ack(aid):
        result = kit.tool(TOOL, ["ack", aid, "--actor", kit.actor()])
        kit.flash("success" if result.get("ok") else "error", "Alerte marquée comme traitée" if result.get("ok") else result.get("error") or "Opération impossible")
        kit.audit("threat.ack", alert=aid)
        return redirect(url_for("threat_alerts"))

    # ------------------------------------------------------------------ conservation

    def settings_page(cfg, error=None, status=200):
        return show("menaces_reglages.html", "settings", status, cfg=cfg, state=kit.state("threats"), error=error)

    @app.get("/menaces/reglages")
    @kit.require("config.read")
    def threat_settings():
        return settings_page(kit.load("threats"))

    @app.post("/menaces/reglages")
    @kit.require("config.write")
    def threat_settings_save():
        raw = {k: request.form.get(k, "") for k in ("messages_days", "aggregates_days", "campaign_window_days", "campaign_min", "campaign_similarity")}
        raw["keep_subjects"] = form_bool(request.form, "keep_subjects")
        try:
            kit.submit("threats", raw)
        except config.ConfigError as exc:
            return settings_page({**kit.load("threats"), **raw}, str(exc), 422)
        return redirect(url_for("threat_settings"))


KINDS = (("sender", "Adresse d'expédition"), ("domain", "Domaine expéditeur"), ("ip", "Adresse IP"), ("link", "Domaine de lien"), ("url", "Lien"), ("file", "Pièce jointe (SHA-256)"))


EVENT_KINDS = {"verdict": "verdict", "click": "clic sur un lien", "clic": "clic sur un lien", "report": "rapport", "sender": "signal", "decision": "décision", "error": "échec", "message": "analyse",
               "rewrite": "message réécrit", "antivirus": "antivirus", "static": "lecture de la pièce", "detonation": "ouverture dans la machine isolée", "keep": "message gardé en quarantaine",
               "release": "message libéré", "late_verdict": "pièce jugée après la livraison", "released": "libéré", "deleted": "supprimé", "reclassified": "reclassé", "exported": "original téléchargé",
               "forwarded": "copie envoyée", "purged": "supprimé (conservation)"}
EVENT_VERDICTS = {"clean": "rien de suspect", "suspicious": "suspect", "malicious": "dangereux", "error": "erreur"}


def timeline(data: dict) -> list:
    """Parcours du message, du plus ancien au plus récent : réception, analyses, livraison, événements postérieurs, décision."""
    m = data["message"]
    labels = {"delivered": "livré", "tagged": "livré avec marquage", "quarantined": "mis en quarantaine", "rejected": "rejeté", "deferred": "différé"}
    out = [{"ts": m["ts"], "rank": 2, "title": "Décision", "text": f": {labels[m['category']]}, score {m['score']:.1f} sur {m['limit'] or 0:.0f}, analyse en {charts.delay(m['time_ms'])}"}]
    for e in data["events"]:
        threat = schema.CATEGORY_INFO[e["threat"]][2] if e["threat"] in schema.CATEGORY_INFO else e["threat"]
        verdict = EVENT_VERDICTS.get(e["verdict"], "")
        text = EVENT_KINDS.get(e["kind"], e["kind"]) + (f" : {verdict}" if verdict else "") + (f" ({threat})" if threat and e["kind"] != "sender" else "")
        out.append({"ts": e["t"], "rank": 1, "title": e["engine_name"], "text": text, "code": e["url"] or "", "late": e["late"],
                    "analysis": e["detail"].get("analysis") if e["engine"] == "sandbox" and isinstance(e["detail"].get("analysis"), int) else None})
    states = {"sent": "Remis", "bounced": "Refusé par le serveur", "deferred": "Reporté", "expired": "Abandonné"}
    for d in data["delivery"]:
        if d["status"]:
            out.append({"ts": d["ts"], "rank": 3, "title": states.get(d["status"], d["status"]), "text": (f"à {d['to']} " if d["to"] else "") + (d["detail"] or ""), "code": d["relay"]})
        elif d["component"] == "smtpd":
            out.append({"ts": d["ts"], "rank": 0, "title": "Reçu", "text": f"de {m['ip']}" if m["ip"] else ""})
    if m["outcome"] and m.get("outcome_at"):
        out.append(
            {
                "ts": m["outcome_at"],
                "rank": 4,
                "title": "Libéré de la quarantaine" if m["outcome"] == "released" else "Supprimé de la quarantaine",
                "text": f"par {m['outcome_by']}" if m["outcome_by"] else "",
            }
        )
    return sorted(out, key=lambda x: (int(x["ts"]) if x.get("late") or x["rank"] == 4 else int(m["ts"]) + (x["rank"] if x["ts"] - m["ts"] < 5 else int(x["ts"] - m["ts"])) - 5, x["rank"]))


def ai_reading(data: dict) -> dict | None:
    """Verdict de l'IA le plus récent : analyse demandée par l'administrateur, sinon celle de la réception."""
    demanded = next((n for n in data["notes"] if n["kind"] == "analysis"), None)
    if demanded:
        v = demanded["verdict"]
        cited = v.get("cited") or []
        return {
            **v,
            "model": demanded["model"],
            "at": demanded["t"],
            "by": demanded["actor"],
            "points": demanded["points"],
            "demanded": True,
            "injection": demanded.get("injection"),
            "evidence": [{"text": e, "cited": bool(cited[i]) if i < len(cited) else False} for i, e in enumerate(v["evidence"])],
            "readings": [(r["model"], r["category"], r["confidence"], r["ms"]) for r in demanded.get("readings", [])],
        }
    event = next((e for e in reversed(data["events"]) if e["engine"] == "ai" and e["kind"] == "verdict"), None)
    if event is None:
        return None
    d = event["detail"]
    readings = [m.groups() for m in re.finditer(r"([^;=]+)=(\w+):([\d.]+):(\d+)", str(d.get("readings", "")))]
    return {
        "category": event["threat"],
        "confidence": (event["score"] or 0) / 100,
        "intent": d.get("intent", "none"),
        "technique": d.get("technique", "none"),
        "brand": d.get("brand", ""),
        "language": d.get("language", ""),
        "summary": d.get("summary", ""),
        "model": d.get("model", ""),
        "at": event["t"],
        "points": d.get("points"),
        "mode": d.get("mode"),
        "cached": d.get("cached"),
        "trigger": d.get("trigger"),
        "injection": d.get("injection"),
        "evidence": data.get("evidence", []),
        "readings": [(m.strip(), c, float(p), int(ms)) for m, c, p, ms in readings],
        "demanded": False,
    }
