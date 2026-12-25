"""Supervision : état des services et de la machine, file d'attente de Postfix, journaux, historique, redémarrage.

Tout vient du programme root spambuntu-health, dont chaque sous-commande est autorisée séparément dans sudoers."""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

from flask import abort, redirect, render_template, request, send_file, url_for

import listing
from kit import form_bool

PROGRAM = "spambuntu-health"
DOWNLOAD_RE = re.compile(r"(diagnostic|sauvegarde)-[A-Za-z0-9._-]{1,120}\.(tar\.gz|sbk)")
UNIT_RE = re.compile(r"[A-Za-z0-9@_.-]{1,80}\.(service|timer|path)")
ACTIONS = {"retry": "Relancer", "hold": "Retenir", "release": "Relâcher", "delete": "Supprimer"}
CHARTS = (("cpu", "Processeur", "%", 100), ("mem", "Mémoire", "%", 100), ("disk", "Disque le plus rempli", "%", 100), ("load", "Charge", "", None),
          ("queue", "Messages en attente", "", None), ("messages", "Messages analysés", "", None), ("rejected", "Messages rejetés", "", None),
          ("malware", "Logiciels malveillants", "", None))


def series(history: dict, key: str, ceiling, width: int = 720, height: int = 120) -> dict:
    """Géométrie d'une courbe (SVG généré côté serveur). Un trou dans les mesures reste un trou dans la courbe."""
    points, start, span, step = history["points"], history["start"], max(1, history["end"] - history["start"]), history["step"]
    values = [p[key] for p in points if p[key] is not None]
    peak = max(values, default=0)
    top = ceiling or nice(peak)
    lines, current, last = [], [], None
    for p in points:
        if p[key] is None:
            continue
        x, y = round((p["t"] - start) / span * width, 1), round(height - min(p[key], top) / top * (height - 6), 1)
        if last is not None and p["t"] - last > 2 * step:
            lines.append(current)
            current = []
        current.append((x, y))
        last = p["t"]
    lines.append(current)
    paths = []
    for line in lines:
        if len(line) == 1:
            line = [line[0], (line[0][0] + 1.5, line[0][1])]
        if line:
            stroke = "M" + "L".join(f"{x} {y}" for x, y in line)
            paths.append({"line": stroke, "area": f"{stroke}L{line[-1][0]} {height}L{line[0][0]} {height}Z"})
    ticks = 6 if history["hours"] <= 24 else 7
    labels = [{"x": round(i / ticks * width, 1), "text": time.strftime("%H:%M" if history["hours"] <= 24 else "%d/%m", time.localtime(start + span * i / ticks)),
               "anchor": "start" if i == 0 else "end" if i == ticks else "middle"} for i in range(ticks + 1)]
    return {"paths": paths, "width": width, "height": height, "top": top, "peak": peak, "last": values[-1] if values else None,
            "average": sum(values) / len(values) if values else 0, "total": sum(values), "labels": labels}


def nice(value: float) -> float:
    """Haut d'échelle rond, au-dessus de la plus grande valeur."""
    for exponent in range(0, 9):
        for step in (1, 2, 5):
            if step * 10 ** exponent >= value:
                return step * 10 ** exponent
    return value


def fr(value, digits: int = 0) -> str:
    """Nombre à la française : espace des milliers, virgule décimale."""
    return f"{value:,.{digits}f}".replace(",", "\u202f").replace(".", ",")


def register(app, kit):
    kit.nav("Système", "health", "Supervision", "activity", "health_page", order=30, permission="system.read")
    app.template_filter("fr")(fr)

    def tabs():
        return [("etat", "État", url_for("health_page")), ("file", "File d'attente", url_for("queue_page")), ("mesures", "Historique", url_for("history_page")),
                ("journaux", "Journaux", url_for("logs_page")), ("machine", "Machine", url_for("machine_page"))]

    def render(template, tab, **ctx):
        return kit.no_store(render_template(template, active="health", tabs=tabs(), tab=tab, **ctx))

    @app.get("/supervision")
    @kit.require("system.read")
    def health_page():
        fresh = request.args.get("verifier") == "1"
        state = kit.tool(PROGRAM, ["status", *(["--fresh"] if fresh else [])])
        problems = kit.tool("spambuntu-alerts", ["state"])
        worst = "error" if not state.get("ok") else max((s["state"] for s in state["services"] + state["external"]), key=("ok", "off", "warn", "error").index, default="ok")
        return render("supervision.html", "etat", s=state, worst=worst, problems=problems.get("problems", []) if problems.get("ok") else [])

    # ------------------------------------------------------------------ file d'attente

    @app.get("/supervision/file")
    @kit.require("system.read")
    def queue_page():
        q = kit.tool(PROGRAM, ["queue"])
        f = {"domaine": listing.text_arg(request.args, "domaine"), "motif": listing.text_arg(request.args, "motif", 200), "q": listing.text_arg(request.args, "q"), "page": listing.page_arg(request.args)}
        needle = f["q"].lower()
        rows = [m for m in q.get("messages", []) if (not f["domaine"] or f["domaine"].lower() in m["domains"]) and (not f["motif"] or m["group"] == f["motif"])
                and (not needle or needle in " ".join([m["id"], m["sender"], *(r["address"] for r in m["recipients"])]).lower())]
        page_items, pager = listing.paginate(rows, f["page"])
        params = lambda **over: {k: v for k, v in {**f, **over}.items() if v not in ("", None) and (k, v) != ("page", 1)}  # noqa: E731
        return render("supervision_file.html", "file", q=q, rows=page_items, pager=pager, flt=f, params=params, now=time.time())

    @app.post("/supervision/file")
    @kit.require("system.write")
    def queue_action():
        action, domain = request.form.get("action", ""), request.form.get("domaine", "").strip().lower()
        back = {k: v for k, v in (("domaine", domain), ("motif", request.form.get("motif", ""))) if v}
        if action == "flush":
            result = kit.tool(PROGRAM, ["queue-flush"])
            if result.get("ok"):
                kit.audit("queue.flush")
        elif action in ACTIONS:
            whole = request.form.get("portee") == "domaine" and domain
            if action == "delete" and not form_bool(request.form, "confirm"):
                kit.flash("error", "Cochez la case de confirmation pour supprimer des messages : ils ne seront pas livrés et l'expéditeur n'est pas prévenu.")
                return redirect(url_for("queue_page", **back))
            target = {"domain": domain} if whole else {"ids": list(dict.fromkeys(request.form.getlist("queue_id")))[:1000]}
            result = kit.tool(PROGRAM, ["queue-act"], stdin=json.dumps({"action": action, **target}))
            if result.get("ok"):
                kit.audit(f"queue.{action}", count=result.get("count"), ids=result.get("ids", []), **({"domain": domain} if whole else {}))
        else:
            abort(404)
        kit.flash("success" if result.get("ok") else "error", result.get("message") or result.get("error") or "Échec")
        return redirect(url_for("queue_page", **({} if action in ("delete", "flush") else back)))

    # ------------------------------------------------------------------ services et journaux

    @app.post("/supervision/service")
    @kit.require("system.write")
    def service_restart():
        unit = request.form.get("unit", "")
        if not UNIT_RE.fullmatch(unit):
            abort(404)
        result = kit.tool(PROGRAM, ["restart", unit], timeout=120)
        kit.audit("service.restart", unit=unit, **({} if result.get("ok") else {"refused": str(result.get("error"))[:120]}))
        kit.flash("success" if result.get("ok") else "error", result.get("message") or result.get("error") or "Échec")
        return redirect(url_for("health_page"))

    @app.get("/supervision/journaux")
    @kit.require("system.read")
    def logs_page():
        unit, lines = request.args.get("service", "rspamd.service"), request.args.get("lignes", "200")
        if not UNIT_RE.fullmatch(unit):
            abort(404)
        lines = lines if lines in ("100", "200", "500", "1000") else "200"
        needle = listing.text_arg(request.args, "q")
        result = kit.tool(PROGRAM, ["logs", unit, "--lines", lines])
        found = [x for x in result.get("lines", []) if needle.lower() in x.lower()]
        return render("supervision_journaux.html", "journaux", result=result, lines=found, unit=unit, count=lines, q=needle,
                      units=[(s["unit"], s["label"]) for s in kit.tool(PROGRAM, ["status"]).get("services", [])])

    @app.get("/supervision/historique")
    @kit.require("system.read")
    def history_page():
        hours = 168 if request.args.get("periode") == "7j" else 24
        result = kit.tool(PROGRAM, ["history", "--hours", hours])
        charts = [{"key": key, "label": label, "unit": unit, **series(result, key, ceiling)} for key, label, unit, ceiling in CHARTS] if result.get("ok") and result["points"] else []
        return render("supervision_historique.html", "mesures", charts=charts, hours=hours, error=result.get("error"))

    # ------------------------------------------------------------------ machine

    @app.get("/supervision/machine")
    @kit.require("system.read")
    def machine_page():
        return render("supervision_machine.html", "machine", s=kit.tool(PROGRAM, ["status"]), error=None)

    @app.post("/supervision/machine/<action>")
    @kit.require("system.write")
    def machine_action(action):
        if action not in ("reboot", "poweroff"):
            abort(404)
        if not form_bool(request.form, "confirm"):
            kit.flash("error", "Cochez la case de confirmation : le courrier n'est plus reçu pendant ce temps.")
            return redirect(url_for("machine_page"))
        kit.audit(f"system.{action}")
        kit.flush_audit()                                          # écrit avant l'ordre : la machine peut s'arrêter avant la fin de la requête
        result = kit.tool(PROGRAM, [action])
        if not result.get("ok"):
            kit.flash("error", result.get("error"))
            return redirect(url_for("machine_page"))
        return render("supervision_arret.html", "machine", action=action)

    @app.post("/supervision/diagnostic")
    @kit.require("system.write")
    def diagnostic_create():
        result = kit.tool(PROGRAM, ["diagnostic"], timeout=120)
        if not result.get("ok"):
            kit.flash("error", result.get("error") or "Le diagnostic n'a pas pu être créé")
            return redirect(url_for("machine_page"))
        kit.audit("system.diagnostic", file=result["file"])
        return redirect(url_for("download_file", name=result["file"]))

    @app.get("/supervision/fichiers/<name>")
    @kit.require("system.write")
    def download_file(name):
        """Fichier déposé pour la console par un programme root (diagnostic, sauvegarde chiffrée), effacé au bout d'une heure."""
        path = Path(app.config.get("DOWNLOADS", "/var/lib/spambuntu/downloads")) / name
        if not DOWNLOAD_RE.fullmatch(name) or path.is_symlink() or not path.is_file():
            kit.flash("error", "Ce fichier n'est plus disponible : créez-le de nouveau.")
            return redirect(url_for("machine_page"))
        if name.startswith("sauvegarde-"):
            kit.audit("backup.download", file=name)
        response = send_file(path, as_attachment=True, download_name=name, mimetype="application/octet-stream")
        response.headers["Cache-Control"] = "no-store"
        return response
