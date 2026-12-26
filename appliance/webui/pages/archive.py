"""Archive du courrier. « Archivage » : réglages et état, sans donnée personnelle. « Archive » : recherche, lecture, export et gels, réservés au droit dédié.

Les critères et le motif voyagent dans le corps des requêtes, jamais dans l'adresse de la page (elle finirait dans l'historique du navigateur). Le programme root exige
le ticket du compte connecté et inscrit chaque consultation au journal d'audit avant de répondre."""
from __future__ import annotations

import json
import re
from pathlib import Path

from flask import abort, g, redirect, render_template, request, send_file, session, url_for

from kit import config, form_bool, form_lines, form_text

RIGHT = "archive.read"
PROGRAM = "spambuntu-archive"
VERIFY_UNIT = "spambuntu-archive-verify.service"
FILE_RE = re.compile(r"archive-\d{8}-\d{6}-[0-9a-f]{16}\.zip")
REF_RE = re.compile(r"\d{8}-\d{3,6}/[0-9a-f]{32}")
CRITERIA = ("address", "subject", "from", "to", "direction")
NUMBERS = ("days", "max_gb", "min_free_gb")


def register(app, kit):
    kit.nav("Courrier", "archive", "Archive", "archive", "archive_page", order=30, permission=RIGHT)
    kit.nav("Configuration", "archiving", "Archivage", "hard-drive", "archiving_page", order=60)

    # ------------------------------------------------------------------ réglages et état

    def settings(cfg, error=None, status=200):
        return kit.no_store(render_template("archivage.html", active="archiving", cfg=cfg, live=kit.tool(PROGRAM, ["status"], 60), state=kit.state("archive"), error=error,
                                            domains=[d["name"] for d in kit.mail_config()["domains"]]), status)

    @app.get("/archivage")
    @kit.require("config.read")
    def archiving_page():
        return settings(kit.load("archive"))

    @app.post("/archivage")
    @kit.require("config.write")
    def archiving_save():
        form = request.form
        raw = {**{k: form_bool(form, k) for k in ("enabled", "acknowledged", "inbound", "outbound", "quarantined")}, **{k: form_text(form, k) for k in (*NUMBERS, "tsa_url", "tsa_ca")},
               "only": form.getlist("only"), "exclude": form_lines(form, "exclude")}
        if set(raw["only"]) >= {d["name"] for d in kit.mail_config()["domains"]}:
            raw["only"] = []                                # tous cochés : les domaines ajoutés plus tard en font aussi partie
        try:
            kit.submit("archive", raw)
        except config.ConfigError as exc:
            return settings({**kit.load("archive"), **raw}, str(exc), 422)
        return redirect(url_for("archiving_page"))

    @app.post("/archivage/controle")
    @kit.require("config.write")
    def archiving_verify():
        ok, message = app.config["UNIT_STARTER"](VERIFY_UNIT)
        kit.audit("service.start", unit=VERIFY_UNIT)
        kit.flash("success" if ok else "error", "Contrôle complet lancé : chaque message est relu. Le résultat s'affichera ici." if ok else f"Contrôle impossible : {message}")
        return redirect(url_for("archiving_page"))

    # ------------------------------------------------------------------ consultation

    def ask(command: str, timeout: int = 120, **payload) -> dict:
        g.audited = True                                    # inscrit par le programme root
        return kit.tool(PROGRAM, [command], timeout, stdin=json.dumps({"ticket": kit.account()["ticket"], "ip": request.remote_addr or "", **payload}))

    def tabs():
        return [("recherche", "Rechercher", url_for("archive_page")), ("gels", "Gels juridiques", url_for("archive_holds"))]

    def render(template, tab, status=200, **ctx):
        return kit.no_store(render_template(template, active="archive", tabs=tabs(), tab=tab, reason=ctx.pop("reason", ""), **ctx), status)

    def criteria() -> dict:
        return {**{k: form_text(request.form, k)[:300] for k in CRITERIA}, "gaps": form_bool(request.form, "gaps")}

    def reason() -> str:
        return form_text(request.form, "reason")[:400]

    def search_view(result=None, asked=None, error=None, status=200):
        return render("archive_recherche.html", "recherche", status, result=result, c=asked or {}, error=error, reason=reason() if request.method == "POST" else "")

    @app.get("/archive")
    @kit.require(RIGHT)
    def archive_page():
        return search_view()

    @app.post("/archive")
    @kit.require(RIGHT)
    def archive_search():
        asked = criteria()
        result = ask("search", criteria=asked, reason=reason())
        if not result.get("ok"):
            return search_view(asked=asked, error=result.get("error") or "Recherche impossible", status=422)
        return search_view(result, asked)

    @app.post("/archive/message")
    @kit.require(RIGHT)
    def archive_message():
        ref = request.form.get("ref", "")
        if not REF_RE.fullmatch(ref):
            abort(404)
        segment, ident = ref.split("/")
        result = ask("read", segment=segment, id=ident, reason=reason())
        if not result.get("ok"):
            return search_view(asked=criteria(), error=result.get("error") or "Lecture impossible", status=422)
        return render("archive_message.html", "recherche", m=result["message"], preview=result["preview"], chain=result["chain"], anchor=result.get("anchor"), linked=result.get("linked", False) or not result.get("anchor"), ref=ref, reason=reason())

    @app.post("/archive/export")
    @kit.require(RIGHT)
    def archive_export():
        refs, everything = request.form.getlist("ref")[:1000], form_bool(request.form, "all")
        if not everything and (not refs or not all(REF_RE.fullmatch(r) for r in refs)):
            return search_view(asked=criteria(), error="Choisissez les messages à exporter", status=422)
        result = ask("export", 600, reason=reason(), **({"criteria": criteria()} if everything else {"items": refs}))
        if not result.get("ok"):
            return search_view(asked=criteria(), error=result.get("error") or "Export impossible", status=422)
        session["archive_file"] = result["file"]            # seul le navigateur qui l'a demandé peut le prendre
        return redirect(url_for("archive_file", name=result["file"]))

    @app.get("/archive/fichiers/<name>")
    @kit.require(RIGHT)
    def archive_file(name):
        path = Path(app.config.get("DOWNLOADS", "/var/lib/spambuntu/downloads")) / name
        if not FILE_RE.fullmatch(name) or name != session.get("archive_file") or path.is_symlink() or not path.is_file():
            kit.flash("error", "Cet export n'est plus disponible : recommencez.")
            return redirect(url_for("archive_page"))
        response = send_file(path, as_attachment=True, download_name=name, mimetype="application/zip")
        response.headers["Cache-Control"] = "no-store"
        return response

    # ------------------------------------------------------------------ gels

    def holds_view(typed=None, error=None, status=200):
        result = kit.tool(PROGRAM, ["holds"], stdin=json.dumps({"ticket": kit.account()["ticket"], "ip": request.remote_addr or ""}))
        return render("archive_gels.html", "gels", status, holds=result, typed=typed or {}, error=error or (None if result.get("ok") else result.get("error")))

    @app.get("/archive/gels")
    @kit.require(RIGHT)
    def archive_holds():
        return holds_view()

    @app.post("/archive/gels")
    @kit.require(RIGHT)
    def archive_hold():
        typed = {k: form_text(request.form, k)[:300] for k in ("name", "address", "from", "to", "reason")}
        result = ask("hold", **typed)
        if not result.get("ok"):
            return holds_view(typed, result.get("error") or "Gel impossible", 422)
        kit.flash("success", "Gel ouvert : les messages concernés, présents et à venir, ne s'effacent plus.")
        return redirect(url_for("archive_holds"))

    @app.post("/archive/gels/<ident>/lever")
    @kit.require(RIGHT)
    def archive_release(ident):
        if not re.fullmatch(r"[0-9a-f]{16}", ident):
            abort(404)
        if not form_bool(request.form, "confirm"):
            return holds_view(error="Cochez la case de confirmation : les messages dont la durée est écoulée seront effacés.", status=422)
        result = ask("release", id=ident, reason=reason())
        if not result.get("ok"):
            return holds_view(error=result.get("error") or "Échec", status=422)
        kit.flash("success", "Gel levé : la durée de conservation s'applique de nouveau.")
        return redirect(url_for("archive_holds"))
