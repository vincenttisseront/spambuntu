"""Bannières d'avertissement, préfixe d'objet, mention légale : réglages et aperçu réel (celui que rend le service des liens)."""
from __future__ import annotations

import copy
import re
import sys
import unicodedata
from pathlib import Path

from flask import redirect, render_template, request, url_for

sys.path.append(str(Path(__file__).resolve().parents[2] / "links"))
import spambuntu_banners as bn  # noqa: E402
from kit import config, form_bool, form_lines, form_text  # noqa: E402

PREVIEW_PATH = "/bannieres/apercu"
# L'aperçu est un vrai courriel : styles en ligne permis, mais ni script, ni image, ni connexion ; affiché dans un cadre isolé (sandbox).
PREVIEW_CSP = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'self'; form-action 'none'; base-uri 'none'"
SAMPLE = {"from": "comptabilite@fournisseur-exemple.com", "rcpts": ["vous@exemple.fr"], "symbols": [], "mid": "apercu"}
SAMPLE_HTML = ("<p>Bonjour,</p><p>Vous trouverez ci-joint la facture du mois de décembre. Merci de procéder au règlement avant la fin de la semaine.</p>"
               "<p>Cordialement,<br>Service comptabilité</p>")
SAMPLE_TEXT = "Bonjour,\n\nVous trouverez ci-joint la facture du mois de décembre.\nMerci de procéder au règlement avant la fin de la semaine.\n\nCordialement,\nService comptabilité\n"
COLORS = (("fill", "Fond"), ("border", "Filet"), ("ink", "Texte"))


def slug(title: str, taken) -> str:
    """Identifiant d'une nouvelle bannière, d'après son titre."""
    base = re.sub(r"[^a-z0-9]+", "_", unicodedata.normalize("NFKD", title).encode("ascii", "ignore").decode().lower()).strip("_")[:24]
    base = base if base[:1].isalpha() else f"banniere_{base}".rstrip("_")
    ident, n = base if len(base) > 1 else "banniere", 2
    while ident in taken:
        ident, n = f"{base}_{n}", n + 1
    return ident


def banner_from(form, ident: str) -> dict:
    trigger = form.get("trigger", "")
    values = [v.upper() for v in form_lines(form, "values")] if trigger == "symbols" else form_lines(form, "values")
    return {"id": ident, "enabled": form_bool(form, "enabled"), "trigger": trigger, "values": values, **{k: form.get(k, "") for k, _ in COLORS},
            **{f"{part}_{lang}": form_text(form, f"{part}_{lang}") for part in ("title", "text") for lang in ("fr", "en")}}


def register(app, kit):
    kit.nav("Protection", "bannieres", "Bannières", "mail-warning", "banners_page", order=45)

    @app.after_request
    def preview_headers(response):
        """La politique de la console interdit les styles en ligne et l'affichage dans un cadre : l'aperçu a la sienne, plus stricte ailleurs."""
        if request.path == PREVIEW_PATH and request.endpoint == "banners_preview" and response.status_code == 200:
            response.headers["Content-Security-Policy"] = PREVIEW_CSP
            response.headers["X-Frame-Options"] = "SAMEORIGIN"
            response.headers["Cache-Control"] = "no-store"
        return response
    hooks = app.after_request_funcs[None]                                    # Flask les exécute de la dernière à la première : celle-ci doit parler en dernier
    hooks.insert(0, hooks.pop())

    def tabs() -> list:
        return [("bannieres", "Bannières", url_for("banners_page")), ("objet", "Objet et exclusions", url_for("banners_options")), ("mentions", "Mention légale", url_for("banners_disclaimers"))]

    def portal_ready() -> bool:
        sections = {"portal": kit.load("portal")} if "portal" in config.sections() else {}
        return bool(config.get("links").effective_portal(kit.load("links"), sections))

    def page(template: str, tab: str, status: int = 200, **ctx):
        return render_template(template, active="bannieres", tabs=tabs(), tab=tab, state=kit.state("banners"), triggers=bn.TRIGGERS, **ctx), status

    def submit(raw: dict, message: str = "Réglages enregistrés : application en cours…") -> None:
        kit.submit("banners", raw, message)

    # ------------------------------------------------------------------ liste

    def list_page(cfg, error=None, status=200):
        return page("bannieres.html", "bannieres", status, cfg=cfg, error=error, portal_ready=portal_ready(), links_mode=kit.load("links")["mode"])

    @app.get("/bannieres")
    @kit.require("config.read")
    def banners_page():
        return list_page(kit.load("banners"))

    @app.post("/bannieres")
    @kit.require("config.write")
    def banners_save():
        raw = {**kit.load("banners"), "enabled": form_bool(request.form, "enabled"), "language": request.form.get("language", "fr"),
               "report_button": form_bool(request.form, "report_button"), "learning_days": request.form.get("learning_days", "")}
        try:
            if raw["report_button"] and not portal_ready():
                raise config.ConfigError("Bouton « Signaler » : réglez d'abord l'adresse du portail (page Liens)")
            submit(raw)
        except config.ConfigError as exc:
            return list_page(raw, str(exc), 422)
        return redirect(url_for("banners_page"))

    @app.post("/bannieres/<ident>/<action>")
    @kit.require("config.write")
    def banner_action(ident, action):
        cfg = copy.deepcopy(kit.load("banners"))
        items = cfg["banners"]
        at = next((i for i, b in enumerate(items) if b["id"] == ident), None)
        if at is None or action not in ("activer", "monter", "descendre", "supprimer"):
            kit.flash("error", "Cette bannière n'existe plus.")
            return redirect(url_for("banners_page"))
        if action == "activer":
            items[at]["enabled"] = not items[at]["enabled"]
        elif action == "supprimer":
            items.pop(at)
        else:
            to = min(max(at + (-1 if action == "monter" else 1), 0), len(items) - 1)
            items.insert(to, items.pop(at))
        try:
            submit(cfg, {"activer": "Bannière mise à jour : application en cours…", "supprimer": "Bannière supprimée : application en cours…"}.get(action, "Priorité modifiée : application en cours…"))
        except config.ConfigError as exc:
            kit.flash("error", str(exc))
        return redirect(url_for("banners_page"))

    # ------------------------------------------------------------------ une bannière

    def edit_page(banner: dict, new: bool, error=None, status=200):
        cfg = kit.load("banners")
        return page("banniere_edit.html", "bannieres", status, b=banner, new=new, error=error, cfg=cfg, colors=COLORS, levels=bn.LEVELS,
                    choices=[(key, label) for key, (label, _) in bn.TRIGGERS.items()])

    @app.get("/bannieres/nouvelle")
    @kit.require("config.write")
    def banner_new():
        fill, border, ink = bn.LEVELS["warning"]
        return edit_page({"id": "", "enabled": True, "trigger": "senders", "values": [], "fill": fill, "border": border, "ink": ink, "title_fr": "", "text_fr": "", "title_en": "", "text_en": ""}, True)

    @app.get("/bannieres/<ident>")
    @kit.require("config.read")
    def banner_edit(ident):
        banner = next((b for b in kit.load("banners")["banners"] if b["id"] == ident), None)
        if banner is None:
            kit.flash("error", "Cette bannière n'existe plus.")
            return redirect(url_for("banners_page"))
        return edit_page(banner, False)

    @app.post("/bannieres/nouvelle", defaults={"ident": ""})
    @app.post("/bannieres/<ident>")
    @kit.require("config.write")
    def banner_save(ident):
        cfg = copy.deepcopy(kit.load("banners"))
        known = [b["id"] for b in cfg["banners"]]
        banner = banner_from(request.form, ident or slug(form_text(request.form, "title_fr"), known))
        try:
            if ident and ident not in known:
                raise config.ConfigError("Cette bannière n'existe plus : enregistrez-la comme une nouvelle")
            banner = config.get("banners").validate_banner(banner)
            if ident:
                cfg["banners"][known.index(ident)] = banner
            else:
                cfg["banners"].insert(0, banner)
            submit(cfg, "Bannière enregistrée : application en cours…" if ident else "Bannière ajoutée en première position : application en cours…")
        except config.ConfigError as exc:
            return edit_page(banner, not ident, str(exc), 422)
        return redirect(url_for("banners_page"))

    # ------------------------------------------------------------------ objet, exclusions, mention légale

    @app.route("/bannieres/objet", methods=["GET", "POST"])
    @kit.require("config.read")
    def banners_options():
        cfg = kit.load("banners")
        if request.method == "GET":
            return page("bannieres_objet.html", "objet", cfg=cfg, error=None)
        if not kit.can("config.write"):
            return redirect(url_for("banners_options"))
        raw = {**cfg, "prefix_enabled": form_bool(request.form, "prefix_enabled"), "prefix": form_text(request.form, "prefix"),
               **{k: form_lines(request.form, k) for k in ("exclude_senders", "exclude_recipients", "apply_domains")}}
        try:
            submit(raw)
        except config.ConfigError as exc:
            return page("bannieres_objet.html", "objet", 422, cfg=raw, error=str(exc))
        return redirect(url_for("banners_options"))

    @app.route("/bannieres/mentions", methods=["GET", "POST"])
    @kit.require("config.read")
    def banners_disclaimers():
        cfg = kit.load("banners")
        domains = [d["name"] for d in kit.mail_config()["domains"]]
        saved = {d["domain"]: d for d in cfg["disclaimers"]}
        rows = [saved.get(d) or {"domain": d, "text": "", "enabled": False} for d in dict.fromkeys(["*", *domains, *saved])]
        if request.method == "GET":
            return page("bannieres_mentions.html", "mentions", rows=rows, error=None)
        if not kit.can("config.write"):
            return redirect(url_for("banners_disclaimers"))
        rows = [{"domain": r["domain"], "text": request.form.get(f"text_{n}", "").replace("\r\n", "\n").strip(), "enabled": form_bool(request.form, f"enabled_{n}")}
                for n, r in enumerate(rows) if request.form.get(f"domain_{n}") == r["domain"]]
        try:
            submit({**cfg, "disclaimers": [r for r in rows if r["text"] or r["enabled"]]})
        except config.ConfigError as exc:
            return page("bannieres_mentions.html", "mentions", 422, rows=rows, error=str(exc))
        return redirect(url_for("banners_disclaimers"))

    # ------------------------------------------------------------------ aperçu

    @app.route(PREVIEW_PATH, methods=["GET", "POST"])
    @kit.require("config.read")
    def banners_preview():
        """Rendu exact d'une bannière, enregistrée (?id=) ou en cours de saisie (formulaire envoyé dans le cadre)."""
        cfg = kit.load("banners")
        error = ""
        if request.method == "POST":
            banner = banner_from(request.form, "apercu")
            try:
                banner = config.get("banners").validate_banner({**banner, "trigger": "external", "values": []})
            except config.ConfigError as exc:
                error = str(exc).replace("Bannière « apercu »", "Bannière")
        else:
            banner = next((b for b in cfg["banners"] if b["id"] == request.args.get("id")), None)
            error = "" if banner else "Cette bannière n'existe plus."
        language = request.values.get("langue") if request.values.get("langue") in ("fr", "en", "both") else cfg["language"]
        text = request.values.get("format") == "texte"
        report = "https://portail.exemple/signaler/apercu" if cfg["report_button"] else ""
        body = ""
        if not error:
            body = bn.render_text(banner, language, SAMPLE, report) + SAMPLE_TEXT if text else bn.render_html(banner, language, SAMPLE, report)
        return render_template("banniere_apercu.html", error=error, text=text, body=body, sample=SAMPLE_HTML)
