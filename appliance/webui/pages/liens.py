"""Liens : analyse, listes, réécriture, contrôle au clic, journal des clics, essai d'un lien."""
from __future__ import annotations

import copy
import csv
import io
import time

from flask import redirect, render_template, request, url_for

import listing
from kit import config, form_bool, form_lines, form_text

TOOL = "spambuntu-links"
VERDICTS = {"clean": ("Sain", "ok"), "suspicious": ("Suspect", "warn"), "malicious": ("Dangereux", "error")}
ACTIONS = {"open": "Ouvert", "warn": "Averti", "continue": "Averti, puis ouvert", "block": "Bloqué"}
PERIODS = {"1": "24 heures", "7": "7 jours", "30": "30 jours", "0": "Toute la période"}
POLICY = [("none", "Aucune action de plus"), ("tag", "Livrer en le marquant indésirable"), ("quarantine", "Mettre en quarantaine"), ("reject", "Rejeter")]
SUGGESTED_FEEDS = [("CERT Polska : domaines d'hameçonnage", "https://hole.cert.pl/domains/v2/domains.txt", "Usage libre, y compris commercial. Mise à jour continue."),
                   ("OpenPhish, liste communautaire", "https://openphish.com/feed.txt", "Vérifiez les conditions d'utilisation pour votre organisation."),
                   ("URLhaus (abuse.ch)", "https://urlhaus-api.abuse.ch/v2/files/exports/VOTRE-CLE/recent.csv", "Clé gratuite à demander sur auth.abuse.ch ; usage commercial soumis à conditions.")]


def settings_from(form, current: dict) -> dict:
    """Formulaire « Réglages » -> section complète (les listes, réglées sur un autre onglet, sont conservées)."""
    cfg = copy.deepcopy({k: v for k, v in current.items() if k != "proxy_auth"})
    cfg["mode"] = form.get("mode", "monitor")
    cfg["policy"] = {"malicious": form.get("policy_malicious", "none"), "suspicious": form.get("policy_suspicious", "none")}
    cfg["scan_qr"] = form_bool(form, "scan_qr")
    cfg["explore"] = {"enabled": form_bool(form, "explore_enabled"), "which": form.get("explore_which", "unknown"), "max_links": form.get("explore_max_links", ""),
                      "timeout": form.get("explore_timeout", ""), "agent": form_text(form, "explore_agent"), "exclude": form_lines(form, "explore_exclude"),
                      "max_file_mb": form.get("explore_max_file_mb", ""), "scan_files": form_bool(form, "explore_scan_files"), "ai": form_bool(form, "explore_ai")}
    cfg["proxy"], cfg["deny_networks"] = form_text(form, "proxy"), form_lines(form, "deny_networks")
    cfg["portal_url"] = form_text(form, "portal_url")
    cfg["rewrite"] = {"enabled": form_bool(form, "rewrite_enabled"), "which": form.get("rewrite_which", "untrusted"), "exclude": form_lines(form, "rewrite_exclude"),
                      "apply_to": form.get("rewrite_apply_to", "all"), "apply_domains": form_lines(form, "rewrite_apply_domains"), "apply_groups": form.getlist("rewrite_apply_groups"),
                      "exclude_recipients": form_lines(form, "rewrite_exclude_recipients"), "held": form_bool(form, "rewrite_held")}
    cfg["rewrite_signed"], cfg["keep_invites"] = form_bool(form, "rewrite_signed"), form_bool(form, "keep_invites")
    cfg["click"] = {"explore": form_bool(form, "click_explore"), "timeout": form.get("click_timeout", ""), "suspicious": form.get("click_suspicious", "warn"),
                    "malicious": form.get("click_malicious", "block"), "allow_continue": form_bool(form, "click_allow_continue"), "fallback": form.get("click_fallback", "warn"),
                    "log": form.get("click_log", "full"), "log_ip": form_bool(form, "click_log_ip"), "keep_days": form.get("click_keep_days", "")}
    cfg["strip_failure"] = form.get("strip_failure", "defer")
    return cfg


def register(app, kit):
    kit.nav("Protection", "liens", "Liens", "link", "links_page", order=40)
    portal_cache: dict = {}

    def tabs() -> list:
        items = [("reglages", "Réglages", url_for("links_page")), ("listes", "Listes", url_for("links_lists"))]
        if kit.can("journal.read"):
            items.append(("clics", "Clics", url_for("links_clicks")))
        return [*items, ("test", "Tester un lien", url_for("links_test"))]

    def portal_state(cfg: dict) -> dict:
        """Le portail répond-il ? Résultat gardé une minute : la page ne doit pas attendre un serveur muet à chaque affichage."""
        if not (cfg["portal_url"] or cfg["rewrite"]["enabled"] or portal_url(cfg)):
            return {"state": "unset", "message": "Aucune adresse de portail n'est réglée : la réécriture des liens en a besoin."}
        now = time.time()
        if portal_cache.get("until", 0) < now or portal_cache.get("url") != portal_url(cfg):
            result = kit.tool(TOOL, ["portal"], 20)
            if not result.get("ok"):
                return {"state": "unknown", "message": "Le contrôle du portail n'a pas pu être lancé."}
            portal_cache.update(until=now + 60, url=portal_url(cfg), result=result)
        return portal_cache["result"]

    def portal_url(cfg: dict) -> str:
        sections = {"portal": kit.load("portal")} if "portal" in config.sections() else {}
        return config.get("links").effective_portal(cfg, sections)

    def groups() -> list:
        """[(identifiant, nom)] des groupes de l'annuaire, s'il est installé."""
        try:
            import spambuntu_directory as directory
            return sorted(((ident, g.get("name") or ident) for ident, g in directory.load()["groups"].items()), key=lambda g: g[1].lower())
        except Exception:                                                    # noqa: BLE001 - annuaire absent ou illisible
            return []

    def page(template: str, tab: str, status: int = 200, **ctx):
        return render_template(template, active="liens", tabs=tabs(), tab=tab, state=kit.state("links"), **ctx), status

    # ------------------------------------------------------------------ réglages

    def settings_page(cfg, error=None, status=200):
        return page("liens.html", "reglages", status, cfg=cfg, error=error, service=kit.tool(TOOL, ["status"], 10), portal=portal_state(cfg), portal_default=portal_url({**cfg, "portal_url": ""}),
                    groups=groups(), policy=POLICY, banners=kit.load("banners"))

    @app.get("/liens")
    @kit.require("config.read")
    def links_page():
        return settings_page(kit.load("links"))

    @app.post("/liens")
    @kit.require("config.write")
    def links_save():
        raw = settings_from(request.form, kit.load("links"))
        secret = {"proxy_auth": request.form.get("proxy_auth", ""), "__clear__": ["proxy_auth"] if request.form.get("clear_proxy_auth") else []}
        try:
            checked = config.get("links").validate(raw)
            if checked["rewrite"]["enabled"] and not portal_url(checked):
                raise config.ConfigError("Réécriture des liens : indiquez l'adresse du portail, celle que vos utilisateurs ouvrent depuis leur poste")
            kit.submit("links", {**checked, **secret})
        except config.ConfigError as exc:
            return settings_page({**kit.load("links"), **raw}, str(exc), 422)                # la saisie n'est jamais perdue
        portal_cache.clear()
        return redirect(url_for("links_page"))

    # ------------------------------------------------------------------ listes

    def lists_page(cfg, error=None, status=200):
        return page("liens_listes.html", "listes", status, cfg=cfg, error=error, service=kit.tool(TOOL, ["status"], 10), suggested=SUGGESTED_FEEDS)

    @app.get("/liens/listes")
    @kit.require("config.read")
    def links_lists():
        return lists_page(kit.load("links"))

    @app.post("/liens/listes")
    @kit.require("config.write")
    def links_lists_save():
        current = {k: v for k, v in kit.load("links").items() if k != "proxy_auth"}
        # Une adresse de liste peut contenir une virgule : une par ligne, sans autre séparateur.
        urls = [line.strip() for line in (request.form.get("feeds_urls") or "").splitlines() if line.strip()]
        raw = {**current, "trusted": form_lines(request.form, "trusted"), "blocked": form_lines(request.form, "blocked"),
               "feeds": {"urls": urls, "hours": request.form.get("feeds_hours", ""), "private": form_bool(request.form, "feeds_private")}}
        try:
            kit.submit("links", raw, "Listes enregistrées : application en cours…")
        except config.ConfigError as exc:
            return lists_page({**current, **raw}, str(exc), 422)
        return redirect(url_for("links_lists"))

    @app.post("/liens/listes/actualiser")
    @kit.require("config.write")
    def links_refresh():
        result = kit.tool(TOOL, ["refresh"], 10)
        kit.flash("success" if result.get("ok") else "error", "Téléchargement des listes lancé : rechargez la page dans quelques instants." if result.get("ok") else result.get("error", "Actualisation impossible"))
        return redirect(url_for("links_lists"))

    @app.post("/liens/site")
    @kit.require("config.write")
    def links_site():
        """Bloquer un site, ou lui faire confiance, depuis le journal des clics ou l'essai d'un lien."""
        current = {k: v for k, v in kit.load("links").items() if k != "proxy_auth"}
        site, add, remove = form_text(request.form, "site").lower(), "blocked", "trusted"
        if request.form.get("list") == "trusted":
            add, remove = remove, add
        try:
            site = config.as_domain(site, "Site")
            raw = {**current, add: [*current[add], site], remove: [d for d in current[remove] if d != site]}
            kit.submit("links", raw, f"{site} est maintenant {'bloqué' if add == 'blocked' else 'un site de confiance'} : application en cours…")
        except config.ConfigError as exc:
            kit.flash("error", str(exc))
        return redirect(url_for("links_clicks") if request.form.get("back") == "clics" and kit.can("journal.read") else url_for("links_lists"))

    # ------------------------------------------------------------------ clics

    def click_filters() -> dict:
        period, verdict = request.args.get("periode", "7"), request.args.get("verdict", "")
        return {"q": listing.text_arg(request.args, "q"), "verdict": verdict if verdict in VERDICTS else "", "periode": period if period in PERIODS else "7", "page": listing.page_arg(request.args)}

    def query(f: dict, limit: int, offset: int = 0) -> dict:
        args = ["clicks", "--days", f["periode"], "--limit", limit, "--offset", offset]
        if f["q"]:
            args.append(f"--q={f['q']}")
        if f["verdict"]:
            args += ["--verdict", f["verdict"]]
        return kit.tool(TOOL, args, 30)

    @app.get("/liens/clics")
    @kit.require("journal.read")
    def links_clicks():
        f, per_page = click_filters(), listing.PER_PAGE
        result = query(f, per_page, (f["page"] - 1) * per_page)
        total = result.get("total", 0)
        pages = max(1, -(-total // per_page))
        first = (f["page"] - 1) * per_page
        pager = {"page": f["page"], "pages": pages, "total": total, "first": first + 1 if total else 0, "last": min(first + per_page, total)}
        keep = lambda **over: {k: v for k, v in {**f, **over}.items() if v not in (None, "") and {"periode": "7", "page": 1}.get(k) != v}  # noqa: E731
        cfg = kit.load("links")
        page_, status = page("liens_clics.html", "clics", f=f, clicks=result.get("clicks", []), counts=result.get("counts", {}), pager=pager, keep=keep, verdicts=VERDICTS, actions=ACTIONS,
                             periods=PERIODS, error=None if result.get("ok") else result.get("error", "Journal indisponible"), cfg=cfg)
        return kit.no_store(page_, status)

    @app.get("/liens/clics.csv")
    @kit.require("journal.read")
    def links_clicks_csv():
        result = query(click_filters(), 10000)
        out = io.StringIO()
        writer = csv.writer(out, delimiter=";")
        writer.writerow(["Date", "Destinataire", "Autres destinataires", "Expéditeur", "Lien", "Verdict", "Suite", "Motifs", "Message", "Adresse IP"])
        safe = lambda v: "'" + v if v[:1] in "=+-@\t\r" else v               # noqa: E731 - une formule ne doit pas s'exécuter dans un tableur
        for c in result.get("clicks", []):
            writer.writerow([time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(c["at"])), *[safe(str(v)) for v in (
                c["rcpt"], c["others"], c["sender"], c["url"], VERDICTS.get(c["verdict"], (c["verdict"],))[0], ACTIONS.get(c["action"], c["action"]), " | ".join(c["reasons"]), c["qid"], c["ip"])]])
        kit.audit("links.clicks.export")
        response = app.make_response("\ufeff" + out.getvalue())
        response.headers.update({"Content-Type": "text/csv; charset=utf-8", "Cache-Control": "no-store",
                                 "Content-Disposition": f'attachment; filename="clics-{time.strftime("%Y%m%d")}.csv"'})
        return response

    # ------------------------------------------------------------------ essai

    @app.route("/liens/test", methods=["GET", "POST"])
    @kit.require("config.read")
    def links_test():
        url, explore, result, error = "", False, None, None
        if request.method == "POST":
            url, explore = form_text(request.form, "url")[:8000], form_bool(request.form, "explore")
            if not url:
                error = "Collez l'adresse à analyser."
            else:
                if "://" not in url and not url.lower().startswith("www."):
                    url = "http://" + url
                result = kit.tool(TOOL, ["check", f"--url={url}", *(["--explore"] if explore else [])], 40)
                if not result.get("ok"):
                    error, result = result.get("error", "Analyse impossible"), None
        page_, status = page("liens_test.html", "test", 422 if error and request.method == "POST" else 200, url=url, explore=explore, result=result, error=error, verdicts=VERDICTS, cfg=kit.load("links"))
        return kit.no_store(page_, status)
