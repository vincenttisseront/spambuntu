"""Connexion SMTP : contrôles à la connexion, limites, destinataires, routage, file d'attente, TLS, certificats, activité."""
from __future__ import annotations

from flask import Response, abort, redirect, render_template, request, url_for

import dnsreport
import spambuntu_certs as certs
import spambuntu_dnscheck as dnscheck
from formrows import lines, points, rows
from kit import config, form_bool, form_lines, form_text

TABS = (("controles", "Contrôles"), ("limites", "Limites"), ("destinataires", "Destinataires"), ("routage", "Routage"), ("file", "File d'attente"),
        ("tls", "TLS"), ("certificats", "Certificats"), ("activite", "Activité"))
HINTS = {
    "helo_missing": "Le serveur d'envoi doit se présenter avant d'écrire. La norme l'exige.",
    "helo_invalid": "Le nom annoncé n'est pas un nom d'hôte complet, comme « PC-DE-LUC ». Fréquent chez les postes infectés, possible chez de petits serveurs mal réglés.",
    "helo_literal": "Le serveur s'annonce par une adresse IP au lieu d'un nom.",
    "helo_self": "Un serveur extérieur annonce le nom de cette passerelle ou d'un de vos domaines. Presque toujours frauduleux ; ajoutez vos hébergeurs aux adresses toujours acceptées.",
    "rdns_missing": "L'adresse IP n'a pas de nom inverse. Les grands opérateurs refusent déjà ces serveurs.",
    "rdns_mismatch": "Le nom inverse ne mène pas à cette adresse. Courant chez des serveurs légitimes : observez d'abord.",
    "sender_domain": "Le domaine de l'expéditeur n'a ni serveur de messagerie ni adresse : on ne pourrait pas lui répondre.",
    "blocked_ip": "Adresses à saisir à l'étape suivante.",
}


def _checks(form, section) -> dict:
    raw = {"checks": {name: {"mode": form.get(f"check-{name}", ""), "points": form.get(f"points-{name}", "0")} for name in section.CHECKS},
           "allow": form_lines(form, "allow"), "block": form_lines(form, "block"), "smuggling": form.get("smuggling", ""),
           "screen_enabled": form_bool(form, "screen_enabled"), "screen_pregreet": form.get("screen_pregreet", ""), "screen_wait": form.get("screen_wait", ""),
           "screen_deep": form_bool(form, "screen_deep"), "screen_dnsbl": form.get("screen_dnsbl", ""), "screen_threshold": form.get("screen_threshold", "")}
    raw["screen_sites"] = rows(form, "site", ("zone", "codes", "weight"), "zone")
    return raw


def _limits(form, section) -> dict:
    grey = {"enabled": form_bool(form, "grey_enabled"), "min_score": form.get("grey_min_score", ""), "delay": form.get("grey_delay", ""), "expire_days": form.get("grey_expire_days", ""),
            "exempt_ips": form_lines(form, "grey_exempt_ips"), "exempt_domains": form_lines(form, "grey_exempt_domains")}
    return {**{k: form.get(k, "") for k in ("conn_concurrent", "conn_per_minute", "rcpt_per_message", "errors_soft", "errors_hard", "limit_mode")},
            "limits": {name: form.get(name, "") for name in section.LIMITS}, "limit_internal": form_bool(form, "limit_internal"),
            "limit_exempt": form_lines(form, "limit_exempt"), "greylist": grey}


def _recipients(form, section) -> dict:
    return {"recipient_check": form.get("recipient_check", ""),
            "harvest": {"mode": form.get("harvest_mode", ""), "threshold": form.get("harvest_threshold", ""), "window": form.get("harvest_window", ""), "block": form.get("harvest_block", "")}}


def _queue(form, section) -> dict:
    return {"banner": form_text(form, "banner"), "max_message_mb": form.get("max_message_mb", ""),
            "queue": {k: form.get(k, "") for k in ("lifetime", "bounce_lifetime", "retry_min", "retry_max", "delay_warning", "min_free_mb")}}


PARSERS = {"controles": _checks, "limites": _limits, "destinataires": _recipients, "file": _queue}


def register(app, kit):
    kit.nav("Configuration", "smtp", "Connexion SMTP", "plug", "smtp_page", order=20)
    smtp, tls = config.get("smtp"), config.get("tls")
    app.jinja_env.filters.setdefault("points", points)
    app.jinja_env.filters.setdefault("tuple_pair", lambda value: (value, value))

    def tabs():
        return [(key, label, url_for("smtp_page") if key == "controles" else url_for("smtp_tab", tab=key)) for key, label in TABS]

    def page(tab, cfg=None, error=None, status=200, **extra):
        section = "tls" if tab in ("tls", "certificats") else "smtp"
        cfg = cfg if cfg is not None else kit.load(section)
        mail = kit.mail_config()
        base = dict(active="smtp", tab=tab, tabs=tabs(), cfg=cfg, mail=mail, error=error, state=kit.state(section), smtp=smtp, tls=tls, hints=HINTS)
        return render_template(f"smtp_{tab}.html", **{**base, **VIEWS.get(tab, lambda c, m: {})(cfg, mail), **extra}), status

    # ------------------------------------------------------------------ données propres à un onglet

    def view_recipients(cfg, mail):
        directory = kit.load("directory")
        return {"effective": smtp.recipient_mode(cfg, mail), "directory_on": directory["enabled"] or bool(directory["recipients"])}

    def view_routes(cfg, mail):
        return {"domains": [{**d, "route": cfg["routes"].get(d["name"]) or {"servers": [], "mode": "failover", "tls": "may"}} for d in mail["domains"]]}

    def view_certs(cfg, mail):
        report = kit.tool("spambuntu-smtpctl", ["certs"], timeout=30)
        pending = kit.tool("spambuntu-smtpctl", ["csr-show"], timeout=15)
        return {"report": report, "csr": pending.get("csr", ""), "hostname": report.get("hostname") or mail["hostname"]}

    def view_tls(cfg, mail):
        dns = kit.load("reputation")["dns"]
        return {"dane_ready": dns["mode"] == "local" and dns["postfix"]}

    VIEWS = {"destinataires": view_recipients, "routage": view_routes, "certificats": view_certs, "tls": view_tls}

    # ------------------------------------------------------------------ pages

    @app.get("/connexion-smtp")
    @kit.require("config.read")
    def smtp_page():
        name = request.args.get("profil", "")
        if name in smtp.PROFILES:                        # remplit le formulaire sans rien enregistrer
            return page("controles", smtp.validate({**kit.load("smtp"), **smtp.profile(name)}), profile=name)
        return page("controles")

    @app.get("/connexion-smtp/<tab>")
    @kit.require("config.read")
    def smtp_tab(tab):
        if tab not in dict(TABS) or tab == "controles":
            abort(404)
        if tab == "activite":
            hours = 24 if request.args.get("periode") != "7j" else 168
            return page(tab, hours=hours, report=kit.tool("spambuntu-smtpctl", ["activity", "--hours", hours], timeout=60))
        return page(tab)

    @app.post("/connexion-smtp/<tab>")
    @kit.require("config.write")
    def smtp_save(tab):
        parser = PARSERS.get(tab)
        if parser is None:
            abort(404)
        current = kit.load("smtp")
        raw = {**current, **parser(request.form, smtp)}
        profile = smtp.PROFILES.get(request.form.get("profile", "")) and request.form["profile"]
        if tab == "controles" and profile:               # un profil règle aussi les limites, le greylisting et la récolte d'adresses
            raw.update({k: v for k, v in smtp.profile(profile).items() if k in ("conn_concurrent", "conn_per_minute", "errors_soft", "errors_hard", "limits", "limit_mode", "harvest")})
            raw["greylist"] = {**current["greylist"], "enabled": smtp.profile(profile)["greylist"]["enabled"]}
        raw.pop("relay_password", None)
        try:
            kit.submit("smtp", raw)
        except config.ConfigError as exc:
            return page(tab, raw, str(exc), 422, profile=profile or None)
        return redirect(url_for("smtp_page") if tab == "controles" else url_for("smtp_tab", tab=tab))

    # ------------------------------------------------------------------ routage

    @app.post("/connexion-smtp/routage/domaines")
    @kit.require("config.write")
    def smtp_routes_save():
        current = kit.load("smtp")
        routes = {}
        for domain in kit.mail_config()["domains"]:
            name = domain["name"]
            servers = [text for _, text in lines(request.form, f"servers-{name}")]
            mode, level = request.form.get(f"mode-{name}", "failover"), request.form.get(f"tls-{name}", "may")
            if servers or level != "may":
                routes[name] = {"servers": servers, "mode": mode, "tls": level}
        raw = {**current, "routes": routes}
        raw.pop("relay_password", None)
        try:
            kit.submit("smtp", raw)
        except config.ConfigError as exc:
            return page("routage", {**current, "routes": routes}, str(exc), 422)
        return redirect(url_for("smtp_tab", tab="routage"))

    def direct_blockers() -> list:
        """Contrôles faits au moment de retirer le relais : sans eux, le courrier sortant serait refusé ou classé en indésirable."""
        try:
            return dnscheck.blockers(dnsreport.run(app, kit, emits=True, relay=""))
        except dnscheck.DnsError as exc:
            return [f"Contrôle impossible : {exc}"]

    @app.post("/connexion-smtp/routage/relais")
    @kit.require("config.write")
    def smtp_relay_save():
        current, password = kit.load("smtp"), request.form.get("relay_password", "")
        relay = {"host": form_text(request.form, "relay_host"), "port": request.form.get("relay_port", ""), "tls": request.form.get("relay_tls", ""), "user": form_text(request.form, "relay_user")}
        raw = {**current, "relay": relay, "relay_password": password}
        stored = "relay_password" in kit.state("smtp")["secrets"]
        if form_bool(request.form, "clear_relay_password") or not relay["user"]:
            raw["__clear__"] = ["relay_password"]
        try:
            if relay["user"] and not password and (not stored or relay["host"].lower() != current["relay"]["host"] or "__clear__" in raw):
                raise config.ConfigError("Saisissez le mot de passe du relais sortant : il n'est pas enregistré pour ce serveur")
            smtp.validate({k: v for k, v in raw.items() if k != "__clear__"})
            if current["relay"]["host"] and not relay["host"] and not form_bool(request.form, "force"):
                blockers = direct_blockers()
                if blockers:
                    return page("routage", {**current, "relay": relay}, "Le relais sortant est conservé : la passerelle n'est pas prête à remettre elle-même le courrier.",
                                422, blockers=blockers)
            kit.submit("smtp", raw)
        except config.ConfigError as exc:
            return page("routage", {**current, "relay": {**relay, "port": relay["port"]}}, str(exc), 422, relay_error=True)
        return redirect(url_for("smtp_tab", tab="routage"))

    @app.post("/connexion-smtp/routage/essai")
    @kit.require("config.write")
    def smtp_relay_test():
        server, domain, recipient = form_text(request.form, "server"), form_text(request.form, "domain"), form_text(request.form, "recipient")
        level = request.form.get("level", "may")
        try:
            server = smtp.as_server(server)
            args = ["relay-test", "--server", server, "--domain", config.as_domain(domain, "Domaine"), "--tls", config.as_choice(level, "TLS", smtp.ROUTE_TLS)]
            if recipient:
                args += ["--recipient", config.as_email(recipient, "Destinataire de contrôle")]
        except config.ConfigError as exc:
            return page("routage", error=str(exc), status=422, trial={"server": server, "domain": domain, "recipient": recipient, "level": level})
        return page("routage", trial={"server": server, "domain": domain, "recipient": recipient, "level": level, "result": kit.tool("spambuntu-smtpctl", args, timeout=90)})

    # ------------------------------------------------------------------ TLS et certificats

    @app.post("/connexion-smtp/tls/reglages")
    @kit.require("config.write")
    def smtp_tls_save():
        form = request.form
        current = kit.load("tls")
        raw = {**current, "incoming": form_bool(form, "incoming"), "profile": form.get("profile", ""), "require_from": form_lines(form, "require_from"),
               "outgoing": form.get("outgoing", ""), "mta_sts": form_bool(form, "mta_sts"), "private_ca": form.get("private_ca", ""),
               "policies": rows(form, "policy", ("domain", "level", "match"), "domain")}
        raw.pop("key", None)
        try:
            kit.submit("tls", raw)
        except config.ConfigError as exc:
            return page("tls", raw, str(exc), 422)
        return redirect(url_for("smtp_tab", tab="tls"))

    @app.post("/connexion-smtp/certificats/importer")
    @kit.require("config.write")
    def smtp_cert_import():
        def content(name):
            upload = request.files.get(name + "_file")
            if upload and upload.filename:
                return upload.read(certs.MAX_PEM + 1).decode("ascii", "replace")
            return request.form.get(name, "")
        current, text, key = kit.load("tls"), content("cert"), content("key")
        raw = {**current, "cert": text or current["cert"], "key": key, "cert_targets": request.form.getlist("targets")}
        try:
            if text or key:
                if certs.PEM_KEY.search(text) and not key:    # un seul fichier PEM contient les deux
                    key = raw["key"] = text
                raw["cert"], raw["key"] = certs.check_pair(raw["cert"], key, importing=True)
            kit.submit("tls", raw, "Certificat envoyé : contrôle et installation en cours…" if text else "Réglages enregistrés : application en cours…")
        except (certs.CertError, config.ConfigError) as exc:
            return page("certificats", current, str(exc), 422, chosen=request.form.getlist("targets"))
        return redirect(url_for("smtp_tab", tab="certificats"))

    @app.post("/connexion-smtp/certificats/demande")
    @kit.require("config.write")
    def smtp_cert_request():
        names = form_lines(request.form, "names")
        args = ["csr"]
        for name in names[:20]:
            args += [f"--name={name}"]
        args += [f"--org={form_text(request.form, 'org')}", f"--country={form_text(request.form, 'country').upper()}", "--type", "rsa" if request.form.get("type") == "rsa" else "ec"]
        result = kit.tool("spambuntu-smtpctl", args, timeout=60) if names else {"ok": False, "error": "Indiquez au moins un nom d'hôte"}
        if not result.get("ok"):
            return page("certificats", error=result.get("error", "La demande n'a pas pu être créée"), status=422, wish=request.form)
        kit.audit("tls.csr", names=result.get("names"))
        kit.flash("success", "Clé et demande de signature créées. Transmettez la demande à votre autorité, puis importez le certificat reçu.")
        return redirect(url_for("smtp_tab", tab="certificats"))

    @app.get("/connexion-smtp/certificats/demande.csr")
    @kit.require("config.read")
    def smtp_cert_request_file():
        csr = kit.tool("spambuntu-smtpctl", ["csr-show"], timeout=15).get("csr")
        if not csr:
            abort(404)
        return Response(csr, mimetype="application/pkcs10", headers={"Content-Disposition": "attachment; filename=passerelle.csr"})
