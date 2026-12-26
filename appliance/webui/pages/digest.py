"""Digest et portail : tous les réglages du résumé de quarantaine et de l'espace des utilisateurs."""
from __future__ import annotations

import base64
import time
from pathlib import Path

from flask import abort, redirect, render_template, request, url_for

import logotype
import spambuntu_digest_mail as letters
import spambuntu_quarantine as quarantine
import spambuntu_rules as rulescfg
import spambuntu_schedule as schedule
from kit import config, form_bool, form_lines, form_text

TABS = (("planification", "Planification"), ("contenu", "Contenu et actions"), ("presentation", "Présentation"), ("destinataires", "Destinataires"),
        ("limites", "Limites"), ("portail", "Portail"), ("utilisateurs", "Utilisateurs"))
DAYS = ("Lundi", "Mardi", "Mercredi", "Jeudi", "Vendredi", "Samedi", "Dimanche")
ZONES = ("Europe/Paris", "Europe/Brussels", "Europe/Zurich", "Europe/Luxembourg", "Europe/London", "America/Montreal", "America/Martinique", "America/Guadeloupe", "America/Cayenne",
         "Indian/Reunion", "Indian/Mayotte", "Pacific/Noumea", "Pacific/Tahiti", "America/Miquelon", "UTC")
WHEN = (("new", "Seulement s'il y a de nouveaux messages"), ("pending", "Tant qu'il reste des messages retenus"), ("always", "Toujours, même sans message"))
PERIODS = (("last", "Depuis le dernier résumé (8 jours au plus)"), ("24h", "Les dernières 24 heures"), ("48h", "Les dernières 48 heures"), ("7j", "Les 7 derniers jours"), ("all", "Tout ce qui est encore retenu"))
RESERVED = (("none", "Ne rien dire"), ("count", "Donner seulement leur nombre"), ("list", "Les lister, sans possibilité de les libérer"))
GROUPS = (("folder", "Par dossier"), ("date", "Par jour"), ("none", "Aucun"))
SORTS = (("date", "Les plus récents d'abord"), ("score", "Les plus suspects d'abord"), ("sender", "Par expéditeur"))
COLUMNS = (("date", "Date de réception"), ("score", "Score"), ("folder", "Dossier"), ("size", "Taille"), ("expiry", "Date de suppression automatique"))
ACTIONS = (("release", "Libérer", "Le message est remis au destinataire."),
           ("approve", "Libérer et approuver l'expéditeur", "Ajoute aussi l'adresse à la liste sûre personnelle. Sans effet sur un message dangereux."),
           ("block", "Bloquer l'expéditeur", "Supprime le message et ajoute l'adresse à la liste de blocage personnelle."),
           ("delete", "Supprimer", "Retire le message de la quarantaine du destinataire."),
           ("report", "Signaler", "Transmet le message à la page Signalements."),
           ("request", "Demander à l'administrateur", "Pour un message réservé. La demande arrive dans Quarantaine, onglet Demandes."),
           ("portal", "Voir tous mes messages", "Ouvre l'espace personnel du destinataire sans mot de passe."))
LANGS = (("fr", "Français"), ("en", "Anglais"))


def register(app, kit):
    kit.nav("Configuration", "digest", "Digest et portail", "send", "digest_page", order=50)

    # ------------------------------------------------------------------ réglages en cours

    def current() -> dict:
        """Section « digest ». Jamais enregistrée : les anciens réglages de la page Messagerie servent de point de départ."""
        waiting = (Path(app.config["CONSOLE_DIR"]) / f"digest-{step}.json" for step in ("request", "applying"))      # déposée, ou en cours d'application
        saved = (Path(app.config["CONF_DIR"]) / "digest.json").exists() or any(path.exists() for path in waiting)
        if saved:
            return kit.load("digest")
        module = config.get("digest")
        try:
            return module.validate(module.from_mail(kit.mail_config()))
        except config.ConfigError:
            return module.validate({})

    def domains() -> list:
        return [d["name"] for d in kit.mail_config()["domains"]]

    def folders() -> list:
        return sorted(rulescfg.folders(kit.mail_config()["rules"]), key=lambda f: f["name"].lower())

    def groups() -> list:
        """[(identifiant, nom)] de l'annuaire, vide s'il n'est pas configuré."""
        try:
            import spambuntu_directory
            return sorted(((str(k), str((v or {}).get("name") or k)) for k, v in spambuntu_directory.load()["groups"].items()), key=lambda g: g[1].lower())
        except Exception:       # noqa: BLE001 - annuaire absent ou illisible : la page reste utilisable avec les domaines
            return []

    # ------------------------------------------------------------------ lecture des formulaires (un onglet = une partie de la section)

    def pairs(name: str, separator: str, label: str) -> list:
        out = []
        for number, line in enumerate((request.form.get(name) or "").splitlines(), 1):
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            left, sep, right = line.partition(separator)
            if not sep or not left.strip() or not right.strip():
                raise config.ConfigError(f"{label}, ligne {number} : « {line[:60]} » n'a pas la forme attendue")
            out.append((left.strip(), right.strip()))
        return out

    def read_schedule(cfg, form):
        cfg["enabled"] = form_bool(form, "enabled")
        cfg["when"], cfg["period"] = form.get("when", ""), form.get("period", "")
        cfg["schedule"] = {"times": [t.strip() for t in form.getlist("time") if t.strip()], "days": [int(d) for d in form.getlist("day") if d.isdigit()],
                           "skip_holidays": form_bool(form, "skip_holidays"), "alsace": form_bool(form, "alsace"),
                           "timezone": form_text(form, "timezone_other") if form.get("timezone") == "autre" else form_text(form, "timezone")}

    def read_content(cfg, form):
        cfg["content"] = {**cfg["content"], "excluded_folders": [f["id"] for f in folders() if f["id"] not in form.getlist("folder")],
                          "reserved": form.get("reserved", ""), "group": form.get("group", ""), "sort": form.get("sort", ""), "columns": form.getlist("column"),
                          "max_items": form.get("max_items", ""), "reasons": form_bool(form, "reasons"), "reminder": form_bool(form, "reminder")}
        cfg["actions"] = {key: form_bool(form, f"action_{key}") for key, _, _ in ACTIONS}
        cfg["link_hours"] = form.get("link_hours", "")

    def read_presentation(cfg, form):
        # Ce qui peut échouer vient en dernier : si le logo ou une ligne est refusé, le reste de la saisie est réaffiché.
        cfg["brand"] = {"name": form_text(form, "brand_name"), "color": form_text(form, "color"), "logo": "" if form_bool(form, "remove_logo") else cfg["brand"]["logo"]}
        cfg["sender"] = {"address": form_text(form, "sender_address"), "name": form_text(form, "sender_name"), "reply_to": form_text(form, "reply_to")}
        cfg["texts"] = {lang: {key: form_text(form, f"{key}_{lang}") for key in ("subject", "intro", "footer")} for lang, _ in LANGS}
        cfg["language"] = {**cfg["language"], "default": form.get("language", "")}
        cfg["language"]["rules"] = [{"target": a, "lang": b.lower()} for a, b in pairs("language_rules", "=", "Langue par domaine ou groupe")]
        upload = request.files.get("logo")
        if upload and upload.filename:
            cfg["brand"]["logo"] = base64.b64encode(logotype.to_png(upload.stream.read(logotype.MAX_UPLOAD + 1))).decode()

    def read_recipients(cfg, form):
        cfg["recipients"] = {**cfg["recipients"], "mode": form.get("mode", ""), "domains": form.getlist("domain"), "groups": form.getlist("group_id"), "exclude": form_lines(form, "exclude"),
                             "unsubscribe": form_bool(form, "unsubscribe"), "frequency": form_bool(form, "frequency")}
        redirects = [{"from": a, "to": b} for a, b in pairs("redirect", "->", "Redirections")]
        known = set(domains())
        for item in redirects:
            if item["to"].lower().rsplit("@", 1)[-1] not in known:
                raise config.ConfigError(f"Redirection vers {item['to']} : l'adresse doit appartenir à un domaine protégé, le résumé ne sort jamais de l'organisation")
        cfg["recipients"]["redirect"] = redirects

    def read_limits(cfg, form):
        cfg["limits"] = {"max_score": form.get("max_score", ""), "blocked_folders": [f["id"] for f in folders() if f["user_access"] and f["id"] not in form.getlist("releasable")],
                         "daily": form.get("daily", ""), "approval": "all" if form_bool(form, "approval") else "none", "notify": form_lines(form, "notify"),
                         "notify_refusal": form_bool(form, "notify_refusal")}

    READERS = {"planification": read_schedule, "contenu": read_content, "presentation": read_presentation, "destinataires": read_recipients, "limites": read_limits}

    # ------------------------------------------------------------------ pages

    def page(tab: str, cfg: dict, error=None, status=200, **extra):
        portal = extra.pop("portal", None) or kit.load("portal")
        links = "portal" if portal["enabled"] and portal["public_url"] else ("console" if cfg["console_url"] else "none")
        base = dict(active="digest", tab=tab, tabs=[(key, label, url_for("digest_tab", tab=key)) for key, label in TABS], cfg=cfg, portal=portal, links=links, error=error,
                    state=kit.state("portal" if tab == "portail" else "digest"), domains=domains(), folders=folders(), groups=groups())
        return render_template(f"digest_{tab}.html", **base, **extra), status

    def context(tab: str, cfg: dict) -> dict:
        """Données propres à un onglet (appels aux programmes root compris)."""
        if tab == "planification":
            now = time.time()
            plan = cfg["schedule"]
            zone = plan["timezone"] if schedule.valid_zone(str(plan["timezone"])) else ""
            year = schedule.local(now, zone).year
            coming = [(d, n) for y in (year, year + 1) for d, n in sorted(schedule.holidays(y, bool(plan.get("alsace"))).items()) if d >= schedule.local(now, zone).date()][:3]
            info = kit.tool("spambuntu-digest", ["status"])
            local = lambda ts: schedule.local(ts, zone).strftime("%d/%m/%Y à %H:%M") if ts else ""  # noqa: E731
            return {"days": DAYS, "zones": ZONES, "system_zone": schedule.system_zone_name(), "when_choices": WHEN, "period_choices": PERIODS, "info": info if info.get("ok") else None,
                    "holidays": [(d.strftime("%d/%m"), n) for d, n in coming], "local": local}
        if tab == "contenu":
            return {"reserved_choices": RESERVED, "group_choices": GROUPS, "sort_choices": SORTS, "columns": COLUMNS, "actions": ACTIONS,
                    "reports": Path("/usr/local/sbin/spambuntu-reports").is_file()}
        if tab == "presentation":
            return {"langs": LANGS, "defaults": letters.T, "variables": config.get("digest").VARIABLES,
                    "logo_uri": f"data:image/png;base64,{cfg['brand']['logo']}" if cfg["brand"]["logo"] else "",
                    "hostname": kit.mail_config()["hostname"] or "nom-de-la-passerelle", "rules_text": "\n".join(f"{r['target']} = {r['lang']}" for r in cfg["language"]["rules"])}
        if tab == "destinataires":
            return {"redirect_text": "\n".join(f"{r['from']} -> {r['to']}" for r in cfg["recipients"]["redirect"])}
        if tab == "portail":
            info = kit.tool("spambuntu-portalctl", ["admin", "status"])
            return {"info": info if info.get("ok") else None, "now": time.time()}
        if tab == "utilisateurs":
            search = "".join(c for c in (request.args.get("q") or "").strip() if c.isprintable())[:100]
            address = (request.args.get("adresse") or "").strip()
            person = None
            if quarantine.RCPT_RE.fullmatch(address):
                found = kit.tool("spambuntu-portalctl", ["admin", "person", "--recipient", address])
                person = found if found.get("ok") else None
                if not person:
                    kit.flash("error", found.get("error") or "Utilisateur introuvable")
            result = kit.tool("spambuntu-portalctl", ["admin", "people", *(["--search", search] if search else [])]) if not person else {}
            return {"people": result.get("people", []), "total": result.get("total", 0), "people_error": None if person or result.get("ok") else result.get("error"), "person": person, "search": search}
        return {}

    @app.get("/digest-portail")
    @kit.require("config.read")
    def digest_page():
        cfg = current()
        return page("planification", cfg, **context("planification", cfg))

    @app.get("/digest-portail/<tab>")
    @kit.require("config.read")
    def digest_tab(tab):
        if tab not in dict(TABS):
            abort(404)
        cfg = current()
        return page(tab, cfg, **context(tab, cfg))

    @app.post("/digest-portail/<tab>")
    @kit.require("config.write")
    def digest_save(tab):
        if tab not in READERS:
            abort(404)
        cfg = current()
        try:
            READERS[tab](cfg, request.form)
            kit.submit("digest", cfg)
        except config.ConfigError as exc:
            extra = context(tab, cfg)
            # Zones de texte interprétées : réafficher la saisie telle quelle, même si une ligne est fausse.
            extra.update({k: request.form[f] for k, f in (("rules_text", "language_rules"), ("redirect_text", "redirect")) if k in extra and f in request.form})
            return page(tab, cfg, str(exc), 422, **extra)
        return redirect(url_for("digest_tab", tab=tab))

    # ------------------------------------------------------------------ envoi immédiat et essai

    @app.post("/digest-portail/envoyer")
    @kit.require("config.write")
    def digest_send_now():
        ok, message = app.config["UNIT_STARTER"]("spambuntu-digest-now.service")
        kit.flash("success" if ok else "error", "Envoi lancé. Le résultat apparaît dans la liste des derniers envois." if ok else f"Envoi impossible : {message}")
        kit.audit("digest.send_now")
        return redirect(url_for("digest_tab", tab="planification"))

    @app.post("/digest-portail/essai")
    @kit.require("config.write")
    def digest_test():
        address, lang = form_text(request.form, "adresse"), request.form.get("langue", "fr")
        if not quarantine.RCPT_RE.fullmatch(address) or address.lower().rsplit("@", 1)[-1] not in domains():
            kit.flash("error", "L'essai ne peut partir que vers une adresse de vos domaines")
        else:
            result = kit.tool("spambuntu-digest", ["test", "--to", address, "--lang", lang if lang in ("fr", "en") else "fr"])
            kit.flash("success" if result.get("ok") else "error", result.get("message") or result.get("error") or "Échec")
        return redirect(url_for("digest_tab", tab="presentation"))

    # ------------------------------------------------------------------ aperçu

    def preview_headers(response):
        """L'aperçu est le vrai HTML du courriel, avec ses styles en ligne : il a sa propre politique, sans script ni réseau, et ne
        s'affiche que dans cette console. Placé en tête de liste, ce traitement passe après les en-têtes communs."""
        if request.endpoint in ("digest_preview", "digest_preview_draft"):
            response.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'; base-uri 'none'; form-action 'none'; sandbox"
            response.headers["X-Frame-Options"] = "SAMEORIGIN"
            response.headers["Cache-Control"] = "no-store"
        return response

    app.after_request_funcs.setdefault(None, []).insert(0, preview_headers)

    def preview(cfg: dict, source):
        lang = source.get("langue") if source.get("langue") in ("fr", "en") else cfg["language"]["default"]
        as_text, box = source.get("format") == "texte", (source.get("boite") or "").strip()
        if box:
            if not kit.can("quarantine.read") or not quarantine.RCPT_RE.fullmatch(box):
                return render_template("digest_apercu_erreur.html", error="Adresse invalide")
            found = kit.tool("spambuntu-digest", ["preview", "--recipient", box])
            if not found.get("ok"):
                return render_template("digest_apercu_erreur.html", error=found.get("error") or "Aperçu impossible")
            logo = f"data:image/png;base64,{cfg['brand']['logo']}"
            return plain(found["text"]) if as_text else found["html"].replace("cid:logo", logo)
        now = time.time()
        open_folders = [(f["id"], f["name"]) for f in folders() if f["user_access"] and f["id"] not in cfg["content"]["excluded_folders"]]
        shown = next((f for f in open_folders if f[0] == "spam"), open_folders[0] if open_folders else ("spam", "Spam"))
        letter = letters.sample_letter(f"marie@{(domains() or ['exemple.fr'])[0]}", lang, now, cfg, shown)
        links = letters.SampleLinks(now, cfg["link_hours"])
        if as_text:
            return plain(f"Objet : {letters.subject_of(letter, cfg)}\n\n" + letters.render_text(letter, cfg, links))
        return letters.render_html(letter, cfg, links, f"data:image/png;base64,{cfg['brand']['logo']}" if cfg["brand"]["logo"] else "")

    def plain(text: str):
        response = app.make_response(text)
        response.headers["Content-Type"] = "text/plain; charset=utf-8"
        return response

    @app.get("/digest-portail/apercu")
    @kit.require("config.read")
    def digest_preview():
        return preview(current(), request.args)

    @app.post("/digest-portail/apercu")
    @kit.require("config.read")
    def digest_preview_draft():
        """Aperçu de la saisie en cours, sans l'enregistrer."""
        cfg = current()
        try:
            read_presentation(cfg, request.form)
            cfg = config.get("digest").validate(cfg)
        except config.ConfigError as exc:
            return render_template("digest_apercu_erreur.html", error=str(exc))
        return preview(cfg, request.form)

    # ------------------------------------------------------------------ portail

    @app.post("/digest-portail/portail")
    @kit.require("config.write")
    def digest_portal_save():
        form, old = request.form, kit.load("portal")
        raw = {"enabled": form_bool(form, "enabled"), "public_url": form_text(form, "public_url"), "port": form.get("port", ""),
               "pages": {key: form_bool(form, f"page_{key}") for key in old["pages"]}, "request_link": form_bool(form, "request_link"), "session_minutes": form.get("session_minutes", ""),
               "lists": {"safe": form_bool(form, "list_safe"), "block": form_bool(form, "list_block"), "domains": form_bool(form, "list_domains"),
                         "max_entries": form.get("max_entries", ""), "forbidden": form_lines(form, "forbidden")},
               "generation": old["generation"] + (1 if form_bool(form, "revoke") else 0)}
        try:
            kit.submit("portal", raw, "Réglages enregistrés : application en cours…" + (" Les liens et sessions en cours ne sont plus valables." if form_bool(form, "revoke") else ""))
        except config.ConfigError as exc:
            cfg = current()
            return page("portail", cfg, str(exc), 422, portal={**old, **raw}, **context("portail", cfg))
        return redirect(url_for("digest_tab", tab="portail"))

    @app.post("/digest-portail/utilisateurs")
    @kit.require("config.write")
    def digest_person_save():
        form, address = request.form, form_text(request.form, "adresse")
        if not quarantine.RCPT_RE.fullmatch(address):
            abort(400)
        args = ["admin", "set", "--recipient", address]
        kind, entry = form.get("liste", ""), form_text(form, "entree")
        if kind in ("safe", "block") and entry:
            args += ["--remove" if form.get("operation") == "retirer" else "--add", kind, "--entry", entry[:320]]
        elif form.get("operation") == "preferences":
            args += ["--lang", form.get("lang", "") if form.get("lang") in ("fr", "en") else "", "--freq", form.get("freq", "") if form.get("freq") in ("all", "daily", "weekly", "never") else ""]
        else:
            kit.flash("error", "Indiquez une adresse ou un domaine")
            return redirect(url_for("digest_tab", tab="utilisateurs", adresse=address))
        result = kit.tool("spambuntu-portalctl", [*args, "--actor", kit.actor()])
        kit.flash("success" if result.get("ok") else "error", "Modification enregistrée" if result.get("ok") else result.get("error") or "Échec")
        kit.audit("portal.person", address=address)
        return redirect(url_for("digest_tab", tab="utilisateurs", adresse=address))
