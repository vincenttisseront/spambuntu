"""Authentification : politiques SPF/DKIM/DMARC/ARC, exceptions, clés DKIM, contrôle DNS, rapports DMARC."""
from __future__ import annotations

import contextlib
import copy
import os
import re
import secrets
import time
from pathlib import Path

from flask import abort, redirect, render_template, request, url_for

import dnsreport
import spambuntu_dkim as dkimkeys
import spambuntu_dmarcguide as dmarcguide
import spambuntu_dnscheck as dnscheck
import spambuntu_mail as mailcfg
import spambuntu_rules as rulescfg
import spambuntu_update as upd
from kit import config, form_bool, form_lines, form_text

auth = config.get("auth")
FAMILIES = (
    ("SPF", "SPF : le serveur a-t-il le droit d'envoyer ?", "Contrôle l'adresse IP du serveur d'envoi pour le domaine de l'enveloppe (Return-Path)."),
    ("DKIM", "DKIM : le message est-il signé et intact ?", "Contrôle la signature posée par le domaine d'envoi."),
    ("DMARC", "DMARC : l'expéditeur affiché est-il vraiment lui ?", "Compare l'adresse affichée (From) aux domaines validés par SPF et DKIM."),
    ("ARC", "ARC : messages redirigés et listes de diffusion", "Un transitaire atteste l'authentification qu'il a constatée avant de rediriger le message."),
    ("ENSEMBLE", "Aucune authentification", "Quand aucun de ces contrôles n'a trouvé quoi que ce soit à vérifier."),
)
DMARC_RULE = "inbound_dmarc"
RULE_ACTIONS = {"reject": "Rejeter", "quarantine": "Quarantaine", "tag": "Marquer", "none": "Ajouter des points"}
KEY_TYPES = {"rsa2048": "RSA 2048 bits (recommandé, accepté partout)", "rsa3072": "RSA 3072 bits", "rsa4096": "RSA 4096 bits (enregistrement DNS long)",
             "ed25519": "Ed25519 (en complément d'une clé RSA)"}
KEY_STATES = {"pending": ("warn", "En attente"), "active": ("ok", "Active"), "retired": ("off", "Ancienne"), "expired": ("off", "Terminée")}
PERIODS = {7: "7 jours", 30: "30 jours", 90: "90 jours", 365: "12 mois"}
MAX_REPORT_FILES = 10
MAX_REPORT_BYTES = 10 * 1024 * 1024
LEVELS = {"ok": "En ordre", "warn": "À surveiller", "error": "À corriger", "off": "Facultatif"}


def zone_line(name: str, value: str) -> str:
    """Ligne de fichier de zone : une chaîne TXT est limitée à 255 octets, une clé RSA doit donc être découpée."""
    parts = " ".join(f'"{value[i:i + 250]}"' for i in range(0, len(value), 250))
    return f"{name}. IN TXT ( {parts} )"


def suggest_selector(domain: str, kind: str, keys: list, now: float | None = None) -> str:
    base = time.strftime("sb%Y%m", time.localtime(now)) + ("ed" if kind == "ed25519" else "")
    taken = {k["selector"] for k in keys if k["domain"] == domain}
    return next(s for s in (base, *(f"{base}-{n}" for n in range(2, 100))) if s not in taken)


def report_chart(timeline: list, width: int = 720, height: int = 140) -> dict:
    """Histogramme empilé (SVG côté serveur) ; au-delà de trois mois, une barre par semaine."""
    step = 7 if len(timeline) > 100 else 1
    groups = [timeline[i:i + step] for i in range(0, len(timeline), step)]
    totals = [(g[0]["day"], sum(d["passed"] for d in g), sum(d["failed"] for d in g)) for g in groups]
    peak = max((p + f for _, p, f in totals), default=0)
    label = lambda day: f"{day[8:10]}/{day[5:7]}"  # noqa: E731
    bars, slot = [], width / max(len(totals), 1)
    for i, (day, passed, failed) in enumerate(totals):
        y = height
        for kind, value, text in (("pass", passed, "conformes"), ("fail", failed, "non conformes")):
            h = round(value / peak * (height - 6), 2) if peak else 0
            if h <= 0:
                continue
            h = max(h, 1.5)
            y = round(y - h, 2)
            bars.append({"x": round(i * slot + slot * .14, 2), "y": max(y, 0), "w": round(slot * .72, 2), "h": h, "kind": kind,
                         "tip": f"{'Semaine du ' if step > 1 else ''}{label(day)} : {value} {text}"})
            y -= 1.5
    return {"bars": bars, "peak": peak, "first": label(totals[0][0]) if totals else "", "last": label(timeline[-1]["day"]) if timeline else "", "weekly": step > 1}


def register(app, kit):
    kit.nav("Protection", "auth", "Authentification", "fingerprint", "auth_page", order=20)

    def tabs() -> list:
        return [("politiques", "Politiques", url_for("auth_page")), ("exceptions", "Exceptions", url_for("auth_exceptions")),
                ("dkim", "Signature DKIM", url_for("auth_dkim")), ("dns", "Contrôle DNS", url_for("auth_dns")),
                ("rapports", "Rapports DMARC", url_for("auth_reports")), ("assistant", "Assistant DMARC", url_for("auth_guide"))]

    def render(template: str, tab: str, status: int = 200, **values):
        return render_template(template, active="auth", tabs=tabs(), tab=tab, **values), status

    def domains() -> list:
        return [d["name"] for d in kit.mail_config()["domains"]]

    def console_file(name: str) -> Path:
        return Path(app.config["CONSOLE_DIR"]) / name

    def save(changes: dict, success: str = "Réglages enregistrés : application en cours…") -> bool:
        """Modifie une partie de la section « auth ». Lève ConfigError si la saisie est refusée."""
        return kit.submit("auth", {**kit.load("auth"), **changes}, success)

    def drop_upload(name: str, data: bytes) -> tuple:
        """Dépose un fichier pour un programme root, qui l'efface après lecture. (identifiant, chemin)"""
        ident = secrets.token_hex(16)
        path = console_file(f"{name}-{ident}")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        return ident, path

    # ------------------------------------------------------------------ politiques

    def dmarc_rule() -> dict:
        rule = next((r for r in kit.working_config()["rules"] if r["id"] == DMARC_RULE), None)
        if rule is None or not rule["enabled"]:
            return {"action": "none", "exists": rule is not None}
        return {"action": rule["disposition"] if rule["disposition"] in RULE_ACTIONS else "custom", "exists": True}

    def set_dmarc_rule(action: str) -> bool:
        base = kit.working_config()
        rules = copy.deepcopy(base["rules"])
        rule = next((r for r in rules if r["id"] == DMARC_RULE), None)
        if rule is None:
            rule = next(r for r in rulescfg.default_rules() if r["id"] == DMARC_RULE)
            at = next((i for i, r in enumerate(rules) if r["id"] == "inbound_spam_definite"), len(rules) - 1)
            rules.insert(at, rule)
        rule["enabled"] = action != "none"
        if action != "none":
            rule["disposition"] = action
            rule["folder"] = (rule["folder"] or "Usurpation de domaine") if action == "quarantine" else ""
        return kit.submit_mail_config(mailcfg.validate({**base, "rules": rules}), "Politiques enregistrées : application en cours…")

    def policies_page(cfg, rule, error=None, status=200):
        seen = kit.stats(["search", "--symbol", "SPAMBUNTU_AUTH_OWN_SPOOF", "--hours", "24", "--limit", "500"])
        rows = {name: [{"key": r[0], "label": r[6], "hint": r[7], "defer": r[5], "policy": cfg["policies"].get(r[0], {"action": r[3], "points": r[4]})}
                       for r in auth.RESULTS if r[1] == name] for name, _, _ in FAMILIES}
        return render("auth_politiques.html", "politiques", status, cfg=cfg, rule=rule, rows=rows, families=FAMILIES, actions=auth.ACTIONS, spoof_actions=auth.SPOOF_ACTIONS,
                      rule_actions=RULE_ACTIONS, domains=domains(), spoof_seen=len(seen.get("records", [])) if seen.get("ok") else None,
                      trusted_text="\n".join(cfg["arc_trusted"]), state=kit.state("auth"), mail_state=kit.mail_state(), error=error,
                      rsa_domains=[k["domain"] for k in dkimkeys.load_keys() if k["state"] == "active" and k["type"] == "rsa"])

    @app.get("/authentification")
    @kit.require("config.read")
    def auth_page():
        return policies_page(kit.load("auth"), dmarc_rule())

    @app.post("/authentification")
    @kit.require("config.write")
    def auth_save():
        form, current = request.form, dmarc_rule()
        raw = {**kit.load("auth"),
               "policies": {k: {"action": form.get(f"{k}_action", ""), "points": form.get(f"{k}_points", "") or "0"} for k in auth.KEYS},
               "own_spoof": {"action": form.get("own_spoof_action", ""), "points": form.get("own_spoof_points", "") or "0"},
               "dmarc_reject_points": form.get("dmarc_reject_points", "") or "0", "direct_spf_points": form.get("direct_spf_points", "") or "0",
               "dmarc_pass_wins": form_bool(form, "dmarc_pass_wins"), "defer_hours": form.get("defer_hours", ""),
               "arc_trusted": form_lines(form, "arc_trusted"), "arc_seal": form_bool(form, "arc_seal")}
        wanted = form.get("dmarc_reject_action", current["action"])
        try:
            if wanted not in (*RULE_ACTIONS, "custom"):
                raise config.ConfigError("DMARC, échec p=reject : action inconnue")
            if kit.submit("auth", raw, "Politiques enregistrées : application en cours…") and wanted not in ("custom", current["action"]):
                set_dmarc_rule(wanted)
        except (config.ConfigError, mailcfg.MailError) as exc:
            return policies_page(raw, {**current, "action": wanted}, str(exc), 422)
        return redirect(url_for("auth_page"))

    # ------------------------------------------------------------------ exceptions et exigences

    LISTS = {"exception": "exceptions", "exigence": "requirements"}

    def exceptions_page(error=None, status=200, edited=None):
        cfg, edited = kit.load("auth"), edited or {}
        if not edited:
            for kind, field in LISTS.items():
                index = request.args.get(kind, "")
                if index.isdigit() and int(index) < len(cfg[field]):
                    edited = {"kind": kind, "index": int(index), "entry": cfg[field][int(index)]}
        return render("auth_exceptions.html", "exceptions", status, cfg=cfg, edited=edited, ignorable=auth.IGNORABLE, needs=auth.NEEDS,
                      require_actions=auth.REQUIRE_ACTIONS, domains=domains(), state=kit.state("auth"), error=error)

    @app.get("/authentification/exceptions")
    @kit.require("config.read")
    def auth_exceptions():
        return exceptions_page()

    @app.post("/authentification/exceptions/<kind>")
    @kit.require("config.write")
    def auth_exceptions_save(kind):
        if kind not in LISTS:
            abort(404)
        form, field = request.form, LISTS[kind]
        entry = {"domain": form_text(form, "domain").lower(), "note": form_text(form, "note")}
        if kind == "exception":
            entry.update(ignore=[i for i in auth.IGNORABLE if i in form.getlist("ignore")], networks=form_lines(form, "networks"))
        else:
            entry.update(need=form.get("need", ""), action=form.get("action", ""))
        entries, index = list(kit.load("auth")[field]), form.get("index", "")
        editing = index.isdigit() and int(index) < len(entries)
        try:
            if editing and entries[int(index)]["domain"] != form.get("original", ""):
                raise config.ConfigError("La liste a changé entre-temps : rechargez la page et recommencez")
            if editing:
                entries[int(index)] = entry
            else:
                entries.append(entry)
            save({field: entries}, f"{'Exception' if kind == 'exception' else 'Exigence'} enregistrée pour {entry['domain']} : application en cours…")
        except config.ConfigError as exc:
            return exceptions_page(str(exc), 422, {"kind": kind, "index": int(index) if editing else None, "entry": entry})
        return redirect(url_for("auth_exceptions"))

    @app.post("/authentification/exceptions/<kind>/supprimer")
    @kit.require("config.write")
    def auth_exceptions_delete(kind):
        if kind not in LISTS:
            abort(404)
        entries, index, domain = list(kit.load("auth")[LISTS[kind]]), request.form.get("index", ""), request.form.get("domain", "")
        if not index.isdigit() or int(index) >= len(entries) or entries[int(index)]["domain"] != domain:
            kit.flash("error", "Cette ligne n'existe plus : la liste a changé entre-temps.")
        else:
            del entries[int(index)]
            save({LISTS[kind]: entries}, f"{domain} supprimé de la liste : application en cours…")
        return redirect(url_for("auth_exceptions"))

    # ------------------------------------------------------------------ signature DKIM

    def dkim_page(cfg=None, error=None, status=200):
        listing = kit.tool("spambuntu-dkim", ["list"])
        keys, mail = listing.get("keys", []) if listing.get("ok") else [], kit.mail_config()
        settings = cfg or kit.load("dkim")
        now = time.time()
        for key in keys:
            key["level"], key["state_label"] = KEY_STATES.get(key["state"], ("off", key["state"]))
            key["zone"] = zone_line(key["name"], key["record"]) if len(key["record"]) > 250 else ""
            age = (now - (key.get("activated") or now)) / 86400
            key["old"] = key["state"] == "active" and settings["rotate_months"] and str(settings["rotate_months"]).isdigit() and age > int(settings["rotate_months"]) * 30.5
        order = {"active": 0, "pending": 1, "retired": 2, "expired": 3}
        names = [d["name"] for d in mail["domains"]]
        groups = [{"domain": d, "declared": d in names, "keys": sorted((k for k in keys if k["domain"] == d), key=lambda k: (order[k["state"]], k["type"] != "rsa"))}
                  for d in dict.fromkeys([*names, *(k["domain"] for k in keys)])]
        for group in groups:
            states = {k["state"] for k in group["keys"]}
            broken = any(k["state"] == "active" and (k.get("dns") or {}).get("state") in ("missing", "mismatch") for k in group["keys"])
            group["level"], group["label"] = (("error", "Clé non publiée") if broken else ("ok", "Signé") if "active" in states
                                              else ("warn", "Clé à publier") if "pending" in states else ("off", "Non signé"))
        return render("auth_dkim.html", "dkim", status, cfg=settings, groups=groups, domains=names, key_types=KEY_TYPES, trusted=mail["trusted_networks"],
                      tool_error=None if listing.get("ok") else listing.get("error"), state=kit.state("dkim"), error=error)

    @app.get("/authentification/dkim")
    @kit.require("config.read")
    def auth_dkim():
        return dkim_page()

    @app.post("/authentification/dkim")
    @kit.require("config.write")
    def auth_dkim_save():
        form = request.form
        raw = {"enabled": form_bool(form, "enabled"), "sign_subdomains": form_bool(form, "sign_subdomains"), "auto_activate": form_bool(form, "auto_activate"),
               "keep_days": form.get("keep_days", ""), "rotate_months": form.get("rotate_months", "")}
        try:
            kit.submit("dkim", raw)
        except config.ConfigError as exc:
            return dkim_page({**kit.load("dkim"), **raw}, str(exc), 422)
        return redirect(url_for("auth_dkim"))

    def key_target() -> tuple:
        """Domaine et sélecteur du formulaire, contrôlés avant de devenir des arguments de programme."""
        return dkimkeys.check_name(request.form.get("domain", ""), request.form.get("selector", ""))

    def dkim_done(result: dict, success: str, event: str, **details):
        if result.get("ok"):
            kit.audit(event, **details)
            kit.flash("success", success)
        else:
            kit.flash("error", result.get("error") or "Le programme de gestion des clés ne répond pas")
        return redirect(url_for("auth_dkim"))

    @app.post("/authentification/dkim/creer")
    @kit.require("config.write")
    def auth_dkim_create():
        kind, domain = request.form.get("type", ""), form_text(request.form, "domain").lower()
        try:
            selector = form_text(request.form, "selector") or suggest_selector(domain, kind, dkimkeys.load_keys())
            domain, selector = dkimkeys.check_name(domain, selector, domains())
            if kind not in KEY_TYPES:
                raise dkimkeys.DkimError("Choisissez un type de clé")
        except dkimkeys.DkimError as exc:
            kit.flash("error", str(exc))
            return redirect(url_for("auth_dkim"))
        result = kit.tool("spambuntu-dkim", ["generate", "--domain", domain, "--selector", selector, "--type", kind])
        return dkim_done(result, f"Clé « {selector} » créée pour {domain}. Publiez maintenant son enregistrement DNS.", "dkim.generate", domain=domain, selector=selector, type=kind)

    @app.post("/authentification/dkim/importer")
    @kit.require("config.write")
    def auth_dkim_import():
        try:
            domain, selector = key_target()
        except dkimkeys.DkimError as exc:
            kit.flash("error", str(exc))
            return redirect(url_for("auth_dkim"))
        upload = request.files.get("key_file")
        data = (upload.read(dkimkeys.UPLOAD_MAX + 1) if upload and upload.filename else b"") or form_text(request.form, "key_text").encode()
        if not data:
            kit.flash("error", "Choisissez un fichier de clé privée, ou collez son contenu")
            return redirect(url_for("auth_dkim"))
        ident, path = drop_upload("dkim-upload", data)
        try:
            result = kit.tool("spambuntu-dkim", ["import", "--domain", domain, "--selector", selector, "--upload", ident])
        finally:
            with contextlib.suppress(OSError):
                path.unlink()
        return dkim_done(result, f"Clé « {selector} » importée pour {domain}. Vérifiez son enregistrement DNS, puis activez-la.", "dkim.import", domain=domain, selector=selector)

    @app.post("/authentification/dkim/<action>")
    @kit.require("config.write")
    def auth_dkim_action(action):
        if action not in ("verifier", "activer", "supprimer"):
            abort(404)
        try:
            domain, selector = key_target()
        except dkimkeys.DkimError as exc:
            kit.flash("error", str(exc))
            return redirect(url_for("auth_dkim"))
        target, force = ["--domain", domain, "--selector", selector], ["--force"] if form_bool(request.form, "force") else []
        if action == "verifier":
            result = kit.tool("spambuntu-dkim", ["check", *target])
            dns = ((result.get("key") or {}).get("dns") or {}) if result.get("ok") else {}
            if dns:
                kit.flash("success" if dns["state"] == "ok" else "warning", f"« {selector} » pour {domain} : {dns['detail']}")
                return redirect(url_for("auth_dkim"))
            return dkim_done({**result, "ok": False}, "", "")
        if action == "activer":
            return dkim_done(kit.tool("spambuntu-dkim", ["activate", *target, *force], 90), f"La clé « {selector} » signe maintenant le courrier de {domain}.",
                             "dkim.activate", domain=domain, selector=selector, forced=bool(force))
        return dkim_done(kit.tool("spambuntu-dkim", ["delete", *target, *force], 90), f"Clé « {selector} » supprimée. Retirez aussi son enregistrement DNS.",
                         "dkim.delete", domain=domain, selector=selector)

    # ------------------------------------------------------------------ contrôle DNS

    def dns_page(cfg=None, error=None, status=200):
        cache = dnscheck.load_cache(console_file("dnscheck.json"))
        names, results = domains(), {}
        for name in names:
            if cache and name in cache["domains"]:
                results[name] = cache["domains"][name]
        chosen = request.args.get("domaine", "")
        if chosen not in results:
            chosen = next((d for d in results if results[d]["level"] == "error"), next(iter(results), ""))
        return render("auth_dns.html", "dns", status, cfg=cfg or kit.load("auth"), cache=cache, results=results, domains=names, chosen=chosen, levels=LEVELS,
                      check=results.get(chosen), zone_line=zone_line, state=kit.state("auth"), error=error)

    @app.get("/authentification/dns")
    @kit.require("config.read")
    def auth_dns():
        return dns_page()

    @app.post("/authentification/dns")
    @kit.require("config.write")
    def auth_dns_save():
        raw = {"gateway_addresses": form_lines(request.form, "gateway_addresses"), "dns_resolver": form_text(request.form, "dns_resolver")}
        try:
            save(raw, "Réglages enregistrés. Relancez le contrôle pour en tenir compte.")
        except config.ConfigError as exc:
            return dns_page({**kit.load("auth"), **raw}, str(exc), 422)
        return redirect(url_for("auth_dns"))

    @app.post("/authentification/dns/controler")
    @kit.require("config.read")
    def auth_dns_check():
        names = domains()
        try:
            result = dnsreport.run(app, kit)
            upd.write_json_atomic(console_file("dnscheck.json"), result, mode=0o600)
            unknown = sum(1 for d in [*result["domains"].values(), result.get("sending") or {"checks": []}] for c in d["checks"] if c.get("unknown"))
            kit.flash("warning" if unknown else "success", f"Contrôle terminé, {unknown} point(s) sans réponse du DNS." if unknown else "Contrôle DNS terminé.")
        except dnscheck.DnsError as exc:
            kit.flash("error", f"Contrôle impossible : {exc}")
        return redirect(url_for("auth_dns", **({"domaine": request.form["domaine"]} if request.form.get("domaine") in names else {})))

    # ------------------------------------------------------------------ rapports DMARC

    def reports_page(cfg=None, error=None, status=200):
        days = request.args.get("periode", "30")
        days = int(days) if days.isdigit() and int(days) in PERIODS else 30
        names, domain = domains(), request.args.get("domaine", "")
        domain = domain if domain in names else ""
        data = kit.tool("spambuntu-dmarc", ["overview", "--days", days, *(["--domain", domain] if domain else [])])
        settings = cfg or kit.load("auth")
        return render("auth_rapports.html", "rapports", status, cfg=settings, data=data if data.get("ok") else None, tool_error=None if data.get("ok") else data.get("error"),
                      chart=report_chart(data["timeline"]) if data.get("ok") and data.get("total") else None, days=days, periods=PERIODS, domain=domain, domains=names,
                      receiving=auth.receives(kit.load("auth"), names), state=kit.state("auth"), error=error)

    @app.get("/authentification/rapports")
    @kit.require("config.read")
    def auth_reports():
        return reports_page()

    @app.post("/authentification/rapports")
    @kit.require("config.write")
    def auth_reports_save():
        form = request.form
        raw = {"report_in": form_bool(form, "report_in"), "report_address": form_text(form, "report_address").lower(), "report_retention_days": form.get("report_retention_days", ""),
               "report_out": form_bool(form, "report_out"), "report_out_from": form_text(form, "report_out_from").lower(), "report_out_org": form_text(form, "report_out_org")}
        try:
            names = domains()
            for key, on, label in (("report_address", raw["report_in"], "L'adresse de réception"), ("report_out_from", raw["report_out"], "L'expéditeur des rapports")):
                if on and raw[key] and raw[key].rpartition("@")[2] not in names:
                    raise config.ConfigError(f"{label} doit appartenir à un domaine protégé ({', '.join(names[:3]) or 'aucun pour le moment'})")
            save(raw)
        except config.ConfigError as exc:
            return reports_page({**kit.load("auth"), **raw}, str(exc), 422)
        return redirect(url_for("auth_reports"))

    @app.post("/authentification/rapports/deposer")
    @kit.require("config.write")
    def auth_reports_upload():
        files = [f for f in request.files.getlist("reports") if f.filename][:MAX_REPORT_FILES + 1]
        stored, refused = 0, []
        if not files or len(files) > MAX_REPORT_FILES:
            kit.flash("error", f"Choisissez de 1 à {MAX_REPORT_FILES} fichiers .xml, .gz ou .zip")
            return redirect(url_for("auth_reports"))
        for upload in files:
            name, data = re.sub(r"[^\w.!@ -]+", "_", upload.filename)[:60], upload.read(MAX_REPORT_BYTES + 1)
            if len(data) > MAX_REPORT_BYTES:
                refused.append(f"{name} : plus de {MAX_REPORT_BYTES // 1024 // 1024} Mo")
                continue
            ident, path = drop_upload("dmarc-upload", data)
            try:
                result = kit.tool("spambuntu-dmarc", ["import", "--upload", ident], 60)
            finally:
                with contextlib.suppress(OSError):
                    path.unlink()
            if result.get("ok"):
                stored += len(result.get("stored", []))
            else:
                refused.append(f"{name} : {str(result.get('error') or 'refusé').removeprefix('Rapport refusé : ')}")
        kit.audit("dmarc.import", stored=stored, refused=len(refused))
        text = f"{stored} rapport{'s' if stored > 1 else ''} enregistré{'s' if stored > 1 else ''}." if stored else "Aucun rapport enregistré."
        kit.flash("error" if refused and not stored else ("warning" if refused else "success"), " ".join([text, *(f"{r}." for r in refused[:5])]))
        return redirect(url_for("auth_reports"))

    @app.post("/authentification/rapports/classer")
    @kit.require("config.write")
    def auth_reports_classify():
        source, status = form_text(request.form, "source").lower(), request.form.get("status", "")
        if not re.fullmatch(r"[a-z0-9:][a-z0-9._:/-]{0,252}", source) or status not in ("legit", "spoof", "none"):
            abort(400)
        result = kit.tool("spambuntu-dmarc", ["classify", "--source", source, "--as", status])
        if result.get("ok"):
            kit.audit("dmarc.classify", source=source, status=status)
            kit.flash("success", {"legit": f"{source} est noté comme légitime : à ajouter à votre SPF ou à faire signer.", "spoof": f"{source} est noté comme usurpation.",
                                  "none": f"{source} est de nouveau à traiter."}[status])
        else:
            kit.flash("error", result.get("error"))
        if request.form.get("retour") == "assistant":
            return redirect(url_for("auth_guide", domaine=request.form.get("domaine", "")))
        back = {k: request.form[k] for k in ("periode", "domaine") if request.form.get(k)}
        return redirect(url_for("auth_reports", **back) + "#sources")

    @app.get("/authentification/assistant")
    @kit.require("config.read")
    def auth_guide():
        """De p=none à p=reject : où en est chaque domaine, ce qui bloque, l'enregistrement suivant. Ne publie rien."""
        names, cfg = domains(), kit.load("auth")
        data = kit.tool("spambuntu-dmarc", ["guide"], 45) if names else {"ok": True, "domains": []}
        found = {d["domain"]: d for d in data.get("domains", [])}
        order = [s[0] for s in dmarcguide.STAGES]
        chosen = request.args.get("domaine", "")
        if chosen not in found:                              # d'abord un domaine où il y a quelque chose à faire
            chosen = next((n for n, d in found.items() if d["back"] or d["unknown"]), next((n for n, d in found.items() if d["next"]), next(iter(found), "")))
        return kit.no_store(render("auth_assistant.html", "assistant", data=found, d=found.get(chosen), domains=names, stages=dmarcguide.STAGES, order=order, days=dmarcguide.DAYS,
                                   receiving=auth.receives(cfg, names), tool_error=None if data.get("ok") else data.get("error"))[0])

    @app.get("/authentification/rapports/<int:ident>")
    @kit.require("config.read")
    def auth_report(ident):
        result = kit.tool("spambuntu-dmarc", ["report", "--id", ident])
        if not result.get("ok"):
            kit.flash("error", result.get("error"))
            return redirect(url_for("auth_reports"))
        return render("auth_rapport.html", "rapports", r=result["report"])

    @app.post("/authentification/rapports/<int:ident>/supprimer")
    @kit.require("config.write")
    def auth_report_delete(ident):
        result = kit.tool("spambuntu-dmarc", ["delete", "--id", ident])
        kit.flash("success" if result.get("ok") else "error", "Rapport supprimé." if result.get("ok") else result.get("error"))
        kit.audit("dmarc.delete", report=ident)
        return redirect(url_for("auth_reports"))
