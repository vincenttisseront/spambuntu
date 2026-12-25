"""Messagerie : domaines protégés et leur serveur, seuils de filtrage, usurpation d'identité, réseaux de confiance."""
from __future__ import annotations

from flask import redirect, render_template, request, url_for

import spambuntu_mail as mailcfg


def parse_mail_form(form) -> dict:
    """Champs de la page (la validation stricte est faite par spambuntu_mail). Les autres réglages de mail.json ne sont pas ici."""
    domains = []
    for number, line in enumerate((form.get("domains") or "").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2:
            raise mailcfg.MailError(f"Ligne {number} : format attendu « domaine.tld serveur[:port] »")
        domains.append({"name": parts[0], "relay": parts[1]})
    networks = [n.strip() for n in (form.get("trusted_networks") or "").replace(",", "\n").splitlines() if n.strip()]
    vip = []
    for number, line in enumerate((form.get("vip") or "").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name, sep, address = line.rpartition(";")
        if not sep:
            raise mailcfg.MailError(f"Dirigeant, ligne {number} : format attendu « Prénom Nom ; adresse@domaine »")
        vip.append({"name": name.strip(), "address": address.strip()})
    brands = [b.strip() for b in (form.get("brand_domains") or "").replace(",", "\n").splitlines() if b.strip()]
    return {
        "hostname": (form.get("hostname") or "").strip(),
        "domains": domains,
        "thresholds": {"tag": form.get("tag", ""), "quarantine": form.get("quarantine", ""), "reject": form.get("reject", "")},
        "quarantine_enabled": form.get("quarantine_enabled") == "on",
        "trusted_networks": networks,
        "identity_enabled": form.get("identity_enabled") == "on",
        "vip": vip,
        "brand_domains": brands,
    }


def fields_of(cfg: dict) -> dict:
    """Valeurs affichées, sous le nom des champs du formulaire."""
    return {"domains": "\n".join(f"{d['name']} {d['relay']}" for d in cfg["domains"]), "trusted_networks": "\n".join(cfg["trusted_networks"]),
            "vip": "\n".join(f"{v['name']} ; {v['address']}" for v in cfg["vip"]), "brand_domains": "\n".join(cfg["brand_domains"]),
            "hostname": cfg["hostname"], "quarantine_enabled": cfg["quarantine_enabled"], "identity_enabled": cfg["identity_enabled"], **cfg["thresholds"]}


def register(app, kit):
    kit.nav("Configuration", "mail", "Messagerie", "mail", "mail_page", order=10)

    def page(values, error=None, status=200):
        routes = kit.load("smtp")["routes"]
        return render_template("messagerie.html", active="mail", v=values, error=error, state=kit.mail_state(), builtin_brands=mailcfg.BUILTIN_BRANDS,
                               routed=sorted(d["name"] for d in kit.mail_config()["domains"] if routes.get(d["name"], {}).get("servers"))), status

    @app.get("/messagerie")
    @kit.require("config.read")
    def mail_page():
        return page(fields_of(kit.mail_config()))

    @app.post("/messagerie")
    @kit.require("config.write")
    def mail_save():
        try:
            new = mailcfg.validate({**kit.working_config(), **parse_mail_form(request.form)})
        except mailcfg.MailError as exc:
            typed = {**request.form.to_dict(), "quarantine_enabled": "quarantine_enabled" in request.form, "identity_enabled": "identity_enabled" in request.form}
            return page({**fields_of(kit.mail_config()), **typed}, f"Configuration refusée : {exc}", 422)
        kit.submit_mail_config(new, "Configuration envoyée : application en cours…")
        return redirect(url_for("mail_page"))
