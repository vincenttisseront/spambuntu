"""Messagerie : domaines protégés, seuils, usurpation d'identité, réseaux de confiance."""
from __future__ import annotations

from flask import redirect, render_template, request, url_for

import spambuntu_mail as mailcfg


def parse_mail_form(form) -> dict:
    """Transforme le formulaire en configuration brute (la validation stricte est faite par spambuntu_mail)."""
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
        "verify_recipients": form.get("verify_recipients") == "on",
        "max_message_mb": form.get("max_message_mb", ""),
        "trusted_networks": networks,
        "digest_enabled": form.get("digest_enabled") == "on",
        "digest_from": (form.get("digest_from") or "").strip(),
        "digest_base_url": (form.get("digest_base_url") or "").strip().rstrip("/"),
        "digest_release_max_score": form.get("digest_release_max_score") or "10",
        "identity_enabled": form.get("identity_enabled") == "on",
        "vip": vip,
        "brand_domains": brands,
    }


def register(app, kit):
    kit.nav("Configuration", "mail", "Messagerie", "mail", "mail_page", order=10)

    @app.get("/messagerie")
    @kit.require("config.read")
    def mail_page():
        current, state = kit.mail_config(), kit.mail_state()
        status = state["status"]
        pending = state["pending"]
        return render_template("messagerie.html", active="mail", cfg=current, status=status, pending=pending,
                               domains_text="\n".join(f"{d['name']} {d['relay']}" for d in current["domains"]),
                               networks_text="\n".join(current["trusted_networks"]),
                               vip_text="\n".join(f"{v['name']} ; {v['address']}" for v in current["vip"]),
                               brands_text="\n".join(current["brand_domains"]), builtin_brands=mailcfg.BUILTIN_BRANDS)

    @app.post("/messagerie")
    @kit.require("config.write")
    def mail_save():
        try:
            raw = parse_mail_form(request.form)
            base = kit.working_config()
            raw.update({k: base[k] for k in ("rules", "rules_out", "rules_seen", "lists")})   # absents du formulaire : on les conserve
            new = mailcfg.validate(raw)
        except mailcfg.MailError as exc:
            kit.flash("error", f"Configuration refusée : {exc}")
            return redirect(url_for("mail_page"))
        kit.submit_mail_config(new, "Configuration envoyée : application en cours…")
        return redirect(url_for("mail_page"))

    # ------------------------------------------------------------------ règles de filtrage
