"""Page « Outlook » du nœud Boîtes : autoconfiguration des logiciels de messagerie, outil Outlook, enregistrements DNS.

Comme pour les comptes, la console dépose une demande que l'unité root (spambuntu_boxes_clients.py) valide à nouveau. Le
connecteur déposé ici est contrôlé deux fois : à l'envoi, pour répondre tout de suite, et par root avant sa publication.
"""
from __future__ import annotations

import os
import tempfile
import time
from pathlib import Path

from flask import abort, current_app, redirect, render_template, request, url_for

import clientsdns
import mobiles
import spambuntu_boxes as boxcfg
import spambuntu_boxes_clients as clients
import spambuntu_update as upd

UNIT = "spambuntu-boxes-clients.service"
UPLOAD_LIMIT = 64 * 1024 * 1024         # taille d'un envoi, tous formulaires confondus


def register(app) -> None:
    """Réglages propres à cette page (remplaçables dans les tests)."""
    app.config.update(CLIENTS_CONF=os.environ.get("SPAMBUNTU_CLIENTS_CONF", str(clients.CONF_PATH)), DNS_CLIENT=clientsdns.Client)
    if not app.config.get("MAX_CONTENT_LENGTH"):
        app.config["MAX_CONTENT_LENGTH"] = UPLOAD_LIMIT


def _user_dir() -> Path:
    return Path(current_app.config["BOXES_STATE"]) / "user"


def settings() -> dict:
    """Demande en attente si elle existe, sinon réglages installés."""
    pending = upd.read_json(_user_dir() / clients.REQUEST_NAME, None)
    if pending is not None:
        try:
            return clients.validate(pending)
        except clients.ClientsError:
            pass
    return clients.load(Path(current_app.config["CLIENTS_CONF"]))


def state() -> dict:
    waiting = False
    for name in (clients.REQUEST_NAME, clients.UPLOAD_NAME):
        path = _user_dir() / name
        try:
            age = time.time() - path.stat().st_mtime
        except OSError:
            continue
        if age > boxcfg.REQUEST_MAX_AGE:        # l'unité n'est jamais passée : la demande serait refusée
            path.unlink(missing_ok=True)
        else:
            waiting = True
    return {"pending": waiting, "status": upd.read_json(_user_dir() / clients.STATUS_NAME, None)}


def start() -> tuple:
    return current_app.config["UNIT_STARTER"](UNIT)


def public_url(hostname: str) -> str:
    return f"https://{hostname}/outlook/"


def bad_certificate(hostname: str) -> bool:
    return "la messagerie" in mobiles.untrusted_certificates(Path(current_app.config["TLS_DIR"]), hostname)


def routes(bp, kit, working_config, apply_state, service_config) -> None:
    def page(cfg: dict, error: str | None = None):
        box = boxcfg.public_view(working_config())
        hostname, domains = box["hostname"], box["domains"]
        ready = clients.publishable(hostname)
        domain = request.args.get("domaine", "")
        if domain not in domains:
            domain = domains[0] if domains else ""
        checked = ready and bool(domain) and request.method == "GET" and request.args.get("controle") == "1"
        lookup = current_app.config["DNS_CLIENT"](cfg["dns_resolver"]) if checked else None
        connector = Path(current_app.config["BOXES_STATE"]) / "clients" / clients.CONNECTOR_NAME
        html = render_template(
            "boites_outlook.html", active="outlook", cfg=cfg, state=state(), error=error, hostname=hostname, ready=ready, domains=domains, domain=domain,
            checked=checked, dns=clientsdns.check(domain, hostname, lookup) if ready and domain else None, page_url=public_url(hostname),
            bad_certificate=ready and bad_certificate(hostname), connector=clients.CONNECTOR, connector_name=clients.CONNECTOR_NAME,
            connector_present=connector.is_file())
        return html, 422 if error else 200

    @bp.get("/outlook")
    @kit.require("config.read")
    def outlook_page():
        return page(settings())

    @bp.post("/outlook")
    @kit.require("config.write")
    def outlook_save():
        raw = {"enabled": request.form.get("enabled") == "on", "outlook": request.form.get("outlook") == "on",
               "dns_resolver": (request.form.get("dns_resolver") or "").strip()}
        before = settings()
        try:
            new = clients.validate(raw)
        except clients.ClientsError as exc:
            return page(raw, str(exc))
        upd.write_json_atomic(_user_dir() / clients.REQUEST_NAME, new, mode=0o600)
        ok, message = start()
        if not ok:
            (_user_dir() / clients.REQUEST_NAME).unlink(missing_ok=True)
            return page(raw, f"Application impossible : {message}")
        kit.audit("config.update", section="outlook", fields=sorted(k for k in new if new[k] != before[k]))
        kit.flash("success", "Réglages enregistrés : application en cours…")
        return redirect(url_for("boites.outlook_page"))

    @bp.post("/outlook/connecteur")
    @kit.require("config.write")
    def outlook_connector():
        sent = request.files.get("connecteur")
        data = sent.stream.read(clients.CONNECTOR["size"] + 1) if sent and sent.filename else b""
        try:
            if not data:
                raise clients.ClientsError(f"Choisissez le fichier {clients.CONNECTOR_NAME}")
            clients.check_connector(data)
        except clients.ClientsError as exc:
            return page(settings(), str(exc))
        _user_dir().mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=_user_dir(), prefix=".tmp-")
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, _user_dir() / clients.UPLOAD_NAME)
        ok, message = start()
        if not ok:
            (_user_dir() / clients.UPLOAD_NAME).unlink(missing_ok=True)
            return page(settings(), f"Application impossible : {message}")
        kit.audit("boxes.connector", version=clients.CONNECTOR["version"])
        kit.flash("success", "Connecteur reçu et vérifié : publication en cours…")
        return redirect(url_for("boites.outlook_page"))

    @bp.get("/comptes/<address>/outlook")
    @kit.require("config.read")
    def outlook_account(address):
        box = service_config()                                  # comptes de l'annuaire compris
        account = next((a for a in box["accounts"] if a["address"] == address), None) or abort(404)
        hostname = box["hostname"]
        return render_template("boites_outlook_compte.html", active="accounts", box=account, hostname=hostname, cfg=settings(), apply=apply_state(),
                               ready=clients.publishable(hostname), page_url=public_url(hostname), dav_url=f"https://{hostname}{mobiles.dav_path(address)}",
                               ports={"imap": mobiles.IMAP_PORT, "smtp": mobiles.SMTP_PORT})
