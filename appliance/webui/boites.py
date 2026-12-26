"""Pages du nœud Boîtes : comptes, alias, domaines, réglages, mobiles, migration ; tableau de bord de sa propre console.

Mêmes pages des deux côtés : sur le nœud (rôle « boxes ») à la racine, sur la passerelle sous /boites/<nœud>. Elles ne lisent ni n'écrivent rien
elles-mêmes : tout passe par le nœud de la requête (boites_noeud.current()), qui est cette machine ou une machine appairée.
Un mot de passe en clair ne quitte pas le processus de la console : seule son empreinte ARGON2ID est transmise, et il n'est jamais
renvoyé dans une page, un message ou la session.
"""
from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path

from flask import Blueprint, abort, current_app, g, make_response, redirect, render_template, request, url_for

import boites_acces
import boites_imap
import boites_liaison
import boites_identite
import boites_migration
import boites_outlook
import boites_partage
import boites_protection
import boites_sauvegarde
import listing
import mobiles
import qrsvg
import spambuntu_boxes as boxcfg
import spambuntu_boxes_edit as edits
import spambuntu_boxes_holders as holders
import spambuntu_update as upd
import boites_noeud as noeud
from boites_noeud import UNIT, apply_state, request_age, working_config

SERVICES = (("dovecot", "Lecture du courrier (Dovecot)"), ("postfix", "Transport du courrier (Postfix)"),
            ("sogo", "Webmail, agendas et contacts (SOGo)"), ("nginx", "Accès web sécurisé (nginx)"))
SHARING = ("spambuntu-boxes-policy", "Contrôle des envois partagés")     # affiché quand le partage sert : sans lui, plus aucun compte n'envoie
MAIL_DIR = "/var/vmail"
BACKUP_LATE = 48 * 3600     # sauvegarde quotidienne : au-delà, la dernière réussie est trop ancienne
GATEWAY_NAV = (("accounts", "Comptes", "users", "boites.accounts_page"), ("aliases", "Alias", "link", "boites.aliases_page"),
               ("domains", "Domaines", "globe", "boites.domains_page"), ("settings", "Réglages", "settings", "boites.settings_page"),
               ("migration", "Migration", "download", "boites.migration_page"))


# --------------------------------------------------------------------------- état de la machine

def service_states() -> dict:
    """État des services (lecture seule, sans privilège). Un état inconnu n'est jamais présenté comme une panne."""
    states = {}
    for unit, _ in (*SERVICES, SHARING):
        try:
            res = subprocess.run(["/usr/bin/systemctl", "is-active", unit], capture_output=True, text=True, timeout=5, check=False)
            states[unit] = res.stdout.strip() or "unknown"
        except (OSError, subprocess.SubprocessError):
            states[unit] = "unknown"
    return states


def node_address(gateway: str) -> str:
    """Adresse IPv4 de cette machine vue depuis la passerelle, "" si inconnue. connect() sur un socket UDP n'envoie
    aucun paquet : il ne fait que choisir la route, donc l'adresse source."""
    try:
        target = str(ipaddress.IPv4Address(gateway))
    except ValueError:
        target = "192.0.2.1"        # passerelle désignée par un nom : route par défaut, sans résolution DNS
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((target, 25))
            address = s.getsockname()[0]
    except OSError:
        return ""
    return "" if ipaddress.IPv4Address(address).is_loopback else address


def disk_usage() -> dict | None:
    try:
        usage = shutil.disk_usage(MAIL_DIR)
    except OSError:
        return None
    return {"total": usage.total // 2**20, "free": usage.free // 2**20, "percent": round(100 * usage.used / max(usage.total, 1))}


def backup_state() -> dict:
    """Dernière sauvegarde, d'après l'état écrit par root (spambuntu-boxes-backup). Les actions sont dans la page « Sauvegardes »
    (boites_sauvegarde.py)."""
    status = upd.read_json(Path(current_app.config["BOXES_STATE"]) / "backup-status.json", None)
    status = status if isinstance(status, dict) else {}
    last = status.get("last") if isinstance(status.get("last"), dict) else None
    if status and not status.get("ok"):
        state = "failed"
    elif last is None:
        state = "never"
    else:
        state = "late" if time.time() - last["at"] > BACKUP_LATE else "ok"
    return {"state": state, "last": last, "at": status.get("at"), "message": status.get("message", ""),
            "destination": status.get("destination", ""), "same_volume": status.get("same_volume") is True}


# --------------------------------------------------------------------------- formulaires

def split_list(text: str) -> list:
    return [item for item in re.split(r"[\s,;]+", text or "") if item]


def parse_quota(value: str) -> int:
    value = (value or "").strip()
    if not re.fullmatch(r"[0-9]{1,9}", value):
        raise boxcfg.BoxesError("Quota invalide : nombre entier de Mo attendu")
    return int(value)


def new_password(form) -> str:
    """Empreinte du mot de passe saisi deux fois. Les messages d'erreur ne le citent jamais."""
    password = form.get("password") or ""
    if password != (form.get("password2") or ""):
        raise boxcfg.BoxesError("Les deux mots de passe ne sont pas identiques")
    return current_app.config["PASSWORD_HASHER"](password)


def used_before(address: str) -> bool:
    """Cette adresse a-t-elle eu un autre compte, dont le courrier est resté sur le nœud ? Un compte de l'annuaire en service compte aussi."""
    register = Path(current_app.config["BOXES_CONF"]).with_name(holders.PATH.name)
    entry = (holders.load(lambda _: register) or {}).get(address)
    return bool(entry) and (entry["gone"] > 0 or not entry["local"])


def hand_over(kit, address: str, choice, question: str) -> None:
    """À qui va une adresse qui a déjà servi : `question` si l'administrateur ne l'a pas dit."""
    if choice not in (holders.SAME, holders.OTHER):
        raise boxcfg.BoxesError(question)
    done = kit.tool("spambuntu-boxes-holder", ["decide"], 300, stdin=json.dumps({"address": address, "choice": choice, "actor": kit.actor(), "ip": request.remote_addr or ""}))
    if not done.get("ok"):
        raise boxcfg.BoxesError(str(done.get("error") or "ancien courrier : échec"))


def quota_label(mb) -> str:
    for unit, size in (("To", 1024 * 1024), ("Go", 1024)):
        if mb >= size:
            return f"{mb / size:.1f}".removesuffix(".0").replace(".", ",") + f" {unit}"
    return f"{mb} Mo"


# --------------------------------------------------------------------------- comptes en service

def service_config() -> dict:
    """Comptes et alias en service, sans les empreintes : ceux de la console et ceux de l'annuaire (« directory » : vérifié par l'annuaire,
    « editable » : créé dans la console). Pour l'affichage seulement : une modification part de working_config()."""
    local = working_config()
    cfg, managed, _ = boites_identite.effective(local)
    own = {a["address"] for a in local["accounts"]}
    cfg = boites_partage.marked(boxcfg.public_view(cfg))
    return {**cfg, "accounts": [{**a, "directory": a["address"] in managed, "editable": a["address"] in own} for a in cfg["accounts"]],
            "aliases": [{**a, "editable": any(b["address"] == a["address"] for b in local["aliases"])} for a in cfg["aliases"]]}


# --------------------------------------------------------------------------- pages

def dashboard(check: dict):
    cfg = service_config()
    active = sum(1 for a in cfg["accounts"] if a["enabled"])
    steps = [
        ("Nom d'hôte de messagerie renseigné", bool(cfg["hostname"]), "boites.settings_page"),
        ("Passerelle antispam déclarée", bool(cfg["gateway"]), "boites.settings_page"),
        ("Au moins un domaine", bool(cfg["domains"]), "boites.domains_page"),
        ("Au moins un compte", bool(cfg["accounts"]), "boites.accounts_page"),
    ]
    return render_template("boites_index.html", active="index", check=check, cfg=cfg, active_count=active, steps=steps,
                           ready=all(done for _, done, _ in steps), quota_total=sum(a["quota_mb"] for a in cfg["accounts"]),
                           services=[(label, states.get(unit, "unknown")) for states in (current_app.config["SERVICE_STATES"](),)
                                     for unit, label in (*SERVICES, *([SHARING] if boites_partage.in_use() else []))],
                           disk=disk_usage(), backup=backup_state(), apply=apply_state(), link=boites_liaison.link_state(), gateway_url=boites_liaison.gateway_url(),
                           warnings=boites_protection.warnings(boites_protection.settings()[0], cfg["domains"]))


def register(app, kit) -> None:
    """Console du nœud lui-même."""
    app.config.update(BOXES_CONF=os.environ.get("SPAMBUNTU_BOXES_CONF", str(boxcfg.CONF_PATH)),
                      BOXES_STATE=os.environ.get("SPAMBUNTU_BOXES_STATE", str(boxcfg.STATE_DIR)),
                      PASSWORD_HASHER=boxcfg.hash_password, SERVICE_STATES=service_states, NODE_ADDRESS=node_address, TLS_DIR="/etc/spambuntu/tls")
    kit.nav("", "index", "Tableau de bord", "dashboard", "index", order=0, permission="dashboard.read")
    kit.nav("Courrier", "accounts", "Comptes", "users", "boites.accounts_page", order=10)
    kit.nav("Courrier", "aliases", "Alias", "link", "boites.aliases_page", order=20)
    kit.nav("Courrier", "sharing", "Partage et listes", "users", "boites.shared_page", order=25)
    kit.nav("Courrier", "domains", "Domaines", "globe", "boites.domains_page", order=30)
    kit.nav("Configuration", "settings", "Réglages", "settings", "boites.settings_page", order=10)
    kit.nav("Configuration", "directory", "Annuaire", "database", "boites.directory_page", order=15)
    kit.nav("Configuration", "sso", "Connexion unique", "key", "boites.sso_page", order=16)
    kit.nav("Configuration", "access", "Protection des accès", "shield-check", "boites.access_page", order=16)
    kit.nav("Configuration", "outlook", "Outlook", "plug", "boites.outlook_page", order=17)
    kit.nav("Configuration", "migration", "Migration", "download", "boites.migration_page", order=20)
    kit.nav("Système", "backups", "Sauvegardes", "archive", "boites.backups_page", order=50, permission="system.read")
    boites_outlook.register(app)
    boites_protection.register(app, kit)

    @app.get("/")
    @kit.require("dashboard.read")
    def index():
        return dashboard(upd.read_check(kit.update_conf()))

    @app.errorhandler(boxcfg.BoxesError)
    def unreadable(exc):
        """Configuration installée illisible : rien n'est affiché ni modifiable tant qu'elle n'est pas réparée."""
        return render_template("boites_erreur.html", active="", error=str(exc)), 500

    app.register_blueprint(create_blueprint(kit))


def register_gateway(app, kit) -> None:
    """Mêmes pages sur la passerelle, sous /boites/<nœud>. Le menu n'apparaît que si un nœud est appairé."""
    app.config.update(PASSWORD_HASHER=boxcfg.hash_password_here)
    for order, (key, label, icon, endpoint) in enumerate(GATEWAY_NAV):
        kit.nav("Boîtes aux lettres", key, label, icon, endpoint, order=order, when=noeud.paired)
    bp = create_blueprint(kit, remote=True)

    @bp.url_value_preprocessor
    def pull_node(_endpoint, values):
        g.boites_id = values.pop("node")

    @bp.url_defaults
    def push_node(_endpoint, values):
        values.setdefault("node", noeud.selected())

    @bp.errorhandler(boxcfg.BoxesError)
    def unreachable(exc):
        """Page demandée à un nœud qui n'a pas répondu : ce n'est pas une panne de la passerelle, donc pas une erreur 500."""
        name = (request.endpoint or "").rpartition(".")[2]
        active = next((key for start, key in (("account", "accounts"), ("mobile", "accounts"), ("alias", "aliases"), ("domain", "domains"), ("settings", "settings"),
                                              ("migration", "migration")) if name.startswith(start)), "")
        reason = getattr(exc, "reason", "node")
        return render_template("boites_injoignable.html", active=active, error=str(exc), reason=reason,
                               version=upd.version_label(kit.version)), 404 if reason == "gone" else 200

    app.register_blueprint(bp, url_prefix="/boites/<node>")


def local_routes(bp, kit) -> None:
    """Ce qui n'existe que sur le nœud : relancer une application restée en attente, servir le profil d'un téléphone."""

    @bp.post("/application/relancer")
    @kit.require("boxes.write")
    def retry():
        if request_age() is None:
            kit.flash("info", "Aucune demande en attente")
        else:
            ok, message = current_app.config["UNIT_STARTER"](UNIT)
            kit.flash("info" if ok else "error", "Application relancée" if ok else f"Application impossible : {message}")
        return redirect(url_for("index"))

    @bp.get("/mobile/<token>")
    def mobile_profile(token):
        """Page publique. Tous les refus se ressemblent : rien n'indique si un compte existe ou est désactivé."""
        account = None
        address = mobiles.read_token(current_app.config["SECRET_KEY"], token)
        if address is not None:
            with contextlib.suppress(boxcfg.BoxesError):
                cfg = service_config()
                account = mobiles.allowed_account(cfg, address)
        if account is None:
            return render_template("boites_mobile_refus.html"), 403
        response = make_response(mobiles.profile(cfg["hostname"], account["address"], account["name"]))
        response.headers["Content-Type"] = mobiles.PROFILE_TYPE
        response.headers["Content-Disposition"] = 'attachment; filename="messagerie.mobileconfig"'
        return response


def create_blueprint(kit, remote: bool = False) -> Blueprint:
    """Chaque vue demande un droit (kit.require), sauf le profil ouvert par un téléphone : son lien signé, de courte durée, en tient lieu.
    `remote` : console de la passerelle ; ce qui n'a de sens que sur le nœud (relance de l'application, appairage, profil) n'y existe pas."""
    bp, flash = Blueprint("boites", __name__), kit.flash
    bp.add_app_template_filter(quota_label, "quota")

    @bp.after_request
    def no_store(response):
        response.headers["Cache-Control"] = "no-store"
        return response

    @bp.context_processor
    def node_of_the_page():
        """Dans les gabarits, `noeud` dit où l'on est ; il ne porte que ce que la passerelle sait elle-même du nœud."""
        known = noeud.paired() if remote else []
        return {"noeud": {"id": "", "name": "", "address": "", **next((n for n in known if n["id"] == g.get("boites_id")), {}), "remote": remote, "all": known}}

    def config() -> dict:
        return noeud.current().view()["config"]

    def shown() -> dict:
        """Pour l'affichage : sur le nœud, comptes de l'annuaire et boîtes partagées compris ; à distance, ceux de la console seulement."""
        if not remote:
            return service_config()
        cfg = config()
        return {**cfg, **{kind: [{**i, "editable": True} for i in cfg[kind]] for kind in ("accounts", "aliases")}}

    def config_for(domain: str = "") -> dict:
        """Configuration pour réafficher un formulaire refusé. Si le nœud ne répond plus, de quoi garder la saisie, rien d'autre."""
        try:
            return config()
        except noeud.NodeError:
            return {"hostname": "", "gateway": "", "domains": [domain] if domain else [], "accounts": [], "aliases": []}

    def attempt(name: str, values: dict, success: str) -> bool:
        try:
            noeud.current().edit(name, values)
        except boxcfg.BoxesError as exc:
            flash("error", noeud.refusal(exc))
            return False
        flash("success", success)
        return True

    def find(items: list, address: str) -> dict:
        """Élément portant cette adresse, sinon 404 (il a pu être supprimé entre-temps)."""
        return next((i for i in items if i["address"] == address), None) or abort(404)

    def said(done: str) -> str:
        return noeud.current().said(done)

    def state() -> dict:
        return noeud.current().apply_state()

    # ------------------------------------------------------------------ comptes

    @bp.get("/comptes")
    @kit.require("config.read")
    def accounts_page():
        cfg = shown()
        q = listing.text_arg(request.args, "q")
        found = sorted((a for a in cfg["accounts"] if q.lower() in f"{a['address']} {a['name']}".lower()),
                       key=lambda a: a["address"].split("@")[::-1])
        accounts, pager = listing.paginate(found, listing.page_arg(request.args))
        return render_template("boites_comptes.html", active="accounts", accounts=accounts, pager=pager, q=q,
                               total=len(cfg["accounts"]), has_domains=bool(cfg["domains"]), apply=state())

    def account_form(cfg: dict, account: dict, existing: bool, error: str | None = None, reused: bool = False):
        page = render_template("boites_compte.html", active="accounts", account=account, existing=existing, error=error, reused=reused,
                               domains=cfg["domains"], used_by=edits.users_of(cfg, account["address"]) if existing else [],
                               min_password=boxcfg.MIN_PASSWORD_CHARS, max_quota=boxcfg.MAX_QUOTA_MB,
                               max_name=boxcfg.MAX_NAME, apply=state())
        return page, 422 if error else 200

    @bp.get("/comptes/nouveau")
    @kit.require("config.read")
    def account_new():
        cfg = config()
        if not cfg["domains"]:
            flash("error", "Déclarez d'abord un domaine")
            return redirect(url_for("boites.domains_page"))
        return account_form(cfg, {"local": "", "domain": cfg["domains"][0], "address": "", "name": "",
                                  "quota_mb": boxcfg.DEFAULT_QUOTA_MB, "enabled": True}, existing=False)

    @bp.post("/comptes/nouveau")
    @kit.require("boxes.write")
    def account_create():
        form = request.form
        local, domain = (form.get("local") or "").strip(), (form.get("domain") or "").strip()
        account = {"address": f"{local}@{domain}", "name": (form.get("name") or "").strip(), "enabled": form.get("enabled") == "on"}
        address, reused = account["address"].lower(), False
        try:
            account["quota_mb"] = parse_quota(form.get("quota_mb"))
            account["password_hash"] = new_password(form)
            if not remote:                              # à distance, le nœud refuse et dit quoi taper pour décider à qui va l'adresse
                cfg = working_config()
                boxcfg.validate({**cfg, "accounts": [*cfg["accounts"], account]})           # avant de toucher à l'ancien courrier
                if any(a["address"] == address for a in boxcfg.load_config(Path(current_app.config["BOXES_CONF"]))["accounts"]):
                    raise boxcfg.BoxesError("la suppression de l'ancien compte est en cours : réessayez dans quelques secondes")
                reused = used_before(address)
                if reused:
                    hand_over(kit, address, form.get("holder"), "cette adresse a déjà servi. Dites à qui elle va, puis saisissez de nouveau le mot de passe")
            noeud.current().edit("account.add", account)
        except boxcfg.BoxesError as exc:
            typed = {**account, "local": local, "domain": domain, "quota_mb": form.get("quota_mb") or ""}
            return account_form(config_for(domain), typed, existing=False, error=str(exc), reused=reused)
        flash("success", said(f"Compte {account['address'].lower()} créé"))
        return redirect(url_for("boites.accounts_page"))

    @bp.get("/comptes/<address>/modifier")
    @kit.require("config.read")
    def account_edit(address):
        cfg = config()
        return account_form(cfg, find(cfg["accounts"], address), existing=True)

    @bp.post("/comptes/<address>/modifier")
    @kit.require("boxes.write")
    def account_update(address):
        form = request.form
        fields = {"name": (form.get("name") or "").strip(), "enabled": form.get("enabled") == "on"}
        try:
            fields["quota_mb"] = parse_quota(form.get("quota_mb"))
            if form.get("password") or form.get("password2"):       # vide : mot de passe inchangé
                fields["password_hash"] = new_password(form)
            noeud.current().edit("account.update", {"address": address, **fields})
        except boxcfg.BoxesError as exc:
            cfg = config_for()
            if cfg["accounts"]:
                find(cfg["accounts"], address)
            typed = {**fields, "address": address, "quota_mb": form.get("quota_mb") or ""}
            return account_form(cfg, typed, existing=True, error=str(exc))
        flash("success", said(f"Compte {address} modifié"))
        return redirect(url_for("boites.accounts_page"))

    @bp.post("/comptes/<address>/supprimer")
    @kit.require("boxes.write")
    def account_delete(address):
        if request.form.get("confirm") != "on":
            flash("error", "Cochez la case de confirmation pour supprimer le compte")
        elif attempt("account.delete", {"address": address}, said(f"Compte {address} supprimé")):
            return redirect(url_for("boites.accounts_page"))
        return redirect(url_for("boites.account_edit", address=address))

    # ------------------------------------------------------------------ mobiles

    @bp.get("/comptes/<address>/mobile")
    @kit.require("config.read")
    def mobile_page(address):
        cfg, node, given = shown(), noeud.current(), {}
        account = find(cfg["accounts"], address)
        if mobiles.allowed_account(cfg, address):
            profile = node.order("mobile", {"address": address})
            # Le nom vient des réglages du nœud, jamais de l'en-tête Host. Port 443 : nginx transmet cette seule adresse à la console du nœud, qui peut
            # être fermée aux autres machines.
            hostname, link = profile["hostname"], f"https://{profile['hostname']}{profile['path']}"
            given = {"link": link, "qr": qrsvg.modules(link), "expires": profile["expires"], "refused": node.bad_certificates(hostname),
                     "dav_url": f"https://{hostname}{mobiles.dav_path(address)}",
                     "ports": {"imap": mobiles.IMAP_PORT, "smtp": mobiles.SMTP_PORT}}
        return render_template("boites_mobile.html", active="accounts", account=account, hostname=cfg["hostname"], apply=state(), **given)

    # ------------------------------------------------------------------ alias

    @bp.get("/alias")
    @kit.require("config.read")
    def aliases_page():
        cfg = shown()
        q = listing.text_arg(request.args, "q")
        found = sorted((a for a in cfg["aliases"] if q.lower() in " ".join([a["address"], *a["targets"]]).lower()),
                       key=lambda a: a["address"].split("@")[::-1])
        aliases, pager = listing.paginate(found, listing.page_arg(request.args))
        return render_template("boites_alias.html", active="aliases", aliases=aliases, pager=pager, q=q,
                               total=len(cfg["aliases"]), has_accounts=bool(cfg["accounts"]), apply=state())

    def alias_form(cfg: dict, alias: dict, existing: bool, error: str | None = None):
        page = render_template("boites_alias_edit.html", active="aliases", alias=alias, existing=existing, error=error,
                               domains=cfg["domains"], apply=state())
        return page, 422 if error else 200

    @bp.get("/alias/nouveau")
    @kit.require("config.read")
    def alias_new():
        cfg = shown()
        if not cfg["accounts"]:
            flash("error", "Créez d'abord un compte : un alias distribue vers des adresses existantes")
            return redirect(url_for("boites.accounts_page"))
        return alias_form(cfg, {"local": "", "domain": cfg["domains"][0], "address": "", "targets_text": ""}, existing=False)

    @bp.post("/alias/nouveau")
    @kit.require("boxes.write")
    def alias_create():
        local, domain = (request.form.get("local") or "").strip(), (request.form.get("domain") or "").strip()
        alias = {"address": f"{local}@{domain}", "targets": split_list(request.form.get("targets"))}
        try:
            noeud.current().edit("alias.add", alias)
        except boxcfg.BoxesError as exc:
            typed = {**alias, "local": local, "domain": domain, "targets_text": "\n".join(alias["targets"])}
            return alias_form(config_for(domain), typed, existing=False, error=str(exc))
        flash("success", said(f"Alias {alias['address'].lower()} créé"))
        return redirect(url_for("boites.aliases_page"))

    @bp.get("/alias/<address>/modifier")
    @kit.require("config.read")
    def alias_edit(address):
        cfg = config()
        alias = find(cfg["aliases"], address)
        return alias_form(cfg, {**alias, "targets_text": "\n".join(alias["targets"])}, existing=True)

    @bp.post("/alias/<address>/modifier")
    @kit.require("boxes.write")
    def alias_update(address):
        targets = split_list(request.form.get("targets"))
        try:
            noeud.current().edit("alias.update", {"address": address, "targets": targets})
        except boxcfg.BoxesError as exc:
            cfg = config_for()
            if cfg["accounts"]:
                find(cfg["aliases"], address)
            return alias_form(cfg, {"address": address, "targets_text": "\n".join(targets)}, existing=True, error=str(exc))
        flash("success", said(f"Alias {address} modifié"))
        return redirect(url_for("boites.aliases_page"))

    @bp.post("/alias/<address>/supprimer")
    @kit.require("boxes.write")
    def alias_delete(address):
        attempt("alias.delete", {"address": address}, said(f"Alias {address} supprimé"))
        return redirect(url_for("boites.aliases_page"))

    # ------------------------------------------------------------------ domaines

    def domains_view(error: str | None = None, typed: str = ""):
        cfg = config_for() if error else shown()
        usage = {d: {"accounts": 0, "aliases": 0} for d in cfg["domains"]}
        for kind in ("accounts", "aliases"):
            for item in cfg[kind]:
                usage[item["address"].split("@")[1]][kind] += 1
        return render_template("boites_domaines.html", active="domains", usage=usage, error=error, typed=typed, apply=state()), 422 if error else 200

    @bp.get("/domaines")
    @kit.require("config.read")
    def domains_page():
        return domains_view()

    @bp.post("/domaines")
    @kit.require("boxes.write")
    def domain_add():
        name = (request.form.get("name") or "").strip()
        try:
            noeud.current().edit("domain.add", {"name": name})
        except boxcfg.BoxesError as exc:
            return domains_view(noeud.refusal(exc), name)
        if remote:
            left = noeud.current().grant(name.lower())
            flash("info" if left else "success", f"Domaine {name.lower()} ajouté. " + (left or "Son courrier arrive maintenant à ce nœud."))
            return redirect(url_for("boites.domains_page"))
        flash("success", f"Domaine {name.lower()} ajouté : " + (
            "accordez-le aussi sur la passerelle, page « Nœuds »." if boites_liaison.link_state() else "déclarez-le aussi sur la passerelle (voir Réglages)."))
        return redirect(url_for("boites.domains_page"))

    @bp.post("/domaines/<name>/supprimer")
    @kit.require("boxes.write")
    def domain_delete(name):
        if not remote and any(a["address"].endswith(f"@{name}") for a in shown()["accounts"]):      # comptes de l'annuaire compris
            flash("error", f"Supprimez d'abord les comptes et les alias de {name}")
            return redirect(url_for("boites.domains_page"))
        attempt("domain.delete", {"name": name}, f"Domaine {name} supprimé : retirez-le aussi de la " + ("page Messagerie." if remote else "passerelle."))
        return redirect(url_for("boites.domains_page"))

    # ------------------------------------------------------------------ réglages

    def settings_view(error: str | None = None, typed: dict | None = None):
        cfg = config_for() if error else config()
        here = {} if remote else {"node": current_app.config["NODE_ADDRESS"](cfg["gateway"]), "link": boites_liaison.link_state(), "gateway_url": boites_liaison.gateway_url()}
        return render_template("boites_reglages.html", active="settings", cfg={**cfg, **(typed or {})}, error=error, apply=state(), **here), 422 if error else 200

    @bp.get("/reglages")
    @kit.require("config.read")
    def settings_page():
        return settings_view()

    @bp.post("/reglages")
    @kit.require("boxes.write")
    def settings_save():
        # Appairé : la passerelle est celle de l'appairage, elle ne se change qu'en le rompant.
        names = ("hostname",) if remote or boites_liaison.link_state() else ("hostname", "gateway")
        values = {name: (request.form.get(name) or "").strip() for name in names}
        try:
            noeud.current().edit("settings", values)
        except boxcfg.BoxesError as exc:
            return settings_view(noeud.refusal(exc), values)
        flash("success", "Réglages appliqués." if remote else "Réglages envoyés : application en cours…")
        return redirect(url_for("boites.settings_page"))

    boites_migration.routes(bp, kit)
    if not remote:
        # Pages encore propres au nœud : elles lisent ses fichiers et ses programmes. Les servir aussi depuis la passerelle demande de passer par
        # boites_noeud.py (docs/noeuds.md).
        local_routes(bp, kit)
        boites_liaison.routes(bp, kit)
        boites_identite.routes(bp, kit, working_config)
        boites_acces.routes(bp, kit, service_config)
        boites_partage.routes(bp, kit)
        boites_imap.routes(bp, kit)
        boites_sauvegarde.routes(bp, kit)
        boites_outlook.routes(bp, kit, working_config, apply_state, service_config)
        boites_protection.routes(bp, kit, service_config)
    return bp
