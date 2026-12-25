"""Annuaire : état de la synchronisation, connexion LDAP ou Active Directory, destinataires saisis à la main."""
from __future__ import annotations

import csv
import io

from flask import abort, redirect, render_template, request, url_for

import spambuntu_ldap as ldapdir
import spambuntu_update as upd
from formrows import lines
from kit import config, form_bool, form_text

TABS = (("etat", "État"), ("ldap", "Connexion LDAP"), ("saisie", "Destinataires saisis"))
UNIT = "spambuntu-directory.service"
MAX_CSV = 2 * 1024 * 1024
COLUMNS = {"address": ("adresse", "address", "email", "e-mail", "mail", "primarysmtpaddress", "adresse de messagerie"),
           "name": ("nom", "name", "displayname", "nom complet", "nom d'affichage"), "aliases": ("alias", "aliases", "emailaddresses", "proxyaddresses", "autres adresses")}


def parse_people(form, name: str = "recipients") -> list:
    """« adresse ; nom ; alias, alias » par ligne."""
    out = []
    for _number, text in lines(form, name):
        address, _, rest = text.partition(";")
        person, _, aliases = rest.partition(";")
        out.append({"address": address.strip(), "name": person.strip(), "aliases": [a.strip() for a in aliases.split(",") if a.strip()]})
    return out


def people_text(people: list) -> str:
    return "\n".join(p["address"] + (f" ; {p['name']}" if p["name"] or p["aliases"] else "") + (f" ; {', '.join(p['aliases'])}" if p["aliases"] else "") for p in people)


def parse_csv(data: bytes) -> list:
    """Destinataires d'un fichier CSV (séparateur « ; », « , » ou tabulation), avec ou sans ligne de titres."""
    if len(data) > MAX_CSV:
        raise config.ConfigError("Fichier CSV : 2 Mo au plus")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("cp1252", "replace")          # export d'Excel
    first = text.split("\n", 1)[0]
    delimiter = max(";,\t", key=first.count)
    table = [[cell.strip() for cell in row] for row in csv.reader(io.StringIO(text), delimiter=delimiter) if any(c.strip() for c in row)]
    if not table:
        raise config.ConfigError("Fichier CSV vide")
    titles = [c.lower() for c in table[0]]
    where = {field: next((i for i, title in enumerate(titles) if title in names), None) for field, names in COLUMNS.items()}
    if where["address"] is None:
        if "@" not in table[0][0]:
            raise config.ConfigError("Fichier CSV : colonne « adresse » introuvable (titres acceptés : adresse, email, mail, PrimarySmtpAddress)")
        where, body = {"address": 0, "name": 1, "aliases": 2}, table
    else:
        body = table[1:]

    def cell(row, field):
        index = where[field]
        return row[index] if index is not None and index < len(row) else ""
    out = []
    for row in body:
        address = cell(row, "address").lower()
        if not address:
            continue
        found = [ldapdir._mail(a) for a in cell(row, "aliases").replace(",", " ").replace("|", " ").replace(";", " ").split()]
        out.append({"address": address, "name": cell(row, "name")[:120], "aliases": [a for a in dict.fromkeys(found) if a and a != address]})
    return out


def register(app, kit):
    kit.nav("Configuration", "directory", "Annuaire", "database", "directory_page", order=40)
    section = config.get("directory")
    app.config.setdefault("DIRECTORY_STATE", str(ldapdir.STATE_DIR))

    def read(name):
        return upd.read_json(ldapdir.Path(app.config["DIRECTORY_STATE"]) / name, None)

    def page(tab, cfg=None, error=None, status=200, **extra):
        cfg = cfg if cfg is not None else kit.load("directory")
        tabs = [(key, label, url_for("directory_page") if key == "etat" else url_for("directory_tab", tab=key)) for key, label in TABS]
        base = dict(active="directory", tab=tab, tabs=tabs, cfg=cfg, error=error, state=kit.state("directory"), section=section, sync=read("state.json"))
        if tab == "etat":
            data, query = read("ldap.json") or {"users": {}, "groups": {}}, request.args.get("q", "").strip().lower()[:100]
            smtp = config.get("smtp")
            mode = smtp.recipient_mode(kit.load("smtp"), kit.mail_config())
            covered = {a.rsplit("@", 1)[1] for a in ldapdir.addresses(data)} if data["users"] or data["groups"] else set()
            matches = [(a, u) for a, u in sorted(data["users"].items()) if not query or query in a or query in u["name"].lower() or any(query in x for x in u["aliases"])]
            base.update(users=len(data["users"]), groups=sorted(({"id": g, **v} for g, v in data["groups"].items()), key=lambda g: g["name"].lower())[:50], group_count=len(data["groups"]),
                        shown=matches[:50], match_count=len(matches), query=query, mode=mode, uncovered=[d["name"] for d in kit.mail_config()["domains"] if d["name"] not in covered])
        if tab == "saisie":
            base["people"] = people_text(cfg["recipients"]) if not isinstance(cfg["recipients"], str) else cfg["recipients"]
        return render_template(f"annuaire_{tab}.html", **{**base, **extra}), status

    @app.get("/annuaire")
    @kit.require("config.read")
    def directory_page():
        return page("etat")

    @app.get("/annuaire/<tab>")
    @kit.require("config.read")
    def directory_tab(tab):
        if tab not in dict(TABS) or tab == "etat":
            abort(404)
        if tab == "ldap" and request.args.get("modele") in section.PRESETS:     # remplit filtres et attributs sans rien enregistrer
            kind = request.args["modele"]
            return page("ldap", {**kit.load("directory"), **section.PRESETS[kind], "kind": kind}, preset=kind)
        return page(tab)

    def parse_ldap(form, current) -> dict:
        raw = {**current, "enabled": form_bool(form, "enabled"), "servers": [s for _, s in lines(form, "servers")], "verify": form_bool(form, "verify"),
               "bind_password": form.get("bind_password", ""), "alias_attributes": form.get("alias_attributes", "").replace(",", " ").split(), "private_ca": form.get("private_ca", "")}
        for key in ("kind", "port", "security", "bind_dn", "base_dn", "user_filter", "group_filter", "name_attribute", "mail_attribute", "member_attribute", "interval", "max_drop"):
            raw[key] = form_text(form, key)
        return raw

    @app.post("/annuaire/ldap")
    @kit.require("config.write")
    def directory_ldap_save():
        current = kit.load("directory")
        raw = parse_ldap(request.form, current)
        testing = "test" in request.form
        stored = "bind_password" in kit.state("directory")["secrets"]
        try:
            if testing:
                section.validate({**raw, "enabled": True})
                path = ldapdir.Path(app.config["CONSOLE_DIR"]) / "directory-test.json"
                upd.write_json_atomic(path, raw, mode=0o600)
                shown = {**current, **section.validate({**raw, "bind_password": ""})}
                return page("ldap", {**shown, "enabled": raw["enabled"]}, trial=kit.tool("spambuntu-directory", ["test"], timeout=150), typed_password=bool(raw["bind_password"]))
            if form_bool(request.form, "clear_bind_password") or not raw["bind_dn"]:
                raw["__clear__"] = ["bind_password"]
            new = section.validate(raw_without_marker(raw))
            moved = any(new[key] != current[key] for key in ldapdir.SAME_SERVER)
            if new["enabled"] and new["bind_dn"] and not new["bind_password"] and (not stored or moved or "__clear__" in raw):
                raise config.ConfigError("Saisissez le mot de passe du compte de lecture : le serveur ou le compte a changé, ou aucun n'est enregistré")
            kit.submit("directory", raw)
        except config.ConfigError as exc:
            return page("ldap", {**current, **raw}, str(exc), 422)
        return redirect(url_for("directory_page"))

    def raw_without_marker(raw):
        return {k: v for k, v in raw.items() if k != "__clear__"}

    @app.post("/annuaire/saisie")
    @kit.require("config.write")
    def directory_people_save():
        current = kit.load("directory")
        upload, text = request.files.get("csv"), request.form.get("recipients", "")
        try:
            people = parse_people(request.form)
            if upload and upload.filename:
                imported = parse_csv(upload.read(MAX_CSV + 1))
                known = {p["address"].lower() for p in imported}
                people = [p for p in people if p["address"].lower() not in known] + imported       # le fichier l'emporte sur la saisie
            raw = {**current, "recipients": people}
            raw.pop("bind_password", None)
            kit.submit("directory", raw)
        except (config.ConfigError, csv.Error) as exc:
            return page("saisie", {**current, "recipients": text}, str(exc), 422)
        return redirect(url_for("directory_tab", tab="saisie"))

    @app.post("/annuaire/synchroniser")
    @kit.require("config.write")
    def directory_sync():
        ok, message = app.config["UNIT_STARTER"](UNIT)
        kit.audit("directory.sync")
        kit.flash("success" if ok else "error", "Synchronisation lancée : actualisez la page dans quelques secondes." if ok else f"La synchronisation n'a pas pu démarrer : {message}")
        return redirect(url_for("directory_page"))

    @app.post("/annuaire/accepter")
    @kit.require("config.write")
    def directory_accept():
        result = kit.tool("spambuntu-directory", ["accept"], timeout=60)
        kit.audit("directory.accept", users=result.get("users"))
        kit.flash("success" if result.get("ok") else "error", f"Nouvelle liste acceptée : {result.get('message', '')}." if result.get("ok") else result.get("error") or result.get("message", "Opération refusée"))
        return redirect(url_for("directory_page"))
