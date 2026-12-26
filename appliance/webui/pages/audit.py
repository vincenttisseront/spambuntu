"""Journal d'audit : consultation, contrôle de la chaîne, export CSV. Le journal lui-même appartient à root."""
from __future__ import annotations

import csv
import io
import time

from flask import render_template, request

import listing
from kit import config
from spambuntu_accounts import PERMISSIONS
from spambuntu_audit import LABELS

RIGHT = "admin.users"
FAMILIES = (("login", "Connexions"), ("session", "Sessions"), ("access", "Refus"), ("account", "Comptes"), ("role", "Rôles"), ("policy", "Règles d'accès"),
            ("token", "Jetons d'API"), ("config", "Réglages"), ("quarantine", "Quarantaine"), ("archive", "Archive"), ("awareness", "Sensibilisation"), ("queue", "File d'attente"), ("service", "Services"),
            ("system", "Machine"), ("backup", "Sauvegardes"), ("alert", "Alertes"), ("siem", "Export SIEM"), ("audit", "Journal d'audit"), ("node", "Nœuds"), ("console", "Autres actions"))
PERIODS = {**listing.PERIODS, "90j": 90 * 86400}
PERIOD_NAMES = (*listing.PERIOD_NAMES, ("90j", "90 jours"))
KEYS = {"user": "compte", "role": "rôle", "name": "nom", "fields": "champs", "section": "section", "permission": "droit", "path": "adresse", "reason": "motif",
        "ids": "messages", "learn": "apprentissage", "danger": "message dangereux", "refused": "refusé", "seconds": "durée (s)", "count": "nombre", "unit": "service",
        "page": "page", "recovery_left": "codes restants", "double": "second facteur", "permissions": "droits", "secrets": "secrets remplacés", "cleared": "secrets effacés",
        "method": "méthode", "days": "jours", "months": "mois", "files": "fichiers", "groups": "contenu", "file": "fichier", "domain": "domaine", "action": "action",
        "criteria": "critères", "model": "modèle", "names": "nominatif", "address": "adresse", "from": "du", "to": "au", "from_version": "version d'origine", "host": "machine d'origine", "rows": "lignes", "version": "version",
        "node": "nœud",
        "command": "commande", "quota_mb": "quota (Mo)", "enabled": "actif", "targets": "destinations", "hostname": "nom d'hôte", "domains": "domaines", "error": "erreur"}
HIDDEN = {"login.ok": {"role"}, "access.denied": {"method"}}


def describe(entry: dict, roles: dict | None = None) -> str:
    """Détail lisible d'un événement, sur une ligne. `roles` : pour afficher leur nom plutôt que leur identifiant."""
    parts = []
    for key, value in (entry.get("detail") or {}).items():
        if key in HIDDEN.get(entry.get("event"), ()) or value in (None, "", [], False):
            continue
        if key == "section":
            module = config.sections().get(value)
            value = {"mail": "Messagerie", "ai": "Analyse IA", "boxes": "Nœud Boîtes"}.get(value) or (module.TITLE if module else value)
        if key in ("permission", "permissions"):
            value = [PERMISSIONS.get(v, v) for v in (value if isinstance(value, list) else [value])]
        elif key == "role":
            value = ((roles or {}).get(value) or {}).get("name", value)
        if isinstance(value, dict):
            value = [f"{KEYS.get(k, k)} {v}" for k, v in value.items()]
        text = "oui" if value is True else (", ".join(str(v) for v in value) if isinstance(value, list) else str(value))
        parts.append(f"{KEYS.get(key, key)} : {text}")
    return " · ".join(parts)


def csv_cell(value) -> str:
    """Texte inoffensif dans un tableur : une cellule ne commence jamais par un signe interprété comme une formule."""
    text = str(value if value is not None else "")
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def register(app, kit):
    kit.nav("Système", "audit", "Journal d'audit", "clipboard", "audit_page", order=20, permission=RIGHT)

    def filters(args) -> dict:
        family, period = args.get("type", ""), args.get("periode", "30j")
        return {"q": listing.text_arg(args, "q"), "compte": listing.text_arg(args, "compte", 60), "type": family if family in dict(FAMILIES) else "",
                "periode": period if period in PERIODS else "30j", "page": listing.page_arg(args)}

    def query(f, **extra) -> dict:
        horizon = PERIODS[f["periode"]]
        return app.config["AUDIT_RUNNER"]("list", {"since": time.time() - horizon if horizon else 0, "actor": f["compte"], "event": f["type"], "text": f["q"], **extra})

    @app.get("/audit")
    @kit.require(RIGHT)
    def audit_page():
        f = filters(request.args)
        result = query(f, verify=True)
        entries, pager = listing.paginate(result.get("entries", []), f["page"])
        rows = [{**e, "label": LABELS.get(e["event"], e["event"]), "text": describe(e, kit.view.get()["roles"]),
                 "level": "bad" if e["event"] in ("login.fail", "login.blocked", "login.totp_fail", "access.denied", "access.network", "backup.open_fail") else ""}
                for e in entries]
        params = lambda **over: {k: v for k, v in {**f, **over}.items() if v not in ("", None) and {"periode": "30j", "page": 1}.get(k) != v}  # noqa: E731
        return kit.no_store(render_template("audit.html", active="audit", rows=rows, flt=f, pager=pager, params=params, families=FAMILIES, periods=PERIOD_NAMES,
                                            actors=result.get("actors", []), chain=result.get("chain"), truncated=result.get("truncated"), error=result.get("error")))

    @app.get("/audit/export.csv")
    @kit.require(RIGHT)
    def audit_export():
        result = query(filters(request.args), limit=50000)
        if not result.get("ok"):
            return kit.no_store(result.get("error", "Journal indisponible"), 503)
        out = io.StringIO()
        writer = csv.writer(out, delimiter=";")
        writer.writerow(["numero", "date", "compte", "adresse", "evenement", "libelle", "detail", "empreinte"])
        for e in result["entries"]:
            writer.writerow([csv_cell(v) for v in (e["n"], time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["t"])), e["actor"], e["ip"], e["event"],
                                                   LABELS.get(e["event"], ""), describe(e, kit.view.get()["roles"]), e["hash"])])
        kit.audit("audit.export", rows=len(result["entries"]))
        response = app.response_class("\ufeff" + out.getvalue(), mimetype="text/csv")
        response.headers["Content-Disposition"] = f'attachment; filename="audit-{time.strftime("%Y%m%d")}.csv"'
        response.headers["Cache-Control"] = "no-store"
        return response
