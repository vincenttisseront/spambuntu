"""Antivirus et YARA : ClamAV, signatures, règles YARA fournies et personnalisées."""
from __future__ import annotations

import re
import sys
import time
from pathlib import Path

from flask import abort, redirect, render_template, request, url_for

from kit import config, form_bool, form_text

sys.path.append(str(Path(__file__).resolve().parents[2] / "files"))
import spambuntu_yara as yr  # noqa: E402

SECTION = "antivirus"
UPDATE_UNIT = "spambuntu-clamav-update.service"
TABS = (("clamav", "ClamAV"), ("signatures", "Signatures"), ("yara", "Règles YARA"))
ACTIONS = [("quarantine", "Quarantaine"), ("reject", "Rejeter"), ("tag", "Marquer le message"), ("observe", "Observer, sans effet")]
DOUBTFUL = [("observe", "Observer, sans effet"), ("tag", "Marquer le message"), ("quarantine", "Quarantaine")]
SUSPICIOUS = [("observe", "Observer, sans effet"), ("signal", "Signaler aux règles (30 points sur 100)"), ("tag", "Marquer le message"), ("quarantine", "Quarantaine")]
SEVERITY_LEVEL = {"malicious": "error", "suspicious": "warn", "observe": "off"}
TEMPLATE = '''rule Exemple_Document_Interne
{
    meta:
        description = "Ce que cette règle détecte, affiché dans la console"
        gravite = "suspect"
    strings:
        $texte = "texte à rechercher" nocase
    condition:
        $texte
}
'''


def age(seconds: float) -> str:
    """Âge en clair : « 3 heures », « 2 jours »."""
    hours = max(0, int((time.time() - seconds) // 3600))
    if hours < 1:
        return "moins d'une heure"
    if hours < 48:
        return f"{hours} heure{'s' if hours > 1 else ''}"
    return f"{hours // 24} jours"


def summary(status: dict) -> dict:
    """État de ClamAV en une phrase et une explication : {"level", "title", "detail"}."""
    if not status.get("ok"):
        return {"level": "warn", "title": "État de ClamAV inconnu", "detail": status.get("error", "Le programme d'état ne répond pas.")}
    without = "En attendant, le courrier est livré et reste contrôlé par la politique des pièces jointes, l'analyse des fichiers piégés et YARA."
    if not status["enabled"]:
        if status["mode"] == "auto":
            return {"level": "off", "title": "ClamAV est à l'arrêt : mémoire insuffisante",
                    "detail": f"Cette machine a {status['memory_mb'] / 1024:.1f} Go de mémoire. ClamAV en occupe environ 1,3 Go ; en mode automatique, il démarre à partir de "
                              f"{status['min_memory_mb'] / 1024:.1f} Go. {without}"}
        return {"level": "off", "title": "ClamAV est désactivé", "detail": "Les autres contrôles des pièces jointes restent actifs."}
    if not status["ready"]:
        return {"level": "warn", "title": "ClamAV attend ses premières signatures",
                "detail": "Il ne peut pas démarrer sans base de signatures. La passerelle doit pouvoir joindre database.clamav.net en HTTPS, un proxy ou un miroir (onglet Signatures) ; "
                          f"il démarrera seul, au plus cinq minutes après leur arrivée. {without}"}
    if not status["clamd"]:
        return {"level": "warn", "title": "ClamAV démarre", "detail": f"Le chargement des signatures prend une à deux minutes. {without}"}
    old = time.time() - status["built"] if status["built"] else 0
    count = f"{status['signatures']:,}".replace(",", "\u202f")
    detail = f"{status['version'] or 'clamd'}, {count} signature{'s' if status['signatures'] > 1 else ''}"
    if old > 7 * 86400:
        return {"level": "error", "title": "ClamAV est actif, mais ses signatures sont périmées", "detail": f"{detail}, base vieille de {age(status['built'])}. Vérifiez les mises à jour (onglet Signatures)."}
    if old > 3 * 86400:
        return {"level": "warn", "title": "ClamAV est actif, ses signatures vieillissent", "detail": f"{detail}, base vieille de {age(status['built'])}."}
    return {"level": "ok", "title": "ClamAV est actif", "detail": f"{detail}, base vieille de {age(status['built'])}." if status["built"] else detail + "."}


def register(app, kit):
    kit.nav("Protection", "antivirus", "Antivirus et YARA", "biohazard", "antivirus_page", order=35)

    def common(tab, cfg, error=None):
        return {"active": "antivirus", "tab": tab, "tabs": [(k, label, url_for("antivirus_page", onglet=k if k != "clamav" else None)) for k, label in TABS], "cfg": cfg,
                "state": kit.state(SECTION), "error": error, "severities": yr.SEVERITIES, "levels": SEVERITY_LEVEL}

    def page(tab, cfg, error=None, status=200):
        extra = {}
        if tab in ("clamav", "signatures"):
            state = kit.tool("spambuntu-clamav", ["status"], timeout=20)
            extra = {"clam": state, "summary": summary(state), "age": age}
        else:
            rules = yr.catalogue()
            families: dict = {}
            for rule in rules:
                families.setdefault(rule["family"], []).append(rule)
            client = app.config.get("FILED_CLIENT")
            engine = client("/status", timeout=8.0) if client else {"ok": False}
            extra = {"families": families, "total": len(rules), "off": len(cfg["yara_disabled"]), "engine": engine if engine.get("ok") else None,
                     "sets": [{**item, "count": len(re.findall(r"^\s*(?:(?:private|global)\s+)*rule\s+\w+", item["source"], re.M))} for item in cfg["yara_custom"]]}
        return render_template("antivirus.html", **common(tab, cfg, error), choices={"action": ACTIONS, "doubtful": DOUBTFUL, "suspicious": SUSPICIOUS}, **extra), status

    @app.get("/antivirus")
    @kit.require("config.read")
    def antivirus_page():
        tab = request.args.get("onglet", "clamav")
        if tab not in dict(TABS):
            abort(404)
        return page(tab, kit.load(SECTION))

    def parse(tab, form, cfg):
        if tab == "clamav":
            return {**{k: form.get(k, "") for k in ("clamav", "clamav_action", "clamav_doubtful", "clamav_reload")}, "clamav_max_mb": form_text(form, "clamav_max_mb"),
                    **{k: form_bool(form, k) for k in ("clamav_macros", "clamav_encrypted", "clamav_heuristics", "clamav_pua")}}
        if tab == "signatures":
            return {"updates": form_bool(form, "updates"), "updates_per_day": form_text(form, "updates_per_day"), "mirror": form_text(form, "mirror"),
                    "custom_urls": [u.strip() for u in (form.get("custom_urls") or "").splitlines() if u.strip() and not u.strip().startswith("#")],
                    "proxy_host": form_text(form, "proxy_host"), "proxy_port": form_text(form, "proxy_port", "3128"), "proxy_user": form_text(form, "proxy_user"),
                    "proxy_password": form.get("proxy_password") or ""}
        chosen = set(form.getlist("rules"))
        return {"yara_enabled": form_bool(form, "yara_enabled"), "yara_malicious": form.get("yara_malicious", ""), "yara_suspicious": form.get("yara_suspicious", ""),
                "yara_disabled": [r["name"] for r in yr.catalogue() if r["name"] not in chosen]}

    @app.post("/antivirus/<any(clamav, signatures, yara):tab>")
    @kit.require("config.write")
    def antivirus_save(tab):
        cfg = kit.load(SECTION)
        new = {**cfg, **parse(tab, request.form, cfg)}
        clear = ["proxy_password"] if tab == "signatures" and form_bool(request.form, "clear_proxy_password") else []
        try:
            kit.submit(SECTION, {**new, "__clear__": clear})
        except config.ConfigError as exc:
            return page(tab, {**new, "proxy_password": ""}, str(exc), 422)
        return redirect(url_for("antivirus_page", onglet=tab if tab != "clamav" else None))

    @app.post("/antivirus/mettre-a-jour")
    @kit.require("system.write")
    def antivirus_update():
        ok, message = app.config["UNIT_STARTER"](UPDATE_UNIT)
        if ok:
            kit.audit("clamav.update")
            kit.flash("info", "Téléchargement des signatures lancé. Rechargez cette page dans une minute pour voir le résultat.")
        else:
            kit.flash("error", f"Impossible de lancer la mise à jour : {message}")
        return redirect(url_for("antivirus_page", onglet="signatures"))

    # ------------------------------------------------------------------ jeux de règles personnalisés

    def editor(item, original, error=None, status=200):
        return render_template("antivirus_regles.html", **common("yara", kit.load(SECTION), error), item=item, original=original, modules=yr.MODULES), status

    @app.get("/antivirus/yara/jeu")
    @kit.require("config.read")
    def yara_edit():
        name = request.args.get("nom", "")
        if not name:
            return editor({"name": "", "enabled": True, "severity": "suspicious", "source": TEMPLATE}, "")
        item = next((i for i in kit.load(SECTION)["yara_custom"] if i["name"] == name), None)
        if item is None:
            abort(404)
        return editor(item, name)

    @app.post("/antivirus/yara/jeu")
    @kit.require("config.write")
    def yara_save():
        cfg, original = kit.load(SECTION), request.form.get("original", "")
        item = {"name": form_text(request.form, "name"), "enabled": form_bool(request.form, "enabled"), "severity": request.form.get("severity", ""), "source": request.form.get("source") or ""}
        upload = request.files.get("file")
        if upload is not None and upload.filename:                  # dépôt d'un fichier .yar : son texte remplace la saisie
            data = upload.stream.read(yr.MAX_SOURCE + 1)
            if len(data) > yr.MAX_SOURCE:
                return editor(item, original, f"Fichier trop gros : {yr.MAX_SOURCE // 1024} Ko au plus.", 422)
            item["source"] = data.decode("utf-8", "replace")
            item["name"] = item["name"] or re.sub(r"[^\w .'()-]", " ", upload.filename.rsplit(".", 1)[0]).strip()[:60]
        sets = cfg["yara_custom"]
        if original:
            if not any(i["name"] == original for i in sets):
                return editor(item, "", "Ce jeu de règles n'existe plus : il sera enregistré comme un nouveau jeu.", 409)
            sets = [item if i["name"] == original else i for i in sets]
        else:
            sets = [*sets, item]
        try:
            kit.submit(SECTION, {**cfg, "yara_custom": sets}, f"Jeu de règles « {item['name']} » contrôlé et enregistré : application en cours…")
        except config.ConfigError as exc:
            return editor(item, original, str(exc), 422)
        return redirect(url_for("antivirus_page", onglet="yara"))

    @app.post("/antivirus/yara/<any(activer, desactiver, supprimer):action>")
    @kit.require("config.write")
    def yara_action(action):
        cfg, name = kit.load(SECTION), request.form.get("name", "")
        if not any(i["name"] == name for i in cfg["yara_custom"]):
            kit.flash("warning", "Ce jeu de règles n'existe plus.")
            return redirect(url_for("antivirus_page", onglet="yara"))
        if action == "supprimer":
            if not form_bool(request.form, "confirm"):
                kit.flash("warning", "Cochez la confirmation pour supprimer ce jeu de règles.")
                return redirect(url_for("yara_edit", nom=name))
            sets, done = [i for i in cfg["yara_custom"] if i["name"] != name], "supprimé"
        else:
            sets, done = [{**i, "enabled": action == "activer"} if i["name"] == name else i for i in cfg["yara_custom"]], "activé" if action == "activer" else "désactivé"
        try:
            kit.submit(SECTION, {**cfg, "yara_custom": sets}, f"Jeu de règles « {name} » {done} : application en cours…")
        except config.ConfigError as exc:
            kit.flash("error", str(exc))
        return redirect(url_for("antivirus_page", onglet="yara"))
