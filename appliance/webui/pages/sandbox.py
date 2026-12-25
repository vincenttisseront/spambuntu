"""Sandbox : analyses des pièces jointes, rapport détaillé, dépôt manuel, réglages, workers de détonation."""
from __future__ import annotations

import base64
import csv
import io
import json
import os
import re
import secrets
from pathlib import Path

from flask import Response, abort, redirect, render_template, request, url_for

import listing
import spambuntu_ai as aicfg
import spambuntu_sandbox as sb
import spambuntu_sandbox_report as reports
import spambuntu_update as upd
from kit import config, form_bool

TOOL = "spambuntu-sandboxctl"
PERIODS = (("1", "24 heures"), ("7", "7 jours"), ("30", "30 jours"), ("90", "3 mois"), ("365", "Un an"))
VERDICTS = (("", "Tous les verdicts"), ("malicious", "Malveillant"), ("suspicious", "Suspect"), ("clean", "Rien d'anormal"), ("error", "Analyse impossible"))
LEVELS = {"malicious": "risk-high", "suspicious": "warn", "clean": "ok", "error": "off", "": "off"}
STATES = {"attente": "En attente d'un worker", "cours": "Analyse en cours", "rapport": "Rapport reçu", "fini": "Terminée", "échec": "Échec"}
SOURCES = {"courrier": "Reçu par courrier", "dépôt": "Déposé à la main", "relance": "Relancée à la main"}
MESSAGE_STATES = {"prêt": ("off", "En cours de traitement"), "livré": ("ok", "Livré"), "quarantaine": ("warn", "En quarantaine"), "rejeté": ("off", "Rejeté"), "retenu": ("warn", "Retenu : analyse en cours"),
                  "libéré": ("ok", "Libéré"), "gardé": ("risk-high", "Gardé en quarantaine"), "traité": ("off", "Traité à la main"), "différé": ("off", "Différé")}
KINDS = {"office": "Document Office", "pdf": "PDF", "archive": "Archive", "script": "Script", "lnk": "Raccourci Windows", "iso": "Image disque", "html": "Page HTML",
         "executable": "Programme", "rtf": "Document RTF", "image": "Image", "other": "Autre"}
THREATS = {"downloader": "Téléchargeur", "ransomware": "Rançongiciel", "infostealer": "Vol d'informations", "backdoor": "Accès distant", "phishing": "Hameçonnage", "exploit": "Exploitation de faille",
           "dropper": "Dépose un programme", "other": "Autre menace", "none": ""}
OPINIONS = {"malicious": "malveillant", "suspicious": "suspect", "benign": "sans danger"}
FILE_OPS = {"created": "Créé", "modified": "Modifié", "deleted": "Supprimé", "encrypted": "Chiffré", "renamed": "Renommé", "simulated": "Simulé"}
INDICATORS = (("domains", "Domaines", "domaine"), ("ips", "Adresses IP", "ip"), ("urls", "Adresses web", "url"), ("sha256", "Empreintes SHA-256", "sha256"))


def defang(value: str) -> str:
    """Adresse affichée sans risque de clic ou de copie malheureuse."""
    return re.sub(r"(?i)\bhttp(s?)://", r"hxxp\1://", value).replace("@", "[@]")


def seconds(ms: int) -> str:
    return f"{ms / 1000:.1f} s".replace(".", ",") if ms < 60000 else f"{ms // 60000} min {ms % 60000 // 1000} s"


def process_tree(processes: list) -> list:
    """Processus dans l'ordre d'un arbre, avec leur profondeur (bornée : elle sert à la mise en page)."""
    by_parent, known = {}, {p["pid"] for p in processes}
    for p in processes:
        by_parent.setdefault(p["ppid"] if p["ppid"] in known and p["ppid"] != p["pid"] else 0, []).append(p)
    out, seen = [], set()

    def walk(parent, depth):
        for p in by_parent.get(parent, []):
            key = (p["pid"], p["t"], p["cmd"])
            if key in seen or len(out) >= 300:
                continue
            seen.add(key)
            out.append({**p, "depth": min(depth, 6)})
            if p["pid"] != parent and depth < 50 and not any(o["pid"] == p["pid"] for o in out[:-1]):
                walk(p["pid"], depth + 1)
    walk(0, 0)
    out += [{**p, "depth": 0} for p in processes if (p["pid"], p["t"], p["cmd"]) not in seen][: 300 - len(out)]      # boucles de parenté : jamais perdus
    return out


def timeline(report: dict, limit: int = 150) -> list:
    """Chronologie : comportements, programmes, réseau et fichiers mêlés."""
    rows = [{"t": b["t"], "kind": "alert", "level": "risk-high" if b["points"] >= 80 else "warn" if b["points"] >= 40 else "off", "text": b["title"], "detail": defang(b["evidence"][0]) if b["evidence"] else ""}
            for b in report["behaviors"] if b["points"] >= 20]
    rows += [{"t": p["t"], "kind": "play", "level": "", "text": "Commande préparée, non lancée" if p.get("simulated") else "Programme lancé" if p["ok"] else "Lancement tenté", "detail": defang(p["cmd"])} for p in report["processes"]]
    rows += [{"t": n["t"], "kind": "globe", "level": "", "text": {"dns": "Demande DNS", "simulated": "Demande réseau simulée"}.get(n["proto"], "Connexion"), "detail": defang(n["host"] or n["ip"]) if n["proto"] == "dns" else defang(n["detail"])}
             for n in report["network"]]
    rows += [{"t": f["t"], "kind": "file-search", "level": "risk-high" if f["op"] == "encrypted" else "", "text": f"Fichier {FILE_OPS[f['op']].lower()}", "detail": f["path"]} for f in report["files"]]
    return sorted(rows, key=lambda r: r["t"])[:limit]


def parse_settings(form) -> dict:
    """Formulaire des réglages -> demande brute (validée par la section)."""
    raw: dict = {k: form.get(k, "") for k in sb.CHOICES}
    for key in sb.LIMITS:
        text = (form.get(key) or "").strip()
        raw[key] = int(text) if re.fullmatch(r"-?\d{1,6}", text) else text
    for key in ("outbound", "detonation", "workers_follow", "archive_passwords", "ai_summary"):
        raw[key] = form_bool(form, key)
    for key in ("eligible_types", "detonate_types"):
        raw[key] = form.getlist(key)
    return raw


def csv_cell(value: str) -> str:
    return "'" + value if value[:1] in "=+-@\t" else value               # pas de formule dans un tableur


def register(app, kit):
    kit.nav("Menaces", "sandbox", "Sandbox", "box", "sandbox_page", order=20, permission="quarantine.read")
    app.config["MAX_CONTENT_LENGTH"] = max(app.config.get("MAX_CONTENT_LENGTH") or 0, 110 * 1024 * 1024)

    def tabs() -> list:
        items = [("analyses", "Analyses", url_for("sandbox_page"))]
        if kit.can("config.read"):
            items += [("reglages", "Réglages", url_for("sandbox_settings")), ("workers", "Workers", url_for("sandbox_workers"))]
        return items

    def tool(*args, timeout: int = 60) -> dict:
        return kit.tool(TOOL, list(args), timeout)

    common = dict(active="sandbox", LEVELS=LEVELS, STATES=STATES, SOURCES=SOURCES, KINDS=KINDS, MESSAGE_STATES=MESSAGE_STATES, VERDICT_LABELS=reports.VERDICT_LABELS)

    # ------------------------------------------------------------------ analyses

    @app.get("/sandbox")
    @kit.require("quarantine.read")
    def sandbox_page():
        f = {"verdict": request.args.get("verdict", ""), "jours": request.args.get("jours", "30"), "q": listing.text_arg(request.args, "q"),
             "actives": "1" if request.args.get("actives") == "1" else "", "page": listing.page_arg(request.args)}
        f["verdict"] = f["verdict"] if f["verdict"] in dict(VERDICTS) else ""
        f["jours"] = f["jours"] if f["jours"] in dict(PERIODS) else "30"
        args = ["list", "--days", f["jours"], "--page", f["page"]]
        args += ["--verdict", f["verdict"]] if f["verdict"] else []
        args += [f"--text={f['q']}"] if f["q"] else []
        args += ["--active"] if f["actives"] else []
        result = tool(*args)
        total, per_page = int(result.get("total", 0)), int(result.get("per_page", 50))
        pages = max(1, -(-total // per_page))
        first = (f["page"] - 1) * per_page
        rows = result.get("analyses", [])
        pager = {"page": min(f["page"], pages), "pages": pages, "total": total, "first": first + 1 if rows else 0, "last": first + len(rows)}

        def params(**over):
            defaults = {"verdict": "", "jours": "30", "q": "", "actives": "", "page": 1}
            return {k: v for k, v in {**f, **over}.items() if v != defaults[k]}
        return render_template("sandbox.html", tabs=tabs(), tab="analyses", f=f, params=params, periods=PERIODS, verdicts=VERDICTS, rows=rows, pager=pager, seconds=seconds,
                               counts=result.get("counts", {}), alive=result.get("alive", 0), error=None if result.get("ok") else result.get("error", "Le sandbox ne répond pas"),
                               cfg=kit.load("sandbox"), has_filters=bool(set(params(page=1)) - {"jours"}), **common)

    @app.post("/sandbox/deposer")
    @kit.require("quarantine.act")
    def sandbox_submit():
        upload = request.files.get("file")
        if upload is None or not upload.filename:
            kit.flash("error", "Choisissez un fichier à analyser")
            return redirect(url_for("sandbox_page"))
        name = sb.clean_name(re.split(r"[/\\]", upload.filename)[-1]).lstrip("-") or "fichier"
        directory = Path(app.config["CONSOLE_DIR"]) / "sandbox-depot"
        directory.mkdir(mode=0o750, parents=True, exist_ok=True)
        path = directory / f"{secrets.token_hex(16)}.depot"
        try:
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as fh:
                upload.save(fh)
            result = tool("submit", name, "--file", path, "--actor", kit.actor())
        finally:
            path.unlink(missing_ok=True)
        if not result.get("ok"):
            kit.flash("error", f"Fichier non analysé : {result.get('error', 'échec')}")
            return redirect(url_for("sandbox_page"))
        kit.audit("sandbox.submit", analysis=result["id"])
        kit.flash("success", "Ce fichier avait déjà été analysé : voici son rapport" if result.get("known") else "Fichier déposé : l'analyse commence dès qu'un worker est libre")
        return redirect(url_for("sandbox_report", ident=result["id"]))

    def fetch(ident: int) -> dict:
        result = tool("report", ident)
        if not result.get("ok"):
            if "introuvable" in str(result.get("error", "")):
                abort(404)
            abort(503)
        return result["analysis"]

    @app.get("/sandbox/analyse/<int:ident>")
    @kit.require("quarantine.read")
    def sandbox_report(ident):
        a = fetch(ident)
        report = a.get("report")
        extra = {"tree": process_tree(report["processes"]), "timeline": timeline(report)} if report else {}
        files = kit.load("attachments")
        extra["policy"] = next((name for name in ("allowed", "blocked") if any(h["sha256"] == a["sha256"] for h in files[f"{name}_hashes"])), "") if files["enabled"] else ""
        return kit.no_store(render_template("sandbox_analyse.html", a=a, r=report, seconds=seconds, defang=defang, engines=reports.ENGINES, indicators=INDICATORS, ops=FILE_OPS, threats=THREATS,
                                            opinions=OPINIONS, detonation=kit.load("sandbox")["detonation"], **extra, **common))

    @app.get("/sandbox/analyse/<int:ident>/apercu.png")
    @kit.require("quarantine.read")
    def sandbox_preview(ident):
        result = tool("preview", ident)
        try:
            png = reports.clean_png(base64.b64decode(result.get("png", ""), validate=True))      # l'image vient de la microVM : reconstruite encore une fois ici
        except ValueError:
            png = b""
        if not png:
            abort(404)
        return Response(png, mimetype="image/png", headers={"Cache-Control": "private, max-age=600", "X-Content-Type-Options": "nosniff"})

    @app.get("/sandbox/analyse/<int:ident>/indicateurs.<fmt>")
    @kit.require("quarantine.read")
    def sandbox_indicators(ident, fmt):
        if fmt not in ("json", "csv"):
            abort(404)
        a = fetch(ident)
        if not a.get("report"):
            abort(404)
        found, name = a["report"]["indicators"], f"sandbox-{ident}-indicateurs.{fmt}"
        if fmt == "json":
            body = json.dumps({"analysis": ident, "sha256": a["sha256"], "file": a["name"], "verdict": a["verdict"], "score": a["score"], "attack": a["report"]["attack"], "indicators": found}, ensure_ascii=False, indent=2)
        else:
            out = io.StringIO()
            writer = csv.writer(out, delimiter=";")
            writer.writerow(["type", "valeur", "analyse", "verdict"])
            for key, _, label in INDICATORS:
                writer.writerows([label, csv_cell(v), ident, a["verdict"]] for v in found[key])
            body = "\ufeff" + out.getvalue()                              # marque d'ordre : Excel lit alors l'UTF-8
        return Response(body, mimetype="application/json" if fmt == "json" else "text/csv", headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})

    @app.post("/sandbox/analyse/<int:ident>/relancer")
    @kit.require("quarantine.act")
    def sandbox_rerun(ident):
        result = tool("rerun", ident, "--actor", kit.actor())
        if not result.get("ok"):
            kit.flash("error", f"Analyse non relancée : {result.get('error', 'échec')}")
            return redirect(url_for("sandbox_report", ident=ident))
        kit.audit("sandbox.rerun", analysis=ident)
        kit.flash("success", "Nouvelle analyse demandée")
        return redirect(url_for("sandbox_report", ident=result["id"]))

    # ------------------------------------------------------------------ réglages

    def settings_page(cfg, error=None, status=200):
        try:
            ai_mode = aicfg.load_config(Path(app.config["AI_CONF"]))["mode"]
        except aicfg.AIError:
            ai_mode = "off"
        return render_template("sandbox_reglages.html", tabs=tabs(), tab="reglages", cfg=cfg, state=kit.state("sandbox"), error=error, groups=sb.GROUPS, ai_mode=ai_mode,
                               quarantine_enabled=kit.mail_config()["quarantine_enabled"], **common), status

    @app.get("/sandbox/reglages")
    @kit.require("config.read")
    def sandbox_settings():
        return settings_page(kit.load("sandbox"))

    @app.post("/sandbox/reglages")
    @kit.require("config.write")
    def sandbox_save():
        raw = parse_settings(request.form)
        try:
            kit.submit("sandbox", raw)
        except config.ConfigError as exc:
            return settings_page({**kit.load("sandbox"), **raw}, str(exc), 422)
        return redirect(url_for("sandbox_settings"))

    # ------------------------------------------------------------------ workers

    def workers_page(code=None):
        result = tool("workers")
        host = re.sub(r":\d+$", "", request.host) if not request.host.startswith("[") else request.host.split("]")[0] + "]"
        return kit.no_store(render_template("sandbox_workers.html", tabs=tabs(), tab="workers", workers=result.get("workers", []), gateway_version=upd.version_label(str(result.get("version", ""))), label=upd.version_label, follow=result.get("follow", True), pairing=result.get("pairing"), code=code, gateway=host,
                                            error=None if result.get("ok") else result.get("error", "Le sandbox ne répond pas"), cfg=kit.load("sandbox"), engines=reports.ENGINES, **common))

    @app.get("/sandbox/workers")
    @kit.require("config.read")
    def sandbox_workers():
        return workers_page()

    @app.post("/sandbox/workers/appairer")
    @kit.require("config.write")
    def sandbox_pair():
        result = tool("pair", "--actor", kit.actor())
        if not result.get("ok"):
            kit.flash("error", f"Code non généré : {result.get('error', 'échec')}")
            return redirect(url_for("sandbox_workers"))
        kit.audit("sandbox.pair")
        return workers_page(code=result)                       # affiché une seule fois : seule son empreinte est conservée

    @app.post("/sandbox/workers/<int:ident>/<action>")
    @kit.require("config.write")
    def sandbox_worker_action(ident, action):
        command = {"revoquer": "revoke", "retirer": "forget", "mettre-a-jour": "update-worker"}.get(action)
        if command is None:
            abort(404)
        if command == "revoke" and request.form.get("confirm") != "on":
            kit.flash("error", "Cochez la case de confirmation pour révoquer ce worker")
            return redirect(url_for("sandbox_workers"))
        result = tool(command, ident, *(["--actor", kit.actor()] if command == "update-worker" else []))
        if result.get("ok"):
            kit.audit(f"sandbox.{command}", worker=ident)
        kit.flash("success" if result.get("ok") else "error", result.get("message") or result.get("error") or "Échec")
        return redirect(url_for("sandbox_workers"))
