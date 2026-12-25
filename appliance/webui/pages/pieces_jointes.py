"""Pièces jointes : politique par famille, noms et tailles, exceptions, empreintes, limites, essai d'un fichier."""
from __future__ import annotations

import base64
import http.client
import json
import re
import sys
from pathlib import Path

from flask import abort, redirect, render_template, request, url_for

from kit import config, form_bool, form_lines, form_text

sys.path.append(str(Path(__file__).resolve().parents[2] / "files"))
import spambuntu_files as files  # noqa: E402

SECTION = "attachments"
TEST_MAX_MB = 40
TABS = (("politique", "Politique"), ("noms", "Noms et tailles"), ("exceptions", "Exceptions"), ("empreintes", "Empreintes"), ("analyse", "Analyse"), ("essai", "Tester un fichier"))
GROUPS = (
    ("Fichiers qui s'exécutent", ("executable", "script", "shortcut", "disk_image")),
    ("Documents", ("office_macro", "office", "pdf_active", "pdf", "html", "onenote")),
    ("Archives", ("archive_encrypted", "archive_unreadable", "archive")),
    ("Autres", ("message", "media", "text", "unknown")),
)
VERDICTS = {"malicious": ("error", "Malveillant"), "suspicious": ("warn", "Suspect"), "clean": ("ok", "Rien d'anormal")}


def filed(path: str, body: bytes | None = None, headers: dict | None = None, timeout: float = 3.0) -> dict:
    """Appelle le service local d'analyse. Ne lève jamais : {"ok": False, "error": ...} s'il ne répond pas."""
    try:
        conn = http.client.HTTPConnection("127.0.0.1", 11342, timeout=timeout)
        try:
            conn.request("POST" if body is not None else "GET", path, body=body, headers=headers or {})
            data = json.loads(conn.getresponse().read(16 * 1024 * 1024))
        finally:
            conn.close()
        return data if isinstance(data, dict) else {"ok": False, "error": "réponse inattendue"}
    except (OSError, ValueError, http.client.HTTPException):
        return {"ok": False, "error": "le service d'analyse ne répond pas"}


def hash_lines(text: str) -> list:
    """« empreinte  note » par ligne -> [{"sha256", "note"}]"""
    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            digest, _, note = line.partition(" ")
            out.append({"sha256": digest.strip().lower(), "note": re.sub(r"\s+", " ", note).strip(" -:;")})
    return out


def register(app, kit):
    kit.nav("Protection", "files", "Pièces jointes", "paperclip", "files_page", order=30)
    app.config.setdefault("FILED_CLIENT", filed)
    if not app.config.get("MAX_CONTENT_LENGTH"):
        app.config["MAX_CONTENT_LENGTH"] = 64 * 1024 * 1024         # aucune requête de la console n'a besoin de plus
    section = config.get(SECTION)

    def page(tab, cfg, error=None, status=200, **extra):
        service = app.config["FILED_CLIENT"]("/ping")
        return render_template("pieces_jointes.html", active="files", tab=tab, tabs=[(k, label, url_for("files_page", onglet=k if k != "politique" else None)) for k, label in TABS],
                               cfg=cfg, state=kit.state(SECTION), error=error, service_ok=service.get("status") == "ok", families=files.ft.FAMILIES, groups=GROUPS,
                               actions=list(files.ACTIONS.items()), effects=list(section.VERDICT_EFFECTS.items()), verdicts=VERDICTS, test_max=TEST_MAX_MB, **extra), status

    @app.get("/pieces-jointes")
    @kit.require("config.read")
    def files_page():
        tab = request.args.get("onglet", "politique")
        if tab not in dict(TABS):
            abort(404)
        extra = {}
        if tab == "analyse":
            extra["service"] = app.config["FILED_CLIENT"]("/status", timeout=8.0)
        return page(tab, kit.load(SECTION), **extra)

    def parse(tab, form, cfg):
        """Champs d'un onglet -> réglages modifiés (la validation est faite par la section)."""
        if tab == "politique":
            return {"enabled": form_bool(form, "enabled"), "policy": {family: form.get(f"policy_{family}", cfg["policy"][family]) for family in files.ft.FAMILIES},
                    "static_malicious": form.get("static_malicious", ""), "static_suspicious": form.get("static_suspicious", "")}
        if tab == "noms":
            out = {key: form_lines(form, key) for key in ("blocked_extensions", "allowed_extensions", "blocked_names")}
            out.update({key: form.get(key, "") for key in ("blocked_extensions_action", "blocked_names_action", "max_size_action", "max_count_action", "mismatch_action",
                                                           "double_extension_action", "rtlo_action")})
            return {**out, "max_size_mb": form_text(form, "max_size_mb", "0"), "max_count": form_text(form, "max_count", "0")}
        if tab == "empreintes":
            return {"blocked_hashes": hash_lines(form.get("blocked_hashes") or ""), "allowed_hashes": hash_lines(form.get("allowed_hashes") or ""),
                    "blocked_hashes_action": form.get("blocked_hashes_action", "")}
        return {"open_passwords": form_bool(form, "open_passwords"), "incomplete_action": form.get("incomplete_action", ""), **{key: form_text(form, key) for key in ("max_depth", "max_files", "max_file_mb", "max_unpacked_mb", "timeout_s", "cache_hours")}}

    @app.post("/pieces-jointes/<any(politique, noms, empreintes, analyse):tab>")
    @kit.require("config.write")
    def files_save(tab):
        cfg = kit.load(SECTION)
        new = {**cfg, **parse(tab, request.form, cfg)}
        try:
            kit.submit(SECTION, dict(new))
        except config.ConfigError as exc:
            texts = {"blocked_hashes_text": request.form.get("blocked_hashes"), "allowed_hashes_text": request.form.get("allowed_hashes")} if tab == "empreintes" else {}
            return page(tab, new, str(exc), 422, **texts)
        return redirect(url_for("files_page", onglet=tab if tab != "politique" else None))

    # ------------------------------------------------------------------ exceptions

    @app.post("/pieces-jointes/exceptions/ajouter")
    @kit.require("config.write")
    def files_exception_add():
        cfg = kit.load(SECTION)
        entry = {"type": request.form.get("type", ""), "value": form_text(request.form, "value"), "families": [f for f in request.form.getlist("families") if f in files.ft.FAMILIES]}
        try:
            clean = section.validate({**cfg, "exceptions": [*cfg["exceptions"], entry]})
            if len(clean["exceptions"]) == len(cfg["exceptions"]):
                raise config.ConfigError("Cette exception existe déjà")
            kit.submit(SECTION, clean, "Exception ajoutée : application en cours…")
        except config.ConfigError as exc:
            return page("exceptions", cfg, str(exc), 422, entry=entry)
        return redirect(url_for("files_page", onglet="exceptions"))

    @app.post("/pieces-jointes/exceptions/retirer")
    @kit.require("config.write")
    def files_exception_remove():
        cfg = kit.load(SECTION)
        key = (request.form.get("type"), request.form.get("value"), request.form.get("families", ""))
        kept = [e for e in cfg["exceptions"] if (e["type"], e["value"], ",".join(e["families"])) != key]
        if len(kept) == len(cfg["exceptions"]):
            kit.flash("warning", "Cette exception n'existe plus.")
        else:
            kit.submit(SECTION, {**cfg, "exceptions": kept}, f"Exception retirée pour {key[1]} : application en cours…")
        return redirect(url_for("files_page", onglet="exceptions"))

    # ------------------------------------------------------------------ essai

    def detonated(result) -> dict:
        """{empreinte: analyse du sandbox} pour les fichiers déjà ouverts dans la machine isolée : les deux pages disent la même chose."""
        sandbox = kit.load("sandbox")
        hashes = list(dict.fromkeys(f["sha256"] for f in result.get("files", []) if f.get("sha256")))[:50]
        if not hashes or not sandbox["detonation"] or sandbox["mode"] == "off":
            return {}
        found = kit.tool("spambuntu-sandboxctl", ["lookup", *(x for h in hashes for x in ("--sha256", h))])
        return {a["sha256"]: a for a in found.get("analyses", [])}

    @app.post("/pieces-jointes/essai")
    @kit.require("config.read")
    def files_test():
        cfg = kit.load(SECTION)
        upload = request.files.get("file")
        if upload is None or not upload.filename:
            return page("essai", cfg, "Choisissez un fichier à analyser.", 422)
        data = upload.stream.read(TEST_MAX_MB * 1024 * 1024 + 1)
        if len(data) > TEST_MAX_MB * 1024 * 1024:
            return page("essai", cfg, f"Fichier trop gros : {TEST_MAX_MB} Mo au plus.", 422)
        if not data:
            return page("essai", cfg, "Ce fichier est vide.", 422)
        encode = lambda text: base64.b64encode(text.encode("utf-8", "replace")).decode()     # noqa: E731
        password = form_text(request.form, "password")[:64]
        result = app.config["FILED_CLIENT"]("/test", body=data, headers={"X-Name": encode(upload.filename[:200]), "X-Text": encode(f"mot de passe : {password}" if password else "")},
                                            timeout=28.0)
        if not result.get("ok"):
            return page("essai", cfg, f"L'analyse n'a pas abouti : {result.get('error', 'erreur inconnue')}.", 502)
        return kit.no_store(*page("essai", cfg, result=result, detonated=detonated(result), tested=files.ft.clean_name(upload.filename), waiting=kit.state(SECTION)["pending"]))

    @app.errorhandler(413)
    def too_large(_exc):
        return page("essai", kit.load(SECTION), f"Fichier trop gros : {TEST_MAX_MB} Mo au plus.", 413) if request.path.startswith("/pieces-jointes") else ("Requête trop volumineuse", 413)
