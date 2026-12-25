"""Analyse IA : serveur Ollama, modèles, limites."""
from __future__ import annotations

from pathlib import Path

from flask import redirect, render_template, request, url_for

import spambuntu_ai as aicfg
import spambuntu_update as upd


AI_UNIT = "spambuntu-ai-apply.service"


def parse_ai_form(form) -> dict:
    """Formulaire de l'analyse IA -> demande brute (validation stricte par spambuntu_ai)."""
    def number(name, cast):
        try:
            return cast(form.get(name, "").strip().replace(",", "."))
        except ValueError:
            raise aicfg.AIError(f"Valeur numérique invalide : {name}") from None

    data = {
        "mode": form.get("mode", "off"), "endpoint": (form.get("endpoint") or "").strip(),
        "model_fast": (form.get("model_fast") or "").strip(), "model_deep": (form.get("model_deep") or "").strip(),
        "ambiguous_min": number("ambiguous_min", float), "ambiguous_max": number("ambiguous_max", float),
        "max_add": number("max_add", float), "max_calls_per_hour": number("max_calls_per_hour", int),
        "timeout_s": number("timeout_s", int),
        "internal_domains": [d.strip() for d in (form.get("internal_domains") or "").replace(",", "\n").splitlines() if d.strip()],
        "ca_pem": (form.get("ca_pem") or "").strip(), "token": form.get("token") or "",
        "clear_token": form.get("clear_token") == "on",
    }
    if data["ca_pem"] == "":
        data["ca_file"] = form.get("ca_file", "")
    return data


def register(app, kit):
    kit.nav("Protection", "ai", "Analyse IA", "ai", "ai_page", order=60)

    @app.get("/ia")
    @kit.require("config.read")
    def ai_page():
        try:
            current = aicfg.load_config(Path(app.config["AI_CONF"]))
        except aicfg.AIError:
            current = aicfg.validate({})
        state = Path(app.config["AI_STATE"])
        return render_template("ia.html", active="ai", cfg=current, status=upd.read_json(state / "ai-status.json", None),
                               pending=(state / "ai-request.json").exists(),
                               token_set=Path(app.config["AI_TOKEN"]).exists(),
                               ca_set=bool(current["ca_file"]), domains_text="\n".join(current["internal_domains"]))

    @app.post("/ia")
    @kit.require("config.write")
    def ai_save():
        try:
            new = parse_ai_form(request.form)
            check = {k: v for k, v in new.items() if k not in ("token", "clear_token", "ca_pem")}
            if new["ca_pem"]:
                check["ca_file"] = str(aicfg.CA_PATH)
            aicfg.validate(check)
            before = aicfg.load_config(Path(app.config["AI_CONF"])) if Path(app.config["AI_CONF"]).exists() else {}
        except aicfg.AIError as exc:
            kit.flash("error", f"Configuration refusée : {exc}")
            return redirect(url_for("ai_page"))
        state = Path(app.config["AI_STATE"])
        request_file = state / "ai-request.json"
        upd.write_json_atomic(request_file, new, mode=0o600)       # peut contenir le jeton
        ok, message = app.config["UNIT_STARTER"](AI_UNIT)
        if not ok:
            request_file.unlink(missing_ok=True)
            kit.flash("error", f"Impossible d'appliquer la configuration : {message}")
        else:
            kit.audit("config.update", section="ai", fields=[k for k, v in check.items() if v != before.get(k)], secrets=["token"] if new["token"] else [])
            kit.flash("success", "Configuration envoyée : application et test de connexion en cours…")
        return redirect(url_for("ai_page"))
