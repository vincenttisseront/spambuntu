"""Analyse IA : serveur Ollama, modèles, déclencheurs, exclusions ; qualité, évaluation, contexte des expéditeurs, exemples."""
from __future__ import annotations

from pathlib import Path

from flask import redirect, render_template, request, url_for

import charts
import spambuntu_ai as aicfg
import spambuntu_senders as senders
import spambuntu_update as upd

AI_UNIT = "spambuntu-ai-apply.service"
EVAL_UNIT = "spambuntu-ai-evaluate.service"
TOOL = "spambuntu-ai"
SENDER_FIELDS = ("sender_mode", "sender_retention_days", "sender_warmup_days")
FRAUD_FIELDS = ("iban_action", "thread_action", "iban_trust_days")
IBAN_DECISIONS = {"partner": "IBAN confirmé : il ne sera plus signalé pour ce correspondant", "own": "IBAN ajouté à vos propres comptes : il ne sera plus signalé",
                  "refused": "IBAN refusé : il sera signalé quel que soit l'expéditeur", "reset": "Décision annulée : l'IBAN est de nouveau à vérifier"}
SENDER_TEXTS = {
    "FIRST_CONTACT": ("Premier contact", "Information : visible par les règles et les bannières, sans effet sur le score."),
    "NAME_NEW_ADDRESS": ("Correspondant connu, adresse nouvelle", "Le nom affiché est habituel, l'adresse ne l'est pas."),
    "REPLYTO_CHANGED": ("Adresse de réponse inhabituelle", "Les réponses partiraient vers un autre domaine que d'habitude."),
    "AUTH_BREAK": ("Authentification perdue", "Un expéditeur toujours authentifié ne l'est plus."),
    "HABIT_BREAK": ("Habitudes rompues", "Au moins deux changements parmi le pays, le logiciel, l'heure et la signature."),
    "FAKE_REPLY": ("Fausse réponse", "« Re: » sans échange d'origine, d'un expéditeur peu connu."),
    "THREAD_LOOKALIKE": ("Fil repris par un imitateur", "Réponse à un échange réel depuis un domaine qui ressemble à celui d'un participant."),
    "THREAD_NAME": ("Fil repris sous un nom connu", "Réponse à un échange réel sous le nom d'un participant, avec une autre adresse."),
    "THREAD_HIJACK": ("Fil détourné", "Réponse à un échange réel par quelqu'un qui n'y participait pas."),
    "NEW_IBAN": ("Nouveau RIB", "Un partenaire communique un IBAN qu'il n'avait jamais utilisé."),
    "IBAN_LOOKALIKE": ("RIB envoyé par un imitateur", "IBAN inconnu, venu d'une adresse qui ressemble à celle d'un correspondant."),
}
TRIGGER_NAMES = {"window": "Score ambigu", "request": "Demande d'un administrateur", **aicfg.TRIGGERS}


def parse_ai_form(form) -> dict:
    """Formulaire de l'analyse IA -> demande brute (validation stricte par spambuntu_ai). Champ absent : valeur par défaut."""
    def number(name, cast):
        if name not in form:
            return aicfg.DEFAULTS[name]
        try:
            return cast(form.get(name, "").strip().replace(",", "."))
        except ValueError:
            raise aicfg.AIError(f"Valeur numérique invalide : {name}") from None

    lines = lambda name: [d.strip() for d in (form.get(name) or "").replace(",", "\n").splitlines() if d.strip()]          # noqa: E731
    data = {
        "mode": form.get("mode", "off"),
        "endpoint": (form.get("endpoint") or "").strip(),
        "model_fast": (form.get("model_fast") or "").strip(),
        "model_deep": (form.get("model_deep") or "").strip(),
        "deep_when": form.get("deep_when", "doubt"),
        "vote": form.get("vote", "deep"),
        "ambiguous_min": number("ambiguous_min", float),
        "ambiguous_max": number("ambiguous_max", float),
        "max_add": number("max_add", float),
        "min_confidence": number("min_confidence", float) / 100 if "min_confidence" in form else aicfg.DEFAULTS["min_confidence"],
        **{name: number(name, int) for name in ("max_calls_per_hour", "timeout_s", "max_parallel", "max_message_kb", "similar_hours")},
        "triggers": {name: form.get("trigger_" + name) == "on" for name in aicfg.TRIGGERS},
        "internal_domains": lines("internal_domains"),
        "exclude_domains": lines("exclude_domains"),
        "exclude_addresses": lines("exclude_addresses"),
        "exclude_groups": form.getlist("exclude_groups"),
        "exclude_words": lines("exclude_words"),
        "respect_sensitivity": form.get("respect_sensitivity") == "on",
        "use_corrections": form.get("use_corrections") == "on",
        "ca_pem": (form.get("ca_pem") or "").strip(),
        "token": form.get("token") or "",
        "clear_token": form.get("clear_token") == "on",
    }
    if data["ca_pem"] == "":
        data["ca_file"] = form.get("ca_file", "")
    return data


def directory_groups() -> list:
    """Groupes de l'annuaire : [(identifiant, nom)] ; vide si aucun annuaire n'est configuré."""
    try:
        import spambuntu_directory as directory
        return sorted(((g, info.get("name") or g) for g, info in directory.load()["groups"].items()), key=lambda x: x[1].lower())
    except Exception:                    # noqa: BLE001 - annuaire absent ou illisible : la liste n'est pas proposée
        return []


def register(app, kit):
    kit.nav("Protection", "ai", "Analyse IA", "ai", "ai_page", order=60)

    def state_dir() -> Path:
        return Path(app.config["AI_STATE"])

    def current() -> dict:
        """Réglages à afficher : la demande en attente si elle existe, sinon la configuration appliquée."""
        try:
            applied = aicfg.load_config(Path(app.config["AI_CONF"]))
        except aicfg.AIError:
            applied = aicfg.validate({})
        waiting = upd.read_json(state_dir() / "ai-request.json", None)
        if isinstance(waiting, dict):
            try:
                return aicfg.validate({k: v for k, v in waiting.items() if k not in ("token", "clear_token", "ca_pem")})
            except aicfg.AIError:
                pass
        return applied

    def show(template, tab, status=200, **data):
        tabs = [("settings", "Réglages", url_for("ai_page")), ("quality", "Qualité", url_for("ai_quality")), ("evaluation", "Évaluation des modèles", url_for("ai_evaluation")),
                ("senders", "Contexte de l'expéditeur", url_for("ai_senders")),
                ("fraud", "IBAN et échanges détournés", url_for("ai_fraud")), ("privacy", "Confidentialité et exemples", url_for("ai_privacy"))]
        base = dict(pending=(state_dir() / "ai-request.json").exists(), status=upd.read_json(state_dir() / "ai-status.json", None))
        return kit.no_store(render_template(template, active="ai", tab=tab, tabs=tabs, info=aicfg, **{"cfg": current(), **base, **data}), status)

    def submit(new: dict, success: str) -> bool:
        """Dépose la demande (elle peut contenir le jeton) et démarre l'unité root. Lève AIError si elle est invalide."""
        check = {k: v for k, v in new.items() if k not in ("token", "clear_token", "ca_pem")}
        if new.get("ca_pem"):
            check["ca_file"] = str(aicfg.CA_PATH)
        after, before = aicfg.validate(check), current()
        if kit.locked("ai", ["config"]):
            raise aicfg.AIError(kit.LOCKED)
        request_file = state_dir() / "ai-request.json"
        upd.write_json_atomic(request_file, new, mode=0o600)
        ok, message = app.config["UNIT_STARTER"](AI_UNIT)
        if not ok:
            request_file.unlink(missing_ok=True)
            kit.flash("error", f"Impossible d'appliquer la configuration : {message}")
            return False
        kit.audit("config.update", section="ai", fields=[k for k, v in after.items() if v != before.get(k)], **({"secrets": ["token"]} if new.get("token") else {}))
        kit.flash("success", success)
        return True

    def settings_page(cfg=None, error=None, status=200, models=None, models_error=""):
        cfg = cfg or current()
        return show(
            "ia.html",
            "settings",
            status,
            cfg=cfg,
            error=error,
            models=models,
            models_error=models_error,
            token_set=Path(app.config["AI_TOKEN"]).exists(),
            ca_set=bool(cfg["ca_file"]),
            groups=directory_groups(),
            triggers=aicfg.TRIGGERS,
            vips=len(kit.mail_config()["vip"]),
        )

    @app.get("/ia")
    @kit.require("config.read")
    def ai_page():
        if request.args.get("modeles") != "1":
            return settings_page()
        result = kit.tool(TOOL, ["models"], timeout=30)
        return settings_page(models=result.get("models") if result.get("ok") else None, models_error="" if result.get("ok") else result.get("error") or "Le serveur ne répond pas")

    @app.post("/ia")
    @kit.require("config.write")
    def ai_save():
        try:
            new = parse_ai_form(request.form)
            # Les réglages de l'onglet « Contexte de l'expéditeur » ne sont pas dans ce formulaire : ils sont conservés.
            now = current()
            submit({**new, **{k: now[k] for k in (*SENDER_FIELDS, *FRAUD_FIELDS)}, "max_chars": now["max_chars"]}, "Configuration envoyée : application et test de connexion en cours…")
        except aicfg.AIError as exc:
            try:
                typed = {**current(), **{k: v for k, v in parse_ai_form(request.form).items() if k in aicfg.DEFAULTS}}
            except aicfg.AIError:
                typed = current()
            return settings_page(typed, f"Configuration refusée : {exc}", 422)
        return redirect(url_for("ai_page"))

    @app.post("/ia/tester")
    @kit.require("config.write")
    def ai_test():
        result = kit.tool(TOOL, ["check"], timeout=100)
        kit.flash(
            "success" if result.get("ok") else "error",
            "Le serveur répond et respecte le format demandé" if result.get("ok") else f"Échec du test : {result.get('error') or 'pas de réponse'}",
        )
        return redirect(url_for("ai_page"))

    # ------------------------------------------------------------------ qualité

    @app.get("/ia/qualite")
    @kit.require("config.read")
    def ai_quality():
        days = request.args.get("jours", "30")
        days = days if days in ("7", "30", "90") else "30"
        q = kit.tool("spambuntu-threats", ["ai-quality", "--days", days])
        ok = bool(q.get("ok"))
        chart = charts.columns(q["timeline"], [("calls", "Lectures par le LLM", "c-1"), ("cached", "Verdicts réutilisés", "c-3")], 86400) if ok else None
        judged = sum(q["agreement"].values()) if ok else 0
        return show("ia_qualite.html", "quality", q=q if ok else None, error=None if ok else q.get("error"), days=days, chart=chart, judged=judged, trigger_names=TRIGGER_NAMES)

    # ------------------------------------------------------------------ évaluation

    @app.get("/ia/evaluation")
    @kit.require("config.read")
    def ai_evaluation():
        data = kit.tool(TOOL, ["evaluation"])
        waiting = (state_dir() / "eval-request.json").exists()
        models = kit.tool(TOOL, ["models"], timeout=20) if current()["endpoint"] else {"ok": False, "error": "Aucun serveur n'est configuré"}
        return show(
            "ia_evaluation.html",
            "evaluation",
            error=None if data.get("ok") else data.get("error"),
            running=data.get("running"),
            waiting=waiting,
            runs=data.get("runs", []),
            count=data.get("count", 0),
            models=models.get("models") if models.get("ok") else None,
            models_error=models.get("error", ""),
        )

    @app.post("/ia/evaluation")
    @kit.require("config.write")
    def ai_evaluate():
        models = [m for m in dict.fromkeys(request.form.get(k, "").strip() for k in ("model_a", "model_b")) if m]
        if not models or not all(aicfg.MODEL_RE.fullmatch(m) for m in models):
            kit.flash("error", "Choisissez un ou deux modèles")
            return redirect(url_for("ai_evaluation"))
        path = state_dir() / "eval-request.json"
        upd.write_json_atomic(path, {"models": models}, mode=0o600)
        ok, message = app.config["UNIT_STARTER"](EVAL_UNIT)
        if not ok:
            path.unlink(missing_ok=True)
            kit.flash("error", f"Impossible de démarrer l'évaluation : {message}")
        else:
            kit.audit("ai.evaluate", models=models)
            kit.flash("success", "Évaluation démarrée : elle continue si vous quittez cette page")
        return redirect(url_for("ai_evaluation"))

    # ------------------------------------------------------------------ contexte de l'expéditeur

    @app.get("/ia/expediteurs")
    @kit.require("config.read")
    def ai_senders():
        stats = kit.tool(TOOL, ["senders"])
        return show(
            "ia_expediteurs.html",
            "senders",
            stats=stats if stats.get("ok") else None,
            error=None if stats.get("ok") else stats.get("error"),
            signals=[(c, *SENDER_TEXTS[c]) for c in senders.CODES],
        )

    @app.post("/ia/expediteurs")
    @kit.require("config.write")
    def ai_senders_save():
        if request.form.get("action") == "clear":
            if request.form.get("confirm") != "on":
                kit.flash("error", "Cochez la case de confirmation avant d'effacer la base")
                return redirect(url_for("ai_senders"))
            result = kit.tool(TOOL, ["senders", "--clear"])
            kit.audit("ai.senders_clear")
            kit.flash(
                "success" if result.get("ok") else "error",
                "Base effacée : la passerelle recommence à apprendre" if result.get("ok") else result.get("error") or "Effacement impossible",
            )
            return redirect(url_for("ai_senders"))
        try:
            values = {"sender_mode": request.form.get("sender_mode", ""), **{k: int(request.form.get(k, "")) for k in SENDER_FIELDS[1:]}}
            submit({**current(), **values}, "Réglages envoyés : application en cours…")
        except (aicfg.AIError, ValueError) as exc:
            kit.flash("error", f"Réglages refusés : {exc if isinstance(exc, aicfg.AIError) else 'nombre attendu'}")
        return redirect(url_for("ai_senders"))

    # ------------------------------------------------------------------ IBAN et échanges détournés

    @app.get("/ia/fraude")
    @kit.require("config.read")
    def ai_fraud():
        found = kit.tool(TOOL, ["iban-alerts"])
        return show("ia_fraude.html", "fraud", alerts=found.get("alerts", []), error=None if found.get("ok") else found.get("error"), names=SENDER_TEXTS,
                    banners=bool(kit.load("banners")["enabled"]))

    @app.post("/ia/fraude")
    @kit.require("config.write")
    def ai_fraud_save():
        try:
            values = {"iban_action": request.form.get("iban_action", ""), "thread_action": request.form.get("thread_action", ""), "iban_trust_days": int(request.form.get("iban_trust_days", ""))}
            submit({**current(), **values}, "Réglages envoyés : application en cours…")
        except (aicfg.AIError, ValueError) as exc:
            kit.flash("error", f"Réglages refusés : {exc if isinstance(exc, aicfg.AIError) else 'nombre attendu'}")
        return redirect(url_for("ai_fraud"))

    @app.post("/ia/fraude/iban")
    @kit.require("config.write")
    def ai_iban_decide():
        ref, verdict = request.form.get("ref", ""), request.form.get("verdict", "")
        if not (ref.isalnum() and len(ref) == 16 and verdict in IBAN_DECISIONS):
            kit.flash("error", "Choisissez une décision")
            return redirect(url_for("ai_fraud"))
        # L'IBAN passe par l'entrée standard : jamais dans une ligne de commande, un journal ou l'audit.
        result = kit.tool(TOOL, ["iban-decide", "--ref", ref, "--as", verdict], stdin=request.form.get("iban", "")[:80] if verdict in ("partner", "own") else "")
        if result.get("ok"):
            kit.audit("ai.iban_decide", ref=ref, verdict=verdict)
        kit.flash("success" if result.get("ok") else "error", IBAN_DECISIONS[verdict] if result.get("ok") else result.get("error") or "Décision non enregistrée")
        return redirect(url_for("ai_fraud"))

    # ------------------------------------------------------------------ confidentialité et exemples

    @app.get("/ia/confidentialite")
    @kit.require("config.read")
    def ai_privacy():
        sample, corrections = kit.tool(TOOL, ["example"]), kit.tool(TOOL, ["corrections"])
        return show(
            "ia_confidentialite.html",
            "privacy",
            sample=sample if sample.get("ok") else None,
            error=None if sample.get("ok") else sample.get("error"),
            corrections=corrections.get("corrections", []),
        )

    @app.post("/ia/exemples/supprimer")
    @kit.require("config.write")
    def ai_forget():
        ident = request.form.get("ident", "")
        result = kit.tool(TOOL, ["forget", ident]) if ident.isalnum() and len(ident) <= 16 else {}
        kit.flash("success" if result.get("ok") else "error", "Exemple supprimé" if result.get("ok") else result.get("error") or "Exemple introuvable")
        return redirect(url_for("ai_privacy"))
