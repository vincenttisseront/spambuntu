"""Règles de filtrage ordonnées, entrantes et sortantes : liste, éditeur, modèles, réinitialisation."""
from __future__ import annotations

import json

from flask import abort, jsonify, redirect, render_template, request, url_for

import ruleforms
import spambuntu_mail as mailcfg
import spambuntu_rules as rulescfg
import spambuntu_rules_history as history
import spambuntu_symbols as symdoc
import spambuntu_update as upd
from kit import config

ACTION_NAMES = ("activer", "monter", "descendre", "cloner", "supprimer", "appliquer", "reinitialiser")


MOVES = {"delivered": "livré", "tagged": "marqué", "quarantined": "mis en quarantaine", "rejected": "rejeté", "discarded": "supprimé", "deferred": "différé", "redirected": "redirigé", "?": "indéterminé"}


def register(app, kit):
    kit.nav("Protection", "rules", "Règles", "rules", "rules_page", order=10)

    flash, working_config = kit.flash, kit.working_config

    def direction_of(cfg: dict, rule_id: str) -> str | None:
        return next((key for key in ("rules", "rules_out") if any(r["id"] == rule_id for r in cfg[key])), None)

    def submit(new: dict, success: str, summary: str) -> bool:
        """Dépose la configuration avec une note pour l'historique (qui, quoi)."""
        path = kit.mail_state_dir() / history.NOTE_NAME
        upd.write_json_atomic(path, history.note(upd.read_json(path, []), new, kit.actor(), summary))
        return kit.submit_mail_config(new, success)

    kit.submit_rules = submit                                   # partagé avec les autres pages de règles (historique, import)

    def page_of(key: str) -> str:
        return url_for("rules_out_page" if key == "rules_out" else "rules_page")

    def change_rules(key: str, change, success: str, summary: str) -> bool:
        """Applique `change(règles) -> règles` à la configuration de départ, valide l'ensemble, puis dépose la demande."""
        base = working_config()
        try:
            new = mailcfg.validate({**base, key: change(base[key])})
        except (rulescfg.RulesError, mailcfg.MailError) as exc:
            flash("error", f"Modification refusée : {exc}")
            return False
        return submit(new, success, summary)

    # ------------------------------------------------------------------ liste

    def list_page(key: str):
        base, known = working_config(), ruleforms.mail_directory(kit)
        names = ruleforms.names_of(base, known)
        stats = kit.stats(["summary", "--hours", "24"])
        hits = stats.get("rule_hits", {}) if stats.get("ok") else None
        watched = stats.get("rule_watched", {}) if stats.get("ok") else {}
        rules, out = base[key], key == "rules_out"
        rows = []
        for i, r in enumerate(rules):
            blocks = [{"lines": [ruleforms.unbroken(rulescfg.describe_condition(c, names)) for c in (b["conditions"] if rulescfg.is_group(b) else [b])],
                       "joiner": "OU" if rulescfg.is_group(b) and b["match"] == "any" else "ET"} for b in r["conditions"]]
            actions = [ruleforms.unbroken(a) for a in rulescfg.describe_actions(r) if not a.startswith("Ajouter les en-têtes X-Spambuntu")]
            count = watched.get(r["id"], 0) if r.get("observe") else (hits or {}).get(r["id"], 0)
            missing = [c["value"] for c in rulescfg.flat_conditions(r) if (c["op"] == "in_list" and c["value"] not in names["lists"])
                       or (c["field"] in ("sender_group", "recipient_group") and c["value"] not in names["groups"])]
            rows.append({"rule": r, "blocks": blocks, "joiner": "ET" if r["match"] == "all" else "OU", "actions": actions[:-1], "decision": actions[-1],
                         "plain": r["disposition"] in ("deliver", "tag", "reject", "defer", "discard", "continue") and not r.get("message"), "hits": None if hits is None else count, "rank": i + 1,
                         "protected": r["id"] in rulescfg.PROTECTED, "provided": r["id"] in rulescfg.PROVIDED, "modified": rulescfg.is_modified(r),
                         "last": r["id"] == rulescfg.LAST_RULE, "first": i == 0, "bottom": i == len(rules) - (1 if out else 2), "missing": missing,
                         "outside": rulescfg.external_addresses(r, [d["name"] for d in base["domains"]])})
        taken = {r["id"] for r in rules}
        return render_template("regles.html", active="rules", tab="out" if out else "in", tabs=ruleforms.tabs(url_for), out=out, rows=rows, hits_known=hits is not None,
                               labels=rulescfg.DISPOSITION_SHORT, quarantine_enabled=base["quarantine_enabled"], networks=base["trusted_networks"],
                               counts={"block": len(base["lists"]["block"]), "safe": len(base["lists"]["safe"])}, limit=rulescfg.MAX_RULES,
                               templates=[t for t in rulescfg.OUTBOUND_TEMPLATES if t[0] not in taken] if out else [],
                               absent=[] if out else rulescfg.missing_provided(rules), state=kit.mail_state())

    @app.get("/regles")
    @kit.require("config.read")
    def rules_page():
        return list_page("rules")

    @app.get("/regles/sortant")
    @kit.require("config.read")
    def rules_out_page():
        return list_page("rules_out")

    # ------------------------------------------------------------------ éditeur

    def available_banners() -> list | None:
        """[(identifiant, nom)] des bannières définies, ou None si la page Bannières n'est pas installée."""
        try:
            items = kit.load("banners").get("banners", [])
        except config.ConfigError:                                   # section absente
            return None
        return [(b["id"], str(b.get("name") or b.get("title_fr") or b["id"])) for b in items if isinstance(b, dict) and isinstance(b.get("id"), str)]

    def rule_form_page(rule: dict, original_id: str | None, out: bool, errors: list | None = None, status: int = 200, position: int | None = None, replayed: dict | None = None):
        base, known = working_config(), ruleforms.mail_directory(kit)
        names, rules = ruleforms.names_of(base, known), base["rules_out" if out else "rules"]
        locked = original_id in rulescfg.LOCKED_CONDITIONS
        allowed = rulescfg.LOCKED_DISPOSITIONS.get(original_id or "")
        rows = ruleforms.rows_of(rule) or [{"join": "", "field": "", "op": "", "name": "", "value": "", "error": ""}]
        blank = {"join": "", "field": "", "op": "", "name": "", "value": "", "error": ""}
        rows += [dict(blank) for _ in range(min(2, ruleforms.MAX_ROWS - len(rows)))]
        order = [r["id"] for r in rules]
        movable = len(rules) if out else len(rules) - 1
        rank = position or (order.index(original_id) + 1 if original_id in order else movable + 1)
        page = render_template(
            "regle_edit.html", replayed=replayed, moved=MOVES, active="rules", rule=rule, original_id=original_id, out=out, errors=errors or [], locked=locked,
            protected=original_id in rulescfg.PROTECTED, provided=original_id in rulescfg.PROVIDED, always_on=original_id == rulescfg.LAST_RULE,
            modified=original_id is not None and "id" in rule and rulescfg.is_modified(rule), rows=rows, row_blank=blank, field_groups=ruleforms.field_groups(out),
            op_form=ruleforms.OP_FORM, kind_labels=ruleforms.KIND_LABELS, catalog=ruleforms.catalog(base, known, out, symdoc.known_names()),
            headers=(list(rule.get("headers", [])) + [{"name": "", "value": ""}] * rulescfg.MAX_HEADERS)[:rulescfg.MAX_HEADERS],
            dispositions=[(k, v) for k, v in rulescfg.DISPOSITIONS.items() if not allowed or k in allowed], banners=available_banners(),
            known_folders=[f["name"] for f in rulescfg.folders([*base["rules"], *base["rules_out"]])], quarantine_enabled=base["quarantine_enabled"],
            position=rank, position_max=movable + (1 if original_id is None else 0), domains=[d["name"] for d in base["domains"]],
            locked_help=rulescfg.PROVIDED_HELP.get(original_id or "", ""),
            description_text=rulescfg.describe_conditions(rule, names) if locked and rule.get("conditions") else "")
        return kit.no_store(page, status)

    def check(raw: dict, line_errors: list, original_id: str | None, key: str, form):
        """(règle validée, configuration complète) ou lève RulesError. Les erreurs de ligne passent d'abord."""
        if line_errors:
            raise rulescfg.RulesError(line_errors[0][1])
        base = working_config()
        rule = rulescfg.validate_rule(raw)
        place = ruleforms.position(form, len(base[key]) + 1)
        if original_id is not None and place == [r["id"] for r in base[key]].index(original_id) + 1:
            place = None                                             # position inchangée
        elif original_id is None and place is not None and place > len(base[key]) - (0 if key == "rules_out" else 1):
            place = None
        rules = rulescfg.upsert(base[key], rule, original_id, place)
        return rule, mailcfg.validate({**base, key: rules})

    def save(original_id: str | None, key: str):
        raw, line_errors = ruleforms.parse_rule(request.form, original_id)
        try:
            rule, new = check(raw, line_errors, original_id, key, request.form)
            ruleforms.refuse_costly(working_config(), new)
        except (rulescfg.RulesError, mailcfg.MailError) as exc:
            messages = [f"Condition {n + 1} : {text}" for n, text in line_errors] or [str(exc)]
            return rule_form_page(raw, original_id, key == "rules_out", messages, 422, ruleforms.position(request.form, rulescfg.MAX_RULES))
        done = "ajoutée" if original_id is None else "enregistrée"
        if submit(new, f"Règle « {rule['id']} » {done} : application en cours…", f"Règle « {rule['id']} » {done.replace('enregistrée', 'modifiée')}"):
            warnings = rulescfg.rule_warnings(rule, [d["name"] for d in new["domains"]])
            if warnings:
                flash("warning", f"Règle « {rule['id']} » {done}. Attention : {' '.join(warnings)}")
        return redirect(page_of(key))

    @app.post("/regles/rejouer")
    @kit.require("config.write")
    def rule_replay():
        """Ce que la règle du formulaire aurait changé sur le trafic récent. N'enregistre rien ; la saisie reste affichée."""
        base = working_config()
        original_id = request.form.get("original_id") or None
        if original_id is not None and direction_of(base, original_id) != "rules":
            abort(404)
        raw, line_errors = ruleforms.parse_rule(request.form, original_id)
        rank = ruleforms.position(request.form, rulescfg.MAX_RULES)
        try:
            rule, new = check(raw, line_errors, original_id, "rules", request.form)
            ruleforms.refuse_costly(base, new)
        except (rulescfg.RulesError, mailcfg.MailError) as exc:
            messages = [f"Condition {n + 1} : {text}" for n, text in line_errors] or [str(exc)]
            return rule_form_page(raw, original_id, False, messages, 422, rank)
        place = [r["id"] for r in new["rules"]].index(rule["id"]) + 1
        result = kit.tool("spambuntu-threats", ["replay"], timeout=60, stdin=json.dumps({"rule": rule, "original": original_id or "", "position": place}))
        return rule_form_page(rule, original_id, False, position=place, replayed=result)

    def key_arg() -> str:
        return "rules_out" if request.args.get("sens") == "sortant" else "rules"

    @app.get("/regles/nouvelle")
    @kit.require("config.write")
    def rule_new():
        out = key_arg() == "rules_out"
        rule = {"id": "", "enabled": True, "description": "", "match": "all", "conditions": [], "disposition": "quarantine", "folder": "", "user_access": False,
                "headers": [], "explain": True}
        return rule_form_page(rule, None, out)

    @app.post("/regles/nouvelle")
    @kit.require("config.write")
    def rule_create():
        return save(None, key_arg())

    @app.get("/regles/<rule_id>/modifier")
    @kit.require("config.read")
    def rule_edit(rule_id):
        fixed = next((r for r in rulescfg.INTERNAL_RULES if r["id"] == rule_id), None)
        if fixed:                               # citée par le journal et la quarantaine, mais elle ne se modifie pas
            kit.flash("info", f"« {fixed['description']} » est une règle fixe du courrier entre boîtes d'un nœud Boîtes : elle n'a pas de réglage.")
            return redirect(url_for("rules_page"))
        base = working_config()
        key = direction_of(base, rule_id) or abort(404)
        return rule_form_page(next(r for r in base[key] if r["id"] == rule_id), rule_id, key == "rules_out")

    @app.post("/regles/<rule_id>/modifier")
    @kit.require("config.write")
    def rule_update(rule_id):
        return save(rule_id, direction_of(working_config(), rule_id) or abort(404))

    @app.post("/api/regles/verifier")
    @kit.require("config.read")
    def rule_check():
        """Contrôle d'une règle pendant la saisie : phrase de résumé, erreurs par ligne, avertissements. N'enregistre rien."""
        original_id = request.form.get("original_id") or None
        base = working_config()
        key = (direction_of(base, original_id) if original_id else key_arg()) or "rules"
        raw, line_errors = ruleforms.parse_rule(request.form, original_id)
        answer = {"rows": {str(n): text for n, text in line_errors}, "error": "", "sentence": "", "warnings": []}
        names = ruleforms.names_of(base, ruleforms.mail_directory(kit))
        try:
            draft = {**raw, "id": raw["id"] if rulescfg.RULE_ID_RE.fullmatch(raw["id"]) else "brouillon", "description": raw["description"].strip() or "brouillon"}
            if not line_errors:
                if not raw["conditions"]:
                    raise rulescfg.RulesError("Ajoutez au moins une condition")
                rule = rulescfg.validate_rule(draft)
                answer["sentence"] = ruleforms.unbroken(rulescfg.describe_rule(rule, names))
                answer["warnings"] = rulescfg.rule_warnings(rule, [d["name"] for d in base["domains"]])
                check(raw, line_errors, original_id if direction_of(base, original_id or "") else None, key, request.form)
        except (rulescfg.RulesError, mailcfg.MailError) as exc:
            answer["error"] = str(exc)
        return jsonify(answer)

    # ------------------------------------------------------------------ opérations

    @app.post("/regles/<rule_id>/<action>")
    @kit.require("config.write")
    def rule_action(rule_id, action):
        if action not in ACTION_NAMES or not rulescfg.RULE_ID_RE.fullmatch(rule_id):
            abort(404)
        base = working_config()
        key = direction_of(base, rule_id) or "rules"
        if action == "cloner":
            created = []

            def do_clone(rules):
                new_rules, new_id = rulescfg.clone(rules, rule_id, {r["id"] for r in (*base["rules"], *base["rules_out"])})
                created.append(new_id)
                return new_rules
            if change_rules(key, do_clone, "Règle clonée (désactivée) : modifiez-la puis activez-la.", f"Règle « {rule_id} » clonée"):
                return redirect(url_for("rule_edit", rule_id=created[0]))
            return redirect(page_of(key))
        steps = {
            "activer": (lambda rules: rulescfg.toggle(rules, rule_id), "Règle mise à jour : application en cours…", "activée ou désactivée"),
            "appliquer": (lambda rules: rulescfg.activate(rules, rule_id), f"Règle « {rule_id} » : fin de l'observation, elle agit dès maintenant.", "passée de l'observation à l'action"),
            "monter": (lambda rules: rulescfg.move(rules, rule_id, -1), "Ordre modifié : application en cours…", "montée d'un rang"),
            "descendre": (lambda rules: rulescfg.move(rules, rule_id, 1), "Ordre modifié : application en cours…", "descendue d'un rang"),
            "supprimer": (lambda rules: rulescfg.delete(rules, rule_id), f"Règle « {rule_id} » supprimée : application en cours…", "supprimée"),
            "reinitialiser": (lambda rules: rulescfg.reset(rules, rule_id), f"Règle « {rule_id} » remise dans son état d'origine : application en cours…", "remise dans son état d'origine"),
        }
        change, success, summary = steps[action]
        change_rules(key, change, success, f"Règle « {rule_id} » {summary}")
        return redirect(page_of(key))

    @app.post("/regles/modele/<name>")
    @kit.require("config.write")
    def rule_template(name):
        """Ajoute un modèle de règle sortante, en observation."""
        found = next((t[3] for t in rulescfg.OUTBOUND_TEMPLATES if t[0] == name), None) or abort(404)
        change_rules("rules_out", lambda rules: rulescfg.upsert(rules, found), f"Règle « {name} » ajoutée en observation : elle compte les messages sans agir.",
                     f"Modèle « {name} » ajouté en observation")
        return redirect(url_for("rules_out_page"))
