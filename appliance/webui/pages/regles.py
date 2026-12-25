"""Règles de filtrage ordonnées, listes de blocage et sûre."""
from __future__ import annotations

from flask import abort, redirect, render_template, request, url_for

import spambuntu_mail as mailcfg
import spambuntu_rules as rulescfg
import spambuntu_symbols as symdoc


def register(app, kit):
    kit.nav("Protection", "rules", "Règles", "rules", "rules_page", order=10)


    flash, working_config, submit_mail_config, rules_view_state = kit.flash, kit.working_config, kit.submit_mail_config, kit.mail_state

    def change_rules(change, success: str) -> bool:
        """Applique `change(règles) -> règles` à la configuration de départ, valide l'ensemble, puis dépose la demande."""
        base = working_config()
        try:
            new = mailcfg.validate({**base, "rules": change(base["rules"])})
        except (rulescfg.RulesError, mailcfg.MailError) as exc:
            flash("error", f"Modification refusée : {exc}")
            return False
        return submit_mail_config(new, success)

    @app.get("/regles")
    @kit.require("config.read")
    def rules_page():
        base = working_config()
        stats = kit.stats(["summary", "--hours", "24"])
        hits = stats.get("rule_hits", {}) if stats.get("ok") else None
        rules = base["rules"]
        rows = [{"rule": r, "conditions": rulescfg.describe_conditions(r), "actions": rulescfg.describe_actions(r),
                 "cond_lines": [rulescfg.describe_condition(c) for c in r["conditions"]], "joiner": "ET" if r["match"] == "all" else "OU",
                 "hits": None if hits is None else hits.get(r["id"], 0), "protected": r["id"] in rulescfg.PROTECTED,
                 "last": r["id"] == rulescfg.LAST_RULE, "first": i == 0, "bottom": i == len(rules) - 2}
                for i, r in enumerate(rules)]
        lists = base["lists"]
        return render_template("regles.html", active="rules", rows=rows, hits_known=hits is not None,
                               quarantine_enabled=base["quarantine_enabled"], counts={"block": len(lists["block"]), "safe": len(lists["safe"])},
                               **rules_view_state())

    def parse_rule_form(form, original_id: str | None) -> dict:
        """Formulaire -> règle brute. La validation stricte est faite par spambuntu_rules."""
        locked = rulescfg.LOCKED_CONDITIONS.get(original_id or "")
        conditions = []
        for n in range(rulescfg.MAX_CONDITIONS):
            field = (form.get(f"cond_field_{n}") or "").strip()
            if not field:
                continue
            op, value = (form.get(f"cond_op_{n}") or "").strip(), (form.get(f"cond_value_{n}") or "").strip()
            if op in ("is:true", "is:false"):
                op, value = "is", op.endswith("true")
            conditions.append({"field": field, "op": op, "value": value})
        headers = []
        for n in range(rulescfg.MAX_HEADERS):
            name, value = (form.get(f"hdr_name_{n}") or "").strip(), (form.get(f"hdr_value_{n}") or "").strip()
            if name or value:
                headers.append({"name": name, "value": value})
        return {
            "id": original_id if original_id in rulescfg.PROTECTED else (form.get("id") or "").strip(),
            "enabled": form.get("enabled") == "on" or original_id == rulescfg.LAST_RULE,
            "description": form.get("description") or "", "match": form.get("match") or "all",
            "conditions": [dict(c) for c in locked] if locked else conditions,
            "disposition": form.get("disposition") or "", "folder": form.get("folder") or "",
            "user_access": form.get("user_access") == "on", "headers": headers, "explain": form.get("explain") == "on",
        }

    def form_condition(cond: dict) -> dict:
        """Condition validée ou brute -> valeurs des champs du formulaire."""
        op, value = cond.get("op", ""), cond.get("value", "")
        if op == "is":
            op, value = f"is:{'true' if value is True else 'false'}", ""
        return {"field": cond.get("field", ""), "op": op, "value": value}

    def rule_form_page(rule: dict, original_id: str | None, error: str | None = None, status: int = 200):
        base = working_config()
        locked = original_id in rulescfg.LOCKED_CONDITIONS
        conditions = [form_condition(c) for c in rule.get("conditions", [])] or [{"field": "spam", "op": ">=", "value": 50}]
        allowed = rulescfg.LOCKED_DISPOSITIONS.get(original_id or "")
        dispositions = [(k, v) for k, v in rulescfg.DISPOSITIONS.items() if not allowed or k in allowed]
        slots = lambda items, count, blank: (list(items) + [blank] * count)[:count]  # noqa: E731
        page = render_template(
            "regle_edit.html", active="rules", rule=rule, original_id=original_id, error=error, locked=locked,
            protected=original_id in rulescfg.PROTECTED, always_on=original_id == rulescfg.LAST_RULE,
            conditions=slots(conditions, rulescfg.MAX_CONDITIONS, {"field": "", "op": "", "value": ""}),
            headers=slots(rule.get("headers", []), rulescfg.MAX_HEADERS, {"name": "", "value": ""}),
            fields=[(k, rulescfg.FIELD_SHORT[k], v["type"]) for k, v in rulescfg.FIELDS.items()],
            dispositions=dispositions, known_folders=[f["name"] for f in rulescfg.folders(base["rules"])],
            known_symbols=symdoc.known_names(), quarantine_enabled=base["quarantine_enabled"],
            description_text=rulescfg.describe_conditions(rule) if locked and rule.get("conditions") else "")
        response = app.make_response((page, status))
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/regles/nouvelle")
    @kit.require("config.write")
    def rule_new():
        rule = {"id": "", "enabled": True, "description": "", "match": "all", "conditions": [{"field": "spam", "op": ">=", "value": 50}],
                "disposition": "quarantine", "folder": "", "user_access": False, "headers": [], "explain": True}
        return rule_form_page(rule, None)

    @app.post("/regles/nouvelle")
    @kit.require("config.write")
    def rule_create():
        raw = parse_rule_form(request.form, None)
        base = working_config()
        try:
            rule = rulescfg.validate_rule(raw)
            new = mailcfg.validate({**base, "rules": rulescfg.upsert(base["rules"], rule, None)})
        except (rulescfg.RulesError, mailcfg.MailError) as exc:
            return rule_form_page(raw, None, str(exc), 422)
        if submit_mail_config(new, f"Règle « {rule['id']} » ajoutée : application en cours…"):
            warnings = rulescfg.rule_warnings(rule)
            if warnings:
                flash("warning", f"Règle « {rule['id']} » ajoutée. Attention : {' '.join(warnings)}")
        return redirect(url_for("rules_page"))

    @app.get("/regles/<rule_id>/modifier")
    @kit.require("config.read")
    def rule_edit(rule_id):
        rule = next((r for r in working_config()["rules"] if r["id"] == rule_id), None)
        if rule is None:
            abort(404)
        return rule_form_page(rule, rule_id)

    @app.post("/regles/<rule_id>/modifier")
    @kit.require("config.write")
    def rule_update(rule_id):
        base = working_config()
        if not any(r["id"] == rule_id for r in base["rules"]):
            abort(404)
        raw = parse_rule_form(request.form, rule_id)
        try:
            rule = rulescfg.validate_rule(raw)
            new = mailcfg.validate({**base, "rules": rulescfg.upsert(base["rules"], rule, rule_id)})
        except (rulescfg.RulesError, mailcfg.MailError) as exc:
            return rule_form_page(raw, rule_id, str(exc), 422)
        if submit_mail_config(new, f"Règle « {rule['id']} » enregistrée : application en cours…"):
            warnings = rulescfg.rule_warnings(rule)
            if warnings:
                flash("warning", f"Règle « {rule['id']} » enregistrée. Attention : {' '.join(warnings)}")
        return redirect(url_for("rules_page"))

    @app.post("/regles/<rule_id>/<action>")
    @kit.require("config.write")
    def rule_action(rule_id, action):
        if action not in ("activer", "monter", "descendre", "cloner", "supprimer") or not rulescfg.RULE_ID_RE.fullmatch(rule_id):
            abort(404)
        if action == "cloner":
            created = []

            def do_clone(rules):
                new_rules, new_id = rulescfg.clone(rules, rule_id)
                created.append(new_id)
                return new_rules
            if change_rules(do_clone, "Règle clonée (désactivée) : modifiez-la puis activez-la."):
                return redirect(url_for("rule_edit", rule_id=created[0]))
        elif action == "activer":
            change_rules(lambda rules: rulescfg.toggle(rules, rule_id), "Règle mise à jour : application en cours…")
        elif action in ("monter", "descendre"):
            change_rules(lambda rules: rulescfg.move(rules, rule_id, -1 if action == "monter" else 1), "Ordre modifié : application en cours…")
        else:
            change_rules(lambda rules: rulescfg.delete(rules, rule_id), f"Règle « {rule_id} » supprimée : application en cours…")
        return redirect(url_for("rules_page"))

    def parse_list(text: str) -> list:
        entries = []
        for line in (text or "").replace(",", "\n").replace(";", "\n").splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                entries.append(line)
        return entries

    @app.get("/regles/listes")
    @kit.require("config.read")
    def rules_lists():
        lists = working_config()["lists"]
        return render_template("regles_listes.html", active="rules", block_text="\n".join(lists["block"]), safe_text="\n".join(lists["safe"]),
                               max_entries=rulescfg.MAX_LIST, **rules_view_state())

    @app.post("/regles/listes")
    @kit.require("config.write")
    def rules_lists_save():
        base = working_config()
        try:
            lists = rulescfg.validate_lists({"block": parse_list(request.form.get("block")), "safe": parse_list(request.form.get("safe"))})
            new = mailcfg.validate({**base, "lists": lists})
        except (rulescfg.RulesError, mailcfg.MailError) as exc:
            flash("error", f"Listes refusées : {exc}")
            return redirect(url_for("rules_lists"))
        submit_mail_config(new, "Listes enregistrées : application en cours…")
        return redirect(url_for("rules_lists"))
