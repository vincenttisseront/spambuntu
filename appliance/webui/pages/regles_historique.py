"""Historique des règles (comparaison, retour à une version) ; export et import JSON."""
from __future__ import annotations

import json
import time

from flask import Response, abort, redirect, render_template, request, url_for

import ruleforms
import spambuntu_mail as mailcfg
import spambuntu_rules as rulescfg
import spambuntu_rules_history as history

FORMAT = "spambuntu-rules"
MAX_IMPORT = 4 * 1024 * 1024


def register(app, kit):
    def versions() -> list:
        return history.load(kit.mail_state_dir().parent / history.FILE_NAME)

    def names(cfg: dict) -> dict:
        return ruleforms.names_of(cfg, ruleforms.mail_directory(kit))

    def differences(cfg: dict, rules: list, rules_out: list) -> list:
        """[(titre, différences)] entre les règles actuelles et celles qu'on veut mettre en place."""
        shown = names(cfg)
        return [(title, diff) for title, diff in (("Courrier entrant", history.compare(cfg["rules"], rules, shown)), ("Courrier sortant", history.compare(cfg["rules_out"], rules_out, shown))) if diff]

    def target(cfg: dict, rules, rules_out) -> dict:
        """Configuration complète avec ces règles, entièrement validée (domaines et listes actuels)."""
        return mailcfg.validate({**cfg, "rules": rules, "rules_out": rules_out})

    @app.get("/regles/historique")
    @kit.require("config.read")
    def rules_history():
        cfg, items = kit.working_config(), versions()
        current = history.digest(cfg)
        rows = [{**{k: v[k] for k in ("id", "at", "actor", "summary")}, "count": len(v["rules"]), "count_out": len(v["rules_out"]), "current": history.digest(v) == current,
                 "changes": sum(len(d) for d in (history.compare(items[i + 1]["rules"], v["rules"]), history.compare(items[i + 1]["rules_out"], v["rules_out"]))) if i + 1 < len(items) else None}
                for i, v in enumerate(items)]
        return render_template("regles_historique.html", active="rules", tab="history", tabs=ruleforms.tabs(url_for), rows=rows, limit=history.MAX_VERSIONS, state=kit.mail_state())

    @app.get("/regles/historique/<version>")
    @kit.require("config.read")
    def rules_version(version):
        found = next((v for v in versions() if v["id"] == version), None) or abort(404)
        cfg = kit.working_config()
        return render_template("regles_comparer.html", active="rules", tab="history", tabs=ruleforms.tabs(url_for), revision=found, groups=differences(cfg, found["rules"], found["rules_out"]), payload="")

    @app.post("/regles/historique/<version>/restaurer")
    @kit.require("config.write")
    def rules_restore(version):
        found = next((v for v in versions() if v["id"] == version), None) or abort(404)
        try:
            new = target(kit.working_config(), found["rules"], found["rules_out"])
        except (rulescfg.RulesError, mailcfg.MailError) as exc:
            kit.flash("error", f"Cette version ne peut plus être appliquée : {exc}")
            return redirect(url_for("rules_version", version=version))
        when = time.strftime("%d/%m/%Y %H:%M", time.localtime(found["at"]))
        kit.submit_rules(new, f"Règles du {when} rétablies : application en cours…", f"Retour à la version du {when}")
        return redirect(url_for("rules_page"))

    # ------------------------------------------------------------------ export et import

    @app.get("/regles/export.json")
    @kit.require("config.read")
    def rules_export():
        cfg = kit.working_config()
        used = rulescfg.references([*cfg["rules"], *cfg["rules_out"]], "list")
        data = {"format": FORMAT, "version": 2, "exported_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "inbound": cfg["rules"], "outbound": cfg["rules_out"],
                "lists": [n for n in cfg["lists"].get("named", []) if n["id"] in used]}
        return Response(json.dumps(data, indent=2, ensure_ascii=False) + "\n", mimetype="application/json",
                        headers={"Content-Disposition": f'attachment; filename="spambuntu-regles-{time.strftime("%Y%m%d")}.json"', "Cache-Control": "no-store"})

    def read_import(text: str) -> tuple:
        """(règles entrantes, sortantes, listes nommées) d'un export. Refuse tout ce qui n'en est pas un."""
        try:
            data = json.loads(text)
        except ValueError:
            raise rulescfg.RulesError("ce fichier n'est pas un export JSON") from None
        if not isinstance(data, dict) or data.get("format") != FORMAT or not isinstance(data.get("inbound"), list) or not isinstance(data.get("outbound", []), list):
            raise rulescfg.RulesError("ce fichier n'est pas un export de règles Spambuntu")
        if data.get("version") != 2:
            raise rulescfg.RulesError("cet export vient d'une version non prise en charge")
        lists = data.get("lists", [])
        return data["inbound"], data.get("outbound", []), lists if isinstance(lists, list) else []

    def merge(old: list, new: list, out: bool) -> list:
        """Ajoute les règles importées : même identifiant remplacé à sa place, nouvelles règles avant la dernière."""
        incoming = {r.get("id"): r for r in new if isinstance(r, dict)}
        merged = [incoming.pop(r["id"], r) for r in old]
        end = len(merged) if out else len(merged) - 1
        return merged[:end] + [r for r in incoming.values() if r.get("id") != rulescfg.LAST_RULE] + merged[end:]

    def plan(text: str, mode: str) -> dict:
        base = kit.working_config()
        inbound, outbound, lists = read_import(text)
        if mode == "merge":
            inbound, outbound = merge(base["rules"], inbound, False), merge(base["rules_out"], outbound, True)
        known = {n["id"] for n in base["lists"].get("named", [])}
        extra = [n for n in lists if isinstance(n, dict) and n.get("id") not in known]                          # une liste déjà présente n'est pas écrasée
        named = [*base["lists"].get("named", []), *extra]
        cfg = {**base, "lists": {**base["lists"], **({"named": named} if named else {})}}
        return target(cfg, inbound, outbound)

    @app.post("/regles/importer")
    @kit.require("config.write")
    def rules_import():
        """Première étape : montrer ce que l'import changerait. Deuxième (confirm) : l'appliquer."""
        mode = "merge" if request.form.get("mode") == "merge" else "replace"
        upload = request.files.get("file")
        raw = upload.read(MAX_IMPORT + 1) if upload and upload.filename else (request.form.get("payload") or "").encode("utf-8", "replace")
        try:
            if not raw or len(raw) > MAX_IMPORT:
                raise rulescfg.RulesError("choisissez un export JSON de 4 Mo au plus")
            text = raw.decode("utf-8-sig")
            new = plan(text, mode)
            ruleforms.refuse_costly(kit.working_config(), new)
        except (rulescfg.RulesError, mailcfg.MailError, UnicodeDecodeError) as exc:
            kit.flash("error", f"Import refusé : {exc if not isinstance(exc, UnicodeDecodeError) else 'fichier illisible'}")
            return redirect(url_for("rules_history"))
        if request.form.get("confirm") == "1":
            kit.submit_rules(new, "Règles importées : application en cours…", "Import d'un fichier de règles")
            return redirect(url_for("rules_page"))
        cfg = kit.working_config()
        fresh = [n["name"] for n in new["lists"].get("named", []) if n["id"] not in {x["id"] for x in cfg["lists"].get("named", [])}]
        page = render_template("regles_comparer.html", active="rules", tab="history", tabs=ruleforms.tabs(url_for), revision=None, groups=differences(cfg, new["rules"], new["rules_out"]),
                               payload=text, mode=mode, new_lists=fresh)
        return kit.no_store(page)
