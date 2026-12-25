"""Page « Tester les règles » : analyse d'un message sans livraison, et explication règle par règle."""
from __future__ import annotations

from flask import render_template, request, url_for

import ruleforms
import ruletest
import spambuntu_rules as rulescfg

SAMPLE = """From: "Direction Générale" <direction@exemple-externe.test>
To: marie@{domain}
Subject: Virement urgent
Date: Fri, 25 Dec 2026 10:00:00 +0100
Message-ID: <essai@exemple-externe.test>

Bonjour,

Merci d'effectuer aujourd'hui un virement sur le compte FR76 3000 6000 0112 3456 7890 189.

Cordialement
"""


def register(app, kit):
    app.config.setdefault("RSPAMD_SCAN", ruletest.scan)
    app.config.setdefault("RSPAMD_PTR", ruletest.reverse_name)

    def page(form: dict, result=None, error: str = "", status: int = 200):
        cfg = kit.mail_config()
        domain = cfg["domains"][0]["name"] if cfg["domains"] else "exemple.fr"
        return kit.no_store(render_template("regles_essai.html", active="rules", tab="test", tabs=ruleforms.tabs(url_for), form=form, r=result, error=error, classes=rulescfg.CLASSES,
                                            sample=SAMPLE.format(domain=domain), domain=domain, pending=kit.mail_state()["pending"], unknown_ip=ruletest.UNKNOWN_IP), status)

    @app.get("/regles/tester")
    @kit.require("config.read")
    def rules_test():
        return page({})

    @app.post("/regles/tester")
    @kit.require("config.read")
    def rules_test_run():
        if (request.content_length or 0) > ruletest.MAX_MESSAGE + 65536:
            return page({}, error="Ce message est trop volumineux pour un essai (12 Mo au plus).", status=413)
        form = {k: (request.form.get(k) or "") for k in ("message", "ip", "sender", "rcpts", "helo", "hostname", "user")}
        upload = request.files.get("file")
        data = upload.read(ruletest.MAX_MESSAGE + 1) if upload and upload.filename else b""
        origin = upload.filename[:120] if data else ""
        if not data:
            data = form["message"].replace("\r\n", "\n").lstrip("\n").encode("utf-8", "surrogateescape")
        try:
            if not data.strip():
                raise ruletest.TestError("Collez un message ou choisissez un fichier .eml")
            env, guessed = ruletest.envelope(data, form, app.config["RSPAMD_PTR"])
            answer = app.config["RSPAMD_SCAN"](data, env)
        except ruletest.TestError as exc:
            return page(form, error=str(exc), status=422)
        cfg = kit.mail_config()                                      # les règles APPLIQUÉES : celles que Rspamd vient d'évaluer
        names = ruleforms.names_of(cfg, ruleforms.mail_directory(kit))
        result = {**ruletest.report(answer, cfg, names), "env": env, "guessed": guessed, "origin": origin, "size": len(data)}
        shown = {**form, "ip": env["ip"], "sender": env["sender"], "rcpts": ", ".join(env["rcpts"]), "message": form["message"] if len(form["message"]) < 200000 else ""}
        return page(shown, result)
