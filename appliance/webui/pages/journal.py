"""Journal : recherche de messages et parcours d'un message."""
from __future__ import annotations

import re

from flask import abort, render_template, request

import listing
import spambuntu_rules as rulescfg
import spambuntu_symbols as symdoc


STATS_WINDOWS = {"24": 24, "72": 72, "168": 168}
JOURNAL_CATEGORIES = ("delivered", "tagged", "quarantined", "rejected", "deferred")
JOURNAL_QUERY_RE = re.compile(r"[\w@.+\-:\[\] ]{1,100}")


def register(app, kit):
    kit.nav("Courrier", "journal", "Journal", "journal", "journal_page", order=20, permission="journal.read")

    @app.get("/journal")
    @kit.require("journal.read")
    def journal_page():
        category = request.args.get("action", "")
        hours = request.args.get("hours", "24")
        if hours not in STATS_WINDOWS:
            hours = "24"
        if category and category not in JOURNAL_CATEGORIES:
            category = ""
        f = {"q": listing.text_arg(request.args, "q"), "sender": listing.text_arg(request.args, "sender"),
             "rcpt": listing.text_arg(request.args, "rcpt"), "ip": listing.text_arg(request.args, "ip", 45),
             "symbol": listing.text_arg(request.args, "regle", 60), "filtre": listing.text_arg(request.args, "filtre", 40), "smin": listing.number_arg(request.args, "smin"),
             "smax": listing.number_arg(request.args, "smax"), "action": category, "hours": hours, "page": listing.page_arg(request.args)}
        error = None
        for key in ("q", "sender", "rcpt", "ip", "symbol"):
            if f[key] and not JOURNAL_QUERY_RE.fullmatch(f[key]):
                error, f[key] = "Recherche invalide : lettres, chiffres et @ . + - : uniquement.", ""
        if f["filtre"] and not rulescfg.RULE_ID_RE.fullmatch(f["filtre"]):
            f["filtre"] = ""
        args = ["search", "--hours", hours, "--limit", "500"]
        for key, flag in (("q", "--q"), ("sender", "--sender"), ("rcpt", "--rcpt"), ("ip", "--ip"), ("symbol", "--symbol"), ("filtre", "--rule"), ("action", "--action")):
            if f[key]:
                args += [flag, f[key]]
        for key, flag in (("smin", "--min-score"), ("smax", "--max-score")):
            if f[key] is not None:
                args += [flag, str(f[key])]
        result = kit.stats(args)
        if not result.get("ok"):
            error = error or result.get("error")
        records, pager = listing.paginate(result.get("records", []), f["page"])
        defaults = {"hours": "24", "page": 1}
        keep = lambda **over: {k: v for k, v in {**f, **over}.items() if v not in (None, "") and defaults.get(k) != v}  # noqa: E731
        return render_template("journal.html", active="journal", records=records, error=error, f=f, pager=pager, keep=keep,
                               categories=JOURNAL_CATEGORIES, windows=STATS_WINDOWS,
                               rule_ids=[r["id"] for r in kit.working_config()["rules"]])

    @app.get("/journal/trace")
    @kit.require("journal.read")
    def journal_trace():
        ident = (request.args.get("id") or "").strip()
        if not re.fullmatch(r"[\w.@+\-=%$#/!*]{3,200}", ident):
            abort(404)
        result = kit.stats(["trace", ident])
        error = None if result.get("ok") else (result.get("error") or "Trace indisponible")
        verdicts = result.get("verdicts", []) if not error else []
        for verdict in verdicts:
            for sym in verdict.get("sym_all", []):
                sym["category"], sym["text"] = symdoc.describe(sym["name"])
        return render_template("journal_trace.html", active="journal", ident=ident, error=error, verdicts=verdicts, classes=rulescfg.CLASSES,
                               delivery=result.get("delivery", []) if not error else [])
