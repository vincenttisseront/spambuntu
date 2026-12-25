"""Journal : recherche de messages, filtres enregistrés, export, parcours d'un message."""
from __future__ import annotations

import re
import time
from pathlib import Path

from flask import Response, abort, redirect, render_template, request, url_for

import listing
import spambuntu_rules as rulescfg
import spambuntu_symbols as symdoc
import spambuntu_threatmodel as model
import spambuntu_update as upd


STATS_WINDOWS = {"24": "24 heures", "72": "3 jours", "168": "7 jours", "720": "30 jours", "2160": "90 jours", "8784": "Tout l'historique"}
JOURNAL_CATEGORIES = ("delivered", "tagged", "quarantined", "rejected", "deferred")
JOURNAL_QUERY_RE = re.compile(r"[\w@.+\-:\[\] ]{1,100}")
FILTER_NAME_RE = re.compile(r"[^\x00-\x1f\x7f<>]{1,40}")
MAX_SAVED = 20
FLAGS = (
    ("q", "--q"),
    ("sender", "--sender"),
    ("rcpt", "--rcpt"),
    ("ip", "--ip"),
    ("symbol", "--symbol"),
    ("filtre", "--rule"),
    ("action", "--action"),
    ("menace", "--threat"),
    ("pays", "--country"),
)


def read_filters(args) -> tuple:
    """(filtres nettoyés, erreur éventuelle)."""
    category, hours, threat = args.get("action", ""), args.get("hours", "24"), args.get("menace", "")
    country = (args.get("pays") or "").strip().upper()
    f = {"q": listing.text_arg(args, "q"), "sender": listing.text_arg(args, "sender"), "rcpt": listing.text_arg(args, "rcpt"), "ip": listing.text_arg(args, "ip", 45),
         "symbol": listing.text_arg(args, "regle", 60), "filtre": listing.text_arg(args, "filtre", 40), "smin": listing.number_arg(args, "smin"), "smax": listing.number_arg(args, "smax"),
         "menace": threat if threat in model.THREATS else "", "pays": country if re.fullmatch(r"[A-Z]{2}", country) else "",
         "action": category if category in JOURNAL_CATEGORIES else "", "hours": hours if hours in STATS_WINDOWS else "24", "page": listing.page_arg(args)}
    error = None
    for key in ("q", "sender", "rcpt", "ip", "symbol"):
        if f[key] and not JOURNAL_QUERY_RE.fullmatch(f[key]):
            error, f[key] = "Recherche invalide : lettres, chiffres et @ . + - : uniquement.", ""
    if f["filtre"] and not rulescfg.RULE_ID_RE.fullmatch(f["filtre"]):
        f["filtre"] = ""
    return f, error


def tool_args(f: dict) -> list:
    args = []
    for key, flag in FLAGS:
        if f[key]:
            args += [f"{flag}={f[key]}"] if f[key].startswith("-") else [flag, f[key]]
    for key, flag in (("smin", "--min-score"), ("smax", "--max-score")):
        if f[key] is not None:
            args.append(f"{flag}={f[key]}")
    return args


def url_filters(f: dict, **over) -> dict:
    """Paramètres d'adresse : seulement les filtres renseignés."""
    defaults, names = {"hours": "24", "page": 1}, {"symbol": "regle"}
    return {names.get(k, k): v for k, v in {**f, **over}.items() if v not in (None, "") and defaults.get(k) != v}


def register(app, kit):
    kit.nav("Courrier", "journal", "Journal", "journal", "journal_page", order=20, permission="journal.read")

    def saved_path() -> Path:
        return Path(app.config["CONSOLE_DIR"]) / "journal-filters.json"

    def saved() -> list:
        """Filtres de l'utilisateur connecté : [{"name", "params"}]."""
        data = upd.read_json(saved_path(), {})
        items = data.get(kit.actor()) if isinstance(data, dict) else None
        return [i for i in items if isinstance(i, dict) and isinstance(i.get("name"), str) and isinstance(i.get("params"), dict)][:MAX_SAVED] if isinstance(items, list) else []

    def store(items: list) -> None:
        data = upd.read_json(saved_path(), {})
        upd.write_json_atomic(saved_path(), {**(data if isinstance(data, dict) else {}), kit.actor(): items[:MAX_SAVED]}, mode=0o600)

    @app.get("/journal")
    @kit.require("journal.read")
    def journal_page():
        f, error = read_filters(request.args)
        result = kit.stats(["search", "--hours", f["hours"], "--limit", "500", *tool_args(f)])
        if not result.get("ok"):
            error = error or result.get("error")
        found = result.get("records", [])
        records, pager = listing.paginate(found, f["page"])
        keep = lambda **over: url_filters(f, **over)                          # noqa: E731
        current = {k: str(v) for k, v in keep(page=1).items()}
        filters = [{**s, "active": s["params"] == current} for s in saved()]
        return render_template(
            "journal.html",
            active="journal",
            records=records,
            error=error,
            f=f,
            pager=pager,
            keep=keep,
            saved=filters,
            known=any(s["active"] for s in filters),
            capped=len(found) >= 500,
            categories=JOURNAL_CATEGORIES,
            windows=STATS_WINDOWS,
            threats=model.LABELS,
            rule_ids=[r["id"] for name in ("rules", "rules_out") for r in kit.working_config().get(name) or []],
        )

    @app.get("/journal/export.csv")
    @kit.require("journal.read")
    def journal_export():
        f, error = read_filters(request.args)
        result = kit.stats(["export", "--hours", f["hours"], *tool_args(f)]) if not error else {"error": error}
        if not result.get("ok"):
            kit.flash("error", result.get("error") or "Export impossible")
            return redirect(url_for("journal_page", **url_filters(f)))
        kit.audit("journal.export", count=result.get("count", 0))
        name = f"journal-{time.strftime('%Y-%m-%d')}.csv"
        return Response(result["csv"], content_type="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})

    @app.post("/journal/filtres")
    @kit.require("journal.read")
    def journal_filter_save():
        f, _ = read_filters(request.form)
        params, name = {k: str(v) for k, v in url_filters(f, page=1).items()}, (request.form.get("name") or "").strip()
        if not FILTER_NAME_RE.fullmatch(name):
            kit.flash("error", "Donnez un nom au filtre (40 caractères au plus)")
        elif not params:
            kit.flash("error", "Choisissez au moins un critère avant d'enregistrer le filtre")
        else:
            others = [s for s in saved() if s["name"] != name]
            if len(others) >= MAX_SAVED:
                kit.flash("error", f"{MAX_SAVED} filtres au plus : supprimez-en un")
            else:
                store([*others, {"name": name, "params": params}])
                kit.flash("success", f"Filtre « {name} » enregistré")
        return redirect(url_for("journal_page", **params))

    @app.post("/journal/filtres/supprimer")
    @kit.require("journal.read")
    def journal_filter_delete():
        name = request.form.get("name") or ""
        store([s for s in saved() if s["name"] != name])
        kit.flash("success", "Filtre supprimé")
        return redirect(url_for("journal_page"))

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
