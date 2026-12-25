"""Mes messages : liste, recherche, tri, actions en lot, détail en texte seul."""
from __future__ import annotations

import re

from flask import abort, g, redirect, request, url_for

PER_PAGE = 25
MAX_BULK = 50
QID_RE = re.compile(r"[0-9A-Za-z]{6,25}")
SORTS = (("date", "Les plus récents"), ("score", "Les plus suspects"), ("expediteur", "Expéditeur"))
BULK = ("release", "approve", "block", "delete")


def register(app, kit):

    def filters(source) -> dict:
        text = "".join(ch for ch in (source.get("q") or "").strip() if ch.isprintable())[:100]
        page = source.get("page", "1")
        sort = source.get("tri", "date")
        return {"q": text, "tri": sort if sort in dict(SORTS) else "date", "page": int(page) if re.fullmatch(r"[1-9]\d{0,4}", page or "") else 1}

    def params(f: dict, **over) -> dict:
        return {k: v for k, v in {**f, **over}.items() if v and {"tri": "date", "page": 1}.get(k) != v}

    @app.get("/messages")
    @kit.member("messages")
    def messages():
        f = filters(request.args)
        found = kit.user("messages", g.rcpt)
        if not found.get("ok"):
            return kit.page("portail_erreur.html", 502, error="Vos messages ne peuvent pas être affichés pour le moment. Réessayez dans quelques minutes.")
        items, needle = found.get("messages", []), f["q"].lower()
        rows = [m for m in items if not needle or needle in f"{m.get('from', '')} {m.get('subject', '')}".lower()]
        rows.sort(key={"score": lambda m: (-(m.get("score") or 0), -m["arrived"]), "expediteur": lambda m: (m.get("from", "").lower(), -m["arrived"])}.get(f["tri"], lambda m: -m["arrived"]))
        pages = max(1, -(-len(rows) // PER_PAGE))
        f["page"] = min(f["page"], pages)
        start = (f["page"] - 1) * PER_PAGE
        shown = rows[start:start + PER_PAGE]
        return kit.page("portail_messages.html", active="messages", messages=shown, total=len(items), found=len(rows), blocked=found.get("blocked", 0),
                        reserved=found.get("reserved", []), f=f, params=lambda **o: params(f, **o), pages=pages, sorts=SORTS, profile=g.profile,
                        bulk=[a for a in BULK if any(a in m.get("actions", []) for m in shown)])

    @app.get("/messages/<qid>")
    @kit.member("messages")
    def message(qid):
        if not QID_RE.fullmatch(qid):
            abort(404)
        found = kit.user("message", g.rcpt, "--id", qid)
        if not found.get("ok"):
            kit.flash("error", kit.t(found.get("error") or "Le service ne répond pas"))
            return redirect(url_for("messages"))
        return kit.page("portail_message.html", active="messages", m=found["message"], profile=g.profile)

    @app.post("/messages/action")
    @kit.member("messages")
    def message_action():
        action, ids = request.form.get("action", ""), list(dict.fromkeys(request.form.getlist("id")))[:MAX_BULK]
        back = redirect(url_for("messages", **params(filters(request.form))))
        if action not in (*BULK, "report", "request") or not ids or not all(QID_RE.fullmatch(i) for i in ids):
            kit.flash("error", kit.t("Sélectionnez au moins un message"))
            return back
        if not kit.allow("action", 60):
            kit.flash("error", kit.t("Trop de demandes : patientez quelques minutes puis recommencez."))
            return back
        done, errors, last = 0, [], ""
        for qid in ids:
            result = kit.user("act", g.rcpt, "--id", qid, "--action", action, "--via", "portail")
            if result.get("ok"):
                done, last = done + 1, result.get("message") or ""
            else:
                errors.append(kit.t(result.get("error") or "Le service ne répond pas"))
        if len(ids) == 1:
            kit.flash("error" if errors else "success", errors[0] if errors else kit.t(last))
        else:
            text = f"{done} message(s) traité(s)" + (f", {len(errors)} refusé(s) : {errors[0]}" if errors else "")
            kit.flash("error" if errors else "success", kit.t(text))
        return back
