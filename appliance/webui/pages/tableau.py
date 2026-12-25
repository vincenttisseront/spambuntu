"""Tableau de bord : volumes des dernières 24 heures."""
from __future__ import annotations

import time

from flask import render_template

import spambuntu_update as upd


def chart_bars(summary: dict, width: int = 720, height: int = 140) -> list:
    """Géométrie d'un histogramme empilé (SVG généré côté serveur : la CSP interdit les styles en ligne)."""
    buckets = summary.get("timeline") or []
    if not buckets:
        return []
    peak = max(sum(b.get(c, 0) for c in ("delivered", "tagged", "quarantined", "rejected", "deferred")) for b in buckets) or 1
    slot = width / len(buckets)
    bars = []
    for i, b in enumerate(buckets):
        y = height
        for cat in ("delivered", "tagged", "deferred", "quarantined", "rejected"):
            h = round(b.get(cat, 0) / peak * (height - 4), 2)
            if h <= 0:
                continue
            y = round(y - h, 2)
            bars.append({"x": round(i * slot + 1, 2), "y": y, "w": round(max(slot - 2, 1), 2), "h": h, "cat": cat,
                         "tip": f"{time.strftime('%d/%m %H:%M', time.localtime(b['start']))} · {cat} : {b.get(cat, 0)}"})
    return bars


def register(app, kit):
    kit.nav("", "index", "Tableau de bord", "dashboard", "index", order=10, permission="dashboard.read")

    @app.get("/")
    @kit.require("dashboard.read")
    def index():
        stats = kit.stats(["summary", "--hours", "24"])
        return render_template("index.html", active="index", check=upd.read_check(kit.update_conf()),
                               stats=stats if stats.get("ok") else None, bars=chart_bars(stats) if stats.get("ok") else [])
