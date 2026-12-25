"""Graphiques de la console : géométrie calculée ici, dessinée en SVG par templates/_charts.html.

La CSP interdit les styles en ligne. Les abscisses sont en pour cent et les ordonnées en pixels : le dessin s'adapte à la
largeur sans déformer le texte ni les arrondis. Chaque graphique a une légende, une infobulle (charts.js) et ses valeurs en
tableau. Couleurs : jetons --c-* de style.css, vérifiés pour le daltonisme sur les fonds clair et sombre.
"""
from __future__ import annotations

import time

COUNTRIES = dict(p.split(":") for p in (
    "AE:Émirats arabes unis,AL:Albanie,AR:Argentine,AT:Autriche,AU:Australie,BA:Bosnie-Herzégovine,BD:Bangladesh,BE:Belgique,BG:Bulgarie,BJ:Bénin,BR:Brésil,BY:Biélorussie,CA:Canada,CH:Suisse,"
    "CI:Côte d'Ivoire,CL:Chili,CM:Cameroun,CN:Chine,CO:Colombie,CY:Chypre,CZ:Tchéquie,DE:Allemagne,DK:Danemark,DZ:Algérie,EE:Estonie,EG:Égypte,ES:Espagne,FI:Finlande,FR:France,GB:Royaume-Uni,"
    "GH:Ghana,GR:Grèce,HK:Hong Kong,HR:Croatie,HU:Hongrie,ID:Indonésie,IE:Irlande,IL:Israël,IN:Inde,IR:Iran,IS:Islande,IT:Italie,JP:Japon,KE:Kenya,KR:Corée du Sud,KZ:Kazakhstan,LB:Liban,LT:Lituanie,"
    "LU:Luxembourg,LV:Lettonie,MA:Maroc,MD:Moldavie,MT:Malte,MX:Mexique,MY:Malaisie,NG:Nigeria,NL:Pays-Bas,NO:Norvège,NZ:Nouvelle-Zélande,PA:Panama,PH:Philippines,PK:Pakistan,PL:Pologne,PT:Portugal,"
    "RO:Roumanie,RS:Serbie,RU:Russie,SA:Arabie saoudite,SC:Seychelles,SE:Suède,SG:Singapour,SI:Slovénie,SK:Slovaquie,SN:Sénégal,TH:Thaïlande,TN:Tunisie,TR:Turquie,TW:Taïwan,UA:Ukraine,US:États-Unis,"
    "VN:Viêt Nam,ZA:Afrique du Sud").split(","))
DAYS = ("lun.", "mar.", "mer.", "jeu.", "ven.", "sam.", "dim.")


def number(value) -> str:
    """12480 -> « 12 480 » (espace fine insécable)."""
    return f"{int(value or 0):,}".replace(",", "\u202f")


def compact(value: int) -> str:
    if value >= 10000:
        return f"{value / 1000:.0f}\u202fk" if value % 1000 == 0 or value >= 100000 else f"{value / 1000:.1f}\u202fk".replace(".", ",")
    return number(value)


def ceiling(peak: int) -> int:
    """Haut de l'axe : un nombre rond et pair, pour une graduation médiane entière."""
    scale = 1
    while True:
        for step in (2, 4, 6, 8, 10, 12, 16):
            if step * scale >= peak:
                return step * scale
        scale *= 10


def moment(ts: float, step: int) -> str:
    t = time.localtime(ts)
    if step >= 86400:
        return f"{DAYS[t.tm_wday]} {time.strftime('%d/%m', t)}"
    if step > 3600:
        return f"{DAYS[t.tm_wday]} {time.strftime('%d/%m', t)}, {t.tm_hour} h à {(t.tm_hour + step // 3600) % 24 or 24} h"
    return f"{time.strftime('%d/%m', t)}, {t.tm_hour} h"


def columns(points: list, series, step: int, height: int = 168) -> dict:
    """Colonnes empilées. `points` : [{"start", clé: valeur…}] ; `series` : [(clé, libellé, classe de couleur)], de bas en haut."""
    series = [(k, label, cls) for k, label, cls in series if len(series) <= 4 or any(p.get(k) for p in points)]
    total = [sum(p.get(k, 0) for k, _, _ in series) for p in points]
    top = ceiling(max(total, default=0) or 1)
    slot = 100 / max(1, len(points))
    cols = []
    for i, p in enumerate(points):
        y, segs = height, []
        for k, _, cls in series:
            value = p.get(k, 0)
            if value <= 0:
                continue
            h = max(2.0, value / top * height)
            segs.append({"y": round(y - h, 1), "h": round(max(1.5, h - (2 if h > 5 else 0.5)), 1), "cls": cls})
            y -= h
        cols.append({"x": round(i * slot, 3), "w": round(slot, 3), "bx": round((i + 0.2) * slot, 3), "bw": round(slot * 0.6, 3), "segs": segs, "when": moment(p["start"], step), "total": total[i],
                     "rows": [{"label": label, "value": p.get(k, 0), "cls": cls} for k, label, cls in reversed(series)]})
    every = max(1, -(-len(points) // 6))
    labels = [{"x": round((i + 0.5) * slot, 3), "text": time.strftime("%d/%m", time.localtime(p["start"])) if step > 3600 else f"{time.localtime(p['start']).tm_hour} h"}
              for i, p in enumerate(points) if (len(points) - 1 - i) % every == 0]
    if step == 21600:                                       # tranches de six heures : une étiquette par jour
        labels = [{"x": round((i + 2) * slot, 3), "text": time.strftime("%d/%m", time.localtime(p["start"]))} for i, p in enumerate(points) if time.localtime(p["start"]).tm_hour == 0 and i + 2 <= len(points)]
    return {"height": height, "cols": cols, "series": [{"key": k, "label": label, "cls": cls, "total": sum(p.get(k, 0) for p in points)} for k, label, cls in series], "labels": labels,
            "ticks": [{"y": round(height * (1 - f), 1), "label": compact(int(top * f))} for f in (1, 0.5, 0)], "empty": not any(total), "sum": sum(total)}


def trend(now: int, before: int, known: bool = True) -> dict | None:
    """Évolution par rapport à la période précédente ; None si elle n'est pas comparable (installation récente, trop peu de messages)."""
    if not known or before < 5:
        return None
    change = round((now - before) / before * 100)
    return {"sign": "up" if change > 0 else "down" if change < 0 else "same", "text": f"{'+' if change > 0 else '−' if change < 0 else ''}{abs(change)} %" if abs(change) < 1000 else "×" + str(round(now / before)), "before": before}


def bars(items: list, key: str = "n") -> list:
    """Barres horizontales : ajoute à chaque élément sa largeur en pour cent du plus grand."""
    peak = max((i[key] for i in items), default=0) or 1
    return [{**i, "pct": round(max(1.5, i[key] / peak * 100), 1)} for i in items]


def delay(ms) -> str:
    """45 -> « 45 ms » ; 12034 -> « 12,0 s »."""
    ms = int(ms or 0)
    return f"{ms} ms" if ms < 1000 else f"{ms / 1000:.1f} s".replace(".", ",")


def register(app) -> None:
    app.add_template_filter(delay, "delay")
    app.add_template_filter(number, "num")
    app.add_template_filter(compact, "compact")
    app.add_template_filter(lambda code: COUNTRIES.get(code, code), "country")
    app.add_template_filter(ago, "ago")
    app.add_template_filter(duration, "duration")


def ago(ts, now: float | None = None) -> str:
    """« il y a 12 min » ; une date au-delà de deux jours."""
    if not ts:
        return "jamais"
    delta = int((now or time.time()) - ts)
    if delta < 90:
        return "à l'instant"
    if delta < 5400:
        return f"il y a {delta // 60} min"
    if delta < 48 * 3600:
        return f"il y a {round(delta / 3600)} h"
    return time.strftime("le %d/%m/%Y", time.localtime(ts))


def duration(seconds) -> str:
    seconds = int(seconds or 0)
    if seconds < 90:
        return f"{seconds} s"
    if seconds < 5400:
        return f"{seconds // 60} min"
    return f"{seconds / 3600:.0f} h" if seconds < 172800 else f"{seconds / 86400:.0f} j"
