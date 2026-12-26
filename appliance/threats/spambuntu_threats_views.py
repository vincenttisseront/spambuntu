"""Vues calculées sur la base des menaces : tableau de bord, vue d'ensemble, campagnes, fiche d'un message, qualité de l'IA.

Lecture seule. Tout est renvoyé sous forme de dictionnaires JSON pour la console, qui n'accède jamais à la base elle-même.
"""
from __future__ import annotations

import collections
import json
import re
import time

import spambuntu_logs as logs
import spambuntu_symbols as symdoc
import spambuntu_threatmodel as model
from spambuntu_threats_store import Store, StoreError, is_click

PERIODS = {24: 3600, 168: 6 * 3600, 720: 86400}          # période (h) -> largeur d'une barre
SEVERE_SQL = ",".join(f"'{t}'" for t in model.SEVERE)
TOP = 10


def rows(cursor) -> list:
    return [dict(r) for r in cursor]


def buckets(hours: int, now: float) -> tuple:
    """(débuts des tranches, largeur). Les tranches de six heures et d'un jour partent de minuit, heure locale."""
    step = PERIODS.get(hours) or (3600 if hours <= 48 else 86400)
    local = time.localtime(now)
    if step >= 6 * 3600:
        midnight = int(time.mktime((*local[:3], 0, 0, 0, 0, 0, -1)))
        last = midnight + int((now - midnight) // step) * step
    else:
        last = int(now // step) * step
    return [last - i * step for i in range(hours * 3600 // step - 1, -1, -1)], step


def series(store: Store, kind: str, names, hours: int, now: float) -> list:
    """[{start, nom: total…}] : une entrée par tranche, y compris les tranches vides."""
    starts, step = buckets(hours, now)
    out = [{"start": s, **{n: 0 for n in names}} for s in starts]
    for r in store.all("SELECT h, name, sum(n) n FROM hourly WHERE kind=? AND h>=? AND h<=? GROUP BY h, name", (kind, starts[0] // 3600, int(now // 3600))):
        index = (r["h"] * 3600 - starts[0]) // step
        if 0 <= index < len(out) and r["name"] in out[index]:
            out[index][r["name"]] += r["n"]
    return out


def totals(store: Store, kind: str, start: float, end: float) -> dict:
    return {r["name"]: r["n"] for r in store.all("SELECT name, sum(n) n FROM hourly WHERE kind=? AND h>=? AND h<? GROUP BY name", (kind, int(start // 3600), int(end // 3600)))}


def window(hours: int, now: float) -> tuple:
    """(début, fin, début de la période précédente), alignés sur les tranches affichées."""
    starts, _ = buckets(hours, now)
    end = (int(now // 3600) + 1) * 3600
    return starts[0], end, starts[0] - (end - starts[0])


def summary(store: Store, hours: int, now: float) -> dict:
    """Volumes d'une période, avec ceux de la précédente (tendance)."""
    start, end, before = window(hours, now)
    counts, previous = totals(store, "cat", start, end), totals(store, "cat", before, start)
    oldest = store.one("SELECT min(h) h FROM hourly WHERE kind='cat'")["h"]
    top = lambda kind, n=8: [{"name": k, "count": v} for k, v in collections.Counter(totals(store, kind, start, end)).most_common(n)]  # noqa: E731
    threat_top = lambda column: rows(
        store.db.execute(
            f"SELECT {column} name, count(*) count FROM messages WHERE ts>=? AND threat IS NOT NULL AND {column}<>'' GROUP BY 1 ORDER BY 2 DESC LIMIT 8", (start,)
        )
    )  # noqa: E731
    steps, step = buckets(hours, now)
    return {
        "hours": hours,
        "total": sum(counts.values()),
        "counts": {c: counts.get(c, 0) for c in logs.CATEGORIES},
        "previous": {c: previous.get(c, 0) for c in logs.CATEGORIES},
        "previous_total": sum(previous.values()),
        "has_previous": oldest is not None and oldest * 3600 <= before + 3600,
        "step": step,
        "timeline": series(store, "cat", logs.CATEGORIES, hours, now),
        "top_sender_domains": threat_top("domain"),
        "top_ips": threat_top("ip"),
        "top_symbols": top("symbol"),
        "rule_hits": totals(store, "rule", start, end),
        "oldest": oldest * 3600 if oldest is not None else None,
    }


def overview(store: Store, hours: int, now: float, vips=()) -> dict:
    start, end, before = window(hours, now)
    seen, stopped, was = totals(store, "threat", start, end), totals(store, "stop", start, end), totals(store, "threat", before, start)
    released = collections.Counter()
    for r in store.all("SELECT engines FROM messages WHERE ts>=? AND threat IS NOT NULL AND outcome='released'", (start,)):
        released.update((r["engines"] or "").split())
    detected, alone = totals(store, "engine", start, end), totals(store, "alone", start, end)
    engines = [
        {"key": k, "name": model.ENGINES[k], "detections": n, "alone": alone.get(k, 0), "released": released.get(k, 0)}
        for k, n in collections.Counter(detected).most_common()
        if k in model.ENGINES
    ]
    people = rows(
        store.db.execute(
            "SELECT rcpt, sum(weight) weight, count(*) n, sum(weight>=8) severe, sum(1-stopped) missed FROM targets WHERE ts>=? GROUP BY rcpt ORDER BY 2 DESC, 3 DESC LIMIT ?",
            (start, TOP),
        )
    )
    vips = {str(v).lower() for v in vips}
    for p in people:
        p["vip"] = p["rcpt"] in vips
    top = lambda column, extra="": rows(
        store.db.execute(
            f"SELECT {column} name, count(*) n, sum(threat IN ({SEVERE_SQL})) severe FROM messages WHERE ts>=? AND threat IS NOT NULL AND coalesce({column},'')<>'' "  # noqa: E731
            f"GROUP BY 1 ORDER BY 2 DESC LIMIT ?{extra}",
            (start, TOP),
        )
    )
    clicks = [r for r in store.all("SELECT * FROM events WHERE engine='links' AND t>=?", (start,)) if is_click(r["engine"], dict(r))]
    files, rank = {}, {"clean": 0, "suspicious": 1, "malicious": 2}             # un fichier lu puis ouvert compte une fois, avec son pire verdict
    for r in store.all("SELECT sha256, verdict FROM events WHERE engine='sandbox' AND kind IN ('static','detonation') AND t>=?", (start,)):
        if r["verdict"] in rank and rank[r["verdict"]] >= rank[files.get(r["sha256"], "clean")]:
            files[r["sha256"]] = r["verdict"]
    sandbox = collections.Counter(files.values())
    stopped_click = lambda c: (json.loads(c["detail"]).get("action", "") if c["detail"] else "") == "block" or not c["detail"] and c["verdict"] == "malicious"      # noqa: E731
    blocked = [c for c in clicks if stopped_click(c)]
    clickers = collections.Counter((c["rcpts"] or "?").split()[0] for c in blocked)
    return {
        "hours": hours,
        "types": [
            {"key": k, "name": v[0], "icon": v[2], "seen": seen.get(k, 0), "stopped": stopped.get(k, 0), "previous": was.get(k, 0)} for k, v in model.THREATS.items()
        ],
        "analysed": sum(totals(store, "cat", start, end).values()),
        "timeline": series(store, "threat", list(model.THREATS), hours, now),
        "step": buckets(hours, now)[1],
        "engines": engines,
        "people": people,
        "senders": top("sender"),
        "domains": top("domain"),
        "countries": top("country"),
        "clicks": {"total": len(clicks), "blocked": len(blocked), "people": clickers.most_common(5)},
        "sandbox": dict(sandbox),
        "alerts": store.one("SELECT count(*) n FROM alerts WHERE state='open'")["n"],
        "campaigns": len(campaigns(store, hours, now)["campaigns"]),
        **state(store),
    }


def state(store: Store) -> dict:
    """Fraîcheur et étendue de la base."""
    r = store.one("SELECT min(ts) a, count(*) n FROM messages")
    return {"since": r["a"], "synced_at": int(store.meta("synced_at") or 0), "stored": r["n"]}


# --------------------------------------------------------------------------- campagnes

def campaigns(store: Store, hours: int, now: float, kind: str = "", limit: int = 100) -> dict:
    start, minimum = window(hours, now)[0], store.cfg["campaign_min"]
    found = store.all("SELECT * FROM clusters WHERE last>=? AND n>=? AND threats>=1 ORDER BY severe>0 DESC, last DESC LIMIT 500", (start, minimum))
    out = []
    for c in found:
        info = _campaign(store, c)
        if not kind or info["threat"] == kind:
            out.append(info)
        if len(out) >= limit:
            break
    return {"campaigns": out, "minimum": minimum}


def _campaign(store: Store, c) -> dict:
    threats, fates = collections.Counter(), collections.Counter()
    rcpts, senders = set(), set()
    for m in store.all("SELECT threat, category, outcome, rcpts, sender FROM messages WHERE cluster=? LIMIT 5000", (c["id"],)):
        if m["threat"]:
            threats[m["threat"]] += 1
        fates["released" if m["outcome"] == "released" else "deleted" if m["outcome"] == "deleted" else model.CATEGORIES[m["category"]]] += 1
        rcpts.update((m["rcpts"] or "").split())
        senders.add(m["sender"])
    threat = max(threats, key=lambda t: (model.SEVERITY[t] * threats[t], t)) if threats else ""
    return {
        "id": c["id"],
        "subject": c["subject"] or "",
        "first": c["first"],
        "last": c["last"],
        "n": c["n"],
        "severe": c["severe"],
        "threat": threat,
        "threat_name": model.LABELS.get(threat, ""),
        "fates": dict(fates),
        "delivered": fates["delivered"] + fates["tagged"] + fates["released"],
        "recipients": len(rcpts),
        "senders": len(senders),
    }


def campaign(store: Store, cid: int, held=frozenset()) -> dict:
    c = store.one("SELECT * FROM clusters WHERE id=?", (cid,))
    if c is None:
        raise StoreError("Campagne introuvable : elle a peut-être dépassé la durée de conservation")
    info = _campaign(store, c)
    messages = [store.record(m) for m in store.all("SELECT * FROM messages WHERE cluster=? ORDER BY ts DESC LIMIT 500", (cid,))]
    for m in messages:
        m["held"] = m["qid"] in held
    by_time = collections.Counter(m["ts"] // 3600 for m in messages)
    ioc = indicators(store, c, messages)
    events = collections.Counter(
        (e["engine"], e["threat"] or e["kind"])
        for e in store.all(
            "SELECT engine, kind, threat FROM events WHERE message IN (SELECT id FROM messages WHERE cluster=?) AND verdict IN ('malicious','suspicious') LIMIT 2000",
            (cid,),
        )
    )
    recipients = collections.Counter(r for m in messages for r in m["rcpts"])
    return {
        **info,
        "messages": messages,
        "timeline": [{"start": h * 3600, "n": n} for h, n in sorted(by_time.items())],
        "indicators": ioc,
        "detections": [{"engine": e, "threat": t, "n": n} for (e, t), n in events.most_common(12)],
        "top_recipients": recipients.most_common(12),
        "held": sum(m["held"] for m in messages),
    }


def indicators(store: Store, c, messages: list) -> list:
    """Indicateurs d'une campagne : [{kind, value, count}] (expéditeurs, domaines, adresses IP, domaines de liens, pièces, liens)."""
    import spambuntu_similarity as similar
    out = []
    ok = {m["domain"] for m in store.all("SELECT DISTINCT domain FROM messages WHERE cluster=? AND outcome='released'", (c["id"],))}
    for kind, values in (("sender", collections.Counter(m["sender"].lower() for m in messages if m["sender"])),
                         ("domain", collections.Counter(m["sender"].rpartition("@")[2].lower() for m in messages if "@" in m["sender"])),
                         ("ip", collections.Counter(m["ip"] for m in messages if m["ip"]))):
        out += [{"kind": kind, "value": v, "count": n} for v, n in values.most_common(50) if not (kind == "domain" and v in ok)]
    out += [{"kind": "link", "value": v, "count": n} for v, n in sorted(json.loads(c["links"]).items(), key=lambda x: -x[1]) if v not in similar.COMMON_DOMAINS]
    out += [
        {"kind": "file", "value": sha, "count": info[2], "type": info[0], "size": info[1]}
        for sha, info in sorted(json.loads(c["files"]).items(), key=lambda x: -x[1][2])
        if info[1] >= 1024
    ]
    urls = collections.Counter(
        e["url"]
        for e in store.all(
            "SELECT url FROM events WHERE url IS NOT NULL AND verdict='malicious' AND message IN (SELECT id FROM messages WHERE cluster=?) LIMIT 1000", (c["id"],)
        )
    )
    out += [{"kind": "url", "value": u, "count": n} for u, n in urls.most_common(30)]
    order = ("domain", "ip", "link", "url", "file", "sender")
    return sorted(out, key=lambda i: (order.index(i["kind"]), -i["count"]))


# --------------------------------------------------------------------------- alertes a posteriori

REASONS = {
    "late": "Un moteur a reconnu ce message comme dangereux après sa livraison",
    "click": "Un destinataire a cliqué sur un lien dangereux de ce message",
    "campaign": "Ce message ressemble à des messages arrêtés comme dangereux",
    "report": "Un utilisateur a signalé ce message, et l'hameçonnage a été confirmé",
}


def alerts(store: Store, state_: str = "open", limit: int = 200) -> list:
    out = []
    for a in store.all(
        "SELECT a.*, m.id mid_, m.ts, m.qid, m.mid, m.sender, m.rcpts, m.threat, m.cluster, m.category FROM alerts a JOIN messages m ON m.id=a.message WHERE a.state=? ORDER BY a.t DESC LIMIT ?",
        (state_, limit),
    ):
        out.append(
            {
                "id": a["id"],
                "t": a["t"],
                "reason": a["reason"],
                "text": REASONS.get(a["reason"], a["reason"]),
                "engine": a["engine"],
                "engine_name": model.ENGINES.get(a["engine"], ""),
                "detail": "" if a["reason"] == "campaign" else a["detail"],
                "ts": a["ts"],
                "ident": a["qid"] or a["mid"],
                "qid": a["qid"] or "",
                "mid": a["mid"] or "",
                "sender": a["sender"],
                "rcpts": (a["rcpts"] or "").split(),
                "campaign": a["cluster"],
                "acked_by": a["acked_by"] or "",
                "acked_at": a["acked_at"],
            }
        )
    return out


# --------------------------------------------------------------------------- fiche d'un message

def generic(name: str) -> bool:
    """La description de ce symbole est-elle celle de sa famille, et non la sienne ?"""
    import spambuntu_engines as engines
    return name not in symdoc._EXACT and name not in engines.declared()


def explain(m: dict) -> list:
    """Pourquoi la passerelle a pris cette décision : phrases en français, de la plus déterminante à la moins."""
    out = []
    if m["category"] == "quarantined" and any(s["name"] == "SPAMBUNTU_SANDBOX_HOLD" for s in m.get("sym_all", [])):
        out.append("Le sandbox a retenu ce message pour ouvrir sa pièce jointe dans une machine isolée.")
    elif m["rule"]:
        verb = {"delivered": "livré", "tagged": "livré et marqué comme indésirable", "quarantined": "mis en quarantaine", "rejected": "rejeté", "deferred": "différé"}[m["category"]]
        out.append(f"La règle « {m['rule']} » a {verb} ce message.")
    strong, names = [], {s["name"] for s in m.get("sym_all", [])}
    for s in m.get("sym_all", []):
        if model.detects(s["name"], s["score"]) and not (s["name"] == "SPAMBUNTU_AI" and any(n.startswith("SPAMBUNTU_AI_") for n in names)):
            _, text = symdoc.describe(s["name"])
            points = sum(v for k, v in model.signal_points(s["name"]).items() if k != "bulk")
            strong.append((points / 10 + max(s["score"], 0), f"{text or 'Contrôle de Rspamd'} ({s['name']})" if generic(s["name"]) else text))
    out += [text + "." for _, text in sorted(strong, key=lambda x: -x[0])[:5]]
    if not strong:
        out.append("Aucun moteur n'a relevé de signal important.")
    return list(dict.fromkeys(out))


def message(store: Store, ident: str, held=frozenset()) -> dict:
    row = store.find_message(ident, ident)
    if row is None:
        raise StoreError("Message introuvable : il a peut-être dépassé la durée de conservation, ou n'est pas encore collecté")
    m = store.record(row, detail=True)
    groups: dict = {}
    for s in sorted(m["sym_all"], key=lambda s: (-abs(s["score"]), s["name"])):
        if s["name"] == "SPAMBUNTU_RULE":
            continue
        s["category"], s["text"] = symdoc.describe(s["name"])
        s["detects"], s["generic"] = model.detects(s["name"], s["score"]), generic(s["name"])
        groups.setdefault(model.engine_of(s["name"]) or "other", []).append(s)
    order = [*model.ENGINES, "other"]
    engines = [{"key": k, "name": model.ENGINES.get(k, "Autres contrôles"), "symbols": groups[k], "points": round(sum(s["score"] for s in groups[k]), 2),
                "alert": any(s["detects"] for s in groups[k])} for k in order if k in groups]
    events = [
        {**dict(e), "detail": json.loads(e["detail"]) if e["detail"] else {}, "engine_name": model.SOURCES.get(e["engine"], e["engine"]), "late": e["t"] > m["ts"] + 10}
        for e in store.all(
            "SELECT * FROM events WHERE message=? OR (qid=? AND qid<>'' AND t BETWEEN ? AND ?) ORDER BY t LIMIT 200",
            (m["id"], m["qid"], m["ts"] - 1800, m["ts"] + 90 * 86400),
        )
    ]
    notes = [
        {"id": n["id"], "t": n["t"], "kind": n["kind"], "actor": n["actor"], **json.loads(n["data"])}
        for n in store.all("SELECT * FROM notes WHERE message=? ORDER BY t DESC LIMIT 20", (m["id"],))
    ]
    quoted = store.one(
        "SELECT data FROM evidence WHERE ((qid=? AND qid<>'') OR (mid=? AND mid<>'')) AND t BETWEEN ? AND ? ORDER BY t DESC LIMIT 1",
        (m["qid"], m["mid"], m["ts"] - 1800, m["ts"] + 1800),
    )
    cluster = store.one("SELECT * FROM clusters WHERE id=?", (row["cluster"],)) if row["cluster"] else None
    siblings = _campaign(store, cluster) if cluster and cluster["n"] >= store.cfg["campaign_min"] and cluster["threats"] else None
    delivery = logs.read_delivery(m["qid"], logs.MAX_HOURS, store.now()) if m["qid"] else []
    return {
        "message": m,
        "threat_name": model.LABELS.get(m["threat"], ""),
        "explanation": explain(m),
        "engines": engines,
        "events": events,
        "evidence": json.loads(quoted["data"]) if quoted else [],
        "notes": notes,
        "campaign_info": siblings,
        "delivery": delivery,
        "held": m["qid"] in held,
        "alerts": [
            {"id": a["id"], "t": a["t"], "text": REASONS.get(a["reason"], ""), "state": a["state"]} for a in store.all("SELECT * FROM alerts WHERE message=?", (m["id"],))
        ],
    }


def facts(data: dict) -> list:
    """Faits d'une fiche transmis au LLM pour la note de synthèse : ni contenu, ni objet, ni adresse de destinataire."""
    m = data["message"]
    out = [
        f"Décision de la passerelle : {m['category']} ; type de menace : {data['threat_name'] or 'aucune'} ; score {m['score']} pour un seuil de rejet de {m['limit']}.",
        f"Domaine de l'expéditeur : {m['sender'].rpartition('@')[2] or 'inconnu'} ; pays : {m['country'] or 'inconnu'} ; nombre de destinataires : {len(m['rcpts'])}.",
        *data["explanation"],
    ]
    for e in data["engines"]:
        out += [f"{e['name']} : {s['text']}." for s in e["symbols"] if s["text"] and (s["detects"] or e["key"] in ("auth", "sender", "sandbox", "links"))][:4]
    for e in data["events"][:10]:
        text = " ".join(str(x) for x in (e["engine_name"], e["kind"], e["verdict"] or "", e["threat"] or "") if x)
        out.append(f"Événement{' postérieur à la livraison' if e['late'] else ''} : {text}.")
    if data["campaign_info"]:
        c = data["campaign_info"]
        out.append(f"Le message appartient à un groupe de {c['n']} messages semblables, reçus par {c['recipients']} personnes ; {c['delivered']} ont été livrés.")
    if m["outcome"]:
        out.append("Un administrateur a ensuite " + ("libéré" if m["outcome"] == "released" else "supprimé") + " ce message.")
    return [re.sub(r"\s+", " ", x)[:300] for x in dict.fromkeys(out)][:36]


# --------------------------------------------------------------------------- qualité de l'IA

def ai_quality(store: Store, days: int, now: float, risky) -> dict:
    """Appels, délais, accord avec les décisions de l'administrateur, effet réel ou fantôme."""
    start = now - days * 86400
    verdicts = store.all("SELECT e.*, m.category, m.outcome, m.rule, (SELECT data FROM notes n WHERE n.message=m.id AND n.kind='label' ORDER BY n.t DESC LIMIT 1) label "
                         "FROM events e LEFT JOIN messages m ON m.id=e.message WHERE e.engine='ai' AND e.kind='verdict' AND e.t>=?", (start,))
    errors = store.all("SELECT threat, count(*) n FROM events WHERE engine='ai' AND kind='error' AND t>=? GROUP BY 1 ORDER BY 2 DESC LIMIT 5", (start,))
    times, by_category, by_model, by_trigger = [], {}, {}, collections.Counter()
    modes = {"active": collections.Counter(), "shadow": collections.Counter()}
    agreement, daily = collections.Counter(), {}
    first = int(time.mktime((*time.localtime(start)[:3], 0, 0, 0, 0, 0, -1)))
    for v in verdicts:
        detail = json.loads(v["detail"]) if v["detail"] else {}
        cached, danger = bool(detail.get("cached")), v["threat"] in risky
        if not cached and v["ms"]:
            times.append(v["ms"])
        truth = None
        if v["label"]:
            truth = json.loads(v["label"]).get("category") in risky
        elif v["outcome"]:
            truth = v["outcome"] == "deleted"
        entry = by_category.setdefault(v["threat"], {"n": 0, "right": 0, "wrong": 0})
        entry["n"] += 1
        if truth is not None:
            entry["right" if truth == danger else "wrong"] += 1
            agreement[("tp" if danger else "fn") if truth else ("fp" if danger else "tn")] += 1
        used = by_model.setdefault(str(detail.get("model", "?"))[:100], {"n": 0, "ms": []})
        used["n"] += 1
        if not cached and v["ms"]:
            used["ms"].append(v["ms"])
        by_trigger[str(detail.get("trigger", "window"))] += 1
        mode = modes["shadow" if detail.get("mode") == "shadow" else "active"]
        mode["n"] += 1
        mode["risky"] += danger
        if danger and v["category"] is not None and v["category"] in (0, 1):
            mode["delivered"] += 1                    # l'IA voyait un danger, le message est quand même arrivé
        if danger and v["category"] in (2, 3):
            mode["stopped"] += 1
        day = first + int((v["t"] - first) // 86400) * 86400
        slot = daily.setdefault(day, {"calls": 0, "cached": 0})
        slot["cached" if cached else "calls"] += 1
    times.sort()
    pick = lambda values, q: values[min(len(values) - 1, int(len(values) * q))] if values else 0          # noqa: E731
    total_days = int((now - first) // 86400) + 1
    return {"days": days, "verdicts": len(verdicts), "calls": sum(d["calls"] for d in daily.values()), "cached": sum(d["cached"] for d in daily.values()),
            "errors": [{"text": e["threat"] or "?", "n": e["n"]} for e in errors], "failed": sum(e["n"] for e in errors), "p50": pick(times, 0.5), "p95": pick(times, 0.95),
            "categories": [{"key": k, **v} for k, v in sorted(by_category.items(), key=lambda x: -x[1]["n"])],
            "models": [{"name": k, "n": v["n"], "p50": pick(sorted(v["ms"]), 0.5)} for k, v in sorted(by_model.items(), key=lambda x: -x[1]["n"])[:6]],
            "triggers": dict(by_trigger), "modes": {k: dict(v) for k, v in modes.items()}, "agreement": {k: agreement.get(k, 0) for k in ("tp", "fp", "fn", "tn")},
            "timeline": [{"start": first + i * 86400, **daily.get(first + i * 86400, {"calls": 0, "cached": 0})} for i in range(total_days)]}


# --------------------------------------------------------------------------- recherche (page Journal)

def like(text: str) -> str:
    return "%" + re.sub(r"([\\%_])", r"\\\1", text.strip().lower()) + "%"


def search(
    store: Store,
    hours: int,
    now: float,
    *,
    query="",
    action="",
    sender="",
    rcpt="",
    ip="",
    symbol="",
    rule="",
    threat="",
    country="",
    min_score=None,
    max_score=None,
    limit=500,
) -> list:
    """Même contrat que spambuntu_logs.search, sur toute la profondeur de la base."""
    where, args = ["ts>=?"], [int(now - hours * 3600)]
    add = lambda sql, *values: (where.append(sql), args.extend(values))                                    # noqa: E731
    if action:
        add("category=?", model.CATEGORIES.index(action))
    if query:
        add(
            "(lower(sender) LIKE ? ESCAPE '\\' OR lower(rcpts) LIKE ? ESCAPE '\\' OR lower(qid) LIKE ? ESCAPE '\\' OR lower(mid) LIKE ? ESCAPE '\\' OR ip LIKE ? ESCAPE '\\')",
            *[like(query)] * 5,
        )
    for value, column in ((sender, "sender"), (rcpt, "rcpts"), (ip, "ip")):
        if value:
            add(f"lower({column}) LIKE ? ESCAPE '\\'", like(value))
    if symbol:
        ids = [i for n, i in store._symbols.items() if symbol.strip().lower() in n.lower()][:60]
        if not ids:
            return []
        add("(" + " OR ".join(["symbols LIKE ?"] * len(ids)) + ")", *[f"% {i}:%" for i in ids])
    if rule:
        add("rule=?", rule.strip().lower())
    if threat:
        add("threat=?", threat)
    if country:
        add("country=?", country)
    if min_score is not None:
        add("score>=?", min_score)
    if max_score is not None:
        add("score<=?", max_score)
    return [store.record(r) for r in store.all(f"SELECT * FROM messages WHERE {' AND '.join(where)} ORDER BY ts DESC LIMIT ?", (*args, limit))]
