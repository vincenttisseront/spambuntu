"""Assistant DMARC : accompagne un domaine de p=none à p=quarantine puis p=reject, d'après les rapports reçus et le DNS publié.

Il ne publie rien : il dit où en est chaque domaine, ce qui bloque l'étape suivante, ce que cette étape changerait pour les messages
réels, et l'enregistrement exact à publier. Il conseille aussi de revenir en arrière si un service légitime se met à échouer.

L'adresse des rapports est publique et un faux rapport s'écrit en quelques lignes. Un avis favorable demande donc que la conformité soit
bonne partout, ET dans les rapports de grands destinataires connus, dont l'adresse est prouvée par DMARC (ou déposés par
l'administrateur). Un faux rapport peut retarder l'avis, jamais le provoquer.
"""
from __future__ import annotations

import time

import spambuntu_dmarc as reports
import spambuntu_dnscheck as dnscheck

DAYS = 35                       # période examinée
MIN_DAYS = 28                   # à chaque étape : la RFC 9989 (7.4) demande au moins un mois d'observation, puis autant en quarantaine
MIN_RATE = 98.0
NOISE_SHARE, NOISE_COUNT = 0.01, 20     # source inconnue trop petite pour compter : usurpations éparses, transferts
MAX_DOMAINS, MAX_LISTED = 100, 30
# Expéditeurs exacts des rapports des plus grands destinataires. Jamais un domaine où chacun peut ouvrir une boîte (outlook.com, yahoo.com,
# orange.fr…) : un message conforme à DMARC y prouve seulement qu'on a un compte.
KNOWN = frozenset(("google.com", "microsoft.com", "dmarc.yahoo.com", "amazonses.com", "corp.mail.ru", "alerts.comcast.net", "sicher.gmx.net", "sicher.web.de", "fastmaildmarc.com"))
STAGES = (     # (clé, nom, ce que cela change)
    ("start", "Publier une politique d'observation", "p=none avec une adresse de rapports : rien n'est bloqué."),
    ("observe", "Observer", "Les rapports disent qui envoie en votre nom. Rien n'est bloqué."),
    ("quarantine", "Quarantaine", "Les messages non conformes partent en indésirables."),
    ("reject", "Rejet", "Les messages non conformes sont refusés : votre adresse exacte n'est plus usurpable chez les destinataires qui appliquent DMARC."),
)
NEXT = {"observe": "quarantine", "quarantine": "reject"}
BACK = {"quarantine": "none", "reject": "quarantine"}


def _known(row) -> bool:
    if row["source"] == "upload":                            # fichier déposé par l'administrateur
        return True
    sender = row["sender"]
    if sender is None:                                       # reçu avant que l'expéditeur du rapport ne soit retenu
        sender = (row["email"] or "").rpartition("@")[2].lower()
    return bool(row["verified"]) and sender in KNOWN


def _summary(found: list) -> tuple:
    mine = [s for s in found if s["decision"] != "spoof"]
    total, passed = sum(s["total"] for s in mine), sum(s["passed"] for s in mine)
    return total, passed, round(100 * passed / total, 1) if total else 0.0


def _failures(found: list, total: int) -> tuple:
    """(sources non conformes, celles d'entre elles qui sont à identifier)"""
    limit = max(NOISE_COUNT, total * NOISE_SHARE)
    failing = [s for s in found if s["passed"] < s["total"] * MIN_RATE / 100]
    return failing, [s for s in failing if not s["decision"] and s["total"] - s["passed"] >= limit]


def evidence(db, domain: str, now: float, days: int = DAYS) -> dict:
    """Ce que les rapports prouvent sur un domaine. Les rapports dont l'expéditeur n'est pas prouvé sont écartés."""
    since = reports._since(days, now)                        # noqa: SLF001 - même découpage en jours que les autres vues
    rows = db.execute("SELECT id, org, email, day, p, pct, source, verified, sender, messages FROM reports WHERE domain=? AND day>=? ORDER BY day DESC, id DESC", (domain, since)).fetchall()
    proven = [r for r in rows if r["source"] == "upload" or r["verified"]]
    trusted = [r for r in proven if _known(r)]
    everything = reports.sources(db, since, domain, [r["id"] for r in proven])
    total, passed, rate = _summary(everything)
    surest = reports.sources(db, since, domain, [r["id"] for r in trusted]) if len(trusted) != len(proven) else everything
    sure_total, _, sure_rate = _summary(surest)
    # Jugé deux fois, avec et sans les rapports d'inconnus : des millions de faux succès ne doivent pas noyer un échec réel.
    failing, unknown = _failures(everything, total)
    if surest is not everything:
        more, notable = _failures(surest, sure_total)
        failing += [s for s in more if s["key"] not in {f["key"] for f in failing}]
        unknown += [s for s in notable if s["key"] not in {u["key"] for u in unknown}]
    return {
        "total": total, "passed": passed, "rate": min(rate, sure_rate) if sure_total else rate, "days": len({r["day"] for r in trusted}), "sure_total": sure_total,
        "refused": len(rows) - len(proven), "others": len(proven) - len(trusted), "reporters": sorted({r["org"] for r in trusted})[:12],
        "sure_fix": [s for s in _failures(surest, sure_total)[0] if s["decision"] == "legit"],
        "unknown": unknown[:MAX_LISTED], "fix": [s for s in failing if s["decision"] == "legit"][:MAX_LISTED],
        "noise": sum(s["total"] - s["passed"] for s in failing if not s["decision"] and s["key"] not in {u["key"] for u in unknown}), "spoofed": sum(s["total"] - s["passed"] for s in everything if s["decision"] == "spoof"),
        "policies": [(r["day"], r["p"], r["pct"]) for r in trusted],
    }


def held_days(policies: list, policy: str, pct: int) -> int:
    """Jours de rapports consécutifs, les plus récents, où cette politique était en vigueur."""
    days: set = set()
    for day, p, seen in policies:                            # du plus récent au plus ancien
        if (p, seen) != (policy, pct):
            if day not in days:
                break
            continue                                         # jour du changement : les deux politiques y figurent
        days.add(day)
    return len(days)


def advice(db, domain: str, source: dict, since: str) -> str:
    """Comment rendre conforme une source légitime, d'après ce que les destinataires ont vu de ses échecs."""
    ips = {i["ip"] for i in source["ips"]}
    signed: dict = {}
    spf: dict = {}
    broken = 0
    for r in db.execute("SELECT records.ip ip, records.dkim_domain dd, records.dkim_result dr, records.spf_domain sd, records.spf_result sr, sum(records.count) n FROM records JOIN reports ON reports.id=records.report"
                        " WHERE reports.domain=? AND reports.day>=? AND NOT records.dkim AND NOT records.spf GROUP BY 1,2,3,4,5 LIMIT 20000", (domain, since)):
        if r["ip"] not in ips:
            continue
        mine = r["dd"] and dnscheck.org_domain(r["dd"]) == dnscheck.org_domain(domain)
        if r["dr"] == "pass" and not mine:
            signed[r["dd"]] = signed.get(r["dd"], 0) + r["n"]
        elif mine and r["dr"] in ("fail", "hardfail", "permerror", "temperror", "neutral"):
            broken += r["n"]
        if r["sr"] == "pass" and r["sd"] and dnscheck.org_domain(r["sd"]) != dnscheck.org_domain(domain):
            spf[r["sd"]] = spf.get(r["sd"], 0) + r["n"]
    if broken:
        return (f"Il signe au nom de {domain}, mais la signature est jugée invalide : vérifiez que sa clé DKIM est publiée et complète. Si le message passe par un autre serveur "
                "qui le modifie (pied de page, liste), signez après lui.")
    if signed:
        return f"Il signe avec son propre domaine ({max(signed, key=signed.get)}) : activez chez lui la signature DKIM au nom de {domain}, puis publiez les enregistrements qu'il fournit."
    if spf:
        return f"SPF réussit pour {max(spf, key=spf.get)}, pas pour {domain} : activez chez lui DKIM au nom de {domain}, ou un domaine de retour (Return-Path) sous {domain}."
    return f"Rien ne prouve qu'il a le droit d'écrire pour {domain} : faites-lui signer ses messages (DKIM), ajoutez ses adresses à votre SPF, ou faites passer son courrier par cette passerelle."


def stage_of(policy: str, pct: int, published: bool, reporting: bool) -> str:
    """Étape réelle. pct=0, ou t=y, publie une politique sans l'appliquer : c'est le niveau inférieur qui compte."""
    if not published or policy == "none" and not reporting:
        return "start"
    level = ("none", "quarantine", "reject").index(policy) - (pct == 0 and policy != "none")
    return ("observe", "quarantine", "reject")[level]


def assess(db, domain: str, published: dict | None, address: str, now: float) -> dict:
    """Situation d'un domaine. `published` : {"record", "tags", "where", "count"} lu dans le DNS, ou None s'il ne répond pas."""
    proof, since = evidence(db, domain, now), reports._since(DAYS, now)            # noqa: SLF001
    last = proof["policies"][0] if proof["policies"] else None
    out = {"domain": domain, "record": "", "dns": published is not None, "criteria": [], "next": None, "back": None, "notes": [], "inherited": ""}
    if published is None:
        tags, where, policy, pct, reporting = {}, domain, (last[1] if last else "") or "none", last[2] if last else 100, bool(last)
        out["notes"].append("Le DNS ne répond pas : l'étape est déduite du dernier rapport. Réessayez avant de publier quoi que ce soit.")
    else:
        tags, where = published["tags"], published["where"]
        policy = str((tags.get("sp") if where != domain and tags.get("sp") else tags.get("p", ""))).lower()
        raw = str(tags.get("pct", "100"))
        pct = 0 if str(tags.get("t", "n")).lower() == "y" else int(raw) if raw.isdigit() and int(raw) <= 100 else 100
        reporting = "mailto:" in str(tags.get("rua", "")).lower()
        out["record"], out["inherited"] = published["record"], where if where != domain and published["record"] else ""
        if published["count"] > 1:
            out["notes"].append(f"{published['count']} enregistrements DMARC sont publiés : les destinataires les ignorent tous. Gardez-en un seul.")
        if published["record"] and policy not in ("none", "quarantine", "reject"):
            out["notes"].append("La politique publiée est mal écrite : elle ne protège rien.")
            policy = "none"
        if policy != "none" and pct == 0:
            out["notes"].append("La politique publiée est à l'essai (t=y ou pct=0) : les destinataires appliquent le niveau inférieur.")
        elif policy != "none" and pct < 100:
            out["notes"].append(f"pct={pct} n'existe plus dans la norme (RFC 9989, 2026) : les destinataires à jour appliquent déjà la politique à tous les messages, les autres à {pct} %. Les enregistrements proposés ici ne l'utilisent pas.")
        if reporting and address and address.lower() not in str(tags["rua"]).lower():
            out["notes"].append(f"Les rapports partent vers une autre adresse que {address} : cette passerelle ne les voit pas, sauf si vous les déposez.")
    stage = stage_of(policy, pct, bool(published["record"]) if published is not None else bool(last), reporting)
    held = held_days(proof["policies"], policy, pct)
    out.update(stage=stage, policy=policy, pct=pct, held=held, **{k: proof[k] for k in ("total", "passed", "rate", "days", "refused", "others", "reporters", "noise", "spoofed")})
    out["unknown"] = proof["unknown"]
    out["fix"] = [{**s, "advice": advice(db, domain, s, since)} for s in proof["fix"]]
    rua = address or f"dmarc@{domain}"
    name = f"_dmarc.{domain}"
    record = lambda p: {"name": name, "value": dnscheck.dmarc_record(tags, where, domain, rua, p)}          # noqa: E731
    if stage == "start":
        if published is not None:
            out["next"] = {**record("none"), "stage": "observe", "ready": True}
        return out
    # Revenir en arrière affaiblit la protection : seuls les rapports sûrs peuvent le conseiller, sinon un faux rapport ferait lever p=reject.
    broken = [s for s in proof["sure_fix"] if s["total"] - s["passed"] >= max(5, proof["sure_total"] * 0.005)]
    if stage in BACK and broken and published is not None:
        out["back"] = {**record(BACK[stage]), "stage": {"none": "observe"}.get(BACK[stage], BACK[stage]), "sources": [s["key"] for s in broken][:5], "lost": sum(s["total"] - s["passed"] for s in broken)}
    if stage not in NEXT:
        return out
    say = lambda key, ok, text: out["criteria"].append({"key": key, "ok": bool(ok), "text": text})               # noqa: E731
    plural = lambda n, one, many: f"{n} {one if n < 2 else many}"                                                # noqa: E731
    say("reports", proof["days"], f"Rapports de grands destinataires reçus ({', '.join(proof['reporters'][:4])})" if proof["reporters"] else "Aucun rapport d'un grand destinataire (Google, Microsoft, Yahoo…) pour l'instant")
    say("time", held >= MIN_DAYS, f"{plural(held, 'jour', 'jours')} de rapports avec la politique actuelle, sur {MIN_DAYS} attendus")
    say("volume", proof["sure_total"], f"{plural(proof['total'], 'message vu', 'messages vus')} par les destinataires en {DAYS} jours, hors usurpations")
    say("known", not proof["unknown"], "Toutes les sources notables sont identifiées" if not proof["unknown"] else f"{plural(len(proof['unknown']), 'source', 'sources')} à identifier : est-ce vous, ou une usurpation ?")
    say("fixed", not proof["fix"], "Tous vos services identifiés sont conformes" if not proof["fix"] else f"{plural(len(proof['fix']), 'service légitime échoue', 'services légitimes échouent')} encore")
    say("rate", proof["total"] and proof["rate"] >= MIN_RATE, f"{proof['rate']:g} % de conformité, sur {MIN_RATE:g} % attendus".replace(".", ","))
    ready = all(c["ok"] for c in out["criteria"]) and published is not None and published["count"] < 2
    out["next"] = {**record(NEXT[stage]), "stage": NEXT[stage], "ready": ready} if published is not None else None
    out["impact"] = {"legit": sum(s["total"] - s["passed"] for s in proof["fix"]), "unknown": sum(s["total"] - s["passed"] for s in proof["unknown"]) + proof["noise"], "spoofed": proof["spoofed"]}
    return out


def run(db, conf: dict, now: float | None = None, resolver=None) -> list:
    """Situation de chaque domaine protégé."""
    now = now or time.time()
    out, address = [], conf.get("address", "") if conf.get("receive") else ""
    try:
        resolver = resolver or dnscheck.Resolver(conf.get("resolver", ""))
    except dnscheck.DnsError:
        resolver = None
    for domain in conf.get("domains", [])[:MAX_DOMAINS]:
        published = None
        if resolver is not None:
            try:
                record, tags, where, count = dnscheck.dmarc_policy(domain, resolver)
                published = {"record": record, "tags": tags, "where": where, "count": count}
            except dnscheck.DnsError:
                pass
        out.append(assess(db, domain, published, address, now))
    return out
