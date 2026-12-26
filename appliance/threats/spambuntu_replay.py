"""Rejeu d'une règle de filtrage sur le trafic récent : ce qu'elle aurait changé, avant de l'enregistrer.

Source : la base des menaces, qui garde les métadonnées de chaque message entrant (enveloppe, adresse IP, pays, taille, date, score,
symboles de tous les moteurs, scores par classe, règle appliquée). Rien n'est conservé de plus pour le rejeu. Ce qui manque est dit :
  * jamais conservé (objet, texte, en-têtes, pièces, liens, nom affiché…) : la condition est « inconnue », le résultat est un maximum ;
  * conservé en partie (l'adresse affichée ne l'est pas, celle de l'enveloppe oui) : la condition est jugée sur l'enveloppe, et le résultat le dit.

Le sort de départ est le sort RÉEL du message. Il a été décidé par les règles du moment : si elles ont changé depuis, l'écart comprend
aussi ces changements. Lecture seule ; durée et nombre de messages bornés.
"""
from __future__ import annotations

import collections
import json
import time

import spambuntu_directory as directory
import spambuntu_lists as listcfg
import spambuntu_rulefields as fields
import spambuntu_rules as rulescfg
import spambuntu_threatmodel as model

MAX_ROWS, MAX_SECONDS, MAX_SAMPLES = 300_000, 20.0, 40
MAX_DAYS = 30
STORED_RCPTS, STORED_SYMBOLS = 20, 80       # limites de spambuntu_logs.parse_line

NOT_KEPT = {
    "from_name": "le nom affiché", "subject": "l'objet", "body": "le texte", "header": "les en-têtes", "language": "la langue", "sensitive": "l'objet et le texte",
    "att_present": "la liste des pièces jointes", "att_count": "la liste des pièces jointes", "att_name": "la liste des pièces jointes", "att_ext": "la liste des pièces jointes",
    "att_type": "la liste des pièces jointes", "att_size": "la liste des pièces jointes", "url_domain": "les liens", "url_count": "les liens",
    "hostname": "le nom du serveur d'envoi", "helo": "le nom annoncé par le serveur", "auth_user": "le compte authentifié",
}
ENVELOPE_ONLY = ("sender", "from_addr", "sender_group", "safelist", "blocklist")
OUTCOME = {"deliver": "delivered", "tag": "tagged", "quarantine": "quarantined", "redirect": "redirected", "reject": "rejected", "discard": "discarded", "defer": "deferred"}
BLOCKED = ("quarantined", "rejected", "discarded", "deferred", "redirected")


class Facts(dict):
    """Faits d'un message conservé, calculés à la demande : une règle n'en lit que quelques-uns."""

    def __init__(self, row, symbols: dict, shared: dict):
        super().__init__(named=shared["named"], groups=shared["groups"], headers={})
        self.row, self.weights, self.shared = row, symbols, shared
        self.cut_rcpts, self.cut_symbols = False, len(symbols) >= STORED_SYMBOLS

    def __missing__(self, key):
        row, names = self.row, self.weights
        env = (row["sender"] or "").lower()
        if key == "symbols":
            value = set(names)
        elif key == "scores":
            try:
                kept = json.loads(row["classes"]) if row["classes"] else {}
            except ValueError:
                kept = {}
            value = {cls: int(kept.get(cls, 0)) for cls, _ in rulescfg.CLASSES}
        elif key == "raw":
            value = row["score"] or 0.0
        elif key in ("senders", "from_addr", "env_from"):
            value = [env] if env else []
        elif key == "recipients":
            value = (row["rcpts"] or "").lower().split()
            self.cut_rcpts = len(value) >= STORED_RCPTS
        elif key == "rcpt_count":
            value = len(self["recipients"])
        elif key == "now":
            t = time.localtime(row["ts"])
            value = {"ts": row["ts"], "day": t.tm_wday + 1, "minute": t.tm_hour * 60 + t.tm_min}
        elif key in ("blocklist", "safelist"):
            built = rulescfg.build_context(symbols=self["symbols"], raw=0.0, th=self.shared["thresholds"], lists=self.shared["lists"], mime_from=env, env_from=env, ip=row["ip"] or "", now=self["now"])
            self["blocklist"], self["safelist"] = built["blocklist"], built["safelist"]
            return self[key]
        elif key == "dmarc_reject":
            value = "DMARC_POLICY_REJECT" in names
        elif key == "first_contact":
            value = bool({"SPAMBUNTU_FIRST_CONTACT", "SPAMBUNTU_SENDER_FIRST_CONTACT"} & set(names))
        elif key == "ip":
            value = row["ip"] or ""
        elif key == "country":
            value = row["country"] or ""
        elif key == "size":
            value = row["size"] or 0
        else:
            raise KeyError(key)
        self[key] = value
        return value


class Compiled:
    """Règle prête à être évaluée des milliers de fois : vrai, faux ou None (inconnu)."""

    def __init__(self, rule: dict):
        self.rule = rule
        self.conditions = [self._prepare(c) for c in rule["conditions"]]

    def _prepare(self, cond):
        if rulescfg.is_group(cond):
            return cond["match"], [self._prepare(c) for c in cond["conditions"]]
        return cond["field"], cond["field"] not in NOT_KEPT and fields.compile_condition(cond)

    @classmethod
    def _one(cls, item, facts):
        head, body = item
        if isinstance(body, list):
            return cls._combine(head, body, facts)
        if body is False:
            return None
        result = rulescfg._check(body, facts)                   # noqa: SLF001 - le moteur de référence, condition par condition
        # Liste coupée au-delà d'une limite : une valeur absente l'est peut-être seulement de ce qui a été gardé.
        if head in ("recipient", "recipient_group") and facts.cut_rcpts and result == bool(body.get("neg")):
            return None
        if head == "rcpt_count" and facts.cut_rcpts and not (body["op"] == ">=" and body["v"] <= STORED_RCPTS):
            return None
        if body["t"] == "sym" and facts.cut_symbols and result == bool(body.get("neg")):
            return None
        return result

    @classmethod
    def _combine(cls, match, items, facts):
        stop, unknown = match == "any", False
        for item in items:
            result = cls._one(item, facts)
            if result is stop:
                return stop
            unknown |= result is None
        return None if unknown else not stop

    def test(self, facts):
        return self._combine(self.rule["match"], self.conditions, facts)


def limits(rule: dict, names: dict | None = None) -> dict:
    """Ce que le rejeu ne peut pas vérifier pour cette règle : {"unknown": [{text, why}], "envelope": [text], "possible"}."""
    unknown, envelope, usable = [], [], 0
    for cond in rulescfg.flat_conditions(rule):
        text = fields.describe_condition(cond, names)
        if cond["field"] in NOT_KEPT:
            unknown.append({"text": text, "why": NOT_KEPT[cond["field"]]})
            continue
        usable += 1
        if cond["field"] in ENVELOPE_ONLY:
            envelope.append(text)
    return {"unknown": unknown, "envelope": envelope, "possible": usable > 0}


def _next(rules: list, facts):
    """Première règle qui décide dans une liste, ou None si une règle précédente est inconnue."""
    for rule in rules:
        result = rule.test(facts)
        if result is None:
            return None
        if result:
            return rule.rule
    return None


def replay(store, cfg: dict, rule: dict, original: str = "", position: int | None = None, days: int = MAX_DAYS, now: float | None = None, clock=time.monotonic) -> dict:
    """Rejoue une règle ENTRANTE validée. `original` : règle qu'elle remplace ; `position` : rang voulu (1 : première)."""
    now, started = now or time.time(), clock()
    # Une règle désactivée ou en observation est rejouée comme si elle était active : c'est la question posée.
    rule = {**rule, "enabled": True}
    rule.pop("observe", None)
    rules = rulescfg.upsert([r for r in cfg["rules"]], rule, original or None, position)
    place = [r["id"] for r in rules].index(rule["id"])
    rank = {r["id"]: i for i, r in enumerate(rules)}
    active = [Compiled(r) for r in rules if r["enabled"] and not r.get("observe") and r["disposition"] != "continue"]
    after = [c for c in active if rank[c.rule["id"]] > place]
    before = [c for c in active if rank[c.rule["id"]] < place]
    outgoing = {r["id"] for r in (*cfg["rules_out"], *rulescfg.INTERNAL_RULES)}
    asked = Compiled(rule)
    groups = {ident: {str(m).lower() for m in g["members"]} for ident, g in directory.load()["groups"].items()} if any(c["field"].endswith("_group") for r in rules for c in rulescfg.flat_conditions(r)) else {}
    shared = {"named": listcfg.render(cfg["lists"])["named"], "groups": groups, "lists": cfg["lists"], "thresholds": cfg["thresholds"]}

    def outcome(r: dict) -> str:
        found = OUTCOME[r["disposition"]]
        return "tagged" if found == "quarantined" and not cfg["quarantine_enabled"] else found

    since = int(now - max(1, min(days, MAX_DAYS)) * 86400)
    out = {"days": days, "since": since, "examined": 0, "skipped": 0, "matched": 0, "decides": 0, "earlier": 0, "unknown": 0, "same": 0, "continues": rule["disposition"] == "continue",
           "oldest": None, "partial": False, **{"limits": limits(rule)}}
    changes: collections.Counter = collections.Counter()
    samples: list = []
    if not out["limits"]["possible"]:
        return {**out, "changes": [], "samples": []}
    rows = store.db.execute("SELECT id, ts, qid, ip, sender, rcpts, category, score, size, rule, country, classes, symbols FROM messages WHERE ts>=? AND ts<=? ORDER BY ts DESC LIMIT ?",
                            (since, int(now), MAX_ROWS + 1))
    names = store._names                                         # noqa: SLF001
    for index, row in enumerate(rows):
        if index >= MAX_ROWS or index % 500 == 0 and clock() - started > MAX_SECONDS:
            out["partial"] = True
            break
        applied = row["rule"] or ""
        if not applied or applied in outgoing:                   # sortant ou interne, ou refusé avant les règles : une règle entrante ne l'aurait pas vu
            out["skipped"] += 1
            continue
        out["examined"] += 1
        out["oldest"] = row["ts"]
        weights = {}
        for item in (row["symbols"] or "").split():
            sid, _, _ = item.partition(":")
            weights[names.get(int(sid), "?") if sid.isdigit() else "?"] = True
        facts = Facts(row, weights, shared)
        hit = asked.test(facts)
        was, decided = model.CATEGORIES[row["category"]], rank.get(applied)
        mine = applied in (original, rule["id"])
        if hit is False:
            if not mine:
                continue
            new = _next(after, facts)                            # la nouvelle version ne vise plus ce message : la suite décide
        elif rule["disposition"] == "continue":
            out["matched" if hit else "unknown"] += 1
            continue
        else:
            if decided is not None and not mine and decided < place:
                out["earlier"] += 1                              # une règle placée avant avait déjà décidé
                continue
            if decided is None and not mine:                     # règle supprimée depuis : son rang est inconnu
                first = next((c for c in before if c.test(facts) is not False), None)
                if first is not None:
                    out["earlier" if first.test(facts) else "unknown"] += 1
                    continue
            if hit is None:
                out["unknown"] += 1
                if len(samples) < MAX_SAMPLES:
                    samples.append(_sample(row, was, "?"))
                continue
            out["matched"] += 1
            out["decides"] += 1
            new = rule
        if new is None:
            out["unknown"] += 1
            continue
        then = outcome(new)
        if then == was or (then, was) == ("discarded", "rejected") or then == "redirected" and was == "delivered" and mine:
            out["same"] += 1
            continue
        changes[was, then] += 1
        samples.append(_sample(row, was, then))
        if len(samples) > MAX_SAMPLES * 4:
            samples = _best(samples)
    out["changes"] = [{"was": a, "then": b, "n": n} for (a, b), n in sorted(changes.items(), key=lambda kv: -kv[1])]
    out["samples"] = _best(samples)
    return out


def _sample(row, was: str, then: str) -> dict:
    return {"id": row["id"], "ts": row["ts"], "qid": row["qid"] or "", "sender": row["sender"] or "", "rcpts": (row["rcpts"] or "").split()[:3], "score": row["score"], "rule": row["rule"], "was": was, "then": then}


def _best(samples: list) -> list:
    """D'abord ce qui mérite un regard : un message livré qui ne l'aurait plus été, puis l'inverse, puis les cas inconnus."""
    def order(s):
        return (0 if s["was"] in ("delivered", "tagged") and s["then"] in BLOCKED else 1 if s["then"] != "?" else 2, -s["ts"])
    return sorted(samples, key=order)[:MAX_SAMPLES]


def request(data: bytes) -> tuple:
    """Demande de la console, revalidée ici : (règle, règle remplacée, rang). Lève RulesError."""
    try:
        raw = json.loads(data)
    except (ValueError, RecursionError):
        raise rulescfg.RulesError("Demande illisible") from None
    if not isinstance(raw, dict) or set(raw) - {"rule", "original", "position"}:
        raise rulescfg.RulesError("Demande mal formée")
    rule, original, position = rulescfg.validate_rule(raw.get("rule")), raw.get("original") or "", raw.get("position")
    if not isinstance(original, str) or (original and not rulescfg.RULE_ID_RE.fullmatch(original)):
        raise rulescfg.RulesError("Règle d'origine invalide")
    if position is not None and (not isinstance(position, int) or isinstance(position, bool) or not 1 <= position <= rulescfg.MAX_RULES):
        raise rulescfg.RulesError("Rang invalide")
    return rule, original, position
