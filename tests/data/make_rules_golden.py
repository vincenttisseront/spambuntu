"""Régénère tests/data/rules_golden.json à partir du moteur Python (python3 tests/data/make_rules_golden.py).

Le fichier est relu par tests/test_rules.py (moteur Python) et par tests/lua/rules_lib_test.lua (moteur Lua) :
les deux doivent rendre exactement les mêmes scores, listes, conditions et décisions. Relire le diff à chaque régénération.
"""
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "appliance" / "mail"))
import spambuntu_rulefields as rf  # noqa: E402
import spambuntu_rules as r  # noqa: E402

TH = {"tag": 5.0, "quarantine": 8.0, "reject": 15.0}
NOW = {"ts": 1798200000, "day": 5, "minute": 11 * 60}                        # vendredi 11:00
EMPTY = {"block": [], "safe": []}
LISTS = {"block": ["pirate@evil.test", "evil.test", "198.51.100.0/24", "2001:db8:bad::/48"],
         "safe": ["partenaire.test", "ceo@vip.test", "192.0.2.10", "2001:db8:5afe::1"]}
FULL = {"block": ["evil.test", "vieux.test"], "safe": ["partenaire.test"],
        "notes": {"block": {"vieux.test": {"comment": "fini", "expires": "2020-01-01"}, "evil.test": {"comment": "", "expires": "2099-01-01"}}},
        "named": [
            {"id": "concurrents", "name": "Concurrents", "kind": "domains", "entries": ["concurrent.test", {"value": "ancien.test", "expires": "2020-01-01"}]},
            {"id": "vip_ext", "name": "VIP externes", "kind": "senders", "entries": ["ceo@vip.test", "client.test"]},
            {"id": "relais", "name": "Relais", "kind": "ip", "entries": ["203.0.113.0/24", "2001:db8:1::/64", {"value": "192.0.2.7", "expires": "2020-01-01"}]},
            {"id": "mots", "name": "Mots", "kind": "words", "entries": ["RIB", "Facture Impayée", {"value": "secret", "expires": "2020-01-01"}]}]}
GROUPS = {"compta": ["compta@exemple.fr", "paie@exemple.fr"], "direction": ["pdg@exemple.fr", "groupe.test"], "vide": []}
BASE = {"symbols": [], "raw": 0.4, "mime_from": "client@autre.test", "env_from": "client@autre.test", "rcpts": ["compta@exemple.fr"], "ip": "203.0.113.9"}
MESSAGE = {
    "symbols": ["R_SPF_ALLOW", "R_DKIM_REJECT", "DMARC_POLICY_QUARANTINE", "ARC_NA", "SPAMBUNTU_AI_BEC", "MIME_BAD_EXTENSION", "SPAMBUNTU_FIRST_CONTACT"],
    "raw": 6.5, "mime_from": "Ceo@Client.test", "env_from": "bounce@mail.client.test", "from_name": "Élodie  PÉRÈS\u00a0(Direction)",
    "rcpts": ["Marie@exemple.fr", "compta@exemple.fr"], "ip": "203.0.113.9", "auth_user": "", "hostname": "mail.client.test", "helo": "smtp.client.test",
    "country": "BE", "languages": ["fr", "en"], "size": 3 * 1048576, "subject": "Relance\u00a0: FACTURE  impaye\u0301e n°\u00a042",
    "body": "Bonjour,\nmerci de régler par vire\u00adment sur FR76 3000 6000 0112 3456 7890 189 ou\nDE89 3704 0044 0532 0130 00.\n"
            "Carte : 4111-1111-1111-1111, référence REF-1234 puis REF-9876 et ref-1234. Distribution.\nNuméro : 2 55 08 14 168 025 38",
    "headers": {"x-mailer": ["Outlook Express 6"], "x-vide": [""], "reply-to": ["Élodie <autre@pirate.test>", "x@y.test"]},
    "attachments": [{"name": "Relevé 2026.PDF.exe", "type": "application/x-msdownload", "size": 1572864, "ext": "exe"},
                    {"name": "photos.zip", "type": "application/zip", "size": 2048, "ext": "zip"},
                    {"name": "dossier/facture.js", "inner": True}],
    "url_hosts": ["www.concurrent.test", "bit.ly"], "url_count": 3, "now": NOW,
}


def cond(field, op, value, **more):
    return {"field": field, "op": op, "value": value, **more}


def slot(days, start="00:00", end="00:00"):
    return {"days": days, "start": start, "end": end}


# (condition, résultat attendu sur MESSAGE[, changements du message]) : l'attendu est écrit à la main, jamais recopié du moteur.
CONDITIONS = [
    (cond("spam", ">=", 37), True), (cond("spam", ">=", 38), False), (cond("score", "==", 6.5), True), (cond("impostor", ">=", 90), True),
    (cond("sender", "contains", "client"), True), (cond("sender", "ends_with", "@mail.client.test"), True), (cond("sender", "equals", "client.test"), False),
    (cond("sender", "starts_with", "ceo@"), True), (cond("sender", "contains", "pirate", **{"not": True}), True),
    (cond("from_addr", "ends_with", "@client.test"), True), (cond("from_addr", "contains", "bounce"), False), (cond("env_from", "contains", "bounce"), True),
    (cond("env_from", "in_list", "vip_ext"), True), (cond("from_addr", "in_list", "concurrents"), False), (cond("sender", "in_list", "inconnue"), False),
    (cond("sender", "in_list", "inconnue", **{"not": True}), False), (cond("from_name", "equals", "elodie peres (direction)"), True),
    (cond("from_name", "contains", "pérès"), True), (cond("from_name", "in_list", "mots", **{"not": True}), True),
    (cond("recipient", "equals", "marie@exemple.fr"), True), (cond("recipient", "ends_with", "autre.fr"), False), (cond("rcpt_count", ">=", 2), True),
    (cond("rcpt_count", "==", 1), False), (cond("recipient_group", "in", "compta"), True), (cond("recipient_group", "in", "direction"), False),
    (cond("recipient_group", "in", "direction", **{"not": True}), True), (cond("recipient_group", "in", "disparu", **{"not": True}), False),
    (cond("sender_group", "in", "direction"), False), (cond("sender_group", "in", "direction"), True, {"mime_from": "x@sous.groupe.test"}),
    (cond("ip", "in", ["203.0.113.0/28", "10.0.0.0/8"]), True), (cond("ip", "in", ["203.0.113.8/32"]), False), (cond("ip", "in", ["203.0.113.8/31"]), True),
    (cond("ip", "in_list", "relais"), True), (cond("ip", "in_list", "relais"), False, {"ip": "192.0.2.7"}), (cond("ip", "in_list", "relais"), True, {"ip": "2001:db8:1::5"}),
    (cond("ip", "in", ["10.0.0.0/8"], **{"not": True}), True), (cond("ip", "in", ["10.0.0.0/8"], **{"not": True}), False, {"ip": ""}),
    (cond("ip", "in", ["::ffff:0:0/96"]), False),
    (cond("country", "in", ["FR", "BE"]), True), (cond("country", "in", ["FR"], **{"not": True}), True), (cond("country", "in", ["FR"], **{"not": True}), False, {"country": ""}),
    (cond("hostname", "ends_with", ".client.test"), True), (cond("hostname", "in_list", "concurrents"), False), (cond("helo", "starts_with", "smtp."), True),
    (cond("spf", "in", ["pass"]), True), (cond("spf", "in", ["fail", "softfail"]), False), (cond("spf", "in", ["pass"], **{"not": True}), False),
    (cond("spf", "in", ["pass"], **{"not": True}), False, {"symbols": []}), (cond("spf", "in", ["pass"], **{"not": True}), True, {"symbols": ["R_SPF_NA"]}),
    (cond("dkim", "in", ["fail", "none"]), True), (cond("dkim", "in", ["pass"]), False), (cond("dmarc", "in", ["quarantine", "reject"]), True),
    (cond("dmarc", "in", ["none"]), False), (cond("arc", "in", ["none"]), True), (cond("arc", "in", ["fail"]), False), (cond("dmarc_reject", "is", False), True),
    (cond("subject", "contains", "facture impayee n° 42"), True), (cond("subject", "contains", "FACTURE IMPAYÉE"), True), (cond("subject", "starts_with", "relance : "), True),
    (cond("subject", "ends_with", "42"), True), (cond("subject", "equals", "relance"), False), (cond("subject", "in_list", "mots"), True),
    (cond("subject", "in_list", "mots"), False, {"subject": "Distribution, tribune et secret"}), (cond("subject", "in_list", "mots"), True, {"subject": "votre rib."}),
    (cond("body", "contains", "virement"), True), (cond("body", "contains", "merci de regler"), True), (cond("body", "contains", "absent"), False),
    (cond("header", "exists", "", name="X-Mailer"), True), (cond("header", "exists", "", name="X-Absent"), False), (cond("header", "exists", "", name="X-Absent", **{"not": True}), True),
    (cond("header", "exists", "", name="X-Vide"), True), (cond("header", "contains", "outlook", name="x-mailer"), True), (cond("header", "contains", "pirate.test", name="Reply-To"), True),
    (cond("header", "equals", "x@y.test", name="Reply-To"), True), (cond("header", "contains", "outlook", name="X-Mailer", **{"not": True}), False),
    (cond("language", "in", ["en"]), True), (cond("language", "in", ["ru", "zh"]), False), (cond("language", "in", ["fr"], **{"not": True}), False, {"languages": []}),
    (cond("size", ">=", 3), True), (cond("size", ">=", 3.01), False), (cond("size", "<=", 0.5), True, {"size": 524288}),
    (cond("att_present", "is", True), True), (cond("att_present", "is", False), True, {"attachments": []}), (cond("att_count", "==", 2), True),
    (cond("att_name", "contains", "releve"), True), (cond("att_name", "ends_with", ".js"), False), (cond("att_ext", "in", ["js"]), True), (cond("att_ext", "in", ["pdf", "docx"]), False),
    (cond("att_ext", "in", ["exe", "scr"]), True), (cond("att_ext", "in", ["exe"]), True, {"attachments": [{"name": "photo.jpg", "type": "image/jpeg", "size": 1, "ext": "exe"}]}),
    (cond("att_ext", "in", ["exe"], **{"not": True}), True, {"attachments": []}),
    (cond("att_type", "starts_with", "application/x-ms"), True), (cond("att_type", "equals", "image/png"), False), (cond("att_size", ">=", 1.5), True), (cond("att_size", ">=", 1.6), False),
    (cond("url_domain", "equals", "bit.ly"), True), (cond("url_domain", "in_list", "concurrents"), True), (cond("url_domain", "in_list", "concurrents"), False, {"url_hosts": ["ancien.test"]}),
    (cond("url_domain", "ends_with", ".test"), True), (cond("url_count", ">=", 3), True), (cond("url_count", ">=", 4), False),
    (cond("verdict", "in", ["ai_bec"]), True), (cond("verdict", "in", ["ai_phishing", "antivirus"]), False), (cond("verdict", "in", ["any_malware"]), True, {"symbols": ["CLAM_VIRUS"]}),
    (cond("verdict", "in", ["any_malware"]), True, {"symbols": ["SPAMBUNTU_SANDBOX_MALICIOUS"]}), (cond("verdict", "in", ["SPAMBUNTU_SANDBOX_SUSPICIOUS"]), True, {"symbols": ["SPAMBUNTU_SANDBOX_SUSPICIOUS"]}),
    (cond("verdict", "in", ["ai_bec"], **{"not": True}), True, {"symbols": []}), (cond("verdict", "in", ["bad_extension"]), True),
    (cond("policy", "in", ["reject_att", "reject_auth"]), True, {"symbols": ["SPAMBUNTU_POLICY_REJECT_ATT"]}), (cond("policy", "in", ["reject_att"]), False, {"symbols": ["SPAMBUNTU_POLICY_QUARANTINE_ATT"]}),
    (cond("symbol", "present", "ARC_NA"), True), (cond("symbol", "absent", "ARC_NA"), False), (cond("first_contact", "is", True), True), (cond("first_contact", "is", False), False),
    (cond("schedule", "in", slot(["ven"])), True), (cond("schedule", "in", slot(["lun", "mar"], "08:00", "18:00")), False), (cond("schedule", "in", slot(["ven"], "08:00", "11:00")), False),
    (cond("schedule", "in", slot(["ven"], "11:00", "12:00")), True), (cond("schedule", "in", slot(["ven"], "08:00", "18:00"), **{"not": True}), False),
    (cond("schedule", "in", slot(["ven"], "20:00", "06:00")), True, {"now": {**NOW, "minute": 1300}}), (cond("schedule", "in", slot(["ven"], "20:00", "06:00")), True, {"now": {**NOW, "day": 6, "minute": 359}}),
    (cond("schedule", "in", slot(["ven"], "20:00", "06:00")), False, {"now": {**NOW, "minute": 359}}), (cond("schedule", "in", slot(["dim"], "20:00", "06:00")), True, {"now": {**NOW, "day": 1, "minute": 0}}),
    (cond("sensitive", "found", {"types": ["iban"], "min": 2}), True), (cond("sensitive", "found", {"types": ["iban"], "min": 3}), False), (cond("sensitive", "found", {"types": ["card"], "min": 1}), True),
    (cond("sensitive", "found", {"types": ["nir"], "min": 1}), True), (cond("sensitive", "found", {"types": ["iban", "card", "nir"], "min": 4}), True),
    (cond("sensitive", "found", {"types": ["iban", "card", "nir"], "min": 1}, **{"not": True}), True, {"body": "FR76 3000 6000 0112 3456 7890 188, 4111 1111 1111 1112, 2 55 08 14 168 025 39"}),
    (cond("sensitive", "found", {"types": ["card"], "min": 1}), False, {"body": "0000 0000 0000 0000 4444444444444444 A4111111111111111 41111111111111112"}),
    (cond("sensitive", "found", {"types": ["card"], "min": 3}), True, {"body": "3782 822463 10005;5555.5555.5555.4444 et 12 6011111111111117 fin"}),
    (cond("sensitive", "found", {"types": ["nir"], "min": 2}), True, {"body": "n° 1840620012345"  # sans clé : ignoré
                                                                               " ; 1 84 06 2A 004 005 45 ; 255081416802538"}),
    (cond("sensitive", "found", {"types": ["custom"], "min": 3, "pattern": r"\bREF-\d{4}\b"}), True), (cond("sensitive", "found", {"types": ["custom"], "min": 4, "pattern": r"\bREF-\d{4}\b"}), False),
    (cond("subject", "regex", r"facture\s+impay.e\b"), False), (cond("subject", "regex", r"n° \d{2}$"), True), (cond("body", "regex", r"régler.{0,20}VIREMENT"), True),
    (cond("sender", "regex", r"^ceo@(client|partenaire)\.test$"), True), (cond("sender", "regex", r"^x", **{"not": True}), True), (cond("header", "regex", r"express \d", name="X-Mailer"), True),
]


def custom_rules():
    rules = [x for x in r.default_rules() if x["id"] not in ("inbound_bulk", "inbound_lowpriority")]
    extra = {x["id"]: x for x in r.default_rules() if x["id"] in ("inbound_lowpriority", "inbound_bulk")}
    for key in ("inbound_lowpriority", "inbound_bulk"):      # « continuer » d'abord, puis la règle qui décide
        extra[key]["enabled"] = True
        rules.insert(-1, extra[key])
    rules.insert(0, r._rule("custom_any", "Expéditeur suspect", [cond("sender", "ends_with", ".xyz"), cond("score", "<=", -1)], "reject", match="any"))
    rules.insert(1, r._rule("custom_finance", "Courrier à la comptabilité", [cond("recipient", "equals", "compta@exemple.fr"), cond("symbol", "present", "R_SPF_FAIL")],
                            "quarantine", folder="Finance"))
    return r.validate_rules(rules)


def nested_rules():
    """« (A ou B) et C », « (A et B) ou C », observation et redirection."""
    return r.validate_rules([
        r._rule("custom_watch", "Observation", [cond("spam", ">=", 0)], "reject", observe=True),
        r._rule("custom_and", "(A ou B) et C", [{"match": "any", "conditions": [cond("subject", "contains", "facture"), cond("att_ext", "in", ["exe"])]}, cond("recipient_group", "in", "compta")],
                "quarantine", folder="Factures"),
        r._rule("custom_or", "(A et B) ou C", [{"match": "all", "conditions": [cond("country", "in", ["RU"]), cond("language", "in", ["ru"])]}, cond("url_domain", "equals", "bit.ly")],
                "tag", match="any"),
        r._rule("custom_redirect", "Redirection", [cond("subject", "contains", "redirige")], "redirect", redirect=["secu@exemple.fr"]),
    ])


SETS = {"default": r.default_rules(), "custom": custom_rules(), "nested": nested_rules()}


def case(name, rules="default", lists=None, **facts):
    return {"name": name, "rules": rules, "lists": lists or EMPTY, "facts": {**BASE, **facts}}


CASES = [
    case("courrier propre"), case("marquage", raw=6.0), case("quarantaine spam", raw=9.0), case("rejet spam certain", raw=20.0),
    case("hameconnage connu", symbols=["PHISHED_OPENPHISH"], raw=3.0), case("virus", symbols=["CLAM_VIRUS"], raw=2.0),
    case("double extension", symbols=["MIME_DOUBLE_BAD_EXTENSION"], raw=2.0), case("extension seule", symbols=["MIME_BAD_EXTENSION"], raw=2.0),
    case("usurpation dirigeant", symbols=["SPAMBUNTU_VIP_SPOOF"], raw=8.0), case("marque dans domaine", symbols=["SPAMBUNTU_BRAND_IN_DOMAIN"], raw=2.0),
    case("dmarc reject", symbols=["DMARC_POLICY_REJECT"], raw=6.0), case("ia hameconnage", symbols=["SPAMBUNTU_AI", "SPAMBUNTU_AI_PHISHING"], raw=6.0),
    case("ia bec", symbols=["SPAMBUNTU_AI_BEC"], raw=6.0),
    case("liste noire adresse", lists=LISTS, mime_from="pirate@evil.test", env_from="pirate@evil.test"),
    case("liste noire domaine parent", lists=LISTS, mime_from="x@a.b.evil.test", env_from="x@a.b.evil.test"),
    case("liste noire enveloppe", lists=LISTS, mime_from="client@autre.test", env_from="bounce@evil.test"),
    case("liste noire enveloppe seule", lists=LISTS, mime_from="", env_from="bounce@evil.test"),
    case("liste noire reseau ipv4", lists=LISTS, ip="198.51.100.77"), case("liste noire reseau ipv6", lists=LISTS, ip="2001:db8:bad::99"),
    case("hors liste noire", lists=LISTS, ip="198.51.101.1"),
    case("liste noire expiree", lists=FULL, mime_from="x@vieux.test", now=NOW), case("liste noire non expiree", lists=FULL, mime_from="x@evil.test", now=NOW),
    case("liste sure sans authentification", lists=LISTS, mime_from="x@partenaire.test", env_from="x@partenaire.test", raw=20.0),
    case("liste sure avec dmarc", lists=LISTS, symbols=["DMARC_POLICY_ALLOW"], mime_from="x@partenaire.test", env_from="x@partenaire.test", raw=20.0),
    case("liste sure spf aligne", lists=LISTS, symbols=["R_SPF_ALLOW"], mime_from="x@partenaire.test", env_from="bounce@mail.partenaire.test", raw=9.0),
    case("liste sure spf non aligne", lists=LISTS, symbols=["R_SPF_ALLOW"], mime_from="x@partenaire.test", env_from="bounce@autre.test", raw=9.0),
    case("liste sure adresse", lists=LISTS, symbols=["DMARC_POLICY_ALLOW"], mime_from="ceo@vip.test", env_from="ceo@vip.test", raw=9.0),
    case("liste sure ip", lists=LISTS, ip="192.0.2.10", raw=9.0), case("liste sure ipv6", lists=LISTS, ip="2001:db8:5afe::1", raw=9.0),
    case("hameconnage prime sur liste sure", lists=LISTS, symbols=["DMARC_POLICY_ALLOW", "PHISHED_OPENPHISH"], mime_from="x@partenaire.test", env_from="x@partenaire.test"),
    case("en masse desactive", symbols=["MAILLIST", "HAS_LIST_UNSUB"], raw=1.0), case("symbole contient trojan", symbols=["HEUR_TROJAN_DROPPER"], raw=1.0),
    case("politique : rejet", symbols=["SPAMBUNTU_POLICY_REJECT_ATT", "CLAM_VIRUS"]), case("politique : pieces", symbols=["SPAMBUNTU_POLICY_QUARANTINE_ATT"]),
    case("politique : liens", symbols=["SPAMBUNTU_POLICY_QUARANTINE_URL"]), case("politique : authentification", symbols=["SPAMBUNTU_POLICY_QUARANTINE_AUTH"]),
    case("politique : reputation", symbols=["SPAMBUNTU_POLICY_QUARANTINE_REP"]), case("politique : marquage", symbols=["SPAMBUNTU_POLICY_TAG_URL"]),
    case("politique : marquage apres quarantaine", symbols=["SPAMBUNTU_POLICY_TAG_URL"], raw=9.0),
    case("politique : pieces malgre liste sure", lists=LISTS, symbols=["SPAMBUNTU_POLICY_QUARANTINE_ATT", "DMARC_POLICY_ALLOW"], mime_from="x@partenaire.test"),
    case("destinataire : bloque", symbols=["SPAMBUNTU_USER_BLOCK"]), case("destinataire : sur", symbols=["SPAMBUNTU_USER_SAFE"], raw=20.0),
    case("destinataire : sur mais hameconnage", symbols=["SPAMBUNTU_USER_SAFE", "PHISHED_OPENPHISH"]),
    case("destinataire : sur mais politique", symbols=["SPAMBUNTU_USER_SAFE", "SPAMBUNTU_POLICY_QUARANTINE_AUTH"]),
    case("personnalisees : courrier propre", rules="custom"), case("personnalisees : en masse", rules="custom", symbols=["MAILLIST", "HAS_LIST_UNSUB"], raw=1.0),
    case("personnalisees : finance", rules="custom", symbols=["R_SPF_FAIL"], raw=2.0),
    case("personnalisees : expediteur .xyz", rules="custom", mime_from="a@promo.xyz", env_from="a@promo.xyz"), case("personnalisees : score negatif", rules="custom", raw=-3.0),
    case("imbriquees : A et C", rules="nested", subject="Votre facture"), case("imbriquees : B et C", rules="nested", attachments=[{"name": "a.exe", "size": 1}]),
    case("imbriquees : A sans C", rules="nested", subject="Votre facture", rcpts=["marie@exemple.fr"]),
    case("imbriquees : A et B", rules="nested", rcpts=["marie@exemple.fr"], country="RU", languages=["ru"]), case("imbriquees : A seul", rules="nested", rcpts=["marie@exemple.fr"], country="RU"),
    case("imbriquees : ou C", rules="nested", rcpts=["marie@exemple.fr"], url_hosts=["bit.ly"]),
    case("redirection", rules="nested", subject="à rediriger, redirigé"), case("redirection deja faite", rules="nested", subject="redirigé", looped=True),
]


def context(facts, lists):
    facts = copy.deepcopy(facts)
    return r.build_context(symbols=facts.pop("symbols"), raw=facts.pop("raw"), th=TH, lists=r.validate_lists(lists), groups=GROUPS, **facts)


def dump(out: dict) -> str:
    """JSON avec un cas par ligne : diff lisible, fichier court."""
    line = lambda x: json.dumps(x, ensure_ascii=True)                        # noqa: E731
    parts = []
    for key, value in out.items():
        body = "[\n  " + ",\n  ".join(line(x) for x in value) + "\n ]" if isinstance(value, list) else line(value)
        parts.append(f" {line(key)}: {body}")
    return "{\n" + ",\n".join(parts) + "\n}"


def main():
    rendered = r.render(SETS["default"], EMPTY, TH, True)
    out = {"signals": rendered["signals"], "thresholds": TH, "fold": rf.FOLD, "clean": rf.CLEAN, "groups": GROUPS,
           "sets": {name: {"rules": rules, "compiled": [r.compile_rule(x) for x in rules if x["enabled"]]} for name, rules in SETS.items()},
           "lists": {}, "cases": [], "message": MESSAGE, "conditions": []}
    named = {json.dumps(x): x for x in (EMPTY, LISTS, FULL)}
    labels = dict(zip(named, ("empty", "simple", "full")))
    for key, value in named.items():
        out["lists"][labels[key]] = {"raw": value, "rendered": r.listcfg.render(r.validate_lists(value))}
    for c in CASES:
        ctx = context(c["facts"], c["lists"])
        res = r.evaluate(SETS[c["rules"]], ctx)
        out["cases"].append({"name": c["name"], "set": c["rules"], "lists": labels[json.dumps(c["lists"])], "facts": c["facts"], "expected": {
            "scores": ctx["scores"], "blocklist": ctx["blocklist"], "safelist": ctx["safelist"], "final": res["final"]["id"] if res["final"] else "",
            "matched": [x["id"] for x in res["matched"]], "watched": [x["id"] for x in res["watched"]]}})
    wrong = 0
    for raw, expected, *change in CONDITIONS:
        clean = r.validate_condition(raw)
        change = change[0] if change else {}
        got = r.condition_matches(clean, context({**MESSAGE, **change}, FULL))
        if got != expected:
            wrong += 1
            print("ATTENDU", expected, "OBTENU", got, r.describe_condition(clean), change)
        out["conditions"].append({"name": r.describe_condition(clean) + (f" [{', '.join(change)}]" if change else ""), "raw": clean, "compiled": rf.compile_condition(clean),
                                  "change": change, "expected": expected, "regex": clean["op"] == "regex" or "pattern" in str(clean["value"])})
    if wrong:
        sys.exit(f"{wrong} condition(s) ne donnent pas le résultat attendu : fichier inchangé")
    untested = {f for f in r.FIELDS} - {c[0]["field"] for c in CONDITIONS} - {"malware", "phish", "bulk", "blocklist", "safelist", "auth_user"}
    assert not untested, untested
    # À lancer avec Python 3.12 : 3.13 écrit autrement les réseaux « ::ffff:… » (voir test_rules.py).
    path = ROOT / "tests" / "data" / "rules_golden.json"
    path.write_text(dump(out) + "\n", encoding="utf-8")
    for c in out["cases"]:
        e = c["expected"]
        print(f"{c['name']:44} final={e['final']:22} matched={','.join(e['matched'])} bl={e['blocklist']} sl={e['safelist']}")


if __name__ == "__main__":
    main()
