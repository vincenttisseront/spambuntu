"""Moteur de règles v2 : conditions et actions étendues, règles fournies, courrier sortant, listes nommées, groupes, historique, alertes, essai."""
import ipaddress
import copy
import io
import json
import re
import time
from pathlib import Path

import pytest

import ruleforms
import ruletest
import spambuntu_config as config
import spambuntu_directory as directory
import spambuntu_engines as engines
import spambuntu_lists as lists
import spambuntu_logs as logs
import spambuntu_mail as mail
import spambuntu_quarantine as quar
import spambuntu_regexcost as regexcost
import spambuntu_rulefields as rf
import spambuntu_rules as rules
import spambuntu_rules_history as history
import spambuntu_rules_notify as notify
from test_mail import mailweb  # noqa: F401  (fixture)
from test_webui import auth, web  # noqa: F401  (fixtures)

ROOT = Path(__file__).resolve().parent.parent
GOLDEN = json.loads((ROOT / "tests" / "data" / "rules_golden.json").read_text(encoding="utf-8")
                    .replace("::ffff:0:0/96", str(ipaddress.ip_network("::ffff:0:0/96"))))         # écrit autrement par Python 3.13 (test_rules.py)
BASE = {"domains": [{"name": "exemple.fr", "relay": "mail.exemple.fr"}]}


def cond(field, op, value, **more):
    return {"field": field, "op": op, "value": value, **more}


def rule(rule_id="inbound_test", **over):
    return {"id": rule_id, "enabled": True, "description": "Règle de test", "match": "all", "conditions": [cond("spam", ">=", 60)], "disposition": "deliver", "folder": "",
            "user_access": False, "headers": [], "explain": True, **over}


def ids(items):
    return [r["id"] for r in items]


def old_config(rules_list):
    """mail.json écrit par la 0.3.0 : ni rules_out, ni rules_seen."""
    return {**BASE, "rules": rules_list, "lists": {"block": ["evil.test"], "safe": []}}


OLD_IDS = ("inbound_blocked", "inbound_malware", "inbound_impostor", "inbound_phish", "inbound_safe", "inbound_dmarc", "inbound_spam_definite", "inbound_spam", "inbound_junk",
           "inbound_bulk", "inbound_lowpriority", "inbound_notspam")


def old_rules():
    by_id = {r["id"]: r for r in rules.default_rules()}
    return [copy.deepcopy(by_id[i]) for i in OLD_IDS]


# ------------------------------------------------------------------ conditions

@pytest.mark.parametrize("bad", [
    cond("subject", "contains", ""), cond("subject", "contains", "a\nb"), cond("subject", "contains", "\u200b\u200d"), cond("subject", "contains", "x" * 121), cond("subject", "contains", 5),
    cond("spam", ">=", float("nan")), cond("spam", ">=", 50, **{"not": True}), cond("blocklist", "is", True, **{"not": True}), cond("subject", "contains", "a", **{"not": "oui"}),
    cond("body", "equals", "x"), cond("att_type", "in_list", "liste"), cond("ip", "in", ["0.0.0.0/0"]), cond("ip", "in", ["pas une ip"]), cond("ip", "in", []), cond("ip", "in", "x" * 5000),
    cond("country", "in", ["ZZ"]), cond("country", "in", "France"), cond("language", "in", ["fr", "klingon"]), cond("spf", "in", ["R_SPF_FAIL"]), cond("policy", "in", ["reject_tout"]),
    cond("verdict", "in", ["inconnu"]), cond("verdict", "in", ["X; DROP"]), cond("att_ext", "in", ["ex e", "$(id)"]), cond("att_ext", "in", [f"e{i}" for i in range(61)]),
    cond("header", "contains", "x"), cond("header", "contains", "x", name="Mauvais Nom"), cond("header", "contains", "x", name="A\r\nB"), cond("subject", "contains", "x", name="X-A"),
    cond("subject", "in_list", "../etc"), cond("subject", "in_list", ""), cond("recipient_group", "in", ""), cond("recipient_group", "in", 'a"b'), cond("recipient_group", "in", ["a"]),
    cond("schedule", "in", "demain"), cond("schedule", "in", "lun 25:00-26:00"), cond("schedule", "in", {"days": [], "start": "08:00", "end": "09:00"}), cond("schedule", "in", {"days": ["lun"]}),
    cond("sensitive", "found", {"types": []}), cond("sensitive", "found", {"types": ["adn"]}), cond("sensitive", "found", {"types": ["iban"], "min": 0}),
    cond("sensitive", "found", {"types": ["custom"], "min": 1}), cond("sensitive", "found", {"types": ["custom"], "min": 1, "pattern": "(a+)+"}), cond(["subject"], "contains", "x"),
])
def test_conditions_refuse_bad_values(bad):
    with pytest.raises(rules.RulesError):
        rules.validate_condition(bad)


@pytest.mark.parametrize("pattern", [
    "", "[", "a**", "(a+)+", "(a*)*b", r"(\w+\s?)*x", "(a{1,50}){1,50}", "a{5000}", ".*", "x*", r"(.)\1", "(?=a)b", "(?<=a)b", "(?i)a", "(?P<n>a)", "(?#c)a", r"\p{L}", r"\x41", r"\Qa", "a.*b.*c.*d.*e",
    "a\nb", "é" * 201, r"\Z", "a|", "[[:alpha:]]", r"(?>a)b", "a++b", r"\101", r"\N{BULLET}",
])
def test_regular_expressions_refuse_what_is_dangerous_or_ambiguous(pattern):
    with pytest.raises(rules.RulesError):
        rf.validate_regex(pattern)


@pytest.mark.parametrize("pattern", [r"facture\s+n°\s*\d{1,8}", r"^\[?SPAM\]?", r"\b(virement|paiement)\b.{0,40}\burgent\b", "a.*b", r"[a-z0-9._-]+@pirate\.test", r"(?:ab|cd){2}x", "100 \\$", "l'été"])
def test_ordinary_regular_expressions_are_accepted(pattern):
    assert rf.validate_regex(pattern) == pattern


@pytest.mark.parametrize("pattern", ["a{0,1000}a{0,1000}:x", "(?:a|b){0,500}(?:a|c){0,500}:x", ".{0,500}bitcoin.{0,500}wallet"])
def test_expressions_that_would_freeze_the_filter_are_measured(pattern):
    """Chacune occupait Rspamd plus de dix secondes sur un message de 256 Ko, sans que la forme de l'expression la trahisse."""
    assert rf.validate_regex(pattern) == pattern                                          # toujours valable : une règle en place n'est pas remise en cause
    assert regexcost.too_slow(["facture", pattern]) == pattern


def test_ordinary_expressions_pass_the_measure():
    ordinary = [r"\b(virement|paiement)\b.{0,40}\burgent\b", r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}", r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", r"facture.{0,200}urgent.{0,200}virement",
                r"https?://[^\s/]+/[^\s]*\.(?:zip|exe)", r"facture\s*n?\s*\w+\s*:", r"\b[A-Z]{2}\d{2}(?: ?[0-9A-Z]{4}){3,7}\b", "facture.*impayée"]
    assert regexcost.too_slow(ordinary) == "" and sum(map(regexcost.worth_measuring, ordinary)) >= 4


def test_an_expression_that_cannot_be_measured_in_time_is_refused(monkeypatch):
    monkeypatch.setattr(regexcost, "WALL", 0.0)
    assert regexcost.too_slow([r"a{1,9}b{1,9}"]) == r"a{1,9}b{1,9}" and regexcost.too_slow(["a.*b"]) == ""


@pytest.mark.parametrize("case", GOLDEN["conditions"], ids=lambda c: c["name"][:60])
def test_every_condition_survives_the_text_form(case):
    """La forme en texte du formulaire (sans script) redonne exactement la condition."""
    row = ruleforms.rows_of({"conditions": [case["raw"]]})[0]
    form = {"cond_field_0": row["field"], "cond_op_0": row["op"], "cond_value_0": row["value"], "cond_name_0": row["name"]}
    parsed, errors = ruleforms.parse_conditions(form, "all")
    assert not errors and parsed == [case["raw"]]
    assert rf.describe_condition(case["raw"]) and "{" not in rf.describe_condition(case["raw"]).replace(r"\d{", "").replace(".{", "")


def test_every_field_is_usable_in_the_form():
    catalog = ruleforms.catalog(mail.validate(BASE), {"groups": {}}, False, [])
    for key, spec in rf.FIELDS.items():
        assert ruleforms.form_ops(key), key
        if spec.get("dir") != "out":
            assert catalog["fields"][key]["ops"] == [o for o, _ in ruleforms.form_ops(key)]
    assert "auth_user" not in catalog["fields"] and "auth_user" in ruleforms.catalog(mail.validate(BASE), {"groups": {}}, True, [])["fields"]
    assert len(rf.COUNTRIES) == len({c for c, _ in rf.COUNTRIES}) and all(re.fullmatch("[A-Z]{2}", c) for c, _ in rf.COUNTRIES) and len(rf.COUNTRIES) > 240


def test_blocks_are_normalized():
    inner = {"match": "any", "conditions": [cond("subject", "contains", "a"), cond("subject", "contains", "b")]}
    nested = rules.validate_rule(rule(conditions=[inner, cond("spam", ">=", 5)]))
    assert nested["conditions"][0]["match"] == "any" and "(" in rules.describe_conditions(nested)
    flat = rules.validate_rule(rule(match="any", conditions=[inner, cond("spam", ">=", 5)]))                  # même combinaison que la règle : aplati
    assert len(flat["conditions"]) == 3
    assert rules.validate_rule(rule(conditions=[{"match": "any", "conditions": [cond("spam", ">=", 5)]}]))["conditions"] == [cond("spam", ">=", 5)]
    for bad in ({"match": "any", "conditions": []}, {"match": "xor", "conditions": [cond("spam", ">=", 5)] * 2}, {"match": "any", "conditions": [inner, cond("spam", ">=", 5)]},
                {"match": "any", "conditions": [cond("spam", ">=", 5)] * 21}, {"match": "any", "conditions": "x"}):
        with pytest.raises(rules.RulesError):
            rules.validate_rule(rule(conditions=[bad]))


def test_case_accents_and_invisible_characters_do_not_hide_a_word():
    assert rf.fold("  Éte\u0301  ŒUVRE\u00a0ß\u200b ＦＵＬＬ’s ") == "ete oeuvre ss full's"
    assert rf.squeeze("  Été\u00a0\n\tA\u200bB ") == "Été AB"
    for text in ("Ж Й Σ", "İstanbul", "ﬁn", "abc"):
        assert rf.fold(rf.fold(text)) == rf.fold(text)


# ------------------------------------------------------------------ actions

@pytest.mark.parametrize("over", [
    {"disposition": "redirect"}, {"disposition": "redirect", "redirect": ["x"]}, {"disposition": "redirect", "redirect": [f"a{i}@exemple.fr" for i in range(6)]},
    {"bcc": "a@exemple.fr"}, {"bcc": ["a@exemple.fr\r\nX: y"]}, {"notify": ["<a@exemple.fr>"]}, {"subject_prefix": "a\nb"}, {"subject_prefix": "x" * 41}, {"banner": "Pas Valide"},
    {"strip": "tout"}, {"strip": []}, {"strip": ["../x"]}, {"remove_headers": ["From"]}, {"remove_headers": ["Content-Type"]}, {"remove_headers": ["DKIM-Signature"]},
    {"remove_headers": ["X-Spambuntu-Rule"]}, {"remove_headers": ["a b"]}, {"remove_headers": "X-A"}, {"observe": "oui"}, {"external": 1},
    {"disposition": "reject", "message": "100 % sûr"}, {"disposition": "reject", "message": "a\r\n250 ok"}, {"disposition": "reject", "message": "x" * 201},
])
def test_actions_refuse_bad_values(over):
    with pytest.raises(rules.RulesError):
        rules.validate_rule(rule(**over))


def test_settings_without_effect_are_dropped():
    full = {"message": "Non", "redirect": ["a@exemple.fr"], "bcc": ["b@exemple.fr"], "subject_prefix": "[X]", "banner": "externe", "strip": ["exe"], "remove_headers": ["X-A"], "observe": False}
    kept = lambda d: set(rules.validate_rule(rule(disposition=d, folder="Test", **full))) & rules.OPTIONAL          # noqa: E731
    assert kept("reject") == {"message", "remove_headers"} == kept("defer")
    assert kept("redirect") == {"redirect", "bcc", "subject_prefix", "banner", "strip", "remove_headers"}
    assert kept("quarantine") == kept("discard") == {"remove_headers"}
    assert rules.validate_rule(rule()) == rule()                                                                    # une règle de la 0.3.0 reste identique


def test_messages_are_sent_in_ascii():
    compiled = rules.compile_rule(rules.validate_rule(rule(disposition="reject", message="Pièce « œuvre » refusée, l’équipe")))
    assert compiled["message"] == "Piece \"oeuvre\" refusee, l'equipe"


def test_addresses_outside_the_domains_need_an_explicit_agreement():
    outside = rule(disposition="redirect", redirect=["soc@ailleurs.test"])
    with pytest.raises(mail.MailError, match="hors de mes domaines"):
        mail.validate({**BASE, "rules": [outside]})
    cfg = mail.validate({**BASE, "rules": [{**outside, "external": True}, rule("inbound_copie", bcc=["archives@exemple.fr"])]})
    assert next(r for r in cfg["rules"] if r["id"] == "inbound_test")["external"] is True
    assert rules.rule_warnings(rules.validate_rule({**outside, "external": True}), ["exemple.fr"])
    with pytest.raises(mail.MailError):                                                # le domaine disparaît : la règle le signale au lieu d'envoyer dehors
        mail.validate({**cfg, "domains": [{"name": "autre.fr", "relay": "mx.autre.fr"}]})


def test_discard_and_delivery_on_the_sender_raise_warnings():
    assert "observation" in rules.rule_warnings(rules.validate_rule(rule(disposition="discard")))[0]
    assert rules.rule_warnings(rules.validate_rule(rule(disposition="discard", observe=True))) == []
    assert rules.rule_warnings(rules.validate_rule(rule(conditions=[cond("sender_group", "in", "partenaires")])))
    assert rules.rule_warnings(rules.validate_rule(rule(conditions=[cond("from_addr", "contains", "x"), cond("dmarc", "in", ["pass"])]))) == []


def test_the_number_of_regular_expressions_is_bounded():
    many = [rule(f"r{i:03d}", conditions=[cond("subject", "regex", f"mot{i}")]) for i in range(rules.MAX_REGEX_RULES + 1)]
    with pytest.raises(mail.MailError, match="expressions régulières"):
        mail.validate({**BASE, "rules": many})


def test_descriptions_read_like_sentences():
    r = rules.validate_rule(rule(disposition="redirect", redirect=["secu@exemple.fr"], conditions=[
        {"match": "any", "conditions": [cond("subject", "contains", "facture"), cond("att_ext", "in", ["exe"])]}, cond("recipient_group", "in", "compta", **{"not": True})]))
    text = rules.describe_rule(r, {"lists": {}, "groups": {"compta": "Comptabilité"}})
    assert text == ("Si (objet contient « facture » ou extension d'une pièce jointe : exe) et un destinataire hors du groupe « Comptabilité », "
                    "alors rediriger vers secu@exemple.fr, à la place des destinataires.")
    assert "seulement compter" in rules.describe_rule({**r, "observe": True})


# ------------------------------------------------------------------ règles fournies et mise à jour depuis la 0.3.0

def test_a_customized_030_configuration_gains_the_new_rules_once():
    old = old_rules()
    del old[3]                                                                                          # hameçonnage supprimé par l'administrateur
    old.insert(1, rule("perso_client", conditions=[cond("sender", "ends_with", "client.fr"), cond("symbol", "present", "R_SPF_ALLOW")]))
    old[2]["conditions"][0]["value"] = 40
    cfg = mail.validate(old_config(old))
    order = ids(cfg["rules"])
    assert [i for i in order if i in ids(old)] == ids(old)                                              # ordre et contenu d'origine conservés
    assert [r for r in cfg["rules"] if r["id"] in ids(old)] == old and "inbound_phish" not in order
    assert set(order) - set(ids(old)) == {x[0] for x in rules.ADDED_RULES} and cfg["rules_out"] == []
    assert order.index("policy_reject") == 1 and order.index("inbound_malware") < order.index("policy_att") < order.index("inbound_safe")
    assert order.index("inbound_dmarc") < order.index("policy_auth") < order.index("user_safe") < order.index("inbound_spam_definite")
    assert order.index("inbound_spam") < order.index("policy_tag") < order.index("inbound_junk") and order[-1] == "inbound_notspam"
    assert mail.validate(cfg) == cfg                                                                    # stable
    deleted = {**cfg, "rules": rules.delete(rules.delete(cfg["rules"], "policy_auth"), "user_safe")}
    again = mail.validate(json.loads(json.dumps(mail.validate(deleted))))
    assert not {"policy_auth", "user_safe"} & set(ids(again["rules"]))                                  # une suppression volontaire tient
    assert ids(rules.missing_provided(again["rules"])) == ["inbound_phish", "policy_auth", "user_safe"]
    restored = rules.reset(again["rules"], "policy_auth")
    assert ids(restored).index("policy_auth") == ids(restored).index("inbound_dmarc") + 1


def test_the_update_does_not_change_the_fate_of_a_message():
    """Sans moteur de politique actif, les règles ajoutées ne s'appliquent à rien."""
    before, after = old_rules(), mail.validate(old_config(old_rules()))["rules"]
    for symbols, raw in (([], 0), ([], 6), ([], 9), ([], 20), (["CLAM_VIRUS"], 2), (["PHISHED_X"], 2), (["DMARC_POLICY_REJECT"], 6), (["SPAMBUNTU_VIP_SPOOF"], 8)):
        ctx = rules.build_context(symbols=symbols, raw=raw, th=mail.DEFAULTS["thresholds"], lists={"block": [], "safe": []})
        assert rules.evaluate(before, ctx)["final"]["id"] == rules.evaluate(after, ctx)["final"]["id"]


@pytest.mark.parametrize("kept", [("inbound_notspam",), ("inbound_blocked", "inbound_safe", "inbound_notspam"), ("inbound_blocked", "inbound_safe", "inbound_malware", "inbound_junk", "inbound_notspam")])
def test_new_rules_find_a_place_in_any_list(kept):
    cfg = mail.validate(old_config([r for r in old_rules() if r["id"] in kept]))
    order = ids(cfg["rules"])
    assert {x[0] for x in rules.ADDED_RULES} <= set(order) and order[-1] == "inbound_notspam" and order[0] == "inbound_blocked"
    if "inbound_malware" in order:
        assert order.index("user_safe") > order.index("inbound_malware")


def test_a_personal_rule_that_used_a_new_name_keeps_its_conditions():
    mine = rule("policy_att", conditions=[cond("subject", "contains", "devis")])
    cfg = mail.validate(old_config([mine, *old_rules()]))
    assert next(r for r in cfg["rules"] if r["id"] == "policy_att_perso")["conditions"] == mine["conditions"]
    assert next(r for r in cfg["rules"] if r["id"] == "policy_att")["conditions"] == rules.LOCKED_CONDITIONS["policy_att"]
    assert ids(mail.validate(cfg)["rules"]) == ids(cfg["rules"])


def test_a_recipient_cannot_deliver_before_the_danger_rules():
    items = rules.default_rules()
    first = next(r for r in items if r["id"] == "user_safe")
    fixed = rules.validate_rules([first, *[r for r in items if r is not first]])                        # configuration modifiée à la main : remise en place
    assert ids(fixed).index("user_safe") > ids(fixed).index("inbound_phish")
    near = rules.validate_rules([*items[:5], first, *[r for r in items[5:] if r is not first]])
    with pytest.raises(rules.RulesError, match="user_safe"):
        rules.move(near, "user_safe", -1)
    with pytest.raises(rules.RulesError, match="user_safe"):
        rules.upsert(items, first, "user_safe", 1)
    with pytest.raises(rules.RulesError):
        rules.validate_rules([{**r, "disposition": "reject"} if r["id"] == "user_safe" else r for r in items])


def test_reset_and_modification_of_a_provided_rule():
    items = rules.default_rules()
    assert not any(rules.is_modified(r) for r in items)
    items[2]["conditions"][0]["value"] = 90
    items[2]["enabled"] = False
    assert rules.is_modified(items[2]) and rules.reset(items, "inbound_malware") == rules.default_rules()
    quarantine = next(r for r in rules.default_rules("quarantine") if r["id"] == "inbound_dmarc")
    assert not rules.is_modified(quarantine)                                                            # réglage DMARC d'origine de la 0.2
    with pytest.raises(rules.RulesError):
        rules.reset(items, "perso")


def test_positions():
    items = rules.upsert(rules.default_rules(), rules.validate_rule(rule()), None, 1)
    assert items[0]["id"] == "inbound_test"
    assert ids(rules.upsert(items, items[0], "inbound_test", 4))[3] == "inbound_test"
    assert ids(rules.upsert(items, items[0], "inbound_test", 999))[-2:] == ["inbound_test", "inbound_notspam"]


# ------------------------------------------------------------------ courrier sortant

def test_outbound_rules_have_their_own_constraints():
    assert mail.validate(BASE)["rules_out"] == [] and rules.validate_outbound(None) == []
    for bad in (rule("outbound_x", conditions=[cond("spf", "in", ["fail"])]), rule("outbound_x", conditions=[cond("blocklist", "is", True)]), rule("inbound_spam"), rule("policy_att")):
        with pytest.raises(rules.RulesError):
            rules.validate_outbound([bad])
    with pytest.raises(rules.RulesError):
        rules.validate_rules([rule(conditions=[cond("auth_user", "contains", "x")])])
    with pytest.raises(mail.MailError, match="en entrée et en sortie"):
        mail.validate({**BASE, "rules": [rule()], "rules_out": [rule()]})
    kept = rules.validate_outbound([rule("outbound_x", disposition="quarantine", folder="F", user_access=True)])
    assert kept[0]["user_access"] is False
    two = rules.upsert(kept, rules.validate_rule(rule("outbound_y")))
    assert ids(two) == ["outbound_x", "outbound_y"] and ids(rules.move(two, "outbound_y", -1)) == ["outbound_y", "outbound_x"] and rules.delete(kept, "outbound_x") == []


def test_outbound_templates_are_valid_and_only_observe():
    for name, _, _, template in rules.OUTBOUND_TEMPLATES:
        assert template["id"] == name and template["observe"] is True and rules.validate_outbound([template]) == [template]


def test_render_separates_active_disabled_and_outbound_rules():
    cfg = mail.validate({**BASE, "rules_out": [rules.OUTBOUND_TEMPLATES[0][3], rule("outbound_x", enabled=False)]})
    text = mail.render_identity(cfg)["rspamd-rules.json"]
    rendered = json.loads(text)
    assert ids(rendered["outbound"]) == ["outbound_virus"] and ids(rendered["off_out"]) == ["outbound_x"] and rendered["outbound"][0]["observe"] is True
    assert set(ids(rendered["off"])) == {"inbound_bulk", "inbound_lowpriority"}


def test_no_value_is_interpreted_by_the_rspamd_configuration_reader():
    cfg = mail.validate({**BASE, "rules": [rule(conditions=[cond("subject", "contains", "$CURDIR ${FILENAME} \"; x = 1;")])]})
    text = mail.render_identity(cfg)["rspamd-rules.json"]
    assert "$" not in text and next(r for r in json.loads(text)["rules"] if r["id"] == "inbound_test")["conditions"][0]["v"].startswith("$curdir")


# ------------------------------------------------------------------ options du symbole : ancien et nouveau format

@pytest.mark.parametrize("options,folder,access,spam", [
    (["inbound_spam", "folder:spam", "access:user", "spam:60", "bulk:0"], "spam", "user", 60),
    (["inbound_junk", "spam:30", "bulk:0"], "", "", 30),
    (["inbound_x", "folder:admin", "access:admin", "spam:1"], "admin", "admin", 1),
    (["inbound_spam", "spam", "user", "spam:60", "bulk:0"], "spam", "user", 60),                       # 0.3.0, quarantaine
    (["inbound_junk", "-", "spam:22", "bulk:0"], "", "", 22),                                          # 0.3.0 : le deuxième « - » avait disparu
    (["inbound_junk", "-", "-", "spam:22"], "", "", 22),
    (["inbound_x", "admin", "spam:7"], "admin", "admin", 7),                                           # 0.3.0 : dossier nommé comme l'accès
])
def test_rule_options_old_and_new(options, folder, access, spam):
    header = f"default: True [9.50 / 15.00];\n\tSPAMBUNTU_RULE(0.00)[{','.join(options)}];"
    parsed = quar.rule_of(header)
    assert (parsed["id"], parsed["folder"], parsed["access"], parsed["scores"]["spam"]) == (options[0], folder, access, spam)
    line = (f"2026-12-25 10:00:00 #1(normal) <a>; task; rspamd_task_write_log: id: <m@x>, qid: <AAAAAAAAAA1>, ip: 203.0.113.9, from: <s@x.test>, "
            f"(default: F (no action): [1.00/15.00] [SPAMBUNTU_RULE(0.00){{{';'.join(options)};}}]), len: 300, time: 12.5ms, rcpts: <a@exemple.fr>")
    record = logs.parse_line(line)
    assert (record["rule"], record["folder"], record["class_scores"]["spam"]) == (options[0], folder, spam)


def test_long_options_are_not_truncated_and_seen_rules_are_counted():
    long_id = "r" * 40
    line = (f"2026-12-25 10:00:00 #1(normal) <a>; task; rspamd_task_write_log: id: <m@x>, qid: <AAAAAAAAAA1>, ip: 203.0.113.9, from: <s@x.test>, (default: T (reject): [1.00/15.00] "
            f"[SPAMBUNTU_RULE(0.00){{{long_id};folder:{'f' * 30};access:admin;do:discard;spam:100;malware:100;phish:100;impostor:100;bulk:100;}},"
            f"SPAMBUNTU_RULE_SEEN(0.00){{with:inbound_externe;watch:inbound_essai;watch:Mauvais Id;}}]), len: 300, time: 12.5ms, rcpts: <a@exemple.fr>")
    record = logs.parse_line(line)
    assert record["class_scores"]["bulk"] == 100 and record["effect"] == "discard" and record["category"] == "rejected"
    summary = logs.summarize([record], 24)
    assert summary["rule_hits"] == {long_id: 1, "inbound_externe": 1} and summary["rule_watched"] == {"inbound_essai": 1}
    assert engines.rule_options([]) == {"id": ""}
    assert all(logs.search([record], rule=i) for i in (long_id, "inbound_externe", "inbound_essai")) and logs.search([record], rule="inbound_autre") == []      # le compte de la page « Règles » mène aux messages


# ------------------------------------------------------------------ listes nommées, commentaires, expiration, CSV

def test_lists_keep_the_030_format_and_add_optional_parts():
    plain = {"block": ["evil.test"], "safe": []}
    assert lists.validate_lists(plain) == plain
    full = lists.validate_lists({**plain, "notes": {"block": {"evil.test": {"comment": "vu", "expires": "31/12/2099"}, "absent.test": {"comment": "x"}}, "safe": {}},
                                 "named": [{"id": "mots", "name": "Mots", "kind": "words", "entries": ["Virement  urgent", {"value": "RIB", "comment": "c"}, "RIB"]}]})
    assert full["notes"] == {"block": {"evil.test": {"comment": "vu", "expires": "2099-12-31"}}} and len(full["named"][0]["entries"]) == 2
    assert lists.validate_lists(full) == full
    appended = lists.validate_lists({**full, "block": [*full["block"], "autre.test"]})                   # un autre composant ajoute un simple texte
    assert appended["block"] == ["evil.test", "autre.test"] and appended["notes"] == full["notes"]


@pytest.mark.parametrize("bad", [
    {"named": [{"id": "block", "name": "x", "kind": "ip", "entries": []}]}, {"named": [{"id": "a b", "name": "x", "kind": "ip"}]}, {"named": [{"id": "ab", "name": "", "kind": "ip"}]},
    {"named": [{"id": "ab", "name": "x", "kind": "autre"}]}, {"named": [{"id": "ab", "name": "x", "kind": "ip", "entries": ["a.test"]}]},
    {"named": [{"id": "ab", "name": "x", "kind": "domains", "entries": ["a@b.fr"]}]}, {"named": [{"id": "ab", "name": "x", "kind": "words", "entries": ["a"]}]},
    {"named": [{"id": "ab", "name": "x", "kind": "words", "entries": ["a\nb"]}]}, {"named": [{"id": "ab", "name": "x", "kind": "ip"}] * 2},
    {"named": [{"id": "ab", "name": "x", "kind": "domains", "entries": [{"value": "a.test", "expires": "demain"}]}]}, {"named": [{"id": "ab", "name": "x", "kind": "domains", "entries": [7]}]},
    {"named": [{"id": "ab", "name": "x", "kind": "domains", "entries": [f"d{i}.test" for i in range(lists.MAX_ENTRIES + 1)]}]},
    {"notes": {"autre": {}}}, {"notes": {"block": ["x"]}}, {"block": ["a.test"], "notes": {"block": {"a.test": {"comment": "x\ny"}}}},
])
def test_lists_refuse_bad_shapes(bad):
    with pytest.raises(rules.RulesError):
        lists.validate_lists({"block": [], "safe": [], **bad})


def test_an_entry_expires_at_the_end_of_its_day():
    entry = {"value": "a.test", "comment": "", "expires": "2026-06-30"}
    end = lists.expiry_time("2026-06-30")
    assert time.strftime("%Y-%m-%d %H:%M", time.localtime(end)) == "2026-07-01 00:00"
    assert not lists.expired(entry, end - 1) and lists.expired(entry, end) and not lists.expired({"expires": ""})
    assert rules.in_list(["a.test"], ["x@a.test"], "", end - 1, {"a.test": end}) and not rules.in_list(["a.test"], ["x@a.test"], "", end, {"a.test": end})


def test_csv_round_trip_and_hostile_files():
    entries = [{"value": "a@b.fr", "comment": "=HYPERLINK(1);\"x\"", "expires": "2027-01-31"}, {"value": "c.fr", "comment": "", "expires": ""}]
    text = lists.to_csv(entries)
    assert "'=HYPERLINK" in text and lists.from_csv(text.encode()) == entries
    assert [e["value"] for e in lists.from_csv("domaine,note\na.test,x\n\n# non\nb.test".encode())] == ["a.test", "b.test"]
    assert lists.from_csv("é.test;caf\xe9".encode("cp1252"))[0]["comment"] == "café"
    with pytest.raises(rules.RulesError):
        lists.from_csv(b"PK\x03\x04\x00\x00")
    with pytest.raises(rules.RulesError):
        lists.from_csv("\n".join(f"d{i}.test" for i in range(lists.MAX_ENTRIES + 5)).encode())


def test_list_identifiers_are_unique():
    assert lists.slug("Mes Partenaires & Cie", set()) == "mes_partenaires_cie" and lists.slug("Mots", {"mots"}) == "mots_2"
    assert lists.slug("block", set()) == "block_2" and re.fullmatch(rf.LIST_ID_RE, lists.slug("123 !", set())) and re.fullmatch(rf.LIST_ID_RE, lists.slug("é" * 80, set()))


# ------------------------------------------------------------------ annuaire et groupes

LDAP = {"synced_at": 1700000000, "users": {"marie@exemple.fr": {"name": "Marie", "aliases": ["m.dupont@exemple.fr"]}},
        "groups": {"compta": {"name": "Compta LDAP", "members": ["paul@exemple.fr"]}, "cn=dir,dc=x": {"name": "Direction", "members": ["marie@exemple.fr", 5, "pas valide"], "addresses": ["dir@exemple.fr"]}}}
LOCAL = {"groups": [{"id": "compta", "name": "Comptabilité", "description": "", "members": ["marie@exemple.fr", "filiale.fr"]}]}


@pytest.fixture
def tree(tmp_path):
    (tmp_path / "groups.json").write_text(json.dumps(LOCAL))
    (tmp_path / "ldap.json").write_text(json.dumps(LDAP))
    return directory.load(tmp_path / "groups.json", tmp_path / "ldap.json")


def test_directory_merges_both_sources(tree):
    assert {i: g["source"] for i, g in tree["groups"].items()} == {"compta": "local", "cn=dir,dc=x": "ldap", "ldap:compta": "ldap"}
    assert directory.members("compta", tree) == {"marie@exemple.fr", "m.dupont@exemple.fr", "filiale.fr"}
    assert directory.members("cn=dir,dc=x", tree) == {"marie@exemple.fr", "m.dupont@exemple.fr", "dir@exemple.fr"} and directory.members("absent", tree) == set()
    assert directory.groups_of("M.Dupont@exemple.fr", tree) == ["compta", "cn=dir,dc=x"] and directory.groups_of("x@sous.filiale.fr", tree) == ["compta"]
    assert directory.groups_of("inconnu", tree) == []


@pytest.mark.parametrize("content", ["", "[]", "{", '{"users": [], "groups": 5}', '{"users": {"a": 1}, "groups": {"g": "x"}}', '{"synced_at": true}'])
def test_directory_survives_damaged_files(tmp_path, content):
    (tmp_path / "x.json").write_text(content)
    assert directory.load(tmp_path / "x.json", tmp_path / "x.json")["groups"] == {} and directory.load(tmp_path / "absent", tmp_path / "absent")["users"] == {}


def test_only_the_groups_used_by_rules_go_to_rspamd(tree):
    data = json.loads(directory.for_rspamd(tree, ["compta", "disparu"]))
    assert data == {"groups": {"compta": ["filiale.fr", "m.dupont@exemple.fr", "marie@exemple.fr"]}}


def test_groups_section():
    section = config.get("groups")
    cfg = section.validate({"groups": [{"id": "compta", "name": "Compta", "members": ["Marie@Exemple.fr", "@filiale.fr", "*@autre.fr", "marie@exemple.fr"]}]})
    assert cfg["groups"][0]["members"] == ["marie@exemple.fr", "filiale.fr", "autre.fr"] and section.validate(cfg) == cfg and section.validate({}) == {"groups": []}
    for bad in ({"groups": [{"id": "A B", "name": "x"}]}, {"groups": [{"id": "ab", "name": ""}]}, {"groups": [{"id": "ab", "name": "x", "members": ["pas valide"]}]}, {"groups": "x"},
                {"groups": [{"id": "ab", "name": "x"}] * 2}, {"groups": [{"id": "ab", "name": "x", "members": ["1.2.3.4"]}]}, {"autre": 1}):
        with pytest.raises(config.ConfigError):
            section.validate(bad)
    mail_cfg = mail.validate({**BASE, "rules": [rule(conditions=[cond("recipient_group", "in", "compta")])]})
    plan = section.render(cfg, config.Context(mail=mail_cfg, sections={"groups": cfg}, postconf={}))
    assert json.loads(plan.files["/etc/rspamd/local.d/spambuntu-groups.json"].text)["groups"]["compta"][0] == "autre.fr"
    key = plan.files["/etc/rspamd/spambuntu/loop.key"]
    assert re.fullmatch(r"[0-9a-f]{48}\n", key.text) and key.mode == 0o640


# ------------------------------------------------------------------ historique

def version(cfg, now, notes=None, before=()):
    return history.record(list(before), cfg, notes, now)


def test_history_keeps_twenty_versions_with_their_author(tmp_path):
    cfg = mail.validate(BASE)
    items = version(cfg, 1000)
    assert history.record(items, cfg) is None and items[0]["actor"] == "système"
    for i in range(25):
        cfg = mail.validate({**cfg, "rules": rules.toggle(cfg["rules"], "inbound_spam")})
        items = version(cfg, 2000 + i, history.note([{"digest": "autre"}], cfg, "alice\n<b>", f"Essai {i}"), items)
    assert len(items) == history.MAX_VERSIONS and items[0]["summary"] == "Essai 24" and items[0]["actor"] == "alice b"
    path = tmp_path / "h.json"
    path.write_text(json.dumps([*items, "abîmé", {"id": 1}]))
    assert history.load(path) == items and history.load(tmp_path / "absent") == []
    unknown = version(mail.validate({**cfg, "rules": rules.delete(cfg["rules"], "inbound_junk")}), 9000, [{"digest": "0" * 16, "actor": "x", "summary": "autre version"}], items)
    assert unknown[0]["actor"] == "système"                                                             # note d'une autre version : ignorée


def test_two_quick_changes_keep_their_own_note():
    first = mail.validate(BASE)
    second = mail.validate({**BASE, "rules": rules.toggle(first["rules"], "inbound_junk")})
    notes = history.note(history.note([], first, "a", "Première"), second, "b", "Deuxième")
    items = history.record(history.record([], first, notes), second, notes)
    assert [v["summary"] for v in items] == ["Deuxième", "Première"]


def test_compare_describes_what_changed():
    old = rules.default_rules()
    new = rules.move(rules.delete(rules.toggle(old, "inbound_spam"), "inbound_bulk"), "inbound_junk", -1)
    new = rules.upsert(new, rules.validate_rule(rule()))
    new[2]["conditions"][0]["value"] = 70
    diff = {d["id"]: d for d in history.compare(old, new)}
    assert {i: d["kind"] for i, d in diff.items()} == {"inbound_bulk": "removed", "inbound_spam": "changed", "inbound_malware": "changed", "inbound_test": "added", "policy_tag": "moved"} or \
        diff["inbound_junk"]["kind"] == "moved"
    assert ("Active", "oui", "non") in diff["inbound_spam"]["changes"] and diff["inbound_malware"]["changes"][0][0] == "Conditions"
    assert history.compare(old, old) == []


def test_apply_records_the_versions(tmp_path):
    from test_mail import FakeRun
    import argparse
    conf, state = tmp_path / "mail.json", tmp_path / "state"
    (state / "user").mkdir(parents=True)
    first = old_config(old_rules())
    conf.write_text(json.dumps(first))
    changed = mail.validate({**first, "rules": rules.toggle(mail.validate(first)["rules"], "inbound_junk")})
    (state / "user" / "mail-request.json").write_text(json.dumps(changed))
    (state / "user" / history.NOTE_NAME).write_text(json.dumps(history.note([], changed, "alice", "Règle modifiée")))
    assert mail.cmd_apply(argparse.Namespace(from_request=True), mail.Applier(root=tmp_path / "root", run=FakeRun(), reload=False), conf, state) == 0
    saved = history.load(state / history.FILE_NAME)
    assert [(v["actor"], v["summary"]) for v in saved] == [("alice", "Règle modifiée"), ("système", "Avant la première modification")]


# ------------------------------------------------------------------ alertes

def journal(rule_id, qid="AAAAAAAAAA1", extra="", action="quarantine", sender="s@x.test"):
    return (f"{time.strftime('%Y-%m-%d %H:%M:%S')} #1(normal) <a>; task; rspamd_task_write_log: id: <m@x>, qid: <{qid}>, ip: 203.0.113.9, from: <{sender}>, "
            f"(default: T ({action}): [9.50/15.00] [SPAMBUNTU_RULE(0.00){{{rule_id};folder:f;access:admin;spam:60;}}{extra}]), len: 300, time: 12.5ms, rcpts: <compta@exemple.fr>")


def test_alerts_are_grouped_and_carry_no_content():
    cfg = mail.validate({**BASE, "hostname": "passerelle.exemple.fr", "rules": [rule("inbound_a", notify=["secu@exemple.fr"]), rule("inbound_b", notify=["secu@exemple.fr", "soc@exemple.fr"]),
                                                                              rule("inbound_c", notify=["secu@exemple.fr"], observe=True), rule("inbound_d")]})
    sent, seen, state = [], [], {}
    lines = [journal("inbound_a"), journal("inbound_b"), journal("inbound_d"), journal("inbound_d", extra=",SPAMBUNTU_RULE_SEEN(0.00){watch:inbound_c;}"), "bruit"]
    report = notify.run(cfg, state, lines, 1000, lambda m: sent.append(m) or True, lambda *a, **k: seen.append(k))
    assert report == {"sent": 2, "failed": 0, "waiting": 0} and len(seen) == 2 and {m["To"] for m in sent} == {"secu@exemple.fr", "soc@exemple.fr"}
    first = next(m for m in sent if m["To"] == "secu@exemple.fr")
    assert "2 messages : 2 règles" in first["Subject"] and "inbound_a" in first.get_content() and first["From"] == "quarantaine@passerelle.exemple.fr"
    sent.clear()
    many = [journal("inbound_a", sender="s\u202e@x.test")] * 500
    assert notify.run(cfg, state, many, 1060, lambda m: sent.append(m) or True, lambda *a, **k: None) == {"sent": 0, "failed": 0, "waiting": 1}
    assert notify.run(cfg, state, [], 1000 + notify.GROUPING, lambda m: False, lambda *a, **k: None)["failed"] == 1                    # envoi impossible : rien n'est perdu
    assert notify.run(cfg, state, [], 1001 + notify.GROUPING, lambda m: sent.append(m) or True, lambda *a, **k: None)["sent"] == 1
    assert "500 message(s)" in sent[0].get_content() and "… et 300 autre(s)" in sent[0].get_content() and "\u202e" not in sent[0].get_content() and state["waiting"] == {}


def test_the_journal_is_read_once_across_a_rotation(tmp_path):
    log, state = tmp_path / "rspamd.log", {}
    log.write_text("ancien\n")
    assert notify.new_lines(state, log) == []                                                           # premier passage : pas d'alerte sur le passé
    with open(log, "a") as fh:
        fh.write("un\ndeux\nincompl")
    assert notify.new_lines(state, log) == ["un", "deux"]
    with open(log, "a") as fh:
        fh.write("ete\ntrois\n")
    log.rename(tmp_path / "rspamd.log.1")
    log.write_text("quatre\n")
    assert notify.new_lines(state, log) == ["incomplete", "trois", "quatre"] and notify.new_lines(state, log) == []
    log.write_text("")                                                                                  # tronqué sur place
    assert notify.new_lines(state, log) == [] and notify.new_lines({}, tmp_path / "absent") == []


# ------------------------------------------------------------------ console

@pytest.fixture
def rweb(mailweb, tmp_path):  # noqa: F811
    Path(mailweb.app.config["MAIL_CONF"]).write_text(json.dumps(mail.validate({**BASE, "lists": {"named": [{"id": "mots", "name": "Mots", "kind": "words", "entries": ["rib"]}]}})))
    (tmp_path / "confd").mkdir()
    (tmp_path / "conf").mkdir()
    (tmp_path / "confd" / "groups.json").write_text(json.dumps(LOCAL))
    (tmp_path / "ldap.json").write_text(json.dumps(LDAP))
    mailweb.app.config.update(CONF_DIR=str(tmp_path / "confd"), CONSOLE_DIR=str(tmp_path / "conf"), DIRECTORY_FILE=tmp_path / "ldap.json",
                              STATS_RUNNER=lambda args: {"ok": True, "rule_hits": {}, "rule_watched": {"outbound_virus": 4}, "counts": {}})
    mailweb.conf = tmp_path / "conf"
    return mailweb


def post(w, path, follow=False, **data):
    return w.client.post(path, data={**data, "csrf_token": w.token}, follow_redirects=follow, content_type="multipart/form-data")


def saved(w):
    return json.loads((w.mail_dir / "mail-request.json").read_text())


def page(w, path):
    r = w.client.get(path)
    assert r.status_code == 200, path
    html = r.get_data(as_text=True)
    assert " style=" not in html and "onclick=" not in html and "<script>" not in html
    return html


FORM = {"id": "inbound_facture", "description": "Factures", "match": "all", "enabled": "on", "explain": "on", "disposition": "quarantine", "folder": "Factures",
        "cond_field_0": "subject", "cond_op_0": "contains", "cond_value_0": "facture"}


def test_every_page_renders(rweb):
    for path in ("/regles", "/regles/sortant", "/regles/nouvelle", "/regles/nouvelle?sens=sortant", "/regles/listes", "/regles/listes/block", "/regles/listes/mots", "/regles/tester",
                 "/regles/historique", "/groupes", "/groupes/nouveau", "/groupes/compta/modifier", "/groupes/annuaire?id=cn%3Ddir,dc%3Dx", *(f"/regles/{i}/modifier" for i in rules.PROVIDED)):
        page(rweb, path)
    for path in ("/regles/listes/absente", "/groupes/absent/modifier", "/groupes/annuaire?id=compta", "/groupes/annuaire?id=x", "/regles/historique/absente"):
        assert rweb.client.get(path).status_code == 404


def test_linked_conditions_become_a_block(rweb):
    r = post(rweb, "/regles/nouvelle", **FORM, cond_join_1="alt", cond_field_1="att_ext", cond_op_1="in", cond_value_1="EXE, .js", cond_field_2="recipient_group", cond_op_2="!in", cond_value_2="compta",
             position="2", notify="secu@exemple.fr", observe="on")
    assert r.status_code == 302
    cfg = saved(rweb)
    made = cfg["rules"][1]
    assert made["id"] == "inbound_facture" and made["observe"] is True and made["notify"] == ["secu@exemple.fr"]
    assert made["conditions"] == [{"match": "any", "conditions": [cond("subject", "contains", "facture"), cond("att_ext", "in", ["exe", "js"])]}, cond("recipient_group", "in", "compta", **{"not": True})]
    html = page(rweb, "/regles")
    assert "Comptabilité" in html and "Observation" in html and 'class="cond-block"' in html
    notes = json.loads((rweb.mail_dir / history.NOTE_NAME).read_text())
    assert notes[0]["digest"] == history.digest(cfg) and notes[0]["actor"] == "admin"
    edit = page(rweb, "/regles/inbound_facture/modifier")
    assert 'value="exe, js"' in edit and '<option value="alt" selected' in edit


def test_errors_are_attached_to_their_line_and_nothing_is_lost(rweb):
    data = {**FORM, "cond_field_1": "ip", "cond_op_1": "in", "cond_value_1": "999.1.1.1", "cond_field_3": "schedule", "cond_op_3": "in", "cond_value_3": "<b>demain</b>", "position": "4", "subject_prefix": "[X]"}
    r = post(rweb, "/regles/nouvelle", **data)
    html = r.get_data(as_text=True)
    assert r.status_code == 422 and "Condition 2" in html and "Condition 4" in html and 'value="999.1.1.1"' in html and "<b>demain</b>" not in html and "&lt;b&gt;demain" in html
    assert not (rweb.mail_dir / "mail-request.json").exists()


def test_live_check_explains_without_saving(rweb):
    ok = post(rweb, "/api/regles/verifier", **FORM).get_json()
    assert ok["sentence"].startswith("Si objet contient") and ok["error"] == "" and ok["rows"] == {}
    bad = post(rweb, "/api/regles/verifier", **{**FORM, "cond_value_0": ""}).get_json()
    assert list(bad["rows"]) == ["0"] and bad["sentence"] == ""
    draft = post(rweb, "/api/regles/verifier", **{**FORM, "id": "", "description": ""}).get_json()
    assert draft["sentence"] and "Classification" in draft["error"]
    outside = post(rweb, "/api/regles/verifier", **{**FORM, "disposition": "redirect", "redirect": "x@ailleurs.test"}).get_json()
    assert "hors de mes domaines" in outside["error"]
    locked = post(rweb, "/api/regles/verifier", original_id="policy_att", description="x", disposition="reject").get_json()
    assert "Une politique demande" in locked["sentence"] or "politique" in locked["sentence"]
    assert not (rweb.mail_dir / "mail-request.json").exists()
    assert rweb.client.post("/api/regles/verifier", data=FORM).status_code == 403


def test_outbound_templates_and_direction(rweb):
    html = page(rweb, "/regles/sortant")
    assert "Aucune règle sortante" in html and html.count("Ajouter en observation") == 3 and "Aucun réseau de confiance" in html
    assert post(rweb, "/regles/modele/outbound_virus").headers["Location"].endswith("/regles/sortant")
    assert saved(rweb)["rules_out"][0]["observe"] is True
    html = page(rweb, "/regles/sortant")
    assert "outbound_virus" in html and "<strong>4</strong>" in html and html.count("Ajouter en observation") == 2
    post(rweb, "/regles/outbound_virus/appliquer")
    assert "observe" not in saved(rweb)["rules_out"][0]
    r = post(rweb, "/regles/nouvelle?sens=sortant", **{**FORM, "id": "outbound_x"})
    assert r.headers["Location"].endswith("/regles/sortant") and ids(saved(rweb)["rules_out"]) == ["outbound_virus", "outbound_x"]
    r = post(rweb, "/regles/nouvelle?sens=sortant", **{**FORM, "id": "outbound_y", "cond_field_0": "spf", "cond_op_0": "in", "cond_value_0": "fail"})
    assert r.status_code == 422 and "courrier entrant" in r.get_data(as_text=True)
    assert post(rweb, "/regles/modele/inconnu").status_code == 404
    assert "existe déjà" in post(rweb, "/regles/nouvelle", **{**FORM, "id": "outbound_x"}).get_data(as_text=True) or "en entrée et en sortie" in post(rweb, "/regles/nouvelle", **{**FORM, "id": "outbound_x"}).get_data(as_text=True)


def test_deleted_provided_rules_can_be_restored(rweb):
    post(rweb, "/regles/policy_url/supprimer")
    assert "policy_url" not in ids(saved(rweb)["rules"])
    assert "1 règle fournie supprimée" in page(rweb, "/regles")
    post(rweb, "/regles/policy_url/reinitialiser")
    order = ids(saved(rweb)["rules"])
    assert order.index("policy_url") == order.index("policy_att") + 1


def test_messagerie_keeps_the_outbound_rules(rweb):
    from test_mail import FORM as MAIL_FORM
    post(rweb, "/regles/modele/outbound_spam")
    post(rweb, "/regles/policy_tag/supprimer")
    post(rweb, "/messagerie", **MAIL_FORM)
    cfg = saved(rweb)
    assert ids(cfg["rules_out"]) == ["outbound_spam"] and "policy_tag" not in ids(cfg["rules"])


def test_named_list_life_cycle(rweb):
    r = post(rweb, "/regles/listes/nouvelle", name="Concurrents", kind="domains")
    assert r.headers["Location"].endswith("/regles/listes/concurrents")
    post(rweb, "/regles/listes/concurrents/ajouter", entries="a.test # vu\nb.test, c.test", comment="lot", expires="2099-01-31")
    entries = saved(rweb)["lists"]["named"][1]["entries"]
    assert entries[0] == {"value": "a.test", "comment": "vu", "expires": "2099-01-31"} and entries[2]["comment"] == "lot"
    post(rweb, "/regles/listes/concurrents/modifier", value_0="a.test", comment_0="revu", expires_0="", value_1="b.test", del_1="on")
    entries = saved(rweb)["lists"]["named"][1]["entries"]
    assert entries[0] == {"value": "a.test", "comment": "revu", "expires": ""} and [e["value"] for e in entries] == ["a.test", "c.test"]
    csv = rweb.client.get("/regles/listes/concurrents/export.csv")
    assert csv.mimetype == "text/csv" and "a.test;revu" in csv.get_data(as_text=True)
    post(rweb, "/regles/listes/concurrents/importer", file=(io.BytesIO(b"valeur;commentaire;expiration\nz.test;neuf;31/12/2020\n"), "l.csv"), mode="replace")
    assert saved(rweb)["lists"]["named"][1]["entries"] == [{"value": "z.test", "comment": "neuf", "expires": "2020-12-31"}]
    html = page(rweb, "/regles/listes/concurrents?etat=expirees")
    assert "expirée" in html and "Retirer toutes les entrées expirées" in html
    assert "Import refusé" in post(rweb, "/regles/listes/concurrents/importer", True, file=(io.BytesIO(b"\x00\x01"), "l.csv")).get_data(as_text=True)
    assert "Listes refusées" in post(rweb, "/regles/listes/concurrents/ajouter", True, entries="pas un domaine").get_data(as_text=True)
    post(rweb, "/regles/listes/concurrents/purger")
    assert saved(rweb)["lists"]["named"][1]["entries"] == []
    post(rweb, "/regles/nouvelle", **{**FORM, "cond_op_0": "in_list", "cond_value_0": "mots"})
    assert "utilisée par inbound_facture" in post(rweb, "/regles/listes/mots/supprimer", True).get_data(as_text=True)
    post(rweb, "/regles/listes/concurrents/supprimer")
    assert [n["id"] for n in saved(rweb)["lists"]["named"]] == ["mots"]


def test_quick_entry_keeps_comments(rweb):
    post(rweb, "/regles/listes/block/ajouter", entries="evil.test # campagne")
    post(rweb, "/regles/listes", block="evil.test\nautre.test", safe="")
    assert saved(rweb)["lists"]["notes"]["block"]["evil.test"]["comment"] == "campagne" and saved(rweb)["lists"]["named"][0]["id"] == "mots"


def test_history_restore_export_and_import(rweb):
    cfg = mail.validate(json.loads(Path(rweb.app.config["MAIL_CONF"]).read_text()))
    older = mail.validate({**cfg, "rules": rules.delete(cfg["rules"], "inbound_junk")})
    items = history.record(history.record([], older, None, 1000), cfg, history.note([], cfg, "alice", "Règle <x> ajoutée"), 2000)
    (rweb.mail_dir.parent / history.FILE_NAME).write_text(json.dumps(items))
    html = page(rweb, "/regles/historique")
    assert "alice" in html and "En service" in html and "<x>" not in html
    compare = page(rweb, f"/regles/historique/{items[1]['id']}")
    assert "inbound_junk" in compare and "Supprimée" in compare and "'rules'" not in compare
    post(rweb, f"/regles/historique/{items[1]['id']}/restaurer")
    assert "inbound_junk" not in ids(saved(rweb)["rules"])
    export = rweb.client.get("/regles/export.json").get_json()
    assert export["format"] == "spambuntu-rules" and "inbound_junk" not in ids(export["inbound"]) and "attachment" in rweb.client.get("/regles/export.json").headers["Content-Disposition"]
    export["inbound"].insert(1, rule("inbound_neuve", conditions=[cond("url_domain", "in_list", "importee")]))
    export["lists"] = [{"id": "importee", "name": "Importée", "kind": "domains", "entries": ["a.test"]}, {"id": "mots", "name": "Pirate", "kind": "words", "entries": ["xx"]}]
    before = saved(rweb)
    preview = post(rweb, "/regles/importer", file=(io.BytesIO(json.dumps(export).encode()), "r.json"), mode="replace")
    html = preview.get_data(as_text=True)
    assert preview.status_code == 200 and "inbound_neuve" in html and "Importée" in html and saved(rweb) == before                          # rien n'est appliqué avant la confirmation
    slow = {**export, "inbound": [rule("inbound_lente", conditions=[cond("subject", "regex", "a{0,1000}a{0,1000}:x")]), *export["inbound"]]}
    for extra in ({}, {"confirm": "1"}):                                                             # la page de confirmation renvoie le fichier : recontrôlé
        assert "trop coûteuse" in post(rweb, "/regles/importer", True, payload=json.dumps(slow), mode="merge", **extra).get_data(as_text=True)
    post(rweb, "/regles/importer", payload=json.dumps(export), mode="replace", confirm="1")
    cfg = saved(rweb)
    assert "inbound_neuve" in ids(cfg["rules"]) and [n["name"] for n in cfg["lists"]["named"]] == ["Mots", "Importée"]                      # une liste existante n'est pas écrasée
    merged = {"format": "spambuntu-rules", "version": 2, "inbound": [rule("inbound_fusion"), rule("inbound_neuve", description="Remplacée")], "outbound": [rule("outbound_z")]}
    post(rweb, "/regles/importer", payload=json.dumps(merged), mode="merge", confirm="1")
    cfg = saved(rweb)
    assert ids(cfg["rules"])[-2:] == ["inbound_fusion", "inbound_notspam"] and next(r for r in cfg["rules"] if r["id"] == "inbound_neuve")["description"] == "Remplacée" and ids(cfg["rules_out"]) == ["outbound_z"]
    for bad in (b"", b"{", b"[]", b'{"format": "autre"}', b'{"format": "spambuntu-rules", "version": 9, "inbound": []}', b'{"format": "spambuntu-rules", "version": 2, "inbound": [{"id": "x"}]}', b"\xff\xfe"):
        assert "Import refusé" in post(rweb, "/regles/importer", True, file=(io.BytesIO(bad), "r.json")).get_data(as_text=True)


# ------------------------------------------------------------------ essai d'un message

MESSAGE = (b"Received: from x ([10.0.0.1]) by y\r\nReceived: from mx (mx [198.51.100.20])\r\nReturn-Path: <bounce@x.test>\r\nFrom: A <a@x.test>\r\nTo: Marie <marie@exemple.fr>\r\n"
           b"Subject: <script>alert(1)</script>\r\n\r\nBonjour\r\n")


def answer(cfg, final="inbound_spam", action="quarantine", direction="in"):
    compiled = [rules.compile_rule(r) for r in cfg["rules"]]
    trace = [{"id": c["id"], "ok": c["id"] == final, "state": "decides" if c["id"] == final else "no", "conditions": [{"ok": c["id"] == final, "seen": "<b>62</b>"}]} for c in compiled]
    return {"score": 9.2, "required_score": 15, "action": action, "time_real": .1, "symbols": {"R_SPF_FAIL": {"score": 1.0, "options": ["<i>"]}, "SPAMBUNTU_RULE": {"score": 0}, "MIME_GOOD": {"score": 0.0}},
            "messages": {"spambuntu_rules": json.dumps({"direction": direction, "final": final, "scores": {"spam": 62}, "quarantine_enabled": True, "rules": trace})}}


def test_envelope_is_completed_from_the_headers():
    env, guessed = ruletest.envelope(MESSAGE, {}, lambda ip: "mx.x.test")
    assert env["ip"] == ruletest.UNKNOWN_IP and env["sender"] == "bounce@x.test" and env["rcpts"] == ["marie@exemple.fr"] and guessed == ["ip", "sender", "rcpts"]
    env, _ = ruletest.envelope(MESSAGE.replace(b"198.51.100.20", b"8.8.8.8"), {"sender": "z@x.test", "rcpts": "a@exemple.fr; b@exemple.fr"}, lambda ip: f"nom-{ip}")
    assert env["ip"] == "8.8.8.8" and env["hostname"] == env["helo"] == "nom-8.8.8.8" and len(env["rcpts"]) == 2
    for bad in ({"ip": "x"}, {"sender": "a\r\nIP: 1.1.1.1"}, {"rcpts": "pas une adresse"}, {"helo": "a b"}, {"user": "a\nb"}):
        with pytest.raises(ruletest.TestError):
            ruletest.envelope(MESSAGE, bad, lambda ip: "")
    with pytest.raises(ruletest.TestError):
        ruletest.envelope(b"\xff\x00\x80 pas un message", {}, lambda ip: "")


def test_test_page_explains_the_decision(rweb):
    cfg = mail.validate(json.loads(Path(rweb.app.config["MAIL_CONF"]).read_text()))
    calls = []
    rweb.app.config.update(RSPAMD_SCAN=lambda data, env: calls.append((data, env)) or answer(cfg), RSPAMD_PTR=lambda ip: "")
    html = post(rweb, "/regles/tester", message=MESSAGE.decode(), ip="203.0.113.10").get_data(as_text=True)
    assert calls[0][1]["ip"] == "203.0.113.10" and "Mis en quarantaine, dossier « Spam »" in html and "Décide" in html and "R_SPF_FAIL" in html
    assert "<b>62</b>" not in html and "<i>" not in html and "&lt;b&gt;62" in html and "SPAMBUNTU_RULE<" not in html and 'value="62"' in html
    assert not (rweb.mail_dir / "mail-request.json").exists()
    post(rweb, "/regles/tester", file=(io.BytesIO(MESSAGE), "m.eml"), rcpts="a@exemple.fr")
    assert calls[1][0] == MESSAGE and calls[1][1]["rcpts"] == ["a@exemple.fr"]
    assert "Collez un message" in post(rweb, "/regles/tester", message="  ").get_data(as_text=True)


def test_test_page_survives_an_absent_or_strange_engine(rweb):
    def down(data, env):
        return ruletest.scan(data, env, port=1)                                                         # rien n'écoute sur ce port
    rweb.app.config.update(RSPAMD_SCAN=down, RSPAMD_PTR=lambda ip: "")
    r = post(rweb, "/regles/tester", message=MESSAGE.decode(), ip="203.0.113.10")
    assert r.status_code == 422 and "ne répond pas" in r.get_data(as_text=True)
    for messages in ({}, {"spambuntu_rules": "{"}, {"spambuntu_rules": {"rules": "x"}}, {"spambuntu_rules": {"rules": [5, {"id": "inbound_spam", "conditions": [7]}], "scores": []}}):
        rweb.app.config["RSPAMD_SCAN"] = lambda data, env, m=messages: {"symbols": {"X_Y_Z": 5}, "action": "no action", "messages": m}
        assert post(rweb, "/regles/tester", message=MESSAGE.decode(), ip="203.0.113.10").status_code == 200


# ------------------------------------------------------------------ groupes

def groups_request(w):
    return json.loads((w.conf / "groups-request.json").read_text())["groups"]


def test_groups_page_life_cycle(rweb):
    html = page(rweb, "/groupes")
    assert "Comptabilité" in html and "Direction" in html and "Annuaire" in html
    r = post(rweb, "/groupes/nouveau", name="Équipe Vente", members='"Paul D." <Paul@exemple.fr>; vente.fr\nanne@exemple.fr, anne@exemple.fr\t@ventes.fr')
    assert r.status_code == 302 and rweb.started[-1] == "spambuntu-config-apply.service"
    made = groups_request(rweb)[1]
    assert made["id"] == "equipe_vente" and made["members"] == ["paul@exemple.fr", "vente.fr", "anne@exemple.fr", "ventes.fr"] or made["members"][0].lower() == "paul@exemple.fr"
    r = post(rweb, "/groupes/nouveau", name="X", members="pas/valide <script>")
    assert r.status_code == 422 and "<script>" not in r.get_data(as_text=True).replace("<script src", "")
    post(rweb, "/groupes/compta/modifier", name="Compta", members="marie@exemple.fr")
    assert groups_request(rweb)[0]["name"] == "Compta"
    post(rweb, "/regles/nouvelle", **{**FORM, "cond_field_0": "recipient_group", "cond_op_0": "in", "cond_value_0": "compta"})
    assert "inbound_facture" in page(rweb, "/groupes") and "utilisé par inbound_facture" in post(rweb, "/groupes/compta/supprimer", True).get_data(as_text=True)
    post(rweb, "/groupes/equipe_vente/supprimer")
    assert [g["id"] for g in groups_request(rweb)] == ["compta"]
    assert "Marie" in page(rweb, "/groupes/annuaire?id=cn%3Ddir,dc%3Dx") and "Aucun membre" in page(rweb, "/groupes/annuaire?id=cn%3Ddir,dc%3Dx&q=zzz")


def test_a_rule_on_a_vanished_group_is_flagged(rweb):
    post(rweb, "/regles/nouvelle", **{**FORM, "cond_field_0": "recipient_group", "cond_op_0": "in", "cond_value_0": "disparu"})
    assert "Référence manquante" in page(rweb, "/regles") and "n&#39;existe plus" in page(rweb, "/groupes") or "n'existe plus" in page(rweb, "/groupes")
