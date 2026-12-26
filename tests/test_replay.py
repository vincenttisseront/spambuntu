"""Rejeu d'une règle sur le trafic conservé : écarts, ordre des règles, conditions impossibles à rejouer, bornes."""
import json
import time

import pytest

from test_threats import Env, line
from test_mail import mailweb  # noqa: F401  (fixture)
from test_webui import auth, csrf, web  # noqa: F401  (fixtures)

import spambuntu_mail as mailcfg
import spambuntu_replay as replay
import spambuntu_rules as rules
import spambuntu_threats as cli

CFG = mailcfg.validate({"domains": [{"name": "exemple.fr", "relay": "10.0.0.1"}]})


def cond(field, op, value, **kw):
    return {"field": field, "op": op, "value": value, **kw}


def rule(*conditions, **kw):
    return rules.validate_rule({"id": "ma_regle", "enabled": True, "description": "Essai", "match": "all", "conditions": list(conditions), "disposition": "quarantine", "folder": "Essai",
                                "user_access": False, "headers": [], "explain": True, **kw})


@pytest.fixture
def traffic(tmp_path):
    env = Env(tmp_path)
    env.write(line("delivered", "AAAAAA1"), line("delivered", "AAAAAA2", sender="promo@lavande.test", rcpt="paul@exemple.fr"), line("phish", "AAAAAA3", sender="x@piege.test"),
              line("spam", "AAAAAA4", sender="promo@lavande.test"), line("delivered", "AAAAAA5", when=time.time() - 40 * 86400))
    env.sync()
    return env


def run(traffic, r, cfg=CFG, **kw):
    out = replay.replay(traffic.store, cfg, r, **kw)
    return out, {(c["was"], c["then"]): c["n"] for c in out["changes"]}


def test_a_new_rule_changes_only_what_no_earlier_rule_decided(traffic):
    r = rule(cond("env_from", "ends_with", "@lavande.test"))
    out, changes = run(traffic, r, position=1)
    assert out["examined"] == 4 and changes == {("delivered", "quarantined"): 1, ("rejected", "quarantined"): 1}       # le message d'il y a 40 jours n'est pas lu
    out, changes = run(traffic, r)                                                     # en dernière position utile : « Spam certain » décide avant
    assert changes == {("delivered", "quarantined"): 1} and out["earlier"] == 1
    assert out["samples"][0]["sender"] == "promo@lavande.test" and out["samples"][0]["was"] == "delivered"


def test_editing_a_rule_hands_messages_to_the_next_ones(traffic):
    phish = next(r for r in CFG["rules"] if r["id"] == "inbound_phish")
    out, changes = run(traffic, {**phish, "conditions": [cond("phish", ">=", 95)]}, original="inbound_phish")
    assert changes == {("quarantined", "tagged"): 1}                               # hameçonnage à 85, spam à 40 : « indésirable probable »
    out, changes = run(traffic, phish, original="inbound_phish")
    assert not changes and out["same"] == 1
    out, changes = run(traffic, {**phish, "disposition": "reject", "folder": ""}, original="inbound_phish")
    assert changes == {("quarantined", "rejected"): 1}


def test_conditions_that_are_not_kept_give_a_maximum(traffic):
    out, changes = run(traffic, rule(cond("env_from", "contains", "lavande"), cond("subject", "contains", "promo")), position=1)
    assert not changes and out["unknown"] == 2 and out["limits"]["unknown"][0]["why"] == "l'objet" and {s["then"] for s in out["samples"]} == {"?"}
    out, changes = run(traffic, rule(cond("env_from", "contains", "lavande"), cond("subject", "contains", "promo"), match="any"), position=1)
    assert sum(changes.values()) == 2 and out["unknown"] == 2                      # vrai pour deux messages, inconnu pour les deux autres
    out, _ = run(traffic, rule(cond("body", "contains", "x"), cond("att_ext", "in", ["exe"])))
    assert not out["limits"]["possible"] and out["examined"] == 0


def test_every_condition_is_either_replayed_or_declared():
    import spambuntu_rulefields as fields
    kept = {"spam", "malware", "phish", "impostor", "bulk", "score", "env_from", "recipient", "recipient_group", "rcpt_count", "ip", "country", "spf", "dkim", "dmarc", "arc", "dmarc_reject",
            "first_contact", "size", "verdict", "policy", "symbol", "schedule"}
    assert kept | set(replay.NOT_KEPT) | set(replay.ENVELOPE_ONLY) == set(fields.FIELDS) and not kept & set(replay.NOT_KEPT)


@pytest.mark.parametrize("condition, expected", [
    (cond("symbol", "present", "BAYES_SPAM"), 1), (cond("symbol", "absent", "BAYES_SPAM"), 3), (cond("country", "in", ["FR"]), 2), (cond("ip", "in", ["203.0.113.0/24"]), 4),
    (cond("recipient", "equals", "paul@exemple.fr"), 1), (cond("rcpt_count", ">=", 2), 0), (cond("spf", "in", ["fail"]), 1), (cond("spf", "in", ["fail"], **{"not": True}), 2),
    (cond("score", ">=", 6), 4), (cond("malware", ">=", 50), 0), (cond("schedule", "in", "tous"), 4), (cond("size", "<=", 1), 4), (cond("safelist", "is", True), 0), (cond("dmarc_reject", "is", False), 4),
])
def test_conditions(traffic, condition, expected):
    out, _ = run(traffic, rule(condition, disposition="continue", folder=""), position=1)
    assert (out["matched"], out["unknown"]) == (expected, 0)


def test_a_cut_recipient_list_is_not_taken_for_a_complete_one(traffic):
    many = ", ".join(f"<p{i}@exemple.fr>" for i in range(30)).strip("<>")
    traffic.write(line("delivered", "BBBBBB1", rcpt=many))
    traffic.sync()
    count = lambda c: (lambda o: (o["matched"], o["unknown"]))(run(traffic, rule(c, disposition="continue", folder=""), position=1)[0])       # noqa: E731
    assert count(cond("recipient", "equals", "p3@exemple.fr")) == (1, 0)
    assert count(cond("recipient", "equals", "p29@exemple.fr")) == (0, 1)
    assert count(cond("rcpt_count", ">=", 10)) == (1, 0) and count(cond("rcpt_count", ">=", 25)) == (0, 1)


def test_observed_or_disabled_rules_are_replayed_as_active(traffic):
    _, changes = run(traffic, rule(cond("env_from", "contains", "lavande"), observe=True, enabled=False), position=1)
    assert sum(changes.values()) == 2


def test_outgoing_mail_and_early_refusals_are_left_out(traffic):
    cfg = mailcfg.validate({**CFG, "rules_out": [{**rule(cond("spam", ">=", 50)), "id": "inbound_notspam_out"}]})
    traffic.write(line("delivered", "CCCCCC1").replace("inbound_notspam", "inbound_notspam_out"), line("spam", "CCCCCC2").replace(",SPAMBUNTU_RULE(", ",AUTRE("))
    traffic.sync()
    out, _ = run(traffic, rule(cond("score", ">=", -100)), cfg, position=1)
    assert out["skipped"] == 2 and out["examined"] == 4


def test_a_rule_deleted_since_is_handled(traffic):
    traffic.write(line("phish", "DDDDDD1", sender="promo@lavande.test").replace("inbound_phish", "regle_supprimee"))
    traffic.sync()
    _, changes = run(traffic, rule(cond("env_from", "contains", "lavande"), disposition="reject", folder=""), position=3)
    assert changes[("delivered", "rejected")] == 1 and ("quarantined", "rejected") in changes


def test_time_is_bounded_and_nothing_is_written(traffic):
    before = traffic.store.db.total_changes
    ticks = iter(range(0, 10000, 100))
    out = replay.replay(traffic.store, CFG, rule(cond("score", ">=", 0)), clock=lambda: next(ticks))
    assert out["partial"] and traffic.store.db.total_changes == before


def test_replay_is_fast_enough(traffic):
    traffic.write(*(line(("delivered", "phish", "spam")[i % 3], f"E{i:07d}", when=time.time() - i) for i in range(20000)))
    traffic.sync()
    start = time.monotonic()
    out, _ = run(traffic, rule(cond("env_from", "contains", "zzz"), cond("spf", "in", ["fail"])), position=1)
    assert out["examined"] == 20004 and time.monotonic() - start < 6


@pytest.mark.parametrize("bad", [b"", b"[]", b"{}", b'{"rule": {}, "autre": 1}', json.dumps({"rule": rule(cond("score", ">=", 1)), "position": True}).encode(),
                                 json.dumps({"rule": rule(cond("score", ">=", 1)), "original": "../x"}).encode()])
def test_requests_are_checked(bad):
    with pytest.raises(rules.RulesError):
        replay.request(bad)


# ------------------------------------------------------------------ console

def test_console(mailweb, traffic, monkeypatch):  # noqa: F811
    seen = []

    def tool(program, args, timeout=60, stdin=None):
        if args != ["replay"]:
            return {"ok": False, "error": "absent"}
        seen.append((program, args))
        r, original, position = replay.request(stdin.encode())
        return {"ok": True, **replay.replay(traffic.store, CFG, r, original, position)}

    mailweb.app.config["TOOL_RUNNER"] = tool
    form = {"original_id": "", "id": "ma_regle", "description": "<b>Essai</b>".replace("<", "").replace(">", ""), "enabled": "on", "match": "all", "cond_field_0": "env_from", "cond_op_0": "contains",
            "cond_value_0": "lavande", "cond_field_1": "subject", "cond_op_1": "contains", "cond_value_1": "promo", "disposition": "quarantine", "folder": "Essai", "position": "1"}
    html = mailweb.client.get("/regles/nouvelle").get_data(as_text=True)
    assert "Rejouer sur 30 jours" in html and "Rejouer" not in mailweb.client.get("/regles/nouvelle?sens=sortant").get_data(as_text=True)
    r = mailweb.client.post("/regles/rejouer", data={**form, "csrf_token": csrf(mailweb.client, "/")})
    html = r.get_data(as_text=True)
    assert r.status_code == 200 and "Ce que cette règle aurait changé" in html and "l&#39;objet" in html and 'value="lavande"' in html and seen == [("spambuntu-threats", ["replay"])]
    assert not list(mailweb.mail_dir.iterdir())                                    # rien n'est enregistré ni demandé
    r = mailweb.client.post("/regles/rejouer", data={**form, "cond_value_0": "", "csrf_token": csrf(mailweb.client, "/")})
    assert r.status_code == 422 and len(seen) == 1
    assert mailweb.client.post("/regles/rejouer", data={**form, "original_id": "inconnue", "csrf_token": csrf(mailweb.client, "/")}).status_code == 404


def test_command(traffic, monkeypatch, capsys):
    import io
    monkeypatch.setattr(cli, "Store", lambda: traffic.store)
    monkeypatch.setattr(traffic.store, "sync", lambda *a, **k: {"busy": False})
    monkeypatch.setattr(mailcfg, "load_config", lambda: CFG)
    monkeypatch.setattr("sys.stdin", type("S", (), {"buffer": io.BytesIO(json.dumps({"rule": rule(cond("score", ">=", 0))}).encode())}))
    assert cli.main(["replay"]) == 0 and json.loads(capsys.readouterr().out)["examined"] == 4
    monkeypatch.setattr("sys.stdin", type("S", (), {"buffer": io.BytesIO(b"x")}))
    assert cli.main(["replay"]) == 1 and "illisible" in capsys.readouterr().out
