"""Pages « Tableau de bord », « Menaces », « Signalements » et « Analyse IA », servies par les vrais programmes sur une base d'essai."""
import contextlib
import io
import json
import re
import time

import pytest

import charts
import spambuntu_ai as ai
import spambuntu_reports as reports
import spambuntu_senders as senders
from test_mail import mailweb  # noqa: F401  (fixture)
from test_reports import box, forward  # noqa: F401  (fixture)
from test_threats import Env, campaign, line
from test_webui import auth, csrf, web  # noqa: F401  (fixtures)

import spambuntu_threats as cli

EVIL = "<script>alert(1)</script>"


@pytest.fixture
def site(mailweb, tmp_path, box, monkeypatch):  # noqa: F811
    env = Env(tmp_path)
    monkeypatch.setattr(cli, "Store", lambda: env.store)
    real = env.store.sync
    monkeypatch.setattr(env.store, "sync", lambda *paths, **kw: real(*paths) if paths else {"busy": False})      # le programme ne lit pas le vrai journal
    monkeypatch.setattr(cli, "held_ids", lambda run=None: frozenset(["CAMP000", "CAMP001"]))
    monkeypatch.setattr(cli, "pings", lambda ports=None: {"rspamd": True, "ai": False, "sandbox": True})
    monkeypatch.setattr(reports, "Reports", lambda: box)
    monkeypatch.setattr(box, "_send", lambda msg: 1)
    monkeypatch.setattr(reports.quarantine, "_feed_rspamd", lambda *a: True)
    (tmp_path / "aistate").mkdir()
    (tmp_path / "aiconf").mkdir()
    (tmp_path / "console").mkdir(exist_ok=True)
    conf = tmp_path / "ai.json"
    conf.write_text(json.dumps({"mode": "shadow", "endpoint": "https://ollama.test", "model_fast": "petit"}))
    mailweb.app.config.update(
        AI_CONF=str(conf),
        AI_TOKEN=str(tmp_path / "ai.token"),
        AI_STATE=str(tmp_path / "aiconf"),
        CONSOLE_DIR=str(tmp_path / "console"),
        CONF_DIR=str(tmp_path / "conf.d"),
    )
    mailweb.calls, mailweb.recalls = [], {"ok": True, "paired": False, "recalls": []}
    canned = {
        "models": {"ok": True, "models": [{"name": "petit", "size": 2 * 10**9, "parameters": "3B"}, {"name": "gros", "size": 9 * 10**9, "parameters": "14B"}]},
        "example": {"ok": True, **ai.example(ai.validate({}), {"domains": ["exemple.fr"], "vip": []})},
        "corrections": {"ok": True, "corrections": [{"id": "ab12", "t": 5, "category": "spam", "note": EVIL, "text": EVIL}]},
        "evaluation": {
            "ok": True,
            "running": {"model": "petit", "done": 3, "total": 72},
            "count": 36,
            "runs": [
                {
                    "at": 5,
                    "seconds": 60,
                    "results": [
                        {
                            "model": "petit",
                            "total": 1,
                            "invalid": 0,
                            "dangers": 1,
                            "detected": 1,
                            "safe": 0,
                            "false_alarms": 0,
                            "family": 1,
                            "exact": 0,
                            "latency_ms": 900,
                            "aborted": False,
                            "rows": [
                                {"id": "x", "lang": "fr", "expected": "bec", "subject": EVIL, "got": "ceo_fraud", "confidence": 0.9},
                                {"id": "y", "lang": "en", "expected": "spam", "subject": "s", "got": "", "error": "Réponse non JSON"},
                            ],
                        }
                    ],
                }
            ],
        },
        "senders": {"ok": True, "since": 5, "senders": 3, "domains": 2, "relations": 4, "ibans": 1, "bytes": 9000},
        "check": {"ok": False, "error": "Appel impossible"},
        "forget": {"ok": True},
    }

    def runner(program, args, timeout=60, stdin=None):
        mailweb.calls.append((program, args) if stdin is None else (program, args, json.loads(stdin)))
        if program == "spambuntu-recall":
            return mailweb.recalls if args == ["list"] else {"ok": True, "message": "Fait"}
        if program == "spambuntu-ai":
            return canned[args[0]]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            (cli if program == "spambuntu-threats" else reports).main(args)
        return json.loads(out.getvalue())
    mailweb.app.config["TOOL_RUNNER"] = runner
    mailweb.data, mailweb.box, mailweb.console = env, box, tmp_path / "console"
    return mailweb


def fill(site):
    site.data.write(line("delivered", "OKAAAA1", sender=f"{EVIL}@x.test"), line("malware", "VIRUS01", sender=f"a{EVIL}@x.test"))
    campaign(site.data)


def get(site, path, status=200):
    r = site.client.get(path)
    assert r.status_code == status, (path, r.status_code)
    html = r.get_data(as_text=True)
    assert EVIL not in html and "style=" not in html and not re.search(r"\son\w+=", html), path
    return html


def post(site, path, **data):
    return site.client.post(path, data={**data, "csrf_token": csrf(site.client, "/")}, follow_redirects=True)


# ------------------------------------------------------------------ tableau de bord

def test_first_day_dashboard_guides_the_administrator(site):
    html = get(site, "/")
    assert "attend ses premiers messages" in html and "Rien n'attend votre décision" in html and "<svg class=\"viz-main\"" not in html


def test_dashboard_shows_what_to_do_and_engine_states(site):
    fill(site)
    html = get(site, "/?periode=7j")
    assert "messages dangereux retenus à examiner" in html and "campagne de 5 messages" in html and "viz-main" in html
    assert "Le service local ne répond pas" in html                                       # IA en observation, service arrêté
    assert ("spambuntu-threats", ["dashboard", "--hours", "168"]) in site.calls


def test_dashboard_survives_a_broken_tool(site):
    site.app.config["TOOL_RUNNER"] = lambda *a, **k: {"ok": False, "error": "base abîmée"}
    for path in ("/", "/menaces", "/menaces/campagnes", "/menaces/alertes", "/menaces/retraits", "/signalements", "/ia/qualite", "/ia/evaluation", "/ia/expediteurs", "/ia/confidentialite"):
        get(site, path)
    assert "base abîmée" in get(site, "/")


# ------------------------------------------------------------------ menaces

def test_threat_pages(site):
    fill(site)
    html = get(site, "/menaces?periode=30j")
    assert "Personnes les plus visées" in html and "marie@exemple.fr" in html and "Hameçonnage" in html
    cid = re.search(r"/menaces/campagnes/(\d+)", get(site, "/menaces/campagnes")).group(1)
    html = get(site, f"/menaces/campagnes/{cid}")
    assert "piege.test" in html and "2 messages de cette campagne sont en quarantaine" in html
    for kind, mime in (("csv", "text/csv"), ("json", "application/json"), ("stix", "application/stix+json")):
        r = site.client.get(f"/menaces/campagnes/{cid}/indicateurs.{kind}")
        assert r.headers["Content-Type"].startswith(mime) and "attachment" in r.headers["Content-Disposition"]
    assert site.client.get(f"/menaces/campagnes/{cid}/indicateurs.exe").status_code == 404
    html = get(site, "/menaces/message?ident=CAMP000")
    assert "Pourquoi cette décision" in html and "Analyser avec l&#39;IA" in html or "Analyser avec l'IA" in html
    assert "Le contenu de ce message n'est plus sur la passerelle" in get(site, "/menaces/message?ident=VIRUS01")
    get(site, "/menaces/message?ident=INCONNU1", 404)
    for bad in ("", "a;b", "x" * 300):
        assert site.client.get("/menaces/message", query_string={"ident": bad}).status_code == 404


def test_block_and_delete_a_campaign(site):
    fill(site)
    cid = re.search(r"/menaces/campagnes/(\d+)", get(site, "/menaces/campagnes")).group(1)
    r = post(site, f"/menaces/campagnes/{cid}/bloquer", indicator=["domain:piege.test", "domain:autre.test", "file:x"])
    assert "1 élément(s) ajouté(s)" in r.get_data(as_text=True)                        # seuls les indicateurs de CETTE campagne
    assert json.loads((site.mail_dir / "mail-request.json").read_text())["lists"]["block"] == ["piege.test"]
    deleted = []
    site.app.config["QUARANTINE_RUNNER"] = lambda args: deleted.append(args) or {"ok": True}
    post(site, f"/menaces/campagnes/{cid}/supprimer")
    assert deleted == []                                                                 # confirmation obligatoire
    assert "2 message(s) supprimé(s)" in post(site, f"/menaces/campagnes/{cid}/supprimer", confirm="on").get_data(as_text=True)
    assert sorted(a[1] for a in deleted) == ["CAMP000", "CAMP001"] and all(a[0] == "delete" for a in deleted)


def test_own_domain_is_never_blocked(site):
    from pages.menaces import block_entries
    with site.app.test_request_context():
        kit = site.app.extensions["spambuntu"]
        own = kit.mail_config()["domains"][0]["name"] if kit.mail_config()["domains"] else None
        if own:
            assert block_entries(kit, [f"pdg@{own}"])[1] and block_entries(kit, [own])[0] == 0
        assert block_entries(kit, ["pas une adresse"])[1]


def test_settings_keep_what_was_typed(site):
    r = site.client.post(
        "/menaces/reglages",
        data={
            "messages_days": "5",
            "aggregates_days": "400",
            "campaign_window_days": "14",
            "campaign_min": "3",
            "campaign_similarity": "60",
            "csrf_token": csrf(site.client, "/"),
        },
    )
    assert r.status_code == 422 and 'value="5"' in r.get_data(as_text=True)
    post(site, "/menaces/reglages", messages_days="60", aggregates_days="400", campaign_window_days="14", campaign_min="3", campaign_similarity="60")
    assert json.loads((site.console / "threats-request.json").read_text())["keep_subjects"] is False


# ------------------------------------------------------------------ signalements

def test_reports_queue_and_decision(site):
    ident = site.box.intake({"sender": "marie@exemple.fr"}, forward(attach=forward().replace(b"TR: suspect", EVIL.encode())))["id"]
    site.box.analyze(
        ident,
        lambda *a: {
            "model": "m",
            "verdict": {"category": "phishing", "category_name": "Hameçonnage", "confidence": 0.9, "risky": True, "summary": EVIL, "evidence": [EVIL], "cited": [False]},
        },
        lambda raw: ([], None),
    )
    assert "Dangereux" in get(site, "/signalements")
    get(site, f"/signalements/{ident}")
    assert site.client.post(f"/signalements/{ident}/decider", data={"decision": "peut-etre", "csrf_token": csrf(site.client, "/")}).status_code == 400
    html = post(site, f"/signalements/{ident}/decider", decision="phishing", reply="on").get_data(as_text=True)
    assert "hameçonnage confirmé" in html and "1 réponse(s) envoyée(s)" in html
    assert "Hameçonnage confirmé" in get(site, "/signalements?etat=traites")
    assert site.client.get("/signalements/999").status_code == 302


def test_reports_address_must_be_local(site):
    form = {
        "addresses": "abuse@ailleurs.test",
        "max_per_sender_hour": "20",
        "max_per_hour": "300",
        "keep_days": "30",
        "reply_from": "",
        "reply_phishing": "a",
        "reply_spam": "b",
        "reply_legitimate": "c",
    }
    r = site.client.post("/signalements/reglages", data={**form, "csrf_token": csrf(site.client, "/")})
    assert r.status_code == 422 and "aucun de vos domaines" in r.get_data(as_text=True)


# ------------------------------------------------------------------ analyse IA

def test_ai_pages(site):
    fill(site)
    assert "Choisir parmi les modèles du serveur" in get(site, "/ia")
    html = get(site, "/ia?modeles=1")
    assert "gros · 14B · 9.0 Go" in html and "<select id=\"f-model_deep\"" in html
    get(site, "/ia/qualite?jours=abc")
    html = get(site, "/ia/evaluation")
    assert "3 messages sur 72" in html and "data-refresh" in html and "Fraude au président" in html
    assert all(f"SPAMBUNTU_SENDER_{c}" in get(site, "/ia/expediteurs") for c in senders.CODES)
    assert "FR76 3000" in get(site, "/ia/confidentialite")
    assert "Échec du test" in post(site, "/ia/tester").get_data(as_text=True)


def test_ai_form_covers_every_setting_and_tabs_do_not_erase_each_other(site, tmp_path):
    html = get(site, "/ia")
    in_other_tab = {"sender_mode", "sender_retention_days", "sender_warmup_days", "max_chars", "exclude_groups", "iban_action", "thread_action", "iban_trust_days"}
    for key in set(ai.DEFAULTS) - in_other_tab - {"triggers"}:
        assert f'name="{key}"' in html, key
    assert all(f'name="trigger_{t}"' in html for t in ai.TRIGGERS)
    request = tmp_path / "aiconf" / "ai-request.json"
    post(site, "/ia/expediteurs", sender_mode="active", sender_retention_days="200", sender_warmup_days="3")
    first = json.loads(request.read_text())
    assert first["sender_mode"] == "active" and first["endpoint"] == "https://ollama.test"
    form = {
        "mode": "active",
        "endpoint": "https://autre.test",
        "model_fast": "petit",
        "model_deep": "",
        "ambiguous_min": "2",
        "ambiguous_max": "11",
        "max_add": "5",
        "min_confidence": "70",
        "timeout_s": "20",
        "max_calls_per_hour": "100",
        "trigger_vip": "on",
        "exclude_words": "paie\nsanté",
    }
    post(site, "/ia", **form)
    second = json.loads(request.read_text())
    assert second["sender_mode"] == "active" and second["sender_warmup_days"] == 3 and second["min_confidence"] == 0.7 and second["triggers"]["vip"] and not second["triggers"]["payment"]
    r = site.client.post("/ia", data={**form, "endpoint": "http://clair.test", "csrf_token": csrf(site.client, "/")})
    assert r.status_code == 422 and "http://clair.test" in r.get_data(as_text=True)      # la saisie n'est pas perdue


def test_fraud_page(site, tmp_path):
    alert = {"ref": "0123456789abcdef", "t": 5, "last": 5, "n": 2, "code": "NEW_IBAN", "country": "DE", "sender": EVIL + "@x.test", "qid": "4ABC", "state": "", "decided": 0}
    real, calls = site.app.config["TOOL_RUNNER"], []

    def run(program, args, timeout=60, stdin=None):
        if args[0] not in ("iban-alerts", "iban-decide"):
            return real(program, args, timeout, **({"stdin": stdin} if stdin is not None else {}))
        calls.append((args, stdin))
        return {"ok": True, "alerts": [alert, {**alert, "ref": "f" * 16, "state": "refused"}]}

    site.app.config["TOOL_RUNNER"] = run
    html = get(site, "/ia/fraude")
    assert "Nouveau RIB" in html and EVIL not in html and "Annuler cette décision" in html
    post(site, "/ia/fraude", iban_action="banner", thread_action="quarantine", iban_trust_days="0")
    asked = json.loads((tmp_path / "aiconf" / "ai-request.json").read_text())
    assert (asked["iban_action"], asked["thread_action"], asked["iban_trust_days"], asked["endpoint"]) == ("banner", "quarantine", 0, "https://ollama.test")
    assert "Les bannières sont désactivées" in get(site, "/ia/fraude")
    post(site, "/ia/expediteurs", sender_mode="active", sender_retention_days="200", sender_warmup_days="3")
    assert json.loads((tmp_path / "aiconf" / "ai-request.json").read_text())["thread_action"] == "quarantine"
    calls.clear()
    post(site, "/ia/fraude/iban", ref="0123456789abcdef", verdict="partner", iban="DE89 3704 0044 0532 0130 00")
    assert calls[:1] == [(["iban-decide", "--ref", "0123456789abcdef", "--as", "partner"], "DE89 3704 0044 0532 0130 00")]      # jamais dans les arguments
    calls.clear()
    for bad in ({"ref": "--clear", "verdict": "partner"}, {"ref": "0123456789abcdef", "verdict": "payer"}, {}):
        post(site, "/ia/fraude/iban", **bad)
    assert not [c for c in calls if c[0][0] == "iban-decide"]


def test_evaluation_request(site, tmp_path):
    post(site, "/ia/evaluation", model_a="a b")
    assert not (tmp_path / "aiconf" / "eval-request.json").exists()
    post(site, "/ia/evaluation", model_a="petit", model_b="petit")
    assert json.loads((tmp_path / "aiconf" / "eval-request.json").read_text()) == {"models": ["petit"]} and site.started[-1] == "spambuntu-ai-evaluate.service"


def test_actions_require_a_session(web):  # noqa: F811
    for path in ("/menaces", "/menaces/alertes", "/menaces/message?ident=AAAAAA1", "/signalements", "/ia/qualite", "/journal/export.csv"):
        assert web.client.get(path).status_code == 302
    for path in ("/menaces/campagnes/1/bloquer", "/menaces/message/analyser", "/signalements/1/decider", "/ia/evaluation", "/ia/expediteurs"):
        assert web.client.post(path).status_code == 403


# ------------------------------------------------------------------ graphiques

def test_chart_geometry():
    now = time.time()
    c = charts.columns([{"start": now + i * 3600, "a": i, "b": 1} for i in range(24)], [("a", "A", "c-1"), ("b", "B", "c-2")], 3600)
    assert c["ticks"][0]["label"] == "40" and all(0 <= s["y"] and s["y"] + s["h"] <= c["height"] for col in c["cols"] for s in col["segs"])
    assert charts.columns([], [("a", "A", "c-1")], 3600)["empty"] and charts.columns([{"start": now}], [("a", "A", "c-1")], 86400)["empty"]
    assert [charts.ceiling(n) for n in (0, 1, 3, 9, 17, 101, 1700)] == [2, 2, 4, 10, 20, 120, 2000]
    assert charts.trend(10, 0) is None and charts.trend(10, 20)["text"] == "−50 %" and charts.trend(20, 10, False) is None
    assert charts.number(1234567) == "1\u202f234\u202f567" and charts.ago(0) == "jamais"


# ------------------------------------------------------------------ retraits après livraison

def test_withdrawals(site):
    fill(site)
    message = "/menaces/message?ident=OKAAAA1"
    assert "Retrait des boîtes" not in get(site, message) and "nœud Boîtes appairé" in get(site, "/menaces/retraits")       # aucun nœud : rien à proposer
    row = {"id": "1" * 16, "node_name": "boites", "state": "done", "label": "Terminé", "created": 5, "actor": "admin", "reason": EVIL, "answered_at": 6, "found": 2, "moved": 2, "read": 1,
           "note": "", "qid": "AUTRE001", "mid": "x@y", "sender": EVIL, "auto": False, "ts": 5, "recipients": ["jean@exemple.fr"], "count": 3}
    site.recalls = {"ok": True, "paired": True, "recalls": [row]}
    html = get(site, "/menaces/retraits")
    assert "2 exemplaire(s) retiré(s), dont 1 déjà lu(s)" in html and "et 2 autre(s)" in html
    html = get(site, message)
    form = dict(re.findall(r'<input type="hidden" name="(qid|ts|mid)" value="([^"]*)"', html.split("Retrait des boîtes")[1]))
    assert form["qid"] == "OKAAAA1"
    site.calls.clear()
    post(site, "/menaces/retraits", **form, sender="x@y")
    assert not [c for c in site.calls if len(c) == 3]                             # confirmation exigée
    post(site, "/menaces/retraits", **form, sender="x@y", confirm="on")
    program, args, sent = next(c for c in site.calls if len(c) == 3)
    assert (program, args) == ("spambuntu-recall", ["request"]) and sent["qid"] == "OKAAAA1" and sent["ts"] == int(form["ts"]) and sent["actor"] == "admin"
    post(site, "/menaces/retraits", qid="x", ts="²", sender="", mid="", confirm="on")
    assert [c for c in site.calls if c[1] == ["request"]][-1][2]["ts"] == 0
    post(site, f"/menaces/retraits/{'1' * 16}/remettre", confirm="on")
    assert [c for c in site.calls if c[1] == ["restore"]][0][2]["id"] == "1" * 16
    post(site, "/menaces/retraits/reglages", auto="on")
    assert json.loads((site.console / "recall-request.json").read_text()) == {"auto": True}
    row.update(qid="OKAAAA1", mid=form["mid"])
    html = get(site, message)
    assert "Terminé" in html and 'action="/menaces/retraits"' not in html         # déjà demandé
    row["state"] = "restored"
    assert 'action="/menaces/retraits"' in get(site, message)
    site.recalls = {"ok": False, "error": "panne"}
    get(site, message)
    assert "panne" in get(site, "/menaces/retraits")
