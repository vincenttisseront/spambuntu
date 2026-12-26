"""Authentification : sections auth et dkim, moteur Lua, page de la console."""
import json
import os
import shutil
import subprocess
import time
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

import pytest

import spambuntu_config as config
import spambuntu_dkim as dkimkeys
import spambuntu_dnscheck as dnscheck
import spambuntu_mail as mail
from pages import authentification as page
from test_mail import GOOD
from test_webui import auth, web  # noqa: F401  (fixtures)

ROOT = Path(__file__).resolve().parents[1]
RULES = config.get("auth")
PUBLIC = "A" * 60


def rendered(section, raw=None, mail_raw=None, sections=None, postconf=None):
    cfg = config.get(section).validate(raw or {})
    ctx = config.Context(mail=mail.validate(mail_raw or GOOD), sections=sections or {}, postconf=postconf or {}, hostname="gw.exemple.fr")
    return config.get(section).render(cfg, ctx)


@pytest.fixture
def keydir(tmp_path, monkeypatch):
    monkeypatch.setattr(dkimkeys, "KEY_DIR", tmp_path / "dkim")
    (tmp_path / "dkim").mkdir()
    return tmp_path / "dkim"


def write_keys(keydir, *keys):
    base = {"type": "rsa", "bits": 2048, "public": PUBLIC, "state": "active", "created": 1, "activated": 1, "retired": None, "imported": False, "dns": None}
    (keydir / "keys.json").write_text(json.dumps({"keys": [{**base, **k} for k in keys]}))


# ------------------------------------------------------------------ section auth

def test_defaults_reproduce_rspamd_weights():
    """Une mise à jour ne change le sort d'aucun message : mêmes points que scores.d/policies_group.conf, aucune action ferme."""
    plan = rendered("auth")
    text = plan.files["/etc/rspamd/local.d/policies_group.conf"].text
    for symbol, weight in {"R_SPF_FAIL": "1", "R_SPF_SOFTFAIL": "0", "R_DKIM_REJECT": "1", "DMARC_POLICY_REJECT": "2", "DMARC_POLICY_QUARANTINE": "1.5",
                           "DMARC_POLICY_SOFTFAIL": "0.1", "ARC_REJECT": "1", "ARC_INVALID": "0.5", "DMARC_NA": "0"}.items():
        assert f'"{symbol}" {{ weight = {weight}; }}' in text
    lua = json.loads(plan.files["/etc/rspamd/local.d/spambuntu-auth.json"].text)
    assert lua["policies"] == [] and lua["own_spoof"]["action"] == "observe" and lua["domains"] == ["exemple.fr"]
    assert "/etc/rspamd/local.d/composites.conf" not in plan.files and "/etc/rspamd/override.d/dmarc.conf" not in plan.files
    assert plan.transport == {} and plan.master == {"spambuntu-dmarc/unix": None}


def test_actions_and_points_are_rendered():
    plan = rendered("auth", {"policies": {"spf_softfail": {"action": "score", "points": "2,5"}, "spf_fail": {"action": "reject", "points": 1},
                                          "dkim_invalid": {"action": "none", "points": 4}, "spf_temperror": {"action": "defer", "points": 0}}})
    text = plan.files["/etc/rspamd/local.d/policies_group.conf"].text
    assert '"R_SPF_SOFTFAIL" { weight = 2.5; }' in text and '"R_DKIM_REJECT" { weight = 0; }' in text and '"R_SPF_FAIL" { weight = 1; }' in text
    lua = json.loads(plan.files["/etc/rspamd/local.d/spambuntu-auth.json"].text)
    assert [(p["symbol"], p["action"]) for p in lua["policies"]] == [("R_SPF_FAIL", "reject"), ("R_SPF_DNSFAIL", "defer")]


def test_composites_follow_the_chosen_points():
    text = rendered("auth", {"policies": {"spf_none": {"action": "score", "points": 6}, "auth_missing": {"action": "none", "points": 0}},
                             "direct_spf_points": 0, "dmarc_pass_wins": False}).files["/etc/rspamd/local.d/composites.conf"].text
    assert 'AUTH_NA { score = 0; policy = "leave"; }' in text and "VIOLATED_DIRECT_SPF { score = 0; }" in text
    assert 'DMARC_POLICY_ALLOW_WITH_FAILURES { policy = "leave"; }' in text


@pytest.mark.parametrize("bad,message", [
    ({"policies": {"spf_fail": {"action": "defer", "points": 0}}}, "différer"),
    ({"policies": {"spf_fail": {"action": "drop", "points": 0}}}, "valeur inconnue"),
    ({"policies": {"spf_fail": {"action": "score", "points": 21}}}, "entre 0 et 20"),
    ({"policies": {"autre": {"action": "score", "points": 1}}}, "inconnu"),
    ({"policies": {"spf_fail": {"action": "score", "x": 1}}}, "mal formé"),
    ({"own_spoof": {"action": "defer", "points": 1}}, "valeur inconnue"),
    ({"exceptions": [{"domain": "partenaire.fr", "ignore": []}]}, "au moins un contrôle"),
    ({"exceptions": [{"domain": "partenaire.fr", "ignore": ["tout"]}]}, "valeur inconnue"),
    ({"exceptions": [{"domain": "exemple.fr", "ignore": ["spoof"]}]}, "adresses d'envoi"),
    ({"exceptions": [{"domain": "a.fr", "ignore": ["spf"], "networks": ["0.0.0.0/0"]}]}, "tout internet"),
    ({"exceptions": [{"domain": "a.fr\"; x", "ignore": ["spf"]}]}, "domaine invalide"),
    ({"exceptions": [{"domain": "a.fr", "ignore": ["spf"], "note": "a\nb"}]}, "une seule ligne"),
    ({"requirements": [{"domain": "b.fr"}, {"domain": "B.fr", "need": "dkim"}]}, "deux fois"),
    ({"arc_trusted": ["pas un domaine"]}, "domaine invalide"),
    ({"gateway_addresses": ["10.0.0.0/8"]}, "adresse IP"),
    ({"dns_resolver": "dns.exemple.fr"}, "adresse IP"),
    ({"report_in": True}, "adresse de réception"),
    ({"report_out": True, "report_out_from": "a@exemple.fr"}, "organisation"),
    ({"report_out_org": 'X"; y'}, "format invalide"),
    ({"defer_hours": 48}, "entre 1 et 24"),
])
def test_invalid_settings_are_refused(bad, message):
    with pytest.raises(config.ConfigError, match=message):
        RULES.validate(bad)


def test_report_reception_uses_a_dedicated_transport():
    plan = rendered("auth", {"report_in": True, "report_address": "DMARC@exemple.fr"})
    assert plan.transport == {"dmarc@exemple.fr": "spambuntu-dmarc:"}
    assert "user=spambuntu-dmarc argv=/usr/local/sbin/spambuntu-dmarc ingest" in plan.master["spambuntu-dmarc/unix"]
    # Le domaine de l'adresse n'est plus protégé : la réception s'arrête sans bloquer la configuration de la messagerie.
    plan = rendered("auth", {"report_in": True, "report_address": "dmarc@ancien.fr"})
    assert plan.transport == {} and plan.master["spambuntu-dmarc/unix"] is None


def test_report_sending_is_rendered_and_escaped():
    text = rendered("auth", {"report_out": True, "report_out_from": "r@exemple.fr", "report_out_org": "Exemple & Fils"}, postconf={"myhostname": "mx.exemple.fr"}
                    ).files["/etc/rspamd/override.d/dmarc.conf"].text
    assert 'org_name = "Exemple & Fils";' in text and 'domain = "exemple.fr";' in text and 'helo = "mx.exemple.fr";' in text and "enabled = true;" in text


def test_arc_sealing_needs_an_active_rsa_key(keydir):
    path = "/etc/rspamd/override.d/arc.conf"
    write_keys(keydir, {"domain": "exemple.fr", "selector": "ed", "type": "ed25519"})
    assert path not in rendered("auth", {"arc_seal": True}).files
    write_keys(keydir, {"domain": "exemple.fr", "selector": "ed", "type": "ed25519"}, {"domain": "exemple.fr", "selector": "gw"}, {"domain": "autre.fr", "selector": "x"})
    text = rendered("auth", {"arc_seal": True}).files[path].text
    assert '"exemple.fr" { selector = "gw";' in text and "autre.fr" not in text


# ------------------------------------------------------------------ section dkim

def test_signing_is_rendered_only_for_active_keys_of_declared_domains(keydir):
    path = "/etc/rspamd/override.d/dkim_signing.conf"
    assert rendered("dkim").files == {}
    write_keys(keydir, {"domain": "exemple.fr", "selector": "ed", "type": "ed25519"}, {"domain": "exemple.fr", "selector": "gw"},
               {"domain": "exemple.fr", "selector": "vieux", "state": "retired"}, {"domain": "autre.fr", "selector": "x"})
    text = rendered("dkim", mail_raw={**GOOD, "trusted_networks": ["10.1.0.0/16"]}).files[path].text
    assert text.index('selector = "gw"') < text.index('selector = "ed"') and "vieux" not in text and "autre.fr" not in text
    assert 'sign_networks = ["127.0.0.0/8", "::1", "10.1.0.0/16"];' in text and "sign_local = false;" in text
    assert "domain:match" in text and "domain:match" not in rendered("dkim", {"sign_subdomains": False}).files[path].text
    assert rendered("dkim", {"enabled": False}).files == {}


# ------------------------------------------------------------------ moteur Lua

def test_lua_authentication_library():
    lua = next((c for c in ("lua5.1", "luajit", "lua") if shutil.which(c)), None)
    command = [lua] if lua else ["rspamadm", "lua", "-s"]
    if not shutil.which(command[0]):
        pytest.skip("aucun interpréteur Lua")
    res = subprocess.run([*command, str(ROOT / "tests/lua/auth_lib_test.lua")], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
                         env={**os.environ, "AUTH_LIB": str(ROOT / "appliance/mail/rspamd/auth_lib.lua")})
    assert "TOUT EST BON" in res.stdout, res.stdout + res.stderr


# ------------------------------------------------------------------ console

@pytest.fixture
def authweb(auth, tmp_path, monkeypatch, keydir):  # noqa: F811
    state, console, conf = tmp_path / "mailstate", tmp_path / "console", tmp_path / "conf.d"
    for d in (state / "user", console, conf):
        d.mkdir(parents=True, exist_ok=True)
    (tmp_path / "mail.json").write_text(json.dumps({**GOOD, "trusted_networks": ["10.0.0.0/24"]}))
    calls = []
    answers = {}

    def tool(program, args, timeout=60):
        calls.append([program, *args])
        for name in ("dkim-upload", "dmarc-upload"):
            for path in console.glob(f"{name}-*"):
                calls[-1].append(path.read_bytes())
                assert path.stat().st_mode & 0o777 == 0o600
        return answers.get(args[0], {"ok": True, "keys": []} if args[0] == "list" else {"ok": False, "error": "absent"})
    auth.app.config.update(MAIL_CONF=str(tmp_path / "mail.json"), MAIL_STATE=str(state), CONSOLE_DIR=str(console), CONF_DIR=str(conf), TOOL_RUNNER=tool,
                           STATS_RUNNER=lambda args: {"ok": True, "records": [{}] * 3})
    return SimpleNamespace(client=auth.client, app=auth.app, token=auth.token, started=auth.started, console=console, state=state, calls=calls, answers=answers,
                           post=lambda path, **data: auth.client.post(path, data={"csrf_token": auth.token, **data}))


def policy_form(**over):
    form = {f"{r[0]}_action": r[3] for r in RULES.RESULTS} | {f"{r[0]}_points": str(r[4]) for r in RULES.RESULTS}
    return {**form, "own_spoof_action": "observe", "own_spoof_points": "3", "dmarc_reject_points": "2", "direct_spf_points": "3.5", "defer_hours": "4",
            "dmarc_reject_action": "reject", "dmarc_pass_wins": "on", "arc_trusted": "", **over}


def test_policies_are_submitted_and_the_dmarc_rule_only_when_it_changes(authweb):
    html = authweb.client.get("/authentification").get_data(as_text=True)
    assert "3 messages" in html and "inbound_dmarc" in html and 'name="spf_fail_action"' in html
    assert authweb.post("/authentification", **policy_form(spf_fail_action="quarantine", arc_trusted="google.com\n# note")).status_code == 302
    sent = json.loads((authweb.console / "auth-request.json").read_text())
    assert sent["policies"]["spf_fail"]["action"] == "quarantine" and sent["arc_trusted"] == ["google.com"]
    assert authweb.started == ["spambuntu-config-apply.service"] and not (authweb.state / "user/mail-request.json").exists()
    authweb.post("/authentification", **policy_form(dmarc_reject_action="quarantine"))
    rule = next(r for r in json.loads((authweb.state / "user/mail-request.json").read_text())["rules"] if r["id"] == "inbound_dmarc")
    assert rule["disposition"] == "quarantine" and rule["folder"] == "Usurpation de domaine" and rule["enabled"]
    authweb.post("/authentification", **policy_form(dmarc_reject_action="none"))
    rules = json.loads((authweb.state / "user/mail-request.json").read_text())["rules"]
    assert not next(r for r in rules if r["id"] == "inbound_dmarc")["enabled"]


def test_a_refused_form_keeps_what_was_typed(authweb):
    r = authweb.post("/authentification", **policy_form(spf_none_action="score", spf_none_points="99"))
    html = r.get_data(as_text=True)
    assert r.status_code == 422 and "entre 0 et 20" in html and 'value="99"' in html and authweb.started == []


def test_exceptions_are_added_edited_and_deleted(authweb):
    def entries():
        return json.loads((authweb.console / "auth-request.json").read_text())["exceptions"]
    url = "/authentification/exceptions/exception"
    assert authweb.post(url, domain="Partenaire.fr", ignore=["spf", "dmarc"], networks="203.0.113.0/24").status_code == 302
    assert authweb.post(url, domain="autre.fr", ignore=["dkim"]).status_code == 302          # la première demande, encore en attente, n'est pas perdue
    assert [e["domain"] for e in entries()] == ["partenaire.fr", "autre.fr"] and entries()[0]["ignore"] == ["spf", "dmarc"]
    assert "N'importe quelle adresse" in authweb.client.get("/authentification/exceptions?exception=1").get_data(as_text=True).replace("&#39;", "'")
    assert authweb.post(url, domain="autre.fr", ignore=["dkim"], index="1", original="autre.fr", note="vu").status_code == 302
    assert entries()[1]["note"] == "vu" and len(entries()) == 2
    assert authweb.post(url, domain="x.fr", ignore=["dkim"], index="0", original="autre.fr").status_code == 422      # la liste a changé
    assert authweb.post(url, domain="exemple.fr", ignore=["spoof"]).status_code == 422
    authweb.post(url + "/supprimer", index="0", domain="autre.fr")
    assert len(entries()) == 2
    authweb.post(url + "/supprimer", index="0", domain="partenaire.fr")
    assert [e["domain"] for e in entries()] == ["autre.fr"]
    assert authweb.post("/authentification/exceptions/exigence", domain="banque.fr", need="dkim", action="reject").status_code == 302
    assert authweb.post("/authentification/exceptions/autre", domain="a.fr").status_code == 404


def test_a_request_being_applied_is_the_starting_point_of_the_next_change(authweb):
    (authweb.console / "auth-applying.json").write_text(json.dumps({"exceptions": [{"domain": "premier.fr", "ignore": ["spf"]}]}))
    authweb.post("/authentification/exceptions/exception", domain="second.fr", ignore=["spf"])
    assert [e["domain"] for e in json.loads((authweb.console / "auth-request.json").read_text())["exceptions"]] == ["premier.fr", "second.fr"]
    (authweb.console / "auth-request.json").unlink()
    os.utime(authweb.console / "auth-applying.json", (1, 1))                                  # reste d'un arrêt brutal
    assert "premier.fr" not in authweb.client.get("/authentification/exceptions").get_data(as_text=True)


def test_the_request_stays_visible_while_it_is_applied(tmp_path, monkeypatch):
    request, applying = tmp_path / "auth-request.json", tmp_path / "auth-applying.json"
    seen = []

    def apply(name, raw, *args, **kwargs):
        seen.append((request.exists(), json.loads(applying.read_text())))
        if len(seen) == 1:
            request.write_text('{"defer_hours": 6}')                                         # déposée pendant l'application : traitée ensuite
        else:
            raise config.ConfigError("refus")
    monkeypatch.setattr(config, "apply_section", apply)
    request.write_text('{"defer_hours": 5}')
    assert config.process_requests(tmp_path, lambda: None) == 1
    assert seen == [(False, {"defer_hours": 5}), (False, {"defer_hours": 6})] and not request.exists() and not applying.exists()


KEY = {"domain": "exemple.fr", "selector": "gw1", "type": "rsa", "bits": 2048, "public": "B" * 392, "state": "pending", "created": 1766600000, "activated": None,
       "retired": None, "imported": False, "dns": None, "declared": True, "record": "v=DKIM1; k=rsa; p=" + "B" * 392, "name": "gw1._domainkey.exemple.fr",
       "until": None, "missing_file": False}


def test_dkim_page_shows_records_and_never_a_private_key(authweb):
    authweb.answers["list"] = {"ok": True, "keys": [KEY, {**KEY, "selector": "gw0", "state": "active", "activated": 1700000000,
                                                          "dns": {"state": "missing", "detail": "rien n'est publié", "at": 1766600000}}]}
    html = authweb.client.get("/authentification/dkim").get_data(as_text=True)
    assert KEY["record"] in html and "Votre hébergeur DNS" in html and "Clé non publiée" in html and "rotation est conseillée" in html and "PRIVATE" not in html.split("textarea")[0]


def test_dkim_actions_validate_before_calling_the_root_program(authweb):
    for path, data in (("creer", {"domain": "ailleurs.fr", "type": "rsa2048"}), ("creer", {"domain": "exemple.fr", "type": "dsa"}),
                       ("creer", {"domain": "exemple.fr", "type": "rsa2048", "selector": "--force"}), ("activer", {"domain": "exemple.fr", "selector": "a b"}),
                       ("importer", {"domain": "exemple.fr", "selector": "x"})):
        assert authweb.post(f"/authentification/dkim/{path}", **data).status_code == 302
    assert authweb.calls == []
    authweb.answers.update(generate={"ok": True, "key": KEY}, activate={"ok": True, "key": KEY})
    authweb.post("/authentification/dkim/creer", domain="exemple.fr", type="ed25519")
    assert authweb.calls[-1][:5] == ["spambuntu-dkim", "generate", "--domain", "exemple.fr", "--selector"] and authweb.calls[-1][5].endswith("ed")
    authweb.post("/authentification/dkim/activer", domain="exemple.fr", selector="gw1")
    assert authweb.calls[-1] == ["spambuntu-dkim", "activate", "--domain", "exemple.fr", "--selector", "gw1"]
    authweb.post("/authentification/dkim/supprimer", domain="exemple.fr", selector="gw1", force="on")
    assert authweb.calls[-1][-1] == "--force"


def test_an_imported_key_does_not_stay_on_disk(authweb):
    authweb.client.post("/authentification/dkim/importer", data={"csrf_token": authweb.token, "domain": "exemple.fr", "selector": "vieux",
                                                                 "key_file": (BytesIO(b"-----BEGIN PRIVATE KEY-----"), "k.pem")})
    assert authweb.calls[-1][-1] == b"-----BEGIN PRIVATE KEY-----" and list(authweb.console.glob("dkim-upload-*")) == []


def test_dns_page_runs_and_caches_the_check(authweb):
    seen = {}

    def checker(names, ctx):
        seen.update(ctx, names=names)
        return dnscheck.run(names, ctx, dnscheck.Resolver(lookup=lambda name, rtype: []))
    authweb.app.config["DNS_CHECKER"] = checker
    assert "Lancer le contrôle" in authweb.client.get("/authentification/dns").get_data(as_text=True)
    assert authweb.post("/authentification/dns/controler").status_code == 302
    assert seen["names"] == ["exemple.fr"] and seen["emits"] is True
    html = authweb.client.get("/authentification/dns").get_data(as_text=True)
    assert "Aucun enregistrement SPF" in html and "v=DMARC1; p=none; rua=mailto:dmarc@exemple.fr" in html and "Relancer" in html
    assert authweb.post("/authentification/dns", gateway_addresses="203.0.113.1", dns_resolver="nom").status_code == 422


def test_reports_page_and_uploads(authweb):
    html = authweb.client.get("/authentification/rapports").get_data(as_text=True)
    assert "absent" in html                                                                   # programme indisponible : la page reste utilisable
    assert authweb.post("/authentification/rapports", report_in="on", report_address="a@ailleurs.fr", report_retention_days="100").status_code == 422
    assert authweb.post("/authentification/rapports", report_in="on", report_address="dmarc@exemple.fr", report_retention_days="100").status_code == 302
    authweb.answers["import"] = {"ok": True, "stored": [{"id": 1}], "refused": []}
    authweb.client.post("/authentification/rapports/deposer", data={"csrf_token": authweb.token, "reports": [(BytesIO(b"<feedback/>"), "../../r.xml")]})
    assert authweb.calls[-1][:3] == ["spambuntu-dmarc", "import", "--upload"] and authweb.calls[-1][-1] == b"<feedback/>"
    assert list(authweb.console.glob("dmarc-upload-*")) == []
    assert authweb.post("/authentification/rapports/classer", source="a b; rm", status="spoof").status_code == 400
    assert authweb.post("/authentification/rapports/classer", source="-x", status="spoof").status_code == 400
    authweb.answers["classify"] = {"ok": True}
    authweb.post("/authentification/rapports/classer", source="198.51.100.0/24", status="spoof")
    assert authweb.calls[-1] == ["spambuntu-dmarc", "classify", "--source", "198.51.100.0/24", "--as", "spoof"]


def test_chart_groups_long_periods_by_week():
    days = [{"day": time.strftime("%Y-%m-%d", time.gmtime(1766600000 + i * 86400)), "passed": i, "failed": 1} for i in range(365)]
    chart = page.report_chart(days)
    assert chart["weekly"] and len({b["x"] for b in chart["bars"]}) == 53 and all(0 <= b["y"] and b["y"] + b["h"] <= 140.01 for b in chart["bars"])
    assert page.report_chart([{"day": "2026-12-25", "passed": 0, "failed": 0}])["bars"] == []


def test_selector_suggestion_and_zone_line():
    now = 1798200000
    first = page.suggest_selector("a.fr", "rsa2048", [], now)
    assert first == "sb202612" and page.suggest_selector("a.fr", "rsa2048", [{"domain": "a.fr", "selector": first}], now) == "sb202612-2"
    line = page.zone_line("s._domainkey.a.fr", "x" * 600)
    assert line.count('"') == 6 and max(len(p) for p in line.split('"')[1::2]) <= 255


def test_guide_page(authweb, tmp_path):
    import time

    import spambuntu_dmarc as dmarc
    import spambuntu_dmarcguide as guide
    import spambuntu_dnscheck as dnscheck
    from test_dmarc import row, xml
    assert "absent" in authweb.client.get("/authentification/assistant").get_data(as_text=True)          # programme indisponible
    now, day = time.time(), 86400
    published = ["v=DMARC1; p=none; rua=mailto:dmarc@exemple.fr"]
    resolver = lambda: dnscheck.Resolver(lookup=lambda name, kind: list(published) if name == "_dmarc.exemple.fr" else [])          # noqa: E731
    with dmarc.database(tmp_path / "g.db") as db:
        def fill(rows, policy="none"):
            db.execute("DELETE FROM reports")
            for i in range(1, 30):
                data = xml(rows, rid=f"{policy}{i}", begin=int(now // day - i) * day).replace(b"<p>none</p>", f"<p>{policy}</p>".encode())
                dmarc.add_files(db, [data], "mail", ["exemple.fr"], 1, now, "google.com")

        def page():
            authweb.answers["guide"] = {"ok": True, "domains": guide.run(db, {"domains": ["exemple.fr"], "receive": True, "address": "dmarc@exemple.fr"}, now, resolver())}
            r = authweb.client.get("/authentification/assistant?domaine=exemple.fr")
            assert r.status_code == 200 and "style=" not in r.get_data(as_text=True).split("<main")[-1].replace("stylesheet", "")
            return r.get_data(as_text=True)
        fill([row(count=50), row(ip="198.51.100.5", count=9, dkim="fail", spf="fail")])
        html = page()
        assert "Est-ce vous" in html and "198.51.100.0/24" in html and "Ne le publiez pas encore" in html and "À publier maintenant" not in html
        fill([row(count=50)])
        html = page()
        assert "À publier maintenant" in html and "v=DMARC1; p=quarantine; rua=mailto:dmarc@exemple.fr" in html
        published[0] = "v=DMARC1; p=quarantine; rua=mailto:dmarc@exemple.fr"
        fill([row(count=50)], "quarantine")
        assert "listes de diffusion" in page()
        published[0] = "v=DMARC1; p=reject; rua=mailto:dmarc@exemple.fr"
        assert "Votre domaine est protégé" in page()
        dmarc.classify(db, "198.51.100.0/24", "legit", now)
        fill([row(count=50), row(ip="198.51.100.5", count=9, dkim="fail", spf="fail")], "reject")
        html = page()
        assert "Un service légitime échoue" in html and "Services à mettre en règle" in html and "Votre domaine est protégé" not in html
    authweb.answers["classify"] = {"ok": True}
    r = authweb.post("/authentification/rapports/classer", source="198.51.100.0/24", status="spoof", retour="assistant", domaine="exemple.fr")
    assert r.headers["Location"].endswith("/authentification/assistant?domaine=exemple.fr")
