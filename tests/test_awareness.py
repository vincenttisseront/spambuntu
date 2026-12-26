"""Exercices d'hameçonnage : garde-fous rejoués à chaque message, modèles, anonymat, droit dédié, page de sensibilisation."""
import contextlib
import email
import email.policy
import json
import re
import sqlite3
import time

import pytest

import spambuntu_awareness as aw  # ajoute les répertoires de la release
import portal_app
import spambuntu_accounts as acc
import spambuntu_mail as mailcfg
import spambuntu_reports as reports
import spambuntu_tokens as tokens
import spambuntu_weblog as weblog
from conftest import ROOT
from test_admin import account
from test_mail import GOOD
from test_webui import auth, csrf, web  # noqa: F401

KEY = bytes(range(32))
BASE = "https://portail.exemple.fr:8445"
PEOPLE = [f"u{i}@exemple.fr" for i in range(8)]
ASKED = {"name": "Printemps", "model": "partage", "domain": "exemple.fr", "scope": "list", "addresses": PEOPLE, "spread": "0", "days": "7", "informed": True, "names": False}


class Audit(list):
    def append(self, event, actor="", ip="", detail=None):
        list.append(self, (event, actor, detail))


@pytest.fixture
def lab(tmp_path, monkeypatch):
    (tmp_path / "portal.key").write_text(KEY.hex())
    (tmp_path / "portal.json").write_text(json.dumps({"enabled": True, "public_url": BASE}))
    conf = tmp_path / "mail.json"
    conf.write_text(json.dumps({**GOOD, "hostname": "mx.exemple.fr"}))
    monkeypatch.setattr(aw, "DIRECTORY", tmp_path / "awareness")
    monkeypatch.setattr(aw.mailcfg, "CONF_PATH", conf)
    monkeypatch.setattr(aw.portal_base, "__defaults__", (tmp_path,))
    monkeypatch.setattr(tokens.load_key, "__defaults__", (tmp_path / "portal.key",))
    monkeypatch.setattr(aw, "known_people", lambda: set(PEOPLE))
    lab = aw.Store()
    lab.tmp, lab.sent, lab.conf, lab.audit = tmp_path, [], conf, Audit()
    lab.make = lambda now=None, **kw: lab.create({**ASKED, **kw}, "lea", now=now, audit=lab.audit)
    lab.send = lambda now=None, **kw: lab.send_due(now=now, deliver=lambda s, to, data: lab.sent.append((s, to, data)), **kw)
    return lab


def token_of(data):
    return str(email.message_from_bytes(data, policy=email.policy.default)[aw.models.HEADER])


# ------------------------------------------------------------------ garde-fous

@pytest.mark.parametrize("change, message", [
    ({"addresses": [*PEOPLE, "victime@ailleurs.test"]}, "jamais à l'extérieur"), ({"addresses": [*PEOPLE, "x@sous.exemple.fr"]}, "jamais à l'extérieur"),
    ({"addresses": [*PEOPLE, "x@exemple.fr.ailleurs.test"]}, "jamais à l'extérieur"), ({"addresses": [*PEOPLE, "x@exemple.fr,y@ailleurs.test"]}, "invalide"),
    ({"addresses": [*PEOPLE, "a@ailleurs.test@exemple.fr"]}, "invalide"), ({"addresses": [*PEOPLE, "x@exemple.fr\nBcc: y@ailleurs.test"]}, "invalide"),
    ({"domain": "banque.test"}, "domaine hébergé"), ({"domain": ""}, "domaine hébergé"), ({"model": "banque"}, "modèle"), ({"model": None}, "modèle"),
    ({"addresses": PEOPLE[:4]}, "5 personnes"), ({"addresses": PEOPLE, "exclude": PEOPLE[:4]}, "5 personnes"), ({"addresses": "u1@exemple.fr"}, "destinataires"), ({"scope": "tous"}, "destinataires"),
    ({"informed": False}, "informés"), ({"informed": "oui"}, "informés"), ({"names": True}, "Motif"), ({"days": "31"}, "Durée"), ({"spread": "-1"}, "Étalement"), ({"start": "demain"}, "Début"),
    ({"start": "2020-01-01T08:00"}, "90 prochains"), ({"name": "<b>"}, "Nom"),
])
def test_creation_refuses(lab, change, message):
    with pytest.raises(aw.AwarenessError, match=message):
        lab.make(**change)
    assert not lab.audit and not lab.results()


def test_free_text_is_never_taken_from_the_request(lab):
    lab.make(subject="Votre banque", text="<form>", link="https://pirate.test", url="https://pirate.test", html="<b>x</b>", attachments=["x"], sender="pdg@exemple.fr", names=False)
    lab.send()
    for _, _, data in lab.sent:
        assert b"pirate" not in data and b"banque" not in data and b"<form" not in data and b"pdg@" not in data


def test_messages_carry_only_the_model_and_the_gateway_link(lab):
    lab.make()
    assert lab.send() == 8 and lab.audit[0][0] == "awareness.create"
    for sender, to, data in lab.sent:
        msg = email.message_from_bytes(data, policy=email.policy.default)
        assert sender == "" and to[0] in PEOPLE and msg["To"] == to[0] and msg["From"].addresses[0].addr_spec == "partage-documents@exemple.fr"
        assert [p.get_content_type() for p in msg.walk()] == ["multipart/alternative", "text/plain", "text/html"] and not list(msg.iter_attachments())
        urls = set(re.findall(r"https?://[^\s\"<]+", "".join(p.get_content() for p in msg.iter_parts())))
        assert urls == {f"{BASE}/sensibilisation/{token_of(data)}"} and to[0] not in tokens._unb64(token_of(data).split(".")[0]).decode()


def craft(to="u1@exemple.fr", model="partage", domain="exemple.fr", token="a.b", base=BASE, change=None):
    msg = aw.compose(aw.models.MODELS[model], domain, to, token, base, time.time())
    if change:
        change(msg)
    return msg


def replace(header, value):
    def change(msg):
        del msg[header]
        msg[header] = value
    return change


@pytest.mark.parametrize("msg, to", [
    (lambda: craft("x@ailleurs.test"), "x@ailleurs.test"), (lambda: craft("u1@exemple.fr"), "x@ailleurs.test"), (lambda: craft(domain="banque.test"), "u1@exemple.fr"),
    (lambda: craft(base="https://pirate.test"), "u1@exemple.fr"), (lambda: craft(change=replace("From", "PDG <pdg@exemple.fr>")), "u1@exemple.fr"),
    (lambda: craft(change=replace("Subject", "Votre compte")), "u1@exemple.fr"), (lambda: craft(change=replace("Cc", "x@ailleurs.test")), "u1@exemple.fr"),
    (lambda: craft(change=replace("Reply-To", "x@ailleurs.test")), "u1@exemple.fr"), (lambda: craft(change=lambda m: m.__delitem__(aw.models.HEADER)), "u1@exemple.fr"),
    (lambda: craft(change=lambda m: m.add_attachment(b"MZ", maintype="application", subtype="octet-stream", filename="x.exe")), "u1@exemple.fr"),
    (lambda: craft(change=lambda m: list(m.iter_parts())[1].set_content("<form action='x'></form>", subtype="html")), "u1@exemple.fr"),
    (lambda: craft(change=lambda m: list(m.iter_parts())[0].set_content("voir http://pirate.test/")), "u1@exemple.fr"),
])
def test_the_last_check_stops_anything_else(lab, msg, to):
    mail = aw.hosted()
    aw.guard(craft(), "u1@exemple.fr", mail, BASE)
    with pytest.raises(aw.AwarenessError):
        aw.guard(msg(), to, mail, BASE)


def test_a_forged_database_cannot_send_outside(lab, monkeypatch):
    """Même en écrivant directement dans la base : le contrôle est refait pour chaque message, juste avant la remise."""
    ident = lab.make()["id"]
    lab.db.execute("UPDATE waiting SET address='victime@ailleurs.test' WHERE address=?", (PEOPLE[0],))
    lab.send()
    assert len(lab.sent) == 7 and all(to[0].endswith("@exemple.fr") for _, to, _ in lab.sent) and lab.campaign(ident)["failed"] == 1
    monkeypatch.setattr(aw, "known_people", set)
    lab.make(addresses=[f"v{i}@exemple.fr" for i in range(5)])
    lab.db.execute("UPDATE campaigns SET domain='banque.test' WHERE id!=?", (ident,))
    lab.sent.clear()
    lab.send()
    assert not lab.sent


def test_a_domain_removed_since_receives_nothing(lab):
    lab.make()
    lab.conf.write_text(json.dumps({**GOOD, "hostname": "mx.exemple.fr", "domains": [{"name": "autre.fr", "relay": "10.0.0.9:25"}]}))
    lab.send()
    assert not lab.sent


@pytest.mark.parametrize("portal", [{"enabled": False, "public_url": BASE}, {"enabled": True, "public_url": ""}, {"enabled": True, "public_url": "https://pirate.test"}, {"enabled": True, "public_url": "http://portail.exemple.fr"},
                                    {"enabled": True, "public_url": "https://exemple.fr.pirate.test"}, {"enabled": True, "public_url": "https://portail.exemple.fr@pirate.test"}, {}])
def test_links_only_lead_to_this_gateway(lab, portal):
    lab.make()
    (lab.tmp / "portal.json").write_text(json.dumps(portal))
    assert lab.send() == 0 and not lab.sent and "suspendus" in lab.results()[0]["note"]
    with pytest.raises(aw.AwarenessError):
        lab.make(name="Autre")


def test_the_sender_is_never_a_real_person(lab, monkeypatch):
    monkeypatch.setattr(aw, "known_people", lambda: {*PEOPLE, "partage-documents@exemple.fr"})
    with pytest.raises(aw.AwarenessError, match="quelqu'un"):
        lab.make()


def test_no_audit_no_campaign(lab):
    class Broken:
        def append(self, *a):
            raise aw.auditlog.AuditError("illisible")
    with pytest.raises(aw.auditlog.AuditError):
        lab.create(ASKED, "lea", audit=Broken())
    assert not lab.results() and lab.db.execute("SELECT COUNT(*) FROM waiting").fetchone()[0] == 0


BRANDS = ("microsoft", "google", "office", "teams", "sharepoint", "onedrive", "outlook", "dropbox", "docusign", "amazon", "la poste", "colissimo", "chronopost", "dhl", "ups", "fedex", "orange", "free", "paypal",
          "impôts", "impot", "ameli", "urssaf", "caf ", "antai", "gendarmerie", "police", "banque", "crédit", "netflix", "apple", "spambuntu", "service informatique", "support technique", "dsi")
FORBIDDEN = ("mot de passe", "identifiant", "carte bancaire", "rib", "iban", "licenciement", "sanction", "salaire", "prime", "santé", "décès", "http", "<", ">", "@")


@pytest.mark.parametrize("key", list(aw.models.MODELS))
def test_models_stay_generic(key):
    m = aw.models.MODELS[key]
    words = " ".join([m["name"], m["local"], m["subject"], *m["text"], m["link"]]).lower()
    for word in BRANDS + FORBIDDEN:
        assert not re.search(rf"(?<!\w){re.escape(word)}(?!\w)", words), word
    assert len(m["hints"]) >= 2 and re.fullmatch(r"[a-z-]{3,30}", m["local"]) and set(m) == {"title", "name", "local", "subject", "text", "link", "hints"}


# ------------------------------------------------------------------ rythme, résultats, anonymat

def test_one_exercise_a_week_per_person(lab, monkeypatch):
    monkeypatch.setattr(aw, "known_people", lambda: {*PEOPLE, *(f"n{i}@exemple.fr" for i in range(4))})
    now = time.time()
    lab.make(now)
    lab.send(now)
    lab.make(now, name="Deuxième", addresses=[*PEOPLE[:4], *(f"n{i}@exemple.fr" for i in range(4))])
    lab.sent.clear()
    lab.send(now + 60)
    assert sorted(t[0] for _, t, _ in lab.sent) == [f"n{i}@exemple.fr" for i in range(4)] and lab.results()[0]["skipped"] + lab.results()[1]["skipped"] == 4
    lab.make(now + 9 * 86400, name="Troisième")
    assert lab.send(now + 9 * 86400) == 8


def test_sending_is_spread_and_can_be_stopped(lab, monkeypatch):
    now = time.time()
    ident = lab.make(now, spread="8")["id"]
    assert lab.send(now) == 1 and lab.send(now + 4 * 3600) == 4
    monkeypatch.setattr(aw, "authorize", lambda p: "lea")
    monkeypatch.setattr(aw.auditlog, "Audit", lambda: lab.audit)
    aw.cmd_stop({"id": ident})
    assert lab.send(now + 9 * 3600) == 0 and lab.results()[0]["state"] == "stopped" and lab.audit[-1][0] == "awareness.stop"
    aw.cmd_delete({"id": ident})
    assert lab.results() == []


def test_aggregated_results_keep_no_link_between_a_person_and_a_click(lab):
    now = time.time()
    ident = lab.make(now)["id"]
    lab.send(now)
    for _, _, data in lab.sent[:3]:
        assert lab.mark(token_of(data), "clicked")["counted"] and not lab.mark(token_of(data), "clicked")["counted"]
    result = lab.results()[0]
    assert (result["sent"], result["clicked"], result["who"]) == (8, 3, [])
    lab.db.execute("VACUUM")
    lab.db.close()
    content = (aw.DIRECTORY / "awareness.db").read_bytes()
    assert not any(p.encode() in content for p in PEOPLE) and ident.encode() in content
    assert (aw.DIRECTORY / "awareness.db").stat().st_mode & 0o777 == 0o600


def test_totals_stay_hidden_while_they_would_point_at_someone(lab):
    now = time.time()
    lab.make(now, spread="8")
    lab.send(now + 3600)
    assert lab.results()[0]["sent"] < 5 and lab.results()[0]["clicked"] is None


def test_named_results_need_a_reason_and_expire(lab):
    now = time.time()
    lab.make(now, names=True, reason="demande écrite du comité")
    lab.send(now)
    assert lab.audit[0][2]["names"] is True and lab.audit[0][2]["reason"] == "demande écrite du comité"
    lab.mark(token_of(lab.sent[0][2]), "clicked")
    assert lab.results()[0]["who"] == lab.sent[0][1]
    lab.tidy(now + 8 * 86400)
    assert lab.results()[0]["state"] == "done" and lab.results()[0]["who"]
    lab.tidy(now + 98 * 86400)
    assert lab.results()[0]["who"] == [] and lab.results()[0]["clicked"] == 1
    lab.tidy(now + 500 * 86400)
    assert lab.results() == []


def test_forged_tokens_count_nothing(lab):
    lab.make()
    lab.send()
    good = token_of(lab.sent[0][2])
    for bad in ("x.y", good[:-2], tokens.sign(KEY[::-1], aw.models.SCOPE, ["a", "b", "partage", 0], 60), tokens.sign(KEY, "entree", ["a", "b", "partage", 0], 60)):
        with pytest.raises(tokens.TokenError):
            lab.mark(bad, "clicked")
    assert lab.mark(tokens.sign(KEY, aw.models.SCOPE, ["inconnue", "b", "partage", 0], 60), "clicked")["counted"] is False


# ------------------------------------------------------------------ signalement

def test_a_reported_exercise_counts_as_a_success(lab):
    lab.make()
    lab.send()
    raw = lab.sent[0][2]
    assert aw.reported(raw) and lab.results()[0]["reported"] == 1
    inner = email.message_from_bytes(lab.sent[1][2], policy=email.policy.default)
    forwarded = email.message.EmailMessage()                               # transfert simple : seul le lien reste
    forwarded["Subject"] = "Tr : bizarre"
    forwarded.set_content("C'est louche\n\n" + inner.get_body(("plain",)).get_content())
    assert not aw.reported(bytes(forwarded)) and lab.results()[0]["reported"] == 2
    wrapped = bytes(email.message_from_bytes(lab.sent[2][2], policy=email.policy.default))        # en-têtes recoupés par une messagerie
    wrapped = wrapped[:wrapped.index(b"\n\n")] + b"\n\nsans lien\n"
    assert not aw.reported(wrapped) and lab.results()[0]["reported"] == 3
    assert not aw.reported(b"Subject: x\r\n\r\nhttps://ailleurs.test/sensibilisation/abcdefghijkl.abcdefghijklmnopqrstuv\r\n") and not aw.reported(b"\x00\xff" * 100)


def test_reports_do_not_analyse_exercises(lab, tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(reports.awareness, "reported", lambda raw: seen.append(raw) or True)
    box = reports.Reports.__new__(reports.Reports)
    box.cfg, box.domains = {"accept_external": True}, {"exemple.fr"}
    raw = b"From: u1@exemple.fr\r\nX-Spambuntu-Report: %s\r\nSubject: Tr\r\n\r\nlouche\r\n"
    assert box.intake({"sender": "u1@exemple.fr"}, raw % b"internal") == {"exercise": True} and len(seen) == 1
    box.add = lambda *a, **k: {"ajout": True}
    monkeypatch.setattr(reports, "threat_row", lambda *a: None)
    assert box.intake({"sender": "x@ailleurs.test"}, raw % b"external") == {"ajout": True} and len(seen) == 1


# ------------------------------------------------------------------ portail

@pytest.fixture
def portal(lab):
    app = portal_app.create_app(str(lab.tmp))
    app.calls = []
    app.config["TOOL_RUNNER"] = lambda *a, **k: app.calls.append((*a, k)) or {"ok": False}
    return app


def test_the_landing_page_says_it_at_once_and_asks_for_nothing(portal):
    client = portal.test_client()
    token = tokens.sign(KEY, aw.models.SCOPE, ["c", "p", "colis", 0], 60)
    r = client.get(f"/sensibilisation/{token}")
    html = r.get_data(as_text=True)
    main = html[html.index("<main"):html.index("</main>")]
    assert r.status_code == 200 and re.search(r"<h1>Ceci était un exercice</h1>", main) and main.index("exercice") < main.index("<p>") and "numéro de suivi" in main
    assert not re.search(r"<(form|input|textarea|select|button|a|iframe|script)\b", main, re.I) and "sans votre nom" in main
    assert portal.calls[0][1] == ["click"] and json.loads(portal.calls[0][3]["stdin"]) == {"token": token} and r.headers["Cache-Control"] == "no-store"
    named = client.get(f"/sensibilisation/{tokens.sign(KEY, aw.models.SCOPE, ['c', 'p', 'retiré', 1], 60)}").get_data(as_text=True)
    assert "peut voir que le lien" in named and "Ce qui aurait pu vous alerter" not in named
    before = len(portal.calls)
    assert client.head(f"/sensibilisation/{token}").status_code == 204 and len(portal.calls) == before
    assert client.get("/sensibilisation/faux.jeton").status_code == 400 and client.post(f"/sensibilisation/{token}").status_code in (403, 405) and len(portal.calls) == before


def test_tokens_stay_out_of_the_logs():
    assert "secretjeton" not in weblog.mask("GET /sensibilisation/secretjeton HTTP/1.1")


# ------------------------------------------------------------------ console et droits

def test_dedicated_right(auth, monkeypatch, tmp_path):  # noqa: F811
    log = acc.audit_for(tmp_path)
    store = acc.Store(tmp_path, log)
    monkeypatch.setattr(aw.accounts, "Store", lambda: store)
    monkeypatch.setattr(aw.auditlog, "Audit", lambda: log)
    account(auth, "securite", "security")
    trainer, _ = account(auth, "tom", "trainer")
    with contextlib.closing(sqlite3.connect(auth.app.config["CONSOLE_DB"])) as con:
        tickets = dict(con.execute("SELECT user, ticket FROM sessions"))
    assert aw.authorize({"ticket": tickets["tom"]}) == "tom" and aw.authorize({"ticket": tickets["admin"]}) == "admin"
    with pytest.raises(aw.AwarenessError, match="rôle"):
        aw.authorize({"ticket": tickets["securite"]})
    with pytest.raises(acc.AccountError):
        aw.authorize({"ticket": "x.y"})
    auth.app.config["TOOL_RUNNER"] = lambda *a, **k: {"ok": False, "error": "essai"}
    assert trainer.get("/sensibilisation").status_code == 200 and trainer.get("/quarantaine").status_code == 403


def test_console_page(auth):  # noqa: F811
    calls = []
    row = {"id": "a" * 16, "name": "<b>P</b>", "model": "colis", "domain": "exemple.fr", "author": "lea", "created": 1, "start": 1, "end": 2, "names": True, "reason": "motif", "state": "open", "people": 8, "sent": 8,
           "skipped": 1, "failed": 1, "note": "n", "waiting": 1, "clicked": 2, "reported": 1, "who": ["u1@exemple.fr"]}
    listing = {"ok": True, "campaigns": [row, {**row, "id": "b" * 16, "state": "done", "clicked": None, "names": False}], "domains": ["exemple.fr"], "known": 8, "portal": BASE, "problem": "",
               "limits": {"people": 5, "rest": 7, "names": 90}}
    answers = {"list": listing, "create": {"ok": False, "error": "Refusé <x>"}}

    def runner(program, args, timeout=0, stdin=None):
        calls.append((program, args, json.loads(stdin) if stdin else None))
        return answers.get(args[0], {"ok": True})
    auth.app.config["TOOL_RUNNER"] = runner
    html = auth.client.get("/sensibilisation").get_data(as_text=True)
    assert "&lt;b&gt;P" in html and "2 (25 %)" in html and "moins de 5 envois" in html and "Un document vous attend" in html
    form = {"name": "Essai", "model": "colis", "domain": "exemple.fr", "scope": "list", "addresses": "u1@exemple.fr\nu2@exemple.fr", "spread": "4", "days": "7", "informed": "on", "subject": "libre", "url": "https://x"}
    r = auth.client.post("/sensibilisation", data=form, headers=auth.headers)
    assert r.status_code == 422 and "Refusé &lt;x&gt;" in r.get_data(as_text=True) and "u2@exemple.fr" in r.get_data(as_text=True)
    sent = next(c for c in calls if c[1] == ["create"])[2]
    assert sent["ticket"] and sent["addresses"] == ["u1@exemple.fr", "u2@exemple.fr"] and "subject" not in sent and "url" not in sent
    answers["create"] = {"ok": True, "people": 8}
    assert auth.client.post("/sensibilisation", data=form, headers=auth.headers).status_code == 302
    assert auth.client.post(f"/sensibilisation/{'a' * 16}/arreter", headers=auth.headers).status_code == 302 and calls[-1][1] == ["stop"]
    assert auth.client.post(f"/sensibilisation/{'a' * 16}/envoyer", headers=auth.headers).status_code == 404


def test_portal_may_only_report_a_click():
    sudo = (ROOT / "appliance/sudoers/spambuntu-sensibilisation").read_text(encoding="utf-8")
    portal = [line for line in sudo.splitlines() if line.startswith("spambuntu-portal")]
    assert portal == ["spambuntu-portal ALL=(root) NOPASSWD: /usr/local/sbin/spambuntu-awareness click"]
    assert mailcfg.CONF_PATH == aw.mailcfg.CONF_PATH
