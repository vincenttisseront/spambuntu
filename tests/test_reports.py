"""Signalements : dépôt par le portail et par courriel, bornes, analyse, décision, réponse."""
import email
import email.message
import io
import json
import subprocess

import pytest

import spambuntu_quarantine as quarantine
import spambuntu_reports as reports

ORIGINAL = (
    b"From: Banque <alerte@banque-verif.test>\nTo: marie@exemple.fr\nSubject: Compte suspendu\nMessage-ID: <o1@banque-verif.test>\nX-Spamd-Result: default: False [2.0 / 15.0];\n\tSPAM(2.0)[x]\n"
    b"X-Spam: Yes\nContent-Type: text/plain; charset=utf-8\n\nCliquez https://banque-verif.test/login\n"
)


class Clock:
    t = 1_800_000_000

    def __call__(self):
        return self.t


@pytest.fixture
def box(tmp_path, monkeypatch):
    monkeypatch.setattr(reports, "threat_row", lambda qid, mid="": None)
    monkeypatch.setattr(reports, "mark_threat", lambda *a: {})
    monkeypatch.setattr(reports.events, "ROOT", tmp_path / "log")
    monkeypatch.setattr(reports.events, "emit", lambda *a, **k: None)
    (tmp_path / "incoming").mkdir()
    r = reports.Reports(tmp_path, reports.settings(tmp_path / "absent.json"), {"exemple.fr"}, Clock(), lambda *a, **k: subprocess.CompletedProcess(a, 0, b"", b""))
    r.sent = []
    return r


def forward(author="Marie <marie@exemple.fr>", origin="internal", attach=ORIGINAL, **headers):
    msg = email.message.EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = author, "phishing@exemple.fr", "TR: suspect"
    if origin:
        msg["X-Spambuntu-Report"] = origin
    for k, v in headers.items():
        msg[k.replace("_", "-")] = v
    msg.set_content("Je pense que c'est un piège")
    if attach:
        msg.add_attachment(email.message_from_bytes(attach))
    return bytes(msg)


def take(box, raw, sender="marie@exemple.fr"):
    return box.intake({"sender": sender}, raw)


def test_attached_message_becomes_a_report(box):
    out = take(box, forward())
    shown = box.show(out["id"])["report"]
    assert shown["subject"] == "Compte suspendu" and shown["sender"] == "alerte@banque-verif.test" and shown["reporter"] == "marie@exemple.fr" and not shown["partial"]
    assert shown["preview"]["links"] == ["hxxps://banque-verif.test/login"]
    assert oct((box.messages / f"{out['id']}.eml").stat().st_mode & 0o777) == "0o600"


def test_eml_file_and_inline_forward(box):
    msg = email.message.EmailMessage()
    msg["From"], msg["X-Spambuntu-Report"] = "paul@exemple.fr", "internal"
    msg.set_content("voir")
    msg.add_attachment(ORIGINAL, maintype="application", subtype="octet-stream", filename="message.EML")
    assert box.show(take(box, bytes(msg), "paul@exemple.fr")["id"])["report"]["subject"] == "Compte suspendu"
    inline = box.show(take(box, forward(attach=None))["id"])["report"]
    assert inline["partial"] and "marie@exemple.fr" not in json.dumps(inline["headers"])


def test_several_people_one_report(box):
    first = take(box, forward())
    second = take(box, forward("Paul <paul@exemple.fr>"), "paul@exemple.fr")
    assert second["id"] == first["id"] and second["known"] and box.list("new")["reports"][0]["count"] == 2
    assert take(box, forward())["known"] and box.list("new")["reports"][0]["count"] == 2


@pytest.mark.parametrize("raw, sender", [
    (forward(origin="external"), "marie@exemple.fr"), (forward(origin=None), "marie@exemple.fr"), (forward("Bob <bob@ailleurs.test>"), "bob@ailleurs.test"),
    (forward(Auto_Submitted="auto-replied"), "marie@exemple.fr"), (forward(), ""),
])
def test_unverified_or_automatic_mail_is_refused(box, raw, sender):
    with pytest.raises(reports.ReportError):
        take(box, raw, sender)
    assert box.list("new")["reports"] == [] and box.stats()["refused"] == 1


def test_external_reports_when_allowed_get_no_answer(box):
    box.cfg["accept_external"] = True
    out = take(box, forward("Bob <bob@ailleurs.test>", "external"), "bob@ailleurs.test")
    assert box.show(out["id"])["reply"]["possible"] is False
    sent = []
    box.decide(out["id"], "phishing", "admin", feed=lambda *a: True, send=lambda m: sent.append(m) or 1)
    assert sent == []


def test_limits(box):
    box.cfg.update(max_per_sender_hour=2, max_per_hour=3)
    raw = lambda i: forward(attach=ORIGINAL.replace(b"o1@", b"o%d@" % i))                      # noqa: E731
    take(box, raw(1)), take(box, raw(2))
    with pytest.raises(reports.ReportError, match="beaucoup"):
        take(box, raw(3))
    take(box, forward("Paul <paul@exemple.fr>", attach=ORIGINAL.replace(b"o1@", b"o9@")), "paul@exemple.fr")
    with pytest.raises(reports.ReportError, match="Trop"):
        take(box, forward("Luc <luc@exemple.fr>", attach=ORIGINAL.replace(b"o1@", b"o8@")), "luc@exemple.fr")
    box.now.t += 3700
    take(box, raw(3))


def test_portal_can_only_report_its_own_messages(box, monkeypatch):
    held = [{"queue_id": "AAAAAAAAAA1", "queue_name": "hold", "sender": "x@y.test", "arrival_time": 5, "recipients": [{"address": "Marie@exemple.fr"}]}]
    monkeypatch.setattr(quarantine, "held", lambda *a, **k: held)
    box.run = lambda cmd, *a, **k: subprocess.CompletedProcess(cmd, 0, *((ORIGINAL.split(b"\n\n")[0], b"") if "-qh" in cmd else (ORIGINAL.split(b"\n\n")[1], b"")))
    out = box.submit("marie@exemple.fr", "AAAAAAAAAA1", "portail")
    assert out["message"].startswith("Merci") and box.show(out["id"])["report"]["has_content"]
    assert box.submit("marie@exemple.fr", "AAAAAAAAAA1", "portail")["known"]
    for who, qid in (
        ("paul@exemple.fr", "AAAAAAAAAA1"),
        ("marie@ailleurs.test", "AAAAAAAAAA1"),
        ("marie@exemple.fr", "../../etc"),
        ("marie@exemple.fr", "BBBBBBBBBB2"),
        ("a b", "AAAAAAAAAA1"),
    ):
        with pytest.raises(reports.ReportError):
            box.submit(who, qid, "portail")


def test_delivered_message_is_reported_from_its_trace(box, monkeypatch):
    monkeypatch.setattr(quarantine, "held", lambda *a, **k: [])
    row = {"id": 1, "rcpts": "marie@exemple.fr", "sender": "x@y.test", "mid": "m1", "ts": 50, "qid": "CCCCCCCCCC3", "threat": "", "category": 0, "cluster": None, "rule": ""}
    monkeypatch.setattr(reports, "threat_row", lambda qid, mid="": row)
    shown = box.show(box.submit("marie@exemple.fr", "CCCCCCCCCC3", "banniere")["id"])["report"]
    assert not shown["has_content"] and shown["gateway"]["category"] == "delivered"
    with pytest.raises(reports.ReportError):
        box.submit("paul@exemple.fr", "CCCCCCCCCC3", "banniere")


def test_analysis_combines_engines_and_ai(box):
    ident = take(box, forward())["id"]
    seen = {}

    def scan(raw):
        seen["raw"] = raw
        return [{"name": "MIME_GOOD", "score": -0.1, "options": ""}], -0.1
    ai = {"model": "m", "verdict": {"category": "phishing", "confidence": 0.9, "risky": True, "summary": "", "evidence": []}}
    assert box.analyze(ident, lambda *a: ai, scan)["verdict"] == "malicious"
    assert b"X-Spam" not in seen["raw"] and b"SPAM(2.0)" not in seen["raw"] and b"Compte suspendu" in seen["raw"]         # nos propres conclusions ne comptent pas
    assert box.analyze(ident, lambda *a: {"error": "panne"}, scan)["verdict"] == "clean"
    assert box.analyze(ident, lambda *a: {}, lambda raw: ([{"name": "PHISHED_OPENPHISH", "score": 5, "options": ""}], 5))["verdict"] == "malicious"
    assert box.analyze(ident, lambda *a: {}, lambda raw: ([], None))["verdict"] == "unknown"


def test_decision_learns_replies_once_and_is_final(box):
    ident = take(box, forward())["id"]
    take(box, forward("Paul <paul@exemple.fr>"), "paul@exemple.fr")
    learned, sent = [], []
    out = box.decide(ident, "phishing", "admin", feed=lambda label, raw: learned.append(label) or True, send=lambda m: sent.append(m) or 1, comment="vu")
    assert learned == ["spam"] and [m["To"] for m in sent] == ["marie@exemple.fr", "paul@exemple.fr"] and "2 réponse(s) envoyée(s)" in out["done"]
    assert "« Compte suspendu »" in sent[0].get_content() and sent[0]["Auto-Submitted"] == "auto-replied" and sent[0]["From"] == "securite@exemple.fr"
    with pytest.raises(reports.ReportError, match="Déjà traité"):
        box.decide(ident, "spam", "admin")
    assert box.stats()["decisions"] == {"phishing": 1} and box.list("done")["reports"][0]["comment"] == "vu"


def test_hostile_subject_stays_in_the_body(box):
    ident = take(box, forward(attach=ORIGINAL.replace(b"Compte suspendu", b"=?utf-8?q?x=0D=0ABcc:_tous@exemple.fr_=7Bdate=7D?=")))["id"]
    msg = box.compose(box.get(ident), "spam", "marie@exemple.fr")
    assert msg["Bcc"] is None and "\nBcc" not in msg.get_content() and "{date}" in msg.get_content()        # l'objet n'est pas un modèle


def test_receive_only_drops_a_bounded_file(tmp_path, monkeypatch):
    (tmp_path / "incoming").mkdir()
    assert reports.receive("a@b.test", "phishing@exemple.fr", io.BytesIO(b"x" * 100), tmp_path) == 0
    monkeypatch.setattr(reports, "MAX_BYTES", 50)
    assert reports.receive("a@b.test", "r", io.BytesIO(b"x" * 100), tmp_path) == 69
    monkeypatch.setattr(reports, "MAX_INCOMING", 1)
    assert reports.receive("a@b.test", "r", io.BytesIO(b"x"), tmp_path) == reports.EX_TEMPFAIL
    assert len(list((tmp_path / "incoming").iterdir())) == 1


def test_process_ignores_links_and_garbage(box, tmp_path):
    (tmp_path / "secret").write_text("{}")
    (box.dir / "incoming" / "1.msg").symlink_to(tmp_path / "secret")
    (box.dir / "incoming" / "2.msg").write_bytes(b"pas du json\nx")
    (box.dir / "incoming" / "3.msg").write_bytes(json.dumps({"sender": "marie@exemple.fr"}).encode() + b"\n" + forward())
    box.cfg["auto_analyze"] = False
    out = box.process()
    assert out["received"] == 1 and out["ignored"] == 2 and list((box.dir / "incoming").iterdir()) == []


def test_content_is_forgotten_after_the_retention(box):
    ident = take(box, forward())["id"]
    box.now.t += 31 * 86400
    box.purge()
    assert not list(box.messages.iterdir()) and box.show(ident)["report"]["preview"] is None


def test_section_validates_and_renders():
    import spambuntu_config as config
    import spambuntu_mail as mailcfg
    section = config.get("reports")
    ctx = config.Context(mail=mailcfg.validate({"domains": [{"name": "exemple.fr", "relay": "10.0.0.1:25"}]}), sections={}, postconf={})
    assert section.render(section.validate({}), ctx).transport == {}
    plan = section.render(section.validate({"addresses": ["Phishing@exemple.fr", "abuse@parti.test"]}), ctx)
    assert plan.transport == {"phishing@exemple.fr": "spambuntu-reports:"} and "--sender=${sender}" in plan.master["spambuntu-reports/unix"]
    for bad in ({"addresses": ["x"]}, {"keep_days": 0}, {"reply_spam": ""}, {"reply_spam": "bonjour {nom}"}, {"reply_spam": "a{"}, {"reply_from": "a\nb@c.fr"}, {"inconnu": 1}):
        with pytest.raises(config.ConfigError):
            section.validate(bad)
    threats = config.get("threats")
    assert "task_timeout = 120s" in threats.render(threats.validate({}), ctx).files[threats.WORKER].text
    with pytest.raises(config.ConfigError):
        threats.validate({"messages_days": 100, "aggregates_days": 50})
