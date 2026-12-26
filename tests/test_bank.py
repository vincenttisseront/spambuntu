"""IBAN cités par un message : écritures, documents joints, entrées hostiles ; publication et quarantaine par le service."""
import base64
import email
import email.message
import email.policy
import io
import json
import random
import re
import shutil
import subprocess
import time
import zipfile

import pytest

import spambuntu_ai as ai
import spambuntu_ai_text as text
import spambuntu_aid as aid
import spambuntu_bank as bank
import spambuntu_rules as rules

IBAN_A, IBAN_B = "FR7630006000011234567890189", "DE89370400440532013000"


@pytest.mark.parametrize("written", [
    "FR76 3000 6000 0112 3456 7890 189", "fr76 3000 6000 0112 3456 7890 189", "FR76\u00a03000\u202f6000\u00a00112 3456 7890 189", "FR76.3000.6000.0112.3456.7890.189",
    "FR76-3000-6000-0112-3456-7890-189", "FR76 3000 6000 0112\n3456 7890 189", "FR7\u200b6 3000 6000 0112 3456 7890 189", "IBANFR76 3000 6000 0112 3456 7890 189 BIC AGRIFRPP",
    "FR76–3000–6000–0112–3456–7890–189", "FR76 (3000) 6000 0112 3456 7890 189", "FR76\u2066 3000\ufe0f 6000\u034f 0112 3456 7890 189", "FR76\r\n \r\n 3000 6000 0112 3456 7890 189",
    "F\u200bR76 3000 6000 0112 3456 7890 189", "F R 76 3000 6000 0112 3456 7890 189",
    "ＦＲ７６ 3000 6000 0112 3456 7890 189", "FR76      3000      6000      0112      3456      7890      189",
])
def test_written_forms(written):
    assert bank.find(f"Notre compte : {written}.") == [IBAN_A]


@pytest.mark.parametrize("other", ["FR76 3000 6000 0112 3456 7890 188", "ZZ89370400440532013000", "FR76", "", "commande FR761234", IBAN_B + "7", "FR76" * 5000])
def test_what_is_not_an_iban(other):
    assert bank.find(other) == []


def test_letters_of_another_alphabet():
    assert bank.find("ЕS91 2100 0418 4502 0005 1332") == ["ES9121000418450200051332"]        # « Е » cyrillique


def test_the_shape_of_every_country_matches_its_length():
    assert set(bank.SHAPES) == set(rules.IBAN_LENGTH)
    for country, shape in bank.SHAPES.items():
        assert 4 + sum(map(int, re.findall(r"[0-9]+", shape))) == rules.IBAN_LENGTH[country], country


def test_ordinary_sentences_are_not_ibans():
    """« de 10 personnes… » a la longueur d'un IBAN allemand, et une suite sur 97 en a la clé."""
    draw = random.Random(1)
    words = "personnes jours euros clients factures pour la livraison avant rendez vous mardi matin nous avons bien votre commande merci de confirmer semaine projet montant total".split()
    for _ in range(3000):
        assert bank.find(f"Une remise de {draw.randint(10, 99)} " + " ".join(draw.choices(words, k=12))) == []


def test_reading_time_is_linear():
    start = time.monotonic()
    bank.find("\ufdfa" * 400_000)                                            # un caractère en donne dix-huit
    bank.find("FR76 " * 100_000)
    bank.find("A" * 400_000)
    assert time.monotonic() - start < 3


def docx(body: bytes, name="word/document.xml") -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr(name, body)
    return out.getvalue()


def pdf(line: str) -> bytes:
    stream = f"BT /F1 12 Tf 50 700 Td ({line}) Tj ET".encode()
    return (b"%%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
            b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>endobj\n"
            b"4 0 obj<</Length %d>>stream\n%s\nendstream endobj\n5 0 obj<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>endobj\ntrailer<</Root 1 0 R>>\n%%%%EOF\n" % (len(stream), stream))


def read(name, ctype, data):
    docs = bank.Documents()
    docs(name, ctype, data)
    return docs.ibans


def test_documents():
    split = b"<w:p><w:r><w:t>FR76 3000 6000 </w:t></w:r><w:r><w:rPr/><w:t>0112 3456 7890 189</w:t></w:r></w:p>"
    assert read("rib.docx", "application/octet-stream", docx(split)) == [IBAN_A]
    assert read("rib.xlsx", "x/y", docx(f"<si><t>{IBAN_B}</t></si>".encode(), "xl/sharedStrings.xml")) == [IBAN_B]
    assert read("rib.txt", "text/plain", IBAN_A.encode("utf-16")) == [IBAN_A]
    assert read("rib.html", "text/html", b"<b>DE89</b> 3704&nbsp;0044 0532 0130 00") == [IBAN_B]
    assert read("photo.jpg", "image/jpeg", b"\xff\xd8\xff\0" + IBAN_A.encode()) == []


@pytest.mark.skipif(not shutil.which("pdftotext", path="/usr/bin:/bin"), reason="poppler absent")
def test_pdf():
    assert read("rib.pdf", "application/pdf", pdf("IBAN FR76 3000 6000 0112 3456 7890 189")) == [IBAN_A]
    assert read("rib.pdf", "application/pdf", b"%PDF-1.7 abime" + b"\0" * 5000) == []


def test_hostile_documents_are_bounded():
    bomb = docx(b" " * 60_000_000 + IBAN_A.encode())
    start = time.monotonic()
    assert read("bombe.docx", "application/zip", bomb) == [] and time.monotonic() - start < 5
    assert read("casse.docx", "application/zip", b"PK\x03\x04" + b"\0" * 100) == []
    assert read("x.html", "text/html", b"&#" + b"9" * 5000 + b"; " + IBAN_A.encode()) == [IBAN_A]      # Python refuse de convertir ce nombre


def test_filler_files_do_not_hide_the_real_one():
    docs = bank.Documents()
    for _ in range(20):
        docs("a.txt", "text/plain", b"rien")
    docs("rib.txt", "text/plain", IBAN_A.encode())
    assert docs.ibans == [IBAN_A]
    late = iter([0, 0, 99, 99, 99])
    docs = bank.Documents(clock=lambda: next(late, 99))
    docs("rib.txt", "text/plain", IBAN_A.encode())
    docs("rib.txt", "text/plain", IBAN_B.encode())
    assert IBAN_B not in docs.ibans                                          # temps écoulé


def test_a_reading_error_never_reaches_the_service(monkeypatch):
    monkeypatch.setattr(bank.documents, "pdf_text", lambda *a: 1 / 0)
    docs = bank.Documents()
    docs("a.pdf", "application/pdf", b"%PDF-1.4")
    docs("rib.txt", "text/plain", IBAN_A.encode())
    assert docs.ibans == [IBAN_A]


def test_office_parts_that_carry_text():
    cell = f'<c r="A1" t="inlineStr"><is><t>{IBAN_B}</t></is></c>'.encode()
    assert read("rib.xlsx", "x/y", docx(cell, "xl/worksheets/sheet1.xml")) == [IBAN_B]          # sans table de textes partagés
    assert read("rib.docx", "x/y", docx(IBAN_A.encode(), "word/document2.xml")) == [IBAN_A]      # nom courant dans Word 365
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("word/header1.xml", b"x " * 3_000_000)
        z.writestr("word/document.xml", IBAN_A)
    assert read("rib.docx", "x/y", out.getvalue()) == [IBAN_A]                                   # en-tête bourré avant le texte


# ------------------------------------------------------------------ service

@pytest.fixture
def service(tmp_path, monkeypatch):
    conf = tmp_path / "ai.json"
    monkeypatch.setattr(ai, "IDENTITY_PATH", tmp_path / "identity.json")
    clock = [1_800_000_000]
    engine = aid.Engine(tmp_path / "state", tmp_path / "log", conf, now=lambda: clock[0])
    engine.clock = clock
    engine.setup = lambda **kw: conf.write_text(json.dumps({"mode": "off", "sender_mode": "observe", "sender_warmup_days": 0, **kw}))
    yield engine
    engine.base.close()


def mail(sender, body="Bonjour", attachment=None, mid="m@p"):
    m = email.message.EmailMessage()
    m["From"], m["To"], m["Subject"], m["Message-ID"] = sender, "marie@exemple.fr", "Facture", f"<{mid}>"
    m.set_content(body)
    if attachment:
        m.add_attachment(attachment, maintype="application", subtype="octet-stream", filename="rib.docx")
    return m.as_bytes()


def meta(uid, auth=True, **kw):
    raw = base64.b64encode(json.dumps({"uid": uid, "qid": "4ABC", "env_from": "alice@partenaire.test", "rcpts": ["marie@exemple.fr"], "authenticated": auth, **kw}).encode()).decode()
    return aid.read_meta({"X-Spambuntu-Meta": raw})


def receive(service, uid, raw, action="no action", auth=True):
    out = service.sender(raw, meta(uid, auth))
    service.learn(uid, action)
    service.clock[0] += 60
    return out


ALICE = "Alice Martin <alice@partenaire.test>"


@pytest.mark.parametrize("setting, published, held", [("signal", False, False), ("banner", True, False), ("quarantine", True, True)])
def test_the_setting_decides_what_is_published(service, setting, published, held):
    service.setup(iban_action=setting)
    receive(service, "u1", mail(ALICE, f"RIB {IBAN_A}"))
    out = receive(service, "u2", mail(ALICE, "Notre nouveau RIB est joint.", docx(f"<w:p><w:t>{IBAN_B}</w:t></w:p>".encode())), "quarantine")
    signal = next(s for s in out["signals"] if s["code"] == "NEW_IBAN")
    assert bool(signal.get("publish")) is published and bool(out.get("quarantine")) is held and out["mode"] == "observe"
    assert service.base.stats()["ibans"] == 1 and service.base.stats()["waiting"] == 1        # retenu : rien n'est appris, mais une décision est attendue
    alert = service.base.alerts()[0]
    assert (alert["sender"], alert["country"], alert["qid"], alert["code"]) == ("alice@partenaire.test", "DE", "4ABC", "NEW_IBAN")


def test_rejected_marked_or_unproven_mail_teaches_no_iban(service):
    service.setup()
    for uid, action, auth in (("a", "reject", True), ("b", "add header", True), ("c", "no action", False), ("d", "soft reject", True)):
        receive(service, uid, mail(ALICE, f"RIB {IBAN_B}"), action, auth)
    assert service.base.stats()["ibans"] == 0


def test_no_iban_in_logs(service, tmp_path):
    service.setup(iban_action="quarantine")
    receive(service, "u1", mail(ALICE, f"RIB {IBAN_A}"))
    receive(service, "u2", mail(ALICE, f"RIB {IBAN_B}"))
    written = b"".join(p.read_bytes() for p in tmp_path.rglob("*") if p.is_file())
    assert IBAN_A.encode() not in written and IBAN_B.encode() not in written and b"NEW_IBAN" in written


def test_the_author_is_the_one_rspamd_authenticated(service):
    """« partenaire <pirate> » : le module email de Python lit la première adresse, Rspamd (et la messagerie) la seconde."""
    service.setup()
    raw = mail("x", f"RIB {IBAN_B}").replace(b"From: x", b"From: alice@partenaire.test <x@pirate.test>")
    m = meta("p1", author="x@pirate.test", author_name="alice@partenaire.test")
    service.sender(raw, m)
    service.learn("p1", "no action")
    service.clock[0] += 60
    assert receive(service, "p2", mail(ALICE, f"RIB {IBAN_A}"))["signals"] == [{"code": "FIRST_CONTACT", "text": "Première fois que cette adresse écrit à votre organisation"}]
    # Un nom avec une virgule : l'expéditeur restait inconnu, donc tout signal muet.
    raw = mail("x", f"RIB {IBAN_B}").replace(b"From: x", b"From: Garage, Dupont <alice@partenaire.test>")
    assert "NEW_IBAN" in [s["code"] for s in service.sender(raw, meta("p3", author="alice@partenaire.test", author_name="Dupont"))["signals"]]


def test_a_hostile_attachment_does_not_silence_the_other_signals(service):
    service.setup()
    receive(service, "u1", mail(ALICE, f"RIB {IBAN_A}"))
    m = email.message_from_bytes(mail(ALICE, f"RIB {IBAN_B}"), policy=email.policy.default)
    m.add_attachment(b"&#" + b"9" * 5000 + b";", maintype="text", subtype="html", filename="a.html")
    assert [s["code"] for s in service.sender(m.as_bytes(), meta("u2"))["signals"]] == ["NEW_IBAN"]
    page = b"From: alice@partenaire.test\nTo: marie@exemple.fr\nContent-Type: text/html\n\n<p>&#" + b"9" * 5000 + b";</p><table><tr><td>Compte</td><td>" + IBAN_B.encode() + b"</td><td>BIC</td></tr></table>"
    assert [s["code"] for s in service.sender(page, meta("u3"))["signals"]] == ["NEW_IBAN"]


def test_an_update_holds_nothing_by_itself(service):
    """Mode actif choisi avant ces contrôles : les imitations vont au journal, NEW_IBAN garde son effet."""
    service.conf.write_text(json.dumps({"mode": "off", "sender_mode": "active", "sender_warmup_days": 0}))
    receive(service, "u1", mail(ALICE, f"RIB {IBAN_A}"))
    fake = {s["code"]: s.get("publish") for s in service.sender(mail("Zoé <z@partenalre.test>", f"RIB {IBAN_B}"), meta("u2"))["signals"]}
    assert fake["IBAN_LOOKALIKE"] is False
    out = service.sender(mail(ALICE, f"RIB {IBAN_B}"), meta("u3"))
    assert [s.get("publish") for s in out["signals"] if s["code"] == "NEW_IBAN"] == [None] and "quarantine" not in out
    service.setup(sender_mode="active", iban_action="signal")                  # choix explicite
    assert not any("publish" in s for s in service.sender(mail("Zoé <z@partenalre.test>", f"RIB {IBAN_B}"), meta("u4"))["signals"])


def test_settings_are_validated():
    for bad in ({"iban_action": "reject"}, {"thread_action": 1}, {"iban_trust_days": -1}, {"iban_trust_days": "30"}):
        with pytest.raises(ai.AIError):
            ai.validate(bad)
    assert ai.validate({})["iban_action"] == "signal"


def test_the_provided_rule_comes_before_the_safe_list():
    items = rules.default_rules()
    order = [r["id"] for r in items]
    assert order.index("policy_fraud") < order.index("inbound_safe")
    # Configuration de la 0.4.0 : la règle est ajoutée une fois, une règle personnelle du même nom garde ses conditions.
    old = [r for r in items if r["id"] != "policy_fraud"]
    seen = [x[0] for x in rules.ADDED_RULES if x[0] != "policy_fraud"]
    merged, after = rules.merge_provided(old, seen)
    assert "policy_fraud" in [r["id"] for r in merged] and "policy_fraud" in after
    assert rules.merge_provided(old, after)[0] == old
    mine = {**items[4], "id": "policy_fraud"}
    assert rules.free_reserved_names([mine], seen)[0]["id"] == "policy_fraud_perso" and rules.free_reserved_names([mine], after)[0]["id"] == "policy_fraud"


def test_extraction_passes_files_without_keeping_them():
    got = []
    parts = text.extract(mail(ALICE, attachment=b"contenu"), 6000, lambda *a: got.append(a))
    assert got[0][0] == "rib.docx" and got[0][2] == b"contenu" and "contenu" not in json.dumps(parts)


def test_command_line_reads_the_iban_from_standard_input(tmp_path):
    out = subprocess.run(["python3", "-I", ai.__file__, "iban-decide", "--ref", "x", "--as", "autre"], capture_output=True, text=True, check=False)
    assert out.returncode == 2 and "invalid choice" in out.stderr
