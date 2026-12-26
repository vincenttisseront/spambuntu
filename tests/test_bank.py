"""IBAN cités par un message : écritures, documents joints, entrées hostiles ; publication et quarantaine par le service."""
import base64
import email.message
import io
import json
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
    "ＦＲ７６ 3000 6000 0112 3456 7890 189", "FR76      3000      6000      0112      3456      7890      189",
])
def test_written_forms(written):
    assert bank.find(f"Notre compte : {written}.") == [IBAN_A]


@pytest.mark.parametrize("other", ["FR76 3000 6000 0112 3456 7890 188", "ZZ89370400440532013000", "FR76", "", "commande FR761234", IBAN_B + "7", "FR76" * 5000])
def test_what_is_not_an_iban(other):
    assert bank.find(other) == []


def test_reading_time_is_linear():
    start = time.monotonic()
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
    docs, now = bank.Documents(clock=lambda: 0), 0
    for i in range(bank.MAX_DOCS + 2):
        docs("a.txt", "text/plain", (IBAN_A if i > bank.MAX_DOCS else "rien").encode())
    assert docs.ibans == [] and docs.count == bank.MAX_DOCS and now == 0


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
