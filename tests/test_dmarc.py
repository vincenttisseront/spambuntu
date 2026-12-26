"""Rapports DMARC : lecture d'archives hostiles, analyse XML, base, vues, réception par courrier, envoi."""
import gzip
import io
import json
import os
import subprocess
import sys
import time
import zipfile
from email.message import EmailMessage
from pathlib import Path
from types import SimpleNamespace

import pytest

import spambuntu_dmarc as dmarc
import spambuntu_dnscheck as dnscheck

pytest.importorskip("defusedxml")
DAY = 86400
NOW = 1798200000
BEGIN = (NOW - DAY) // DAY * DAY
CONF = {"domains": ["exemple.fr"], "retention_days": 100}


def row(ip="203.0.113.1", count=5, disposition="none", dkim="pass", spf="pass", header="exemple.fr", extra=""):
    return (f"<record><row><source_ip>{ip}</source_ip><count>{count}</count><policy_evaluated><disposition>{disposition}</disposition><dkim>{dkim}</dkim><spf>{spf}</spf>{extra}"
            f"</policy_evaluated></row><identifiers><header_from>{header}</header_from></identifiers><auth_results><dkim><domain>{header}</domain><selector>s</selector><result>{dkim}</result></dkim>"
            f"<spf><domain>{header}</domain><result>{spf}</result></spf></auth_results></record>")


def xml(rows=None, rid="R1", org="google.com", domain="exemple.fr", begin=BEGIN, end=None, head='<?xml version="1.0"?>', ns=""):
    return (f"{head}<feedback{ns}><version>1.0</version><report_metadata><org_name>{org}</org_name><email>n@{org}</email><report_id>{rid}</report_id><date_range><begin>{begin}</begin>"
            f"<end>{end or begin + DAY - 1}</end></date_range></report_metadata><policy_published><domain>{domain}</domain><p>none</p><pct>100</pct></policy_published>{''.join(rows or [row()])}</feedback>").encode()


def zipped(*files, method=zipfile.ZIP_DEFLATED):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", method) as z:
        for name, data in files:
            z.writestr(name, data)
    return buffer.getvalue()


@pytest.fixture
def db(tmp_path):
    with dmarc.database(tmp_path / "r.db") as connection:
        yield connection


def add(db, data, source="upload", now=NOW):
    return dmarc.add_files(db, [data], source, CONF["domains"], None, now)


# ------------------------------------------------------------------ lecture

def test_every_container_gives_the_same_report():
    for data in (xml(), gzip.compress(xml()), zipped(("a.xml", xml())), zipped(("sans-extension", xml())), xml(ns=' xmlns="urn:ietf:params:xml:ns:dmarc-2.0"'), b"\xef\xbb\xbf" + xml()):
        report = dmarc.parse_report(dmarc.documents(data)[0], NOW)
        assert report["domain"] == "exemple.fr" and report["records"][0]["count"] == 5 and report["records"][0]["dkim_selector"] == "s"
    assert dmarc.documents(b"bonjour") == [] and dmarc.documents(b"") == []


def test_archive_bombs_are_refused(monkeypatch):
    monkeypatch.setattr(dmarc, "MAX_XML", 1_000_000)
    for data, message in ((gzip.compress(b"\0" * 5_000_000), "volumineux"), (zipped(("a.xml", b"\0" * 5_000_000)), "volumineux"),
                          (zipped(("a.xml", b"\0" * 700_000), ("b.xml", b"\0" * 700_000)), "volumineux"), (zipped(*[(f"{i}.xml", b"x") for i in range(20)]), "trop de fichiers"),
                          (gzip.compress(xml())[:30] + b"zzzz", "abîmée"), (b"PK\x03\x04xxxx", "abîmée"), (zipped(("a.xml", xml()), method=zipfile.ZIP_LZMA), "non prise en charge")):
        with pytest.raises(dmarc.ReportError, match=message):
            dmarc.documents(data)


@pytest.mark.parametrize("data,message", [
    (b'<?xml version="1.0"?><!DOCTYPE f [<!ENTITY a "b"><!ENTITY c "&a;&a;">]><feedback>&c;</feedback>', "DTD"),
    (b'<?xml version="1.0"?><!DOCTYPE f SYSTEM "file:///etc/passwd"><feedback/>', "DTD"),
    (b"<feedback><record>", "illisible"), (b"<feedback></feedback>", "incomplet"), (b"<html></html>", "agrégé"),
    (b"<feedback>" + b"<x>" * 50 + b"</x>" * 50 + b"</feedback>", "anormale"),
    (b"<feedback><junk>" + b"<x/>" * 6000 + b"</junk></feedback>", "anormale"),
    (xml(rows=[row(ip="999.1.1.1")]), "adresse"), (xml(rows=[row(count="-4")]), "nombre"), (xml(rows=[row(count="9" * 30)]), "nombre"),
    (xml(begin=NOW + 10 * DAY), "date de début"), (xml(end=BEGIN - 1), "date de fin"), (xml(end=BEGIN + 90 * DAY), "date de fin"), (xml(rid=""), "incomplet"),
    (xml(head='<?xml version="1.0" encoding="inconnu"?>'), "illisible"),
])
def test_hostile_xml_is_refused(data, message):
    with pytest.raises(dmarc.ReportError, match=message):
        dmarc.parse_report(data, NOW)


def test_values_are_cleaned_and_bounded(monkeypatch):
    record = dmarc.parse_report(xml(rows=[row(header="a b\"&lt;script&gt;", disposition="drop", dkim="PASS", spf="autre")], org="x" * 500), NOW)
    assert len(record["org"]) == 120 and record["records"][0]["header_from"] == "" and record["records"][0]["disposition"] == "none"
    assert record["records"][0]["dkim"] == 1 and record["records"][0]["spf_result"] == ""
    monkeypatch.setattr(dmarc, "MAX_RECORDS", 3)
    with pytest.raises(dmarc.ReportError, match="plus de 3"):
        dmarc.parse_report(xml(rows=[row()] * 4), NOW)


def test_a_large_report_is_read_with_constant_memory():
    report = dmarc.parse_report(xml(rows=[row(ip=f"10.{i >> 16 & 255}.{i >> 8 & 255}.{i & 255}") for i in range(20000)]), NOW)
    assert len(report["records"]) == 20000


# ------------------------------------------------------------------ base et vues

def test_reports_are_stored_once_and_only_for_protected_domains(db):
    assert add(db, xml())[0][0]["domain"] == "exemple.fr"
    assert add(db, xml()) == ([], ["rapport déjà enregistré"])
    assert "n'est pas un domaine protégé" in add(db, xml(domain="ailleurs.fr", rid="R2"))[1][0]
    assert "n'est pas un domaine protégé" in add(db, xml(domain="faux-exemple.fr", rid="R2"))[1][0]
    assert add(db, xml(domain="news.exemple.fr", rid="R2"))[0]
    assert "ni du XML" in add(db, b"texte")[1][0]


def test_daily_limit_applies_to_mail_only(db, monkeypatch):
    monkeypatch.setattr(dmarc, "MAX_PER_DAY", 1)
    assert add(db, xml(), "mail")[0]
    assert "24 heures" in add(db, xml(rid="R2"), "mail")[1][0]
    assert add(db, xml(rid="R2"), "upload")[0]


def test_overview_groups_sources_and_counts_what_is_left_to_do(db):
    rows = [row("203.0.113.1", 90), row("203.0.113.2", 5, dkim="fail"), row("198.51.100.7", 3, "none", "fail", "fail"), row("198.51.100.8", 2, "reject", "fail", "fail"),
            row("2001:db8::1", 1, "none", "fail", "fail")]
    add(db, xml(rows=rows))
    db.executemany("INSERT INTO hosts VALUES (?,?,?,?)", [("203.0.113.1", "a.google.com", 1, NOW), ("203.0.113.2", "b.google.com", 1, NOW), ("198.51.100.7", "mx.google.com", 0, NOW)])
    view = dmarc.overview(db, 30, "", NOW)
    assert (view["total"], view["passed"], view["todo"], view["report_count"]) == (101, 95, 2, 1)
    by_key = {s["key"]: s for s in view["sources"]}
    assert by_key["google.com"]["total"] == 95 and by_key["google.com"]["ip_count"] == 2                 # nom confirmé
    assert by_key["198.51.100.0/24"]["total"] == 5 and by_key["198.51.100.0/24"]["blocked"] == 2         # nom non confirmé : ne trompe pas
    assert "2001:db8::/64" in by_key and view["sources"][0]["todo"]
    assert sum(d["passed"] for d in view["timeline"]) == 95 and len(view["timeline"]) == 30
    dmarc.classify(db, "198.51.100.0/24", "spoof", NOW)
    dmarc.classify(db, "2001:db8::/64", "legit", NOW)
    view = dmarc.overview(db, 30, "exemple.fr", NOW)
    assert view["todo"] == 0 and view["spoofed"] == 5
    assert dmarc.rates(db, 30, NOW)["exemple.fr"] == {"total": 96, "rate": 99.0, "days": 1, "blockers": 1}
    dmarc.classify(db, "198.51.100.0/24", "none", NOW)
    assert dmarc.overview(db, 30, "", NOW)["todo"] == 1
    assert dmarc.overview(db, 30, "autre.fr", NOW)["total"] == 0
    with pytest.raises(dmarc.ReportError):
        dmarc.classify(db, "x'; DROP TABLE reports", "spoof")


def test_report_view_and_retention(db):
    ident = add(db, xml(rows=[row(count=1), row(count=9, dkim="fail", spf="fail")]))[0][0]["id"]
    view = dmarc.report_view(db, ident)
    assert view["records"][0]["count"] == 9 and view["record_count"] == 2 and view["passed"] == 1
    assert dmarc.purge(db, 100, NOW) == 0 and dmarc.purge(db, 100, NOW + 200 * DAY) == 1
    assert db.execute("SELECT count(*) FROM records").fetchone()[0] == 0
    with pytest.raises(dmarc.ReportError, match="introuvable"):
        dmarc.report_view(db, ident)


def test_names_are_resolved_later_and_failures_retried(tmp_path, monkeypatch):
    monkeypatch.setattr(dmarc, "DATABASE", tmp_path / "r.db")
    with dmarc.database() as db:
        add(db, xml(rows=[row("203.0.113.1"), row("203.0.113.2")]))

    def lookup(name, rtype):
        if name.startswith("2."):
            raise dnscheck.DnsError("muet")
        return {"PTR": ["mx.vrai.fr."], "A": ["203.0.113.1"]}.get(rtype, [])
    assert dmarc.update_names({}, 10, 5, NOW, dnscheck.Resolver(lookup=lookup)) == 1
    with dmarc.database() as db:
        assert dmarc.unresolved(db, 10, NOW) == ["203.0.113.2"]


# ------------------------------------------------------------------ courrier

def message(*attachments, subject="Report domain: exemple.fr", auth="gw.exemple.fr; dkim=pass; dmarc=pass (policy=reject) header.from=google.com"):
    m = EmailMessage()
    m["Authentication-Results"], m["From"], m["Subject"] = auth, "noreply@google.com", subject
    m.set_content("Rapport.")
    for data in attachments:
        m.add_attachment(data, maintype="application", subtype="gzip", filename="r.xml.gz")
    return m.as_bytes()


def test_a_mailed_report_is_stored_with_its_authenticity(db):
    assert dmarc.ingest(message(gzip.compress(xml())), db, CONF, NOW)["stored"]
    assert dmarc.ingest(message(gzip.compress(xml(rid="R2")), auth="gw.exemple.fr; dmarc=fail header.from=google.com"), db, CONF, NOW)["stored"]
    assert dmarc.ingest(message(gzip.compress(xml(rid="R3")), auth="gw.exemple.fr; none").replace(b"; none", b";\n\tnone"), db, CONF, NOW)["stored"]
    assert [r["verified"] for r in db.execute("SELECT verified FROM reports ORDER BY id")] == [1, 0, 1]
    bare = b"From: a@b.fr\nContent-Type: application/zip\nContent-Transfer-Encoding: base64\n\n" + __import__("base64").encodebytes(zipped(("a.xml", xml(rid="R4"))))
    assert dmarc.ingest(bare, db, CONF, NOW)["stored"]                                      # Google : le message est l'archive


def test_anything_else_is_noted_and_dropped(db, monkeypatch):
    nested = b"Content-Type: multipart/mixed; boundary=b\n\n" + b"--b\nContent-Type: multipart/mixed; boundary=b\n\n" * 3000
    for data in (message(), message(b"\x1f\x8bxxxx"), message(gzip.compress(xml(domain="ailleurs.fr"))), b"", b"\xff\xfe\x00" * 100, nested, message(subject="a" * 1000)):
        result = dmarc.ingest(data, db, CONF, NOW)
        assert result["stored"] == [] and result["refused"]
    kept = dmarc.overview(db, 30, "", NOW)["ignored"]
    assert kept and all(len(i["subject"]) <= 200 for i in kept)
    monkeypatch.setattr(dmarc, "MAX_MESSAGE", 50)
    assert dmarc.ingest(message(gzip.compress(xml())), db, CONF, NOW)["refused"] == ["message trop volumineux"]
    for _ in range(80):
        dmarc.ignore(db, "a", "b", "c", NOW)
    assert db.execute("SELECT count(*) FROM ignored").fetchone()[0] == dmarc.IGNORED_KEPT


def test_the_transport_never_bounces(tmp_path):
    """Code 0 : message traité ou abandonné. Code 75 : base indisponible, Postfix représentera le message."""
    program = Path(dmarc.__file__)
    script = ("import sys, runpy, pathlib; sys.path.insert(0, %r); import spambuntu_dmarc as d; d.DATABASE = pathlib.Path(sys.argv[1]); d.CONFIG = pathlib.Path(sys.argv[2]);"
              "d.drop_privileges = lambda: None; d.events.emit = lambda *a, **k: None; sys.exit(d.main(['ingest']))") % str(program.parent)
    (tmp_path / "c.json").write_text(json.dumps(CONF))

    def run(database, data):
        return subprocess.run([sys.executable, "-c", script, str(database), str(tmp_path / "c.json")], input=data, capture_output=True, env={**os.environ}).returncode
    fresh = xml(begin=int(time.time()) // DAY * DAY - DAY)
    assert run(tmp_path / "r.db", message(gzip.compress(fresh))) == 0
    assert run(tmp_path / "r.db", b"n'importe quoi") == 0
    assert run(tmp_path / "absent" / "r.db", message(gzip.compress(fresh))) == 75


# ------------------------------------------------------------------ envoi et dépôt

@pytest.mark.parametrize("output,expected", [
    ("Reporting collection has finished 1 dates processed, 3 reports: 3 completed, 0 failed", (1, 3, 0)),
    ("Reporting collection has finished 1 dates processed, 3 reports: 1 completed, 2 failed", (0, 1, 2)),
    ("No reports for 20261224", (1, 0, 0)), ("cannot connect to redis", (0, 0, 0)), ("", (0, 0, 0)),
])
def test_sending_result(output, expected):
    result = dmarc.run_sender(lambda *a, **k: SimpleNamespace(stdout=output, stderr=""))
    assert (result["ok"], result["sent"], result["failed"]) == expected and result["detail"]


def test_sending_without_rspamd():
    def missing(*a, **k):
        raise FileNotFoundError
    assert dmarc.run_sender(missing)["ok"] == 0


def test_uploads_are_bounded_and_erased(tmp_path, monkeypatch):
    monkeypatch.setattr(dmarc, "UPLOAD_DIR", tmp_path)
    path = tmp_path / ("dmarc-upload-" + "b" * 32)
    path.write_bytes(b"x")
    assert dmarc.read_upload("b" * 32) == b"x" and not path.exists()
    os.symlink("/etc/passwd", path)
    for bad in ("b" * 32, "../x", ""):
        with pytest.raises(dmarc.ReportError):
            dmarc.read_upload(bad)


# ------------------------------------------------------------------ assistant

import spambuntu_dmarcguide as guide  # noqa: E402

RUA = "rua=mailto:dmarc@exemple.fr"


def feed(db, days, rows=None, policy="none", first=0, org="google.com", sender="google.com", verified=1, pct=100, testing=""):
    """Un rapport par jour, du plus récent (hier) au plus ancien."""
    for i in range(first, first + days):
        data = xml(rows or [row(count=50)], rid=f"{org}-{sender}-{policy}-{i}", org=org, begin=BEGIN - i * DAY)
        data = data.replace(b"<p>none</p><pct>100</pct>", f"<p>{policy}</p><pct>{pct}</pct>{testing}".encode())
        dmarc.add_files(db, [data], "mail", ["exemple.fr"], verified, NOW, sender)


def situation(db, record=f"v=DMARC1; p=none; {RUA}", address="dmarc@exemple.fr", **conf):
    def lookup(name, rtype):
        if record is None:
            raise dnscheck.DnsError("muet")
        return [record] if record and name == "_dmarc.exemple.fr" and rtype == "TXT" else []
    return guide.run(db, {"domains": ["exemple.fr"], "receive": bool(address), "address": address, **conf}, NOW, dnscheck.Resolver(lookup=lookup))[0]


def failing(s):
    return [c["key"] for c in s["criteria"] if not c["ok"]]


def test_guide_first_steps(db):
    s = situation(db, "")
    assert s["stage"] == "start" and s["next"]["ready"] and s["next"]["value"] == f"v=DMARC1; p=none; {RUA}"
    assert situation(db, "v=DMARC1; p=none")["stage"] == "start"                    # observer sans rapports n'apprend rien
    s = situation(db)
    assert s["stage"] == "observe" and not s["next"]["ready"] and {"reports", "time", "volume", "rate"} == set(failing(s))


def test_guide_goes_from_none_to_reject(db):
    feed(db, 27)
    s = situation(db)
    assert failing(s) == ["time"] and not s["next"]["ready"]
    feed(db, 1, first=27)
    s = situation(db)
    assert s["next"]["ready"] and s["next"]["value"] == f"v=DMARC1; p=quarantine; {RUA}"          # jamais pct : retiré de la norme
    s = situation(db, f"v=DMARC1; p=quarantine; {RUA}")                               # à peine publié : on recommence à observer
    assert s["stage"] == "quarantine" and s["held"] == 0 and not s["next"]["ready"]
    db.execute("DELETE FROM reports")
    feed(db, 28, policy="quarantine")
    s = situation(db, f"v=DMARC1; p=quarantine; adkim=s; {RUA}")
    assert s["next"]["ready"] and s["next"]["value"] == f"v=DMARC1; p=reject; adkim=s; {RUA}"
    s = situation(db, f"v=DMARC1; p=reject; {RUA}")
    assert s["stage"] == "reject" and s["next"] is None and s["back"] is None


def test_guide_waits_for_every_source(db):
    feed(db, 30, [row(count=50), row(ip="198.51.100.5", count=5, dkim="fail", spf="fail")])
    s = situation(db)
    assert set(failing(s)) == {"known", "rate"} and s["unknown"][0]["key"] == "198.51.100.0/24" and s["impact"]["unknown"] == 150
    dmarc.classify(db, "198.51.100.0/24", "legit", NOW)
    s = situation(db)
    assert set(failing(s)) == {"fixed", "rate"} and "signature est jugée invalide" in s["fix"][0]["advice"]
    dmarc.classify(db, "198.51.100.0/24", "spoof", NOW)
    s = situation(db)
    assert s["next"]["ready"] and s["impact"] == {"legit": 0, "unknown": 0, "spoofed": 150}


def test_guide_ignores_scattered_noise(db):
    feed(db, 30, [row(count=500), *(row(ip=f"198.51.{i}.5", count=1 if i else 0, dkim="fail", spf="fail") for i in range(1, 6))])
    s = situation(db)
    assert s["next"]["ready"] and s["noise"] == 150


def test_forged_reports_never_make_the_guide_advance(db):
    feed(db, 30, org="google.com", sender="google.com", verified=0)                    # non conformes à DMARC
    feed(db, 30, org="google.com", sender="pirate.test")                               # conformes, mais pour un autre domaine que celui qu'ils annoncent
    feed(db, 30, org="google.com", sender="outlook.com")                               # une boîte que chacun peut ouvrir
    s = situation(db)
    assert not s["next"]["ready"] and {"reports", "time"} <= set(failing(s)) and s["refused"] == 30 and s["others"] == 60
    # Des rapports inventés, tous conformes, ne noient pas les échecs vus par un vrai destinataire.
    feed(db, 30, [row(count=5), row(ip="198.51.100.5", count=5, dkim="fail", spf="fail")], org="Microsoft", sender="microsoft.com")
    feed(db, 30, [row(count=900000)], org="yahoo", sender="pirate2.test")
    assert situation(db)["rate"] == 50.0


def test_forged_successes_do_not_turn_a_real_failure_into_noise(db):
    feed(db, 30, [row(count=990), row(ip="198.51.100.5", count=12, dkim="fail", spf="fail")])            # 98,8 % : seule la source inconnue bloque
    assert failing(situation(db)) == ["known"]
    feed(db, 30, [row(count=900000), row(ip="198.51.100.5", count=9000)], org="yahoo", sender="pirate.test")
    s = situation(db)
    assert failing(s) == ["known"] and not s["next"]["ready"] and s["noise"] == 0


def test_a_forged_report_never_asks_to_lower_the_policy(db):
    record = f"v=DMARC1; p=reject; {RUA}"
    feed(db, 28, [row(count=50), row(ip="198.51.100.5", count=50)], policy="reject")
    dmarc.classify(db, "198.51.100.0/24", "legit", NOW)
    feed(db, 28, [row(ip="198.51.100.5", count=5000, dkim="fail", spf="fail", disposition="reject")], policy="reject", sender="pirate.test")
    s = situation(db, record)
    assert s["back"] is None and s["fix"]                                       # le service reste affiché, sans conseil d'affaiblir la protection


@pytest.mark.parametrize("auth, verified, kept", [
    ("gw; dkim=none; dmarc=none; spf=pass (gw: domain of dmarc=pass@pirate.test designates 192.0.2.1 as permitted sender) smtp.mailfrom=dmarc=pass@pirate.test", 0, ""),
    ('gw; dkim=none; dmarc=none; spf=pass smtp.mailfrom="x; dmarc=pass"@pirate.test', 0, ""),
    ("gw; dkim=pass header.d=google.com; dmarc=pass (policy=reject) header.from=google.com; spf=pass smtp.mailfrom=google.com", 1, "google.com"),
    ("gw; none", 1, "")])
def test_the_proof_is_the_gateway_verdict_not_a_copied_address(db, auth, verified, kept):
    assert dmarc.ingest(message(gzip.compress(xml()), auth=auth), db, CONF, NOW)["stored"]
    assert tuple(db.execute("SELECT verified, sender FROM reports").fetchone()) == (verified, kept)


def test_guide_advises_to_step_back(db):
    feed(db, 28, [row(count=50), row(ip="198.51.100.5", count=10, dkim="fail", spf="fail", disposition="reject")], policy="reject")
    dmarc.classify(db, "198.51.100.0/24", "legit", NOW)
    s = situation(db, f"v=DMARC1; p=reject; {RUA}")
    assert s["back"]["value"] == f"v=DMARC1; p=quarantine; {RUA}" and s["back"]["lost"] == 280 and s["back"]["stage"] == "quarantine"


@pytest.mark.parametrize("record, stage, words", [
    (f"v=DMARC1; p=quarantine; t=y; {RUA}", "observe", "à l'essai"), (f"v=DMARC1; p=reject; pct=0; {RUA}", "quarantine", "à l'essai"),
    (f"v=DMARC1; p=quarantine; pct=25; {RUA}", "quarantine", "RFC 9989"), (f"v=DMARC1; p=bloque; {RUA}", "observe", "mal écrite"),
    ("v=DMARC1; p=reject; rua=mailto:ailleurs@tiers.test", "reject", "autre adresse"),
])
def test_guide_reads_unusual_records(db, record, stage, words):
    s = situation(db, record)
    assert s["stage"] == stage and any(words in n for n in s["notes"])
    if s["next"]:
        assert "pct" not in s["next"]["value"] and "t=y" not in s["next"]["value"]


def test_test_mode_days_do_not_count_as_enforcement(db):
    feed(db, 28, policy="quarantine", testing="<testing>y</testing>")
    s = situation(db, f"v=DMARC1; p=quarantine; {RUA}")
    assert s["held"] == 0 and not s["next"]["ready"]
    assert situation(db, f"v=DMARC1; p=quarantine; t=y; {RUA}")["held"] == 28


def test_guide_without_dns_publishes_nothing(db):
    feed(db, 30, policy="quarantine")
    s = situation(db, None)
    assert s["stage"] == "quarantine" and s["next"] is None and s["back"] is None and "DNS" in s["notes"][0]


@pytest.mark.parametrize("dkim, spf, words", [
    ("<domain>prestataire.test</domain><selector>s</selector><result>pass</result>", "<domain>prestataire.test</domain><result>pass</result>", "son propre domaine (prestataire.test)"),
    ("<domain></domain><result>none</result>", "<domain>rebond.test</domain><result>pass</result>", "SPF réussit pour rebond.test"),
    ("<domain></domain><result>none</result>", "<domain>exemple.fr</domain><result>fail</result>", "Rien ne prouve"),
])
def test_advice_depends_on_what_failed(db, dkim, spf, words):
    bad = (f"<record><row><source_ip>198.51.100.5</source_ip><count>50</count><policy_evaluated><disposition>none</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row>"
           f"<identifiers><header_from>exemple.fr</header_from></identifiers><auth_results><dkim>{dkim}</dkim><spf>{spf}</spf></auth_results></record>")
    feed(db, 5, [row(), bad])
    dmarc.classify(db, "198.51.100.0/24", "legit", NOW)
    assert words in situation(db)["fix"][0]["advice"]


def test_the_sender_of_a_report_is_kept(db):
    msg = EmailMessage()
    msg["Authentication-Results"], msg["From"], msg["Subject"] = "passerelle; dmarc=pass", "Google <noreply-dmarc-support@google.com>", "Report"
    msg.set_content("x")
    msg.add_attachment(gzip.compress(xml()), maintype="application", subtype="gzip", filename="r.xml.gz")
    dmarc.ingest(msg.as_bytes(), db, CONF, NOW)
    assert db.execute("SELECT sender, verified FROM reports").fetchone()[:] == ("google.com", 1)


def test_a_base_of_the_previous_version_gains_the_sender(tmp_path):
    import sqlite3
    old = sqlite3.connect(tmp_path / "old.db")
    old.executescript(dmarc.SCHEMA)
    old.close()
    with dmarc.database(tmp_path / "old.db") as connection:
        add(connection, xml())
        assert connection.execute("SELECT sender FROM reports").fetchone()[0] is None
