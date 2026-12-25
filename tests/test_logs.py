"""Statistiques et recherche dans le journal de Rspamd, et pages « tableau de bord » / « journal »."""
import gzip
import time

import pytest

import spambuntu_logs as logs
from test_mail import mailweb  # noqa: F401  (fixture)
from test_webui import auth, csrf, web  # noqa: F401  (fixtures)

SAMPLE = ("{stamp} #123(normal) <abc>; task; rspamd_task_write_log: id: <2026@vm>, qid: <6F8891904D5>, ip: 192.0.2.2, "
          "from: <{sender}>, (default: T (quarantine): [9.40/15.00] [QTEST(9.00){{}},MID_RHS_NOT_FQDN(0.50){{}},"
          "FROM_NO_DN(1.20){{}}]), len: 253, time: 2.5ms, dns req: 3, digest: <abc>, rcpts: <{rcpt}>, mime_rcpts: <{rcpt}>")


def line(sender="a@outside.test", rcpt="user@example.com", when=None, action="quarantine", flag="T", score="9.40"):
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(when or time.time() - 60))
    text = SAMPLE.format(stamp=stamp, sender=sender, rcpt=rcpt)
    return text.replace("T (quarantine): [9.40", f"{flag} ({action}): [{score}")


def test_parse_real_line():
    rec = logs.parse_line(line())
    assert rec["category"] == "quarantined" and rec["score"] == 9.4 and rec["limit"] == 15.0
    assert rec["sender"] == "a@outside.test" and rec["rcpts"] == ["user@example.com"]
    assert rec["qid"] == "6F8891904D5" and rec["ip"] == "192.0.2.2" and rec["size"] == 253
    assert rec["symbols"] == ["QTEST", "FROM_NO_DN"]          # seules les règles pesant au moins 1 point


def test_parse_ignores_other_lines():
    assert logs.parse_line("2026-11-11 12:00:00 #1(main) <x>; main; something else") is None
    assert logs.parse_line("") is None


def test_categories():
    for action, cat in (("no action", "delivered"), ("add header", "tagged"), ("reject", "rejected"), ("soft reject", "deferred")):
        assert logs.parse_line(line(action=action))["category"] == cat


def make_log(tmp_path):
    cur = tmp_path / "rspamd.log"
    cur.write_text("\n".join([line("new@x.test", action="reject"), line("ok@y.test", action="no action", score="0.1"), "bruit"]) + "\n")
    old = tmp_path / "rspamd.log.2.gz"
    with gzip.open(old, "wt") as fh:
        fh.write(line("old@z.test", when=time.time() - 3600 * 30) + "\n")
    return cur


def test_read_rotated_and_window(tmp_path):
    cur = make_log(tmp_path)
    assert len(logs.read_records(24, log_file=cur)) == 2
    senders = {r["sender"] for r in logs.read_records(72, log_file=cur)}
    assert senders == {"new@x.test", "ok@y.test", "old@z.test"}


def test_summary_and_search(tmp_path):
    recs = logs.read_records(72, log_file=make_log(tmp_path))
    s = logs.summarize(recs, 72)
    assert s["total"] == 3 and s["counts"]["rejected"] == 1 and s["counts"]["quarantined"] == 1 and s["counts"]["delivered"] == 1
    assert sum(sum(b[c] for c in logs.CATEGORIES) for b in s["timeline"]) == 3
    assert {t["name"] for t in s["top_sender_domains"]} == {"x.test", "z.test"}
    assert [r["sender"] for r in logs.search(recs, "Z.TEST")] == ["old@z.test"]
    assert [r["category"] for r in logs.search(recs, action="rejected")] == ["rejected"]
    assert len(logs.search(recs, limit=1)) == 1


def test_cli_rejects_bad_query(capsys):
    assert logs.main(["search", "--q", "a;rm -rf /"]) == 1
    assert "invalide" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        logs.main(["search", "--action", "nimportequoi"])


def test_cli_missing_log(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(logs, "LOG_FILE", tmp_path / "absent.log")
    monkeypatch.setattr(logs, "read_records", lambda hours, **k: [])
    assert logs.main(["summary", "--hours", "99999"]) == 0
    assert '"total": 0' in capsys.readouterr().out


@pytest.fixture
def statsweb(mailweb):
    calls = mailweb.stats_calls = []

    def runner(args):
        calls.append(args)
        return {"ok": True, "records": [{"ts": 1700000000, "category": "rejected", "score": 20.0, "sender": "<script>x</script>@e.test", "qid": "AAAAAA1", "mid": "m@e.test", "threat": "phish",
                                         "rcpts": ["a@b.test"], "ip": "1.2.3.4", "symbols": ["QTEST"]}], "count": 1, "csv": "date;x\n"}

    mailweb.app.config["STATS_RUNNER"] = runner
    return mailweb


def test_journal_page(statsweb):
    html = statsweb.client.get("/journal?q=e.test&action=rejected&hours=72").get_data(as_text=True)
    assert "<script>x" not in html and "&lt;script&gt;" in html
    assert statsweb.stats_calls[-1] == ["search", "--hours", "72", "--limit", "500", "--q", "e.test", "--action", "rejected"]
    assert "Hameçonnage" in html and "/menaces/message?ident=AAAAAA1" in html


def test_journal_sanitizes_input(statsweb):
    html = statsweb.client.get("/journal?q=a;b|c&action=x&hours=99999").get_data(as_text=True)
    assert "Recherche invalide" in html
    assert statsweb.stats_calls[-1] == ["search", "--hours", "24", "--limit", "500"]


def test_journal_export_and_deep_history(statsweb):
    r = statsweb.client.get("/journal/export.csv?hours=2160&menace=phish&pays=fr&smin=-2")
    assert r.status_code == 200 and "attachment" in r.headers["Content-Disposition"]
    assert statsweb.stats_calls[-1] == ["export", "--hours", "2160", "--threat", "phish", "--country", "FR", "--min-score=-2.0"]
    statsweb.client.get("/journal?q=-x&menace=inconnu&pays=FRA")
    assert statsweb.stats_calls[-1] == ["search", "--hours", "24", "--limit", "500", "--q=-x"]             # une valeur ne devient jamais une option


def test_saved_filters(statsweb, tmp_path):
    statsweb.app.config["CONSOLE_DIR"] = str(tmp_path)
    post = lambda path, **data: statsweb.client.post(path, data={**data, "csrf_token": csrf(statsweb.client, "/journal")})      # noqa: E731
    post("/journal/filtres", name="Mes <b>filtres</b>", menace="phish")
    post("/journal/filtres", name="Vide")
    assert not (tmp_path / "journal-filters.json").exists()
    r = post("/journal/filtres", name="Hameçonnage du mois", menace="phish", hours="720", page="4")
    assert r.status_code == 302 and "menace=phish" in r.headers["Location"]
    html = statsweb.client.get("/journal?menace=phish&hours=720").get_data(as_text=True)
    assert "Hameçonnage du mois" in html and "Enregistrer ce filtre" not in html
    post("/journal/filtres/supprimer", name="Hameçonnage du mois")
    assert "Hameçonnage du mois" not in statsweb.client.get("/journal").get_data(as_text=True)


def test_journal_requires_login(web):
    assert web.client.get("/journal").status_code == 302
