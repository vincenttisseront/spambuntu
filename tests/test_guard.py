"""Comptes compromis : ce que dit le journal de Postfix, volumes et rejets, filtres Sieve, mise en attente, décisions, entrées hostiles."""
import json
import re
import subprocess
import time
from types import SimpleNamespace

import pytest

from test_nodes import (  # noqa: F401  (fixtures)
    SENT, alerts, auditlog, authority, box, boxes, flow, gateway, link, nodes, server,
)
from test_webui_boxes import admin, node  # noqa: F401  (fixtures)

import spambuntu_boxes_guard as guard  # noqa: E402  (chemins ajoutés par test_nodes)
import spambuntu_boxes_sieve as sieve  # noqa: E402

NOW = 1_800_000_000
JEAN, ZOE = "jean@exemple.fr", "zoe@autre.fr"


class Log:
    """Journal de Postfix, dans le format relevé sur un vrai nœud."""

    def __init__(self):
        self.rows, self.n = [], 0

    def add(self, name, text, t):
        self.n += 1
        self.rows.append((("postfix/" + name, text), int(t), f"c{self.n}"))

    def mail(self, account, rcpts, t=NOW - 60, status="sent", qid=None, queued=True):
        self.n += 1
        qid = qid or f"{self.n:05X}2CE4AC"
        self.add("submission/smtpd", f"{qid}: client=poste[192.0.2.9], sasl_method=PLAIN, sasl_username={account}", t)
        self.add("cleanup", f"{qid}: message-id=<x@client.test>", t)
        if queued:
            self.add("qmgr", f"{qid}: from=<{account}>, size=485, nrcpt={len(rcpts)} (queue active)", t)
            for r in rcpts:
                self.add("passerelle/smtp", f"{qid}: to=<{r}>, relay=10.0.0.2[10.0.0.2]:25, delay=0.1, delays=0/0/0/0.1, dsn={'2.0.0' if status == 'sent' else '5.7.1'}, status={status} (x)", t)
        return qid

    def refused(self, account, t=NOW - 60, code="550"):
        self.add("submission/smtpd", f"NOQUEUE: reject: RCPT from poste[192.0.2.9]: {code} 5.1.1 <i@x.fr>: Recipient address rejected: User unknown; from=<{account}> to=<i@x.fr> proto=ESMTP helo=<p> "
                                     f"sasl_method=PLAIN sasl_username={account}", t)

    def notice(self, to, t=NOW - 60, mid="20261226130830.17B3086B@passerelle.exemple.fr", sender=""):
        self.n += 1
        qid = f"{self.n:05X}2CEB69"
        self.add("cleanup", f"{qid}: message-id=<{mid}>", t)
        self.add("qmgr", f"{qid}: from=<{sender}>, size=3600, nrcpt=1 (queue active)", t)
        self.add("lmtp", f"{qid}: to=<{to}>, relay=n[private/dovecot-lmtp], delay=0.02, delays=0/0/0/0, dsn=2.0.0, status=sent (250 2.0.0 Saved)", t)


@pytest.fixture
def watch(box, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr(guard, "VMAIL", tmp_path / "vmail")
    monkeypatch.setattr(boxes, "POSTFIX_DIR", tmp_path / "postfix")
    ns = SimpleNamespace(book=None, told=[], log=Log(), postfix=box.postfix, home=tmp_path / "vmail" / "exemple.fr" / "jean", table=tmp_path / "postfix" / "held")
    (ns.home / "sieve").mkdir(parents=True)
    ns.stdin = []

    def run(cmd, **kw):
        ns.stdin.append((cmd, kw.get("input")))
        return box.postfix(cmd)

    def set_(**values):
        flow.store({**flow.DEFAULTS, "guard": {**flow.GUARD, "enabled": True, **values}}, None)
    ns.set = set_
    set_(recipients_hour=20, rejects_hour=5)
    ns.book = guard.Book()

    def scan(now=NOW):
        rows, ns.log.rows = ns.log.rows, []
        return guard.scan(ns.book, now, iter(rows), run, lambda subject, lines: ns.told.append((subject, lines)) or True)
    ns.scan = scan
    ns.open = lambda: [(a["account"], a["kind"]) for a in guard.listing(ns.book, run)["open"]]
    ns.held = lambda: [h["account"] for h in guard.listing(ns.book, run)["held"]]
    def decide(now=NOW, **payload):
        rows, ns.log.rows = ns.log.rows, []
        return guard.decide({"actor": "admin", **payload}, ns.book, now, run, iter(rows))
    ns.decide = decide

    def script(text):
        (ns.home / "sieve" / "s.sieve").write_text(text)
        (ns.home / ".dovecot.sieve").unlink(missing_ok=True)
        (ns.home / ".dovecot.sieve").symlink_to("sieve/s.sieve")
    ns.script = script
    return ns


def people(n, start=0):
    return [f"p{i}@dehors.test" for i in range(start, start + n)]


# --------------------------------------------------------------------------- volumes

def test_off_by_default_nothing_is_read(gateway, watch):  # noqa: F811
    assert flow.validate({})["guard"] == {"enabled": False, "hold": False, "recipients_hour": 200, "rejects_hour": 20, "allow": []}
    flow.store(flow.DEFAULTS, None)
    watch.log.mail(JEAN, people(500))
    assert watch.scan()["open"] == 0 and not watch.told and watch.book.total("SELECT COUNT(*) FROM mails") == 0


def test_mass_mailing_alerts_once_and_blocks_nothing(gateway, watch):  # noqa: F811
    watch.log.mail(ZOE, people(19))
    watch.log.mail(JEAN, people(12))
    watch.log.mail(JEAN.upper(), people(8, 12))
    watch.scan()
    watch.log.mail(JEAN, people(5, 30))
    watch.scan(NOW + 30)
    assert watch.open() == [(JEAN, "volume")] and watch.held() == [] and watch.table.read_text() == ""
    ((subject, lines),) = watch.told
    assert subject == "Compte à vérifier" and "20 destinataires en une heure (2 messages), dont 20 à qui" in lines[0] and "attente" not in " ".join(lines)
    text = guard.listing(watch.book)["open"][0]["text"]
    assert text.startswith("25 destinataires")
    assert not [c for c in watch.postfix.calls if c[0] == "postsuper"]
    assert [(e, d["account"]) for e, _, d in gateway.events()] == [("guard.alert", JEAN)]
    raw = (boxes.STATE_DIR / "guard" / "guard.db").read_bytes() + (boxes.STATE_DIR / "guard" / "guard.db-wal").read_bytes()
    assert b"dehors.test" not in raw                                              # aucun correspondant en clair


def test_retries_and_old_mail_are_not_counted(gateway, watch):  # noqa: F811
    qid = watch.log.mail(JEAN, people(15))
    for _ in range(5):
        watch.log.add("qmgr", f"{qid}: from=<{JEAN}>, size=485, nrcpt=15 (queue active)", NOW - 30)
    watch.log.mail(JEAN, people(15), NOW - 4000)
    watch.scan()
    assert watch.open() == []


def test_unusual_volume_after_a_week_of_history(gateway, watch):  # noqa: F811
    watch.set(recipients_hour=1000)
    for account in (JEAN, ZOE):
        watch.log.mail(account, people(8), NOW - 8 * 86400)
    watch.scan(NOW - 8 * 86400 + 60)
    watch.log.mail(JEAN, people(60, 100))
    watch.log.mail(ZOE, people(8) * 7)                                            # gros envoi, mais à des correspondants connus
    watch.scan()
    assert watch.open() == [(JEAN, "volume")]
    assert "maximum habituel est de 8" in guard.listing(watch.book)["open"][0]["text"]


def test_no_unusual_alert_while_learning(gateway, watch):  # noqa: F811
    watch.set(recipients_hour=1000)
    watch.log.mail(JEAN, people(100))
    watch.scan()
    assert watch.open() == []


def test_announced_mailing_is_allowed(gateway, watch):  # noqa: F811
    watch.set(recipients_hour=20, rejects_hour=5, hold=True, allow=[{"account": JEAN, "until": NOW + 1000, "limit": 100}, {"account": ZOE, "until": NOW - 1}])
    for account in (JEAN, ZOE):
        watch.log.mail(account, people(50))
    watch.scan()
    assert watch.open() == [(ZOE, "volume")] and watch.held() == [ZOE]             # autorisation expirée
    for _ in range(6):
        watch.log.refused(JEAN)
    watch.scan()
    assert (JEAN, "rejects") in watch.open() and watch.held() == [ZOE]             # des adresses périmées dans une lettre annoncée : alerte, sans la retenir
    watch.log.mail(JEAN, people(60, 100))
    watch.scan()
    assert (JEAN, "volume") in watch.open() and watch.held() == [JEAN, ZOE]        # au-delà du plafond annoncé


# --------------------------------------------------------------------------- rejets

def test_refused_addresses(gateway, watch):  # noqa: F811
    watch.set(recipients_hour=1000, rejects_hour=5, hold=True)
    for _ in range(3):
        watch.log.refused(JEAN)
    watch.log.refused(JEAN, code="450")                                           # refus temporaire
    watch.log.mail(JEAN, ["a@x.fr"], status="bounced")
    watch.scan()
    assert watch.open() == []
    watch.log.refused(JEAN)
    watch.scan()
    assert watch.open() == [(JEAN, "rejects")] and watch.held() == [JEAN]


def test_forged_notices_never_block_an_account(gateway, watch):  # noqa: F811
    watch.set(recipients_hour=1000, rejects_hour=5, hold=True)
    for _ in range(50):
        watch.log.notice(JEAN)
    watch.scan()
    assert watch.open() == []                                                     # il n'a rien envoyé : ce ne sont pas ses rejets
    watch.log.mail(JEAN, people(7))
    watch.scan()
    assert watch.open() == [(JEAN, "rejects")] and watch.held() == []
    assert guard.listing(watch.book)["open"][0]["text"].startswith("7 adresses")


def test_absence_replies_are_not_refusals(gateway, watch):  # noqa: F811
    watch.log.mail(JEAN, people(15))
    for _ in range(15):
        watch.log.notice(JEAN, mid="dovecot-sieve-1798290977-5985-0@boites")
        watch.log.notice(JEAN, sender="x@y.fr")
    watch.scan()
    assert watch.open() == []


# --------------------------------------------------------------------------- mise en attente

def queued(qid, name="deferred", arrival=NOW - 60):
    return {"queue_id": qid, "queue_name": name, "arrival_time": arrival, "recipients": [{"address": "x@y.fr"}]}


def test_hold_release_and_delete(gateway, watch):  # noqa: F811
    watch.set(recipients_hour=20, rejects_hour=5, hold=True)
    watch.postfix.filter = flow.TRANSPORT
    mine, other = watch.log.mail(JEAN, people(30)), watch.log.mail(ZOE, people(3))
    watch.postfix.queue = [queued(mine), queued(other), queued("AAAAAA2CE4AC"), queued(mine, arrival=NOW - 5000), queued("ALL"), {"queue_id": 5, "recipients": []}]
    watch.scan()
    assert watch.held() == [JEAN] and watch.table.read_text() == f"{JEAN} HOLD Envois du compte en attente\n"
    assert (["postsuper", "-h", "-"], mine + "\n") in watch.stdin                 # les siens seulement
    assert "Rien n'est perdu" in " ".join(watch.told[0][1])
    later = watch.log.mail(JEAN, people(2), NOW + 10, queued=False)
    watch.postfix.queue = [queued(mine, "hold"), queued(later, "hold", NOW + 10), queued(other, "hold")]
    watch.scan(NOW + 60)
    assert guard.listing(watch.book, watch.postfix)["held"][0]["messages"] == 2
    assert "2 message(s)" in watch.decide(NOW + 100, action="release", account=JEAN)["message"]
    assert (["postsuper", "-H", "-", "hold"], f"{mine}\n{later}\n") in watch.stdin and watch.table.read_text() == ""
    watch.postfix.queue = []
    watch.scan(NOW + 160)
    assert watch.held() == []                                                     # ce que l'administrateur vient de relâcher ne le remet pas en attente
    watch.decide(NOW + 200, action="hold", account=ZOE)
    with pytest.raises(guard.GuardError):
        watch.decide(NOW + 200, action="hold", account=ZOE)
    watch.postfix.queue = [queued(other, "hold")]
    watch.decide(NOW + 210, action="delete", account=ZOE)
    assert (["postsuper", "-d", "-", "hold"], other + "\n") in watch.stdin and watch.held() == []
    assert not [c for c, _ in watch.stdin if "ALL" in c]
    names = [(e, a) for e, a, _ in gateway.events() if e != "guard.alert"]
    assert names == [("guard.hold", "systeme"), ("guard.release", "admin"), ("guard.hold", "admin"), ("guard.delete", "admin")]
    assert all(e in auditlog.LABELS for e, _ in names)


def test_nothing_stays_on_hold_for_ever(gateway, watch):  # noqa: F811
    """Un envoi retenu depuis le dernier passage, ou pendant que la surveillance est coupée, est relâché comme les autres."""
    watch.set(enabled=False)
    watch.decide(action="hold", account=JEAN)
    first = watch.log.mail(JEAN, people(1), NOW + 10, queued=False)
    watch.scan(NOW + 60)
    second = watch.log.mail(JEAN, people(1), NOW + 70, queued=False)                       # pas encore lu par un passage
    unlogged = {**queued("ZZZZZ2CE4AC", "hold", NOW + 71), "sender": JEAN}
    watch.postfix.queue = [queued(first, "hold", NOW + 10), queued(second, "hold", NOW + 70), unlogged, {**queued("YYYYY2CE4AC", "hold", NOW + 71), "sender": ZOE}]
    assert "3 message(s)" in watch.decide(NOW + 80, action="release", account=JEAN)["message"]
    assert (["postsuper", "-r", "-", "hold"], f"{first}\n{second}\nZZZZZ2CE4AC\n") in watch.stdin       # sans filtrage interne : remis en circuit, sans détour
    late = watch.log.mail(JEAN, people(1), NOW + 90, queued=False)                         # connexion ouverte avant la décision
    watch.postfix.queue = [queued(late, "hold", NOW + 90)]
    watch.set()
    watch.scan(NOW + 120)
    assert (["postsuper", "-r", "-", "hold"], late + "\n") in watch.stdin


def forged(end, cut=False):
    start = "NOQUEUE: reject: RCPT from x[203.0.113.9]: 554 5.7.1 <x[203.0.113.9]>: Client host rejected: Access denied; from=<a@x.test> to=<"
    return start + "A" * (2000 - len(start) - len(end)) + end if cut else start + end


def test_nobody_writes_a_colleague_s_name_in_the_log(gateway, watch):  # noqa: F811
    """Lignes relevées sur un vrai Postfix 3.10 : ligne coupée à 2000 caractères (sans authentification), paramètre AUTH= d'un collègue."""
    name = f" sasl_method=PLAIN sasl_username={JEAN}"
    for text in (forged(name, cut=True), forged(f'"x{name}"@y.test> proto=ESMTP helo=<p>'), forged(f'"x helo=<p>{name}"@y.test> proto=ESMTP helo=<p>')):
        assert not guard.REFUSED_RE.match(text) or len(text) >= guard.CUT
        for _ in range(9):
            watch.log.add("submission/smtpd", text, NOW - 60)
    for n, author in enumerate((f"<x, sasl_username={JEAN}, sasl_sender=z>", f'"x, sasl_username={JEAN}')):
        for i in range(9):
            watch.log.add("submission/smtpd", f"{n}{i}AAA2CE4AC: client=p[192.0.2.9], sasl_method=PLAIN, sasl_username={ZOE}, sasl_sender={author}", NOW - 60)
            watch.log.add("submission/smtpd", f"NOQUEUE: reject: RCPT from p[192.0.2.9]: 550 5.1.1 <i@x.fr>: User unknown; from=<{ZOE}> to=<i@x.fr> proto=ESMTP helo=<p> sasl_method=PLAIN "
                                              f"sasl_username={ZOE} sasl_sender={author}", NOW - 60)
    watch.scan()
    assert watch.book.total("SELECT COUNT(*) FROM facts WHERE account=?", JEAN) == 0
    assert watch.book.total("SELECT COUNT(*) FROM mails WHERE account=?", JEAN) == 0 and watch.book.total("SELECT COUNT(*) FROM mails WHERE account=?", ZOE) == 18


def test_the_answer_of_a_server_is_not_a_result(gateway, watch):  # noqa: F811
    qid = watch.log.mail(JEAN, [])
    for i in range(9):
        watch.log.add("passerelle/smtp", f"{qid}: to=<p{i}@x.fr>, relay=g[10.0.0.2]:25, conn_use=2, delay=0.1, delays=0/0/0/0.1, dsn=2.0.0, status=sent (250 ok, relay=x, delay=1, delays=1, "
                                         "dsn=5.0.0, status=bounced)", NOW - 60)
    watch.log.add("passerelle/smtp", f"{qid}: to=<a@x.fr>, orig_to=<b@x.fr>, relay=none, delay=0.1, delays=0/0/0/0.1, dsn=5.1.1, status=bounced (x)", NOW - 60)
    watch.scan()
    assert watch.book.total("SELECT COUNT(*) FROM facts WHERE kind='refused'") == 1


@pytest.mark.parametrize("text, want", [
    ('set "x" "a@b.c"; redirect "${x}";', "${x}"), ('require "encoded-character"; redirect "a${hex:40}b.c";', "a@b.c"),
    ('redirect text: # jean@exemple.fr\na@b.c\n.\n;', "a@b.c"), ('redirect "\\"jean@exemple.fr\\" <a@b.c>";', "a@b.c"), ('redirect "a@b.c (jean@exemple.fr)";', "a@b.c"),
    ('redirect "\\"x y\\"@b.c";', '"x y"@b.c'), ('notify :message "m" "mailto:a@b.c";', "a@b.c"), ('notify "mailto:jean@exemple.fr?cc=a@b.c";', "a@b.c"),
    ("if false { stop; }\n" * 9000 + 'redirect "a@b.c";', sieve.TOO_LONG),
])
def test_a_filter_cannot_hide_where_it_sends(text, want):
    """Ces procédés, « cc= » excepté, ont été essayés sur un vrai nœud (Dovecot 2.4.2) : le message est bien parti."""
    assert [(f["kind"], f["target"]) for f in sieve.findings(text, ["exemple.fr"])] == [("forward", want)]


def test_local_destinations_and_partial_rules():
    for text in ('redirect "Jean <jean@exemple.fr>";', 'notify "mailto:jean@exemple.fr?body=x";', 'if allof(header :contains "from" "x", header :matches "subject" "*") { discard; }'):
        assert sieve.findings(text, ["exemple.fr"]) == []
    assert sieve.findings('if header :matches "subject" "*" { discard; }', []) == [{"kind": "hide", "target": "supprimé", "always": True}]


def test_included_filters_are_read(watch):
    (watch.home / "sieve" / "autre.sieve").write_text('require "include"; include "s"; include "../../x"; redirect "a@b.c";')
    watch.script('require "include"; include :personal "autre"; include "absent";')
    assert sieve.redirects(sieve.read_active(str(watch.home))) == ["a@b.c"]


def test_postfix_refusal_is_reported(gateway, watch):  # noqa: F811
    watch.postfix.fail = "reload"
    with pytest.raises(guard.GuardError, match="Rechargement"):
        watch.decide(action="hold", account=JEAN)
    watch.postfix.fail = ""
    assert watch.decide(action="release", account=JEAN)["ok"]


@pytest.mark.parametrize("payload", [{}, {"action": "x", "account": JEAN}, {"action": "hold"}, {"action": "hold", "account": "x@y.fr"}, {"action": "hold", "account": ["a"]}, {"action": "release", "account": JEAN},
                                     {"action": "ack"}, {"action": "ack", "id": True}, {"action": "ack", "id": "1"}, {"action": "ack", "id": 99}])
def test_unknown_decisions_are_refused(gateway, watch, payload):  # noqa: F811
    with pytest.raises(guard.GuardError):
        watch.decide(**payload)
    assert not watch.table.exists()


def test_acknowledged_volume_does_not_come_back(gateway, watch):  # noqa: F811
    watch.log.mail(JEAN, people(30))
    watch.scan()
    watch.decide(action="ack", id=guard.listing(watch.book)["open"][0]["id"])
    watch.scan(NOW + 60)
    assert watch.open() == []
    watch.log.mail(JEAN, people(30, 50), NOW + 100)
    watch.scan(NOW + 120)
    assert watch.open() == [(JEAN, "volume")] and len(watch.told) == 2


def test_table_follows_the_database(gateway, watch):  # noqa: F811
    watch.decide(action="hold", account=JEAN)
    watch.table.write_text("")                                                    # retour arrière, restauration
    flow.store(flow.DEFAULTS, None)                                               # surveillance coupée : l'attente demeure jusqu'à une décision
    assert watch.scan()["held"] == 1 and JEAN in watch.table.read_text()


# --------------------------------------------------------------------------- filtres

def test_filters_are_reported_until_accepted(gateway, watch):  # noqa: F811
    watch.set(hold=True)
    watch.script('require ["copy"];\nredirect :copy "moi@perso.test";\nif header :contains "subject" ["Facture"] { discard; }')
    watch.scan()
    assert sorted(watch.open()) == [(JEAN, "forward"), (JEAN, "hide")] and watch.held() == []       # une redirection est souvent légitime : jamais d'attente
    assert "tout le courrier à moi@perso.test" in " ".join(watch.told[0][1]) and len(watch.told) == 1
    ident = next(a["id"] for a in guard.listing(watch.book)["open"] if a["kind"] == "forward")
    assert "accepté" in watch.decide(action="ack", id=ident)["message"]
    watch.scan(NOW + 60)
    assert watch.open() == [(JEAN, "hide")] and len(watch.told) == 1
    watch.script('redirect "moi@perso.test"; redirect "autre@pirate.test";')
    watch.scan(NOW + 120)
    assert watch.open() == [(JEAN, "forward")] and "autre@pirate.test" in watch.told[1][1][0]        # nouvelle destination : signalée
    assert [a["actor"] for a in guard.listing(watch.book)["done"]] == ["filtre retiré", "admin"]


@pytest.mark.parametrize("text, want", [
    ('redirect "a@exemple.fr";', []), ('redirect "A@Dehors.test";', [("forward", "a@dehors.test", True)]),
    ('if header :is "from" "x@y.fr" { redirect "a@dehors.test"; }', [("forward", "a@dehors.test", False)]),
    ('if true { discard; stop; }', [("hide", "supprimé", True)]), ('if anyof (true) { fileinto "RSS Feeds"; }', [("hide", "dossier RSS Feeds", True)]),
    ('if header :contains "from" "news@x" { fileinto "Trash"; }', []), ('if header :contains "from" "news@x" { fileinto "Lettres"; }', []),
    ('if header :contains "subject" "Mot de passe" { fileinto "Archive/Trash"; }', [("hide", "dossier Archive/Trash", False)]),
    ('if header :contains "subject" "virement" { fileinto "Compta"; }', []),
    ('setflag "\\\\Seen"; keep;', [("hide", "marqué comme lu", True)]),
    ('# redirect "a@b.c";\n/* redirect "a@b.c"; */ keep;', []), ('vacation text:\nredirect "a@b.c";\n.\n;', []), ('vacation "redirect \\"a@b.c\\";";', []),
    ('if false { keep; } else { redirect "a@b.c"; }', [("forward", "a@b.c", False)]), ("", []), ("}}}};;;{{{", []), ('redirect;redirect "";redirect "x";', []), ('redirect "a@b.c', []),
])
def test_reading_a_filter(text, want):
    assert [(f["kind"], f["target"], f["always"]) for f in sieve.findings(text, ["exemple.fr"])] == want


def test_hostile_filter_is_read_in_linear_time():
    started = time.monotonic()
    for text in ("/*" * 400_000, '"\\' * 400_000, "text:\n" * 150_000, "{" * 900_000, 'if x "facture" {' * 60_000, 'redirect "' + "a" * 900_000 + '@b.c";'):
        sieve.findings(text, [])
    assert time.monotonic() - started < 10


# --------------------------------------------------------------------------- journal hostile

def test_forged_lines_are_ignored(gateway, watch):  # noqa: F811
    for name, text in (
        ("submission/smtpd", "ABCDEF1: client=x[1.2.3.4], sasl_method=PLAIN, sasl_username=inconnu@exemple.fr"),
        ("submission/smtpd", f"NOQUEUE: reject: RCPT from x[1.2.3.4]: 550 5.1.1 <a>: x; from=<a> to=<sasl_username={JEAN}> proto=ESMTP helo=<x>"),
        ("smtpd", f"NOQUEUE: reject: RCPT from x[1.2.3.4]: 550 5.1.1 <sasl_username={JEAN}>: refus; from=<a> to=<b> proto=ESMTP helo=<sasl_username={JEAN}>"),
        ("qmgr", "ABCDEF1: from=<>, size=1, nrcpt=99999999999999999999 (queue active)"), ("qmgr", "x" * 5000), ("smtp", ""), ("lmtp", "ABCDEF1: to=<"),
    ):
        for _ in range(10):
            watch.log.add(name, text, NOW - 5)
    watch.scan()
    assert watch.open() == [] and watch.book.total("SELECT COUNT(*) FROM facts") == 0


def test_only_lines_written_by_postfix_count(monkeypatch):
    monkeypatch.setattr(guard.pwd, "getpwnam", lambda name: SimpleNamespace(pw_uid=102))
    base = {"SYSLOG_IDENTIFIER": "postfix/qmgr", "MESSAGE": "bon", "__REALTIME_TIMESTAMP": "5000000", "__CURSOR": "c"}
    rows = [{**base, "_UID": "102"}, {**base, "_UID": "0"}, {**base, "_UID": "996"}, base, {**base, "_UID": "102", "SYSLOG_IDENTIFIER": "dovecot"}, {**base, "_UID": "102", "MESSAGE": [1, 2]},
            {"_UID": "102"}]
    text = "\n".join(["{", "[]", *map(json.dumps, rows)]) + "\n"
    made = []

    def spawn(cmd, **kw):
        made.append(cmd)
        return subprocess.Popen(["printf", "%s", text], **kw)
    assert [line for line, *_ in guard.journal("s=1", spawn) if line[0]] == [("postfix/qmgr", "bon")] * 2
    assert made[0][-1] == "--after-cursor=s=1"
    with pytest.raises(guard.GuardError):                                         # curseur perdu : scan() repart de la dernière heure
        list(guard.journal("s=1", lambda cmd, **kw: subprocess.Popen(["false"], **kw)))
    assert list(guard.journal(None, lambda cmd, **kw: subprocess.Popen(["false"], **kw))) == []


def test_old_data_is_purged(gateway, watch):  # noqa: F811
    watch.log.mail(JEAN, people(3), NOW - 50 * 86400)
    watch.scan(NOW - 50 * 86400 + 60)
    watch.scan(NOW)
    assert [watch.book.total(f"SELECT COUNT(*) FROM {t}") for t in ("mails", "facts", "hours", "known")] == [0, 0, 0, 3]


# --------------------------------------------------------------------------- passerelle, console

def test_the_gateway_learns_numbers_only(gateway, watch, monkeypatch):  # noqa: F811
    watch.set(recipients_hour=20, hold=True)
    watch.log.mail(JEAN, people(30))
    watch.scan()
    cfg = boxes.load_config()
    sent = link.courrier(cfg)
    assert sent == {"internal": "off", "waiting": 0, "alerts": 1, "held": 1}
    row = nodes.clean_report({**SENT, "courrier": {**sent, "compte": JEAN}})
    assert row["courrier"] == sent
    limits = alerts.section_module().validate({})
    (found,) = [p for p in nodes.problems({**row, "name": "boites", "online": True, "created": NOW, "backup": {"state": "", "at": 0}, "certificates": []}, limits, NOW) if p[0] == "compromise"]
    assert found[2] == "critical" and JEAN not in json.dumps(found) and "compromise" in limits["checks"]
    for raw in (None, [], {"internal": "<b>", "alerts": -1, "held": "9", "waiting": True}, {"internal": ["off"]}):
        assert nodes.clean_report({"courrier": raw})["courrier"] == {"internal": "", "waiting": 0, "alerts": 0, "held": 0}


def test_guard_page(admin, tmp_path):  # noqa: F811
    calls = []
    data = {"ok": True, "started": 1, "held": [{"account": "zoe@exemple.fr", "since": NOW, "actor": "systeme", "messages": 4}],
            "open": [{"id": 7, "account": "jean@exemple.fr", "kind": "forward", "first": NOW, "last": NOW, "actor": "", "label": "Filtre", "text": "Un filtre <b>x</b>"}], "done": []}

    def tool(program, args, timeout=60, stdin=None):
        calls.append((program, args, json.loads(stdin) if stdin else None))
        return data if args == ["list"] else {"ok": True, "message": "Fait"}
    admin.app.config["TOOL_RUNNER"] = tool
    assert "Rien à vérifier" not in admin.get("/protection/comptes") and not calls                   # désactivé : le programme n'est pas appelé
    conf = tmp_path / "courrier.json"
    conf.write_text(json.dumps({"guard": {"enabled": True, "allow": [{"account": "jean@exemple.fr", "until": 1000, "limit": 5, "note": "<i>lettre</i>"}]}}))
    page = admin.get("/protection/comptes")
    assert "4 message(s) attendent" in page and "Accepter ce filtre" in page and "terminé" in page and "<b>x</b>" not in page and "<i>lettre" not in page and not re.search(r"\sstyle=|\son\w+=", page)
    admin.post("/protection/comptes", enabled="on", recipients_hour="300", rejects_hour="abc")
    assert calls[-1][2]["guard"] == {"enabled": True, "hold": False, "recipients_hour": 300, "rejects_hour": -1}       # refusé par le programme root, avec son explication
    with pytest.raises(flow.FlowError):
        flow.validate({"guard": calls[-1][2]["guard"]})
    admin.post("/protection/comptes/autoriser", account="zoe@exemple.fr", until="2027-01-31", limit="500", note="Vœux")
    allow = calls[-1][2]["guard"]["allow"]
    assert [a["account"] for a in allow] == ["jean@exemple.fr", "zoe@exemple.fr"] and time.strftime("%Y-%m-%d %H", time.localtime(allow[1]["until"])) == "2027-02-01 00"
    flow.validate({"guard": {"allow": allow}})
    count = len(calls)
    admin.post("/protection/comptes/autoriser", account="zoe@exemple.fr", until="31/01/2027")
    assert len([c for c in calls[count:] if c[1] == ["set"]]) == 0
    admin.post("/protection/comptes/retirer", account="jean@exemple.fr")
    assert calls[-1][2]["guard"]["allow"] == []
    admin.post("/protection/comptes/decider", action="ack", id="7")
    assert calls[-1][:2] == ("spambuntu-boxes-guard", ["decide"]) and calls[-1][2]["id"] == 7
    count = len(calls)
    admin.post("/protection/comptes/decider", action="delete", account="zoe@exemple.fr")
    admin.post("/protection/comptes/decider", action="autre", account="zoe@exemple.fr")
    assert not [c for c in calls[count:] if c[1] == ["decide"]]
    admin.post("/protection/comptes/decider", action="delete", account="zoe@exemple.fr", confirm="on")
    assert calls[-1][2]["action"] == "delete"
    admin.state.mkdir(exist_ok=True)
    (admin.state / "guard-status.json").write_text(json.dumps({"open": 2, "held": 1}))
    assert "2 alerte(s)" in admin.get("/") and "1 compte(s)" in admin.get("/")
