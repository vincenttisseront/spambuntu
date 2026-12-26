"""Retrait après livraison : ce que la passerelle peut désigner, ce que le nœud accepte de toucher, remise, verdicts tardifs, entrées hostiles."""
import json
import os
import re
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from test_nodes import (  # noqa: F401  (fixtures)
    auditlog, authority, box, boxes, client, flow, gateway, link, nodes, pair, server,
)
from test_webui_boxes import admin, node  # noqa: F401  (fixtures)

import spambuntu_boxes_recall as node_recall  # noqa: E402  (chemins ajoutés par test_nodes)
import spambuntu_boxes_sieve as sieve  # noqa: E402
import spambuntu_config as config  # noqa: E402
import spambuntu_recall as recall  # noqa: E402
from spambuntu_threats_store import Store  # noqa: E402

GATEWAY_IP = "10.0.0.2"
TOKEN, OTHER = "a" * 32, "b" * 32
NOW = 1_800_000_000


def eml(token=TOKEN, *hops, subject="Facture", extra=""):
    """Message tel que Dovecot le garde : en-têtes empilés du plus récent au plus ancien."""
    return ("Return-Path: <x@y.fr>\nDelivered-To: jean@exemple.fr\nReceived: from boites.exemple.fr\n\tby boites with LMTP\n\tid AAA\n\tfor <jean@exemple.fr>; x\n"
            + "".join(h + "\n" for h in hops or (HOP,)) + f"From: x@y.fr\nSubject: {subject}\nMessage-ID: <copie@x.fr>\n{extra}" + (f"X-Spambuntu-Id: {token}\n" if token else "") + "\nbonjour\n").encode()


HOP = f"Received: from passerelle.exemple.fr (unknown [{GATEWAY_IP}])\n\tby boites.exemple.fr (Postfix) with ESMTPS id 1234\n\tfor <jean@exemple.fr>; x"
LOCAL = "Received: from boites.exemple.fr (localhost [127.0.0.1])\n\tby boites.exemple.fr (Postfix) with ESMTP id 1234\n\tfor <jean@exemple.fr>; x"
SUBMITTED = "Received: from [10.0.0.9] (localhost [127.0.0.1])\n\tby boites.exemple.fr (Postfix) with ESMTPSA id 1234\n\tfor <jean@exemple.fr>; x"
OUTSIDE = "Received: from mx.y.fr (mx.y.fr [203.0.113.9])\n\tby passerelle.exemple.fr (Postfix) with ESMTPS id 77\n\tfor <jean@exemple.fr>; x"


class Dovecot:
    """doveadm : boîtes en mémoire {compte: [{mailbox, raw, flags, received, uid}]}."""

    def __init__(self):
        self.boxes, self.uid, self.fail, self.calls = {}, 0, "", []

    def add(self, account, raw, mailbox="INBOX", flags="", received=NOW, guid=None):
        self.uid += 1
        self.boxes.setdefault(account, []).append({"uid": str(self.uid), "mailbox": mailbox, "raw": raw, "flags": flags, "received": received, "guid": guid or f"g{self.uid}"})

    def subjects(self, account):
        return sorted((m["mailbox"], re.search(rb"Subject: (.*)", m["raw"])[1].decode()) for m in self.boxes.get(account, []))

    def __call__(self, *args, data=None, timeout=120):
        self.calls.append(args)
        done = lambda code=0, out=b"": subprocess.CompletedProcess(args, code, out, b"")          # noqa: E731
        name = "fetch" if "fetch" in args else args[0]
        if self.fail and self.fail == name:
            return done(75)
        account = args[args.index("-u") + 1]
        if account not in self.boxes:
            return done(67)
        mails = self.boxes[account]
        if args[0] == "-f":
            token = args[args.index("HEADER") + 2]
            hits = [m for m in mails if re.search(rb"(?im)^X-Spambuntu-Id:.*" + token.encode(), m["raw"].split(b"\n\n")[0])]
            return done(0, json.dumps([{"uid": m["uid"], "mailbox-guid": "0" * 32, "mailbox": m["mailbox"], "guid": m["guid"], "date.received.unixtime": str(m["received"]), "flags": m["flags"],
                                        "size.physical": str(len(m["raw"]))} for m in hits]).encode())
        if name == "import":
            root = Path(args[3].removeprefix("maildir:"))
            for path in sorted(root.rglob("cur/*")):
                folder = path.parent.parent.name.lstrip(".") if path.parent.parent != root else "INBOX"
                self.add(account, path.read_bytes(), folder, path.name.partition(":2,")[2], int(path.stat().st_mtime))
            return done()
        found = next(m for m in mails if m["uid"] == args[-1])
        if name == "expunge":
            mails.remove(found)
            return done()
        return done(0, b"text:\n" + found["raw"])


@pytest.fixture
def vmail(box, tmp_path, monkeypatch):  # noqa: F811
    root = tmp_path / "vmail"
    for account in ("exemple.fr/jean", "autre.fr/zoe"):
        (root / account / "sieve").mkdir(parents=True)
    monkeypatch.setattr(node_recall, "VMAIL", root)
    monkeypatch.setattr(node_recall, "STATE", tmp_path / "retraits")
    monkeypatch.setattr(node_recall, "own", lambda path: None)
    monkeypatch.setattr(node_recall.firewall, "gateway_addresses", lambda name: [GATEWAY_IP])
    boxes.STATE_DIR.mkdir(parents=True, exist_ok=True)
    flow.store({**flow.DEFAULTS, "recall": True}, None)
    return SimpleNamespace(root=root, dovecot=Dovecot(), home=root / "exemple.fr" / "jean")


@pytest.fixture
def register(gateway, tmp_path, monkeypatch):  # noqa: F811
    directory, log = gateway.root / "retraits", gateway.root / "messages.jsonl"
    directory.mkdir()
    monkeypatch.setattr(recall, "DIRECTORY", directory)
    monkeypatch.setattr(recall, "RELAYED_LOG", log)

    def relayed(token=TOKEN, qid="ABCDEF123", mid="copie@x.fr", sender="x@y.fr", rcpts=("jean@exemple.fr",), t=NOW):
        with open(log, "a") as fh:
            fh.write(json.dumps({"t": t, "id": token, "qid": qid, "mid": mid, "sender": sender, "rcpts": list(rcpts)}) + "\n")
        return {"qid": qid, "ts": t + 1, "sender": sender, "mid": mid, "actor": "admin", "ip": "192.0.2.7"}
    return SimpleNamespace(dir=directory, log=log, relayed=relayed, states=lambda: [r["state"] for r in recall.listing()["recalls"]])


def req(ident="1" * 16, action="withdraw", token=TOKEN, rcpts=("jean@exemple.fr",), **kw):
    return {"id": ident, "action": action, "token": token, "relayed": NOW, "recipients": list(rcpts), **kw}


def handle(vmail, now=NOW, settings=None, **kw):
    return node_recall.handle(req(**kw), boxes.load_config(), settings or flow.load(), [GATEWAY_IP], now, vmail.dovecot)


# --------------------------------------------------------------------------- de bout en bout

def test_withdraw_then_restore(gateway, server, pair, vmail, register):  # noqa: F811
    pair("exemple.fr", "autre.fr")
    vmail.dovecot.add("jean@exemple.fr", eml(), "Projets", "\\Seen \\Flagged", NOW - 50)
    vmail.dovecot.add("jean@exemple.fr", eml(OTHER, subject="Autre message, même Message-ID"))
    vmail.dovecot.add("zoe@autre.fr", eml())
    message = register.relayed(rcpts=["contact@exemple.fr", "jean@exemple.fr"])
    register.relayed(OTHER, "QUEUE00002")
    made = recall.request(message, now=NOW + 60)
    assert "Retrait demandé" in made["message"] and register.states() == ["asked"]
    node_recall.poll(now=NOW + 60, run=vmail.dovecot)
    assert vmail.dovecot.subjects("jean@exemple.fr") == [("INBOX", "Autre message, même Message-ID")]
    assert vmail.dovecot.subjects("zoe@autre.fr") == [("INBOX", "Facture")]                # pas destinataire : le nœud n'y cherche pas
    (kept,) = (vmail.home / "retraits").iterdir()
    assert kept.read_bytes() == eml() and kept.stat().st_mode & 0o777 == 0o600
    gateway.sync(now=NOW + 61)
    (row,) = recall.listing()["recalls"]
    assert (row["state"], row["moved"], row["read"], row["actor"]) == ("searching", 1, 1, "admin")
    with pytest.raises(recall.RecallError, match="déjà demandé"):
        recall.request(message, now=NOW + 62)
    recall.restore({"id": row["id"], "actor": "admin"}, now=NOW + 70)
    node_recall.poll(now=NOW + 80, run=vmail.dovecot)
    gateway.sync(now=NOW + 81)
    assert register.states() == ["restored"] and not list((vmail.home / "retraits").iterdir())
    back = next(m for m in vmail.dovecot.boxes["jean@exemple.fr"] if m["mailbox"] == "Projets")
    assert (back["raw"], back["flags"], back["received"]) == (eml(), "FS", NOW - 50)
    assert json.loads((register.dir / "todo.json").read_text()) == {}
    names = [(e, a) for e, a, _ in gateway.events() if e.startswith("recall.")]
    assert names == [("recall.request", "admin"), ("recall.withdrawn", "passerelle"), ("recall.result", "systeme"), ("recall.restore", "admin"), ("recall.restored", "passerelle"),
                     ("recall.result", "systeme")]
    assert all(e in auditlog.LABELS for e, _ in names)


def test_administrator_of_the_node_can_put_back_alone(gateway, server, pair, vmail, register):  # noqa: F811
    pair("exemple.fr")
    vmail.dovecot.add("jean@exemple.fr", eml())
    recall.request(register.relayed(), now=NOW)
    node_recall.poll(now=NOW, run=vmail.dovecot)
    (row,) = node_recall.listing()["recalls"]
    assert row["restorable"] and row["items"][0]["mailbox"] == "INBOX" and "token" not in row
    assert "1 message(s)" in node_recall.restore({"id": row["id"], "actor": "jeanne"}, now=NOW + 5, run=vmail.dovecot)["message"]
    with pytest.raises(node_recall.RecallError):
        node_recall.restore({"id": row["id"]}, run=vmail.dovecot)
    node_recall.poll(now=NOW + 400, run=vmail.dovecot)                                    # la demande court encore : elle ne reprend pas le message
    gateway.sync(now=NOW + 401)
    assert vmail.dovecot.subjects("jean@exemple.fr") == [("INBOX", "Facture")] and register.states() == ["restored"]


def test_older_versions_on_either_side(gateway, server, box, pair, vmail, register, monkeypatch):  # noqa: F811
    assert "pas appairé" in node_recall.poll(run=vmail.dovecot)["message"]
    pair("exemple.fr")
    monkeypatch.setattr(link.Client, "call", lambda self, method, path, body=None, timeout=30: (404, {"error": "Inconnu"}))
    assert "ne connaît pas encore" in node_recall.poll(run=vmail.dovecot)["message"]
    recall.request(register.relayed(), now=NOW)                                           # le nœud, lui, ne vient jamais la chercher
    reg = recall.Register()
    recall.expire(reg, NOW + recall.GIVE_UP + 10)
    assert register.states() == ["gone"]


# --------------------------------------------------------------------------- ce que la passerelle peut désigner

@pytest.mark.parametrize("change", [{"sender": "autre@y.fr"}, {"mid": "autre@x.fr"}, {"qid": "INCONNU12"}, {"ts": NOW + 5000}, {"ts": NOW - 5000}, {"ts": True}, {"ts": "1"}, {"qid": "a b"},
                                    {"qid": None}, {"qid": "*"}])
def test_only_a_relayed_message_can_be_named(gateway, server, pair, vmail, register, change):  # noqa: F811
    pair("exemple.fr")
    with pytest.raises(recall.RecallError):
        recall.request({**register.relayed(), **change}, now=NOW)
    assert not recall.listing()["recalls"]


def test_message_of_a_domain_that_is_not_on_a_node(gateway, server, pair, register):  # noqa: F811
    pair("exemple.fr")
    with pytest.raises(recall.RecallError, match="Aucun nœud"):
        recall.request(register.relayed(rcpts=["x@ailleurs.fr"]), now=NOW)


def test_registry_survives_hostile_lines(gateway, register):  # noqa: F811
    register.log.write_text("\n".join(["{", "[]", "1", '{"id": 3}', json.dumps({"id": "../../x", "qid": "ABCDEF12", "rcpts": [], "t": 1}), json.dumps({"id": TOKEN, "qid": "A;B", "rcpts": [], "t": 1}),
                                       json.dumps({"id": TOKEN, "qid": "ABCDEF12", "rcpts": "x", "t": 1}), json.dumps({"id": TOKEN, "qid": "ABCDEF12", "rcpts": [], "t": 1e400}),
                                       "[" * 5000, json.dumps({"id": OTHER, "qid": "ABCDEF12", "rcpts": [1, "a@b.fr"], "t": 5, "mid": 7})]) + "\n" + '{"id": "coup')
    reg = recall.Register()
    assert reg.ingest() == 1 and reg.ingest() == 0
    row = reg.one("SELECT * FROM relayed")
    assert (row["token"], json.loads(row["rcpts"]), row["mid"]) == (OTHER, ["a@b.fr"], "")


def test_a_node_only_answers_its_own_requests(gateway, server, box, pair, vmail, register):  # noqa: F811
    pair("exemple.fr")
    recall.request(register.relayed(), now=NOW)
    ident = recall.listing()["recalls"][0]["id"]
    state = nodes.load_state()
    stranger = {**state["nodes"][0], "id": "f" * 12}
    answer = {"results": [{"id": ident, "state": "done", "found": 1, "moved": 1, "read": 0}]}
    (gateway.spool / f"recall-{'f' * 12}.json").write_text(json.dumps(answer))
    assert recall.absorb(recall.Register(), {"nodes": [stranger]}, NOW) == 0 and register.states() == ["asked"]
    code, reply = client(server, box).call("POST", "/v1/recalls", {"results": [{"id": ident, "state": "restored"}, {"id": "x"}, 3, {"id": ident, "state": "<b>"}]})
    assert code == 200 and [r["id"] for r in reply["requests"]] == [ident]
    gateway.sync(now=NOW)
    assert register.states() == ["asked"]                                                 # « remis » ne répond pas à une demande de retrait en attente
    assert recall.clean_results([{"id": ident, "state": "done", "found": -1, "moved": True, "read": "9"}]) == [{"id": ident, "state": "done", "found": 0, "moved": 0, "read": 0}]
    assert recall.clean_results("x") == [] and recall.todo_of(stranger) == []


# --------------------------------------------------------------------------- verdicts tardifs

@pytest.fixture
def threats(tmp_path, gateway):  # noqa: F811
    folder = tmp_path / "menaces"
    folder.mkdir()
    store = Store(folder, cfg={}, now=lambda: NOW)

    def event(engine="sandbox", kind="late_verdict", qid="ABCDEF123", mid="copie@x.fr", verdict="malicious", t=NOW + 600):
        store.db.execute("INSERT INTO events(t, key, engine, kind, qid, mid, verdict, threat) VALUES(?,?,?,?,?,?,?,?)", (t, time.monotonic_ns(), engine, kind, qid, mid, verdict, "Trojan"))
    yield SimpleNamespace(store=store, event=event)
    store.close()


def test_late_verdict_only_reaches_the_message_it_is_about(gateway, server, pair, register, threats):  # noqa: F811
    pair("exemple.fr")
    register.relayed(TOKEN, "VICTIME01", mid="copie@x.fr", sender="victime@y.fr")
    register.relayed(OTHER, "PIRATE001", mid="copie@x.fr", sender="pirate@z.fr", t=NOW + 10)          # Message-ID copié
    reg, state = recall.Register(), gateway.state()
    reg.ingest()
    run = lambda on=True, now=NOW + 700: recall.late_verdicts(reg, threats.store, state, on, now)     # noqa: E731
    threats.event(qid="PIRATE001")
    assert run() == []                                                                    # premier passage : l'historique n'est pas repris
    threats.event(qid="PIRATE001", verdict="suspicious")
    threats.event(qid="PIRATE001", kind="static")
    threats.event(qid="PIRATE001", engine="reports")
    threats.event(qid="", mid="copie@x.fr")                                               # sans file : un Message-ID ne désigne rien
    threats.event(qid="VICTIME01", mid="autre@x.fr")                                      # identifiant de file resservi
    threats.event(qid="VICTIME01", mid="copie@x.fr", t=NOW - 500)                         # verdict d'avant ce message
    threats.event(qid="VICTIME01", mid="copie@x.fr", t=NOW + 9 * 86400)
    assert run(now=NOW + 9 * 86400) == []
    threats.event(qid="PIRATE001")
    assert len(run()) == 1
    (row,) = recall.listing()["recalls"]
    assert row["sender"] == "pirate@z.fr" and row["auto"] and row["reason"] == "Sandbox : Trojan"
    threats.event(qid="PIRATE001", engine="links", kind="click")
    assert run() == []                                                                    # déjà demandé
    threats.event(qid="VICTIME01")
    assert run(on=False) == [] and run() == []                                            # réglage coupé : l'activer ensuite ne reprend rien


def test_the_administrator_has_the_last_word(gateway, server, pair, register, threats):  # noqa: F811
    pair("exemple.fr")
    recall.request(register.relayed(), now=NOW)
    reg = recall.Register()
    recall.late_verdicts(reg, threats.store, gateway.state(), True, NOW)
    reg.db.execute("UPDATE recalls SET state='restored'")
    threats.event()
    assert recall.late_verdicts(reg, threats.store, gateway.state(), True, NOW + 700) == []


def test_a_mistaken_engine_does_not_empty_the_boxes(gateway, server, pair, register, threats):  # noqa: F811
    pair("exemple.fr")
    reg = recall.Register()
    recall.late_verdicts(reg, threats.store, gateway.state(), True, NOW)
    for n in range(recall.AUTO_HOUR + 20):
        register.relayed(f"{n:032x}", f"QUEUE{n:04d}", mid=f"m{n}@x.fr")
        threats.event(qid=f"QUEUE{n:04d}", mid=f"m{n}@x.fr")
    reg.ingest()
    assert len(recall.late_verdicts(reg, threats.store, gateway.state(), True, NOW + 700)) == recall.AUTO_HOUR
    assert [d for e, _, d in gateway.events() if e == "recall.auto" and "limited" in d] == [{"limited": recall.AUTO_HOUR}]


def test_automatic_withdrawal_is_off_by_default():
    assert config.get("recall").validate({}) == {"auto": False}
    with pytest.raises(config.ConfigError):
        config.get("recall").validate({"auto": "oui"})


# --------------------------------------------------------------------------- ce que le nœud accepte de toucher

@pytest.mark.parametrize("raw, want", [
    (eml(), True), (eml(TOKEN, HOP, OUTSIDE), True), (eml(TOKEN, LOCAL, HOP, OUTSIDE), True),                                    # directe, redirection Sieve
    (eml(TOKEN, SUBMITTED), False), (eml(TOKEN, SUBMITTED, HOP), False),                                              # écrit ici, repère et trajet recopiés
    (eml(TOKEN, OUTSIDE), False), (eml(OTHER), False), (eml(None), False), (eml(TOKEN, LOCAL), False),
    (eml(TOKEN, HOP.replace("ESMTPS", "ESMTPSA")), False), (eml(None, extra=f"X-Spambuntu-Id: {OTHER}\nX-Spambuntu-Id: {TOKEN}\n"), False),
    (eml(TOKEN, HOP.replace(f"(unknown [{GATEWAY_IP}])", f"(x [203.0.113.5]) (unknown [{GATEWAY_IP}])")), False),
    (eml(extra=f"X-Spambuntu-Id : {OTHER}\nX-A: a\x0bX-Spambuntu-Id: {OTHER}\nX-B: b\x1cX-Spambuntu-Id: {OTHER}\n"), True),        # échapper au retrait
    (eml(extra="X-A: a\n" * 200_000), True),
    (f"X-Spambuntu-Id: {TOKEN}\n".encode() + eml(), False), (b"", False), (b"\n\n" + eml(), False), (eml(None) + eml(), False),
])
def test_the_mark_counts_only_under_the_gateway(raw, want):
    assert node_recall.from_gateway(raw, TOKEN, [GATEWAY_IP]) is want


def test_forged_mark_is_left_alone(box, gateway, vmail):  # noqa: F811
    vmail.dovecot.add("jean@exemple.fr", eml(TOKEN, SUBMITTED), "Sent")
    entry = handle(vmail)
    assert entry["items"] == [] and entry["foreign"] == 1 and vmail.dovecot.subjects("jean@exemple.fr") == [("Sent", "Facture")]


def test_refused_when_the_node_does_not_accept(box, gateway, vmail):  # noqa: F811
    vmail.dovecot.add("jean@exemple.fr", eml())
    off = flow.validate({})
    assert handle(vmail, settings=off)["state"] == "refused" and not vmail.dovecot.calls
    assert handle(vmail)["state"] == "refused"                                            # l'activer ensuite n'exécute pas les anciennes demandes
    assert node_recall.result(node_recall.load("1" * 16)) == {"id": "1" * 16, "state": "refused", "found": 0, "moved": 0, "read": 0}


def test_aliases_extensions_and_redirections(box, gateway, vmail):  # noqa: F811
    cfg = boxes.load_config()
    assert node_recall.accounts_of(cfg, ["contact@exemple.fr"]) == ["jean@exemple.fr"]
    assert node_recall.accounts_of(cfg, ["jean+factures@exemple.fr", "inconnu@exemple.fr", "x", "", "../../etc@exemple.fr"]) == ["jean@exemple.fr"]
    (vmail.home / "sieve" / "s.sieve").write_text('redirect :copy "zoe@autre.fr"; redirect "x@dehors.test"; redirect "contact@exemple.fr";')
    (vmail.home / ".dovecot.sieve").symlink_to("sieve/s.sieve")
    assert node_recall.accounts_of(cfg, ["jean@exemple.fr"]) == ["jean@exemple.fr", "zoe@autre.fr"]


def test_late_copies_are_searched_for_a_day(box, gateway, vmail):  # noqa: F811
    vmail.dovecot.boxes["jean@exemple.fr"] = []
    assert handle(vmail)["state"] == "searching"
    vmail.dovecot.add("jean@exemple.fr", eml())                                           # il attendait dans une file
    assert handle(vmail, now=NOW + 60)["items"] == []
    assert handle(vmail, now=NOW + 301)["items"][0]["moved"]
    now = NOW + 301
    for wait in node_recall.RETRY[1:]:
        now += wait
        entry = handle(vmail, now=now)
    assert entry["state"] == "done"
    count = len(vmail.dovecot.calls)
    handle(vmail, now=now + 10 ** 6)
    assert len(vmail.dovecot.calls) == count


def test_a_long_outage_does_not_end_the_search(box, gateway, vmail):  # noqa: F811
    vmail.dovecot.add("jean@exemple.fr", eml())
    vmail.dovecot.fail = "fetch"
    for n in range(20):
        assert handle(vmail, now=NOW + n * 301)["state"] == "searching"
    vmail.dovecot.fail = ""
    assert handle(vmail, now=NOW + 20 * 301)["items"][0]["moved"]
    vmail.dovecot.fail = "fetch"
    for n in range(12):
        entry = handle(vmail, now=NOW + 3 * 86400 + n * 86400)
    assert entry["state"] == "done"


def test_interruption_between_copy_and_removal(box, gateway, vmail, capsys):  # noqa: F811
    vmail.dovecot.add("jean@exemple.fr", eml())
    vmail.dovecot.fail = "expunge"
    entry = handle(vmail)
    assert entry["items"][0]["moved"] is False and entry["trouble"] and node_recall.result(entry)["moved"] == 0
    assert vmail.dovecot.subjects("jean@exemple.fr") and "n'a pas pu ôter" in capsys.readouterr().err
    vmail.dovecot.fail = ""
    entry = handle(vmail, now=NOW + 301)
    assert len(entry["items"]) == 1 and entry["items"][0]["moved"] and vmail.dovecot.subjects("jean@exemple.fr") == []
    assert len(list((vmail.home / "retraits").iterdir())) == 1


def test_dovecot_down_then_back(box, gateway, vmail):  # noqa: F811
    vmail.dovecot.add("jean@exemple.fr", eml())
    vmail.dovecot.fail = "fetch"
    assert handle(vmail)["trouble"]
    vmail.dovecot.fail = ""
    assert handle(vmail, now=NOW + 301)["items"][0]["moved"]
    vmail.dovecot.fail = "import"
    with pytest.raises(node_recall.RecallError, match="Remise incomplète"):
        node_recall.restore({"id": "1" * 16}, now=NOW + 400, run=vmail.dovecot)
    assert list((vmail.home / "retraits").iterdir()) and not list(boxes.STATE_DIR.glob("remise-*"))        # rien de perdu, rien qui traîne
    vmail.dovecot.fail = ""
    assert node_recall.restore({"id": "1" * 16}, now=NOW + 500, run=vmail.dovecot)["ok"]


def test_kept_message_is_not_trusted_blindly(box, gateway, vmail):  # noqa: F811
    vmail.dovecot.add("jean@exemple.fr", eml())
    entry = handle(vmail)
    path = vmail.home / "retraits" / entry["items"][0]["file"]
    path.write_bytes(eml(subject="Remplacé"))
    with pytest.raises(node_recall.RecallError, match="modifié"):
        node_recall.restore({"id": "1" * 16}, run=vmail.dovecot)
    path.unlink()
    path.symlink_to("/etc/passwd")
    with pytest.raises(node_recall.RecallError):
        node_recall.restore({"id": "1" * 16}, run=vmail.dovecot)
    assert vmail.dovecot.subjects("jean@exemple.fr") == []


def test_links_in_the_mail_directory_are_not_followed(box, gateway, vmail, tmp_path, capsys):  # noqa: F811
    target = tmp_path / "ailleurs"
    target.mkdir()
    (vmail.home / "retraits").symlink_to(target)
    vmail.dovecot.add("jean@exemple.fr", eml())
    assert handle(vmail)["items"] == [] and not list(target.iterdir()) and vmail.dovecot.subjects("jean@exemple.fr")
    (vmail.home / "sieve" / "x.sieve").symlink_to("/etc/passwd")
    for name in ("sieve/x.sieve", "/etc/passwd", "../jean/sieve/x.sieve", "sieve/..", "sieve/absent.sieve"):
        (vmail.home / ".dovecot.sieve").unlink(missing_ok=True)
        (vmail.home / ".dovecot.sieve").symlink_to(name)
        assert sieve.read_active(str(vmail.home)) is None
    os.mkfifo(vmail.home / "sieve" / "tube.sieve")
    (vmail.home / ".dovecot.sieve").unlink()
    (vmail.home / ".dovecot.sieve").symlink_to("sieve/tube.sieve")
    assert sieve.read_active(str(vmail.home)) is None


@pytest.mark.parametrize("raw", [
    None, {}, [1, "x", {}], [{**req(), "action": "delete"}], [{**req(), "token": "*"}], [{**req(), "token": "A" * 32}], [{**req(), "id": "../x"}], [{**req(), "recipients": "x"}],
    [{**req(), "recipients": ["a"] * 1001}], [{**req(), "relayed": True}], [{**req(), "relayed": -1}], [{**req(), "id": ["1"]}],
])
def test_malformed_requests_are_ignored(raw):
    assert node_recall.clean_requests(raw) == []


def test_a_request_keeps_its_message_and_the_pace_is_limited(box, gateway, vmail, monkeypatch):  # noqa: F811
    vmail.dovecot.add("jean@exemple.fr", eml())
    vmail.dovecot.add("jean@exemple.fr", eml(OTHER, subject="Autre"))
    handle(vmail)
    assert handle(vmail, token=OTHER, now=NOW + 400)["state"] == "refused"
    assert vmail.dovecot.subjects("jean@exemple.fr") == [("INBOX", "Autre")]
    monkeypatch.setattr(node_recall, "MAX_HOUR", 1)
    assert handle(vmail, ident="2" * 16, token=OTHER)["items"] == [] and node_recall.load("2" * 16) is None         # reprise plus tard
    assert handle(vmail, ident="2" * 16, token=OTHER, now=NOW + 3700)["items"]
    assert handle(vmail, ident="3" * 16, action="restore")["state"] == "failed"
    assert [e["id"] for e in node_recall.entries()] == ["2" * 16, "1" * 16]


@pytest.mark.parametrize("name, want", [("INBOX", ""), ("Junk", ".Junk"), ("Projets/Été", ".Projets.&AMk-t&AOk-"), ("A&B", ".A&-B"), ("a/../b", ""), ("/x", ""), ("a.b", ""), ("", ""), ("x" * 201, "")])
def test_folder_names(name, want):
    assert node_recall.folder_name(name) == want


# --------------------------------------------------------------------------- consoles

def test_node_page_of_withdrawn_messages(admin):  # noqa: F811
    calls = []
    row = {"id": "1" * 16, "state": "done", "label": "Terminé", "found": 1, "moved": 1, "read": 1, "first": NOW, "relayed": NOW, "recipients": ["jean@exemple.fr"], "error": "", "restorable": True,
           "items": [{"account": "jean@exemple.fr", "mailbox": "<b>x</b>", "size": 10, "received": NOW, "read": True, "moved": True, "restored": 0}]}

    def tool(program, args, timeout=60, stdin=None):
        calls.append((program, args, json.loads(stdin) if stdin else None))
        return {"ok": True, "recalls": [row], "message": "Fait"}
    admin.app.config["TOOL_RUNNER"] = tool
    page = admin.get("/protection/retraits")
    assert "lu avant le retrait" in page and "<b>x</b>" not in page and "style=" not in page
    admin.post("/protection/retraits/remettre", id="1" * 16)
    assert not [c for c in calls if c[1] == ["restore"]]
    admin.post("/protection/retraits/remettre", id="1" * 16, confirm="on")
    assert calls[-1][:2] == ("spambuntu-boxes-recall", ["restore"]) and calls[-1][2]["id"] == "1" * 16 and calls[-1][2]["actor"] == "admin"
    admin.post("/protection/retraits/reglages", recall="on")
    assert calls[-1] == ("spambuntu-boxes-flow", ["set"], {"recall": True, "actor": "admin", "ip": "127.0.0.1"})


def test_the_mark_is_not_lost_after_a_silent_rule():
    """Relevé sur le banc : « add_headers » vide, une règle sans explication effaçait les en-têtes ajoutés ensuite, dont le repère."""
    rules = (Path(__file__).resolve().parents[1] / "appliance/mail/rspamd/spambuntu_rules.lua").read_text()
    assert "add_headers = next(plan.add) and plan.add or nil" in rules and "reply.add_headers[" not in rules
