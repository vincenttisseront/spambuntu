"""Archivage du courrier : chaîne d'empreintes, chiffrement, trous, conservation, gels, droit dédié, exports, panne et disque plein."""
import base64
import contextlib
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import zipfile
from types import SimpleNamespace

import pytest

import spambuntu_archive as tool  # ajoute les répertoires de la release
import spambuntu_accounts as acc
import spambuntu_archive_store as store
import spambuntu_archived as service
import spambuntu_config as config
import spambuntu_mail as mailcfg
from conftest import ROOT
from test_admin import account
from test_mail import GOOD
from test_webui import auth, csrf, web  # noqa: F401

DAY = 86400
RAW = b"From: Paul <paul@client.test>\r\nTo: marie@exemple.fr\r\nSubject: =?utf-8?q?Devis_n=C2=B0_12?=\r\nDate: Sat, 26 Dec 2026 10:00:00 +0100\r\n\r\nBonjour Marie, texte confidentiel.\r\n"
META = {"dir": "in", "from": "paul@client.test", "rcpts": ["marie@exemple.fr"], "qid": "ABCDEF12", "mid": "1@client.test", "ip": "203.0.113.9", "action": "no action", "user": ""}
CONF = {"enabled": True, "inbound": True, "outbound": True, "quarantined": True, "domains": ["exemple.fr"], "only": [], "exclude": [], "days": 30, "max_gb": 0, "min_free_gb": 0, "tsa_url": "", "tsa_ca": ""}


@pytest.fixture
def box(tmp_path):
    etc, base = tmp_path / "etc", tmp_path / "archive"
    etc.mkdir()
    base.mkdir()
    store.new_keys(etc)
    (etc / "archive.json").write_text(json.dumps(CONF))
    out = SimpleNamespace(etc=etc, base=base, writer=lambda: store.Writer(base, etc / "public.pem"), reader=lambda: store.Reader(base, etc / "keys"),
                          verify=lambda **kw: store.verify(base, **kw), service=lambda **kw: service.Service(None, etc / "archive.json", base, etc / "public.pem"), tmp=tmp_path)
    return out


def only(box, name=None):
    return box.base / "segments" / (name or store.segments(box.base)[-1])


# ------------------------------------------------------------------ format

def test_message_is_stored_encrypted_chained_and_read_back(box, request):
    request.addfinalizer(lambda former=os.umask(0o077): os.umask(former))           # comme le service (spambuntu_archived.main)
    w = box.writer()
    first = w.message(RAW, {**META, "subject": "Devis"})
    second = w.message(b"x" * 10, META)
    assert second["p"] == first["h"] and second["n"] == first["n"] + 1
    everything = b"".join(p.read_bytes() for p in box.base.rglob("*") if p.is_file())
    assert b"confidentiel" not in everything and b"paul@client" not in everything and b"Devis" not in everything
    seg = store.segments(box.base)[0]
    entry, plain, raw = box.reader().find(seg, first["id"])
    meta = json.loads(plain)
    assert raw == RAW and meta["from"] == "paul@client.test" and store.sha256(plain) == entry["m"] and meta["sha256"] == store.sha256(RAW)
    result = box.verify(full=True)
    assert result["ok"] and result["messages"] == 2 and result["h"] == second["h"]
    for path in box.base.rglob("*.bin"):
        assert path.stat().st_mode & 0o077 == 0


def test_the_writer_cannot_read_closed_segments(box):
    """Le service n'a que la clé publique ; la clé d'un segment ne quitte jamais sa mémoire en clair."""
    entry = box.writer().message(RAW, META)
    other = box.tmp / "autre"
    other.mkdir()
    store.new_keys(other)
    with pytest.raises(store.ArchiveError, match="absente"):
        store.Reader(box.base, other / "keys").find(store.segments(box.base)[0], entry["id"])
    assert (box.etc / "keys").stat().st_mode & 0o777 == 0o700 and next((box.etc / "keys").iterdir()).stat().st_mode & 0o777 == 0o600


def test_keys_are_never_replaced_silently(box):
    ident = store.new_keys(box.etc)
    assert store.new_keys(box.etc) == ident
    (box.etc / "keys" / f"{ident}.pem").unlink()
    with pytest.raises(store.ArchiveError, match="clé privée"):
        store.new_keys(box.etc)


def edit_line(path, number, change):
    lines = path.read_bytes().splitlines(keepends=True)
    lines[number] = change(lines[number])
    path.write_bytes(b"".join(x for x in lines if x))


def rehash(line):
    """Ligne modifiée par quelqu'un qui connaît le format : son empreinte est recalculée."""
    e = json.loads(line)
    e["t"] -= 3600
    return json.dumps(store.link({k: v for k, v in e.items() if k != "h"}), sort_keys=True, separators=(",", ":")).encode() + b"\n"


@pytest.mark.parametrize("attack, message", [
    (lambda d, e: edit_line(d / "chain.jsonl", 2, lambda x: x.replace(b'"s":', b'"s":1')), "a été modifiée"),
    (lambda d, e: edit_line(d / "chain.jsonl", 2, rehash), "rompue"),
    (lambda d, e: edit_line(d / "chain.jsonl", 2, lambda x: b""), "rompue"),
    (lambda d, e: edit_line(d / "chain.jsonl", 2, lambda x: b"{pas du json\n"), "illisible"),
    (lambda d, e: next(d.glob(f"d/*/{e['id']}.bin")).unlink(), "absent"),
    (lambda d, e: next(d.glob(f"d/*/{e['id']}.bin")).write_bytes(b"SBA1court"), "taille"),
    (lambda d, e: edit_line(d / "meta.idx", 1, lambda x: b""), "sans effacement déclaré"),
    (lambda d, e: edit_line(d / "meta.idx", 1, lambda x: x[:40] + (b"A" if x[40:41] != b"A" else b"B") + x[41:]), "altérées"),
    (lambda d, e: (d / "key.json").write_text("{}"), "clé du segment remplacée"),
    (lambda d, e: (d / "key.json").unlink(), "clé du segment absente"),
    (lambda d, e: [next(d.glob(f"d/*/{e['id']}.bin")).unlink(), os.symlink("/etc/passwd", d / "d" / e["id"][:2] / f"{e['id']}.bin")], "altéré"),
])
def test_tampering_is_found(box, attack, message):
    w = box.writer()
    entries = [w.message(RAW + str(i).encode(), META) for i in range(4)]
    w.close()
    assert box.verify()["ok"]
    attack(only(box), entries[1])
    result = box.verify()
    assert not result["ok"] and any(message in e for e in result["errors"]), result["errors"]


def test_same_size_change_is_found_by_the_full_check_and_never_returned(box):
    entry = box.writer().message(RAW, META)
    path = next(box.base.rglob("*.bin"))
    data = bytearray(path.read_bytes())
    data[-1] ^= 1
    path.write_bytes(data)
    assert box.verify()["ok"] and not box.verify(full=True)["ok"]
    with pytest.raises(store.ArchiveError, match="altéré"):
        box.reader().find(store.segments(box.base)[0], entry["id"])


def test_a_rewritten_or_cut_chain_is_betrayed_by_its_anchor(box):
    w = box.writer()
    for i in range(3):
        w.message(b"%d" % i, META)
    anchors = [{"n": w.n, "h": w.head}]
    assert box.verify(anchors=anchors)["ok"]
    w.close()
    shutil.rmtree(box.base / "segments")
    w = box.writer()                                                    # tout est reconstruit, sans le deuxième message
    for i in (0, 2, 3):
        w.message(b"%d" % i, META)
    assert box.verify()["ok"] and any("réécrite" in e for e in box.verify(anchors=anchors)["errors"])
    assert any("fin de la chaîne" in e for e in box.verify(anchors=[{"n": 99, "h": "0" * 64}])["errors"])


def test_restart_continues_the_chain_and_drops_what_was_never_confirmed(box):
    w = box.writer()
    first = w.message(RAW, META)
    directory = only(box)
    with open(directory / "chain.jsonl", "ab") as fh:
        fh.write(b'{"n": 3, "coup')                                     # arrêt brutal pendant l'écriture
    with open(directory / "meta.idx", "ab") as fh:
        fh.write(b"f" * 32 + b" AAAA\n")
    (directory / "d" / "ab").mkdir(exist_ok=True)
    (directory / "d" / "ab" / ("ab" + "0" * 30 + ".bin")).write_bytes(b"orphelin")
    w = box.writer()
    assert w.head == first["h"]
    w.message(RAW, META)
    assert len(store.segments(box.base)) == 2 and box.verify(full=True)["ok"] and not list(directory.rglob("ab" + "0" * 30 + ".bin"))


def test_concurrent_messages_and_a_change_of_day(box):
    w, now, errors = box.writer(), time.time(), []

    def push(i):
        try:
            for j in range(10):
                w.message(b"%d-%d" % (i, j), META, now + (DAY if j > 5 else 0))
        except Exception as exc:                                        # noqa: BLE001
            errors.append(exc)
    threads = [threading.Thread(target=push, args=(i,)) for i in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    result = box.verify(full=True)
    assert not errors and result["ok"] and result["messages"] == 60 and len(store.segments(box.base)) == 2, result["errors"]


def test_a_failed_write_leaves_a_valid_chain(box, monkeypatch):
    w = box.writer()
    w.message(RAW, META)
    real, broken = os.fsync, {"on": True}

    def fsync(fd):
        if broken["on"] and os.readlink(f"/proc/self/fd/{fd}").endswith("chain.jsonl"):
            raise OSError(28, "No space left on device")
        return real(fd)
    monkeypatch.setattr(os, "fsync", fsync)
    for _ in range(5):
        with pytest.raises(OSError):
            w.message(RAW, META)
    broken["on"] = False
    w.message(RAW, META)
    assert box.verify(full=True)["ok"] and len(store.segments(box.base)) <= 3


# ------------------------------------------------------------------ périmètre

@pytest.mark.parametrize("conf, meta, expected", [
    ({}, {}, True), ({"enabled": False}, {}, False), ({"inbound": False}, {}, False), ({}, {"rcpts": ["x@ailleurs.test"]}, False),
    ({"exclude": ["marie@exemple.fr"]}, {}, False), ({"exclude": ["marie@exemple.fr"]}, {"rcpts": ["Marie+rh@Exemple.fr"]}, False),
    ({"exclude": ["marie@exemple.fr"]}, {"rcpts": ["marie@exemple.fr", "paul@exemple.fr"]}, True), ({"exclude": ["exemple.fr"]}, {}, False),
    ({"only": ["autre.fr"]}, {}, False), ({"quarantined": False}, {"action": "quarantine"}, False),
    ({}, {"dir": "out", "from": "marie@exemple.fr", "rcpts": ["x@y.test"]}, True), ({"exclude": ["marie@exemple.fr"]}, {"dir": "out", "from": "marie@exemple.fr", "rcpts": ["x@y.test"]}, False),
    ({"outbound": False}, {"dir": "out", "from": "marie@exemple.fr"}, False), ({"only": ["autre.fr"]}, {"dir": "out", "from": "marie@exemple.fr"}, False),
    ({}, {"dir": "out", "from": ""}, True), ({}, {"dir": "ailleurs"}, False),
])
def test_scope(conf, meta, expected):
    assert store.in_scope({**CONF, **conf}, {**META, **meta}) is expected


# ------------------------------------------------------------------ service

def post(port, data, path="/record"):
    request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data, {"Content-Type": "application/octet-stream"})
    try:
        with urllib.request.urlopen(request, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


@pytest.fixture
def live(box):
    box.srv = box.service()
    server = service.make_server(box.srv, ("127.0.0.1", 0))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    box.port = server.server_address[1]
    yield box
    server.shutdown()


def test_service_records_and_refuses_politely(live):
    body = json.dumps(META).encode() + b"\n" + RAW
    code, answer = post(live.port, body)
    assert code == 200 and answer["state"] == "ok"
    meta = next(live.reader().metas(store.segments(live.base)[0]))
    assert meta["subject"] == "Devis n° 12" and meta["hto"] == "marie@exemple.fr" and meta["qid"] == "ABCDEF12"
    assert post(live.port, json.dumps({**META, "rcpts": ["x@ailleurs.test"]}).encode() + b"\n" + RAW)[1]["state"] == "hors"
    for bad in (b"", b"pas de json\nx", b"[1]\nx", b"sans saut de ligne", b"[" * 5000 + b"\nx"):
        assert post(live.port, bad)[0] in (400, 413, 500)
    assert post(live.port, b"{}", "/purge")[0] == 404                   # les ordres de root ne passent pas par ce port
    assert live.verify(full=True)["messages"] == 1


def test_hostile_headers_never_lose_a_message(live):
    for i, raw in enumerate((b"", b"\x00\xff" * 500, b"Subject: =?x-inconnu?b?////?=\r\n\r\nx", b"Subject: " + b"a" * 300000, b"Subject: \xe9\xff\r\n\r\n", b"Subject: =?utf-8?b?" + b"A" * 1001 + b"?=\r\n\r\n")):
        raw_meta = b'{"dir":"in","from":"a\xff@b","rcpts":["marie@exemple.fr", 3, null],"qid":"\\u0000Q","mid":["x"],"ip":{}}'
        code, answer = post(live.port, raw_meta + b"\n" + raw)
        assert code == 200 and answer["state"] == "ok", (i, answer)
    assert live.verify(full=True)["messages"] == 6


def test_a_full_archive_says_so_and_deletes_nothing(live):
    post(live.port, json.dumps(META).encode() + b"\n" + RAW)
    (live.etc / "archive.json").write_text(json.dumps({**CONF, "min_free_gb": 10_000_000}))
    code, answer = post(live.port, json.dumps(META).encode() + b"\n" + RAW)
    assert code == 507 and "disque" in answer["error"]
    (live.etc / "archive.json").write_text(json.dumps({**CONF, "max_gb": 1}))
    live.srv.writer().used = 1024 ** 3
    assert post(live.port, json.dumps(META).encode() + b"\n" + RAW)[0] == 507 and live.verify()["messages"] == 1


def test_control_socket_obeys_root_only(live, monkeypatch):
    path = live.tmp / "ctl.sock"
    server = service.make_control(live.srv, path)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(tool, "CONTROL", str(path))
    assert tool.order(op="status")["n"] == 0
    with pytest.raises(tool.ArchiveError, match="inconnu"):
        tool.order(op="tout-effacer")
    with pytest.raises(tool.ArchiveError, match="invalide"):
        tool.order(op="purge", segment="../../etc", ids=["x"])
    monkeypatch.setattr(service.os, "getuid", lambda: 4242)
    monkeypatch.setattr(service.struct, "unpack", lambda *a: (1, 4243, 1))
    with pytest.raises(tool.ArchiveError, match="ne répond pas"):
        tool.order(op="status")
    server.shutdown()


# ------------------------------------------------------------------ outil root

@pytest.fixture
def root(live, monkeypatch, tmp_path):
    """Outil root branché sur le service, sans socket ni /etc."""
    monkeypatch.setattr(tool, "ADMIN", tmp_path / "admin")
    monkeypatch.setattr(tool, "CONF", live.etc / "archive.json")
    monkeypatch.setattr(tool, "MAIL_CONF", tmp_path / "mail.json")
    monkeypatch.setattr(tool, "RSPAMD_CONF", live.etc / "archive.json")
    monkeypatch.setattr(tool, "DOWNLOADS", tmp_path / "downloads")
    monkeypatch.setattr(store, "BASE", live.base)
    monkeypatch.setattr(store, "KEYS_DIR", live.etc / "keys")
    for function in (store.segments, store.chain, store.verify):
        monkeypatch.setattr(function, "__defaults__", tuple(live.base if d == store.Path("/var/lib/spambuntu/archive") else d for d in function.__defaults__))
    monkeypatch.setattr(store.Reader.__init__, "__defaults__", (live.base, live.etc / "keys"))
    os.utime(live.etc / "archive.json", (1, 1))
    log = tmp_path / "rspamd.log"
    log.write_text("debut\n")
    monkeypatch.setattr(tool.maillogs, "LOG_FILE", log)
    live.audits, live.events = [], []

    class Audit:
        def append(self, event, actor, ip, detail):
            live.audits.append((event, actor, detail))
    monkeypatch.setattr(tool.auditlog, "Audit", Audit)
    monkeypatch.setattr(tool.events, "emit", lambda *a, **k: live.events.append((a, k)))

    def order(timeout=0, **data):
        try:
            result = live.srv.order(json.loads(json.dumps(data)))
        except store.ArchiveError as exc:
            raise tool.ArchiveError(str(exc)) from None
        return result
    monkeypatch.setattr(tool, "order", order)
    monkeypatch.setattr(tool, "authorize", lambda p: ("lea", "192.0.2.1", tool.words(p.get("reason"), "Motif", 5, 300)))
    live.log, live.conf = log, lambda **kw: ((live.etc / "archive.json").write_text(json.dumps({**CONF, **kw})), os.utime(live.etc / "archive.json", (1, 1)))
    return live


def log_line(mark, qid="4FxAAA1", action="no action", rcpt="marie@exemple.fr", ip="203.0.113.9", extra=""):
    when = time.strftime("%Y-%m-%d %H:%M:%S")
    failure = ""
    if mark.startswith("echec:"):                                       # le module l'écrit dans sa propre ligne ; root ne lit que celle-là
        seen = {"dir": "in", "action": action, "qid": qid, "mid": "1@client.test", "from": "paul@client.test", "rcpts": [rcpt], "count": 1, "ip": ip, "user": ""}
        failure = f"{when} #99(normal) <abc>; lua; spambuntu_archive.lua:64: spambuntu_archive : message non archivé ({mark[6:]}) {json.dumps(seen)}\n"
    symbols = f"R_SPF_ALLOW(-0.20){{+ip4:203.0.113.9;}}{extra}" + (f",SPAMBUNTU_ARCHIVE(0.00){{{mark};}}" if mark else "")
    return failure + (f"{when} #99(normal) <abc>; task; rspamd_task_write_log: id: <1@client.test>, qid: <{qid}>, ip: {ip}, from: <paul@client.test>, "
            f"(default: F ({action}): [1.00/15.00] [{symbols}]), len: 900, time: 12.0ms, dns req: 1, digest: <x>, rcpts: <{rcpt}>, mime_rcpts: <{rcpt}>\n")


def test_messages_delivered_without_a_copy_become_visible_gaps(root):
    tool.cmd_tick()                                                     # premier passage : le journal d'avant ne compte pas
    with open(root.log, "a", encoding="utf-8") as fh:
        fh.write(log_line("ok", "4FxOK001") + log_line("hors", "4FxHORS1") + log_line("echec:service indisponible", "4FxFAIL1") + log_line("", "4FxNONE1") + log_line("", "4FxREJE1", "reject")
                 + log_line("", "4FxSOFT1", "soft reject") + log_line("", "4FxAILL1", rcpt="x@ailleurs.test") + log_line("", "4FxLOCA1", ip="127.0.0.1") + log_line("echec:plus de place", "4FxQUAR1", "quarantine")
                 + log_line("echec:plus de place", "4FxFAUX1", extra=",AUTRE(0.00){SPAMBUNTU_ARCHIVE(0.00){ok;}"))
    tool.cmd_tick()
    found = {m["qid"]: m for m in root.reader().metas(store.segments(root.base)[-1]) if m["kind"] == "gap"}
    assert set(found) == {"4FxFAIL1", "4FxNONE1", "4FxQUAR1", "4FxFAUX1"}
    assert found["4FxFAIL1"]["reason"] == "service indisponible" and "non exécuté" in found["4FxNONE1"]["reason"]
    status = tool.cmd_status()
    assert status["gaps_day"] == 4 and status["problems"][0]["key"] == "gap" and status["problems"][0]["severity"] == "critical" and "paul" not in json.dumps(status)
    assert root.verify()["gaps"] == 4 and root.verify()["ok"]
    tool.cmd_tick()
    assert tool.cmd_status()["gaps_day"] == 4                           # jamais comptés deux fois


def test_gaps_wait_for_a_service_that_is_down(root, monkeypatch):
    tool.cmd_tick()
    with open(root.log, "a", encoding="utf-8") as fh:
        fh.write(log_line("echec:service indisponible"))
    real = tool.order

    def down(**kw):
        raise tool.ArchiveError("Le service d'archivage ne répond pas")
    monkeypatch.setattr(tool, "order", down)
    tool.cmd_tick()
    status = tool.cmd_status()
    assert status["pending"] == 1 and {"gap", "service"} <= {p["key"] for p in status["problems"]}
    monkeypatch.setattr(tool, "order", real)
    tool.cmd_tick()
    assert tool.cmd_status()["pending"] == 0 and root.verify()["gaps"] == 1


def test_nothing_happens_on_a_gateway_that_never_used_it(root):
    root.conf(enabled=False)
    assert tool.cmd_tick()["skipped"] and not (tool.ADMIN / "state.json").exists() and not store.segments(root.base)
    assert tool.cmd_status()["problems"] == []


def fill(root, ages, **meta):
    w, now = root.srv.writer(), time.time()
    return [w.message(b"message %d" % a, {**META, "subject": f"il y a {a} jours", **meta}, now - a * DAY) for a in sorted(ages, reverse=True)]


def test_expired_messages_are_erased_held_ones_stay(root):
    fill(root, [40, 35, 5])
    root.srv.writer().message(b"litige", {**META, "from": "avocat@client.test"}, time.time())
    w = root.srv.writer()
    w.close()
    now = time.time()
    hold = tool.cmd_hold({"reason": "procédure en cours", "name": "Litige 1", "address": "client.test", "from": time.strftime("%Y-%m-%d", time.localtime(now - 36 * DAY)), "to": ""})
    tool.cmd_tick()
    left = sorted(m["subject"] for s in store.segments(root.base) if (only(root, s) / "key.json").exists() for m in root.reader().metas(s) if m.get("subject"))
    assert left == ["il y a 35 jours", "il y a 5 jours"] and root.audits[-1][0] == "archive.purge" and root.audits[-1][2]["count"] == 1
    result = root.verify(full=True)
    assert result["ok"] and result["purged"] == 1, result["errors"]
    assert not (only(root, store.segments(root.base)[0]) / "key.json").exists()     # clé détruite avec le segment vide
    tool.cmd_release({"reason": "affaire close", "id": hold["id"]})
    state = tool.load("state.json", {})
    tool.save("state.json", {**state, "purge_at": 0})
    tool.cmd_tick()
    assert root.verify(full=True)["purged"] == 2 and root.verify()["ok"]
    assert [a[0] for a in root.audits if a[0] in ("archive.hold", "archive.release")] == ["archive.hold", "archive.release"]
    with pytest.raises(tool.ArchiveError, match="n'existe plus"):
        tool.cmd_release({"reason": "affaire close", "id": hold["id"]})


def test_a_shorter_retention_waits_a_week(root):
    state = {}
    assert tool.effective_days(state, 365, 1000) == 365 and tool.effective_days(state, 30, 2000) == 365
    assert tool.effective_days(state, 30, 2000 + 6 * DAY) == 365 and tool.effective_days(state, 30, 2000 + 7 * DAY) == 30
    assert tool.effective_days(state, 400, 9e9) == 400 and tool.effective_days(state, 1, 9e9) == 400 and tool.effective_days(state, 2, 9e9 + 6 * DAY) == 400


def test_an_unreadable_segment_is_never_erased(root):
    fill(root, [40])
    root.srv.writer().close()
    (only(root) / "key.json").write_text("{}")
    root.srv.writer().message(RAW, META)
    tool.cmd_tick()
    assert (len(list(root.base.rglob("*.bin")))) == 2 and "purge" in {p["key"] for p in tool.cmd_status()["problems"]}


def test_interrupted_erasure_is_finished_later(root):
    entry = fill(root, [40])[0]
    root.srv.writer().close()
    seg = store.segments(root.base)[0]
    root.srv.writer().note("purge", seg=seg, c=1, r=[[entry["n"], entry["n"]]])     # déclaré, puis coupure de courant
    assert root.verify()["ok"]
    tool.cmd_tick()
    assert not list(only(root, seg).rglob("*.bin")) and root.verify()["ok"] and root.verify()["purged"] == 1


def test_search_filters_and_requires_a_reason(root):
    fill(root, [3, 1, 0])
    root.srv.writer().message(RAW, {**META, "dir": "out", "from": "marie@exemple.fr", "rcpts": ["Bob+x@autre.test"], "subject": "Réponse"})
    ask = lambda reason="demande de la DRH", **c: tool.cmd_search({"reason": reason, "criteria": c})  # noqa: E731
    assert len(ask(address="exemple.fr")["results"]) == 4 and [m["subject"] for m in ask(address="bob@autre.test")["results"]] == ["Réponse"]
    assert len(ask(direction="out")["results"]) == 1 and len(ask(subject="IL Y A")["results"]) == 3
    today = time.strftime("%Y-%m-%d")
    assert len(ask(**{"from": today})["results"]) == 2 and ask(to="2020-01-01")["results"] == []
    assert root.audits[-1][0] == "archive.search" and root.audits[-1][2] == {"reason": "demande de la DRH", "criteria": {"to": "2020-01-01"}}
    before = len(root.audits)
    for bad in (lambda: ask(reason="", address="exemple.fr"), lambda: ask(reason="a", address="exemple.fr"), lambda: ask(), lambda: ask(address="<x>"),
                lambda: ask(**{"from": "hier"}), lambda: ask(**{"from": "2026-02-31"}), lambda: ask(**{"from": "2026-02-10", "to": "2026-02-01"})):
        with pytest.raises(tool.ArchiveError):
            bad()
    assert len(root.audits) == before


def test_no_audit_no_access(root, monkeypatch):
    entry = root.srv.writer().message(RAW, META)

    class Broken:
        def append(self, *a):
            raise tool.auditlog.AuditError("Journal d'audit illisible")
    monkeypatch.setattr(tool.auditlog, "Audit", Broken)
    seg = store.segments(root.base)[0]
    for call in (lambda: tool.cmd_search({"reason": "motif valable", "criteria": {"address": "exemple.fr"}}), lambda: tool.cmd_read({"reason": "motif valable", "segment": seg, "id": entry["id"]}),
                 lambda: tool.cmd_export({"reason": "motif valable", "items": [f"{seg}/{entry['id']}"]})):
        with pytest.raises(tool.auditlog.AuditError):
            call()
    assert not (root.tmp / "downloads").exists()


def test_reading_shows_text_only_and_is_logged(root):
    entry = root.srv.writer().message(b"From: a@b.test\r\nContent-Type: text/html\r\n\r\n<script>x</script><p>Bonjour</p>", META)
    seg = store.segments(root.base)[0]
    result = tool.cmd_read({"reason": "motif valable", "segment": seg, "id": entry["id"]})
    assert result["preview"]["text"] == "Bonjour" and result["chain"]["h"] == entry["h"] and root.audits[-1][:2] == ("archive.view", "lea")
    for segment, ident in (("../x", entry["id"]), (seg, "../../x"), (seg, "0" * 32), ("20200101-001", entry["id"])):
        with pytest.raises(tool.ArchiveError, match="pas dans l'archive"):
            tool.cmd_read({"reason": "motif valable", "segment": segment, "id": ident})


def test_export_can_be_checked_without_the_appliance(root, tmp_path):
    entries = fill(root, [2, 1, 0])
    tool.cmd_tick()
    seg = {e["id"]: s for s in store.segments(root.base) for e in store.chain(s, root.base) if e["k"] == "msg"}
    result = tool.cmd_export({"reason": "réquisition 12", "items": [f"{seg[e['id']]}/{e['id']}" for e in (entries[2], entries[0])]})
    assert result["count"] == 2 and root.audits[-1][0] == "archive.export" and root.audits[-1][2]["count"] == 2
    path = tool.DOWNLOADS / result["file"]
    assert re.fullmatch(r"archive-\d{8}-\d{6}-[0-9a-f]{16}\.zip", result["file"]) and path.stat().st_mode & 0o777 == 0o640
    out = tmp_path / "sorti"
    zipfile.ZipFile(io.BytesIO(path.read_bytes())).extractall(out)
    check = lambda: subprocess.run([sys.executable, "-I", str(out / "verifier.py")], capture_output=True, text=True, timeout=30, check=False)  # noqa: E731
    assert check().returncode == 0 and "2 message(s) contrôlé(s), 0 erreur(s)" in check().stdout
    chain = (out / "chaine.jsonl").read_text()
    assert "paul" not in chain and "marie" not in chain                 # les autres messages de la période restent anonymes
    eml = sorted((out / "messages").glob("*.eml"))[0]
    good = eml.read_bytes()
    eml.write_bytes(good + b"!")
    assert check().returncode == 1 and "différent" in check().stdout
    eml.write_bytes(good)
    (out / "chaine.jsonl").write_text(chain.replace('"s":', '"s":9', 1))
    assert check().returncode == 1
    with pytest.raises(tool.ArchiveError, match="Sélection"):
        tool.cmd_export({"reason": "réquisition 12", "items": ["../../etc/passwd"]})
    with pytest.raises(tool.ArchiveError, match="Aucun message"):
        tool.cmd_export({"reason": "réquisition 12", "criteria": {"address": "personne@ailleurs.test"}})
    assert not list(tool.ADMIN.glob(".export-*"))


def test_anchor_goes_to_the_events_and_notices_a_rollback(root):
    root.srv.writer().message(RAW, META)
    tool.cmd_tick()
    (_, kind), sent = root.events[0]
    assert kind == "head" and sent["detail"] == {"n": 2, "h": root.srv.writer().head} and tool.anchors()[-1]["n"] == 2
    root.srv._writer = None
    shutil.rmtree(root.base / "segments")
    root.srv.writer().message(RAW, META)
    root.srv._writer.n = 1
    tool.cmd_tick()
    assert "chain" in {p["key"] for p in tool.cmd_status()["problems"]}


# ------------------------------------------------------------------ horodatage RFC 3161

@pytest.fixture
def tsa(tmp_path):
    """Autorité d'horodatage locale, faite avec openssl."""
    import http.server
    d = tmp_path / "tsa"
    d.mkdir()
    (d / "ext").write_text("extendedKeyUsage=critical,timeStamping\n")
    (d / "serial").write_text("01\n")
    (d / "conf").write_text(f"[tsa]\ndefault_tsa=t\n[t]\ndir={d}\nserial={d}/serial\ncrypto_device=builtin\nsigner_cert={d}/tsa.crt\nsigner_key={d}/tsa.key\nsigner_digest=sha256\n"
                            "default_policy=1.2.3.4.1\ndigests=sha256\naccuracy=secs:1\nordering=yes\ntsa_name=yes\ness_cert_id_chain=no\n")
    run = lambda *a: subprocess.run(["openssl", *a], check=True, capture_output=True, cwd=d)  # noqa: E731
    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.crt", "-subj", "/CN=AC essai", "-days", "2")
    run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "tsa.key", "-out", "tsa.csr", "-subj", "/CN=TSA essai")
    run("x509", "-req", "-in", "tsa.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-out", "tsa.crt", "-days", "2", "-extfile", "ext")

    class Handler(http.server.BaseHTTPRequestHandler):
        broken = False

        def do_POST(self):
            (d / "q").write_bytes(self.rfile.read(int(self.headers["Content-Length"])))
            subprocess.run(["openssl", "ts", "-reply", "-config", "conf", "-queryfile", "q", "-out", "r"], capture_output=True, cwd=d, check=True)
            data = b"n'importe quoi" if Handler.broken else (d / "r").read_bytes()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass
    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield SimpleNamespace(url=f"http://127.0.0.1:{server.server_address[1]}/", ca=(d / "ca.crt").read_text(), handler=Handler, dir=d)
    server.shutdown()


def test_timestamp_by_a_third_party(root, tsa, monkeypatch):
    digest = "ab" * 32
    result = tool.tsa_exchange(tsa.url, digest, tsa.ca)
    assert result["verified"] and re.search(r"GMT", result["time"]) and bytes.fromhex(digest) in base64.b64decode(result["token"])
    assert tool.tsa_exchange(tsa.url, digest, "")["verified"] is False
    other = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "/dev/null", "-subj", "/CN=autre", "-days", "2"], capture_output=True, text=True, check=True).stdout
    with pytest.raises(tool.ArchiveError, match="autorité"):
        tool.tsa_exchange(tsa.url, digest, other)
    root.conf(tsa_url=tsa.url, tsa_ca=tsa.ca)
    monkeypatch.setattr(tool, "stamp_as_service", tool.tsa_exchange)
    root.srv.writer().message(RAW, META)
    tool.cmd_tick()
    assert tool.cmd_status()["tsa"]["tsa"]["verified"] and (tool.ADMIN / "tsa" / "2.tsr").stat().st_size > 200
    tsa.handler.broken = True
    with pytest.raises(tool.ArchiveError, match="refusé"):
        tool.tsa_exchange(tsa.url, digest, "")
    for url in ("file:///etc/passwd", "http://x/ y"):
        with pytest.raises(tool.ArchiveError, match="invalide"):
            tool.tsa_exchange(url, digest, "")


# ------------------------------------------------------------------ droit dédié

def test_the_right_is_checked_from_the_signed_ticket(auth, monkeypatch, tmp_path):  # noqa: F811
    log = acc.audit_for(tmp_path)
    store_ = acc.Store(tmp_path, log)
    monkeypatch.setattr(tool.accounts, "Store", lambda: store_)
    monkeypatch.setattr(tool.auditlog, "Audit", lambda: log)
    account(auth, "lea", "archivist")
    with contextlib.closing(sqlite3.connect(auth.app.config["CONSOLE_DB"])) as con:
        tickets = dict(con.execute("SELECT user, ticket FROM sessions"))
    assert tool.authorize({"ticket": tickets["lea"], "reason": "motif valable", "ip": "192.0.2.1"})[0] == "lea"
    with pytest.raises(tool.ArchiveError, match="rôle"):                # administrateur : pas de lecture d'office
        tool.authorize({"ticket": tickets["admin"], "reason": "motif valable"})
    assert log.search()["entries"][0]["event"] == "access.denied"
    with pytest.raises(acc.AccountError):
        tool.authorize({"ticket": "faux.jeton", "reason": "motif valable"})


def test_admin_grants_the_right_but_a_lesser_role_cannot(auth):  # noqa: F811
    assert "archive.read" not in acc.ROLES["admin"][2]
    client, _ = account(auth, "lea", "archivist")                       # créé par « admin »
    assert client.get("/archive").status_code == 200 and client.get("/archivage").status_code == 403 and client.get("/quarantaine").status_code == 403
    assert auth.client.get("/archive").status_code == 403 and auth.client.get("/archivage").status_code == 200


# ------------------------------------------------------------------ section

def ctx():
    return SimpleNamespace(domains=["exemple.fr"], mail=mailcfg.validate(GOOD), sections={}, postconf={})


def test_section_does_nothing_until_it_is_set():
    s = config.get("archive")
    assert s.render(s.validate({}), ctx()).files == {}
    with pytest.raises(config.ConfigError, match="Cochez"):
        s.validate({"enabled": True})
    cfg = s.validate({"enabled": True, "acknowledged": True, "exclude": ["@Exemple.fr", "RH@exemple.fr"]})
    files = s.render(cfg, ctx()).files
    assert cfg["exclude"] == ["exemple.fr", "rh@exemple.fr"] and set(files) == {s.CONF, s.RSPAMD} and json.loads(files[s.CONF].text)["domains"] == ["exemple.fr"]
    assert files[s.CONF].mode == 0o640 and s.validate(cfg) == cfg
    assert set(s.render({**cfg, "enabled": False}, ctx()).files) == {s.CONF}        # arrêté : la durée s'applique toujours


@pytest.mark.parametrize("raw", [{"days": 0}, {"min_free_gb": 0}, {"tsa_url": "ftp://x"}, {"tsa_url": "https://a:b@x/"}, {"tsa_ca": "-----BEGIN PRIVATE KEY-----"}, {"exclude": ["a b"]}, {"only": ["../x"]},
                                 {"enabled": True, "acknowledged": True, "inbound": False, "outbound": False}, {"inconnu": 1}])
def test_section_refuses(raw):
    with pytest.raises(config.ConfigError):
        config.get("archive").validate(raw)


# ------------------------------------------------------------------ console

STATUS = {"ok": True, "enabled": True, "used_before": True, "n": 9, "h": "ab" * 32, "head_at": 1_800_000_000, "used": 5_000_000, "free": 9_000_000_000, "gaps_day": 2, "gaps_month": 3,
          "last_gap": {"t": 1_800_000_000, "reason": "plus de place"}, "pending": 0, "problems": [{"key": "gap", "severity": "critical", "title": "Archive : 2 messages", "detail": "x"}],
          "verify": {"at": 1_800_000_000, "ok": False, "error_count": 1, "errors": ["Segment <b>"], "messages": 7, "purged": 1, "full_at": 0}, "retention": {"days": 365, "next": 30, "since": 1_800_000_000},
          "holds": 1, "tsa": {"n": 9, "tsa": {"time": "Dec 26", "verified": False}}, "tsa_error": "muet", "key_ids": ["ab12"], "grace": 7}
REF = "20261226-001/" + "a" * 32
FOUND = {"seg": "20261226-001", "id": "a" * 32, "t": 1_800_000_000, "kind": "msg", "dir": "in", "from": "<b>paul@client.test", "rcpts": ["marie@exemple.fr"], "rcpt_count": 3, "subject": "<script>x</script>",
         "size": 900, "action": "quarantine", "hfrom": "Paul", "reason": None, "mid": "", "qid": ""}


@pytest.fixture
def pages(auth, tmp_path):  # noqa: F811
    (tmp_path / "console-conf").mkdir()
    auth.app.config["CONSOLE_DIR"] = str(tmp_path / "console-conf")
    auth.calls, auth.answers = [], {"status": STATUS, "search": {"ok": True, "results": [FOUND, {**FOUND, "kind": "gap", "reason": "plus de place"}], "truncated": True, "unreadable": ["Segment X"]},
                                    "read": {"ok": True, "message": {**FOUND, "hto": "", "date": "", "ip": "", "user": "", "sha256": "cd" * 32}, "chain": {"n": 3, "t": 1, "h": "ef" * 32}, "anchor": None,
                                             "preview": {"text": "<i>texte</i>", "truncated": True, "attachments": [{"name": "<a>.pdf", "type": "application/pdf", "size": 9}], "links": []}},
                                    "holds": {"ok": True, "open": [{"id": "b" * 16, "name": "Litige", "address": "", "from": "2026-01-01", "to": "2026-02-01", "reason": "r", "by": "lea", "at": 1}], "closed": []}}

    def runner(program, args, timeout=0, stdin=None):
        auth.calls.append((program, args, json.loads(stdin) if stdin else None))
        return auth.answers.get(args[0], {"ok": True}) if program == "spambuntu-archive" else {"ok": False, "error": "essai"}
    auth.app.config["TOOL_RUNNER"] = runner
    auth.lea, _ = account(auth, "lea", "archivist")
    auth.head = {"X-CSRF-Token": csrf(auth.lea, "/compte")}
    return auth


def test_settings_page(pages):
    html = pages.client.get("/archivage").get_data(as_text=True)
    assert "Segment &lt;b&gt;" in html and "NF Z42-013" in html and "plus de place" in html
    r = pages.client.post("/archivage", data={"enabled": "on", "inbound": "on", "days": "90", "max_gb": "10", "min_free_gb": "5"}, headers=pages.headers)
    assert r.status_code == 422 and "Cochez la case" in r.get_data(as_text=True) and 'value="90"' in r.get_data(as_text=True)
    ok = pages.client.post("/archivage", data={"enabled": "on", "acknowledged": "on", "inbound": "on", "days": "90", "max_gb": "10", "min_free_gb": "5", "exclude": "rh@exemple.fr"}, headers=pages.headers)
    assert ok.status_code == 302


def test_consultation_pages_escape_and_pass_the_ticket(pages):
    form = {"reason": "demande de la DRH", "address": "exemple.fr"}
    html = pages.lea.post("/archive", data=form, headers=pages.head).get_data(as_text=True)
    assert "&lt;script&gt;" in html and "<script>x" not in html and "Sans copie" in html
    program, args, sent = pages.calls[-1]
    assert args == ["search"] and sent["ticket"] and sent["reason"] == "demande de la DRH" and sent["criteria"]["address"] == "exemple.fr"
    html = pages.lea.post("/archive/message", data={**form, "ref": REF}, headers=pages.head).get_data(as_text=True)
    assert "&lt;i&gt;texte" in html and pages.calls[-1][2]["segment"] == "20261226-001"
    assert pages.lea.post("/archive/message", data={"ref": "../x"}, headers=pages.head).status_code == 404
    assert "Litige" in pages.lea.get("/archive/gels").get_data(as_text=True)
    assert pages.lea.post(f"/archive/gels/{'b' * 16}/lever", data={"reason": "affaire close"}, headers=pages.head).status_code == 422
    assert pages.lea.post(f"/archive/gels/{'b' * 16}/lever", data={"reason": "affaire close", "confirm": "on"}, headers=pages.head).status_code == 302


def test_an_export_is_given_only_to_the_browser_that_asked(pages, tmp_path):
    name = "archive-20261226-101010-" + "c" * 16 + ".zip"
    (tmp_path / name).write_bytes(b"PK")
    pages.app.config["DOWNLOADS"] = str(tmp_path)
    assert pages.lea.get(f"/archive/fichiers/{name}").status_code == 302
    pages.answers["export"] = {"ok": True, "file": name}
    r = pages.lea.post("/archive/export", data={"reason": "réquisition", "ref": REF}, headers=pages.head)
    assert r.status_code == 302 and pages.calls[-1][2]["items"] == [REF]
    assert pages.lea.get(r.headers["Location"]).data == b"PK"
    assert pages.client.get(f"/archive/fichiers/{name}").status_code == 403 and pages.client.get(f"/supervision/fichiers/{name}").status_code == 302
    assert pages.lea.post("/archive/export", data={"reason": "réquisition", "ref": "../../x"}, headers=pages.head).status_code == 422


def test_sudo_and_unit_are_strict():
    sudo = (ROOT / "appliance/sudoers/spambuntu-archive").read_text(encoding="utf-8")
    assert "*" not in "".join(line for line in sudo.splitlines() if not line.startswith("#")) and "archive tick" not in sudo and "tsa" not in sudo
    unit = (ROOT / "appliance/systemd/spambuntu-archive.service").read_text(encoding="utf-8")
    assert "User=spambuntu-archive" in unit and "InaccessiblePaths=-/etc/spambuntu-archive/keys" in unit
