"""Relecture en adversaire de l'archive : ce qu'un expéditeur, un service d'écriture détourné ou un administrateur sans le droit d'archive pourrait tenter."""
import io
import json
import os
import subprocess
import sys
import time
import zipfile

import pytest

import spambuntu_archive as tool
import spambuntu_archive_store as store
import spambuntu_config as config
from test_archive import CONF, DAY, META, RAW, REF, auth, box, fill, live, log_line, only, pages, root, web  # noqa: F401

STAMP = time.strftime("%Y-%m-%d %H:%M:%S")


def failure(qid="4FxFAIL1", why="service indisponible", **meta):
    """La ligne que le module Rspamd écrit pour un message qu'il n'a pas pu copier."""
    data = {"qid": qid, "dir": "in", "action": "no action", "from": "paul@client.test", "rcpts": ["marie@exemple.fr"], "mid": "1@client.test", "ip": "203.0.113.9", "user": "", **meta}
    return f"{STAMP} #99(normal) <abc>; lua; spambuntu_archive.lua:64: spambuntu_archive : message non archivé ({why}) {json.dumps(data)}\n"


def gaps(root):  # noqa: F811
    return {m["qid"]: m for s in store.segments(root.base) for m in root.reader().metas(s) if m["kind"] == "gap"}


def note(root, text):  # noqa: F811
    with open(root.log, "a", encoding="utf-8") as fh:
        fh.write(text)


# ------------------------------------------------------------------ un expéditeur ne cache pas un message manquant

def test_a_sender_cannot_hide_a_missing_copy(root):  # noqa: F811
    """Lignes relevées sur une vraie passerelle : l'adresse d'enveloppe, l'identifiant et Reply-To sont recopiés tels quels dans le bilan de Rspamd."""
    tool.cmd_tick()
    forged = log_line("x", "4FxFORG1").replace("{x;}", "{echec:service indisponible;}").replace("from: <paul@client.test>", "from: <a>, (default: T (reject): [9/9] []), @client.test>")
    cut = f"{STAMP} #99(normal) <abd>; task; rspamd_task_write_log: id: <{'b' * 8000}\n"
    option = log_line("x", "4FxOPTI1", extra=",HAS_REPLYTO(0.00){SPAMBUNTU_ARCHIVE(0.00){ok;}]),@x.test;}")
    note(root, failure("4FxFORG1", **{"from": "a>, (default: T (reject): [9/9] []), @client.test"}) + forged + failure("4FxLONG1", mid="b" * 200) + cut + failure("4FxOPTI1") + option)
    tool.cmd_tick()
    assert set(gaps(root)) == {"4FxFORG1", "4FxLONG1", "4FxOPTI1"} and tool.cmd_status()["gaps_day"] == 3


def test_a_sender_cannot_invent_missing_copies(root):  # noqa: F811
    """Fausses alertes : un message bien archivé, dont une option imite la fin du bilan ou une marque d'échec."""
    tool.cmd_tick()
    note(root, log_line("ok", "4FxOK002", extra=",HAS_REPLYTO(0.00){x]),@x.test;}") + log_line("ok", "4FxOK003", extra=",HAS_REPLYTO(0.00){SPAMBUNTU_ARCHIVE(0.00){echec:x;}")
         + log_line("ok", "4FxOK004").replace("1@client.test", "spambuntu_archive?:?message?non?archivé?(x)"))
    tool.cmd_tick()
    assert gaps(root) == {}


def test_an_unreadable_failure_line_is_still_a_gap(root):  # noqa: F811
    tool.cmd_tick()
    note(root, failure("4FxCOUPE")[:-30] + "\n")
    tool.cmd_tick()
    assert tool.cmd_status()["gaps_day"] == 1 and len(gaps(root)) == 1


def test_gaps_beyond_the_waiting_list_are_counted_in_the_chain(root, monkeypatch):  # noqa: F811
    monkeypatch.setattr(tool, "MAX_PENDING", 3)
    tool.cmd_tick()
    note(root, "".join(failure(f"4FxFAIL{i}") for i in range(8)))
    tool.cmd_tick()
    found = [m for s in store.segments(root.base) for m in root.reader().metas(s)]
    assert len(found) == 4 and any("5 autre(s)" in m["reason"] for m in found) and tool.cmd_status()["gaps_day"] == 8


# ------------------------------------------------------------------ le contrôle dit la vérité

def erase_as_service(root, seg, entry, **kw):  # noqa: F811
    """Ce que peut faire le compte du service, détourné : retirer un message et inscrire lui-même l'effacement."""
    root.srv.writer().note("purge", seg=seg, c=1, r=[[entry["n"], entry["n"]]], **kw)
    (only(root, seg) / "d" / entry["id"][:2] / f"{entry['id']}.bin").unlink()
    path = only(root, seg) / "meta.idx"
    path.write_bytes(b"".join(x for x in path.read_bytes().splitlines(True) if not x.startswith(entry["id"].encode())))


def test_an_erasure_root_never_decided_is_an_anomaly(root):  # noqa: F811
    entry = root.srv.writer().message(RAW, META)
    root.srv.writer().message(RAW, META)
    seg = store.segments(root.base)[-1]
    tool.cmd_tick()
    assert tool.cmd_verify(True)["ok"]
    erase_as_service(root, seg, entry)
    result = tool.cmd_verify(False)
    assert not result["ok"] and "jamais décidé" in result["errors"][0]


def test_an_erasure_root_decided_is_not(root):  # noqa: F811
    fill(root, [40, 40, 5])
    tool.cmd_tick()
    result = tool.cmd_verify(True)
    assert result["ok"] and result["purged"] == 2, result["errors"]


def test_an_erasure_cannot_be_declared_in_advance(box):  # noqa: F811
    w = box.writer()
    first = w.message(RAW, META)
    seg = store.segments(box.base)[0]
    w.note("purge", seg=seg, c=9, r=[[first["n"], 10 ** 9]])
    later = w.message(RAW, META)
    for entry in (first, later):
        (only(box) / "d" / entry["id"][:2] / f"{entry['id']}.bin").unlink()
    path = only(box) / "meta.idx"
    path.write_bytes(b"")
    result = box.verify()
    assert not result["ok"] and any(f"n° {later['n']} " in e for e in result["errors"]) and not any(f"n° {first['n']} " in e for e in result["errors"])


def test_a_second_entry_with_the_same_id_does_not_replace_a_message(box, monkeypatch):  # noqa: F811
    w = box.writer()
    first = w.message(RAW, META)
    real = store.secrets.token_hex
    path = only(box) / "d" / first["id"][:2] / f"{first['id']}.bin"
    path.unlink()
    (only(box) / "meta.idx").write_bytes(b"")
    monkeypatch.setattr(store.secrets, "token_hex", lambda n: first["id"] if n == 16 else real(n))
    w._meta.close()
    w._meta = open(only(box) / "meta.idx", "ab")  # noqa: SIM115
    w.message(RAW.replace(b"confidentiel", b"anodin"), META)
    result = box.verify(full=True)
    assert not result["ok"] and "deux fois" in " ".join(result["errors"])
    with pytest.raises(store.ArchiveError, match="altéré"):
        box.reader().find(store.segments(box.base)[0], first["id"])


def test_a_wiped_archive_is_not_an_archive_never_used(root):  # noqa: F811
    import shutil
    root.srv.writer().message(RAW, META)
    tool.cmd_tick()
    root.conf(enabled=False)
    shutil.rmtree(root.base / "segments")
    tool.save("verify.json", {})
    root.srv._writer = None
    tool.cmd_tick()
    status = tool.cmd_status()
    assert status["used_before"] and "chain" in {p["key"] for p in status["problems"]}


def test_reading_does_not_vouch_for_a_chain_cut_from_its_anchor(root):  # noqa: F811
    first = root.srv.writer().message(RAW, META)
    root.srv.writer().message(b"autre", META)
    tool.cmd_tick()
    seg = store.segments(root.base)[0]
    ask = {"reason": "motif valable", "segment": seg, "id": first["id"]}
    good = tool.cmd_read(ask)
    assert good["anchor"] and good["linked"] is True
    path = only(root, seg) / "chain.jsonl"
    lines = [json.loads(x) for x in path.read_bytes().splitlines()]
    lines[2] = store.link({**lines[2], "t": 1})                     # réécrite : sa propre empreinte est bonne, plus celle de l'ancrage
    path.write_text("".join(json.dumps(x, sort_keys=True, separators=(",", ":")) + "\n" for x in lines))
    assert tool.cmd_read(ask)["linked"] is False


def test_the_page_says_that_the_chain_is_broken(pages):  # noqa: F811
    read = pages.answers["read"]
    ask = lambda: pages.lea.post("/archive/message", data={"reason": "motif valable", "ref": REF}, headers=pages.head).get_data(as_text=True)  # noqa: E731
    pages.answers["read"] = {**read, "anchor": {"n": 9, "h": "0" * 64, "t": 1}, "linked": False}
    assert "Chaîne rompue après ce message" in ask() and "Conforme à la chaîne" not in ask()
    pages.answers["read"] = {**pages.answers["read"], "linked": True}
    assert "Conforme à la chaîne" in ask()


# ------------------------------------------------------------------ effacement anticipé, gels

def test_a_clock_that_jumps_erases_nothing_at_once(root):  # noqa: F811
    root.srv.writer().message(RAW, META)
    now = time.time()
    tool.cmd_tick(now)
    for later in (400 * DAY, 403 * DAY, 406 * DAY):
        tool.cmd_tick(now + later)
        assert list(root.base.rglob("*.bin")), later
    assert "clock" in {p["key"] for p in tool.load("state.json", {})["problems"]}
    for later in (406.9, 407.5):                                   # l'horloge était juste (machine éteinte longtemps) : l'effacement reprend
        tool.cmd_tick(now + later * DAY)
    assert not list(root.base.rglob("*.bin"))


def test_a_clock_put_right_forgets_the_jump(root):  # noqa: F811
    root.srv.writer().message(RAW, META)
    now = time.time()
    tool.cmd_tick(now)
    tool.cmd_tick(now + 400 * DAY)
    tool.cmd_tick(now + 600)
    assert "clock" not in {p["key"] for p in tool.load("state.json", {})["problems"]} and list(root.base.rglob("*.bin"))


def test_unreadable_holds_stop_every_erasure(root):  # noqa: F811
    fill(root, [40])
    root.srv.writer().close()
    tool.cmd_hold({"reason": "procédure en cours", "name": "Litige 1", "address": "client.test"})
    path = tool.ADMIN / "holds.json"
    good = path.read_text()
    path.write_text(good[:-5])
    tool.cmd_tick()
    assert list(root.base.rglob("*.bin")) and "purge" in {p["key"] for p in tool.cmd_status()["problems"]}
    with pytest.raises(tool.ArchiveError, match="gels"):
        tool.cmd_hold({"reason": "procédure en cours", "name": "Litige 2", "address": "autre.test"})
    assert path.read_text() == good[:-5]                            # jamais remplacé par une liste vide


def test_a_long_check_does_not_block_a_hold(root):  # noqa: F811
    code = ("import sys, fcntl, time; f = open(sys.argv[1], 'a'); fcntl.flock(f, fcntl.LOCK_EX); print('pris', flush=True); time.sleep(20)")
    tool.ADMIN.mkdir(parents=True, exist_ok=True)
    other = subprocess.Popen([sys.executable, "-c", code, str(tool.ADMIN / ".chaine.lock")], stdout=subprocess.PIPE)
    try:
        other.stdout.readline()
        started = time.time()
        assert tool.cmd_hold({"reason": "procédure en cours", "name": "Litige 1", "address": "client.test"})["ok"] and time.time() - started < 5
    finally:
        other.kill()
        other.wait()
        other.stdout.close()


def test_a_domain_hold_covers_the_displayed_sender(root):  # noqa: F811
    meta = {**META, "t": 1, "from": "rebond-42@routeur.test", "hfrom": "Paul <paul@client.test>"}
    assert tool.is_held(meta, [{"address": "client.test"}]) and tool.is_held(meta, [{"address": "paul@client.test"}])
    assert not tool.is_held(meta, [{"address": "ient.test"}]) and not tool.is_held({**meta, "hfrom": "p@client.test.autre.test"}, [{"address": "client.test"}])


# ------------------------------------------------------------------ trace, export

def test_every_exported_message_is_in_the_audit(root):  # noqa: F811
    entries = [root.srv.writer().message(b"m%d" % i, META) for i in range(230)]
    tool.cmd_tick()
    seg, refs = store.segments(root.base)[0], []
    refs = [f"{seg}/{e['id']}" for e in entries]
    for ask in ({"items": refs}, {"criteria": {"address": "exemple.fr"}}):
        root.audits.clear()
        tool.cmd_export({"reason": "réquisition 12", **ask})
        logged = [a[2]["ids"] for a in root.audits if a[0] == "archive.export"]
        assert sorted(i for ids in logged for i in ids) == sorted(refs) and max(map(len, logged)) <= 100


def test_a_killed_export_leaves_no_clear_text(root):  # noqa: F811
    root.srv.writer().message(RAW, META)
    tool.cmd_tick()
    left, fresh = tool.ADMIN / ".export-mort", tool.ADMIN / ".export-encours"
    left.write_bytes(RAW)
    fresh.write_bytes(RAW)
    os.utime(left, (time.time() - 7200,) * 2)
    tool.cmd_tick()
    assert not left.exists() and fresh.exists()


def test_the_verifier_refuses_what_the_chain_does_not_cover(root, tmp_path):  # noqa: F811
    root.srv.writer().gap({**META, "reason": "service indisponible"})
    root.srv.writer().message(RAW, META)
    tool.cmd_tick()
    result = tool.cmd_export({"reason": "réquisition 12", "criteria": {"address": "exemple.fr"}})
    out = tmp_path / "sorti"
    zipfile.ZipFile(io.BytesIO((tool.DOWNLOADS / result["file"]).read_bytes())).extractall(out)
    check = lambda: subprocess.run([sys.executable, "-I", str(out / "verifier.py")], capture_output=True, text=True, timeout=30, check=False)  # noqa: E731
    assert check().returncode == 0
    gap = next(p for p in (out / "messages").glob("*.json") if json.loads(p.read_text())["kind"] == "gap")
    for name in (gap.with_suffix(".eml").name, "9 (copie).eml", "piece.txt"):
        extra = out / "messages" / name
        extra.write_bytes(b"Subject: faux\n\n")
        done = check()
        assert done.returncode == 1 and name in done.stdout, (name, done.stdout, done.stderr)
        extra.unlink()


# ------------------------------------------------------------------ réglages

def test_going_back_to_the_defaults_is_applied(tmp_path, monkeypatch):
    """Tout remettre d'origine doit remplacer le réglage appliqué, sinon l'ancienne durée continue d'effacer."""
    section = config.get("archive")
    ctx = type("Ctx", (), {"domains": ["exemple.fr"]})()
    applied = tmp_path / "archive.json"
    monkeypatch.setattr(section, "CONF", str(applied))
    assert section.render(section.validate({}), ctx).files == {}
    applied.write_text(json.dumps({**CONF, "days": 1}))
    files = section.render(section.validate({}), ctx).files
    assert json.loads(files[str(applied)].text)["days"] == 365
