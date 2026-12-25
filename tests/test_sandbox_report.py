"""Rapport de détonation : contrôle strict d'une entrée hostile, score, indicateurs, disque et aperçu."""
import base64
import copy
import json
import struct
import zlib

import pytest

import spambuntu_sandbox_report as rep

SHA = "a" * 64


def guest(**over):
    data = {"schema": 1, "agent": "1.0", "complete": True, "timed_out": False, "duration_ms": 1200, "sample": {"sha256": SHA, "size": 10, "kind": "script"},
            "scenarios": ["script exécuté avec bash"], "urls": ["http://c2.exemple.com/a?b=1"], "notes": [],
            "behaviors": [{"id": "download", "t": 5, "evidence": ["curl http://c2.exemple.com/a"], "member": ""}, {"id": "network_contact", "t": 6, "evidence": [], "member": ""}],
            "processes": [{"pid": 3, "ppid": 2, "cmd": "curl", "t": 5, "ok": True}], "files": [{"path": "/tmp/a", "op": "created", "size": 3, "sha256": "b" * 64, "t": 9}],
            "network": [{"proto": "http", "host": "C2.exemple.com", "ip": "", "port": 80, "detail": "GET http://c2.exemple.com/a", "t": 6}], "members": [], "code": []}
    data.update(over)
    return data


def png(width=4, height=2, color=2, depth=8, interlace=0, raw=None):
    channels = {0: 1, 2: 3}.get(color, 4)
    pixels = raw if raw is not None else b"".join(b"\0" + bytes(width * channels) for _ in range(height))
    return (b"\x89PNG\r\n\x1a\n" + rep._chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, depth, color, 0, 0, interlace))
            + rep._chunk(b"tEXt", b"Comment\0<script>") + rep._chunk(b"IDAT", zlib.compress(pixels)) + rep._chunk(b"IEND", b""))


def test_a_valid_report_is_normalized():
    r = rep.clean(json.dumps(guest()).encode())
    assert r["network"][0]["host"] == "c2.exemple.com" and r["processes"][0]["simulated"] is False
    assert rep.score_of(r) == 55 + round(25 / 4) and rep.verdict_of(61) == "suspicious" and rep.verdict_of(95) == "malicious" and rep.verdict_of(59) == "clean"
    assert rep.attack_of(r) == ["T1071.001", "T1105"]
    assert [b["id"] for b in rep.behaviors_of(r)] == ["download", "network_contact"]


@pytest.mark.parametrize("change", [
    {"schema": 2}, {"schema": None}, {"inconnu": 1}, {"sample": None}, {"sample": {"sha256": "../x", "size": 1, "kind": "pdf"}}, {"sample": {"sha256": SHA, "size": -1, "kind": "pdf"}},
    {"behaviors": [{"id": "<script>"}]}, {"behaviors": [{"id": "download", "evidence": ["x" * 401]}]}, {"behaviors": [{"id": "download"}] * 81}, {"behaviors": {"id": "download"}},
    {"behaviors": [{"id": "download", "t": True}]}, {"network": [{"proto": "gopher"}]}, {"network": [{"proto": "tcp", "ip": "1.2.3"}]}, {"network": [{"proto": "tcp", "port": 70000}]},
    {"files": [{"op": "created", "path": 5}]}, {"files": [{"op": "exec", "path": "x"}]}, {"files": [{"op": "created", "path": "x", "sha256": "zz"}]}, {"processes": [{"pid": "1"}]},
    {"processes": [{"pid": 1}] * 301}, {"code": [{"text": "x" * 6001}]}, {"notes": ["x"] * 31}, {"urls": [5]}, {"duration_ms": 10 ** 12}, {"members": [{"kind": "zip"}]},
])
def test_any_deviation_rejects_the_whole_report(change):
    with pytest.raises(rep.ReportError):
        rep.clean(guest(**change))


def test_unreadable_oversized_or_deeply_nested_reports_are_rejected():
    for raw in (b"", b"{", b"[]", b"\xff\xfe", b"null", b"[" * 100000, b'{"schema":1' + b" " * rep.MAX_REPORT):
        with pytest.raises(rep.ReportError):
            rep.clean(raw)


def test_control_and_direction_characters_are_neutralized():
    r = rep.clean(guest(processes=[{"pid": 1, "cmd": "a\x00\x1b[31m\u202egpj.exe\ud800"}], code=[{"title": "t\nx", "text": "ligne 1\nligne 2\x07"}]))
    assert not set("\x00\x1b\u202e") & set(r["processes"][0]["cmd"]) and "\n" in r["code"][0]["text"] and "\n" not in r["code"][0]["title"]
    json.dumps(r).encode("utf-8")


def test_a_repeated_behavior_counts_once_and_scores_are_capped():
    many = [{"id": i, "member": m} for i in ("download_exec", "encrypts_files", "dde") for m in ("a", "b")]
    assert rep.score_of(rep.clean(guest(behaviors=many))) == 100
    assert rep.score_of(rep.clean(guest(behaviors=[{"id": "dde", "member": "a"}, {"id": "dde", "member": "b"}]))) == 80
    assert rep.score_of(rep.clean(guest(behaviors=[]))) == 0
    assert "Aucun comportement" in rep.explain(rep.clean(guest(behaviors=[])))


def test_catalog_uses_real_attack_identifiers():
    for ident, (points, title, attack) in rep.CATALOG.items():
        assert 0 < points <= 100 and title and all(rep.ATTACK_RE.fullmatch(t) for t in attack), ident


def test_indicators_ignore_the_fake_network_and_office_namespaces():
    r = rep.clean(guest(network=[{"proto": "tcp", "ip": "198.18.0.2", "port": 80}, {"proto": "tcp", "ip": "185.220.101.1", "port": 4444}, {"proto": "tcp", "ip": "10.0.0.1", "port": 1}, {"proto": "dns", "host": "localhost"}],
                        urls=["http://schemas.openxmlformats.org/x", "https://mal.exemple.net:8443/p?q", "javascript:alert(1)", "http://user@x/"]))
    i = rep.indicators(r)
    assert i["ips"] == ["185.220.101.1"] and i["domains"] == ["mal.exemple.net"] and i["urls"] == ["https://mal.exemple.net:8443/p?q"] and SHA in i["sha256"]


def test_the_latest_intact_slot_of_the_disk_wins():
    a, b = rep.pack_slot(4, b'{"n":4}', b"", False), rep.pack_slot(5, b'{"n":5}', b"png", True)
    disk = a.ljust(rep.SLOT, b"\0") + b.ljust(rep.SLOT, b"\0")
    assert rep.unpack_disk(disk) == (b'{"n":5}', b"png", True)
    damaged = disk[:rep.SLOT] + b[:-2] + b"\0" * (rep.SLOT - len(b) + 2)               # écriture coupée : on garde l'emplacement précédent
    assert rep.unpack_disk(damaged) == (b'{"n":4}', b"", False)


def test_hostile_disks_are_rejected():
    head = rep.HEADER.pack(rep.MAGIC, 1, 0xFFFFFFFF, 0, 1, b"\0" * 32)
    lying = rep.HEADER.pack(rep.MAGIC, 1, 100, 5, 1, b"\0" * 32) + b"x" * 105
    for disk in (b"", b"\0" * rep.REPORT_DISK, b"\xff" * rep.REPORT_DISK, head.ljust(rep.REPORT_DISK, b"\0"), lying.ljust(rep.REPORT_DISK, b"\0"), rep.MAGIC):
        with pytest.raises(rep.ReportError):
            rep.unpack_disk(disk)


def test_preview_is_rebuilt_from_its_pixels():
    out = rep.clean_png(png())
    assert out.startswith(b"\x89PNG") and b"script" not in out and rep.clean_png(out) == out
    assert rep.clean_png(png(color=0))


@pytest.mark.parametrize("data", [b"", b"GIF89a", png()[:40], png(color=6), png(depth=16), png(interlace=1), png(width=5000), png(raw=b"\0" * 3), png(raw=b"\0" * 5000), png(raw=b"\x09" + bytes(12) + b"\0" + bytes(12)),
                                  b"\x89PNG\r\n\x1a\n" + rep._chunk(b"IDAT", b"x"), b"\x89PNG\r\n\x1a\n" + struct.pack(">I4s", 0xFFFFFFFF, b"IHDR")])
def test_anything_but_a_plain_picture_is_dropped(data):
    assert rep.clean_png(data) == b""


def test_decompression_bomb_in_the_preview_is_bounded():
    assert rep.clean_png(png(raw=b"\0" * 60_000_000)) == b""


def test_worker_envelope_is_checked_again():
    env = rep.envelope(guest(), png(), "qemu-tcg", "20261225-aaaaaaaa", 5000)
    r, preview, info = rep.open_envelope(json.loads(json.dumps(env)))
    assert r["sample"]["sha256"] == SHA and preview and info["engine"] == "qemu-tcg"
    for change in ({"engine": "autre"}, {"schema": 9}, {"preview": "%%%"}, {"preview": "A" * 3_000_000}, {"guest": {}}, {"extra": 1}, {"duration_ms": "1"}):
        with pytest.raises(rep.ReportError):
            rep.open_envelope({**copy.deepcopy(env), **change})
    assert rep.open_envelope({**env, "preview": base64.b64encode(b"pas une image").decode()})[1] == b""
