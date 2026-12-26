"""Surveillance des connexions du nœud Boîtes : qui est bloqué, qui ne doit jamais l'être, journal, avis, entrées hostiles, service absent."""
import datetime
import ipaddress
import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "appliance" / d) for d in ("boxes", "mail", "config", "common", "admin")]
import spambuntu_boxes_access as access  # noqa: E402
import spambuntu_boxes_guard as guard  # noqa: E402
import spambuntu_sentinel as sentinel  # noqa: E402

IP = ipaddress.ip_address
NOW = 1_800_000_000.0
ATTACKER, OFFICE = IP("203.0.113.9"), IP("198.51.100.1")


def judge(known=None, gateway=(), **changes):
    cfg = {**access.validate({"guard": {"enabled": True, **changes}})["guard"], "gateway": "passerelle"}
    return guard.Judge(cfg, known, lambda name: list(gateway))


def attack(j, ip, count, user="jean@exemple.fr", now=NOW, prefix="m"):
    return [j.failed(ip, user, f"{prefix}{i}", now + i) for i in range(count)]


# ------------------------------------------------------------------ réglages

@pytest.mark.parametrize("change", [{"failures": 4}, {"failures": True}, {"window": "x"}, {"exceptions": ["0.0.0.0/0"]}, {"exceptions": ["::/0"]}, {"exceptions": "10.0.0.1"}, {"exceptions": [5]},
                                    {"exceptions": ["10.0.0.0/8; flush ruleset"]}, {"admin_email": "a@b"}, {"admin_email": "-f@exemple.fr"}, {"admin_email": "a@exemple.fr\nBcc: x@y.fr"}, {"enabled": 1}, {"inconnu": 1}])
def test_unsafe_settings_refused(change):
    with pytest.raises(access.AccessError):
        access.validate({"guard": change})


def test_defaults_are_off():
    settings = access.validate({})
    assert not access.active(settings) and access.dovecot_policy(settings, "a" * 64) == "" and access.sso_config(settings, "a" * 64) is None
    assert set(access.guard_files(settings, {"accounts": [], "gateway": "", "hostname": ""}).values()) == {None}


def test_neither_ssh_nor_the_gateway_port_is_ever_filtered(monkeypatch):
    import spambuntu_boxes_firewall as firewall
    monkeypatch.setattr(firewall, "read_console_port", lambda: 22)
    files = access.guard_files(access.validate({"guard": {"enabled": True}}), {"accounts": [], "gateway": "", "hostname": ""})
    assert json.loads(files[access.GUARD_FILES[0]][0])["ports"] == [80, 443, 465, 587, 993]


# ------------------------------------------------------------------ qui est bloqué

def test_unknown_address_is_blocked_after_different_passwords():
    j = judge()
    results = attack(j, ATTACKER, 10)
    assert not any(results[:9]) and results[9]["block"] == ("203.0.113.9/32", 900)
    assert not j.allow(ATTACKER, "autre@exemple.fr", "bon", NOW + 20) and j.allow(OFFICE, "jean@exemple.fr", "x", NOW + 20)
    assert j.allow(ATTACKER, "jean@exemple.fr", "x", NOW + 9 + 901)


def test_repeated_old_password_never_blocks():
    j = judge()
    assert not any(j.failed(ATTACKER, "jean@exemple.fr", "ancien", NOW + i) for i in range(5000))
    assert j.allow(ATTACKER, "jean@exemple.fr", "ancien", NOW + 5000)


def test_slow_failures_do_not_add_up():
    j = judge()
    assert not any(j.failed(ATTACKER, "jean@exemple.fr", f"m{i}", NOW + i * 90) for i in range(60))


def test_block_doubles_and_is_bounded():
    j, now, lengths = judge(), NOW, []
    for round_ in range(9):
        seconds = attack(j, ATTACKER, 10, now=now, prefix=f"r{round_}-")[-1]["block"][1]
        lengths.append(seconds)
        now += seconds + 700
    assert lengths[:3] == [900, 1800, 3600] and max(lengths) == guard.MAX_BLOCK


def test_office_behind_one_address_is_never_cut():
    """Un collègue, ou un poste infecté du bureau, attaque un compte : les autres travaillent, et la personne visée aussi."""
    j = judge()
    j.succeeded(OFFICE, "marie@exemple.fr", "mm", NOW)
    j.succeeded(OFFICE, "jean@exemple.fr", "jj", NOW)
    results = attack(j, OFFICE, 12)
    assert results[9] == {"refuse": 900} and not any("block" in r for r in results) and not j.blocks
    assert not j.allow(OFFICE, "jean@exemple.fr", "essai", NOW + 20)
    assert j.allow(OFFICE, "jean@exemple.fr", "jj", NOW + 20) and j.allow(OFFICE, "marie@exemple.fr", "nouveau", NOW + 20)
    assert j.allow(IP("192.0.2.4"), "jean@exemple.fr", "essai", NOW + 20)            # ailleurs, rien ne change pour ce compte


def test_mass_password_change_behind_one_address():
    """Changement de mot de passe de 300 personnes : 300 téléphones répètent chacun l'ancien."""
    j = judge({"198.51.100.1/32": NOW})
    results = [j.failed(OFFICE, f"p{i}@exemple.fr", "ancien", NOW + i % 60) for i in range(300)]
    assert not j.blocks and not j.refused and any("spray" in r for r in results)        # signalé, pas bloqué


def test_known_address_is_forgotten():
    j = judge({"203.0.113.9/32": NOW - 31 * guard.DAY})
    assert "block" in attack(j, ATTACKER, 10)[-1]


def test_password_accepted_then_refused_is_no_longer_trusted():
    j = judge()
    j.succeeded(OFFICE, "jean@exemple.fr", "jj", NOW)
    j.failed(OFFICE, "jean@exemple.fr", "jj", NOW + 1)
    attack(j, OFFICE, 10, now=NOW + 2)
    assert not j.allow(OFFICE, "jean@exemple.fr", "jj", NOW + 20)


@pytest.mark.parametrize("ip, options", [("10.0.0.2", {"gateway": ["10.0.0.2"]}), ("192.0.2.77", {"exceptions": ["192.0.2.0/24"]}), ("2001:db8:1:2::5", {"exceptions": ["2001:db8:1:2::5"]}), ("::1", {}), ("127.0.0.1", {})])
def test_never_blocked(ip, options):
    j = judge(**options)
    assert not any(attack(j, IP(ip), 50)) and j.allow(IP(ip), "jean@exemple.fr", "x", NOW + 60)


def test_gateway_name_that_stops_resolving_keeps_its_address():
    answers = [["10.0.0.2"], []]
    j = guard.Judge({**access.DEFAULTS["guard"], "enabled": True, "gateway": "passerelle"}, None, lambda name: answers.pop(0))
    j.refresh_gateway()
    assert j.exempt("10.0.0.2")


def test_ipv6_is_counted_by_network():
    j = judge()
    results = [j.failed(IP(f"2001:db8:0:1::{i + 1:x}"), "jean@exemple.fr", f"m{i}", NOW + i) for i in range(10)]
    assert results[-1]["block"][0] == "2001:db8:0:1::/64" and not j.allow(IP("2001:db8:0:1:ffff::1"), "x", "", NOW + 20)
    assert j.allow(IP("2001:db8:0:2::1"), "x", "", NOW + 20)
    blocked = [attack(j, IP(f"2001:db8:0:{n}::1"), 10)[-1]["block"][0] for n in (2, 3, 4)]
    assert blocked == ["2001:db8:0:2::/64", "2001:db8:0:3::/64", "2001:db8::/48"]
    assert not j.allow(IP("2001:db8:0:99::1"), "x", "", NOW + 20)


def test_ipv6_wide_block_spares_known_and_excepted_neighbours():
    for j in (judge({"2001:db8:0:50::/64": NOW}), judge(exceptions=["2001:db8:0:50::/64"])):
        assert [attack(j, IP(f"2001:db8:0:{n}::1"), 10)[-1]["block"][0] for n in (1, 2, 3, 4)][-1] == "2001:db8:0:4::/64"


def test_addresses():
    assert str(guard.address("::ffff:203.0.113.9")) == "203.0.113.9" and str(guard.address("fe80::1%eth0")) == "fe80::1"
    assert guard.address("203.0.113.9; drop") is None and guard.address(None) is None and guard.address("") is None


def test_memory_is_bounded(monkeypatch):
    monkeypatch.setattr(guard, "MAX_VISITORS", 50)
    j = judge(failures=100)
    for i in range(400):
        j.failed(IP(f"10.1.{i // 250}.{i % 250}"), f"u{i}@x", f"m{i}", NOW)
        j.succeeded(OFFICE, f"u{i}@x", "m", NOW)
    for i in range(2000):
        j.failed(OFFICE, "u@x", f"m{i}", NOW)
    assert len(j.tries) <= 50 and len(j.good) <= 50 and len(j.targets) <= 50 and max(map(len, j.tries.values())) <= guard.MAX_TRIES
    assert max(map(len, j.targets.values())) <= guard.TARGETED * 2
    j.clean(NOW + 40 * guard.DAY)
    assert not j.tries and not j.targets and not j.refused and not j.known and not j.strikes


def test_unblock():
    j = judge()
    attack(j, ATTACKER, 10)
    assert j.unblock("203.0.113.9") and j.allow(ATTACKER, "x", "", NOW + 20) and not j.unblock("203.0.113.9")
    assert not any(attack(j, ATTACKER, 9, now=NOW + 30, prefix="n"))                    # compteur remis à zéro


# ------------------------------------------------------------------ service

@pytest.fixture
def node(tmp_path):
    conf, state = tmp_path / "conf", tmp_path / "etat"
    conf.mkdir()
    state.mkdir()
    nft, clock = [], [NOW]

    class Node:
        broken = False

        def run(self, cmd, **kw):
            nft.append(kw.get("input") or " ".join(cmd))
            return subprocess.CompletedProcess(cmd, int(self.broken), "", "Error: No such file or directory" if self.broken else "")

        def configure(self, **changes):
            settings = access.validate({"guard": {"enabled": True, "admin_email": "chef@ailleurs.fr", **changes}})
            files = access.guard_files(settings, {"accounts": [{"address": a} for a in ("jean@exemple.fr", "marie@exemple.fr")], "gateway": "", "hostname": "h"})
            for path, (text, _, _) in files.items():
                (conf / path.name).write_text(text)
            self.app = guard.create_app(conf, state, background=False, run=self.run, resolver=lambda name: [])
            self.guard, self.client = self.app.extensions["guard"], self.app.test_client()

        def report(self, ok, ip="203.0.113.9", user="jean@exemple.fr", mark="0abc", protocol="imap", **more):
            return self.client.post("/politique?command=report", json={"login": user, "remote": ip, "protocol": protocol, "pwhash": mark, "success": ok, "policy_reject": False, "fail_type": "", **more})

        def allow(self, ip="203.0.113.9", user="jean@exemple.fr", mark="0abc"):
            return self.client.post("/politique?command=allow", json={"login": user, "remote": ip, "protocol": "imap", "pwhash": mark}).json["status"]

        def mails(self):
            return [json.loads(p.read_text()) for p in sorted((state / "avis").glob("*.json"))]
    n = Node()
    n.nft, n.clock, n.conf, n.state = nft, clock, conf, state
    n.configure()
    return n


@pytest.fixture(autouse=True)
def clock(request, monkeypatch):
    if "node" in request.fixturenames:
        n = request.getfixturevalue("node")
        monkeypatch.setattr(guard.time, "time", lambda: n.clock[0])


def test_block_reaches_the_firewall_and_the_administrator(node):
    for i in range(10):
        node.report(False, mark=f"{i:04x}")
    assert node.nft[-1] == "add element inet spambuntu_guard bloques4 { 203.0.113.9 timeout 900s }\n" and node.allow() == -1
    assert [b["network"] for b in node.client.get("/blocages").json["blocks"]] == ["203.0.113.9/32"]
    assert [m["to"] for m in node.mails()] == ["chef@ailleurs.fr"] and "203.0.113.9/32" in node.mails()[0]["text"]
    for i in range(10):
        node.report(False, ip="203.0.113.10", mark=f"{i:04x}")
    assert len(node.mails()) == 1                                                       # un avis par heure au plus
    node.configure()                                                                    # relance : les blocages sont repris
    assert "203.0.113.9 timeout 900s" in node.nft[-1] and node.allow() == -1
    assert node.client.post("/deblocage", json={"network": "203.0.113.9"}).json == {"ok": True}
    assert node.allow() == 0 and "203.0.113.9 " not in node.nft[-1] and "203.0.113.10 " in node.nft[-1]
    node.configure(exceptions=["203.0.113.0/24"])                                       # une exception ajoutée libère
    assert "add element" not in node.nft[-1] and node.allow(ip="203.0.113.10") == 0


def test_firewall_failure_still_refuses(node):
    node.broken = True
    for i in range(10):
        node.report(False, mark=f"{i:04x}")
    assert node.allow() == -1 and "delete table inet spambuntu_guard" in node.nft[-1]   # table disparue : refaite en entier


def test_rules_are_only_ours():
    seen = []
    guard.Firewall([443, 993], lambda cmd, **kw: seen.append(kw["input"]) or subprocess.CompletedProcess(cmd, 0, "", "")).rebuild({"2001:db8::/48": NOW + 60, "2001:db8:1:2::/64": NOW + 60, "10.0.0.1/32": NOW - 1}, NOW)
    assert "flush ruleset" not in seen[0] and "dport { 443, 993 }" in seen[0] and "bloques48 { 2001:db8:: timeout 60s }" in seen[0] and "bloques64 { 2001:db8:1:2:: timeout 60s }" in seen[0] and "10.0.0.1" not in seen[0]


def test_directory_outage_and_own_refusals_are_not_failures(node):
    for i in range(30):
        node.report(False, mark=f"{i:04x}", fail_type="internal")
        node.report(False, mark=f"{i:04x}", fail_type="policy", policy_reject=True)
        node.report(False, ip="127.0.0.1", mark=f"{i:04x}")
        node.report(False, ip="", mark=f"{i:04x}")
    assert node.allow() == 0 and not node.client.get("/blocages").json["blocks"]


def test_unknown_names_are_not_kept(node):
    node.report(False, user="Mon mot de passe secret")
    assert "secret" not in json.dumps(node.client.get("/journal").json) and node.client.get("/journal").json["rows"][0]["compte"] == ""


def test_new_network_is_announced_after_the_learning_period(node):
    node.report(True)
    node.report(True, ip="192.0.2.1")
    assert not node.mails()
    node.clock[0] += 8 * guard.DAY
    node.report(True, ip="203.0.200.1")                                                 # même /16 : un opérateur change souvent l'adresse
    assert not node.mails()
    node.report(True, ip="100.64.1.1")
    node.report(True, ip="100.64.1.1")
    node.report(True, ip="100.99.1.1")
    assert [m["to"] for m in node.mails()] == ["jean@exemple.fr"] and "100.64.1.1" in node.mails()[0]["text"]
    rows = node.client.get("/journal?user=jean@exemple.fr").json["rows"]
    assert [r["ip"] for r in rows if r["nouveau"]] == ["100.99.1.1", "100.64.1.1"] or {r["ip"] for r in rows if r["nouveau"]} == {"100.99.1.1", "100.64.1.1"}
    assert next(r for r in rows if r["ip"] == "100.64.1.1")["nombre"] == 2 and not node.client.get("/journal?user=marie@exemple.fr").json["rows"]


def test_guessed_password_warns_both(node):
    for i in range(6):
        node.report(False, mark=f"{i:04x}")
    node.report(True, mark="ffff")
    assert {m["to"] for m in node.mails()} == {"jean@exemple.fr", "chef@ailleurs.fr"} and all("Connexion suspecte" == m["subject"] for m in node.mails())


def test_webmail_password_alone_is_not_a_connection(node):
    node.report(True, protocol="webmail")
    assert not node.client.get("/journal").json["rows"] and not node.guard.judge.known
    node.client.post("/evenement", json={"service": "webmail", "login": "jean@exemple.fr", "remote": "203.0.113.9", "success": True, "method": "motdepasse"})
    assert node.client.get("/journal").json["rows"][0]["methode"] == "motdepasse" and node.guard.judge.known


def test_good_webmail_password_keeps_working_while_a_colleague_guesses(node):
    node.client.post("/evenement", json={"service": "webmail", "login": "jean@exemple.fr", "remote": "203.0.113.9", "success": True, "pwhash": "0bbb", "final": False})
    assert not node.guard.judge.known and not node.client.get("/journal").json["rows"]
    node.report(True, user="marie@exemple.fr")                                  # le bureau est connu
    for i in range(10):
        node.report(False, mark=f"m{i}")
    assert node.allow(mark="0ccc") == -1 and node.allow(mark="0bbb") == 0


def test_enrolment_from_nowhere_warns_the_administrator(node):
    """L'intrus lit l'avis envoyé à la personne : l'administrateur doit le recevoir aussi."""
    def enrol(ip, by=""):
        node.client.post("/avis", json={"kind": "activation", "remote": ip, "login": "jean@exemple.fr", "by": by})
        return [m["to"] for m in node.mails()]
    assert enrol("198.51.100.7", "administrateur") == ["jean@exemple.fr"]
    node.report(True, user="marie@exemple.fr")
    assert "chef@ailleurs.fr" not in enrol("203.0.113.9")                       # bureau connu
    assert enrol("198.51.100.7").count("chef@ailleurs.fr") == 1 and enrol("198.51.100.8").count("chef@ailleurs.fr") == 1


def test_distributed_attack_is_reported(node):
    for i in range(guard.TARGETED):
        node.report(False, ip=f"203.0.{i}.9", mark=f"{i:04x}")
    assert [m["subject"] for m in node.mails()] == ["Un compte est attaqué"] and not node.client.get("/blocages").json["blocks"]


@pytest.mark.parametrize("body", [b"", b"[]", b"{", b'{"login": 5, "remote": ["x"], "pwhash": {}, "success": "true"}', b'{"login": "\\ud800", "remote": "203.0.113.9"}', b"[" * 5000, b'{"remote": "203.0.113.9", "protocol": "<script>"}'])
def test_hostile_bodies(node, body):
    for path in ("/politique?command=allow", "/politique?command=report", "/politique", "/evenement"):
        assert node.client.post(path, data=body).status_code == 200, path
    assert node.client.post("/deblocage", data=body).status_code == 400
    assert node.client.get("/journal?page=-1&user=%27%20OR%201=1").json["rows"] == []
    assert "script" not in json.dumps(node.client.get("/journal").json)


def test_journal_is_bounded_and_purged(node, monkeypatch):
    monkeypatch.setattr(guard, "MAX_ROWS", 20)
    node.report(True)
    for i in range(40):
        node.report(False, ip=f"203.1.{i}.9")
    node.guard.tick()
    rows = node.client.get("/journal").json["rows"]
    assert len(rows) <= 20 and any(r["ok"] for r in rows)                               # les échecs partent avant les réussites
    node.clock[0] += 91 * guard.DAY
    node.guard.tick()
    assert not node.client.get("/journal").json["rows"]


# ------------------------------------------------------------------ avis

def test_mail_is_sent_then_retried_then_dropped(node):
    bag, sent, ok, real = node.guard.mailbag, [], [0], lambda: datetime.datetime.now().timestamp()
    bag.put("jean@exemple.fr", "Essai é", "Bonjour\n")
    run = lambda cmd, **kw: sent.append((cmd, kw["input"])) or subprocess.CompletedProcess(cmd, ok[0])      # noqa: E731
    ok[0] = 75
    assert guard.send_mail(node.state / "avis", node.conf, run, real()) == 1 and not node.mails()
    ok[0] = 0
    assert guard.send_mail(node.state / "avis", node.conf, run, real()) == 0
    cmd, data = sent[-1]
    assert cmd == ["/usr/sbin/sendmail", "-i", "-f", "", "--", "jean@exemple.fr"] and b"postmaster@exemple.fr" in data and b"Auto-Submitted" in data
    (node.state / "avis" / "x.json").write_text("{")
    bag.put("chef@ailleurs.fr", "x\nBcc: tous@exemple.fr", "y")                         # impossible par construction ; refusé quand même
    assert guard.send_mail(node.state / "avis", node.conf, run, real()) == 0 and len(sent) == 2
    ok[0] = 75
    bag.put("chef@ailleurs.fr", "x", "y")
    assert guard.send_mail(node.state / "avis", node.conf, run, NOW * 2) == 0 and b"postmaster@exemple.fr" in sent[-1][1]


def test_spool_is_bounded(node, monkeypatch):
    monkeypatch.setattr(guard, "SPOOL_MAX", 3)
    assert [node.guard.mailbag.put("a@b.fr", "s", "t") for _ in range(5)] == [True] * 3 + [False] * 2


# ------------------------------------------------------------------ lien avec les autres services

def test_mark_is_the_one_of_dovecot():
    """Valeur relevée sur Dovecot 2.4.2 (auth_policy_hash_nonce = labo)."""
    assert sentinel.Sentinel(True, "labo").mark("bob@exemple.fr", "webmail-seul-12") == "0ce8"


def test_absent_service_never_blocks_nor_waits():
    s = sentinel.Sentinel(True, "x", port=1)
    start = time.monotonic()
    assert s.allow("webmail", "203.0.113.9", "a", "b") and not s.healthy
    s.tell("webmail", "203.0.113.9", "a", True)
    assert s.recent("a") == [] and time.monotonic() - start < 1


def test_console_logins_are_told(monkeypatch):
    import spambuntu_accounts as accounts
    told = []
    monkeypatch.setattr(sentinel, "of_this_node", lambda: type("S", (), {"tell": lambda self, *a, **k: told.append(a)})())
    accounts.tell_guard("login", {"ip": "203.0.113.9", "password": "x"}, {"ok": False, "code": "credentials"})
    accounts.tell_guard("login", {"ip": "203.0.113.9"}, {"ok": True, "step": "code"})
    accounts.tell_guard("code", {"ip": "203.0.113.9"}, {"ok": True, "step": "done"})
    accounts.tell_guard("manage", {"ip": "203.0.113.9"}, {"ok": False, "code": "credentials"})
    assert told == [("console", "203.0.113.9", "", False, "x"), ("console", "203.0.113.9", "", True, None)]
