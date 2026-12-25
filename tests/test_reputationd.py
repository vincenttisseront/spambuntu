"""Service local de réputation : ancienneté des domaines, MTA-STS, récolte d'adresses, requêtes sortantes."""
import json
import socket
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "appliance" / "reputation"))
import spambuntu_repd as repd  # noqa: E402


class Conf:
    def __init__(self, **values):
        self.values = values

    def get(self):
        return self.values


def rdap(days, action="registration"):
    when = datetime.now(timezone.utc) - timedelta(days=days, hours=1)
    return json.dumps({"events": [{"eventAction": "last changed", "eventDate": "2020-01-01T00:00:00Z"}, {"eventAction": action, "eventDate": when.isoformat().replace("+00:00", "Z")}]}).encode()


@pytest.fixture
def store(tmp_path):
    return repd.Store(tmp_path / "c.sqlite")


def ages(store, answers, delay=0.0, **conf):
    asked = []

    def fetch(url, limit, **kw):
        asked.append(url)
        if url == repd.BOOTSTRAP_URL:
            return json.dumps({"services": [[["fr", "test"], ["http://non.chiffre/", "https://rdap.nic.test"]], [["zip"], ["http://seulement-http/"]]]}).encode(), "application/json"
        time.sleep(delay)
        value = answers[url.rsplit("/", 1)[1]]
        if isinstance(value, Exception):
            raise value
        return value, "application/rdap+json"
    return repd.Ages(Conf(enabled=True, wait=1, **conf), store, fetch), asked


def test_age_is_looked_up_once_then_remembered(store):
    service, asked = ages(store, {"neuf.fr": rdap(3), "vieux.fr": rdap(4000)})
    assert service.ages(["Neuf.fr", "vieux.fr", "sans.zip"]) == {"neuf.fr": 3, "vieux.fr": 4000}
    assert asked.count("https://rdap.nic.test/domain/neuf.fr") == 1 and not [u for u in asked if "seulement" in u]
    assert service.ages(["neuf.fr"]) == {"neuf.fr": 3} and len(asked) == 3                                 # annuaire de l'IANA + deux domaines


def test_a_slow_registry_never_holds_the_message(store):
    service, _ = ages(store, {"lent.fr": rdap(2)}, delay=0.6)
    start = time.monotonic()
    assert service.ages(["lent.fr"], wait=0.1) == {} and time.monotonic() - start < 0.4
    time.sleep(0.8)
    assert service.ages(["lent.fr"], wait=0) == {"lent.fr": 2}                                              # le message suivant en profite


def test_failures_are_silent_and_slow_down_the_requests(store):
    service, asked = ages(store, {"panne.fr": repd.FetchError("x", 503), "autre.fr": rdap(1), "absent.test": repd.FetchError("x", 404), "faux.test": b"[" * 100000, "vide.test": b"{}"})
    assert service.ages(["absent.test"]) == {} and service.ages(["panne.fr"]) == {}
    before = len(asked)
    assert service.ages(["autre.fr"]) == {} and len(asked) == before                                       # même serveur : en pause
    service.paused.clear()
    assert service.ages(["faux.test", "vide.test"]) == {}
    assert store.get("age", "absent.test") == {} and store.get("age", "panne.fr") is None


def test_hostile_names_are_ignored(store):
    service, asked = ages(store, {})
    assert service.ages(["../etc", "a b.fr", "127.0.0.1", "x" * 300 + ".fr", 5, None, "http://a.fr", "a.fr/../b"]) == {} and asked == []
    assert repd.Ages(Conf(enabled=False), store, None).ages(["neuf.fr"]) == {}


@pytest.mark.parametrize("data, known", [({"events": [{"eventAction": "registration", "eventDate": "2024-05-01"}]}, True), ({"events": [{"eventAction": "registration", "eventDate": "hier"}]}, False),
                                         ({"events": "x"}, False), ([], False), ({}, False), ({"events": [None, 3]}, False)])
def test_creation_date_tolerates_anything(data, known):
    assert (repd.creation_date(data) is not None) is known


def test_corrupted_cache_is_rebuilt(tmp_path):
    (tmp_path / "c.sqlite").write_bytes(b"pas une base" * 500)
    store = repd.Store(tmp_path / "c.sqlite")
    store.put("age", "a.fr", {"created": 1}, 60)
    assert store.get("age", "a.fr") == {"created": 1} and store.get("age", "a.fr", time.time() + 61) is None


# ------------------------------------------------------------------ requêtes sortantes

@pytest.mark.parametrize("address", ["127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "fe80::1", "::ffff:10.0.0.1", "100.64.0.1", "0.0.0.0", "224.0.0.1"])
def test_internal_addresses_are_never_contacted(address):
    with pytest.raises(repd.FetchError, match="interne"):
        repd.public_address("piege.test", 443, lambda *a, **k: [(0, 0, 0, "", ("93.184.216.34", 443)), (0, 0, 0, "", (address, 443))])
    assert repd.public_address("bon.test", 443, lambda *a, **k: [(0, 0, 0, "", ("93.184.216.34", 443))]) == "93.184.216.34"


@pytest.mark.parametrize("url", ["http://a.fr/", "file:///etc/passwd", "https:///x", "ftp://a.fr"])
def test_only_https_is_fetched(url):
    with pytest.raises(repd.FetchError):
        repd.fetch(url, 10)


# ------------------------------------------------------------------ MTA-STS

POLICY = b"version: STSv1\r\nmode: enforce\r\nmx: mx.partenaire.test\r\nmx: *.secours.test\r\nmax_age: 604800\r\n"


def sts(store, txt, body=POLICY, kind="text/plain", enabled=True):
    asked = []

    def fetch(url, limit):
        asked.append(url)
        if isinstance(body, Exception):
            raise body
        return body, kind
    return repd.Sts(Conf(enabled=enabled), store, fetch, lambda name: txt), asked


def test_mta_sts_policy_becomes_a_postfix_policy(store):
    service, asked = sts(store, ["v=STSv1; id=1"])
    assert service.answer("partenaire.test") == "OK secure match=mx.partenaire.test:.secours.test servername=hostname"
    service.answer("Partenaire.test")
    assert asked == ["https://mta-sts.partenaire.test/.well-known/mta-sts.txt"]
    for key in ("[10.0.0.1]:25", ".partenaire.test", "", "a b", "x" * 400):
        assert service.answer(key) == "NOTFOUND "


@pytest.mark.parametrize("txt, body, kind", [([], POLICY, "text/plain"), (["v=STSv1; id=1", "v=STSv1; id=2"], POLICY, "text/plain"), (["v=STSv1; id=1"], POLICY, "text/html"),
                                             (["v=STSv1; id=1"], POLICY.replace(b"enforce", b"testing"), "text/plain"), (["v=STSv1; id=1"], repd.FetchError("panne"), "text/plain"),
                                             (["v=STSv1; id=1"], b"version: STSv1\nmode: enforce\nmx: a b\nmax_age: 1", "text/plain")])
def test_without_a_valid_enforced_policy_delivery_stays_opportunistic(store, txt, body, kind):
    assert sts(store, txt, body, kind)[0].answer("partenaire.test") == "NOTFOUND "


def test_a_known_policy_survives_an_outage(store):
    assert sts(store, ["v=STSv1; id=1"])[0].answer("partenaire.test").startswith("OK")
    store.put("sts-checked", "partenaire.test", 1, -1)
    assert sts(store, ["v=STSv1; id=2"], repd.FetchError("panne"))[0].answer("partenaire.test").startswith("OK")
    assert sts(store, [], enabled=False)[0].answer("partenaire.test") == "NOTFOUND "


def serve(handler, attribute, value):
    cls = type("H", (handler,), {attribute: value})
    server = repd.Server(("127.0.0.1", 0), cls)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_socketmap_dialogue(store):
    server = serve(repd.StsHandler, "sts", sts(store, ["v=STSv1; id=1"])[0])
    with socket.create_connection(server.server_address, 5) as s:
        for key, want in ((b"sts partenaire.test", b"OK secure"), (b"sts autre", b"NOTFOUND ")):
            s.sendall(b"%d:%s," % (len(key), key))
            assert want in s.recv(1000)
        s.sendall(b"99999999:")
        assert s.recv(10) == b""                                                                           # requête absurde : connexion fermée
    server.shutdown()
    server.server_close()


# ------------------------------------------------------------------ récolte d'adresses

def harvest(mode="defer", threshold=3, window=10, block=60):
    clock, events = [1000.0], []
    h = repd.Harvest(Conf(mode=mode, threshold=threshold, window=window, block=block), lambda *a, **k: events.append(k["detail"]), lambda: clock[0])
    ask = lambda context, client="203.0.113.1": h.decide({"client_address": client, "protocol_state": "RCPT", "policy_context": context})  # noqa: E731
    return h, ask, clock, events


def test_too_many_unknown_recipients_block_the_client():
    _, ask, clock, events = harvest()
    assert [ask("before") for _ in range(4)] == ["DUNNO"] * 3 + ["421 4.7.0 Too many unknown recipients, try again later"]
    assert ask("before").startswith("421") and ask("before", "203.0.113.2") == "DUNNO" and events == [{"client": "203.0.113.1", "unknown": 3, "action": "defer"}]
    clock[0] += 3601
    assert ask("before") == "DUNNO"


def test_known_recipients_never_count():
    _, ask, _, events = harvest()
    for _ in range(200):
        assert ask("before") == "DUNNO" and ask("after") == "DUNNO"
    assert events == []


def test_old_attempts_are_forgotten_and_observation_never_blocks():
    _, ask, clock, _ = harvest()
    for _ in range(10):
        assert ask("before") == "DUNNO"
        clock[0] += 400
    _, ask, _, events = harvest("observe")
    assert {ask("before") for _ in range(20)} == {"DUNNO"} and events[0]["action"] == "observe"
    assert harvest("off")[1]("before") == "DUNNO"


def test_policy_dialogue_is_one_answer_per_request():
    server = serve(repd.PolicyHandler, "harvest", harvest("refuse", 2)[0])
    with socket.create_connection(server.server_address, 5) as s:
        f = s.makefile("rb")
        out = []
        for _ in range(3):
            s.sendall(b"request=smtpd_access_policy\nprotocol_state=RCPT\nclient_address=203.0.113.1\npolicy_context=before\n\n")
            out.append(f.readline() + f.readline())
        assert out == [b"action=DUNNO\n\n"] * 2 + [b"action=521 5.7.1 Too many unknown recipients\n\n"]
    server.shutdown()
    server.server_close()


def test_settings_are_reread_and_tolerate_errors(tmp_path):
    path = tmp_path / "age.json"
    conf = repd.Settings(path, {"enabled": False})
    assert conf.get() == {"enabled": False}
    path.write_text('{"enabled": true}')
    assert conf.get()["enabled"] is True
    path.write_text("{abîmé")
    __import__("os").utime(path, (1, 1))
    assert conf.get() == {"enabled": False}
