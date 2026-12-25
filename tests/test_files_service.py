"""Pièces jointes et antivirus : service local, sections de configuration, pilotage de ClamAV, pages de la console."""
import base64
import http.client
import io
import json
import re
import socket
import struct
import subprocess
import sys
import threading
import time
import types
from pathlib import Path
from types import SimpleNamespace

import pytest

import spambuntu_config as config
import spambuntu_mail as mail
from conftest import ROOT
from test_mail import GOOD, FakeRun
from test_webui import auth, web  # noqa: F401

sys.path += [str(ROOT / "appliance" / "files"), str(ROOT / "tools" / "bench")]
import filesamples as s  # noqa: E402
import spambuntu_clamav as clam  # noqa: E402
import spambuntu_filed as filed  # noqa: E402
import spambuntu_files as files  # noqa: E402
import spambuntu_yara as yr  # noqa: E402

try:
    import yara  # noqa: F401
    HAS_YARA = True
except ImportError:
    HAS_YARA = False
needs_yara = pytest.mark.skipif(not HAS_YARA, reason="python3-yara absent")
attachments, antivirus = config.get("attachments"), config.get("antivirus")


# ------------------------------------------------------------------ service

@pytest.fixture
def service(tmp_path, monkeypatch):
    conf, state = tmp_path / "conf", tmp_path / "etat"
    conf.mkdir(), state.mkdir()
    monkeypatch.setenv("SPAMBUNTU_FILES_CONF", str(conf))
    monkeypatch.setenv("SPAMBUNTU_FILES_STATE", str(state))
    monkeypatch.setattr(files, "CONF_DIR", conf)
    monkeypatch.setattr(files.load_config, "__defaults__", (conf,))
    monkeypatch.setattr(files.up, "WORK_DIR", str(state / "work"))
    monkeypatch.setattr(filed, "LOG_ROOT", tmp_path / "journaux")
    server = filed.Server(("127.0.0.1", 0), filed.Pool(1))
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def call(method, path, body=b"", **headers):
        conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=60)
        conn.request(method, path, body=body, headers=headers)
        answer = conn.getresponse()
        return answer.status, json.loads(answer.read())

    def events():
        path = tmp_path / "journaux/files/events.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
    yield SimpleNamespace(call=call, conf=conf, state=state, events=events, pool=server.pool)
    server.shutdown()
    held = server.pool.free.get(timeout=5)
    if held:
        held.stop()


def context(**data):
    return base64.b64encode(json.dumps(data).encode()).decode()


def test_service_answers_symbols_and_logs_one_event(service):
    ctx = context(qid="ABC123", mid="<1@a.test>", sender="alice@a.test", recipients=["marie@exemple.fr"], authenticated=True)
    status, answer = service.call("POST", "/analyze", s.message([("facture.exe", s.fake_exe())]), **{"X-Context": ctx})
    assert status == 200 and answer["ok"] and answer["action"] == "quarantine"
    assert "SPAMBUNTU_POLICY_QUARANTINE_ATT" in {x["name"] for x in answer["symbols"]} and "files" not in answer
    event, = service.events()
    assert (event["engine"], event["kind"], event["qid"], event["mid"], event["rcpts"]) == ("files", "message", "ABC123", "1@a.test", ["marie@exemple.fr"])
    assert event["detail"]["action"] == "quarantine"
    service.call("POST", "/analyze", s.message())
    assert len(service.events()) == 1                                                    # aucun événement sans pièce jointe


def test_configuration_changes_apply_to_the_next_message(service):
    mail_ = s.message([("facture.exe", s.fake_exe())])
    assert service.call("POST", "/analyze", mail_)[1]["action"] == "quarantine"
    (service.conf / "attachments.json").write_text(json.dumps({"policy": {"executable": "reject"}}))
    assert service.call("POST", "/analyze", mail_)[1]["action"] == "reject"
    (service.conf / "attachments.json").write_text(json.dumps({"enabled": False}))
    assert service.call("POST", "/analyze", mail_)[1]["symbols"] == []
    (service.conf / "attachments.json").write_text("{abîmé")
    assert service.call("POST", "/analyze", mail_)[1]["action"] == "quarantine"            # fichier illisible : valeurs par défaut


def test_testing_a_file_leaves_no_trace(service):
    name = base64.b64encode("rapport é.docm".encode()).decode()
    status, answer = service.call("POST", "/test", s.docm(), **{"X-Name": name})
    assert status == 200 and answer["files"][0]["name"] == "rapport é.docm" and answer["verdict"] == "malicious"
    assert service.events() == [] and files.Cache(str(service.state / "cache.db")).count() == 0
    (service.conf / "attachments.json").write_text(json.dumps({"exceptions": [{"type": "recipient", "value": "marie@exemple.fr", "families": []}]}))
    answer = service.call("POST", "/test", s.message([("a.exe", s.fake_exe())]), **{"X-Name": base64.b64encode(b"m.eml").decode()})[1]
    assert answer["message"] is True and answer["action"] == "allow"                      # les exceptions s'appliquent à l'essai d'un message


@pytest.mark.parametrize("method,path,body,headers,code", [
    ("GET", "/ping", b"", {}, 200), ("GET", "/etc/passwd", b"", {}, 404), ("POST", "/inconnu", b"x", {}, 404), ("POST", "/event", b"pas du json", {}, 400),
    ("POST", "/analyze", b"x", {"X-Context": "%%%"}, 200), ("POST", "/analyze", b"\x00\xff" * 500, {"X-Context": context(recipients="x", qid=[1])}, 200),
])
def test_service_survives_bad_requests(service, method, path, body, headers, code):
    assert service.call(method, path, body, **headers)[0] == code


def test_a_stuck_or_dead_analysis_is_replaced(tmp_path):
    """Délai dépassé ou processus mort : réponse d'erreur, puis le message suivant est analysé normalement."""
    class Stuck(filed.Worker):
        def __init__(self, code):
            self.proc = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, start_new_session=True)
            self.jobs = 0
    made = []

    def factory():
        made.append(1)
        return Stuck(["import time; time.sleep(60)", "raise SystemExit(3)"][len(made) - 1]) if len(made) < 3 else filed.Worker()
    pool = filed.Pool(1, factory)
    started = time.monotonic()
    assert "délai" in pool.run({"op": "analyze"}, s.message(), 1)["error"] and time.monotonic() - started < 5
    assert "interrompue" in pool.run({"op": "analyze"}, s.message(), 5)["error"]
    assert pool.run({"op": "analyze"}, s.message(), 30)["ok"] and len(made) == 3
    pool.free.get().stop()


def test_a_message_that_breaks_the_analysis_follows_the_setting(service, monkeypatch):
    monkeypatch.setattr(service.pool, "run", lambda *a: {"ok": False, "error": "délai d'analyse dépassé"})
    answer = service.call("POST", "/analyze", s.message([("a.exe", b"x")]))[1]
    assert answer["ok"] and "defer" not in answer and service.events()[0]["verdict"] == "error"
    assert {x["name"] for x in answer["symbols"]} == {"SPAMBUNTU_FILE_ERROR", "SPAMBUNTU_POLICY_QUARANTINE_ATT"}
    (service.conf / "attachments.json").write_text(json.dumps({"incomplete_action": "allow"}))
    assert [x["name"] for x in service.call("POST", "/analyze", s.message([("a.exe", b"x")]))[1]["symbols"]] == ["SPAMBUNTU_FILE_ERROR"]


def test_a_message_too_big_for_the_service_is_not_a_service_failure(service, monkeypatch):
    monkeypatch.setattr(filed, "MAX_BODY", 1000)
    status, answer = service.call("POST", "/analyze", b"x" * 5000)
    assert status == 200 and "message trop gros" in str(answer["symbols"]) and "SPAMBUNTU_POLICY_QUARANTINE_ATT" in str(answer["symbols"])
    assert service.call("POST", "/test", b"x" * 5000)[0] == 413


def test_a_busy_service_asks_to_retry_a_few_times_only(service, monkeypatch):
    """Tous les processus occupés : refus temporaire, compté par message ; ensuite l'analyse est tenue pour incomplète."""
    monkeypatch.setattr(filed, "deadline_seconds", lambda: 0.2)
    held = service.pool.free.get(timeout=5)                                              # le seul processus est pris
    mail_, ctx = s.message([("a.exe", s.fake_exe())]), lambda n, mid="<1@a.test>": context(qid=f"Q{n}", mid=mid, sender="alice@a.test", recipients=["marie@exemple.fr"])
    ask = lambda n, body=mail_, **kw: service.call("POST", "/analyze", body, **{"X-Context": ctx(n, **kw)})[1]      # noqa: E731
    for n in range(1, filed.Refusals.MAX + 1):
        answer = ask(n)
        assert answer["defer"] is True and [x["name"] for x in answer["symbols"]] == ["SPAMBUNTU_FILE_ERROR"] and service.events()[-1]["detail"]["deferred"] == n
        assert ask(n)["defer"] is True and service.events()[-1]["detail"]["deferred"] == n                          # autre pièce de la même remise : même refus
    last = ask(9)
    assert "defer" not in last and "SPAMBUNTU_POLICY_QUARANTINE_ATT" in str(last["symbols"])
    assert ask(10, mid="<2@a.test>")["defer"] is True                                    # un autre message a son propre compte
    monkeypatch.setattr(filed, "BIG", threading.BoundedSemaphore(1))
    with filed.BIG:                                                                      # trop de gros messages à la fois : même traitement, sans attendre sans fin
        assert ask(11, s.message([("a.bin", bytes(5 << 20))]), mid="<3@a.test>")["defer"] is True
    service.pool.free.put(held)
    monkeypatch.setattr(filed, "deadline_seconds", lambda: 60)
    assert ask(12)["action"] == "quarantine"


def test_only_a_lack_of_room_is_blamed_on_the_service():
    class Fake:
        proc, jobs = type("P", (), {"poll": staticmethod(lambda: None)}), 0

        def __init__(self, act):
            self.act = act

        def ask(self, *a):
            return self.act()

        def kill(self):
            pass

        stop = kill

    def slow():
        raise TimeoutError
    pool = filed.Pool(2, lambda: Fake(slow))
    assert "busy" not in pool.run({}, b"", 5)                                            # seul, avec tout son temps : c'est le message
    assert pool.run({}, b"", 5, waited=2)["busy"]                                        # il a attendu : on ne sait pas
    pool = filed.Pool(1, lambda: Fake(lambda: {"ok": True, "late": True}))
    assert pool.run({}, b"", 5)["busy"] and "busy" not in filed.Pool(2, lambda: Fake(lambda: {"ok": True, "late": True})).run({}, b"", 5)
    assert "busy" not in filed.Pool(1, lambda: Fake(lambda: {"ok": True, "late": False})).run({}, b"", 5)


def test_refusals_are_forgotten_and_bounded(monkeypatch):
    r = filed.Refusals()
    a = {"mid": "1@a", "sender": "x@a.test", "recipients": ["b@c.fr"]}
    assert [r.rank({**a, "qid": f"Q{n}"}, "", now=100 + n) for n in range(6)] == [1, 2, 3, 4, 0, 0]
    assert r.rank({**a, "qid": "Q9", "recipients": ["z@c.fr"]}, "", now=110) == 1         # même message à un autre destinataire : autre remise
    assert r.rank({**a, "qid": "R1"}, "", now=106 + r.TTL) == 1                           # mémoire courte
    assert [r.rank({"qid": f"S{n}"}, d, now=200) for n, d in enumerate(("e1", "e1", "e2"))] == [1, 2, 1]      # sans Message-ID : contenu
    monkeypatch.setattr(filed.Refusals, "SIZE", 10)
    for n in range(50):
        r.rank({**a, "mid": str(n)}, "", now=300)
    assert len(r.seen) == 10


def test_clamav_detections_are_logged(service):
    assert service.call("POST", "/event", json.dumps({"threat": "Win.Test.A", "action": "reject"}).encode(), **{"X-Context": context(qid="Q1")})[0] == 200
    assert service.events()[0]["threat"] == "Win.Test.A" and service.events()[0]["kind"] == "antivirus"


# ------------------------------------------------------------------ clamd

@pytest.fixture
def clamd(tmp_path):
    """Faux clamd : INSTREAM, PING, VERSION, RELOAD."""
    path, seen = str(tmp_path / "clamd.ctl"), []
    server = socket.socket(socket.AF_UNIX)
    server.bind(path)
    server.listen(8)

    def loop():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            with conn, conn.makefile("rb") as fh:
                command = b"".join(iter(lambda: fh.read(1), b"\0"))
                seen.append(command)
                if command == b"zINSTREAM":
                    data = b""
                    while size := struct.unpack(">I", fh.read(4))[0]:
                        data += fh.read(size)
                    conn.sendall(b"stream: Essai.Virus FOUND\0" if s.BENCH_VIRUS in data else b"INSTREAM size limit exceeded. ERROR\0" if len(data) > 5000 else b"stream: OK\0")
                else:
                    conn.sendall({b"zPING": b"PONG\0", b"zVERSION": b"ClamAV 1.5.5/27000/Fri\0"}.get(command, b"RELOADING\0"))
    threading.Thread(target=loop, daemon=True).start()
    yield SimpleNamespace(path=path, seen=seen)
    server.close()


def test_clamd_client(clamd, tmp_path):
    assert clam.instream(s.BENCH_VIRUS, clamd.path) == "Essai.Virus" and clam.instream(b"propre", clamd.path) == "" and clam.ping(clamd.path)
    with pytest.raises(clam.ClamError, match="size limit"):
        clam.instream(b"x" * 6000, clamd.path)
    with pytest.raises(clam.ClamError, match="injoignable"):
        clam.instream(b"x", str(tmp_path / "absent"))
    assert clam.ping(str(tmp_path / "absent")) is False


def test_files_clamav_cannot_open_are_submitted_one_by_one(clamd):
    cfg, engines = files.load_config(Path("/absent"))
    engines["clamav"]["enabled"] = True
    analyzer = files.Analyzer(cfg, engines, None, clamd.path)
    result = files.analyze(s.message([("n.one", s.onenote(s.BENCH_VIRUS, "a.txt"))]), analyzer)
    assert "SPAMBUNTU_CLAMAV_MALWARE" in {x["name"] for x in result["symbols"]} and result["threat"] == "Essai.Virus"
    clamd.seen.clear()
    files.analyze(s.message([("a.txt", s.BENCH_VIRUS)]), analyzer)
    assert clamd.seen == []                                                              # pièce directe : Rspamd l'a déjà soumise à ClamAV
    assert files.analyze_file(s.BENCH_VIRUS, "a.txt", analyzer)["verdict"] == "malicious"   # essai depuis la console : tout est soumis
    absent = files.analyze_file(s.BENCH_VIRUS, "a.txt", files.Analyzer(cfg, engines, None, "/absent"))
    assert absent["ok"] and "injoignable" in absent["clamav_error"]


class Units:
    """Faux systemctl : services actifs et commandes reçues."""
    def __init__(self, active=()):
        self.active, self.calls = set(active), []

    def __call__(self, cmd, timeout=60):
        self.calls.append(" ".join(cmd))
        code, out = 0, ""
        if cmd[0] == "systemctl":
            verb, unit = cmd[1], cmd[-1]
            if verb == "is-active":
                code, out = (0, "active\n") if unit in self.active else (3, "inactive\n")
            elif verb in ("start", "restart"):
                self.active.add(unit)
            elif verb == "stop":
                self.active.discard(unit)
        return subprocess.CompletedProcess(cmd, code, out, "")


@pytest.fixture
def clam_env(tmp_path, monkeypatch):
    db, conf = tmp_path / "db", tmp_path / "conf"
    db.mkdir(), conf.mkdir()
    for name in ("CLAMD_CONF", "FRESHCLAM_CONF"):
        monkeypatch.setattr(clam, name, tmp_path / name)
        (tmp_path / name).write_text("a\n")
    monkeypatch.setattr(clam, "DROPINS", (tmp_path / "d1", tmp_path / "d2"))
    monkeypatch.setattr(clam, "memory_mb", lambda *a: 8000)

    def ensure(run, **settings):
        (conf / "clamav.json").write_text(json.dumps({"enabled": True, "mode": "auto", **settings}))
        return clam.ensure(run, db, conf, tmp_path / "state.json")
    return SimpleNamespace(db=db, ensure=ensure, tmp=tmp_path)


def test_clamd_waits_for_signatures_then_starts(clam_env):
    units = Units()
    done = clam_env.ensure(units)
    assert clam.FRESHCLAM in units.active and clam.CLAMD not in units.active and any("aucune signature" in d for d in done)
    (clam_env.db / "daily.cvd").write_bytes(b"ClamAV-VDB:25 Dec 2026 08-00 +0000:27500:2000000:90:x:y:z:1798185600".ljust(512))
    assert "clamd démarré" in clam_env.ensure(units) and clam.CLAMD in units.active
    assert clam_env.ensure(units) == []                                                  # rien à faire : aucun redémarrage
    (clam_env.tmp / "CLAMD_CONF").write_text("b\n")
    assert clam_env.ensure(units) == ["clamd redémarré"]
    assert clam_env.ensure(units, enabled=False) and not units.active


def test_updates_can_be_stopped_and_allowed_hashes_reach_clamav(clam_env):
    units = Units([clam.FRESHCLAM, clam.CLAMD])
    (clam_env.db / "local.ndb").write_text("A:0:*:41\n")
    digest = "ab" * 32
    clam_env.ensure(units, updates=False, allowed=[digest, "pas une empreinte\nX"])
    assert clam.FRESHCLAM not in units.active and (clam_env.db / clam.ALLOW_FILE).read_text() == f"{digest}:*:Spambuntu.autorisee:73\n"
    clam_env.ensure(units, allowed=[])
    assert not (clam_env.db / clam.ALLOW_FILE).exists()


def test_automatic_choice_follows_the_memory_of_the_machine(clam_env, monkeypatch):
    calls = []

    def run(cmd, **kw):
        calls.append(cmd)
        return types.SimpleNamespace(returncode=1, stdout="", stderr="")
    monkeypatch.setattr(clam, "memory_mb", lambda *a: 8000)
    done = clam_env.ensure(run, mode="auto", enabled=False)                          # installée avec 2 Go, agrandie depuis
    assert any("mémoire" in line for line in done) and ["systemd-run", "--no-block", "--collect", "--quiet", "/usr/local/sbin/spambuntu-config", "apply"] in calls
    calls.clear()
    clam_env.ensure(run, mode="off", enabled=False)                                   # arrêté par l'administrateur : jamais relancé
    assert not any("systemd-run" in cmd for cmd in calls)


def test_databases_and_freshclam_log(tmp_path):
    (tmp_path / "main.cvd").write_bytes(b"ClamAV-VDB:16 Sep 2021 08-32 -0400:62:6647427:90:md5:sig:sigmgr:1631795562".ljust(512) + b"x")
    (tmp_path / "local.hdb").write_text("a:1:b\nc:2:d\n")
    (tmp_path / "freshclam.dat").write_bytes(b"x")
    main_, = [d for d in clam.databases(tmp_path) if d["name"] == "main.cvd"]
    assert (main_["version"], main_["signatures"], main_["built"]) == ("62", 6647427, 1631795562)
    assert {d["name"]: d["signatures"] for d in clam.databases(tmp_path)}["local.hdb"] == 2 and clam.has_signatures(tmp_path)
    log = tmp_path / "f.log"
    sep = "--------------------------------------"
    log.write_text(f"Thu Dec 24 08:00:00 2026 -> {sep}\nThu Dec 24 08:00:01 2026 -> daily.cvd database is up-to-date (version: 27861)\n"
                   f"Fri Dec 25 08:00:00 2026 -> {sep}\nFri Dec 25 08:00:01 2026 -> WARNING:  Message: Couldn't resolve host name\nFri Dec 25 08:00:02 2026 -> ERROR: Update failed for database: daily\n")
    last = clam.last_log(log)
    assert time.strftime("%Y-%m-%d %H:%M", time.localtime(last["at"])) == "2026-12-25 08:00" and last["ok"] is False and "DNS" in last["message"]
    log.write_text(log.read_text() + f"Fri Dec 25 10:00:00 2026 -> {sep}\n")
    assert clam.last_log(log)["ok"] is None                                               # en cours
    log.write_text(log.read_text() + "Fri Dec 25 10:00:09 2026 -> daily.cld updated (version: 27862, sigs: 2076542)\n")
    assert clam.last_log(log)["ok"] is True and clam.reason(["ERROR: Quelque chose d'inédit"]) == "Quelque chose d'inédit"


@pytest.mark.parametrize("mode,memory,expected", [("auto", 1900, False), ("auto", 3900, True), ("on", 1000, True), ("off", 64000, False)])
def test_automatic_mode_depends_on_memory(mode, memory, expected):
    assert clam.effective(mode, memory) is expected


# ------------------------------------------------------------------ sections

def test_defaults_are_valid_and_shared_with_the_engine():
    assert attachments.validate({}) == files.ATTACHMENTS
    cfg = antivirus.validate({})
    assert cfg["clamav"] == "auto" and antivirus.validate(cfg) == cfg


@pytest.mark.parametrize("raw,message", [
    ({"policy": {"executable": "detruire"}}, "Programmes"), ({"policy": {"inconnue": "allow"}}, "inconnu"), ({"blocked_extensions": ["ex e"]}, "extension invalide"),
    ({"blocked_extensions": ["exe"], "allowed_extensions": [".EXE"]}, "à la fois"), ({"blocked_names": ["*"]}, "motif invalide"), ({"blocked_names": ["../x"]}, "motif invalide"),
    ({"exceptions": [{"type": "sender", "value": "pas une adresse"}]}, "domaine invalide"), ({"exceptions": [{"type": "autre", "value": "a.fr"}]}, "type"),
    ({"exceptions": [{"type": "sender", "value": "a.fr", "families": ["x"]}]}, "famille"), ({"blocked_hashes": [{"sha256": "123"}]}, "SHA-256"),
    ({"blocked_hashes": [{"sha256": "a" * 64}], "allowed_hashes": [{"sha256": "A" * 64}]}, "à la fois"), ({"timeout_s": 60}, "entre 3 et 20"), ({"static_malicious": "signal"}, "malveillant"),
    ({"service_down_action": "reject"}, "arrêté"), ({"max_depth": "beaucoup"}, "nombre"), ({"enabled": "oui"}, "oui ou non"), ({"exceptions": "x"}, "liste"),
])
def test_attachments_section_refuses_bad_values(raw, message):
    with pytest.raises(config.ConfigError, match=message):
        attachments.validate(raw)


def test_rspamd_knows_what_to_do_when_the_service_is_down():
    """Le service arrêté ne peut pas dire ce qu'il faut faire : le module Lua lit ces deux réglages lui-même."""
    plan = attachments.render(attachments.validate({"service_down_action": "defer"}), None)
    assert json.loads(plan.files[attachments.RSPAMD].text) == {"service_down": "defer", "incomplete": "quarantine"}
    assert plan.files[attachments.RSPAMD].mode == 0o644 and set(plan.files) == set(attachments.MANAGED)
    lua = (ROOT / "appliance/files/rspamd/spambuntu_files.lua").read_text(encoding="utf-8")
    assert f'"{attachments.RSPAMD}"' in lua and "conf.service_down" in lua and "conf.incomplete" in lua


def test_attachments_section_normalises():
    cfg = attachments.validate({"blocked_extensions": [".DWG", "*.dwg"], "exceptions": [{"type": "recipient", "value": "@Exemple.FR", "families": ["pdf", "executable"]}],
                                "blocked_hashes": [{"sha256": "A" * 64, "note": " x "}, {"sha256": "a" * 64, "note": "y"}]})
    assert cfg["blocked_extensions"] == ["dwg"] and cfg["exceptions"] == [{"type": "recipient", "value": "exemple.fr", "families": ["executable", "pdf"]}]
    assert cfg["blocked_hashes"] == [{"sha256": "a" * 64, "note": "x"}]


@pytest.mark.parametrize("raw,message", [
    ({"clamav": "peut-etre"}, "ClamAV"), ({"custom_urls": ["file:///etc/passwd"]}, "adresse invalide"), ({"custom_urls": ["https://a.fr/x.ndb\nVirusEvent rm"]}, "une seule ligne"),
    ({"custom_urls": ["https://a.fr/programme.exe"]}, "signatures"), ({"mirror": "ftp://a.fr"}, "adresse invalide"), ({"proxy_user": "a b"}, "espace"), ({"proxy_password": "x#y"}, "#"),
    ({"proxy_host": "a.fr\nX y"}, "hôte invalide"), ({"clamav_max_mb": 0}, "entre 1"), ({"updates_per_day": 500}, "entre 1"), ({"yara_custom": [{"name": "a/b", "source": "rule a{condition:true}"}]}, "Nom"),
    ({"yara_custom": [{"name": "a", "source": 'include "x"'}]}, "include"), ({"yara_custom": [{"name": "a", "source": 'import "magic" rule a{condition:true}'}]}, "magic"), ({"yara_disabled": ["a b"]}, "Règles"),
])
def test_antivirus_section_refuses_bad_values(raw, message):
    with pytest.raises(config.ConfigError, match=message):
        antivirus.validate(raw)


def applied(tmp_path, name, raw, monkeypatch, memory=4000):
    monkeypatch.setattr(clam, "memory_mb", lambda *a: memory)
    (tmp_path / "mail.json").write_text(json.dumps(GOOD))
    applier = mail.Applier(root=tmp_path / "root", run=FakeRun())
    config.apply_section(name, raw, applier, conf_dir=tmp_path / "conf.d", secrets_dir=tmp_path / "secrets", mail_conf=tmp_path / "mail.json")
    return tmp_path / "root/etc", applier


def test_antivirus_section_writes_every_service_file(tmp_path, monkeypatch):
    applied(tmp_path, "attachments", {"allowed_hashes": [{"sha256": "c" * 64}]}, monkeypatch)
    etc, applier = applied(tmp_path, "antivirus", {"clamav_action": "reject", "clamav_pua": True, "clamav_max_mb": 40, "proxy_host": "proxy.exemple.fr", "proxy_user": "u", "proxy_password": "s3cret",
                                                  "mirror": "https://miroir.exemple.fr/clamav", "custom_urls": ["https://sig.exemple.fr/a.ndb"], "clamav_reload": "seamless"}, monkeypatch)
    clamd_, fresh = (etc / "clamav/clamd.conf").read_text(), (etc / "clamav/freshclam.conf").read_text()
    assert "DetectPUA yes" in clamd_ and "MaxFileSize 40M" in clamd_ and "LocalSocketMode 660" in clamd_ and "ConcurrentDatabaseReload yes" in clamd_
    assert "PrivateMirror https://miroir.exemple.fr/clamav" in fresh and "HTTPProxyPassword s3cret" in fresh and "DatabaseCustomURL https://sig.exemple.fr/a.ndb" in fresh and "database.clamav.net" not in fresh
    rspamd = (etc / "rspamd/local.d/antivirus.conf").read_text()
    assert 'symbol = "SPAMBUNTU_CLAMAV_MALWARE"' in rspamd and "max_size = 41943040" in rspamd and 'symbol_fail = "SPAMBUNTU_CLAMAV_ERROR"' in rspamd
    assert json.loads((etc / "spambuntu-files/clamav.json").read_text())["allowed"] == ["c" * 64]
    assert "s3cret" not in (tmp_path / "conf.d/antivirus.json").read_text() and "s3cret" not in (etc / "spambuntu-files/engines.json").read_text()
    assert "systemctl restart spambuntu-clamav.service" in [" ".join(c) for c in applier.run.calls]
    # Observer : le symbole ne doit contenir ni VIRUS ni MALWARE, que les règles comptent comme un logiciel malveillant.
    etc, _ = applied(tmp_path, "antivirus", {"clamav_action": "observe"}, monkeypatch)
    assert 'symbol = "SPAMBUNTU_CLAMAV_OBSERVED"' in (etc / "rspamd/local.d/antivirus.conf").read_text()
    etc, _ = applied(tmp_path, "antivirus", {}, monkeypatch, memory=1900)
    assert not (etc / "rspamd/local.d/antivirus.conf").exists() and json.loads((etc / "spambuntu-files/clamav.json").read_text())["enabled"] is False


def test_an_unavailable_clamd_is_not_a_virus():
    """« VIRUS » dans un nom de symbole vaut 100 points : le symbole d'erreur ne doit pas en contenir."""
    import spambuntu_rules as rules
    from spambuntu_config import Context
    text = antivirus.render(antivirus.validate({"clamav": "on"}), Context(mail.validate(GOOD), {}, {})).files["/etc/rspamd/local.d/antivirus.conf"].text
    fail = re.search(r'symbol_fail = "(\w+)"', text).group(1)
    assert not any(needle in fail for _, needle, _ in rules.SIGNALS["malware"])


@needs_yara
def test_custom_rules_are_compiled_once_and_reach_the_engine(tmp_path, monkeypatch):
    source = 'rule Local { strings: $a = "zeus" condition: $a }'
    etc, _ = applied(tmp_path, "antivirus", {"yara_custom": [{"name": "Société", "source": source, "severity": "malicious", "enabled": True}], "yara_disabled": ["Essai_EICAR", "Inexistante"]}, monkeypatch)
    engines = json.loads((etc / "spambuntu-files/engines.json").read_text())
    assert engines["yara"]["disabled"] == ["Essai_EICAR"] and engines["yara"]["custom"][0]["source"].strip() == source
    stored = json.loads((tmp_path / "conf.d/antivirus.json").read_text())
    monkeypatch.setattr(yr, "check_source", lambda *a: pytest.fail("déjà contrôlé"))
    antivirus.validate(stored)
    with pytest.raises(config.ConfigError, match="ligne 1"):
        monkeypatch.undo()
        antivirus.validate({"yara_custom": [{"name": "x", "source": "rule a { condition: inconnue }"}]})


# ------------------------------------------------------------------ console

@pytest.fixture
def console(auth, tmp_path, monkeypatch):  # noqa: F811
    (tmp_path / "conf.d").mkdir(), (tmp_path / "console").mkdir(exist_ok=True)
    auth.app.config.update(CONF_DIR=str(tmp_path / "conf.d"), CONSOLE_DIR=str(tmp_path / "console"))
    cfg, engines = files.load_config(Path("/absent"))
    engines["yara"]["enabled"] = HAS_YARA

    def client(path, body=None, headers=None, timeout=3.0):
        if path == "/ping":
            return {"status": "ok"}
        if path == "/status":
            return {"ok": True, "enabled": True, "yara": {"enabled": True, "rules": 48, "errors": []}, "cache": 3, "clamav": True}
        name = base64.b64decode(headers["X-Name"]).decode()
        return files.analyze_file(body, name, files.Analyzer(cfg, engines), base64.b64decode(headers["X-Text"]).decode())
    auth.app.config["FILED_CLIENT"] = client
    auth.clam = {"ok": True, "mode": "auto", "enabled": True, "updates": True, "memory_mb": 4000, "min_memory_mb": 2800, "clamd": True, "clamd_unit": True, "freshclam_unit": True, "version": "ClamAV 1.5.5",
                 "databases": [{"name": "daily.cvd", "version": "27500", "signatures": 2000000, "built": int(time.time()) - 7200, "modified": int(time.time()), "size": 1}], "signatures": 8700000, "daily": "27500",
                 "built": int(time.time()) - 7200, "updated": 0, "ready": True, "last": {}, "manual": {}, "updating": False}
    auth.app.config["TOOL_RUNNER"] = lambda program, args, timeout: dict(auth.clam)
    auth.form = lambda path, **data: auth.client.post(path, data={"csrf_token": auth.token, **data})
    auth.request = lambda name: json.loads((tmp_path / "console" / f"{name}-request.json").read_text())
    auth.html = lambda path: auth.client.get(path).get_data(as_text=True)
    return auth


def test_the_analysis_tab_saves_what_happens_when_it_fails(console):
    html = console.html("/pieces-jointes?onglet=analyse")
    assert 'name="service_down_action"' in html and 'value="quarantine" selected' in html and 'value="allow" selected' in html
    limits = {k: files.ATTACHMENTS[k] for k in ("max_depth", "max_files", "max_file_mb", "max_unpacked_mb", "timeout_s", "cache_hours")}
    console.form("/pieces-jointes/analyse", incomplete_action="tag", service_down_action="defer", **limits)
    assert (console.request("attachments")["incomplete_action"], console.request("attachments")["service_down_action"]) == ("tag", "defer")
    assert console.form("/pieces-jointes/analyse", incomplete_action="tag", service_down_action="reject", **limits).status_code == 422


@pytest.mark.parametrize("path", [f"/pieces-jointes{q}" for q in ("", "?onglet=noms", "?onglet=exceptions", "?onglet=empreintes", "?onglet=analyse", "?onglet=essai")]
                         + [f"/antivirus{q}" for q in ("", "?onglet=signatures", "?onglet=yara", "/yara/jeu")])
def test_pages_render_without_inline_code(console, path):
    r = console.client.get(path)
    html = r.get_data(as_text=True)
    assert r.status_code == 200 and " style=" not in html and " onclick=" not in html and "<script>" not in html
    assert console.client.get(path.split("?")[0] + "?onglet=inconnu").status_code in (200, 404)


def test_policy_form_keeps_the_other_tabs(console):
    policy = {f"policy_{k}": v for k, v in files.ATTACHMENTS["policy"].items()}
    fields = dict(allowed_extensions="", blocked_names="scan_*.zip", blocked_extensions_action="reject", blocked_names_action="tag", max_size_mb="20", max_size_action="strip", max_count="5",
                  max_count_action="tag", mismatch_action="reject", double_extension_action="reject", rtlo_action="reject")
    assert console.form("/pieces-jointes/noms", blocked_extensions="dwg\n.step", **fields).status_code == 302
    assert console.form("/pieces-jointes/politique", enabled="on", **{**policy, "policy_executable": "reject"}, static_malicious="reject", static_suspicious="tag").status_code == 302
    sent = console.request("attachments")
    assert sent["policy"]["executable"] == "reject" and sent["blocked_extensions"] == ["dwg", "step"] and sent["max_size_mb"] == 20 and sent["static_suspicious"] == "tag"
    assert console.started[-1] == "spambuntu-config-apply.service"
    bad = console.form("/pieces-jointes/noms", blocked_extensions="c'est faux", **fields)
    assert bad.status_code == 422 and "extension invalide" in bad.get_data(as_text=True) and "c&#39;est faux</textarea>" in bad.get_data(as_text=True)


def test_exceptions_and_hashes(console):
    assert console.form("/pieces-jointes/exceptions/ajouter", type="sender", value="Partenaire.fr", families="executable").status_code == 302
    assert console.request("attachments")["exceptions"] == [{"type": "sender", "value": "partenaire.fr", "families": ["executable"]}]
    assert "partenaire.fr" in console.html("/pieces-jointes?onglet=exceptions")
    twice = console.form("/pieces-jointes/exceptions/ajouter", type="sender", value="partenaire.fr", families="executable")
    assert twice.status_code == 422 and "existe déjà" in twice.get_data(as_text=True)
    console.form("/pieces-jointes/exceptions/retirer", type="sender", value="partenaire.fr", families="executable")
    assert console.request("attachments")["exceptions"] == []
    digest = "d" * 64
    console.form("/pieces-jointes/empreintes", blocked_hashes=f"{digest}  campagne de décembre\n# commentaire", allowed_hashes="", blocked_hashes_action="reject")
    assert console.request("attachments")["blocked_hashes"] == [{"sha256": digest, "note": "campagne de décembre"}]
    bad = console.form("/pieces-jointes/empreintes", blocked_hashes="1234 trop court", allowed_hashes="", blocked_hashes_action="reject")
    assert bad.status_code == 422 and "1234 trop court" in bad.get_data(as_text=True)      # la saisie n'est pas perdue


def test_testing_a_file_from_the_console(console):
    r = console.client.post("/pieces-jointes/essai", data={"csrf_token": console.token, "file": (io.BytesIO(s.docm()), "<b>facture</b>.docm")}, content_type="multipart/form-data")
    html = r.get_data(as_text=True)
    assert r.status_code == 200 and "Malveillant" in html and "SPAMBUNTU_FILE_MALICIOUS" in html and "<b>facture" not in html and r.headers["Cache-Control"] == "no-store"
    assert console.form("/pieces-jointes/essai").status_code == 422
    console.app.config["FILED_CLIENT"] = lambda *a, **k: {"ok": False, "error": "le service d'analyse ne répond pas"}
    assert "ne répond pas" in console.html("/pieces-jointes")
    down = console.client.post("/pieces-jointes/essai", data={"csrf_token": console.token, "file": (io.BytesIO(b"x"), "a.txt")}, content_type="multipart/form-data")
    assert down.status_code == 502


@pytest.mark.parametrize("change,expected", [
    ({}, "ClamAV est actif"), ({"clamd": False}, "ClamAV démarre"), ({"ready": False, "clamd": False}, "attend ses premières signatures"),
    ({"enabled": False, "memory_mb": 1900}, "mémoire insuffisante"), ({"enabled": False, "mode": "off"}, "ClamAV est désactivé"), ({"built": 1}, "périmées"),
    ({"built": int(time.time()) - 5 * 86400}, "vieillissent"), ({"ok": False, "error": "panne"}, "inconnu"),
])
def test_clamav_state_is_explained(console, change, expected):
    console.clam.update(change)
    assert expected in console.html("/antivirus") and expected in console.html("/antivirus?onglet=signatures")


def test_clamav_settings_and_update_button(console):
    console.form("/antivirus/signatures", updates="on", updates_per_day="6", mirror="", custom_urls="https://sig.exemple.fr/a.ndb", proxy_host="proxy.exemple.fr", proxy_port="8080", proxy_user="u", proxy_password="s3cret")
    assert console.request("antivirus")["proxy_password"] == "s3cret" and "s3cret" not in console.html("/antivirus?onglet=signatures")
    console.form("/antivirus/clamav", clamav="on", clamav_action="reject", clamav_doubtful="tag", clamav_reload="economy", clamav_max_mb="30", clamav_heuristics="on")
    sent = console.request("antivirus")
    assert sent["clamav_action"] == "reject" and sent["custom_urls"] == ["https://sig.exemple.fr/a.ndb"] and sent["clamav_pua"] is False
    assert console.form("/antivirus/mettre-a-jour").status_code == 302 and console.started[-1] == "spambuntu-clamav-update.service"


@needs_yara
def test_yara_editor(console):
    source = 'rule Interne { meta: description = "x" strings: $a = "zeus" condition: $a }'
    bad = console.form("/antivirus/yara/jeu", name="Interne", severity="suspicious", enabled="on", source="rule a { condition: }", original="")
    assert bad.status_code == 422 and "ligne 1" in bad.get_data(as_text=True) and "rule a { condition: }" in bad.get_data(as_text=True)
    upload = console.client.post("/antivirus/yara/jeu", data={"csrf_token": console.token, "name": "", "severity": "malicious", "enabled": "on", "source": "ignoré", "original": "",
                                                             "file": (io.BytesIO(source.encode()), "cert-fr_2026.yar")}, content_type="multipart/form-data")
    assert upload.status_code == 302
    item, = console.request("antivirus")["yara_custom"]
    assert item["name"] == "cert-fr_2026" and item["source"].strip() == source and item["severity"] == "malicious"
    console.form("/antivirus/yara/desactiver", name="cert-fr_2026")
    assert console.request("antivirus")["yara_custom"][0]["enabled"] is False
    console.form("/antivirus/yara/supprimer", name="cert-fr_2026")
    assert console.request("antivirus")["yara_custom"]                                    # sans confirmation : rien n'est supprimé
    console.form("/antivirus/yara/supprimer", name="cert-fr_2026", confirm="on")
    assert console.request("antivirus")["yara_custom"] == []
    every = [r["name"] for r in yr.catalogue()]
    console.client.post("/antivirus/yara", data={"csrf_token": console.token, "yara_enabled": "on", "yara_malicious": "quarantine", "yara_suspicious": "signal", "rules": every[1:]})
    assert console.request("antivirus")["yara_disabled"] == every[:1]


def test_few_big_messages_are_held_in_memory_at_once(tmp_path, monkeypatch):
    monkeypatch.setattr(filed, "LOG_ROOT", tmp_path)
    inside, peak, lock = [0], [0], threading.Lock()

    class SlowPool:
        def run(self, request, body, seconds, waited):
            with lock:
                inside[0] += 1
                peak[0] = max(peak[0], inside[0])
            time.sleep(0.2)
            with lock:
                inside[0] -= 1
            return {"ok": True, "enabled": False, "verdict": "clean", "action": "allow", "symbols": [], "strip": [], "count": 0}
    server = filed.Server(("127.0.0.1", 0), SlowPool())
    threading.Thread(target=server.serve_forever, daemon=True).start()
    codes = []

    def post():
        conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=30)
        conn.request("POST", "/analyze", body=b"x" * (5 * 1024 * 1024))
        codes.append(conn.getresponse().status)
    threads = [threading.Thread(target=post) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    server.shutdown()
    assert codes == [200] * 10 and peak[0] <= 4
