"""Supervision et alertes : services des manifestes, file d'attente, journaux masqués, suivi des problèmes, envois."""
import http.server
import json
import ssl
import subprocess
import threading
import time
from types import SimpleNamespace

import pytest

import app  # noqa: F401  place appliance/admin dans le chemin des modules
import spambuntu_alerts as alerts
import spambuntu_config as config
import spambuntu_health as health
from test_admin import account, trail
from test_siem import pki, server_context  # noqa: F401
from test_webui import auth, web  # noqa: F401


def fake_run(answers):
    calls = []

    def run(cmd, timeout=20, **kw):
        calls.append((cmd, kw.get("input")))
        for key, (code, out) in answers.items():
            if key in " ".join(cmd):
                return subprocess.CompletedProcess(cmd, code, out, "" if code == 0 else out)
        return subprocess.CompletedProcess(cmd, 0, "", "")
    run.calls = calls
    return run


@pytest.fixture
def state(tmp_path, monkeypatch):
    monkeypatch.setattr(health, "STATE", tmp_path / "health")
    monkeypatch.setattr(health, "SPOOL", tmp_path / "spool")
    monkeypatch.setattr(health, "DOWNLOADS", tmp_path / "downloads")
    monkeypatch.setattr(health, "CONF_DIR", tmp_path / "conf.d")
    monkeypatch.setattr(alerts, "STATE", tmp_path / "health" / "alerts.json")
    monkeypatch.setattr(alerts, "BACKUP_STATE", tmp_path / "backup.json")
    (tmp_path / "health").mkdir()
    return tmp_path


# ------------------------------------------------------------------ services

def test_units_come_from_the_manifests():
    units = health.manifest_units()
    assert {"postfix.service", "rspamd.service", "spambuntu-webui.service", "spambuntu-health.timer"} <= set(units) and len(units) == len(set(units))
    assert "spambuntu-sandbox-firewall.service" not in units                       # rôle sandbox


@pytest.mark.parametrize("props, expected", [
    ("LoadState=loaded\nActiveState=active\nMainPID=0\nMemoryCurrent=1048576", "ok"), ("LoadState=loaded\nActiveState=failed\nResult=exit-code", "error"),
    ("LoadState=loaded\nActiveState=inactive\nResult=success\nConditionResult=yes", "error"), ("LoadState=loaded\nActiveState=inactive\nConditionResult=no", "off"),
    ("Type=oneshot\nLoadState=loaded\nActiveState=inactive\nResult=success", "ok"), ("Type=oneshot\nLoadState=loaded\nActiveState=failed\nResult=exit-code", "error"),
    ("LoadState=not-found\nActiveState=inactive", "error"), ("LoadState=loaded\nActiveState=activating", "warn"), ("", "error")])
def test_service_states(monkeypatch, props, expected):
    monkeypatch.setattr(health, "run", fake_run({"systemctl show": (0, props)}))
    assert health.service_state("rspamd.service")["state"] == expected


def test_disabled_function_is_not_a_failure(state, monkeypatch):
    monkeypatch.setattr(health, "run", fake_run({"systemctl show": (0, "LoadState=loaded\nActiveState=inactive\nResult=success")}))
    assert health.service_state("spambuntu-siem.service")["state"] == "off"
    (state / "conf.d").mkdir()
    (state / "conf.d" / "siem.json").write_text('{"enabled": true}')
    assert health.service_state("spambuntu-siem.service")["state"] == "error"


@pytest.mark.parametrize("unit", ["ssh.service", "../x.service", "rspamd", "rspamd.service;reboot", "", "spambuntu-sandbox-firewall.service"])
def test_only_units_of_the_appliance_can_be_touched(monkeypatch, unit):
    run = fake_run({})
    monkeypatch.setattr(health, "run", run)
    for action in (health.restart, health.logs):
        with pytest.raises(health.HealthError):
            action(unit)
    assert run.calls == []


# ------------------------------------------------------------------ file d'attente

def entry(ident, queue, rcpts, reason="connect to mail.x.test[192.0.2.1]:25: Connection refused"):
    return json.dumps({"queue_name": queue, "queue_id": ident, "arrival_time": 1766660000, "message_size": 900, "sender": "a@x.test",
                       "recipients": [{"address": r, "delay_reason": reason} for r in rcpts]})


@pytest.fixture
def queue(state, monkeypatch):
    lines = [entry("AAAAAA1", "deferred", ["m@exemple.fr"]), entry("AAAAAA2", "deferred", ["m@exemple.fr", "p@autre.fr"]), entry("QUARANT1", "hold", ["m@exemple.fr"]),
             entry("HELDADM1", "hold", ["m@exemple.fr"]), "pas du json", entry("../../etc", "deferred", ["x@y.fr"])]
    (state / "health" / "held.json").write_text('["HELDADM1"]')
    script = state / "postqueue"
    script.write_text("#!/bin/sh\ncat <<'FIN'\n" + "\n".join(lines) + "\nFIN\n")
    script.chmod(0o755)
    real = subprocess.Popen
    monkeypatch.setattr(health.subprocess, "Popen", lambda cmd, **kw: real([str(script)], **kw))
    run = fake_run({})
    monkeypatch.setattr(health, "run", run)
    return run


def test_quarantine_never_appears_in_the_queue(queue):
    result = health.queue()
    assert [m["id"] for m in result["messages"]] == ["AAAAAA1", "AAAAAA2", "HELDADM1"]
    assert result["domains"][0] == {"name": "exemple.fr", "count": 3} and result["reasons"] == [{"name": "connect to …: Connection refused", "count": 3}]


def test_queue_actions_ignore_quarantine_and_shared_messages(queue, state):
    assert health.queue_act({"action": "delete", "domain": "exemple.fr"})["ids"] == ["AAAAAA1", "HELDADM1"]
    assert queue.calls[-1] == (["postsuper", "-d", "-"], "AAAAAA1\nHELDADM1\n")
    assert json.loads((state / "health" / "held.json").read_text()) == []
    for payload in ({"action": "release", "ids": ["QUARANT1"]}, {"action": "delete", "ids": ["QUARANT1"]}, {"action": "delete", "ids": []}, {"action": "delete", "ids": ["ALL"]},
                    {"action": "delete", "ids": ["-"]}, {"action": "purge", "ids": ["AAAAAA1"]}, {"action": "delete", "domain": "x y"}, {"action": "delete", "ids": "ALL"}, {}):
        with pytest.raises(health.HealthError):
            health.queue_act(payload)


def test_hold_is_remembered_before_postfix_moves_the_message(queue, state):
    seen = []
    real = health.run
    health.run = lambda cmd, **kw: seen.append(json.loads((state / "health" / "held.json").read_text())) or real(cmd, **kw)
    try:
        health.queue_act({"action": "hold", "ids": ["AAAAAA1"]})
    finally:
        health.run = real
    assert seen == [["AAAAAA1", "HELDADM1"]]


# ------------------------------------------------------------------ journaux et diagnostic

@pytest.mark.parametrize("line, secret", [
    ("GET /mes-messages/MTc2NjY2MDAwMB9tYXJpZQ.c2lnbmF0dXJlLXRyb25xdWVl HTTP/1.1", "c2lnbmF0"), ("Authorization: Bearer spb_abcdefghijklmnop", "abcdefghijkl"),
    ('{"bind_password": "tres secret"}', "tres"), ("password=Azerty123!", "Azerty"), ("url https://user:motdepasse@hote/x", "motdepasse"),
    ("api_key: 0123456789abcdef", "0123456789"), ("-----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY-----", "MIIabc")])
def test_secrets_are_masked_in_logs(line, secret):
    assert secret not in health.redact(line) and "masqué" in health.redact(line)


def test_ordinary_lines_are_kept():
    line = "2026-12-25 10:00:00 postfix/smtp[12]: 4aBc: to=<marie@exemple.fr>, relay=mail.exemple.fr[192.0.2.1]:25, status=sent (250 ok)"
    assert health.redact(line) == line


def test_history_aggregates_and_keeps_gaps(state):
    now = int(time.time()) // 60 * 60
    with health.history_db() as con:
        for i in range(0, 120):
            if not 40 <= i < 80:
                con.execute("INSERT INTO samples VALUES(?,?,?,?,?,?,?,?,?)", (now - i * 60, 10 + i % 2, 50, 20, 1, i, 2, 1, 0))
    data = health.history(24)
    assert data["step"] == 300 and sum(p["messages"] for p in data["points"]) == 160 and max(p["queue"] for p in data["points"]) == 119
    from pages.supervision import series
    chart = series(data, "cpu", 100)
    assert len(chart["paths"]) == 2 and chart["peak"] <= 11                         # le trou coupe la courbe
    assert series({**data, "points": []}, "cpu", 100)["paths"] == []


# ------------------------------------------------------------------ alertes : suivi

CFG = config.get("alerts").validate({"enabled": True, "recipients": ["admin@exemple.fr"], "group_minutes": 0})


def problem(key="service:x.service", severity="warning", check="service"):
    return {"key": key, "check": check, "severity": severity, "title": f"{key} arrêté", "detail": ""}


def play(cfg, steps, start=1_766_660_000):
    """Rejoue des passages d'une minute : [(minute, [problèmes])]. Renvoie [(minute, événement, nombre)]."""
    state, out = {}, []
    for minute, current in steps:
        for note in alerts.track(state, current, cfg, start + minute * 60):
            out.append((minute, note["event"], len(note["items"])))
    return out


def test_one_alert_then_reminder_then_recovery():
    steps = [(m, [problem()]) for m in range(0, 24 * 60 + 5)] + [(24 * 60 + m, []) for m in range(5, 20)]
    assert play(CFG, steps) == [(1, "problem", 1), (1441, "reminder", 1), (1446, "recovery", 1)]


def test_a_brief_failure_or_flapping_is_silent():
    assert play(CFG, [(0, [problem()]), (1, []), (2, [problem()]), (3, []), (4, [])]) == []
    steps = [(0, [problem()]), (1, [problem()]), (2, []), (3, [problem()]), (4, []), (5, [problem()])]      # déjà annoncé : un trou d'un passage n'est pas un retour
    assert play(CFG, steps) == [(1, "problem", 1)]


def test_grouping_and_critical_shortcut():
    cfg = {**CFG, "group_minutes": 5}
    many = [problem(f"disk:/{i}", check="disk") for i in range(4)]
    assert play(cfg, [(0, many[:1]), (2, many), *((m, many) for m in range(3, 9))]) == [(5, "problem", 4)]
    assert play(cfg, [(0, many), (1, [*many, problem("disk:/x", "critical", "disk")])]) == [(1, "problem", 5)]


def test_quiet_hours_keep_everything_but_critical():
    start = int(time.mktime((2026, 12, 25, 23, 0, 0, 0, 0, -1)))
    cfg = {**CFG, "quiet": True}
    disk, dead = problem("disk:/", "warning", "disk"), problem("disk:/var", "critical", "disk")
    steps = [(0, [disk]), (1, [disk]), (30, [disk, dead]), (60, [disk, dead]), (479, [disk, dead]), (480, [disk, dead])]
    assert play(cfg, steps, start) == [(30, "problem", 1), (480, "problem", 1)]
    assert play({**cfg, "quiet_critical": False}, steps, start) == [(480, "problem", 2)]


def test_severity_threshold_and_disabled_alerts():
    info = problem("update:0.5.0", "info", "update")
    assert play(CFG, [(0, [info]), (1, [info])]) == []
    assert play({**CFG, "min_severity": "info"}, [(0, [info])]) == [(0, "problem", 1)]
    assert play({**CFG, "enabled": False}, [(0, [problem(check="disk")])]) == []


def test_evaluate_every_check(state, monkeypatch):
    monkeypatch.setattr(alerts, "login_failures", lambda now: 30)
    now = time.time()
    with health.history_db() as con:
        con.execute("INSERT INTO samples VALUES(?,?,?,?,?,?,?,?,?)", (int(now) - 60, 0, 0, 0, 0, 0, 9000, 5000, 80))
    (state / "backup.json").write_text('{"ok": false, "message": "Copie SFTP : refusée"}')
    snap = {"services": [{"unit": "postfix.service", "label": "Postfix", "state": "error", "detail": "Arrêté", "critical": True}], "queue": {"waiting": 9999},
            "disks": [{"path": "/", "percent": 97, "inodes": 1}, {"path": "/boot", "percent": 10, "inodes": 90}], "memory": {"percent": 99}, "host": {"synced": False},
            "signatures": [{"name": "ClamAV", "age_days": 9}], "certificates": [{"name": "Console", "path": "/x", "days": -2}, {"name": "Portail", "path": "/y", "days": 200}],
            "external": [{"key": k, "name": k, "target": "t", "state": "error", "detail": "Pas de réponse"} for k in ("relay:a", "ai", "siem", "worker:1")],
            "nodes": [{"id": "0" * 12, "name": "boites", "online": True, "created": now, **health.nodes.clean_report({"courrier": {"alerts": 2}})}]}
    found = {p["check"]: p["severity"] for p in alerts.evaluate(snap, CFG, {"audit_altered": "n° 3 modifié"}, now)}
    assert set(found) == set(config.get("alerts").CHECKS) - {"update"} and found["disk"] in ("critical", "warning") and found["certificate"] == "critical"
    assert alerts.evaluate({}, CFG, {}, now + 7200) == [] or {p["check"] for p in alerts.evaluate({}, CFG, {}, now + 7200)} <= {"login", "backup"}


def test_peak_is_relative_to_the_usual_level(state, monkeypatch):
    monkeypatch.setattr(alerts, "login_failures", lambda now: 0)
    now = int(time.time())
    with health.history_db() as con:
        for hour in range(1, 48):
            con.execute("INSERT INTO samples VALUES(?,?,?,?,?,?,?,?,?)", (now - hour * 3600 - 60, 0, 0, 0, 0, 0, 0, 1500, 0))
        con.execute("INSERT INTO samples VALUES(?,?,?,?,?,?,?,?,?)", (now - 120, 0, 0, 0, 0, 0, 0, 2500, 0))
    assert alerts.evaluate({}, CFG, {}, now) == []                                  # au-dessus du seuil, mais habituel pour ce serveur
    with health.history_db() as con:
        con.execute("UPDATE samples SET rejected = 6000 WHERE t = ?", (now - 120,))
    assert [p["check"] for p in alerts.evaluate({}, CFG, {}, now)] == ["rejected"]


# ------------------------------------------------------------------ alertes : envois

@pytest.fixture
def hook(pki):  # noqa: F811
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            self.server.seen.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
            self.send_response(self.server.code)
            self.send_header("Location", "https://ailleurs.test/")
            self.end_headers()
    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    server.socket = server_context(pki).wrap_socket(server.socket, server_side=True)
    server.seen, server.code = [], 200
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield SimpleNamespace(server=server, url=f"https://siem.test:{server.server_address[1]}/crochet/abc", context=ssl.create_default_context(cafile=pki / "ca.crt"))
    server.shutdown()


def resolve_to(monkeypatch, address, port):
    real = alerts.socket.getaddrinfo
    monkeypatch.setattr(alerts.socket, "getaddrinfo", lambda host, *a, **k: [(2, 1, 6, "", (address, port))] if host == "siem.test" else real(host, *a, **k))


def test_webhook_refuses_the_machine_itself_and_redirections(hook, monkeypatch):
    assert "machine elle-même" in alerts.send_webhook(hook.url.replace("siem.test", "127.0.0.1"), b"{}")
    for address in ("169.254.169.254", "::1", "0.0.0.0"):
        resolve_to(monkeypatch, address, 443)
        assert "Adresse refusée" in alerts.send_webhook(hook.url, b"{}")
    assert hook.server.seen == []
    monkeypatch.setattr(alerts, "remote_address", lambda host, port: "127.0.0.1")
    assert alerts.send_webhook(hook.url, b'{"a": 1}', context=hook.context) == ""
    assert "Certificat refusé" in alerts.send_webhook(hook.url, b"{}")              # autorité inconnue
    hook.server.code = 302
    assert "302" in alerts.send_webhook(hook.url, b"{}", context=hook.context) and len(hook.server.seen) == 2


NOTE = {"event": "problem", "at": 1_766_660_000, "channels": ["mail", "webhook"],
        "items": [{"key": "service:postfix.service", "severity": "critical", "title": 'Postfix est arrêté "net"', "detail": "Ligne <b>", "first": 1_766_660_000}]}


@pytest.mark.parametrize("kind", ["teams", "slack", "mattermost", "generic", "custom"])
def test_webhook_formats_are_valid_json(kind):
    cfg = {**CFG, "webhook_format": kind, "webhook_template": '{"m": "{{ title }}", "t": "{{text}}", "n": {"s": "{{severity}}"}}'}
    title, text = alerts.describe(NOTE, "gw", NOTE["at"])
    body = json.loads(alerts.webhook_body(cfg, NOTE, title, text, "gw", NOTE["at"]))
    assert "Postfix est arrêté" in json.dumps(body, ensure_ascii=False)
    if kind == "custom":
        assert body["m"] == 'Critique : Postfix est arrêté "net"' and body["n"]["s"] == "critical" and "\n" in body["t"]
    if kind == "slack":
        assert "&lt;b&gt;" in body["text"]


def test_a_failed_channel_is_retried_alone(monkeypatch):
    sent = []
    monkeypatch.setattr(alerts, "send_mail", lambda *a: sent.append("mail") or "")
    monkeypatch.setattr(alerts, "send_webhook", lambda *a, **k: sent.append("webhook") or ("panne" if len(sent) < 4 else ""))
    note, cfg = {**NOTE, "channels": ["mail", "webhook"]}, {**CFG, "webhook": True, "webhook_url": "https://x.test/"}
    for _ in range(3):
        alerts.deliver(note, cfg, "gw", time.time(), True)
    assert sent == ["mail", "webhook", "webhook", "webhook"] and note["channels"] == []


def test_mail_goes_straight_to_the_relay_when_postfix_is_down(monkeypatch):
    sessions = []

    class SMTP:
        def __init__(self, host, port, **kw):
            sessions.append((host, port))

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def send_message(self, msg, sender, rcpts):
            sessions.append((rcpts, str(msg["Subject"]), msg["Importance"]))
    monkeypatch.setattr(alerts.smtplib, "SMTP", SMTP)
    monkeypatch.setattr(alerts.mailcfg, "load_config", lambda: {"domains": [{"name": "exemple.fr", "relay": "mail.exemple.fr:2525"}]})
    cfg = {**CFG, "recipients": ["admin@exemple.fr", "externe@ailleurs.test"]}
    assert alerts.send_mail(cfg, "Critique : Postfix est arrêté", "texte", "gw.exemple.fr", True, False) == ""
    assert sessions == [("mail.exemple.fr", 2525), (["admin@exemple.fr"], "[Spambuntu] Critique : Postfix est arrêté", "High")]
    assert "n'a pas de serveur connu" in alerts.send_mail({**cfg, "recipients": ["externe@ailleurs.test"]}, "t", "t", "gw", False, False)


@pytest.mark.parametrize("raw", [{"enabled": True}, {"recipients": ["x"]}, {"webhook_url": "http://x.test/"}, {"webhook_url": "https://u:p@x.test/"}, {"webhook_url": "https://x.test/\nHost: y"},
                                 {"quiet_start": "25:00"}, {"quiet": True, "quiet_start": "07:00"}, {"checks": ["tout"]}, {"disk_percent": 10}, {"webhook_format": "custom"},
                                 {"webhook_format": "custom", "webhook_template": '{"a": "{{passwd}}"}'}, {"webhook_format": "custom", "webhook_template": "{{title}}"}, {"sender": "x"}])
def test_alert_section_refuses_bad_values(raw):
    with pytest.raises(config.ConfigError):
        config.get("alerts").validate(raw)


# ------------------------------------------------------------------ pages

SNAP = {"ok": True, "at": 1766660000, "host": {"hostname": "gw", "uptime": 90000, "os": "Ubuntu", "kernel": "6.8", "cpus": 2, "version": "0.4.0", "load": [0.1, 0.2, 0.3], "synced": True,
                                               "timezone": "CET", "reboot_required": True}, "cpu": 12.5, "memory": {"total": 8 * 1024 ** 3, "used": 2 * 1024 ** 3, "percent": 25, "swap_used": 0},
        "disks": [{"path": "/", "total": 10 ** 10, "free": 10 ** 9, "percent": 90}], "queue": {"waiting": 3, "deferred": 2, "active": 1, "incoming": 0, "oldest": 1766600000, "quarantine": 4},
        "services": [{"unit": "rspamd.service", "label": "Rspamd", "about": "", "state": "error", "detail": "Arrêté", "timer": False, "memory": 0, "restarts": 3}],
        "certificates": [{"name": "Console", "state": "warn", "detail": "Expire dans 9 jours", "expires": 1767000000, "self_signed": True}], "signatures": [{"name": "ClamAV", "age_days": 1, "updated": 1766600000}],
        "external": [{"name": "DNS", "target": "127.0.0.1", "state": "ok", "detail": "Répond", "ms": 3}], "external_at": 1766660000}


@pytest.fixture
def tools(auth):  # noqa: F811
    calls = []
    answers = {"status": SNAP, "state": {"ok": True, "problems": [], "sent": []}, "logs": {"ok": True, "source": "f", "lines": ["une <b>ligne</b>"]},
               "queue": {"ok": True, "messages": [{"id": "AAAAAA1", "queue": "deferred", "arrived": 1766660000, "size": 10, "sender": "<x>", "recipients": [{"address": "m@exemple.fr", "reason": "r"}],
                                                   "count": 1, "domains": ["exemple.fr"], "reason": "refus", "group": "refus"}], "domains": [], "reasons": [{"name": "refus", "count": 1}], "counts": SNAP["queue"]}}

    def run(program, args, timeout=60, stdin=None):
        calls.append((program, args, json.loads(stdin) if stdin else None))
        return answers.get(args[0], {"ok": True, "message": "fait", "count": 1, "ids": ["AAAAAA1"]})
    auth.app.config["TOOL_RUNNER"] = run
    return SimpleNamespace(calls=calls, auth=auth)


def test_health_pages_render_and_escape(tools):
    client = tools.auth.client
    html = client.get("/supervision").get_data(as_text=True)
    assert "Rspamd" in html and "3 relance(s)" in html and "90" in html and "auto-signé" in html and "demande un redémarrage" in html
    assert "une &lt;b&gt;ligne" in client.get("/supervision/journaux").get_data(as_text=True)
    assert "&lt;x&gt;" in client.get("/supervision/file").get_data(as_text=True)
    assert client.get("/supervision/journaux?service=../../etc/passwd").status_code == 404


def test_queue_and_machine_actions_need_confirmation(tools):
    client, token = tools.auth.client, tools.auth.token
    data = {"csrf_token": token, "queue_id": "AAAAAA1", "action": "delete"}
    client.post("/supervision/file", data=data)
    assert not any(a[1] == ["queue-act"] for a in tools.calls)
    client.post("/supervision/file", data={**data, "confirm": "on"})
    assert tools.calls[-1] == ("spambuntu-health", ["queue-act"], {"action": "delete", "ids": ["AAAAAA1"]})
    assert trail(tools.auth)[0][0] == "queue.delete"
    client.post("/supervision/machine/reboot", data={"csrf_token": token})
    assert not any(a[1] == ["reboot"] for a in tools.calls)
    assert "redémarre" in client.post("/supervision/machine/reboot", data={"csrf_token": token, "confirm": "on"}).get_data(as_text=True)
    assert trail(tools.auth)[0][0] == "system.reboot"
    reader, rtoken = account(tools.auth, "paul", "reader")
    before = len(tools.calls)
    for path in ("/supervision/file", "/supervision/service", "/supervision/machine/reboot", "/supervision/diagnostic"):
        assert reader.post(path, data={"csrf_token": rtoken, "confirm": "on", "unit": "rspamd.service", "action": "flush"}).status_code == 403
    assert len(tools.calls) == before and "Redémarrer Rspamd" not in reader.get("/supervision").get_data(as_text=True)


@pytest.mark.parametrize("name", ["../../etc/passwd", "webui.json", "diagnostic-x.tar.gz/../y", "diagnostic-lien.tar.gz", "sauvegarde-.sbk"])
def test_downloads_are_confined(auth, tmp_path, name):  # noqa: F811
    auth.app.config["DOWNLOADS"] = str(tmp_path)
    (tmp_path / "diagnostic-ok.tar.gz").write_bytes(b"x")
    (tmp_path / "diagnostic-lien.tar.gz").symlink_to("/etc/passwd")
    assert auth.client.get(f"/supervision/fichiers/{name}").status_code in (302, 404)
    assert auth.client.get("/supervision/fichiers/diagnostic-ok.tar.gz").data == b"x"


def test_alert_form_keeps_input_and_never_shows_the_webhook(auth, tmp_path):  # noqa: F811
    auth.app.config.update(CONF_DIR=str(tmp_path / "conf.d"), CONSOLE_DIR=str(tmp_path / "user"), TOOL_RUNNER=lambda *a, **k: {"ok": False, "error": "x"})
    (tmp_path / "conf.d").mkdir()
    (tmp_path / "user").mkdir()
    form = {"csrf_token": auth.token, "enabled": "on", "recipients": "admin@exemple.fr", "min_severity": "warning", "group_minutes": "5", "reminder_hours": "24", "quiet_start": "22:00",
            "quiet_end": "07:00", "checks": ["disk", "service"], "queue_max": "500", "disk_percent": "85", "signature_days": "3", "certificate_days": "21", "malware_hour": "50",
            "rejected_hour": "2000", "login_failures": "20", "webhook": "on", "webhook_url": "", "webhook_format": "slack"}
    r = auth.client.post("/alertes", data=form)
    assert r.status_code == 422 and "indiquez son adresse" in r.get_data(as_text=True) and "admin@exemple.fr" in r.get_data(as_text=True)
    assert auth.client.post("/alertes", data={**form, "webhook_url": "https://hooks.test/T0/secret-abc"}).status_code == 302
    request = json.loads((tmp_path / "user" / "alerts-request.json").read_text())
    assert request["webhook_url"].endswith("secret-abc") and request["checks"] == ["disk", "service"]
    assert "secret-abc" not in auth.client.get("/alertes").get_data(as_text=True) and "secret-abc" not in json.dumps(trail(auth))
    assert trail(auth)[0][2]["secrets"] == ["webhook_url"]


def test_messages_held_by_the_administrator_are_not_quarantine(monkeypatch):
    import spambuntu_quarantine as quarantine
    listed = "\n".join([entry("QUARANT1", "hold", ["m@exemple.fr"]), entry("HELDADM1", "hold", ["m@exemple.fr"])]).encode()
    monkeypatch.setattr(quarantine.admin_held, "ids", lambda: {"HELDADM1"})
    assert [m["queue_id"] for m in quarantine.held(lambda cmd: subprocess.CompletedProcess(cmd, 0, listed, b""))] == ["QUARANT1"]


def test_subject_and_body_survive_encoding():
    import email
    from email import policy
    title = "Retour à la normale : Service « Analyse IA » arrêté, puis encore un titre assez long pour être coupé en plusieurs morceaux « ici »"
    msg = alerts.compose(CFG, title, "Détail : é « x »", "gw.exemple.fr", False)
    read = email.message_from_string(msg.as_string(), policy=policy.default)
    assert read["Subject"] == f"[Spambuntu] {title}" and "Détail : é « x »" in read.get_content() and read["From"].addresses[0].addr_spec == "alertes@gw.exemple.fr"


def test_clamav_follows_its_own_settings(tmp_path, monkeypatch):
    monkeypatch.setattr(health, "run", fake_run({"systemctl show": (0, "Type=simple\nLoadState=loaded\nActiveState=inactive\nResult=success")}))
    monkeypatch.setattr(health, "CLAMAV_CONF", tmp_path / "clamav.json")
    assert "clamav-daemon.service" not in health.manifest_units()
    for conf, daemon, fresh in (('{"enabled": true, "updates": false}', "error", "off"), ('{"enabled": false}', "off", "off"), ('{"enabled": true}', "error", "error")):
        (tmp_path / "clamav.json").write_text(conf)
        assert "clamav-daemon.service" in health.manifest_units()
        assert (health.service_state("clamav-daemon.service")["state"], health.service_state("clamav-freshclam.service")["state"]) == (daemon, fresh)


def test_silent_and_revoked_sandbox_workers(monkeypatch):
    now, conf = time.time(), {"mode": "enforce", "detonation": True}
    monkeypatch.setattr(health, "section", lambda name: conf if name == "sandbox" else {})
    rows = [{"id": 1, "name": "labo", "last_seen": now - 5, "revoked": 0}, {"id": 2, "name": "muet", "last_seen": now - 900, "revoked": 0},
            {"id": 3, "name": "neuf", "last_seen": 0, "revoked": 0}, {"id": 4, "name": "ancien", "last_seen": 0, "revoked": 1}]
    answer = lambda cmd: subprocess.CompletedProcess(cmd, 0, json.dumps({"ok": True, "workers": rows}), "")  # noqa: E731
    found = health.sandbox_worker(answer)
    assert [(w["target"], w["state"], w["detail"]) for w in found] == [("labo", "ok", "Actif"), ("muet", "error", "Muet depuis 15 minutes"), ("neuf", "error", "Jamais vu")]
    assert health.sandbox_worker(lambda cmd: subprocess.CompletedProcess(cmd, 127, "", "absent")) == []
    for off in ({"mode": "off"}, {"mode": "enforce", "detonation": False}):          # la passerelle n'écoute plus les workers : leur silence est normal
        conf.update(off)
        assert health.sandbox_worker(answer) == []
