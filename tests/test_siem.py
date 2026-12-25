"""Export SIEM : suivi des journaux malgré leur rotation, formats, envoi TCP et TLS avec coupure et reprise."""
import gzip
import json
import re
import shutil
import socket
import ssl
import struct
import subprocess
import threading
import time
from types import SimpleNamespace

import pytest

import app  # noqa: F401  place appliance/admin dans le chemin des modules
import spambuntu_audit as audit
import spambuntu_config as config
import spambuntu_siem as siem
import spambuntu_tail as tail

MAIL_LINE = ('2026-12-25 10:00:0{n} #100(normal) <abc>; task; rspamd_task_write_log: id: <m{n}@x.test>, qid: <4aBcDeF01{n}>, ip: 192.0.2.25, from: <a@x.test>, '
             '(default: F (quarantine): [11.40/15.00] [R_SPF_FAIL(1.00){{-all;}},SPAMBUNTU_RULE(0.00){{inbound_spam;spam;user;spam:82;}}]), len: 1000, time: 12.0ms, '
             'dns req: 1, digest: <d>, rcpts: <marie@exemple.fr>, mime_rcpts: <marie@exemple.fr>')


# ------------------------------------------------------------------ suivi d'un journal

def write(path, *lines, mode="a"):
    with open(path, mode, encoding="utf-8") as fh:
        fh.write("".join(f"{x}\n" for x in lines))


def texts(f, limit=100):
    return [t for t, _ in f.read(limit)]


def test_follower_reads_new_complete_lines_only(tmp_path):
    log = tmp_path / "j.log"
    write(log, "ancien 1", "ancien 2")
    f = tail.Follower(log)
    f.start_at_end()
    assert texts(f) == []
    write(log, "a", "b")
    with open(log, "a") as fh:
        fh.write("incompl")
    assert texts(f) == ["a", "b"]
    with open(log, "a") as fh:
        fh.write("ète\n")
    assert texts(f) == ["incomplète"] and texts(f) == []


@pytest.mark.parametrize("how", ["renommé", "tronqué", "compressé"])
def test_follower_survives_rotation(tmp_path, how):
    log, old = tmp_path / "j.log", tmp_path / "j.log.1"
    write(log, "0")
    f = tail.Follower(log)
    f.start_at_end()
    write(log, "1", "2")
    assert texts(f, 1) == ["1"]
    if how == "renommé":
        log.rename(old)
    else:
        shutil.copy2(log, old)
        log.write_text("")
    if how == "compressé":
        (tmp_path / "j.log.2.gz").write_bytes(gzip.compress(old.read_bytes()))
        write(old, "3", "4", mode="w")
    write(log, "5", mode="w")
    assert texts(tail.Follower(log, f.cursor)) == (["2", "3", "4", "5"] if how == "compressé" else ["2", "5"])


def test_follower_starts_with_a_file_created_later_and_reports_a_purge(tmp_path):
    log = tmp_path / "j.log"
    f = tail.Follower(log)
    f.start_at_end()
    assert texts(f) == []
    write(log, "premier")
    assert texts(f) == ["premier"] and not f.lost
    write(log, "nouveau départ", mode="w")                                      # l'ancien contenu a disparu sans copie
    assert texts(f) == ["nouveau départ"] and f.lost


def test_follower_skips_monstrous_lines(tmp_path, monkeypatch):
    monkeypatch.setattr(tail, "MAX_LINE", 50)
    log = tmp_path / "j.log"
    write(log, "0")
    f = tail.Follower(log)
    f.start_at_end()
    write(log, "x" * 500, "suite")
    assert texts(f) == ["suite"]


# ------------------------------------------------------------------ formats

CFG = {"host": "127.0.0.1", "port": 0, "transport": "tcp", "format": "json", "framing": "octet", "facility": "16", "streams": ["mail", "engines", "audit", "system"],
       "hostname": "passerelle.exemple.test", "ca": "", "cert": "", "key": ""}


def test_mail_event_in_json_and_cef():
    e = {**siem.from_mail(MAIL_LINE.format(n=1)), "event_id": "abc"}
    text = siem.syslog(e, CFG, "0.4.0").decode()
    head = re.match(r"<(\d+)>1 \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}[+-]\d\d:\d\d passerelle\.exemple\.test spambuntu - mail\.quarantined - (\{.*\})$", text)
    assert head and int(head.group(1)) == 16 * 8 + 4                             # quarantaine : avertissement
    data = json.loads(head.group(2))
    assert data["recipients"] == ["marie@exemple.fr"] and data["rule"] == "inbound_spam" and data["queue_id"] == "4aBcDeF011" and data["score"] == 11.4
    line = siem.syslog(e, {**CFG, "format": "cef"}, "0.4.0").decode()
    assert " CEF:0|Spambuntu|Spambuntu|0.4.0|mail.quarantined|Message mis en quarantaine|" in line and "duser=marie@exemple.fr" in line and "src=192.0.2.25" in line


def test_cef_escaping_and_hostile_values():
    e = {"time": 1, "stream": "engines", "type": "engine.yara.match", "severity": 9, "engine": "yara|x", "verdict": "malicious", "threat": "a=b\\c|d\nCEF:0|faux", "event_id": "1"}
    text = siem.cef(e, "h", "0.4.0")
    assert "\n" not in text and "msg=a\\=b\\\\c|d\\nCEF:0|faux" in text and "Analyse yara\\|x : malicious" in text
    assert siem.syslog(e, {**CFG, "hostname": "a b\n<1>"}, "0.4.0").decode().split(" ")[2] == "ab<1>"


def test_long_events_are_shortened_but_stay_valid_json():
    e = {**siem.from_mail(MAIL_LINE.format(n=1)), "recipients": [f"destinataire{i}@exemple.fr" for i in range(500)], "message_id": "m" * 3000, "event_id": "1"}
    data = siem.syslog(e, {**CFG, "transport": "udp"}, "0.4.0")
    body = json.loads(data.decode()[data.decode().index("{"):])
    assert len(data) <= 2048 and body["truncated"] and body["recipients"][-1] == "+497" and body["queue_id"] == "4aBcDeF011"


@pytest.mark.parametrize("line", ["", "{", "[]", '{"t": "x"}', '{"t": 1, "engine": 3}', "null"])
def test_unreadable_lines_are_ignored(line):
    assert siem.from_engine(line) is None and siem.from_audit(line) is None and siem.from_mail(line) is None


# ------------------------------------------------------------------ envoi

class Server:
    """SIEM de test : RFC 6587 (longueur en tête), TCP ou TLS. `cut_after` : coupe brutalement après N messages lus."""

    def __init__(self, context=None):
        self.context, self.messages, self.cut_after, self.port = context, [], None, None
        self.start()

    def start(self):
        self.sock = socket.create_server(("127.0.0.1", self.port or 0), reuse_port=False)
        self.port = self.sock.getsockname()[1]
        self.open = True
        self.thread = threading.Thread(target=self.loop, daemon=True)
        self.thread.start()

    def loop(self):
        while self.open:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            try:
                if self.context:
                    conn = self.context.wrap_socket(conn, server_side=True)
                self.read(conn)
            except (OSError, ValueError):
                pass
            finally:
                conn.close()

    def read(self, conn):
        buffer = b""
        conn.settimeout(0.2)
        while self.open:
            try:
                data = conn.recv(300)
            except TimeoutError:
                continue
            if not data:
                return
            buffer += data
            while b" " in buffer:
                size, _, rest = buffer.partition(b" ")
                if len(rest) < int(size):
                    break
                self.messages.append(rest[:int(size)].decode())
                buffer = rest[int(size):]
                if self.cut_after is not None and len(self.messages) >= self.cut_after:
                    self.cut_after = None
                    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))       # RST immédiat
                    raise OSError

    def stop(self):
        self.open = False
        self.sock.shutdown(socket.SHUT_RDWR)            # réveille accept() : sinon le noyau garde le port ouvert
        self.sock.close()
        self.thread.join(2)

    def ids(self):
        return [json.loads(m[m.index("{"):])["number"] for m in self.messages]


@pytest.fixture
def pki(tmp_path):
    def run(*args):
        subprocess.run(["openssl", *args], check=True, capture_output=True, cwd=tmp_path)
    run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "30", "-subj", "/CN=AC test", "-keyout", "ca.key", "-out", "ca.crt",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    for name, san in (("server", "IP:127.0.0.1,DNS:siem.test"), ("client", "DNS:passerelle")):
        (tmp_path / f"{name}.ext").write_text(f"subjectAltName={san}\nauthorityKeyIdentifier=keyid\n")
        run("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", f"/CN={name}", "-keyout", f"{name}.key", "-out", f"{name}.csr")
        run("x509", "-req", "-in", f"{name}.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-days", "30", "-extfile", f"{name}.ext", "-out", f"{name}.crt")
    return tmp_path


def server_context(pki, client=False):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pki / "server.crt", pki / "server.key")
    if client:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(pki / "ca.crt")
    return ctx


@pytest.fixture
def world(tmp_path):
    """Journal d'audit alimenté, état et exportateur prêts."""
    log = audit.Audit(tmp_path / "audit", tmp_path / "audit.key")
    log.append("login.ok", "avant")
    (tmp_path / "events").mkdir()

    def exporter(server, **over):
        cfg = {**CFG, "port": server.port, "streams": ["audit"], **over}
        return siem.Exporter(cfg, siem.Sources(cfg["streams"], tmp_path / "siem", tmp_path / "events", log.dir, tmp_path / "rspamd.log"), tmp_path / "siem")
    return SimpleNamespace(log=log, exporter=exporter, tmp=tmp_path)


def drain(exp, until, seconds=15):
    end = time.time() + seconds
    while time.time() < end:
        try:
            exp.step()
        except siem.SiemError:
            exp.sources.rewind()
            exp.link.close()
        if until():
            return True
        time.sleep(0.01)
    return False


def fill(log, count):
    for i in range(count):
        log.append("config.update", "admin", detail={"i": i, "texte": "é" * 50})


@pytest.mark.parametrize("secure", [False, True])
def test_cut_and_resume_without_loss_or_duplicate(world, pki, secure):
    server = Server(server_context(pki) if secure else None)
    over = {"transport": "tls", "ca": str(pki / "ca.crt")} if secure else {}
    exp = world.exporter(server, **over)
    fill(world.log, 20)
    assert drain(exp, lambda: len(server.messages) == 20)
    server.stop()                                                                # SIEM arrêté : les événements s'accumulent
    fill(world.log, 30)
    assert not drain(exp, lambda: len(server.messages) > 20, 0.5)
    assert exp.link.sock is None
    exp = world.exporter(server, **over)                                         # et le service redémarre entre-temps
    server.start()
    assert drain(exp, lambda: len(server.messages) >= 50)
    time.sleep(0.2)
    assert server.ids() == list(range(2, 52))                                    # ni l'événement d'avant l'activation, ni trou, ni doublon
    saved = json.loads((world.tmp / "siem" / "cursors.json").read_text())
    assert saved["sent"] == 50 and saved["cursors"]["audit"]["offset"] == world.log.files()[0].stat().st_size
    server.stop()


def test_brutal_cut_never_loses_what_was_not_acknowledged(world):
    """Coupure en plein envoi : ce que le noyau du serveur n'a pas acquitté est renvoyé, dans l'ordre."""
    server = Server()
    exp = world.exporter(server)
    fill(world.log, 5)
    assert drain(exp, lambda: len(server.messages) == 5)
    link = exp.link
    link.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
    server.stop()
    messages = [siem.frame(b"x" * 100, CFG)] * 50
    count, error = link.send(messages)
    assert count == 0 and error and link.sock is None


def test_acknowledged_messages_are_counted_exactly():
    listener = socket.create_server(("127.0.0.1", 0))
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2304)
    link = siem.Link({**CFG, "port": listener.getsockname()[1]})
    link.open()
    conn, _ = listener.accept()
    old, siem.ACK_TIMEOUT = siem.ACK_TIMEOUT, 0.6
    try:
        messages = [siem.frame(bytes([65 + i % 26]) * 1000, CFG) for i in range(400)]
        count, error = link.send(messages)                                       # le serveur ne lit pas : sa fenêtre se remplit
    finally:
        siem.ACK_TIMEOUT = old
    assert error and 0 < count < 400
    received = b""
    conn.settimeout(1)
    while True:
        try:
            data = conn.recv(65536)
        except OSError:
            break
        if not data:
            break
        received += data
    size = len(messages[0])
    assert len(received) >= count * size                                         # tout ce qui est compté est bien arrivé
    conn.close()
    listener.close()


def test_tls_refuses_unknown_authority_and_wrong_name(world, pki):
    server = Server(server_context(pki))
    with pytest.raises(siem.SiemError, match="Certificat du serveur refusé"):
        world.exporter(server, transport="tls").step()
    with pytest.raises(siem.SiemError, match="Certificat du serveur refusé"):
        world.exporter(server, transport="tls", ca=str(pki / "ca.crt"), host="localhost").step()
    server.stop()


def test_tls_client_certificate(world, pki):
    server = Server(server_context(pki, client=True))
    fill(world.log, 3)
    refused = world.exporter(server, transport="tls", ca=str(pki / "ca.crt"))
    fill(world.log, 3)
    with pytest.raises(siem.SiemError):
        refused.step()
    assert server.messages == []
    refused.sources.rewind()
    refused.link.close()
    exp = world.exporter(server, transport="tls", ca=str(pki / "ca.crt"), cert=str(pki / "client.crt"), key=str(pki / "client.key"))
    assert drain(exp, lambda: len(server.messages) == 3)
    server.stop()


def test_udp_sends_one_datagram_per_event(world):
    receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    receiver.bind(("127.0.0.1", 0))
    receiver.settimeout(2)
    exp = world.exporter(SimpleNamespace(port=receiver.getsockname()[1]), transport="udp")
    fill(world.log, 2)
    exp.step()
    assert [json.loads(receiver.recv(4096).decode().split(" - ")[-1])["number"] for _ in range(2)] == [2, 3]


def test_all_streams_and_engines_created_later(world):
    server = Server()
    exp = world.exporter(server, streams=["mail", "engines", "audit", "system"])
    write(world.tmp / "rspamd.log", MAIL_LINE.format(n=1), "autre ligne")
    for name, kind, detail in (("yara", "match", {}), ("system", "problem", {"severity": "critical", "title": "Postfix est arrêté"})):
        (world.tmp / "events" / name).mkdir()
        write(world.tmp / "events" / name / "events.jsonl", json.dumps({"t": time.time(), "engine": name, "kind": kind, "detail": detail, "qid": "ABC123"}))
    world.log.append("login.fail", "admin")
    assert drain(exp, lambda: len(server.messages) == 4)
    assert sorted(re.search(r'"type": "([^"]+)"', m).group(1) for m in server.messages) == ["audit.login.fail", "engine.yara.match", "mail.quarantined", "system.problem"]
    assert len({re.search(r'"event_id": "(\w+)"', m).group(1) for m in server.messages}) == 4
    server.stop()


# ------------------------------------------------------------------ section

def test_section_validation(pki):
    cert, key, ca = ((pki / n).read_text() for n in ("client.crt", "client.key", "ca.crt"))
    ok = config.get("siem").validate({"enabled": True, "host": "SIEM.exemple.fr", "ca_pem": ca, "client_cert": cert, "client_key": key})
    assert ok["host"] == "siem.exemple.fr" and config.get("siem").validate(ok) == ok
    plan = config.get("siem").render(ok, SimpleNamespace(hostname="gw.exemple.fr"))
    assert plan.files["/etc/spambuntu/siem/client.key"].mode == 0o600 and "PRIVATE" not in plan.files["/etc/spambuntu/siem/config.json"].text
    for bad in ({"enabled": True}, {"host": "a b"}, {"port": 0}, {"transport": "ftp"}, {"streams": ["x"]}, {"enabled": True, "host": "h", "streams": []},
                {"ca_pem": "pas un certificat"}, {"ca_pem": ca + "x"}, {"client_key": "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"}, {"client_key": cert}):
        with pytest.raises(config.ConfigError):
            config.get("siem").validate(bad)
    for broken in ({"client_key": ""}, {"client_cert": ca}):
        with pytest.raises(config.ConfigError):
            config.get("siem").render({**ok, **broken}, SimpleNamespace(hostname="gw"))
