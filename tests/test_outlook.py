"""Autoconfiguration (Outlook, Thunderbird), publication, page « Outlook », client DNS et outil PowerShell."""
import hashlib
import io
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from xml.etree import ElementTree

import pytest
from test_webui import web  # noqa: F401
from test_webui_boxes import BASE, admin, node  # noqa: F401  (« admin » : console d'un nœud, session ouverte)

ROOT = Path(__file__).resolve().parents[1]
BOXES = ROOT / "appliance" / "boxes"
sys.path.insert(0, str(BOXES))
import spambuntu_boxes as boxes  # noqa: E402
import spambuntu_boxes_autoconf as autoconf  # noqa: E402
import spambuntu_boxes_clients as clients  # noqa: E402

import clientsdns  # noqa: E402

TOOL = BOXES / "outlook" / "Spambuntu-Outlook.ps1"
CONFIG = {"hostname": "boites.exemple.fr", "domains": frozenset({"exemple.fr"})}
OUTLOOK = "{" + autoconf.OUTLOOK_NS + "}"
ANSWER = "{" + autoconf.ANSWER_NS + "}"


def ask(address="jean@exemple.fr", schema=autoconf.OUTLOOK_NS):
    return (f'<?xml version="1.0" encoding="utf-8"?><Autodiscover xmlns="{autoconf.REQUEST_NS}"><Request><EMailAddress>{address}</EMailAddress>'
            f"<AcceptableResponseSchema>{schema}</AcceptableResponseSchema></Request></Autodiscover>").encode()


def error_code(text):
    return ElementTree.fromstring(text).findtext(f".//{ANSWER}ErrorCode")


# ------------------------------------------------------------------ Autodiscover

def test_autodiscover_gives_imap_and_smtp():
    root = ElementTree.fromstring(autoconf.autodiscover(CONFIG, ask("Jean@Exemple.fr")))
    account = root.find(f"{OUTLOOK}Response/{OUTLOOK}Account")
    assert account.findtext(f"{OUTLOOK}AccountType") == "email" and account.findtext(f"{OUTLOOK}Action") == "settings"
    got = {p.findtext(f"{OUTLOOK}Type"): {c.tag.split("}")[1]: c.text for c in p} for p in account.iter(f"{OUTLOOK}Protocol")}
    assert set(got) == {"IMAP", "SMTP"}
    assert (got["IMAP"]["Port"], got["SMTP"]["Port"]) == ("993", "465")
    for protocol in got.values():
        assert protocol["Server"] == "boites.exemple.fr" and protocol["LoginName"] == "jean@exemple.fr"
        assert protocol["SSL"] == "on" and protocol["SPA"] == "off" and protocol["AuthRequired"] == "on"


def test_autodiscover_never_tells_whether_an_account_exists():
    one, other = (autoconf.autodiscover(CONFIG, ask(f"{name}@exemple.fr")).replace(name, "X") for name in ("jean", "personne-de-ce-nom"))
    assert one == other
    source = (BOXES / "spambuntu_boxes_autoconf.py").read_text(encoding="utf-8")
    assert "boxes.json" not in source and "accounts" not in source


@pytest.mark.parametrize("body, code", [
    (b"", "600"), (b"<a", "600"), (b"\xff\xfe\x00", "600"), (b"<a>" * 9 + b"</a>" * 9, "600"),
    (b'<!DOCTYPE a [<!ENTITY e SYSTEM "file:///etc/passwd">]>' + ask("&e;")[38:], "600"),
    (b'<!DOCTYPE a [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]><a>&b;</a>', "600"),
    (b'<!DOCTYPE Autodiscover SYSTEM "http://pirate.exemple/x.dtd"><a/>', "600"),
    (b'<?xml version="1.0" encoding="inconnu"?><a/>', "600"), (ask() + b" " * autoconf.MAX_BODY, "600"),
    (ask(schema="http://schemas.microsoft.com/exchange/autodiscover/mobilesync/responseschema/2006"), "601"),
    (ask("jean@ailleurs.fr"), "500"), (ask("exemple.fr"), "500"), (ask("jean@exemple.fr&lt;x/&gt;"), "500"),
    (ask("a" * 500 + "@exemple.fr"), "500"), (ask("jean@exemple.fr@exemple.fr"), "500")])
def test_autodiscover_hostile_requests(body, code):
    text = autoconf.autodiscover(CONFIG, body)
    assert error_code(text) == code and "boites.exemple.fr" not in text and "root:" not in text


# ------------------------------------------------------------------ Thunderbird et redirections

def test_thunderbird():
    for target, host in (("/mail/config-v1.1.xml?emailaddress=x@exemple.fr", "boites.exemple.fr"), ("/mail/config-v1.1.xml", "autoconfig.exemple.fr"),
                         ("/.well-known/autoconfig/mail/config-v1.1.xml?emailaddress=x%40exemple.fr", "")):
        code, kind, text, _ = autoconf.respond(CONFIG, "GET", target, host, b"", False)
        assert code == 200 and kind.startswith("text/xml")
        provider = ElementTree.fromstring(text).find("emailProvider")
        assert [d.text for d in provider.findall("domain")] == ["exemple.fr"]
        assert provider.findtext("incomingServer/hostname") == "boites.exemple.fr" and provider.findtext("incomingServer/port") == "993"
        assert [(s.findtext("port"), s.findtext("socketType")) for s in provider.findall("outgoingServer")] == [("465", "SSL"), ("587", "STARTTLS")]
        assert provider.findtext("incomingServer/username") == "%EMAILADDRESS%"


def test_only_known_domains_and_only_when_enabled():
    path = "/mail/config-v1.1.xml"
    assert autoconf.respond(CONFIG, "GET", f"{path}?emailaddress=x@autre.fr", "", b"", False)[0] == 404
    assert autoconf.respond(CONFIG, "GET", path, "boites.exemple.fr", b"", False)[0] == 404
    for target in (path, autoconf.AUTODISCOVER, "/etc/passwd", "/"):
        assert autoconf.respond(None, "GET", target, "autoconfig.exemple.fr", b"", False)[0] == 404


def test_plain_http_only_redirects_to_the_node_name():
    code, _, text, location = autoconf.respond(CONFIG, "GET", "/Autodiscover/Autodiscover.xml", "autodiscover.exemple.fr", b"", True)
    assert (code, text, location) == (302, "", "https://boites.exemple.fr/autodiscover/autodiscover.xml")
    code, _, text, location = autoconf.respond(CONFIG, "GET", "/mail/config-v1.1.xml?emailaddress=jean@exemple.fr", "autoconfig.exemple.fr", b"", True)
    assert code == 302 and text == "" and "jean" not in location        # l'adresse ne repasse pas en clair
    query = location.split("boites.exemple.fr", 1)[1]
    assert autoconf.respond(CONFIG, "GET", query, "boites.exemple.fr", b"", False)[0] == 200
    location = autoconf.respond(CONFIG, "GET", "/mail/config-v1.1.xml", "autoconfig.x.fr\r\nSet-Cookie: a", b"", True)[3]
    assert location == "https://boites.exemple.fr/mail/config-v1.1.xml"


def talk(path, request):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(10)
        s.connect(str(path))
        s.sendall(request)
        s.shutdown(socket.SHUT_WR)
        out = b""
        while chunk := s.recv(65536):
            out += chunk
    return out


def test_service_over_its_socket(tmp_path, monkeypatch):
    conf, sock = tmp_path / "autoconfig.json", tmp_path / "s"
    monkeypatch.setattr(autoconf.Handler, "settings", autoconf.Settings(conf))
    with autoconf.Server(str(sock), autoconf.Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            def post(body, head=b""):
                return talk(sock, b"POST /autodiscover/autodiscover.xml HTTP/1.0\r\nHost: x\r\n" + head + b"Content-Length: %d\r\n\r\n" % len(body) + body)
            assert b" 404 " in post(ask()).splitlines()[0]                          # désactivé
            conf.write_text(json.dumps({"hostname": "boites.exemple.fr", "domains": ["exemple.fr"]}))
            answer = post(ask())
            assert b" 200 " in answer.splitlines()[0] and b"<Server>boites.exemple.fr</Server>" in answer and b"no-store" in answer
            assert b" 413 " in talk(sock, b"POST /autodiscover/autodiscover.xml HTTP/1.0\r\nContent-Length: %d\r\n\r\n" % (autoconf.MAX_BODY + 1)).splitlines()[0]
            assert b" 413 " in talk(sock, b"POST /autodiscover/autodiscover.xml HTTP/1.0\r\nContent-Length: -5\r\n\r\n").splitlines()[0]
            assert b" 404 " in talk(sock, b"GET http://[bad/mail/config-v1.1.xml HTTP/1.0\r\n\r\n").splitlines()[0]
            conf.write_text("cassé, et plus long")
            assert b" 404 " in post(ask()).splitlines()[0]
        finally:
            server.shutdown()


# ------------------------------------------------------------------ publication

@pytest.fixture
def small_connector(monkeypatch):
    data = b"archive officielle"
    monkeypatch.setitem(clients.CONNECTOR, "size", len(data))
    monkeypatch.setitem(clients.CONNECTOR, "sha256", hashlib.sha256(data).hexdigest())
    return data


@pytest.fixture
def place(tmp_path):
    state = tmp_path / "etat"
    (state / "user").mkdir(parents=True)
    conf = tmp_path / "boxes.json"
    conf.write_text(json.dumps(BASE))

    def run(request=None, upload=None):
        if request is not None:
            (state / "user" / clients.REQUEST_NAME).write_text(request if isinstance(request, str) else json.dumps(request))
        if upload is not None:
            (state / "user" / clients.UPLOAD_NAME).write_bytes(upload)
        return clients.apply(tmp_path / "clients.json", conf, state, None)
    run.state, run.www, run.conf, run.saved = state, state / "clients/www/outlook", conf, tmp_path / "clients.json"
    return run


def test_nothing_is_published_by_default(place):
    assert place() == (True, "Configuration appliquée", False)
    assert not place.www.exists() and not (place.state / "clients/autoconfig.json").exists() and not place.saved.exists()


def test_publication_and_removal(place, small_connector):
    ok, message, asked = place({"enabled": True, "outlook": True, "dns_resolver": ""})
    assert (ok, message, asked) == (True, "Configuration appliquée", True)
    assert not (place.state / "user" / clients.REQUEST_NAME).exists()
    public = json.loads((place.state / "clients/autoconfig.json").read_text())
    assert public == {"hostname": "boites.exemple.fr", "domains": ["exemple.fr", "vide.fr"]}
    everything = b"".join(p.read_bytes() for p in (place.state / "clients").rglob("*") if p.is_file())
    assert b"jean" not in everything.lower() and b"ARGON2" not in everything      # aucun compte, aucune empreinte
    html = (place.www / "index.html").read_text()
    assert "@@" not in html and "boites.exemple.fr" in html and hashlib.sha256((place.www / clients.TOOL_NAME).read_bytes()).hexdigest() in html
    assert "<script" not in html and "style=" not in html and clients.CONNECTOR_NAME not in html
    assert place(upload=small_connector)[0] and (place.www / clients.CONNECTOR_NAME).read_bytes() == small_connector
    assert clients.CONNECTOR_NAME in (place.www / "index.html").read_text()
    assert place({"enabled": False, "outlook": False, "dns_resolver": ""})[0]
    assert not place.www.exists() and not (place.state / "clients/autoconfig.json").exists()
    assert (place.state / "clients" / clients.CONNECTOR_NAME).is_file()           # gardé pour une réactivation


def test_a_short_host_name_publishes_nothing(place):
    place.conf.write_text(json.dumps({**BASE, "hostname": "boites"}))
    ok, message, _ = place({"enabled": True, "outlook": True, "dns_resolver": ""})
    assert ok and "nom d'hôte" in message and not place.www.exists() and not (place.state / "clients/autoconfig.json").exists()


@pytest.mark.parametrize("request_", ["{", "[]", {"enabled": "oui"}, {"autre": 1}, {"dns_resolver": "exemple.fr"}, {"dns_resolver": 5},
                                      {"dns_resolver": "0.0.0.0"}, {"outlook": None}])
def test_bad_requests_change_nothing(place, request_):
    ok, _, asked = place(request_)
    assert not ok and asked and not place.saved.exists() and not (place.state / "user" / clients.REQUEST_NAME).exists()


def test_connector_must_be_the_official_file(place, small_connector, tmp_path):
    for data in (b"", b"archive officiellE", small_connector + b"x"):
        ok, message, _ = place(upload=data)
        assert not ok and "empreinte" in message
    target = tmp_path / "ailleurs"
    target.write_bytes(small_connector)
    link = place.state / "user" / clients.UPLOAD_NAME
    link.symlink_to(target)
    assert not place()[0] and not os.path.lexists(link) and target.exists()
    link.symlink_to(target)
    os.unlink(link)
    os.mkfifo(link)
    assert not place()[0] and not os.path.lexists(link)
    assert not (place.state / "clients" / clients.CONNECTOR_NAME).exists()


def test_the_script_is_the_same_everywhere():
    archives = [zipfile.ZipFile(io.BytesIO(clients.tool_archive(host))) for host in ("un.exemple.fr", "deux.exemple.fr")]
    for name in clients.TOOL_FILES:
        one, two = (a.read(f"Spambuntu-Outlook/{name}") for a in archives)
        assert one == two and b"exemple.fr" not in one.replace(b"courrier.exemple.fr", b"").replace(b"prenom.nom@exemple.fr", b"")
        assert b"\n" not in one.replace(b"\r\n", b"")
    assert json.loads(archives[0].read("Spambuntu-Outlook/reglages.json")) == {"serveur": "un.exemple.fr"}
    assert clients.tool_archive("un.exemple.fr") == clients.tool_archive("un.exemple.fr")
    assert archives[0].read("Spambuntu-Outlook/Spambuntu-Outlook.ps1").startswith(b"\xef\xbb\xbf")      # sans BOM, PowerShell 5.1 abîme les accents
    archives[0].read("Spambuntu-Outlook/Installer.cmd").decode("ascii")


def test_script_and_node_agree_on_the_connector():
    text = TOOL.read_text(encoding="utf-8-sig")
    assert f"$ConnecteurSha256 = '{clients.CONNECTOR['sha256']}'" in text and f"$ConnecteurTaille = {clients.CONNECTOR['size']}" in text
    assert f"$ConnecteurAdresse = '{clients.CONNECTOR['url']}'" in text and f"$ConnecteurFichier = '{clients.CONNECTOR_NAME}'" in text
    assert re.search(r"\$MsiSha256 = '[0-9a-f]{64}'", text)
    for danger in ("Invoke-Expression", "iex ", "ServerCertificateValidationCallback", "Invoke-Command", "[scriptblock]::Create", "-EncodedCommand"):
        assert danger not in text


# ------------------------------------------------------------------ outil PowerShell

PWSH = os.environ.get("SPAMBUNTU_PWSH") or shutil.which("pwsh")


@pytest.mark.skipif(not PWSH, reason="PowerShell absent (SPAMBUNTU_PWSH=/chemin/pwsh)")
def test_powershell_tool(tmp_path):
    env = {**os.environ, "HOME": str(tmp_path), "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1", "POWERSHELL_TELEMETRY_OPTOUT": "1"}
    r = subprocess.run([PWSH, "-NoProfile", "-File", str(ROOT / "tests/data/outlook_essais.ps1"), "-Outil", str(TOOL), "-Travail", str(tmp_path)],
                       capture_output=True, text=True, timeout=300, env=env)
    assert r.returncode == 0 and "contrôles réussis" in r.stdout, r.stdout + r.stderr
    assert "passe" not in "".join(p.read_text() for p in tmp_path.rglob("outlook.log"))


class FakeDav(BaseHTTPRequestHandler):
    """SOGo réduit à ce que l'outil demande. Une adresse « detourne » est redirigée ; un agenda partagé refuse les recherches."""
    def do_PROPFIND(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        self.server.seen.append((self.command, self.path, self.headers.get("Authorization")))
        if "/vol/" in self.path or "detourne" in self.path:
            return self.answer(302, b"", "/vol/")
        if "refuse" in self.path:
            return self.answer(401, b"")
        if self.command == "REPORT":
            return self.answer(403, b"")
        kind = "C:calendar" if "/Calendar/" in self.path else "R:addressbook"
        rows = "".join(f"<D:response><D:href>{self.path}{name}/</D:href><D:propstat><D:status>HTTP/1.1 200 OK</D:status><D:prop><D:resourcetype><{kind}/></D:resourcetype>"
                       f"<D:displayname>{name}</D:displayname></D:prop></D:propstat></D:response>" for name in ("personal", "partage"))
        self.answer(207, ('<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:R="urn:ietf:params:xml:ns:carddav">'
                          f"{rows}</D:multistatus>").encode())
    do_REPORT = do_PROPFIND

    def answer(self, code, body, location=""):
        self.send_response(code)
        if location:
            self.send_header("Location", f"https://localhost:{self.server.server_port}{location}")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


@pytest.mark.skipif(not PWSH or not shutil.which("openssl"), reason="PowerShell ou openssl absent")
def test_powershell_password_only_goes_to_the_verified_server(tmp_path):
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost"], check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    with ThreadingHTTPServer(("127.0.0.1", 0), FakeDav) as server:
        server.seen, server.handle_error = [], lambda *_: None
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()

        def run(trusted):
            env = {**{k: v for k, v in os.environ.items() if "proxy" not in k.lower() and not k.startswith("SSL_CERT")}, "HOME": str(tmp_path),
                   "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1", "POWERSHELL_TELEMETRY_OPTOUT": "1", **({"SSL_CERT_FILE": str(cert)} if trusted else {})}
            server.seen.clear()
            r = subprocess.run([PWSH, "-NoProfile", "-File", str(ROOT / "tests/data/outlook_reseau.ps1"), "-Outil", str(TOOL), "-Hote",
                                f"localhost:{server.server_port}"], capture_output=True, text=True, timeout=120, env=env)
            assert r.returncode == 0 and "secret-de-labo" not in r.stdout + r.stderr, r.stdout + r.stderr
            return r.stdout
        try:
            out = run(True)
            assert "jean@exemple.fr : evenements=personal ; taches=personal ; evenements=partage ; contacts=personal ; contacts=partage" in out
            assert "detourne@exemple.fr : " in out and "code 302" in out and not [s for s in server.seen if "/vol/" in s[1]]
            assert "refuse@exemple.fr : UnauthorizedAccessException" in out
            assert all(s[2].startswith("Basic ") for s in server.seen) and server.seen
            assert run(False).count("certificat du serveur n'est pas reconnu") == 3 and not server.seen
        finally:
            server.shutdown()


# ------------------------------------------------------------------ DNS

def test_dns_over_tcp_has_a_total_deadline(monkeypatch):
    """Serveur DNS hostile qui envoie un octet de temps en temps : la console n'attend pas la fin."""
    monkeypatch.setattr(clientsdns, "TIMEOUT", 0.5)
    here, there = socket.socketpair()
    monkeypatch.setattr(clientsdns.socket, "create_connection", lambda *_a, **_k: here)
    stop = threading.Event()

    def drip():
        there.sendall(b"\xff\xff")
        while not stop.wait(0.1):
            try:
                there.sendall(b"x")
            except OSError:
                return
    thread = threading.Thread(target=drip, daemon=True)
    thread.start()
    start = time.monotonic()
    try:
        with pytest.raises(OSError):
            clientsdns.Client("192.0.2.1")._tcp("192.0.2.1", b"q")
        assert time.monotonic() - start < 2
    finally:
        stop.set()
        thread.join()
        there.close()
    here, there = socket.socketpair()
    monkeypatch.setattr(clientsdns.socket, "create_connection", lambda *_a, **_k: here)
    there.sendall(b"\0\3ab")
    threading.Timer(0.1, there.sendall, (b"c",)).start()
    assert clientsdns.Client("192.0.2.1")._tcp("192.0.2.1", b"q") == b"abc"
    there.close()


def reply(name, rtype, answers, ident=7, flags=0x8180, asked=None):
    out = struct.pack(">6H", ident, flags, 1, len(answers), 0, 0) + clientsdns.encode_name(asked or name) + struct.pack(">2H", rtype, 1)
    for kind, data in answers:
        out += b"\xc0\x0c" + struct.pack(">HHIH", kind, 1, 60, len(data)) + data
    return out


def test_dns_answers():
    srv = struct.pack(">3H", 0, 1, 443) + clientsdns.encode_name("boites.exemple.fr")
    assert clientsdns.parse(reply("a.fr", 33, [(5, b"\x01b\x00"), (33, srv)]), 7, "a.fr", 33) == ["0 1 443 boites.exemple.fr"]
    assert clientsdns.parse(reply("a.fr", 1, [(1, bytes([192, 0, 2, 1]))]), 7, "a.fr", 1) == ["192.0.2.1"]
    assert clientsdns.parse(reply("a.fr", 5, [(5, b"\x01b\xc0\x0c")]), 7, "a.fr", 5) == ["b.a.fr"]
    assert clientsdns.parse(reply("a.fr", 1, [], flags=0x8183), 7, "a.fr", 1) == []
    for data in (b"", b"x" * 12, reply("a.fr", 1, [], ident=8), reply("a.fr", 1, [], flags=0x8182), reply("a.fr", 1, [], asked="b.fr"),
                 reply("a.fr", 1, [(1, b"\x01")]), reply("a.fr", 5, [(5, b"\xc0\xff")]), reply("a.fr", 1, [(1, bytes(4))])[:-2],
                 struct.pack(">6H", 7, 0x8180, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack(">2H", 1, 1)):
        with pytest.raises(clientsdns.DnsError):
            clientsdns.parse(data, 7, "a.fr", 1 if data[-4:-2] != b"\x00\x05" else 5)


def fake_dns(zone):
    def lookup(name, rtype):
        value = zone.get((name, rtype), [])
        if isinstance(value, Exception):
            raise value
        return value
    return lookup


def test_dns_check():
    host = "boites.exemple.fr"
    good = {(host, "A"): ["192.0.2.1"], ("_autodiscover._tcp.exemple.fr", "SRV"): [f"5 0 443 {host}"], ("autoconfig.exemple.fr", "CNAME"): [host]}
    result = clientsdns.check("exemple.fr", host, fake_dns(good))
    levels = {r["key"]: r["level"] for r in result["rows"]}
    assert levels["outlook"] == levels["thunderbird"] == "ok" and levels["caldavs"] == "off" and not result["notes"]
    old = {**good, ("autodiscover.exemple.fr", "A"): ["198.51.100.9"], ("_autodiscover._tcp.exemple.fr", "SRV"): ["0 0 443 ancien.exemple.fr"],
           ("autoconfig.exemple.fr", "CNAME"): [], ("autoconfig.exemple.fr", "A"): ["192.0.2.1"]}
    result = clientsdns.check("exemple.fr", host, fake_dns(old))
    levels = {r["key"]: r["level"] for r in result["rows"]}
    assert levels["outlook"] == "error" and levels["thunderbird"] == "ok"
    assert [n[0] for n in result["notes"]] == ["error"] and "198.51.100.9" in result["notes"][0][1]
    result = clientsdns.check("exemple.fr", host, fake_dns({("_autodiscover._tcp.exemple.fr", "SRV"): clientsdns.DnsError("muet")}))
    assert result["rows"][0]["level"] == "off" and "Non vérifié" in result["rows"][0]["text"]
    assert "pas d'adresse IP" in result["notes"][0][1]
    assert {r["level"] for r in clientsdns.check("exemple.fr", host)["rows"]} == {"off"}


# ------------------------------------------------------------------ console

@pytest.fixture
def console(admin, tmp_path):  # noqa: F811
    admin.app.config.update(CLIENTS_CONF=str(tmp_path / "clients.json"), DNS_CLIENT=lambda server: fake_dns({}), TLS_DIR=str(tmp_path))
    admin.clients_conf = tmp_path / "clients.json"
    return admin


def test_page_and_save(console):
    html = console.get("/outlook")
    assert "_autodiscover._tcp.exemple.fr" in html and "0 1 443 boites.exemple.fr" in html and "/outlook/</code>" not in html
    assert "certificat du nœud" in html
    assert console.post("/outlook", enabled="on", outlook="on", dns_resolver="9.9.9.9").status_code == 302
    sent = json.loads((console.state / "user" / clients.REQUEST_NAME).read_text())
    assert sent == {"enabled": True, "outlook": True, "dns_resolver": "9.9.9.9"} and console.started == ["spambuntu-boxes-clients.service"]
    html = console.get("/outlook")
    assert "https://boites.exemple.fr/outlook/" in html and "en cours" in html
    r = console.post("/outlook", dns_resolver="<x>")
    assert r.status_code == 422 and "&lt;x&gt;" in r.get_data(as_text=True)


def test_dns_check_runs_only_on_demand(console):
    asked = []
    console.app.config["DNS_CLIENT"] = lambda server: asked.append(server) or fake_dns({})
    console.get("/outlook?domaine=vide.fr")
    assert not asked
    html = console.get("/outlook?domaine=vide.fr&controle=1")
    assert asked == [""] and "_autodiscover._tcp.vide.fr" in html and "Absent" in html
    assert "_autodiscover._tcp.exemple.fr" in console.get("/outlook?domaine=pirate.fr&controle=1")


def test_connector_upload(console, small_connector):
    page = console.post("/outlook/connecteur", connecteur=(io.BytesIO(b"autre"), "x.zip"))
    assert page.status_code == 422 and "empreinte" in page.get_data(as_text=True) and not console.started
    assert console.post("/outlook/connecteur").status_code == 422
    assert console.post("/outlook/connecteur", connecteur=(io.BytesIO(small_connector), "../../x")).status_code == 302
    stored = console.state / "user" / clients.UPLOAD_NAME
    assert stored.read_bytes() == small_connector and stored.stat().st_mode & 0o077 == 0


def test_unit_failure_keeps_nothing(console, small_connector):
    console.app.config["UNIT_STARTER"] = lambda unit: (False, "refusé")
    assert console.post("/outlook", enabled="on").status_code == 422
    assert console.post("/outlook/connecteur", connecteur=(io.BytesIO(small_connector), "a.zip")).status_code == 422
    assert not [p for p in (console.state / "user").iterdir() if p.name.startswith("clients")]


def test_account_page(console):
    assert "/comptes/jean@exemple.fr/outlook" in console.get("/comptes/jean@exemple.fr/modifier")
    assert "n&#39;est pas publié" in console.get("/comptes/jean@exemple.fr/outlook") or "n'est pas publié" in console.get("/comptes/jean@exemple.fr/outlook")
    console.clients_conf.write_text(json.dumps({"enabled": True, "outlook": True}))
    html = console.get("/comptes/jean@exemple.fr/outlook")
    assert "https://boites.exemple.fr/outlook/" in html and "https://boites.exemple.fr/SOGo/dav/jean@exemple.fr/" in html
    assert "désactivé" in console.get("/comptes/zoe@exemple.fr/outlook")
    assert console.client.get("/comptes/inconnu@exemple.fr/outlook").status_code == 404


# ------------------------------------------------------------------ installation

def test_installed_pieces():
    sudoers = (ROOT / "appliance/sudoers/spambuntu-boxes").read_text(encoding="utf-8")
    manifest = (ROOT / "appliance/manifest.d/50-boites.conf").read_text(encoding="utf-8")
    assert "systemctl start --no-block spambuntu-boxes-clients.service" in sudoers
    for line in ("wrapper spambuntu-boxes-clients boxes/spambuntu_boxes_clients.py", "enable spambuntu-boxes-autoconf.service",
                 "enable spambuntu-boxes-clients.service", "enable spambuntu-boxes-clients.path"):
        assert line in manifest
    unit = (ROOT / "appliance/systemd/spambuntu-boxes-autoconf.service").read_text(encoding="utf-8")
    assert "DynamicUser=yes" in unit and "PrivateNetwork=yes" in unit and "InaccessiblePaths=-/etc/spambuntu" in unit
    nginx = (BOXES / "nginx/spambuntu-boxes.conf").read_text(encoding="utf-8")
    assert nginx.count("proxy_pass http://spambuntu_autoconf;") == nginx.count("client_max_body_size 8k;") == 2
    assert boxes.CONF_PATH != clients.CONF_PATH
