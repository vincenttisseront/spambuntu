"""Exploration des liens : aucune adresse interne joignable, bornes de taille et de durée, analyse des pages."""
import http.server
import ipaddress
import socket
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "appliance" / "links"))
import spambuntu_linkfetch as lf  # noqa: E402
import spambuntu_links as lk  # noqa: E402

PHISH = b"<html><head><title>PayPal - Connexion</title></head><body><form><input type=password></form></body></html>"


@pytest.mark.parametrize("address", ["127.0.0.1", "0.0.0.0", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "100.100.100.200", "168.63.129.16", "192.0.2.1", "198.18.0.1", "224.0.0.1",
                                     "255.255.255.255", "::1", "::", "::ffff:8.8.8.8", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::", "2001::1", "fe80::1", "fc00::1", "fd00:ec2::254", "ff02::1", "2001:db8::1", "pas-une-ip"])
def test_internal_and_reserved_addresses_are_refused(address):
    assert lf.check_address(address, allow_test=[], own=set())


def test_public_addresses_are_allowed_unless_they_are_ours_or_excluded():
    assert not lf.check_address("8.8.8.8", allow_test=[], own=set()) and not lf.check_address("2606:4700::1111", allow_test=[], own=set())
    assert "passerelle" in lf.check_address("8.8.8.8", allow_test=[], own={"8.8.8.8"})
    assert "exclu" in lf.check_address("8.8.8.8", [ipaddress.ip_network("8.8.0.0/16")], allow_test=[ipaddress.ip_network("8.8.8.0/24")], own=set())
    assert not lf.check_address("10.1.2.3", private_ok=True, allow_test=[], own=set()) and lf.check_address("127.0.0.1", private_ok=True, allow_test=[], own=set())


def test_the_test_exemption_only_comes_from_the_environment():
    assert lf.test_networks({}) == [] and lf.test_networks({"SPAMBUNTU_LINKD_TEST_NETS": "x, 203.0.113.0/24"}) == [ipaddress.ip_network("203.0.113.0/24")]
    assert "TEST_NETS" not in (Path(lf.__file__).parents[1] / "config/sections/links.py").read_text(encoding="utf-8")
    assert "TEST_NETS" not in (Path(lf.__file__).parents[1] / "systemd/spambuntu-linkd.service").read_text(encoding="utf-8")


@pytest.fixture
def site(monkeypatch):
    """Serveur local, joignable grâce à la dérogation de test. `site.routes[chemin] = fonction(handler)`."""
    routes, seen = {}, []

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            seen.append((self.path, dict(self.headers)))
            routes[self.path.split("?")[0]](self)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("SPAMBUNTU_LINKD_TEST_NETS", "127.0.0.0/8")
    monkeypatch.setattr(lf, "resolve", lambda host, port, timeout: {"interne.test": ["10.0.0.1"], "double.test": ["127.0.0.1", "10.0.0.1"]}.get(host, ["127.0.0.1"]))
    port = server.server_address[1]
    yield type("Site", (), {"routes": routes, "seen": seen, "port": port, "url": staticmethod(lambda path, host="site.test": lk.parse_url(f"http://{host}:{port}{path}")),
                            "client": staticmethod(lambda **kw: lf.Client(**{"ports": (port,), "budget": 5, **kw}))})
    server.shutdown()
    server.server_close()


def answer(body=b"", code=200, **headers):
    def reply(h):
        h.send_response(code)
        for k, v in {"Content-Type": "text/html", "Content-Length": str(len(body)), **{k.replace("_", "-"): v for k, v in headers.items()}}.items():
            h.send_header(k, v)
        h.end_headers()
        h.wfile.write(body)
    return reply


def test_redirections_are_followed_and_the_final_page_judged(site):
    site.routes["/a"] = answer(code=302, Location="/b?x=1", Set_Cookie="visite=1; Path=/")
    site.routes["/b"] = answer(f'<html><meta http-equiv="refresh" content="0;url=http://autre.test:{site.port}/c"></html>'.encode())
    site.routes["/c"] = answer(PHISH)
    visit = lf.explore(site.url("/a"), site.client())
    assert [u.rsplit("/", 1)[1] for u in visit.chain] == ["a", "b?x=1", "c"] and visit.title == "PayPal - Connexion"
    assert lk.verdict_of(visit.codes) == "malicious" and ["page_brand", "PayPal"] in visit.codes
    assert site.seen[1][1]["Cookie"] == "visite=1" and "Cookie" not in site.seen[2][1]


@pytest.mark.parametrize("target", ["http://interne.test/", "http://double.test/", "http://10.0.0.1/", "http://[::1]/", "http://169.254.169.254/latest/"])
def test_every_hop_is_checked_again(site, target):
    site.routes["/a"] = answer(code=302, Location=target.replace("test/", f"test:{site.port}/"))
    visit = lf.explore(site.url("/a"), site.client(ports=()))
    assert visit.error and ["private_target"] in visit.codes and len(site.seen) == 1


def test_the_verified_address_is_the_one_used(site, monkeypatch):
    """Un nom qui change d'adresse entre le contrôle et la connexion (DNS rebinding) ne sert à rien : il n'est résolu qu'une fois."""
    answers = [["127.0.0.1"], ["10.0.0.1"]]
    monkeypatch.setattr(lf, "resolve", lambda *a: answers.pop(0))
    connected = []
    real = socket.create_connection
    monkeypatch.setattr(lf.socket, "create_connection", lambda address, timeout: connected.append(address) or real(address, timeout))
    site.routes["/a"] = answer(b"<html>ok</html>")
    site.client().get(site.url("/a"))
    assert connected == [("127.0.0.1", site.port)] and len(answers) == 1


def test_unusual_ports_are_refused(site):
    assert "port" in lf.explore(site.url("/a"), lf.Client()).error and not site.seen


@pytest.mark.parametrize("path", ["/unsubscribe", "/desabonnement/x", "/se-d%C3%A9sinscrire", "/confirm?id=123456789", "/invite/8f3a1b2c4d5e6f", "/login?token=abcdefghijklmnop", "/verify-email/marie@exemple.fr", "/magic-link/x"
                                  "1234567"])
def test_links_that_act_are_never_visited(site, path):
    visit = lf.explore(site.url(path), site.client())
    assert "effet de bord" in visit.skipped and not site.seen


def test_an_action_word_alone_does_not_hide_a_page_from_the_analysis():
    assert not lf.has_side_effect(lk.parse_url("https://mal.test/confirm-account/login.php")) and not lf.has_side_effect(lk.parse_url("https://mal.test/article?id=12"))


def test_slow_servers_and_huge_pages_are_bounded(site):
    def slow(h):
        h.send_response(200)
        h.end_headers()
        for _ in range(100):
            h.wfile.write(b"x")
            h.wfile.flush()
            time.sleep(0.2)
    site.routes["/lent"] = slow
    started = time.time()
    visit = lf.explore(site.url("/lent"), site.client(budget=1))
    assert "délai" in visit.error and time.time() - started < 3
    site.routes["/gros"] = answer(b"A" * 3_000_000)
    assert len(site.client().get(site.url("/gros"), 100_000).body) == 100_000
    import gzip
    site.routes["/bombe"] = answer(gzip.compress(b"\0" * 20_000_000), Content_Encoding="gzip")
    assert len(site.client().get(site.url("/bombe"), 100_000).body) == 100_000


def test_redirection_loops_end(site):
    site.routes["/a"] = answer(code=302, Location="/b")
    site.routes["/b"] = answer(code=302, Location="/a")
    assert "boucle" in lf.explore(site.url("/a"), site.client()).skipped


def test_direct_downloads_are_kept_for_analysis(site):
    site.routes["/f"] = answer(b"MZ" + b"\0" * 100, Content_Type="application/octet-stream", Content_Disposition='attachment; filename="../setup.exe"')
    visit = lf.explore(site.url("/f"), site.client())
    assert visit.file.startswith(b"MZ") and visit.filename == ".._setup.exe" and ["page_download"] in visit.codes


def page_codes(html, url="https://site.test/"):
    visit = lf.Visit()
    lf.analyze_page(visit, html.encode(), lk.parse_url(url))
    return {c[0] for c in visit.codes}


def test_page_signals():
    assert "page_brand" in page_codes("<title>Connexion</title><p>© 2026 Microsoft</p><input type='password'>")
    assert "page_brand" not in page_codes("<title>Mon outil</title><input type=password><button>Continuer avec Google</button><button>Se connecter avec Microsoft</button>")
    assert page_codes("<title>PayPal</title><input type=password>", "https://www.paypal.com/signin") == {"page_password"}
    assert "page_captcha" in page_codes('<div class="cf-turnstile"></div>') and "page_obfuscated" in page_codes("<script>eval(atob('YQ=='))</script>")


def test_outgoing_proxy_receives_the_verified_address(monkeypatch):
    monkeypatch.setattr(lf, "resolve", lambda *a: ["8.8.8.8"])
    server = socket.create_server(("127.0.0.1", 0))
    got = []

    def proxy():
        conn, _ = server.accept()
        got.append(conn.recv(4096))
        conn.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
        got.append(conn.recv(4096))
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        conn.close()
    threading.Thread(target=proxy, daemon=True).start()
    client = lf.Client(proxy=f"http://127.0.0.1:{server.getsockname()[1]}", proxy_auth="u:p")
    assert client.get(lk.parse_url("http://site.test/x")).body == b"ok"
    assert got[0].startswith(b"CONNECT 8.8.8.8:80 ") and b"Proxy-Authorization: Basic dTpw" in got[0] and b"Host: site.test" in got[1] and b"Proxy-Auth" not in got[1]
    server.close()
