"""Service spambuntu-linkd, sections « links » et « banners », page de clic du portail, pages de la console."""
import base64
import http.client
import json
import re
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "appliance" / "links"))
import portal_app  # noqa: E402
import spambuntu_config as config  # noqa: E402
import spambuntu_linkd as linkd  # noqa: E402
import spambuntu_linkfetch as lf  # noqa: E402
import spambuntu_links as lk  # noqa: E402
import spambuntu_linkstore as ls  # noqa: E402
import spambuntu_mail as mail  # noqa: E402
import spambuntu_qr as qr  # noqa: E402
import spambuntu_tokens as tokens  # noqa: E402
from test_mail import GOOD  # noqa: E402
from test_webui import auth, web  # noqa: E402,F401

SECRET = "ab" * 32
KEY = bytes.fromhex(SECRET)
PORTAL = "https://portail.exemple.fr"
META = {"qid": "4ABCDEF123", "mid": "m1", "from": "alice@expediteur.test", "rcpts": ["marie@exemple.fr"], "symbols": [], "action": "no action"}


@pytest.fixture
def service(tmp_path):
    conf = {"mode": "enforce", "policy": {"malicious": "quarantine", "suspicious": "tag"}, "own_domains": ["exemple.fr"], "portal_url": PORTAL, "rewrite": {"enabled": True, "which": "all"},
            "explore": {"enabled": True, "which": "all", "max_links": 3, "timeout": 2}, "click": {"explore": True, "timeout": 2, "suspicious": "warn", "malicious": "block", "log": "full"}}
    path, key, events, clock = tmp_path / "links.json", tmp_path / "links.key", [], [1_800_000_000.0]
    key.write_text(SECRET)
    s = linkd.Service(ls.Store(tmp_path / "l.db", now=lambda: clock[0]), path, key, emit=lambda engine, kind, **kw: events.append({"kind": kind, **kw}),
                      scan_file=lambda data, name: ("malicious", "Test.Virus") if b"VIRUS" in data else ("", ""), ask_ai=lambda *a: False)
    s.conf_set = lambda **kw: path.write_text(json.dumps({**conf, **kw}))
    s.conf_set()
    s.events, s.clock, s.pages = events, clock, {}
    return s


@pytest.fixture
def visits(service, monkeypatch):
    """Exploration simulée : {adresse: fonction(visit)}."""
    seen = []

    def explore(url, client, excluded=frozenset(), max_file=0):
        seen.append(url.text())
        visit = lf.Visit(chain=[url.text()])
        service.pages.get(url.text(), lambda v: None)(visit)
        return visit
    monkeypatch.setattr(lf, "explore", explore)
    return seen


def message(text, ctype="text/plain"):
    return f"Subject: s\r\nContent-Type: {ctype}; charset=utf-8\r\n\r\n{text}\r\n".encode()


# ------------------------------------------------------------------ analyse

def test_explored_page_decides_and_is_remembered(service, visits):
    service.pages["https://mal.test/"] = lambda v: (v.add("page_password"), v.add("page_brand", "PayPal"))
    out = service.analyze(message("https://mal.test/ https://sain.test/"), META)
    names = {s["name"] for s in out["symbols"]}
    assert out["verdict"] == "malicious" and {"SPAMBUNTU_URL_MALICIOUS", "SPAMBUNTU_POLICY_QUARANTINE_URL", "SPAMBUNTU_URL_PAGE"} <= names
    assert service.events[0]["verdict"] == "malicious" and "hxxps" in service.events[0]["url"]
    before = len(visits)
    assert service.analyze(message("https://mal.test/"), META)["verdict"] == "malicious" and len(visits) == before


def test_downloaded_file_is_scanned(service, visits):
    service.pages["https://f.test/"] = lambda v: (setattr(v, "file", b"MZ VIRUS"), setattr(v, "filename", "a.exe"), v.add("page_download"))
    out = service.analyze(message("https://f.test/"), META)
    assert "SPAMBUNTU_URL_MALWARE" in {s["name"] for s in out["symbols"]} and "Test.Virus" in out["reasons"][0]


def test_number_of_visited_links_is_bounded_and_trusted_sites_are_skipped(service, visits):
    service.conf_set(trusted=["ami.test"])
    service.analyze(message(" ".join(f"https://s{i}.test/" for i in range(20)) + " https://ami.test/"), META)
    assert len(visits) == 3 and not any("ami" in v for v in visits)


def test_disabled_analysis_does_nothing(service):
    service.conf_set(mode="off")
    assert service.analyze(message("http://1.2.3.4/"), META) == {"ok": True, "mode": "off", "verdict": "none", "symbols": []}


@pytest.mark.skipif(not all(qr.available().values()), reason="zbar-tools et poppler-utils absents")
def test_qr_codes_are_read(service, visits):
    png = "iVBORw0KGgoAAAANSUhEUgAAAJQAAACUAQAAAABdRz15AAABFUlEQVR42u2WsW3FQAxDn4L01AbefyxvQE3AFP5JkSBFoCtzxVlQQTxI4skVvp954+f5z/2aq6qu7uYJ13pKyG0zKDnAXM1Q1BPu9N6fTysV+lxNp6j2Gb0YbHE/4UqvQoE+KUHe+iOJuZl5hSs+EkUghIEo3tZviMjNFSjWfEZyjJXoAN9lTLVxj2fPJ6xgYyfOjo9EIQSs5/LSb4NLrVvwWG7JF8Uhepqz78cw3SocGA7MM3IUS0IH+GyuYRrIfR2oXxzJQWTNRwIokCP+fYcADUXLzf69L9CEgavnwPwpkSWBcsIflOiUcBfb+XvlAjeXY/WRfTlKpUBzaL8VmnQP+37wud9E2L5/r/n7Uv//T/xb7gPHzb/FSpleeQAAAABJRU5ErkJggg=="
    raw = f"Content-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\r\n{png}\r\n".encode()
    assert "SPAMBUNTU_URL_QRCODE" in {s["name"] for s in service.analyze(raw, META)["symbols"]} and "http://hameconnage.test/login?src=qr" in visits


def test_only_known_image_formats_reach_the_reader():
    assert qr.image_kind(b"%!PS-Adobe") == "" and qr.image_kind(b"push graphic-context") == "" and qr.image_kind(b"\x89PNG\r\n\x1a\n" + b"\0" * 8 + (20).to_bytes(4, "big") * 2) == ""
    assert qr.image_kind(b"\x89PNG\r\n\x1a\n" + b"\0" * 8 + (60000).to_bytes(4, "big") * 2) == "" and qr.image_kind(b"\x89PNG\r\n\x1a\n" + b"\0" * 8 + (300).to_bytes(4, "big") * 2) == "png"


# ------------------------------------------------------------------ clic

def click(service, url="https://site.test/a", **kw):
    return service.click({"url": url, "qid": "4ABCDEF123", "rcpt": "marie@exemple.fr", "stage": "open", "ip": "198.51.100.9", **kw})


def test_click_uses_what_is_known_today(service, visits):
    assert click(service)["action"] == "open"
    service.store.sync_feeds(["https://l.test/x"])
    service.store.replace_feed("https://l.test/x", ["site.test/a"])
    out = click(service)
    assert out["action"] == "block" and out["verdict"] == "malicious" and "liste de menaces" in out["reasons"][0]
    total, rows = service.store.clicks()
    assert total == 2 and rows[0]["rcpt"] == "marie@exemple.fr" and rows[0]["ip"] == "" and [e["kind"] for e in service.events] == ["click", "click"]


def test_click_on_a_page_that_changed_after_delivery(service, visits):
    service.analyze(message("https://site.test/a"), META)
    assert click(service)["action"] == "open"
    service.pages["https://site.test/a"] = lambda v: (v.add("page_password"), v.add("page_brand", "Microsoft"))
    service.clock[0] += 3600
    assert click(service)["action"] == "block"
    # Tous les messages profitent du verdict, même pour une adresse personnalisée par victime.
    assert service.store.is_bad(lk.parse_url("https://site.test/a"))


def test_suspicious_click_warns_then_continues(service, visits):
    url = "https://banque.fr@mal.test/"
    assert click(service, url)["action"] == "warn" and click(service, url, stage="continue")["action"] == "continue"
    service.conf_set(click={"suspicious": "block", "log": "off"})
    assert click(service, url, stage="continue")["action"] == "block" and service.store.clicks()[0] == 2


def test_click_privacy(service, visits):
    service.conf_set(click={"log": "anonymous", "log_ip": True})
    click(service, "https://site.test/dossier?patient=dupont")
    row = service.store.clicks()[1][0]
    assert row["rcpt"] == "" and row["ip"] == "" and row["url"] == "https://site.test/" and "dupont" not in json.dumps(service.events)


def test_click_of_a_message_sent_to_several_people(service, visits):
    service.store.record_message("4ABCDEF123", "m1", "a@b.test", ["marie@exemple.fr", "paul@exemple.fr"])
    click(service, rcpt="")
    assert service.store.clicks()[1][0]["others"] == 1
    assert service.report({"qid": "4ABCDEF123", "address": "PAUL@exemple.fr"})["match"] and not service.report({"qid": "4ABCDEF123", "address": "x@exemple.fr"})["match"]


def test_long_url_and_unknown_url(service, visits):
    ident = service.store.keep_long("https://long.test/" + "a" * 9000)
    assert click(service, "@" + ident)["action"] == "open" and not click(service, "@inconnu")["ok"] and not click(service, "javascript:1")["ok"]


# ------------------------------------------------------------------ listes de menaces

def test_feeds_are_downloaded_and_failures_keep_the_previous_content(service):
    replies = {}

    class FakeClient:
        def __init__(self, **kw):
            self.kw = kw

        def get(self, url, limit, headers=None):
            reply = replies[url.text()]
            if isinstance(reply, Exception):
                raise reply
            return reply
    service.client = FakeClient
    service.conf_set(feeds={"urls": ["https://l.test/a.txt"], "hours": 6})
    replies["https://l.test/a.txt"] = lf.Reply(200, {"etag": '"1"'}, b"mal.test\n")
    service.refresh()
    assert service.store.feeds()[0]["count"] == 1 and service.lookup(lk.parse_url("https://mal.test/x"))
    for broken in (lf.FetchError("site injoignable"), lf.Reply(500, {}, b""), lf.Reply(200, {}, b"<html>page de connexion</html>"), lf.Reply(200, {}, b"x", truncated=True), lf.Reply(200, {}, b"autre.test", tls_invalid=True)):
        replies["https://l.test/a.txt"] = broken
        service.refresh()
        assert service.store.feeds()[0]["error"] and service.lookup(lk.parse_url("https://mal.test/x")), broken
    replies["https://l.test/a.txt"] = lf.Reply(304, {}, b"")
    service.refresh()
    assert service.store.feeds()[0]["error"] == ""


# ------------------------------------------------------------------ protocole local

@pytest.fixture
def http_service(service):
    server = linkd.make_server(service, ("127.0.0.1", 0))
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def post(path, body, meta=None):
        conn = http.client.HTTPConnection(*server.server_address, timeout=10)
        conn.request("POST", path, body, {"X-Meta": base64.b64encode(json.dumps(meta).encode()).decode()} if meta is not None else {})
        reply = conn.getresponse()
        data = reply.read()
        size = int(reply.headers.get("X-Json-Length", 0))
        return reply.status, json.loads(data[:size]), data[size + 1:]
    yield post
    server.shutdown()
    server.server_close()


def test_rewrite_protocol(http_service):
    status, answer, raw = http_service("/rewrite", message("https://a.test/"), META)
    assert status == 200 and answer["changed"] and answer["links"] == 1 and raw.startswith(b"Subject: s\r\n") and {h["name"] for h in answer["headers"]} >= {"X-Spambuntu-Rewrite"}
    status, answer, raw = http_service("/rewrite", message("bonjour"), META)
    assert not answer["changed"] and raw == b""


def test_hostile_requests_get_a_neutral_answer(http_service):
    assert http_service("/click", b"pas du json")[0] == 500 and http_service("/click", b"[]")[1]["ok"] is False and http_service("/inconnu", b"")[0] == 404
    assert http_service("/analyze", b"\xff" * 1000, {"rcpts": "x", "symbols": [1, None], "qid": {"a": 1}})[0] == 200
    assert linkd.read_meta("%%%")["rcpts"] == [] and linkd.read_meta(base64.b64encode(b"[1]").decode())["qid"] == ""


# ------------------------------------------------------------------ sections

def ctx(sections=None):
    base = mail.validate(GOOD)
    return config.Context(mail=base, sections=sections or {}, postconf={})


@pytest.mark.parametrize("bad, text", [
    ({"mode": "x"}, "Mode"), ({"trusted": ["a.fr"], "blocked": ["a.fr"]}, "à la fois"), ({"feeds": {"urls": ["file:///etc/passwd"]}}, "http"), ({"feeds": {"urls": ["https://a.fr/x\ny"]}}, "ligne"), ({"portal_url": "http://a.fr"}, "https"),
    ({"portal_url": "https://a.fr/x"}, "chemin"), ({"proxy": "socks://a:1"}, "http://"), ({"proxy_auth": "sans-deux-points"}, "utilisateur"), ({"explore": {"max_links": 999}}, "entre"), ({"rewrite": {"autre": 1}}, "inconnu"),
    ({"deny_networks": ["0.0.0.0/0"]}, "refusé"), ({"rewrite": {"enabled": True, "apply_to": "selection"}}, "au moins"),
])
def test_links_section_refuses(bad, text):
    with pytest.raises(config.ConfigError, match=text):
        config.get("links").validate(bad)


def test_links_section_renders_for_each_reader(tmp_path, monkeypatch):
    section = config.get("links")
    master = tmp_path / "portal.key"
    master.write_text("cd" * 32)
    monkeypatch.setattr(section, "MASTER_KEY", master)
    cfg = section.validate({"rewrite": {"enabled": True}, "proxy": "http://proxy.fr:3128", "proxy_auth": "u:secret"})
    with pytest.raises(config.ConfigError, match="portail"):
        section.render(cfg, ctx())
    files = section.render(cfg, ctx({"portal": {"public_url": PORTAL}, "banners": config.get("banners").validate({"enabled": True})})).files
    service, engine = json.loads(files[section.LINKD_CONF].text), json.loads(files[section.RSPAMD_CONF].text)
    assert service["portal_url"] == PORTAL and service["own_domains"] == ["exemple.fr", *service["own_domains"][1:]] and engine["rewrite"] and engine["banners"]
    assert "secret" not in "".join(f.text for p, f in files.items() if p != section.LINKD_CONF) and files[section.LINKD_CONF].mode == 0o640
    key = files[section.LINKD_KEY].text
    assert key == files[section.PORTAL_KEY].text and "cd" * 32 not in key and len(bytes.fromhex(key)) == 32


def test_defaults_do_not_touch_the_mail():
    links, banners = config.get("links").validate({}), config.get("banners").validate({})
    assert links["mode"] == "monitor" and not links["rewrite"]["enabled"] and not links["explore"]["enabled"] and not banners["enabled"] and not banners["prefix_enabled"]


@pytest.mark.parametrize("bad, text", [
    ({"banners": [{"id": "A"}]}, "Identifiant"), ({"banners": [{"id": "ab", "trigger": "x"}]}, "inconnue"), ({"prefix_enabled": True, "prefix": ""}, "Préfixe"), ({"prefix": "a\nb"}, "ligne"),
    ({"banners": [{"id": "ab", "trigger": "senders", "values": [], "fill": "#ffffff", "border": "#000000", "ink": "#000000", "title_fr": "x"}]}, "au moins une valeur"),
    ({"banners": [{"id": "ab", "trigger": "external", "fill": "red;}", "border": "#000000", "ink": "#000000", "title_fr": "x"}]}, "couleur"), ({"disclaimers": [{"domain": "*", "text": "a\0b"}]}, "Mention"),
    ({"disclaimers": [{"domain": "a.fr", "text": "x"}, {"domain": "a.fr", "text": "y"}]}, "une mention"),
])
def test_banners_section_refuses(bad, text):
    with pytest.raises(config.ConfigError, match=text):
        config.get("banners").validate(bad)


# ------------------------------------------------------------------ portail

@pytest.fixture
def portal(tmp_path):
    (tmp_path / "links.key").write_text(SECRET)
    (tmp_path / "links.json").write_text(json.dumps({"fallback": "warn", "allow_continue": True, "timeout": 2}))
    app = portal_app.create_app(str(tmp_path))
    app.config["TESTING"] = True
    asked, tools, answer = [], [], {}
    app.config["LINKD"] = lambda path, data, timeout: asked.append((path, data)) or dict(answer)
    app.config["TOOL_RUNNER"] = lambda program, args, timeout=60: tools.append((program, args)) or {"ok": True}
    return SimpleNamespace(app=app, client=app.test_client(), asked=asked, tools=tools, answer=answer, dir=tmp_path,
                           link=lambda url, site=None, qid="4ABCDEF123", rcpt="marie@exemple.fr": f"/l/{site or lk.parse_url(url).host}/" + tokens.sign(KEY, "lien", [url, qid, rcpt], None))


URL = "https://site.test/page?a=1"


def test_clean_click_redirects_to_the_signed_address(portal):
    portal.answer.update(ok=True, url=URL, action="open", reasons=[])
    r = portal.client.get(portal.link(URL))
    assert r.status_code == 302 and r.headers["Location"] == URL and r.headers["Cache-Control"] == "no-store" and r.headers["Referrer-Policy"] == "no-referrer"
    assert portal.asked[0][1]["rcpt"] == "marie@exemple.fr" and portal.client.head(portal.link(URL)).status_code == 204 and len(portal.asked) == 1


def test_suspicious_click_shows_the_real_address_and_needs_a_confirmation(portal):
    portal.answer.update(ok=True, url=URL, action="warn", reasons=["Motif <b>"])
    r = portal.client.get(portal.link(URL))
    html = r.get_data(as_text=True)
    assert r.status_code == 200 and "Location" not in r.headers and "<strong>site.test</strong>" in html and "Motif &lt;b&gt;" in html and "Continuer" in html
    assert portal.client.post(portal.link(URL)).status_code == 403                           # sans jeton de formulaire
    portal.answer["action"] = "continue"
    r = portal.client.post(portal.link(URL), data={"csrf_token": re.search(r'csrf_token" value="(\w+)', html).group(1)})
    assert r.status_code == 200 and r.headers["Refresh"] == f"0; url={URL}" and portal.asked[-1][1]["stage"] == "continue"


def test_dangerous_click_is_blocked(portal):
    portal.answer.update(ok=True, url=URL, action="block", reasons=["Site bloqué"])
    r = portal.client.get(portal.link(URL), headers={"Accept-Language": "en"})
    assert r.status_code == 403 and "Location" not in r.headers and "This link is blocked" in r.get_data(as_text=True) and "<form" not in r.get_data(as_text=True)


def test_only_signed_links_redirect(portal):
    portal.answer.update(ok=True, url=URL, action="open")
    good = portal.link(URL)
    other = "/l/site.test/" + tokens.sign(b"x" * 32, "lien", [URL, "", ""], None)
    wrong_scope = "/l/site.test/" + tokens.sign(KEY, "signalement", [URL, "", ""], None)
    for bad in (good[:-2], other, wrong_scope, portal.link(URL, site="www.banque.fr"), "/l/site.test/x", good.replace(".", "..")):
        r = portal.client.get(bad)
        assert r.status_code in (400, 404) and "Location" not in r.headers, bad
    assert "mal.test" not in __import__("urllib.parse").parse.urlsplit(portal.client.get("/l/https:%2F%2Fmal.test").headers.get("Location", "")).netloc
    assert portal.asked == []
    portal.answer["url"] = "javascript:alert(1)"
    assert portal.client.get(good).status_code == 400


@pytest.mark.parametrize("fallback, status, location", [("open", 302, URL), ("warn", 200, None), ("block", 503, None)])
def test_click_without_the_analysis_service(portal, fallback, status, location):
    (portal.dir / "links.json").write_text(json.dumps({"fallback": fallback}))
    r = portal.client.get(portal.link(URL))
    assert r.status_code == status and r.headers.get("Location") == location


def test_clicks_are_rate_limited(portal):
    portal.answer.update(ok=True, url=URL, action="open")
    codes = [portal.client.get(portal.link(URL)).status_code for _ in range(245)]
    assert codes[0] == 302 and codes[-1] == 429


def test_report_button(portal):
    one = "/signaler/" + tokens.sign(KEY, "signalement", ["4ABCDEF123", "marie@exemple.fr"], 3600)
    many = "/signaler/" + tokens.sign(KEY, "signalement", ["4ABCDEF123", ""], 3600)
    page = portal.client.get(one).get_data(as_text=True)
    token = re.search(r'csrf_token" value="(\w+)', page).group(1)
    assert portal.tools == [] and "address" not in page.split("<form")[1]
    assert "signalé" in portal.client.post(one, data={"csrf_token": token}).get_data(as_text=True)
    assert portal.tools == [("spambuntu-reports", ["submit", "--recipient", "marie@exemple.fr", "--qid", "4ABCDEF123", "--source", "portail"])]
    assert portal.client.post(many, data={"csrf_token": token, "address": "--qid@x"}).status_code == 422 and len(portal.tools) == 1
    portal.answer.update(ok=True, match=True)
    portal.client.post(many, data={"csrf_token": token, "address": "Paul@exemple.fr"})
    assert portal.tools[1][1][2] == "paul@exemple.fr"


# ------------------------------------------------------------------ console

@pytest.fixture
def console(auth, tmp_path):  # noqa: F811
    app, calls = auth.app, []
    (tmp_path / "conf.d").mkdir()
    (tmp_path / "console").mkdir(exist_ok=True)
    app.config.update(CONF_DIR=str(tmp_path / "conf.d"), CONSOLE_DIR=str(tmp_path / "console"))
    clicks = [{"at": 1_800_000_000, "qid": "4ABCDEF123", "sender": "a@b.test", "rcpt": "=cmd|x@exemple.fr", "others": 0, "url": "https://mal.test/<x>", "host": "mal.test", "verdict": "malicious", "action": "block", "reasons": ["Motif"], "ip": ""}]
    answers = {"status": {"ok": True, "tools": {"qr": True, "pdf": True}, "feeds": [], "test_networks": []}, "portal": {"ok": True, "state": "ready", "message": "ok"}, "refresh": {"ok": True},
               "clicks": {"ok": True, "total": 1, "counts": {"malicious": 1}, "clicks": clicks},
               "check": {"ok": True, "url": "https://mal.test/", "host": "mal.test", "domain": "mal.test", "trusted": False, "verdict": "malicious", "score": 100, "signals": [{"points": 100, "text": "Motif"}], "seen": 0,
                         "familiar": False, "side_effect": False, "visit": {}}}

    def tool(program, args, timeout=60):
        calls.append([program, *args])
        return answers.get(args[0], {"ok": False, "error": "x"})
    app.config["TOOL_RUNNER"] = tool
    auth.calls, auth.answers, auth.request = calls, answers, lambda name: json.loads((tmp_path / "console" / f"{name}-request.json").read_text())
    auth.form = lambda path, **data: auth.client.post(path, data={"csrf_token": auth.token, **data})
    return auth


SETTINGS = {"mode": "enforce", "policy_malicious": "quarantine", "policy_suspicious": "none", "scan_qr": "on", "explore_which": "unknown", "explore_max_links": "5", "explore_timeout": "8", "explore_max_file_mb": "10",
            "rewrite_which": "all", "rewrite_apply_to": "all", "click_timeout": "6", "click_suspicious": "warn", "click_malicious": "block", "click_fallback": "warn", "click_log": "full", "click_keep_days": "90", "strip_failure": "defer"}


def test_every_page_opens_and_requires_a_login(console):
    paths = ["/liens", "/liens/listes", "/liens/clics", "/liens/test", "/bannieres", "/bannieres/usurpation", "/bannieres/nouvelle", "/bannieres/objet", "/bannieres/mentions", "/bannieres/apercu?id=externe"]
    for path in paths:
        assert console.client.get(path).status_code == 200, path
    fresh = console.app.test_client()
    assert all(fresh.get(p).status_code == 302 for p in [*paths, "/liens/clics.csv"])


def test_settings_are_submitted_and_lists_kept(console):
    assert console.form("/liens/listes", trusted="ami.fr, b.fr # note", blocked="mal.fr", feeds_urls="https://l.test/a,b.txt\n", feeds_hours="12").status_code == 302
    assert console.request("links")["feeds"]["urls"] == ["https://l.test/a,b.txt"]
    assert console.form("/liens", **SETTINGS, rewrite_enabled="on", portal_url=PORTAL, proxy_auth="u:p").status_code == 302
    sent = console.request("links")
    assert sent["trusted"] == ["ami.fr", "b.fr"] and sent["rewrite"]["enabled"] and sent["proxy_auth"] == "u:p" and console.started[-1] == "spambuntu-config-apply.service"


def test_rewriting_needs_a_portal_and_input_is_not_lost(console):
    r = console.form("/liens", **SETTINGS, rewrite_enabled="on", rewrite_exclude="visio.test")
    assert r.status_code == 422 and "adresse du portail" in r.get_data(as_text=True) and "visio.test" in r.get_data(as_text=True)


def test_clicks_export_neutralises_formulas_and_block_button_works(console):
    text = console.client.get("/liens/clics.csv?q=mal&verdict=malicious").get_data(as_text=True)
    assert "'=cmd|x@exemple.fr" in text and ["--q=mal", "--verdict", "malicious"] == console.calls[-1][-3:]
    assert "&lt;x&gt;" in console.client.get("/liens/clics").get_data(as_text=True)
    console.form("/liens/site", site="mal.test", back="clics")
    assert console.request("links")["blocked"] == ["mal.test"]
    console.form("/liens/site", site="mal.test", list="trusted")
    assert console.request("links")["blocked"] == [] and console.request("links")["trusted"] == ["mal.test"]


def test_link_check_passes_one_argument(console):
    html = console.form("/liens/test", url="--explore; rm -rf /", explore="on").get_data(as_text=True)
    assert "Dangereux" in html and console.calls[-1] == ["spambuntu-links", "check", "--url=http://--explore; rm -rf /", "--explore"]


def test_banner_life_cycle(console):
    form = {"trigger": "senders", "values": "client.fr", "enabled": "on", "fill": "#ffffff", "border": "#000000", "ink": "#111111", "title_fr": "Client à vérifier", "text_fr": "Texte", "title_en": "", "text_en": ""}
    assert console.form("/bannieres/nouvelle", **{**form, "values": ""}).status_code == 422
    console.form("/bannieres/nouvelle", **form)
    ids = lambda: [b["id"] for b in console.request("banners")["banners"]]  # noqa: E731
    assert ids()[0] == "client_a_verifier" and len(ids()) == 9
    console.form("/bannieres/client_a_verifier/descendre")
    assert ids()[1] == "client_a_verifier"
    console.form("/bannieres/client_a_verifier/activer")
    assert console.request("banners")["banners"][1]["enabled"] is False
    console.form("/bannieres/client_a_verifier/supprimer")
    assert len(ids()) == 8


def test_preview_has_its_own_policy_and_escapes(console):
    r = console.form("/bannieres/apercu", title_fr="<script>x</script>", text_fr="t", fill="#ffffff", border="#000000", ink="#000000", format="html", langue="fr")
    assert "script" not in r.headers["Content-Security-Policy"] and "'unsafe-inline'" in r.headers["Content-Security-Policy"] and r.headers["X-Frame-Options"] == "SAMEORIGIN" and "<script>" not in r.get_data(as_text=True)
    page = console.client.get("/bannieres")
    assert "unsafe-inline" not in page.headers["Content-Security-Policy"] and page.headers["X-Frame-Options"] == "DENY"
    assert "Expéditeur externe".upper() in console.client.get("/bannieres/apercu?id=externe&format=texte").get_data(as_text=True)


def test_disclaimers_by_domain(console):
    console.form("/bannieres/mentions", domain_0="*", text_0="Société\r\nligne 2", enabled_0="on")
    assert console.request("banners")["disclaimers"] == [{"domain": "*", "text": "Société\nligne 2", "enabled": True}]
