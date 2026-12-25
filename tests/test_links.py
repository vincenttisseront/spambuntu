"""Liens : lecture tolérante du MIME et du HTML, normalisation des adresses, signaux, listes, symboles."""
import base64
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "appliance" / "links"))
import spambuntu_engines as engines  # noqa: E402
import spambuntu_html as htm  # noqa: E402
import spambuntu_links as lk  # noqa: E402
import spambuntu_linkstore as ls  # noqa: E402
import spambuntu_mime as mime  # noqa: E402

CTX = lk.Context(own=("exemple.fr",), brands=("paypal.com", "microsoft.com", "google.com", "orange.fr"), trusted=frozenset({"exemple.fr", "partenaire.fr"}), rcpts=("marie@exemple.fr",))


def codes(raw, shown="", ctx=CTX, where="html", lookup=None):
    return {c[0]: c[1:] for c in lk.assess(lk.Link(lk.parse_url(raw), raw, where, shown), ctx, lookup).codes}


# ------------------------------------------------------------------ adresses

@pytest.mark.parametrize("raw, expected", [
    ("https://exemple.com", "https://exemple.com/"), ("HTTPS://Exemple.COM:443/A", "https://exemple.com/A"), ("https:\\\\mal.com\\x y", "https://mal.com/x%20y"),
    ("ht\ntps://mal.com/", "https://mal.com/"), ("  http:mal.com", "http://mal.com/"), ("//mal.com/a", "https://mal.com/a"), ("www.mal.com", "http://www.mal.com/"),
    ("http://2130706433/", "http://127.0.0.1/"), ("http://0x7f.0.0.1/", "http://127.0.0.1/"), ("http://0177.1/", "http://127.0.0.1/"), ("http://[::1]:8080/", "http://[::1]:8080/"),
    ("https://ｍａｌ.com/", "https://mal.com/"), ("https://m%61l.com/", "https://mal.com/"), ("https://é.fr/é?q=é#é", "https://xn--9ca.fr/%C3%A9?q=%C3%A9#%C3%A9"),
    ("https://mal.com/%41%zz", "https://mal.com/%41%zz"), ("https://a.com?x=1", "https://a.com/?x=1"),
])
def test_urls_are_read_as_a_browser_would(raw, expected):
    assert lk.parse_url(raw).text() == expected


@pytest.mark.parametrize("raw", ["", "mailto:a@b.fr", "javascript:alert(1)", "#ancre", "https://", "https:// /", "http://a b/", "http://localhost/", "http://x.fr:99999/", "ftp://a.fr/", "http://[zz]/", "x" * 40000])
def test_what_is_not_a_web_address_is_refused(raw):
    assert lk.parse_url(raw) is None


def test_relative_links_use_the_base_of_the_document():
    assert lk.parse_url("page?x=1", "https://mal.com/dossier/").text() == "https://mal.com/dossier/page?x=1"
    assert lk.parse_url("page") is None


def test_defanged_urls_are_not_clickable_even_when_nested():
    text = lk.defang("https://a.b.fr/r?u=http://c.fr/&v=http%3A%2F%2Fd.fr")
    assert "http" not in text and "a[.]b[.]fr" in text


# ------------------------------------------------------------------ signaux

@pytest.mark.parametrize("raw, shown, code", [
    ("http://mal.test/", "https://www.paypal.com/", "text_brand"), ("http://mal.test/", "www.banque.fr/compte", "text_mismatch"), ("http://192.0.2.1/", "", "ip"), ("http://3221225985/", "", "ip_hidden"),
    ("https://paypal.com@mal.test/", "", "userinfo"), ("https://xn--pypal-4ve.com/", "", "homoglyph"), ("https://exempIe.fr/", "", "lookalike_own"), ("https://exemple.com/", "", "near_own"),
    ("https://paypaI.com/", "", "lookalike"), ("https://paypal.com.mal.test/", "", "deceptive_host"), ("https://www-paypal-com.mal.test/", "", "deceptive_host"), ("https://paypal-securite.test/", "", "brand_in_domain"),
    ("https://bit.ly/x", "", "shortener"), ("https://forms.gle/x", "", "form_host"), ("https://docs.google.com/forms/d/x", "", "form_host"), ("https://x.web.app/", "", "freehost"),
    ("https://mal.test/facture.pdf.exe", "", "executable"), ("https://mal.test/a.zip", "", "download"), ("https://mal.test:8081/", "", "port"), ("https://mal.test/?e=marie%40exemple.fr", "", "targeted"),
    ("https://mal.test/#" + base64.b64encode(b"xmarie@exemple.fr").decode(), "", "targeted"), ("https://www.google.com/url?q=https://mal.test/x", "", "redirector"),
])
def test_each_anomaly_is_reported(raw, shown, code):
    assert code in codes(raw, shown)


@pytest.mark.parametrize("raw, shown", [
    ("https://www.exemple.fr/a", "www.exemple.fr"), ("https://partenaire.fr/setup.exe", "https://autre.fr"), ("https://www.paypal.com/fr/", "paypal.com"), ("https://google.be/", ""), ("https://actualites.test/article", "Lire la suite"),
    ("https://mal.test/rapport", "rapport.pdf"), ("https://login.microsoftonline.com/", "www.office.com"),
])
def test_ordinary_links_are_clean(raw, shown):
    assert codes(raw, shown) == {}


def test_tracking_link_of_an_authenticated_sender_is_not_a_mismatch():
    import dataclasses
    ctx = dataclasses.replace(CTX, sender_domain="marque.fr", authenticated=True)
    assert codes("https://clic.routeur.test/x", "www.marque.fr", ctx) == {}
    assert "text_mismatch" in codes("https://clic.routeur.test/x", "www.marque.fr", dataclasses.replace(ctx, authenticated=False))


def test_lists_decide_and_trust_wins_over_feeds():
    import dataclasses
    ctx = dataclasses.replace(CTX, blocked=frozenset({"mal.test"}))
    assert lk.verdict_of(lk.assess(lk.Link(lk.parse_url("https://a.mal.test/"), ""), ctx).codes) == "malicious"
    assert codes("https://partenaire.fr/x", lookup=lambda url: [["feed", "liste"]]) == {}
    assert "feed" in codes("https://inconnu.test/x", lookup=lambda url: [["feed", "liste"]])


def test_verdicts_come_from_the_sum_of_the_signals():
    assert lk.verdict_of([["text_mismatch"], ["shortener"]]) == "suspicious" and lk.verdict_of([["shortener"]]) == "clean"
    assert lk.verdict_of([["deceptive_host"], ["text_brand"]]) == "malicious"
    assert all(not s.startswith("{") and "{" not in s for s in lk.describe([[c] for c in lk.CODES]))


def test_monitor_mode_never_weighs_and_enforce_mode_applies_the_policy():
    link = lk.assess(lk.Link(lk.parse_url("http://paypal.com.mal.test/"), "", "html", "www.paypal.com"), CTX)
    result = lk.summary([link])
    names = dict(lk.symbols([link], result, {"mode": "monitor"}))
    assert "SPAMBUNTU_URL_MONITOR" in names and not {"SPAMBUNTU_URL_MALICIOUS", "SPAMBUNTU_POLICY_QUARANTINE_URL"} & set(names)
    names = dict(lk.symbols([link], result, {"mode": "enforce", "policy": {"malicious": "quarantine", "suspicious": "none"}}))
    assert {"SPAMBUNTU_URL_MALICIOUS", "SPAMBUNTU_POLICY_QUARANTINE_URL", "SPAMBUNTU_URL_LOOKALIKE", "SPAMBUNTU_URL_MISMATCH"} <= set(names)


def test_every_symbol_is_declared_for_the_console_and_known_to_rspamd():
    declared = engines.declared()
    lua = (Path(__file__).resolve().parents[1] / "appliance/links/rspamd/spambuntu_links.lua").read_text(encoding="utf-8")
    for name in [*lk.SYMBOL_OF, "MALICIOUS", "SUSPICIOUS", "MALWARE", "MONITOR", "ERROR"]:
        assert lk.PREFIX + name in declared and f'"{name}"' in lua, name
    # Un symbole de détail ne compte pas deux fois : seuls les verdicts portent des points de classe.
    assert all(not declared[lk.PREFIX + n]["signals"] for n in lk.SYMBOL_OF)
    assert set(c for group in lk.SYMBOL_OF.values() for c in group) <= set(lk.CODES)


# ------------------------------------------------------------------ HTML

def refs(markup):
    return [(r.kind, r.value) for r in htm.scan(markup.encode()).refs]


def test_every_clickable_place_is_found():
    found = refs('<base href="https://b.test/"><a href="https://a.test/?x=1&amp;y=2">T</a><area href=https://c.test/><form action=\'https://f.test/\'><button formaction="https://g.test/">x</button></form>'
                 '<meta http-equiv=refresh content="0;URL=https://r.test/"><!--[if mso]><v:rect href="https://v.test/"></v:rect><![endif]--><svg><a xlink:href="https://s.test/">s</a></svg>texte https://t.test/x.')
    assert found == [("link", "https://a.test/?x=1&y=2"), ("link", "https://c.test/"), ("form", "https://f.test/"), ("form", "https://g.test/"), ("refresh", "https://r.test/"), ("link", "https://v.test/"),
                     ("link", "https://s.test/"), ("text", "https://t.test/x")]


def test_comments_scripts_and_link_texts_are_not_new_links():
    assert refs('<!-- https://c.test/a <a href="https://c.test/b"> --><script>var u="https://j.test/";</script><style>@import "https://k.test/";</style><a href="https://a.test/">https://affiche.test/</a>') == [("link", "https://a.test/")]


@pytest.mark.parametrize("bomb", ["<!--" * 200000, "<script>" * 100000, "<a href='" * 80000, "<a " * 200000, "https://a" + ")" * 400000, "<a href=x><b></a>" * 40000, "<meta http-equiv=refresh content='" + " " * 400000 + "'>"])
def test_hostile_markup_is_read_in_linear_time(bomb):
    started = time.time()
    htm.scan(bomb.encode())
    htm.to_text(bomb.encode())
    assert time.time() - started < 5


# ------------------------------------------------------------------ MIME et extraction

def test_parts_are_located_without_changing_a_byte():
    raw = (b"From: a@b.fr\r\nContent-Type: multipart/mixed; boundary=\"a b\"\r\n\r\npreambule\r\n--a b\r\nContent-Type: text/plain\r\n\r\nun\r\n--a b-faux\r\ndeux\r\n--a b\r\n"
           b"Content-Type: application/pdf; name*=utf-8''r%C3%A9sum%C3%A9.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\nQUJD\r\nRA==\r\n--a b--\r\nepilogue")
    root = mime.parse(raw)
    text, pdf = root.children
    assert raw[text.body:text.end] == b"un\r\n--a b-faux\r\ndeux" and pdf.decoded() == b"ABCD" and pdf.filename == "résumé.pdf" and pdf.is_attachment
    assert mime.apply_edits(raw, []) == raw


def test_damaged_messages_never_raise():
    for raw in (b"", b"\n", b"\r\n\r\nx", b"Content-Type: multipart/mixed; boundary=x\n\n--x\n--x\n--x", b"Content-Type: multipart/mixed\n\nx", b"Content-Type: \xff\xfe; charset=\"\n\n\xff",
                b"Content-Type: message/rfc822\n\n" * 100, b"A" * 1000, b"Content-Type: multipart/mixed; boundary=\"\"\n\n--\n\n--"):
        lk.extract(mime.parse(raw))


def test_links_are_extracted_from_every_part():
    inner = "Content-Type: text/plain\n\nhttps://joint.test/\n"
    page = base64.b64encode(b'<form action="https://vol.test/"><input type=password></form>').decode()
    raw = ("Subject: voir https://objet.test/\nContent-Type: multipart/mixed; boundary=x\n\n--x\nContent-Type: text/plain; charset=utf-16\nContent-Transfer-Encoding: base64\n\n"
           + base64.b64encode("https://utf16.test/".encode("utf-16")).decode() + f"\n--x\nContent-Type: message/rfc822\n\n{inner}\n--x\nContent-Type: application/octet-stream; name=facture.html\n"
           f"Content-Transfer-Encoding: base64\n\n{page}\n--x--\n").encode()
    links, _, _ = lk.extract(mime.parse(raw))
    hosts = {k.url.host for k in links if k.url}
    assert hosts == {"objet.test", "utf16.test", "joint.test", "vol.test"}
    assert any("form_password" in [c[0] for c in k.codes] for k in links)


# ------------------------------------------------------------------ listes de menaces et mémoire

@pytest.fixture
def store(tmp_path):
    clock = [1_800_000_000.0]
    s = ls.Store(tmp_path / "links.db", now=lambda: clock[0])
    s.clock = clock
    return s


def test_feed_formats():
    text = ('# commentaire\nhttps://mal.test/a/b?x=1\nmal-domaine.test\n0.0.0.0 hosts.test\n127.0.0.1\tlocalhost\n||adblock.test^\n*.etoile.test\n"12","2026-01-01","http://csv.test/kit/","online"\ncom\n10 mots sans rien\n')
    assert list(ls.parse_feed(text)) == ["mal.test/a/b?x=1", "mal-domaine.test", "hosts.test", "adblock.test", "etoile.test", "csv.test/kit"]
    assert list(ls.parse_feed("a.test\nb.test\nc.test", limit=2)) == ["a.test", "b.test"]


def test_feed_lookup_by_address_site_and_parent_domain(store):
    store.sync_feeds(["https://liste.test/a.txt?cle=SECRET"])
    store.replace_feed("https://liste.test/a.txt?cle=SECRET", ["mal.test/a", "domaine.test", "bit.ly", "google.com", "bit.ly/mauvais"])
    hit = lambda u: store.feed_hit(lk.parse_url(u))  # noqa: E731
    assert hit("https://mal.test/a/?victime=1") and hit("http://sous.domaine.test/x") and hit("https://bit.ly/mauvais") and not hit("https://mal.test/b")
    assert not hit("https://bit.ly/bon") and not hit("https://www.google.com/")            # une liste ne bloque pas un service entier
    assert "SECRET" not in hit("https://mal.test/a")
    store.sync_feeds([])
    assert not hit("https://mal.test/a") and store.feeds() == []


def test_a_dangerous_redirect_does_not_condemn_the_redirector(store):
    store.mark_bad(lk.parse_url("https://www.google.com/url?q=https://mal.test/"), "x", family=True)
    assert store.is_bad(lk.parse_url("https://www.google.com/url?q=https://mal.test/")) and not store.is_bad(lk.parse_url("https://www.google.com/url?q=https://bon.test/"))
    store.mark_bad(lk.parse_url("https://mal.test/kit?victime=1"), "x", family=True)
    assert store.is_bad(lk.parse_url("https://mal.test/kit?victime=2"))


def test_familiar_sites_need_time_and_a_clean_record(store):
    link = lk.Link(lk.parse_url("https://www.habituel.test/a"), "")
    for _ in range(6):
        store.record_links([link])
    assert not store.familiar("habituel.test")
    store.clock[0] += 31 * 86400
    assert store.familiar("sous.habituel.test")
    store.record_links([lk.Link(link.url, "", codes=[["feed", "x"]])])
    assert not store.familiar("habituel.test")


def test_first_contact_and_purge(store):
    assert store.contact("a@b.test", ["marie@exemple.fr"]) and not store.contact("a@b.test", ["marie@exemple.fr", "paul@exemple.fr"])
    store.record_click(qid="ABCDE1", rcpt="marie@exemple.fr", url="https://a.test/100%_x", host="a.test", verdict="clean", action="open")
    assert store.clicks(q="100%_")[0] == 1 and store.clicks(q="100x")[0] == 0 and store.clicks(verdict="malicious")[0] == 0
    store.clock[0] += 40 * 86400
    store.purge(30)
    assert store.clicks()[0] == 0
