"""Réécriture des messages : liens, bannières, objet, pièces retirées, mention ; tout ce qui n'est pas modifié reste identique."""
import base64
import email
import email.policy
import hashlib
import os
import random
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "appliance" / "links"))
import spambuntu_banners as bn  # noqa: E402
import spambuntu_links as lk  # noqa: E402
import spambuntu_linkstore as ls  # noqa: E402
import spambuntu_mime as mime  # noqa: E402
import spambuntu_rewrite as rw  # noqa: E402
import spambuntu_tokens as tokens  # noqa: E402

KEY, PORTAL = b"k" * 32, "https://portail.exemple.fr:8445"
BANNERS = {"enabled": True, "language": "fr", "banners": bn.default_banners(), "report_button": True, "learning_days": 0, "exclude_senders": [], "exclude_recipients": [], "apply_domains": [],
           "prefix_enabled": True, "prefix": "[EXTERNE]", "disclaimers": []}
CFG = {**lk.DEFAULT_CONF, "own_domains": ["exemple.fr"], "trusted": ["partenaire.fr"], "portal_url": PORTAL, "rewrite": {"enabled": True, "which": "all"}, "keep_invites": True, "banners": BANNERS}
META = {"qid": "4ABCDEF123", "mid": "m1@x.test", "from": "alice@expediteur.test", "rcpts": ["marie@exemple.fr"], "symbols": [], "action": "no action", "internal": False}
LINKS_ONLY = {**CFG, "banners": {}}


def run(raw, cfg=CFG, store=None, **meta):
    raw = raw if isinstance(raw, bytes) else raw.replace("\n", "\r\n").encode()
    return rw.rewrite(raw, {**META, **meta}, cfg, KEY, store)


def parsed(result):
    return email.message_from_bytes(result.raw, policy=email.policy.default)


def content(part):
    """Texte d'une partie, fins de ligne simples."""
    return part.get_content().replace("\r\n", "\n")


def original(text):
    """Adresses d'origine portées par les jetons d'un texte."""
    return [tokens.verify(KEY, "lien", u.rsplit("/", 1)[1], 3)[0] for u in re.findall(re.escape(PORTAL) + r"/l/[^\s\"'<>)]+", text)]


# ------------------------------------------------------------------ liens

def test_text_links_are_signed_and_readable():
    out = run("Subject: s\nContent-Type: text/plain; charset=utf-8\n\nVoir (https://www.banque.fr/a?b=1&c=2). Fin.\n", LINKS_ONLY)
    body = content(parsed(out))
    assert body.startswith("Voir (" + PORTAL + "/l/www.banque.fr/") and body.endswith("). Fin.\n") and original(body) == ["https://www.banque.fr/a?b=1&c=2"]
    assert tokens.verify(KEY, "lien", re.search(r"/l/[^/]+/([^)]+)\)", body).group(1), 3)[1:] == ["4ABCDEF123", "marie@exemple.fr"]


def test_html_changes_only_the_addresses():
    html = '<html><body><A class=x HREF=\'https://a.test/?x=1&amp;y=é\' style="color:red">T&eacute;l</a> <img src="https://img.test/i.png"> https://nu.test/ <a href="mailto:x@y.fr">m</a><a href="#bas">b</a></body></html>'
    out = run(f"Content-Type: text/html; charset=utf-8\nContent-Transfer-Encoding: 8bit\n\n{html}", LINKS_ONLY)
    body = parsed(out).get_content()
    assert original(body) == ["https://a.test/?x=1&y=%C3%A9", "https://nu.test/"]
    assert re.sub(re.escape(PORTAL) + r"/l/[^'\">]+", "X", body) == "<html><body><A class=x HREF='X' style=\"color:red\">T&eacute;l</a> <img src=\"https://img.test/i.png\"> <a href=\"X\">https://nu.test/</a> " \
        '<a href="mailto:x@y.fr">m</a><a href="#bas">b</a></body></html>'


@pytest.mark.parametrize("which, expected", [("all", 3), ("untrusted", 1), ("unknown", 0)])
def test_which_links_are_rewritten(tmp_path, which, expected):
    store = ls.Store(tmp_path / "l.db", now=lambda: 1e9)
    store.record_links([lk.Link(lk.parse_url("https://inconnu.test/"), "")] * 1)
    store.run("UPDATE domains SET first=0, seen=9")
    raw = f"Content-Type: text/plain\n\nhttps://inconnu.test/ https://a.partenaire.fr/ https://www.exemple.fr/ {PORTAL}/l/x/y\n"
    assert run(raw, {**LINKS_ONLY, "rewrite": {"enabled": True, "which": which}}, store).links == expected


def test_recipients_in_scope_and_exclusions():
    raw = "Content-Type: text/plain\n\nhttps://a.test/ https://jamais.test/\n"
    select = lambda **kw: run(raw, {**LINKS_ONLY, "rewrite": {"enabled": True, "which": "all", "apply_to": "selection", "exclude": ["jamais.test"], **kw}}, rcpts=["marie@exemple.fr", "x@autre.fr"]).links  # noqa: E731
    assert select(apply_domains=["autre.fr"]) == 1 and select(members=["marie@exemple.fr"]) == 1 and select(apply_domains=["zzz.fr"]) == 0
    assert run(raw, {**LINKS_ONLY, "rewrite": {"enabled": True, "which": "all", "exclude_recipients": ["exemple.fr"]}}).links == 0


def test_very_long_addresses_are_kept_by_the_gateway(tmp_path):
    store = ls.Store(tmp_path / "l.db")
    url = "https://long.test/?q=" + "a" * 6000
    body = parsed(run(f"Content-Type: text/plain\n\n{url}\n", LINKS_ONLY, store)).get_content()
    ident = original(body.replace("=\n", ""))[0]
    assert ident.startswith("@") and store.long(ident[1:]) == url and len(body) < 400


def test_second_pass_changes_nothing():
    raw = "Subject: Bonjour\nMessage-ID: <m1@x.test>\nContent-Type: multipart/alternative; boundary=b\n\n--b\nContent-Type: text/plain\n\nhttps://a.test/\n--b\nContent-Type: text/html\n\n<body><a href=\"https://a.test/\">a</a></body>\n--b--\n"
    first = run(raw, **{"mid": "m1@x.test"})
    second = run(first.raw)
    assert first.links == 2 and first.banner == "externe" and first.subject and second.raw == first.raw and not second.links and not second.subject
    # La marque d'un autre message (réponse citée) ne dispense pas de la bannière.
    assert run(first.raw, mid="autre@x.test").raw != first.raw


def test_message_without_anything_to_change_is_returned_as_is():
    raw = "Subject: s\nContent-Type: text/plain\n\nBonjour\n"
    out = run(raw, LINKS_ONLY)
    assert not out.changed and out.raw == raw.replace("\n", "\r\n").encode() and out.headers == []


# ------------------------------------------------------------------ parties intactes

def test_attachments_and_nested_messages_keep_every_byte():
    pdf = base64.encodebytes(os.urandom(5000)).decode()
    joint = 'Content-Type: message/rfc822\n\nSubject: interne\nContent-Type: text/html\n\n<a href="https://joint.test/">x</a>\n'
    page = 'Content-Type: text/html; name="p.html"\nContent-Disposition: attachment; filename="p.html"\n\n<a href="https://piece.test/">x</a>'
    raw = f"Content-Type: multipart/mixed; boundary=b\n\npréambule\n--b\nContent-Type: text/plain\n\nhttps://a.test/\n--b\nContent-Type: application/pdf\nContent-Transfer-Encoding: base64\n\n{pdf}\n--b\n{joint}\n--b\n{page}\n--b--\népilogue\n"
    out = run(raw)
    for kept in (pdf, joint, page, "épilogue\n", "préambule\n"):
        assert kept.replace("\n", "\r\n").encode() in out.raw
    assert out.links == 1


SIGNED = 'Content-Type: multipart/signed; protocol="application/pkcs7-signature"; boundary=s\n\n--s\nContent-Type: text/html\n\n<a href="https://a.test/">x</a>\n--s\nContent-Type: application/pkcs7-signature\n\nxxx\n--s--\n'


@pytest.mark.parametrize("raw, why", [
    (SIGNED, "signé"), ("Content-Type: application/pkcs7-mime; smime-type=enveloped-data\nContent-Transfer-Encoding: base64\n\nAAAA\n", "S/MIME"),
    ('Content-Type: multipart/encrypted; boundary=s\n\n--s\nContent-Type: text/plain\n\nhttps://a.test/\n--s--\n', "S/MIME"), ("Content-Type: text/plain\n\n-----BEGIN PGP SIGNED MESSAGE-----\nhttps://a.test/\n", "PGP"),
    ("Content-Type: multipart/alternative; boundary=s\n\n--s\nContent-Type: text/plain\n\nhttps://a.test/\n--s\nContent-Type: text/calendar; method=REQUEST\n\nBEGIN:VCALENDAR\n--s--\n", "agenda"),
])
def test_signed_encrypted_messages_and_invitations_are_untouched(raw, why):
    out = run("Subject: s\n" + raw)
    assert why in out.kept and not out.links and not out.banner
    body = raw.split("\n\n", 1)[1].replace("\n", "\r\n").encode()
    assert out.raw.endswith(body)                                            # l'objet, lui, n'est pas couvert par la signature
    assert out.subject


def test_signed_messages_can_be_rewritten_on_request_but_never_encrypted_ones():
    assert run(SIGNED, {**CFG, "rewrite_signed": True}).links == 1
    assert run('Content-Type: multipart/encrypted; boundary=s\n\n--s\nContent-Type: text/plain\n\nhttps://a.test/\n--s--\n', {**CFG, "rewrite_signed": True}).links == 0


# ------------------------------------------------------------------ encodages

@pytest.mark.parametrize("charset", ["utf-8", "iso-8859-1", "windows-1252", "iso-2022-jp", "utf-16", "gb18030", "koi8-r"])
@pytest.mark.parametrize("cte", ["base64", "quoted-printable", "8bit"])
def test_charsets_and_transfer_encodings_survive(charset, cte):
    if cte != "base64" and charset == "utf-16":
        pytest.skip("UTF-16 ne se transporte qu'en base64")
    text = {"iso-2022-jp": "会議の資料", "gb18030": "会议资料", "koi8-r": "Привет"}.get(charset, "Déjà vu à Noël")
    data = (text + " https://a.test/x fin\r\n").encode(charset)
    encoded = {"base64": base64.encodebytes(data), "quoted-printable": rw.qp_encode(data, b"\r\n"), "8bit": data}[cte]
    out = run(f"Content-Type: text/plain; charset={charset}\r\nContent-Transfer-Encoding: {cte}\r\n\r\n".encode() + encoded, {**CFG, "banners": {**BANNERS, "report_button": False}})
    body = parsed(out).get_content()
    assert text in body and body.rstrip().endswith("fin") and original(body) == ["https://a.test/x"]
    assert "EXPÉDITEUR EXTERNE" in body or "EXPEDITEUR EXTERNE" in body


def test_long_lines_switch_to_quoted_printable_and_tell_the_milter():
    out = run("Content-Type: text/html\nContent-Transfer-Encoding: 7bit\n\n<a href=\"https://a.test/" + "x" * 900 + '">a</a>\n', LINKS_ONLY)
    assert {"name": "Content-Transfer-Encoding", "value": "quoted-printable"} in out.headers and max(map(len, out.raw.split(b"\r\n"))) < 998
    assert original(parsed(out).get_content()) == ["https://a.test/" + "x" * 900]


def test_quoted_printable_encoder_round_trips():
    import binascii
    rnd = random.Random(4)
    for _ in range(200):
        data = bytes(rnd.choice(b"ab =\t.\xe9\xff\r") for _ in range(rnd.randrange(200))) + rnd.choice([b"", b"\r\n", b"\n"])
        assert re.sub(rb"\r?\n", b"\n", binascii.a2b_qp(rw.qp_encode(data, b"\r\n"))) == re.sub(rb"\r?\n", b"\n", data)
        assert all(len(line) <= 76 for line in rw.qp_encode(data, b"\r\n").split(b"\r\n"))


# ------------------------------------------------------------------ bannières et objet

def test_only_the_most_serious_banner_is_shown():
    raw = "Content-Type: text/html\n\n<html><head><style>table{display:none}</style></head><body class=a>x</body></html>"
    pick = lambda **m: run(raw, **m).banner  # noqa: E731
    assert pick() == "externe" and pick(symbols=["DMARC_POLICY_REJECT"]) == "authentification" and pick(symbols=["DMARC_POLICY_REJECT", "SPAMBUNTU_VIP_SPOOF"]) == "usurpation"
    assert pick(symbols=["SPAMBUNTU_AI_PAYMENT"]) == "paiement" and pick(action="add header") == "indesirable" and pick(new_domains=["expediteur.test"]) == "domaine_recent"
    assert pick(symbols=["SPAMBUNTU_FIRST_CONTACT"]) == "premier_contact" and pick(internal=True) == ""
    assert pick(banner="paiement") == "paiement" and pick(banner="externe", symbols=["SPAMBUNTU_VIP_SPOOF"]) == "usurpation"
    out = content(parsed(run(raw)))
    assert out.index("<body class=a>") < out.index("<!--spambuntu:") < out.index(">x<") and "display:table!important" in out


def test_exclusions_require_an_authenticated_sender():
    cfg = {**CFG, "banners": {**BANNERS, "exclude_senders": ["expediteur.test"]}}
    raw = "Subject: s\nContent-Type: text/plain\n\nx\n"
    assert run(raw, cfg).banner == "externe" and not run(raw, cfg, authenticated=True).changed and run(raw, cfg, symbols=["R_DKIM_ALLOW", "R_SPF_ALLOW"]).banner == "externe"
    assert not run(raw, {**CFG, "banners": {**BANNERS, "exclude_recipients": ["marie@exemple.fr"]}}).changed
    assert not run(raw, {**CFG, "banners": {**BANNERS, "apply_domains": ["autre.fr"]}}).changed


def test_banner_values_are_escaped():
    out = run("Content-Type: text/html\n\n<body>x</body>", symbols=["SPAMBUNTU_VIP_SPOOF"], **{"from": '"><script>@mal.test'})
    assert b"<script>" not in out.raw


def test_first_contact_waits_for_the_learning_period(tmp_path):
    now = [1e9]
    store = ls.Store(tmp_path / "l.db", now=lambda: now[0])
    cfg = {**CFG, "banners": {**BANNERS, "learning_days": 14}}
    raw = "Content-Type: text/plain\n\nx\n"
    assert run(raw, cfg, store).banner == "externe"
    now[0] += 15 * 86400
    assert run(raw, cfg, store).banner == "premier_contact"
    store.contact("alice@expediteur.test", ["marie@exemple.fr"])
    assert run(raw, cfg, store).banner == "externe"


def test_attachment_only_message_gets_a_banner_part():
    raw = "Content-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: application/pdf; name=a.pdf\nContent-Transfer-Encoding: base64\n\nQUJD\n--b--\n"
    msg = parsed(run(raw))
    assert [p.get_content_type() for p in msg.iter_parts()] == ["text/html", "application/pdf"] and "Expéditeur externe" in __import__("html").unescape(msg.get_payload(0).get_content())


@pytest.mark.parametrize("subject, prefix, expected", [
    ("Bonjour", "[EXTERNE]", "[EXTERNE] Bonjour"), ("=?utf-8?q?R=C3=A9union?=", "[EXTERNE]", "[EXTERNE] Réunion"), ("=?utf-8?q?R=C3=A9union?=", "[Extérieur]", "[Extérieur] Réunion"),
    ("Re: [EXTERNE] suite", "[EXTERNE]", None), ("très long " * 30 + "fin", "[EXTERNE]", "[EXTERNE] " + "très long " * 30 + "fin"), ("a\n b", "[EXTERNE]", "[EXTERNE] a b"),
])
def test_subject_prefix(subject, prefix, expected):
    out = run(f"Subject: {subject}\nContent-Type: application/pdf\n\nx\n", {**CFG, "banners": {**BANNERS, "prefix": prefix}})
    if expected is None:
        assert not out.subject
    else:
        assert str(parsed(out)["Subject"]) == expected and [h["name"] for h in out.headers] == ["Subject", rw.HEADER_MARK] and "\r" not in out.headers[0]["value"]


def test_prefix_requested_by_a_rule_is_cleaned():
    out = run("Subject: s\nContent-Type: text/plain\n\nx\n", {**CFG, "banners": {}}, subject_prefix="[RH]\r\nBcc: x@y.fr")
    assert "Bcc" not in email.message_from_bytes(out.raw).keys() and out.subject


# ------------------------------------------------------------------ pièces retirées, mention légale

def test_requested_attachments_are_replaced_by_a_note():
    content = os.urandom(3000)
    part = "Content-Type: application/x-msdownload; name=\"fac\n ture.exe\"\nContent-Transfer-Encoding: base64\n\n" + base64.encodebytes(content).decode()
    raw = f"Content-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: text/plain\n\nBonjour\n--b\n{part}--b\nContent-Type: image/png\nContent-Transfer-Encoding: base64\n\nQUJD\n--b--\n"
    out = run(raw, {**CFG, "banners": {}, "rewrite": {}}, strip=[hashlib.sha256(content).hexdigest()])
    msg = parsed(out)
    assert len(out.stripped) == 1 and out.missing == 0 and [p.get_content_type() for p in msg.iter_parts()] == ["text/plain", "text/plain", "image/png"]
    assert "a été retirée" in msg.get_payload(1).get_content() and base64.b64encode(content[:30]) not in out.raw


def test_whole_message_can_be_the_attachment_and_missing_ones_are_counted():
    out = run("Subject: s\nContent-Type: application/zip; name=a.zip\nContent-Transfer-Encoding: base64\n\nQUJD\n", {**CFG, "banners": {}, "rewrite": {}}, strip=[hashlib.sha256(b"ABC").hexdigest(), "0" * 64])
    assert parsed(out).get_content_type() == "text/plain" and {h["name"] for h in out.headers} >= {"Content-Type", "Content-Disposition"} and out.missing == 1


def test_text_attachments_match_whatever_the_line_endings():
    raw = "Content-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: text/csv; name=a.csv\n\na;b\nc;d\n--b--\n"
    for digest in (b"a;b\r\nc;d", b"a;b\nc;d", b"a;b\r\nc;d\r\n"):
        assert run(raw, {**CFG, "banners": {}, "rewrite": {}}, strip=[hashlib.sha256(digest).hexdigest()]).stripped == ["a.csv"]


def test_disclaimer_only_on_outgoing_messages_of_the_domain():
    cfg = {**CFG, "banners": {**BANNERS, "disclaimers": [{"domain": "*", "text": "Mention <b>été</b>\nLigne 2", "enabled": True}]}}
    raw = "Subject: s\nContent-Type: multipart/alternative; boundary=b\n\n--b\nContent-Type: text/plain; charset=us-ascii\n\nx https://a.test/\n--b\nContent-Type: text/html\n\n<html><body><p>x</p></body></html>\n--b--\n"
    out = run(raw, cfg, internal=True, rcpts=["client@dehors.test"], **{"from": "marie@exemple.fr"})
    plain, rich = [content(p) for p in parsed(out).iter_parts()]
    assert plain.endswith("Mention <b>été</b>\nLigne 2\n") and "https://a.test/" in plain and "Mention &lt;b&gt;&#233;t&#233;&lt;/b&gt;<br>Ligne 2</div></body>" in rich and not out.subject
    assert run(out.raw, cfg, internal=True, rcpts=["client@dehors.test"], **{"from": "marie@exemple.fr"}).raw == out.raw
    for meta in ({"rcpts": ["paul@exemple.fr"], "from": "marie@exemple.fr"}, {"rcpts": ["c@dehors.test"], "from": "x@autre.fr"}):
        assert not run(raw, cfg, internal=True, **meta).changed


# ------------------------------------------------------------------ robustesse

def test_random_messages_never_break_and_keep_their_attachments():
    rnd = random.Random(7)
    blob = base64.encodebytes(bytes(rnd.randrange(256) for _ in range(600))).replace(b"\n", b"\r\n")
    base = (b"Subject: s\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: multipart/alternative; boundary=c\r\n\r\n--c\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n"
            b"https://a.test/?x=3D1 =C3=A9\r\n--c\r\nContent-Type: text/html; charset=\"iso-8859-1\"\r\n\r\n<html><body><a href=\"https://a.test/\">\xe9</a></body></html>\r\n--c--\r\n--b\r\nContent-Type: application/pdf\r\n"
            b"Content-Transfer-Encoding: base64\r\n\r\n" + blob + b"--b--\r\n")
    start, kept = base.index(blob), 0
    for _ in range(400):
        data = bytearray(base)
        for _ in range(rnd.randrange(1, 6)):
            at = rnd.randrange(start - 3)
            data[at:at + rnd.randrange(3)] = bytes(rnd.choice(b"<>=\"'-\r\n;b\xe9 ") for _ in range(rnd.randrange(3)))
        out = rw.rewrite(bytes(data), META, CFG, KEY).raw                    # ne lève jamais
        if any(p.ctype == "application/pdf" and p.end - p.body >= len(blob) - 2 for p in mime.parse(bytes(data)).walk()):
            kept += 1
            assert blob in out
    assert kept > 100
