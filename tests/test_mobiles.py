"""Mobiles du nœud Boîtes : profil Apple, lien signé, QR code, réglages Android, certificat."""
import html
import json
import plistlib
import re
import subprocess
import sys
import time
from urllib.parse import urlsplit

import pytest
from test_webui_boxes import BASE, admin, by_address, node  # noqa: F401 (fixtures)

import mobiles

PAGE = "/comptes/jean@exemple.fr/mobile"


def link_of(admin):  # noqa: F811
    return html.unescape(re.search(r'<pre class="preview">([^<]+)</pre>', admin.get(PAGE)).group(1))


def path_of(link):
    return urlsplit(link).path


def edit(node, **over):  # noqa: F811
    cfg = json.loads(json.dumps(BASE))
    cfg.update(over)
    node.conf.write_text(json.dumps(cfg))


def assert_refused(response):
    text = response.get_data(as_text=True)
    assert response.status_code == 403 and "expiré ou n&#39;est pas valable" in text.replace("'", "&#39;")
    assert "exemple.fr" not in text and "mobileconfig" not in response.headers.get("Content-Disposition", "")
    return text


# ------------------------------------------------------------------ profil

def test_phone_gets_the_profile_without_session(admin):  # noqa: F811
    link = link_of(admin)
    assert link.startswith("https://boites.exemple.fr/mobile/")
    r = admin.app.test_client().get(path_of(link))
    assert r.status_code == 200 and r.headers["Content-Type"] == "application/x-apple-aspen-config"
    assert r.headers["Cache-Control"] == "no-store" and "Set-Cookie" not in r.headers
    data = plistlib.loads(r.data)
    mail, cal, card = data["PayloadContent"]
    assert [p["PayloadType"] for p in (data, mail, cal, card)] == [
        "Configuration", "com.apple.mail.managed", "com.apple.caldav.account", "com.apple.carddav.account"]
    assert (mail["IncomingMailServerHostName"], mail["IncomingMailServerPortNumber"], mail["IncomingMailServerUseSSL"]) == ("boites.exemple.fr", 993, True)
    assert (mail["OutgoingMailServerHostName"], mail["OutgoingMailServerPortNumber"], mail["OutgoingMailServerUseSSL"]) == ("boites.exemple.fr", 465, True)
    assert mail["IncomingMailServerUsername"] == mail["OutgoingMailServerUsername"] == mail["EmailAddress"] == "jean@exemple.fr"
    assert mail["EmailAccountName"] == "Jean"
    for prefix, dav in (("CalDAV", cal), ("CardDAV", card)):
        assert [dav[prefix + k] for k in ("HostName", "Port", "UseSSL", "Username", "PrincipalURL")] == [
            "boites.exemple.fr", 443, True, "jean@exemple.fr", "/SOGo/dav/jean@exemple.fr/"]
    assert len({p["PayloadUUID"] for p in (data, mail, cal, card)}) == 4


def test_profile_has_no_password_and_stable_identifiers():
    raw = mobiles.profile("h.fr", "a@h.fr", "Élise & <Co>")
    keys = {k for p in plistlib.loads(raw)["PayloadContent"] for k in p}
    assert [k for k in keys if "Password" in k] == ["OutgoingPasswordSameAsIncomingPassword"]
    assert b"argon2" not in raw.lower()
    assert plistlib.loads(raw)["PayloadContent"][0]["EmailAccountName"] == "Élise & <Co>"
    assert raw == mobiles.profile("h.fr", "a@h.fr", "Élise & <Co>")
    assert plistlib.loads(raw)["PayloadUUID"] != plistlib.loads(mobiles.profile("h.fr", "b@h.fr"))["PayloadUUID"]


# ------------------------------------------------------------------ refus

def test_link_expires_and_cannot_be_forged(admin, monkeypatch):  # noqa: F811
    phone = admin.app.test_client()
    path = path_of(link_of(admin))
    token = path.rsplit("/", 1)[1]
    assert mobiles.LINK_TTL <= 1800
    assert_refused(phone.get("/mobile/x"))
    assert_refused(phone.get(path[:-2] + ("AA" if path[-2:] != "AA" else "BB")))
    assert_refused(phone.get("/mobile/" + mobiles.make_token("autre clé", "jean@exemple.fr")))
    session_signer = admin.app.session_interface.get_signing_serializer(admin.app)
    assert mobiles.read_token("k" * 32, session_signer.dumps("jean@exemple.fr")) is None      # autre usage de la même clé
    assert phone.post(path).status_code in (403, 405)
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + mobiles.LINK_TTL + 5)
    assert mobiles.read_token("k" * 32, token) is None
    assert_refused(phone.get(path))


def test_every_refusal_looks_the_same(node):  # noqa: F811
    def ask(address="jean@exemple.fr"):
        return assert_refused(node.app.test_client().get("/mobile/" + mobiles.make_token("k" * 32, address)))
    strip = lambda text: re.sub(r'content="[0-9a-f]{32}"', "", text)  # noqa: E731 (jeton CSRF)
    seen = {strip(ask("zoe@exemple.fr")), strip(ask("inconnu@exemple.fr")), strip(ask("contact@exemple.fr"))}  # désactivé, inconnu, alias
    edit(node, hostname="")
    seen.add(strip(ask()))
    node.conf.write_text("{tronqué")
    seen.add(strip(ask()))
    assert len(seen) == 1


def test_disabling_in_the_console_revokes_the_link_at_once(admin):  # noqa: F811
    path = path_of(link_of(admin))
    admin.post("/comptes/jean@exemple.fr/modifier", name="Jean", quota_mb="2048")
    assert by_address(admin.sent()["accounts"], "jean@exemple.fr")["enabled"] is False       # demande pas encore appliquée
    assert_refused(admin.app.test_client().get(path))


def test_exception_covers_only_the_profile(admin):  # noqa: F811
    path = path_of(link_of(admin))
    phone = admin.app.test_client()
    assert phone.get(path).status_code == 200
    for page in (PAGE, "/comptes", "/"):
        assert "/login" in phone.get(page).headers["Location"]


# ------------------------------------------------------------------ page

def test_page_needs_hostname_and_active_account(admin):  # noqa: F811
    text = admin.get("/comptes/zoe@exemple.fr/mobile")
    assert "désactivé" in text and "/mobile/" not in text.split("<main")[1].replace("/comptes/zoe@exemple.fr/mobile", "")
    edit(admin, hostname="")
    assert 'class="qr"' not in admin.get(PAGE) and "nom d'hôte" in admin.get(PAGE)
    assert admin.client.get("/comptes/inconnu@exemple.fr/mobile").status_code == 404


def test_link_uses_configured_name_and_the_webmail_port(admin):  # noqa: F811
    """Port 443, quel que soit celui de la console : nginx y sert cette seule adresse, même quand la console est fermée aux autres machines."""
    with admin.client.session_transaction() as s:
        opened = dict(s)
    client = admin.app.test_client()
    with client.session_transaction(base_url="https://10.0.0.5:8443") as s:
        s.update(opened)
    text = client.get(PAGE, base_url="https://10.0.0.5:8443").get_data(as_text=True)
    assert "https://boites.exemple.fr/mobile/" in text and "8443" not in text and "10.0.0.5" not in text


def test_android_settings(admin):  # noqa: F811
    text = admin.get(PAGE)
    for expected in ("port 993, SSL/TLS", "port 465, SSL/TLS", "https://boites.exemple.fr/SOGo/dav/jean@exemple.fr/", "DAVx⁵", "Thunderbird"):
        assert expected in text


# ------------------------------------------------------------------ QR code

def test_qr_is_plain_svg_and_optional(admin, monkeypatch):  # noqa: F811
    svg = re.search(r'<svg class="qr".*?</svg>', admin.get(PAGE), re.S).group(0)
    assert not re.search(r"style|script|href|\son\w+=", svg)
    monkeypatch.setitem(sys.modules, "qrcode", None)
    text = admin.get(PAGE)
    assert 'class="qr"' not in text and "python3-qrcode" in text and "/mobile/" in text


def test_qr_drawing_matches_the_link(admin):  # noqa: F811
    """Redessine le SVG servi et le compare module par module à l'encodage du lien (le décodeur d'OpenCV échoue
    par moments sur des codes valides : il rendait ce test instable)."""
    qrcode = pytest.importorskip("qrcode")
    text = admin.get(PAGE)
    link = html.unescape(re.search(r'<pre class="preview">([^<]+)</pre>', text).group(1))
    size, path = re.search(r'<svg class="qr" viewBox="0 0 (\d+) \1".*?<path d="([^"]+)"', text, re.S).groups()
    grid = [[False] * int(size) for _ in range(int(size))]
    for x, y, width in re.findall(r"M(\d+) (\d+)h(\d+)v1h-\3z", path):
        grid[int(y)][int(x):int(x) + int(width)] = [True] * int(width)
    code = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, border=4)
    code.add_data(link)
    code.make(fit=True)
    assert grid == [[bool(m) for m in row] for row in code.get_matrix()]


def test_link_is_hidden_from_the_access_log():
    import spambuntu_weblog as weblog
    assert weblog.mask("GET /mobile/" + mobiles.make_token("k" * 32, "jean@exemple.fr")) == "GET /mobile/[jeton]"


# ------------------------------------------------------------------ certificat

def make_cert(path, name):
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-days", "30",
                    "-subj", f"/CN={name}", "-addext", f"subjectAltName=DNS:{name}", "-keyout", str(path.with_suffix(".key")),
                    "-out", str(path)], check=True, capture_output=True)


def test_certificate_warning(admin, tmp_path, monkeypatch):  # noqa: F811
    tls = tmp_path / "tls"
    tls.mkdir()
    admin.app.config["TLS_DIR"] = str(tls)
    host = "boites.exemple.fr"
    assert mobiles.untrusted_certificates(tls, host) == ["la messagerie"]           # absent : signalé
    make_cert(tls / "mail.crt", host)
    assert "Certificat non reconnu pour la messagerie." in admin.get(PAGE)
    # Autorité connue de la machine : OpenSSL lit SSL_CERT_FILE à la place du magasin du système.
    monkeypatch.setenv("SSL_CERT_FILE", str(tls / "mail.crt"))
    assert mobiles.untrusted_certificates(tls, host) == []
    assert mobiles.untrusted_certificates(tls, "autre.exemple.fr") == ["la messagerie"]
    assert "Certificat non reconnu" not in admin.get(PAGE)
