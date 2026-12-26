"""Console : page « Digest et portail », demandes, conservation, actions sur un message."""
import base64
import io
import json

import pytest

import logotype
import spambuntu_config as config
from test_mail import mailweb  # noqa: F401  (fixture)
from test_webui import auth, csrf, web  # noqa: F401  (fixtures)

TABS = ("planification", "contenu", "presentation", "destinataires", "limites", "portail", "utilisateurs")


@pytest.fixture
def console(mailweb, tmp_path):  # noqa: F811
    (tmp_path / "conf").mkdir()
    (tmp_path / "attente").mkdir()
    mailweb.tools = []
    mailweb.answers = {}

    def runner(program, args, timeout):
        mailweb.tools.append([program, *args])
        for key, answer in mailweb.answers.items():
            if " ".join([program, *args]).startswith(key):
                return answer
        return {"ok": False, "error": "Le service ne répond pas"}

    mailweb.app.config.update(CONF_DIR=str(tmp_path / "conf"), CONSOLE_DIR=str(tmp_path / "attente"), TOOL_RUNNER=runner)
    (tmp_path / "mail.json").write_text(json.dumps({"domains": [{"name": "exemple.fr", "relay": "mail.exemple.fr:25"}]}))
    mailweb.request = lambda name="digest": json.loads((tmp_path / "attente" / f"{name}-request.json").read_text())
    mailweb.tmp = tmp_path
    return mailweb


def post(web, path, data=None, **kw):  # noqa: F811
    return web.client.post(path, data={"csrf_token": web.token, **(data or {})}, **kw)


def test_every_tab_renders_even_when_the_programs_are_silent(console):
    for tab in TABS:
        r = console.client.get(f"/digest-portail/{tab}")
        assert r.status_code == 200, tab
    assert console.client.get("/digest-portail/inconnu").status_code == 404
    html = console.client.get("/messagerie").get_data(as_text=True)
    assert "Digest et portail" in html and "digest_enabled" not in html


def test_old_settings_are_the_starting_point(console):
    (console.tmp / "mail.json").write_text(json.dumps({"digest_enabled": True, "digest_from": "q@exemple.fr", "digest_release_max_score": 7.5,
                                                       "digest_base_url": "https://gw.exemple.fr:8443", "domains": [{"name": "exemple.fr", "relay": "m.exemple.fr:25"}]}))
    html = console.client.get("/digest-portail").get_data(as_text=True)
    assert "passent encore par la console" in html and 'name="enabled" checked' in html
    assert 'value="7.5"' in console.client.get("/digest-portail/limites").get_data(as_text=True)
    post(console, "/digest-portail/limites", {"max_score": "6", "daily": "3", "releasable": "spam"})
    saved = console.request()
    assert saved["enabled"] is True and saved["sender"]["address"] == "q@exemple.fr" and saved["limits"]["daily"] == "3"       # les autres onglets sont conservés


def test_saving_the_messaging_page_keeps_the_old_digest_fields(console):
    (console.tmp / "mail.json").write_text(json.dumps({"digest_enabled": True, "digest_from": "q@exemple.fr"}))
    post(console, "/messagerie", {"domains": "exemple.fr mail.exemple.fr:25", "tag": "5", "quarantine": "8", "reject": "15", "max_message_mb": "50"})
    data = json.loads((console.mail_dir / "mail-request.json").read_text())
    assert data["digest_enabled"] is True and data["digest_from"] == "q@exemple.fr"


def test_schedule_form(console):
    data = {"enabled": "on", "time": ["12:00", "07:30", ""], "day": ["0", "4"], "skip_holidays": "on", "timezone": "autre", "timezone_other": "Europe/Madrid", "when": "pending", "period": "48h"}
    assert post(console, "/digest-portail/planification", data).status_code == 302
    cfg = config.get("digest").validate(console.request())
    assert cfg["schedule"] == {"times": ["07:30", "12:00"], "days": [0, 4], "skip_holidays": True, "alsace": False, "timezone": "Europe/Madrid"}
    assert console.started == ["spambuntu-config-apply.service"]


def test_a_second_save_while_the_first_is_being_applied_keeps_it(console):
    data = {"enabled": "on", "time": "14:30", "day": "0", "when": "new", "period": "last"}
    post(console, "/digest-portail/planification", data)
    waiting = console.tmp / "attente"
    (waiting / "digest-request.json").rename(waiting / "digest-applying.json")        # l'application a commencé, digest.json n'existe pas encore
    post(console, "/digest-portail/limites", {"max_score": "6", "daily": "3"})
    assert console.request()["enabled"] is True and console.request()["schedule"]["times"] == ["14:30"]


@pytest.mark.parametrize("tab,data,message", [
    ("planification", {"enabled": "on", "time": "07:32", "day": "0", "when": "new", "period": "last"}, "de 5 en 5 minutes"),
    ("planification", {"enabled": "on", "time": "", "day": "0", "when": "new", "period": "last"}, "au moins un envoi"),
    ("planification", {"enabled": "on", "time": "07:30", "when": "new", "period": "last"}, "au moins un jour"),
    ("presentation", {"color": "rouge", "language": "fr"}, "Couleur"),
    ("presentation", {"color": "#112233", "language": "fr", "subject_fr": "{motdepasse}"}, "variable inconnue"),
    ("destinataires", {"mode": "selected"}, "au moins un domaine"),
    ("destinataires", {"mode": "all", "redirect": "liste@exemple.fr -> dehors@gmail.com"}, "ne sort jamais"),
    ("destinataires", {"mode": "all", "redirect": "liste@exemple.fr marie@exemple.fr"}, "ligne 1"),
    ("limites", {"max_score": "abc", "daily": "0"}, "nombre attendu"),
])
def test_invalid_input_is_shown_again_with_its_error(console, tab, data, message):
    r = post(console, f"/digest-portail/{tab}", data)
    html = r.get_data(as_text=True)
    assert r.status_code == 422 and message in html
    assert not (console.tmp / "attente" / "digest-request.json").exists()
    if "redirect" in data:
        assert data["redirect"].replace(">", "&gt;") in html                    # la saisie n'est pas perdue


def image(fmt="PNG", size=(900, 300)):
    Image = pytest.importorskip("PIL.Image")
    out = io.BytesIO()
    picture = Image.new("RGB", size, (29, 78, 216))
    picture.save(out, fmt, **({"comment": b"secret"} if fmt == "JPEG" else {}))
    return out.getvalue()


def test_logo_is_redrawn_small_and_without_metadata(console):
    section = config.get("digest")
    for fmt in ("PNG", "JPEG"):
        png = logotype.to_png(image(fmt))
        width, height = section.check_png(png)
        assert width <= 440 and height <= 96 and b"secret" not in png
    r = post(console, "/digest-portail/presentation", {"color": "#0F766E", "language": "fr", "brand_name": "Exemple SA", "logo": (io.BytesIO(image()), "logo.png")},
             content_type="multipart/form-data")
    assert r.status_code == 302
    cfg = config.get("digest").validate(console.request())
    assert section.check_png(base64.b64decode(cfg["brand"]["logo"]))
    assert "data:image/png;base64," in console.client.get("/digest-portail/presentation").get_data(as_text=True)


def test_a_refused_logo_does_not_lose_the_rest_of_the_form(console):
    r = post(console, "/digest-portail/presentation", {"color": "#7C2D12", "language": "en", "brand_name": "Atelier Nord", "intro_fr": "Mon texte", "language_rules": "exemple.com = en",
                                                       "logo": (io.BytesIO(b"GIF89a"), "x.gif")}, content_type="multipart/form-data")
    html = r.get_data(as_text=True)
    assert r.status_code == 422 and all(x in html for x in ("Atelier Nord", "#7C2D12", "Mon texte", "exemple.com = en"))
    html = post(console, "/digest-portail/destinataires", {"mode": "all", "exclude": "robot@exemple.fr", "unsubscribe": "on", "redirect": "abîmé"}).get_data(as_text=True)
    assert "robot@exemple.fr" in html and "abîmé" in html and 'name="unsubscribe" checked' in html


SVG = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 50"><rect width="200" height="50" fill="#0F766E"/>%s</svg>'


@pytest.mark.parametrize("evil", [b"<script>alert(1)</script>", b'<image href="http://x.test/a.png"/>', b'<a xlink:href="file:///etc/passwd"/>', b'<g onload="x()"/>',
                                  b"<foreignObject/>", b'<rect style="fill:url(http://x.test/)"/>', b"<style>@import 'http://x.test/a.css';</style>"])
def test_logo_refuses_active_or_external_svg(evil):
    pytest.importorskip("PIL")
    with pytest.raises(config.ConfigError, match="code ou des références"):
        logotype.to_png(SVG % evil)


@pytest.mark.skipif(not __import__("shutil").which("rsvg-convert"), reason="rsvg-convert absent")
def test_plain_svg_becomes_png():
    pytest.importorskip("PIL")
    assert config.get("digest").check_png(logotype.to_png(SVG % b""))[0] > 100
    with pytest.raises(config.ConfigError):
        logotype.to_png(b'<!DOCTYPE svg [<!ENTITY x SYSTEM "file:///etc/passwd">]>' + SVG % b"<text>&x;</text>")


@pytest.mark.parametrize("bad", [b"", b"GIF89a", b"\x89PNG\r\n\x1a\nabc", b"<html>", b"x" * (logotype.MAX_UPLOAD + 1)])
def test_logo_refuses_other_files(bad):
    with pytest.raises(config.ConfigError):
        logotype.to_png(bad)


def test_png_check_refuses_extra_blocks():
    pytest.importorskip("PIL")
    section, png = config.get("digest"), logotype.to_png(image())
    import struct
    import zlib
    chunk = lambda kind, body: struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))  # noqa: E731
    for bad in (png + b"suite", png[:-12] + chunk(b"tEXt", b"a\0b") + png[-12:], png[:40] + b"\0" + png[41:], b"\x89PNG\r\n\x1a\n" + chunk(b"IEND", b"")):
        with pytest.raises(config.ConfigError):
            section.check_png(bad)


def test_preview_is_the_real_mail_in_its_own_sandbox(console):
    r = console.client.get("/digest-portail/apercu")
    csp = r.headers["Content-Security-Policy"]
    assert "default-src 'none'" in csp and "sandbox" in csp and "script" not in csp and r.headers["X-Frame-Options"] == "SAMEORIGIN"
    html = r.get_data(as_text=True)
    assert "Salon Industrie 2027" in html and "http" not in html.replace("http://www.w3.org/1999/xhtml", "")            # aucune ressource distante
    other = console.client.get("/digest-portail/presentation")
    assert other.headers["X-Frame-Options"] == "DENY" and "script-src 'self'" in other.headers["Content-Security-Policy"]
    draft = post(console, "/digest-portail/apercu", {"color": "#0F766E", "language": "fr", "langue": "en", "brand_name": "<b>ACME</b>"}).get_data(as_text=True)
    assert "&lt;b&gt;ACME" in draft and "Release" in draft and "#0F766E" in draft and not (console.tmp / "attente" / "digest-request.json").exists()
    assert "Couleur" in post(console, "/digest-portail/apercu", {"color": "x", "language": "fr"}).get_data(as_text=True)
    text = console.client.get("/digest-portail/apercu?format=texte&langue=fr")
    assert text.headers["Content-Type"].startswith("text/plain") and "Libérer : #" in text.get_data(as_text=True)


def test_test_mail_stays_inside_the_organisation(console):
    console.answers["spambuntu-digest test"] = {"ok": True, "message": "Résumé d'essai envoyé à moi@exemple.fr"}
    post(console, "/digest-portail/essai", {"adresse": "victime@gmail.com", "langue": "fr"})
    assert not [t for t in console.tools if t[1] == "test"]
    post(console, "/digest-portail/essai", {"adresse": "moi@exemple.fr", "langue": "en"})
    assert ["spambuntu-digest", "test", "--to", "moi@exemple.fr", "--lang", "en"] in console.tools


def test_send_now_starts_the_unit(console):
    post(console, "/digest-portail/envoyer")
    assert console.started == ["spambuntu-digest-now.service"]


def test_portal_form_and_revocation(console):
    data = {"enabled": "on", "public_url": "https://quarantaine.exemple.fr:8445", "port": "8445", "session_minutes": "30", "max_entries": "200", "page_messages": "on",
            "list_safe": "on", "forbidden": "sensible.fr", "revoke": "on"}
    assert post(console, "/digest-portail/portail", data).status_code == 302
    cfg = config.get("portal").validate(console.request("portal"))
    assert cfg["generation"] == 2 and cfg["pages"] == {"messages": True, "lists": False, "preferences": False, "report": False} and cfg["lists"]["forbidden"] == ["sensible.fr"]
    for bad in ({"public_url": "http://clair.fr"}, {"public_url": "https://x.fr/chemin"}, {"public_url": "https://u:p@x.fr"}, {"port": "8443"}):
        assert post(console, "/digest-portail/portail", {**data, **bad}).status_code == 422


def test_users_tab(console):
    console.answers["spambuntu-portalctl admin people"] = {"ok": True, "total": 1, "people": [{"address": "marie@exemple.fr", "safe": 2, "block": 0, "lang": "", "freq": "never", "last": None}]}
    html = console.client.get("/digest-portail/utilisateurs?q=mar").get_data(as_text=True)
    assert "marie@exemple.fr" in html and "Désinscrit" in html
    console.answers["spambuntu-portalctl admin person"] = {"ok": True, "address": "marie@exemple.fr", "aliases": [], "lists": {"safe": ["ami@x.test"], "block": []}, "concerned": True,
                                                           "prefs": {"lang": "", "freq": ""}, "last": None, "history": [{"at": 1, "action": "release", "qid": "A", "sender": "<i>", "via": "resume"}]}
    html = console.client.get("/digest-portail/utilisateurs?adresse=marie@exemple.fr").get_data(as_text=True)
    assert "ami@x.test" in html and "&lt;i&gt;" in html
    post(console, "/digest-portail/utilisateurs", {"adresse": "marie@exemple.fr", "liste": "safe", "entree": "ami@x.test", "operation": "retirer"})
    assert console.tools[-1] == ["spambuntu-portalctl", "admin", "set", "--recipient", "marie@exemple.fr", "--remove", "safe", "--entry", "ami@x.test", "--actor", "admin"]
    assert post(console, "/digest-portail/utilisateurs", {"adresse": "x;y"}).status_code == 400


# ------------------------------------------------------------------ quarantaine

QID = "AAAAAAAAAA1"


@pytest.fixture
def q(console):
    console.calls, console.shown = [], {
        "id": QID, "class": "admin", "danger": ["Hameçonnage"], "score": 14.0, "reject_limit": 15.0, "sender": "x@evil.test", "from_addr": "x@evil.test", "auth": False,
        "recipients": ["marie@exemple.fr", "paul@exemple.fr"], "served": {"paul@exemple.fr": "released"}, "size": 10, "arrived": 1, "headers": {k: "" for k in
        ("from", "to", "reply_to", "subject", "date", "message_id", "return_path")}, "symbols": [], "ai": "", "ai_flags": [], "rule": "inbound_phish", "folder": "hameconnage",
        "folder_name": "Hameçonnage", "folder_access": "admin", "class_scores": {}, "notes": [{"id": 1, "at": 1, "actor": "admin", "text": "<b>vu</b>"}],
        "preview": {"text": "", "truncated": False, "attachments": [], "links": [], "skipped": False}}

    def runner(args):
        console.calls.append(args)
        if args[0] == "show":
            return {"ok": True, "message": console.shown}
        if args[0] == "export":
            return {"ok": True, "data": base64.b64encode(b"Subject: x\r\n\r\n<script>").decode()}
        return {"ok": True, "message": "Fait"}

    console.app.config["QUARANTINE_RUNNER"] = runner
    return console


def test_message_page_offers_the_analyst_actions(q):
    html = q.client.get(f"/quarantaine/message/{QID}").get_data(as_text=True)
    assert "&lt;b&gt;vu&lt;/b&gt;" in html and "Télécharger (.eml)" in html and "Tout le domaine evil.test" in html and "(remis)" in html
    q.shown["from_addr"] = "x@gmail.com"
    assert "Tout le domaine" not in q.client.get(f"/quarantaine/message/{QID}").get_data(as_text=True)             # messagerie partagée


def test_original_is_downloaded_as_an_opaque_file_after_confirmation(q):
    assert post(q, f"/quarantaine/message/{QID}/original").status_code == 302 and not any(c[0] == "export" for c in q.calls)
    r = post(q, f"/quarantaine/message/{QID}/original", {"confirm": "on"})
    assert r.data.startswith(b"Subject: x") and r.headers["Content-Type"] == "application/octet-stream" and r.headers["Cache-Control"] == "no-store"
    assert r.headers["Content-Disposition"] == f'attachment; filename="quarantaine-{QID}.eml"' and r.headers["X-Content-Type-Options"] == "nosniff"
    assert q.client.get(f"/quarantaine/message/{QID}/original").status_code == 405


def test_folder_note_and_copy(q):
    post(q, f"/quarantaine/message/{QID}/classer", {"dossier": "spam"})
    assert q.calls[-1] == ["classify", QID, "--folder", "spam", "--actor", "admin"]
    post(q, f"/quarantaine/message/{QID}/classer", {"dossier": "spam", "lever": "on"})
    assert q.calls[-1] == ["classify", QID, "--folder", "spam", "--access", "user", "--confirm-danger", "--actor", "admin"]
    post(q, f"/quarantaine/message/{QID}/note", {"note": "Vu avec Marie"})
    assert q.calls[-1] == ["note", QID, "--text", "Vu avec Marie", "--actor", "admin"]
    post(q, f"/quarantaine/message/{QID}/copie", {"adresse": "soc@exemple.fr", "confirm": "on"})
    assert q.calls[-1] == ["forward", QID, "--to", "soc@exemple.fr", "--confirm-danger", "--actor", "admin"]
    before = len(q.calls)
    post(q, f"/quarantaine/message/{QID}/classer", {"dossier": "../x"})
    post(q, f"/quarantaine/message/{QID}/copie", {"adresse": "pas une adresse"})
    post(q, f"/quarantaine/message/{QID}/note", {"note": "  "})
    assert len(q.calls) == before and post(q, "/quarantaine/message/x;y/note", {"note": "a"}).status_code == 404


def test_release_for_some_recipients(q):
    post(q, "/quarantaine/release", {"queue_id": QID, "choix": "certains", "to": ["marie@exemple.fr", "x;y"], "learn": "0"})
    assert q.calls[-1] == ["release", QID, "--actor", "admin", "--to", "marie@exemple.fr"]
    before = len(q.calls)
    post(q, "/quarantaine/release", {"queue_id": QID, "choix": "certains"})
    assert len(q.calls) == before


def test_sender_goes_to_the_organisation_lists(q):
    post(q, f"/quarantaine/message/{QID}/expediteur", {"liste": "block", "portee": "domaine"})
    assert json.loads((q.mail_dir / "mail-request.json").read_text())["lists"] == {"block": ["evil.test"], "safe": []}
    post(q, f"/quarantaine/message/{QID}/expediteur", {"liste": "safe", "portee": "domaine"})
    assert json.loads((q.mail_dir / "mail-request.json").read_text())["lists"] == {"block": [], "safe": ["evil.test"]}     # jamais dans les deux
    q.shown["from_addr"] = "pdg@exemple.fr"
    post(q, f"/quarantaine/message/{QID}/expediteur", {"liste": "safe", "portee": "adresse"})
    q.shown["from_addr"] = "x@gmail.com"
    post(q, f"/quarantaine/message/{QID}/expediteur", {"liste": "block", "portee": "domaine"})
    assert json.loads((q.mail_dir / "mail-request.json").read_text())["lists"]["safe"] == ["evil.test"]                    # nos domaines et les domaines partagés sont refusés


def test_requests_queue(q):
    q.answers["spambuntu-portalctl admin requests"] = {"ok": True, "pending": 1, "requests": [{"id": 7, "rcpt": "marie@exemple.fr", "qid": QID, "kind": "reserved", "sender": "x@evil.test",
        "subject": "<img src=x>", "status": "pending", "at": 1, "approve": 0, "held": True, "class": "admin", "danger": ["Hameçonnage"], "score": 14.0, "folder_name": "Hameçonnage", "comment": ""}]}
    html = q.client.get("/quarantaine/demandes").get_data(as_text=True)
    assert "&lt;img src=x&gt;" in html and "Demandes (1)" in html and "confirme qu&#39;il est sans danger" in html.replace("'", "&#39;")
    q.answers["spambuntu-portalctl admin decide"] = {"ok": True, "message": "Fait"}
    post(q, "/quarantaine/demandes/7", {"verdict": "refuse", "commentaire": "Hameçonnage confirmé"})
    assert q.tools[-1] == ["spambuntu-portalctl", "admin", "decide", "--number", "7", "--verdict", "refuse", "--comment", "Hameçonnage confirmé", "--actor", "admin"]
    assert post(q, "/quarantaine/demandes/7", {"verdict": "autre"}).status_code == 404


def test_retention_form(q):
    q.app.config["QUARANTINE_RUNNER"] = lambda args: {"ok": True, "count": 3, "bytes": 2048, "expiring": 1, "next_expiry": 1800000000, "requests": 0, "expired": 1, "capped": 0, "over": False}
    html = q.client.get("/quarantaine/conservation").get_data(as_text=True)
    assert "Un dossier a-t-il sa propre durée" in html and 'name="jours_spam"' in html and "1 message(s) seraient supprimés" in html
    post(q, "/quarantaine/conservation", {"purge": "on", "days": "14", "reserved_days": "60", "max_mb": "2048", "jours_spam": "7", "jours_inconnu": "1"})
    assert config.get("quarantine").validate(q.request("quarantine")) == {"purge": True, "days": 14, "reserved_days": 60, "folders": {"spam": 7}, "max_mb": 2048}
    assert post(q, "/quarantaine/conservation", {"purge": "on", "days": "0", "reserved_days": "60", "max_mb": "2048"}).status_code == 422
    post(q, "/quarantaine/nettoyer")
    assert q.started[-1] == "spambuntu-quarantine-purge.service"
