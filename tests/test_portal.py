"""Portail des utilisateurs : accès, session, confirmation des liens, messages, listes, préférences, cloisonnement ; programme root associé."""
import hashlib
import inspect
import json
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

import portal_app
import portal_i18n
import spambuntu_config as config
import spambuntu_portalctl as ctl
import spambuntu_quarantine as quar
import spambuntu_tokens as tokens
import spambuntu_users as users
from spool import Spool, people, settings

KEY = bytes(range(32))
ME = "marie@exemple.fr"
QID = "AAAAAAAAAA1"


def conf(**kw):
    base = {"enabled": True, "public_url": "https://q.exemple.fr:8445", "pages": {"messages": True, "lists": True, "preferences": True, "report": True}, "request_link": True,
            "session_minutes": 30, "generation": 1, "language": "fr", "brand": {"name": "Exemple <SA>", "color": "#0F766E", "logo": False}}
    return {**base, **kw}


def message(**kw):
    return {"id": QID, "from": "<b>Pub</b> <pub@x.test>", "subject": "<img src=x onerror=alert(1)>", "arrived": 1_700_000_000, "size": 2048, "folder": "Spam", "score": 9.2, "expires": 1_702_000_000,
            "actions": ["release", "approve", "block", "delete"], "requested": False, "reasons": ["Envoi en masse."], "reasons_en": ["Bulk mailing."], **kw}


@pytest.fixture
def portal(tmp_path):
    (tmp_path / "portal.key").write_text(KEY.hex())
    (tmp_path / "portal.json").write_text(json.dumps(conf()))
    app = portal_app.create_app(str(tmp_path))
    app.calls, app.messages, app.result, app.lang = [], [message()], {}, "fr"

    def runner(program, args, timeout):
        app.calls.append([program, *args])
        user = {"recipient": args[3], "lang": app.lang, "prefs": {"lang": "", "freq": ""},
                "rights": {"safe": True, "block": True, "domains": True, "frequency": True, "unsubscribe": True, "digest": True, "approval": False}}
        what = args[1]
        if what in app.result:
            return {"user": user, **app.result[what]}
        return {"ok": True, "user": user, **{"messages": {"messages": app.messages, "total": len(app.messages), "blocked": 2, "reserved": []}, "act": {"message": "Message supprimé"},
                "message": {"message": {**app.messages[0], "from_addr": "pub@x.test", "auth": False, "single": True, "recipients": 1,
                                        "content": {"text": "<script>x</script>", "truncated": True, "attachments": [{"name": "<i>.pdf", "size": 9}]}}} if app.messages else {},
                "lists": {"lists": {"safe": ["ami@x.test"], "block": []}, "max_entries": 200, "entry": "ami@x.test"}, "prefs": {}, "link": {}}[what]}

    app.config["TOOL_RUNNER"] = runner
    app.dir = tmp_path
    app.browser = lambda: app.test_client()
    return app


HTTPS = {"base_url": "https://q.exemple.fr:8445"}


def enter(app, rcpt=ME, page="messages", generation=1, **kw):
    client = app.browser()
    r = client.get(f"/e/{tokens.sign(KEY, 'entree', [generation, rcpt, page], 3600)}", **HTTPS, **kw)
    return client, r


def form_token(client, path):
    return re.search(r'name="csrf_token" value="([0-9a-f]+)"', client.get(path, **HTTPS).get_data(as_text=True)).group(1)


def act_link(action="release", rcpt=ME, qid=QID, ttl=3600, generation=1, key=KEY):
    return f"/a/{tokens.sign(key, 'resume', [generation, action, qid, rcpt], ttl)}"


def acts(app):
    return [c for c in app.calls if c[2] == "act"]


# ------------------------------------------------------------------ accès et session

def test_link_opens_a_short_session_for_one_person(portal):
    client, r = enter(portal)
    assert r.status_code == 302 and r.headers["Location"].endswith("/messages")                               # le jeton quitte la barre d'adresse
    cookie = next(c for c in r.headers.getlist("Set-Cookie") if c.startswith("portail_session"))
    assert all(x in cookie for x in ("HttpOnly", "Secure", "SameSite=Lax", "Max-Age=1800"))
    html = client.get("/messages", **HTTPS).get_data(as_text=True)
    assert ME in html and portal.calls[-1] == ["spambuntu-portalctl", "user", "messages", "--recipient", ME]
    assert portal.browser().get("/messages", **HTTPS).headers["Location"].endswith("/?motif=session")
    assert enter(portal, page="preferences")[1].headers["Location"].endswith("/preferences")


def test_session_cannot_be_forged_extended_or_survive_a_revocation(portal):
    now = time.time()
    good = lambda **kw: tokens.sign(kw.get("key", KEY), kw.get("scope", "session"), [kw.get("generation", 1), ME, int(kw.get("started", now))], kw.get("ttl", 600))  # noqa: E731
    for value, ok in ((good(), True), (good(key=KEY[::-1]), False), (good(scope="entree"), False), (good(generation=2), False), (good(ttl=-5), False),
                      (good(started=now - 13 * 3600), False), ("x", False), ("", False)):
        client = portal.browser()
        client.set_cookie("portail_session", value, domain="q.exemple.fr", secure=True)
        assert (client.get("/messages", **HTTPS).status_code == 200) is ok, value[:20]
    client, _ = enter(portal)
    (portal.dir / "portal.json").write_text(json.dumps(conf(generation=2)))                                   # « Révoquer les accès »
    assert client.get("/messages", **HTTPS).status_code == 302
    assert enter(portal)[1].status_code == 400 and portal.browser().get(act_link(), **HTTPS).status_code == 400


def test_signing_out(portal):
    client, _ = enter(portal)
    token = form_token(client, "/messages")
    assert client.post("/sortie", data={"csrf_token": token}, **HTTPS).status_code == 302
    assert client.get("/messages", **HTTPS).status_code == 302


def test_closed_portal_and_closed_pages(portal):
    client, _ = enter(portal)
    (portal.dir / "portal.json").write_text(json.dumps(conf(pages={"messages": True, "lists": False, "preferences": False})))
    assert client.get("/listes", **HTTPS).status_code == 403 and client.get("/preferences", **HTTPS).status_code == 403 and client.get("/messages", **HTTPS).status_code == 200
    assert "Mes listes" not in client.get("/messages", **HTTPS).get_data(as_text=True)
    (portal.dir / "portal.json").write_text(json.dumps(conf(enabled=False)))
    before = len(portal.calls)
    assert client.get("/messages", **HTTPS).status_code == 403 and portal.browser().get(act_link(), **HTTPS).status_code == 400
    assert "fermé" in portal.browser().get("/", **HTTPS).get_data(as_text=True) and enter(portal)[1].status_code == 403 and len(portal.calls) == before


# ------------------------------------------------------------------ demande de lien

def test_asking_for_a_link_always_answers_the_same(portal):
    pages = []
    for address, result in ((ME, {"ok": True}), ("inconnu@exemple.fr", {"ok": False, "error": "x"}), ("x@gmail.com", {"ok": True})):
        portal.result["link"] = result
        client = portal.browser()
        r = client.post("/lien", data={"csrf_token": form_token(client, "/"), "adresse": address}, **HTTPS)
        pages.append((r.status_code, re.sub(r'value="[0-9a-f]{32}"', "", r.get_data(as_text=True))))
        assert portal.calls[-1] == ["spambuntu-portalctl", "user", "link", "--recipient", address, "--client", "127.0.0.1"] and address not in pages[-1][1]
    assert pages[0] == pages[1] == pages[2] and pages[0][0] == 200


def test_asking_for_a_link_is_limited_and_checked(portal):
    client = portal.browser()
    token = form_token(client, "/")
    ask = lambda a: client.post("/lien", data={"csrf_token": token, "adresse": a}, **HTTPS).status_code  # noqa: E731
    assert [ask(a) for a in ("", "x", "a b@exemple.fr", "--help", "x@exemple.fr;id")] == [422] * 5 and portal.calls == []
    assert [ask(ME) for _ in range(7)] == [200] * 6 + [429]
    assert client.post("/lien", data={"adresse": ME}, **HTTPS).status_code == 403
    portal.result["link"] = {"ok": True, "slow": True}                                          # limite tenue par le programme root, commune aux processus
    other = portal.browser()
    r = other.post("/lien", data={"csrf_token": form_token(other, "/"), "adresse": ME}, environ_overrides={"REMOTE_ADDR": "198.51.100.7"}, **HTTPS)
    assert r.status_code == 429 and "Trop de demandes" in r.get_data(as_text=True) and portal.calls[-1][-1] == "198.51.100.7"
    (portal.dir / "portal.json").write_text(json.dumps(conf(request_link=False)))
    assert ask(ME) == 403 and "adresse" not in portal.browser().get("/", **HTTPS).get_data(as_text=True).split("<main")[1].split("name=")[-1][:10]


# ------------------------------------------------------------------ liens d'action

def test_opening_an_action_link_does_nothing(portal):
    client, link = portal.browser(), act_link()
    for _ in range(3):
        r = client.get(link, **HTTPS)
        assert r.status_code == 200 and "Confirmer\u00a0: libérer ce message" in r.get_data(as_text=True)
    client.head(link, **HTTPS)
    assert acts(portal) == [] and r.headers["Cache-Control"] == "no-store" and r.headers["Referrer-Policy"] == "no-referrer"


def test_confirming_acts_once_with_the_token(portal):
    client, link = portal.browser(), act_link("block")
    assert client.post(link, **HTTPS).status_code == 403 and acts(portal) == []                               # sans jeton de formulaire
    r = client.post(link, data={"csrf_token": form_token(client, link)}, **HTTPS)
    assert r.status_code == 200 and "Message supprimé" in r.get_data(as_text=True)
    assert acts(portal) == [["spambuntu-portalctl", "user", "act", "--recipient", ME, "--id", QID, "--action", "block", "--via", "resume", "--token", hashlib.sha256(link[3:].encode()).hexdigest()]]
    portal.result["act"] = {"ok": False, "error": "Ce lien a déjà été utilisé"}
    r = client.post(link, data={"csrf_token": form_token(client, "/")}, **HTTPS)
    assert r.status_code == 409 and "déjà été utilisé" in r.get_data(as_text=True)


def test_two_links_open_at_the_same_time_both_work(portal):
    client = portal.browser()
    first, second = act_link("release"), act_link("delete")
    token = form_token(client, first)
    assert form_token(client, second) == token                                                                # le second onglet n'invalide pas le premier
    assert "SameSite=Lax" in next(c for c in portal.browser().get(first, **HTTPS).headers.getlist("Set-Cookie") if c.startswith("portail_csrf"))


def test_expired_forged_or_foreign_links_are_refused(portal):
    client = portal.browser()
    token = form_token(client, "/")
    payload, signature = act_link().removeprefix("/a/").split(".")
    other = act_link(rcpt="paul@exemple.fr").removeprefix("/a/").split(".")[0]
    bad = [act_link(ttl=-1), act_link(key=KEY[::-1]), f"/a/{other}.{signature}", f"/a/{payload}.{signature[:-1]}", "/a/x", "/a/a.b.c", act_link("format"),
           "/a/" + tokens.sign(KEY, "entree", [1, ME, "messages"], 60), "/a/" + tokens.sign(KEY, "session", [1, "release", QID, ME], 60)]
    for link in bad:
        assert client.get(link, **HTTPS).status_code == 400, link
        assert client.post(link, data={"csrf_token": token}, **HTTPS).status_code == 400, link
    assert portal.calls == [] and "expiré" in client.get(bad[0], **HTTPS).get_data(as_text=True)


# ------------------------------------------------------------------ pages

def test_dates_follow_the_digest_time_zone(portal):
    client, _ = enter(portal)
    (portal.dir / "portal.json").write_text(json.dumps(conf(timezone="Pacific/Noumea")))
    assert "15/11/2023 09:13" in client.get("/messages", **HTTPS).get_data(as_text=True)                      # 14/11 22:13 UTC
    (portal.dir / "portal.json").write_text(json.dumps(conf(timezone="Nulle/Part")))
    assert client.get("/messages", **HTTPS).status_code == 200


def test_message_text_is_never_active(portal):
    client, _ = enter(portal)
    for path in ("/messages", f"/messages/{QID}"):
        r = client.get(path, **HTTPS)
        html = r.get_data(as_text=True)
        assert r.status_code == 200 and "<img src=x" not in html and "&lt;img src=x" in html and "<b>Pub" not in html and "<script>x" not in html and "Exemple &lt;SA&gt;" in html
        assert "script-src 'self'" in r.headers["Content-Security-Policy"]
    assert "Envoi en masse." in html and "2 Ko" in html
    assert client.get("/messages/..%2Fetc", **HTTPS).status_code == 404 and client.get("/messages/x;id", **HTTPS).status_code == 404


def test_search_sort_and_pages(portal):
    portal.messages = [message(id=f"AAAAAAAAA{i:02d}", subject=f"Sujet {i:02d}", arrived=1_700_000_000 + i, score=i / 10) for i in range(30)]
    client, _ = enter(portal)
    page = lambda q="": client.get("/messages" + q, **HTTPS).get_data(as_text=True)  # noqa: E731
    assert "Sujet 29" in page() and "Sujet 03" not in page() and "Sujet 03" in page("?page=2") and "Page 2 / 2" in page("?page=99")
    assert "Sujet 07" in page("?q=sujet+07") and "Sujet 08" not in page("?q=sujet+07") and "Aucun message ne correspond" in page("?q=%3Cscript%3E")
    assert page("?tri=score").index("Sujet 29") < page("?tri=score").index("Sujet 20")


def test_bulk_actions(portal):
    client, _ = enter(portal)
    token = form_token(client, "/messages")
    send = lambda **kw: client.post("/messages/action", data={"csrf_token": token, **kw}, **HTTPS, follow_redirects=True).get_data(as_text=True)  # noqa: E731
    assert "2 message(s) traité(s)" in send(action="delete", id=["AAAAAAAAAA1", "BBBBBBBBBB2", "BBBBBBBBBB2"])
    assert [c[6] for c in acts(portal)] == ["AAAAAAAAAA1", "BBBBBBBBBB2"] and acts(portal)[0][3:5] == ["--recipient", ME]
    for bad in ({"action": "delete"}, {"action": "format", "id": "AAAAAAAAAA1"}, {"action": "delete", "id": "x;y"}):
        assert "Sélectionnez au moins un message" in send(**bad)
    assert len(acts(portal)) == 2
    portal.result["act"] = {"ok": False, "error": "Ce message n'est plus en quarantaine"}
    assert "n&#39;est plus en quarantaine" in send(action="release", id="AAAAAAAAAA1")


def test_lists_keep_a_refused_entry(portal):
    client, _ = enter(portal)
    token = form_token(client, "/listes")
    client.post("/listes", data={"csrf_token": token, "liste": "safe", "entree": "ami@x.test"}, **HTTPS)
    assert ["spambuntu-portalctl", "user", "lists", "--recipient", ME, "--add", "safe", "--entry", "ami@x.test"] in portal.calls
    client.post("/listes", data={"csrf_token": token, "liste": "block", "entree": "x@y.test", "operation": "retirer"}, **HTTPS)
    assert ["spambuntu-portalctl", "user", "lists", "--recipient", ME, "--remove", "block", "--entry", "x@y.test"] in portal.calls
    real = portal.config["TOOL_RUNNER"]
    portal.config["TOOL_RUNNER"] = lambda p, a, t: {"ok": False, "error": "« gmail.com » est partagé"} if "--add" in a else real(p, a, t)
    r = client.post("/listes", data={"csrf_token": token, "liste": "safe", "entree": "gmail.com"}, **HTTPS)
    assert r.status_code == 422 and 'value="gmail.com"' in r.get_data(as_text=True) and "partagé" in r.get_data(as_text=True)


def test_preferences(portal):
    client, _ = enter(portal)
    token = form_token(client, "/preferences")
    client.post("/preferences", data={"csrf_token": token, "langue": "en", "frequence": "weekly"}, **HTTPS)
    assert ["spambuntu-portalctl", "user", "prefs", "--recipient", ME, "--lang", "en", "--freq", "weekly"] in portal.calls
    client.post("/preferences", data={"csrf_token": token, "langue": "de; id", "frequence": "x"}, **HTTPS)
    assert portal.calls[-1] == ["spambuntu-portalctl", "user", "prefs", "--recipient", ME]


def test_english_pages_have_no_french_left(portal):
    portal.lang = "en"
    client, _ = enter(portal)
    french = re.compile(r"\b(messages retenus|Libérer|Supprimer|Bloquer|expéditeur|Reçu|Préférences|Retour|Vous|Votre|supprimé|Langue)\b")
    for path in ("/messages", f"/messages/{QID}", "/listes", "/preferences"):
        html = client.get(path, **HTTPS).get_data(as_text=True)
        assert '<html lang="en">' in html and not french.search(html), (path, french.search(html))
    html = portal.browser().get("/", **HTTPS, headers={"Accept-Language": "en-GB,en;q=0.9"}).get_data(as_text=True)
    assert "Open my held messages" in html and not french.search(html)


def test_program_answers_are_translated():
    t = lambda s: portal_i18n.translate(s, "en")  # noqa: E731
    assert t("Message libéré. x@y.fr est ajouté à votre liste sûre") == "Message released. x@y.fr is on your approved list"
    assert "not authenticated" in t("Message libéré. x@y.fr est ajouté à votre liste sûre, mais son domaine n'est pas authentifié : ses prochains messages pourront encore être retenus")
    assert t("2 message(s) traité(s), 1 refusé(s) : non") == "2 message(s) processed, 1 refused: non" and t("inconnu") == "inconnu" and portal_i18n.translate("Page", "fr") == "Page"


def test_every_portal_text_is_translated():
    """Chaque texte passé à t() dans les modèles existe en anglais."""
    missing = set()
    for path in (Path(portal_app.__file__).parent / "templates").glob("portail_*.html"):
        source = path.read_text(encoding="utf-8")
        found = re.findall(r"\bt\(\s*'((?:[^'\\]|\\.)*)'", source) + re.findall(r'\bt\(\s*"([^"]*)"', source)
        missing |= {x.replace("\\'", "'") for x in found} - set(portal_i18n.EN)
    assert not missing


def test_brand_is_served_without_inline_style(portal):
    css = portal.browser().get("/marque.css", **HTTPS)
    assert "#0F766E" in css.get_data(as_text=True) and css.mimetype == "text/css"
    (portal.dir / "portal.json").write_text(json.dumps(conf(brand={"color": "red;} body{display:none", "logo": True})))
    assert portal.browser().get("/marque.css", **HTTPS).get_data(as_text=True) == "" and portal.browser().get("/marque/logo.png", **HTTPS).status_code == 404
    (portal.dir / "logo.png").write_bytes(b"\x89PNG")
    assert portal.browser().get("/marque/logo.png", **HTTPS).mimetype == "image/png"


def test_missing_key_or_settings_fail_closed(tmp_path):
    client = portal_app.create_app(str(tmp_path)).test_client()
    assert client.get("/healthz").status_code == 200 and "fermé" in client.get("/").get_data(as_text=True)
    assert client.get(act_link()).status_code == 400 and client.get("/messages").status_code == 403


# ------------------------------------------------------------------ section

def test_portal_section_writes_only_what_the_portal_may_read():
    module = config.get("portal")
    digest = config.get("digest").validate({"brand": {"name": "ACME", "color": "#0F766E"}, "limits": {"notify": ["soc@exemple.fr"]}, "console_url": "https://gw.exemple.fr"})
    from types import SimpleNamespace
    plan = module.render(module.validate({"port": 9443, "public_url": "https://Q.exemple.fr/", "lists": {"forbidden": ["secret.fr"]}}), SimpleNamespace(sections={"digest": digest}))
    data = json.loads(plan.files["/etc/spambuntu-portal/portal.json"].text)
    assert data["public_url"] == "https://q.exemple.fr" and data["brand"] == {"name": "ACME", "color": "#0F766E", "logo": False} and "soc@" not in str(data) and "secret.fr" not in str(data)
    assert "PORTAL_BIND=0.0.0.0:9443\n" in plan.files["/etc/spambuntu-portal/portal.env"].text and plan.restart == {"spambuntu-portal.service": ["/etc/spambuntu-portal/portal.env"]}
    assert all(f.mode == 0o640 and f.owner == "root:spambuntu-portal" for f in plan.files.values())


# ------------------------------------------------------------------ listes personnelles

def change(tmp_path, kind, entry, add=True, cfg=None, rcpt=ME, who=None):
    return users.change_list(rcpt, kind, entry, add, cfg or settings(), tmp_path, tmp_path / "out.tsv", who or people())


def test_lists_are_stored_and_published(tmp_path):
    assert change(tmp_path, "safe", " Ami@Partenaire.fr ") == "ami@partenaire.fr"
    change(tmp_path, "block", "@pub.test")
    assert json.loads((tmp_path / "lists.json").read_text()) == {ME: {"safe": ["ami@partenaire.fr"], "block": ["pub.test"]}}
    assert (tmp_path / "lists.json").stat().st_mode & 0o777 == 0o600
    assert (tmp_path / "out.tsv").read_text().splitlines()[1:] == [f"{ME}\ts\tami@partenaire.fr", f"{ME}\tb\tpub.test"]
    change(tmp_path, "safe", "pub.test")                                                                     # change de liste
    assert users.read_lists(tmp_path)[ME] == {"safe": ["ami@partenaire.fr", "pub.test"], "block": []}
    for entry in ("ami@partenaire.fr", "pub.test"):
        change(tmp_path, "safe", entry, add=False)
    assert users.read_lists(tmp_path) == {}
    with pytest.raises(users.UserError, match="plus dans votre liste"):
        change(tmp_path, "safe", "pub.test", add=False)


@pytest.mark.parametrize("kind,entry,message", [
    ("safe", "gmail.com", "partagé"), ("safe", "co.uk", "partagé"), ("safe", "exemple.fr", "votre organisation"), ("safe", "pdg@exemple.fr", "votre organisation"),
    ("block", "x.exemple.fr", "votre organisation"), ("safe", "vip@sensible.fr", "n'autorise pas"), ("safe", "sous.sensible.fr", "n'autorise pas"), ("safe", "192.0.2.1", "ni une adresse"),
    ("safe", "a\tb@x.fr", "ni une adresse"), ("safe", "x@y.fr\nmarie@exemple.fr\ts\tz", "ni une adresse"), ("safe", "*", "ni une adresse"), ("safe", "fr", "ni une adresse"), ("autre", "x@y.fr", "inconnue"),
])
def test_lists_refuse_what_the_administrator_forbids(tmp_path, kind, entry, message):
    with pytest.raises(users.UserError, match=message):
        change(tmp_path, kind, entry, cfg=settings(portal={"lists": {"forbidden": ["sensible.fr"]}}))


def test_list_rights_apply_to_saved_entries_too(tmp_path):
    for entry in ("partenaire.fr", "ami@autre.fr", "x@gmail.com"):
        change(tmp_path, "safe", entry)
    lines = lambda **kw: (users.publish_lists(settings(portal={"lists": kw}), tmp_path, tmp_path / "out.tsv", people()), (tmp_path / "out.tsv").read_text())[1].count("\ts\t")  # noqa: E731
    assert (lines(), lines(domains=False), lines(forbidden=["partenaire.fr", "autre.fr"]), lines(safe=False)) == (3, 2, 1, 0)
    with pytest.raises(users.UserError, match="pleine"):
        change(tmp_path, "safe", "encore@x.fr", cfg=settings(portal={"lists": {"max_entries": 3}}))
    with pytest.raises(users.UserError, match="pas ouvert"):
        change(tmp_path, "block", "encore@x.fr", cfg=settings(portal={"lists": {"block": False}}))
    (tmp_path / "lists.json").write_text("{abîmé")
    with pytest.raises(users.UserError, match="abîmées"):
        change(tmp_path, "safe", "encore@x.fr")                                                             # rien n'est écrasé
    assert (tmp_path / "lists.json").read_text() == "{abîmé"


def test_lists_ignore_a_planted_symlink(tmp_path):
    (tmp_path / "secret.json").write_text('{"x@y.fr": {"safe": ["z@z.fr"]}}')
    (tmp_path / "lists.json").symlink_to(tmp_path / "secret.json")
    with pytest.raises(users.UserError):
        users.read_lists(tmp_path)


# ------------------------------------------------------------------ programme root

def with_defaults(function, **defaults):
    """La fonction, avec d'autres valeurs par défaut pour les paramètres que l'appelant n'a pas donnés."""
    signature = inspect.signature(function)

    def call(*args, **kwargs):
        given = signature.bind_partial(*args, **kwargs).arguments
        return function(*args, **kwargs, **{k: v for k, v in defaults.items() if k in signature.parameters and k not in given})
    return call


@pytest.fixture
def root(tmp_path, monkeypatch):
    """spambuntu-portalctl avec une file factice : mêmes chemins de code que sur l'appliance."""
    spool = Spool(tmp_path)
    spool.cfg, spool.who = settings(digest={"limits": {"approval": "none"}, "actions": {"request": True}}), people()
    monkeypatch.setattr(users, "STATE_DIR", tmp_path / "portal")
    monkeypatch.setattr(ctl.digest, "REPORTS", tmp_path / "absent")
    monkeypatch.setattr(users, "LISTS_OUT", tmp_path / "lists.tsv")
    monkeypatch.setattr(users, "load_settings", lambda *a: spool.cfg)
    monkeypatch.setattr(users, "People", lambda *a: spool.who)
    monkeypatch.setattr(quar, "open_index", lambda *a, **k: quar.qindex.Index(lambda ids: quar.read_batch(ids, spool), "v", tmp_path / "index.db", spool.hold))
    monkeypatch.setattr(quar, "folder_names", lambda: {"spam": "Spam"})
    monkeypatch.setattr(quar.events, "emit", lambda *a, **k: None)
    monkeypatch.setattr(quar, "audit", lambda *a, **k: None)
    for name in ("user_act", "excerpt", "lookup", "act"):
        monkeypatch.setattr(quar, name, with_defaults(getattr(quar, name), run=spool, inject=spool.inject))
    spool.cli = lambda *args: (ctl.main([str(a) for a in args]), json.loads(spool.capsys.readouterr().out))[1]
    return spool


@pytest.fixture
def cli(root, capsys):
    root.capsys = capsys
    return root


def test_messages_shown_to_a_user(cli):
    cli.add("AAAAAAA001", subject="Promo")
    cli.add("AAAAAAA002", subject="Piège", symbols=("PHISHED_X(5.00)[]",))
    cli.add("AAAAAAA003", rcpts=("paul@exemple.fr",), subject="À Paul")
    out = cli.cli("user", "messages", "--recipient", ME)
    assert [m["subject"] for m in out["messages"]] == ["Promo"] and out["blocked"] == 1 and out["reserved"] == [] and "Piège" not in json.dumps(out, ensure_ascii=False)
    assert out["messages"][0]["actions"] == ["release", "approve", "block", "delete"] and out["user"]["rights"]["approval"] is False
    assert "symbols" not in out["messages"][0] and "danger" not in out["messages"][0]
    cli.add("AAAAAAA004", subject="En cours d'analyse", folder="analyse", access="admin")
    assert cli.cli("user", "messages", "--recipient", ME)["blocked"] == 1                                    # son sort n'est pas décidé : pas « bloqué »
    cli.cfg.digest["content"]["reserved"] = "list"
    assert [(m["subject"], m["actions"]) for m in cli.cli("user", "messages", "--recipient", ME)["reserved"]] == [("Piège", ["request"])]
    assert "examiné par l'administrateur" in cli.cli("user", "message", "--recipient", ME, "--id", "AAAAAAA002")["error"]
    other, absent = (cli.cli("user", "message", "--recipient", ME, "--id", qid)["error"] for qid in ("AAAAAAA003", "ZZZZZZZ999"))
    assert other == absent and "n'est plus en quarantaine" in absent                                          # un identifiant deviné n'apprend rien
    assert cli.cli("user", "message", "--recipient", ME, "--id", "AAAAAAA001")["message"]["content"]["text"] == "Bonjour"


def test_a_digest_link_needs_its_fingerprint(cli):
    cli.add("AAAAAAA001")
    act = lambda *more: cli.cli("user", "act", "--recipient", ME, "--id", "AAAAAAA001", "--action", "delete", "--via", "resume", *more)  # noqa: E731
    assert "pas valide" in act()["error"] and "pas valide" in act("--token", "x")["error"] and cli.ids() == ["AAAAAAA001"]
    assert act("--token", "a" * 64)["ok"] and "déjà été utilisé" in act("--token", "a" * 64)["error"]


def test_user_commands_are_refused_outside_the_protected_domains(cli):
    for rcpt in ("x@gmail.com", "x;y@exemple.fr", ""):
        assert not cli.cli("user", "messages", "--recipient", rcpt)["ok"]
    cli.cfg.portal["enabled"] = False
    assert "fermé" in cli.cli("user", "messages", "--recipient", ME)["error"]


def test_administrator_decides_on_requests(cli, monkeypatch):
    refusals = []
    monkeypatch.setattr(ctl.digest, "send_refusal", lambda s, r, c, *a: refusals.append((r["rcpt"], c)) or True)
    for qid in ("AAAAAAA001", "AAAAAAA002", "AAAAAAA003"):
        cli.add(qid, rcpts=(ME, "paul@exemple.fr"), symbols=("R_SPF_ALLOW(-0.20)[]",))
    cli.cfg.digest["limits"]["approval"] = "all"
    for qid in ("AAAAAAA001", "AAAAAAA002", "AAAAAAA003"):
        assert cli.cli("user", "act", "--recipient", ME, "--id", qid, "--action", "approve")["requested"]
    rows = cli.cli("admin", "requests")["requests"]
    assert [r["qid"] for r in rows] == ["AAAAAAA001", "AAAAAAA002", "AAAAAAA003"] and all(r["held"] for r in rows)
    out = cli.cli("admin", "decide", "--number", rows[0]["id"], "--verdict", "accept", "--actor", "admin")
    assert "liste sûre" in out["message"] and cli.copies[0][1] == [ME] and users.read_lists()[ME]["safe"] == ["pub@shop.test"]        # Paul n'est pas servi
    out = cli.cli("admin", "decide", "--number", rows[1]["id"], "--verdict", "refuse", "--actor", "admin", "--comment", "Hameçonnage\nX")
    assert "refusée" in out["message"] and refusals == [(ME, "Hameçonnage X")]
    assert "déjà été traitée" in cli.cli("admin", "decide", "--number", rows[1]["id"], "--verdict", "accept", "--actor", "admin")["error"]
    (cli.hold / "AAAAAAA003").unlink()
    assert not cli.cli("admin", "decide", "--number", rows[2]["id"], "--verdict", "accept", "--actor", "admin")["ok"]
    assert [r["status"] for r in cli.cli("admin", "requests", "--closed")["requests"]].count("expired") == 1 and cli.cli("admin", "requests")["pending"] == 0


def test_a_dangerous_request_needs_an_explicit_confirmation(cli):
    cli.add("AAAAAAA001", symbols=("PHISHED_X(5.00)[]",))
    cli.cli("user", "act", "--recipient", ME, "--id", "AAAAAAA001", "--action", "request")
    number = cli.cli("admin", "requests")["requests"][0]["id"]
    assert "confirmez" in cli.cli("admin", "decide", "--number", number, "--verdict", "accept", "--actor", "admin")["error"] and cli.cli("admin", "requests")["pending"] == 1
    assert cli.cli("admin", "decide", "--number", number, "--verdict", "accept", "--actor", "admin", "--confirm-danger")["ok"] and cli.released == ["AAAAAAA001"]


def test_asking_for_a_link_takes_the_same_time_and_says_nothing(cli, monkeypatch):
    monkeypatch.setattr(ctl, "LINK_DELAY", 0.2)
    answers, sent = [], []
    monkeypatch.setattr(ctl.digest, "send_link", lambda s, a, *r: sent.append(a) or (_ for _ in ()).throw(RuntimeError("panne")) if a.startswith("panne") else sent.append(a))
    for address in (ME, "x@gmail.com", "panne@exemple.fr"):
        start = time.monotonic()
        answers.append((cli.cli("user", "link", "--recipient", address), round(time.monotonic() - start, 1)))
    assert answers[0] == answers[1] == answers[2] and answers[0][0] == {"ok": True}


def test_a_few_addresses_cannot_keep_everybody_out(cli, tmp_path):
    """Quelques adresses IP qui inventent des boîtes n'empêchent pas une personne connue de recevoir son lien."""
    with users.Store(tmp_path / "s.db") as store:
        for i in range(400):
            ip = f"203.0.113.{i % 5}" if i % 2 else f"2001:db8:0:{i % 5}::{i:x}"
            if store.allow_client(ip, 1000):
                store.allow_link(f"inventee{i}@exemple.fr", 1000)
        assert store.value("SELECT COUNT(*) FROM links") <= 10 * users.LINKS_PER_LAN
        for i in range(users.LINKS_UNKNOWN_PER_HOUR):
            store.allow_link(f"autre{i}@exemple.fr", 1000)
        assert not store.allow_link("jamais-vue@exemple.fr", 1000)                               # plafond des adresses inventées
        assert store.allow_link("paul@exemple.fr", 1000, known=True)                             # annuaire
        store.set_prefs("lea@exemple.fr", "fr", now=900)
        assert [store.allow_link("lea@exemple.fr", 1000) for _ in range(4)] == [True, True, True, False]      # déjà venue ; trois par heure
        assert store.allow_link("jamais-vue@exemple.fr", 1000 + 3700)


def test_requests_are_counted_by_client(cli, tmp_path):
    assert users.client_key("8.8.8.8") == ("8.8.8.8", users.LINKS_PER_CLIENT) == users.client_key("::ffff:8.8.8.8")
    assert users.client_key("2a01:e0a::1")[0] == users.client_key("2a01:e0a::ffff:1")[0] == "2a01:e0a::/64"
    assert users.client_key("10.1.2.3") == ("10.1.2.3", users.LINKS_PER_LAN) and users.client_key("x' OR 1") == ("?", users.LINKS_PER_LAN)
    with users.Store(tmp_path / "s.db") as store:
        assert sum(store.allow_client("8.8.8.8", 1000 + i) for i in range(60)) == users.LINKS_PER_CLIENT
        assert store.allow_client("8.8.4.4", 1100) and store.allow_client("8.8.8.8", 5000)


def test_a_slow_answer_never_depends_on_the_mailbox(cli, monkeypatch):
    monkeypatch.setattr(ctl, "LINK_DELAY", 0.0)
    sent = []
    monkeypatch.setattr(ctl.digest, "send_link", lambda s, a, *r: sent.append(a))
    monkeypatch.setattr(users, "LINKS_PER_CLIENT", 2)
    answers = [cli.cli("user", "link", "--recipient", a, "--client", "8.8.8.8") for a in (ME, "x@gmail.com", ME, "x@gmail.com", "inconnu@exemple.fr")]
    assert answers == [{"ok": True}] * 2 + [{"ok": True, "slow": True}] * 3 and sent == [ME, "x@gmail.com"]


def test_report_uses_the_reports_program(cli, tmp_path, monkeypatch):
    cli.add("AAAAAAA001")
    assert "report" not in cli.cli("user", "messages", "--recipient", ME)["messages"][0]["actions"]           # commande absente : pas de bouton
    program = tmp_path / "reports"
    program.write_text('#!/bin/sh\necho "$@" > ' + str(tmp_path / "args") + '\necho \'{"ok": true, "message": "Merci"}\'\n')
    program.chmod(0o755)
    monkeypatch.setattr(ctl.digest, "REPORTS", program)
    assert "report" in cli.cli("user", "messages", "--recipient", ME)["messages"][0]["actions"]
    assert cli.cli("user", "act", "--recipient", ME, "--id", "AAAAAAA001", "--action", "report")["message"] == "Merci"
    assert (tmp_path / "args").read_text().split() == ["submit", "--recipient", ME, "--qid", "AAAAAAA001", "--source", "portail"] and cli.ids() == ["AAAAAAA001"]


def test_administrator_sees_and_corrects_a_user(cli):
    cli.cli("user", "lists", "--recipient", ME, "--add", "safe", "--entry", "ami@x.fr")
    cli.cli("user", "prefs", "--recipient", ME, "--lang", "en", "--freq", "weekly")
    assert cli.cli("admin", "people", "--search", "ami@")["people"][0]["safe"] == 1 and cli.cli("admin", "people", "--search", "zzz")["people"] == []
    out = cli.cli("admin", "set", "--recipient", ME, "--actor", "admin", "--remove", "safe", "--entry", "ami@x.fr", "--freq", "all", "--lang", "")
    assert out["lists"]["safe"] == [] and out["prefs"] == {"lang": "", "freq": "all"} and out["history"][0]["action"] == "add:safe"




# ------------------------------------------------------------------ module Rspamd

@pytest.mark.skipif(not shutil.which("lua5.1"), reason="lua5.1 absent")
def test_personal_lists_library_in_lua():
    root_dir = Path(__file__).resolve().parents[1]
    res = subprocess.run(["lua5.1", str(root_dir / "tests/lua/userlists_lib_test.lua"), str(root_dir / "appliance/mail/rspamd/userlists_lib.lua")], capture_output=True, text=True)
    assert res.returncode == 0, res.stdout + res.stderr
