"""Résumé de quarantaine : horaires, choix des messages et des destinataires, composition, liens, minuterie, reprise de la 0.3.0."""
import email
import email.policy
import json
import re
from datetime import datetime
from zoneinfo import ZoneInfo

import pytest

import spambuntu_config as config
import spambuntu_digest as dg
import spambuntu_digest_mail as letters
import spambuntu_mail as mail
import spambuntu_schedule as schedule
import spambuntu_tokens as tokens
import spambuntu_users as users
from spool import NOW, people, settings
from test_mail import mailweb  # noqa: F401  (fixture)
from test_webui import auth, csrf, web  # noqa: F401  (fixtures)

SECRET = "console-secret"
KEY = bytes(range(32))


def item(i="AAAAAAAAAA1", rcpts=("moi@exemple.fr",), score=9.0, arrived=NOW - 3600, **kw):
    d = {"id": i, "sender": "pub@x.test", "recipients": list(rcpts), "size": 100, "arrived": arrived, "subject": "Offre", "from": "Pub <pub@x.test>", "from_addr": "pub@x.test",
         "score": score, "symbols": ["QTEST"], "ai": "", "ai_flags": [], "class": "user", "danger": [], "folder": "spam", "folder_name": "Spam", "served": {}, "why": [], "auth": True}
    d.update(kw)
    return d


def risky(i="CCCCCCCCCC3", **kw):
    return item(i, **{"class": "admin", "danger": ["Hameçonnage"], "subject": "Virement urgent", "folder": "hameconnage", **kw})


@pytest.fixture(autouse=True)
def no_reports_program(monkeypatch, tmp_path):
    """Le bouton « Signaler » dépend d'un programme installé sur l'appliance : absent ici, quelle que soit la machine de test."""
    monkeypatch.setattr(digest, "REPORTS", tmp_path / "absent")


@pytest.fixture
def store(tmp_path):
    with users.Store(tmp_path / "state.db") as s:
        yield s


class Post:
    """Envoi factice : garde les messages, échoue pour les adresses de `down`."""

    def __init__(self):
        self.sent, self.down = [], set()

    def __call__(self, msg):
        if msg["To"] in self.down:
            return False
        self.sent.append(email.message_from_bytes(msg.as_bytes(), policy=email.policy.default))
        return True

    def to(self):
        return [m["To"] for m in self.sent]

    def text(self, i=-1):
        return self.sent[i].get_body(("plain",)).get_content()

    def html(self, i=-1):
        return self.sent[i].get_body(("html",)).get_content()


@pytest.fixture
def post():
    return Post()


def run(cfg, items, store, post, now=NOW, who=None, **kw):
    kw.setdefault("links", dg.PortalLinks("https://q.exemple.fr:8445", KEY, 1, 72, now))
    return dg.send_all(cfg, items, store, who or people(), now, sender=post, **kw)


# ----------------------------------------------------------------------------- horaires

PARIS = ZoneInfo("Europe/Paris")


def at(*args):
    return datetime(*args, tzinfo=PARIS).timestamp()


def plan(**kw):
    return {"times": ["07:30"], "days": [0, 1, 2, 3, 4, 5, 6], "skip_holidays": False, "alsace": False, "timezone": "Europe/Paris", **kw}


def test_french_holidays():
    assert schedule.easter(2026).isoformat() == "2026-04-05" and schedule.easter(2027).isoformat() == "2027-03-28" and schedule.easter(2000).isoformat() == "2000-04-23"
    names = {d.isoformat(): n for d, n in schedule.holidays(2026).items()}
    assert names["2026-04-06"] == "Lundi de Pâques" and names["2026-05-14"] == "Ascension" and names["2026-05-25"] == "Lundi de Pentecôte" and len(names) == 11
    assert len(schedule.holidays(2026, True)) == 13 and "Vendredi saint" in schedule.holidays(2026, True).values()


def test_several_times_a_day_weekdays_and_holidays():
    p = plan(times=["07:30", "12:00", "17:45"], days=[0, 1, 2, 3, 4], skip_holidays=True)
    assert schedule.next_slot(p, at(2026, 12, 24, 13, 0)) == at(2026, 12, 24, 17, 45)
    assert schedule.next_slot(p, at(2026, 12, 24, 18, 0)) == at(2026, 12, 28, 7, 30)                       # Noël (vendredi), puis le week-end
    assert schedule.previous_slot(p, at(2026, 12, 27, 9, 0)) == at(2026, 12, 24, 17, 45)
    assert schedule.next_slot(plan(times=["07:30"]), at(2026, 12, 24, 18, 0)) == at(2026, 12, 25, 7, 30)


def test_due_runs_once_per_slot_and_catches_up_only_recent_ones():
    p = plan(times=["07:30", "12:00"])
    first = at(2026, 11, 10, 7, 30)
    assert schedule.due(p, at(2026, 11, 9, 12, 0), first + 10) == first
    assert schedule.due(p, first, first + 300) is None
    assert schedule.due(p, first, at(2026, 11, 10, 12, 1)) == at(2026, 11, 10, 12, 0)
    assert schedule.due(p, at(2026, 11, 8, 12, 0), at(2026, 11, 10, 11, 0)) == first                        # passerelle redémarrée : un seul envoi, le dernier manqué
    assert schedule.due(p, at(2026, 11, 8, 12, 0), at(2026, 11, 10, 6, 59)) is None                         # trop vieux
    assert schedule.due(p, None, first + 10) is None


def test_slots_keep_the_local_time_across_clock_changes():
    for day in ((2026, 3, 28), (2026, 3, 29), (2026, 10, 25), (2026, 10, 26)):
        assert schedule.slots_of(plan(), datetime(*day).date(), PARIS) == [at(*day, 7, 30)]
    assert schedule.next_slot(plan(timezone="America/Martinique"), at(2026, 7, 1, 0, 0)) == datetime(2026, 7, 1, 7, 30, tzinfo=ZoneInfo("America/Martinique")).timestamp()
    assert schedule.valid_zone("") and not schedule.valid_zone("../etc/passwd") and not schedule.valid_zone("Europe/Nulle_Part")


# ----------------------------------------------------------------------------- minuterie, horloge simulée

def test_a_simulated_week_sends_exactly_the_planned_digests(store, post):
    cfg = settings(digest={"schedule": plan(times=["07:30", "12:00", "17:45"], days=[0, 1, 2, 3, 4], skip_holidays=True), "when": "pending"})
    start, sent = at(2026, 12, 21, 0, 0), []                                                               # du lundi 21 au dimanche 27 décembre
    arrivals = [item(f"AAAAAAAA{d}{h:02d}", arrived=start + d * 86400 + h * 3600) for d in range(7) for h in (6, 11, 16)]
    now = start
    while now < start + 7 * 86400:
        before = len(post.sent)
        dg.tick(cfg, lambda: ([m for m in arrivals if m["arrived"] <= now], 0), store, people(), now, post, dg.PortalLinks("https://q", KEY, 1, 72, now))
        if len(post.sent) > before:
            sent.append(datetime.fromtimestamp(now, PARIS).strftime("%a %H:%M"))
        now += 300
    assert sent == [f"{d} {t}" for d in ("Mon", "Tue", "Wed", "Thu") for t in ("07:30", "12:00", "17:45")]


def test_activation_never_sends_a_past_slot(store, post):
    cfg, load = settings(), lambda: ([item()], 0)
    now = at(2026, 11, 10, 7, 31)
    assert dg.tick(cfg, load, store, people(), now, post, letters.Links()) == {"requests": 0} and post.sent == []
    dg.tick(cfg, load, store, people(), now + 300, post, letters.Links())
    assert post.sent == []
    off = settings(digest={"enabled": False})
    dg.tick(off, load, store, people(), now + 600, post, letters.Links())
    assert store.get_meta("last_slot") == ""                                                              # réactivé plus tard : même prudence


def test_a_failed_delivery_is_retried_without_doubling_the_others(store, post):
    cfg = settings(digest={"schedule": plan()})
    slot = at(2026, 11, 10, 7, 30)
    items = [item("AAAAAAAAAA1", ("a@exemple.fr",), arrived=slot - 60), item("BBBBBBBBBB2", ("b@exemple.fr",), arrived=slot - 60)]
    store.set_meta("last_slot", slot - 86400)
    post.down = {"b@exemple.fr"}
    tick = lambda now: dg.tick(cfg, lambda: (items, 0), store, people(), now, post, letters.Links())  # noqa: E731
    assert tick(slot)["failed"] == 1 and post.to() == ["a@exemple.fr"]
    post.down = set()
    tick(slot + 300)
    tick(slot + 600)
    assert post.to() == ["a@exemple.fr", "b@exemple.fr"]


# ----------------------------------------------------------------------------- qui reçoit quoi

def test_each_recipient_gets_only_their_messages(store, post):
    items = [item("AAAAAAAAAA1", ("a@exemple.fr",), subject="Un"), item("BBBBBBBBBB2", ("b@exemple.fr", "A@exemple.fr"), subject="Deux"), item("CCCCCCCCCC3", ("ext@autre.test",))]
    report = run(settings(), items, store, post)
    assert post.to() == ["a@exemple.fr", "b@exemple.fr"] and report == {"recipients": 2, "messages": 3, "failed": 0}
    assert "Un" in post.text(0) and "Deux" in post.text(0) and "Un\n" not in post.text(1) and "Deux" in post.text(1)


def test_messages_already_served_are_not_listed(store, post):
    run(settings(), [item(rcpts=("a@exemple.fr", "b@exemple.fr"), served={"a@exemple.fr": "released"})], store, post)
    assert post.to() == ["b@exemple.fr"]


def test_no_duplicate_and_reminder(store, post):
    cfg, old = settings(), [item("AAAAAAAAAA1", subject="Ancien")]
    run(cfg, old, store, post)
    run(cfg, old, store, post, now=NOW + 600)
    assert len(post.sent) == 1
    run(cfg, [*old, item("DDDDDDDDDD4", subject="Neuf")], store, post, now=NOW + 1200)
    assert len(post.sent) == 2 and "Neuf" in post.text() and "Ancien" not in post.text()
    run(settings(digest={"content": {"reminder": True}}), [*old, item("EEEEEEEEEE5", subject="Encore")], store, post, now=NOW + 1800)
    assert "Déjà signalés, toujours retenus" in post.text() and "Ancien" in post.text() and post.text().index("Encore") < post.text().index("Ancien")
    run(settings(digest={"content": {"reminder": True}}), old, store, post, now=NOW + 2400)
    assert len(post.sent) == 3                                                                            # un rappel seul ne déclenche rien
    run(settings(digest={"when": "pending"}), old, store, post, now=NOW + 3000)
    assert len(post.sent) == 4 and "Ancien" in post.text()


def test_period(store, post):
    items = [item("AAAAAAAAAA1", subject="Hier", arrived=NOW - 30 * 3600), item("BBBBBBBBBB2", subject="Vieux", arrived=NOW - 20 * 86400)]
    for period, shown in (("24h", []), ("48h", ["Hier"]), ("last", ["Hier"]), ("all", ["Hier", "Vieux"])):
        cfg = settings(digest={"period": period})
        found = dg.prepare(cfg, items, store, people(), NOW)
        assert sorted(m["subject"] for x in found for m in x.fresh) == shown, period


def test_always_writes_to_known_people_even_without_message(store, post):
    who = people({"marie@exemple.fr": {}, "ext@autre.test": {}})
    run(settings(digest={"when": "always"}), [], store, post, who=who)
    assert post.to() == ["marie@exemple.fr"] and post.sent[0]["Subject"] == "Aucun message en quarantaine" and "Aucun message ne vous attend" in post.text()


def test_domains_groups_and_exclusions(store, monkeypatch):
    who = people()
    monkeypatch.setattr(users, "group_members", lambda g: {"a@exemple.fr", "c@exemple.fr"} if g == "direction" else set())
    items = [item(f"AAAAAAAAA{i}", (a,)) for i, a in enumerate(("a@exemple.fr", "b@exemple.fr", "c@exemple.fr", "d@filiale.fr"), 10)]
    chosen = lambda **kw: [x.to for x in dg.prepare(settings(("exemple.fr", "filiale.fr"), digest={"recipients": kw}), items, store, who, NOW)]  # noqa: E731
    assert chosen() == ["a@exemple.fr", "b@exemple.fr", "c@exemple.fr", "d@filiale.fr"]
    assert chosen(mode="selected", domains=["filiale.fr"], groups=["direction"]) == ["a@exemple.fr", "c@exemple.fr", "d@filiale.fr"]
    assert chosen(exclude=["groupe:direction", "filiale.fr"]) == ["b@exemple.fr"] and chosen(exclude=["b@exemple.fr", "exemple.fr"]) == ["d@filiale.fr"]


def test_shared_mailbox_goes_to_its_manager(store, post):
    cfg = settings(digest={"recipients": {"redirect": [{"from": "contact@exemple.fr", "to": "marie@exemple.fr"}, {"from": "fuite@exemple.fr", "to": "x@dehors.test"}]}})
    run(cfg, [item(rcpts=("contact@exemple.fr",)), item("BBBBBBBBBB2", ("fuite@exemple.fr",))], store, post)
    assert post.to() == ["marie@exemple.fr"] and "Boîte concernée : contact@exemple.fr" in post.text()                 # jamais vers l'extérieur
    token = re.search(r"/a/(\S+)", post.text()).group(1)
    assert tokens.verify(KEY, "resume", token, 4, NOW)[3] == "contact@exemple.fr"                                      # les liens agissent pour la boîte


def test_aliases_are_grouped_under_the_main_address(store, post):
    who = people({"marie@exemple.fr": {"aliases": ["m.durand@exemple.fr"]}})
    run(settings(), [item("AAAAAAAAAA1", ("marie@exemple.fr",)), item("BBBBBBBBBB2", ("m.durand@exemple.fr",))], store, post, who=who)
    assert post.to() == ["marie@exemple.fr"] and post.sent[0]["Subject"].startswith("2 message")


def test_user_frequency(store, post):
    cfg = settings(digest={"schedule": plan(), "recipients": {"unsubscribe": True}})
    monday = at(2026, 11, 9, 7, 30)
    for box, freq in (("jour@exemple.fr", "daily"), ("semaine@exemple.fr", "weekly"), ("jamais@exemple.fr", "never")):
        store.set_prefs(box, freq=freq, digest=cfg.digest)
    boxes = ("jamais@exemple.fr", "jour@exemple.fr", "semaine@exemple.fr", "tout@exemple.fr")
    got = []
    for n, now in enumerate((monday, monday + 4 * 3600, monday + 86400, monday + 7 * 86400)):
        before = len(post.sent)
        run(cfg, [item(f"AAAAAAAA{n}{i}Z", (b,), arrived=now - 60) for i, b in enumerate(boxes)], store, post, now=now)
        got.append(sorted(a.split("@")[0] for a in post.to()[before:]))
    assert got == [["jour", "semaine", "tout"], ["tout"], ["jour", "tout"], ["jour", "semaine", "tout"]]
    locked = settings(digest={"recipients": {"frequency": False, "unsubscribe": False}})
    assert dg.wants("x", locked, {"freq": "weekly"}, NOW, NOW) and dg.wants("x", locked, {"freq": "never"}, NOW, NOW)      # choix retirés par l'administrateur
    for freq in ("never", "daily"):
        with pytest.raises(users.UserError):
            store.set_prefs("x@exemple.fr", freq=freq, digest=locked.digest)


# ----------------------------------------------------------------------------- messages réservés

def test_reserved_messages_follow_the_setting(store, post):
    items = [item(), risky()]
    for reserved, present, absent in (("none", [], ["bloqué", "Virement"]), ("count", ["1 autre message a été bloqué"], ["Virement"]), ("list", ["Virement urgent"], [])):
        cfg = settings(digest={"content": {"reserved": reserved}})
        letter = dg.prepare(cfg, items, store, people(), NOW)[0]
        for text in (letters.render_text(letter, cfg.digest, dg.PortalLinks("https://q", KEY, 1, 72, NOW)), letters.render_html(letter, cfg.digest, dg.PortalLinks("https://q", KEY, 1, 72, NOW))):
            assert all(p in text for p in present) and not any(a in text for a in absent), reserved
    assert not dg.prepare(settings(), [risky()], store, people(), NOW)                                      # rien à gérer : pas de résumé
    assert dg.prepare(settings(digest={"content": {"reserved": "list"}}), [risky()], store, people(), NOW)


def test_a_message_under_analysis_is_not_announced(store):
    waiting = {**risky(), "folder": "analyse"}
    for reserved in ("count", "list"):
        cfg = settings(digest={"content": {"reserved": reserved}})
        assert not dg.prepare(cfg, [waiting], store, people(), NOW)
        assert dg.prepare(cfg, [item(), waiting], store, people(), NOW)[0].reserved == []
    assert dg.prepare(settings(digest={"content": {"reserved": "list"}}), [{**waiting, "folder": "sandbox"}], store, people(), NOW)      # gardé par le sandbox : annoncé


def test_no_action_ever_links_to_a_dangerous_message(store):
    cfg = settings(digest={"content": {"reserved": "list"}, "actions": {"request": True}})
    letter = dg.prepare(cfg, [risky(), item("BBBBBBBBBB2", score=11.0)], store, people(), NOW)[0]              # le second dépasse le score libérable
    verbs = [tokens.verify(KEY, "resume", t, 4, NOW)[1] for t in re.findall(r"/a/([\w.-]+)", letters.render_text(letter, cfg.digest, dg.PortalLinks("https://q", KEY, 1, 72, NOW)))]
    assert letter.fresh == [] and verbs == ["request", "request"]


# ----------------------------------------------------------------------------- composition

def test_links_are_signed_personal_and_limited_in_time(store, post):
    run(settings(), [item()], store, post)
    found = re.findall(r"https://q\.exemple\.fr:8445/(\w)/([\w.-]+)", post.text())
    acts = [tokens.verify(KEY, "resume", t, 4, NOW + 71 * 3600) for kind, t in found if kind == "a"]
    assert [a[1] for a in acts] == ["release", "approve", "block", "delete"] and all(a[0] == "1" and a[2:] == ["AAAAAAAAAA1", "moi@exemple.fr"] for a in acts)
    assert [tokens.verify(KEY, "entree", t, 3, NOW)[1:] for kind, t in found if kind == "e"] == [["moi@exemple.fr", "messages"], ["moi@exemple.fr", "preferences"]]
    with pytest.raises(tokens.TokenError, match="expiré"):
        tokens.verify(KEY, "resume", found[0][1], 4, NOW + 73 * 3600)
    html_links = set(re.findall(r'href="(https://[^"]+)"', post.html()))
    assert html_links == {f"https://q.exemple.fr:8445/{k}/{t}" for k, t in found}


def test_disabled_actions_have_no_link(store, post):
    run(settings(digest={"actions": {"release": True, "approve": False, "block": False, "delete": False, "portal": False}}), [item()], store, post)
    assert post.text().count("/a/") == 1 and "Voir tous mes messages" not in post.html()
    post.sent.clear()
    run(settings(), [item("BBBBBBBBBB2")], store, post, links=letters.Links())
    assert "https://" not in post.text() and "href" not in post.html()                                      # sans portail : résumé informatif


def test_hostile_content_stays_inert(store, post):
    evil = item(subject="Offre\r\nBcc: victime@x.test\u202e <script>alert(1)</script> https://evil.test/a www.evil.test", sender="a@b.test\nX: y", **{"from": '"><img src=x> <pub@x.test>'},
                ai="<b>ia</b> http://evil.test")
    run(settings(), [evil], store, post)
    html, text, raw = post.html(), post.text(), post.sent[0].as_string()
    assert "\nBcc:" not in raw and "\u202e" not in html + text and "<script" not in html and "<img src=x" not in html and "&lt;script&gt;" in html
    assert "https://evil" not in html + text and "hxxps://evil" in html and "www.evil.test" not in html and "evil.test" not in text        # rien de cliquable
    assert post.sent[0]["Auto-Submitted"] == "auto-generated" and post.sent[0]["From"] == "quarantaine@gw.exemple.fr"


def test_presentation_settings(store, post):
    import io

    Image = pytest.importorskip("PIL.Image")
    import logotype
    import base64
    out = io.BytesIO()
    Image.new("RGB", (300, 80), (15, 118, 110)).save(out, "PNG")
    logo = base64.b64encode(logotype.to_png(out.getvalue())).decode()
    cfg = settings(digest={"brand": {"name": "Café & Cie", "color": "#0F766E", "logo": logo}, "sender": {"address": "q@exemple.fr", "name": "Filtre, Café", "reply_to": "aide@exemple.fr"},
                           "texts": {"fr": {"subject": "[{organisation}] {nombre} pour {destinataire}", "intro": "Ligne 1\nLigne <2>", "footer": "Service info"}},
                           "content": {"columns": ["size"], "group": "none", "reasons": False}})
    run(cfg, [item()], store, post)
    m = post.sent[0]
    assert m["Subject"] == "[Café & Cie] 1 pour moi@exemple.fr" and m["Reply-To"] == "aide@exemple.fr" and m["From"].addresses[0].display_name == "Filtre, Café"
    html = post.html()
    assert "Ligne 1<br>Ligne &lt;2&gt;" in html and "Service info" in html and "Café &amp; Cie" in html and "#0F766E" in html and "score" not in post.text() and "Motif" not in post.text()
    related = next(p for p in m.walk() if p.get_content_type() == "multipart/related")
    image = [p for p in related.iter_parts() if p.get_content_type() == "image/png"][0]
    assert image["Content-ID"] == "<logo@spambuntu>" and 'src="cid:logo@spambuntu"' in html and image.get_content_disposition() == "inline"


def test_language_by_group_domain_and_choice(store, monkeypatch):
    monkeypatch.setattr(users, "group_members", lambda g: {"jane@exemple.fr"})
    cfg, who = settings(("exemple.fr", "exemple.com"), digest={"language": {"default": "fr", "rules": [{"target": "groupe:uk", "lang": "en"}, {"target": "exemple.com", "lang": "en"}]}}), people()
    lang = lambda a, p="": users.language_of(a, cfg.digest, who, p)  # noqa: E731
    assert (lang("jane@exemple.fr"), lang("x@exemple.com"), lang("marie@exemple.fr"), lang("x@exemple.com", "fr")) == ("en", "en", "fr", "fr")
    letter = letters.sample_letter("x@exemple.com", "en", NOW, cfg.digest)
    text = letters.render_text(letter, cfg.digest, letters.SampleLinks(NOW, 72))
    assert "Hello," in text and "Release and approve sender" in text and not re.search(r"\b(Libérer|Motif|supprimé|Reçu)\b", text + letters.render_html(letter, cfg.digest, letters.SampleLinks(NOW, 72)))


def test_grouping_sorting_and_cut(store):
    items = [item("AAAAAAAAAA1", score=5, folder_name="Zèle", subject="a"), item("BBBBBBBBBB2", score=9, folder_name="Spam", subject="b", arrived=NOW - 3 * 86400), item("CCCCCCCCCC3", score=7, subject="c", arrived=NOW - 90000)]
    assert [g for g, _ in letters.grouped(items, "folder", "date", "fr", NOW, "Europe/Paris")] == ["Spam", "Zèle"]
    assert [m["subject"] for m in letters.sorted_items(items, "score")] == ["b", "c", "a"]
    assert [g for g, _ in letters.grouped(items, "date", "date", "fr", NOW, "Europe/Paris")] == ["Aujourd'hui", "Hier", "Avant hier"]
    many = [item(f"AAAAAAAA{i:03d}", arrived=NOW - i) for i in range(12)]
    cfg = settings(digest={"content": {"max_items": 5}})
    letter = dg.prepare(cfg, many, store, people(), NOW)[0]
    assert len(letter.fresh) == 5 and "7 autres messages ne sont pas affichés ici" in letters.render_text(letter, cfg.digest, letters.Links()) and letters.subject_of(letter, cfg.digest).startswith("12 ")


def test_ink_stays_readable():
    assert letters.ink_on("#1D4ED8") == "#FFFFFF" and letters.ink_on("#FDE047") == "#0F172A" and letters.link_color("#FDE047") == "#1E3A8A"


# ----------------------------------------------------------------------------- section

@pytest.mark.parametrize("bad", [
    {"enabled": "oui"}, {"schedule": {"times": ["25:00"]}}, {"schedule": {"times": []}}, {"schedule": {"days": [7]}}, {"schedule": {"timezone": "x\ny"}}, {"when": "parfois"},
    {"link_hours": 0}, {"brand": {"color": "red;}"}}, {"brand": {"logo": "????"}}, {"texts": {"de": {}}}, {"texts": {"fr": {"subject": "a\nb"}}}, {"sender": {"address": "x"}},
    {"recipients": {"redirect": [{"from": "a@x.fr", "to": "a@x.fr"}]}}, {"recipients": {"exclude": ["groupe:"]}}, {"limits": {"max_score": 101}}, {"limits": {"notify": ["x"]}},
    {"console_url": "https://x.test/chemin"}, {"content": {"excluded_folders": ["../x"]}}, {"inconnu": 1},
])
def test_section_refuses_bad_values(bad):
    with pytest.raises(config.ConfigError):
        config.get("digest").validate(bad)


def test_section_is_stable():
    for name in ("digest", "portal", "quarantine"):
        module = config.get(name)
        cfg = module.validate({})
        assert module.validate(cfg) == cfg and json.loads(json.dumps(cfg)) == cfg


# ----------------------------------------------------------------------------- reprise de la 0.3.0

def test_old_settings_are_taken_over_once(tmp_path):
    (tmp_path / "mail.json").write_text(json.dumps({"digest_enabled": True, "digest_from": "q@exemple.fr", "digest_base_url": "https://gw.exemple.fr:8443", "digest_release_max_score": 8}))
    conf = tmp_path / "conf.d"
    cfg = users.load_settings(conf, tmp_path / "mail.json")
    assert cfg.digest["enabled"] and cfg.digest["sender"]["address"] == "q@exemple.fr" and cfg.digest["limits"]["max_score"] == 8 and cfg.digest["console_url"] == "https://gw.exemple.fr:8443"
    config.store("digest", cfg.digest, conf, tmp_path / "secrets")
    (tmp_path / "mail.json").write_text(json.dumps({"digest_enabled": False}))
    assert users.load_settings(conf, tmp_path / "mail.json").digest["enabled"]                              # la section fait foi


def test_messages_already_announced_by_the_old_version_are_not_new(store, post, tmp_path):
    (tmp_path / "old.json").write_text(json.dumps({"sent": {"AAAAAAAAAA1": NOW - 100, "../x": 1}}))
    dg.import_old_state(store, tmp_path / "old.json")
    dg.import_old_state(store, tmp_path / "absent.json")
    run(settings(), [item("AAAAAAAAAA1"), item("BBBBBBBBBB2", subject="Neuf")], store, post)
    assert post.sent[0]["Subject"] == "1 message en quarantaine"


def test_console_links_are_kept_until_the_portal_has_an_address(tmp_path, store, post):
    (tmp_path / "webui.json").write_text(json.dumps({"secret_key": SECRET}))
    cfg = settings(digest={"console_url": "https://gw.exemple.fr:8443"}, portal={"public_url": ""})
    links = dg.links_for(cfg, NOW, webui_conf=tmp_path / "webui.json")
    run(cfg, [item()], store, post, links=links)
    text = post.text()
    assert dg.verify_token(SECRET, re.search(r"https://gw\.exemple\.fr:8443/digest/(\S+)", text).group(1), NOW) == ("AAAAAAAAAA1", "moi@exemple.fr")
    assert dg.verify_token(SECRET, re.search(r"/mes-messages/(\S+)", text).group(1), NOW, "l") == ("-", "moi@exemple.fr") and "Bloquer" not in text
    assert type(dg.links_for(settings(portal={"public_url": ""}), NOW)) is letters.Links


# ----------------------------------------------------------------------------- avis

def test_requests_are_announced_once_together(store, post):
    cfg = settings(digest={"limits": {"notify": ["soc@exemple.fr"], "approval": "all"}})
    for i in range(3):
        store.request("moi@exemple.fr", f"AAAAAAAAA{i}", "release", "x@y.test", f"Objet {i} http://evil.test", now=NOW)
    assert dg.notify_requests(cfg, store, NOW, post) == 3 and dg.notify_requests(cfg, store, NOW, post) == 0
    assert post.to() == ["soc@exemple.fr"] and post.sent[0]["Subject"] == "3 demandes de libération à traiter" and "http://evil" not in post.text() + post.html()


def test_access_link_never_reveals_who_exists(store, post, monkeypatch):
    monkeypatch.setattr(dg.tokens, "load_key", lambda *a: KEY)
    cfg, who = settings(), people({"marie@exemple.fr": {}})
    ask = lambda a, n=0: dg.send_link(cfg, a, store, who, NOW + n, post)  # noqa: E731
    assert not ask("inconnu@exemple.fr") and not ask("x@gmail.com") and post.sent == []
    assert [ask("marie@exemple.fr", i) for i in range(5)] == [True, True, True, False, False] and ask("marie@exemple.fr", 3700)
    token = re.search(r"/e/(\S+)", post.text()).group(1)
    assert tokens.verify(KEY, "entree", token, 3, NOW + 3700)[1] == "marie@exemple.fr"
    with pytest.raises(tokens.TokenError):
        tokens.verify(KEY, "entree", token, 3, NOW + 3700 + 3601)


# ----------------------------------------------------------------------------- anciens jetons (0.3.0)

def test_token_roundtrip_and_tampering():
    token = dg.make_token(SECRET, "AAAAAAAAAA1", "moi@exemple.fr", NOW)
    assert dg.verify_token(SECRET, token, NOW + 10) == ("AAAAAAAAAA1", "moi@exemple.fr")
    payload, sig = token.split(".")
    for bad in (token + "x", payload + "." + sig[::-1], "x." + sig, "", "pas-un-jeton", token.replace(".", "..")):
        with pytest.raises(dg.DigestError):
            dg.verify_token(SECRET, bad, NOW)
    with pytest.raises(dg.DigestError):
        dg.verify_token("autre-secret", token, NOW)


def test_token_expires():
    token = dg.make_token(SECRET, "AAAAAAAAAA1", "moi@exemple.fr", NOW)
    dg.verify_token(SECRET, token, NOW + dg.TOKEN_TTL - 5)
    with pytest.raises(dg.DigestError, match="expiré"):
        dg.verify_token(SECRET, token, NOW + dg.TOKEN_TTL + 5)


def test_token_cannot_be_forged_for_another_message():
    token = dg.make_token(SECRET, "AAAAAAAAAA1", "moi@exemple.fr", NOW)
    forged = dg._b64(f"BBBBBBBBBB2|moi@exemple.fr|{NOW + 99999}".encode()) + "." + token.split(".")[1]
    with pytest.raises(dg.DigestError):
        dg.verify_token(SECRET, forged, NOW)


@pytest.mark.parametrize("bad", [{"digest_from": "pas une adresse"}, {"digest_base_url": "http://clair.test"},
                                 {"digest_base_url": "https://x.test/chemin"}, {"digest_base_url": "https://x.test:99999"},
                                 {"digest_release_max_score": 500}, {"digest_enabled": "oui"}])
def test_old_fields_are_still_checked(bad):
    with pytest.raises(mail.MailError):
        mail.validate(bad)


# ----------------------------------------------------------------------------- console

@pytest.fixture
def digestweb(mailweb):
    mailweb.releases = []

    def runner(args):
        mailweb.releases.append(args)
        return {"ok": True, "message": "Message libéré"} if args[1] == "AAAAAAAAAA1" else {"ok": False, "error": "Ce message n'est plus en quarantaine"}

    mailweb.app.config["QUARANTINE_RUNNER"] = runner
    return mailweb


def secret_of(client_app):
    return client_app.config["SECRET_KEY"]


def test_release_page_needs_no_login_but_valid_token(digestweb):
    client = digestweb.app.test_client()
    token = dg.make_token(secret_of(digestweb.app), "AAAAAAAAAA1", "moi@exemple.fr")
    page = client.get(f"/digest/{token}")
    assert page.status_code == 200 and b"moi@exemple.fr" in page.data and page.headers["Cache-Control"] == "no-store"
    assert digestweb.releases == []                                          # un simple GET ne libère rien (aperçus de liens)
    assert client.get("/digest/n-importe-quoi").status_code == 400


def test_release_by_link_is_restricted(digestweb):
    client = digestweb.app.test_client()
    token = dg.make_token(secret_of(digestweb.app), "AAAAAAAAAA1", "moi@exemple.fr")
    res = client.post(f"/digest/{token}")                                    # sans CSRF ni session : le jeton fait foi
    assert res.status_code == 200 and "libéré".encode() in res.data
    assert digestweb.releases == [["release", "AAAAAAAAAA1", "--actor", "digest", "--recipient", "moi@exemple.fr", "--max-score", "10.0"]]


def test_release_by_link_reports_errors_and_rejects_forgery(digestweb):
    client = digestweb.app.test_client()
    gone = dg.make_token(secret_of(digestweb.app), "BBBBBBBBBB2", "moi@exemple.fr")
    assert client.post(f"/digest/{gone}").status_code == 400
    forged = dg.make_token("autre-secret", "AAAAAAAAAA1", "moi@exemple.fr")
    before = len(digestweb.releases)
    assert client.post(f"/digest/{forged}").status_code == 400 and len(digestweb.releases) == before
    expired = dg.make_token(secret_of(digestweb.app), "AAAAAAAAAA1", "moi@exemple.fr", now=1000)
    assert client.post(f"/digest/{expired}").status_code == 400 and len(digestweb.releases) == before


def test_other_posts_still_need_csrf(web):
    assert web.client.post("/logout").status_code == 403


# ----------------------------------------------------------------------------- espace utilisateur et vue administrateur

@pytest.fixture
def portal(mailweb):
    mailweb.calls = []

    def runner(args):
        mailweb.calls.append(args)
        if args[0] == "list" and "--recipient" in args:
            return {"ok": True, "blocked": 2, "messages": [
                {"id": "AAAAAAAAAA1", "from": "<b>Pub</b> <pub@x.test>", "subject": "<img src=x onerror=alert(1)>",
                 "arrived": 1700000000, "size": 100, "single": True},
                {"id": "BBBBBBBBBB2", "from": "Autre <a@x.test>", "subject": "Promo", "arrived": 1700000100, "size": 100, "single": False}]}
        if args[0] == "list":
            return {"ok": True, "messages": [
                {"id": "AAAAAAAAAA1", "class": "user", "danger": [], "sender": "pub@x.test", "from": "Pub", "recipients": ["moi@exemple.fr"],
                 "size": 2048, "arrived": 1700000000, "subject": "Promo", "score": 6.0, "symbols": ["QTEST"], "ai": "", "ai_flags": []},
                {"id": "CCCCCCCCCC3", "class": "admin", "danger": ["Hameçonnage", "Demande de paiement"], "sender": "pdg@evil.test", "from": "PDG",
                 "recipients": ["moi@exemple.fr"], "size": 1024, "arrived": 1700000500, "subject": "Virement urgent", "score": 14.0,
                 "symbols": ["PHISHED"], "ai": "Fraude au président probable", "ai_flags": ["bec"]}]}
        return {"ok": True, "message": "Message libéré et remis en livraison"}

    mailweb.app.config["QUARANTINE_RUNNER"] = runner
    mailweb.token = lambda scope="l", qid="-": dg.make_token(mailweb.app.config["SECRET_KEY"], qid, "moi@exemple.fr", scope=scope)
    return mailweb


def test_user_space_lists_messages_escaped_without_technical_details(portal):
    client = portal.app.test_client()
    page = client.get(f"/mes-messages/{portal.token()}")
    html = page.get_data(as_text=True)
    assert page.status_code == 200 and "moi@exemple.fr" in html and "2 message(s) ont été bloqués" in html
    assert "<img src=x" not in html and "&lt;img src=x" in html
    assert "score" not in html.lower() and "Hameçonnage" not in html
    assert html.count("Libérer</button>") == 2                                          # liste compacte : libération rapide + vue dédiée
    assert "Promo" in html and "/message/AAAAAAAAAA1" in html
    assert portal.calls[0][:3] == ["list", "--recipient", "moi@exemple.fr"] and "--max-score" in portal.calls[0]
    assert "no-store" in page.headers["Cache-Control"]


def test_user_space_needs_a_valid_list_token(portal):
    client = portal.app.test_client()
    release_token = portal.token("r", "AAAAAAAAAA1")
    assert client.get(f"/mes-messages/{release_token}").status_code == 400          # un jeton de libération n'ouvre pas la liste
    assert client.get("/mes-messages/forge").status_code == 400
    assert client.post(f"/mes-messages/{release_token}/release", data={"queue_id": "AAAAAAAAAA1"}).status_code == 400
    assert not [c for c in portal.calls if c[0] in ("release", "delete")]
    assert client.get(f"/digest/{portal.token()}").status_code == 400                # et réciproquement


def test_user_actions_are_scoped_to_the_token_recipient(portal):
    client = portal.app.test_client()
    token = portal.token()
    res = client.post(f"/mes-messages/{token}/release", data={"queue_id": "AAAAAAAAAA1"})
    assert res.status_code == 302
    assert portal.calls[-1][:6] == ["release", "AAAAAAAAAA1", "--actor", "utilisateur", "--recipient", "moi@exemple.fr"]
    assert "--max-score" in portal.calls[-1] and "--confirm-danger" not in portal.calls[-1]
    client.post(f"/mes-messages/{token}/delete", data={"queue_id": "AAAAAAAAAA1"})
    assert portal.calls[-1][:6] == ["delete", "AAAAAAAAAA1", "--actor", "utilisateur", "--recipient", "moi@exemple.fr"]
    assert client.post(f"/mes-messages/{token}/format", data={"queue_id": "AAAAAAAAAA1"}).status_code == 404
    before = len(portal.calls)
    client.post(f"/mes-messages/{token}/release", data={"queue_id": "x;y --confirm-danger"})
    assert len(portal.calls) == before


def test_admin_view_separates_risk_from_ordinary(portal):
    risk = portal.client.get("/quarantaine").get_data(as_text=True)
    assert "Virement urgent" in risk and "Hameçonnage" in risk and "Promo" not in risk
    assert "Libérer après analyse" not in risk and "Analyser ce message" in risk                  # la décision se prend dans la vue d'analyse
    assert 'name="queue_id" value="CCCCCCCCCC3"' not in risk                              # aucune sélection en lot pour le courrier à risque
    ordinary = portal.client.get("/quarantaine?vue=ordinaire").get_data(as_text=True)
    assert "Promo" in ordinary and "Virement urgent" not in ordinary and 'name="queue_id" value="AAAAAAAAAA1"' in ordinary
    everything = portal.client.get("/quarantaine?vue=tout").get_data(as_text=True)
    assert everything.index("Virement urgent") < everything.index("Promo")                 # le risque d'abord
    assert "Virement urgent" in portal.client.get("/quarantaine?vue=nimportequoi").get_data(as_text=True)       # vue inconnue : repli sur « à examiner »


def test_admin_release_of_risky_message_forwards_confirmation(portal):
    token = csrf(portal.client, "/quarantaine")
    portal.client.post("/quarantaine/release", data={"queue_id": "CCCCCCCCCC3", "learn": "0", "csrf_token": token})
    assert "--confirm-danger" not in portal.calls[-1]
    portal.client.post("/quarantaine/release", data={"queue_id": "CCCCCCCCCC3", "learn": "0", "confirm": "on", "csrf_token": token})
    assert "--confirm-danger" in portal.calls[-1]


