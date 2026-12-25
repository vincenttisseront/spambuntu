"""Annuaire : lecture LDAP, garde-fou, table des destinataires ; pages Connexion SMTP, Réputation, Annuaire et Messagerie."""
import html.parser
import io
import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

import spambuntu_config as config
import spambuntu_ldap as ldapdir
import spambuntu_learn as learning
import spambuntu_mail as mail
from pages import annuaire
from test_mail import GOOD, mailweb  # noqa: F401
from test_webui import auth, web  # noqa: F401

directory = config.get("directory")
CFG = directory.validate({"enabled": True, "servers": ["dc1.corp.fr", "dc2.corp.fr"], "base_dn": "DC=corp", "bind_dn": "CN=lecture", "bind_password": "x"})


class Conn:
    """Connexion ldap3 factice : `users` et `groups` = {dn: {attribut: [valeurs]}}."""
    def __init__(self, users, groups=None, code=0):
        self.users, self.groups, self.code, self.result = users, groups or {}, code, {}
        self.extend = SimpleNamespace(standard=SimpleNamespace(paged_search=self.search))

    def search(self, base, filter_text, **kw):
        entries = self.groups if "group" in filter_text.lower() else self.users
        yield {"type": "searchResRef", "uri": ["ldap://ailleurs/"]}
        for dn, attributes in entries.items():
            yield {"type": "searchResEntry", "dn": dn, "raw_attributes": {k: [v.encode() for v in values] for k, values in attributes.items()}}
        self.result = {"result": self.code}

    def unbind(self):
        pass


USERS = {"CN=Marie,DC=corp": {"displayName": ["Marie\nCurie"], "mail": ["Marie@Exemple.fr"], "proxyAddresses": ["SMTP:marie@exemple.fr", "smtp:m.curie@exemple.fr", "x500:/o=x", "sip:marie@exemple.fr"]},
         "CN=O'Brien,DC=corp": {"displayName": ["Sean"], "proxyaddresses": ["smtp:so@exemple.fr", "SMTP:sean.o'brien@exemple.fr"]},
         "CN=Imprimante,DC=corp": {"displayName": ["Sans adresse"], "mail": ["pas une adresse"]}}
GROUPS = {"CN=Compta,DC=corp": {"cn": ["Comptabilité"], "mail": ["compta@exemple.fr"], "member": ["CN=marie,DC=corp", "CN=Direction,DC=corp"]},
          "CN=Direction,DC=corp": {"cn": ["Direction"], "member": ["CN=O'Brien,DC=corp", "CN=Compta,DC=corp"]},       # cercle
          "CN=Compta,OU=2,DC=corp": {"cn": ["Comptabilité"], "member": ["CN=marie,DC=corp"]}, "CN=Vide,DC=corp": {"cn": ["Vide"]}}


# ------------------------------------------------------------------ lecture

def test_active_directory_entries_are_normalised():
    data = ldapdir.read_directory(CFG, Conn(USERS, GROUPS))
    assert data["users"] == {"marie@exemple.fr": {"name": "Marie Curie", "aliases": ["m.curie@exemple.fr"]}, "sean.o'brien@exemple.fr": {"name": "Sean", "aliases": ["so@exemple.fr"]}}
    assert data["ignored"] == 1 and set(data["groups"]) == {"comptabilite", "comptabilite-2", "direction"}
    assert data["groups"]["direction"]["members"] == ["marie@exemple.fr", "sean.o'brien@exemple.fr"] and data["groups"]["comptabilite"]["addresses"] == ["compta@exemple.fr"] or \
        data["groups"]["comptabilite-2"]["addresses"] == ["compta@exemple.fr"]


@pytest.mark.parametrize("code", [3, 4, 11, 52])
def test_a_truncated_answer_is_an_error(code):
    with pytest.raises(ldapdir.DirectoryError, match="tronqué|interrompu"):
        ldapdir.read_directory(CFG, Conn(USERS, code=code))


def test_servers_are_tried_in_order_and_errors_hide_nothing_useful():
    def connect(cfg, host):
        if host.startswith("dc1"):
            raise type("LDAPInvalidCredentialsResult", (Exception,), {})("mot de passe x")
        return Conn(USERS)
    assert ldapdir.fetch(CFG, connect)[1] == "dc2.corp.fr"
    with pytest.raises(ldapdir.DirectoryError, match="dc1.corp.fr : compte ou mot de passe refusé"):
        ldapdir.fetch({**CFG, "servers": ["dc1.corp.fr"]}, connect)


# ------------------------------------------------------------------ table des destinataires, garde-fou

def test_recipient_tables_never_shut_an_uncovered_domain():
    data = ldapdir.merge(ldapdir.read_directory(CFG, Conn(USERS, GROUPS)), [{"address": "accueil@exemple.fr", "name": "Accueil", "aliases": []}])
    strict, known = ldapdir.recipient_tables(["exemple.fr", "filiale.fr"], data)
    assert "@filiale.fr OK\n" in strict and "\n@exemple.fr OK\n" not in strict
    for address in ("marie@exemple.fr", "m.curie@exemple.fr", "sean.o'brien@exemple.fr", "compta@exemple.fr", "accueil@exemple.fr", "postmaster@exemple.fr"):
        assert f"\n{address} OK\n" in strict and f"\n{address} OK\n" in known
    assert "filiale" not in known
    hostile = {"users": {"a@exemple.fr OK\nb": {"name": "", "aliases": ["#x@exemple.fr", "c@exemple.fr"]}}, "groups": {}}
    assert [line for line in ldapdir.recipient_tables(["exemple.fr"], hostile)[0].splitlines()[1:]] == ["c@exemple.fr OK", "postmaster@exemple.fr OK"]


@pytest.fixture
def state(tmp_path):
    installed = []

    def run(count=10, error=None, cfg=CFG):
        def reader(_):
            if error:
                raise ldapdir.DirectoryError(error)
            return {"synced_at": 1, "users": {f"u{i}@exemple.fr": {"name": "", "aliases": []} for i in range(count)}, "groups": {}, "ignored": 0}, "dc1"
        return ldapdir.sync(cfg, directory=tmp_path, reader=reader, install=lambda data: installed.append(len(data["users"])), now=1000)
    return SimpleNamespace(run=run, installed=installed, path=tmp_path, users=lambda: len(json.loads((tmp_path / "ldap.json").read_text())["users"]))


def test_empty_failed_or_shrunken_synchronisation_keeps_the_previous_list(state):
    assert state.run(100)["ok"] and state.users() == 100
    for result in (state.run(0), state.run(error="dc1 : connexion impossible"), state.run(60)):
        assert not result["ok"] and "précédente" in result["message"]
    assert state.users() == 100 and state.installed == [100]
    held = json.loads((state.path / "state.json").read_text())
    assert held["held"] and held["held_users"] == 60 and held["users"] == 100
    assert state.run(75)["ok"] and state.users() == 75 and not (state.path / "pending.json").exists()       # baisse tolérée (30 %)
    assert state.run(74)["ok"]


def test_accepting_a_held_list(state):
    state.run(100)
    state.run(10)
    pending = json.loads((state.path / "pending.json").read_text())
    assert ldapdir._accept(CFG, pending, state.path, state.installed.append, 1100)["ok"] and state.users() == 10


@pytest.mark.parametrize("new, old, ok", [(0, 0, False), (0, 50, False), (5, 0, True), (3, 5, True), (1, 5, False), (70, 100, True), (69, 100, False), (200, 100, True)])
def test_guard_rail_thresholds(new, old, ok):
    assert (ldapdir.held_back(new, old, 30) == "") is ok


def test_schedule(state):
    assert ldapdir.due(CFG, state.path, 5000)
    state.run(5)
    assert not ldapdir.due(CFG, state.path, 1000 + 1800) and ldapdir.due(CFG, state.path, 1000 + 3600) and not ldapdir.due({**CFG, "enabled": False}, state.path, 9999)


def test_disabling_the_directory_cannot_refuse_everyone(monkeypatch):
    monkeypatch.setattr(ldapdir, "installed_table", lambda: "".join(f"u{i}@exemple.fr OK\n" for i in range(50)))
    raw = {"recipients": [{"address": "accueil@exemple.fr"}]}

    def render(mode):
        ctx = config.Context(mail=mail.validate(GOOD), sections={"smtp": {"recipient_check": mode}}, postconf={})
        return directory.render(directory.validate(raw), ctx)
    with pytest.raises(config.ConfigError, match="serait refusé"):
        render("directory")
    assert render("both").files and ldapdir.sharp_drop("a@x.fr OK\n" * 5, "@x.fr OK\n", 30) == ""


def test_test_password_never_leaves_for_another_server(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "load", lambda name, *a, **k: CFG)
    used = []
    reader = lambda cfg: used.append(cfg["bind_password"]) or ({"users": {}, "groups": {}, "ignored": 0}, "dc")  # noqa: E731

    def attempt(**changes):
        path = tmp_path / "test.json"
        path.write_text(json.dumps({**CFG, "bind_password": "", **changes}))
        try:
            return ldapdir.test_request(path, reader)
        finally:
            assert not path.exists()
    assert attempt()["ok"] and used == ["x"]
    for changes in ({"servers": ["pirate.test"]}, {"security": "starttls"}, {"verify": False}, {"port": 1636}):
        with pytest.raises(ldapdir.DirectoryError, match="mot de passe"):
            attempt(**changes)
    assert attempt(servers=["pirate.test"], bind_password="autre")["ok"] and used == ["x", "autre"]


@pytest.mark.parametrize("raw", [{"enabled": True}, {**CFG, "security": "none"}, {"user_filter": "(mail=*"}, {"user_filter": "mail=*"}, {"user_filter": "(a=b))((c=d)"}, {"mail_attribute": "mail)(x"},
                                 {"servers": ["dc1;id"]}, {"interval": 1}, {"max_drop": 0}, {"bind_password": "a\nb"}, {"recipients": [{"address": "x"}]}, {"private_ca": "bonjour"},
                                 {"recipients": [{"address": "a@b.fr"}, {"address": "c@b.fr", "aliases": ["a@b.fr"]}]}])
def test_directory_refuses_bad_values(raw):
    if "private_ca" in raw and raw["private_ca"]:
        pytest.importorskip("cryptography")
    with pytest.raises(config.ConfigError):
        directory.validate(raw)


# ------------------------------------------------------------------ saisie, CSV, apprentissage

@pytest.mark.parametrize("data", [
    "adresse;nom;alias\nmarie@exemple.fr;Marie Curie;m.curie@exemple.fr\n".encode(), "Email,Name\r\n MARIE@exemple.fr ,Marie Curie\r\n".encode("utf-8-sig"),
    "marie@exemple.fr;Marie Curie\n".encode(), "PrimarySmtpAddress\tDisplayName\tEmailAddresses\nmarie@exemple.fr\tMarie Curie\tSMTP:marie@exemple.fr smtp:m.curie@exemple.fr X500:/o=x\n".encode(),
])
def test_csv_formats(data):
    people = annuaire.parse_csv(data)
    assert people[0]["address"] == "marie@exemple.fr" and people[0]["name"] == "Marie Curie" and people[0]["aliases"] in ([], ["m.curie@exemple.fr"])
    directory.validate({"recipients": people})


@pytest.mark.parametrize("data", [b"", b"nom;prenom\na;b\n", b"x" * (annuaire.MAX_CSV + 1)])
def test_csv_errors(data):
    with pytest.raises(config.ConfigError):
        annuaire.parse_csv(data)
    assert annuaire.parse_csv("adresse;nom\nzoé@exemple.fr;Zoé\n".encode("cp1252"))[0]["name"] == "Zoé"


def test_learning_splits_and_reports():
    mbox = b"From a@b Mon\nSubject: un\n\nx\n>From ici\n\nFrom c@d Tue\nSubject: deux\n\ny\n"
    messages = learning.split(mbox)
    assert len(messages) == 2 and b"\nFrom ici" in messages[0] and learning.split(b"Subject: x\r\n\r\ny") == [b"Subject: x\n\ny"]
    sent = []

    def post(path, message, headers):
        sent.append((path, headers.get("Flag")))
        return (True, "") if b"un" in message else (False, "<1@x> has been already learned as spam, ignore it")
    assert learning.learn(messages, "spam", True, post) == {"learned": 1, "known": 1, "failed": 0, "reason": ""}
    assert sent == [("/learnspam", None), ("/fuzzyadd", "11")] * 2
    for bad in (b"\xd0\xcf\x11\xe0abc", b"PK\x03\x04", b"bonjour", b"Subject: a\n\n" + b"x" * learning.MAX_MESSAGE):
        with pytest.raises(learning.LearnError):
            learning.split(bad)
    for args in (([], "spam"), ([b"x"], ""), ([b"x"] * 201, "ham")):
        with pytest.raises(learning.LearnError):
            learning.learn(*args, post=post)


# ------------------------------------------------------------------ pages

class Fields(html.parser.HTMLParser):
    """Champs d'un formulaire tels qu'un navigateur les enverrait."""
    def __init__(self, action):
        super().__init__()
        self.action, self.on, self.fields, self.select, self.area = action, False, [], None, None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self.on = a.get("action", "").split("#")[0] == self.action
        if not self.on:
            return
        if tag == "input" and a.get("name") and a.get("type") not in ("file", "submit"):
            if a.get("type") != "checkbox" or "checked" in a:
                self.fields.append((a["name"], a.get("value", "on" if a.get("type") == "checkbox" else "")))
        elif tag == "select":
            self.select = [a["name"], None]
        elif tag == "option" and self.select and (self.select[1] is None or "selected" in a):
            self.select[1] = a.get("value", "")
        elif tag == "textarea":
            self.area = [a["name"], ""]

    def handle_data(self, data):
        if self.area:
            self.area[1] += data

    def handle_endtag(self, tag):
        if tag == "select" and self.select:
            self.fields.append(tuple(self.select))
            self.select = None
        elif tag == "textarea" and self.area:
            self.fields.append(tuple(self.area))
            self.area = None
        elif tag == "form":
            self.on = False


@pytest.fixture
def pageweb(mailweb, tmp_path):  # noqa: F811
    conf, console = tmp_path / "conf.d", tmp_path / "console"
    conf.mkdir()
    console.mkdir(exist_ok=True)
    (tmp_path / "mail.json").write_text(json.dumps({**GOOD, "digest_enabled": True, "max_message_mb": 33, "verify_recipients": False}))
    tools = []

    def tool(program, args, timeout):
        tools.append((program, args))
        answers = {"certs": {"ok": True, "hostname": "mx.exemple.fr", "certificates": [{"service": "smtp", "title": "Courrier", "present": False}]}, "csr-show": {"ok": True, "csr": ""},
                   "bayes": {"ok": True, "spam": 1, "ham": 2, "tokens": 3}, "activity": {"ok": True, "hours": 24, "rows": [], "observed": []}}
        return answers.get(args[0], {"ok": False, "error": "Le service ne répond pas"})
    mailweb.app.config.update(CONF_DIR=str(conf), CONSOLE_DIR=str(console), DIRECTORY_STATE=str(tmp_path / "dir"), TOOL_RUNNER=tool)

    def store(name, raw, secrets=()):
        (conf / f"{name}.json").write_text(json.dumps(config.get(name).validate(raw)))
        (conf / f"{name}.secrets").write_text(json.dumps(list(secrets)))

    def request(name):
        path = console / f"{name}-request.json"
        data = json.loads(path.read_text()) if path.exists() else None
        path.unlink(missing_ok=True)
        return data

    def post(url, data):
        return mailweb.client.post(url, data={**data, "csrf_token": mailweb.token}, content_type="multipart/form-data")
    return SimpleNamespace(client=mailweb.client, store=store, request=request, post=post, tools=tools, web=mailweb, get=lambda url: mailweb.client.get(url).get_data(as_text=True), console=console)


RICH = {
    "smtp": {"checks": {"helo_self": {"mode": "refuse", "points": 5}, "rdns_missing": {"mode": "score", "points": 1.5}}, "allow": ["192.0.2.1/32"], "block": ["198.51.100.0/24"], "smuggling": "normalize",
             "screen_enabled": True, "screen_deep": True, "limits": {"ip_messages": 10}, "limit_exempt": ["a@b.fr", "10.0.0.0/8"], "greylist": {"enabled": True, "exempt_domains": ["ami.fr"]},
             "recipient_check": "both", "harvest": {"mode": "refuse"}, "routes": {"exemple.fr": {"servers": ["b.fr:26"], "mode": "balance", "tls": "encrypt"}},
             "relay": {"host": "smtp.fr", "port": 465, "tls": "encrypt", "user": "u"}, "banner": "Accueil", "max_message_mb": 25, "queue": {"lifetime": 2}},
    "tls": {"profile": "modern", "require_from": ["banque.fr"], "policies": [{"domain": "x.fr", "level": "secure", "match": ".x.fr"}, {"domain": "y.fr", "level": "none"}], "mta_sts": True},
    "reputation": {"lists": {"sem": {"enabled": False, "weight": 0.5}}, "custom": [{"zone": "bl.fr", "kind": "domain", "points": 1.5, "codes": ["127.0.0.2", "127.0.0.3"]}],
                   "dns": {"mode": "local", "private": [{"zone": "corp.fr", "servers": ["10.0.0.1", "10.0.0.2"]}], "postfix": True}, "countries": [{"value": "RU", "mode": "tag"}],
                   "asns": [{"value": "64500", "mode": "score", "points": 2}], "age": {"mode": "score", "exempt": ["a.fr"], "action": "tag", "server": "https://rdap.fr/x/"},
                   "first_contact": {"warmup": 0}, "bayes": {"autolearn": True, "weight": 0.5}, "fuzzy": {"local": True}, "neural": True},
    "directory": {"recipients": [{"address": "a@exemple.fr", "name": "A", "aliases": ["b@exemple.fr", "c@exemple.fr"]}, {"address": "d@exemple.fr"}]},
}


@pytest.mark.parametrize("section, page, action", [
    ("smtp", "/connexion-smtp", "/connexion-smtp/controles"), ("smtp", "/connexion-smtp/limites", None), ("smtp", "/connexion-smtp/destinataires", None), ("smtp", "/connexion-smtp/file", None),
    ("smtp", "/connexion-smtp/routage", "/connexion-smtp/routage/domaines"), ("smtp", "/connexion-smtp/routage", "/connexion-smtp/routage/relais"), ("tls", "/connexion-smtp/tls", "/connexion-smtp/tls/reglages"),
    ("reputation", "/reputation", "/reputation/listes"), ("reputation", "/reputation/resolveur", None), ("reputation", "/reputation/origine", None), ("reputation", "/reputation/domaines", None),
    ("reputation", "/reputation/apprentissage", None), ("directory", "/annuaire/saisie", None),
])
def test_saving_an_untouched_form_changes_nothing(pageweb, section, page, action):
    """Chaque onglet n'écrit que ses réglages et n'en perd aucun."""
    pageweb.store(section, RICH[section], ("relay_password",))
    before = json.loads((Path(pageweb.web.app.config["CONF_DIR"]) / f"{section}.json").read_text())
    form = Fields(action or page)
    form.feed(pageweb.get(page))
    assert len(form.fields) > 1, "formulaire introuvable"
    body = {}
    for name, value in form.fields:
        body.setdefault(name, []).append(value)
    r = pageweb.client.post(action or page, data=body)
    assert r.status_code == 302, re.findall(r'role="alert"[^>]*>(.*?)<', r.get_data(as_text=True))
    raw = pageweb.request(section)
    after = config.get(section).validate({k: v for k, v in raw.items() if k != "__clear__"})
    secrets = getattr(config.get(section), "SECRETS", ())
    assert {k: v for k, v in after.items() if k not in secrets} == {k: v for k, v in before.items() if k not in secrets}


def test_errors_keep_what_was_typed(pageweb):
    r = pageweb.post("/connexion-smtp/limites", {"conn_concurrent": "abc", "limit_exempt": "gardé@"})
    text = r.get_data(as_text=True)
    assert r.status_code == 422 and "nombre attendu" in text and "gardé@" in text and 'value="abc"' in text and pageweb.request("smtp") is None
    r = pageweb.post("/reputation/resolveur", {"mode": "local", "private": "corp.fr"})
    assert r.status_code == 422 and "ligne 1" in r.get_data(as_text=True)


def test_profile_fills_the_form_without_saving(pageweb):
    text = pageweb.get("/connexion-smtp?profil=equilibre")
    assert "pas encore appliqué" in text and 'name="profile" value="equilibre"' in text and pageweb.request("smtp") is None
    assert "pas encore appliqué" not in pageweb.get("/connexion-smtp?profil=%3Cscript%3E")
    form = Fields("/connexion-smtp/controles")
    form.feed(text)
    body = {}
    for name, value in form.fields:
        body.setdefault(name, []).append(value)
    assert pageweb.client.post("/connexion-smtp/controles", data=body).status_code == 302
    raw = pageweb.request("smtp")
    assert raw["checks"]["helo_self"]["mode"] == "refuse" and raw["harvest"]["mode"] == "defer" and raw["limits"]["ip_messages"] == 1000


def test_secrets_are_asked_again_when_the_server_changes(pageweb):
    pageweb.store("smtp", RICH["smtp"], ("relay_password",))
    base = {"relay_host": "smtp.fr", "relay_port": "465", "relay_tls": "encrypt", "relay_user": "u", "relay_password": ""}
    assert pageweb.post("/connexion-smtp/routage/relais", base).status_code == 302 and pageweb.request("smtp")["relay_password"] == ""
    assert pageweb.post("/connexion-smtp/routage/relais", {**base, "relay_host": "pirate.test"}).status_code == 422 and pageweb.request("smtp") is None
    assert pageweb.post("/connexion-smtp/routage/relais", {**base, "relay_user": ""}).status_code == 302 and pageweb.request("smtp")["__clear__"] == ["relay_password"]
    pageweb.store("directory", {**CFG, "bind_password": ""}, ("bind_password",))
    form = {"enabled": "on", "kind": "ad", "servers": "dc1.corp.fr\ndc2.corp.fr", "port": "0", "security": "ldaps", "verify": "on", "bind_dn": "CN=lecture", "base_dn": "DC=corp", "interval": "60", "max_drop": "30",
            **{k: CFG[k] for k in ("user_filter", "group_filter", "name_attribute", "mail_attribute", "member_attribute")}, "alias_attributes": "proxyAddresses"}
    assert pageweb.post("/annuaire/ldap", form).status_code == 302 and pageweb.request("directory")["servers"] == ["dc1.corp.fr", "dc2.corp.fr"]
    r = pageweb.post("/annuaire/ldap", {**form, "servers": "pirate.test"})
    assert r.status_code == 422 and "mot de passe" in r.get_data(as_text=True) and pageweb.request("directory") is None


def test_directory_trial_goes_through_a_private_file(pageweb):
    r = pageweb.post("/annuaire/ldap", {"test": "1", "kind": "ad", "servers": "dc1.corp.fr", "port": "0", "security": "ldaps", "verify": "on", "bind_dn": "CN=x", "bind_password": "s3cr3t", "base_dn": "DC=corp",
                                        "user_filter": "(mail=*)", "name_attribute": "cn", "mail_attribute": "mail", "member_attribute": "member", "interval": "60", "max_drop": "30"})
    path = pageweb.console / "directory-test.json"
    assert r.status_code == 200 and "Rien n&#39;a été enregistré" in r.get_data(as_text=True) or "Rien n'a été enregistré" in r.get_data(as_text=True)
    assert "s3cr3t" not in r.get_data(as_text=True) and path.stat().st_mode & 0o777 == 0o600 and ("spambuntu-directory", ["test"]) in pageweb.tools


def test_relay_trial_validates_its_arguments(pageweb):
    pageweb.post("/connexion-smtp/routage/essai", {"server": "mail.exemple.fr:25", "domain": "exemple.fr", "recipient": "", "level": "may"})
    assert pageweb.tools[-1] == ("spambuntu-smtpctl", ["relay-test", "--server", "mail.exemple.fr:25", "--domain", "exemple.fr", "--tls", "may"])
    count = len(pageweb.tools)
    for bad in ({"server": "--help"}, {"server": "h.fr", "domain": "-x"}, {"server": "h.fr", "domain": "a.fr", "recipient": "--x"}, {"server": "h.fr", "domain": "a.fr", "level": "z"}):
        assert pageweb.post("/connexion-smtp/routage/essai", {"level": "may", **bad}).status_code == 422
    assert len(pageweb.tools) == count


def test_learning_upload_and_reset(pageweb):
    seen = []
    pageweb.web.app.config["LEARNER"] = lambda messages, kind, fuzzy: seen.append((len(messages), kind, fuzzy)) or {"learned": len(messages), "known": 0, "failed": 0, "reason": ""}
    r = pageweb.post("/reputation/apprentissage/messages", {"kind": "spam", "messages": [(io.BytesIO(b"Subject: a\n\nb"), "a.eml"), (io.BytesIO(b"Subject: c\n\nd"), "c.eml")]})
    assert seen == [(2, "spam", False)] and "2 messages appris" in r.get_data(as_text=True)
    assert pageweb.post("/reputation/apprentissage/messages", {"kind": "spam", "messages": (io.BytesIO(b"\x00\x01"), "a.exe")}).status_code == 422
    assert pageweb.post("/reputation/apprentissage/effacer", {}).status_code == 422 and ("spambuntu-smtpctl", ["bayes-reset"]) not in pageweb.tools
    pageweb.post("/reputation/apprentissage/effacer", {"confirm": "on"})
    assert ("spambuntu-smtpctl", ["bayes-reset"]) in pageweb.tools


def test_mail_page_keeps_the_settings_it_no_longer_shows(pageweb):
    text = pageweb.get("/messagerie")
    assert "digest_enabled" not in text and "max_message_mb" not in text and "verify_recipients" not in text
    form = Fields("/messagerie")
    form.feed(text)
    assert pageweb.post("/messagerie", {**dict(form.fields), "domains": "exemple.fr autre.exemple.fr"}).status_code == 302
    saved = json.loads((pageweb.web.mail_dir / "mail-request.json").read_text())
    assert saved["digest_enabled"] is True and saved["max_message_mb"] == 33 and saved["verify_recipients"] is False and saved["domains"][0]["relay"] == "autre.exemple.fr:25"


def test_directory_page_escapes_and_searches(pageweb, tmp_path):
    pageweb.store("directory", {"recipients": [{"address": "a@exemple.fr"}]})
    (tmp_path / "dir").mkdir()
    (tmp_path / "dir" / "ldap.json").write_text(json.dumps({"synced_at": 1, "users": {"marie@exemple.fr": {"name": "<script>x</script>", "aliases": []}, "paul@exemple.fr": {"name": "Paul", "aliases": []}},
                                                            "groups": {"g": {"name": "<b>", "members": []}}}))
    text = pageweb.get("/annuaire")
    assert "<script>x" not in text and "&lt;script&gt;" in text and "<td data-label=\"Groupe\"><b>" not in text
    assert "marie@" not in pageweb.get("/annuaire?q=paul").split("<table")[1]


def test_certificate_refusal_is_immediate(pageweb):
    pytest.importorskip("cryptography")
    r = pageweb.post("/connexion-smtp/certificats/importer", {"cert": "bonjour", "key": "", "targets": "smtp"})
    assert r.status_code == 422 and "Aucun certificat" in r.get_data(as_text=True) and pageweb.request("tls") is None


def test_the_relay_is_kept_while_direct_sending_is_not_ready(pageweb):
    pageweb.store("smtp", RICH["smtp"], ("relay_password",))
    seen, blocked = [], {"domains": {}, "sending": {"checks": [{"key": "port25", "title": "Port 25 sortant", "level": "error", "points": [{"level": "error", "text": "fermé"}]}]}}

    def checker(names, ctx):
        seen.append(ctx)
        return blocked
    pageweb.web.app.config["DNS_CHECKER"] = checker
    empty = {"relay_host": "", "relay_port": "465", "relay_tls": "encrypt", "relay_user": "", "relay_password": ""}
    refused = pageweb.post("/connexion-smtp/routage/relais", empty)
    text = refused.get_data(as_text=True)
    assert refused.status_code == 422 and "Port 25 sortant : fermé" in text and 'name="force"' in text and pageweb.request("smtp") is None
    assert seen[0]["emits"] is True and seen[0]["relay"] == ""
    assert pageweb.post("/connexion-smtp/routage/relais", {**empty, "force": "on"}).status_code == 302 and pageweb.request("smtp")["relay"]["host"] == ""
    blocked["sending"]["checks"].clear()
    assert pageweb.post("/connexion-smtp/routage/relais", empty).status_code == 302 and len(seen) == 2
    pageweb.store("smtp", {})                                                # déjà en envoi direct : rien à contrôler
    assert pageweb.post("/connexion-smtp/routage/relais", empty).status_code == 302 and len(seen) == 2
