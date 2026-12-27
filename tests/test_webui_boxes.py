"""Console du nœud Boîtes : pages par rôle, comptes, alias, domaines, réglages, mots de passe et demandes."""
import json
import os
import re
import stat
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_webui import csrf, login, web  # noqa: F401 (« web » est une fixture)
from werkzeug.security import generate_password_hash

import app as webapp
import spambuntu_mail as mailcfg
from pages.messagerie import parse_mail_form

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "appliance" / "boxes"))
import spambuntu_boxes as boxes  # noqa: E402

SECRET = "Un mot de passe & très <secret>"


def fake_hash(char="b"):
    return f"{{ARGON2ID}}$argon2id$v=19$m=65536,t=3,p=1${char * 22}${char * 43}"


BASE = {"hostname": "boites.exemple.fr", "gateway": "10.0.0.2", "domains": ["exemple.fr", "vide.fr"],
        "accounts": [{"address": "jean@exemple.fr", "name": "Jean", "password_hash": fake_hash(), "quota_mb": 2048, "enabled": True},
                     {"address": "zoe@exemple.fr", "name": "", "password_hash": fake_hash("c"), "quota_mb": 500, "enabled": False}],
        "aliases": [{"address": "contact@exemple.fr", "targets": ["jean@exemple.fr"]}]}


@pytest.fixture
def node(env, tmp_path):
    webui = tmp_path / "webui.json"
    webui.write_text(json.dumps({"admin_user": "admin", "password_hash": generate_password_hash("correct horse battery"),
                                 "secret_key": "k" * 32}))
    application = webapp.create_app(str(webui), str(env.write_conf()), role="boxes")
    conf, state = tmp_path / "boxes.json", tmp_path / "boxes"
    conf.write_text(json.dumps(BASE))
    started, hashed = [], []

    def hasher(password):
        hashed.append(password)
        if len(password) < boxes.MIN_PASSWORD_CHARS:
            raise boxes.BoxesError("Le mot de passe doit contenir au moins 10 caractères")
        return fake_hash("n")

    application.config.update(
        TESTING=True, BOXES_CONF=str(conf), BOXES_STATE=str(state), COURRIER_CONF=str(tmp_path / "courrier.json"), PASSWORD_HASHER=hasher,
        UNIT_STARTER=lambda unit: (started.append(unit), (True, ""))[1],
        SERVICE_STATES=lambda: {"dovecot": "active", "postfix": "failed"}, NODE_ADDRESS=lambda gateway: "10.0.0.5")
    client = application.test_client()
    ns = SimpleNamespace(app=application, client=client, conf=conf, state=state, started=started, hashed=hashed,
                         request=state / "user" / boxes.REQUEST_NAME)
    ns.get = lambda path: client.get(path).get_data(as_text=True)
    ns.sent = lambda: json.loads(ns.request.read_text())
    return ns


@pytest.fixture
def admin(node):
    assert login(node.client).status_code == 302
    token = csrf(node.client, "/")
    node.post = lambda path, **data: node.client.post(path, data={**data, "csrf_token": token})
    return node


def by_address(items, address):
    return next(i for i in items if i["address"] == address)


# ------------------------------------------------------------------ rôles

def test_role_file(tmp_path, monkeypatch):
    role = tmp_path / "role"
    monkeypatch.setenv("SPAMBUNTU_ROLE_FILE", str(role))
    assert webapp.read_role() == "gateway"
    role.write_text("boxes\n")
    assert webapp.read_role() == "boxes"


def test_gateway_console_without_node_shows_no_mailbox_page(web):  # noqa: F811
    login(web.client)
    html = web.client.get("/regles").get_data(as_text=True)
    assert "Boîtes aux lettres" not in html and "/boites/" not in html
    assert web.client.get("/boites/aaaaaaaaaaaa/comptes").status_code == 404
    for path in ("/comptes", "/alias", "/domaines", "/reglages"):
        assert web.client.get(path).status_code == 404


def test_boxes_console_only_has_its_pages(admin):
    html = admin.get("/")
    assert re.findall(r'</svg>([^<]+)</a>', html.split("<nav")[1].split("</nav>")[0]) == [
        "Tableau de bord", "Comptes", "Alias", "Partage et listes", "Domaines", "Protection", "Réglages", "Réseau", "Annuaire", "Connexion unique", "Protection des accès", "Outlook", "Migration", "Administrateurs", "Journal d&#39;audit", "Sauvegardes", "Mises à jour"]
    for path in ("/quarantaine", "/journal", "/regles", "/ia", "/messagerie", "/authentification", "/connexion-smtp", "/supervision", "/sauvegarde", "/administrateurs/annuaire", "/administrateurs/jetons",
                 "/digest/x", "/mes-messages/x"):
        assert admin.client.get(path).status_code == 404, path
    assert admin.client.post("/digest/x", headers={"X-CSRF-Token": csrf(admin.client, "/")}).status_code == 404
    for path in ("/administrateurs", "/administrateurs/roles", "/administrateurs/sessions", "/administrateurs/acces", "/audit", "/compte"):
        assert admin.client.get(path).status_code == 200, path
    assert admin.client.get("/system/update").status_code == 200
    assert admin.client.get("/api/update/status").status_code == 200
    assert "workers" not in admin.get("/system/update/source") and admin.client.get("/api/update/nodes").get_json() == {"nodes": []}
    assert admin.client.get("/healthz").status_code == 200


def test_every_boxes_route_requires_login_and_csrf(node):
    rules = [r for r in node.app.url_map.iter_rules() if r.endpoint.startswith("boites.")
             and r.endpoint != "boites.mobile_profile"]         # seule exception : lien signé, voir test_mobiles.py
    assert len(rules) > 10
    for rule in rules:
        path = re.sub(r"<\w+>", "jean@exemple.fr", rule.rule)
        if "GET" in rule.methods:
            assert "/login" in node.client.get(path).headers["Location"]
        else:
            assert node.client.post(path).status_code == 403
    token = csrf(node.client)                       # jeton valide, mais personne n'est connecté
    assert "/login" in node.client.post("/domaines", data={"name": "x.fr", "csrf_token": token}).headers["Location"]
    login(node.client)
    assert node.client.post("/comptes/jean@exemple.fr/supprimer", data={"confirm": "on"}).status_code == 403
    assert not node.request.exists() and not node.started


def test_every_boxes_view_requires_a_permission(node):
    kit = node.app.extensions["spambuntu"]
    for endpoint, view in node.app.view_functions.items():
        if endpoint not in {"static", "healthz", "login", "logout", "boites.mobile_profile"} | kit.public_endpoints:
            assert getattr(view, "permission", None), endpoint
    for rule in node.app.url_map.iter_rules():
        if rule.endpoint.startswith("boites.") and "POST" in rule.methods:
            wanted = "system.write" if rule.endpoint.startswith("boites.backup") else "config.write" if rule.endpoint in ("boites.link_pair", "boites.link_unpair") else "boxes.write"
            assert node.app.view_functions[rule.endpoint].permission == wanted, rule.endpoint


def test_changes_are_audited_by_address_without_any_hash(admin):
    events = []
    admin.app.config["AUDIT_HOOK"] = lambda event, actor, detail: events.append((event, actor, detail))
    admin.post("/comptes/nouveau", **new_account())
    admin.post("/domaines", name="un.fr")
    assert [(e, a, d["section"], d["fields"]) for e, a, d in events] == [
        ("config.update", "admin", "boxes", ["comptes : ajouté marie.durand@exemple.fr"]), ("config.update", "admin", "boxes", ["domaines : ajouté un.fr"])]
    assert "argon2" not in json.dumps(events).lower()


def test_console_starts_without_the_packages_of_the_gateway(node):
    """Le nœud Boîtes n'installe ni dnspython, ni ldap3, ni cryptography… : son code ne doit pas les importer."""
    code = ("import sys\nfor name in ('dns', 'ldap3', 'cryptography', 'PIL', 'yaml', 'yara', 'defusedxml'): sys.modules[name] = None\n"
            f"sys.path.insert(0, {str(webapp.RELEASE_DIR / 'webui')!r})\nimport app\n"
            f"client = app.create_app({str(node.conf.parent / 'webui.json')!r}, None, 'boxes').test_client()\n"
            "from pages import audit\naudit.describe({'event': 'config.update', 'detail': {'section': 'boxes', 'fields': ['x']}})\n"
            "assert client.get('/healthz').status_code == 200 and client.get('/').status_code == 302\n")
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


def test_pages_render_without_hash_nor_inline_style(admin):
    for path in ("/", "/comptes", "/comptes?q=rien", "/comptes/nouveau", "/comptes/jean@exemple.fr/modifier",
                 "/comptes/jean@exemple.fr/mobile", "/comptes/zoe@exemple.fr/mobile", "/alias", "/alias/nouveau",
                 "/alias/contact@exemple.fr/modifier", "/domaines", "/reglages", "/protection"):
        r = admin.client.get(path)
        html = r.get_data(as_text=True)
        assert r.status_code == 200, path
        assert "argon2id" not in html.lower(), path
        assert not re.search(r"\sstyle=|<style|\son\w+=|<script(?! src=)", html), path
        if path != "/":
            assert r.headers["Cache-Control"] == "no-store"
        assert "style-src 'self'" in r.headers["Content-Security-Policy"]


# ------------------------------------------------------------------ comptes et mots de passe

def new_account(**over):
    return {"local": "Marie.Durand", "domain": "exemple.fr", "name": "Marie", "quota_mb": "1024", "enabled": "on",
            "password": SECRET, "password2": SECRET, **over}


def test_create_account_sends_full_config_with_hash_only(admin, capfd, caplog):
    r = admin.post("/comptes/nouveau", **new_account())
    assert r.status_code == 302
    assert admin.hashed == [SECRET] and admin.started == ["spambuntu-boxes-apply.service"]
    sent = admin.sent()
    assert by_address(sent["accounts"], "marie.durand@exemple.fr") == {
        "address": "marie.durand@exemple.fr", "name": "Marie", "password_hash": fake_hash("n"), "quota_mb": 1024, "enabled": True}
    assert {k: sent[k] for k in ("hostname", "gateway", "domains", "aliases")} == {k: BASE[k] for k in ("hostname", "gateway", "domains", "aliases")}
    assert sent["accounts"][:2] == BASE["accounts"]
    assert stat.S_IMODE(admin.request.stat().st_mode) == 0o600
    # Le mot de passe n'apparaît nulle part : ni fichiers, ni journaux, ni session, ni page suivante.
    out = capfd.readouterr()
    traces = [p.read_text() for p in admin.state.rglob("*") if p.is_file()] + [out.out, out.err, caplog.text, admin.get("/comptes")]
    with admin.client.session_transaction() as sess:
        traces.append(repr(dict(sess)))
    assert not any("très" in t for t in traces)


@pytest.mark.parametrize("over, message", [
    ({"password2": "autre mot de passe"}, "pas identiques"),
    ({"password": "court", "password2": "court"}, "au moins 10"),
    ({"quota_mb": "beaucoup"}, "Quota invalide"),
    ({"quota_mb": "0"}, "Quota invalide"),
    ({"local": "jean"}, "en double"),
    ({"local": "contact"}, "compte existant"),
    ({"local": "a b"}, "invalide"),
    ({"domain": "ailleurs.fr"}, "pas déclaré"),
])
def test_refused_account_keeps_the_form_but_not_the_password(admin, over, message):
    r = admin.post("/comptes/nouveau", **new_account(**over))
    html = r.get_data(as_text=True)
    assert r.status_code == 422 and message in html and 'value="Marie"' in html
    assert "très" not in html and "autre mot" not in html
    assert not admin.request.exists() and not admin.started


def test_the_menu_shows_who_is_connected_not_the_mailbox(admin):
    foot = admin.get("/comptes/jean@exemple.fr/modifier").split('class="sidebar-foot"')[1].split("</form>")[0]
    assert "Administrateur" in foot and "Jean" not in foot


def test_edit_account_keeps_password_when_empty(admin):
    admin.post("/comptes/jean@exemple.fr/modifier", name="Jean D.", quota_mb="4096", password="", password2="")
    assert by_address(admin.sent()["accounts"], "jean@exemple.fr") == {
        "address": "jean@exemple.fr", "name": "Jean D.", "password_hash": fake_hash(), "quota_mb": 4096, "enabled": False}
    assert not admin.hashed
    admin.post("/comptes/jean@exemple.fr/modifier", name="Jean", quota_mb="4096", enabled="on", password=SECRET, password2=SECRET)
    assert by_address(admin.sent()["accounts"], "jean@exemple.fr")["password_hash"] == fake_hash("n")
    # Une confirmation seule est une erreur de saisie, pas « mot de passe inchangé ».
    assert admin.post("/comptes/jean@exemple.fr/modifier", name="Jean", quota_mb="1", password2=SECRET).status_code == 422
    assert admin.post("/comptes/inconnu@exemple.fr/modifier", name="x", quota_mb="1").status_code == 404


def test_delete_account(admin):
    admin.post("/comptes/zoe@exemple.fr/supprimer")
    assert "confirmation" in admin.get("/") and not admin.request.exists()
    admin.post("/comptes/jean@exemple.fr/supprimer", confirm="on")
    assert "contact@exemple.fr" in admin.get("/") and not admin.request.exists()
    admin.post("/comptes/zoe@exemple.fr/supprimer", confirm="on")
    assert [a["address"] for a in admin.sent()["accounts"]] == ["jean@exemple.fr"]


def test_search_and_pagination(admin):
    many = [{**BASE["accounts"][0], "address": f"u{i:03d}@exemple.fr"} for i in range(120)]
    admin.conf.write_text(json.dumps({**BASE, "accounts": many, "aliases": []}))
    assert "Page 1 / 3" in admin.get("/comptes")
    assert "u119@exemple.fr" in admin.get("/comptes?page=3")
    html = admin.get("/comptes?q=U007")
    assert "u007@exemple.fr" in html and "u008@exemple.fr" not in html


def test_real_hash_function_is_the_default(env, tmp_path):
    webui = tmp_path / "w.json"
    webui.write_text(json.dumps({"admin_user": "a", "password_hash": "x", "secret_key": "k"}))
    application = webapp.create_app(str(webui), str(env.write_conf()), role="boxes")
    assert application.config["PASSWORD_HASHER"] is boxes.hash_password


# ------------------------------------------------------------------ alias, domaines, réglages

def test_aliases(admin):
    admin.post("/alias/nouveau", local="Equipe", domain="exemple.fr", targets="jean@exemple.fr, zoe@exemple.fr\ncontact@exemple.fr")
    assert by_address(admin.sent()["aliases"], "equipe@exemple.fr")["targets"] == ["jean@exemple.fr", "zoe@exemple.fr", "contact@exemple.fr"]
    r = admin.post("/alias/contact@exemple.fr/modifier", targets="equipe@exemple.fr")
    assert r.status_code == 422 and "boucle" in r.get_data(as_text=True)
    admin.post("/alias/contact@exemple.fr/supprimer")
    assert "Retirez d" in admin.get("/")
    admin.post("/alias/equipe@exemple.fr/supprimer")
    assert admin.sent()["aliases"] == BASE["aliases"]


def test_domains(admin):
    admin.post("/domaines", name="Nouveau.FR")
    assert admin.sent()["domains"] == ["exemple.fr", "vide.fr", "nouveau.fr"]
    admin.post("/domaines/vide.fr/supprimer")
    assert admin.sent()["domains"] == ["exemple.fr", "nouveau.fr"]
    admin.post("/domaines/exemple.fr/supprimer")
    assert "exemple.fr" in admin.sent()["domains"]
    before = admin.sent()
    r = admin.post("/domaines", name="pas un domaine")
    assert r.status_code == 422 and "Modification refusée" in r.get_data(as_text=True) and 'value="pas un domaine"' in r.get_data(as_text=True) and admin.sent() == before


def test_settings_and_gateway_instructions(admin):
    html = admin.get("/reglages")
    block, network = re.findall(r'<pre class="preview">(.*?)</pre>', html, re.S)
    assert block.splitlines() == ["exemple.fr 10.0.0.5:25", "vide.fr 10.0.0.5:25"] and network == "10.0.0.5"
    # Les lignes affichées sont acceptées telles quelles par la page Messagerie de la passerelle.
    parsed = parse_mail_form({"domains": block, "trusted_networks": network, "tag": "6", "quarantine": "10", "reject": "15",
                                     "max_message_mb": "50"})
    cfg = mailcfg.validate(parsed)
    assert cfg["domains"][0] == {"name": "exemple.fr", "relay": "10.0.0.5:25"}
    admin.post("/reglages", hostname="Mail.exemple.fr", gateway="10.0.0.9")
    sent = admin.sent()
    assert (sent["hostname"], sent["gateway"], sent["accounts"]) == ("mail.exemple.fr", "10.0.0.9", BASE["accounts"])
    r = admin.post("/reglages", hostname="x", gateway="127.0.0.1")
    assert r.status_code == 422 and "boucle" in r.get_data(as_text=True) and 'value="127.0.0.1"' in r.get_data(as_text=True)


# ------------------------------------------------------------------ demandes

def test_quick_changes_accumulate(admin):
    admin.post("/domaines", name="un.fr")
    admin.post("/domaines", name="deux.fr")
    assert admin.sent()["domains"][-2:] == ["un.fr", "deux.fr"]


def test_request_is_accepted_by_the_root_side(admin):
    admin.post("/comptes/nouveau", **new_account())
    data, _ = boxes.read_request(admin.request)
    assert boxes.validate(data) == data


def test_unreadable_configuration_blocks_every_change(admin):
    admin.conf.write_text("{")
    assert admin.client.get("/comptes").status_code == 500
    r = admin.post("/domaines", name="un.fr")
    assert r.status_code == 500 and "illisible" in r.get_data(as_text=True) and "illisible" in admin.get("/")
    assert not admin.request.exists() and not admin.started


def test_unit_failure_withdraws_the_request(admin):
    admin.app.config["UNIT_STARTER"] = lambda unit: (False, "sudo refusé")
    assert "sudo refusé" in admin.post("/domaines", name="un.fr").get_data(as_text=True) and not admin.request.exists()


def test_stuck_then_expired_request(admin):
    admin.post("/domaines", name="un.fr")
    assert "en cours d" in admin.get("/")
    old = time.time() - 60
    os.utime(admin.request, (old, old))
    assert "Relancer l" in admin.get("/")
    admin.post("/application/relancer")
    assert admin.started == ["spambuntu-boxes-apply.service"] * 2
    old = time.time() - boxes.REQUEST_MAX_AGE - 5
    os.utime(admin.request, (old, old))
    assert "expirée" in admin.get("/") and not admin.request.exists()


def test_last_failure_and_services_are_shown(admin):
    (admin.state / "user").mkdir(parents=True)
    boxes.write_status(admin.state, False, "Configuration Postfix refusée")
    html = admin.get("/")
    assert "Configuration Postfix refusée" in html and "En échec" in html and "Actif" in html


# ------------------------------------------------------------------ annuaire

@pytest.fixture
def directory(admin, tmp_path, monkeypatch):
    root, calls = tmp_path / "racine", []
    (root / "etc/spambuntu").mkdir(parents=True)
    answers = {"apply": {"ok": True}, "test": {"ok": True, "server": "dc1", "users": 2, "usable": 1, "ignored": 0, "notes": ["<b>note</b>"], "sample": [
        {"address": "marie@exemple.fr", "name": "<script>", "aliases": [], "disabled": False}]}, "accept": {"ok": True, "message": "1 compte"}}
    admin.app.config.update(IDENTITY_ROOT=str(root), TOOL_RUNNER=lambda program, args, timeout, stdin=None: calls.append((program, args, json.loads(stdin or "{}"))) or answers[args[0]])
    monkeypatch.setattr(boxes, "DIRECTORY_PATH", root / "etc/spambuntu/directory-accounts.json")
    admin.root, admin.calls, admin.answers = root, calls, answers
    admin.enable = lambda users, **more: ((root / "etc/spambuntu/identity.json").write_text(json.dumps({"directory": {
        "enabled": True, "servers": ["dc1.exemple.fr"], "bind_dn": "lecture", "base_dn": "DC=x", **more}, "stored": ["bind_password"]})),
        boxes.DIRECTORY_PATH.write_text(json.dumps({"users": users, "owners": {a: u["id"] for a, u in users.items()}})))
    return admin


PERSON = {"name": "Marie", "aliases": ["m@exemple.fr"], "id": "guid:" + "a" * 32, "dn": "CN=M", "logins": ["marie"], "disabled": False, "stamp": "1" * 32}
FORM = {"enabled": "on", "kind": "ad", "servers": "dc1.exemple.fr", "port": "0", "security": "ldaps", "bind_dn": "lecture", "base_dn": "DC=x", "user_filter": "(mail=*)",
        "group_filter": "(objectClass=group)", "name_attribute": "cn", "mail_attribute": "mail", "alias_attributes": "proxyAddresses", "member_attribute": "member",
        "interval": "15", "max_drop": "30", "quota_mb": "1000"}


def test_directory_page_sends_settings_to_root(directory):
    assert directory.post("/annuaire", **FORM, bind_password="secret & <x>").status_code == 302
    program, args, sent = directory.calls[0]
    assert (program, args) == ("spambuntu-boxes-identity", ["apply"]) and sent["secrets"] == {"bind_password": "secret & <x>"} and sent["confirm"] is False
    assert sent["settings"]["directory"]["quota_mb"] == 1000 and "secret" not in json.dumps(sent["settings"])


def test_directory_page_never_shows_a_secret(directory):
    directory.enable({"marie@exemple.fr": PERSON})
    page = directory.get("/annuaire")
    assert "Valeur enregistrée" in page and "1 compte(s)" not in page.split("<form")[0] or "bind_password" in page
    html = directory.post("/annuaire", **FORM, bind_password="secret-tape", test="1").get_data(as_text=True)
    assert "secret-tape" not in html and "&lt;script&gt;" in html and "&lt;b&gt;note" in html
    directory.answers["apply"] = {"ok": False, "error": "1 compte(s) : cochez la confirmation si c'est voulu"}
    refused = directory.post("/annuaire", **FORM, bind_password="secret-tape")
    assert refused.status_code == 422 and "secret-tape" not in refused.get_data(as_text=True) and 'name="confirm"' in refused.get_data(as_text=True)
    assert directory.post("/annuaire", **{**FORM, "security": "none"}).status_code == 422 and len(directory.calls) == 2


def test_directory_accounts_are_shown_but_not_edited(directory):
    directory.enable({"marie@exemple.fr": PERSON})
    page = directory.get("/comptes")
    assert "marie@exemple.fr" in page and ">Annuaire<" in page and "/comptes/marie@exemple.fr/modifier" not in page and "/comptes/jean@exemple.fr/modifier" in page
    assert directory.client.get("/comptes/marie@exemple.fr/modifier").status_code == 404
    assert directory.client.get("/comptes/marie@exemple.fr/mobile").status_code == 200
    assert "m@exemple.fr" in directory.get("/alias")
    assert directory.post("/alias/nouveau", local="ventes", domain="exemple.fr", targets="marie@exemple.fr").status_code == 302
    assert [a["address"] for a in directory.sent()["accounts"]] == ["jean@exemple.fr", "zoe@exemple.fr"]     # jamais recopiés dans boxes.json


def test_directory_actions(directory):
    directory.post("/annuaire/synchroniser")
    assert directory.started == ["spambuntu-boxes-directory.service"]
    directory.post("/annuaire/accepter")
    assert directory.calls[-1][:2] == ("spambuntu-boxes-identity", ["accept"])


# ------------------------------------------------------------------ connexion unique

SSO = {"enabled": "on", "issuer": "https://sso.exemple.fr/realms/x", "client_id": "messagerie", "scopes": "openid email", "claim": "email", "require_verified": "on",
       "label": "Entreprise", "auto": "on", "password_form": "on"}


def test_sso_page(directory):
    page = directory.get("/connexion-unique")
    assert "https://boites.exemple.fr/sso/retour" in page
    assert directory.post("/connexion-unique", **SSO, client_secret="secret-tape").status_code == 302
    program, args, sent = directory.calls[-1]
    assert args == ["apply"] and sent["secrets"] == {"client_secret": "secret-tape"} and sent["settings"]["oidc"]["issuer"] == SSO["issuer"]
    directory.answers["test"] = {"ok": False, "error": "certificat <refusé>"}
    html = directory.post("/connexion-unique", **SSO, client_secret="secret-tape", test="1").get_data(as_text=True)
    assert directory.calls[-1][2]["what"] == "oidc" and "secret-tape" not in html and "certificat &lt;refusé&gt;" in html


@pytest.mark.parametrize("change", [{"issuer": "http://sso.exemple.fr"}, {"issuer": "https://u:p@sso.exemple.fr"}, {"client_id": ""}, {"scopes": "email"}, {"claim": "a b"}, {"label": "<b>"}, {"private_ca": "x"}])
def test_sso_settings_refused(directory, change):
    assert directory.post("/connexion-unique", **{**SSO, **change}, client_secret="x").status_code == 422 and not directory.calls


def test_windows_session_settings(directory):
    import io
    directory.enable({})
    assert "ktpass" in directory.get("/connexion-unique")
    answer = directory.post("/connexion-unique/windows", enabled="on", networks="10.0.0.0/8\n192.168.1.0/24", keytab=(io.BytesIO(b"\x05\x02cle"), "x.keytab"))
    sent = directory.calls[-1][2]
    assert answer.status_code == 302 and sent["secrets"] == {"keytab": "BQJjbGU="} and sent["settings"]["kerberos"] == {"enabled": True, "networks": ["10.0.0.0/8", "192.168.1.0/24"]}
    before = len(directory.calls)
    assert directory.post("/connexion-unique/windows", enabled="on", networks="<x>").status_code == 422
    assert directory.post("/connexion-unique/windows", enabled="on", keytab=(io.BytesIO(b"x" * 70000), "x")).status_code == 422 and len(directory.calls) == before


# ------------------------------------------------------------------ protection des accès

GUARD = {"enabled": "on", "failures": "10", "window": "10", "block_minutes": "15", "retention_days": "90", "admin_email": "chef@exemple.fr", "exceptions": "203.0.113.5\n10.0.0.0/8", "notify_user": "on"}


@pytest.fixture
def protected(directory):
    directory.answers.update({"act": {"ok": True, "message": "débloquée"}, "read": {"ok": True, "more": True, "page": 1, "blocks": [{"network": "203.0.113.9/32", "until": 1800000000, "since": 0, "user": ""}],
                              "rows": [{"compte": "jean@exemple.fr", "service": "imap", "ip": "203.0.113.9", "ok": 1, "methode": "", "debut": 1, "fin": 1800000000, "nombre": 3, "nouveau": 1}]}})
    directory.settings = lambda **sections: (directory.root / "etc/spambuntu/access.json").write_text(json.dumps(sections))
    return directory


def test_access_page(protected):
    assert "Adresses bloquées" not in protected.get("/acces") and not protected.calls            # désactivée : aucun programme root
    assert protected.post("/acces", **GUARD).status_code == 302
    program, args, sent = protected.calls[-1]
    assert (program, args) == ("spambuntu-boxes-access", ["apply"]) and sent["settings"]["guard"]["exceptions"] == ["203.0.113.5/32", "10.0.0.0/8"]
    protected.settings(guard={"enabled": True})
    assert "203.0.113.9/32" in protected.get("/acces")
    protected.post("/acces/debloquer", network="203.0.113.9/32")
    assert protected.calls[-1][1:] == (["act"], {"action": "unblock", "network": "203.0.113.9/32"})
    refused = protected.post("/acces", **{**GUARD, "exceptions": "0.0.0.0/0"})
    assert refused.status_code == 422 and "trop large" in refused.get_data(as_text=True)
    protected.answers["read"] = {"ok": False, "error": "<b>muet</b>"}
    assert "&lt;b&gt;muet" in protected.get("/acces")


def test_access_journal(protected):
    assert "commence quand" in protected.get("/acces/connexions")
    protected.settings(guard={"enabled": True})
    page = protected.get("/acces/connexions?compte=Jean@exemple.fr&echecs=1&page=2")
    assert protected.calls[-1][2] == {"what": "journal", "user": "jean@exemple.fr", "failed": True, "page": 2}
    assert "Nouveau réseau" in page and "Plus anciennes" in page and "style=" not in page and "Tableau de bord" in page


def test_two_factor_page(protected):
    protected.answers["read"] = {"ok": True, "accounts": {"jean@exemple.fr": {"since": 1800000000, "codes": 9, "apps": [{"id": 4, "label": "<b>Outlook", "created": 1, "used": 0, "by": "personne"}]}}}
    assert "Réinitialiser" not in protected.get("/acces/double") and not protected.calls
    form = {"enabled": "on", "required": "list", "accounts": "jean@exemple.fr"}
    assert protected.post("/acces/double", **form).status_code == 302
    sent = protected.calls[-1][2]
    assert sent["settings"]["two_factor"] == {"enabled": True, "required": "list", "accounts": ["jean@exemple.fr"]} and sent["confirm"] is False
    protected.answers["apply"] = {"ok": False, "error": "1 compte(s) : cochez la confirmation si c'est voulu"}
    assert 'name="confirm"' in protected.post("/acces/double", **form).get_data(as_text=True)
    assert protected.post("/acces/double", **{**form, "accounts": ""}).status_code == 422
    protected.settings(two_factor={"enabled": True, "required": "list", "accounts": ["jean@exemple.fr"]})
    page = protected.get("/acces/double")
    assert "&lt;b&gt;Outlook" in page and "zoe@exemple.fr" not in page and "style=" not in page


def test_two_factor_actions(protected):
    protected.settings(two_factor={"enabled": True})
    protected.answers["read"] = {"ok": True, "accounts": {}}
    events = []
    protected.app.config["AUDIT_HOOK"] = lambda event, actor, detail: events.append((event, detail))
    protected.answers["act"] = {"ok": True, "password": "abcd-efgh"}
    page = protected.post("/acces/double/creer", address="jean@exemple.fr", label="Copieur")
    assert "abcd-efgh" in page.get_data(as_text=True) and "abcd-efgh" not in protected.get("/acces/double")
    protected.post("/acces/double/reinitialiser", address="jean@exemple.fr", apps="on")
    assert {"action": "reset", "apps": True, "address": "jean@exemple.fr"} in [c[2] for c in protected.calls]
    before = len(protected.calls)
    assert protected.post("/acces/double/autre", address="x").status_code == 302 and len(protected.calls) == before
    assert [e for e, _ in events if e != "console.action"] == ["boxes.app_create", "boxes.factor_reset"] and "abcd" not in json.dumps(events)
