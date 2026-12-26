"""Console unique : pages des nœuds et des boîtes aux lettres servies par la passerelle.

`Machines` joue les programmes root (spambuntu-nodes, spambuntu-sandboxctl) d'après docs/noeuds.md : elle applique vraiment les modifications
nommées (spambuntu_boxes_edit) à la configuration de chaque nœud, et refuse ou se tait comme un vrai nœud."""
import copy
import html
import json
import re
import sys
import time
from pathlib import Path

import pytest
from test_admin import account
from test_webui import auth, csrf, login, web  # noqa: F401 (fixtures)
from test_webui_boxes import BASE, SECRET, by_address, fake_hash, new_account

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "appliance" / "boxes"))
import boites_noeud as noeud  # noqa: E402
import spambuntu_boxes as boxes  # noqa: E402
import spambuntu_boxes_edit as edits  # noqa: E402

ONE, TWO, VERSION = "a1b2c3d4e5f6", "0123456789ab", "0.5.0"
CODE = "K7QM-2D9X-T4WB-HN6R-8CJF-Y3VP-5GLA-RE2S"


class Machines:
    """Passerelle, nœuds et workers en mémoire."""

    def __init__(self, view_path):
        self.view_path, self.nodes, self.workers, self.calls, self.grant, self.pairing, self.error, self.detonation = Path(view_path), {}, [], [], None, None, "", True
        self.publish()

    def publish(self):
        self.view_path.write_text(json.dumps({"nodes": [{k: n["row"][k] for k in ("id", "name", "address")} for n in self.nodes.values()]}))

    def add(self, ident=ONE, name="boites", address="10.0.0.5", cfg=None, **row):
        now = int(time.time())
        report = {"version": VERSION, "update": {"state": "current", "version": VERSION, "message": "", "at": 0, "follow": False},
                  "services": [{"unit": u, "state": "active"} for u in ("dovecot.service", "postfix.service", "sogo.service", "nginx.service")], "queue": {"waiting": 0, "deferred": 0, "oldest": 0},
                  "disks": [{"path": "/", "percent": 21, "free": 48 * 2**30, "total": 60 * 2**30}, {"path": "/var/vmail", "percent": 34, "free": 66 * 2**30, "total": 100 * 2**30}],
                  "courrier": {"internal": "active", "waiting": 2, "alerts": 1, "held": 0},
                  "backup": {"state": "ok", "at": now - 40000}, "certificates": [{"name": "mail", "expires": now + 80 * 86400}, {"name": "console", "expires": now + 3000 * 86400}]}
        self.nodes[ident] = {"cfg": boxes.validate(copy.deepcopy(cfg or BASE)), "reason": "", "console": "closed", "migration": {}, "view": {}, "backup": {
            "state": "ok", "at": now - 40000, "message": "", "last": {"at": now - 40000, "size": 3 * 2**30}, "same_volume": False},
            "row": {"id": ident, "name": name, "address": address, "address_seen": address, "created": now - 90 * 86400, "last_seen": now - 95, "online": True, **report,
                    "domains": [{"name": "exemple.fr", "recipients": 3, "signed": True}], "waiting": [], "absent": [], "fresh": True, "moved": False, "trusted": True, "problems": [], **row}}
        self.publish()
        return self.nodes[ident]

    def orders(self, command=None):
        return [c for c in self.calls if c[0] == "order" and command in (None, c[1]["command"])]

    def __call__(self, program, args, timeout=60, stdin=None):
        payload = json.loads(stdin) if stdin else None
        self.calls.append((args[0], payload))
        if program == "spambuntu-sandboxctl":
            if args[0] == "pair":
                self.pairing = {"expires": int(time.time()) + 900, "used": False, "valid": True}
                return {"ok": True, "code": CODE, "expires": self.pairing["expires"]}
            return {"ok": True, "workers": self.workers, "pairing": self.pairing, "version": VERSION, "follow": True}
        if program != "spambuntu-nodes":
            return {"ok": False, "error": "inattendu"}
        if args == ["list"]:
            return {"ok": True, "nodes": [copy.deepcopy(n["row"]) for n in self.nodes.values()], "error": self.error, "port": 8446, "max": 8, "version": VERSION, "grant": self.grant}
        if args == ["pair"]:
            self.grant = {"expires": int(time.time()) + 900, "domains": payload["domains"], "address": payload["address"]}
            return {"ok": True, "code": CODE, **self.grant} if "refusé.fr" not in payload["domains"] else {"ok": False, "error": "Domaines accordés : nom invalide « refusé.fr »"}
        if args == ["revoke"]:
            del self.nodes[payload["id"]]
            self.publish()
        return self.order(payload) if args == ["order"] else {"ok": True, "message": "Fait"}

    def order(self, sent):
        assert set(sent) == {"id", "command", "args", "ticket", "ip"} and sent["ticket"], "ordre sans ticket"
        node, command, args = self.nodes[sent["id"]], sent["command"], sent["args"]
        if node["reason"]:
            return {"ok": False, "reason": node["reason"], "error": node.get("error", "détail de root")}
        if command == "edit":
            assert set(args) == {"name", "args"}
            new = copy.deepcopy(node["cfg"])
            try:
                edits.apply_edit(new, args["name"], args["args"])
                node["cfg"] = boxes.validate(new)
            except boxes.BoxesError as exc:
                return {"ok": False, "reason": "refused", "error": str(exc)}
            return {"ok": True, "data": {"config": boxes.public_view(node["cfg"])}}
        if command == "migration" and args["action"] != "show":
            node["migration"] = {"action": args["action"], "running": True, "ok": False, "started": int(time.time()), "accounts": [], "notes": []}
        if command == "console":
            node["console"] = "open" if args["open"] else "closed"
        if command == "update":
            node["row"]["update"] = {**node["row"]["update"], **({"follow": args["follow"]} if "follow" in args else {}), **({"state": "updating"} if args["now"] else {})}
        return {"ok": True, "data": {
            "view": lambda: {"config": boxes.public_view(node["cfg"]), "version": VERSION, "protocol": 1, "services": [], "disk": None, "backup": node["backup"], "certificates": ["la messagerie", "la console"],
                             "console": node["console"], "link": {}, **node["view"]},
            "mobile": lambda: {"path": "/mobile/ImplYW4i.Z2qJ5w.8fHqkQ_ab-12345678901234567890", "hostname": node["cfg"]["hostname"], "expires": int(time.time()) + 900, **node.get("mobile", {})},
            "migration": lambda: node["migration"], "backup": lambda: {"started": True}, "update": lambda: {"started": True, "follow": False}, "console": lambda: {"console": node["console"]}}[command]()}


@pytest.fixture
def desk(auth):  # noqa: F811
    """Console de la passerelle, administrateur connecté."""
    auth.machines = Machines(auth.app.config["NODES_VIEW"])
    auth.events = []
    auth.app.config.update(TOOL_RUNNER=auth.machines, PASSWORD_HASHER=lambda password: (boxes.check_password(password), fake_hash("n"))[1],
                           AUDIT_HOOK=lambda event, actor, detail: auth.events.append((event, actor, detail)))
    auth.get = lambda path, **kw: auth.client.get(path, **kw).get_data(as_text=True)
    auth.post = lambda path, **data: auth.client.post(path, data={**data, "csrf_token": auth.token})
    return auth


@pytest.fixture
def one(desk):
    desk.node = desk.machines.add()
    return desk


def at(path, ident=ONE):
    return f"/boites/{ident}{path}"


def menu(page):
    return re.sub(r"<svg.*?</svg>", "", page.split('<nav class="nav"')[1].split("</nav>")[0], flags=re.S)


PAGES = ("/comptes", "/comptes?q=rien", "/comptes/nouveau", "/comptes/jean@exemple.fr/modifier", "/comptes/jean@exemple.fr/mobile", "/comptes/zoe@exemple.fr/mobile", "/alias", "/alias/nouveau",
         "/alias/contact@exemple.fr/modifier", "/domaines", "/reglages", "/migration")


# ------------------------------------------------------------------ menu

def test_menu_appears_with_the_first_node_and_the_switch_with_the_second(desk):
    assert "Boîtes aux lettres" not in desk.get("/noeuds") and "Ajouter un nœud" in desk.get("/noeuds")
    desk.machines.add()
    desk.machines.calls.clear()
    page = desk.get("/regles")
    assert re.findall(rf'href="/boites/{ONE}/(\w+)"', menu(page)) == ["comptes", "alias", "domaines", "reglages", "migration"] and "nd-switch" not in page
    assert not desk.machines.calls                                                          # le menu ne lance aucun programme
    assert "nd-switch" not in desk.get(at("/comptes"))
    desk.machines.add(TWO, "boites-lyon", "10.0.0.6")
    page = desk.get(at("/domaines", TWO))
    assert 'class="nd-switch"' in page and f'href="{at("/domaines")}"' in page and f'href="{at("/alias", TWO)}"' in menu(page)
    assert f'href="{at("/comptes", TWO)}"' in menu(desk.get("/regles"))                    # le menu suit le dernier nœud consulté
    del desk.machines.nodes[TWO]
    desk.machines.publish()
    assert f'href="{at("/comptes")}"' in menu(desk.get("/regles"))


@pytest.mark.parametrize("content", ["", "[]", '{"nodes": 3}', '{"nodes": [{"id": "../x", "name": "a", "address": "10.0.0.5"}, {"id": "a1b2c3d4e5f6", "name": "a", "address": "<b>"}, 4]}'])
def test_a_damaged_list_of_nodes_never_breaks_a_page(desk, content):
    desk.machines.view_path.write_text(content)
    assert "Boîtes aux lettres" not in desk.get("/regles")


# ------------------------------------------------------------------ les pages du nœud, vues d'ici

def test_pages_are_served_with_a_single_view_and_nothing_secret(one):
    for path in PAGES:
        one.machines.calls.clear()
        r = one.client.get(at(path))
        page = r.get_data(as_text=True)
        assert r.status_code == 200 and "jean@exemple.fr" in page or path in ("/comptes?q=rien", "/comptes/nouveau", "/comptes/zoe@exemple.fr/mobile", "/alias/nouveau", "/domaines", "/reglages", "/migration"), path
        assert len(one.machines.orders("view")) <= 1 and len(one.machines.orders()) <= 2, path
        assert "argon2id" not in page.lower() and not re.search(r"\sstyle=|<style|\son\w+=|<script(?! src=)", page), path
        assert r.headers["Cache-Control"] == "no-store" and "en cours d'application" not in html.unescape(page), path
        assert not re.search(r'(href|action)="/(comptes|alias|domaines|reglages|migration)', page), path            # aucun lien ne quitte le nœud affiché


def test_an_account_is_created_on_the_node_and_the_password_stays_here(one, capfd, caplog):
    r = one.post(at("/comptes/nouveau"), **new_account())
    assert r.status_code == 302 and r.headers["Location"] == at("/comptes")
    sent = one.machines.orders("edit")
    assert len(sent) == 1 and not one.machines.orders("view") and sent[0][1]["args"] == {"name": "account.add", "args": {
        "address": "Marie.Durand@exemple.fr", "name": "Marie", "enabled": True, "quota_mb": 1024, "password_hash": fake_hash("n")}}
    page = one.get(at("/comptes"))
    assert "Compte marie.durand@exemple.fr créé." in page and "application en cours" not in page
    assert by_address(one.node["cfg"]["accounts"], "marie.durand@exemple.fr")["password_hash"] == fake_hash("n")
    out = capfd.readouterr()
    with one.client.session_transaction() as sess:
        traces = [repr(dict(sess)), json.dumps(one.machines.calls, ensure_ascii=False), repr(one.events), page, out.out, out.err, caplog.text]
    assert not any("très" in t for t in traces)
    assert not one.events                                        # l'ordre exécuté est inscrit par root, une seule fois


def test_the_real_hash_is_the_one_a_node_accepts(web):  # noqa: F811
    assert web.app.config["PASSWORD_HASHER"] is boxes.hash_password_here
    low_level = pytest.importorskip("argon2.low_level")
    digest = boxes.hash_password_here(SECRET)
    assert boxes.valid_hash(digest) and digest.startswith("{ARGON2ID}$argon2id$v=19$m=65536,t=3,p=1$") and digest != boxes.hash_password_here(SECRET)
    assert low_level.verify_secret(digest.removeprefix("{ARGON2ID}").encode(), SECRET.encode(), low_level.Type.ID)


@pytest.mark.parametrize("password, message", [("court", "au moins 10"), ("é" * 200, "trop long"), ("dix caractères\n", "caractère de contrôle"), ("\ud800" * 12, "caractère invalide"), (None, "au moins 10")])
def test_both_hash_functions_refuse_the_same_passwords(password, message):
    said = []
    for function in (boxes.hash_password, boxes.hash_password_here):
        with pytest.raises(boxes.BoxesError) as exc:
            function(password)
        said.append(str(exc.value))
    assert said[0] == said[1] and message in said[0]


def test_a_missing_argon2_package_says_what_to_install(monkeypatch):
    monkeypatch.setitem(sys.modules, "argon2", None)
    monkeypatch.setitem(sys.modules, "argon2.low_level", None)
    with pytest.raises(boxes.BoxesError, match="python3-argon2") as exc:
        boxes.hash_password_here(SECRET)
    assert "très" not in str(exc.value)
    assert "python3-argon2" in (Path(boxes.__file__).parents[1] / "packages.txt").read_text().splitlines()


def test_every_change_uses_a_named_edit(one):
    one.post(at("/comptes/jean@exemple.fr/modifier"), name="Jean D.", quota_mb="4096", enabled="on", password="", password2="")
    assert by_address(one.node["cfg"]["accounts"], "jean@exemple.fr") == {"address": "jean@exemple.fr", "name": "Jean D.", "password_hash": fake_hash(), "quota_mb": 4096, "enabled": True}
    one.post(at("/alias/nouveau"), local="equipe", domain="exemple.fr", targets="jean@exemple.fr zoe@exemple.fr")
    one.post(at("/alias/contact@exemple.fr/modifier"), targets="zoe@exemple.fr")
    one.post(at("/comptes/jean@exemple.fr/supprimer"))                                      # sans confirmation : rien ne part
    one.post(at("/domaines"), name="Nouveau.FR")
    one.post(at("/domaines/vide.fr/supprimer"))
    one.post(at("/reglages"), hostname="courrier.exemple.fr", gateway="10.6.6.6")
    one.post(at("/alias/equipe@exemple.fr/supprimer"))
    one.post(at("/comptes/jean@exemple.fr/supprimer"), confirm="on")
    assert [c[1]["args"]["name"] for c in one.machines.orders("edit")] == ["account.update", "alias.add", "alias.update", "domain.add", "domain.delete", "settings", "alias.delete", "account.delete"]
    cfg = one.node["cfg"]
    assert (cfg["hostname"], cfg["gateway"], cfg["domains"]) == ("courrier.exemple.fr", "10.0.0.2", ["exemple.fr", "nouveau.fr"])
    assert [a["address"] for a in cfg["accounts"]] == ["zoe@exemple.fr"] and cfg["aliases"] == [{"address": "contact@exemple.fr", "targets": ["zoe@exemple.fr"]}]


def test_a_domain_created_here_is_granted_at_once_unless_it_is_delivered_elsewhere(one, monkeypatch):
    kit = one.app.extensions["spambuntu"]
    monkeypatch.setattr(kit, "mail_config", lambda: {"domains": [{"name": "ancien.fr", "relay": "10.9.9.9:25"}]})
    one.post(at("/domaines"), name="Neuf.fr")
    asked = [payload for verb, payload in one.machines.calls if verb == "approve"]
    assert len(asked) == 1 and (asked[0]["id"], asked[0]["domains"]) == (ONE, ["neuf.fr"]) and "arrive maintenant à ce nœud" in one.get(at("/domaines"))
    one.machines.calls.clear()
    one.post(at("/domaines"), name="ancien.fr")
    page = html.unescape(one.get(at("/domaines")))
    assert not [v for v, _ in one.machines.calls if v == "approve"] and "aujourd'hui livré à 10.9.9.9:25" in page and "ancien.fr" in one.node["cfg"]["domains"]


# ------------------------------------------------------------------ refus et pannes

def test_a_refused_change_keeps_what_was_typed_except_passwords(one):
    r = one.post(at("/comptes/nouveau"), **new_account(local="jean", name="Marie & co"))
    page = html.unescape(r.get_data(as_text=True))
    assert r.status_code == 422 and "Compte en double" in page and 'value="jean"' in page and 'value="1024"' in page and "Saisissez de nouveau le mot de passe" in page and "très" not in page
    r = one.post(at("/alias/nouveau"), local="tous", domain="exemple.fr", targets="absent@exemple.fr")
    assert r.status_code == 422 and "absent@exemple.fr</textarea>" in r.get_data(as_text=True)
    r = one.post(at("/reglages"), hostname="pas un nom")
    assert r.status_code == 422 and 'value="pas un nom"' in r.get_data(as_text=True) and "Modification refusée" in r.get_data(as_text=True)
    r = one.post(at("/domaines"), name="pas un domaine")
    assert r.status_code == 422 and 'value="pas un domaine"' in r.get_data(as_text=True)
    assert one.post(at("/comptes/inconnu@exemple.fr/modifier"), name="x", quota_mb="1").status_code == 404
    one.post(at("/comptes/jean@exemple.fr/supprimer"), confirm="on")
    assert "contact@exemple.fr" in one.get(at("/comptes"))                                  # l'alias qui l'utilise est nommé
    assert one.node["cfg"] == boxes.validate(BASE)


REASONS = {"offline": ("ne répond pas", "8446"), "timeout": ("trop de temps", "Réessayer"), "version": ("doit être mis à jour", "mettre-a-jour"), "refused": ("Demande refusée", "détail de root"),
           "node": ("Page indisponible", "détail de root"), None: ("Page indisponible", "détail de root")}


@pytest.mark.parametrize("reason", list(REASONS))
def test_reading_pages_say_what_is_wrong_without_an_error_500(one, reason):
    one.node.update(reason=reason or "inattendu")
    for path in ("/comptes", "/comptes/jean@exemple.fr/modifier", "/alias", "/domaines", "/reglages", "/migration"):
        one.machines.calls.clear()
        r = one.client.get(at(path))
        page = html.unescape(r.get_data(as_text=True))
        assert r.status_code == 200 and all(word in page for word in REASONS[reason]) and "État du nœud boites" in page, (reason, path)
        assert len(one.machines.orders()) == 1
        assert 'aria-current="page"' in menu(page)
    assert one.client.get("/noeuds").status_code == one.client.get("/regles").status_code == 200         # la passerelle, elle, va bien


def test_a_silent_node_does_not_lose_the_form(one):
    one.node["reason"] = "offline"
    for path, data, kept in ((at("/comptes/nouveau"), new_account(), 'value="Marie.Durand"'), (at("/comptes/jean@exemple.fr/modifier"), {"name": "Jean D.", "quota_mb": "77"}, 'value="77"'),
                             (at("/alias/nouveau"), {"local": "tous", "domain": "exemple.fr", "targets": "jean@exemple.fr"}, "jean@exemple.fr</textarea>"),
                             (at("/alias/contact@exemple.fr/modifier"), {"targets": "zoe@exemple.fr"}, "zoe@exemple.fr</textarea>"), (at("/domaines"), {"name": "un.fr"}, 'value="un.fr"'),
                             (at("/reglages"), {"hostname": "autre.exemple.fr"}, 'value="autre.exemple.fr"')):
        r = one.post(path, **data)
        page = html.unescape(r.get_data(as_text=True))
        assert r.status_code == 422 and kept in page and "ne répond pas : rien n'a été modifié" in page and "Modification refusée" not in page, path
    assert "exemple.fr</option>" in html.unescape(one.post(at("/comptes/nouveau"), **new_account()).get_data(as_text=True))       # le domaine choisi aussi
    r = one.post(at("/alias/contact@exemple.fr/supprimer"))
    assert r.status_code == 302 and "rien n'a été modifié" in html.unescape(one.get(at("/alias")))
    assert {e[0] for e in one.events} == {"console.action"} and one.events[0][2]["node"] == "boites"


def test_a_node_no_longer_paired(one):
    del one.machines.nodes[ONE]
    one.machines.publish()
    one.machines.calls.clear()
    for r in (one.client.get(at("/comptes")), one.post(at("/domaines"), name="un.fr"), one.client.get("/boites/../comptes"), one.client.get("/boites/<script>/comptes")):
        assert r.status_code == 404
    assert "n'est plus appairé" in html.unescape(one.get(at("/comptes"))) and not one.machines.calls


def test_slow_nodes_leave_threads_to_the_other_pages(one, monkeypatch):
    monkeypatch.setattr(noeud, "SLOT_WAIT", 0.05)
    held = [noeud.SLOTS.acquire(blocking=False) for _ in range(2)]
    try:
        page = html.unescape(one.get(at("/comptes")))
        assert "attend déjà la réponse d'un nœud" in page and not one.machines.orders()
    finally:
        [noeud.SLOTS.release() for ok in held if ok]
    assert "jean@exemple.fr" in one.get(at("/comptes"))


# ------------------------------------------------------------------ un nœud hostile

EVIL = "<script>alert(1)</script>"


def test_only_known_and_well_formed_fields_pass(one):
    one.node["view"] = {"evil": EVIL, "version": EVIL, "console": EVIL, "certificates": [EVIL, "la messagerie", 3], "backup": {"state": EVIL, "message": "a\u202eb\x1b[31m" + "x" * 900, "last": {"at": "1", "size": -4}, "x": EVIL},
                        "config": {**boxes.public_view(BASE), "root": EVIL, "accounts": [{**BASE["accounts"][0], "extra": EVIL}]}}
    with one.app.test_request_context("/"):
        one.app.preprocess_request()
        view = noeud.Remote(type("K", (), {"account": staticmethod(lambda: {"ticket": "t"}), "tool": staticmethod(one.machines)})(), {"id": ONE, "name": "boites", "address": "10.0.0.5"}).view()
    assert set(view) == {"config", "console", "protocol", "version", "certificates", "backup"} and EVIL not in json.dumps(view)
    assert view["version"] == view["console"] == "" and view["certificates"] == ["la messagerie"]
    assert view["config"]["accounts"] == [{"address": "jean@exemple.fr", "name": "Jean", "quota_mb": 2048, "enabled": True}] and "root" not in view["config"]
    assert view["backup"]["state"] == "never" and view["backup"]["last"] == {"at": 0, "size": 0} and len(view["backup"]["message"]) <= 300 and not set("\u202e\x1b") & set(view["backup"]["message"])


@pytest.mark.parametrize("config", [None, [], {"domains": "x"}, {**BASE, "hostname": EVIL}, {**BASE, "domains": [EVIL]}, {**BASE, "accounts": [{"address": f"{EVIL}@exemple.fr"}]},
                                    {**BASE, "accounts": [{**BASE["accounts"][0], "quota_mb": "2048"}]}, {**BASE, "accounts": [{**BASE["accounts"][0], "name": EVIL}]},
                                    {**BASE, "aliases": [{"address": "x@exemple.fr", "targets": [["y"]]}]}, {**BASE, "accounts": [4, None]}, {**BASE, "hostname": ["x"]}])
def test_a_malformed_configuration_is_refused_as_a_whole(one, config):
    one.node["view"] = {"config": config}
    r = one.client.get(at("/comptes"))
    page = r.get_data(as_text=True)
    assert r.status_code == 200 and "<script>alert" not in page and ("illisible" in page or config == {**BASE, "accounts": [4, None]})
    assert one.client.get(at("/alias")).status_code == 200


@pytest.mark.parametrize("protocol", [2, 0, None, "1", True])
def test_another_protocol_only_offers_the_update(one, protocol):
    one.node["view"] = {"protocol": protocol}
    page = html.unescape(one.get(at("/comptes")))
    assert "doit être mis à jour" in page and f"/noeuds/{ONE}/machine/mettre-a-jour" in page and "jean@exemple.fr" not in page


@pytest.mark.parametrize("answer", [[], "texte", None, {"ok": 1}, {"ok": True}, {"ok": True, "data": EVIL}, {"ok": False, "error": EVIL * 200, "reason": ["x"]}, {"ok": False, "error": {"a": 1}, "reason": "node"}])
def test_any_answer_of_the_program_gives_a_page(one, answer):
    one.app.config["TOOL_RUNNER"] = lambda *a, **k: answer if isinstance(answer, dict) else {"ok": False, "error": "Réponse inattendue"}
    r = one.client.get(at("/comptes"))
    assert r.status_code == 200 and "<script>alert" not in r.get_data(as_text=True) and len(r.data) < 40000


def test_a_link_for_a_phone_goes_through_port_443_and_is_checked(one):
    page = html.unescape(one.get(at("/comptes/jean@exemple.fr/mobile")))
    assert '<pre class="preview">https://boites.exemple.fr/mobile/ImplYW4i' in page and 'class="qr"' in page and "mail.crt" in page and "console.crt" not in page
    assert not re.search(r'href="https?:', page.split("<main")[1])                          # rien de cliquable avec un nom donné par le nœud
    assert one.machines.orders("mobile")[0][1]["args"] == {"address": "jean@exemple.fr"}
    for bad in ({"path": "/mobile/x\" onload=\"a"}, {"path": "//ailleurs.example/mobile/abcdefghij"}, {"path": None}, {"hostname": "a b"}, {"hostname": "x" * 300}):
        one.node["mobile"] = bad
        page = html.unescape(one.get(at("/comptes/jean@exemple.fr/mobile")))
        assert "illisible" in page and 'class="qr"' not in page, bad
    one.node["mobile"] = {"expires": 9 ** 20}
    assert one.client.get(at("/comptes/jean@exemple.fr/mobile")).status_code == 200


def test_migration_from_here(one):
    page = one.get(at("/migration"))
    assert "Analyser" in page and "COMPTE@10.0.0.5" in page and one.client.get(at("/migration/grommunio_export.py")).data.startswith(b"#!/usr/bin/env python3")
    one.machines.calls.clear()
    one.post(at("/migration/plan"))
    assert [c[1]["args"] for c in one.machines.orders()] == [{"action": "plan"}] and one.post(at("/migration/autre")).status_code == 404
    page = one.get(at("/migration"))
    assert "Analyse en cours" in page and "Analyse lancée" in page
    one.node["migration"] = {"action": "import", "running": False, "ok": True, "finished": int(time.time()), "source": EVIL, "created": "2026", "notes": [EVIL, 4, "note"] * 500, "x": EVIL, "summary": {
        "mailboxes": 2, "mail": 40, "bytes": "beaucoup", "event": 1, "task": 0, "contact": 3, "domains": ["un.fr"], "created": [EVIL], "existing": None, "aliases": {}, "locked": ["a@un.fr"]},
        "accounts": [{"address": EVIL, "mail": {"added": 5, "updated": EVIL}, "sogo": None}, 7]}
    page = one.get(at("/migration"))
    assert "Import terminé" in page and "&lt;script&gt;" in page and "<script>alert" not in page and "a@un.fr" in page
    one.node["migration"] = {"action": EVIL}
    assert "Analyser" in one.get(at("/migration"))


# ------------------------------------------------------------------ droits

def test_a_reader_sees_everything_and_changes_nothing(one):
    client, token = account(one, "lecteur", "reader")
    page = client.get(at("/comptes/jean@exemple.fr/modifier")).get_data(as_text=True)
    assert "Votre rôle permet de consulter" in page and client.get(f"/noeuds/{ONE}").status_code == 200
    assert "Sauvegarder maintenant" not in client.get(f"/noeuds/{ONE}/direct").get_data(as_text=True)
    assert "Ajouter un nœud</a>" not in client.get("/noeuds").get_data(as_text=True)
    one.machines.calls.clear()
    for path in (at("/comptes/nouveau"), at("/domaines"), at("/reglages"), at("/migration/import"), "/noeuds/code", f"/noeuds/{ONE}/rompre", f"/noeuds/{ONE}/machine/console", f"/noeuds/{ONE}/machine/mettre-a-jour"):
        assert client.post(path, data={"csrf_token": token, "confirm": "on"}).status_code == 403, path
    client, _ = account(one, "assistance", "support")
    for path in (at("/comptes"), "/noeuds", f"/noeuds/{ONE}", f"/noeuds/{ONE}/direct", "/api/noeuds/arrivee/boites?depuis=1"):
        assert client.get(path).status_code == 403, path
    assert not one.machines.calls and "Boîtes aux lettres" not in client.get("/").get_data(as_text=True)


def test_the_security_role_cannot_open_a_mailbox_nor_touch_a_machine(one):
    """Il modifie les réglages de filtrage ; changer le mot de passe d'une boîte permettrait de la lire."""
    client, token = account(one, "vigie", "security")
    page = client.get(at("/comptes/jean@exemple.fr/modifier")).get_data(as_text=True)
    assert "Votre rôle permet de consulter" in page and '<fieldset class="readonly" disabled>' in page.split('name="password"')[0].rsplit("<form", 1)[1]
    machine = client.get(f"/noeuds/{ONE}").get_data(as_text=True)
    assert "Mettre à jour ce nœud" not in machine and "Rompre l'appairage" in html.unescape(machine)
    one.machines.calls.clear()
    for path in (at("/comptes/jean@exemple.fr/modifier"), at("/domaines"), at("/migration/import"), f"/noeuds/{ONE}/machine/mettre-a-jour", f"/noeuds/{ONE}/machine/console"):
        assert client.post(path, data={"csrf_token": token, "confirm": "on"}).status_code == 403, path
    assert not one.machines.calls


def test_every_route_asks_for_a_session_a_right_and_a_token(one):
    rules = [r for r in one.app.url_map.iter_rules() if r.rule.startswith(("/boites/", "/noeuds", "/api/noeuds"))]
    assert len(rules) > 25 and not [r for r in rules if r.endpoint in ("boites.mobile_profile", "boites.link_pair", "boites.retry")]
    stranger = one.app.test_client()
    one.machines.calls.clear()
    for rule in rules:
        path = re.sub(r"<(\w+)>", lambda m: ONE if m.group(1) in ("node", "ident") else "jean@exemple.fr", rule.rule)
        assert one.app.view_functions[rule.endpoint].permission == ("config.read" if "POST" not in rule.methods else "system.write" if "/machine/" in rule.rule else "boxes.write" if rule.rule.startswith("/boites/") else "config.write"), rule.rule
        if "POST" in rule.methods:
            assert one.client.post(path, data={"confirm": "on"}).status_code == 403, path
        else:
            assert stranger.get(path).status_code == (401 if path.startswith("/api/") else 302), path
    assert not one.machines.calls


# ------------------------------------------------------------------ vue d'ensemble

def worker(**kw):
    now = int(time.time())
    return {"id": 3, "name": "sandbox-1", "address": "10.0.0.8", "created": now - 1000, "last_seen": now - 20, "online": True, "revoked": 0, "busy": 0, "done": 12, "version": VERSION, "update": "current",
            "update_message": "", "update_due": True, "updated_at": 0, "info": {"engine": "firecracker", "version": VERSION}, **kw}


def test_overview_lists_every_machine(one):
    one.machines.add(TWO, "boites-lyon", "10.0.0.6", online=False, version="0.4.0", last_seen=int(time.time()) - 7300, update={"state": "pending", "version": VERSION, "message": "", "at": 0, "follow": False})
    one.machines.workers = [worker(), worker(id=4, name=EVIL, online=False, update="failed"), worker(id=5, name="ancien", revoked=9)]
    page = html.unescape(re.sub(r"<svg.*?</svg>", "", one.get("/noeuds"), flags=re.S))
    rows = [re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", r)).strip() for r in page.split("<tbody>")[1].split("</tbody>")[0].split("</tr>")[:-1]]
    assert len(rows) == 5 and "Passerelle" in rows[0] and "cette machine" in rows[0]
    assert "boites Boîtes 10.0.0.5 0.5.0 En ordre il y a" in rows[1] and "À jour" in rows[1]
    assert "boites-lyon" in rows[2] and "Ne répond pas" in rows[2] and "il y a 2 h" in rows[2] and "À mettre à jour" in rows[2]
    assert "Sandbox 10.0.0.8" in rows[3] and "Disponible" in rows[3] and "Échec de la mise à jour" in rows[4] and "ancien" not in page
    assert "<script>alert" not in one.get("/noeuds") and f'href="/noeuds/{ONE}"' in page and not one.machines.orders()


def test_overview_survives_silent_programs(desk):
    desk.app.config["TOOL_RUNNER"] = lambda *a, **k: {"ok": False, "error": "Le service ne répond pas"}
    for path in ("/noeuds", "/noeuds/ajouter?role=boites", "/noeuds/ajouter?role=sandbox", f"/noeuds/{ONE}"):
        r = desk.client.get(path)
        assert r.status_code == 200 and "ne répond pas" in r.get_data(as_text=True), path
    assert "Passerelle" in desk.get("/noeuds")
    assert desk.client.get("/api/noeuds/arrivee/boites?depuis=5").get_json()["state"] == "unknown"


# ------------------------------------------------------------------ ajouter un nœud

def test_add_a_mailbox_node_and_watch_it_arrive(desk):
    page = desk.get("/noeuds/ajouter")
    assert "role=boites" in page and "role=sandbox" in page and "Générer le code" not in page
    assert "ISO « Boîtes »" in desk.get("/noeuds/ajouter?role=boites")
    r = desk.post("/noeuds/code", role="boites", domains="refusé.fr", address="10.0.0.5")
    assert r.status_code == 422 and "refusé.fr</textarea>" in r.get_data(as_text=True) and 'value="10.0.0.5"' in r.get_data(as_text=True)
    page = desk.post("/noeuds/code", role="boites", domains="exemple.fr\n").get_data(as_text=True)
    assert f"sudo spambuntu-boxes-link pair --gateway localhost --code {CODE}" in page and "nodes.js" in page
    assert CODE not in desk.get("/noeuds/ajouter?role=boites") and "déjà en attente" in desk.get("/noeuds/ajouter?role=boites")
    url = html.unescape(re.search(r'data-url="([^"]+)"', page).group(1))
    ask = lambda: desk.client.get(url).get_json()  # noqa: E731
    assert ask()["state"] == "waiting" and desk.client.get(url).headers["Cache-Control"] == "no-store"
    desk.machines.add(TWO, "ancien")                                                        # déjà là avant le code : ce n'est pas lui
    assert ask()["state"] == "waiting"
    desk.machines.add(ONE, "boites", created=int(time.time()), last_seen=0, online=False)
    desk.machines.grant = None
    assert ask() == {"state": "arrived", "text": "boites (10.0.0.5) a rejoint cette passerelle.", "url": f"/noeuds/{ONE}"}
    assert "Première annonce attendue" in desk.get(f"/noeuds/{ONE}")
    del desk.machines.nodes[ONE]
    assert ask()["state"] == "expired"
    desk.machines.error = "Dernier appairage refusé : certificat inattendu"
    assert ask()["state"] == "refused" and "nouveau code" in ask()["text"]
    for bad in ("/api/noeuds/arrivee/boites", "/api/noeuds/arrivee/autre?depuis=1", "/api/noeuds/arrivee/boites?depuis=-1", "/api/noeuds/arrivee/boites?depuis=" + "9" * 40):
        assert desk.client.get(bad).status_code == 404


def test_add_a_sandbox(desk):
    assert "Activez-la" in desk.get("/noeuds/ajouter?role=sandbox")                         # la passerelle n'écoute pas encore les workers
    page = desk.post("/noeuds/code", role="sandbox").get_data(as_text=True)
    assert f"sudo spambuntu-sandbox pair --gateway localhost --code {CODE}" in page and ("sandbox.pair", "admin", {}) in desk.events
    url = html.unescape(re.search(r'data-url="([^"]+)"', page).group(1))
    assert desk.client.get(url).get_json()["state"] == "waiting"
    desk.machines.workers = [worker(created=int(time.time()))]
    assert desk.client.get(url).get_json() == {"state": "arrived", "text": "sandbox-1 (10.0.0.8) a rejoint cette passerelle.", "url": "/sandbox/workers"}


# ------------------------------------------------------------------ page d'un nœud

def test_node_page_never_waits_for_the_node(one):
    one.node["row"].update(waiting=[{"name": "neuf.fr", "relay": "10.0.0.9:25"}], problems=[{"severity": "critical", "title": EVIL, "detail": ""}, {"severity": "warning", "title": "Nœud Boîtes boites : panne", "detail": ""}])
    page = one.get(f"/noeuds/{ONE}")
    assert "Panne" in page and "Nœud Boîtes boites :" not in page
    assert "neuf.fr" in page and "sera remplacé" in page and "<script>alert" not in page and f'data-live="/noeuds/{ONE}/direct"' in page and not one.machines.orders()
    live = one.get(f"/noeuds/{ONE}/direct")
    assert "Sauvegarder maintenant" in live and "console open" in live and "Fermée" in live and "<html" not in live
    one.node["backup"].update(state="failed", message=EVIL)
    assert "&lt;script&gt;" in one.get(f"/noeuds/{ONE}/direct")
    one.node["reason"] = "version"
    assert "mise à jour est ci-dessus" in one.get(f"/noeuds/{ONE}/direct")
    one.node["row"].update(online=False)
    page = one.get(f"/noeuds/{ONE}")
    assert "Aucune nouvelle depuis" in page and "data-live" not in page and "console open" in page
    assert one.client.get("/noeuds/" + "f" * 12).status_code == one.client.get("/noeuds/x").status_code == one.client.get("/noeuds/" + "f" * 12 + "/direct").status_code == 404


def test_node_actions_become_orders(one):
    one.node["row"]["update"].update(state="pending")
    page = one.get(f"/noeuds/{ONE}")
    assert "Mettre à jour ce nœud" in page and "Suivre automatiquement" in page
    base, link = f"/noeuds/{ONE}/machine/", f"/noeuds/{ONE}/"
    one.post(base + "sauvegarder")
    one.post(base + "suivre", follow="on")
    assert "checked" in one.get(f"/noeuds/{ONE}").split('name="follow"')[1][:40]
    one.post(base + "suivre")
    one.post(base + "console", open="on")
    assert "Ouverte" in one.get(f"/noeuds/{ONE}/direct") and "https://10.0.0.5:8443" in one.get(f"/noeuds/{ONE}/direct")
    one.post(base + "console")
    one.post(base + "mettre-a-jour")
    page = one.get(f"/noeuds/{ONE}")
    assert "Mise à jour lancée" in page and "Mise à jour en cours" in page and 'http-equiv="refresh"' in page
    sent = [(c[1]["command"], c[1]["args"]) for c in one.machines.orders() if c[1]["command"] != "view"]
    assert sent == [("backup", {}), ("update", {"now": False, "follow": True}), ("update", {"now": False, "follow": False}), ("console", {"open": True}), ("console", {"open": False}), ("update", {"now": True})]
    one.node["reason"] = "offline"
    one.post(base + "sauvegarder")
    assert "ne répond pas" in one.get(f"/noeuds/{ONE}")
    assert one.post(link + "rompre").status_code == 302 and one.machines.nodes
    assert one.post(link + "rompre", confirm="on").headers["Location"] == "/noeuds" and not one.machines.nodes and "Boîtes aux lettres" not in one.get("/noeuds")
    assert one.post(base + "autre").status_code == one.post(link + "autre").status_code == 404 and one.post(base + "sauvegarder").status_code == 404


# ------------------------------------------------------------------ console du nœud

from test_webui_boxes import admin, node  # noqa: E402, F401


def test_a_paired_node_sends_its_administrator_to_the_gateway(admin):  # noqa: F811
    assert "console de la passerelle" not in admin.get("/")
    admin.state.mkdir(exist_ok=True)

    def link(**kw):
        (admin.state / "link-status.json").write_text(json.dumps({"state": "ok", "at": time.time(), "gateway": "10.0.0.2", "approved": ["exemple.fr"], "waiting": [], "recipients": 3, **kw}))
    link()
    for path in ("/", "/reglages"):
        assert 'href="https://10.0.0.2:8443"' in admin.get(path), path
    link(state="refused")
    assert "Ouvrir la console de la passerelle" not in admin.get("/")
    link(gateway='"><script>')
    assert "Ouvrir la console de la passerelle" not in admin.get("/") and "<script>" not in admin.get("/reglages").split("<main")[1]


# ------------------------------------------------------------------ bout à bout : la console, le vrai programme root, le service et l'agent du nœud

from test_nodes import authority, box, gateway, join, pair, server  # noqa: E402, F401
from test_orders import scene  # noqa: E402, F401

import spambuntu_accounts as accounts  # noqa: E402
import spambuntu_nodes as nodes  # noqa: E402
import spambuntu_nodes_orders as orders  # noqa: E402

Store = accounts.Store                      # `scene` remplace celui du module


def test_the_whole_way_with_the_real_programs(auth, scene, monkeypatch):  # noqa: F811
    """Rien de simulé entre le formulaire et boxes.json, sauf Postfix et Dovecot : ticket de la session, signature, TLS, agent."""
    store = Store(Path(auth.app.config["ACCOUNTS_VIEW"]).parent, scene.store.audit)
    monkeypatch.setattr(accounts, "Store", lambda: store)
    programs = {"list": lambda sent: nodes.view(), "order": orders.run, "workers": lambda sent: {"ok": True, "workers": []}}
    auth.app.config.update(NODES_VIEW=str(scene.gateway.root / "console-nodes.json"), PASSWORD_HASHER=lambda password: fake_hash("n"),
                           TOOL_RUNNER=lambda program, args, timeout=60, stdin=None: json.loads(json.dumps(programs[args[0]](json.loads(stdin) if stdin else None))))
    get = lambda path: html.unescape(auth.client.get(path).get_data(as_text=True))  # noqa: E731
    post = lambda path, **data: auth.client.post(path, data={**data, "csrf_token": auth.token})  # noqa: E731
    root = f"/boites/{scene.ident}"
    assert "ne répond pas" in get(root + "/comptes")                                        # appairé, mais l'agent n'attend pas encore d'ordre
    scene.start()
    page = get("/noeuds")
    assert f"/noeuds/{scene.ident}" in page and f'href="{root}/comptes"' in menu(page)
    page = get(root + "/comptes")
    assert "jean@exemple.fr" in page and "zoe@autre.fr" in page
    r = post(root + "/comptes/nouveau", local="Marie", domain="exemple.fr", name="Élise", quota_mb="64", enabled="on", password=SECRET, password2=SECRET)
    assert r.status_code == 302 and "Compte marie@exemple.fr créé." in get(root + "/comptes")
    assert by_address(scene.box.config()["accounts"], "marie@exemple.fr") == {"address": "marie@exemple.fr", "name": "Élise", "quota_mb": 64, "enabled": True, "password_hash": fake_hash("n")}
    r = post(root + "/comptes/nouveau", local="Marie", domain="exemple.fr", name="Encore", quota_mb="64", password=SECRET, password2=SECRET)
    assert r.status_code == 422 and "en double" in r.get_data(as_text=True) and 'value="Encore"' in r.get_data(as_text=True)
    post(root + "/alias/nouveau", local="tous", domain="exemple.fr", targets="jean@exemple.fr marie@exemple.fr")
    assert by_address(scene.box.config()["aliases"], "tous@exemple.fr")["targets"] == ["jean@exemple.fr", "marie@exemple.fr"]
    post(root + "/reglages", hostname="courrier.exemple.fr")
    assert scene.box.config()["hostname"] == "courrier.exemple.fr"
    assert "https://courrier.exemple.fr/mobile/" in get(root + "/comptes/jean@exemple.fr/mobile")
    assert "Analyser" in get(root + "/migration")
    post(root + "/migration/plan")
    live = get(f"/noeuds/{scene.ident}/direct")
    assert "Fermée" in live and "Sauvegarder maintenant" in live                            # le premier ordre a fermé la console du nœud
    for action, data in (("sauvegarder", {}), ("suivre", {"follow": "on"}), ("mettre-a-jour", {}), ("console", {"open": "on"})):
        assert post(f"/noeuds/{scene.ident}/machine/{action}", **data).status_code == 302
        assert 'class="banner success"' in get(f"/noeuds/{scene.ident}"), action
    assert "Ouverte" in get(f"/noeuds/{scene.ident}/direct")
    started = [c[-1] for c in scene.calls if c[:3] == ["systemctl", "start", "--no-block"]]
    assert started == ["spambuntu-boxes-migrate-plan.service", "spambuntu-boxes-backup.service", "spambuntu-boxes-update.service"]
    done = [e for e in scene.gateway.events() if e[0] == "node.order"]
    assert {e[1] for e in done} == {"admin"} and len(done) == 9 and "très" not in json.dumps(scene.gateway.events(), ensure_ascii=False)
