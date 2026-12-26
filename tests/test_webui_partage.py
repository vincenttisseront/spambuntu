"""Pages « Partage et listes » du nœud Boîtes : affichage, demandes envoyées au programme root, saisies refusées, droits."""
import json
from pathlib import Path

import pytest
from test_webui_boxes import admin, node  # noqa: F401 (fixtures)

import spambuntu_boxes_holders as holders
import spambuntu_boxes_sharing as sharing

STATE = {"ok": True, "error": "", "settings": {"enabled": True, "delegation": False,
         "shared": [{"address": "contact@exemple.fr", "members": [{"who": "jean@exemple.fr", "write": True, "send": True}, {"who": "groupe:ventes@exemple.fr", "write": False, "send": False}]}],
         "lists": [{"address": "equipe@exemple.fr", "name": "Équipe <b>", "members": ["jean@exemple.fr"], "senders": "chosen", "allowed": ["zoe@exemple.fr"]}]},
         "rights": {"shared": {"contact@exemple.fr": {"jean@exemple.fr": {"write": True, "send": True}}},
                    "lists": {"equipe@exemple.fr": {"members": ["jean@exemple.fr"], "allowed": [], "senders": "chosen", "name": ""}}, "notes": ["note <script>"]},
         "boxes": {"contact@exemple.fr": {"name": "Contact", "quota_mb": 500}},
         "shares": {"mail": [{"owner": "jean@exemple.fr", "user": "zoe@exemple.fr"}], "dav": [{"owner": "jean@exemple.fr", "user": "<default>", "folder": "Congés", "kind": "Calendar"}],
                    "delegates": [{"owner": "jean@exemple.fr", "user": "zoe@exemple.fr"}]}}


@pytest.fixture
def pages(admin):  # noqa: F811
    admin.sentops, admin.answer, audits = [], {"ok": True, "message": "Fait"}, []

    def tool(program, args, timeout=60, stdin=None):
        assert program == "spambuntu-boxes-sharing" and args in (["show"], ["change"])
        if args == ["show"]:
            return json.loads(json.dumps(STATE))
        admin.sentops.append(json.loads(stdin))
        return admin.answer
    admin.app.config.update(TOOL_RUNNER=tool, AUDIT_HOOK=lambda event, actor, detail: audits.append((event, detail)))
    admin.audits = audits
    return admin


def test_pages_show_and_escape(pages):
    text = pages.get("/partage")
    assert "contact@exemple.fr" in text and "note &lt;script&gt;" in text and "<script>note" not in text
    text = pages.get("/partage/boites/contact@exemple.fr")
    assert "groupe:ventes@exemple.fr" in text and "Retirer" in text and "style=" not in text and "onclick" not in text
    assert "Équipe &lt;b&gt;" in pages.get("/partage/listes") and "zoe@exemple.fr" in pages.get("/partage/listes/equipe@exemple.fr")
    text = pages.get("/partage/utilisateurs")
    assert "Agenda « Congés »" in text and "Toute personne connectée" in text and text.count('name="owner"') == 1 and "Dossiers de courrier, Envoi en son nom" in text
    for path in ("/partage/boites/nouvelle", "/partage/listes/nouvelle"):
        assert pages.client.get(path).status_code == 200
    for path in ("/partage/boites/rien@exemple.fr", "/partage/listes/rien@exemple.fr"):
        assert pages.client.get(path).status_code == 404


def test_members_are_edited_removed_and_added(pages):
    pages.post("/partage/boites/contact@exemple.fr", **{"member-who": ["jean@exemple.fr", "groupe:ventes@exemple.fr"], "member-access": ["remove", "read-send"]},
               add="Zoe@exemple.fr\n\n# commentaire", add_access="write", name="Contact", quota_mb="600")
    assert pages.sentops == [{"op": "shared.save", "args": {"address": "contact@exemple.fr", "name": "Contact", "quota_mb": 600, "members": [
        {"who": "groupe:ventes@exemple.fr", "write": False, "send": True}, {"who": "zoe@exemple.fr", "write": True, "send": False}]}}]
    sharing._shared({k: pages.sentops[0]["args"][k] for k in ("address", "members")})
    event, detail = pages.audits[-1]
    assert event == "boxes.sharing" and "jean@exemple.fr (write-send)" in detail["removed"] and "zoe@exemple.fr (write)" in detail["added"]


def test_create_and_convert(pages):
    pages.post("/partage/boites/nouvelle", create="new", local="info", domain="exemple.fr", name="Info", quota_mb="100", add="jean@exemple.fr", add_access="write-send")
    pages.post("/partage/boites/nouvelle", create="convert", existing="zoe@exemple.fr", local="", domain="exemple.fr", name="", quota_mb="100", add="", add_access="read")
    first, second = (o["args"] for o in pages.sentops)
    assert first["address"] == "info@exemple.fr" and first["create"] == "new" and second == {"address": "zoe@exemple.fr", "members": [], "create": "convert"}


def test_an_address_already_used_needs_a_decision(pages, node):  # noqa: F811
    inner, asked = pages.app.config["TOOL_RUNNER"], []

    def tool(program, args, timeout=60, stdin=None):
        if program == "spambuntu-boxes-holder":
            asked.append(json.loads(stdin))
            return {"ok": True}
        return inner(program, args, timeout, stdin)
    pages.app.config["TOOL_RUNNER"] = tool
    Path(pages.app.config["BOXES_CONF"]).with_name("holders.json").write_text(holders.dump({"info@exemple.fr": holders.entry(gone=5)}))
    form = dict(create="new", local="Info", domain="exemple.fr", name="Info", quota_mb="100", add="jean@exemple.fr", add_access="write-send")
    page = pages.post("/partage/boites/nouvelle", **form)
    assert page.status_code == 422 and 'name="holder"' in page.get_data(as_text=True) and not asked and not pages.sentops
    assert pages.post("/partage/boites/nouvelle", **{**form, "add": "pas une adresse"}, holder="other").status_code == 422 and not asked
    pages.post("/partage/boites/nouvelle", **form, holder="other")
    assert asked[0]["address"] == "info@exemple.fr" and asked[0]["choice"] == "other" and pages.sentops[0]["args"]["create"] == "new"


def test_refusals_keep_what_was_typed(pages):
    pages.answer = {"ok": False, "error": "Aucun compte à cette adresse : faute@exemple.fr"}
    page = pages.post("/partage/boites/contact@exemple.fr", add="faute@exemple.fr", add_access="write")
    assert page.status_code == 422 and "Aucun compte" in page.get_data(as_text=True) and "faute@exemple.fr</textarea>" in page.get_data(as_text=True) and not pages.audits
    page = pages.post("/partage/listes/nouvelle", local="l", domain="exemple.fr", members="faute@exemple.fr", senders="all")
    assert page.status_code == 422 and 'value="l"' in page.get_data(as_text=True)
    assert pages.post("/partage/boites/contact@exemple.fr", add="a@exemple.fr", add_access="admin").status_code == 422
    assert pages.post("/partage/boites/contact@exemple.fr", quota_mb="beaucoup").status_code == 422


def test_lists_settings_and_revocation(pages):
    pages.post("/partage/listes/equipe@exemple.fr", name="E", members="jean@exemple.fr\nzoe@exemple.fr", senders="members", allowed="ignoré@exemple.fr")
    pages.post("/partage/listes/equipe@exemple.fr/supprimer")
    pages.post("/partage/reglages", enabled="on")
    pages.post("/partage/utilisateurs/retirer", owner="jean@exemple.fr", user="zoe@exemple.fr")
    pages.post("/partage/boites/contact@exemple.fr/retirer")                    # sans confirmation : rien
    pages.post("/partage/boites/contact@exemple.fr/retirer", confirm="on")
    assert [o["op"] for o in pages.sentops] == ["list.save", "list.remove", "settings", "share.revoke", "shared.remove"]
    assert pages.sentops[0]["args"]["allowed"] == [] and pages.sentops[2]["args"] == {"enabled": True, "delegation": False}


def test_program_unavailable_and_anonymous(pages, node):  # noqa: F811
    pages.app.config["TOOL_RUNNER"] = lambda *a, **k: {"ok": False, "error": "Programme absent"}
    assert pages.client.get("/partage").status_code == 500
    other = node.app.test_client()
    for path in ("/partage", "/partage/listes", "/partage/utilisateurs", "/partage/boites/contact@exemple.fr"):
        assert other.get(path).status_code == 302
    assert other.post("/partage/reglages", data={"enabled": "on"}).status_code in (302, 400, 403)
