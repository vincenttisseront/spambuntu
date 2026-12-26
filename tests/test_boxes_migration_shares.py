"""Reprise de grommunio : boîtes partagées, partages, délégations et listes, du serveur d'origine jusqu'au nœud."""
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from test_boxes_migration import CRYPT, FOLDERS, Database, account, event, folder, mail, node, write_package  # noqa: F401 (« node » : fixture)

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "appliance" / "boxes"))
import grommunio_export as export  # noqa: E402
import spambuntu_boxes as boxes  # noqa: E402
import spambuntu_boxes_migrate as migrate  # noqa: E402
import spambuntu_boxes_migrate_shares as shares  # noqa: E402
import spambuntu_boxes_sharing as sharing  # noqa: E402

JEAN, LEA, MAX, COMPTA = (f"{n}@exemple.fr" for n in ("jean", "lea", "max", "compta"))
TREE = {f["key"]: f for f in (folder(13, "Boîte de réception", role="inbox"), folder(100, "Factures", parent="f13"), folder(15, "Calendrier", "calendar"),
                              folder(18, "Tâches", "tasks"), folder(19, "Contacts", "contacts"))}


def given(*folders, delegates=(), sendas=()):
    return {"folders": [{"folder": f, "user": u, "rights": r} for f, u, r in folders], "delegates": list(delegates), "sendas": list(sendas)}


def planned(accounts, lists=(), items=(), settings=None, served=None, aliases=()):
    """accounts : {adresse: (état, partages)}"""
    manifest = {"accounts": [{"address": a, "status": s, "shares": g} for a, (s, g) in accounts.items()], "lists": list(lists)}
    served = served or {a: {"address": a, "password_hash": boxes.LOCKED_HASH if s == "shared" else CRYPT} for a, (s, _) in accounts.items()}
    cfg = {"domains": ["exemple.fr"], "accounts": list(served.values()), "aliases": list(aliases)}
    return shares.plan(shares.read(manifest), manifest, {a: (TREE, list(items), set()) for a in accounts}, cfg, served, settings or sharing.validate({}), migrate.sogo_folder)


ALL = [(k, 0x7FB) for k in TREE]


def test_shared_box_only_opens_to_who_read_all_of_it():
    given_ = given(("store", JEAN, 0x7FB), *((k, LEA, 0x401) for k in TREE), ("f13", MAX, 0x401), ("f13", "parti@exemple.fr", 1), delegates=[LEA], sendas=["autre@exemple.fr"])
    settings, todo, report, notes = planned({COMPTA: ("shared", given_), JEAN: ("user", given()), LEA: ("user", given()), MAX: ("user", given())})
    assert settings["enabled"] and settings["shared"] == [{"address": COMPTA, "members": [{"who": JEAN, "write": True, "send": False}, {"who": LEA, "write": False, "send": True}]}]
    text = "\n".join(notes)
    assert report["shared"] == [COMPTA] and not todo and f"{MAX} n'avait accès qu'à « Boîte de réception »" in text and "autre@exemple.fr pouvait envoyer" in text


def test_second_import_and_accounts_with_a_password_are_left_alone():
    people = {COMPTA: ("shared", given(("store", JEAN, 0x7FB))), JEAN: ("user", given())}
    mine = sharing.validate({"enabled": True, "shared": [{"address": COMPTA, "members": []}]})
    assert planned(people, settings=mine)[0] == mine                                    # jean, retiré depuis sur le nœud, ne revient pas
    used = {a: {"address": a, "password_hash": CRYPT} for a in people}
    settings, _, _, notes = planned(people, served=used)
    assert settings["shared"] == [] and not settings["enabled"] and "mot de passe" in notes[0]


def test_closed_account_of_the_node_is_not_opened_by_the_package():
    """Le paquet dit « boîte partagée » ; sur le nœud, c'est quelqu'un que l'annuaire a désactivé : son courrier ne s'ouvre pas tout seul."""
    people = {COMPTA: ("shared", given(("store", JEAN, 0x7FB))), JEAN: ("user", given())}
    served = {COMPTA: {"address": COMPTA, "password_hash": boxes.LOCKED_HASH, "enabled": False}, JEAN: {"address": JEAN, "password_hash": CRYPT, "enabled": True}}
    settings, _, _, notes = planned(people, served=served)
    assert settings["shared"] == [] and "désactivé" in notes[0]


def test_user_shares_and_delegates():
    owner = given(("f100", LEA, 0x401), ("f13", MAX, 0x463), ("f19", LEA, 0x1), ("f15", LEA, 0x800), ("f100", "parti@exemple.fr", 1), delegates=[LEA], sendas=[MAX])
    settings, todo, report, notes = planned({JEAN: ("user", owner), LEA: ("user", given()), MAX: ("user", given())})
    assert todo[JEAN] == {"mail": {("f100", LEA): "lr", ("f13", MAX): "lripswte"}, "delegates": [LEA],
                          "dav": {("Contacts/personal", LEA): ("Contacts personnels", ("ObjectViewer",)), ("Calendar/personal", LEA): ("Agenda personnel", ("PublicDAndTViewer",))}}
    assert settings["enabled"] and settings["delegation"] and report["shares"] == 4 and report["delegates"] == 1
    text = "\n".join(notes)
    assert "parti@exemple.fr" in text and f"{MAX} pouvait envoyer en se faisant passer" in text


def test_whole_store_and_merged_calendars_never_give_more():
    _, todo, _, _ = planned({JEAN: ("user", given(("store", LEA, 0x7FB))), LEA: ("user", given())})
    assert todo[JEAN]["mail"] == {("f13", LEA): "lripswtek", ("f100", LEA): "lripswtek"} and len(todo[JEAN]["dav"]) == 2
    # Les tâches arrivent dans le même agenda que le calendrier : sans droit sur elles, le partage est signalé et non repris.
    task = {"folder": "f18", "kind": "task"}
    _, todo, _, notes = planned({JEAN: ("user", given(("f15", LEA, 0x401))), LEA: ("user", given())}, items=[task])
    assert not todo and "« Tâches »" in notes[0]
    _, todo, _, _ = planned({JEAN: ("user", given(("f15", LEA, 0x463), ("f18", LEA, 0x401))), LEA: ("user", given())}, items=[task])
    assert todo[JEAN]["dav"][("Calendar/personal", LEA)][1][0] == "PublicViewer"


def test_lists_keep_their_rule_and_never_open():
    lists = [{"address": "a@exemple.fr", "members": [JEAN, "b@exemple.fr", "parti@exemple.fr"], "senders": "chosen", "allowed": ["parti@exemple.fr"]},
             {"address": "b@exemple.fr", "members": [LEA], "senders": "nimporte"}, {"address": JEAN, "members": [LEA]}, {"address": "c@autre.fr", "members": [LEA]},
             {"address": "alias@exemple.fr", "members": [LEA]}, {"address": "x y", "members": []}]
    settings, _, report, notes = planned({JEAN: ("user", given()), LEA: ("user", given())}, lists, aliases=[{"address": "alias@exemple.fr", "targets": [LEA]}])
    assert report["lists"] == ["a@exemple.fr", "b@exemple.fr"] and [i["senders"] for i in settings["lists"]] == ["members", "members"]
    assert settings["lists"][0]["members"] == [JEAN, "b@exemple.fr"] and not settings["enabled"] and len(notes) == 5


@pytest.mark.parametrize("raw", [None, [], {"folders": "x"}, {"folders": [1, {"folder": "../f1", "user": JEAN, "rights": 1}, {"folder": "f1", "user": "a b", "rights": 1},
                                 {"folder": "f1", "user": JEAN, "rights": True}, {"folder": "f1", "user": JEAN + " x", "rights": 1}], "delegates": [5, "x"], "sendas": {}}])
def test_hostile_package(raw):
    data = shares.read({"accounts": [{"address": JEAN, "shares": raw}, 5, {"address": 3}], "lists": [7, {"address": None}]})
    assert data["lists"] == [] and all(s == {"folders": [], "delegates": [], "sendas": []} for s in data["shares"].values())


def test_apply_once_only():
    calls, sql, state = [], [], {}

    def run(cmd, **kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 1 if "Refusé" in cmd else 0, "", "non")

    def psql(text):
        sql.append(text)
        return "[]" if "c_path)" in text else "{}"
    todo = {"mail": {("f100", LEA): "lr", ("f13", MAX): "lrs", ("f9", LEA): "lr"}, "dav": {("Calendar/personal", LEA): ("L'agenda", ("PublicViewer",))}, "delegates": [LEA]}
    names, created = {"f100": "Factures", "f13": "Refusé"}, []
    count, notes = shares.apply(JEAN, todo, names, state, run, psql, lambda box, wanted: created.append(wanted), lambda: True)
    assert count == 3 and len(notes) == 1 and ["doveadm", "acl", "set", "-u", JEAN, "--", "Factures", f"user={LEA}", "lookup", "read"] in calls
    assert created == [{f"/Users/{JEAN}/Calendar/personal": "L'agenda"}] and "'PublicViewer'" in sql[-1] and '"DelegateFrom": ["jean@exemple.fr"]' in sql[-1]
    calls.clear()
    sql.clear()
    assert shares.apply(JEAN, todo, {"f100": "Factures"}, state, run, psql, None, None) == (0, []) and not calls and not sql


# --------------------------------------------------------------------------- export

def test_export_reads_permissions_groups_and_delegates(tmp_path):
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "delegates.txt").write_text("Lea@exemple.fr\nequipe@exemple.fr\nn'importe quoi\n")
    selected = [{"key": "f13", "fid": 13, "name": "Réception", "kind": "mail"}, {"key": "f100", "fid": 100, "name": "Clients", "kind": "mail"}]
    rows = [(9, LEA, 0x7FB), (9, MAX, 0x401), (13, "Equipe@exemple.fr", 0x401), (13, JEAN, 0x401), (13, "default", 0), (100, "default", 1), (100, "anonymous", 1), (13, MAX, 0x400), (77, LEA, 1)]
    found, notes = export.read_shares(JEAN, str(tmp_path), selected, rows, {"equipe@exemple.fr": [MAX, JEAN]})
    assert found["folders"] == [{"folder": "f13", "user": MAX, "rights": 0x401}, {"folder": "store", "user": LEA, "rights": 0x7FB}]
    assert found["delegates"] == [LEA, MAX] and found["sendas"] == []
    assert any("« Clients » était ouvert à tout le monde" in n for n in notes) and any("groupe equipe@exemple.fr" in n for n in notes)


def test_export_lists_with_their_senders():
    lists = [{"id": i, "listname": f"l{i}@exemple.fr", "domain_id": 1, "list_type": 0, "list_privilege": p} for i, p in enumerate((0, 1, 2, 3, 3, 4))]
    data = export.directory(Database({
        "domains": [{"id": 1, "domainname": "exemple.fr"}],
        "users": [{"id": 9, "username": JEAN, "password": "", "domain_id": 1, "address_status": 0}, {"id": 8, "username": COMPTA, "password": "", "domain_id": 1, "address_status": 4}],
        "user_properties": [], "mlists": lists, "associations": [{"list_id": i, "username": JEAN} for i in range(6)] + [{"list_id": 0, "username": "l1@exemple.fr"}],
        "specifieds": [{"list_id": 3, "username": JEAN}, {"list_id": 3, "username": "exemple.fr"}, {"list_id": 4, "username": "dehors@ailleurs.test"}]}), [], [])
    assert [i["senders"] for i in data["lists"]] == ["all", "members", "domain", "chosen", "members", "all"]
    assert data["lists"][0]["members"] == [JEAN, "l1@exemple.fr"] and data["lists"][3]["allowed"] == [JEAN]
    assert sum("expéditeurs autorisés non repris" in n for n in data["notes"]) == 2 and not any(COMPTA in n for n in data["notes"])


def test_export_survives_a_mailbox_without_permissions(tmp_path):
    db = sqlite3.connect(tmp_path / "x")
    db.close()
    assert export.read_shares(JEAN, str(tmp_path), [], [], {}) == ({"folders": [], "delegates": [], "sendas": []}, [])


# --------------------------------------------------------------------------- reprise complète

def test_full_import_shares_the_box_and_creates_the_list(node):  # noqa: F811
    write_package(node.tmp / "pkg", [account(), account(COMPTA, password_hash=None, status="shared", shares=given(("store", JEAN, 0x7FB)))],
                  {JEAN: (FOLDERS, [mail(1), event(2)]), COMPTA: (FOLDERS, [mail(7), event(8)])}, lists=[{"address": "equipe@exemple.fr", "members": [JEAN], "senders": "members"}])
    node.migration.execute("plan", out=lambda line: None)
    assert not node.applied and node.migration.status["summary"]["shared"] == [COMPTA] and node.migration.status["summary"]["locked"] == []
    assert node.migration.execute("import", out=lambda line: None) == 0
    settings = json.loads((node.tmp / "etc/spambuntu/sharing.json").read_text())
    assert settings["shared"][0]["members"][0]["who"] == JEAN and settings["lists"][0]["senders"] == "members"
    assert node.migration.execute("import", out=lambda line: None) == 0 and len(node.applied) == 1
