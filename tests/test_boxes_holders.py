"""Adresse qui change de titulaire, et comptes d'annuaire dans les sauvegardes, les retraits et la surveillance."""
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_boxes import config, fake_hash  # noqa: E402
from test_boxes_backup import VMAIL_USER, bk, put, site  # noqa: E402,F401
from test_boxes_identity import DIRECTORY, LOCAL, source, tree, user  # noqa: E402,F401
from test_boxes_migration import Doveadm  # noqa: E402
from test_boxes_restore import mailbox  # noqa: E402,F401
from test_webui import web  # noqa: E402,F401
from test_webui_boxes import admin, node  # noqa: E402,F401

import spambuntu_boxes as boxes  # noqa: E402
import spambuntu_boxes_access as access  # noqa: E402
import spambuntu_boxes_flow as flow  # noqa: E402
import spambuntu_boxes_watch as guard  # noqa: E402
import spambuntu_boxes_holders as holders  # noqa: E402
import spambuntu_boxes_identity as identity  # noqa: E402
import spambuntu_boxes_recall as recall  # noqa: E402
import spambuntu_boxes_sharing as sharing  # noqa: E402
import spambuntu_boxes_sogo as sogo  # noqa: E402
import spambuntu_boxes_twofactor as twofactor  # noqa: E402

extract = bk.extract
A, MARIE, OLD, NEW = "a@exemple.fr", "marie@exemple.fr", "guid:" + "a" * 32, "guid:" + "b" * 32


# ------------------------------------------------------------------ registre

def paths(tree):
    return lambda path: path if str(path).startswith(str(tree.p("/"))) else tree.p(path)


def apply(tree, *accounts, char="b"):
    cfg = boxes.validate({**LOCAL, "aliases": [], "accounts": [{"address": a, "password_hash": fake_hash(char)} for a in accounts]})
    previous = boxes.CONF_PATH.read_text()
    boxes.CONF_PATH.write_text(boxes.dump_config(cfg))
    try:
        boxes.Applier().apply(cfg)
    except BaseException:
        boxes.CONF_PATH.write_text(previous)
        raise
    return holders.load(paths(tree))


class Sogo:
    """Webmail simulé : ce que contient la base, et les commandes reçues."""
    def __init__(self, content='{"/Users/a": {"name": "Personnel", "items": {"1.ics": "RDV"}}}'):
        self.content, self.sql, self.commands, self.left = content, [], [], "0"
        self.shares = '{"acl": [], "names": {}, "settings": {}}'

    def psql(self, sql, *_):
        self.sql.append(sql)
        if "json_build_object('acl'" in sql:            # partages accordés par les utilisateurs
            return self.shares
        if "c_uid, c_settings" in sql:
            return "{}"
        return self.left if "count(*)" in sql else self.content if "json_object_agg" in sql else ""

    def run(self, cmd, **kw):
        self.commands.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")


def decide(tree, address, choice, web=None):
    web = web or Sogo()
    return holders.decide(address, choice, paths(tree), web.run, web.psql, None)


def test_a_deleted_then_recreated_account_waits_for_a_decision(tree):
    first = apply(tree, A)
    box = tree.p("/var/vmail/exemple.fr/a/Maildir/cur")
    box.mkdir(parents=True)
    (box / "1").write_text("ancien")
    gone = apply(tree)
    assert gone[A]["gone"] and gone[A]["id"] == first[A]["id"]
    users = tree.read(boxes.USERS_PATH)
    with pytest.raises(boxes.BoxesError, match="a déjà servi.*--other"):
        apply(tree, A, char="c")
    assert tree.read(boxes.USERS_PATH) == users and holders.load(paths(tree)) == gone         # rien n'a bougé
    decide(tree, A, "same")
    assert apply(tree, A)[A]["id"] == first[A]["id"] and (box / "1").is_file()

    with pytest.raises(boxes.BoxesError, match="en service"):
        decide(tree, A, "other")
    apply(tree)
    web = Sogo()
    message = decide(tree, A, "other", web)["message"]
    aside = tree.p(message.split("gardé dans ")[1].split(" : ")[0])
    assert (aside / "boite/Maildir/cur/1").read_text() == "ancien" and "RDV" in (aside / "agendas-contacts.json").read_text()
    assert aside.stat().st_mode & 0o777 == 0o700 and aside.parent.stat().st_mode & 0o777 == 0o700
    assert not tree.p("/var/vmail/exemple.fr/a").exists() and ["runuser", "-u", "sogo", "--", "sogo-tool", "remove", A] in web.commands
    assert any("sogo_acl WHERE c_uid" in q for q in web.sql)
    assert apply(tree, A)[A]["id"] != first[A]["id"]


def share(tree, **changes):
    sharing.SETTINGS_PATH.parent.mkdir(parents=True, exist_ok=True)
    sharing.SETTINGS_PATH.write_text(sharing.dump(sharing.validate({"enabled": True, **changes})))


def test_becoming_a_shared_box_changes_the_key_not_the_holder(tree):
    B = "b@exemple.fr"
    share(tree)
    first = apply(tree, A, B)
    share(tree, shared=[{"address": A, "members": [{"who": B}]}])
    shared = apply(tree, A, B)
    assert shared[A]["shared"] and shared[A]["id"] == first[A]["id"] and holders.key(shared[A]) != holders.key(first[A])
    assert holders.key(shared[B]) == holders.key(first[B]) and apply(tree, A, B) == shared            # stable ensuite
    share(tree)
    alone = apply(tree, A, B)
    assert not alone[A]["shared"] and len({holders.key(r[A]) for r in (first, shared, alone)}) == 3
    old = {k: v for k, v in alone[A].items() if k != "shared"}                                      # registre d'avant le partage
    assert holders.parse(json.dumps({"accounts": {A: old}}))[A] == alone[A]


def test_a_deleted_shared_box_waits_for_a_decision_too(tree):
    B = "b@exemple.fr"
    share(tree, shared=[{"address": A, "members": [{"who": B}]}])
    before = apply(tree, A, B)
    gone = apply(tree, B)
    assert gone[A]["gone"]
    with pytest.raises(boxes.BoxesError, match="a déjà servi"):
        apply(tree, A, B)
    share(tree)
    decide(tree, A, "same")
    assert holders.key(apply(tree, A, B)[A]) != holders.key(before[A])


def test_the_next_holder_inherits_no_share(tree, monkeypatch):
    B, C = "b@exemple.fr", "c@exemple.fr"
    share(tree, shared=[{"address": B, "members": [{"who": A}, {"who": C}]}],
          lists=[{"address": "l@exemple.fr", "members": [A, C], "senders": "chosen", "allowed": [A]}])
    apply(tree, A, B, C)
    tree.p("/var/vmail/exemple.fr/a").mkdir(parents=True)
    apply(tree, B, C)
    web = Sogo()
    web.shares = json.dumps({"acl": [], "names": {}, "settings": {C: json.dumps({"Mail": {"DelegateTo": [A]}})}})
    monkeypatch.setattr(sharing, "still_open", lambda user, owner=None: [C])
    with pytest.raises(boxes.BoxesError, match="encore accès.*c@exemple.fr"):
        decide(tree, A, "other", web)
    assert not any("sogo-tool" in c for c in web.commands) and holders.load(paths(tree))[A]["gone"]          # rien n'a été déplacé
    monkeypatch.setattr(sharing, "still_open", lambda user, owner=None: [])
    decide(tree, A, "other", web)
    left = sharing.load(paths(tree))
    assert left["shared"][0]["members"] == [{"who": C, "write": True, "send": True}]
    assert left["lists"][0]["members"] == [C] and left["lists"][0]["senders"] == "members"              # refermée, pas ouverte
    assert any("DELETE FROM sogo_acl WHERE c_uid = 'a@exemple.fr' AND split_part" in q for q in web.sql)


def test_a_decision_does_not_last(tree, monkeypatch):
    apply(tree, A)
    apply(tree)
    decide(tree, A, "same")
    later = time.time() + holders.DECISION + 60
    monkeypatch.setattr(holders.time, "time", lambda: later)
    with pytest.raises(boxes.BoxesError, match="déjà servi"):
        apply(tree, A)


def test_failures_before_anything_moves(tree):
    apply(tree, A)
    box = tree.p("/var/vmail/exemple.fr/a")
    box.mkdir(parents=True)
    apply(tree)

    class Down(Sogo):
        def psql(self, sql, *_):
            raise OSError("arrêté")
    with pytest.raises(boxes.BoxesError, match="rien n'a été déplacé"):
        decide(tree, A, "other", Down())
    assert box.is_dir()
    stuck = Sogo()
    stuck.left = "2"
    with pytest.raises(boxes.BoxesError, match="retirés du webmail"):
        decide(tree, A, "other", stuck)
    assert holders.load(paths(tree))[A]["gone"]             # toujours à décider
    for bad in ("inconnu@exemple.fr", "../x@exemple.fr", "a'@exemple.fr", "", None, 3):
        with pytest.raises(boxes.BoxesError):
            decide(tree, bad, "other")
    with pytest.raises(boxes.BoxesError):
        decide(tree, A, "oui")


def test_a_link_in_vmail_is_not_followed(tree, tmp_path):
    apply(tree, A)
    apply(tree)
    outside = tmp_path / "ailleurs"
    (outside / "a").mkdir(parents=True)
    tree.p("/var/vmail").mkdir(parents=True)
    tree.p("/var/vmail/exemple.fr").symlink_to(outside)
    with pytest.raises(boxes.BoxesError, match="mis de côté"):
        decide(tree, A, "other")
    assert (outside / "a").is_dir()


def test_first_application_on_a_node_already_in_service(tree):
    """Mise à jour : les comptes en place ne demandent rien ; un reste d'ancien compte est repéré."""
    for name in ("jean", "parti"):
        tree.p(f"/var/vmail/exemple.fr/{name}/Maildir").mkdir(parents=True)
    tree.p(boxes.USERS_PATH).parent.mkdir(parents=True)
    tree.p(boxes.USERS_PATH).write_text("jean@exemple.fr:x::::::\n")
    known = apply(tree, "jean@exemple.fr")
    assert known["jean@exemple.fr"]["since"] == 0 and known["parti@exemple.fr"]["gone"]
    with pytest.raises(boxes.BoxesError, match="parti@exemple.fr"):
        apply(tree, "jean@exemple.fr", "parti@exemple.fr")


def test_an_account_created_by_an_older_version_does_not_block(tree):
    apply(tree, A)
    apply(tree)
    with open(tree.p(boxes.USERS_PATH), "a") as fh:         # retour à la version précédente, compte recréé, puis nouvelle mise à jour
        fh.write(f"{A}:x::::::\n")
    assert apply(tree, A)[A]["since"] > 0


def with_directory(tree, users, owners=None):
    boxes.CONF_PATH.parent.mkdir(parents=True, exist_ok=True)
    identity.SETTINGS_PATH.write_text(json.dumps(identity.validate({"directory": DIRECTORY})))
    identity.SECRETS_PATH.parent.mkdir(parents=True, exist_ok=True)
    identity.SECRETS_PATH.write_text(json.dumps({"relay_secret": "a" * 64, "bind_password": "x"}))
    identity.SOURCE_PATH.write_text(json.dumps(source(users, owners)))


def test_directory_holders_follow_the_entry(tree):
    with_directory(tree, {MARIE: user(OLD)})
    known = apply(tree)
    assert known[MARIE]["id"] == OLD and not known[MARIE]["local"]
    with pytest.raises(boxes.BoxesError, match="marie"):    # la console prendrait la boîte de Marie
        apply(tree, MARIE)
    with_directory(tree, {})
    assert apply(tree)[MARIE]["gone"]
    with_directory(tree, {MARIE: user(OLD)})
    assert apply(tree)[MARIE] == {**known[MARIE], "back": apply(tree)[MARIE]["back"]}
    with_directory(tree, {MARIE: user(NEW)})
    assert apply(tree)[MARIE]["id"] == NEW


def test_reassigned_directory_address_can_start_empty(tree):
    with_directory(tree, {MARIE: user(OLD)})
    apply(tree)
    box = tree.p("/var/vmail/exemple.fr/marie/Maildir")
    box.mkdir(parents=True)
    with pytest.raises(boxes.BoxesError, match="en service"):
        decide(tree, MARIE, "other")
    with_directory(tree, {}, {MARIE: OLD})
    apply(tree)
    _, _, notes = identity.accept_users({MARIE: user(NEW)}, identity.load_source()["owners"])
    assert "--other" in notes[0] and "release" in notes[0]
    decide(tree, MARIE, "other")
    assert not box.exists() and boxes.directory_known() == {MARIE}          # les alias qui la visent restent valables
    assert identity.accept_users({MARIE: user(NEW)}, identity.load_source()["owners"])[0][MARIE]["id"] == NEW


# ------------------------------------------------------------------ mise à l'écart : interruptions, liens, noms hostiles

def test_interrupted_move_stays_undecided(tree):
    """Messages laissés sans compte ni inscription au registre : une fois déplacés, plus rien sur le disque ne dirait que l'agenda de l'ancien est encore là."""
    apply(tree)
    box = tree.p("/var/vmail/exemple.fr/a/Maildir")
    box.mkdir(parents=True)
    assert A not in holders.load(paths(tree))
    stuck = Sogo()
    stuck.left = "1"
    with pytest.raises(boxes.BoxesError, match="retirés du webmail"):
        decide(tree, A, "other", stuck)
    assert not box.exists()
    with pytest.raises(boxes.BoxesError, match="déjà servi"):
        apply(tree, A)
    # L'annuaire non plus ne la donne pas à la première entrée venue.
    left = identity.leftovers({}, boxes.load_config())
    assert A in left and not identity.accept_users({A: user(NEW)}, {}, left)[0]
    time.sleep(1.1)
    again = decide(tree, A, "other")["message"]             # la reprise dit où sont les messages
    first = next(p.parent.name for p in tree.p("/var/vmail/.comptes-supprimes").glob("*/boite"))
    assert first in again
    assert A not in identity.leftovers({}, boxes.load_config()) and apply(tree, A)[A]["local"]


def test_agendas_alone_also_wait_for_a_decision(tree):
    """Compte supprimé qui n'a jamais reçu de message : son agenda n'est pas pour l'entrée de l'annuaire qui prend l'adresse."""
    apply(tree, A)
    apply(tree)
    assert identity.leftovers({}, boxes.load_config()) == {A} and not identity.leftovers({A: ""}, boxes.load_config())


def test_everything_is_on_disk_before_the_agenda_goes(tree, monkeypatch):
    apply(tree, A)
    tree.p("/var/vmail/exemple.fr/a").mkdir(parents=True)
    apply(tree)
    web, seen, real = Sogo(), [], os.fsync
    monkeypatch.setattr(holders.os, "fsync", lambda fd: seen.append((os.readlink(f"/proc/self/fd/{fd}"), len(web.commands))) or real(fd))
    decide(tree, A, "other", web)
    synced = {Path(path).name for path, commands in seen if not commands}
    assert {"agendas-contacts.json", "vmail", ".comptes-supprimes", "exemple.fr"} <= synced and any(n.startswith("exemple.fr-a-") for n in synced)


def test_link_in_place_of_a_mailbox(tree, tmp_path):
    outside = tmp_path / "ailleurs"
    outside.mkdir()
    (outside / "secret").write_text("x")
    apply(tree)
    tree.p("/var/vmail/exemple.fr").mkdir(parents=True)
    tree.p("/var/vmail/exemple.fr/a").symlink_to(outside)
    with pytest.raises(boxes.BoxesError, match="déjà servi"):       # Dovecot suivrait le lien
        apply(tree, A)
    assert "ATTENTION" in decide(tree, A, "other")["message"]
    assert (outside / "secret").is_file() and not os.path.lexists(tree.p("/var/vmail/exemple.fr/a"))


def test_store_prepared_by_someone_else_is_refused(tree, tmp_path):
    apply(tree, A)
    apply(tree)
    box, store = tree.p("/var/vmail/exemple.fr/a"), tree.p("/var/vmail/.comptes-supprimes")
    box.mkdir(parents=True)
    outside = tmp_path / "ailleurs"
    outside.mkdir(mode=0o700)
    store.symlink_to(outside)
    with pytest.raises(boxes.BoxesError, match="mis de côté"):
        decide(tree, A, "other")
    store.unlink()
    store.mkdir()
    store.chmod(0o755)
    with pytest.raises(boxes.BoxesError, match="n'appartient pas à root"):
        decide(tree, A, "other")
    assert box.is_dir() and not list(outside.iterdir())


def test_names_chosen_by_vmail(tree, capsys):
    base = os.fsencode(tree.p("/var/vmail/exemple.fr"))
    os.makedirs(base)
    for name in (b"\xff\xfe", b"a\nb", b"\x1b[2J", b"x'; DROP TABLE t", b".cache", b"a:b", b"bon"):
        os.mkdir(base + b"/" + name)
    os.makedirs(os.fsencode(tree.p("/var/vmail")) + b"/\xff.fr/x")
    tree.p("/var/vmail/boucle.fr").symlink_to("boucle.fr")
    with pytest.raises(boxes.BoxesError, match="illisible"):                     # ni « vide », ni erreur brute
        holders.on_disk(paths(tree))
    tree.p("/var/vmail/boucle.fr").unlink()
    assert holders.on_disk(paths(tree)) == {"bon@exemple.fr"} and set(apply(tree)) == {"bon@exemple.fr"}
    assert identity.cmd_release("", everything=True)["ok"]


def test_return_does_not_overwrite_a_newer_register(tree):
    known = apply(tree, A)
    apply(tree)
    with pytest.raises(boxes.BoxesError, match="vient de changer"):
        holders.adopt(A, None, 1, paths(tree), None, known[A])


# ------------------------------------------------------------------ second facteur, mots de passe d'application, sessions

@pytest.fixture
def real_factors(tree, monkeypatch):
    """Vraie base des seconds facteurs, appelée sans changer de compte."""
    access.FACTORS_DB.parent.mkdir(parents=True)
    tree.p("/var/vmail").mkdir(parents=True)
    tree.db, tree.down = twofactor.Factors(access.FACTORS_DB.parent), False

    def ask(command, data=None, run=None):
        if tree.down:
            raise access.AccessError("arrêté")
        return {"ok": True, **twofactor.command(tree.db, command, json.loads(json.dumps(data or {})))}
    monkeypatch.setattr(access, "ask_factors", ask)
    monkeypatch.setattr(sogo, "flush_cache", lambda *a: True)
    identity.SECRETS_PATH.parent.mkdir(parents=True, exist_ok=True)
    identity.SECRETS_PATH.write_text(json.dumps({"relay_secret": "a" * 64, "bind_password": "x"}))
    access.SETTINGS_PATH.write_text(json.dumps({"two_factor": {"enabled": True}}))

    def account(address):
        return json.loads(tree.read(identity.SSO_DIR / "comptes.json"))["accounts"][address]
    tree.account = account

    def enrol(address):
        """Ce que le titulaire actuel enregistre ; renvoie une vérification : combien de ces choses ouvrent encore quelque chose."""
        holder, stamp = twofactor.holder_of(account(address)), account(address)["stamp"]
        password = tree.db.add_app(address, holder, "Outlook")
        codes, hashes = twofactor.new_recovery_codes()
        secret = twofactor.new_secret()
        tree.db.run("INSERT INTO facteurs VALUES (?,?,?,?,?,?)", address, holder, secret, 0, 1, json.dumps(hashes))
        tree.db.remember(address, "198.51.100.1/32")
        access.cmd_converge()

        def still():
            now = twofactor.holder_of(account(address))
            return [name for name, ok in (("application", tree.db.check_app(address, now, password)), ("secours", tree.db.verify(address, now, codes.pop())),
                                          ("facteur", (tree.db.factor(address, now) or {"secret": ""})["secret"] == secret), ("session", account(address)["stamp"] == stamp)) if ok]
        assert still() == ["application", "secours", "facteur", "session"]
        return still
    tree.enrol = enrol
    return tree


def nothing_left(tree, address):
    dump = json.dumps(tree.db.export()) + json.dumps([list(r) for r in tree.db.run("SELECT * FROM lieux")])
    access.cmd_converge()
    return address not in dump and address not in access.load_enrolled()


@pytest.mark.parametrize("down", [False, True])
@pytest.mark.parametrize("choice", ["other", "same"])
def test_console_account_recreated_starts_without_factors(real_factors, choice, down):
    """Même empreinte de mot de passe, et même quand l'effacement échoue à chaque fois : rien de l'ancien compte n'ouvre le nouveau."""
    apply(real_factors, A)
    still = real_factors.enrol(A)
    real_factors.down = down
    apply(real_factors)
    decide(real_factors, A, choice)
    apply(real_factors, A)
    assert still() == []
    real_factors.down = False
    access.after_apply()
    assert nothing_left(real_factors, A)


def test_unrelated_change_keeps_factors(real_factors):
    apply(real_factors, A)
    still = real_factors.enrol(A)
    apply(real_factors, A, "b@exemple.fr")
    assert len(still()) == 4 and access.load_enrolled() == {A}
    with_directory(real_factors, {A: user(OLD)})                    # rattaché à l'annuaire : même personne, autre mot de passe
    apply(real_factors, A, "b@exemple.fr")
    assert "application" in still() and "facteur" in still()


def test_no_personal_key_opens_a_shared_box(real_factors):
    B = "b@exemple.fr"
    share(real_factors)
    apply(real_factors, A, B)
    still = real_factors.enrol(A)
    assert len(still()) == 4
    share(real_factors, shared=[{"address": A, "members": [{"who": B}]}])
    apply(real_factors, A, B)
    assert not still()
    share(real_factors)                                             # le compte redevenu personnel ne les retrouve pas
    apply(real_factors, A, B)
    assert not still()


def test_deleted_address_is_not_born_locked(real_factors):
    apply(real_factors, A)
    real_factors.enrol(A)
    apply(real_factors)
    access.cmd_converge()
    assert access.load_enrolled() == frozenset()


@pytest.mark.parametrize("path", ["released", "aside", "gone", "console"])
def test_directory_address_changes_hands(real_factors, path, monkeypatch):
    monkeypatch.setattr(sogo, "psql", Sogo().psql)
    monkeypatch.setattr(sogo, "flush_cache", lambda: True)
    with_directory(real_factors, {MARIE: user(OLD)})
    apply(real_factors)
    still = real_factors.enrol(MARIE)

    def sync(ident):
        found = {"users": {MARIE: user(ident)} if ident else {}, "groups": {}, "synced_at": 2}
        with boxes._lock(boxes.STATE_DIR):
            return identity.install(found, identity.load_source())
    sync(OLD)
    assert len(still()) == 4
    if path == "released":                                          # avec l'ancien courrier, mais jamais avec les clés
        identity.cmd_release(MARIE)
        assert len(still()) == 4                                    # rien ne change avant la synchronisation
        sync(NEW)
    elif path == "aside":
        sync(NEW)                                                   # refusé : la boîte est à l'ancienne entrée
        decide(real_factors, MARIE, "other")
        sync(NEW)
    elif path == "gone":                                            # disparue un moment, puis revenue
        sync(None)
        sync(OLD)
    else:
        sync(None)
        decide(real_factors, MARIE, "other")
        apply(real_factors, MARIE)
    assert still() == [] and nothing_left(real_factors, MARIE)


@pytest.mark.parametrize("with_copy", [True, False])
def test_full_restore_brings_back_each_holder_with_its_own(real_factors, with_copy):
    """Sauvegarde du temps de l'ancien titulaire, remise en entier alors que l'adresse est à un autre."""
    apply(real_factors, A)
    old = real_factors.enrol(A)
    names = (boxes.CONF_PATH, holders.PATH, access.ENROLLED_PATH)
    assert access.export_factors()
    saved = {path: path.read_text() for path in (*names, *([access.EXPORT_PATH] if with_copy else []))}
    access.EXPORT_PATH.unlink()
    apply(real_factors)
    decide(real_factors, A, "other")
    apply(real_factors, A, char="c")
    new = real_factors.enrol(A)
    assert old() == [] and len(new()) == 4
    for path, text in saved.items():
        path.write_text(text)
    assert access.import_factors() is with_copy
    boxes.Applier().apply(boxes.load_config())
    assert new() == [] and old() == (["application", "secours", "facteur", "session"] if with_copy else ["session"])


def test_leftover_copy_does_not_enter_the_next_backup(real_factors):
    access.EXPORT_PATH.write_text("reste")
    access.SETTINGS_PATH.unlink()
    assert not access.export_factors() and not access.EXPORT_PATH.exists()


def test_actions_need_a_register(real_factors):
    apply(real_factors, A)
    holders.PATH.unlink()
    with pytest.raises(access.AccessError, match="Registre"):
        access.cmd_act({"action": "reset", "address": A})
    with pytest.raises(KeyError):                                   # comptes.json sans titulaire : fermé
        twofactor.holder_of({"holder": ""})


# ------------------------------------------------------------------ restauration d'une partie

def write(site, name, data):  # noqa: F811
    put(site.root, f"etc/spambuntu/{name}", json.dumps(data).encode(), 0o640)


def directory_on(site, ident):  # noqa: F811
    write(site, "identity.json", identity.validate({"directory": DIRECTORY}))
    write(site, "directory-accounts.json", source({MARIE: user(ident)}))


def restore(site, saved, account, **choice):  # noqa: F811
    return extract.extract(site, saved, extract.Choice(account, ("mail",), **choice), run=Doveadm(site.root / "var/vmail"))


@pytest.fixture
def marie(site):  # noqa: F811
    directory_on(site, OLD)
    put(site.root, "var/vmail/exemple.fr/marie/Maildir/cur/1.M1.boites:2,", b"Subject: prive\r\n\r\n")
    site.saved = site.destination / site.create()["name"]
    shutil.rmtree(site.root / "var/vmail/exemple.fr/marie")
    return site


def test_directory_account_is_found(marie):
    report = restore(marie, marie.saved, MARIE)
    assert report["mail"]["added"] == 1 and not report["recreated"] and not report["other_holder"]


def test_mail_of_the_former_holder_needs_consent(marie):
    directory_on(marie, NEW)
    with pytest.raises(bk.BackupError, match="changé de titulaire"):
        restore(marie, marie.saved, MARIE)
    assert not (marie.root / "var/vmail/exemple.fr/marie").exists()
    report = restore(marie, marie.saved, MARIE, other_holder=True)
    assert report["mail"]["added"] == 1 and "changé de titulaire" in extract.describe(report)[0]


def test_local_account_deleted_then_recreated(mailbox):  # noqa: F811
    data = config()
    shutil.rmtree(mailbox.root / VMAIL_USER)
    created = int(time.time()) - 1000
    register = {A: holders.entry("local:x", created)}
    put(mailbox.root, "etc/spambuntu/holders.json", holders.dump(register).encode())
    mailbox.saved = mailbox.destination / "boites-20300101T000000Z"
    put(mailbox.root, f"{VMAIL_USER}/Maildir/cur/7.M7.boites:2,", b"Subject: a\r\n\r\n")
    time.sleep(1.1)
    mailbox.saved = mailbox.destination / mailbox.create()["name"]
    shutil.rmtree(mailbox.root / VMAIL_USER)
    assert mailbox.go()["mail"]["added"] == 1               # même titulaire
    put(mailbox.root, "etc/spambuntu/holders.json", holders.dump({A: holders.entry("local:y", created + 900)}).encode())
    with pytest.raises(bk.BackupError, match="changé de titulaire"):
        mailbox.go()
    assert mailbox.go(other_holder=True)["other_holder"]
    # Compte supprimé, dont l'adresse a servi entre-temps à quelqu'un d'autre : le recréer lui donnerait aussi le courrier resté là.
    put(mailbox.root, "etc/spambuntu/holders.json", holders.dump({A: holders.entry("local:y", created + 900, gone=created + 950)}).encode())
    write(mailbox, "boxes.json", {**data, "accounts": []})
    with pytest.raises(bk.BackupError, match="mettez-le d'abord de côté"):
        mailbox.go(recreate=True, other_holder=True)


def test_backup_from_before_the_register(mailbox):  # noqa: F811
    assert mailbox.go()["mail"]["present"] == 5             # rien n'indique un changement
    created = json.loads((mailbox.saved / "manifest.json").read_text())["created"]
    put(mailbox.root, "etc/spambuntu/holders.json", holders.dump({A: holders.entry(since=created + 5)}).encode())
    with pytest.raises(bk.BackupError, match="changé de titulaire"):
        mailbox.go()


def test_recreated_account_keeps_its_holder(site):  # noqa: F811
    put(site.root, "etc/spambuntu/holders.json", holders.dump({A: holders.entry("local:x", 5)}).encode())
    saved = site.destination / site.create()["name"]
    write(site, "boxes.json", {**config(), "accounts": []})
    put(site.root, "etc/spambuntu/holders.json", holders.dump({}).encode())
    shutil.rmtree(site.root / VMAIL_USER)

    class Applier:
        def apply(self, cfg):
            self.register = holders.parse(holders.plan(cfg, cfg, site.p))

        def group(self, name):
            return None
    applier = Applier()
    report = extract.extract(site, saved, extract.Choice(A, ("mail",), recreate=True), run=Doveadm(site.root / "var/vmail"), applier=applier)
    assert report["recreated"] and applier.register[A]["id"] == "local:x" and not applier.register[A]["gone"]


def test_partial_restore_never_touches_factors(mailbox, monkeypatch):  # noqa: F811
    """La sauvegarde contient les seconds facteurs de l'ancien titulaire : remettre un message, ou recréer le compte, ne les remet pas."""
    copy = mailbox.root / "etc/spambuntu/secrets/access-factors.json"
    monkeypatch.setattr(bk.access, "export_factors", lambda p: put(mailbox.root, "etc/spambuntu/secrets/access-factors.json", b'{"format": 1}'))
    put(mailbox.root, "etc/spambuntu/holders.json", holders.dump({A: holders.entry("local:x", 5)}).encode())
    mailbox.saved = mailbox.destination / "boites-20300101T000000Z"
    time.sleep(1.1)
    mailbox.saved = mailbox.destination / mailbox.create()["name"]
    names = subprocess.run(["tar", "tzf", str(mailbox.saved / bk.FILES)], capture_output=True, text=True, check=True).stdout
    assert "secrets/access-factors.json" in names and not copy.exists()

    def forbidden(*a, **k):
        raise AssertionError("seconds facteurs touchés")
    for name in ("import_factors", "ask_factors"):
        monkeypatch.setattr(access, name, forbidden)
    put(mailbox.root, "etc/spambuntu/holders.json", holders.dump({A: holders.entry("local:y", 9)}).encode())
    assert mailbox.go(other_holder=True)["mail"] and not copy.exists()
    write(mailbox, "boxes.json", {**config(), "accounts": []})
    put(mailbox.root, "etc/spambuntu/holders.json", holders.dump({A: holders.entry("local:x", 5, gone=9)}).encode())

    class Applier:
        def apply(self, cfg):
            self.register = holders.parse(holders.plan(cfg, cfg, mailbox.p))

        def group(self, name):
            return None
    applier = Applier()
    extract.extract(mailbox, mailbox.saved, extract.Choice(A, ("mail",), recreate=True), run=Doveadm(mailbox.root / "var/vmail"), applier=applier)
    assert holders.key(applier.register[A]) not in ("", "local:x#5") and not copy.exists()       # sa clé a changé : même ses propres anciens accès ne valent plus


# ------------------------------------------------------------------ restauration complète

def test_new_machine_with_an_alias_to_a_directory_account(site):  # noqa: F811
    directory_on(site, OLD)
    write(site, "boxes.json", {**config(), "aliases": [{"address": "contact@exemple.fr", "targets": [MARIE]}]})
    saved = site.destination / site.create()["name"]
    for name in ("directory-accounts.json", "identity.json"):
        (site.root / "etc/spambuntu" / name).unlink()
    write(site, "boxes.json", {})
    site.restore(saved)
    assert boxes.load_config(site.p(boxes.CONF_PATH))["aliases"][0]["targets"] == [MARIE]
    known = holders.load(site.p)                            # sauvegarde d'avant le registre : reconstitué
    assert known[MARIE]["id"] == OLD and known[A]["since"] == 0 and not known[A]["gone"]


# ------------------------------------------------------------------ courrier, retraits, surveillance

@pytest.fixture
def served(tree):
    with_directory(tree, {MARIE: user(OLD, aliases=["m.durand@exemple.fr"])})
    apply(tree, "jean@exemple.fr")
    return tree


def test_flow_accepts_a_directory_account(served, monkeypatch):
    monkeypatch.setattr(flow, "CONF_PATH", served.p("/etc/spambuntu/courrier.json"))
    monkeypatch.setattr(flow, "audit", lambda *a, **k: None)
    done = flow.save({"notify": MARIE, "guard": {"allow": [{"account": MARIE}]}}, group=None)
    assert done["ok"] and flow.load(flow.CONF_PATH)["notify"] == MARIE
    with pytest.raises(flow.FlowError):
        flow.save({"notify": "absent@exemple.fr"}, group=None)


def test_guard_watches_and_holds_a_directory_account(served, monkeypatch):
    monkeypatch.setattr(flow, "CONF_PATH", served.p("/etc/spambuntu/courrier.json"))
    monkeypatch.setattr(flow, "audit", lambda *a, **k: None)
    monkeypatch.setattr(boxes, "POSTFIX_DIR", served.p(boxes.POSTFIX_DIR))
    flow.store({**flow.DEFAULTS, "guard": {**flow.GUARD, "enabled": True, "hold": True}}, None)
    now = int(time.time())
    lines = []
    for n in range(12):
        qid = f"4XyZabc{n:03d}"
        lines += [(("postfix/submission/smtpd", f"{qid}: client=x[1.2.3.4], sasl_method=PLAIN, sasl_username={MARIE}"), now - 60, f"c{n}a"),
                  (("postfix/qmgr", f"{qid}: from=<{MARIE}>, size=10, nrcpt=30 (queue active)"), now - 60, f"c{n}b")]
    guard.scan(guard.Book(), now, lines, send=lambda *a: True)
    assert f"{MARIE} HOLD" in (boxes.POSTFIX_DIR / "held").read_text()
    assert guard.decide({"action": "release", "account": MARIE}, lines=[])["ok"]
    assert guard.decide({"action": "hold", "account": MARIE}, lines=[])["ok"]


def test_recall_reaches_directory_accounts_and_not_the_next_holder(served, monkeypatch):
    cfg = identity.load_effective()
    assert recall.accounts_of(cfg, ["m.durand@exemple.fr", MARIE]) == [MARIE]
    monkeypatch.setattr(recall, "STATE", served.p("/etc/spambuntu/retraits"))
    monkeypatch.setattr(flow, "audit", lambda *a, **k: None)
    put_back = []
    monkeypatch.setattr(recall, "put_back", lambda address, entry, items, run: put_back.append(address))
    item = {"account": MARIE, "mailbox": "INBOX", "guid": "g", "file": "f", "size": 1, "sha256": "", "received": 1, "flags": [], "read": False, "moved": True, "holder": OLD}
    entry = {"id": "0" * 16, "token": "0" * 32, "recipients": [MARIE], "relayed": 1, "first": 1, "tries": 0, "next": 0, "state": "done", "items": [dict(item)]}
    assert recall.holder_of(MARIE) == OLD
    with_directory(served, {MARIE: user(NEW)})
    apply(served, "jean@exemple.fr")
    done = recall.give_back(json.loads(json.dumps(entry)), {}, time.time())
    assert done["state"] == "failed" and "changé de titulaire" in done["error"] and not put_back
    entry["items"][0]["holder"] = NEW
    assert recall.give_back(entry, {}, time.time())["state"] == "restored" and put_back == [MARIE]


def test_message_withdrawn_before_the_register(served, monkeypatch):
    monkeypatch.setattr(recall, "STATE", served.p("/etc/spambuntu/retraits"))
    monkeypatch.setattr(flow, "audit", lambda *a, **k: None)
    monkeypatch.setattr(recall, "put_back", lambda *a: None)
    item = {"account": MARIE, "file": "f", "moved": True, "holder": "", "at": 1000}
    entry = {"id": "0" * 16, "token": "0" * 32, "recipients": [MARIE], "state": "done", "items": [item]}
    assert recall.since(MARIE) > 1000 and recall.give_back(json.loads(json.dumps(entry)), {}, time.time())["state"] == "failed"
    item["at"] = int(time.time()) + 5
    assert recall.give_back(entry, {}, time.time())["state"] == "restored"


# ------------------------------------------------------------------ console

def test_console_asks_who_gets_the_address(admin):  # noqa: F811
    asked = []
    conf = Path(admin.app.config["BOXES_CONF"])
    admin.app.config["TOOL_RUNNER"] = lambda program, args, timeout, stdin=None: asked.append((program, args, json.loads(stdin))) or {"ok": True}
    domain = boxes.load_config(conf)["domains"][0]
    conf.with_name("holders.json").write_text(holders.dump({f"parti@{domain}": holders.entry(gone=5)}))
    form = {"local": "Parti", "domain": domain, "quota_mb": "100", "password": "motdepasse-long", "password2": "motdepasse-long", "enabled": "on"}
    refused = admin.post("/comptes/nouveau", **form)
    text = refused.get_data(as_text=True)
    assert refused.status_code == 422 and "a déjà servi" in text and 'name="holder"' in text and "motdepasse-long" not in text and not asked
    assert admin.post("/comptes/nouveau", **form, holder="other").status_code == 302
    assert asked[0][:2] == ("spambuntu-boxes-holder", ["decide"]) and asked[0][2]["address"] == f"parti@{domain}" and asked[0][2]["choice"] == "other"
    assert 'name="holder"' not in admin.get("/comptes/nouveau")
