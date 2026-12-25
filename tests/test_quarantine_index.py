"""Quarantaine : index, reclassement, actions par destinataire, conservation, copie et original."""
import json
import sqlite3

import pytest

import spambuntu_qindex as qindex
import spambuntu_quarantine as quar
import spambuntu_users as users
from spool import NOW, Spool, eml, people, settings


@pytest.fixture(autouse=True)
def quiet(tmp_path, monkeypatch):
    monkeypatch.setattr(quar.events, "emit", lambda *a, **k: None)
    monkeypatch.setattr(quar, "folder_names", lambda: {"spam": "Spam", "hameconnage": "Hameçonnage", "analyse": "Analyse en cours"})
    monkeypatch.setattr(quar, "folder_access", lambda: {"spam": True, "hameconnage": False})


@pytest.fixture
def box(tmp_path):
    spool = Spool(tmp_path)
    index = spool.index(tmp_path / "index" / "index.db")
    spool.open = index
    spool.log = tmp_path / "q.log"
    yield spool
    index.close()


def ids(items):
    return [m["id"] for m in items]


# ------------------------------------------------------------------ index

def test_index_reads_new_messages_once_and_forgets_the_gone(box):
    for i in range(450):
        box.add(f"AAAAAAA{i:03d}", subject=f"n{i}", arrived=NOW - i)
    items = quar.listing(index=box.open, limit=None)
    assert len(items) == 450 and items[0]["subject"] == "n0" and items[0]["recipients"] == ["marie@exemple.fr"] and items[0]["sender"] == "pub@shop.test"
    assert len(box.calls) == 3                                               # 450 messages, trois processus
    quar.listing(index=box.open, limit=None)
    assert len(box.calls) == 3                                               # rien de nouveau : aucun processus
    (box.hold / "AAAAAAA000").unlink()
    box.add("BBBBBBB001", subject="neuf", arrived=NOW)
    assert ids(quar.listing(index=box.open, limit=2)) == ["BBBBBBB001", "AAAAAAA001"] and len(box.calls) == 4


def test_a_reused_queue_id_does_not_inherit_old_decisions(box):
    """Postfix réutilise ses identifiants : l'accès accordé et les destinataires servis appartenaient au message précédent."""
    qid = box.add("AAAAAAA001", folder="hameconnage", access="admin", rule="inbound_phish", arrived=NOW - 9000)
    quar.listing(index=box.open)
    box.open.set_state(qid, "spam", "clear", [], "admin", NOW - 8000)
    box.open.serve(qid, ["marie@exemple.fr"], "released", "admin", NOW - 8000)
    box.open.add_note(qid, "admin", "vu", NOW - 8000)
    assert quar.lookup(qid, box, box.open)["class"] == "user"                              # décision valable pour ce message
    (box.hold / qid).unlink()
    quar.listing(index=box.open)
    box.add("AAAAAAA001", folder="hameconnage", access="admin", rule="inbound_phish", arrived=NOW - 60)
    item = quar.lookup(qid, box, box.open)
    assert item["class"] == "admin" and item["folder"] == "hameconnage" and not item["served"] and not item["notes"] and quar.waiting(item)


def test_long_headers_do_not_hide_the_analysis(box):
    """2 000 destinataires dans « To » : l'en-tête de Rspamd, ajouté à la fin, doit encore être lu (motif, rétention du sandbox)."""
    box.add("AAAAAAA001", raw=b"X-Longs: " + ",\n ".join(f"personne{i}@exemple.fr" for i in range(4000)).encode() + b"\n" + eml(folder="spam"))
    item = quar.lookup("AAAAAAA001", box, box.open)
    assert item["folder"] == "spam" and item["score"] is not None


def test_a_message_that_leaves_during_the_read_does_not_hide_the_others(box):
    qids = [box.add(f"AAAAAAA{i:03d}") for i in range(5)]
    found = quar.read_batch([*qids[:2], "PARTIE0001", *qids[2:], "PARTIE0002"], box)
    assert sorted(found) == qids
    assert quar.read_batch(["PARTIE0001", "PARTIE0002", qids[0]], box).keys() == {qids[0]}


def test_index_matches_the_direct_reading(box):
    box.add("AAAAAAA001", score=14.0, symbols=("PHISHED_X(5.00)[a]",), folder="hameconnage", access="admin", rule="inbound_phish")
    box.add("AAAAAAA002", raw=eml(score=None, folder=""))
    by_id = {m["id"]: m for m in quar.listing(index=box.open)}
    assert by_id["AAAAAAA001"]["class"] == "admin" and by_id["AAAAAAA001"]["folder_name"] == "Hameçonnage" and "Hameçonnage" in by_id["AAAAAAA001"]["danger"]
    assert by_id["AAAAAAA002"]["danger"] == ["Analyse impossible"]
    raw = (box.hold / "AAAAAAA001").read_bytes().partition(b"\n\n")[0]
    direct = quar.view(quar.record_of({"sender": "pub@shop.test", "recipients": ["marie@exemple.fr"], "size": by_id["AAAAAAA001"]["size"], "arrived": NOW - 3600}, raw), quar.folder_names())
    assert {k: v for k, v in by_id["AAAAAAA001"].items() if k in direct and k != "id"} == {k: v for k, v in direct.items()}


def test_a_message_text_cannot_forge_the_rule_or_the_envelope(box):
    # Un second SPAMBUNTU_RULE glissé dans l'option d'une autre règle : le message devient réservé, jamais l'inverse.
    box.add("AAAAAAA001", symbols=("FROM_X(1.00)[SPAMBUNTU_RULE(0.00)[inbound_spam, spam, user, spam:1]]",), folder="hameconnage", access="admin", rule="inbound_phish")
    # Des lignes d'en-tête qui imitent la sortie de postcat.
    box.add("AAAAAAA002", extra="X-Faux: 1\n recipient: autre@exemple.fr\n *** ENVELOPE RECORDS hold/FAUX000001 ***\n")
    by_id = {m["id"]: m for m in quar.listing(index=box.open)}
    assert by_id["AAAAAAA001"]["class"] == "admin"
    assert set(by_id) == {"AAAAAAA001", "AAAAAAA002"} and by_id["AAAAAAA002"]["recipients"] == ["marie@exemple.fr"]


def test_a_broken_index_is_rebuilt_and_old_messages_become_reserved(box, tmp_path):
    box.add("AAAAAAA001", arrived=1_700_000_000)
    assert quar.listing(index=box.open)[0]["class"] == "user"
    box.open.close()
    (tmp_path / "index" / "index.db").write_bytes(b"pas une base" * 500)
    with box.index(tmp_path / "index" / "index.db") as index:
        item = quar.listing(index=index)[0]
        assert item["class"] == "admin" and "à vérifier" in item["danger"][0]          # un reclassement a pu être perdu
        assert (tmp_path / "index" / "index.corrompu").exists()


def test_a_new_version_rereads_messages_but_keeps_decisions(box, tmp_path):
    box.add("AAAAAAA001")
    quar.classify_message("AAAAAAA001", folder="hameconnage", reasons=["Signalé"], actor="menaces", index=box.open, run=box, log_file=box.log, now=NOW)
    path = tmp_path / "index" / "index.db"
    box.open.close()
    index = qindex.Index(lambda q: quar.read_batch(q, box), "autre-version", path, box.hold)
    assert index.db.execute("SELECT COUNT(*) FROM messages").fetchone()[0] == 0
    assert quar.lookup("AAAAAAA001", box, index)["danger"] == ["Signalé"]
    index.close()


def test_a_busy_index_is_not_thrown_away(tmp_path, monkeypatch):
    path = tmp_path / "i.db"
    qindex.Index(lambda q: {}, "v", path, tmp_path).close()
    monkeypatch.setattr(qindex.Index, "_connect", lambda self: (_ for _ in ()).throw(sqlite3.OperationalError("locked")))
    with pytest.raises(sqlite3.OperationalError):
        qindex.Index(lambda q: {}, "v", path, tmp_path)
    assert path.exists() and not (tmp_path / "i.corrompu").exists()


# ------------------------------------------------------------------ recherche

def test_select_filters_sorts_and_paginates(box):
    for i in range(120):
        box.add(f"AAAAAAA{i:03d}", subject=f"Promo {i}", arrived=NOW - i, score=6 + i / 100)
    box.add("CCCCCCC001", subject="Virement", folder="hameconnage", access="admin", symbols=("PHISHED_X(5.00)[]",), rcpts=[f"p{i}@exemple.fr" for i in range(9)])
    items = quar.listing(index=box.open, limit=None)
    page = quar.select(items, {"vue": "tout", "page": 3, "tri": "date"}, NOW)
    assert page["pager"] == {"page": 3, "pages": 3, "total": 121, "first": 101, "last": 121} and len(page["messages"]) == 21
    assert page["counts"] == {"admin": 1, "user": 120} and [(f["id"], f["count"], f["risk"]) for f in page["folders"]] == [("spam", 120, 0), ("hameconnage", 1, 1)]
    only = quar.select(items, {"q": "<m1@shop.test>", "dossier": "hameconnage"}, NOW)                      # par Message-ID
    assert ids(only["messages"]) == ["CCCCCCC001"] and len(only["messages"][0]["recipients"]) == 5 and only["messages"][0]["more_recipients"] == 4
    assert ids(quar.select(items, {"q": "aaaaaaa007"}, NOW)["messages"]) == ["AAAAAAA007"]                     # par identifiant de file


@pytest.mark.parametrize("bad", ["[]", "x", '{"vue": 1}', '{"inconnu": "x"}', '{"page": true}', '{"q": "' + "x" * 5000 + '"}'])
def test_filters_from_the_console_are_checked(bad):
    with pytest.raises(quar.QuarantineError):
        quar.read_filter(bad)


# ------------------------------------------------------------------ reclassement et retenue par un moteur

def test_engines_can_hold_reclassify_and_release(box):
    box.queued.add("DDDDDDD001")
    item = quar.hold("DDDDDDD001", folder="analyse", reasons=["Analyse du sandbox en cours"], actor="sandbox", index=box.open, run=box, log_file=box.log)
    assert item["class"] == "admin" and item["folder_name"] == "Analyse en cours" and item["danger"][0] == "Analyse du sandbox en cours"
    with pytest.raises(quar.QuarantineError, match="plus dans le dossier"):
        quar.act("release", "DDDDDDD001", "sandbox", box, box.log, index=box.open, confirm_danger=True, only_folder="spam")
    quar.act("release", "DDDDDDD001", "sandbox", box, box.log, index=box.open, confirm_danger=True, only_folder="analyse")
    assert box.released == ["DDDDDDD001"]
    with pytest.raises(quar.QuarantineError, match="déjà été remis"):
        quar.hold("EEEEEEE001", folder="analyse", reasons=["x"], actor="sandbox", index=box.open, run=box, log_file=box.log)


def test_moving_never_clears_a_danger_unless_asked(box):
    box.add("AAAAAAA001", symbols=("PHISHED_X(5.00)[]",), folder="hameconnage", access="admin")
    move = lambda **kw: quar.classify_message("AAAAAAA001", actor="admin", index=box.open, run=box, log_file=box.log, **kw)  # noqa: E731
    assert move(folder="spam")["class"] == "admin"                                                        # dossier accessible, danger conservé
    lifted = move(folder="spam", access="user", clear_danger=True)
    assert lifted["class"] == "user" and lifted["decided_by"] == "admin"
    assert move(folder="hameconnage")["class"] == "admin"
    for bad in (dict(folder="../x"), dict(folder="spam", access="root"), dict(), dict(folder="spam", reasons=["x" * 300]), dict(folder="spam", clear_danger=True, access="admin")):
        with pytest.raises(quar.QuarantineError):
            move(**bad)
    with pytest.raises(quar.QuarantineError):
        quar.classify_message("AAAAAAA001", folder="spam", actor="a b", index=box.open, run=box, log_file=box.log)


def test_moving_never_clears_the_reason_given_by_an_engine(box):
    """Le rôle Assistance déplace un message sans pouvoir lever un danger : le verdict du sandbox doit survivre au déplacement."""
    move = lambda qid, **kw: quar.classify_message(qid, index=box.open, run=box, log_file=box.log, **{"actor": "aide", **kw})  # noqa: E731
    for qid in ("AAAAAAA001", "AAAAAAA002", "AAAAAAA003"):
        box.add(qid, symbols=("SPAMBUNTU_SANDBOX_HOLD(0.00)[x]",), folder="analyse", access="admin")
    assert move("AAAAAAA002", folder="spam")["class"] == "admin"                                            # verdict pas encore rendu
    assert move("AAAAAAA003", folder="hameconnage")["class"] == move("AAAAAAA003", folder="spam")["class"] == "admin"      # ni en deux temps
    move("AAAAAAA001", folder="sandbox", access="admin", reasons=["Macro malveillante (sandbox)"], actor="sandbox")
    for folder in ("spam", "hameconnage", "spam"):
        item = move("AAAAAAA001", folder=folder)
        assert item["class"] == "admin" and "Macro malveillante (sandbox)" in item["danger"]
    with pytest.raises(quar.QuarantineError):
        quar.act("release", "AAAAAAA001", "aide", box, box.log, index=box.open)
    assert move("AAAAAAA001", folder="spam", access="user", clear_danger=True)["class"] == "user"            # décision explicite d'un responsable


def test_notes(box):
    box.add("AAAAAAA001")
    quar.note("AAAAAAA001", "Vu avec Marie\r\nOK\x07", "admin", box.open, box)
    shown = quar.show("AAAAAAA001", box, box.open)
    assert [n["text"] for n in shown["notes"]] == ["Vu avec Marie\nOK"] and quar.listing(index=box.open)[0]["notes"] == 1
    for bad in ("", "  ", "x" * 2001):
        with pytest.raises(quar.QuarantineError):
            quar.note("AAAAAAA001", bad, "admin", box.open, box)


# ------------------------------------------------------------------ libération par destinataire

def test_release_for_one_recipient_keeps_the_others(box):
    box.add("AAAAAAA001", rcpts=("marie@exemple.fr", "Paul@exemple.fr", "luc@exemple.fr"))
    act = lambda **kw: quar.act("release", "AAAAAAA001", "admin", box, box.log, index=box.open, inject=box.inject, **kw)  # noqa: E731
    act(to=["paul@exemple.fr"])
    assert box.copies[0][:2] == ("pub@shop.test", ["Paul@exemple.fr"]) and box.copies[0][2] == (box.hold / "AAAAAAA001").read_bytes()
    assert quar.lookup("AAAAAAA001", box, box.open)["served"] == {"paul@exemple.fr": "released"} and box.ids() == ["AAAAAAA001"]
    with pytest.raises(quar.QuarantineError, match="n'attend pas"):
        act(to=["paul@exemple.fr"])                                                                       # jamais deux fois
    act()                                                                                                 # le reste : sans Paul
    assert box.copies[1][1] == ["marie@exemple.fr", "luc@exemple.fr"] and box.ids() == [] and box.released == []


def test_a_failed_copy_changes_nothing(box):
    def broken(*_):
        raise quar.injector.InjectError("Postfix refuse")
    box.add("AAAAAAA001", rcpts=("marie@exemple.fr", "paul@exemple.fr"))
    with pytest.raises(quar.QuarantineError, match="Postfix refuse"):
        quar.act("release", "AAAAAAA001", "admin", box, box.log, index=box.open, inject=broken, to=["paul@exemple.fr"])
    assert quar.lookup("AAAAAAA001", box, box.open)["served"] == {} and box.ids() == ["AAAAAAA001"]


# ------------------------------------------------------------------ action d'un utilisateur

@pytest.fixture
def me(box, tmp_path):
    store = users.Store(tmp_path / "portal" / "state.db")
    box.store = store
    box.people = people({"marie@exemple.fr": {"name": "Marie", "aliases": ["m.durand@exemple.fr"]}})

    def do(action, qid="AAAAAAA001", rcpt="marie@exemple.fr", cfg=None, now=NOW, **kw):
        return quar.user_act(action, qid, rcpt, index=box.open, store=store, settings=cfg or settings(), people=box.people, run=box, inject=box.inject, log_file=box.log, now=now, **kw)
    box.do = do
    yield box
    store.db.close()


def test_user_release_only_touches_their_copy(me):
    me.add("AAAAAAA001", rcpts=("marie@exemple.fr", "paul@exemple.fr"))
    assert "remis" in me.do("release")["message"]
    assert me.copies[0][1] == ["marie@exemple.fr"] and me.ids() == ["AAAAAAA001"]
    with pytest.raises(quar.QuarantineError, match="déjà traité"):
        me.do("release")
    me.do("delete", rcpt="paul@exemple.fr")                                                               # dernier destinataire : le message disparaît
    assert me.ids() == [] and len(me.copies) == 1


def test_alias_belongs_to_the_same_person(me):
    me.add("AAAAAAA001", rcpts=("m.durand@exemple.fr",))
    me.do("release")
    assert me.released == ["AAAAAAA001"]


@pytest.mark.parametrize("action", ["release", "approve", "block", "delete"])
def test_user_can_never_act_on_a_dangerous_message(me, action):
    me.add("AAAAAAA001", symbols=("PHISHED_X(5.00)[]",), folder="spam", access="user")
    with pytest.raises(quar.QuarantineError, match="examiné par l'administrateur"):
        me.do(action)
    assert me.ids() == ["AAAAAAA001"] and not me.copies and not me.released


def test_other_recipient_is_refused(me):
    me.add("AAAAAAA001")
    for rcpt in ("paul@exemple.fr", "marie@exemple.fr.pirate.test"):
        with pytest.raises(quar.QuarantineError, match="pas destiné"):
            me.do("release", rcpt=rcpt)
    with pytest.raises(quar.QuarantineError):
        me.do("release", rcpt="x;y")


def test_limits(me):
    for i in range(4):
        me.add(f"AAAAAAA00{i}", score=9.0)
    cfg = settings(digest={"limits": {"daily": 2}})
    me.do("release", "AAAAAAA000", cfg=cfg)
    me.do("release", "AAAAAAA001", cfg=cfg)
    with pytest.raises(quar.QuarantineError, match="nombre de libérations"):
        me.do("release", "AAAAAAA002", cfg=cfg)
    me.do("release", "AAAAAAA002", cfg=cfg, now=NOW + 86400)                                              # le lendemain
    with pytest.raises(quar.QuarantineError, match="trop suspect"):
        me.do("release", "AAAAAAA003", cfg=settings(digest={"limits": {"max_score": 5}}))
    with pytest.raises(quar.QuarantineError, match="trop suspect"):
        me.do("release", "AAAAAAA003", cfg=settings(digest={"limits": {"blocked_folders": ["spam"]}}))
    with pytest.raises(quar.QuarantineError, match="n'autorise pas"):
        me.do("release", "AAAAAAA003", cfg=settings(digest={"actions": {"release": False}}))


def test_link_works_once_but_survives_a_failure(me):
    me.add("AAAAAAA001", rcpts=("marie@exemple.fr", "paul@exemple.fr"))
    me.add("AAAAAAA002")

    def broken(*_):
        raise quar.injector.InjectError("en panne")
    with pytest.raises(quar.QuarantineError, match="en panne"):
        quar.user_act("release", "AAAAAAA001", "marie@exemple.fr", index=me.open, store=me.store, settings=settings(), people=me.people, run=me, inject=broken, log_file=me.log, token="jeton", now=NOW)
    me.do("release", token="jeton")
    with pytest.raises(users.UserError, match="déjà été utilisé"):
        me.do("delete", "AAAAAAA002", token="jeton")
    assert me.ids() == ["AAAAAAA001", "AAAAAAA002"]
    assert "jeton" not in str(me.store.rows("SELECT * FROM used"))                                        # seule l'empreinte est gardée


def test_approve_and_block_fill_the_personal_lists(me, tmp_path):
    me.add("AAAAAAA001", extra="", symbols=("R_SPF_ALLOW(-0.20)[]",))
    me.add("AAAAAAA002", sender="x@autre.test", symbols=())
    assert "liste sûre" in me.do("approve")["message"]
    assert "pas authentifié" in quar_message(me.add("AAAAAAA003", raw=eml(sender="Ami <ami@tiers.test>")), me)
    me.do("block", "AAAAAAA002")
    lists = users.read_lists(tmp_path / "portal")
    assert lists["marie@exemple.fr"]["safe"] == ["ami@tiers.test"] and lists["marie@exemple.fr"]["block"] == ["pub@shop.test"]
    tsv = (tmp_path / "portal" / "lists.tsv").read_text()
    assert "marie@exemple.fr\tb\tpub@shop.test\n" in tsv and "m.durand@exemple.fr\tb\tpub@shop.test\n" in tsv        # l'alias est couvert


def quar_message(qid, me):
    return me.do("approve", qid)["message"]


def test_release_can_need_an_approval(me):
    me.add("AAAAAAA001")
    cfg = settings(digest={"limits": {"approval": "all"}})
    assert me.do("approve", cfg=cfg) == {"message": "Votre demande a été transmise à l'administrateur", "requested": True}
    assert "déjà en attente" in me.do("release", cfg=cfg)["message"]
    rows = me.store.requests()
    assert len(rows) == 1 and rows[0]["approve"] == 1 and rows[0]["kind"] == "release" and me.ids() == ["AAAAAAA001"]


def test_reserved_message_can_only_be_requested(me):
    me.add("AAAAAAA001", symbols=("PHISHED_X(5.00)[]",))
    with pytest.raises(quar.QuarantineError):
        me.do("request")                                                                                  # action désactivée par défaut
    me.do("request", cfg=settings(digest={"actions": {"request": True}}))
    assert me.store.requests()[0]["kind"] == "reserved"


# ------------------------------------------------------------------ conservation

def retention(**kw):
    return settings(retention=kw).quarantine


def test_purge_follows_each_folder_and_spares_what_was_there_before(box):
    day = 86400
    box.add("AAAAAAA001", arrived=NOW - 40 * day)
    first = quar.purge(box.open, retention(), NOW, box, log_file=box.log)
    assert first["expired"] == 0                                                                          # activation : 7 jours de grâce
    later = NOW + 8 * day
    box.add("AAAAAAA002", arrived=later - 10 * day)
    box.add("AAAAAAA003", arrived=later - 10 * day, folder="hameconnage", access="admin")
    rules = retention(folders={"spam": 9}, reserved_days=60)
    assert quar.purge(box.open, rules, later, box, dry_run=True)["expired"] == 2 and len(box.ids()) == 3
    report = quar.purge(box.open, rules, later, box, log_file=box.log)
    assert report["expired"] == 2 and box.ids() == ["AAAAAAA003"] and "expire AAAAAAA001 ok" in box.log.read_text()
    assert quar.purge(box.open, retention(purge=False), later + 900 * day, box)["kept"] == 1
    assert quar.purge(box.open, retention(), later + 900 * day, box)["expired"] == 0                      # réactivé : nouveau délai de grâce


def test_size_cap_removes_the_oldest_ordinary_first_and_never_the_recent(box):
    big = 60 * 1024 * 1024
    box.add("AAAAAAA001", arrived=NOW - 5 * 86400, size=big, folder="hameconnage", access="admin")
    box.add("AAAAAAA002", arrived=NOW - 3 * 86400, size=big)
    box.add("AAAAAAA003", arrived=NOW - 2 * 86400, size=big)
    box.add("AAAAAAA004", arrived=NOW - 3600, size=big)
    report = quar.purge(box.open, retention(max_mb=130), NOW, box, log_file=box.log)
    assert report["capped"] == 2 and box.ids() == ["AAAAAAA001", "AAAAAAA004"]
    box.add("AAAAAAA005", arrived=NOW - 60, size=big * 2)
    report = quar.purge(box.open, retention(max_mb=100), NOW, box, log_file=box.log)
    assert report["over"] and box.ids() == ["AAAAAAA004", "AAAAAAA005"]                                    # dépassement signalé, messages récents gardés


# ------------------------------------------------------------------ original et copie

def test_forward_stays_inside_and_attaches_the_exact_original(box):
    box.add("AAAAAAA001", subject="http://evil.test/x", symbols=("PHISHED_X(5.00)[]",))
    send = lambda to, **kw: quar.forward("AAAAAAA001", to, "admin", {"exemple.fr"}, "q@exemple.fr", box.open, run=box, inject=box.inject, log_file=box.log, **kw)  # noqa: E731
    for bad in ("x@gmail.com", "x@exemple.fr.pirate.test", "a b@exemple.fr"):
        with pytest.raises(quar.QuarantineError):
            send(bad, confirm_danger=True)
    with pytest.raises(quar.QuarantineError, match="confirmez"):
        send("soc@exemple.fr")
    send("soc@exemple.fr", confirm_danger=True)
    import email
    import email.policy
    msg = email.message_from_bytes(box.copies[0][2], policy=email.policy.default)
    part = next(msg.iter_attachments())
    assert part.get_content_type() == "application/octet-stream" and part.get_payload(decode=True) == (box.hold / "AAAAAAA001").read_bytes()
    assert "hxxp://evil.test" in msg.get_body().get_content() and box.ids() == ["AAAAAAA001"]


def test_export_is_exact_and_logged(box):
    box.add("AAAAAAA001", body="é ligne 1\n.\nligne 3")
    assert quar.export("AAAAAAA001", "admin", box.open, box, box.log) == (box.hold / "AAAAAAA001").read_bytes()
    assert "admin export AAAAAAA001 ok" in box.log.read_text()


def test_command_line_always_answers_json(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(quar, "open_index", lambda: (_ for _ in ()).throw(PermissionError("x")))
    assert quar.main(["list"]) == 1 and json.loads(capsys.readouterr().out)["ok"] is False
    monkeypatch.setattr(quar, "open_index", lambda: (_ for _ in ()).throw(RuntimeError("secret interne")))
    assert quar.main(["status"]) == 1
    out = capsys.readouterr()
    assert "secret interne" not in out.out and "secret interne" in out.err



def test_messages_held_from_the_supervision_page_are_not_quarantine(box, tmp_path, monkeypatch):
    """Un message légitime mis en attente par un administrateur ne doit jamais apparaître à son destinataire."""
    import spambuntu_held as admin_held
    box.add("AAAAAAA001")
    held = tmp_path / "held.json"
    held.write_text('["AAAAAAA001"]', encoding="utf-8")
    monkeypatch.setattr(admin_held, "PATH", held)
    assert quar.listing(index=box.open) == []
    held.write_text("[]", encoding="utf-8")
    assert ids(quar.listing(index=box.open)) == ["AAAAAAA001"]
