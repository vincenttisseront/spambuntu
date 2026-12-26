"""Partage du nœud Boîtes : qui envoie au nom de qui, qui écrit aux listes (règle, service de Postfix, distribution)."""
import asyncio
import json
import os
import struct
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "appliance" / "boxes")]
import spambuntu_boxes_lists as lists  # noqa: E402
import spambuntu_boxes_policy as policy  # noqa: E402

DATA = {"accounts": ["alice@ex.fr", "bob@ex.fr", "carol@ex.fr", "zoe@autre.fr"], "domains": ["ex.fr", "autre.fr"],
        "aliases": {"alicia@ex.fr": ["alice@ex.fr"], "info@ex.fr": ["contact@ex.fr"], "tous@ex.fr": ["alice@ex.fr", "bob@ex.fr"]},
        "shared": {"contact@ex.fr": ["bob@ex.fr", "parti@ex.fr"]}, "delegation": True,
        "lists": {"equipe@ex.fr": {"members": ["alice@ex.fr", "contact@ex.fr"], "senders": "members", "allowed": []},
                  "ouverte@ex.fr": {"members": ["alice@ex.fr"], "senders": "all", "allowed": []},
                  "interne@ex.fr": {"members": ["alice@ex.fr"], "senders": "domain", "allowed": []},
                  "annonces@ex.fr": {"members": ["alice@ex.fr"], "senders": "chosen", "allowed": ["carol@ex.fr"]}}}


def rules(**changes):
    return policy.Policy({**DATA, **changes}, lambda owner: {"alice@ex.fr": {"carol@ex.fr", "parti@ex.fr"}}.get(owner, ()))


@pytest.mark.parametrize("login,sender,expected", [
    ("bob@ex.fr", "bob@ex.fr", "own"), ("BOB@ex.fr", "<Bob+x@EX.fr>", "own"), ("alice@ex.fr", "alicia@ex.fr", "own"), ("bob@ex.fr", "tous@ex.fr", "own"),
    ("bob@ex.fr", "contact@ex.fr", "shared"), ("bob@ex.fr", "info@ex.fr", "shared"), ("carol@ex.fr", "contact@ex.fr", None),
    ("carol@ex.fr", "alice@ex.fr", "delegate"), ("carol@ex.fr", "alicia@ex.fr", "delegate"), ("alice@ex.fr", "carol@ex.fr", None), ("bob@ex.fr", "alice@ex.fr", None),
    ("parti@ex.fr", "parti@ex.fr", None), ("parti@ex.fr", "contact@ex.fr", None), ("contact@ex.fr", "contact@ex.fr", None),
    ("carol@ex.fr", "tous@ex.fr", None),        # déléguée d'alice, pas de l'adresse commune d'alice et bob
])
def test_who_may_send(login, sender, expected):
    assert rules().may_send(login, sender) == expected


def test_delegation_off_ignores_what_users_granted():
    assert rules(delegation=False).may_send("carol@ex.fr", "alice@ex.fr") is None


@pytest.mark.parametrize("address,login,sender,expected", [
    ("equipe@ex.fr", "alice@ex.fr", "alice@ex.fr", True), ("equipe@ex.fr", "carol@ex.fr", "carol@ex.fr", False),
    ("equipe@ex.fr", "", "alice@ex.fr", False),                                 # expéditeur annoncé, pas prouvé
    ("equipe@ex.fr", "bob@ex.fr", "contact@ex.fr", True),                       # au nom de la boîte partagée, qui est membre
    ("equipe@ex.fr", "carol@ex.fr", "contact@ex.fr", False), ("Equipe+x@EX.fr", "carol@ex.fr", "carol@ex.fr", False),
    ("ouverte@ex.fr", "", "qui@ailleurs.fr", True), ("ouverte@ex.fr", "", "", False),
    ("interne@ex.fr", "carol@ex.fr", "carol@ex.fr", True), ("interne@ex.fr", "zoe@autre.fr", "zoe@autre.fr", False), ("interne@ex.fr", "", "carol@ex.fr", False),
    ("annonces@ex.fr", "carol@ex.fr", "carol@ex.fr", True), ("annonces@ex.fr", "alice@ex.fr", "alice@ex.fr", False),
])
def test_who_may_post(address, login, sender, expected):
    assert rules().may_post(address, login, sender) is expected


@pytest.mark.parametrize("value,found", [
    ('"contact@ex.fr" <bob@ex.fr>', {"bob@ex.fr"}), ("contact@ex.fr <bob@ex.fr>", {"contact@ex.fr", "bob@ex.fr"}), ('"contact"@ex.fr', {"contact@ex.fr"}),
    ("Contact < contact @ ex.fr >", {"contact@ex.fr"}), ("(bob@ex.fr) contact@ex.fr", {"contact@ex.fr"}), ("=?utf-8?q?contact=40ex.fr?=", {"contact@ex.fr"}),
    ("bob@ex.fr,\r\n contact+a@ex.fr", {"bob@ex.fr", "contact@ex.fr"}), ("=?x?q?=", set()), ("", set()),
])
def test_addresses_shown_as_sender(value, found):
    assert found <= policy.visible_addresses(value) and (found or not policy.visible_addresses(value))
    if value.startswith('"contact@'):
        assert policy.visible_addresses(value) == found


@pytest.mark.parametrize("value", [
    '"(" x <contact@ex.fr>, ")" y <bob@ex.fr>', '"a" <contact@ex.fr>, "<" <bob@ex.fr>', '(") <contact@ex.fr> ("<) <bob@ex.fr>',       # guillemets et commentaires décalés
    'bob@ex.fr "contact@ex.fr', '(\\() contact@ex.fr (\\))', "contact(a)@(b)ex.fr", "g: contact@ex.fr;", "=?utf-7?q?contact+AEA-ex.fr?= <bob@ex.fr>",
    "=?x?q?<contact@ex.fr>?= <bob@ex.fr>", "contact@ex\u3002fr", "contact\uff20ex.fr", "con\u200btact@ex.fr", "(contact@ex.fr) bob@ex.fr"])
def test_hidden_sender_is_found(value):
    assert "contact@ex.fr" in policy.visible_addresses(value)


@pytest.mark.parametrize("value", ["'bob@ex.fr' <bob@ex.fr>", '"\\"contact@ex.fr\\"" <bob@ex.fr>', '"a, contact@ex.fr" \r\n <bob@ex.fr>', "=?utf-8?q?bob=40ex.fr?= <bob@ex.fr>", "Bob (service) <bob@ex.fr>"])
def test_ordinary_names_are_accepted(value):
    assert policy.visible_addresses(value) == {"bob@ex.fr"}


def test_what_touches_the_address_belongs_to_it():
    assert policy.visible_addresses("direction&bob@ex.fr") == {"direction&bob@ex.fr"}


@pytest.mark.parametrize("piece", [" ", "a", '" ', '\\"', '""', "(", "a@", "@", "=?a?q?", "=?a?q?a?=", "a.", "\u200b"])
def test_long_header_does_not_stop_the_service(piece):
    """Un seul processus répond pour tout le nœud : un en-tête piégé le bloquait plus d'une minute."""
    start = time.monotonic()
    policy.visible_addresses((piece * policy.MAX_FROM)[:policy.MAX_FROM])
    assert time.monotonic() - start < 2


# --------------------------------------------------------------------------- service

@pytest.fixture
def service(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(DATA), encoding="utf-8")

    async def delegates(owner):
        return {"carol@ex.fr"} if owner == "alice@ex.fr" else set()
    found = policy.Service(policy.Store(path), delegates, log=lambda text: found.said.append(text), main_cf=tmp_path / "main.cf")
    found.main_cf.write_text("", encoding="utf-8")
    found.said, found.path = [], path
    return found


def lookup(service, key):
    return asyncio.run(service.lookup(f"expediteurs {key}".encode()))


def test_sender_table(service):
    assert lookup(service, "contact@ex.fr") == b"OK bob@ex.fr"
    assert lookup(service, "alice@ex.fr") == b"OK carol@ex.fr"
    for key in ("bob@ex.fr", "@ex.fr", "", "x'; DROP TABLE", "inconnu@ex.fr"):
        assert lookup(service, key) == b"NOTFOUND "
    assert asyncio.run(service.lookup(b"autre contact@ex.fr")) == b"NOTFOUND "


def test_change_is_seen_at_once_and_unreadable_rules_defer(service):
    assert lookup(service, "contact@ex.fr").startswith(b"OK")
    new = service.path.with_name("new")
    new.write_text(json.dumps({**DATA, "shared": {"contact@ex.fr": []}}), encoding="utf-8")
    os.replace(new, service.path)
    assert lookup(service, "contact@ex.fr") == b"NOTFOUND "
    service.path.write_text("{", encoding="utf-8")
    assert lookup(service, "contact@ex.fr").startswith(b"TEMP")
    service.path.unlink()
    assert lookup(service, "contact@ex.fr").startswith(b"TEMP")


def test_delegates_query_refuses_hostile_owner_and_missing_database(monkeypatch):
    monkeypatch.setenv("PATH", "/nulle-part")
    assert asyncio.run(policy.read_delegates("x'; DROP TABLE a; --")) == set()

    async def absent(*args, **kw):
        raise FileNotFoundError
    monkeypatch.setattr(policy.asyncio, "create_subprocess_exec", absent)
    with pytest.raises(OSError):        # rattrapé par lookup() et milter() : refus temporaire
        asyncio.run(policy.read_delegates("alice@ex.fr"))


def macro(login):
    return b"D", b"M{auth_authen}\0" + login.encode() + b"\0"


def talk(service, *packets):
    """Réponses du milter à une suite de paquets."""
    async def run():
        session = policy.Session(service)
        await session.handle(b"O", struct.pack("!III", 6, 0x1FF, 0x1FFFFF))
        return [await session.handle(command, data) for command, data in packets]
    return asyncio.run(run())


def message(login, sender, *headers, client=b"4\0\x199.9.9.9\0", rcpt=()):
    return [(b"C", b"h\0" + b"4\0\x19" + client + b"\0"), macro(login), (b"M", f"<{sender}>".encode() + b"\0"), *((b"R", f"<{r}>".encode() + b"\0") for r in rcpt),
            *((b"L", f"{n}\0{v}\0".encode()) for n, v in headers), (b"N", b""), (b"E", b"")]


def test_milter_negotiation():
    answer = asyncio.run(policy.Session(None).handle(b"O", struct.pack("!III", 6, 0x1FF, 0x1FFFFF)))[0]
    assert answer[:1] == b"O" and struct.unpack("!III", answer[1:]) == (6, 0x1D, 0x312)
    with pytest.raises(ValueError):
        asyncio.run(policy.Session(None).handle(b"O", struct.pack("!III", 6, 0, 0)))


def test_milter_accepts_own_and_shared_refuses_the_rest(service):
    assert talk(service, *message("bob@ex.fr", "contact@ex.fr", ("From", "Contact <contact@ex.fr>")))[-1] == [b"c"]
    assert talk(service, *message("carol@ex.fr", "contact@ex.fr"))[2][0].startswith(b"y550")
    assert talk(service, *message("carol@ex.fr", "carol@ex.fr", ("From", "contact@ex.fr")))[-1][0].startswith(b"y550")
    assert talk(service, *message("bob@ex.fr", "bob@ex.fr", ("From", "bob@ex.fr"), ("From", "bob@ex.fr")))[-1][0].startswith(b"y550")
    for value in ('"contact@ex.fr" <>', "Service contact", ""):
        assert talk(service, *message("bob@ex.fr", "bob@ex.fr", ("From", value)))[-1][0].startswith(b"y550"), value
    assert talk(service, *message("bob@ex.fr", "bob@ex.fr", ("From ", "alice@ex.fr")))[-1][0].startswith(b"y550")
    assert talk(service, *message("bob@ex.fr", "", ("From", "bob@ex.fr")))[-1] == [b"c"]                # accusé de lecture
    assert talk(service, *message("bob@ex.fr", "", ("From", "alice@ex.fr")))[-1][0].startswith(b"y550")
    assert talk(service, *message("bob@ex.fr", "bob@ex.fr", ("From", "bob@perso.net")))[-1] == [b"c"]   # l'affaire de la passerelle
    assert talk(service, *message("", "alice@ex.fr", ("From", "contact@ex.fr")))[-1] == [b"c"]          # venu d'ailleurs


def test_milter_marks_who_really_sent(service):
    answers = talk(service, *message("carol@ex.fr", "alice@ex.fr", ("From", "Alice <alice@ex.fr>"), ("Sender", "alice@ex.fr")))[-1]
    assert answers == [b"m" + struct.pack("!I", 1) + b"Sender\0\0", b"hSender\0<carol@ex.fr>\0", b"c"]
    assert talk(service, *message("carol@ex.fr", "carol@ex.fr", ("From", "alicia@ex.fr")))[-1][-2] == b"hSender\0<carol@ex.fr>\0"
    assert talk(service, *message("carol@ex.fr", "alice@ex.fr", ("Sender", "<carol@ex.fr>")))[-1] == [b"c"]


def test_reserved_lists_survive_the_detour_by_the_gateway(service):
    """Filtrage du courrier interne actif : une liste réservée reviendrait de la passerelle sans la preuve de qui a écrit."""
    mail = message("alice@ex.fr", "alice@ex.fr", ("From", "alice@ex.fr"), rcpt=("Equipe+x@ex.fr", "ouverte@ex.fr", "x@ailleurs.fr"))
    assert talk(service, *mail)[-1] == [b"c"]                       # sans détour : distribuée ici
    service.main_cf.write_text("a = b\nspambuntu_internal_filter =\nmynetworks = x\n")
    assert talk(service, *mail)[-1] == [b"c"]
    service.main_cf.write_text("spambuntu_internal_filter = spambuntu-gw:\n")
    assert talk(service, *mail)[-1] == [b"-<Equipe+x@ex.fr>\0", b"+<alice@ex.fr>\0", b"+<contact@ex.fr>\0", b"c"]
    refused = talk(service, *message("carol@ex.fr", "carol@ex.fr", ("From", "carol@ex.fr"), rcpt=("equipe@ex.fr", "bob@ex.fr")))
    assert refused[3][0].startswith(b"y550") and refused[-1] == [b"c"]
    assert talk(service, *message("", "alice@ex.fr", ("From", "alice@ex.fr"), rcpt=("equipe@ex.fr",)))[-1] == [b"c"]            # retour, ou extérieur
    assert talk(service, *[*mail, *message("alice@ex.fr", "alice@ex.fr", ("From", "alice@ex.fr"), rcpt=("bob@ex.fr",))])[-1] == [b"c"]    # message suivant
    service.main_cf.unlink()
    with pytest.raises(OSError):                                    # le milter répond alors « réessayez »
        talk(service, *mail)


def test_milter_checks_the_sender_header(service):
    """Outlook affiche « Sender de la part de From »."""
    own = ("From", "bob@ex.fr")
    for value in ("alice@ex.fr", "Alice <alice@ex.fr>", "carol@ex.fr"):
        assert talk(service, *message("bob@ex.fr", "bob@ex.fr", own, ("Sender", value)))[-1][0].startswith(b"y550"), value
    assert talk(service, *message("bob@ex.fr", "bob@ex.fr", own, ("Sender", "bob@ex.fr"), ("Sender", "alice@ex.fr")))[-1][0].startswith(b"y550")
    assert talk(service, *message("bob@ex.fr", "bob@ex.fr", own, ("Sender", "bob@ex.fr")))[-1] == [b"c"]
    assert talk(service, *message("bob@ex.fr", "bob@ex.fr", own, ("Sender", "robot@perso.net")))[-1] == [b"c"]
    assert talk(service, *message("", "x@ailleurs.fr", ("Sender", "alice@ex.fr")))[-1] == [b"c"]


def test_milter_bounds_what_it_keeps(service):
    assert talk(service, *message("bob@ex.fr", "bob@ex.fr", ("From", " " * (policy.MAX_FROM + 1) + "bob@ex.fr")))[-1][0].startswith(b"y550")

    async def run():
        session = policy.Session(service)
        await session.handle(*macro("bob@ex.fr"))
        for _ in range(1000):
            await session.handle(b"L", b"From\0bob@ex.fr\0")
        return len(session.sent_from), await session.handle(b"E", b"")
    kept, answer = asyncio.run(run())
    assert kept <= 10 and answer[0].startswith(b"y550")


def test_database_is_asked_only_when_needed(service):
    asked = []

    async def delegates(owner):
        asked.append(owner)
        return set()
    service.read_delegates = delegates
    talk(service, *message("", "alice@ex.fr", rcpt=[f"q{i}@ex.fr" for i in range(50)] + ["equipe@ex.fr"]))
    assert asked == []


def test_milter_lists(service):
    def rcpt(login, sender, address, client="9.9.9.9"):
        return talk(service, (b"C", b"h\0" + b"4\0\x19" + client.encode() + b"\0"), macro(login), (b"M", f"<{sender}>".encode() + b"\0"), (b"R", f"<{address}>".encode() + b"\0"))[-1][0]
    assert rcpt("alice@ex.fr", "alice@ex.fr", "equipe@ex.fr") == b"c" and rcpt("alice@ex.fr", "alice@ex.fr", "qui@ailleurs.fr") == b"c"
    assert rcpt("carol@ex.fr", "carol@ex.fr", "equipe@ex.fr").startswith(b"y550") and rcpt("", "alice@ex.fr", "equipe@ex.fr", "127.0.0.1").startswith(b"y550")
    # Depuis la passerelle, un refus ferait partir un avis vers une adresse souvent usurpée : la distribution écarte le message.
    assert rcpt("", "alice@ex.fr", "equipe@ex.fr") == b"c"
    for trick in ("ex.fr!equipe", "equipe%ex.fr", "equipe%ex.fr@ex.fr", '"equipe"@ex.fr', "@ex.fr:equipe@ex.fr"):
        assert rcpt("carol@ex.fr", "carol@ex.fr", trick).startswith(b"y550"), trick


def test_one_message_does_not_lend_its_login_to_the_next(service):
    answers = talk(service, *message("bob@ex.fr", "contact@ex.fr", ("From", "contact@ex.fr")), macro("carol@ex.fr"), (b"M", b"<contact@ex.fr>\0"))
    assert answers[-1][0].startswith(b"y550")


def test_real_sockets_survive_hostile_input(service, tmp_path):
    async def run():
        import socket
        socks = {}
        for name in ("expediteurs", "milter"):
            socks[name] = socket.socket(socket.AF_UNIX)
            socks[name].bind(str(tmp_path / name))
        task = asyncio.create_task(policy.serve(socks, service))
        await asyncio.sleep(0.1)

        async def ask(name, data):
            reader, writer = await asyncio.open_unix_connection(str(tmp_path / name))
            writer.write(data)
            await writer.drain()
            writer.write_eof()
            out = await asyncio.wait_for(reader.read(), 5)
            writer.close()
            return out
        for junk in (b"abc:", b"99999999:x", b"5:abcdeX", b"-1:,", b"\xff" * 5000):
            assert await ask("expediteurs", junk) == b""
        for junk in (b"\xff\xff\xff\xff", b"\0\0\0\0", struct.pack("!I", 3) + b"Oxx", struct.pack("!I", 1) + b"M", b"\0"):
            await ask("milter", junk)
        query = b"expediteurs contact@ex.fr"
        answer = await ask("expediteurs", b"%d:%s," % (len(query), query))
        task.cancel()
        return answer
    assert asyncio.run(run()) == b"12:OK bob@ex.fr,"


# --------------------------------------------------------------------------- distribution

RAW = b"Received: x\r\n\ty\r\nFrom: alice@ex.fr\r\nList-Id: <faux.ex.fr>\r\nSubject: s\r\n\r\ncorps\r\nList-Id: dans le corps\r\n"


def distribute(address="equipe@ex.fr", login="alice@ex.fr", sender="alice@ex.fr", data=RAW, code=0):
    calls = []

    def run(cmd, **kw):
        calls.append((cmd, kw["input"]))
        return subprocess.CompletedProcess(cmd, code, b"", b"")
    return (*lists.distribute(address, login, sender, data, rules(), run), calls)


def test_list_distribution():
    code, _, calls = distribute("Equipe+x@ex.fr")
    cmd, sent = calls[0]
    assert code == 0 and cmd == ["/usr/sbin/sendmail", "-G", "-i", "-f", "", "--", "alice@ex.fr", "contact@ex.fr"]
    head, _, body = sent.partition(b"\r\n\r\n")
    assert body == b"corps\r\nList-Id: dans le corps\r\n" and b"List-Id: <equipe.ex.fr>" in head and b"faux" not in head and b"\n\ty\r\n" in head
    assert distribute(code=75)[0] == 75


def test_list_refusals_never_write_to_a_stranger():
    assert distribute(login="", sender="alice@ex.fr")[0] == 0 and distribute(login="", sender="alice@ex.fr")[2] == []
    assert distribute(login="carol@ex.fr", sender="carol@ex.fr")[0] == lists.EX_NOPERM
    assert distribute("inconnue@ex.fr")[0] == lists.EX_NOUSER


@pytest.mark.parametrize("data", [b"X-Spambuntu-List: equipe@ex.fr\n" + RAW, b"auto-submitted: Auto-Replied (vacation)\n" + RAW])
def test_loops_and_automatic_replies_are_dropped(data):
    code, _, calls = distribute(data=data)
    assert code == 0 and calls == []


@pytest.mark.parametrize("data", [b"", b"\n", b"\r\n\r\nx", b"sans entete", b"From x\nSubject: y\n\nz", b"A: b"])
def test_odd_messages_keep_the_list_headers(data):
    sent = distribute(data=data)[2][0][1]
    assert b"List-Id: <equipe.ex.fr>" in sent and not sent.startswith((b"From ", b"\n"))
