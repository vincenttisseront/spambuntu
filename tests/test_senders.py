"""Contexte de l'expéditeur : habitudes, signaux, apprentissage seulement après livraison ; service local d'analyse."""
import base64
import json
import sqlite3
import threading
import time
import urllib.request

import pytest

import spambuntu_ai as ai
import spambuntu_ai_text as text
import spambuntu_aid as aid
import spambuntu_senders as senders

DAY = 86400
IBAN_A, IBAN_B = "FR7630006000011234567890189", "DE89370400440532013000"


class Clock:
    def __init__(self, t=1_800_000_000):
        self.t = t

    def __call__(self):
        return self.t


def message(sender="Alice Martin <alice@partenaire.test>", body="Bonjour,\nTout va bien.\nAlice", subject="Point", mid="m1", **headers):
    extra = "".join(f"{k.replace('_', '-')}: {v}\n" for k, v in headers.items())
    raw = f"From: {sender}\nTo: marie@exemple.fr\nSubject: {subject}\nMessage-ID: <{mid}>\n{extra}Content-Type: text/plain; charset=utf-8\n\n{body}\n".encode()
    return text.extract(raw, 6000)


def meta(rcpts=("marie@exemple.fr",), **kw):
    return {"rcpts": list(rcpts), "auth": True, "country": "FR", "hour": 10, **kw}


@pytest.fixture
def base(tmp_path):
    clock = Clock()
    b = senders.SenderBase(tmp_path, clock)
    b.clock = clock
    clock.t += 30 * DAY                      # apprentissage terminé
    return b


def codes(base, parts, m=None):
    return [s["code"] for s in base.observe(m or meta(), parts)["signals"]]


def habit(base, n=6, **kw):
    for i in range(n):
        base.commit(meta(), message(mid=f"h{i}", X_Mailer="Thunderbird 128.1", **kw))


def test_first_contact_then_known(base):
    assert codes(base, message()) == ["FIRST_CONTACT"]
    base.commit(meta(), message())
    assert codes(base, message()) == []
    assert codes(base, message(), meta(["paul@exemple.fr"])) == ["FIRST_CONTACT"]       # connu de Marie, pas de Paul
    assert codes(base, message(), meta(["paul@exemple.fr", "marie@exemple.fr"])) == []


def test_nothing_is_flagged_while_learning(tmp_path):
    seen = senders.SenderBase(tmp_path, Clock()).observe(meta(), message())
    assert seen["signals"] == [] and not seen["warm"] and "apprend" in seen["facts"][0]


def test_outgoing_mail_makes_the_recipient_known(base):
    base.commit(meta(["denis@client.test"], internal=True, from_addr="marie@exemple.fr"), message("Marie <marie@exemple.fr>", mid="devis"))
    reply = message("Denis <denis@client.test>", subject="Re: Devis", mid="r1", In_Reply_To="<devis>")
    assert codes(base, reply) == []


def test_known_name_with_a_new_address(base):
    habit(base, 3)
    assert "NAME_NEW_ADDRESS" in codes(base, message("Alice MARTIN <alice.martin@webmail.test>"))
    assert "NAME_NEW_ADDRESS" not in codes(base, message("Alice Martin <a.martin@partenaire.test>"))      # même organisation
    assert "NAME_NEW_ADDRESS" not in codes(base, message("Support <x@webmail.test>"))


def test_broken_habits(base):
    habit(base)
    assert codes(base, message(X_Mailer="Thunderbird 140.2"), meta()) == []                               # une mise à jour n'est pas une rupture
    assert codes(base, message(X_Mailer="PHPMailer"), meta(country="NG")) == ["HABIT_BREAK"]
    assert codes(base, message(X_Mailer="Thunderbird 128"), meta(auth=False)) == ["AUTH_BREAK"]
    assert "REPLYTO_CHANGED" in codes(base, message(X_Mailer="Thunderbird 128", Reply_To="alice@ailleurs.test"))


def test_threads(base):
    habit(base, 1)
    base.commit(meta(), message(mid="contrat"))
    hijack = message("Bob <bob@inconnu.test>", subject="Re: Contrat", mid="x", In_Reply_To="<contrat>")
    assert "THREAD_HIJACK" in codes(base, hijack)
    assert "THREAD_HIJACK" not in codes(base, message("Luc <luc@partenaire.test>", subject="Re: Contrat", mid="y", References="<contrat>"))     # collègue
    assert codes(base, message("Bob <bob@inconnu.test>", subject="RE : Contrat", mid="z")) == ["FIRST_CONTACT", "FAKE_REPLY"]


def test_new_bank_account(base):
    first = message(body=f"Facture à régler sur {IBAN_A}", mid="f1")
    assert "NEW_IBAN" not in codes(base, first)
    base.commit(meta(), first)
    base.clock.t += DAY
    changed = message(body=f"Merci de payer sur {IBAN_B}", mid="f2")
    assert "NEW_IBAN" in codes(base, changed)
    base.commit(meta(), changed)
    assert "NEW_IBAN" in codes(base, changed)                    # livré une fois : encore trente jours de vigilance
    base.clock.t += 31 * DAY
    assert "NEW_IBAN" not in codes(base, changed)
    announced = message("Zoé <zoe@nouveau.test>", f"Voici notre nouveau RIB : {IBAN_B}", mid="f3")
    assert "NEW_IBAN" in codes(base, announced)


IBAN_C = "GB82WEST12345698765432"


def iban(base, sender, value, mid="x", learn=False, auth=True, days=30, **kw):
    """Codes propres aux IBAN ; `learn` : le message est ensuite livré, comme le ferait le service."""
    parts, m = message(sender, f"RIB : {value}", mid=mid, **kw), meta(auth=auth)
    seen = base.observe(m, parts, 14, days)
    base.note_alerts(seen["alerts"], "4QID")
    found = [s["code"] for s in seen["signals"]]
    if learn:
        base.commit(m, parts, found)
    return [c for c in found if "IBAN" in c]


ALICE = "Alice Martin <alice@partenaire.test>"


def test_iban_memory_cannot_be_poisoned_by_an_unproven_sender(base):
    iban(base, ALICE, IBAN_B, learn=True, auth=False)                       # faux message livré malgré tout
    assert base.stats()["ibans"] == 0
    iban(base, ALICE, IBAN_A, learn=True)
    base.commit(meta(), message(ALICE, f"RIB {IBAN_C}"), [], clean=False)     # livré, mais marqué comme indésirable
    assert base.stats()["ibans"] == 1
    base.clock.t += DAY
    assert iban(base, ALICE, IBAN_B) == ["NEW_IBAN"]


def test_many_known_ibans_do_not_hide_a_new_one(base):
    iban(base, ALICE, IBAN_A, learn=True)
    base.clock.t += DAY
    assert iban(base, ALICE, " ".join([IBAN_A] * 80) + f" {IBAN_B}") == ["NEW_IBAN"]


def test_a_new_iban_is_trusted_only_after_a_delay_or_a_check(base):
    iban(base, ALICE, IBAN_A, learn=True)
    base.clock.t += DAY
    assert iban(base, ALICE, IBAN_B, learn=True) == ["NEW_IBAN"]
    base.clock.t += 31 * DAY
    assert iban(base, ALICE, IBAN_B, days=0) == ["NEW_IBAN"]                  # réglage « jamais sans confirmation »
    assert iban(base, ALICE, IBAN_B) == []
    ref = base.alerts()[0]["ref"]
    with pytest.raises(ValueError, match="pas celui du message"):
        base.decide(ref, "partner", IBAN_C)
    with pytest.raises(ValueError, match="clé de contrôle"):
        base.decide(ref, "partner", "FR00 1234")
    base.decide(ref, "partner", "DE89 3704 0044 0532 0130 00")
    assert iban(base, ALICE, IBAN_B, days=0) == [] and iban(base, ALICE, IBAN_A) == []
    assert base.alerts()[0]["state"] == "partner"
    base.decide(ref, "reset")
    assert iban(base, ALICE, IBAN_B, days=0) == ["NEW_IBAN"]


def test_a_refused_iban_is_flagged_whoever_sends_it(base):
    iban(base, ALICE, IBAN_A, learn=True)
    base.clock.t += DAY
    iban(base, ALICE, IBAN_B, learn=True)
    base.decide(base.alerts()[0]["ref"], "refused")
    base.clock.t += 100 * DAY
    assert iban(base, ALICE, IBAN_B) == ["NEW_IBAN"]                          # le temps ne l'efface pas
    assert iban(base, "Zoé <zoe@ailleurs.test>", IBAN_B) == ["NEW_IBAN"]
    with pytest.raises(ValueError):
        base.decide("inconnu", "refused")


def test_our_own_iban_is_never_flagged(base):
    iban(base, ALICE, IBAN_A, learn=True)
    base.clock.t += DAY
    assert iban(base, ALICE, IBAN_B) == ["NEW_IBAN"]
    base.decide(base.alerts()[0]["ref"], "own", IBAN_B)
    assert iban(base, ALICE, IBAN_B) == [] and iban(base, "Bob <bob@tiers.test>", IBAN_B) == []


@pytest.mark.parametrize("fake", ["alice@partenalre.test", "alice@partenaire.example", "alice@partenaires.test", "alice@partenaire-compta.test", "alice@pаrtenaire.test",
                                  "alice@paretnaire.test"])
def test_iban_from_an_address_that_imitates_a_partner(base, fake):
    iban(base, ALICE, IBAN_A, learn=True)
    base.clock.t += DAY
    assert iban(base, f"A. M. <{fake}>", IBAN_B, learn=True) == ["IBAN_LOOKALIKE"]
    assert iban(base, f"A. M. <{fake}>", IBAN_A) == []                        # l'IBAN connu du partenaire
    base.clock.t += 60 * DAY
    assert iban(base, f"A. M. <{fake}>", IBAN_B) == ["IBAN_LOOKALIKE"]        # jamais appris de lui-même
    assert iban(base, ALICE, IBAN_A) == []                                    # le vrai partenaire n'est pas l'imitateur


def test_iban_from_a_namesake(base):
    for i in range(3):
        iban(base, "Alice Martin <alice.martin@gmail.com>", IBAN_A, f"g{i}", learn=True)
    base.clock.t += DAY
    assert iban(base, "Alice Martin <alicemartin.pro@gmail.com>", IBAN_B) == ["IBAN_LOOKALIKE"]
    assert iban(base, "Bruno Petit <bruno@gmail.com>", IBAN_B) == []


def test_unrelated_domains_are_not_imitations(base):
    iban(base, ALICE, IBAN_A, learn=True)
    base.commit(meta(["x@orange-sa.test"], internal=True, from_addr="marie@exemple.fr"), message("Marie <marie@exemple.fr>", mid="o"))
    base.clock.t += DAY
    for other in ("a@partition.test", "a@garage-dupont.test", "a@mail.partenaire.test"):
        assert iban(base, f"X <{other}>", IBAN_A) == []
    assert iban(base, "X <a@garage-dupont.test>", IBAN_B) == []
    assert iban(base, "X <a@factures.partenaire.test>", IBAN_B) == ["NEW_IBAN"]  # sous-domaine : même partenaire


def test_invoicing_platforms_are_not_flagged_forever(base):
    valid = ["FR7630006000011234567890189", "DE89370400440532013000", "GB82WEST12345698765432", "ES9121000418450200051332", "IT60X0542811101000000123456",
             "NL91ABNA0417164300", "BE68539007547034"]
    for i, value in enumerate(valid[:6]):
        iban(base, "Factures <f@plateforme.test>", value, f"p{i}", learn=True)
        base.clock.t += 31 * DAY
    assert iban(base, "Factures <f@plateforme.test>", valid[6]) == []


def test_hijacked_thread_from_a_lookalike_domain(base):
    base.commit(meta(["alice@partenaire.test"], internal=True, from_addr="marie@exemple.fr"), message("Marie Dupont <marie@exemple.fr>", mid="devis"))
    base.clock.t += DAY
    fake = message("Alice Martin <alice@partenalre.test>", subject="Re: Devis", mid="faux", In_Reply_To="<devis>")
    found = codes(base, fake)
    assert "THREAD_LOOKALIKE" in found and "THREAD_HIJACK" in found
    base.commit(meta(), fake, found)                                          # livré quand même : l'imitateur ne devient pas participant
    assert "THREAD_LOOKALIKE" in codes(base, message("Alice Martin <alice@partenalre.test>", mid="faux2", References="<devis> <faux>"))
    # Marie répond à l'imitateur, qui écrit de nouveau : toujours reconnu.
    base.commit(meta(["alice@partenalre.test"], internal=True, from_addr="marie@exemple.fr"), message("Marie Dupont <marie@exemple.fr>", mid="rep", References="<devis> <faux>"))
    assert "THREAD_LOOKALIKE" in codes(base, message("Alice Martin <alice@partenalre.test>", mid="faux3", References="<devis> <faux> <rep>"))
    assert codes(base, message(ALICE, mid="vrai", In_Reply_To="<devis>")) == []


def test_hijacked_thread_under_the_name_of_a_participant(base):
    habit(base, 1)
    base.commit(meta(), message(mid="contrat"))
    assert {"THREAD_NAME", "THREAD_HIJACK"} <= set(codes(base, message("Alice MARTIN <direction@boite.test>", mid="n", In_Reply_To="<contrat>")))
    assert "THREAD_NAME" not in codes(base, message("Bruno Petit <direction@boite.test>", mid="n", In_Reply_To="<contrat>"))
    assert "THREAD_NAME" not in codes(base, message("Alice Martin <a.martin@partenaire.test>", mid="n", In_Reply_To="<contrat>"))


def test_two_sister_domains_in_one_thread_are_real_participants(base):
    base.commit(meta(["alice@partenaire.test", "bob@partenaires.test"], internal=True, from_addr="marie@exemple.fr"),
                message("Marie Dupont <marie@exemple.fr>", mid="projet"))
    assert not {"THREAD_LOOKALIKE", "THREAD_HIJACK"} & set(codes(base, message("Bob <bob@partenaires.test>", mid="b", In_Reply_To="<projet>")))


FAKE = "Alice Martin <alice@partenalre.test>"


def exchange(base):
    base.commit(meta(["alice@partenaire.test"], internal=True, from_addr="marie@exemple.fr"), message("Marie Dupont <marie@exemple.fr>", mid="devis"))
    base.clock.t += DAY


def deliver(base, parts, m=None):
    base.commit(m or meta(), parts, codes(base, parts, m))
    base.clock.t += 60


@pytest.mark.parametrize("sender", [FAKE, "Alice Martin <a@pirate.test>"])
def test_nobody_enters_a_thread_by_himself(base, sender):
    exchange(base)
    asked = "THREAD_LOOKALIKE" if sender == FAKE else "THREAD_HIJACK"
    # Identifiant d'un vrai message réutilisé pour un message anodin.
    deliver(base, message(sender, mid="devis", subject="Bonjour"))
    assert asked in codes(base, message(sender, mid="f1", In_Reply_To="<devis>"))
    # Message anodin qui met le vrai partenaire en copie, puis cité à côté du vrai échange.
    deliver(base, message(sender, mid="m0", subject="Bonjour", Cc="alice@partenaire.test"))
    deliver(base, message(sender, mid="m1", subject="Re: Bonjour", In_Reply_To="<m0>"))
    assert asked in codes(base, message(sender, mid="f2", In_Reply_To="<devis>", References="<m0> <m1> <devis>"))
    # Un complice, ou le partenaire usurpé sans preuve, le met en copie.
    domain = sender.split("@")[1].rstrip(">")
    deliver(base, message("Bob <b@tiers.test>", mid="m2", Cc=f"x@{domain}, alice@partenaire.test"))
    deliver(base, message(mid="m3", In_Reply_To="<devis>", Cc=f"x@{domain}"), meta(auth=False))
    deliver(base, message(mid="devis", Cc=f"x@{domain}"), meta(auth=False))
    assert asked in codes(base, message(sender, mid="f3", In_Reply_To="<devis>", References="<m2> <m3> <devis>"))


def test_someone_added_by_a_participant_is_a_participant(base):
    exchange(base)
    deliver(base, message(mid="r1", In_Reply_To="<devis>", Cc="carl@transport.test"))
    assert "THREAD_HIJACK" not in codes(base, message("Carl <carl@transport.test>", mid="r2", In_Reply_To="<r1>", References="<devis> <r1>"))
    base.commit(meta(["zoe@assureur.test"], internal=True, from_addr="marie@exemple.fr"), message("Marie Dupont <marie@exemple.fr>", mid="r3", References="<devis> <r1>"))
    assert "THREAD_HIJACK" not in codes(base, message("Zoé <zoe@assureur.test>", mid="r4", In_Reply_To="<r3>", References="<devis> <r1> <r3>"))
    assert "THREAD_HIJACK" in codes(base, message("Ugo <u@inconnu.test>", mid="r5", In_Reply_To="<r3>", References="<devis> <r1> <r3>"))


def test_an_old_partner_does_not_become_the_imitator_after_an_update(base):
    habit(base, 8)
    base.db.execute("DELETE FROM correspondents")                              # table absente de la version précédente
    base.db.execute("DELETE FROM looks")
    base.clock.t += DAY
    deliver(base, message(FAKE, mid="x1"))
    base.clock.t += DAY
    assert iban(base, ALICE, IBAN_A, learn=True) == []
    assert iban(base, FAKE, IBAN_B) == ["IBAN_LOOKALIKE"]


@pytest.mark.parametrize("pirate, partner", [("p@yahoo.be", "marie.durand@yahoo.be"), ("p@hotmail.co.uk", "m@hotmail.co.uk"), ("p@pirate.onmicrosoft.com", "m@garage.onmicrosoft.com")])
def test_shared_domains_are_not_one_partner(base, pirate, partner):
    iban(base, f"X Y <{pirate}>", IBAN_A, learn=True)
    base.clock.t += DAY
    assert iban(base, f"Marie Durand <{partner}>", IBAN_B, learn=True) == []
    base.clock.t += DAY
    assert iban(base, f"Marie Durand <{partner}>", IBAN_A) == ["NEW_IBAN"]      # celui du pirate ne vaut pas pour elle


def test_a_forgotten_alert_does_not_confirm_an_iban(base):
    base.commit(meta(), message(body=f"Notre nouveau RIB : {IBAN_B}"), ["NEW_IBAN"])
    base.db.execute("DELETE FROM alerts")
    assert codes(base, message(body=f"Notre nouveau RIB : {IBAN_B}")) == ["NEW_IBAN"]


def test_a_refused_iban_keeps_no_address(base):
    iban(base, ALICE, IBAN_A, learn=True)
    base.clock.t += DAY
    iban(base, ALICE, IBAN_B, learn=True)
    base.decide(base.alerts()[0]["ref"], "refused")
    base.clock.t += 200 * DAY
    base.purge(365)
    assert base.alerts()[0]["sender"] == "" and base.alerts()[0]["state"] == "refused"
    assert iban(base, ALICE, IBAN_B) == ["NEW_IBAN"]


def test_every_flagged_iban_awaits_a_decision(base):
    iban(base, ALICE, IBAN_A, learn=True)
    base.clock.t += DAY
    decoys = [f"DE{98 - int(str(n) + '131400') % 97:02d}{n}" for n in range(370400440532013001, 370400440532013021)]
    message_ = message(body="Nos comptes :\n" + "\n".join([*decoys, IBAN_B]))
    base.note_alerts(base.observe(meta(), message_)["alerts"])
    assert len(base.alerts()) == 21


def test_a_flood_of_alerts_does_not_hide_the_others(base, monkeypatch):
    monkeypatch.setattr(senders, "MAX_ALERTS", 50)
    one = {"code": "NEW_IBAN", "country": "FR"}
    base.note_alerts([{**one, "ref": "vraie", "d": b"p", "i": b"0", "sender": "alice@partenaire.test"}])
    base.clock.t += 60
    base.note_alerts([{**one, "ref": f"r{i}", "d": b"pirate", "i": bytes([i]), "sender": "x@pirate.test"} for i in range(200)])
    assert len(base.alerts(1000)) == 50 and "vraie" in [a["ref"] for a in base.alerts(2)]


def test_the_wording_is_searched_in_linear_time():
    start = time.monotonic()
    senders.BANK_CHANGE_RE.search("modifi" * 3333)
    assert time.monotonic() - start < 0.2


def test_a_base_of_the_previous_version_is_read(tmp_path):
    db = sqlite3.connect(tmp_path / "senders.db")
    db.execute("CREATE TABLE ibans(d BLOB, i BLOB, first INTEGER, last INTEGER, n INTEGER, PRIMARY KEY(d, i)) WITHOUT ROWID")
    db.execute("INSERT INTO ibans VALUES(x'01', x'02', 1, 1, 1)")
    db.commit()
    db.close()
    base = senders.SenderBase(tmp_path, Clock())
    assert base.stats()["ibans"] == 1 and base._one("SELECT ok FROM ibans")[0] == 0


def test_clearing_from_another_program_is_followed(tmp_path):
    clock = Clock()
    service, console = senders.SenderBase(tmp_path, clock), senders.SenderBase(tmp_path, clock)
    console.clear()
    service.commit(meta(), message())
    assert service.salt == console.salt


def test_the_database_holds_no_address(base, tmp_path):
    habit(base, 2)
    base.commit(meta(), message(body=f"RIB {IBAN_A}"))
    base.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    data = (tmp_path / "senders.db").read_bytes().lower()
    for secret in (b"alice", b"martin", b"partenaire", b"marie", b"exemple.fr", b"fr763000"):
        assert secret not in data
    assert oct((tmp_path / "salt").stat().st_mode & 0o777) == "0o600"


def test_retention_and_clear(base):
    habit(base, 2)
    base.clock.t += 400 * DAY
    assert base.purge(365) > 0 and base.stats()["senders"] == 0
    habit(base, 2)
    salt = base.salt
    base.clear()
    assert base.stats()["senders"] == base.stats()["relations"] == 0 and base.salt != salt


# ------------------------------------------------------------------ service local

@pytest.fixture
def service(tmp_path, monkeypatch):
    conf = tmp_path / "ai.json"
    conf.write_text(json.dumps({"mode": "off", "sender_mode": "active", "sender_warmup_days": 0}))
    monkeypatch.setattr(ai, "IDENTITY_PATH", tmp_path / "identity.json")
    (tmp_path / "identity.json").write_text(json.dumps({"domains": ["exemple.fr"], "vip": []}))
    engine = aid.Engine(tmp_path / "state", tmp_path / "log", conf)
    engine.conf_file = conf
    yield engine
    engine.base.close()


RAW = "From: Alice Martin <alice@partenaire.test>\nTo: Marie Dupont <marie@exemple.fr>\nSubject: Pour Marie Dupont\nMessage-ID: <m@partenaire.test>\nContent-Type: text/plain; charset=utf-8\n\nBonjour Marie, à demain pour la réunion.\n".encode()


def header(**kw):
    data = {"uid": "u1", "qid": "ABC123", "env_from": "alice@partenaire.test", "rcpts": ["marie@exemple.fr"], "symbols": {"R_SPF_ALLOW": -0.2}, "authenticated": True, "country": "FR", **kw}
    return {"X-Spambuntu-Meta": base64.b64encode(json.dumps(data).encode()).decode()}


def test_only_delivered_mail_teaches(service):
    m = aid.read_meta(header())
    assert [s["code"] for s in service.sender(RAW, m)["signals"]] == ["FIRST_CONTACT"]
    assert not service.learn("u1", "quarantine") and service.base.stats()["senders"] == 0
    service.sender(RAW, m)
    assert service.learn("u1", "no action") and service.sender(RAW, m)["signals"] == []
    assert not service.learn("inconnu", "no action")


def test_a_rescan_leaves_no_trace(service):
    service.sender(RAW, aid.read_meta(header(rescan=True)))
    assert not service.learn("u1", "no action") and not (service.dir / aid.PRINTS).exists()


def test_prints_are_private_and_anonymous(service):
    service.sender(RAW, aid.read_meta(header()))
    path = service.dir / aid.PRINTS
    line = path.read_text()
    assert oct(path.stat().st_mode & 0o777) == "0o600" and "Marie" not in line and "réunion" not in line and json.loads(line)["qid"] == "ABC123"


def test_analysis_is_reported_without_evidence_in_the_event_log(service, monkeypatch):
    service.conf_file.write_text(json.dumps({"mode": "shadow", "endpoint": "https://x.test", "model_fast": "m", "triggers": {}, "sender_mode": "off"}))
    answer = {
        "category": "phishing",
        "confidence": 0.9,
        "intent": "link_click",
        "impersonation": False,
        "urgency_pressure": False,
        "evidence": ["à demain pour la réunion"],
        "summary": "Suspect.",
    }
    monkeypatch.setattr(ai.analyze, "__kwdefaults__", {**ai.analyze.__kwdefaults__})
    defaults = list(ai.analyze.__defaults__)
    defaults[4] = lambda *a: json.dumps(answer)                 # chat
    monkeypatch.setattr(ai.analyze, "__defaults__", tuple(defaults))
    res = service.analyze(RAW, aid.read_meta(header(uid="")), 5.0)
    assert res["used"] and res["points"] == 0
    event = json.loads((service.log_dir / "ai" / "events.jsonl").read_text())
    assert event["kind"] == "verdict" and event["threat"] == "phishing" and "réunion" not in json.dumps(event, ensure_ascii=False)
    assert json.loads((service.dir / aid.PRINTS).read_text())["evidence"] == ["à demain pour la réunion"]


def test_http_interface_survives_anything(service):
    server = aid.http.server.ThreadingHTTPServer(("127.0.0.1", 0), type("H", (aid.Handler,), {"engine": service}))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}"

    def post(path, body, headers):
        with urllib.request.urlopen(urllib.request.Request(url + path, data=body, headers=headers), timeout=10) as r:
            return json.loads(r.read())
    assert post("/sender", RAW, header())["mode"] == "active"
    assert post("/analyze", RAW, {**header(), "X-Score": "5"})["used"] is False
    assert post("/analyze", RAW, {"X-Score": "nan?", "X-Symbols": "A;B,R_SPF_FAIL"})["ok"]                # ancien format, contexte absent
    assert post("/sender", b"\x00\xff", {"X-Spambuntu-Meta": "pas du base64"})["ok"]
    assert post("/sender", b"x", {"X-Spambuntu-Meta": base64.b64encode(b'{"rcpts": 5, "symbols": [1], "uid": {}}').decode()})["ok"]
    service.conf_file.write_text("{abîmé")
    assert post("/sender", RAW, header())["ok"]                        # configuration illisible : réponse vide, jamais d'erreur
    server.shutdown()


def test_a_burst_of_big_messages_is_bounded(service, monkeypatch):
    """Tous les tours pris : le gros message reçoit vite une réponse vide, un message ordinaire est analysé."""
    monkeypatch.setattr(aid, "BIG_WAIT", 0.05)
    handler = type("H", (aid.Handler,), {"engine": service, "big": threading.BoundedSemaphore(1)})
    server = aid.http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def post(body):
        request = urllib.request.Request(f"http://127.0.0.1:{server.server_address[1]}/sender", data=body, headers=header())
        with urllib.request.urlopen(request, timeout=10) as r:
            return json.loads(r.read())
    handler.big.acquire()
    assert post(RAW)["mode"] == "active"
    try:
        assert post(RAW + b"x" * aid.BIG_BODY)["signals"] == []
    except OSError:                                      # connexion fermée avant la fin de l'envoi : Rspamd laisse passer le message
        pass
    handler.big.release()
    assert post(RAW + b"x" * aid.BIG_BODY)["mode"] == "active"
    server.shutdown()


def test_sender_database_is_created_with_a_private_file(tmp_path):
    senders.SenderBase(tmp_path / "x").close()
    assert oct((tmp_path / "x" / "senders.db").stat().st_mode & 0o777) == "0o600"
    sqlite3.connect(tmp_path / "x" / "senders.db").execute("SELECT * FROM senders").fetchall()
