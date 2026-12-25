"""Contexte de l'expéditeur : habitudes, signaux, apprentissage seulement après livraison ; service local d'analyse."""
import base64
import json
import sqlite3
import threading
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
    assert "NEW_IBAN" in codes(base, changed)                    # livré une fois : encore sept jours de vigilance
    base.clock.t += 8 * DAY
    assert "NEW_IBAN" not in codes(base, changed)
    announced = message("Zoé <zoe@nouveau.test>", f"Voici notre nouveau RIB : {IBAN_B}", mid="f3")
    assert "NEW_IBAN" in codes(base, announced)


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


def test_sender_database_is_created_with_a_private_file(tmp_path):
    senders.SenderBase(tmp_path / "x").close()
    assert oct((tmp_path / "x" / "senders.db").stat().st_mode & 0o777) == "0o600"
    sqlite3.connect(tmp_path / "x" / "senders.db").execute("SELECT * FROM senders").fetchall()
