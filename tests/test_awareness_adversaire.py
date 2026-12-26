"""Relecture en adversaire des exercices d'hameçonnage : sortir de l'organisation, désigner quelqu'un, renvoyer, étouffer un vrai signalement."""
import email
import email.policy
import sqlite3

import pytest

import spambuntu_awareness as aw
from conftest import ROOT
from test_awareness import KEY, PEOPLE, lab, token_of, tokens  # noqa: F401


def test_a_routed_address_is_refused(lab):  # noqa: F811
    """« victime%dehors.test@exemple.fr » : un serveur final ancien la ferait suivre à dehors.test."""
    with pytest.raises(aw.AwarenessError, match="invalide"):
        lab.make(addresses=[*PEOPLE, "victime%dehors.test@exemple.fr"])


def test_five_spellings_of_one_person_are_one_person(lab, monkeypatch):  # noqa: F811
    with pytest.raises(aw.AwarenessError, match="5 personnes"):
        lab.make(addresses=[f"u1+{i}@exemple.fr" for i in range(9)])
    lab.make(addresses=[*PEOPLE, "u1+a@exemple.fr", "u1+b@exemple.fr"])
    lab.send()
    assert len(lab.sent) == len(PEOPLE)
    lab.make(addresses=[p.replace("@", "+x@") for p in PEOPLE])
    lab.send()
    assert len(lab.sent) == len(PEOPLE)                              # une semaine de repos, quelle que soit l'écriture


def test_invented_addresses_do_not_make_a_crowd(lab, monkeypatch):  # noqa: F811
    """Quatre adresses inventées et une vraie : le total désignerait la vraie."""
    with pytest.raises(aw.AwarenessError, match="connues"):
        lab.make(addresses=["u1@exemple.fr", *(f"personne{i}@exemple.fr" for i in range(6))])
    monkeypatch.setattr(aw, "known_people", set)                     # aucun annuaire : la passerelle ne peut pas le savoir
    assert lab.make(addresses=["u1@exemple.fr", *(f"personne{i}@exemple.fr" for i in range(6))])["ok"]


def test_a_message_is_never_sent_again_after_a_failure_to_record(lab):  # noqa: F811
    lab.make()
    calls = []

    def deliver(_s, to, _d):
        calls.append(to[0])
        if len(calls) == 1:
            raise sqlite3.OperationalError("database or disk is full")
    for _ in range(3):
        try:
            lab.send_due(deliver=deliver)
        except sqlite3.Error:
            pass
    assert len(calls) == len(set(calls))


def test_postfix_absent_keeps_the_message_for_later(lab):  # noqa: F811
    lab.make()

    def down(*_a):
        raise aw.injector.InjectError("Le service de remise de Postfix ne répond pas")
    assert lab.send_due(deliver=down) == 0
    row = lab.results()[0]
    assert (row["sent"], row["waiting"]) == (0, len(PEOPLE)) and not lab.db.execute("SELECT 1 FROM links").fetchone() and not lab.db.execute("SELECT 1 FROM rest").fetchone()
    assert lab.send() == len(PEOPLE)


def test_stopping_is_immediate(lab):  # noqa: F811
    ident, sent = lab.make()["id"], []

    def deliver(_s, to, _d):
        sent.append(to)
        with aw.Store() as other:                                     # l'administrateur arrête pendant l'envoi
            with other.transaction():
                other.erase(ident)
    lab.send_due(deliver=deliver)
    assert len(sent) == 1 and not lab.db.execute("SELECT 1 FROM links").fetchone()


def test_a_real_phish_carrying_an_exercise_token_is_still_analysed(lab):  # noqa: F811
    lab.make()
    lab.send()
    raw = lab.sent[0][2]
    token = token_of(raw)
    assert aw.reported(raw) is True
    phish = f"From: Banque <x@pirate.test>\r\nSubject: Votre compte\r\n{aw.models.HEADER}: {token}\r\n\r\nPayez sur https://pirate.test\r\n".encode()
    assert aw.reported(phish) is False
    inner = email.message_from_bytes(raw, policy=email.policy.default)
    text = inner.get_body(("plain",)).get_content()
    for extra in ("Rappelez le 01 23 45 67 89 et donnez votre code.", "Voir https://pirate.test/"):
        assert aw.reported(raw.replace(b"Bonjour,", b"Bonjour, " + extra.encode())) is False
        forged = email.message.EmailMessage()
        forged["Subject"], forged[aw.models.HEADER] = str(inner["Subject"]), token
        forged.set_content(text + extra)
        assert aw.reported(bytes(forged)) is False
    with_file = email.message_from_bytes(raw, policy=email.policy.default)
    with_file.make_mixed()
    with_file.add_attachment(b"MZ", maintype="application", subtype="octet-stream", filename="a.exe")
    assert aw.reported(bytes(with_file)) is False


def test_the_token_of_a_click_stays_out_of_the_command_line(lab, monkeypatch):  # noqa: F811
    """sudo écrit la ligne de commande dans auth.log, avec l'heure : elle ne doit pas porter le jeton d'une personne."""
    import portal_app
    app = portal_app.create_app(str(lab.tmp))
    calls = []
    app.config["TOOL_RUNNER"] = lambda *a, **k: calls.append((a, k)) or {"ok": True}
    token = tokens.sign(KEY, aw.models.SCOPE, ["c", "p", "colis", 0], 60)
    assert app.test_client().get(f"/sensibilisation/{token}").status_code == 200
    (args, kw), = calls
    assert args[1] == ["click"] and token in kw["stdin"]
    sudo = (ROOT / "appliance/sudoers/spambuntu-sensibilisation").read_text(encoding="utf-8")
    assert "*" not in "".join(line for line in sudo.splitlines() if not line.startswith("#"))
