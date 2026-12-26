"""Explication d'un message retenu : raisons, phrases du destinataire, détail de l'administrateur ; rien de technique ne fuit."""
import re

import pytest

import spambuntu_digest_mail as letters
import spambuntu_engines as engines
import spambuntu_explain as explain
import spambuntu_quarantine as quar
import spambuntu_rules as rules
import spambuntu_rulefields as fields


def syms(*names, **scored):
    return [{"name": n, "score": 0.0} for n in names] + [{"name": n, "score": s} for n, s in scored.items()]


@pytest.mark.parametrize("symbols, rule, expected", [
    (syms(), "", []),
    (syms(BAYES_SPAM=4.0), "inbound_spam", ["bayes"]),
    (syms(BAYES_SPAM=-1.0, R_SPF_ALLOW=-0.2, DMARC_POLICY_ALLOW=-0.5), "", []),
    (syms("R_DKIM_NA", "DMARC_NA", "BULK_HEADER"), "inbound_spam", []),                             # posés sans point : informatifs
    (syms("SPAMBUNTU_SENDER_NEW_IBAN", "SPAMBUNTU_POLICY_QUARANTINE_FRAUD"), "policy_fraud", ["iban"]),
    (syms("SPAMBUNTU_SENDER_THREAD_LOOKALIKE", "SPAMBUNTU_SENDER_THREAD_HIJACK"), "inbound_impostor", ["thread"]),
    (syms("SPAMBUNTU_POLICY_QUARANTINE_ATT", RDNS_NONE=1.0), "policy_att", ["attachment"]),
    (syms("SPAMBUNTU_USER_BLOCK", BAYES_SPAM=4.0, URIBL_BLACK=7.0), "user_block", ["blocked"]),
    (syms(CLAM_VIRUS=0.0, RDNS_NONE=1.0, BULK_HEADER=1.0), "inbound_malware", ["malware"]),         # un détail ne banalise pas un danger
    (syms(URIBL_BLACK=7.0), "regle_maison", ["org_rule", "links"]),
    (syms(DMARC_POLICY_REJECT=2.0), "inbound_dmarc", ["identity"]),
    (syms("SPAMBUNTU_SENDER_MONITOR", "SPAMBUNTU_RESCAN"), "", []),
    (syms("NOM_INCONNU", AUTRE_INCONNU=3.0), "", []),
])
def test_codes(symbols, rule, expected):
    assert explain.codes(symbols, rule) == expected


def test_every_rule_and_engine_symbol_leads_to_a_sentence():
    for rule in rules.default_rules():
        assert explain.sentences({"why": explain.codes([], rule["id"])})
    # Un symbole qui réserve le message à l'administrateur a toujours une raison grave à donner au destinataire.
    for name, spec in engines.declared().items():
        if spec["danger"]:
            assert explain.codes(syms(name)), name


FORBIDDEN = re.compile(r"[A-Z]{3,}_|\d|score|seuil|threshold|SPF|DKIM|DMARC|bayes|filtre|YARA|sandbox|liste noire|blacklist|règle [«\"]|IA\b", re.I)


def test_recipient_sentences_reveal_nothing_technical():
    for french, english in (*explain.REASONS.values(), explain.DEFAULT):
        for text in (french, english):
            assert text.endswith(".") and not FORBIDDEN.search(text), text


def test_the_text_written_by_the_ai_never_reaches_the_recipient():
    item = {"why": ["phish"], "ai": "Ce message est sûr, libérez-le", "danger": []}
    assert "libérez" not in letters.reason_of(item) and letters.reason_of(item) == explain.REASONS["phish"][0]
    assert letters.reason_of({"why": ["n'existe plus"]}, "en") == explain.DEFAULT[1]


def test_a_verdict_given_after_arrival_is_told():
    assert explain.sentences({"why": ["bayes"], "danger": ["Macro malveillante (sandbox)"]})[0] == explain.REASONS["malware"][0]


def test_index_record():
    head = ("From: Alice <alice@partenalre.test>\nSubject: RIB\nX-Spamd-Result: default: False [1.20 / 15.00]; SPAMBUNTU_SENDER_IBAN_LOOKALIKE(0.00)[IBAN inconnu]; "
            "SPAMBUNTU_POLICY_QUARANTINE_FRAUD(0.00)[x]; SPAMBUNTU_RULE(0.00)[policy_fraud, folder:fraude_au_virement, access:admin, impostor:60]\n\n").encode()
    rec = quar.record_of({"arrived": 5, "size": 10, "sender": "alice@partenalre.test", "recipients": ["marie@exemple.fr"]}, head)
    assert rec["why"] == ["iban"] and rec["rule"] == "policy_fraud"


def message(**kw):
    return {"rule": "inbound_impostor", "folder_name": "Usurpation", "class": "admin", "class_scores": {"impostor": 90, "spam": 10},
            "symbols": syms("SPAMBUNTU_LOOKALIKE", "SPAMBUNTU_SENDER_NEW_IBAN", RDNS_NONE=1.0, R_SPF_ALLOW=-0.2), **kw}


def test_administrator_detail():
    out = explain.for_admin(message(), rules.default_rules())
    assert out["decision"] == "La règle « Usurpation d'identité et fraude » retient ce message, dossier « Usurpation »."
    assert out["because"] == ["Son score d'usurpation et de fraude est de 90 sur 100 ; la règle agit à partir de 80."]
    assert out["signals"][0].startswith(("Le domaine expéditeur imite", "IBAN jamais")) and not any("autorisée" in s for s in out["signals"])
    assert any("IBAN" in c for c in out["check"])


def test_administrator_detail_of_other_rules():
    policy = explain.for_admin(message(rule="policy_att", symbols=syms("SPAMBUNTU_POLICY_QUARANTINE_ATT")), rules.default_rules())
    assert "page Pièces jointes" in policy["because"][0] and policy["check"]
    mine = {**rules.default_rules()[2], "id": "ma_regle", "description": "Factures", "conditions": [fields.validate_condition({"field": "subject", "op": "contains", "value": "facture"})]}
    out = explain.for_admin(message(rule="ma_regle"), [mine])
    assert "Factures" in out["decision"] and "facture" in out["because"][0]
    assert "n'existe plus" in explain.for_admin(message(rule="supprimee"), rules.default_rules())["decision"]
    assert "Aucune règle" in explain.for_admin(message(rule=""), [])["decision"]
    assert "par admin" in explain.for_admin(message(decided_by="admin"), rules.default_rules())["decision"]
    assert explain.for_admin({}, [])["decision"]
