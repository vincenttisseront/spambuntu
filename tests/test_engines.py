"""Déclarations des moteurs d'analyse (symbols.d) et leurs effets."""
import json

import pytest

import spambuntu_engines as engines
import spambuntu_quarantine as quar
import spambuntu_rules as rules
import spambuntu_symbols as symbols


def test_every_declaration_is_valid_and_described():
    for name, spec in engines.declared().items():
        assert symbols.describe(name)[1], name
        for cls in spec["signals"]:
            assert ("exact", name, spec["signals"][cls]) in rules.all_signals()[cls]


def test_a_danger_label_reserves_the_message_for_the_administrator():
    cls, reasons = quar.classify(["SPAMBUNTU_SANDBOX_MALICIOUS"], [], 6.0)
    assert cls == "admin" and "Pièce jointe malveillante (sandbox)" in reasons


@pytest.mark.parametrize("bad", [
    {"minuscule": {"category": "Autre", "text": "x"}}, {"BON_NOM": {"category": "Inconnue", "text": "x"}},
    {"BON_NOM": {"category": "Autre", "text": ""}}, {"BON_NOM": {"category": "Autre", "text": "x", "signals": {"spam": 10}}},
    {"BON_NOM": {"category": "Autre", "text": "x", "signals": {"phish": 101}}}, {"BON_NOM": {"category": "Autre", "text": "x", "autre": 1}},
])
def test_invalid_declarations_are_refused(bad):
    with pytest.raises(engines.EngineError):
        engines.parse(bad, "test")


def test_a_symbol_is_declared_once(tmp_path):
    spec = json.dumps({"UN_SYMBOLE": {"category": "Autre", "text": "x"}})
    (tmp_path / "a.json").write_text(spec)
    (tmp_path / "b.json").write_text(spec)
    with pytest.raises(engines.EngineError, match="déjà déclaré"):
        engines.declared(tmp_path)
