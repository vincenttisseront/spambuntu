"""Retour à la 0.5.0 : ce que cette version enregistre sans que l'administrateur ait touché à une nouveauté reste lisible par elle. Sinon, elle refuse toute la
configuration et celle d'avant la mise à jour revient : domaines et règles ajoutés depuis seraient perdus (updater/spambuntu_snapshot.py).

data/reglages-0.5.0.json : clés et choix que la 0.5.0 connaît, relevés dans son code."""
import json
import re
from pathlib import Path

import pytest
import spambuntu_config as config
import spambuntu_mail as mail
import spambuntu_rules as rules

KNOWN = json.loads((Path(__file__).parent / "data/reglages-0.5.0.json").read_text(encoding="utf-8"))
DOMAINS = {"domains": [{"name": "exemple.fr", "relay": "10.0.0.5:25"}]}


def secrets(tmp_path):
    folder = tmp_path / "secrets"
    folder.mkdir(exist_ok=True)
    return folder


def policies(cfg):
    return {v for r in cfg["rules"] for v in re.findall(r"\b(?:reject|quarantine|tag)_[a-z]+\b", json.dumps(r["conditions"]))}


@pytest.mark.parametrize("name", sorted(KNOWN["sections"]))
def test_une_section_garde_les_reglages_connus(name, tmp_path):
    module = config.get(name)
    config.store(name, module.validate({}), tmp_path, secrets(tmp_path))
    saved = json.loads((tmp_path / f"{name}.json").read_text(encoding="utf-8"))
    assert set(saved) <= set(KNOWN["sections"][name]), "ajoutez ce réglage à RECENT (docs/developpement.md)"
    assert config.load(name, tmp_path, secrets(tmp_path)) == module.validate({})


def test_surveillance_recente(tmp_path):
    alerts = config.get("alerts")

    def saved(raw):
        config.store("alerts", alerts.validate(raw), tmp_path, secrets(tmp_path))
        return json.loads((tmp_path / "alerts.json").read_text(encoding="utf-8")), config.load("alerts", tmp_path)["checks"]
    text, checks = saved({})
    assert set(text["checks"]) <= set(KNOWN["alertes"]) and "compromise" in checks
    text, checks = saved({"checks": ["disk", "compromise"]})                    # changer une autre surveillance reste sans conséquence
    assert text["checks"] == ["disk"] and set(text) <= set(KNOWN["sections"]["alerts"]) and checks == ["disk", "compromise"]
    text, checks = saved({"checks": ["disk"]})                                  # retirée par l'administrateur : elle ne revient pas
    assert text["checks_retires"] == ["compromise"] and checks == ["disk"]
    (tmp_path / "alerts.json").write_text('{"checks": ["disk"]}')               # fichier de la 0.5.0
    assert config.load("alerts", tmp_path)["checks"] == ["disk", "compromise"]
    (tmp_path / "alerts.json").write_text('{"checks": ["disk"], "checks_retires": 3}')
    assert config.load("alerts", tmp_path)["checks"] == ["disk", "compromise"]


@pytest.mark.parametrize("text", ["[]", "3", '"x"'])
def test_section_mal_formee(tmp_path, text):
    (tmp_path / "alerts.json").write_text(text)
    with pytest.raises(config.ConfigError):
        config.load("alerts", tmp_path)


def test_mail_json_reste_lisible():
    cfg = mail.validate(DOMAINS)
    saved = json.loads(mail.dump_config(cfg))
    assert "policy_fraud" in [r["id"] for r in cfg["rules"]] and mail.validate(saved) == cfg
    assert set(saved) <= set(KNOWN["messagerie"]) and "policy_fraud" not in saved["rules_seen"]
    used = policies(saved)
    assert used and used <= set(KNOWN["politiques"]) and "quarantine_fraud" in policies(cfg)


@pytest.mark.parametrize("change", ["desactivee", "supprimee", "deplacee", "dossier"])
def test_une_regle_recente_modifiee_est_gardee(change):
    cfg = mail.validate(DOMAINS)
    at = next(i for i, r in enumerate(cfg["rules"]) if r["id"] == "policy_fraud")
    if change == "supprimee":
        del cfg["rules"][at]
    elif change == "deplacee":
        cfg["rules"].insert(at + 2, cfg["rules"].pop(at))
    else:
        cfg["rules"][at] = {**cfg["rules"][at], **({"enabled": False} if change == "desactivee" else {"folder": "Autre"})}
    cfg = mail.validate(cfg)
    assert mail.validate(json.loads(mail.dump_config(cfg))) == cfg


def test_tout_enregistrement_de_mail_json_passe_par_dump_config():
    root = Path(mail.__file__).parent
    for path in root.glob("*.py"):
        assert "write_config(mailcfg.CONF_PATH, json.dumps" not in path.read_text(encoding="utf-8"), path.name


def test_les_regles_recentes_sont_fournies():
    assert set(rules.RECENT_RULES) <= {x[0] for x in rules.ADDED_RULES}
