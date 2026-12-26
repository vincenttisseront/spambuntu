"""Annuaire et appairage ensemble : la passerelle doit recevoir aussi les adresses venues de l'annuaire, sinon elle refuse leur courrier."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_boxes_identity import DIRECTORY, LOCAL, source, tree, user  # noqa: E402,F401
from test_nodes import authority, box, gateway, pair, server  # noqa: E402,F401

import spambuntu_boxes as boxes  # noqa: E402
import spambuntu_boxes_identity as identity  # noqa: E402
import spambuntu_boxes_link as link  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def test_recipients_include_directory_accounts(tree):
    identity.SETTINGS_PATH.parent.mkdir(parents=True, exist_ok=True)
    identity.SETTINGS_PATH.write_text(json.dumps(identity.validate({"directory": DIRECTORY})))
    identity.SOURCE_PATH.write_text(json.dumps(source({"marie@exemple.fr": user()})))
    found = link.recipients(link.in_service(boxes.load_config()), ["exemple.fr"])
    assert found == ["contact@exemple.fr", "jean@exemple.fr", "marie@exemple.fr"]


def test_without_a_directory_the_list_is_unchanged(tree):
    assert link.recipients(link.in_service(boxes.load_config()), ["exemple.fr"]) == ["contact@exemple.fr", "jean@exemple.fr"]


def test_unreadable_directory_sends_no_truncated_list(tree):
    identity.SOURCE_PATH.parent.mkdir(parents=True, exist_ok=True)
    identity.SOURCE_PATH.write_text("pas du JSON")
    with pytest.raises(link.LinkError, match="annuaire"):
        link.in_service(boxes.load_config())


def test_a_directory_sync_triggers_a_new_announcement():
    unit = (ROOT / "appliance/systemd/spambuntu-boxes-link.path").read_text()
    assert f"PathChanged={identity.SOURCE_PATH.as_posix()}\n" in unit and "PathChanged=/etc/spambuntu/sharing.json\n" in unit


def test_exercises_and_internal_mail_reach_directory_accounts(gateway, box, pair, monkeypatch):  # noqa: F811
    """Appairage réel (boucle locale) : la passerelle connaît Marie, qui n'existe que dans l'annuaire du nœud."""
    import spambuntu_awareness as awareness
    import spambuntu_users as users
    for name in ("SETTINGS_PATH", "SOURCE_PATH"):
        monkeypatch.setattr(identity, name, box.root / getattr(identity, name).name)
    identity.SETTINGS_PATH.write_text(json.dumps(identity.validate({"directory": DIRECTORY})))
    identity.SOURCE_PATH.write_text(json.dumps(source({"marie@exemple.fr": user()})))
    monkeypatch.setattr(users, "directory", lambda: {"users": {}})
    pair("exemple.fr")
    assert "marie@exemple.fr" in awareness.known_people()
    assert isinstance(box.status()["served"], list) and "marie@exemple.fr" not in box.status()["served"]       # des domaines, pas des comptes
