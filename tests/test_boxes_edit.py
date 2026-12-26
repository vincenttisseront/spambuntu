"""Modifications nommées (boxes/spambuntu_boxes_edit.py) : communes à la console du nœud et aux ordres de la passerelle."""
import copy
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "appliance/boxes"))
import spambuntu_boxes as boxes  # noqa: E402
import spambuntu_boxes_edit as edit  # noqa: E402

HASH = "{ARGON2ID}$argon2id$v=19$m=65536,t=3,p=1$" + "A" * 22 + "$" + "B" * 43
BASE = {"hostname": "mail.exemple.fr", "gateway": "10.0.0.2", "domains": ["exemple.fr"], "aliases": [{"address": "info@exemple.fr", "targets": ["a@exemple.fr"]}],
        "accounts": [{"address": "a@exemple.fr", "name": "A", "password_hash": HASH, "quota_mb": 1024, "enabled": True}]}


def done(operation, /, **args):
    cfg = copy.deepcopy(boxes.validate(BASE))
    edit.apply_edit(cfg, operation, args)
    return boxes.validate(cfg)


def test_every_edit_changes_only_what_it_names():
    new = done("account.add", address="b@exemple.fr", name="B", quota_mb=10, enabled=False, password_hash=HASH)
    assert [a["address"] for a in new["accounts"]] == ["a@exemple.fr", "b@exemple.fr"]
    changed = done("account.update", address="a@exemple.fr", quota_mb=2048)["accounts"][0]
    assert changed["quota_mb"] == 2048 and changed["password_hash"] == HASH and changed["name"] == "A"
    assert done("alias.update", address="info@exemple.fr", targets=["a@exemple.fr"])["aliases"]
    assert done("alias.delete", address="info@exemple.fr")["aliases"] == []
    assert done("domain.add", name="autre.fr")["domains"] == ["exemple.fr", "autre.fr"]
    assert done("settings", hostname="imap.exemple.fr")["gateway"] == "10.0.0.2"


@pytest.mark.parametrize("name, args", [
    ("account.delete", {"address": "a@exemple.fr"}), ("account.delete", {"address": "x@exemple.fr"}), ("domain.delete", {"name": "exemple.fr"}), ("domain.delete", {"name": "x.fr"}),
    ("account.update", {"address": "a@exemple.fr", "quota_mb": True}), ("account.update", {"address": "a@exemple.fr", "enabled": 1}), ("account.update", {"address": "a@exemple.fr", "root": "x"}),
    ("account.add", {"address": "c@exemple.fr"}), ("alias.add", {"address": "z@exemple.fr", "targets": "a@exemple.fr"}), ("settings", {"accounts": "x"}), ("os.system", {}), (None, {}), ("settings", [])])
def test_a_bad_edit_is_refused(name, args):
    with pytest.raises(boxes.BoxesError):
        cfg = copy.deepcopy(boxes.validate(BASE))
        edit.apply_edit(cfg, name, args)
        boxes.validate(cfg)
