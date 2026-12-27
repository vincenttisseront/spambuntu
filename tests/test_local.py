"""Cloisonnement des services locaux : ports déclarés, règles rendues, pannes. La preuve par compte est dans tools/bench/cloisonnement.py."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import app  # noqa: F401  place appliance/admin dans le chemin des modules
import spambuntu_health as health
import spambuntu_local as local
import spambuntu_snapshot as snapshot

APPLIANCE = Path(__file__).resolve().parents[1] / "appliance"
UIDS = {"_rspamd": 102, "redis": 103, "postfix": 101, "spambuntu": 999, "spambuntu-portal": 995, "spambuntu-linkd": 990, "spambuntu-ai": 997}


def result(code=0, out="", err=""):
    return subprocess.CompletedProcess([], code, out, err)


def test_every_local_listener_is_declared():
    """Un service qui ouvre un port sur 127.0.0.1 dit qui peut le joindre : sinon il serait ouvert à tous les comptes."""
    ports = {p for p, _ in local.declared(APPLIANCE)["ports"]}
    found = set()
    for path in [*APPLIANCE.rglob("*.py"), *APPLIANCE.rglob("*.lua")]:
        if "guest" not in path.parts:
            found |= {int(p) for p in re.findall(r"\b(113[34]\d)\b", path.read_text(encoding="utf-8"))}
    assert found - ports == set() and {6379, 11332, 11333, 11334, 11340, 11341, 11342, 11343, 11344, 11345, 11346} <= ports


def test_the_portal_reaches_only_the_link_service():
    wanted = local.declared(APPLIANCE)
    assert [p for p, names in wanted["ports"].items() if "spambuntu-portal" in names] == [(11343, "tcp")] and "spambuntu-portal" in wanted["confined"]
    assert set(wanted["ports"][(6379, "tcp")]) == {"redis", "_rspamd"}
    for name in (n for names in wanted["ports"].values() for n in names):
        assert name in wanted["accounts"] or name in ("_rspamd", "postfix", "redis", "unbound", "clamav"), name


def test_rules_use_numbers_and_ignore_missing_accounts():
    text = local.render(local.declared(APPLIANCE), UIDS.get)
    assert "tcp dport 6379 meta skuid != { 0, 102, 103 } reject with tcp reset" in text
    assert "tcp dport 11341 meta skuid != { 0, 102 } reject" in text                   # spambuntu-sandboxd absent : aucune ligne pour lui
    assert "meta skuid 995 tcp dport != { 53, 11343 } reject with tcp reset" in text and "meta skuid 995 udp dport != { 53 } reject" in text
    assert "tcp dport { 25, 465, 587 } meta skuid { 103, 990, 995, 997, 999 } reject" in text        # ni Postfix ni Rspamd
    assert not re.search(r"skuid[^\n]*[a-z_]{3,}(?<!reject)(?<!with)(?<!reset)\s*\}", text) and "spambuntu-" not in text.split("{", 1)[1]
    assert text.index("delete table inet spambuntu_local") > text.index("table inet spambuntu_local")   # remplacé d'un bloc
    assert "flush ruleset" not in text and 'oifname "lo"' in text and "policy accept" in text


def test_boxes_node_keeps_its_unauthenticated_smtp_for_postfix():
    """Le webmail et nginx n'ont pas de compte « spambuntu » : ils sont exclus en ne nommant que ceux qui ont le droit."""
    wanted = local.declared(APPLIANCE, "boxes")
    assert wanted["ports"][(25, "tcp")] == ["postfix"] and (25, "tcp") not in local.declared(APPLIANCE)["ports"]


def test_nobody_known_still_gives_valid_rules():
    text = local.render(local.declared(APPLIANCE), lambda name: None)
    assert "{ }" not in text and "{  }" not in text and "dport 6379 meta skuid != { 0 } reject" in text


@pytest.mark.skipif(shutil.which("nft") is None, reason="nft absent")
def test_nft_accepts_the_rules():
    for uid in (UIDS.get, lambda name: None):
        done = subprocess.run(["nft", "-c", "-f", "-"], input=local.render(local.declared(APPLIANCE), uid), text=True, capture_output=True)
        assert done.returncode == 0 or "Operation not permitted" in done.stderr, done.stderr


def test_a_refusal_is_a_warning_never_an_exception(capsys, monkeypatch):
    with pytest.raises(local.LocalError, match="a refusé"):
        local.apply(APPLIANCE, lambda args, text=None: result(1, err="Error: could not process rule"))
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError()))
    monkeypatch.setattr(local.os, "geteuid", lambda: 0)
    assert local.main(["apply"]) == 1 and "le courrier n'est pas affecté" in capsys.readouterr().err
    assert local.status(APPLIANCE)["state"] == "error"


def test_supervision_reads_the_rules_not_the_unit(monkeypatch):
    current, real = local.render(local.declared(APPLIANCE)), local.status
    monkeypatch.setattr(health, "show", lambda unit: {"LoadState": "loaded", "ActiveState": "active"})
    for answer, state in ((result(0, current), "ok"), (result(1), "error"), (result(0, current.replace("chain version_", "chain version_0")), "warn")):
        monkeypatch.setattr(local, "status", lambda answer=answer: real(APPLIANCE, lambda args, text=None: answer))
        found = health.service_state(local.UNIT)
        assert found["state"] == state and found["label"] == "Cloisonnement local" and not found["critical"], found


def test_the_unit_comes_first_and_leaves_without_the_release():
    unit = (APPLIANCE / "systemd" / local.UNIT).read_text(encoding="utf-8")
    before = {u for line in re.findall(r"^Before=(.+)$", unit, re.M) for u in line.split()}
    enabled = health.manifest_units(APPLIANCE)
    assert enabled[0] == local.UNIT                                                     # premier démarré par install.sh --services
    # spambuntu-reseau.service passe avant le réseau, donc avant ces règles, et n'ouvre aucun service : l'ordonner après elles ferait un cycle au démarrage.
    listed = {u for u in enabled if u.endswith(".service")} - {local.UNIT, "spambuntu-postfix-dns.service", "spambuntu-clamav.service", "spambuntu-reseau.service"}
    assert listed <= before, listed - before
    stop = re.search(r"^ExecStop=(.+)$", unit, re.M).group(1)
    assert stop == f"-/usr/sbin/nft delete table inet {local.TABLE}"                      # retour arrière : le programme n'existe plus
    assert "Requires" not in unit and "network-pre.target" not in unit
    for name in (f"etc/systemd/system/{local.UNIT}", "usr/local/sbin/spambuntu-local"):
        assert any(Path(name).match(p) for p in snapshot.SYSTEM), name
    assert not snapshot.SPARED.fullmatch(local.UNIT)


def test_bad_declarations_are_refused(tmp_path):
    (tmp_path / "manifest.d").mkdir()
    for line in ("port 0 root", "port 99999 root", "port 11340/sctp root", "port 11340", "port 11340 a b"):
        (tmp_path / "manifest.d" / "x.conf").write_text(f"role gateway\n{line}\n")
        with pytest.raises(local.LocalError):
            local.declared(tmp_path)
