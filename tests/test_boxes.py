"""Nœud Boîtes : comptes, alias et quotas (validation, empreintes, rendu, application, retour arrière)."""
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "appliance" / "boxes"))
import spambuntu_boxes as boxes  # noqa: E402


def fake_hash(char="b", m=65536, t=2):
    return f"{{ARGON2ID}}$argon2id$v=19$m={m},t={t},p=1${char * 22}${char * 43}"


HASH = fake_hash()


def account(address="a@exemple.fr", **kw):
    return {"address": address, "password_hash": HASH, **kw}


def config(**kw):
    return {"hostname": "boites.exemple.fr", "gateway": "10.0.0.2", "domains": ["exemple.fr"], "accounts": [account()], **kw}


def alias(address, *targets):
    return {"address": address, "targets": list(targets)}


# ------------------------------------------------------------------ validation

def test_validate_normalizes_and_is_idempotent():
    cfg = boxes.validate(config(domains=["Exemple.FR"], accounts=[account("Jean.Dupont@Exemple.fr", name="Jean  Dupont")],
                                aliases=[alias("Contact@exemple.fr", "JEAN.dupont@exemple.fr")]))
    assert cfg["accounts"] == [{"address": "jean.dupont@exemple.fr", "name": "Jean Dupont", "password_hash": HASH,
                                "quota_mb": 2048, "enabled": True}]
    assert cfg["aliases"] == [{"address": "contact@exemple.fr", "targets": ["jean.dupont@exemple.fr"]}]
    assert boxes.validate(cfg) == cfg
    assert boxes.validate({}) == boxes.DEFAULTS


@pytest.mark.parametrize("address", [
    "a@exemple.fr\n", "a\n@exemple.fr", "a@exemple.fr\nb@exemple.fr", "a:x@exemple.fr", "a b@exemple.fr", "a\t@exemple.fr",
    "#a@exemple.fr", "../b@exemple.fr", "..@exemple.fr", ".a@exemple.fr", "a.@exemple.fr", "a..b@exemple.fr", "a/b@exemple.fr",
    "%u@exemple.fr", "*@exemple.fr", "-a@exemple.fr", "a+b@exemple.fr", "a,b@exemple.fr", "é@exemple.fr", "@exemple.fr",
    "a@b@exemple.fr", "a", "a@", "", None, 3, ["a@exemple.fr"], "a" * 65 + "@exemple.fr",
    "a@autre.fr", "a@sous.exemple.fr", "a@exemple.fr.",
])
def test_addresses_refused_for_accounts_aliases_and_targets(address):
    for bad in (config(accounts=[account(address)]), config(aliases=[alias(address, "a@exemple.fr")]),
                config(aliases=[alias("x@exemple.fr", address)])):
        with pytest.raises(boxes.BoxesError):
            boxes.validate(bad)


@pytest.mark.parametrize("change", [
    {"password_hash": "motdepasse"}, {"password_hash": ""}, {"password_hash": None},
    {"password_hash": "{PLAIN}motdepasse"}, {"password_hash": "{ARGON2I}" + HASH[10:]}, {"password_hash": HASH[10:]},
    {"password_hash": HASH + "\n"}, {"password_hash": HASH + "::::::userdb_uid=0"}, {"password_hash": HASH + "\nroot:{PLAIN}x"},
    {"password_hash": fake_hash(m=4096)}, {"password_hash": fake_hash(m=4194304)}, {"password_hash": fake_hash(t=1)},
    {"password_hash": fake_hash(t=99)}, {"password_hash": HASH.replace("65536", "٦٥٥٣٦")},
    {"quota_mb": 0}, {"quota_mb": -1}, {"quota_mb": True}, {"quota_mb": "2048"}, {"quota_mb": 1.5}, {"quota_mb": 10**12},
    {"enabled": "oui"}, {"enabled": 1}, {"enabled": None},
    {"name": "a\nb"}, {"name": "x" * 81}, {"name": "a:b"}, {"name": "a\u202eb"}, {"name": None},
    {"password": "clair"},
])
def test_account_fields_refused(change):
    with pytest.raises(boxes.BoxesError):
        boxes.validate(config(accounts=[account(**change)]))


@pytest.mark.parametrize("change", [
    {"inconnu": 1}, {"domains": "exemple.fr"}, {"domains": ["exemple.fr", "Exemple.fr"]}, {"domains": ["exemple.fr OK\nb.fr"]},
    {"domains": ["exemple.fr\n"]}, {"domains": ["localhost"]}, {"domains": ["exemple.fr", "10.0.0.1"]}, {"domains": [None]},
    {"hostname": "h\nrelayhost=x"}, {"hostname": None}, {"gateway": "10.0.0.2]:25, evil"}, {"gateway": "10.0.0.300"},
    {"gateway": "gw.fr:26"}, {"gateway": "gw.fr\n"}, {"gateway": 5}, {"gateway": None}, {"gateway": "127.0.0.1"},
    {"gateway": "boites.exemple.fr"}, {"accounts": {}}, {"accounts": ["a@exemple.fr"]}, {"aliases": {}}, {"aliases": [1]},
    {"accounts": [account(), account("A@exemple.fr")]},
])
def test_config_refused(change):
    with pytest.raises(boxes.BoxesError):
        boxes.validate(config(**change))


def test_not_an_object_refused():
    with pytest.raises(boxes.BoxesError):
        boxes.validate([])


def test_clear_password_sent_by_mistake_is_not_echoed():
    with pytest.raises(boxes.BoxesError) as exc:
        boxes.validate(config(accounts=[account(password_hash="TresSecret123")]))
    assert "TresSecret123" not in str(exc.value)


# ------------------------------------------------------------------ alias

@pytest.mark.parametrize("aliases, message", [
    ([alias("x@exemple.fr", "x@exemple.fr")], "boucle"),
    ([alias("x@exemple.fr", "y@exemple.fr"), alias("y@exemple.fr", "X@exemple.fr", "a@exemple.fr")], "boucle"),
    ([alias("x@exemple.fr", "a@exemple.fr"), alias("X@exemple.fr", "a@exemple.fr")], "double"),
    ([alias("x@exemple.fr", "a@exemple.fr", "A@exemple.fr")], "double"),
    ([alias("a@exemple.fr", "a@exemple.fr")], "compte existant"),
    ([alias("x@exemple.fr", "inconnu@exemple.fr")], "n'existe pas"),
    ([alias("x@exemple.fr", "a@ailleurs.fr")], "pas déclaré"),
    ([alias("x@exemple.fr")], "aucune destination"),
    ([{"address": "x@exemple.fr", "targets": "a@exemple.fr"}], "aucune destination"),
    ([{**alias("x@exemple.fr", "a@exemple.fr"), "extra": 1}], "mal formé"),
])
def test_aliases_refused(aliases, message):
    with pytest.raises(boxes.BoxesError, match=message):
        boxes.validate(config(aliases=aliases))


def test_alias_chain_and_diamond_accepted():
    aliases = [alias("w@exemple.fr", "x@exemple.fr", "y@exemple.fr"), alias("x@exemple.fr", "a@exemple.fr"),
               alias("y@exemple.fr", "a@exemple.fr")]
    assert boxes.validate(config(aliases=aliases))["aliases"] == aliases


def test_alias_expansion_is_bounded():
    # Chaque niveau double le précédent : quelques lignes suffiraient à noyer Postfix.
    aliases = [alias("n0@exemple.fr", "a@exemple.fr")]
    for n in range(1, 40):
        aliases += [alias(f"l{n}@exemple.fr", f"n{n-1}@exemple.fr"), alias(f"r{n}@exemple.fr", f"n{n-1}@exemple.fr"),
                    alias(f"n{n}@exemple.fr", f"l{n}@exemple.fr", f"r{n}@exemple.fr")]
    with pytest.raises(boxes.BoxesError, match="trop d'adresses"):
        boxes.validate(config(aliases=aliases))
    # Longue chaîne en boucle : pas de dépassement de pile.
    ring = [alias(f"n{n}@exemple.fr", f"n{(n + 1) % 5000}@exemple.fr") for n in range(5000)]
    with pytest.raises(boxes.BoxesError, match="boucle"):
        boxes.validate(config(aliases=ring))


# ------------------------------------------------------------------ empreintes

def test_hash_password_uses_stdin_only():
    calls = []

    def run(cmd, **kw):
        calls.append((cmd, kw))
        return subprocess.CompletedProcess(cmd, 0, HASH + "\n", "")

    assert boxes.hash_password("mot de passe é", run) == HASH
    (cmd, kw), = calls
    assert cmd == ["doveadm", "pw", "-s", "ARGON2ID"]
    assert kw["input"] == "mot de passe é\nmot de passe é\n"


@pytest.mark.parametrize("password", ["court", "", None, "abcdefghij\nk", "abcdefghij\x00", "x" * 300, "abcdefghij\ud800"])
def test_hash_password_refuses_bad_passwords(password):
    with pytest.raises(boxes.BoxesError):
        boxes.hash_password(password, lambda *a, **k: pytest.fail("doveadm ne doit pas être lancé"))


@pytest.mark.parametrize("code, out", [(1, ""), (0, "TresSecret123"), (0, HASH + "\n" + HASH), (89, HASH)])
def test_hash_password_never_leaks_on_failure(code, out):
    with pytest.raises(boxes.BoxesError) as exc:
        boxes.hash_password("TresSecret123", lambda cmd, **k: subprocess.CompletedProcess(cmd, code, out, "TresSecret123"))
    assert "TresSecret123" not in str(exc.value)


def test_hash_password_with_real_subprocess(tmp_path, monkeypatch):
    """Vrai processus : saisie et confirmation lues sur l'entrée standard, rien dans les arguments."""
    tool = tmp_path / "doveadm"
    tool.write_text(f'#!/bin/sh\nread -r a; read -r b\n[ "$a" = "$b" ] && [ "$*" = "pw -s ARGON2ID" ] && '
                    f'[ "$a" = "sécurité-2026" ] || exit 1\nprintf "%s\\n" \'{HASH}\'\n')
    tool.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    assert boxes.hash_password("sécurité-2026") == HASH


def test_hash_password_without_doveadm(monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(boxes.BoxesError, match="doveadm"):
        boxes.hash_password("motdepasse-long")


# ------------------------------------------------------------------ rendu

def test_render_matches_contract():
    plan = boxes.render(boxes.validate(config(accounts=[account(quota_mb=500), account("b@exemple.fr")],
                                              aliases=[alias("x@exemple.fr", "a@exemple.fr", "b@exemple.fr")])))
    assert plan["files"] == {
        "users": f"a@exemple.fr:{HASH}::::::userdb_quota_storage_size=500M\n"
                 f"b@exemple.fr:{HASH}::::::userdb_quota_storage_size=2048M\n",
        "vmailbox_domains": "exemple.fr OK\n",
        "vmailbox": "a@exemple.fr exemple.fr/a/\nb@exemple.fr exemple.fr/b/\n",
        "virtual": "x@exemple.fr a@exemple.fr, b@exemple.fr\n",
    }
    assert plan["postconf"] == {
        "myhostname": "boites.exemple.fr", "relayhost": "[10.0.0.2]:25",
        "virtual_mailbox_domains": "texthash:/etc/postfix/spambuntu/vmailbox_domains",
        "virtual_mailbox_maps": "texthash:/etc/postfix/spambuntu/vmailbox",
        "virtual_alias_maps": "texthash:/etc/postfix/spambuntu/virtual",
    }


def test_disabled_account_cannot_login_but_still_receives():
    files = boxes.render(boxes.validate(config(accounts=[account(enabled=False)])))["files"]
    assert files["users"] == f"a@exemple.fr:{boxes.LOCKED_HASH}::::::userdb_quota_storage_size=2048M\n"
    assert HASH not in files["users"] and boxes.valid_hash(boxes.LOCKED_HASH)
    assert files["vmailbox"].startswith("a@exemple.fr ")


def test_no_gateway_never_sends_directly():
    assert boxes.render(boxes.validate({}))["postconf"]["relayhost"] == "[passerelle-non-configuree.invalid]:25"


# ------------------------------------------------------------------ application

class FakeRun:
    """Commandes système factices ; postconf modifie réellement le main.cf de l'arbre de test."""

    def __init__(self, root):
        self.root, self.calls, self.fail = root, [], None

    def __call__(self, cmd, **kw):
        self.calls.append(cmd)
        if cmd[:2] == ["postconf", "-e"]:
            with open(self.root / "etc/postfix/main.cf", "a", encoding="utf-8") as fh:
                fh.write("\n".join(cmd[2:]) + "\n")
        bad = self.fail and " ".join(cmd).startswith(self.fail)
        return subprocess.CompletedProcess(cmd, 1 if bad else 0, "", "panne simulée" if bad else "")


@pytest.fixture
def node(tmp_path):
    root, state = tmp_path / "r", tmp_path / "state"
    (root / "etc/postfix").mkdir(parents=True)
    (root / "etc/postfix/main.cf").write_text("# origine\n")
    (state / "user").mkdir(parents=True)
    run = FakeRun(root)
    n = SimpleNamespace(root=root, state=state, conf=tmp_path / "boxes.json", run=run, request=state / "user" / boxes.REQUEST_NAME,
                        users=root / "etc/dovecot/spambuntu/users", main=root / "etc/postfix/main.cf")

    def submit(cfg):
        n.request.write_text(json.dumps(cfg))
        return n.apply()

    def snapshot():
        return {str(p): p.read_text() for p in [*root.rglob("*"), n.conf] if p.is_file()}

    n.apply = lambda from_request=True, reload=True: boxes.cmd_apply(
        SimpleNamespace(from_request=from_request), boxes.Applier(root, run, reload), n.conf, state)
    n.status = lambda: json.loads((state / "user" / boxes.STATUS_NAME).read_text())
    n.submit, n.snapshot = submit, snapshot
    return n


def test_request_is_installed(node):
    assert node.submit(config()) == 0
    assert json.loads(node.conf.read_text()) == boxes.validate(config())
    assert not node.request.exists() and node.status()["ok"] is True
    assert stat.S_IMODE(node.users.stat().st_mode) == 0o640
    assert stat.S_IMODE(node.conf.stat().st_mode) == 0o640
    assert stat.S_IMODE((node.root / "etc/postfix/spambuntu/virtual").stat().st_mode) == 0o644
    assert [c for c in node.run.calls if c[0] == "systemctl"] == [["systemctl", "reload-or-restart", u] for u in ("dovecot", "postfix")]
    assert not any(HASH in arg for cmd in node.run.calls for arg in cmd)
    assert not list(node.root.rglob(".tmp-*"))


@pytest.mark.parametrize("failure", ["postconf -e", "postfix check", "systemctl reload-or-restart dovecot",
                                     "systemctl reload-or-restart postfix", f"{sys.executable} -I {boxes.WEBMAIL_SYNC} sync"])
def test_failure_restores_everything(node, failure):
    assert node.submit(config()) == 0
    before = node.snapshot()
    node.run.fail = failure
    assert node.submit(config(accounts=[account("b@exemple.fr")], gateway="10.0.0.9")) == 1
    assert node.snapshot() == before
    assert node.status()["ok"] is False and "panne simulée" in node.status()["message"]


def test_first_failure_leaves_nothing(node):
    node.run.fail = "postfix check"
    assert node.submit(config()) == 1
    assert not node.conf.exists() and not node.users.exists() and node.main.read_text() == "# origine\n"


def test_missing_command_is_reported_and_rolled_back(node):
    def run(cmd, **kw):
        raise FileNotFoundError(2, "absent", cmd[0])
    node.request.write_text(json.dumps(config()))
    assert boxes.cmd_apply(SimpleNamespace(from_request=True), boxes.Applier(node.root, run), node.conf, node.state) == 1
    assert node.status()["ok"] is False and not node.users.exists() and not node.conf.exists()


def test_invalid_request_changes_nothing(node):
    assert node.submit(config()) == 0
    before = node.snapshot()
    assert node.submit(config(accounts=[account("x@exemple.fr:{PLAIN}x\nroot@exemple.fr")])) == 1
    assert node.snapshot() == before and node.status()["ok"] is False
    assert not node.request.exists()


def test_unsafe_requests_refused(node, tmp_path):
    node.request.write_text(json.dumps(config()))
    old = time.time() - boxes.REQUEST_MAX_AGE - 60
    os.utime(node.request, (old, old))
    assert node.apply() == 1 and "périmée" in node.status()["message"]
    target = tmp_path / "secret.json"
    target.write_text(json.dumps(config()))
    node.request.unlink(missing_ok=True)
    node.request.symlink_to(target)
    assert node.apply() == 1 and target.exists()
    node.request.unlink(missing_ok=True)
    os.mkfifo(node.request)                             # ne doit pas bloquer
    assert node.apply() == 1
    node.request.unlink(missing_ok=True)
    with open(node.request, "wb") as fh:
        fh.truncate(boxes.REQUEST_MAX_BYTES + 1)
    assert node.apply() == 1
    node.request.unlink(missing_ok=True)
    node.request.write_text("[" * 200000)               # imbrication extrême
    assert node.apply() == 1
    assert node.apply() == 1                            # aucune demande
    assert not node.conf.exists()


def test_newer_request_is_not_discarded(node):
    node.request.write_text("{}")
    _, st = boxes.read_request(node.request)
    newer = node.request.with_suffix(".new")
    newer.write_text(json.dumps(config()))
    os.replace(newer, node.request)
    boxes.discard_request(node.request, st)
    assert node.request.exists()


def deposit(node, cfg):
    """Dépôt atomique, comme le fait la console."""
    new = node.request.with_suffix(".new")
    new.write_text(json.dumps(cfg))
    os.replace(new, node.request)


def during_reload(node, action):
    """Exécute `action(n)` pendant le n-ième rechargement de Postfix, donc en pleine application."""
    count = []

    def run(cmd, **kw):
        if cmd == ["systemctl", "reload-or-restart", "postfix"]:
            count.append(1)
            action(len(count))
        return node.run(cmd, **kw)
    code = boxes.cmd_apply(SimpleNamespace(from_request=True), boxes.Applier(node.root, run), node.conf, node.state)
    return code, len(count)


def test_request_arrived_during_apply_is_applied_too(node):
    deposit(node, config())
    later = [config(gateway="10.0.0.8"), config(gateway="10.0.0.9")]
    assert during_reload(node, lambda n: later and deposit(node, later.pop(0))) == (0, 3)
    assert json.loads(node.conf.read_text())["gateway"] == "10.0.0.9"
    assert not node.request.exists() and node.status()["ok"] is True


def test_last_request_gives_the_result(node):
    deposit(node, config())
    code, reloads = during_reload(node, lambda n: deposit(node, {"inconnu": 1}))
    assert (code, reloads) == (1, 1) and node.status()["ok"] is False
    assert json.loads(node.conf.read_text()) == boxes.validate(config())


def test_repetition_is_bounded(node, monkeypatch):
    monkeypatch.setattr(boxes, "REPEAT_SECONDS", 0)
    deposit(node, config())
    assert during_reload(node, lambda n: deposit(node, config())) == (0, 1)
    assert node.request.exists()                        # laissée en place : la console propose de relancer
    node.request.unlink()
    node.request.mkdir()                                # impossible à retirer : pas de boucle
    monkeypatch.setattr(boxes, "REPEAT_SECONDS", 3600)
    assert node.apply() == 1


def test_corrupt_config_does_not_erase_accounts(node):
    assert node.submit(config()) == 0
    node.conf.write_text("{tronqué")
    users = node.users.read_text()
    assert node.apply(from_request=False) == 1
    assert node.users.read_text() == users


def test_sessions_closed_only_when_access_changes(node):
    accounts = [account(f"{c}@exemple.fr") for c in "abcd"]
    assert node.submit(config(accounts=accounts)) == 0
    node.run.calls.clear()
    node.run.fail = "doveadm kick"                       # aucune session ouverte : sans conséquence
    accounts = [account("a@exemple.fr", quota_mb=10), account("b@exemple.fr", enabled=False),
                account("c@exemple.fr", password_hash=fake_hash("c"))]
    assert node.submit(config(accounts=accounts)) == 0
    assert [c[2] for c in node.run.calls if c[:2] == ["doveadm", "kick"]] == ["b@exemple.fr", "c@exemple.fr", "d@exemple.fr"]


def test_init_creates_then_preserves(node):
    args = SimpleNamespace(no_reload=True)
    assert boxes.cmd_init(args, boxes.Applier(node.root, node.run, False), node.conf, node.state) == 0
    assert json.loads(node.conf.read_text()) == boxes.DEFAULTS
    assert not any(c[0] in ("systemctl", "doveadm") for c in node.run.calls)
    node.conf.write_text(json.dumps(config()))
    assert boxes.cmd_init(args, boxes.Applier(node.root, node.run, False), node.conf, node.state) == 0
    assert "a@exemple.fr:" in node.users.read_text()


def test_show_hides_hashes(node, capsys):
    assert node.submit(config()) == 0
    capsys.readouterr()
    assert boxes.cmd_show(node.conf) == 0
    out = capsys.readouterr().out
    assert "a@exemple.fr" in out and "ARGON2ID" not in out and "password_hash" not in out


def test_apply_requires_root(node, monkeypatch, capsys):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert boxes.cmd_apply(SimpleNamespace(from_request=False), None, node.conf, node.state) == 1
    assert "root" in capsys.readouterr().err


def test_runs_isolated():
    """Lancement réel tel que le fera /usr/local/sbin/spambuntu-boxes."""
    res = subprocess.run([sys.executable, "-I", boxes.__file__, "--help"], capture_output=True, text=True, check=False)
    assert res.returncode == 0 and "apply" in res.stdout
