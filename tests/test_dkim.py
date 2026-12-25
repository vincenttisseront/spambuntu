"""Clés DKIM : création, import, activation, rotation, entretien, droits des fichiers."""
import base64
import json
import os
import subprocess

import pytest

import spambuntu_dkim as dkim
import spambuntu_dnscheck as dnscheck
import spambuntu_events as events

pytest.importorskip("cryptography")
DOMAINS = ["exemple.fr", "autre.fr"]
SETTINGS = {"keep_days": 7, "auto_activate": True}


@pytest.fixture
def lab(tmp_path, monkeypatch):
    class Lab:
        zone: dict = {}
        applied: list = []
        refuse = False
        down = False

        def manager(self, now=1000, **settings):
            def lookup(name, rtype):
                if self.down:
                    raise dnscheck.DnsError("DNS muet")
                return self.zone.get(name, [])

            def apply():
                if self.refuse:
                    raise RuntimeError("rspamd refuse")
                self.applied.append([(k["selector"], k["state"]) for k in dkim.load_keys()])
            return dkim.Manager(DOMAINS, {**SETTINGS, **settings}, apply, dnscheck.Resolver(lookup=lookup), now)

        def publish(self, key):
            self.zone[f"{key['selector']}._domainkey.{key['domain']}"] = [dnscheck.dkim_record(key["type"], key["public"])]
    monkeypatch.setattr(dkim, "KEY_DIR", tmp_path / "dkim")
    monkeypatch.setattr(dkim, "UPLOAD_DIR", tmp_path / "console")
    monkeypatch.setattr(events, "ROOT", tmp_path / "log")
    monkeypatch.setattr(events.emit, "__defaults__", (tmp_path / "log", None))
    (tmp_path / "dkim").mkdir()
    (tmp_path / "console").mkdir(exist_ok=True)
    lab = Lab()
    lab.zone, lab.applied, lab.tmp = {}, [], tmp_path
    return lab


def states():
    return {k["selector"]: k["state"] for k in dkim.load_keys()}


ED = dkim.new_key("ed25519") if dkim else None


def add(lab, selector, kind="ed25519", **kw):
    return lab.manager(**kw).add("exemple.fr", selector, dkim.new_key(kind), False)


def test_generated_keys_match_their_public_part_and_have_strict_rights(lab):
    for kind in ("rsa2048", "ed25519"):
        key = add(lab, kind, kind)
        path = dkim.key_path("exemple.fr", kind)
        assert path.stat().st_mode & 0o777 == 0o640 and key["state"] == "pending"
        assert dkim.read_private(path.read_bytes())[2] == key["public"]
    pem = dkim.key_path("exemple.fr", "rsa2048")
    out = subprocess.run(["openssl", "pkey", "-in", str(pem), "-pubout", "-outform", "DER"], capture_output=True, check=True).stdout
    assert base64.b64encode(out).decode() == next(k["public"] for k in dkim.load_keys() if k["type"] == "rsa")
    assert "PRIVATE" not in (dkim.KEY_DIR / "keys.json").read_text()
    assert len(base64.b64decode(dkim.key_path("exemple.fr", "ed25519").read_text())) == 32


@pytest.mark.parametrize("domain,selector", [("ailleurs.fr", "s"), ("exemple.fr", "a b"), ("exemple.fr", "../x"), ("exemple.fr", "a_b"), ("exemple.fr", "-a"), ("exemple.fr", "a" * 64),
                                             ("exemple.fr\n", "s\nx"), ("", "s"), ("exemple.fr", "")])
def test_names_are_checked(lab, domain, selector):
    with pytest.raises(dkim.DkimError):
        lab.manager().add(domain, selector, ED, False)
    assert list(dkim.KEY_DIR.iterdir()) == []


def test_duplicates_are_refused(lab):
    lab.manager().add("exemple.fr", "a", ED, False)
    for selector, message in (("a", "existe déjà"), ("b", "déjà enregistrée")):
        with pytest.raises(dkim.DkimError, match=message):
            lab.manager().add("exemple.fr", selector, ED, False)


def test_activation_waits_for_the_dns_unless_forced(lab):
    key = add(lab, "a")
    with pytest.raises(dkim.DkimError, match="rien n'est publié"):
        lab.manager().activate("exemple.fr", "a")
    lab.zone["a._domainkey.exemple.fr"] = ["v=DKIM1; k=ed25519; p=AAAA"]
    with pytest.raises(dkim.DkimError, match="n'est pas celle"):
        lab.manager().activate("exemple.fr", "a")
    lab.down = True
    with pytest.raises(dkim.DkimError, match="DNS muet"):
        lab.manager().activate("exemple.fr", "a")
    assert states() == {"a": "pending"} and lab.applied == []
    lab.down = False
    lab.publish(key)
    lab.manager().activate("exemple.fr", "a")
    assert states() == {"a": "active"} and len(lab.applied) == 1
    add(lab, "b")
    lab.manager().activate("exemple.fr", "b", force=True)
    assert states() == {"a": "retired", "b": "active"}


def test_rotation_keeps_the_other_family_and_allows_going_back(lab):
    for selector, kind in (("ed", "ed25519"), ("r1", "rsa2048"), ("r2", "rsa2048")):
        lab.publish(add(lab, selector, kind))
        lab.manager().activate("exemple.fr", selector)
    assert states() == {"ed": "active", "r1": "retired", "r2": "active"}
    assert [k["selector"] for k in dkim.active_keys(["exemple.fr"])["exemple.fr"]] == ["r2", "ed"]
    lab.manager().activate("exemple.fr", "r1")
    assert states() == {"ed": "active", "r1": "active", "r2": "retired"}


def test_a_refused_configuration_restores_the_previous_state(lab):
    lab.publish(add(lab, "a"))
    lab.refuse = True
    with pytest.raises(dkim.DkimError, match="rien n'a changé"):
        lab.manager().activate("exemple.fr", "a")
    assert states() == {"a": "pending"}


def test_hourly_run_activates_then_erases_the_old_key(lab):
    day = 86400
    lab.publish(add(lab, "a"))
    assert "activée" in lab.manager(now=day).tick()[0] and states() == {"a": "active"}
    lab.publish(add(lab, "b"))
    lab.manager(now=2 * day).tick()
    assert states() == {"a": "retired", "b": "active"} and dkim.key_path("exemple.fr", "a").exists()
    lab.manager(now=8 * day).tick()
    assert dkim.key_path("exemple.fr", "a").exists()
    lab.manager(now=9 * day).tick()
    assert states()["a"] == "expired" and not dkim.key_path("exemple.fr", "a").exists()
    with pytest.raises(dkim.DkimError, match="n'existe plus"):
        lab.manager().activate("exemple.fr", "a", force=True)
    del lab.zone["a._domainkey.exemple.fr"]
    lab.manager(now=10 * day).tick()
    assert states() == {"b": "active"}


def test_hourly_run_respects_manual_activation_and_reports_a_lost_record(lab):
    key = add(lab, "a")
    lab.publish(key)
    lab.manager(auto_activate=False).tick()
    assert states() == {"a": "pending"}
    lab.manager().activate("exemple.fr", "a")
    lab.zone.clear()
    assert lab.manager().tick() and lab.manager().tick() == []                    # signalé une fois
    lost = [json.loads(line) for line in (lab.tmp / "log/auth/events.jsonl").read_text().splitlines() if "dkim_dns_lost" in line]
    assert len(lost) == 1 and lost[0]["detail"]["selector"] == "a" and states() == {"a": "active"}


def test_deleting_the_active_key_needs_a_confirmation(lab):
    lab.publish(add(lab, "a"))
    lab.manager().activate("exemple.fr", "a")
    with pytest.raises(dkim.DkimError, match="confirmez"):
        lab.manager().delete("exemple.fr", "a")
    lab.manager().delete("exemple.fr", "a", force=True)
    assert states() == {} and not dkim.key_path("exemple.fr", "a").exists() and lab.applied[-1] == []


def test_imported_formats(tmp_path):
    def openssl(*args):
        return subprocess.run(["openssl", *args], capture_output=True, check=True).stdout
    rsa = openssl("genrsa", "-traditional", "2048")
    assert dkim.read_private(rsa)[:2] == ("rsa", 2048)
    ed = openssl("genpkey", "-algorithm", "ed25519")
    assert dkim.read_private(ed)[0] == "ed25519"
    der = subprocess.run(["openssl", "pkey", "-outform", "DER"], input=rsa, capture_output=True, check=True).stdout
    assert dkim.read_private(base64.b64encode(der))[2] == dkim.read_private(rsa)[2]
    seed = ED[3].encode()
    assert dkim.read_private(seed)[2] == ED[2]
    assert dkim.read_private(base64.b64encode(base64.b64decode(seed) + base64.b64decode(ED[2])))[2] == ED[2]
    public = subprocess.run(["openssl", "pkey", "-pubout"], input=rsa, capture_output=True, check=True).stdout
    protected = subprocess.run(["openssl", "pkey", "-aes128", "-passout", "pass:secret"], input=rsa, capture_output=True, check=True).stdout
    for data, message in ((public, "pas de clé privée"), (protected, "mot de passe"), (b"bonjour", "illisible"), (b"", "illisible"), (b"\xff" * 100, "illisible"),
                          (openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"), "non pris en charge")):
        with pytest.raises(dkim.DkimError, match=message):
            dkim.read_private(data)


def test_uploads_are_read_once_without_following_links(lab):
    ident = "a" * 32
    path = dkim.UPLOAD_DIR / f"dkim-upload-{ident}"
    path.write_bytes(b"cle")
    assert dkim.read_upload(ident) == b"cle" and not path.exists()
    secret = lab.tmp / "secret"
    secret.write_text("x")
    os.symlink(secret, path)
    for bad in (ident, "../../etc/shadow", "", "A" * 32):
        with pytest.raises(dkim.DkimError):
            dkim.read_upload(bad)
    path.unlink()
    path.write_bytes(b"x" * (dkim.UPLOAD_MAX + 1))
    with pytest.raises(dkim.DkimError, match="trop gros"):
        dkim.read_upload(ident)


def test_a_damaged_state_file_signs_nothing(lab):
    for text in ("{", "[]", '{"keys": [{"domain": "exemple.fr"}, 3, {"domain": "a.fr", "selector": "x\\"; }", "type": "rsa", "state": "active", "public": "' + "A" * 50 + '"}]}'):
        (dkim.KEY_DIR / "keys.json").write_text(text)
        assert dkim.load_keys() == [] and dkim.active_keys(["a.fr", "exemple.fr"]) == {}


def test_mail_of_a_boxes_node_is_signed_once_its_address_is_trusted(lab, monkeypatch):
    """Lignes données par la console du nœud Boîtes (page Réglages), recopiées dans Messagerie : la passerelle signe pour lui, et pour lui seul."""
    import spambuntu_config as config
    import spambuntu_mail as mail
    monkeypatch.setattr(dkim, "active_keys", lambda domains: {"exemple.fr": [{"selector": "gw1"}]})
    section = config.get("dkim")

    def signing(networks):
        cfg = mail.validate({"domains": [{"name": "exemple.fr", "relay": "10.0.0.5:25"}], "trusted_networks": networks})
        return section.render(section.validate({}), config.Context(mail=cfg, sections={}, postconf={})).files["/etc/rspamd/override.d/dkim_signing.conf"].text
    assert '"10.0.0.5/32"' in signing(["10.0.0.5"]).split("sign_networks")[1].split("\n")[0]
    assert "10.0.0.5" not in signing([]) and "['exemple.fr'] = true" in signing([])
