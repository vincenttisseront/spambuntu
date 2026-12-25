"""Sections smtp, tls, reputation et directory : validation, rendu ; application avec retour arrière ; certificats ; outils ; Lua."""
import datetime
import json
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import spambuntu_certs as certs
import spambuntu_config as config
import spambuntu_mail as mail
import spambuntu_smtpctl as ctl
from test_mail import FakeRun

ROOT = Path(__file__).resolve().parents[1]
MAIL = mail.validate({"domains": [{"name": "exemple.fr", "relay": "mail.exemple.fr"}, {"name": "filiale.fr", "relay": "10.0.0.5:2525"}], "hostname": "mx.exemple.fr"})
smtp, tls, rep, directory = (config.get(n) for n in ("smtp", "tls", "reputation", "directory"))


def plan(mail_cfg=MAIL, has_tls=True, **sections):
    """Rendu complet, comme à l'application, avec les réglages donnés par section."""
    override = {name: config.get(name).validate(raw) for name, raw in sections.items()}
    overlay = config.build_overlay(Path("/nonexistent"), Path("/nonexistent"), override)
    return overlay(mail_cfg, mail.render(mail_cfg), "mx.exemple.fr", has_tls)


def text(p, path):
    return p.files[path].text


# ------------------------------------------------------------------ mise à jour depuis 0.3.0

def test_defaults_are_not_stricter_than_before():
    base, p = mail.render(MAIL, tls=True)["postconf"], plan()
    assert p.postconf["smtpd_recipient_restrictions"] == base["smtpd_recipient_restrictions"]
    for key in ("smtpd_tls_security_level", "smtpd_tls_protocols", "smtp_tls_security_level", "smtpd_helo_required", "message_size_limit", "smtpd_banner", "transport_maps"):
        assert p.postconf[key] == base[key], key
    assert p.master["smtp/inet"].endswith("smtpd") and p.master["smtpd/pass"] is None                      # pas de postscreen
    for key in ("smtpd_client_restrictions", "smtpd_helo_restrictions", "smtpd_sender_restrictions"):
        assert "reject_" not in p.postconf[key], key
    helo = [line for line in text(p, "/etc/postfix/spambuntu/helo.regexp").splitlines() if not line.startswith("#")]
    assert all(line.endswith("DUNNO") for line in helo)
    conf = json.loads(text(p, smtp.RSPAMD_JSON))
    assert conf["checks"] == {} and conf["limits"] == {} and conf["greylist"] is False
    assert text(p, "/etc/rspamd/local.d/rbl.conf").count("enabled = false") == 1 and "enabled = false" in text(p, "/etc/rspamd/local.d/greylist.conf")
    assert p.transport == {}


def test_old_recipient_setting_is_followed_until_the_page_is_saved():
    off = mail.validate({**MAIL, "verify_recipients": False})
    assert "reject_unverified_recipient" not in plan(off).postconf["smtpd_recipient_restrictions"]
    assert "reject_unverified_recipient" in plan(off, smtp={"recipient_check": "server"}).postconf["smtpd_recipient_restrictions"]
    assert plan(mail.validate({**MAIL, "max_message_mb": 20})).postconf["message_size_limit"] == str(20 * 1024 * 1024)
    assert plan(smtp={"max_message_mb": 5}).postconf["message_size_limit"] == str(5 * 1024 * 1024)


# ------------------------------------------------------------------ connexion

@pytest.mark.parametrize("name", list(smtp.PROFILES))
def test_profiles_are_valid_and_render(name):
    cfg = smtp.validate({**smtp.DEFAULTS, **smtp.profile(name)})
    assert cfg["screen_enabled"] and cfg["smuggling"] != "off"
    p = plan(smtp=smtp.profile(name))
    assert p.master["smtp/inet"].endswith("postscreen")
    if name == "prudent":                                # n'ajoute aucun refus
        assert p.postconf["postscreen_greet_action"] == p.postconf["postscreen_dnsbl_action"] == "ignore" and cfg["limit_mode"] == "observe"
        assert not [k for k, c in cfg["checks"].items() if c["mode"] in ("defer", "refuse") and k not in ("helo_missing", "blocked_ip")]


def test_checks_are_split_between_postfix_and_rspamd():
    p = plan(smtp={"checks": {"helo_self": {"mode": "refuse"}, "helo_literal": {"mode": "defer"}, "helo_invalid": {"mode": "score", "points": 2.5},
                              "rdns_missing": {"mode": "refuse"}, "rdns_mismatch": {"mode": "defer"}, "sender_domain": {"mode": "observe"}},
                   "allow": ["192.0.2.1", "2001:db8::/32"], "block": ["198.51.100.0/24"]})
    helo = text(p, "/etc/postfix/spambuntu/helo.regexp")
    assert "/^mx\\.exemple\\.fr\\.?$/ 550 5.7.1" in helo and "/^exemple\\.fr\\.?$/ 550" in helo and " 450 4.7.1 HELO must be" in helo and "5.5.2" not in helo
    client = p.postconf["smtpd_client_restrictions"]
    assert client.index("client_allow") < client.index("client_block") < client.index("reject_unknown_reverse_client_hostname") < client.index("unknown=450")
    assert p.postconf["unknown_client_reject_code"] == "550"
    assert "198.51.100.0/24 550" in text(p, "/etc/postfix/spambuntu/client_block.cidr") and "2001:db8::/32 OK" in text(p, "/etc/postfix/spambuntu/client_allow.cidr")
    assert "[2001:db8::]/32" in p.postconf["smtpd_client_event_limit_exceptions"]
    checks = json.loads(text(p, smtp.RSPAMD_JSON))["checks"]
    assert checks == {"SPAMBUNTU_HELO_INVALID": {"kind": "helo_invalid", "points": 2.5}, "SPAMBUNTU_SENDER_DOMAIN": {"kind": "sender_domain", "points": 0}}
    for kind in ("client", "helo", "sender", "recipient"):
        assert p.postconf[f"smtpd_{kind}_restrictions"].startswith("permit_mynetworks")


@pytest.mark.parametrize("raw", [
    {"checks": {"inconnu": {"mode": "off"}}}, {"checks": {"helo_missing": {"mode": "defer"}}}, {"checks": {"helo_self": {"mode": "refuse", "points": 99}}},
    {"checks": {"rdns_mismatch": {"mode": "refuse"}, "rdns_missing": {"mode": "score"}}},                 # Postfix ne sait pas faire
    {"allow": ["0.0.0.0/0"]}, {"allow": ["192.0.2.1"], "block": ["192.0.2.1"]}, {"block": ["192.0.2.1 OK\n0.0.0.0/0"]},
    {"screen_sites": [{"zone": "bl.test\nsmtpd_banner=x", "codes": "", "weight": 1}]}, {"screen_sites": [{"zone": "bl.test", "codes": "127.0.0.[2", "weight": 1}]},
    {"screen_sites": [{"zone": "bl.test", "codes": "127.0.0.[11..2]", "weight": 1}]}, {"screen_sites": [{"zone": "bl.test", "codes": "127.0.0.300", "weight": 1}]},
    {"screen_sites": [{"zone": "bl.test", "codes": "", "weight": 0}]}, {"errors_soft": 20, "errors_hard": 10}, {"limits": {"autre": 1}}, {"limit_exempt": ["a b"]},
    {"routes": {"exemple.fr": {"servers": ["h.fr;id"]}}}, {"routes": {"pas un domaine": {}}}, {"relay": {"host": "smtp.fr", "user": "u", "tls": "may"}},
    {"relay": {"host": "2001:db8::1"}}, {"relay_password": "a\nb"}, {"banner": "$myhostname"}, {"banner": "a\nb"}, {"queue": {"retry_min": 60, "retry_max": 5}},
    {"greylist": {"enabled": "oui"}}, {"recipient_check": "ailleurs"}, {"harvest": {"threshold": 0}}, {"inconnu": 1}, [],
])
def test_smtp_refuses_bad_values(raw):
    with pytest.raises(config.ConfigError):
        smtp.validate(raw)


def test_no_rendered_value_contains_a_line_break():
    p = plan(smtp={**smtp.profile("strict"), "banner": "Accueil (test)", "relay": {"host": "smtp.op.fr", "user": "u"}, "relay_password": "p$x"},
             tls={"policies": [{"domain": "banque.fr", "level": "secure", "match": ".banque.fr"}]})
    for key, value in p.postconf.items():
        assert "\n" not in value, key
    for line in filter(None, p.master.values()):
        assert "\n" not in line


def test_several_servers_fail_over_or_share_the_load():
    p = plan(smtp={"routes": {"exemple.fr": {"servers": ["mail2.exemple.fr:2525", "mail.exemple.fr"], "mode": "failover"}, "disparu.fr": {"servers": ["x.fr"]}}})
    assert p.transport == {"exemple.fr": "smtp:[mail.exemple.fr]:25, [mail2.exemple.fr]:2525"} and "/etc/postfix/spambuntu/transport_groups" in p.files
    assert p.files["/etc/postfix/spambuntu/transport_groups"] is None
    p = plan(smtp={"routes": {"exemple.fr": {"servers": ["mail2.exemple.fr"], "mode": "balance"}}})
    assert text(p, "/etc/postfix/spambuntu/transport_groups") == "g0r0 smtp:[mail.exemple.fr]:25, [mail2.exemple.fr]:25\ng0r1 smtp:[mail2.exemple.fr]:25, [mail.exemple.fr]:25\n"
    assert p.postconf["transport_maps"].startswith("pipemap:{inline:{{exemple.fr=x}},randmap:{g0r0,g0r1},texthash:") and p.postconf["transport_maps"].endswith("texthash:/etc/postfix/spambuntu/transport")


def test_a_section_replaces_the_transport_of_a_domain(tmp_path):
    run = FakeRun()
    override = {"smtp": smtp.validate({"routes": {"exemple.fr": {"servers": ["b.fr"]}}})}
    mail.Applier(root=tmp_path, run=run, overlay=config.build_overlay(tmp_path / "c", tmp_path / "s", override)).apply(MAIL)
    assert (tmp_path / "etc/postfix/spambuntu/transport").read_text() == "exemple.fr smtp:[mail.exemple.fr]:25, [b.fr]:25\nfiliale.fr smtp:[10.0.0.5]:2525\n"


def test_smarthost_password_stays_in_a_root_only_file():
    p = plan(smtp={"relay": {"host": "smtp.operateur.fr", "port": 465, "user": "moi", "tls": "encrypt"}, "relay_password": "s3cr3t"})
    item = p.files["/etc/postfix/spambuntu/sasl_passwd"]
    assert item.text == "[smtp.operateur.fr]:465 moi:s3cr3t\n" and item.mode == 0o600
    assert "s3cr3t" not in json.dumps(p.postconf) and p.postconf["relayhost"] == "[smtp.operateur.fr]:465" and p.postconf["smtp_sasl_auth_enable"] == "yes"
    assert "[smtp.operateur.fr]:465 encrypt\n" in text(p, "/etc/postfix/spambuntu/tls_policy")
    assert plan().postconf["smtp_sasl_auth_enable"] == "no" and plan().files["/etc/postfix/spambuntu/sasl_passwd"] is None


def test_harvest_protection_counts_only_unknown_recipients():
    value = plan(smtp={"recipient_check": "both", "harvest": {"mode": "defer"}}).postconf["smtpd_recipient_restrictions"]
    order = [value.index(x) for x in ("reject_unauth_destination", "recipients_ok", "policy_context=before", "reject_unverified_recipient", "policy_context=after")]
    assert order == sorted(order) and value.count("default_action=DUNNO") == 2                             # service absent : le courrier passe
    assert "check_policy_service" not in plan().postconf["smtpd_recipient_restrictions"]


# ------------------------------------------------------------------ TLS

def test_tls_levels_and_policies():
    p = plan(smtp={"routes": {"filiale.fr": {"tls": "encrypt"}}}, tls={"profile": "modern", "outgoing": "encrypt", "mta_sts": True, "require_from": ["banque.fr"],
             "policies": [{"domain": "client.fr", "level": "none"}, {"domain": ".etat.fr", "level": "secure"}]})
    policy = text(p, "/etc/postfix/spambuntu/tls_policy")
    assert "[mail.exemple.fr]:25 may\n" in policy and "[10.0.0.5]:2525 encrypt\n" in policy                # le niveau général ne vise pas les serveurs internes
    assert "client.fr none\n" in policy and ".etat.fr secure match=nexthop:dot-nexthop:hostname\n" in policy
    assert p.postconf["smtp_tls_policy_maps"] == "texthash:/etc/postfix/spambuntu/tls_policy, socketmap:inet:127.0.0.1:11345:sts"
    assert p.postconf["smtpd_tls_ciphers"] == "high" and p.postconf["smtp_tls_security_level"] == "encrypt"
    assert "banque.fr reject_plaintext_session\n" in text(p, "/etc/postfix/spambuntu/tls_senders") and "tls_senders" in p.postconf["smtpd_sender_restrictions"]
    assert plan(has_tls=False).postconf["smtpd_tls_security_level"] == "none"                               # aucun certificat


def test_dane_requires_a_validating_resolver():
    with pytest.raises(config.ConfigError, match="DNSSEC"):
        plan(tls={"outgoing": "dane"})
    with pytest.raises(config.ConfigError, match="DNSSEC"):                                                 # tout est délégué : rien n'est validé
        plan(tls={"outgoing": "dane"}, reputation={"dns": {"mode": "local", "postfix": True, "private": [{"zone": ".", "servers": ["10.0.0.53"]}]}})
    assert plan(tls={"outgoing": "dane"}, reputation={"dns": {"mode": "local", "postfix": True}}).postconf["smtp_dns_support_level"] == "dnssec"


def test_certificate_check_needs_a_host_name():
    with pytest.raises(config.ConfigError, match="adresse IP"):
        plan(smtp={"routes": {"filiale.fr": {"tls": "secure"}}})


@pytest.mark.parametrize("raw", [{"policies": [{"domain": "a.fr", "level": "may", "match": "b.fr"}]}, {"policies": [{"domain": "a.fr x\nb.fr", "level": "may"}]},
                                 {"policies": [{"domain": "a.fr", "level": "may"}, {"domain": "a.fr", "level": "none"}]}, {"cert_targets": ["smtp"]}, {"cert_targets": ["autre"]},
                                 {"require_from": ["a.fr"], "incoming": False}, {"profile": "x"}, {"cert": 3}])
def test_tls_refuses_bad_values(raw):
    with pytest.raises(config.ConfigError):
        tls.validate(raw)


# ------------------------------------------------------------------ certificats

@pytest.fixture
def pki():
    x509 = pytest.importorskip("cryptography.x509")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    now = datetime.datetime.now(datetime.timezone.utc)

    def make(name, issuer=None, days=90, ca=False):
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer[0].subject if issuer else subject).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=400)).not_valid_after(now + datetime.timedelta(days=days))
                .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True).add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
                .sign(issuer[1] if issuer else key, hashes.SHA256()))
        return cert, key
    root = make("Racine", ca=True)
    middle = make("Intermediaire", root, ca=True)
    leaf = make("mx.exemple.fr", middle)
    pem = lambda c: certs.pem([c[0]])  # noqa: E731
    encrypted = leaf[1].private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b"x")).decode()
    return SimpleNamespace(make=make, pem=pem, key=lambda c: certs.key_pem(c[1]), root=root, middle=middle, leaf=leaf, encrypted=encrypted)


def test_import_orders_the_chain_and_matches_the_key(pki):
    shuffled = pki.pem(pki.root) + pki.pem(pki.leaf) + pki.pem(pki.middle)
    chain, key = certs.check_pair(shuffled, pki.key(pki.leaf), importing=True)
    assert chain == pki.pem(pki.leaf) + pki.pem(pki.middle) + pki.pem(pki.root) and key == pki.key(pki.leaf)
    info = certs.describe(chain, "mx.exemple.fr", bundle=Path("/nonexistent"))
    assert info["days_left"] in (89, 90) and info["covers_host"] and not info["self_signed"] and not info["trusted"] and len(info["chain"]) == 2
    assert certs.describe(pki.pem(pki.leaf), "autre.fr")["covers_host"] is False


def test_import_refusals_explain_what_to_do(pki):
    other = pki.make("autre.fr")
    for cert, key, words in ((pki.pem(pki.leaf), pki.key(other), "ne correspond pas"), (pki.pem(pki.leaf), pki.encrypted, "mot de passe"), ("bonjour", "", "Aucun certificat"),
                             (pki.pem(pki.leaf), "bonjour", "Aucune clé"), (pki.pem(pki.leaf) + pki.pem(other), "", "chaîne contient"), (pki.pem(pki.make("vieux.fr", days=-2)), "", "expiré"),
                             ("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----", "", "illisible"), ("x" * (certs.MAX_PEM + 1), "", "64 Ko")):
        with pytest.raises(certs.CertError, match=words):
            certs.check_pair(cert, key, importing=True)


def test_an_expired_certificate_never_blocks_the_other_settings(pki):
    old = pki.make("mx.exemple.fr", days=-2)
    cfg = tls.validate({"cert": pki.pem(old), "key": pki.key(old), "cert_targets": ["smtp"]})
    assert cfg["cert_targets"] == ["smtp"] and tls.validate(cfg) == cfg


def test_certificate_is_installed_per_service_and_removed_cleanly(pki, tmp_path, monkeypatch):
    files = {name: (tmp_path / f"{name}.crt", tmp_path / f"{name}.key", *rest[2:]) for name, rest in tls.FILES.items()}
    monkeypatch.setattr(tls, "FILES", files)
    raw = {"cert": pki.pem(pki.leaf) + pki.pem(pki.middle), "key": pki.key(pki.leaf), "cert_targets": ["smtp", "console"]}
    p = plan(tls=raw)
    assert text(p, str(files["console"][0])) == raw["cert"] and p.files[str(files["smtp"][1])].mode == 0o600 and p.files[str(files["console"][1])].owner == "root:spambuntu"
    assert p.restart["spambuntu-webui.service"] == [str(files["console"][0])] and str(files["portal"][0]) not in p.files
    files["console"][0].write_text(raw["cert"])                                                            # déjà en place, puis service décoché
    p = plan(tls={**raw, "cert_targets": ["smtp"]})
    new = text(p, str(files["console"][0]))
    assert new != raw["cert"] and certs.describe(new)["self_signed"] and certs.matches(certs.load_chain(new)[0], certs.load_key(text(p, str(files["console"][1]))))
    with pytest.raises(config.ConfigError, match="Aucune clé privée"):
        plan(tls={**raw, "key": ""})


def test_signing_request_key_is_used_when_the_certificate_comes_back(pki, tmp_path, monkeypatch):
    monkeypatch.setattr(tls, "PENDING_KEY", tmp_path / "pending.key")
    monkeypatch.setattr(ctl, "CSR_FILE", tmp_path / "request.csr")
    result = ctl.make_csr(["mx.exemple.fr", "*.exemple.fr"], "Société", "FR", "ec")
    assert result["ok"] and "BEGIN CERTIFICATE REQUEST" in result["csr"] and (tmp_path / "pending.key").stat().st_mode & 0o777 == 0o600 and "PRIVATE" not in json.dumps(result)
    (tmp_path / "pending.key").write_text(pki.key(pki.leaf))
    assert tls.validate({"cert": pki.pem(pki.leaf)})["key"] == pki.key(pki.leaf)                           # aucune clé fournie
    assert tls.validate({"cert": pki.pem(pki.leaf), "key": pki.key(pki.make("ancienne.fr"))})["key"] == pki.key(pki.leaf)       # clé enregistrée périmée
    assert tls.validate({"cert": pki.pem(pki.make("sans.rapport.fr"))})["key"] == ""
    for bad in ([], ["a b"], ["x.fr"] * 0 + [f"h{i}.fr" for i in range(21)]):
        with pytest.raises((ctl.ToolError, config.ConfigError)):
            ctl.make_csr(bad, "", "", "ec")


def test_expiring_certificates_are_reported_once_a_day(tmp_path):
    sent = []
    report = {"certificates": [{"service": "smtp", "present": True, "days_left": 12, "subject": "CN=x", "sha256": "ab"}, {"service": "console", "present": True, "days_left": 300},
                               {"service": "portal", "present": False}]}
    emit = lambda engine, kind, **f: sent.append((engine, kind, f["detail"]["service"]))  # noqa: E731
    assert [c["service"] for c in ctl.watch(report, 1000, tmp_path / "w.json", emit)] == ["smtp"] and ctl.watch(report, 2000, tmp_path / "w.json", emit) == []
    ctl.watch(report, 1000 + 86400, tmp_path / "w.json", emit)
    assert sent == [("tls", "certificate", "smtp")] * 2


# ------------------------------------------------------------------ réputation

def test_reputation_files_only_hold_differences():
    p = plan(reputation={"lists": {"mailspike": {"enabled": False}, "spamhaus": {"weight": 0.5}}, "custom": [{"zone": "bl.exemple.net", "kind": "ip", "points": 3, "codes": ["127.0.0.2"]}]})
    rbl = p.files["/etc/rspamd/local.d/rbl.conf"]
    assert '"mailspike" { enabled = false; }' in rbl.text and "spamhaus" not in rbl.text and '"127%.0%.0%.2"' in rbl.text and rbl.mode == 0o640
    assert '"RBL_SPAMHAUS_SBL" { weight = 2; }' in text(p, "/etc/rspamd/local.d/rbl_group.conf") and p.files["/etc/rspamd/local.d/surbl_group.conf"] is None
    p = plan(reputation={"dqs_enabled": True, "dqs_key": "a" * 26})
    assert "a" * 26 + ".zen.dq.spamhaus.net" in text(p, "/etc/rspamd/local.d/rbl.conf") and "ZRD_FRESH_DOMAIN" in text(p, "/etc/rspamd/local.d/surbl_group.conf")
    assert "a" * 26 not in json.dumps(p.postconf)


def test_resolver_choices():
    unbound = text(plan(), rep.UNBOUND_CONF)
    assert "interface: 127.0.0.10" in unbound and plan().files[rep.POSTFIX_RESOLV] is None and plan().files["/etc/rspamd/override.d/options.inc"] is None
    p = plan(reputation={"dns": {"mode": "local", "postfix": True, "private": [{"zone": "corp.exemple.fr.", "servers": ["10.0.0.53", "10.0.0.54:5353"]}]}})
    assert 'nameserver = ["127.0.0.10:53"]' in text(p, "/etc/rspamd/override.d/options.inc") and "trust-ad" in text(p, rep.POSTFIX_RESOLV)
    assert 'domain-insecure: "corp.exemple.fr"' in text(p, rep.UNBOUND_CONF) and "forward-addr: 10.0.0.54@5353" in text(p, rep.UNBOUND_CONF)
    everything = text(plan(reputation={"dns": {"mode": "local", "private": [{"zone": ".", "servers": ["10.0.0.53"]}]}}), rep.UNBOUND_CONF)
    assert 'module-config: "iterator"' in everything and "domain-insecure" not in everything
    assert rep.validate({"dns": {"mode": "system", "postfix": True}})["dns"]["postfix"] is False


@pytest.mark.parametrize("raw", [
    {"lists": {"inconnue": {}}}, {"lists": {"spamhaus": {"weight": 50}}}, {"custom": [{"zone": "bl.test\"; x"}]}, {"custom": [{"zone": "bl.test", "codes": ["127.255.255.254"]}]},
    {"custom": [{"zone": "bl.test", "codes": ["10.0.0.1"]}]}, {"custom": [{"zone": "bl.test"}, {"zone": "bl.test", "points": 5}]}, {"dqs_key": "clé avec espace"}, {"dns": {"mode": "servers"}},
    {"dns": {"servers": ["8.8.8.8:99999"]}}, {"dns": {"private": [{"zone": "a\nserver:", "servers": ["10.0.0.1"]}]}}, {"dns": {"private": [{"zone": "a.fr", "servers": []}]}},
    {"countries": [{"value": "RUS", "mode": "score"}]}, {"countries": [{"value": "RU", "mode": "score"}, {"value": "ru", "mode": "tag"}]}, {"asns": [{"value": "AS0", "mode": "tag"}]},
    {"age": {"server": "http://rdap.test/"}}, {"age": {"wait": 30}}, {"age": {"mode": "score", "tiers": []}}, {"age": {"action": "tag", "action_days": 90}},
    {"age": {"tiers": [{"days": 7, "points": 1}, {"days": 7, "points": 2}]}}, {"bayes": {"spam_threshold": 1}}, {"neural": "oui"},
])
def test_reputation_refuses_bad_values(raw):
    with pytest.raises(config.ConfigError):
        rep.validate(raw)


def test_reputation_symbols_are_declared():
    declared = json.loads((ROOT / "appliance/mail/symbols.d/reputation.json").read_text())
    lua = (ROOT / "appliance/reputation/rspamd/spambuntu_reputation.lua").read_text()
    assert {spec[2] for spec in smtp.CHECKS.values()} <= set(declared)
    for name in set(__import__("re").findall(r"SPAMBUNTU_(?:POLICY_[A-Z]+_REP|NEW_DOMAIN|FIRST_CONTACT|COUNTRY|ASN|RATELIMIT)\b", lua)):
        assert name in declared, name


def test_lua_library():
    lua = shutil.which("lua5.1") or shutil.which("luajit")
    if not lua:
        pytest.skip("lua5.1 absent")
    r = subprocess.run([lua, str(ROOT / "tests/lua/reputation_lib_test.lua"), str(ROOT / "appliance/reputation/rspamd/reputation_lib.lua")], capture_output=True, text=True)
    assert r.returncode == 0 and r.stdout.strip() == "ok", r.stderr


# ------------------------------------------------------------------ application, retour arrière

class Service(mail.Applier):
    """Applier dont la passerelle « répond » selon un scénario."""
    def __init__(self, answers, **kw):
        super().__init__(**kw)
        self.answers = list(answers)

    def _serving(self, timeout):
        return self.answers.pop(0)


def test_a_gateway_that_stops_answering_goes_back_to_the_previous_configuration(tmp_path):
    overlay = config.build_overlay(tmp_path / "c", tmp_path / "s", {"smtp": smtp.validate({})})
    Service([False], root=tmp_path, run=FakeRun(), overlay=overlay).apply(MAIL)
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    run = FakeRun()
    strict = config.build_overlay(tmp_path / "c", tmp_path / "s", {"smtp": smtp.validate(smtp.profile("strict"))})
    with pytest.raises(mail.MailError, match="précédente a été rétablie"):
        Service([True, False], root=tmp_path, run=run, overlay=strict).apply(MAIL)
    assert {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()} == before
    reloads = [c for c in run.calls if c[:2] == ["systemctl", "reload-or-restart"]]
    assert reloads == [["systemctl", "reload-or-restart", u] for u in ("rspamd", "postfix", "rspamd", "postfix")]


def test_a_table_postfix_cannot_read_is_refused_before_any_reload(tmp_path):
    class Run(FakeRun):
        def __call__(self, cmd, **kw):
            r = super().__call__(cmd, **kw)
            return subprocess.CompletedProcess(cmd, 1, "", "warning: Unmatched (") if cmd[0] == "postmap" and "helo" in cmd[3] else r
    run = Run()
    with pytest.raises(mail.MailError, match="helo.regexp"):
        mail.Applier(root=tmp_path, run=run, overlay=config.build_overlay(tmp_path / "c", tmp_path / "s")).apply(MAIL)
    assert not any(c[0] == "systemctl" for c in run.calls)


def test_ipv6_trusted_networks_use_the_syntax_of_postfix():
    cfg = mail.validate({**MAIL, "trusted_networks": ["2001:db8::/32", "10.0.0.0/8"]})
    assert mail.render(cfg)["postconf"]["mynetworks"] == "127.0.0.0/8, [::1]/128, [2001:db8::]/32, 10.0.0.0/8"


# ------------------------------------------------------------------ outils

LOG = """2026-12-25T10:00:01.000000+00:00 mx postfix/postscreen[1]: PREGREET 14 after 0.02 from [203.0.113.1]:4000: EHLO x
2026-12-25T10:00:02.000000+00:00 mx postfix/postscreen[1]: NOQUEUE: reject: RCPT from [203.0.113.1]:4000: 550 5.5.1 Protocol error; from=<a@b.c>, to=<m@exemple.fr>, proto=ESMTP, helo=<x>
2026-12-25T10:00:03.000000+00:00 mx postfix/postscreen[1]: DNSBL rank 3 for [203.0.113.2]:4000
2026-12-25T10:00:04.000000+00:00 mx postfix/smtpd[1]: NOQUEUE: reject: RCPT from unknown[2001:db8::5]: 550 5.7.1 <exemple.fr>: Helo command rejected: You are not allowed; from=<a@b.c> to=<m@exemple.fr>
2026-12-25T10:00:05.000000+00:00 mx postfix/smtpd[1]: NOQUEUE: reject: RCPT from h.test[203.0.113.1]: 550 5.1.1 <z@exemple.fr>: Recipient address rejected: User unknown in relay recipient table; from=<a@b.c>
2026-12-25T10:00:06.000000+00:00 mx postfix/smtpd[1]: warning: Connection rate limit exceeded: 61 from h.test[203.0.113.1] for service smtp
2026-12-20T10:00:06.000000+00:00 mx postfix/smtpd[1]: warning: Connection rate limit exceeded: 61 from h.test[203.0.113.9] for service smtp
2026-12-25T10:00:07.000000+00:00 mx postfix/smtpd[1]: connect from h.test[203.0.113.1]
"""


def test_connection_activity_is_counted_by_cause(tmp_path):
    (tmp_path / "mail.log").write_text(LOG)
    now = datetime.datetime(2026, 12, 25, 11, tzinfo=datetime.timezone.utc).timestamp()
    __import__("os").utime(tmp_path / "mail.log", (now, now))
    report = ctl.activity(24, now, tmp_path / "mail.log", tmp_path / "rspamd.log")
    assert {r["key"]: r["count"] for r in report["rows"]} == {"pregreet": 1, "protocol_refused": 1, "dnsbl": 1, "helo": 1, "recipient": 1, "rate": 1}
    assert next(r for r in report["rows"] if r["key"] == "helo")["clients"] == [{"ip": "2001:db8::5", "count": 1}]


@pytest.mark.parametrize("zone, answer, test, level", [
    ("zen.spamhaus.org", ["127.0.0.2"], True, "ok"), ("zen.spamhaus.org", ["127.255.255.254"], True, "error"), ("multi.uribl.com", ["127.0.0.1"], True, "error"),
    ("list.dnswl.org", ["127.0.0.255"], True, "error"), ("bl.test", ["93.184.216.34"], True, "error"), ("bl.test", [], True, "warn"), ("bl.test", [], False, "ok"),
])
def test_list_answers_are_interpreted(zone, answer, test, level):
    assert ctl.interpret(zone, answer, test)[0] == level


def test_bayes_reset_only_touches_its_own_keys():
    calls = []

    def redis(*args):
        calls.append(args)
        if args[0] == "--scan":
            return "RS_123\nRS_456\nRS_autre\n" if "RS_*" in args else "learned_ids\n"
        return "version\n2\nlearns_spam\n7\nlearns_ham\n9\n"
    assert ctl.bayes_state(redis) == {"ok": True, "spam": 7, "ham": 9, "tokens": 3}
    ctl.bayes_reset(redis)
    removed = [a for c in calls if c[0] == "UNLINK" for a in c[1:]]
    assert set(removed) == {"RS_123", "RS_456", "RS", "RS_z", "BAYES_SPAM_keys", "BAYES_HAM_keys", "learned_ids"}


def test_internal_servers_must_stay_reachable_with_the_local_resolver(monkeypatch):
    known = {"local": {"mx.public.fr"}, "system": {"mx.public.fr", "mail.corp.local"}}
    monkeypatch.setattr(ctl, "_resolves", lambda resolver, host: host in known[resolver])
    assert ctl.lost_hosts(["mx.public.fr", "mail.corp.local", "10.0.0.5", "inconnu.test"], "local", "system") == ["mail.corp.local"]


def test_relay_test_reports_each_step(tmp_path):
    code = (ROOT / "tools/bench/fakesmtp.py").read_text().replace('("127.0.0.1", 2525)', '("127.0.0.1", 0)').replace(".serve_forever()", "")
    ns = {}
    exec(compile(code.replace("socketserver.ThreadingTCPServer((", "SERVER = socketserver.ThreadingTCPServer(("), "fakesmtp", "exec"), ns)
    __import__("threading").Thread(target=ns["SERVER"].serve_forever, daemon=True).start()
    port = ns["SERVER"].server_address[1]
    steps = {s["name"]: s["level"] for s in ctl.relay_test(f"127.0.0.1:{port}", "exemple.fr", "inconnu@exemple.fr")["steps"]}
    assert steps["Connexion"] == "ok" and steps["TLS"] == "warn" and steps["Destinataire inconnu@exemple.fr"] == "error" and steps["Destinataire inexistant"] == "warn"
    assert ctl.relay_test(f"127.0.0.1:{port}", "exemple.fr", tls="encrypt")["reachable"] is False
    ns["SERVER"].shutdown()
    ns["SERVER"].server_close()
    assert ctl.relay_test(f"127.0.0.1:{port}", "exemple.fr")["steps"][-1]["level"] == "error"


def test_tool_refuses_to_run_without_root(capsys, monkeypatch):
    monkeypatch.setattr(ctl.os, "geteuid", lambda: 1000)
    assert ctl.main(["bayes"]) == 0 and "root" in json.loads(capsys.readouterr().out)["error"]
    with pytest.raises(SystemExit):
        ctl.main(["relay-test", "--server", "a", "--domain", "b", "--tls", "; id"])


def test_config_program_uses_a_single_copy_of_its_classes():
    """Lancé comme programme, le module ne doit pas exister en double : les fichiers rendus par les sections ne seraient plus reconnus."""
    r = subprocess.run([sys.executable, "-I", str(ROOT / "appliance/config/spambuntu_config.py"), "validate", "smtp"], input='{"banner": "$x"}', capture_output=True, text=True)
    assert r.returncode == 1 and r.stderr.startswith("Erreur : Bannière")


def test_ipv4_is_preferred_when_only_ipv4_addresses_are_declared():
    def preference(*addresses):
        cfg = smtp.validate({})
        ctx = config.Context(mail=MAIL, sections={"smtp": cfg, "auth": {"gateway_addresses": list(addresses)}}, postconf={})
        return smtp.render(cfg, ctx).postconf["smtp_address_preference"]
    assert (preference(), preference("203.0.113.9"), preference("203.0.113.9", "2001:db8::1")) == ("any", "ipv4", "any")
