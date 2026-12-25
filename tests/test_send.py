"""Envoi direct : configuration, clés DKIM, contrôles DNS et pages de l'assistant."""
import json
import subprocess

import pytest

import spambuntu_mail as mail
import spambuntu_send as send
from test_mail import FORM, mailweb  # noqa: F401  (fixture)
from test_webui import auth, web  # noqa: F401  (fixtures)

IP = "93.184.216.34"
BASE = {"hostname": "mail.exemple.fr", "public_ip": IP, "dkim_selector": "sb",
        "domains": [{"name": "exemple.fr", "relay": "interne.exemple.fr"}]}


class FakeDns:
    def __init__(self, **over):
        self.zone = {
            ("mx", "gmail.com"): ["mx.gmail.test"], ("mx", "outlook.com"): ["mx.outlook.test"],
            ("a", "mail.exemple.fr"): [IP], ("ptr", IP): ["mail.exemple.fr"],
            ("txt", "exemple.fr"): [f"v=spf1 ip4:{IP} -all"], ("txt", "sb._domainkey.exemple.fr"): ["v=DKIM1; k=rsa; p=ABC"],
            ("txt", "_dmarc.exemple.fr"): ["v=DMARC1; p=none"], **over}

    def __getattr__(self, kind):
        return lambda name: self.zone.get((kind, name), [])


def checks(dns=None, probe=lambda host: "220 ok"):
    return send.run_checks(mail.validate(BASE), {"exemple.fr": "ABC"}, dns or FakeDns(), probe)


def test_all_checks_pass():
    assert {r["status"] for r in checks()} == {"ok"}


@pytest.mark.parametrize("key,value", [
    (("ptr", IP), ["autre.example"]), (("a", "mail.exemple.fr"), []), (("txt", "exemple.fr"), ["v=spf1 -all"]),
    (("txt", "sb._domainkey.exemple.fr"), ["v=DKIM1; p=XYZ"]),
    (("a", "34.216.184.93.zen.spamhaus.org"), ["127.0.0.11"]),
])
def test_bad_dns_blocks(key, value):
    assert len(send.blocking(checks(_with(key, value)))) == 1


def _with(key, value):
    dns = FakeDns()
    dns.zone[key] = value
    return dns


def test_closed_port_25_blocks_and_missing_dmarc_only_warns():
    def refused(host):
        raise OSError("connexion refusée")
    assert [r["id"] for r in send.blocking(checks(probe=refused))] == ["port25"]
    results = checks(_with(("txt", "_dmarc.exemple.fr"), []))
    assert not send.blocking(results) and [r["status"] for r in results].count("warn") == 1


def test_spf_follows_includes_and_respects_qualifier():
    dns = _with(("txt", "exemple.fr"), ["v=spf1 include:spf.autre.test -all"])
    dns.zone[("txt", "spf.autre.test")] = [f"v=spf1 ip4:{IP}/32 -all"]
    assert send.spf_allows(dns, "exemple.fr", IP)
    assert not send.spf_allows(_with(("txt", "exemple.fr"), [f"v=spf1 -ip4:{IP} +all"]), "exemple.fr", IP)
    assert not send.spf_allows(_with(("txt", "exemple.fr"), ["v=spf1 include:exemple.fr -all"]), "exemple.fr", IP)


@pytest.mark.parametrize("bad", [{"public_ip": "10.0.0.1"}, {"public_ip": "x"}, {"dkim_selector": "../a"},
                                 {"direct_send": True, "hostname": ""}])
def test_validate_rejects(bad):
    with pytest.raises(mail.MailError):
        mail.validate({**BASE, **bad})


def test_render_only_touches_relayhost_when_enabled():
    off = mail.render(mail.validate(BASE))
    assert "relayhost" not in off["postconf"] and "enabled = false" in off["files"]["rspamd-dkim_signing.conf"]
    on = mail.render(mail.validate({**BASE, "direct_send": True}))
    assert on["postconf"]["relayhost"] == "" and 'selector = "sb"' in on["files"]["rspamd-dkim_signing.conf"]


def test_dkim_keys_are_created_once_and_match(tmp_path):
    def run(cmd, **kw):
        return subprocess.run(cmd, capture_output=True, text=True, check=False)
    applier = mail.Applier(root=tmp_path, run=run)
    cfg = mail.validate(BASE)
    applier.ensure_dkim_keys(cfg)
    key = tmp_path / "var/lib/rspamd/dkim/exemple.fr.sb.key"
    first = key.read_bytes()
    applier.ensure_dkim_keys(cfg)
    assert key.read_bytes() == first and key.stat().st_mode & 0o777 == 0o640
    assert send.read_public_keys(tmp_path / "var/lib/spambuntu/mail", ["exemple.fr"], "sb")["exemple.fr"].startswith("MII")


def _request(web):
    return json.loads((web.mail_dir / "mail-request.json").read_text())


def test_wizard_refuses_activation_while_a_check_fails(mailweb):
    post = lambda url, **data: mailweb.client.post(url, data={"csrf_token": mailweb.token, **data})
    post("/messagerie", **FORM)
    post("/envoi/preparer", hostname="mail.exemple.fr", public_ip=IP, dkim_selector="sb")
    assert _request(mailweb)["dkim_selector"] == "sb"
    mailweb.app.config["SEND_CHECKER"] = lambda cfg, keys: [send._result("ptr", "PTR", "fail", "absent")]
    assert "absent" in post("/envoi/activer").get_data(as_text=True)
    assert _request(mailweb)["direct_send"] is False
    mailweb.app.config["SEND_CHECKER"] = lambda cfg, keys: []
    post("/envoi/activer")
    assert _request(mailweb)["direct_send"] is True
    post("/messagerie", **{**FORM, "hostname": "mail.exemple.fr"})         # la page Messagerie conserve ces réglages
    assert _request(mailweb)["direct_send"] is True and _request(mailweb)["public_ip"] == IP


def test_wizard_requires_login_and_csrf(web):
    assert web.client.get("/envoi").status_code == 302
    assert web.client.post("/envoi/activer").status_code in (302, 403)
