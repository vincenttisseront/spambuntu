"""Contrôle DNS : SPF, DKIM, DMARC, MX, MTA-STS, TLS-RPT, BIMI, pannes et enregistrements hostiles."""
import ipaddress
import time

import pytest

import spambuntu_dnscheck as dns

D = "exemple.fr"


def resolver(zone, **kw):
    def lookup(name, rtype):
        value = zone.get(name, {}).get(rtype, [])
        if value == "panne":
            raise dns.DnsError("pas de réponse")
        return value
    return dns.Resolver(lookup=lookup, **kw)


def txt(*records):
    return {"TXT": list(records)}


def check(function, zone, **ctx):
    ctx.setdefault("gateway_ips", [ipaddress.ip_address(i) for i in ctx.pop("gateway", [])])
    return function(D, resolver(zone), ctx)


def said(result):
    return " ".join(p["text"] for p in result["points"]).replace("\u00a0", " ")


# ------------------------------------------------------------------ SPF

def test_spf_counts_every_nested_lookup():
    zone = {D: {**txt("v=spf1 include:_spf.a.fr a mx ip4:192.0.2.0/24 -all"), "A": ["192.0.2.1"], "MX": ["10 mx.exemple.fr."]},
            "_spf.a.fr": txt("v=spf1 include:_b.a.fr exists:%{i}.a.fr ~all"), "_b.a.fr": txt("v=spf1 ip4:198.51.100.0/24 ~all")}
    spf = dns.Spf(resolver(zone), D)
    assert spf.lookups == 5 and spf.errors == [] and spf.all == "-" and spf.tree[0]["cost"] == 3
    result = check(dns.check_spf, zone)
    assert result["level"] == "ok" and "5 requêtes" in said(result) and result["recommended"] == []


def test_spf_over_the_limit_is_an_error():
    zone = {D: txt("v=spf1 " + " ".join(f"include:i{i}.fr" for i in range(11)) + " -all"), **{f"i{i}.fr": txt("v=spf1 ip4:192.0.2.1 -all") for i in range(11)}}
    result = check(dns.check_spf, zone)
    assert result["level"] == "error" and result["lookups"] == 11 and "permerror" in said(result)


def test_spf_recommendation_fixes_the_record():
    zone = {D: {**txt("v=spf1 include:absent.fr ptr ip4:300.1.1.1 blabla ip4:192.0.2.0/24 +all"), "MX": []}}
    result = check(dns.check_spf, zone, emits=True, gateway=["203.0.113.9"])
    assert result["recommended"][0]["value"] == "v=spf1 ip4:192.0.2.0/24 ip4:203.0.113.9 ~all"
    assert "monde entier" in said(result) and "n'est pas autorisée" in said(result) and "absent.fr" in said(result)


@pytest.mark.parametrize("record,expected", [
    ("v=spf1 ip4:203.0.113.0/24 -all", "pass"), ("v=spf1 a:gw.fr -all", "pass"), ("v=spf1 mx -all", "pass"), ("v=spf1 include:inc.fr ?all", "pass"),
    ("v=spf1 redirect=inc.fr", "pass"), ("v=spf1 -ip4:203.0.113.9 +ip4:203.0.113.0/24 -all", "fail"), ("v=spf1 ~all", "softfail"), ("v=spf1 a:gw.fr/16", "pass"),
    ("v=spf1 +all", "neutral"), ("v=spf1", "neutral"), ("v=spf1 include:boucle.fr -all", "fail"),
])
def test_spf_evaluation(record, expected):
    zone = {D: {**txt(record), "MX": ["10 gw.fr."]}, "gw.fr": {"A": ["203.0.113.9"]}, "inc.fr": txt("v=spf1 ip4:203.0.113.9 -all"), "boucle.fr": txt("v=spf1 include:boucle.fr -all")}
    assert dns.Spf(resolver(zone), D).result(ipaddress.ip_address("203.0.113.9")) == expected


def test_hostile_spf_records_stay_bounded():
    wide = {f"n{i}.fr": txt("v=spf1 " + " ".join(f"include:n{j}.fr" for j in range(60)) + " -all") for i in range(60)}
    started = time.monotonic()
    spf = dns.Spf(resolver({D: txt("v=spf1 include:n0.fr -all"), **wide}), D)
    assert spf.nodes <= dns.MAX_NODES and time.monotonic() - started < 5
    assert dns.Spf(resolver({D: txt("v=spf1 " + "x" * 5000)}), D).errors
    assert dns.Spf(resolver({D: txt("v=spf1 include:" + "a." * 200 + "fr include:%{d}.fr a:-- mx:.. -all")}), D).record


def test_missing_and_multiple_spf():
    assert check(dns.check_spf, {}, emits=True, gateway=["2001:db8::1"])["recommended"][0]["value"] == "v=spf1 ip6:2001:db8::1 ~all"
    result = check(dns.check_spf, {D: txt("v=spf1 -all", "v=spf1 mx ~all")})
    assert result["level"] == "error" and "un seul est permis" in said(result) and result["recommended"] == []


# ------------------------------------------------------------------ DKIM

KEY = {"domain": D, "selector": "gw", "type": "rsa", "public": "ABCD", "state": "active"}


@pytest.mark.parametrize("records,level,text", [
    (["v=DKIM1; k=rsa; p=AB CD"], "ok", "identique"), (["v=DKIM1; p=ABCD"], "ok", "identique"), (["v=DKIM1; p=ABCD; t=y"], "ok", "mode test"),
    (["v=DKIM1; k=rsa; p=XXXX"], "error", "n'est pas celle"), (["v=DKIM1; k=ed25519; p=ABCD"], "error", "n'est pas celle"), (["v=DKIM1; p="], "error", "révoquée"),
    ([], "error", "rien n'est publié"), (["v=DKIM1; p=ABCD", "v=DKIM1; p=ABCD"], "error", "gardez-en un seul"), ("panne", "warn", "pas de réponse"),
])
def test_dkim_comparison(records, level, text):
    result = check(dns.check_dkim, {f"gw._domainkey.{D}": {"TXT": records}}, keys=[KEY])
    assert result["level"] == level and text in said(result)
    assert bool(result["recommended"]) == (level == "error")


def test_dkim_without_key_depends_on_what_the_gateway_does():
    assert check(dns.check_dkim, {})["level"] == "off"
    result = check(dns.check_dkim, {f"selector1._domainkey.{D}": txt("v=DKIM1; p=AAAA")}, emits=True)
    assert result["level"] == "warn" and "sans le signer" in said(result) and "selector1" in said(result)


# ------------------------------------------------------------------ DMARC

READY = {D: {"total": 5000, "rate": 99.2, "days": 20}}


@pytest.mark.parametrize("record,rates,level,recommended", [
    (None, {}, "error", "v=DMARC1; p=none; rua=mailto:dmarc@exemple.fr"),
    ("v=DMARC1; p=none", READY, "warn", "v=DMARC1; p=none; rua=mailto:dmarc@exemple.fr"),
    ("v=DMARC1; p=none; rua=mailto:a@exemple.fr", {}, "warn", None),
    ("v=DMARC1; p=none; rua=mailto:a@exemple.fr", READY, "warn", "v=DMARC1; p=quarantine; pct=25; rua=mailto:a@exemple.fr"),
    ("v=DMARC1; p=quarantine; pct=25; adkim=s; rua=mailto:a@exemple.fr", READY, "warn", "v=DMARC1; p=quarantine; adkim=s; rua=mailto:a@exemple.fr"),
    ("v=DMARC1; p=quarantine; rua=mailto:a@exemple.fr", READY, "ok", "v=DMARC1; p=reject; rua=mailto:a@exemple.fr"),
    ("v=DMARC1; p=quarantine; rua=mailto:a@exemple.fr", {D: {"total": 5000, "rate": 80, "days": 20}}, "ok", None),
    ("v=DMARC1; p=reject; rua=mailto:a@exemple.fr", {}, "ok", None),
    ("v=DMARC1; p=bloque; rua=mailto:a@exemple.fr", {}, "error", None),
    ("v=DMARC1; p=reject; pct=200; rua=http://x", {}, "error", None),
])
def test_dmarc_progression(record, rates, level, recommended):
    result = check(dns.check_dmarc, {f"_dmarc.{D}": txt(record)} if record else {}, rates=rates)
    assert result["level"] == level, said(result)
    assert (result["recommended"][0]["value"] if result["recommended"] else None) == recommended


def test_dmarc_external_reports_need_an_authorisation():
    zone = {f"_dmarc.{D}": txt("v=DMARC1; p=reject; rua=mailto:x@prestataire.com")}
    assert "autorisation" in said(check(dns.check_dmarc, zone))
    zone[f"{D}._report._dmarc.prestataire.com"] = txt("v=DMARC1")
    assert "autorisation" not in said(check(dns.check_dmarc, zone))


def test_dmarc_is_inherited_from_the_organisational_domain():
    result = dns.check_dmarc("news.exemple.fr", resolver({"_dmarc.exemple.fr": txt("v=DMARC1; p=reject; sp=none; rua=mailto:a@exemple.fr")}), {})
    assert result["policy"] == "none" and "héritée de exemple.fr" in said(result)


# ------------------------------------------------------------------ MX et options

def test_mx_bypass_is_reported():
    zone = {D: {"MX": ["10 gw.exemple.fr.", "50 ancien.fr."]}, "gw.exemple.fr": {"A": ["203.0.113.9"]}, "ancien.fr": {"A": ["192.0.2.1"]}}
    result = check(dns.check_mx, zone, hostname="gw.exemple.fr", gateway=["203.0.113.9"])
    assert result["level"] == "error" and "ancien.fr (priorité 50)" in said(result)
    zone[D]["MX"] = ["10 public.fr."]
    zone["public.fr"] = {"A": ["203.0.113.9"]}
    assert check(dns.check_mx, zone, hostname="gw.exemple.fr", gateway=["203.0.113.9"])["level"] == "ok"       # même adresse, autre nom
    assert "ne désigne la passerelle" in said(check(dns.check_mx, zone, hostname="gw.exemple.fr"))
    assert check(dns.check_mx, {}, hostname="gw.exemple.fr")["level"] == "error"


def test_mta_sts_policy_must_cover_the_mx():
    zone = {D: {"MX": ["10 gw.exemple.fr."]}, f"_mta-sts.{D}": txt("v=STSv1; id=2026")}
    policy = lambda text: (lambda domain, r: text)  # noqa: E731
    assert check(dns.check_mta_sts, zone, fetch=policy("version: STSv1\nmode: enforce\nmx: *.exemple.fr\nmax_age: 1"))["level"] == "ok"
    assert "ne couvre pas gw.exemple.fr" in said(check(dns.check_mta_sts, zone, fetch=policy("version: STSv1\nmode: enforce\nmx: autre.fr")))
    assert check(dns.check_mta_sts, zone, fetch=policy("<html>"))["level"] == "error"
    assert "introuvable" in said(check(dns.check_mta_sts, zone))                                  # mta-sts.exemple.fr n'existe pas
    zone[f"mta-sts.{D}"] = {"A": ["10.0.0.5"]}
    assert "adresse interne" in said(check(dns.check_mta_sts, zone))
    assert check(dns.check_mta_sts, {D: {"MX": ["10 gw.exemple.fr."]}})["recommended"][1]["value"].splitlines()[2] == "mx: gw.exemple.fr"


def test_tls_rpt_and_bimi():
    assert check(dns.check_tls_rpt, {})["level"] == "off"
    assert check(dns.check_tls_rpt, {f"_smtp._tls.{D}": txt("v=TLSRPTv1; rua=mailto:t@exemple.fr")})["level"] == "ok"
    assert check(dns.check_tls_rpt, {f"_smtp._tls.{D}": txt("v=TLSRPTv1; rua=x")})["level"] == "error"
    assert check(dns.check_bimi, {})["recommended"] == []
    strict = {f"_dmarc.{D}": txt("v=DMARC1; p=reject")}
    assert check(dns.check_bimi, strict)["recommended"]
    assert check(dns.check_bimi, {**strict, f"default._bimi.{D}": txt("v=BIMI1; l=https://e.fr/l.svg; a=https://e.fr/c.pem")})["level"] == "ok"


# ------------------------------------------------------------------ ensemble

def test_run_survives_a_dead_dns_and_a_deadline():
    ctx = {"hostname": "gw.exemple.fr", "gateway_addresses": [], "emits": True, "keys": []}
    result = dns.run([D, "b.fr"], ctx, dns.Resolver(lookup=lambda n, t: (_ for _ in ()).throw(dns.DnsError("muet"))))
    checks = result["domains"][D]["checks"]
    assert [c["key"] for c in checks] == [c[0] for c in dns.CHECKS] and all(c["level"] in ("warn", "off") for c in checks)
    late = dns.run([D], ctx, resolver({}, total=-1))
    assert "Délai dépassé" in said(late["domains"][D]["checks"][0])


def test_org_domain_with_and_without_the_public_suffix_list(monkeypatch, tmp_path):
    for content in (None, "// commentaire\nfr\ngouv.fr\nuk\nco.uk\n*.ck\n!www.ck\n"):
        dns._suffixes.cache_clear()
        path = tmp_path / "psl"
        if content:
            path.write_text(content)
        monkeypatch.setattr(dns, "PSL_FILE", path)
        assert dns.org_domain("a.b.exemple.fr") == "exemple.fr" and dns.org_domain("x.impots.gouv.fr") == "impots.gouv.fr" and dns.org_domain("a.b.co.uk") == "b.co.uk"
        if content:
            assert dns.org_domain("a.b.c.ck") == "b.c.ck" and dns.org_domain("a.www.ck") == "www.ck"
    dns._suffixes.cache_clear()


def test_reverse_names_must_be_confirmed():
    zone = {"9.113.0.203.in-addr.arpa": {"PTR": ["mail.google.com."]}, "10.113.0.203.in-addr.arpa": {"PTR": ["mx.vrai.fr."]}, "mx.vrai.fr": {"A": ["203.0.113.10"]},
            "11.113.0.203.in-addr.arpa": {"PTR": ["<script>.fr."]}}
    r = resolver(zone)
    assert r.reverse("203.0.113.9") == ("mail.google.com", False) and r.reverse("203.0.113.10") == ("mx.vrai.fr", True) and r.reverse("203.0.113.11") == ("", False)


# ------------------------------------------------------------------ envoi direct

IP = "93.184.216.34"
REVERSE = "34.216.184.93"
GOOD_HOST = {"gmail.com": {"MX": ["20 alt.gmail.test.", "5 mx.gmail.test."]}, "mx.gmail.test": {"A": ["192.0.2.25"]},
             "mail.exemple.fr": {"A": [IP]}, f"{REVERSE}.in-addr.arpa": {"PTR": ["mail.exemple.fr."]}}


def sending(over=None, probe=lambda address: "220 ok", **ctx):
    ctx = {"hostname": "mail.exemple.fr", "gateway_addresses": [IP], "emits": True, "probe": probe, **ctx}
    return dns.run([], ctx, resolver({**GOOD_HOST, **(over or {})}))["sending"]


def levels(result):
    return {c["key"]: c["level"] for c in result["checks"]}


def test_direct_sending_is_checked_only_when_the_gateway_delivers_itself():
    seen = []
    assert levels(sending(probe=lambda a: seen.append(a) or "220 ok")) == {"port25": "ok", "ptr": "ok", "blocklists": "ok"} and seen == ["192.0.2.25"]
    assert sending(relay="smtp.operateur.fr") is None and sending(emits=False) is None


@pytest.mark.parametrize("over, ctx, key, level, text", [
    ({f"{REVERSE}.in-addr.arpa": {}}, {}, "ptr", "error", "n'a pas de nom inverse"),
    ({f"{REVERSE}.in-addr.arpa": {"PTR": ["faux.test."]}}, {}, "ptr", "error", "ne mène pas à cette adresse"),
    ({f"{REVERSE}.in-addr.arpa": {"PTR": ["autre.fr."]}, "autre.fr": {"A": [IP]}}, {}, "ptr", "warn", "autre.fr, pas mail.exemple.fr"),
    ({"mail.exemple.fr": {"A": ["192.0.2.1"]}}, {}, "ptr", "error", "ne mène pas à"),
    ({}, {"gateway_addresses": ["10.0.0.4"]}, "ptr", "error", "Adresse publique"),
    ({}, {"hostname": "passerelle"}, "ptr", "error", "n'est pas complet"),
    ({f"{REVERSE}.zen.spamhaus.org": {"A": ["127.0.0.11"]}}, {}, "blocklists", "error", "demandez son retrait"),
    ({f"{REVERSE}.zen.spamhaus.org": {"A": ["127.255.255.254"]}}, {}, "blocklists", "warn", "refuse de répondre"),
    ({f"{REVERSE}.in-addr.arpa": {"PTR": "panne"}}, {}, "ptr", "warn", "Non vérifié"),
])
def test_direct_sending_problems(over, ctx, key, level, text):
    result = sending(over, **ctx)
    assert levels(result)[key] == level and text in said(next(c for c in result["checks"] if c["key"] == key))


def test_a_closed_port_25_is_an_error():
    def refused(address):
        raise ConnectionRefusedError("connexion refusée")
    result = sending(probe=refused)
    assert levels(result)["port25"] == "error" and "connexion refusée" in said(result["checks"][0])
    assert levels(sending(probe=lambda a: "554 non"))["port25"] == "error"


def test_blockers_need_spf_and_dkim_but_not_dmarc():
    key = {"domain": D, "selector": "gw", "type": "rsa", "public": "ABC", "state": "active"}
    zone = {**GOOD_HOST, D: {**txt(f"v=spf1 ip4:{IP} -all"), "MX": ["10 mail.exemple.fr."]}, f"gw._domainkey.{D}": txt("v=DKIM1; k=rsa; p=ABC")}
    ctx = {"hostname": "mail.exemple.fr", "gateway_addresses": [IP], "emits": True, "probe": lambda a: "220 ok", "keys": [key]}
    ready = dns.run([D], ctx, resolver(zone))
    assert dns.blockers(ready) == [] and next(c for c in ready["domains"][D]["checks"] if c["key"] == "dmarc")["level"] == "error"
    assert [b.split(" : ")[0] for b in dns.blockers(dns.run([D], {**ctx, "keys": []}, resolver(zone)))] == [f"DKIM de {D}"]
    assert dns.blockers(dns.run([D], ctx, resolver({**zone, D: txt("v=spf1 -all")})))[0].startswith(f"SPF de {D}")
    assert dns.blockers(dns.run([D], ctx, resolver({**zone, D: {"TXT": "panne"}})))[0].startswith(f"SPF de {D} : Non vérifié")
