"""Réseau réglé depuis la console : lecture stricte, configuration netplan, essai et retour, page. Le vrai réseau est éprouvé par tools/bench/vm_reseau.py."""
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest
import yaml
from test_webui import csrf, login, web  # noqa: F401 (« web » est une fixture)
from test_webui_boxes import admin, node  # noqa: F401

APPLIANCE = Path(__file__).resolve().parents[1] / "appliance"
sys.path.insert(0, str(APPLIANCE / "admin"))
import spambuntu_reseau as net  # noqa: E402

INSTALLER = """network:
  version: 2
  ethernets:
    ens18:
      addresses: [192.0.2.10/24]
      nameservers: {addresses: [192.0.2.53], search: [exemple.fr]}
      routes: [{to: default, via: 192.0.2.1}]
"""
STATIC = {"mode": "static", "address": "192.0.2.20", "prefix": "24", "gateway": "192.0.2.1"}
REQUEST = {"interface": "ens18", "ipv4": STATIC, "ipv6": {"mode": "auto"}, "dns": {"servers": ["192.0.2.53"], "search": ["exemple.fr"]}}


class Host(net.Machine):
    """Machine dans un répertoire : netplan, ip et systemctl simulés."""

    def __init__(self, root, config=INSTALLER, cards=("ens18", "ens19")):
        super().__init__(root, self.fake)
        self.calls, self.fail, self.alive, self.live = [], set(), {"192.0.2.1"}, {"ens18": ["192.0.2.10/24"]}
        self.fake_boot("a")
        for i, name in enumerate(cards):
            d = root / "sys/class/net" / name
            (d / "device").mkdir(parents=True)
            for key, value in (("type", "1"), ("address", f"52:54:00:00:00:0{i}"), ("carrier", "1"), ("speed", "1000")):
                (d / key).write_text(value + "\n")
        for path, text in (("usr/sbin/netplan", ""), ("etc/netplan/50-cloud-init.yaml", config), ("etc/cloud/cloud.cfg.d/README", ""), ("etc/spambuntu/webui.env", "SPAMBUNTU_BIND=0.0.0.0:8443\n")):
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_text(text)
        os.chmod(root / "etc/netplan/50-cloud-init.yaml", 0o640)
        os.utime(root / "etc/netplan/50-cloud-init.yaml", ns=(10 ** 18, 10 ** 18 + 7))

    def fake_boot(self, ident):
        p = self.root / "proc/sys/kernel/random/boot_id"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(ident)

    def merged(self, root):
        out = {}
        for p in sorted((root / "etc/netplan").glob("*.yaml")):
            def merge(a, b):
                for k, v in b.items():
                    a[k] = merge(a[k], v) if isinstance(v, dict) and isinstance(a.get(k), dict) else a[k] + v if isinstance(v, list) and isinstance(a.get(k), list) else v
                return a
            merge(out, yaml.safe_load(p.read_text()) or {})
        return out

    def fake(self, cmd, timeout=0):
        self.calls.append(cmd)
        code, out = 0, ""
        if cmd[:2] in self.fail_list():
            code, out = 1, "refus simulé"
        elif cmd[:2] == ["netplan", "get"]:
            out = yaml.safe_dump(self.merged(self.root))
        elif cmd[:3] == ["netplan", "generate", "--root-dir"]:
            target = Path(cmd[3])
            (target / "run/systemd/network").mkdir(parents=True)
            network = self.merged(target).get("network") or {}
            for name, d in (network.get("wifis") or {}).items():               # comme netplan 1.1 : « password: » seul, réuni, perd WPA3
                (target / "run/netplan").mkdir(exist_ok=True)
                weak = "Spambuntu" in next((target / "etc/netplan").glob("*.yaml")).read_text() and "key-management" not in json.dumps(d)
                (target / f"run/netplan/wpa-{name}.conf").write_text("WPA-PSK" if weak else json.dumps(d, sort_keys=True))
            for kind in ("ethernets", "vlans"):
                for name, d in (network.get(kind) or {}).items():
                    (target / f"run/systemd/network/10-netplan-{name}.network").write_text(json.dumps(d, sort_keys=True))
        elif cmd[:2] == ["systemctl", "is-active"]:
            out = "active" if "networkd" in cmd[2] else "inactive"
        elif cmd[:2] == ["ip", "-j"] and cmd[2] == "address":
            out = json.dumps([{"ifname": n, "addr_info": [{"local": a.split("/")[0], "prefixlen": int(a.split("/")[1]), "scope": "global"} for a in v]} for n, v in self.live.items()])
        elif cmd[:3] == ["ip", "-j", "link"]:
            out = json.dumps([{"ifname": "ens18", "altnames": ["enp6s18"]}, {"ifname": "ens19"}])
        elif cmd[0] == "ip":
            out = "[]"
        return subprocess.CompletedProcess(cmd, code, out, "")

    def fail_list(self):
        return [list(f) for f in self.fail]

    def answers(self, address, name):
        return address in self.alive

    def dns_answers(self, server):
        return True

    def tree(self):
        out = {}
        for n in self.names():
            p = self.root / n
            s = p.stat()
            out[n] = (p.read_bytes(), s.st_mode, s.st_mtime_ns)
        return out


@pytest.fixture
def host(tmp_path, monkeypatch):
    h = Host(tmp_path / "root")
    h.log = []
    monkeypatch.setattr(net, "audit", lambda event, actor, ip, **d: h.log.append((event, actor, d)))
    monkeypatch.setattr(net.time, "sleep", lambda s: None)
    return h


def start(host, request=REQUEST, **more):
    plan = host.prepare(request)
    return net.cmd_try(host, {**request, "mark": plan["mark"], **more}, "admin", "192.0.2.99")


def applied(host, request=REQUEST, address="192.0.2.20/24", **more):
    ident = start(host, request, **more)["id"]
    host.live["ens18"] = [address]
    assert net.cmd_apply(host) == 0
    return ident


# --------------------------------------------------------------------------- lecture

@pytest.mark.parametrize("change,message", [
    ({"address": "192.0.2.300"}, "n'est pas une adresse IPv4"), ({"address": "192.0.2.20\n"}, None), ({"address": "192.0.2.20\nx: y"}, "illisible"), ({"address": "0.0.0.0"}, "ne peut pas être"),
    ({"address": "127.0.0.1"}, "ne peut pas être"), ({"address": "224.0.0.1"}, "ne peut pas être"), ({"address": "255.255.255.255"}, "ne peut pas être"), ({"address": "169.254.1.1"}, "ne peut pas être"),
    ({"address": "192.0.2.0"}, "désigne le réseau"), ({"address": "192.0.2.255"}, "désigne le réseau"), ({"address": "192.0.2.020"}, "n'est pas une adresse"), ({"address": "١٩٢.0.2.1"}, "illisible"), ({"address": None}, "illisible"),
    ({"address": ["192.0.2.20"]}, "illisible"), ({"address": ""}, "à remplir"), ({"prefix": "33"}, "de 8 à 31"), ({"prefix": "32"}, "de 8 à 31"), ({"prefix": "255.255.255.0"}, "de 8 à 31"), ({"prefix": "24 "}, None), ({"prefix": "-1"}, "de 8 à 31"),
    ({"prefix": True}, "illisible"), ({"gateway": "198.51.100.1"}, "n'est pas joignable"), ({"gateway": "192.0.2.20"}, "adresse de cette machine"), ({"gateway": "192.0.2.255"}, "n'est pas joignable"),
    ({"gateway": "routeur"}, "n'est pas une adresse"), ({"gateway": "$(reboot)"}, "n'est pas une adresse"), ({"gateway": ""}, None), ({"mode": "manuel"}, "illisible"), ({"route": "x"}, "illisible")])
def test_adresse_ipv4_relue(change, message):
    if message is None:
        assert net.clean_family({**STATIC, **change}, 4)["address"] == "192.0.2.20"
    else:
        with pytest.raises(net.NetworkError, match=message):
            net.clean_family({**STATIC, **change}, 4)


def test_adresse_ipv6_relue():
    ok = {"mode": "static", "address": "2001:DB8:0::10", "prefix": "64", "gateway": "fe80::1"}
    assert net.clean_family(ok, 6) == {"mode": "static", "address": "2001:db8::10", "prefix": 64, "gateway": "fe80::1"}
    for bad in ({"address": "fe80::10"}, {"address": "::1"}, {"address": "ff02::1"}, {"address": "::ffff:192.0.2.1"}, {"address": "2001:db8::10%ens18"}, {"gateway": "fe80::1%ens18"}, {"gateway": "2001:db9::1"}, {"prefix": "129"}, {"address": "192.0.2.1"}):
        with pytest.raises(net.NetworkError):
            net.clean_family({**ok, **bad}, 6)


def test_dns_et_interface_relus():
    assert net.clean_dns({"servers": ["192.0.2.53", "192.0.2.53", "2001:DB8::53"], "search": ["Exemple.FR.", "lan"]}) == {"servers": ["192.0.2.53", "2001:db8::53"], "search": ["exemple.fr", "lan"]}
    for bad in ({"servers": ["dns.exemple.fr"]}, {"servers": ["127.0.0.53"]}, {"servers": "192.0.2.53"}, {"servers": [{}]}, {"search": ["a b"]}, {"search": ["~."]}, {"search": ["x\nDNS=1"]}, {"search": ["-a.fr"]}, {"servers": [f"192.0.2.{i}" for i in range(1, 9)]}, {"x": []}, None):
        with pytest.raises(net.NetworkError):
            net.clean_dns(bad)
    for bad in ("../x", "lo;x", "", None, "a" * 16, "ens18\n", ["ens18"]):
        with pytest.raises(net.NetworkError, match="Interface inconnue"):
            net.clean_request({**REQUEST, "interface": bad})


# --------------------------------------------------------------------------- netplan

@pytest.mark.parametrize("ipv4", [{"mode": "dhcp"}, STATIC, {**STATIC, "gateway": ""}, {"mode": "off"}])
@pytest.mark.parametrize("ipv6", [{"mode": "auto"}, {"mode": "off"}, {"mode": "static", "address": "2001:db8::10", "prefix": 64, "gateway": "2001:db8::1"}])
@pytest.mark.parametrize("dns", [{}, {"servers": ["192.0.2.53"], "search": ["exemple.fr"]}])
def test_ce_qui_est_ecrit_se_relit(ipv4, ipv6, dns):
    _, model = net.clean_request({"interface": "ens18", "ipv4": ipv4, "ipv6": ipv6, "dns": dns})
    definition = net.write_definition(model, {"mtu": 1400, "match": {"macaddress": "52:54:00:00:00:00"}, "set-name": "ens18", "critical": True})
    assert net.read_definition(yaml.safe_load(yaml.safe_dump(definition))) == (model, [])
    assert definition["mtu"] == 1400 and definition["set-name"] == "ens18" and "critical" not in definition


@pytest.mark.parametrize("text,mode", [("{dhcp4: true}", "dhcp"), ("{dhcp4: true, dhcp6: true}", "dhcp"), ("{addresses: [192.0.2.10/24], routes: [{to: default, via: 192.0.2.1}], nameservers: {addresses: [192.0.2.53], search: []}}", "static"),
                                       ("{addresses: [192.0.2.10/24], gateway4: 192.0.2.1}", "static"), ("{dhcp4: true, optional: true}", "dhcp")])
def test_ce_que_pose_l_installateur_est_compris(text, mode):
    model, lost = net.read_definition(yaml.safe_load(text))
    assert lost == [] and model["ipv4"]["mode"] == mode and model["ipv6"]["mode"] == "auto"


@pytest.mark.parametrize("text,lost", [
    ("{addresses: [192.0.2.10/24, 192.0.2.11/24]}", "plusieurs adresses IPv4"), ("{dhcp4: true, routes: [{to: 10.0.0.0/8, via: 192.0.2.9}]}", "route vers 10.0.0.0/8"),
    ("{addresses: [192.0.2.10/24], routes: [{to: default, via: 192.0.2.1, metric: 50}]}", "route vers default"), ("{dhcp4: true, nameservers: {addresses: [192.0.2.53]}}", "ajoutés à ceux du DHCP"),
    ("{dhcp4: true, addresses: [192.0.2.10/24]}", "DHCP en plus"), ("{addresses: ['2001:db8::1/64']}", "automatiques en plus"), ("{addresses: [192.0.2.10/32], routes: [{to: default, via: 198.51.100.1, on-link: true}]}", "route vers default"),
    ("{dhcp4: true, routing-policy: [{from: 192.0.2.0/24, table: 1}]}", "routing-policy"), ("{dhcp4: true, dhcp4-overrides: {use-mtu: false}}", "options du DHCP"), ("{dhcp4: true, macaddress: 'aa:bb:cc:dd:ee:ff'}", "macaddress"),
    ("{addresses: [{192.0.2.10/24: {label: x}}]}", "adresse avec options"), ("{dhcp4: true, accept-ra: false}", "IPv6 limité"), ("{dhcp4: true, mtu: 90000}", "mtu")])
def test_ce_que_la_page_ne_sait_pas_dire_est_signale(text, lost):
    assert any(lost in x for x in net.read_definition(yaml.safe_load(text))[1])


def test_preparation(host):
    plan = host.prepare(REQUEST)
    assert plan["summary"] == [{"label": "IPv4", "before": "192.0.2.10/24, passerelle 192.0.2.1", "after": "192.0.2.20/24, passerelle 192.0.2.1"}]
    assert plan["gone"] == ["192.0.2.10"] and plan["urls"] == ["https://192.0.2.20:8443/reseau"] and plan["lost"] == [] and not plan["same"]
    assert yaml.safe_load(plan["text"])["network"]["ethernets"]["ens18"]["addresses"] == ["192.0.2.20/24"]
    assert host.prepare({**REQUEST, "ipv4": {**STATIC, "address": "192.0.2.10"}})["same"]
    assert not any(c[:2] == ["netplan", "apply"] for c in host.calls)


def test_demandes_impossibles(host):
    def refused(message, **change):
        with pytest.raises(net.NetworkError, match=message):
            host.prepare({**REQUEST, **change})
    refused("n'existe pas", interface="ens99")
    refused("n'existe pas", interface="lo")
    refused("au moins un serveur DNS", dns={"servers": [], "search": []})
    refused("plus aucune adresse", ipv4={"mode": "off"}, ipv6={"mode": "off"})
    host.alive.add("192.0.2.20")
    refused("déjà utilisée")
    (host.root / "etc/spambuntu/webui.env").write_text("SPAMBUNTU_BIND=192.0.2.10:8443\n")
    refused("n'écoute que sur 192.0.2.10", ipv4={**STATIC, "address": "192.0.2.21"})
    refused("deux cartes ne peuvent pas", interface="ens19", ipv4={**STATIC, "address": "192.0.2.21"})
    refused("a déjà une passerelle", interface="ens19", ipv4={"mode": "static", "address": "198.51.100.2", "prefix": 24, "gateway": "198.51.100.1"})
    (host.root / "run/netplan").mkdir(parents=True)
    (host.root / "run/netplan/x.yaml").write_text("")
    refused("un autre programme")


def test_configuration_ecrite_a_la_main(host):
    """VLAN et autre carte repris tels quels ; ce qui est perdu demande un accord ; les cartes d'un agrégat ne se règlent pas ici."""
    (host.root / "etc/netplan/99-main.yaml").write_text("network:\n  ethernets:\n    ens18: {addresses: [192.0.2.11/24]}\n    ens19: {addresses: [198.51.100.5/24, 198.51.100.6/24]}\n  vlans:\n    v7: {id: 7, link: ens19, addresses: [10.7.0.1/24]}\n")
    plan = host.prepare(REQUEST)
    assert plan["lost"] == ["plusieurs adresses IPv4"]
    written = yaml.safe_load(plan["text"])["network"]
    assert written["vlans"]["v7"]["link"] == "ens19" and len(written["ethernets"]["ens19"]["addresses"]) == 2 and len(written["ethernets"]["ens18"]["addresses"]) == 1
    before = host.tree()
    with pytest.raises(net.NetworkError, match="accepte de les perdre"):
        net.cmd_try(host, {**REQUEST, "mark": plan["mark"]}, "admin", "")
    assert host.tree() == before and host.trial() is None
    applied(host, replace=True)
    assert [n for n in host.names() if "netplan" in n] == [net.OURS]
    (host.root / net.OURS).write_text("network:\n  ethernets: {ens18: {}, ens19: {}}\n  bonds:\n    b0: {interfaces: [ens18, ens19], dhcp4: true}\n")
    with pytest.raises(net.NetworkError, match="ensemble \\(bond b0\\)"):
        host.prepare(REQUEST)


def test_motif_commun_et_fichiers_networkd(tmp_path):
    h = Host(tmp_path, "network:\n  version: 2\n  ethernets:\n    toutes: {match: {name: 'e*'}, dhcp4: true}\n")
    plan = h.prepare(REQUEST)
    assert any("motif de nom" in x for x in plan["lost"])
    e = yaml.safe_load(plan["text"])["network"]["ethernets"]
    assert set(e) == {"ens18", "ens19"} and e["ens19"] == {"dhcp4": True}
    (tmp_path / "etc/systemd/network").mkdir(parents=True)
    (tmp_path / "etc/systemd/network/10-moi.network").write_text("[Match]\nName=ens18\n")
    assert any("systemd-networkd" in x for x in h.prepare(REQUEST)["lost"])


def test_carte_renommee_par_son_adresse_materielle(tmp_path):
    """Image « cloud » : sans match ni set-name, la carte reprendrait un autre nom au redémarrage, et perdrait son adresse."""
    h = Host(tmp_path, "network:\n  version: 2\n  ethernets:\n    id0: {match: {macaddress: '52:54:00:00:00:00'}, set-name: ens18, dhcp4: true}\n")
    e = yaml.safe_load(h.prepare(REQUEST)["text"])["network"]["ethernets"]
    assert e["id0"]["match"] == {"macaddress": "52:54:00:00:00:00"} and e["id0"]["set-name"] == "ens18" and h.prepare(REQUEST)["lost"] == []


def test_carte_designee_par_son_autre_nom(tmp_path):
    h = Host(tmp_path, INSTALLER.replace("ens18", "enp6s18"))
    plan = h.prepare(REQUEST)
    assert plan["summary"][0]["before"].startswith("192.0.2.10/24") and set(yaml.safe_load(plan["text"])["network"]["ethernets"]) == {"enp6s18"}


def test_nom_qui_ressemble_a_un_nombre(host, monkeypatch):
    """« 10.10 » n'est pas 10.1 : le VLAN serait renommé. De même « 0x1f », « 1e3 », « 010 » et une date."""
    text = INSTALLER + "  vlans:\n" + "".join(f"    {n}: {{id: {i}, link: ens18, addresses: [10.{i}.0.1/24]}}\n" for i, n in enumerate(("10.10", "0x1f", "1e3", "010", "7", "2026-01-01"), 2)) + "    v9: {id: 9, link: 10.10}\n"
    run = host.run
    monkeypatch.setattr(host, "run", lambda cmd, timeout=0: subprocess.CompletedProcess(cmd, 0, text, "") if cmd[:2] == ["netplan", "get"] else run(cmd, timeout))
    monkeypatch.setattr(host, "generated", lambda files: {})
    written = yaml.load(host.prepare(REQUEST)["text"], yaml.BaseLoader)["network"]["vlans"]         # BaseLoader : tout est texte, comme pour netplan
    assert list(written) == ["10.10", "0x1f", "1e3", "010", "7", "2026-01-01", "v9"] and written["v9"]["link"] == "10.10" and written["10.10"]["id"] == "2"
    assert net.yaml_text("{a: yes, b: no, c: 24, d: ~, e: 52:54:00:12:34:56}") == {"a": True, "b": False, "c": 24, "d": None, "e": "52:54:00:12:34:56"}


def test_wifi_jamais_affaibli(host):
    wifi = host.root / "etc/netplan/99-wifi.yaml"
    wifi.write_text("network:\n  wifis:\n    w0: {access-points: {maison: {password: tres-secret}}}\n")
    before = host.tree()
    for more in ({}, {"replace": True}):
        with pytest.raises(net.NetworkError, match="sécurité ou les clés de w0") as refused:
            net.cmd_try(host, {**REQUEST, **more, "mark": "x"}, "admin", "")
        assert "tres-secret" not in str(refused.value)
    assert host.tree() == before and host.trial() is None
    wifi.write_text("network:\n  wifis:\n    w0: {access-points: {maison: {auth: {key-management: sae, password: tres-secret}}}}\n")
    assert host.prepare(REQUEST)["lost"] == []


def test_erreur_de_netplan_sans_la_ligne_fautive(host, monkeypatch, capsys):
    said = "/etc/netplan/50-wifi.yaml:7:11: Error in network definition: unknown key 'passwordx'\n          passwordx: tres-secret\n          ^\n"
    before, run = host.tree(), host.run

    def failing(*first):
        monkeypatch.setattr(host, "run", lambda cmd, timeout=0: subprocess.CompletedProcess(cmd, 1, "", said) if cmd[:len(first)] == list(first) else run(cmd, timeout))
    failing("netplan", "get")
    state = net.cmd_state(host)
    assert "/etc/netplan/50-wifi.yaml, ligne 7" in state["error"] and "tres-secret" not in json.dumps(state) and "passwordx" not in json.dumps(state)
    failing("netplan", "generate")
    with pytest.raises(net.NetworkError) as refused:
        host.prepare(REQUEST)
    assert "tres-secret" not in str(refused.value)
    monkeypatch.setattr(host, "run", run)
    start(host)
    failing("netplan", "apply")
    assert net.cmd_apply(host) == 1 and host.tree() == before
    out = capsys.readouterr()
    assert "tres-secret" not in out.out + out.err + json.dumps(net.cmd_state(host)) + str(host.log)


def test_secrets_masques(host):
    host.root.joinpath("etc/netplan/99-wifi.yaml").write_text("network:\n  wifis:\n    w0: {access-points: {maison: {password: tres-secret, auth: {client-key-password: autre-secret}}}}\n")
    host.root.joinpath("etc/netplan/98-tunnels.yaml").write_text("network:\n  tunnels:\n    gre1: {mode: gre, keys: {input: secret-1, output: secret-2}}\n    gre2: {mode: gre, key: secret-3}\n")
    state = net.cmd_state(host)
    assert "gre1" in state["raw"]
    assert "secret" not in json.dumps(state) and "(masqué)" in state["raw"] and "maison" in state["raw"]


# --------------------------------------------------------------------------- essai

def test_essai_garde(host):
    before = host.tree()
    ident = start(host)["id"]
    assert host.tree() == before, "rien ne change avant que la minuterie ne soit armée"
    armed = [c for c in host.calls if c[0] == "systemctl" and c[1] in ("restart", "start")]
    assert armed == [["systemctl", "restart", net.TIMER], ["systemctl", "start", "--no-block", net.APPLY_UNIT]]
    with pytest.raises(net.NetworkError, match="pas encore en place"):
        net.cmd_confirm(host, {"id": ident}, "admin", "")
    with pytest.raises(net.NetworkError, match="déjà à l'essai"):
        start(host)
    host.live["ens18"] = ["192.0.2.20/24"]
    assert net.cmd_apply(host) == 0
    assert host.names() == [net.CLOUD, net.OURS] and ["netplan", "apply"] in host.calls
    mark = json.loads((host.root / net.MARK).read_text())
    assert mark["state"] == "active" and set(mark) == {"id", "start", "state", "interface"}
    for bad in ("0" * 16, "", None, {}):
        with pytest.raises(net.NetworkError, match="terminé"):
            net.cmd_confirm(host, {"id": bad}, "admin", "")
    assert net.cmd_confirm(host, {"id": ident}, "admin", "") == {"ok": True}
    assert host.trial() is None and not (host.root / net.MARK).exists() and ["systemctl", "stop", net.TIMER] in host.calls
    assert net.cmd_back(host, "trop tard") == 0 and host.names() == [net.CLOUD, net.OURS]
    kept = list((host.dir / "historique").rglob("*.yaml"))
    assert [k.read_text() for k in kept] == [INSTALLER]
    assert [e[0] for e in host.log] == ["network.try", "network.confirm"] and "192.0.2.20" in str(host.log[0])
    assert net.cmd_state(host)["last"]["outcome"] == "kept"


@pytest.mark.parametrize("stage", ["pending", "applying", "active"])
def test_retour_exact_a_chaque_etape(host, stage):
    before = host.tree()
    if stage == "pending":
        start(host)
    elif stage == "active":
        applied(host)
    else:                                                    # tué au milieu : nouveau fichier écrit, ancien pas encore retiré
        start(host)
        host.write(host.root / net.OURS, b"network: {}\n")
    assert net.cmd_back(host, "délai dépassé") == 0
    assert host.tree() == before and host.trial() is None and host.log[-1][0] == "network.revert"


@pytest.mark.parametrize("full", [False, True])
@pytest.mark.parametrize("way", ["back", "boot"])
def test_fichier_ecrit_a_la_main_pendant_l_essai(host, monkeypatch, way, full):
    """Le retour l'enlève, sinon netplan l'additionnerait ; mais il n'est jamais perdu, même disque plein."""
    before, written = host.tree(), host.write
    applied(host)
    netplan = host.root / "etc/netplan"
    (netplan / "99-main.yaml").write_text("# travail de l'administrateur\n")
    (netplan / "90-spambuntu.yaml").write_text("# retouché\n")
    if full:
        def write(path, *args, **kw):
            if "historique" in str(path):
                raise OSError(28, "No space left on device")
            written(path, *args, **kw)
        monkeypatch.setattr(host, "write", write)
    if way == "boot":
        host.fake_boot("b")
    assert (net.cmd_boot(host) if way == "boot" else net.cmd_back(host, "Délai dépassé.")) == 0
    assert host.tree() == before and host.trial() is None
    kept = sorted(p.read_text() for p in (netplan.glob("*.ecarte") if full else (host.dir / "historique").rglob("*.yaml")))
    assert kept == ["# retouché\n", "# travail de l'administrateur\n"]
    assert "/etc/netplan/99-main.yaml" in net.cmd_state(host)["last"]["message"]


def test_fichier_ecrit_entre_la_demande_et_l_application(host):
    start(host)
    (host.root / "etc/netplan/99-main.yaml").write_text("# vite\n")
    assert net.cmd_apply(host) == 0 and host.names() == [net.CLOUD, net.OURS]
    assert [p.read_text() for p in (host.dir / "historique").rglob("99-main.yaml")] == ["# vite\n"]


def test_retour_au_demarrage(host):
    before = host.tree()
    applied(host)
    assert net.cmd_boot(host) == 0 and host.trial() is not None, "même démarrage (unité relancée par une installation) : la minuterie s'en charge"
    host.fake_boot("b")
    host.calls.clear()
    with pytest.raises(net.NetworkError, match="délai est dépassé"):
        net.cmd_confirm(host, {"id": host.trial()["id"]}, "admin", "")
    assert net.cmd_boot(host) == 0
    assert host.tree() == before and host.trial() is None
    assert ["netplan", "generate"] in host.calls and ["netplan", "apply"] not in host.calls
    assert "s'est arrêtée" in net.cmd_state(host)["last"]["message"]


def test_application_refusee_ou_retour_difficile(host):
    before = host.tree()
    start(host)
    host.fail.add(("netplan", "apply"))
    assert net.cmd_apply(host) == 1 and host.tree() == before and host.trial() is None       # networkd relancé à la place
    assert ["systemctl", "restart", "systemd-networkd.service"] in host.calls
    start(host)
    host.fail.add(("systemctl", "restart"))
    with pytest.raises(net.NetworkError):
        net.cmd_back(host, "x")
    assert host.tree() == before and host.trial() is not None, "l'essai reste noté : l'unité recommence"
    host.fail.clear()
    net.cmd_back(host, "x")
    assert host.trial() is None


def test_minuterie_impossible_rien_ne_change(host):
    before = host.tree()
    host.fail.add(("systemctl", "restart"))
    with pytest.raises(net.NetworkError, match="rien n'a changé"):
        start(host)
    assert host.tree() == before and host.trial() is None and ["systemctl", "start", "--no-block", net.APPLY_UNIT] not in host.calls


def test_accord_perime_et_mise_a_jour_en_cours(host):
    plan = host.prepare(REQUEST)
    with (host.root / "etc/netplan/50-cloud-init.yaml").open("a") as fh:
        fh.write("# changé\n")
    with pytest.raises(net.NetworkError, match="a changé depuis"):
        net.cmd_try(host, {**REQUEST, "mark": plan["mark"]}, "admin", "")
    import fcntl
    lock = host.root / net.UPDATE_LOCK
    lock.parent.mkdir(parents=True)
    with lock.open("w") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        with pytest.raises(net.NetworkError, match="mise à jour"):
            start(host)


def test_pas_de_mise_a_jour_pendant_un_essai(env):
    import spambuntu_update as upd
    trial = env.cfg().state_dir.parent / "reseau/essai.json"
    trial.parent.mkdir(parents=True)
    trial.write_text("{}")
    with pytest.raises(upd.UpdateError, match="à l'essai"):
        upd.acquire_lock(env.cfg())
    trial.unlink()
    upd.acquire_lock(env.cfg()).close()


def test_mise_a_jour_qui_commence_pendant_le_controle(host):
    """Le contrôle dure plusieurs secondes : un retour à une version sans cette page y effacerait la minuterie et l'unité de démarrage."""
    import types

    import spambuntu_update as upd
    cfg = types.SimpleNamespace(state_dir=host.root / "var/lib/spambuntu/update")
    plan, prepare, taken, before = host.prepare(REQUEST), host.prepare, [], host.tree()
    host.prepare = lambda raw: (taken.append(upd.acquire_lock(cfg)), prepare(raw))[1]
    with pytest.raises(net.NetworkError, match="mise à jour"):
        net.cmd_try(host, {**REQUEST, "mark": plan["mark"]}, "admin", "")
    assert taken and host.trial() is None and not host.reserve.exists() and host.tree() == before and ["systemctl", "restart", net.TIMER] not in host.calls
    taken[0].close()
    host.prepare = prepare
    start(host)
    with pytest.raises(upd.UpdateError, match="à l'essai"):
        upd.acquire_lock(cfg)
    net.cmd_back(host, "x")
    upd.acquire_lock(cfg).close()                            # refusée, elle n'a pas gardé le verrou


def test_redemarrage_sans_changer_de_noyau(host):
    """« systemctl soft-reboot » : même boot_id, mais plus de minuterie."""
    applied(host)
    host.calls.clear()
    assert net.cmd_boot(host) == 0 and ["systemctl", "start", "--no-block", net.TIMER] in host.calls
    host.fail.add(("systemctl", "start"))
    assert net.cmd_boot(host) == 1, "l'échec déclenche le retour immédiat (OnFailure)"


def test_disque_plein_pendant_l_essai(host, monkeypatch):
    """La place gardée est rendue avant la première écriture du retour, et ne reste jamais après l'essai."""
    before, write = host.tree(), host.write
    applied(host)
    assert host.reserve.stat().st_size >= net.RESERVE

    def full(*args, **kw):
        if host.reserve.exists():
            raise OSError(28, "No space left on device")
        write(*args, **kw)
    monkeypatch.setattr(host, "write", full)
    assert net.cmd_back(host, "x") == 0 and host.tree() == before and host.trial() is None and not host.reserve.exists()
    monkeypatch.setattr(host, "write", write)
    ident = applied(host)
    assert net.cmd_confirm(host, {"id": ident}, "admin", "") and not host.reserve.exists()


def test_delai_identique_partout():
    from pages import reseau
    timer = (APPLIANCE / "systemd" / net.TIMER).read_text()
    assert f"OnActiveSec={net.DELAY}\n" in timer and reseau.DELAY == net.DELAY and reseau.MARK == "/" + net.MARK and reseau.WRITE == net.RIGHT


# --------------------------------------------------------------------------- ce qui dépend de l'adresse

def test_ce_qui_depend_de_l_adresse(host):
    etc = host.root / "etc"

    def put(name, data):
        (etc / name).parent.mkdir(parents=True, exist_ok=True)
        (etc / name).write_text(data if isinstance(data, str) else json.dumps(data))
    put("spambuntu/mail.json", {"hostname": "mx.exemple.fr", "trusted_networks": ["192.0.2.0/25"], "domains": [{"name": "exemple.fr"}]})
    put("spambuntu-nodes/nodes.json", {"nodes": [{"name": "boites1", "address": "192.0.2.30"}]})
    put("spambuntu-secours/state.json", {"role": "principal"})
    put("spambuntu/console-accounts.json", {"policy": {"allowed_networks": ["192.0.2.0/24"]}})
    put("spambuntu/conf.d/auth.json", {"gateway_addresses": ["192.0.2.10"]})
    put("spambuntu/conf.d/smtp.json", {"allow": ["192.0.2.100", "1192.0.2.10"]})
    text = json.dumps(host.prepare({**REQUEST, "ipv4": {**STATIC, "address": "192.0.2.200"}})["impacts"], ensure_ascii=False)
    for expected in ("boites1", "Passerelle de secours", "192.0.2.0/25", "mx.exemple.fr", "Seuls ces réseaux", "page Authentification", "Serveurs de messagerie", "192.0.2.200"):
        assert expected in text, expected
    assert "Connexion SMTP" not in text
    assert host.prepare({**REQUEST, "ipv4": {**STATIC, "address": "192.0.2.10"}, "dns": {"servers": ["192.0.2.54"]}})["impacts"] == [], "adresse gardée : rien à refaire"
    put("spambuntu/role", "boxes\n")
    put("spambuntu/link/link.json", {"gateway": "192.0.2.5"})
    text = json.dumps(host.prepare(REQUEST)["impacts"], ensure_ascii=False)
    assert "Passerelle appairée" in text and "boites1" not in text
    put("spambuntu/link/link.json", "{")
    assert "n'a pas pu être lu" in json.dumps(host.prepare(REQUEST)["impacts"], ensure_ascii=False)
    dhcp = host.prepare({**REQUEST, "ipv4": {"mode": "dhcp"}})
    assert dhcp["automatic"] and dhcp["urls"] == [] and "Réservez-la" in json.dumps(dhcp["impacts"], ensure_ascii=False)


# --------------------------------------------------------------------------- appel par la console : ticket et droits

def test_ticket_exige(host, monkeypatch, capsys, tmp_path):
    import io

    import spambuntu_accounts as accounts
    store = accounts.Store(tmp_path / "comptes")
    monkeypatch.setattr(accounts, "Store", lambda: store)
    monkeypatch.setattr(net, "Machine", lambda: host)
    monkeypatch.setattr(net.os, "geteuid", lambda: 0)
    monkeypatch.setattr(host, "write", lambda *a, **k: pytest.fail("rien ne doit être écrit"))
    for command in ("check", "try", "confirm", "abandon"):
        for payload in (b'{"interface": "ens18", "ticket": "faux"}', b"[]", b"x" * 70000, b""):
            monkeypatch.setattr(sys, "stdin", type("S", (), {"buffer": io.BytesIO(payload)}))
            assert net.main([command]) == 1
            assert json.loads(capsys.readouterr().out)["ok"] is False


def test_sudoers_et_unites():
    for name in ("spambuntu-reseau", "spambuntu-boxes"):
        text = (APPLIANCE / "sudoers" / name).read_text()
        assert re.findall(r"spambuntu-reseau (\w+)", text.split("Cmnd_Alias SPAMBUNTU_RESEAU")[1]) == ["state", "check", "try", "confirm", "abandon"]
    boot = (APPLIANCE / "systemd/spambuntu-reseau.service").read_text()
    assert "DefaultDependencies=no" in boot and "systemd-networkd.service" in boot and "cloud-init-local.service" in boot


# --------------------------------------------------------------------------- page

CARD = {"name": "ens18", "mac": "52:54:00:00:00:00", "carrier": True, "speed": 1000, "addresses": [{"address": "192.0.2.10", "prefix": 24, "global": True, "dynamic": False}],
        "model": {"ipv4": {"mode": "static", "address": "192.0.2.10", "prefix": 24, "gateway": "192.0.2.1"}, "ipv6": {"mode": "auto", "address": "", "prefix": 0, "gateway": ""}, "dns": {"servers": ["192.0.2.53"], "search": []}},
        "shown": {"IPv4": "192.0.2.10/24, passerelle 192.0.2.1"}, "lost": [], "member": "", "defined": True}
STATE = {"ok": True, "obstacle": "", "error": "", "interfaces": [CARD], "others": [], "raw": "network: {}", "files": ["/etc/netplan/50-cloud-init.yaml"], "routes": [{"to": "par défaut", "via": "192.0.2.1", "dev": "ens18"}],
         "dns": {"servers": ["192.0.2.53"], "search": []}, "trial": None, "last": None, "delay": 300}
PLAN = {"ok": True, "interface": "ens18", "summary": [{"label": "IPv4", "before": "192.0.2.10/24", "after": "192.0.2.20/24"}], "lost": [], "gone": ["192.0.2.10"], "impacts": [{"title": "Nœuds", "text": "<b>à refaire</b>"}], "mark": "f" * 64,
        "same": False, "urls": ["https://192.0.2.20:8443/reseau"], "proxied": False, "port": 8443, "automatic": False, "files": ["/etc/netplan/50-cloud-init.yaml"], "delay": 300}
FORM = {"mode4": "static", "address4": "192.0.2.20", "prefix4": "24", "gateway4": "192.0.2.1", "mode6": "auto", "servers": "192.0.2.53\n192.0.2.54", "search": ""}


@pytest.fixture
def page(admin, tmp_path):  # noqa: F811
    calls, answers = [], {"state": STATE, "check": PLAN, "try": {"ok": True}, "confirm": {"ok": True}, "abandon": {"ok": True}}

    def runner(program, args, timeout=0, stdin=None):
        assert program == "spambuntu-reseau"
        calls.append((args[0], json.loads(stdin) if stdin else None))
        return answers[args[0]]
    admin.app.config.update(TOOL_RUNNER=runner, NETWORK_MARK=str(tmp_path / "marque.json"))
    admin.answers, admin.calls, admin.mark = answers, calls, tmp_path / "marque.json"
    admin.send = lambda path, data: admin.client.post(path, data={**data, "csrf_token": csrf(admin.client, "/reseau")})
    return admin


def test_page_et_accord_en_deux_temps(page):
    html = page.get("/reseau")
    assert "192.0.2.10/24" in html and "par défaut" in html and "/reseau/ens18" in html
    assert 'value="192.0.2.10"' in page.get("/reseau/ens18") and page.client.get("/reseau/lo").status_code == 404
    r = page.send("/reseau/ens18", FORM)
    html = r.get_data(as_text=True)
    assert r.status_code == 200 and "192.0.2.10 ne répondra plus" in html and "https://192.0.2.20:8443/reseau" in html and "&lt;b&gt;à refaire" in html and 'value="192.0.2.20"' in html
    assert "try" not in [c[0] for c in page.calls]
    assert page.calls[-2][1]["dns"]["servers"] == ["192.0.2.53", "192.0.2.54"] and page.calls[-2][1]["ticket"]
    page.answers["try"] = {"ok": False, "error": "La configuration a changé"}               # accord donné sur autre chose : root refuse, la page se remontre
    page.answers["check"] = {**PLAN, "lost": ["route vers 10.0.0.0/8"]}
    r = page.send("/reseau/ens18", {**FORM, "confirm": "on", "mark": "0" * 64})
    assert r.status_code == 422 and "La configuration a changé" in r.get_data(as_text=True) and 'name="replace"' in r.get_data(as_text=True) and f'value="{"f" * 64}"' in r.get_data(as_text=True)
    sent = [c[1] for c in page.calls if c[0] == "try"][-1]
    assert sent["mark"] == "0" * 64 and sent["replace"] is False
    page.answers["try"] = {"ok": True}
    assert page.send("/reseau/ens18", {**FORM, "confirm": "on", "replace": "on", "mark": "f" * 64}).status_code == 302
    assert page.calls[-1][0] == "try" and page.calls[-1][1]["replace"] is True and page.calls[-1][1]["mark"] == "f" * 64


def test_tableau_et_recapitulatif_viennent_de_la_meme_saisie(page, host):
    """Page et vrai programme root ensemble : « Après » dit exactement ce que les champs renvoyés contiennent, et ce qui sera écrit."""
    real = {"state": lambda p: {**net.cmd_state(host)}, "check": lambda p: net.view(host.prepare(p)), "try": lambda p: net.cmd_try(host, p, "admin", "")}

    def runner(program, args, timeout=0, stdin=None):
        try:
            return real[args[0]](json.loads(stdin) if stdin else {})
        except net.NetworkError as exc:
            return {"ok": False, "error": str(exc)}
    page.app.config["TOOL_RUNNER"] = runner

    def shown(data):
        html = page.send("/reseau/ens18", data).get_data(as_text=True)
        after = dict(re.findall(r"<tr><td>([^<]+)</td><td>[^<]*</td><td><strong>([^<]*)</strong></td></tr>", html))
        fields = re.search(r'<textarea id="f-servers"[^>]*>([^<]*)</textarea>', html).group(1).split()
        return after, fields, re.search(r'name="mark" value="(\w+)"', html).group(1)
    first = {**FORM, "servers": "198.51.100.53\n198.51.100.54", "search": "lan"}
    after, fields, mark = shown(first)
    assert after["Serveurs DNS"] == ", ".join(fields) == "198.51.100.53, 198.51.100.54" and after["Domaines de recherche"] == "lan" and after["IPv4"].startswith("192.0.2.20/24")
    # Saisie changée après la vérification : l'accord donné pour la première ne vaut pas, et le tableau suit.
    after, fields, new = shown({**first, "servers": "198.51.100.55", "confirm": "on", "mark": mark})
    assert host.trial() is None and new != mark and after["Serveurs DNS"] == ", ".join(fields) == "198.51.100.55"
    assert page.send("/reseau/ens18", {**first, "servers": "198.51.100.55", "confirm": "on", "mark": new}).status_code == 302
    import base64
    assert yaml.safe_load(base64.b64decode(host.trial()["after"]))["network"]["ethernets"]["ens18"]["nameservers"]["addresses"] == ["198.51.100.55"]


def test_page_refus_et_programme_muet(page):
    page.answers["check"] = {"ok": False, "error": "Passerelle IPv4 : <x> n'est pas joignable"}
    r = page.send("/reseau/ens18", FORM)
    assert r.status_code == 422 and "&lt;x&gt; n&#39;est pas joignable" in r.get_data(as_text=True) and 'value="192.0.2.20"' in r.get_data(as_text=True)
    page.answers["state"] = {"ok": False, "error": "Le service ne répond pas"}
    assert "Le service ne répond pas" in page.get("/reseau") and page.client.get("/reseau/ens18").status_code == 404
    page.answers["state"] = {**STATE, "obstacle": "NetworkManager gère le réseau de cette machine"}
    assert "ne peut pas être réglé ici" in page.get("/reseau") and page.client.get("/reseau/ens18").status_code == 302


def test_page_pendant_l_essai(page):
    page.mark.write_text(json.dumps({"id": "a" * 16, "start": time.monotonic() - 60, "state": "active", "interface": "ens18"}))
    assert page.client.get("/api/reseau").get_json() == {"trial": True, "state": "active", "interface": "ens18", "remaining": pytest.approx(240, abs=2)}
    assert "Réglage du réseau à l'essai" in page.get("/audit") and "4 min" in page.get("/audit")
    page.answers["state"] = {**STATE, "trial": {"id": "a" * 16, "actor": "admin", "interface": "ens18", "state": "active", "summary": PLAN["summary"], "impacts": [], "urls": PLAN["urls"], "automatic": False, "gone": ["192.0.2.10"],
                                               "port": 8443, "proxied": False, "checks": [{"ok": False, "text": "La passerelle 192.0.2.1 ne répond pas"}], "remaining": 240}}
    html = page.get("/reseau")
    assert "Garder ce réglage" in html and "ne répond pas" in html and "Modifier</a>" not in html and page.client.get("/reseau/ens18").status_code == 302
    page.send("/reseau/essai/garder", {"id": "a" * 16})
    assert ("confirm", "a" * 16) == (page.calls[-1][0], page.calls[-1][1]["id"])
    page.send("/reseau/essai/revenir", {"id": "a" * 16})
    assert page.calls[-1][0] == "abandon" and page.send("/reseau/essai/autre", {}).status_code == 404
    page.mark.write_text("{")
    assert page.client.get("/api/reseau").get_json() == {"trial": False}


def test_page_droits_et_passerelle(node, web):  # noqa: F811
    for path in ("/reseau", "/reseau/ens18"):
        assert "/login" in node.client.get(path).headers["Location"]
    assert node.client.post("/reseau/ens18").status_code == 403 and node.client.post("/reseau/essai/garder").status_code == 403
    views = node.app.view_functions
    assert views["network_save"].permission == views["network_decide"].permission == views["network_card"].permission == "system.write"
    from spambuntu_accounts import ROLES
    assert [r for r, (_, _, rights) in ROLES.items() if "system.write" in rights] == ["admin"]
    login(web.client)
    web.app.config["TOOL_RUNNER"] = lambda *a, **k: STATE
    assert "192.0.2.10/24" in web.client.get("/reseau").get_data(as_text=True)
