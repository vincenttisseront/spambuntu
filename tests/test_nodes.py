"""Appairage d'un nœud Boîtes avec la passerelle : protocole TLS réel entre les deux programmes, droits de la liaison, entrées hostiles, supervision."""
import json
import os
import re
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "appliance" / d) for d in ("boxes", "admin")]
import spambuntu_alerts as alerts  # noqa: E402
import spambuntu_audit as auditlog  # noqa: E402
import spambuntu_boxes as boxes  # noqa: E402
import spambuntu_boxes_flow as flow  # noqa: E402
import spambuntu_boxes_link as link  # noqa: E402
import spambuntu_config as config  # noqa: E402
import spambuntu_health as health  # noqa: E402
import spambuntu_mail as mailcfg  # noqa: E402
import spambuntu_nodes as nodes  # noqa: E402
import spambuntu_nodes_gw as gw  # noqa: E402
import spambuntu_nodes_orders as orders  # noqa: E402
import spambuntu_sandbox_pki as pki  # noqa: E402

HASH = "{ARGON2ID}$argon2id$v=19$m=65536,t=3,p=1$" + "b" * 22 + "$" + "b" * 43
NODE_IP = "10.0.0.5"
BOXES = {"hostname": "boites.exemple.fr", "gateway": "", "domains": ["exemple.fr", "autre.fr"],
         "accounts": [{"address": "jean@exemple.fr", "name": "Jean", "password_hash": HASH, "quota_mb": 100, "enabled": True},
                      {"address": "zoe@autre.fr", "name": "", "password_hash": HASH, "quota_mb": 100, "enabled": False}],
         "aliases": [{"address": "contact@exemple.fr", "targets": ["jean@exemple.fr"]}]}
SENT = {"version": "0.5.0", "domains": ["exemple.fr"], "services": [{"unit": "dovecot.service", "state": "active"}], "queue": {"waiting": 1, "deferred": 0, "oldest": 0},
        "disks": [{"path": "/", "percent": 40, "free": 5, "total": 10}], "backup": {"state": "ok", "at": 1000}, "certificates": [{"name": "mail", "expires": 5000}]}


@pytest.fixture(scope="session")
def authority(tmp_path_factory):
    directory = tmp_path_factory.mktemp("noeuds")
    pki.init(directory / "pki", nodes.ACCOUNT, nodes.SERVER_NAME, "Boites Spambuntu")
    return directory / "pki"


@pytest.fixture
def gateway(tmp_path, authority, monkeypatch):
    """Passerelle : fichiers réels dans un répertoire temporaire, rendu réel des sections, sans Postfix ni Rspamd."""
    root = tmp_path / "passerelle"
    etc, spool, conf = root / "noeuds", root / "annonces", root / "mail.json"
    for path in (etc, spool, root / "conf.d", root / "postfix"):
        path.mkdir(parents=True)
    (etc / "pki").symlink_to(authority)
    conf.write_text(json.dumps(mailcfg.validate({"domains": [{"name": "ancien.fr", "relay": "10.0.0.9"}]})))
    monkeypatch.setattr(nodes, "ETC", etc)
    for name, path in (("KEY", authority.parent / "relay.pem"), ("ORDERS", root / "ordres"), ("SERIALS", root / "numeros")):
        monkeypatch.setattr(orders, name, path)
    monkeypatch.setattr(nodes, "SPOOL", spool)
    monkeypatch.setattr(mailcfg, "CONF_PATH", conf)
    monkeypatch.setattr(mailcfg.load_config, "__defaults__", (conf,))
    monkeypatch.setattr(config, "CONF_DIR", root / "conf.d")
    monkeypatch.setattr(config, "SECRETS_DIR", root / "secrets")
    monkeypatch.setattr(auditlog, "Audit", lambda: auditlog_at(root))
    # Les essais se connectent depuis 127.0.0.1 : la même adresse que la passerelle, refusée en vrai.
    real = nodes.clean_address
    monkeypatch.setattr(nodes, "clean_address", lambda value: NODE_IP if value == "127.0.0.1" else real(value))
    applied, reloads = [], []

    def apply():
        mail = mailcfg.load_config()
        plan = config.build_overlay(only=("nodes", "smtp", "dkim"))(mail, mailcfg.render(mail), "passerelle.exemple.fr", False)
        applied.append(plan)
    ns = SimpleNamespace(root=root, etc=etc, spool=spool, applied=applied, reloads=reloads, apply=apply)
    ns.state = nodes.load_state
    ns.mail = mailcfg.load_config
    ns.sync = lambda **kw: nodes.sync(apply=apply, run=reloads.append, **kw)
    ns.code = lambda *domains, **kw: nodes.new_code({"domains": list(domains), "actor": "admin", "ip": "192.0.2.7", **kw})["code"]
    ns.events = lambda: [(e["event"], e["actor"], e["detail"]) for _, _, e in auditlog_at(root).entries()]
    monkeypatch.setattr(nodes, "refresh_tables", lambda run=None: reloads.append("tables"))
    return ns


_Audit = auditlog.Audit


def auditlog_at(root):
    return _Audit(root / "audit", root / "audit.key")


@pytest.fixture
def server(gateway):
    s = gw.Server(("127.0.0.1", 0))
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s
    s.shutdown()
    s.server_close()


class Postfix:
    """postconf, postsuper et postqueue du nœud : retient ce qui est demandé."""

    def __init__(self):
        self.filter, self.calls, self.queue, self.fail = "", [], [], ""

    def __call__(self, cmd, **kw):
        self.calls.append(cmd)
        bad = bool(self.fail) and self.fail in " ".join(cmd)
        if cmd[:2] == ["postconf", "-e"] and not bad:
            self.filter = cmd[2].partition("=")[2]
        out = self.filter + "\n" if cmd[:2] == ["postconf", "-h"] else "\n".join(map(json.dumps, self.queue)) if cmd[0] == "postqueue" else ""
        return subprocess.CompletedProcess(cmd, int(bad), out, "refus" if bad else "")


@pytest.fixture
def box(tmp_path, monkeypatch):
    """Nœud Boîtes : configuration et liaison dans un répertoire temporaire."""
    root = tmp_path / "noeud"
    root.mkdir()
    conf = root / "boxes.json"
    conf.write_text(json.dumps(BOXES))
    monkeypatch.setattr(boxes, "CONF_PATH", conf)
    monkeypatch.setattr(boxes, "STATE_DIR", root / "etat")
    monkeypatch.setattr(boxes.load_config, "__defaults__", (conf,))
    monkeypatch.setattr(link, "LINK_DIR", root / "link")
    monkeypatch.setattr(flow, "CONF_PATH", root / "courrier.json")
    postfix = Postfix()
    monkeypatch.setattr(boxes, "_run", postfix)
    monkeypatch.setattr(link, "collect_report", lambda cfg: {**SENT, "domains": cfg["domains"]})
    monkeypatch.setattr(link, "firewall", lambda run=None: None)
    applied = []
    applier = SimpleNamespace(group=lambda name: None, apply=lambda cfg: applied.append(cfg["gateway"]))
    return SimpleNamespace(root=root, conf=conf, applied=applied, applier=applier, link=root / "link", postfix=postfix,
                           status=lambda: json.loads((root / "etat" / link.STATUS_NAME).read_text()), config=lambda: json.loads(conf.read_text()))


def join(gateway, server, box, code, **kw):
    """Appairage complet ; la passerelle enregistre pendant que le nœud attend, comme l'unité .path."""
    return link.pair({"gateway": "localhost", "code": code, "actor": "admin", **kw}, port=server.server_address[1], applier=box.applier, wait=20,
                     pause=lambda s: (gateway.sync(), None)[1])


@pytest.fixture
def pair(gateway, server, box, monkeypatch):
    monkeypatch.setattr(boxes, "_gateway", lambda value: value)                # « localhost » est refusé en vrai
    real = boxes.validate
    monkeypatch.setattr(boxes, "validate", lambda raw, *more: {**real({**raw, "gateway": ""}, *more), "gateway": raw.get("gateway", "")})
    return lambda *domains, **kw: join(gateway, server, box, gateway.code(*domains), **kw)


def client(server, box):
    return link.Client("localhost", server.server_address[1], *(box.link / n for n in ("gateway-ca.crt", "node.crt", "node.key")))


# --------------------------------------------------------------------------- appairage

def test_one_code_configures_both_sides(gateway, box, pair):
    result = pair("exemple.fr", "ancien.fr")
    assert result["ok"] and "autre.fr" in result["message"]
    (node,) = gateway.state()["nodes"]
    assert (node["name"], node["address"], node["approved"], node["routed"]) == ("boites.exemple.fr", NODE_IP, ["exemple.fr", "ancien.fr"], ["exemple.fr"])
    mail = gateway.mail()
    assert mail["domains"] == [{"name": "ancien.fr", "relay": "10.0.0.9:25"}, {"name": "exemple.fr", "relay": "10.0.0.5:25"}]       # ancien.fr n'est pas (encore) sur le nœud
    assert mail["trusted_networks"] == ["10.0.0.5/32"]
    assert box.config()["gateway"] == "localhost" and box.applied == ["localhost"]
    assert stat.S_IMODE(os.stat(box.link / "node.key").st_mode) == 0o600
    status = box.status()
    assert (status["state"], status["approved"], status["waiting"], status["recipients"]) == ("ok", ["exemple.fr"], ["autre.fr"], 2)
    files = nodes.tables(mail, gateway.state())
    assert files[nodes.RECIPIENTS].splitlines()[1:] == ["contact@exemple.fr OK", "jean@exemple.fr OK"]
    assert files[nodes.DOMAINS].splitlines()[1:] == ["/@exemple\\.fr$/ 550 5.1.1 User unknown"]
    # Journal d'audit, des deux côtés.
    events = gateway.events()
    assert [e[0] for e in events if e[0].startswith("node.")] == ["node.code", "node.paired"]
    assert [e for e in events if e[0] == "link.paired"][0][1] == "admin"
    assert all(e[0] in auditlog.LABELS for e in events)


def test_nothing_changes_without_a_node(gateway):
    assert nodes.class_settings({"nodes": []}) == {"smtpd_restriction_classes": ""}
    mail = gateway.mail()
    plan = config.build_overlay(only=("nodes", "smtp", "dkim"))(mail, mailcfg.render(mail), "p.exemple.fr", False)
    assert not [k for k in plan.postconf if "node" in k or "classes" in k] and "node" not in json.dumps(plan.postconf)
    assert all(plan.files[p] is None for p in config.get("nodes").MANAGED)
    assert gw.needed() is False
    assert nodes.supervision() == [] and nodes.connections() == []
    assert nodes.refresh_tables is not None and gateway.sync()["message"] == "Rien de nouveau"


def test_a_code_serves_once_for_fifteen_minutes(gateway, server, box, pair):
    code = gateway.code("exemple.fr")
    secret = pki.read_code(code)[0]
    assert "-".join(code.split("-")) not in (gateway.etc / "nodes.json").read_text() and secret not in (gateway.etc / "nodes.json").read_text()
    pairing = gw.Pairing()
    with pytest.raises(gw.StoreError, match="expiré"):
        pairing.use(secret, NODE_IP, time.time() + nodes.CODE_TTL)
    assert pairing.use(secret, NODE_IP, time.time())
    with pytest.raises(gw.StoreError, match="déjà servi"):
        pairing.use(secret, NODE_IP, time.time())
    with pytest.raises(gw.StoreError, match="déjà servi"):                       # y compris après un redémarrage du service
        gw.Pairing().use(secret, NODE_IP, time.time())
    newer = pki.read_code(gateway.code("exemple.fr"))[0]
    with pytest.raises(gw.StoreError, match="inconnu"):                          # un nouveau code annule le précédent
        pairing.use(secret, NODE_IP, time.time())
    for _ in range(gw.MAX_FAILURES):
        with pytest.raises(gw.StoreError):
            pairing.use("0" * 12, NODE_IP, time.time())
    with pytest.raises(gw.StoreError, match="Trop de codes"):
        pairing.use(newer, NODE_IP, time.time())


def test_code_reserved_to_an_address(gateway):
    secret = pki.read_code(gateway.code("exemple.fr", address="10.0.0.6"))[0]
    with pytest.raises(gw.StoreError, match="réservé à la machine 10.0.0.6"):
        gw.Pairing().use(secret, NODE_IP, time.time())


def test_wrong_gateway_is_detected_before_anything_is_sent(gateway, server, box, pair, monkeypatch):
    code = gateway.code("exemple.fr")
    fake = code[:-1] + ("0" if code[-1] != "0" else "1")
    asked = []
    monkeypatch.setattr(link, "ask", lambda *a, **k: asked.append(a))
    with pytest.raises(link.LinkError, match="n'est pas celle qui a donné le code"):
        join(gateway, server, box, fake)
    assert not asked and not box.link.exists() and box.config()["gateway"] == "" and not box.applied


def test_failed_pairing_leaves_the_node_unchanged(gateway, server, box, pair):
    box.applier.apply = lambda cfg: (_ for _ in ()).throw(boxes.BoxesError("Postfix refuse"))
    with pytest.raises(link.LinkError, match="Appairage annulé : Postfix refuse"):
        pair("exemple.fr")
    assert link.read_link() is None and box.config() == {**boxes.load_config(box.conf)} and box.config()["gateway"] == ""
    assert not list(box.link.glob("node.*"))


def test_refused_configuration_pairs_nothing(gateway, server, box, pair):
    gateway_apply, before = gateway.apply, gateway.mail()

    def refuse():
        raise mailcfg.MailError("Postfix a refusé")
    nodes_sync = lambda s: nodes.sync(apply=refuse, run=lambda c: None)  # noqa: E731
    with pytest.raises(link.LinkError, match="n'a pas enregistré"):
        link.pair({"gateway": "localhost", "code": gateway.code("exemple.fr")}, port=server.server_address[1], applier=box.applier, wait=20, pause=nodes_sync)
    assert gateway.mail() == before and gateway.state()["nodes"] == [] and "Postfix a refusé" in gateway.state()["error"]
    assert box.config()["gateway"] == "" and gateway_apply is gateway.apply


def test_unpair_from_the_node(gateway, server, box, pair):
    pair("exemple.fr")
    result = link.unpair({"actor": "admin"}, box.applier)
    assert "attend" in result["message"] and box.config()["gateway"] == "" and link.read_link() is None and not (box.link / "node.key").exists()
    gateway.sync()
    assert gateway.state()["nodes"] == [] and gateway.state()["used"] and gateway.mail()["trusted_networks"] == []
    assert {"name": "exemple.fr", "relay": "10.0.0.5:25"} in gateway.mail()["domains"]
    assert [e[0] for e in gateway.events()][-2:] == ["link.unpaired", "node.left"]
    assert not [p for p in gateway.spool.iterdir() if p.name.startswith(("report", "recipients", "confirm", "leave"))]


def test_unpair_when_the_gateway_is_gone(gateway, server, box, pair):
    pair("exemple.fr")
    conf = json.loads((box.link / "link.json").read_text())
    (box.link / "link.json").write_text(json.dumps({**conf, "port": 1}))
    assert "rompez aussi" in link.unpair({}, box.applier)["message"] and link.read_link() is None


def test_revocation_is_immediate(gateway, server, box, pair):
    pair("exemple.fr")
    result = nodes.revoke({"id": gateway.state()["nodes"][0]["id"], "actor": "admin"}, gateway.apply)
    assert "exemple.fr" in result["message"] and gateway.mail()["trusted_networks"] == []
    with pytest.raises(link.LinkError, match="rompu"):
        link.report()
    assert box.status()["state"] == "refused"
    post = gateway.applied[-1].postconf
    assert post["smtpd_restriction_classes"] == ""


def test_the_console_menu_only_learns_names(gateway, pair):
    """Vue lue par la console à chaque page : ni empreinte de certificat, ni domaine, ni code en attente."""
    view = gateway.root / "console-nodes.json"
    pair("exemple.fr")
    (node,) = gateway.state()["nodes"]
    assert json.loads(view.read_text()) == {"nodes": [{"id": node["id"], "name": node["name"], "address": NODE_IP}]} and stat.S_IMODE(view.stat().st_mode) == 0o640
    view.unlink()
    nodes.publish_names(gateway.state())                                         # au démarrage du service, après une restauration
    assert view.exists()
    nodes.revoke({"id": node["id"]}, apply=gateway.apply)
    assert json.loads(view.read_text()) == {"nodes": []}


def test_pairing_again_replaces_the_old_entry(gateway, server, box, pair):
    pair("exemple.fr")
    link.forget()
    pair("exemple.fr", "autre.fr")
    (node,) = gateway.state()["nodes"]
    assert node["routed"] == ["exemple.fr", "autre.fr"] and gateway.mail()["trusted_networks"] == ["10.0.0.5/32"]


# --------------------------------------------------------------------------- droits : ce qu'un nœud compromis ne peut pas faire

def test_a_node_cannot_add_a_domain(gateway, server, box, pair):
    pair("exemple.fr")
    hostile = client(server, box)
    link.ask(hostile, "/v1/status", {"report": {**SENT, "domains": ["exemple.fr", "ancien.fr", "banque.fr"], "address": "0.0.0.0", "approved": ["banque.fr"]}})
    time.sleep(0)
    server.last_list.clear()
    link.ask(hostile, "/v1/recipients", {"addresses": ["jean@exemple.fr", "chef@ancien.fr", "x@banque.fr"]})
    before = gateway.mail()
    gateway.sync()
    assert gateway.mail() == before                                             # ni domaine, ni destination, ni réseau
    files = nodes.tables(before, gateway.state())
    assert "ancien" not in files[nodes.RECIPIENTS] + files[nodes.DOMAINS] and "banque" not in "".join(files.values())
    assert files[nodes.senders_path(1)].splitlines()[1:] == ["/@exemple\\.fr$/ OK", "/^<>$/ OK"]
    shown = nodes.view()["nodes"][0]
    assert shown["waiting"] == [{"name": "ancien.fr", "relay": "10.0.0.9:25"}, {"name": "banque.fr", "relay": ""}]
    # C'est l'administrateur de la passerelle qui accorde.
    nodes.approve({"id": shown["id"], "domains": ["ancien.fr"], "actor": "admin"}, gateway.apply)
    assert {"name": "ancien.fr", "relay": "10.0.0.5:25"} in gateway.mail()["domains"]
    assert gateway.events()[-1] == ("node.approve", "admin", {"node": "boites.exemple.fr", "domains": ["ancien.fr"], "replaced": {"ancien.fr": "10.0.0.9:25"}})


def test_a_compromised_service_cannot_grant_anything(gateway, server, box, pair):
    """Tout ce qui est dans le répertoire du service peut avoir été fabriqué."""
    before = gateway.mail()
    fake = {"grant": "a" * 64, "fingerprint": "b" * 64, "name": "x", "address": "10.6.6.6", "at": int(time.time()), "domains": ["exemple.fr"]}
    (gateway.spool / ("join-" + "b" * 32 + ".json")).write_text(json.dumps(fake))
    gateway.sync()
    assert gateway.mail() == before and gateway.state()["nodes"] == []
    pair("exemple.fr")
    ident, before = gateway.state()["nodes"][0]["id"], gateway.mail()
    secret = gateway.root / "secret"
    secret.write_text(json.dumps({"hash": "x", "addresses": ["vole@exemple.fr"]}))
    target = gateway.spool / f"recipients-{ident}.json"
    target.unlink()
    target.symlink_to(secret)                                                   # root ne suit pas de lien
    assert nodes.recipients_of(gateway.state()["nodes"][0], ["exemple.fr"], time.time()) == ([], False)
    target.unlink()
    os.mkfifo(target)                                                           # ni ne se bloque sur un tube
    assert nodes.recipients_of(gateway.state()["nodes"][0], ["exemple.fr"], time.time())[0] == []
    target.unlink()
    target.write_text(json.dumps({"hash": "h", "addresses": ["ok@exemple.fr", "a b@exemple.fr", "x@exemple.fr\nautre.fr OK", "$(id)@exemple.fr", 7, "@exemple.fr", "X@EXEMPLE.FR"]}))
    assert nodes.recipients_of(gateway.state()["nodes"][0], ["exemple.fr"], time.time())[0] == ["ok@exemple.fr"]
    (gateway.spool / f"report-{ident}.json").write_text("[" * 100000)
    assert nodes.supervision()[0]["online"] is False
    gateway.sync()
    assert gateway.mail() == before


def test_the_node_is_not_an_open_relay(gateway, server, box, pair, monkeypatch):
    import spambuntu_dkim as dkimkeys
    monkeypatch.setattr(dkimkeys, "active_keys", lambda domains, directory=None: {d: [{"selector": "s"}] for d in domains})
    pair("exemple.fr")
    plan = gateway.applied[-1]
    sender = plan.postconf["smtpd_sender_restrictions"]
    assert sender.startswith(f"check_client_access cidr:{nodes.CLIENTS}, permit_mynetworks")                    # avant la confiance
    assert plan.files[nodes.CLIENTS].text.splitlines()[1:] == ["10.0.0.5/32 spambuntu_node_1"]
    assert plan.postconf["spambuntu_node_1"].startswith(f"check_sender_access regexp:{nodes.senders_path(1)}, check_sender_access static:{{550 ")
    assert plan.postconf["smtpd_restriction_classes"] == "spambuntu_node_1"
    recipient = plan.postconf["smtpd_recipient_restrictions"]
    assert recipient.index("reject_unauth_destination") < recipient.index(nodes.KNOWN_MAP) < recipient.index(f"regexp:{nodes.DOMAINS}") < recipient.index("reject_unverified")
    signing = plan.files["/etc/rspamd/override.d/dkim_signing.conf"].text
    assert "local limits = { ['10.0.0.5'] = { ['exemple.fr'] = true } }" in signing and "['ancien.fr'] = true" in signing
    lua = signing.split("<<EOD\n")[1].split("\nEOD")[0]
    checked = subprocess.run(["python3", "-c", "import shutil,sys;sys.exit(0 if shutil.which('lua5.1') or shutil.which('luajit') else 1)"])
    if checked.returncode == 0:
        assert run_chooser(lua, NODE_IP, "exemple.fr") == "exemple.fr" and run_chooser(lua, NODE_IP, "news.exemple.fr") == "exemple.fr"
        assert run_chooser(lua, NODE_IP, "ancien.fr") == "nil" and run_chooser(lua, "10.0.0.9", "ancien.fr") == "ancien.fr"


def run_chooser(code, ip, domain):
    import shutil
    script = f"""local choose = (function() {code} end)()
    local task = {{ get_from = function() return {{ {{ domain = '{domain}' }} }} end,
      get_from_ip = function() return {{ is_valid = function() return true end, to_string = function() return '{ip}' end }} end }}
    print(choose(task))"""
    return subprocess.run([shutil.which("lua5.1") or shutil.which("luajit"), "-"], input=script, capture_output=True, text=True, check=True).stdout.strip()


def test_domain_moved_away_by_the_administrator_leaves_the_link(gateway, server, box, pair):
    pair("exemple.fr")
    mail = gateway.mail()
    mail["domains"] = [{"name": "exemple.fr", "relay": "10.0.0.77:25"}]
    files = nodes.tables(mail, gateway.state())
    assert "exemple" not in "".join(files.values())
    mailcfg.CONF_PATH.write_text(json.dumps(mail))
    gateway.sync()
    assert gateway.mail()["domains"] == mail["domains"]                         # jamais repris d'office


def test_stale_or_empty_list_never_refuses_mail(gateway, server, box, pair):
    pair("exemple.fr")
    state, mail, later = gateway.state(), gateway.mail(), time.time() + nodes.STALE
    files = nodes.tables(mail, state, later)
    assert "jean@exemple.fr OK" in files[nodes.RECIPIENTS] and "exemple" not in files[nodes.DOMAINS]
    server.last_list.clear()
    link.ask(client(server, box), "/v1/recipients", {"addresses": []})
    files = nodes.tables(mail, state)
    assert "exemple" not in files[nodes.RECIPIENTS] + files[nodes.DOMAINS]


def test_accounts_changes_are_sent(gateway, server, box, pair):
    pair("exemple.fr")
    cfg = box.config()
    cfg["accounts"].append({**cfg["accounts"][0], "address": "neuf@exemple.fr"})
    box.conf.write_text(json.dumps(cfg))
    slept = []
    link.send_report(link.read_link(), pause=lambda s: (slept.append(s), server.last_list.clear()))
    assert slept                                                                 # deux listes trop rapprochées : la passerelle fait attendre
    assert "neuf@exemple.fr OK" in nodes.tables(gateway.mail(), gateway.state())[nodes.RECIPIENTS]


def test_new_address_needs_the_administrator(gateway, server, box, pair):
    pair("exemple.fr")
    node = gateway.state()["nodes"][0]
    data = json.loads((gateway.spool / f"report-{node['id']}.json").read_text())
    (gateway.spool / f"report-{node['id']}.json").write_text(json.dumps({**data, "address": "10.0.0.50"}))
    before = gateway.mail()
    gateway.sync()
    assert gateway.mail() == before and nodes.view()["nodes"][0]["moved"]
    with pytest.raises(nodes.NodesError):
        nodes.readdress({"id": node["id"], "address": "10.9.9.9"}, gateway.apply)
    nodes.readdress({"id": node["id"], "address": "10.0.0.50"}, gateway.apply)
    assert gateway.mail()["trusted_networks"] == ["10.0.0.50/32"] and {"name": "exemple.fr", "relay": "10.0.0.50:25"} in gateway.mail()["domains"]


def test_unknown_client_and_hostile_requests(gateway, server, box, pair, tmp_path):
    pair("exemple.fr")
    port, ca = server.server_address[1], box.link / "gateway-ca.crt"
    anonymous = link.Client("localhost", port, ca)
    for path in ("/v1/status", "/v1/recipients", "/v1/leave"):
        assert anonymous.call("POST", path, {})[0] == 401
    # Certificat signé par l'autorité mais jamais appairé (ou rompu).
    key = tmp_path / "k"
    pki.new_key(key)
    (tmp_path / "c").write_bytes(pki.sign_request(pki.new_request(key), nodes.ETC / "pki"))
    assert link.Client("localhost", port, ca, tmp_path / "c", key).call("POST", "/v1/status", {})[0] == 403
    assert anonymous.call("POST", "/v1/pair", {"code": 7})[0] == 409 and anonymous.call("GET", "/etc/passwd")[0] == 404
    good = client(server, box)
    with pytest.raises(link.LinkError):                                          # coupé avant la fin de l'envoi, ou refusé
        link.ask(good, "/v1/status", {"report": "x" * (gw.MAX_REPORT + 1)})
    assert good.call("POST", "/v1/recipients", {"addresses": "tout"})[0] in (409, 429)
    assert good.call("POST", "/v1/status", {"report": [1]})[0] == 200


def test_unreadable_state_is_never_taken_for_empty(gateway):
    for text in ("{", '{"used": true, "nodes": [{}]}', '{"used": true, "nodes": 3}'):
        (gateway.etc / "nodes.json").write_text(text)
        with pytest.raises(nodes.NodesError):
            nodes.load_state()
        with pytest.raises((mailcfg.MailError, config.ConfigError), match="illisible"):
            gateway.apply()
        assert nodes.supervision() == []


@pytest.mark.parametrize("value", ["127.0.0.1", "0.0.0.0", "255.255.255.255", "224.0.0.1", "169.254.1.1", "::1", "10.0.0.0/8", "", None])
def test_node_address_is_one_machine(value):
    with pytest.raises(nodes.NodesError):
        nodes.clean_address(value)


# --------------------------------------------------------------------------- supervision

def test_report_keeps_only_known_fields():
    dirty = {**SENT, "message": "objet confidentiel", "services": [*SENT["services"], {"unit": "../x", "state": "active"}, {"unit": [], "state": {}}, 3],
             "backup": {"state": "ok", "at": 5, "message": "/chemin"}, "disks": [{"path": "/<b>", "percent": 5}, {"path": "/var", "percent": 900}],
             "certificates": [{"name": "mail", "expires": -4}, {"name": {}}], "version": "1<script>", "queue": {"waiting": True, "oldest": 1e9}}
    clean = nodes.clean_report(dirty)
    assert "confidentiel" not in json.dumps(clean) and "chemin" not in json.dumps(clean) and clean["version"] == ""
    assert clean["services"] == SENT["services"] and clean["queue"] == {"waiting": 0, "deferred": 0, "oldest": 0}
    assert clean["disks"] == [{"path": "/var", "percent": 100, "free": 0, "total": 0}] and clean["certificates"] == [{"name": "mail", "expires": 0}]
    for junk in (None, [], 3, {"domains": 3, "services": {}, "queue": [], "disks": None}, {"domains": [None, "x y", "ok.fr"]}):
        nodes.clean_report(junk)


def test_alerts_use_the_gateway_thresholds(gateway, server, box, pair, monkeypatch):
    pair("exemple.fr")
    now = time.time()
    (node,) = nodes.supervision(now)
    assert node["online"] and node["version"] == "0.5.0" and [c["state"] for c in nodes.connections(now)] == ["ok"]
    cfg = config.get("alerts").validate({})
    monkeypatch.setattr(health, "history_db", lambda: (_ for _ in ()).throw(AssertionError))
    monkeypatch.setattr(alerts, "hour_total", lambda column, now: (0, None))
    monkeypatch.setattr(alerts, "login_failures", lambda now: 0)
    bad = {**node, "services": [{"unit": "dovecot.service", "state": "failed"}, {"unit": "nginx.service", "state": "activating"}], "queue": {"waiting": 501, "deferred": 0, "oldest": 0},
           "disks": [{"path": "/var/vmail", "percent": 96, "free": 1, "total": 2}], "backup": {"state": "failed", "at": 0}, "certificates": [{"name": "mail", "expires": int(now) + 86400}]}
    found = alerts.evaluate({"nodes": [bad]}, cfg, {}, now)
    assert sorted((p["check"], p["severity"]) for p in found) == [("backup", "warning"), ("certificate", "critical"), ("disk", "critical"), ("queue", "warning"), ("service", "critical")]
    assert all("boites.exemple.fr" in p["title"] for p in found) and len({p["key"] for p in found}) == 5
    fine = {**node, "backup": {"state": "never", "at": 0}, "certificates": []}
    assert alerts.evaluate({"nodes": [fine]}, cfg, {}, now) == []                # la première nuit n'est pas encore passée
    assert "48 heures" in alerts.evaluate({"nodes": [{**fine, "created": now - 3 * 86400}]}, cfg, {}, now)[0]["title"]
    # Muet : une seule alerte, par la rubrique « Connexions ».
    late = now + nodes.SILENT + 60
    snapshot = {"nodes": nodes.supervision(late), "external": nodes.connections(late)}
    (silent,) = alerts.evaluate(snapshot, cfg, {}, late)
    assert silent["check"] == "external" and "muet" in silent["title"]


def test_real_report_contains_no_mail_data(tmp_path, monkeypatch):
    monkeypatch.setattr(boxes, "STATE_DIR", tmp_path)
    monkeypatch.setattr(link, "TLS_DIR", tmp_path)
    monkeypatch.setattr(health, "show", lambda unit: {"ActiveState": "active"})
    monkeypatch.setattr(health, "SPOOL", tmp_path / "file")
    (tmp_path / "file" / "deferred").mkdir(parents=True)
    (tmp_path / "file" / "deferred" / "ABC").write_text("From: jean@exemple.fr")
    (tmp_path / "backup-status.json").write_text(json.dumps({"ok": False, "message": "/mnt/secret de jean", "last": {"at": 77, "name": "x", "size": 1}}))
    data = link.collect_report(boxes.validate(BOXES))
    assert data["queue"]["waiting"] == 1 and data["backup"] == {"state": "failed", "at": 77}
    text = json.dumps(data)
    assert not re.search(r"@|jean|Jean|ARGON|secret", text) and set(data) == {"version", "update", "domains", "services", "queue", "disks", "backup", "certificates", "courrier"}
    clean = nodes.clean_report(data)
    assert clean["disks"] == data["disks"] and len(clean["services"]) == len(link.UNITS) and {*link.UNITS, "spambuntu-boxes-policy.service"} == set(nodes.UNITS)
    assert link.SERVER_NAME == nodes.SERVER_NAME and link.PORT == nodes.PORT
    assert link.recipients(boxes.validate(BOXES), ["autre.fr"]) == ["zoe@autre.fr"]


def test_port_is_open_only_when_needed(gateway):
    assert not gw.needed()
    gateway.code("exemple.fr")
    assert gw.needed()
    nodes.write_state({"used": True, "nodes": []})                               # un nœud rompu doit pouvoir l'apprendre
    assert gw.needed()
    (gateway.etc / "nodes.json").unlink()
    gateway.code("exemple.fr")
    state = json.loads((gateway.etc / "nodes.json").read_text())
    state["grant"]["expires"] = 5
    (gateway.etc / "nodes.json").write_text(json.dumps(state))
    assert not gw.needed()


# --------------------------------------------------------------------------- consoles

from test_webui import auth, csrf, login, web  # noqa: E402, F401
from test_webui_boxes import admin, node  # noqa: E402, F401


def test_gateway_page(auth):  # noqa: F811
    calls = []
    ident = "a" * 12
    row = {"id": ident, "name": "boites", "address": NODE_IP, "address_seen": "10.0.0.50", "created": 1, "last_seen": 2, "online": True, **nodes.clean_report(SENT),
           "domains": [{"name": "exemple.fr", "recipients": 2, "signed": False}], "waiting": [{"name": "<b>.fr", "relay": "10.0.0.9:25"}], "absent": ["futur.fr"], "fresh": True,
           "moved": True, "trusted": False, "problems": [{"severity": "critical", "title": "Panne", "detail": ""}]}
    view = {"ok": True, "nodes": [row], "error": "", "port": 8446, "max": 8, "grant": None}

    def tool(program, args, timeout=60, stdin=None):
        calls.append((program, args, json.loads(stdin) if stdin else None))
        return {"list": view, "pair": {"ok": True, "code": "ABCD-EFGH", "expires": 1000, "domains": ["exemple.fr"], "address": ""}}.get(args[0], {"ok": True, "message": "Fait"})
    auth.app.config["TOOL_RUNNER"] = tool
    assert f'href="/noeuds/{ident}"' in auth.client.get("/noeuds").get_data(as_text=True)
    page = auth.client.get(f"/noeuds/{ident}").get_data(as_text=True)
    assert "10.0.0.50" in page and "futur.fr" in page and "Panne" in page and "<b>.fr" not in page and "style=" not in page
    token = csrf(auth.client, "/noeuds")
    post = lambda path, **data: auth.client.post(path, data={**data, "csrf_token": token})  # noqa: E731
    assert "ABCD-EFGH" in post("/noeuds/code", domains="exemple.fr\n").get_data(as_text=True)
    assert "ABCD-EFGH" not in auth.client.get("/noeuds").get_data(as_text=True)
    assert [c for c in calls if c[1] == ["pair"]][0][2]["domains"] == ["exemple.fr"]
    post(f"/noeuds/{ident}/rompre")
    assert not [c for c in calls if c[1] == ["revoke"]]                          # confirmation exigée
    post(f"/noeuds/{ident}/rompre", confirm="on")
    assert [c for c in calls if c[1] == ["revoke"]][0][2]["id"] == ident
    assert post(f"/noeuds/{ident}/autre").status_code == 404 and post("/noeuds/../accorder").status_code == 404


def test_node_page(admin):  # noqa: F811
    calls = []
    admin.app.config["TOOL_RUNNER"] = lambda program, args, timeout=60, stdin=None: (calls.append((program, args, json.loads(stdin))), {"ok": True, "message": "Fait"})[1]
    page = admin.get("/reglages")
    assert 'name="code"' in page and "Sans appairage" in page
    admin.post("/reglages/appairage", gateway="10.0.0.2", code="ABCD")
    assert calls[-1][:2] == ("spambuntu-boxes-link", ["pair"]) and calls[-1][2]["code"] == "ABCD" and calls[-1][2]["actor"] == "admin"
    admin.state.mkdir(exist_ok=True)
    (admin.state / "link-status.json").write_text(json.dumps({"state": "ok", "at": time.time(), "gateway": "10.0.0.2", "approved": ["exemple.fr"], "waiting": ["vide.fr"], "recipients": 3}))
    page = admin.get("/reglages")
    assert "Liaison active" in page and "vide.fr" in page and 'name="gateway"' not in page and "appairée" in admin.get("/")
    admin.post("/reglages", hostname="boites.exemple.fr", gateway="10.6.6.6")
    assert admin.sent()["gateway"] == "10.0.0.2"                                 # la passerelle ne se change qu'en rompant l'appairage
    count = len(calls)
    admin.post("/reglages/appairage/rompre")
    assert len(calls) == count
    admin.post("/reglages/appairage/rompre", confirm="on")
    assert calls[-1][1] == ["unpair"]
    (admin.state / "link-status.json").write_text("[]")
    assert 'name="code"' in admin.get("/reglages")
