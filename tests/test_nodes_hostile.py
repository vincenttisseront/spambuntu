"""Appairage d'un nœud Boîtes, vu par l'attaquant : fausse passerelle, inconnu sur le port 8446, nœud compromis. Chaque essai reproduit un défaut
trouvé à la relecture de sécurité."""
import json
import re
import socket
import ssl
import threading
import time

import pytest

from test_nodes import NODE_IP, authority, box, client, gateway, join, pair, server  # noqa: F401  (en premier : règle les chemins)

import spambuntu_boxes_link as link
import spambuntu_config as config
import spambuntu_mail as mailcfg
import spambuntu_nodes as nodes
import spambuntu_nodes_gw as gw
import spambuntu_sandbox_pki as pki

STRANGER = "203.0.113.66"


# --------------------------------------------------------------------------- fausse passerelle

@pytest.mark.parametrize("blank", ["", "\n", "bruit\n"])
def test_a_second_authority_cannot_hide_behind_the_real_one(authority, tmp_path, blank):  # noqa: F811
    """L'autorité est publique (GET /v1/ca). Sous Python 3.12, « vraie + fausse » avait l'empreinte de la vraie, et OpenSSL croyait les deux."""
    pki.init(tmp_path / "pki", label="Intrus")
    real, fake = ((d / "ca.crt").read_text() for d in (authority, tmp_path / "pki"))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cadata=real + blank + fake)
    assert len(context.get_ca_certs()) == 2                                     # le danger est réel
    for text in (real + blank + fake, fake + blank + real, blank + "x" + real, real.replace("CERTIFICATE", "TRUSTED CERTIFICATE")):
        with pytest.raises(pki.PkiError):
            pki.fingerprint(text.encode())
    assert pki.fingerprint(real.encode()) == pki.fingerprint(ssl.PEM_cert_to_DER_cert(real)) == pki.fingerprint(b"\n" + real.encode() + b"\n")


def test_the_node_refuses_a_double_authority(gateway, server, box, pair, tmp_path, monkeypatch):  # noqa: F811
    pki.init(tmp_path / "pki", label="Intrus")
    server.ca += (tmp_path / "pki" / "ca.crt").read_text()
    sent = []
    monkeypatch.setattr(link, "ask", lambda *a, **k: sent.append(a))
    with pytest.raises(link.LinkError):
        join(gateway, server, box, gateway.code("exemple.fr"))
    assert not sent and not box.link.exists()


# --------------------------------------------------------------------------- inconnu sur le port 8446

def test_a_stranger_cannot_block_the_pairing(gateway):  # noqa: F811
    secret, pairing = pki.read_code(gateway.code("exemple.fr"))[0], gw.Pairing()
    for _ in range(gw.MAX_FAILURES):
        with pytest.raises(gw.StoreError, match="inconnu"):
            pairing.use("0" * 12, STRANGER, time.time())
    with pytest.raises(gw.StoreError, match="Trop de codes"):
        pairing.use(secret, STRANGER, time.time())
    assert pairing.use(secret, NODE_IP, time.time())


def test_all_addresses_together_stay_far_from_the_code(gateway, monkeypatch):  # noqa: F811
    monkeypatch.setattr(gw, "MAX_GUESSES", 30)
    secret, pairing = pki.read_code(gateway.code("exemple.fr"))[0], gw.Pairing()
    for i in range(30):
        with pytest.raises(gw.StoreError, match="inconnu"):
            pairing.use("0" * 12, f"198.51.100.{i}", time.time())
    with pytest.raises(gw.StoreError, match="Trop de codes"):
        pairing.use(secret, NODE_IP, time.time())
    secret = pki.read_code(gateway.code("exemple.fr", address=NODE_IP))[0]      # code réservé : les autres adresses ne comptent pas
    for i in range(40):
        with pytest.raises(gw.StoreError, match="inconnu"):
            pairing.use("0" * 12, f"198.51.100.{i}", time.time())
    assert pairing.use(secret, NODE_IP, time.time())


def closed(conn, seconds) -> bool:
    conn.settimeout(seconds)
    try:
        return conn.recv(1) == b""
    except TimeoutError:
        return False
    except OSError:
        return True


def test_strangers_leave_room_for_the_nodes(gateway, server, monkeypatch):  # noqa: F811
    port = server.server_address[1]
    held = [socket.create_connection(("127.0.0.1", port)) for _ in range(gw.PER_STRANGER)]
    extra = socket.create_connection(("127.0.0.1", port))
    assert closed(extra, 5) and not closed(held[0], 0.2)
    assert sum(count for count, _ in server.open.values()) == gw.PER_STRANGER
    for conn in (*held, extra):
        conn.close()
    limit = time.time() + 10
    while server.open and time.time() < limit:
        time.sleep(0.05)
    assert not server.open                                                      # chaque place est rendue
    server.open.update({f"198.51.100.{i}": (8, False) for i in range(gw.MAX_STRANGERS // 8)})
    assert closed(socket.create_connection(("127.0.0.1", port)), 5)
    monkeypatch.setattr(nodes, "load_state", lambda: {"nodes": [{"address": "127.0.0.1", "fingerprint": ""}]})
    assert not closed(socket.create_connection(("127.0.0.1", port)), 0.5)       # l'adresse d'un nœud appairé garde sa place


def test_a_slow_connection_ends(gateway, server, authority, monkeypatch):  # noqa: F811
    monkeypatch.setattr(gw, "STRANGER_SECONDS", 1)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(authority / "ca.crt")
    conn = context.wrap_socket(socket.create_connection(("127.0.0.1", server.server_address[1])), server_hostname=nodes.SERVER_NAME)
    conn.sendall(b"POST /v1/pair HTTP/1.1\r\nContent-Length: 1000\r\n\r\n")
    start = time.time()
    with pytest.raises((OSError, AssertionError)):                              # un octet de temps en temps ne prolonge rien
        while True:
            conn.sendall(b"x")
            time.sleep(0.2)
            assert time.time() - start < 8
    assert time.time() - start < 5


@pytest.mark.parametrize("raw", [b'{"addresses":[' + b"[]," * 400 + b"0]}", b'{"addresses":[' + b"0," * (nodes.MAX_RECIPIENTS + 2000) + b"0]}", b"{" * 200], ids=["listes", "virgules", "objets"])
def test_costly_json_is_never_parsed(gateway, server, box, pair, monkeypatch, raw):  # noqa: F811
    """16 Mo de listes vides, huit fois en même temps : 940 Mo mesurés, pour 512 accordés au service."""
    pair("exemple.fr")
    parsed, real = [], nodes.simple
    monkeypatch.setattr(gw.Handler, "on_recipients", lambda self, node, data: parsed.append(1))
    monkeypatch.setattr(nodes, "simple", lambda data: real(raw))                # le client envoie {} ; le service croit avoir reçu `raw`
    assert client(server, box).call("POST", "/v1/recipients", {})[0] == 409 and not parsed
    monkeypatch.setattr(nodes, "simple", real)
    path = gateway.spool / "report-000000000000.json"
    path.write_bytes(raw)
    assert nodes.spool_read(path.name) is None                                  # le programme root ne le lit pas davantage


# --------------------------------------------------------------------------- nœud compromis

def restrictions(**raw):
    mail = mailcfg.load_config()
    for name, value in raw.items():
        (config.CONF_DIR / f"{name}.json").write_text(json.dumps(value))
    return config.build_overlay(only=("nodes", "smtp", "tls"))(mail, mailcfg.render(mail), "p.exemple.fr", False).postconf["smtpd_sender_restrictions"]


def test_required_encryption_does_not_free_the_node(gateway, server, box, pair):  # noqa: F811
    """« Exiger le chiffrement de ces expéditeurs » plaçait « permit_mynetworks » avant le contrôle du nœud : relais ouvert."""
    before = restrictions(tls={"require_from": ["banque.fr"]})
    assert before.startswith("permit_mynetworks, check_sender_access texthash:") and "node" not in before          # sans nœud : comme avant
    pair("exemple.fr")
    value = restrictions(tls={"require_from": ["banque.fr"]})
    assert value.startswith(f"check_client_access cidr:{nodes.CLIENTS}, permit_mynetworks, check_sender_access texthash:")
    assert value.split(", ", 1)[1] == before


def test_a_granted_domain_does_not_cover_its_subdomains(gateway, server, box, pair):  # noqa: F811
    """filiale.exemple.fr peut être sur un autre serveur : le nœud ne doit ni envoyer en son nom, ni faire refuser son courrier."""
    pair("exemple.fr")
    files = nodes.tables(gateway.mail(), gateway.state())

    def lookup(path, key):                                                      # table regexp de Postfix : première ligne qui correspond
        for line in files[path].splitlines()[1:]:
            pattern, result = re.fullmatch(r"/(.*)/ (.*)", line).groups()
            if re.search(pattern, key, re.I):
                return result
        return None
    senders = nodes.senders_path(1)
    assert senders.endswith(".regexp") and nodes.DOMAINS.endswith(".regexp")
    for address in ("x@filiale.exemple.fr", "x@exempleXfr", "x@exemple.fr.pirate.fr", '"x@exemple.fr"@pirate.fr', "exemple.fr", "filiale.exemple.fr", "x@exemple.fr@"):
        assert lookup(senders, address) is None and lookup(nodes.DOMAINS, address) is None, address
    assert lookup(senders, "x@exemple.fr") == lookup(senders, "<>") == "OK" and lookup(nodes.DOMAINS, "x@exemple.fr").startswith("550 5.1.1")


def test_leaving_does_not_lift_the_restriction(gateway, server, box, pair):  # noqa: F811
    """Adresse couverte aussi par un réseau de confiance : en rompant l'appairage, le nœud devenait un client de confiance sans restriction."""
    pair("exemple.fr")
    mail = gateway.mail()
    mail["trusted_networks"].append("10.0.0.0/24")
    mailcfg.CONF_PATH.write_text(json.dumps(mail))
    hostile = client(server, box)
    link.ask(hostile, "/v1/leave", {})
    gateway.sync()
    (node,) = gateway.state()["nodes"]
    assert node["approved"] == [] and gateway.mail()["trusted_networks"] == ["10.0.0.0/24"] and "10.0.0.0/24" in gateway.state()["error"]
    files = nodes.tables(gateway.mail(), gateway.state())
    assert files[nodes.CLIENTS].splitlines()[1:] == ["10.0.0.5/32 spambuntu_node_1"] and files[nodes.senders_path(1)].splitlines()[1:] == ["/^<>$/ OK"]
    assert nodes.signing_limits(gateway.mail(), gateway.state()) == {NODE_IP: []}
    applied = len(gateway.applied)
    link.ask(hostile, "/v1/leave", {})                                          # répété : rien n'est réappliqué
    gateway.sync()
    assert len(gateway.applied) == applied and [e[0] for e in gateway.events()].count("node.left") == 1
    message = nodes.revoke({"id": node["id"], "actor": "admin"}, gateway.apply)["message"]           # seul l'administrateur lève le blocage
    assert "10.0.0.0/24" in message and gateway.state()["nodes"] == [] and gateway.state()["error"] == ""


def test_a_node_cannot_keep_root_busy(gateway, server, box, pair, monkeypatch):  # noqa: F811
    pair("exemple.fr")
    woken, hostile = [], client(server, box)
    monkeypatch.setattr(gw, "wake", lambda: woken.append(1))
    server.last_wake.clear()
    for i in range(10):
        link.ask(hostile, "/v1/status", {"report": {"domains": [f"d{i % 2}.fr"]}})
    assert len(woken) == 1


def test_a_node_cannot_write_in_the_alerts():
    paths = ["/", "/var", "/APPELEZ-LE-0800-000-000", "/var"]
    assert [d["path"] for d in nodes.clean_report({"disks": [{"path": p, "percent": 99} for p in paths]})["disks"]] == ["/", "/var", "/var"]
    assert set(link.DISKS) == set(nodes.DISKS)


def test_many_requests_at_once_are_served(gateway, server, box, pair):  # noqa: F811
    pair("exemple.fr")
    codes, hostile = [], client(server, box)
    threads = [threading.Thread(target=lambda: codes.append(hostile.call("POST", "/v1/recipients", {"hash": "x"})[0])) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert codes == [200] * 6
