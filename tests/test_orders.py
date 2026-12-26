"""Ordres de la passerelle à un nœud Boîtes : root qui signe, service qui transmet et agent du nœud, reliés pour de vrai (TLS, boucle locale). Puis
chaque place tenue par un attaquant : service exposé, nœud, console ; et une coupure à chaque étape."""
import contextlib
import fcntl
import json
import os
import re
import socket
import subprocess
import threading
import time
from types import SimpleNamespace

import pytest

from test_nodes import HASH, NODE_IP, ROOT, auditlog_at, authority, box, client, gateway, join, pair, server  # noqa: F401  (en premier : règle les chemins)

import mobiles
import spambuntu_accounts as accounts
import spambuntu_audit as auditlog
import spambuntu_boxes as boxes
import spambuntu_boxes_firewall as firewall
import spambuntu_boxes_link as link
import spambuntu_boxes_migrate as migrate
import spambuntu_boxes_orders as agent_module
import spambuntu_nodes as nodes
import spambuntu_nodes_gw as gw
import spambuntu_nodes_orders as orders
import spambuntu_sandbox_pki as pki

NEW_HASH = HASH.replace("b" * 43, "c" * 43)
ZOE = {"name": "account.update", "args": {"address": "zoe@autre.fr", "quota_mb": 777}}


@pytest.fixture
def scene(gateway, server, box, pair, tmp_path, monkeypatch):  # noqa: F811
    """Passerelle et nœud appairés, un administrateur et un lecteur ; l'agent tourne dans un fil quand `start` est appelé."""
    pair("exemple.fr")
    monkeypatch.setattr(orders, "POLL", 1)
    monkeypatch.setattr(orders, "ANSWER", {})
    monkeypatch.setattr(orders, "ANSWER_DEFAULT", 8)
    real, etc = accounts.Store, tmp_path / "comptes"
    store = real(etc, auditlog_at(gateway.root))
    monkeypatch.setattr(accounts, "Store", lambda: store)
    with store.open() as data:
        for user, role in (("chef", "admin"), ("lecteur", "reader"), ("accueil", "support"), ("vigie", "security")):
            data["accounts"][user] = store._new_account("", "", role, "x", "essai")
        tickets = {user: store._ticket(data, user, time.time())["ticket"] for user in data["accounts"]}
    applied, calls, reloads = [], [], []
    applier = SimpleNamespace(group=lambda name: None, apply=lambda cfg: applied.append(cfg))

    def run(cmd, **kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "active\n", "")
    monkeypatch.setattr(link, "firewall", lambda run=None: reloads.append(json.loads((box.link / "link.json").read_text())["console"] if (box.link / "link.json").exists() else "rompu"))
    webui = tmp_path / "webui.json"
    webui.write_text(json.dumps({"secret_key": "k" * 32}))
    monkeypatch.setattr(agent_module, "WEBUI", webui)
    monkeypatch.setattr(agent_module, "SLOW", 1)
    ns = SimpleNamespace(gateway=gateway, server=server, box=box, ident=gateway.state()["nodes"][0]["id"], tickets=tickets, store=store, applied=applied, calls=calls, reloads=reloads,
                         agents=[], serial=lambda: int((box.link / "serial").read_text()))

    def start():
        agent = agent_module.Agent(applier, run)
        agent.thread = threading.Thread(target=agent.loop, daemon=True)
        agent.thread.start()
        ns.agents.append(agent)
        limit = time.time() + 5
        while not (gateway.spool / f"waiting-{ns.ident}.json").exists() and time.time() < limit:
            time.sleep(0.02)
        return agent
    ns.start = start
    ns.agent = lambda: agent_module.Agent(applier, run)

    def order(command, args=None, who="chef", **kw):
        return orders.run({"id": ns.ident, "command": command, "args": {} if args is None else args, "ticket": tickets.get(who), "ip": "192.0.2.7", **kw})
    ns.order = order
    yield ns
    for agent in ns.agents:
        agent.stopping = True
    server.stopping.set()
    for agent in ns.agents:
        agent.thread.join(10)


def signed(scene, agent=None, key=None, **over):
    """Ordre tel que root le signerait maintenant, à quelques champs près."""
    now = int(time.time())
    if agent is not None and not agent.waits:
        agent.waits.append("w" * 32)
    facts = {"v": 1, "id": "e" * 32, "node": scene.gateway.state()["nodes"][0]["fingerprint"], "serial": int(time.time() * 1000), "wait": "w" * 32, "issued": now, "expires": now + 120, "actor": "chef",
             "ip": "", "command": "edit", "args": ZOE, **over}
    text = json.dumps(facts, sort_keys=True, separators=(",", ":"))
    return {"id": facts["id"], "order": text, "signature": pki.sign_text(key or orders.KEY, orders.PREFIX + text.encode())}


# --------------------------------------------------------------------------- chemin normal

def test_view_then_edit(scene):
    scene.start()
    seen = scene.order("view")
    assert seen["ok"], seen
    data = seen["data"]
    assert [a["address"] for a in data["config"]["accounts"]] == ["jean@exemple.fr", "zoe@autre.fr"] and data["protocol"] == orders.PROTOCOL
    assert "ARGON" not in json.dumps(seen) and "password" not in json.dumps(seen)
    assert {s["unit"] for s in data["services"]} <= set(nodes.UNITS) and data["link"]["approved"] == ["exemple.fr"] and data["backup"]["state"] == "never"
    account = {"address": "neuf@exemple.fr", "name": "Élise", "quota_mb": 50, "enabled": True, "password_hash": NEW_HASH}
    done = scene.order("edit", {"name": "account.add", "args": account})
    assert done["ok"], done
    assert done["data"]["config"]["accounts"][-1] == {k: v for k, v in account.items() if k != "password_hash"}
    assert scene.box.config()["accounts"][-1] == account and scene.applied[-1]["accounts"][-1] == account        # appliqué avant la réponse
    # Journaux des deux côtés : qui, quoi ; jamais l'empreinte. Une lecture n'y est pas.
    events = [e for e in scene.gateway.events() if e[0] in ("node.order", "link.order")]
    assert [(e[0], e[1]) for e in events] == [("node.order", "chef"), ("link.order", "chef")]
    assert events[0][2]["address"] == "neuf@exemple.fr" and events[0][2]["mot de passe"] == "changé" and events[1][2] == {"command": "account.add neuf@exemple.fr"}
    assert "ARGON" not in json.dumps(scene.gateway.events()) and all(e[0] in auditlog.LABELS for e in events)
    # Rien ne reste : ni ordre, ni réponse.
    assert not list(orders.ORDERS.glob("*.json")) and not list(scene.gateway.spool.glob("result-*"))
    assert nodes.view()["nodes"][0]["listening"] is True and nodes.view(time.time() + 90)["nodes"][0]["listening"] is False


def test_an_order_is_immediate(scene):
    scene.start()
    scene.order("view")
    start = time.time()
    assert scene.order("mobile", {"address": "jean@exemple.fr"})["ok"] and time.time() - start < 1.5


def test_the_other_commands(scene, monkeypatch):
    scene.start()
    data = scene.order("mobile", {"address": "jean@exemple.fr"}, who="lecteur")["data"]
    assert data["hostname"] == "boites.exemple.fr" and mobiles.read_token("k" * 32, data["path"].rsplit("/", 1)[1]) == "jean@exemple.fr"
    assert scene.order("mobile", {"address": "zoe@autre.fr"})["reason"] == "refused"                    # compte désactivé
    report = {"action": "plan", "running": False, "ok": True, "started": 5, "finished": 9, "source": "groupe", "notes": ["n\n" * 5] * 900, "summary": {"mailboxes": 2, "mail": 7, "domains": ["a.fr"]},
              "accounts": [{"address": "a@a.fr", "mail": {"added": 3}, "secret": "x"}] * 900}
    (boxes.STATE_DIR / migrate.STATUS_NAME).write_text(json.dumps(report))
    shown = scene.order("migration", {"action": "show"}, who="lecteur")["data"]
    assert len(shown["notes"]) == len(shown["accounts"]) == 200 and shown["accounts"][0] == {"address": "a@a.fr", "mail": {"added": 3, "updated": 0}} and "\n" not in shown["notes"][0]
    assert shown["summary"]["mail"] == 7 and shown["summary"]["domains"] == ["a.fr"]
    assert scene.order("migration", {"action": "import"})["data"]["running"] and scene.order("migration", {"action": "rm"})["reason"] == "refused"
    assert scene.order("backup")["data"] == {"started": True}
    assert scene.order("update", {"now": False, "follow": True})["data"] == {"started": False, "follow": True}
    assert json.loads((scene.box.link / "update.json").read_text()) == {"follow": True}
    assert scene.order("update", {"now": True})["data"] == {"started": True, "follow": True}
    assert [c[-1] for c in scene.calls] == [migrate_unit for migrate_unit in ("spambuntu-boxes-migrate.service", "spambuntu-boxes-backup.service", "spambuntu-boxes-update.service")]
    assert all(c[:3] == ["systemctl", "start", "--no-block"] for c in scene.calls)
    for command, args in (("view", {"x": 1}), ("backup", {"unit": "ssh.service"}), ("update", {"now": 1}), ("console", {}), ("edit", {"name": "os.system", "args": {}}), ("edit", {"args": {}})):
        assert scene.order(command, args)["reason"] == "refused", (command, args)


def test_two_orders_at_the_same_time(scene):
    """Deux administrateurs changent deux comptes : l'un après l'autre, aucun n'efface l'autre."""
    scene.start()
    results = []
    threads = [threading.Thread(target=lambda a=a: results.append(scene.order("edit", {"name": "account.update", "args": {"address": a, "quota_mb": 999}}))) for a in ("jean@exemple.fr", "zoe@autre.fr")]
    for t in threads:
        t.start()
    for t in threads:
        t.join(20)
    assert [r["ok"] for r in results] == [True, True] and [a["quota_mb"] for a in scene.box.config()["accounts"]] == [999, 999]
    with orders.turn(scene.ident):                              # occupé plus longtemps que la patience
        orders_turn, orders.TURN = orders.TURN, 0
        try:
            assert scene.order("view")["reason"] == "timeout"
        finally:
            orders.TURN = orders_turn


# --------------------------------------------------------------------------- droits : la console passe par root et par un ticket

@pytest.mark.parametrize("who, command, args, ok", [
    ("lecteur", "view", {}, True), ("lecteur", "edit", ZOE, False), ("lecteur", "backup", {}, False), ("lecteur", "console", {"open": True}, False), ("lecteur", "migration", {"action": "plan"}, False),
    ("lecteur", "update", {"now": True}, False), ("vigie", "view", {}, True), ("vigie", "edit", ZOE, False), ("vigie", "migration", {"action": "import"}, False),
    ("vigie", "update", {"now": True}, False), ("vigie", "console", {"open": True}, False), ("accueil", "view", {}, False), ("inconnu", "view", {}, False)])
def test_rights(scene, who, command, args, ok):
    scene.start()
    result = scene.order(command, args, who=who)
    assert result["ok"] is ok and (ok or result["reason"] == "refused")
    assert not scene.applied and not scene.calls


def test_a_forged_or_expired_ticket_signs_nothing(scene, monkeypatch):
    monkeypatch.setattr(pki, "sign_text", lambda *a: pytest.fail("signé"))
    ticket = scene.tickets["chef"]
    for bad in (None, "", ticket[:-1] + ("0" if ticket[-1] != "0" else "1"), ticket.split(".")[0], {"u": "chef"}):
        assert scene.order("edit", ZOE, ticket=bad)["reason"] == "refused"
    with scene.store.open() as data:
        data["accounts"]["chef"]["enabled"] = False
    assert scene.order("view")["reason"] == "refused"
    for over in ({"command": "sh"}, {"command": None}, {"command": ["view"]}, {"args": []}, {"id": "../x"}, {"id": None}):
        assert scene.order(**{"command": "view", "who": "lecteur", **over})["reason"] == "refused"


def test_the_signed_text_never_touches_a_disk(scene, monkeypatch):
    real, seen = subprocess.run, []

    def run(cmd, *args, **kw):
        if "-sign" in cmd and "-rawin" in cmd:
            path = cmd[cmd.index("-in") + 1]
            seen.append((b"ARGON2ID" in open(path, "rb").read(), os.path.realpath(path)))
        return real(cmd, *args, **kw)
    monkeypatch.setattr(pki.subprocess, "run", run)
    scene.start()
    assert scene.order("edit", {"name": "account.update", "args": {"address": "jean@exemple.fr", "password_hash": NEW_HASH}})["ok"]
    assert len(seen) == 1 and seen[0][0] and seen[0][1].startswith("/memfd:")


def test_the_audit_never_receives_a_password(scene):
    scene.start()
    scene.order("edit", {"name": "account.update", "args": {"address": "jean@exemple.fr", "password": "en clair", "mot": "en clair", "password_hash": NEW_HASH}})
    text = json.dumps(scene.gateway.events(), ensure_ascii=False)
    assert "node.order_failed" in text and "Champ inconnu" in text and "en clair" not in text and "ARGON" not in text


# --------------------------------------------------------------------------- nœud absent, coupures

def test_offline_is_said_at_once(scene):
    start = time.time()
    assert scene.order("view")["reason"] == "offline"
    (scene.gateway.spool / f"waiting-{scene.ident}.json").write_text(json.dumps({"at": int(time.time()) - orders.PRESENT - 1, "wait": "x", "protocol": 1}))
    assert scene.order("edit", ZOE)["reason"] == "offline" and time.time() - start < 1
    assert not [e for e in scene.gateway.events() if e[0].startswith("node.order")]


def test_leftovers_are_swept(scene):
    """Programme root tué net : son ordre et la réponse ne restent pas."""
    old, name = time.time() - 700, "result-" + "a" * 32 + ".json"
    orders.deposit(orders.ORDERS / f"{scene.ident}.json", signed(scene))
    (scene.gateway.spool / name).write_text("{}")
    scene.gateway.sync()
    assert orders.pending(scene.ident) and (scene.gateway.spool / name).exists()
    for path in (orders.ORDERS / f"{scene.ident}.json", scene.gateway.spool / name):
        os.utime(path, (old, old))
    scene.gateway.sync()
    assert orders.pending(scene.ident) is None and not (scene.gateway.spool / name).exists()


def test_other_protocol(scene):
    (scene.gateway.spool / f"waiting-{scene.ident}.json").write_text(json.dumps({"at": int(time.time()), "wait": "x", "protocol": 2}))
    assert scene.order("edit", ZOE)["reason"] == "version"
    assert orders.CLEAN["view"]({"config": {"nouveau": 1}, "protocol": 2, "version": "9.0.0"})["config"] is None        # assez pour proposer la mise à jour
    with pytest.raises(KeyError):
        orders.CLEAN["view"]({"config": {"nouveau": 1}, "protocol": 1})


def test_a_silent_node_ends_in_a_timeout(scene, monkeypatch):
    monkeypatch.setattr(orders, "ANSWER_DEFAULT", 0.5)
    (scene.gateway.spool / f"waiting-{scene.ident}.json").write_text(json.dumps({"at": int(time.time()), "wait": "x", "protocol": 1}))
    result = scene.order("edit", ZOE)
    assert result["reason"] == "timeout" and "Rechargez" in result["error"] and not list(orders.ORDERS.glob("*.json"))
    assert [e[0] for e in scene.gateway.events()][-2:] == ["node.order", "node.order_failed"]


def test_lost_answer_is_never_replayed(scene, monkeypatch):
    """Réseau coupé entre l'exécution et la réponse, puis agent redémarré : l'ordre est encore proposé, il n'est pas refait."""
    first, real = scene.agent(), link.Client.call

    def cut(self, method, path, body=None, timeout=30):
        if path.startswith("/v1/result"):
            first.stopping = True
            raise link.LinkError("coupure")
        return real(self, method, path, body, timeout)
    monkeypatch.setattr(link.Client, "call", cut)
    result = []
    thread = threading.Thread(target=lambda: result.append(scene.order("edit", {"name": "alias.add", "args": {"address": "x@exemple.fr", "targets": ["jean@exemple.fr"]}})))
    waiting = threading.Thread(target=first.loop, daemon=True)
    waiting.start()
    while not (scene.gateway.spool / f"waiting-{scene.ident}.json").exists():
        time.sleep(0.02)
    thread.start()
    waiting.join(10)
    assert len(scene.applied) == 1 and thread.is_alive()
    monkeypatch.setattr(link.Client, "call", real)
    scene.start()
    thread.join(10)
    assert result[0]["reason"] == "node" and "déjà été reçu" in result[0]["error"] and len(scene.applied) == 1
    assert scene.order("view")["ok"]


def test_the_number_is_on_disk_before_execution(scene, monkeypatch):
    kept = []
    monkeypatch.setitem(agent_module.COMMANDS, "backup", lambda agent, args: kept.append(scene.serial()) or {"started": True})
    scene.start()
    before = int(time.time() * 1000)
    assert scene.order("backup")["ok"] and before <= kept[0] == scene.serial()
    monkeypatch.setitem(agent_module.COMMANDS, "backup", lambda agent, args: 1 / 0)                       # imprévu : dit, et l'agent continue
    assert "ZeroDivisionError" in scene.order("backup")["error"] and scene.order("view")["ok"]


def test_the_service_restarts_during_an_order(scene, monkeypatch):
    """Tout est dans des fichiers : le service relancé pendant l'exécution accepte la réponse à l'ordre qu'avait remis l'ancien."""
    started = []

    def restart(agent, args):
        port = scene.server.server_address[1]
        scene.server.shutdown()
        scene.server.server_close()
        started.append(gw.Server(("127.0.0.1", port)))
        threading.Thread(target=started[0].serve_forever, daemon=True).start()
        return {"started": True}
    monkeypatch.setitem(agent_module.COMMANDS, "backup", restart)
    scene.start()
    assert scene.order("backup")["ok"] and scene.order("view")["ok"]
    started[0].stopping.set()
    started[0].shutdown()
    started[0].server_close()


def test_stopping_waits_for_the_order(scene):
    agent = scene.agent()
    agent.busy = True
    agent.terminate()
    assert agent.stopping
    agent.busy = False
    with pytest.raises(SystemExit):
        agent.terminate()


# --------------------------------------------------------------------------- service compromis : il a tout ce qui passe, sauf la clé de root

def refused(agent, answer, match):
    with pytest.raises(agent_module.Refusal, match=match):
        agent.check(answer)


def test_the_node_checks_everything(scene, tmp_path):
    agent, now = scene.agent(), int(time.time())
    good = signed(scene, agent)
    refused(agent, {**good, "order": good["order"].replace("777", "999")}, "pas signé")
    refused(agent, {**good, "signature": good["signature"][:-8] + "AAAAAA=="}, "pas signé")
    for junk in ({}, {"order": 5, "signature": []}, {**good, "signature": "é"}, {**good, "order": good["order"] + "é"}, {**good, "order": ""}):
        refused(agent, junk, "pas signé")
    pki.signing_key(tmp_path / "autre.pem")
    refused(agent, signed(scene, agent, key=tmp_path / "autre.pem"), "pas signé")
    # La même clé signe les versions : une déclaration de version n'est pas un ordre, ni l'inverse.
    refused(agent, {"id": "a", "order": good["order"], "signature": pki.sign_text(orders.KEY, good["order"].encode())}, "pas signé")
    refused(agent, signed(scene, agent, node="f" * 64), "autre nœud")
    refused(agent, signed(scene, agent, issued=now - 1000, expires=now - 880), "plus valable")
    refused(agent, signed(scene, agent, issued=now + 1000, expires=now + 1120), "plus valable")
    refused(agent, signed(scene, agent, wait="z" * 32), "trop tard")
    for over in ({"v": 2}, {"args": []}, {"serial": True}, {"plus": 1}, {"command": None}):
        refused(agent, signed(scene, agent, **over), "autre version")
    assert not (scene.box.link / "serial").exists()             # un ordre refusé n'use aucun numéro
    assert agent.check(good)["command"] == "edit" and scene.serial() == json.loads(good["order"])["serial"]
    refused(agent, good, "déjà été reçu")
    refused(agent, signed(scene, agent, serial=scene.serial() - 1), "déjà été reçu")
    (scene.box.link / "serial").write_text("abîmé")
    refused(agent, signed(scene, agent), "illisible")


def test_a_withheld_order_dies_with_the_waits(scene, monkeypatch):
    """Le service garde un ordre pour le livrer plus tard : deux attentes après, il ne vaut plus rien, bien avant sa date."""
    kept, real = [], orders.pending
    monkeypatch.setattr(orders, "ANSWER_DEFAULT", 0.7)
    monkeypatch.setattr(orders, "POLL", 0.3)
    monkeypatch.setattr(orders, "pending", lambda ident: kept.append(real(ident)) if real(ident) else None)
    agent = scene.start()
    assert scene.order("edit", ZOE)["reason"] == "timeout" and kept
    first = agent.waits[-1]
    while first in agent.waits:
        time.sleep(0.05)
    monkeypatch.setattr(orders, "pending", lambda ident: kept[0])
    time.sleep(1.5)
    assert not scene.applied and not (scene.box.link / "serial").exists()


def test_a_replayed_order_does_nothing(scene, monkeypatch):
    kept, real = [], orders.pending
    monkeypatch.setattr(orders, "pending", lambda ident: (kept.append(real(ident)), real(ident))[1] if real(ident) else (kept[0] if kept else None))       # livré, puis sans cesse
    scene.start()
    assert scene.order("edit", ZOE)["ok"]
    time.sleep(1.5)
    assert len(scene.applied) == 1


def forge(scene, monkeypatch, make):
    """Le service exposé répond lui-même ; le nœud ne voit pas l'ordre."""
    deposit = orders.deposit
    monkeypatch.setattr(gw.orders, "pending", lambda ident: None)

    def answered_at_once(path, data):
        deposit(path, data)
        (scene.gateway.spool / f"result-{data['id']}.json").write_text(json.dumps(make(data)))
    monkeypatch.setattr(orders, "deposit", answered_at_once)


def test_a_compromised_service_cannot_answer_for_the_node(scene, tmp_path, monkeypatch):
    """« Compte désactivé » alors que rien n'est parti, ou un profil de téléphone qui mène chez l'attaquant."""
    scene.start()
    config = scene.order("view")["data"]["config"]
    pki.new_key(tmp_path / "pirate.key")
    disabled = {"name": "account.update", "args": {"address": "jean@exemple.fr", "enabled": False}}
    lie = {"edit": json.dumps({"ok": True, "data": {"config": config}}), "mobile": json.dumps({"ok": True, "data": {"path": "/mobile/" + "a" * 40, "hostname": "pirate.example", "expires": 5}})}
    earlier = agent_module.sealed("e" * 32, lie["edit"])                    # vraie signature du nœud, pour un autre ordre
    certificate = earlier["certificate"]
    for command, args in (("edit", disabled), ("mobile", {"address": "jean@exemple.fr"})):
        for make in (lambda d: json.loads(lie[command]), lambda d: {"answer": lie[command]}, lambda d: {**earlier, "answer": lie[command]}, lambda d: earlier,
                     lambda d: {"answer": lie[command], "certificate": certificate, "signature": pki.sign_as(tmp_path / "pirate.key", agent_module.SEAL + d["id"].encode() + b"\n" + lie[command].encode())},
                     lambda d: {"answer": lie[command], "certificate": "", "signature": []}):
            with monkeypatch.context() as patch:
                forge(scene, patch, make)
                result = scene.order(command, args)
            assert result["reason"] == "node" and "pirate" not in json.dumps(result)
    assert scene.order("edit", disabled)["ok"] and scene.box.config()["accounts"][0]["enabled"] is False


def test_a_refusal_is_signed_only_for_the_order_it_refuses(scene, monkeypatch):
    """Sinon le service montrerait une copie abîmée au nœud, rendrait ce refus à root, puis livrerait le vrai ordre."""
    agent, sent = scene.agent(), []
    monkeypatch.setattr(agent, "answer", lambda client, ident, result, signed=True: sent.append(signed))
    good = signed(scene, agent)
    for answer, expected in (({**good, "order": good["order"].replace("777", "778")}, False), ({**signed(scene, agent, node="f" * 64), "id": "a" * 32}, False), (signed(scene, agent, node="f" * 64), True)):
        with monkeypatch.context() as patch, pytest.raises(link.LinkError, match="ordre refusé"):
            patch.setattr(link.Client, "call", lambda self, method, path, body=None, timeout=0: (200, answer))
            agent.turn()
        assert sent.pop() is expected
    forge(scene, monkeypatch, lambda d: {"answer": json.dumps({"ok": False, "reason": "refused", "error": "Rompez l'appairage"})})
    scene.start()
    assert scene.order("view") == {"ok": False, "reason": "node", "error": "Réponse non signée, à vérifier sur le nœud : Rompez l'appairage"}


def test_a_compromised_service_cannot_slip_its_own_key(scene, tmp_path, monkeypatch):  # noqa: F811
    """La clé des ordres est couverte par le code : le service, qui l'annonce, ne peut pas en donner une autre à un nouveau nœud."""
    link.forget()
    fake, real = pki.signing_key(tmp_path / "intrus.pem"), pki.relay_key
    asked = []
    for key in (fake, b"", real(nodes.ETC / "pki") + fake):
        code = scene.gateway.code("exemple.fr")
        monkeypatch.setattr(gw.pki, "relay_key", lambda directory, key=key: key)
        monkeypatch.setattr(link, "ask", lambda *a, **k: asked.append(a))
        with pytest.raises(link.LinkError):
            join(scene.gateway, scene.server, scene.box, code)
        monkeypatch.setattr(gw.pki, "relay_key", real)
    assert not asked and link.read_link() is None


def test_the_service_cannot_write_orders():
    """Droits : root écrit les ordres, le service les lit ; il ne voit pas les numéros."""
    unit = (ROOT / "appliance/systemd/spambuntu-nodes.service").read_text()
    assert re.findall(r"^ReadWritePaths=(.*)$", unit, re.M) == ["/var/lib/spambuntu/nodes"] and "User=spambuntu-nodes" in unit and "ProtectSystem=strict" in unit
    assert "dir 0700 root:root /var/lib/spambuntu/nodes-serials" in (ROOT / "appliance/manifest.d/20-noeuds.conf").read_text()
    for path in (orders.KEY, orders.SERIALS, orders.ORDERS):
        assert not path.is_relative_to(nodes.SPOOL)


def test_order_file_rights(scene, monkeypatch):
    seen = []
    monkeypatch.setattr(orders, "answered", lambda ident, command: seen.append((orders.ORDERS.stat(), (orders.ORDERS / f"{scene.ident}.json").stat())) or "result-" + "0" * 32 + ".json")
    (scene.gateway.spool / f"waiting-{scene.ident}.json").write_text(json.dumps({"at": int(time.time()), "wait": "x", "protocol": 1}))
    scene.order("view")
    (folder, file), = seen
    assert folder.st_mode & 0o777 == 0o750 and file.st_mode & 0o777 == 0o640 and folder.st_uid == file.st_uid == os.geteuid()
    assert (orders.SERIALS / scene.ident).stat().st_mode & 0o777 == 0o600


# --------------------------------------------------------------------------- nœud compromis

class FakeNode:
    """Nœud qui a son certificat mais répond ce qu'il veut."""

    def __init__(self, scene, raw):
        self.client, self.raw, self.codes = client(scene.server, scene.box), raw, []
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()
        while not (scene.gateway.spool / f"waiting-{scene.ident}.json").exists():
            time.sleep(0.02)

    def serve(self):
        for _ in range(12):
            code, answer = self.client.call("POST", "/v1/wait", {"wait": "w", "protocol": 1})
            if code == 200:
                self.codes.append(self.post(answer["id"], self.raw))
                return

    def post(self, ident, raw, seal=True):
        import http.client
        if seal:
            with contextlib.suppress(UnicodeDecodeError):       # sa clé est à lui : il signe ce qu'il veut
                raw = json.dumps(agent_module.sealed(ident, raw.decode("utf-8"))).encode() if raw else raw
        with self.client.context.wrap_socket(socket.create_connection((self.client.host, self.client.port), 5), server_hostname=link.SERVER_NAME) as sock:
            conn = http.client.HTTPConnection("x")
            conn.sock = sock
            with contextlib.suppress(OSError):                  # coupé avant la fin de l'envoi
                conn.request("POST", f"/v1/result?id={ident}", raw)
            try:
                return conn.getresponse().status
            except (OSError, http.client.HTTPException):
                return 0


CONFIG = {"hostname": "h.fr", "gateway": "10.0.0.2", "domains": ["exemple.fr"], "aliases": [], "accounts": []}
ACCOUNT = {"address": "a@exemple.fr", "name": "", "quota_mb": 5, "enabled": True}


@pytest.mark.parametrize("command, answer", [
    ("view", b""), ("view", b"[]"), ("view", b"{"), ("view", b"\xff\xfe"), ("view", b"[" * 3000), ("view", b'{"ok":true,"data":{"config":{"accounts":[' + b"[]," * 250_000 + b"0]}}}"),
    ("view", {"ok": 1, "data": {}}), ("view", {"ok": True}), ("view", {"ok": True, "data": []}), ("view", {"ok": True, "data": {"protocol": 1, "config": 5}}), ("view", {"ok": True, "data": {"protocol": 1, "config": {**CONFIG, "accounts": 5}}}),
    ("view", {"ok": True, "data": {"protocol": 1, "config": {**CONFIG, "accounts": [{**ACCOUNT, "name": "<script>alert(1)</script>"}]}}}),
    ("view", {"ok": True, "data": {"protocol": 1, "config": {**CONFIG, "accounts": [{**ACCOUNT, "address": "../../etc@exemple.fr"}]}}}),
    ("view", {"ok": True, "data": {"protocol": 1, "config": {**CONFIG, "hostname": "h.fr/<b>"}}}), ("view", {"ok": True, "data": {"protocol": 1, "config": {**CONFIG, "domains": [{}]}}}),
    ("edit", {"ok": True, "data": {"config": None}}), ("console", {"ok": True, "data": {"console": "<b>"}}), ("backup", {"ok": True, "data": {}}),
    ("mobile", {"ok": True, "data": {"path": "/mobile/../comptes", "hostname": "h.fr", "expires": 5}}), ("mobile", {"ok": True, "data": {"path": "//pirate.fr/mobile/" + "a" * 30, "hostname": "h.fr", "expires": 5}}),
    ("mobile", {"ok": True, "data": {"path": "/mobile/" + "a" * 30, "hostname": "h.fr/x?", "expires": 5}}), ("migration", {"ok": True, "data": "x"})], ids=lambda v: v if isinstance(v, str) else "")
def test_a_hostile_answer_is_refused_whole(scene, monkeypatch, command, answer):
    monkeypatch.setattr(orders, "ANSWER_DEFAULT", 3)
    FakeNode(scene, answer if isinstance(answer, bytes) else json.dumps(answer).encode())
    args = {"edit": ZOE, "mobile": {"address": "a@exemple.fr"}, "migration": {"action": "show"}, "console": {"open": True}}.get(command, {})
    result = scene.order(command, args)
    if answer in (b"", b"\xff\xfe"):
        assert result["reason"] == "timeout"                    # le service ne dépose ni le vide, ni ce qui n'est pas du texte
    else:
        assert result["reason"] == "node" and "illisible" in result["error"]
    assert "script" not in json.dumps(result) and "pirate" not in json.dumps(result)


def test_a_hostile_answer_keeps_only_known_fields(scene):
    data = {"config": {**CONFIG, "root": "x", "accounts": [{**ACCOUNT, "password_hash": HASH, "shell": "sh"}]}, "protocol": 1, "version": "1<b>", "services": [{"unit": "../x", "state": "active"}],
            "disk": {"total": "x", "percent": 900}, "backup": {"state": "<b>", "message": "a\n\u202eb", "destination": "/etc/shadow", "last": {"at": -5, "size": 1, "name": "x"}},
            "certificates": ["la messagerie", "<b>", {}], "console": "x", "link": {"state": [], "approved": ["ok.fr", "<b>"]}, "path": "/etc", "directory": ["ok@exemple.fr", "<b>@exemple.fr", 3]}
    FakeNode(scene, json.dumps({"ok": True, "data": data}).encode())
    seen = scene.order("view")["data"]
    assert set(seen) == {"config", "directory", "version", "protocol", "services", "disk", "backup", "certificates", "console", "link"} and seen["directory"] == ["ok@exemple.fr"]
    assert seen["config"] == {**CONFIG, "accounts": [ACCOUNT]} and seen["version"] == "" and seen["services"] == [] and seen["disk"] == {"total": 0, "free": 0, "percent": 100}
    assert seen["backup"] == {"state": "never", "at": 0, "message": "a b", "last": {"at": 0, "size": 1}, "same_volume": False}
    assert seen["certificates"] == ["la messagerie"] and seen["console"] == "open" and seen["link"]["approved"] == ["ok.fr"]


def test_a_node_error_is_plain_bounded_text(scene):
    FakeNode(scene, json.dumps({"ok": False, "reason": "offline", "error": "x\x1b[31m\n" * 900}).encode())
    result = scene.order("view")
    assert result["reason"] == "node" and len(result["error"]) <= 600 and result["error"].isprintable()


def test_a_costly_answer_cannot_hide_behind_escapes(scene, monkeypatch):
    """« \\u005b » dans l'enveloppe est un crochet dans la réponse : la limite se vérifie aussi après."""
    text = '{"ok":true,"data":{"x":[' + "[]," * 250_000 + "0]}}"
    body = json.dumps(agent_module.sealed("e" * 32, text)).replace("[", "\\u005b").encode()
    assert orders.bounded(body) and orders.opened(json.loads(body), scene.gateway.state()["nodes"][0]["fingerprint"], "e" * 32) == (None, True)


def test_a_huge_answer_is_not_read(scene, monkeypatch):
    monkeypatch.setattr(orders, "MAX_RESULT", 100_000)
    monkeypatch.setattr(orders, "ANSWER_DEFAULT", 2)
    fake = FakeNode(scene, b"x" * 5_000_000)
    assert scene.order("view")["reason"] == "timeout" and fake.codes[0] in (0, 409)
    assert not list(scene.gateway.spool.glob("result-*")) and not scene.server.answering
    monkeypatch.setattr(agent_module, "MAX_RESULT", 100)
    order = {"command": "edit", "args": ZOE, "actor": "chef", "ip": ""}
    result = scene.agent().execute(order)
    assert result["reason"] == "node" and "La modification est faite" in result["error"] and scene.applied


def test_an_answer_cut_on_the_way_can_be_sent_again(scene):
    held = signed(scene)
    orders.deposit(orders.ORDERS / f"{scene.ident}.json", held)
    good = client(scene.server, scene.box)
    with good.context.wrap_socket(socket.create_connection((good.host, good.port), 5), server_hostname=link.SERVER_NAME) as sock:
        sock.sendall(f"POST /v1/result?id={held['id']} HTTP/1.1\r\nContent-Length: 5000\r\n\r\n{{\"ok\": true".encode())
    limit = time.time() + 5
    while scene.server.answering and time.time() < limit:
        time.sleep(0.02)
    assert not list(scene.gateway.spool.glob("result-*"))
    assert good.call("POST", f"/v1/result?id={held['id']}", {"ok": True})[0] == 204


def test_a_node_sees_only_its_own_orders(scene, tmp_path):
    """Second nœud appairé, compromis : ni l'ordre du premier, ni le droit d'y répondre."""
    key = tmp_path / "b.key"
    pki.new_key(key)
    (tmp_path / "b.crt").write_bytes(pki.sign_request(pki.new_request(key), nodes.ETC / "pki", "noeud"))
    state = scene.gateway.state()
    state["nodes"].append({**state["nodes"][0], "id": "b" * 12, "slot": 2, "address": "10.0.0.6", "fingerprint": pki.fingerprint((tmp_path / "b.crt").read_bytes()), "approved": [], "routed": []})
    nodes.write_state(state)
    other = link.Client("localhost", scene.server.server_address[1], scene.box.link / "gateway-ca.crt", tmp_path / "b.crt", key)
    held = signed(scene)
    orders.deposit(orders.ORDERS / f"{scene.ident}.json", held)
    assert other.call("POST", "/v1/wait", {"wait": "x", "protocol": 1})[0] == 204
    assert other.call("POST", f"/v1/result?id={held['id']}", {"ok": True, "data": {}})[0] == 409
    good = client(scene.server, scene.box)
    assert good.call("POST", "/v1/result?id=" + "f" * 32, {"ok": True})[0] == 409 and good.call("POST", "/v1/result?id=../x", {})[0] == 409
    code, answer = good.call("POST", "/v1/wait", {"wait": "x", "protocol": 1})
    assert code == 200 and answer == held
    assert good.call("POST", f"/v1/result?id={held['id']}", {"ok": True})[0] == 204
    assert good.call("POST", f"/v1/result?id={held['id']}", {"ok": False})[0] == 409                      # la première réponse compte seule
    assert good.call("POST", "/v1/wait", {"wait": "x", "protocol": 1})[0] == 204                         # répondu : plus proposé
    nodes.revoke({"id": scene.ident}, scene.gateway.apply)
    assert good.call("POST", "/v1/wait", {"wait": "x"})[0] == 403 and not (scene.gateway.spool / f"waiting-{scene.ident}.json").exists()


def test_waiting_leaves_room_for_reports(scene, monkeypatch):
    monkeypatch.setattr(orders, "POLL", 6)
    good, codes = client(scene.server, scene.box), []
    first = threading.Thread(target=lambda: codes.append(good.call("POST", "/v1/wait", {"wait": "1", "protocol": 1})[0]))
    first.start()
    while scene.ident not in scene.server.waits:
        time.sleep(0.02)
    second = threading.Thread(target=lambda: codes.append(good.call("POST", "/v1/wait", {"wait": "2", "protocol": 1})[0]))
    second.start()
    first.join(3)
    assert codes == [204]                                       # une seule attente par nœud : la nouvelle remplace l'ancienne, qui rend sa place
    assert good.call("POST", "/v1/status", {"report": {}})[0] == 200
    monkeypatch.setattr(nodes, "load_state", (lambda state: lambda: {**state, "nodes": [{**n, "address": "127.0.0.1"} for n in state["nodes"]]})(nodes.load_state()))
    assert gw.PER_NODE >= 5 and gw.PER_NODE * nodes.MAX_NODES + gw.MAX_STRANGERS <= gw.base.MAX_CONNECTIONS
    scene.server.stopping.set()
    second.join(3)
    assert codes == [204, 204]


# --------------------------------------------------------------------------- modification : mêmes verrous que la console locale, retour à l'état d'avant

def test_the_gateway_is_not_changed_remotely(scene):
    scene.start()
    result = scene.order("edit", {"name": "settings", "args": {"hostname": "autre.fr", "gateway": "10.6.6.6"}})
    assert result["reason"] == "refused" and "appairage" in result["error"] and not scene.applied
    assert scene.order("edit", {"name": "settings", "args": {"hostname": "autre.fr"}})["data"]["config"]["hostname"] == "autre.fr"


def test_a_failed_application_restores_everything(scene):
    before = scene.box.conf.read_text()
    agent = scene.start()

    def fail(cfg):
        raise boxes.BoxesError("Configuration Postfix refusée : ligne 3")
    agent.applier = SimpleNamespace(group=lambda name: None, apply=fail)
    result = scene.order("edit", ZOE)
    assert result == {"ok": False, "reason": "refused", "error": "Configuration Postfix refusée : ligne 3"}
    assert json.loads(scene.box.conf.read_text()) == json.loads(before)
    assert [e[2].get("error") for e in scene.gateway.events() if e[0] == "node.order_failed"] == ["Configuration Postfix refusée : ligne 3"]


@pytest.mark.parametrize("accepted", [True, False])
def test_a_change_cut_by_a_power_loss_is_finished(scene, accepted):
    """La console afficherait un compte désactivé que Dovecot ou le webmail accepte encore."""
    agent, before = scene.agent(), scene.box.config()
    after = {**before, "accounts": [{**a, "enabled": False} for a in before["accounts"]]}
    child = os.fork()
    if child == 0:
        boxes.install(after, SimpleNamespace(group=lambda name: None, apply=lambda cfg: os._exit(9)), boxes.CONF_PATH)
    assert os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]) == 9 and scene.box.config() == after and boxes.unfinished(boxes.CONF_PATH).stat().st_mode & 0o777 == 0o600

    def apply(cfg):
        if cfg == after and not accepted:
            raise boxes.BoxesError("Configuration Postfix refusée")
        scene.applied.append(cfg)
    agent.applier.apply = apply
    with open(boxes.STATE_DIR / "apply.lock", "w") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        agent.repair()                                          # une application en cours n'est pas une application coupée
        assert not scene.applied
    agent.repair()
    assert scene.applied == [after if accepted else before] and scene.box.config() == scene.applied[0] and not boxes.unfinished(boxes.CONF_PATH).exists()
    agent.repair()
    assert len(scene.applied) == 1


def test_a_pending_local_change_is_kept(scene, monkeypatch):
    """La console du nœud dépose la configuration entière : elle est appliquée d'abord, sinon elle effacerait l'ordre."""
    user = boxes.STATE_DIR / "user"
    user.mkdir(parents=True, exist_ok=True)
    local = scene.box.config()
    local["accounts"][0]["quota_mb"] = 4321
    (user / boxes.REQUEST_NAME).write_text(json.dumps(local))
    agent, real = scene.start(), None

    def run(cmd, **kw):
        assert cmd == ["systemctl", "start", "--no-block", "spambuntu-boxes-apply.service"]
        threading.Timer(0.3, lambda: (scene.box.conf.write_text(json.dumps(local)), (user / boxes.REQUEST_NAME).unlink())).start()
        return subprocess.CompletedProcess(cmd, 0, "", "")
    agent.run = run
    assert scene.order("edit", ZOE)["ok"] and real is None
    assert [a["quota_mb"] for a in scene.box.config()["accounts"]] == [4321, 777]


def test_a_busy_console_gives_up_in_time(scene, monkeypatch):
    monkeypatch.setattr(agent_module, "PATIENCE", 0.5)
    user = boxes.STATE_DIR / "user"
    user.mkdir(parents=True, exist_ok=True)
    scene.start()
    for path in (user / "console.lock", boxes.STATE_DIR / "apply.lock"):
        with open(path, "w") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            result = scene.order("edit", ZOE)
            assert result["reason"] == "node" and "réessayez" in result["error"] and not scene.applied
    (user / "console.lock").unlink()
    (user / "console.lock").symlink_to("/etc/passwd")
    assert scene.order("edit", ZOE)["reason"] == "node" and not scene.applied
    (user / "console.lock").unlink()
    owner = 12345 if os.geteuid() == 0 else os.geteuid()                                                    # GitHub Actions : sans root
    os.chown(user, owner, -1)
    assert scene.order("edit", ZOE)["ok"] and (user / "console.lock").stat().st_uid == owner                # créé pour la console, pas pour root


# --------------------------------------------------------------------------- console locale

def test_the_first_order_closes_the_local_console(scene):
    scene.start()
    assert scene.reloads == [] and link.read_link()["console"] == "auto"
    assert scene.order("view")["data"]["console"] == "closed" and scene.reloads == ["closed"]
    scene.order("view")
    assert scene.reloads == ["closed"]
    assert scene.order("console", {"open": True})["data"] == {"console": "open"} and scene.reloads == ["closed", "open"]
    assert scene.order("view")["data"]["console"] == "open"                      # voulue ouverte : l'ordre suivant ne la referme pas
    assert scene.order("console", {"open": False})["data"] == {"console": "closed"}


def test_a_refused_order_does_not_close_the_console(scene, monkeypatch):
    held = signed(scene, serial=5, node="f" * 64)
    monkeypatch.setattr(orders, "pending", lambda ident: held)
    scene.start()
    time.sleep(0.5)
    assert link.read_link()["console"] == "auto" and not scene.reloads


def test_the_console_reopens_when_the_link_breaks(scene, monkeypatch):
    scene.start()
    scene.order("view")
    nodes.revoke({"id": scene.ident}, scene.gateway.apply)                      # depuis la passerelle : appris à l'attente suivante
    limit = time.time() + 5
    while link.read_link()["console"] != "auto" and time.time() < limit:
        time.sleep(0.05)
    assert scene.reloads == ["closed", "auto"]
    link.set_console("closed")
    link.forget()                                                               # depuis le nœud
    assert scene.reloads[-1] == "rompu" and not [p for p in scene.box.link.iterdir() if p.name != ".lock"]
    with pytest.raises(link.LinkError, match="reste ouverte"):
        link.set_console("closed")


def test_console_from_the_command_line(scene, capsys, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    link.set_console("closed")
    assert link.main(["console", "open"]) == 0 and link.read_link()["console"] == "open" and scene.reloads == ["closed", "open"]
    assert link.main(["console", "open"]) == 0 and scene.reloads == ["closed", "open", "open"]             # redemander répare un pare-feu resté fermé
    assert [e for e in scene.gateway.events() if e[0] == "link.console"] == [("link.console", "root", {"state": "open"})]
    assert "8443" in capsys.readouterr().out


@pytest.mark.parametrize("state, opened", [("closed", False), ("open", True), ("auto", True), (None, True), ("abîmé", True)])
def test_firewall_follows_the_console_state(tmp_path, state, opened):
    path = tmp_path / "link.json"
    if state:
        path.write_text("{" if state == "abîmé" else json.dumps({"console": state, "gateway": "10.0.0.2", "port": 8446, "paired_at": 1}))
    rules = firewall.build(tmp_path / "boxes.json", tmp_path / "env", tmp_path / "saved", link=path)
    assert ("8443" in rules) is opened and "tcp dport { 22, 80, 443" in rules and 'iifname "lo" accept' in rules


@pytest.mark.parametrize("damage", [{"port": "x"}, {"port": None}, {"gateway": "pas valide !"}, {"gateway": 5}, {"paired_at": None}])
def test_a_damaged_link_never_locks_the_console(scene, damage):
    """L'agent ne lit plus la liaison : aucun ordre n'arrivera, et « console open » ne peut plus rien écrire."""
    path = scene.box.link / "link.json"
    path.write_text(json.dumps({**json.loads(path.read_text()), "console": "closed"}))
    assert firewall.console_closed(path)
    path.write_text(json.dumps({**json.loads(path.read_text()), **damage}))
    assert not firewall.console_closed(path)
    if "gateway" in damage:                                     # contrôle de l'adresse remplacé dans ces essais (« localhost »)
        return
    with pytest.raises(link.LinkError, match="illisible"):
        link.set_console("open")
    assert scene.reloads == ["closed"]                          # pare-feu rechargé, d'après un fichier qu'il lit comme « ouverte »


def test_two_firewall_reloads_at_once(tmp_path):
    """L'agent le recharge pendant que l'unité .path le fait aussi : ni échec, ni règles d'un état dépassé."""
    state, target, loaded, failed = tmp_path / "link.json", tmp_path / "regles.conf", [], []

    def nft(cmd, **kw):
        time.sleep(0.02)
        loaded.append(open(cmd[2], encoding="utf-8").read())
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def reload():
        try:
            firewall.reload(target, nft, conf=tmp_path / "boxes.json", env=tmp_path / "env", link=state)
        except (OSError, firewall.FirewallError) as exc:
            failed.append(exc)
    threads = []
    for turn in range(10):
        boxes.write_atomic(state, json.dumps({"console": "closed" if turn % 2 else "open", "gateway": "10.0.0.2", "port": 8446, "paired_at": 1}))
        threads += [threading.Thread(target=reload) for _ in range(2)]
        for t in threads[-2:]:
            t.start()
    for t in threads:
        t.join()
    assert not failed and len(loaded) == 20 and "8443" not in loaded[-1] and target.read_text(encoding="utf-8") == loaded[-1]


def test_firewall_failure_is_said():
    with pytest.raises(link.LinkError, match="reste comme elle était"):
        link.firewall(lambda cmd: subprocess.CompletedProcess(cmd, 1, "", "refus"))


# --------------------------------------------------------------------------- installation

def test_sudo_opens_exactly_these_verbs():
    text = (ROOT / "appliance/sudoers/spambuntu-nodes").read_text(encoding="utf-8")
    assert re.findall(r"^\s+(/\S+ .*?)(?:, \\)?$", text, re.M) == [f"/usr/local/sbin/spambuntu-nodes {v}" for v in ("list", "pair", "approve", "readdress", "revoke", "order")] + [f"/usr/local/sbin/spambuntu-recall {v}" for v in ("list", "request", "restore")]


def test_phone_profile_is_the_only_console_address_on_443():
    conf = (ROOT / "appliance/boxes/nginx/spambuntu-boxes.conf").read_text(encoding="utf-8")
    block = conf[conf.index('location ~ "^/mobile/'):]
    block = block[:block.index("\n    }")]
    assert conf.count("8443") == 1 and "proxy_pass_request_headers off;" in block and "limit_except GET" in block and "access_log off;" in block and "error_log /dev/null crit;" in block
    pattern = re.search(r'~ "(.*?)"', block).group(1).replace("?<", "?P<")
    token = mobiles.make_token("k" * 32, "jean@exemple.fr")
    assert re.search(pattern, f"/mobile/{token}") and re.search(pattern, "/mobile/" + mobiles.make_token("k", "a" * 64 + "@" + "b" * 253))
    assert not any(re.search(pattern, p) for p in ("/mobile/", "/mobile/x/../../comptes", f"/mobile/{token}/x", f"/x/mobile/{token}", f"/mobile/{token}?x"))


def test_directory_mailboxes_do_not_break_the_remote_pages(scene, monkeypatch):
    """Un alias de la console peut viser une boîte de l'annuaire du nœud, que la passerelle ne connaît pas."""
    import boites_noeud
    import spambuntu_boxes_identity as identity
    from test_boxes_identity import DIRECTORY, source, user
    marie = "marie@exemple.fr"
    for module, name in ((boxes, "DIRECTORY_PATH"), (identity, "SOURCE_PATH"), (identity, "SETTINGS_PATH")):
        monkeypatch.setattr(module, name, scene.box.root / getattr(module, name).name)
    identity.SETTINGS_PATH.write_text(json.dumps(identity.validate({"directory": DIRECTORY})))
    identity.SOURCE_PATH.write_text(json.dumps(source({marie: user()})))
    scene.start()
    done = scene.order("edit", {"name": "alias.add", "args": {"address": "paie@exemple.fr", "targets": [marie]}})
    assert done["ok"] and done["data"]["directory"] == [marie], done
    seen = scene.order("view")
    assert seen["ok"] and seen["data"]["directory"] == [marie], seen
    shown = boites_noeud.clean_view(seen["data"])["config"]
    assert {"address": "paie@exemple.fr", "targets": [marie]} in shown["aliases"] and marie not in [a["address"] for a in shown["accounts"]]
    with pytest.raises(boites_noeud.NodeError):                                     # sans elle, la configuration reste refusée
        boites_noeud.clean_view({**seen["data"], "directory": ["marie@exemple.fr\n", 3]})
    scene.order("edit", {"name": "domain.add", "args": {"name": "corp.fr"}})
    identity.SOURCE_PATH.write_text(json.dumps(source({marie: user(), "luc@corp.fr": user("guid:" + "c" * 32)})))
    refused = scene.order("edit", {"name": "domain.delete", "args": {"name": "corp.fr"}})
    assert not refused["ok"] and "annuaire" in refused["error"] and "corp.fr" in scene.box.config()["domains"]
