"""Courrier interne d'un nœud Boîtes : quand il passe par la passerelle, ce qui se passe quand elle se tait, réglages et avis à l'administrateur."""
import json
import re
import smtplib
import subprocess

import pytest

import spambuntu_config as config
import spambuntu_rules as rulescfg
from test_webui_boxes import admin, node  # noqa: F401  (fixtures)
from test_nodes import (  # noqa: F401  (fixtures)
    ROOT, auditlog, authority, box, boxes, flow, gateway, link, mailcfg, nodes, pair, server,
)

ON = {"internal": True, "actor": "admin", "ip": "192.0.2.7"}


@pytest.fixture
def install(gateway):  # noqa: F811
    """Ce que root pose à chaque application de la configuration de la passerelle."""
    def run():
        gateway.apply()
        item = gateway.applied[-1].files["/etc/spambuntu-nodes/served.json"]
        assert (item.mode, item.owner) == (0o640, "root:spambuntu-nodes")
        (gateway.etc / "served.json").write_text(item.text)
    return run


def save(box, **values):  # noqa: F811
    return flow.save({**ON, **values}, group=None)


# --------------------------------------------------------------------------- décision

LINKED = {"gateway": "10.0.0.2", "state": "ok", "served": ["a.fr", "b.fr"]}


@pytest.mark.parametrize("domains, link_state, want", [
    (["a.fr", "b.fr"], LINKED, ("active", [])),
    (["a.fr"], {**LINKED, "state": "error"}, ("active", [])),                       # passerelle muette : le courrier attend, il n'est pas remis sans contrôle
    (["a.fr", "c.fr"], LINKED, ("domains", ["c.fr"])),                              # son courrier serait refusé par la passerelle
    ([], LINKED, ("domains", [])),
    (["a.fr"], {}, ("unpaired", [])),
    (["a.fr"], {**LINKED, "state": "refused"}, ("refused", [])),
    (["a.fr"], {**LINKED, "served": None}, ("old", [])),
    (["a.fr"], {"gateway": "10.0.0.2", "state": "ok"}, ("old", [])),
])
def test_when_internal_mail_goes_through_the_gateway(domains, link_state, want):
    assert flow.decide(domains, flow.validate({"internal": True}), link_state) == want
    assert flow.decide(domains, flow.validate({}), link_state) == ("off", [])
    assert set(flow.STATES) >= {want[0]}


def test_a_new_pairing_turns_it_on_and_leaving_turns_it_off(gateway, server, box, pair, install):  # noqa: F811
    box.conf.write_text(json.dumps({**box.config(), "domains": ["exemple.fr"], "accounts": box.config()["accounts"][:1]}))
    pair("exemple.fr")
    assert flow.load()["internal"] and flow.load()["recall"] and not flow.load()["guard"]["enabled"]
    assert box.postfix.filter == ""                                               # la passerelle n'a pas encore dit quels domaines elle rend
    install()
    link.report()
    assert box.postfix.filter == flow.TRANSPORT and box.status()["served"] == ["exemple.fr"]
    assert ["systemctl", "reload", "postfix"] in box.postfix.calls and not [c for c in box.postfix.calls if c[0] == "postsuper"]
    # L'application des comptes décide avec les nouveaux domaines, avant que la passerelle ne les connaisse.
    assert boxes.Applier._internal({"domains": ["exemple.fr"]}) == {flow.SETTING: flow.TRANSPORT}
    assert boxes.Applier._internal({"domains": ["exemple.fr", "neuf.fr"]}) == {flow.SETTING: ""}
    link.unpair({"actor": "admin"}, applier=box.applier)
    assert box.postfix.filter == "" and ["postsuper", "-r", "ALL", "incoming", "active", "deferred"] in box.postfix.calls      # rien ne reste bloqué
    assert [d["state"] for e, _, d in gateway.events() if e == "flow.internal"] == ["active", "unpaired"]


def test_a_new_account_does_not_suspend_the_filtering(gateway, server, box, pair, install):  # noqa: F811
    """Relevé au laboratoire : l'annonce qui transmet une liste de comptes modifiée coupait le filtrage jusqu'à la suivante."""
    pair("exemple.fr", "autre.fr")
    install()
    link.report()
    cfg = box.config()
    box.conf.write_text(json.dumps({**cfg, "accounts": [*cfg["accounts"], {**cfg["accounts"][0], "address": "neuf@exemple.fr"}]}))
    server.last_list.clear()                                                      # la passerelle espace les listes de dix secondes
    link.report()
    assert box.status()["recipients"] == 4 and box.status()["served"] == ["exemple.fr", "autre.fr"] and box.postfix.filter == flow.TRANSPORT


def test_an_updated_node_changes_nothing_by_itself(gateway, server, box, pair, install):  # noqa: F811
    pair("exemple.fr", "autre.fr")
    flow.CONF_PATH.unlink()                                                       # appairé avant cette version
    install()
    link.report()
    assert box.postfix.filter == "" and not flow.CONF_PATH.exists()
    assert "Réglages enregistrés" == save(box)["message"] and box.postfix.filter == flow.TRANSPORT
    link.unpair({}, applier=box.applier)
    pair("exemple.fr")
    save(box, internal=False)
    link.unpair({}, applier=box.applier)
    pair("exemple.fr")
    assert flow.load()["internal"] is False                                       # le choix de l'administrateur survit à un nouvel appairage


def test_domain_sent_elsewhere_is_not_returned(gateway, server, box, pair, install):  # noqa: F811
    pair("exemple.fr", "autre.fr")
    install()
    link.report()
    assert box.postfix.filter == flow.TRANSPORT
    mail = gateway.mail()
    next(d for d in mail["domains"] if d["name"] == "autre.fr")["relay"] = "10.0.0.99:25"
    mailcfg.CONF_PATH.write_text(json.dumps(mail))
    install()
    link.report()
    assert box.postfix.filter == "" and json.loads((gateway.etc / "served.json").read_text())[gateway.state()["nodes"][0]["id"]] == ["exemple.fr"]
    result = save(box)
    assert "autre.fr" in result["message"] and result["status"]["state"] == "domains"


def test_domain_shared_between_servers_is_not_returned(gateway, server, box, pair):  # noqa: F811
    pair("exemple.fr", "autre.fr")
    mail, state = gateway.mail(), gateway.state()
    smtp = config.get("smtp").validate({"routes": {"exemple.fr": {"servers": ["10.0.0.8:25"], "mode": "failover"}}})
    plan = config.build_overlay(only=("nodes", "smtp"), override={"smtp": smtp})(mail, mailcfg.render(mail), "p.exemple.fr", False)
    assert list(json.loads(plan.files["/etc/spambuntu-nodes/served.json"].text).values()) == [["autre.fr"]]
    assert json.loads(plan.files["/etc/rspamd/local.d/spambuntu-internal.json"].text) == {"nodes": [{"address": "10.0.0.5", "domains": ["exemple.fr", "autre.fr"]}]}
    assert nodes.returned_to({**state["nodes"][0], "approved": []}) == []


@pytest.mark.parametrize("content", ["", "[]", "{", '{"x": 1}', '{"ID": "a.fr"}', '{"ID": ["-a.fr"]}', '{"ID": [["a.fr"]]}'])
def test_unreadable_served_list_is_empty(gateway, content):  # noqa: F811
    (gateway.etc / "served.json").write_text(content.replace("ID", "0" * 12))
    assert nodes.returned_to({"id": "0" * 12, "approved": ["a.fr"]}) == []


@pytest.mark.parametrize("answer", [{"filter": "exemple.fr"}, {"filter": [1, "a b", "exemple.fr\n"]}, {}])
def test_hostile_answer_of_the_gateway(gateway, server, box, pair, monkeypatch, answer):  # noqa: F811
    pair("exemple.fr", "autre.fr")
    monkeypatch.setattr(link, "ask", lambda client, path, body, timeout=30: {"approved": ["exemple.fr"], "waiting": [], **answer})
    link.report()
    assert box.postfix.filter == ""


# --------------------------------------------------------------------------- panne, file d'attente

def test_a_refused_change_is_undone(gateway, server, box, pair, install):  # noqa: F811
    pair("exemple.fr", "autre.fr")
    install()
    box.postfix.fail = "reload"
    link.report()                                                                 # l'annonce réussit quand même
    assert box.postfix.filter == "" and box.status()["state"] == "ok"
    with pytest.raises(flow.FlowError):
        flow.refresh()


def item(rcpt, reason, arrival=1000, queue="deferred"):
    return {"queue_name": queue, "arrival_time": arrival, "recipients": [{"address": rcpt, "delay_reason": reason}]}


def test_waiting_mail_is_counted_and_told_once(gateway, server, box, pair, install):  # noqa: F811
    pair("exemple.fr", "autre.fr")
    install()
    link.report()
    down = "connect to 10.0.0.2[10.0.0.2]:25: Connection refused"
    box.postfix.queue = [item("jean@exemple.fr", down, 1000), item("ZOE@autre.fr", down, 500), item("x@dehors.test", down, 1), item("jean@exemple.fr", "", 1),
                         item("jean@exemple.fr", "host n[private/dovecot-lmtp] said: 452 4.2.2 Quota exceeded", 1), item("jean@exemple.fr", down, 1, "hold")]
    told = []
    tell = lambda subject, lines: told.append((subject, lines)) or True           # noqa: E731
    first = flow.watch(now=600, send=tell)
    assert (first["waiting"], first["oldest"]) == (2, 500) and not told
    flow.watch(now=500 + flow.WAIT_ALERT + 60, send=tell)
    flow.watch(now=500 + flow.WAIT_ALERT + 120, send=tell)
    assert len(told) == 1 and "2 message(s)" in told[0][1][0] and "Rien n'est perdu" in told[0][1][1]
    assert flow.read_state(flow.STATUS_NAME)["late"] is True
    box.postfix.queue = []
    flow.watch(now=5000, send=tell)
    box.postfix.queue = [item("jean@exemple.fr", down, 5000)]
    flow.watch(now=6000, send=tell)
    assert len(told) == 2                                                         # nouvelle panne : nouvel avis
    save(box, internal=False)
    flow.watch(now=9000, send=tell)
    assert flow.read_state(flow.STATUS_NAME)["waiting"] == 0 and len(told) == 2


def test_hostile_queue_listing_is_survived():
    lines = ["{", "[]", "3", json.dumps({"recipients": "x"}), json.dumps({"recipients": [1, None, {}, {"address": 5, "delay_reason": 7}]}),
             json.dumps({"recipients": [{"address": "a@a.fr", "delay_reason": "refus"}], "arrival_time": "hier"})]
    items = flow.queue(lambda cmd: subprocess.CompletedProcess(cmd, 0, "\n".join(lines), ""))
    assert flow.waiting(["a.fr"], items) == {"waiting": 1, "oldest": 0}


# --------------------------------------------------------------------------- réglages, avis

@pytest.mark.parametrize("raw", [
    [], {"x": 1}, {"internal": "oui"}, {"recall": 1}, {"notify": "jean"}, {"notify": "jean@exemple.fr\n"}, {"notify": None}, {"guard": []}, {"guard": {"x": 1}},
    {"guard": {"recipients_hour": 5}}, {"guard": {"recipients_hour": True}}, {"guard": {"rejects_hour": 1.5}}, {"guard": {"allow": [{"account": "x"}]}},
    {"guard": {"allow": [{"account": "a@b.fr", "note": "x\ny"}]}}, {"guard": {"allow": [{"account": "a@b.fr"}] * 201}}, {"guard": {"allow": [{"account": "a@b.fr", "z": 1}]}},
])
def test_invalid_settings_are_refused(raw):
    with pytest.raises(flow.FlowError):
        flow.validate(raw)


def test_settings_are_kept_and_audited(gateway, box):  # noqa: F811
    result = save(box, notify="Jean@exemple.fr", guard={"enabled": True})
    assert result["ok"] and "n'est pas appairé" in result["message"]
    cfg = flow.load()
    assert cfg["notify"] == "jean@exemple.fr" and cfg["guard"]["enabled"] and cfg["guard"]["recipients_hour"] == 200
    assert flow.validate(cfg) == cfg
    save(box, guard={"hold": True})
    assert flow.load()["guard"]["enabled"] and flow.load()["guard"]["hold"]
    with pytest.raises(flow.FlowError, match="n'est pas un compte"):
        save(box, notify="inconnu@exemple.fr")
    flow.CONF_PATH.write_text("{")
    with pytest.raises(flow.FlowError):                                           # abîmé : jamais pris pour « tout désactivé »
        flow.refresh()
    assert boxes.Applier._internal({"domains": ["exemple.fr"]}) == {}             # et l'ajout d'un compte marche encore
    events = [e for e in gateway.events() if e[0] == "config.update"]
    assert events[0][1] == "admin" and events[0][2]["fields"] == ["internal", "notify", "guard.enabled"]


class FakeSMTP:
    sent, fail = [], False

    def __init__(self, *a, **kw):
        if self.fail:
            raise ConnectionRefusedError

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def send_message(self, message, from_addr, to_addrs):
        self.sent.append((message, from_addr, to_addrs))


def test_notice_is_delivered_on_the_node(gateway, box, monkeypatch):  # noqa: F811
    assert flow.notify("Sujet", ["x"], FakeSMTP) is False and not FakeSMTP.sent      # personne à prévenir
    save(box, notify="jean@exemple.fr")
    assert flow.notify("Sujet\nBcc: x@y.fr", ["ligne"], FakeSMTP) is True
    message, sender, to = FakeSMTP.sent.pop()
    assert (sender, to) == ("", ["jean@exemple.fr"]) and message["Bcc"] is None and message["Subject"] == "[Spambuntu] Sujet Bcc: x@y.fr"
    assert message["Auto-Submitted"] == "auto-generated"
    monkeypatch.setattr(FakeSMTP, "fail", True)
    assert flow.notify("Sujet", ["x"], FakeSMTP) is False
    assert issubclass(smtplib.SMTPException, Exception)


# --------------------------------------------------------------------------- règles internes, Postfix du nœud

def test_internal_rules_only_stop_real_dangers():
    rules = {r["id"]: r for r in rulescfg.INTERNAL_RULES}
    assert [r["disposition"] for r in rules.values()] == ["quarantine"] * 4 + ["tag", "deliver"]       # jamais de rejet : l'auteur est un collègue
    assert all(i.startswith("internal_") for i in rules) and not set(rules) & {*rulescfg.PROVIDED}
    data = rulescfg.render(rulescfg.default_rules(), rulescfg.validate_lists(None), {"tag": 5, "quarantine": 8, "reject": 15}, True)
    assert [r["id"] for r in data["internal"]] == list(rules)
    text = json.dumps(data["internal"])
    assert "dmarc" not in text and "quarantine_auth" not in text and "impostor" not in text


def test_submission_uses_the_filter_and_port_25_never_does():
    script = (ROOT / "appliance/boxes/configure.sh").read_text()
    service = script[script.index("submission_service()"):script.index('submission_service submissions')]
    assert "content_filter=$spambuntu_internal_filter" in service and script.count("content_filter=") == 1
    settings = (ROOT / "appliance/boxes/postfix/main.settings").read_text()
    assert "content_filter" not in settings and "default_filter_nexthop = $relayhost" in settings
    assert flow.TRANSPORT.rstrip(":") + "/unix=" in script and f"'^{flow.SETTING} *='" in script
    table = (ROOT / "appliance/boxes/postfix/gateway_status.regexp").read_text()
    assert "4.1.1" in table and table.splitlines()[-1].startswith("/^5\\.1\\.1 ")


# --------------------------------------------------------------------------- console du nœud

def test_protection_page(admin, tmp_path):  # noqa: F811
    calls = []
    admin.app.config["TOOL_RUNNER"] = lambda program, args, timeout=60, stdin=None: calls.append((program, args, json.loads(stdin))) or {"ok": True, "message": "Réglages enregistrés"}
    page = admin.get("/protection")
    assert "Non filtré" in page and "zoe@exemple.fr" not in page                  # compte désactivé : il ne lirait pas l'avis
    admin.post("/protection", internal="on", notify="jean@exemple.fr")
    program, args, sent = calls[0]
    assert (program, args) == ("spambuntu-boxes-flow", ["set"]) and sent == {"internal": True, "notify": "jean@exemple.fr", "actor": "admin", "ip": "127.0.0.1"}
    conf = tmp_path / "courrier.json"
    conf.write_text(json.dumps({"internal": True}))
    assert "n&#39;est pas appairé" in admin.get("/protection") and "pas filtré" in admin.get("/")
    admin.state.mkdir(exist_ok=True)
    (admin.state / "link-status.json").write_text(json.dumps({"gateway": "10.0.0.2", "state": "error", "served": ["exemple.fr", "vide.fr"]}))
    (admin.state / flow.STATUS_NAME).write_text(json.dumps({"waiting": 3, "oldest": 1000, "late": True, "at": __import__("time").time()}))
    assert "Filtré" in admin.get("/protection") and "3 message(s)" in admin.get("/protection") and "3 message(s)" in admin.get("/")
    (admin.state / flow.STATUS_NAME).write_text("[]")
    assert "attendent" not in admin.get("/")
    conf.write_text("{")
    assert "illisibles" in admin.get("/protection")


def test_submission_and_redirections():
    """Une redirection Sieve part au nom du compte : la passerelle refuserait l'expéditeur d'origine. AUTH= et les HELO démesurés n'arrivent pas au journal."""
    conf = (ROOT / "appliance/boxes/dovecot/dovecot.conf").read_text()
    assert "\nsieve_redirect_envelope_from = recipient\n" in conf
    assert "smtpd_command_filter=regexp:/etc/postfix/spambuntu/submission_commands.regexp" in (ROOT / "appliance/boxes/configure.sh").read_text()
    table = (ROOT / "appliance/boxes/postfix/submission_commands.regexp").read_text()
    rules = [(re.compile(line[1:].rpartition("/")[0].replace("[[:space:]]", r"\s"), re.I), line.rpartition("/ ")[2]) for line in table.splitlines() if line.startswith("/")]

    def seen(command):
        for pattern, result in rules:
            if m := pattern.search(command):
                return result.replace("$1", m[1])
        return command
    assert seen('mail from:<a@x.fr> SIZE=5 AUTH="x, sasl_username=b@x.fr') == "mail from:<a@x.fr> SIZE=5"
    assert seen("MAIL FROM:<auth=x@x.fr> BODY=8BITMIME") == "MAIL FROM:<auth=x@x.fr> BODY=8BITMIME"
    assert seen("EHLO " + "a" * 300) == "EHLO nom-trop-long.invalid" and seen("EHLO poste") == "EHLO poste"
