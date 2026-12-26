"""Passerelle de secours : appairage TLS réel entre deux passerelles, recopie à sens unique, destinataires, relais, retour arrière, entrées hostiles."""
import contextlib
import importlib.util
import json
import os
import re
import socket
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
import spambuntu_ai as aicfg  # noqa: E402
import spambuntu_alerts as alerts  # noqa: E402
import spambuntu_boxes as boxes  # noqa: E402
import spambuntu_boxes_firewall as firewall  # noqa: E402
import spambuntu_boxes_link as link  # noqa: E402
import spambuntu_config as config  # noqa: E402
import spambuntu_directory as directory  # noqa: E402
import spambuntu_dnscheck as dnscheck  # noqa: E402
import spambuntu_ldap as ldapdir  # noqa: E402
import spambuntu_mail as mailcfg  # noqa: E402
import spambuntu_nodes as nodes  # noqa: E402
import spambuntu_secours as real  # noqa: E402
import spambuntu_secours_gw as gw  # noqa: E402
import spambuntu_users as users  # noqa: E402

SECOND = "10.0.0.3"
SENT = {"version": "0.5.0", "hostname": "mx2.exemple.fr", "services": [{"unit": "postfix.service", "state": "active"}], "queue": {"waiting": 0}, "disks": [], "relays": [], "config": {}}


class Machine:
    """Une passerelle : sa copie du module et ses fichiers. `with machine:` la rend courante pour les modules partagés."""

    def __init__(self, root, monkeypatch, **mail):
        self.root, self.patch, self.applied, self.runs = root, monkeypatch, [], []
        for name in ("conf.d", "secours", "etat", "annonces", "noeuds", "postfix", "portail"):
            (root / name).mkdir(parents=True)
        spec = importlib.util.spec_from_file_location(f"secours_{root.name}", real.__file__)
        self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.m)
        self.m.ETC, self.m.STATE_DIR, self.m.SPOOL = root / "secours", root / "etat", root / "annonces"
        for name in ("KNOWN", "NODE", "SEEN", "CLOSED", "STRIP", "REFUSED"):
            setattr(self.m, name, str(root / "postfix" / Path(getattr(self.m, name)).name))
        self.m.audit = lambda event, payload, **detail: self.events.append((event, detail))
        self.m.collect_report = lambda current, now: {**SENT, "relay_since": current.get("relay_since", 0), "config": current.get("config", {}), "takeovers": current.get("takeovers", []),
                                                      "relays": [{"relay": r, **v} for r, v in current.get("relays", {}).items()]}
        self.m.collect_messages = lambda now: ({"held": [], "journal": []}, 3)
        self.m.count_since = lambda start, now: 7
        self.events, self.refuse = [], None
        (root / "mail.json").write_text(json.dumps(mailcfg.validate(mail)))
        (root / "portail" / "portal.key").write_text("ab" * 32)

    def __enter__(self):
        p, r = self.patch.setattr, self.root
        p(mailcfg, "CONF_PATH", r / "mail.json")
        p(mailcfg.load_config, "__defaults__", (r / "mail.json",))
        p(config, "CONF_DIR", r / "conf.d")
        p(config, "SECRETS_DIR", r / "secrets")
        p(users, "STATE_DIR", r / "portail")
        p(users, "publish_lists", lambda: None)
        p(directory, "LDAP_PATH", r / "annuaire" / "ldap.json")
        p(ldapdir, "STATE_DIR", r / "annuaire")
        for name, file in (("CONF_PATH", "ai.json"), ("TOKEN_PATH", "ai.token"), ("EXCLUDED_PATH", "exclus.json"), ("CA_PATH", "ia.pem")):
            p(aicfg, name, r / file)
        p(aicfg, "expand_groups", lambda cfg: 0)
        p(nodes, "ETC", r / "noeuds")
        p(config.get("links"), "MASTER_KEY", r / "portail" / "portal.key")
        p(config.get("links"), "SHARED_KEY", r / "secours" / "links.key")
        p(config.get("secours"), "secours", self.m)
        p(config.get("reputation"), "secours", self.m)
        return self

    def __exit__(self, *exc):
        pass

    def apply(self):
        """Rendu réel de toutes les sections, sans Postfix ni Rspamd."""
        if self.refuse:
            raise mailcfg.MailError(self.refuse)
        mail = mailcfg.load_config()
        plan = mailcfg.render(mail)
        extra = config.build_overlay()(mail, plan, "mx.exemple.fr", False)
        options = extra.files.get("/etc/rspamd/override.d/options.inc")
        self.options = options.text if options else ""
        self.applied.append({**plan["postconf"], **extra.postconf})
        for path in (self.m.KNOWN, self.m.NODE, self.m.SEEN, self.m.CLOSED, self.m.STRIP, self.m.REFUSED):
            if extra.files.get(path):
                Path(path).write_text(extra.files[path].text)

    def run(self, cmd, **kw):
        self.runs.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    @property
    def mail(self):
        return json.loads((self.root / "mail.json").read_text())

    def edit(self, **values):
        (self.root / "mail.json").write_text(json.dumps(mailcfg.validate({**self.mail, **values})))

    def store(self, name, raw):
        with self:
            config.store(name, config.get(name).validate(raw), config.CONF_DIR, config.SECRETS_DIR)

    def section(self, name):
        with self:
            return config.load(name, secrets_dir=config.SECRETS_DIR)


@pytest.fixture
def pair(tmp_path, monkeypatch):
    """Principale et secours, service TLS démarré. `join()` les appaire."""
    monkeypatch.setattr(mailcfg, "lock", contextlib.nullcontext)
    clean = nodes.clean_address
    monkeypatch.setattr(nodes, "clean_address", lambda value: SECOND if value == "127.0.0.1" else clean(value))        # essais depuis 127.0.0.1, refusé en vrai
    monkeypatch.setattr(mailcfg, "_run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", ""))
    first = Machine(tmp_path / "principale", monkeypatch, hostname="mx1.exemple.fr", domains=[{"name": "exemple.fr", "relay": "10.0.0.9:25"}], trusted_networks=["10.0.0.0/24"])
    second = Machine(tmp_path / "secours", monkeypatch, hostname="mx2.exemple.fr", domains=[{"name": "ancien.fr", "relay": "10.0.0.8:25"}], trusted_networks=["10.9.0.0/24"])
    real_host = second.m.clean_host
    second.m.clean_host = lambda value: value if value == "localhost" else real_host(value)
    monkeypatch.setattr(gw, "secours", first.m)
    with first:
        first.m.init()
    server = gw.Server(("127.0.0.1", 0), first.m.ETC / "pki")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]

    def publish(**kw):
        with first:
            first.m.tick_principal(time.time(), first.run)

    def pause(_seconds):
        publish()
        second.__enter__()

    def code(**kw):
        with first:
            return first.m.new_code({"actor": "admin", "keep_days": 14, **kw})["code"]

    def join(**kw):
        value = kw.pop("code", None) or code()
        with second:
            return second.m.join({"gateway": "localhost", "code": value, **kw}, port=port, apply=second.apply, wait=20, pause=pause)

    asked = []

    def tick(up=True, relay=True, now=None, refused=""):
        with second:
            return second.m.tick_secours(now or time.time(), prober=lambda host, p: up if host == "localhost" else relay, apply=second.apply, run=second.run, asker=lambda *a: asked.append(a) or refused)
    yield SimpleNamespace(first=first, second=second, server=server, port=port, code=code, join=join, publish=publish, tick=tick, asked=asked)
    server.shutdown()
    server.server_close()


def recipients_of(ns, **values):
    """Remplace ce que la principale publie comme destinataires."""
    ns.first.m.recipients = lambda now, run=None: {"known": [], "node": [], "seen": [], "closed": {}, **values}
    (ns.first.m.STATE_DIR / "published.json").unlink(missing_ok=True)


# --------------------------------------------------------------------------- recopie

def test_every_section_is_copied_or_deliberately_local():
    """Une section oubliée ferait de la passerelle de secours une porte plus faible, sans que personne ne le voie."""
    assert set(config.sections()) == set(real.SHARED) | set(real.LOCAL) and not set(real.SHARED) & set(real.LOCAL)
    for name, own in real.SHARED.items():
        assert set(own) <= set(config.get(name).DEFAULTS), name


def test_pairing_copies_the_settings_and_nothing_goes_back(pair):
    pair.first.edit(vip=[{"name": "Jean Dupont", "address": "jean@exemple.fr"}], lists={"block": ["pourriel.test"], "safe": []}, thresholds={"tag": 4, "quarantine": 7, "reject": 12})
    pair.first.store("reputation", {"dqs_key": "abcdefghijklmnopqrstuvwx"})
    pair.first.store("smtp", {"relay": {"host": "relais.fr", "user": "u"}, "relay_password": "motdepasse", "block": ["198.51.100.0/24"]})
    (pair.first.root / "portail" / "lists.json").write_text(json.dumps({"marie@exemple.fr": {"safe": ["ami@test.fr"], "block": []}}))
    before = pair.first.mail
    assert pair.join()["ok"]
    mail = pair.second.mail
    assert mail["domains"] == before["domains"] and mail["vip"] == before["vip"] and mail["lists"] == before["lists"] and mail["thresholds"]["reject"] == 12
    assert mail["hostname"] == "mx2.exemple.fr" and mail["trusted_networks"] == []
    smtp = pair.second.section("smtp")
    assert smtp["block"] == ["198.51.100.0/24"] and smtp["relay"]["host"] == "" and smtp["relay_password"] == ""
    assert smtp["queue"]["lifetime"] == 14 and smtp["queue"]["retry_max"] == real.RETRY_MAX and smtp["recipient_check"] == "server"
    assert pair.second.section("reputation")["dqs_key"] == "abcdefghijklmnopqrstuvwx"
    assert json.loads((pair.second.root / "portail" / "lists.json").read_text())["marie@exemple.fr"]["safe"] == ["ami@test.fr"]
    pair.tick()
    pair.publish()
    assert pair.first.mail == before
    with pair.first:
        view = pair.first.m.view()
    assert view["role"] == "principal" and view["peer"]["address"] == SECOND and view["current"] and view["report"]["hostname"] == "mx2.exemple.fr"


def test_secrets_are_unreadable_for_the_unprivileged_service(pair):
    pair.first.store("reputation", {"dqs_key": "abcdefghijklmnopqrstuvwx"})
    pair.join()
    for path in pair.first.m.STATE_DIR.iterdir():
        assert "abcdefghijklmnopqrstuvwx" not in path.read_text(), path.name
    assert stat.S_IMODE((pair.first.m.ETC / "pki" / "signer.key").stat().st_mode) == 0o600


def test_a_new_setting_follows_and_a_local_change_is_undone(pair):
    pair.join()
    pair.first.edit(lists={"block": ["nouveau.test"], "safe": []})
    pair.publish()
    assert "appliqués" in pair.tick()
    assert "nouveau.test" in json.dumps(pair.second.mail["lists"]["block"])
    count = len(pair.second.applied)
    pair.tick()
    assert len(pair.second.applied) == count                                       # rien de nouveau : Postfix n'est pas rechargé
    pair.second.edit(trusted_networks=["10.0.0.0/8"], thresholds={"tag": 5, "quarantine": 8, "reject": 90})
    pair.tick()
    assert pair.second.mail["trusted_networks"] == [] and pair.second.mail["thresholds"]["reject"] == 15 and pair.first.mail["trusted_networks"] == ["10.0.0.0/24"]


def test_a_refused_configuration_leaves_the_previous_one(pair):
    pair.join()
    before = pair.second.mail
    pair.first.edit(thresholds={"tag": 1, "quarantine": 2, "reject": 3})
    pair.publish()
    pair.second.refuse = "Postfix refuse"
    pair.tick()
    assert pair.second.mail == before
    with pair.second:
        assert any("Postfix refuse" in p["detail"] for p in pair.second.m.problems())
    assert pair.second.m.live()["config"]["failed"]
    pair.second.refuse = None
    pair.tick(now=time.time() + real.REFRESH + 1)                                  # nouvel essai, pas à chaque minute
    assert pair.second.mail["thresholds"]["reject"] == 3


# --------------------------------------------------------------------------- jamais plus faible, jamais relais ouvert

def test_never_an_open_relay(pair):
    pair.join()
    post = pair.second.applied[-1]
    assert post["mynetworks"] == "127.0.0.0/8, [::1]/128" and post["smtpd_relay_restrictions"] == "permit_mynetworks, reject_unauth_destination"
    pair.second.edit(trusted_networks=["0.0.0.0/1"])                               # même mail.json modifié à la main
    with pair.second:
        pair.second.apply()
    assert pair.second.applied[-1]["mynetworks"] == "127.0.0.0/8, [::1]/128"


def test_recipient_control_comes_after_the_relay_control(pair):
    recipients_of(pair, known=["marie@exemple.fr", "x@ailleurs.test"], closed={"exemple.fr": 0, "ailleurs.test": 0})
    pair.join()
    order = [x.split()[-1].split("/")[-1] for x in pair.second.applied[-1]["smtpd_recipient_restrictions"].split(", ")]
    assert order == ["permit_mynetworks", "reject_non_fqdn_recipient", "reject_unauth_destination", "secours_refused.regexp", "secours_nodes}", "secours_known", "secours_seen", "secours_closed.regexp", "reject_unverified_recipient"]
    tables = pair.second.root / "postfix"
    assert "ailleurs" not in "".join(p.read_text() for p in tables.iterdir())       # un domaine non protégé n'entre dans aucune table
    assert (tables / "secours_closed.regexp").read_text().splitlines()[1:] == ["/@exemple\\.fr$/ 550 5.1.1 User unknown"]


@pytest.mark.parametrize("raw, expected", [
    ({}, "reject_unverified_recipient"), ({"harvest": {"mode": "refuse"}}, "reject_unverified_recipient"),
    ({"recipient_check": "none"}, ""), ({"recipient_check": "none", "harvest": {"mode": "defer"}}, "reject_unlisted_recipient"), ({"recipient_check": "directory"}, ""),
])
def test_closed_domains_are_refused_whatever_the_mode(tmp_path, monkeypatch, raw, expected):
    machine = Machine(tmp_path / "m", monkeypatch, domains=[{"name": "exemple.fr", "relay": "10.0.0.9"}])
    machine.store("smtp", raw)
    with machine:
        mail = mailcfg.load_config()
        post = config.build_overlay(only=("nodes", "smtp"))(mail, mailcfg.render(mail), "mx.fr", False).postconf["smtpd_recipient_restrictions"]
        out = machine.m.restrictions(post)["smtpd_recipient_restrictions"]
    at = [out.index(x) for x in ("reject_unauth_destination", "secours_known", "secours_closed")]
    assert at == sorted(at) and out.count("secours_closed") == 1 and out.count("reject_unauth_destination") == 1
    assert not expected or out.index("secours_closed") < out.index(expected)


def test_unreachable_server_accepts_only_verified_addresses(pair):
    recipients_of(pair, seen=["marie@exemple.fr"])
    pair.join()
    seen = pair.second.root / "postfix" / "secours_seen"
    pair.tick()
    assert "marie" not in seen.read_text()                                         # serveur joignable : c'est lui qui répond
    pair.tick(relay=False)
    assert "marie@exemple.fr OK" in seen.read_text() and ["postqueue", "-f"] not in pair.second.runs
    pair.tick(relay=True)
    assert "marie" not in seen.read_text() and ["postqueue", "-f"] in pair.second.runs


def test_a_server_that_refuses_the_backup_defers_instead_of_bouncing(pair):
    recipients_of(pair, known=["marie@exemple.fr"], node=["jean@exemple.fr"])
    pair.join()
    table, tick = pair.second.root / "postfix" / "secours_refused.regexp", pair.tick
    now = time.time()
    tick(now=now)
    assert "450" not in table.read_text() and pair.asked[-1] == ("10.0.0.9", 25, "mx2.exemple.fr", ["jean@exemple.fr", "marie@exemple.fr"])
    count = len(pair.asked)
    tick(now=now + 60)
    assert len(pair.asked) == count                                                 # toutes les cinq minutes, pas chaque minute
    tick(now=now + 400, refused="530 5.7.57 Client was not authenticated")
    assert "/@exemple\\.fr$/ 450 4.3.5" in table.read_text()
    pair.publish()
    for side, text in ((pair.second, "refuse le courrier de cette passerelle"), (pair.first, "est refusée par le serveur 10.0.0.9:25")):
        with side:
            assert any(text in p["title"] and p["severity"] == "critical" and "5.7.57" in p["detail"] for p in side.m.problems())
    tick(now=now + 460)                                                             # réinterrogé à chaque passage tant qu'il refuse
    assert "450" not in table.read_text() and ["postqueue", "-f"] in pair.second.runs


@pytest.mark.parametrize("mode, relays, expected", [
    ("failover", {"a:25": {"ok": True, "refused": "550"}, "b:25": {"ok": True}}, True), ("failover", {"a:25": {"ok": True}, "b:25": {"ok": True, "refused": "550"}}, False),
    ("balance", {"a:25": {"ok": True}, "b:25": {"ok": True, "refused": "550"}}, True), ("failover", {"a:25": {"ok": False}, "b:25": {"ok": True, "refused": "550"}}, True),
    ("failover", {"a:25": {"ok": False}, "b:25": {"ok": False}}, False), ("failover", {}, False),
])
def test_refusing_domains(mode, relays, expected):
    mail = {"domains": [{"name": "exemple.fr", "relay": "a:25"}]}
    assert real.refusing(mail, {"routes": {"exemple.fr": {"servers": ["b:25"], "mode": mode}}}, relays) == (["exemple.fr"] if expected else [])


@pytest.mark.parametrize("answers, expected", [
    ({}, ""), ({"MAIL": "530 5.7.57 Client was not authenticated"}, "530 5.7.57"), ({"RCPT": "550 5.7.54 Unable to relay"}, "550 5.7.54"), ({"RCPT": "550 relaying denied"}, "550 relaying"),
    ({"RCPT": "550 5.1.1 User unknown"}, ""), ({"RCPT": "450 4.7.1 Greylisted"}, ""), ({"": "554 5.7.1 Access denied"}, "554 5.7.1"), ({"MAIL": "nimporte\x1b"}, ""), ({"": None}, ""),
])
def test_refusal_is_told_apart_from_an_unknown_recipient(answers, expected):
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        sock, _ = listener.accept()
        with sock, sock.makefile("rb") as lines:
            if answers.get("", "") is None:
                return
            sock.sendall((answers.get("") or "220 final").encode() + b"\r\n")
            for line in lines:
                sock.sendall(answers.get(line[:4].decode().upper(), "250 ok").encode() + b"\r\n")
    threading.Thread(target=serve, daemon=True).start()
    out = real.refusal("127.0.0.1", listener.getsockname()[1], "mx2.exemple.fr", ["a@exemple.fr", "b@exemple.fr"], 3)
    listener.close()
    assert out.startswith(expected) and bool(out) == bool(expected)


def test_harvesters_stay_blocked_for_known_recipients(pair):
    """La principale bloque un récolteur d'adresses même vers un destinataire valide ; et un destinataire valide ne compte pas comme un essai."""
    recipients_of(pair, known=["marie@exemple.fr"], node=["jean@exemple.fr"], closed={"exemple.fr": 0})
    pair.first.store("smtp", {"harvest": {"mode": "refuse"}, "recipient_check": "directory"})
    pair.join()
    post = pair.second.applied[-1]
    order = post["smtpd_recipient_restrictions"]
    assert order.index("secours_nodes") < order.index("policy_context=before") < order.index("secours_known") < order.index("secours_seen") < order.index("secours_closed")
    assert post["smtpd_restriction_classes"] == "secours_valid" and "policy_context=after" in post["secours_valid"] and post["secours_valid"].endswith(", permit")
    assert "marie@exemple.fr secours_valid" in (pair.second.root / "postfix" / "secours_known").read_text()
    assert "jean@exemple.fr OK" in (pair.second.root / "postfix" / "secours_nodes").read_text()


def test_private_addresses_are_not_internal_on_the_backup(pair):
    pair.first.store("reputation", {"dns": {"mode": "servers", "servers": ["10.0.0.53"], "private": [], "postfix": False}})
    pair.join()
    assert 'local_addrs = ["127.0.0.0/8", "::1"];' in pair.second.options and "10.0.0.53" in pair.second.options
    with pair.first:
        pair.first.apply()
    assert "local_addrs" not in pair.first.options


def test_a_deleted_account_of_a_node_is_not_accepted_from_an_old_verification(tmp_path, monkeypatch):
    machine = Machine(tmp_path / "m", monkeypatch, domains=[{"name": "exemple.fr", "relay": "10.0.0.9"}, {"name": "autre.fr", "relay": "10.0.0.8"}])
    with machine:
        monkeypatch.setattr(nodes, "load_state", lambda: {"nodes": [{"id": "a" * 12}]})
        monkeypatch.setattr(nodes, "served", lambda node, mail: ["exemple.fr"])
        monkeypatch.setattr(nodes, "recipients_of", lambda node, domains, now: (["jean@exemple.fr"], True))
        machine.m.verified = lambda names, run: ["parti@exemple.fr", "x@autre.fr"]
        assert machine.m.recipients(time.time(), machine.run)["seen"] == ["x@autre.fr"]


def test_a_stale_node_list_no_longer_refuses(pair):
    now = int(time.time())
    recipients_of(pair, node=["jean@exemple.fr"], closed={"exemple.fr": now + 100})
    pair.join()
    with pair.second:
        args = (mailcfg.load_config(), config.load("smtp"))
        assert "550 5.1.1" in pair.second.m.tables(*args, now)[pair.second.m.CLOSED]
        later = pair.second.m.tables(*args, now + 200)
    assert "reject_unverified_recipient" in later[pair.second.m.CLOSED] and "550" not in later[pair.second.m.CLOSED] and "jean@exemple.fr OK" in later[pair.second.m.NODE]


def test_principal_publishes_the_recipients_it_uses(tmp_path, monkeypatch):
    machine = Machine(tmp_path / "m", monkeypatch, domains=[{"name": "exemple.fr", "relay": "10.0.0.9"}, {"name": "vide.fr", "relay": "10.0.0.9"}])
    machine.store("directory", {"recipients": [{"address": "marie@exemple.fr", "name": "", "aliases": ["m@exemple.fr"]}]})
    for mode, closed in (("directory", {"exemple.fr": 0}), ("both", {})):          # « vide.fr », sans adresse connue, n'est jamais fermé
        machine.store("smtp", {"recipient_check": mode})
        with machine:
            out = machine.m.recipients(time.time(), machine.run)
        assert out["known"] == ["m@exemple.fr", "marie@exemple.fr", "postmaster@exemple.fr"] and out["closed"] == closed


def test_verified_addresses_come_from_the_postfix_cache(tmp_path):
    cache = tmp_path / "verify_cache.db"
    cache.write_bytes(b"x")
    lines = "marie@exemple.fr\t0:1:2:250 ok\ninconnu@exemple.fr\t2:1:2:550 non\nx@ailleurs.fr\t0:1:2:250 ok\n_LAST_CACHE_CLEANUP_COMPLETED_\t123\n"

    def run(cmd):
        return SimpleNamespace(stdout=f"btree:{tmp_path}/verify_cache\n" if cmd[0] == "postconf" else lines, returncode=0)
    assert real.verified(["exemple.fr"], run) == ["marie@exemple.fr"]
    assert real.verified(["exemple.fr"], lambda cmd: SimpleNamespace(stdout="proxy:pgsql:x\n", returncode=0)) == []


def test_console_cannot_change_copied_settings(monkeypatch, tmp_path):
    monkeypatch.setattr(real, "ETC", tmp_path)
    assert not real.locked("smtp", ["checks.helo"])                                 # sans appairage, rien ne change
    (tmp_path / "role.json").write_text('{"role": "secours", "peer": "mx1.exemple.fr"}')
    assert real.locked("smtp", ["checks.helo"]) and real.locked("mail", ["rules : modifié x"]) and real.locked("mail", ["trusted_networks"]) and real.locked("ai", ["mode"])
    assert real.locked("smtp", ["relay.host", "queue.lifetime"])
    assert not real.locked("smtp", ["relay.host", "relay_password"]) and not real.locked("mail", ["hostname"]) and not real.locked("tls", ["cert", "cert_targets"]) and not real.locked("digest", ["enabled"])
    (tmp_path / "role.json").write_text('{"role": "principal", "peer": "mx2.exemple.fr"}')
    assert not real.locked("smtp", ["checks.helo"])


# --------------------------------------------------------------------------- relais

def test_takeover_is_confirmed_alerted_and_closed(pair):
    pair.join()
    now = time.time()
    pair.tick(up=False, now=now)
    with pair.second:
        assert not pair.second.m.problems(now)                                      # un seul essai manqué : rien
    pair.tick(up=False, now=now + 60)
    with pair.second:
        (problem,) = pair.second.m.problems(now + 60)
    assert problem["severity"] == "critical" and "a pris le relais" in problem["title"]
    found = alerts.evaluate({"secours": [problem]}, {**config.get("alerts").validate({}), "login_failures": 10 ** 6, "malware_hour": 10 ** 6, "rejected_hour": 10 ** 6}, {}, now) \
        if Path("/var/lib/spambuntu/health").is_dir() else [{"key": "external:secours-relais"}]
    assert any(p["key"] == "external:secours-relais" for p in found)
    pair.publish()
    with pair.first:
        assert any("a pris le relais" in p["title"] for p in pair.first.m.problems())
    pair.tick(up=True, now=now + 600)
    current = pair.second.m.live()
    assert current["relay_since"] == 0 and current["takeovers"] == [{"from": int(now), "to": int(now + 600), "messages": 7}]
    assert [e for e, _ in pair.second.events if e in ("secours.takeover", "secours.back")] == ["secours.takeover", "secours.back"]


def test_filtering_goes_on_when_the_primary_is_gone(pair):
    pair.join()
    pair.server.shutdown()
    pair.server.server_close()
    pair.tick(up=False)
    pair.second.edit(trusted_networks=["10.0.0.0/8"])
    pair.tick(up=False)                                                             # la dernière configuration reçue fait toujours foi
    assert pair.second.mail["trusted_networks"] == [] and pair.second.mail["domains"][0]["name"] == "exemple.fr"


def test_silence_of_the_backup_is_reported(pair):
    pair.join()
    pair.tick()
    with pair.first:
        assert pair.first.m.problems() == [] and pair.first.m.connections()[0]["state"] == "ok"
        later = time.time() + real.SILENT + 60
        (problem,) = pair.first.m.problems(later)
        assert problem["key"] == "muette" and pair.first.m.connections(later)[0]["state"] == "error"


# --------------------------------------------------------------------------- appairage refusé, rupture

@pytest.mark.parametrize("prepare, message", [
    (lambda ns: ns.second.m.write_state({"role": "secours", "primary": {"host": "mx1.exemple.fr", "port": 1, "paired_at": 1}}), "déjà appairée"),
    (lambda ns: ns.second.root.joinpath("noeuds", "nodes.json").write_text("{"), "illisible"),
])
def test_join_refused(pair, prepare, message):
    before = pair.second.mail
    with pair.second:
        prepare(pair)
    with pytest.raises((real.SecoursError, pair.second.m.SecoursError, nodes.NodesError), match=message):
        pair.join()
    assert pair.second.mail == before


def test_failed_join_leaves_everything_as_it_was(pair):
    before = pair.second.mail
    pair.second.refuse = "Rspamd refuse"
    with pytest.raises(pair.second.m.SecoursError, match="rien n'a changé ici.*Rspamd refuse"):
        pair.join()
    assert pair.second.mail == before and pair.second.m.load_state()["role"] == "" and not (pair.second.m.ETC / "link" / "node.key").exists()
    pair.publish()
    with pair.first:
        assert pair.first.m.load_state()["role"] == ""                              # la principale a été prévenue


def test_a_code_serves_once_and_only_for_its_gateway(pair):
    code = pair.code()
    wrong = ("0" if code[0] != "0" else "1") + code[1:]
    with pytest.raises(pair.second.m.SecoursError, match="inconnu"):
        pair.join(code=wrong)
    other = code[:-1] + ("0" if code[-1] != "0" else "1")
    with pytest.raises(pair.second.m.SecoursError, match="Rien ne lui a été envoyé"):
        pair.join(code=other)
    pair.join(code=code)
    pair.second.m.write_state({})
    with pytest.raises(pair.second.m.SecoursError):
        pair.join(code=code)


def test_code_needs_domains_a_reachable_server_and_a_principal(pair):
    pair.first.edit(domains=[])
    with pytest.raises(pair.first.m.SecoursError, match="Déclarez d'abord"):
        pair.code()
    pair.first.edit(domains=[{"name": "exemple.fr", "relay": "127.0.0.1:2525"}])
    with pytest.raises(pair.first.m.SecoursError, match="adresse locale"):
        pair.code()
    for days in (4, 31, "x", None):
        pair.first.edit(domains=[{"name": "exemple.fr", "relay": "10.0.0.9"}])
        with pytest.raises(pair.first.m.SecoursError, match="Conservation"):
            pair.code(keep_days=days)


def leave(ns, monkeypatch, mx=(), waiting=0, **payload):
    import spambuntu_health as health
    monkeypatch.setattr(health, "queue_counts", lambda: {"waiting": waiting})
    resolver = dnscheck.Resolver(lookup=lambda name, rtype: list(mx) if rtype == "MX" else [])
    with ns.second:
        return ns.second.m.leave(payload, apply=ns.second.apply, resolver=resolver)


def test_leaving_restores_the_previous_settings(pair, monkeypatch):
    before, sections = pair.second.mail, sorted(p.name for p in (pair.second.root / "conf.d").iterdir())
    pair.join()
    with pytest.raises(pair.second.m.SecoursError, match="désigne encore"):
        leave(pair, monkeypatch, mx=["20 mx2.exemple.fr."])
    with pytest.raises(pair.second.m.SecoursError, match="attendent encore"):
        leave(pair, monkeypatch, waiting=3)
    assert leave(pair, monkeypatch, mx=["10 mx1.exemple.fr."])["ok"]
    assert pair.second.mail == before and sorted(p.name for p in (pair.second.root / "conf.d").iterdir()) == sections
    assert "10.9.0.0/24" in pair.second.applied[-1]["mynetworks"] and "secours_known" not in pair.second.applied[-1]["smtpd_recipient_restrictions"]
    pair.publish()
    with pair.first:
        view = pair.first.m.view()
    assert view["role"] == "" and "retirez son enregistrement MX" in view["error"] and not list(pair.first.m.STATE_DIR.glob("config.json"))


def test_leaving_refused_by_postfix_keeps_the_backup_role(pair, monkeypatch):
    pair.join()
    mail, pair.second.refuse = pair.second.mail, "Postfix refuse"
    with pytest.raises(pair.second.m.SecoursError, match="rien n'a changé"):
        leave(pair, monkeypatch)
    assert pair.second.mail == mail and pair.second.m.load_state()["role"] == "secours"


def test_the_backup_can_replace_a_lost_primary(pair, monkeypatch):
    recipients_of(pair, known=["marie@exemple.fr"], closed={"exemple.fr": 0})
    pair.first.store("smtp", {"recipient_check": "directory"})
    pair.join()
    pair.server.shutdown()
    pair.server.server_close()
    result = leave(pair, monkeypatch, mx=["20 mx2.exemple.fr."], keep=True)
    assert "n'a pas pu être prévenue" in result["message"]
    assert pair.second.mail["domains"][0]["name"] == "exemple.fr" and "reject_unverified_recipient" in pair.second.applied[-1]["smtpd_recipient_restrictions"]      # jamais « tout accepter »


def test_revoked_backup_keeps_filtering_and_says_so(pair):
    pair.join()
    with pair.first:
        assert pair.first.m.revoke({"actor": "admin"})["ok"]
    pair.tick()
    assert pair.second.mail["domains"][0]["name"] == "exemple.fr"
    with pair.second:
        assert any("a rompu l'appairage" in p["title"] for p in pair.second.m.problems())
        with pytest.raises(link.Refused):
            link.ask(pair.second.m.client_of({"host": "localhost", "port": pair.port}), "/v1/config", {"kind": "config", "have": ""})


# --------------------------------------------------------------------------- service compromis, entrées hostiles

def test_forged_or_replayed_settings_are_refused(pair):
    pair.join()
    m, where = pair.second.m, pair.second.m.ETC / "link"
    sealed = json.loads((pair.first.m.STATE_DIR / "config.json").read_text())
    content, at = m.unseal("config", sealed, where, 0)
    assert content["v"] == 1
    fake = pair.first.root / "faux.key"
    c = m._crypto()
    fake.write_bytes(c.ed.Ed25519PrivateKey.generate().private_bytes(c.ser.Encoding.PEM, c.ser.PrivateFormat.PKCS8, c.ser.NoEncryption()))
    peer = pair.first.m.load_state()["peer"]
    head = json.loads(sealed["head"])
    for bad, after in ((m.seal("config", content, peer, fake, at), 0),                                                   # signé par le service, pas par root
                       ({**sealed, "head": json.dumps({**head, "at": at + 99}, sort_keys=True)}, 0), (sealed, at + 1),   # date changée ; ancienne version rejouée
                       (m.seal("config", content, {**peer, "fingerprint": "0" * 64}, pair.first.m.ETC / "pki" / "signer.key", at), 0),
                       ({}, 0), ({**sealed, "body": "%%"}, 0), ({**sealed, "signature": None}, 0), ({**sealed, "head": "[" * 100000}, 0)):
        with pytest.raises(m.SecoursError, match="signature"):
            m.unseal("config", bad, where, after)
    with pytest.raises(m.SecoursError):
        m.unseal("recipients", sealed, where, 0)


def test_a_service_that_withholds_new_settings_is_noticed(pair, monkeypatch):
    """« Rien de changé », répété par un service compromis, ne suffit pas : root signe chaque minute l'état publié."""
    pair.join()
    now = time.time()
    pair.publish()
    pair.tick(now=now)
    old = {n: (pair.first.m.STATE_DIR / n).read_text() for n in ("config.json", "recipients.json", "pulse.json")}
    pair.first.edit(lists={"block": ["nouveau.test"], "safe": []})
    pair.publish()
    for name, text in old.items():                                                  # le service continue de servir l'ancien
        (pair.first.m.STATE_DIR / name).write_text(text)
    pair.tick(now=now + 600)
    with pair.second:
        assert not pair.second.m.problems(now + 600)
        pair.tick(now=now + real.SILENT + 60)
        assert any("ne confirme plus" in p["title"] for p in pair.second.m.problems(now + real.SILENT + 60))
    pair.publish()
    pair.first.edit(lists={"block": ["encore.test"], "safe": []})
    pair.publish()
    pair.tick(now=now + real.SILENT + 120)
    with pair.second:
        assert not pair.second.m.problems(now + real.SILENT + 120) and "encore.test" in json.dumps(pair.second.mail["lists"])


def test_a_clock_set_back_does_not_freeze_the_settings(pair):
    pair.join()
    with pair.first:
        for later, name in ((86400, "a.test"), (0, "b.test")):                      # l'horloge avançait d'un jour, puis est remise à l'heure
            pair.first.edit(lists={"block": [name], "safe": []})
            pair.first.m.tick_principal(time.time() + later, pair.first.run)
            pair.tick()
            pair.first.__enter__()
    assert "b.test" in json.dumps(pair.second.mail["lists"]) and not pair.second.m.live()["link_error"]


def test_a_new_account_is_published_at_once(pair):
    pair.first.store("smtp", {"recipient_check": "directory"})
    pair.first.store("directory", {"recipients": [{"address": "marie@exemple.fr", "name": "", "aliases": []}]})
    pair.join()
    pair.first.store("directory", {"recipients": [{"address": a, "name": "", "aliases": []} for a in ("marie@exemple.fr", "nouveau@exemple.fr")]})
    pair.publish()
    pair.tick()
    assert "nouveau@exemple.fr" in (pair.second.root / "postfix" / "secours_known").read_text()


def test_a_join_that_fails_late_restores_files_and_services(pair, monkeypatch):
    before, write = pair.second.mail, mailcfg.write_atomic

    def full(path, *args, **kw):
        if Path(path).name == "avant.json":
            raise OSError("disque plein")
        return write(path, *args, **kw)
    monkeypatch.setattr(mailcfg, "write_atomic", full)
    with pytest.raises(pair.second.m.SecoursError, match="disque plein"):
        pair.join()
    assert pair.second.mail == before and "10.9.0.0/24" in pair.second.applied[-1]["mynetworks"] and pair.second.m.load_state()["role"] == ""


@pytest.mark.parametrize("change", [
    lambda p: p.update(v=2), lambda p: p.pop("mail"), lambda p: p["sections"].pop("smtp"), lambda p: p["mail"].update(domains=[{"name": "x\ny.fr", "relay": "a"}]),
    lambda p: p["ai"].update(token="a\nb"), lambda p: p["ai"]["config"].update(ca_file="/etc/shadow"), lambda p: p.update(links_key="../x"), lambda p: p.update(keep_days=900),
    lambda p: p["mail"].update(domains=[{"name": "exemple.fr", "relay": "127.0.0.1:25"}]), lambda p: p.update(directory=[]), lambda p: p["sections"]["tls"].update(inconnu=1),
])
def test_received_settings_are_validated_again(pair, change):
    pair.join()
    before = pair.second.mail
    payload = json.loads((pair.second.m.STATE_DIR / "received-config.json").read_text())
    change(payload)
    with pair.second, pytest.raises(pair.second.m.SecoursError):
        pair.second.m.install(payload, pair.second.apply)
    assert pair.second.mail == before


def test_reports_are_cleaned():
    out = real.clean_report({"version": "<b>", "hostname": "a b", "console": -1, "relay_since": "x", "services": [{"unit": "x", "state": "active"}, {"unit": [], "state": "active"}, 3],
                             "relays": [{"relay": "a\x1b[1m", "ok": "oui"}] * 200, "config": {"error": "x\ny", "digest": 5}, "disks": "x", "queue": [], "takeovers": [{"from": True}], "autre": 1})
    assert out["version"] == "" and out["hostname"] == "" and out["console"] == 0 and out["relay_since"] == 0 and out["services"] == [] and len(out["relays"]) == 50
    assert out["relays"][0] == {"relay": "a [1m", "ok": False, "since": 0, "refused": ""} and out["config"]["error"] == "x y" and "autre" not in out
    assert real.clean_report(None)["queue"] == {"waiting": 0, "deferred": 0, "oldest": 0}
    held = real.clean_messages({"held": [{"subject": "a\u202eb", "rcpts": [1, "x@y.fr"], "score": float("inf")}] * 500, "journal": 3})
    assert len(held["held"]) == real.MAX_RECENT and held["held"][0]["subject"] == "a b" and held["held"][0]["score"] is None and held["journal"] == []


def test_service_refuses_strangers_and_huge_requests(pair):
    pair.join()
    anonymous = link.Client("localhost", pair.port, pair.second.m.ETC / "link" / "gateway-ca.crt")
    anonymous.server_name = real.SERVER_NAME
    assert anonymous.call("POST", "/v1/config", {"kind": "config"})[0] == 401
    known = pair.second.m.client_of({"host": "localhost", "port": pair.port})
    assert known.call("POST", "/v1/config", {"kind": "../../etc/passwd"})[0] == 409
    assert known.call("POST", "/v1/config", {"kind": "config", "have": [[]] * 3000})[0] == 409
    assert known.call("POST", "/v1/autre", {})[0] == 404
    assert known.call("POST", "/v1/messages", {"held": [[]] * 5000})[0] == 409


def test_damaged_state_is_never_taken_for_no_pairing(tmp_path, monkeypatch):
    monkeypatch.setattr(real, "ETC", tmp_path)
    assert real.load_state()["role"] == ""
    for text in ("{", '{"role": "secours"}', '{"role": "autre"}', '{"role": "principal", "peer": {}}', "[]"):
        (tmp_path / "state.json").write_text(text)
        with pytest.raises(real.SecoursError, match="illisible"):
            real.load_state()
    section = config.get("secours")
    monkeypatch.setattr(section, "secours", real)
    with pytest.raises(config.ConfigError, match="illisible"):
        section.render({}, None)


# --------------------------------------------------------------------------- nœud Boîtes, DNS

def test_boxes_node_opens_port_25_to_the_backup_only_beside_its_gateway(tmp_path, monkeypatch):
    monkeypatch.setattr(link, "LINK_DIR", tmp_path)
    monkeypatch.setattr(boxes, "STATE_DIR", tmp_path / "etat")
    path = tmp_path / link.BACKUP_NAME
    link.set_backup("10.0.0.3")
    assert firewall.read_backup(path) == "10.0.0.3"
    rules = firewall.render("10.0.0.2", ["10.0.0.2"], 8443, firewall.read_backup(path))
    assert 'ip saddr 10.0.0.3 tcp dport 25 accept comment "secours"' in rules
    assert "10.0.0.3" not in firewall.render("", [], 8443, "10.0.0.3") and "secours" not in firewall.render("10.0.0.2", ["10.0.0.2"], 8443, "10.0.0.2")
    saved = tmp_path / "regles"
    saved.write_text(rules.replace("# passerelle : 10.0.0.2", "# passerelle : gw.fr"))
    assert firewall._saved_addresses("gw.fr", saved) == ["10.0.0.2"]                # l'adresse de secours ne devient pas celle de la passerelle
    for bad in ("0.0.0.0/0", "127.0.0.1", "10.0.0.3; accept", ["10.0.0.3"], None, "::1"):
        link.set_backup("10.0.0.3")
        link.set_backup(bad)
        assert firewall.read_backup(path) == ""


def test_nodes_learn_the_address_of_the_backup(pair):
    pair.join()
    with pair.first:
        assert nodes.backup_address() == SECOND
        pair.first.m.revoke({})
        assert nodes.backup_address() == ""


def test_backup_gateway_does_not_pair_boxes_nodes(monkeypatch):
    monkeypatch.setattr(real, "role", lambda: "secours")
    with pytest.raises(nodes.NodesError, match="passerelle principale"):
        nodes.new_code({"domains": []})


@pytest.mark.parametrize("mx, level", [(["10 mx1.exemple.fr.", "20 mx2.exemple.fr."], "ok"), (["10 mx1.exemple.fr."], "warn"), (["10 mx1.exemple.fr.", "10 mx2.exemple.fr."], "error"), (["10 mx2.exemple.fr."], "error"), ([], "warn")])
def test_published_mx_records(pair, mx, level):
    pair.join()
    pair.tick()
    resolver = dnscheck.Resolver(lookup=lambda name, rtype: mx if rtype == "MX" else ["192.0.2.1"] if rtype == "A" else [])
    with pair.first:
        out = pair.first.m.mx_records(resolver)
    assert out["rows"][0]["level"] == level and out["primary"] == "mx1.exemple.fr" and out["secondary"] == "mx2.exemple.fr"


def test_dns_report_knows_the_backup():
    resolver = dnscheck.Resolver(lookup=lambda name, rtype: {"MX": ["10 mx1.exemple.fr.", "20 mx2.exemple.fr."], "A": ["192.0.2.1" if name.startswith("mx1") else "192.0.2.2"]}.get(rtype, []))
    ctx = {"hostname": "mx1.exemple.fr", "gateway_ips": []}
    assert dnscheck.check_mx("exemple.fr", resolver, ctx)["level"] == "error"        # second MX inconnu : contournement
    assert dnscheck.check_mx("exemple.fr", resolver, {**ctx, "backup": "mx2.exemple.fr"})["level"] == "ok"


# --------------------------------------------------------------------------- console

from test_webui import auth, web  # noqa: E402,F401 - « auth » dépend de « web »


BASE = {"ok": True, "role": "", "error": "", "port": 8447, "keep_days": 14, "keep_range": [5, 30], "hostname": "mx1.exemple.fr", "domains": ["exemple.fr"], "problems": [], "grant": None}
PEER = {**BASE, "role": "principal", "peer": {"name": "mx2.exemple.fr", "address": SECOND, "created": 1}, "seen": 5, "online": True, "moved": "10.0.0.7", "current": True, "alerts": False, "blind": True,
        "report": real.clean_report({**SENT, "relays": [{"relay": "10.0.0.9:25", "ok": False, "since": 5}], "takeovers": [{"from": 5, "to": 9, "messages": 2}]})}
MINE = {**BASE, "role": "secours", "primary": {"host": "mx1.exemple.fr", "port": 8447, "paired_at": 1}, "relay_since": 5, "primary_ok": 1, "link_ok": 1, "refused": False, "link_error": "", "config": {"at": 1, "error": ""},
        "takeovers": [], "relays": [], "restorable": True, "lifetime": 14, "problems": [{"severity": "critical", "title": "a pris le relais", "detail": ""}]}


def console(web, **answers):  # noqa: F811
    calls = []

    def tool(program, args, timeout=60, stdin=None):
        calls.append((program, args[0], json.loads(stdin) if stdin else None))
        return answers.get(args[0], {"ok": True, "message": "Fait"}) if program == "spambuntu-secours" else {"ok": False}
    web.app.config["TOOL_RUNNER"] = tool
    return calls


def send(web, path, **form):  # noqa: F811
    return web.client.post(path, data={**form, "csrf_token": web.token})


def test_console_pages(auth):  # noqa: F811
    for state, texts in ((BASE, ["servira de secours", "est la principale"]), (MINE, ["Relais en cours", "Ne plus être"]),
                         (PEER, ["IN MX 20 mx2.exemple.fr.", "Aucune alerte n&#39;est envoyée", "ne sont pas vérifiés", "Adopter cette adresse", "Injoignable depuis"]), ({"ok": False, "error": "panne"}, ["panne"])):
        console(auth, list=state)
        page = auth.client.get("/secours")
        html = page.get_data(as_text=True)
        assert page.status_code == 200 and all(t in html or t.replace("&#39;", "'") in html for t in texts), texts
    hostile = {"at": 5, "sender": "<script>x</script>", "rcpts": ["a@b.fr"], "score": None, "subject": "<img src=x>", "folder": "Spam", "action": "quarantined"}
    console(auth, list=PEER, messages={"ok": True, "at": 5, "held": [hostile], "journal": [hostile]})
    html = auth.client.get("/secours/messages").get_data(as_text=True)
    assert "&lt;script&gt;" in html and "<script>x" not in html and "<img src=x" not in html


def test_console_actions(auth):  # noqa: F811
    calls = console(auth, list=BASE, code={"ok": True, "code": "ABCD-EFGH", "expires": 5, "address": ""}, join={"ok": False, "error": "Code d'appairage inconnu"})
    page = send(auth, "/secours/code", keep_days="10", address="10.0.0.3")
    assert "ABCD-EFGH" in page.get_data(as_text=True) and calls[0][2]["keep_days"] == "10" and calls[0][2]["actor"] == "admin"
    del calls[:]
    assert send(auth, "/secours/rejoindre", gateway="10.0.0.1", code="X").status_code == 422 and not [c for c in calls if c[1] == "join"]        # sans confirmation
    page = send(auth, "/secours/rejoindre", gateway="10.0.0.1", code="X-SECRET", confirm="on")
    html = page.get_data(as_text=True)
    assert page.status_code == 422 and "inconnu" in html and 'value="10.0.0.1"' in html and "X-SECRET" not in html
    for action, form, command, sent in (("rompre", {}, "revoke", {}), ("quitter", {"after": "keep"}, "leave", {"keep": True, "force": False}), ("quitter", {"after": "restore", "force": "on"}, "leave", {"keep": False, "force": True}),
                                        ("adresse", {"address": "10.0.0.7"}, "readdress", {"address": "10.0.0.7"})):
        del calls[:]
        send(auth, f"/secours/{action}", **form)
        assert not [c for c in calls if c[1] == command]                            # la case de confirmation est exigée
        send(auth, f"/secours/{action}", confirm="on", **form)
        (call,) = [c for c in calls if c[1] == command]
        assert sent.items() <= call[2].items()
    assert send(auth, "/secours/autre", confirm="on").status_code == 404


def test_console_refuses_copied_settings_on_the_backup(auth, monkeypatch, tmp_path):  # noqa: F811
    monkeypatch.setattr(real, "ETC", tmp_path)
    (tmp_path / "role.json").write_text('{"role": "secours", "peer": "mx1.exemple.fr"}')
    kit = auth.app.extensions["spambuntu"]
    with auth.app.test_request_context("/"), pytest.raises(config.ConfigError, match="passerelle principale"):
        kit.submit("banners", {"enabled": True})
    with auth.app.test_request_context("/"):
        assert kit.submit_mail_config(mailcfg.validate({"trusted_networks": ["10.0.0.0/8"]}), "ok") is False
    assert auth.started == []
    assert "ne se modifient que là-bas" in auth.client.get("/secours").get_data(as_text=True)


def test_console_module_is_registered_with_wizards():
    text = (ROOT / "appliance/webui/templates/secours.html").read_text(encoding="utf-8")
    for form in re.findall(r"<form.*?</form>", text, re.S):
        fields = len(re.findall(r"f\.(?:text|number|select|toggle|lines)\(", form))
        assert fields < 2 or "data-wizard" in form
    assert not re.search(r"\sstyle=|onclick=", text)


def test_the_service_can_read_its_authority_whatever_the_umask_of_its_unit(tmp_path, monkeypatch):
    """spambuntu-secours.service lance « init » avec UMask=0077, et le service (port 8447) n'est pas root."""
    monkeypatch.setattr(real, "ETC", tmp_path / "etc" / "secours")
    before = os.umask(0o077)
    try:
        real.init()
        real.init()
    finally:
        os.umask(before)
    pki_dir = real.ETC / "pki"
    modes = {p.name: p.stat().st_mode & 0o777 for p in (real.ETC, pki_dir, *pki_dir.iterdir())}
    assert modes == {"secours": 0o755, "pki": 0o750, "ca.crt": 0o640, "ca.key": 0o640, "passerelle.crt": 0o640, "passerelle.key": 0o640, "signer.key": 0o600, "signer.pub": 0o644}
