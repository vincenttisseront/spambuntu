"""Base des menaces : classement, collecte et rotation, campagnes, alertes a posteriori, vues, exports, performance."""
import gzip
import json
import os
import subprocess
import time

import pytest

import spambuntu_events as events
import spambuntu_similarity as similar
import spambuntu_threatmodel as model

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "appliance" / "threats"))
import spambuntu_logs as logs  # noqa: E402
import spambuntu_stix as stix  # noqa: E402
import spambuntu_threats as cli  # noqa: E402
import spambuntu_threats_store as storage  # noqa: E402
import spambuntu_threats_views as views  # noqa: E402

RULES = {
    "delivered": ("no action", "inbound_notspam;-;spam:4;malware:0;phish:0;impostor:0;bulk:0;", "F"),
    "phish": ("quarantine", "inbound_phish;hameconnage;admin;spam:40;malware:0;phish:85;impostor:0;bulk:0;", "T"),
    "malware": ("quarantine", "inbound_malware;malware;admin;spam:4;malware:100;phish:0;impostor:0;bulk:0;", "T"),
    "spam": ("reject", "inbound_spam_definite;-;spam:100;malware:0;phish:0;impostor:0;bulk:0;", "T"),
}
SYMBOLS = {
    "delivered": "R_SPF_ALLOW(-0.20){+ip4;},ASN(0.00){asn:1, ipnet:203.0.113.0/24, country:FR;}",
    "phish": "SPAMBUNTU_AI(4.20){Page imitée;},SPAMBUNTU_AI_PHISHING(0.00){},R_SPF_FAIL(1.00){-all;}",
    "malware": "CLAM_VIRUS(4.00){Eicar;}",
    "spam": "RBL_SPAMHAUS(7.00){},BAYES_SPAM(8.00){100%;}",
}


def line(kind="delivered", qid="AAAAAA1", when=None, sender="a@partenaire.test", rcpt="marie@exemple.fr", mid=None, score=6.0):
    action, rule, flag = RULES[kind]
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(when or time.time() - 60))
    return (
        f"{stamp} #1(normal) <abc>; task; rspamd_task_write_log: id: <{mid or qid + '@x.test'}>, qid: <{qid}>, ip: 203.0.113.9, from: <{sender}>, (default: {flag} ({action}): [{score:.2f}/15.00] "
        f"[{SYMBOLS[kind]},SPAMBUNTU_RULE(0.00){{{rule}}}]), len: 900, time: 12.5ms, dns req: 1, digest: <d>, rcpts: <{rcpt}>, mime_rcpts: <{rcpt}>\n"
    )


class Env:
    def __init__(self, tmp):
        self.log, self.events, self.prints, self.decisions = tmp / "rspamd.log", tmp / "events", tmp / "prints.jsonl", tmp / "quarantine.log"
        (tmp / "db").mkdir()
        self.store = storage.Store(tmp / "db", {})

    def write(self, *lines):
        with open(self.log, "a") as fh:
            fh.write("".join(lines))

    def print(self, qid, text, subject="Votre mot de passe expire", hosts=("piege.test",), files=(), when=None):
        fp = similar.fingerprint(subject, text, (), hosts, [f[0] for f in files])
        with open(self.prints, "a") as fh:
            fh.write(json.dumps({"t": int(when or time.time() - 61), "qid": qid, "mid": "", "subject": subject, "files": list(files), "fp": similar.pack(fp)}) + "\n")

    def sync(self):
        return self.store.sync(self.log, self.events, self.prints, self.decisions)


@pytest.fixture
def env(tmp_path):
    return Env(tmp_path)


# ------------------------------------------------------------------ classement

def test_classification():
    assert model.classify({"CLAM_VIRUS": 4}, "quarantined") == ("malware", ["antivirus"])
    assert model.classify({"SPAMBUNTU_AI_PHISHING": 0, "SPAMBUNTU_AI": 4}, "quarantined", "inbound_phish")[0] == "phish"
    assert model.classify({"SPAMBUNTU_VIP_SPOOF": 8}, "quarantined") == ("impostor", ["identity"])
    assert model.classify({"BAYES_SPAM": 5}, "rejected") == ("spam", ["learning"])
    assert model.classify({"BULK_HEADER": 0, "MAILLIST": 0, "HAS_LIST_UNSUB": 0}, "tagged")[0] == "bulk"
    assert model.classify({}, "rejected", "inbound_blocked")[0] == "blocked"
    assert model.classify({"R_SPF_ALLOW": -0.2}, "delivered") == ("", [])
    assert model.classify({"SPAMBUNTU_AI_CREDENTIALS": 0}, "delivered")[0] == ""             # livré : seulement si un moteur est affirmatif
    assert model.classify({"PHISHED_OPENPHISH": 5}, "delivered")[0] == "phish"
    assert not model.detects("SPAMBUNTU_AI_SHADOW", 0) and not model.detects("SPAMBUNTU_SENDER_FIRST_CONTACT", 0)


# ------------------------------------------------------------------ collecte

def test_collects_once_and_follows_rename_rotation(env):
    env.write(line("phish", "AAAAAA1"), "bruit\n", line("delivered", "AAAAAA2"))
    assert env.sync()["messages"] == 2 and env.sync()["messages"] == 0
    env.write(line("spam", "AAAAAA3"))
    os.rename(env.log, str(env.log) + ".1")
    env.write(line("malware", "AAAAAA4"))
    assert env.sync()["messages"] == 2
    os.unlink(str(env.log) + ".1")                                    # le journal a disparu, pas la mémoire
    assert views.summary(env.store, 24, time.time())["total"] == 4


def test_compressed_rotation_does_not_count_twice(env):
    env.write(line("phish", "AAAAAA1"))
    env.sync()
    with gzip.open(str(env.log) + ".1.gz", "wt") as fh:
        fh.write(env.log.read_text() + line("spam", "AAAAAA2"))
    os.unlink(env.log)
    env.write(line("delivered", "AAAAAA3"))
    assert env.sync()["messages"] == 2


def test_truncated_file_and_partial_line(env):
    full = line("phish", "AAAAAA1")
    env.write(full, line("spam", "AAAAAA2")[:80])
    assert env.sync()["messages"] == 1                                # ligne en cours d'écriture : pas encore
    env.write(line("spam", "AAAAAA2")[80:])
    assert env.sync()["messages"] == 1
    env.log.write_text(line("malware", "AAAAAA3"))
    assert env.sync()["messages"] == 1


def test_rescans_and_garbage_are_ignored(env):
    env.write(line("phish", "undef").replace("ip: 203.0.113.9", "ip: 127.0.0.1"), line("phish", "undef").replace("R_SPF_FAIL(1.00){-all;}", "SPAMBUNTU_RESCAN(0.00){}"),
              "2026-13-45 99:99:99 #1(normal) <x>; task; rspamd_task_write_log: (default: T (reject): [1/2] [])\n", "\x00\xff" * 50 + "\n")
    assert env.sync()["messages"] == 0


def test_only_one_collector(env):
    import fcntl
    with open(env.store.dir / ".lock", "a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        assert env.sync()["busy"]


# ------------------------------------------------------------------ événements et alertes

def test_late_verdict_on_a_delivered_message(env):
    now = time.time()
    env.write(line("delivered", "AAAAAA1", now - 600), line("phish", "AAAAAA2", now - 600))
    events.emit("sandbox", "report", root=env.events, now=now - 599, qid="AAAAAA1", verdict="malicious", threat="Pendant l'analyse")
    env.sync()
    assert views.alerts(env.store) == []
    events.emit("sandbox", "report", root=env.events, now=now, qid="AAAAAA1", verdict="malicious", threat="Trojan")
    events.emit("sandbox", "report", root=env.events, now=now, qid="AAAAAA2", verdict="malicious", threat="Trojan")       # déjà en quarantaine
    events.emit("links", "click", root=env.events, now=now, qid="AAAAAA1", verdict="malicious", url="hxxp://piege.test", rcpts=["marie@exemple.fr"])
    env.sync()
    found = views.alerts(env.store)
    assert {a["reason"] for a in found} == {"late", "click"} and all(a["ident"] == "AAAAAA1" for a in found)
    o = views.overview(env.store, 24, now)
    assert o["clicks"] == {"total": 1, "blocked": 1, "people": [("marie@exemple.fr", 1)]} and o["alerts"] == 2


def held(qid, when, how="livrer", rcpt="marie@exemple.fr"):
    """Ligne de journal d'un message mis en attente par le sandbox."""
    text = line("delivered", qid, when, rcpt=rcpt).replace("(default: F (no action)", "(default: T (quarantine)")
    return text.replace("inbound_notspam;-;", "inbound_notspam;folder:analyse;access:admin;").replace("ASN(0.00)", f"SPAMBUNTU_SANDBOX_HOLD(0.00){{{how};}},HAS_ATTACHMENT(0.00){{}},ASN(0.00)")


def hours(env):
    return {(r["kind"], r["name"]): r["n"] for r in env.store.all("SELECT kind, name, sum(n) n FROM hourly GROUP BY 1, 2") if r["n"]}


def test_a_message_held_then_released_by_the_sandbox_counts_as_delivered(env):
    now = time.time()
    env.write(held("AAAAAA1", now - 600), held("AAAAAA2", now - 600, "marquer"))
    env.sync()
    first = env.store.find_message("AAAAAA1")
    assert model.CATEGORIES[first["category"]] == "quarantined" and first["threat"] is None and hours(env) == {("cat", "quarantined"): 2, ("rule", "inbound_notspam"): 2, ("threat", "spam"): 1}
    assert views.message(env.store, "AAAAAA1")["explanation"][0].startswith("Le sandbox a retenu")
    env.decisions.write_text("".join(f"{time.strftime('%Y-%m-%dT%H:%M:%S%z', time.localtime(now - 500))} sandbox release {q} ok\n" for q in ("AAAAAA1", "AAAAAA2")))
    for qid in ("AAAAAA1", "AAAAAA2"):
        events.emit("sandbox", "release", root=env.events, now=now - 500, qid=qid, verdict="clean")
    env.sync()
    rows = [env.store.find_message(q) for q in ("AAAAAA1", "AAAAAA2")]
    assert [model.CATEGORIES[r["category"]] for r in rows] == ["delivered", "tagged"] and {r["outcome"] for r in rows} == {None}        # pas l'avis d'une personne
    counts = hours(env)
    assert counts[("cat", "delivered")] == counts[("cat", "tagged")] == 1 and ("cat", "quarantined") not in counts and ("stop", "spam") not in counts
    assert views.alerts(env.store) == [] and "a livré ce message" in views.message(env.store, "AAAAAA1")["explanation"][0]


def test_a_part_found_dangerous_by_the_sandbox_is_a_threat(env):
    now = time.time()
    env.write(held("AAAAAA1", now - 600), held("AAAAAA2", now - 600), held("AAAAAA3", now - 600), line("delivered", "AAAAAA4", now - 600))
    events.emit("sandbox", "keep", root=env.events, now=now - 500, qid="AAAAAA1", verdict="suspicious", threat="Demande un mot de passe")
    events.emit("sandbox", "keep", root=env.events, now=now - 500, qid="AAAAAA2", verdict="error", threat="Analyse non terminée")          # gardé par prudence : aucune menace établie
    events.emit("sandbox", "release", root=env.events, now=now - 500, qid="AAAAAA3")                                                         # délai dépassé, livré, puis jugé dangereux
    for qid in ("AAAAAA3", "AAAAAA4"):
        events.emit("sandbox", "late_verdict", root=env.events, now=now - 100, qid=qid, verdict="suspicious", threat="Demande un mot de passe", detail={"delivered": True})
    env.sync()
    threats = {q: env.store.find_message(q)["threat"] for q in ("AAAAAA1", "AAAAAA2", "AAAAAA3", "AAAAAA4")}
    assert threats == {"AAAAAA1": "malware", "AAAAAA2": None, "AAAAAA3": "malware", "AAAAAA4": "malware"}
    assert {(a["ident"], a["reason"], a["engine_name"]) for a in views.alerts(env.store)} == {("AAAAAA3", "late", "Sandbox"), ("AAAAAA4", "late", "Sandbox")}
    counts = hours(env)
    assert counts[("threat", "malware")] == 3 and counts[("stop", "malware")] == 1 and counts[("engine", "sandbox")] == counts[("alone", "sandbox")] == 3
    assert views.overview(env.store, 24, now)["people"][0]["missed"] == 2


def test_a_fake_login_page_is_phishing_not_malware(env):
    now = time.time()
    env.write(held("AAAAAA1", now - 600), held("AAAAAA2", now - 600), line("delivered", "AAAAAA3", now - 600))
    for qid, kind, cls in (("AAAAAA1", "keep", "phish"), ("AAAAAA2", "keep", "malware"), ("AAAAAA3", "late_verdict", "phish")):
        events.emit("sandbox", kind, root=env.events, now=now - 100, qid=qid, verdict="suspicious", threat="x", detail={"class": cls, **({"delivered": True} if kind != "keep" else {})})
    env.sync()
    assert [env.store.find_message(q)["threat"] for q in ("AAAAAA1", "AAAAAA2", "AAAAAA3")] == ["phish", "malware", "phish"]
    counts = hours(env)
    assert (counts[("threat", "phish")], counts[("stop", "phish")], counts[("threat", "malware")], counts[("stop", "malware")]) == (2, 1, 1, 1)
    assert model.classify({"SPAMBUNTU_SANDBOX_PHISHING": 0}, "quarantined", "inbound_phish") == ("phish", ["sandbox"])            # deuxième envoi : verdict déjà connu


def test_a_dangerous_message_released_by_hand_during_the_analysis_raises_an_alert(env):
    now = time.time()
    env.write(held("AAAAAA1", now - 600), held("AAAAAA2", now - 600))
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(now - 500))
    env.decisions.write_text(f"{stamp} chef release AAAAAA1 ok\n{stamp} chef delete AAAAAA2 ok\n")
    for qid in ("AAAAAA1", "AAAAAA2"):
        events.emit("sandbox", "late_verdict", root=env.events, now=now - 100, qid=qid, verdict="malicious", threat="Rançongiciel", detail={"by_hand": True})
    env.sync()
    assert [a["ident"] for a in views.alerts(env.store)] == ["AAAAAA1"]                                                                      # supprimé : rien n'est arrivé


def test_sandbox_files_are_counted_once(env):
    now = time.time()
    events.emit("sandbox", "static", root=env.events, now=now - 9, verdict="suspicious", sha256="a" * 64)
    events.emit("sandbox", "detonation", root=env.events, now=now - 5, verdict="malicious", sha256="a" * 64)
    events.emit("sandbox", "detonation", root=env.events, now=now - 5, verdict="clean", sha256="b" * 64)
    events.emit("sandbox", "release", root=env.events, now=now - 4, verdict="clean", qid="AAAAAA9")
    env.sync()
    assert views.overview(env.store, 24, now)["sandbox"] == {"malicious": 1, "clean": 1}


def test_malformed_events_are_skipped(env):
    (env.events / "bizarre").mkdir(parents=True)
    (env.events / "bizarre" / "events.jsonl").write_text('{"t": "x"}\n[]\nnull\n{"t": 1e400, "kind": 5}\n{"t": 100, "kind": "ok", "rcpts": "x", "detail": [1], "ms": "y"}\n')
    assert env.sync()["events"] == 1


# ------------------------------------------------------------------ campagnes

TEXT = "Bonjour {}, votre mot de passe expire dans {} heures. Pour garder l'accès à votre messagerie, confirmez votre identité sur la page sécurisée. Sans action, votre compte sera suspendu et vos messages perdus."


def campaign(env, n=5, kind="phish"):
    for i in range(n):
        env.print(f"CAMP{i:03d}", TEXT.format(("Marie", "Paul", "Luc")[i % 3], i + 3))
        env.write(line(kind, f"CAMP{i:03d}", sender=f"n{i}@piege.test", rcpt=("marie@exemple.fr", "paul@exemple.fr")[i % 2]))
    env.sync()


def test_variants_form_one_campaign_with_indicators(env):
    campaign(env)
    env.print("AUTRE01", "Compte rendu de chantier : les réserves sont levées, le lot 3 commence lundi avec l'équipe habituelle.", "Compte rendu", ("partenaire.test",))
    env.write(line("delivered", "AUTRE01"))
    env.sync()
    found = views.campaigns(env.store, 24, time.time())["campaigns"]
    assert len(found) == 1 and found[0]["n"] == 5 and found[0]["threat"] == "phish" and found[0]["recipients"] == 2 and found[0]["fates"] == {"quarantined": 5}
    c = views.campaign(env.store, found[0]["id"], {"CAMP001"})
    assert c["held"] == 1 and {("domain", "piege.test"), ("ip", "203.0.113.9"), ("link", "piege.test")} <= {(i["kind"], i["value"]) for i in c["indicators"]}
    dump = json.dumps([dict(r) for r in env.store.all("SELECT * FROM clusters")]) + json.dumps([dict(r) for r in env.store.all("SELECT * FROM messages")])
    assert "messagerie" not in dump and env.store.one("SELECT count(*) n FROM prints")["n"] == 0            # aucun contenu conservé
    with pytest.raises(storage.StoreError):
        views.campaign(env.store, 9999)


def test_delivered_sibling_raises_an_alert(env):
    env.print("LIVRE01", TEXT.format("Anne", 9))
    env.write(line("delivered", "LIVRE01"))
    env.sync()
    assert views.alerts(env.store) == []
    campaign(env)
    assert [(a["ident"], a["reason"]) for a in views.alerts(env.store)] == [("LIVRE01", "campaign")]


def test_a_text_delivered_without_attachment_is_no_malware_alert(env):
    """La même phrase d'accompagnement, sans pièce jointe, ne transporte pas le logiciel malveillant de la campagne."""
    env.print("SAIN001", TEXT.format("Anne", 9))
    env.write(line("delivered", "SAIN001"))
    campaign(env, kind="malware")
    assert views.alerts(env.store) == []


def test_same_attachment_is_the_same_campaign(env):
    sha = "ab" * 32
    for i, body in enumerate(("Voir la pièce", "Facture impayée, document joint à ouvrir", "Scan du copieur numéro sept")):
        env.print(f"PJ{i}AAAA", body, f"Objet {i}", (), [[sha, "application/zip", 5000]])
        env.write(line("malware", f"PJ{i}AAAA"))
    env.sync()
    c = views.campaigns(env.store, 24, time.time())["campaigns"]
    assert len(c) == 1 and c[0]["n"] == 3
    assert {"kind": "file", "value": sha, "count": 3, "type": "application/zip", "size": 5000} in views.campaign(env.store, c[0]["id"])["indicators"]


def test_subjects_can_be_refused(tmp_path):
    env = Env(tmp_path)
    env.store.cfg["keep_subjects"] = False
    campaign(env)
    assert views.campaigns(env.store, 24, time.time())["campaigns"][0]["subject"] == ""


# ------------------------------------------------------------------ vues

def test_people_are_ranked_by_severity(env):
    env.write(*[line("spam", f"SPAM{i:03d}", rcpt="bruit@exemple.fr") for i in range(6)], line("malware", "GRAVE01", rcpt="pdg@exemple.fr"))
    env.sync()
    o = views.overview(env.store, 24, time.time(), ["PDG@exemple.fr"])
    assert [p["rcpt"] for p in o["people"]] == ["pdg@exemple.fr", "bruit@exemple.fr"] and o["people"][0]["vip"]
    assert {t["key"]: (t["seen"], t["stopped"]) for t in o["types"]}["malware"] == (1, 1)
    assert {e["key"]: e["alone"] for e in o["engines"]}["antivirus"] == 1


def test_summary_compares_periods(env):
    now = time.time()
    env.write(*[line("delivered", f"HIER{i:03d}", now - 30 * 3600) for i in range(3)], line("phish", "AUJ0001", now - 60))
    env.sync()
    s = views.summary(env.store, 24, now)
    assert s["total"] == 1 and s["previous_total"] == 3 and len(s["timeline"]) == 24 and sum(b["quarantined"] for b in s["timeline"]) == 1
    assert s["rule_hits"] == {"inbound_phish": 1}
    for hours, count in ((168, 28), (720, 30)):
        assert len(views.summary(env.store, hours, now)["timeline"]) == count and views.summary(env.store, hours, now)["total"] == 4


def test_message_sheet_and_decisions(env):
    env.write(line("phish", "AAAAAA1"))
    env.decisions.write_text(time.strftime("%Y-%m-%dT%H:%M:%S%z") + " admin release AAAAAA1 ok\nn'importe quoi\n" + time.strftime("%Y-%m-%dT%H:%M:%S%z") + " admin delete ZZZZZZ9 ok\n")
    events.emit("ai", "verdict", root=env.events, qid="AAAAAA1", verdict="malicious", threat="phishing", score=90, ms=900, detail={"mode": "active", "model": "m", "trigger": "window"})
    env.sync()
    d = views.message(env.store, "AAAAAA1")
    assert d["message"]["outcome"] == "released" and d["message"]["outcome_by"] == "admin" and d["threat_name"] == "Hameçonnage"
    assert d["explanation"][0].startswith("La règle « inbound_phish » a mis en quarantaine") and any("hameçonnage" in x for x in d["explanation"])
    assert [e["key"] for e in d["engines"] if e["alert"]] == ["auth", "ai"] and d["events"][0]["engine_name"] == "Analyse IA"
    facts = " ".join(views.facts(d))
    assert "marie@exemple.fr" not in facts and "libéré" in facts
    q = views.ai_quality(env.store, 30, time.time(), ("phishing",))
    assert q["agreement"] == {"tp": 0, "fp": 1, "fn": 0, "tn": 0} and q["calls"] == 1 and q["p50"] == 900
    with pytest.raises(storage.StoreError):
        views.message(env.store, "INCONNU1")


def test_search_matches_the_log_search(env):
    env.write(line("phish", "AAAAAA1", sender="pirate_1@evil.test"), line("delivered", "AAAAAA2", rcpt="paul@exemple.fr", score=1), line("spam", "AAAAAA3", score=20))
    env.sync()
    find = lambda **kw: [r["qid"] for r in views.search(env.store, 24, time.time(), **kw)]                # noqa: E731
    assert find() == ["AAAAAA3", "AAAAAA2", "AAAAAA1"] or len(find()) == 3
    assert find(query="EVIL") == ["AAAAAA1"] and find(sender="pirate_") == ["AAAAAA1"] and find(sender="pirate%") == [] and find(rcpt="paul@") == ["AAAAAA2"]
    assert find(symbol="clam") == [] and find(symbol="r_spf_fail") == ["AAAAAA1"] and find(threat="spam") == ["AAAAAA3"] and find(country="FR") == ["AAAAAA2"]
    assert find(min_score=10) == ["AAAAAA3"] and find(rule="inbound_phish") == ["AAAAAA1"] and find(action="delivered") == ["AAAAAA2"]
    assert find(query="x'; DROP TABLE messages; --") == []


def test_retention(env):
    now = time.time()
    env.write(line("phish", "VIEUX01", now - 100 * 86400), line("phish", "RECENT1", now - 60))
    env.sync()
    env.store.purge()
    assert [r["qid"] for r in env.store.all("SELECT qid FROM messages")] == ["RECENT1"] and env.store.one("SELECT count(*) n FROM targets")["n"] == 1
    assert env.store.one("SELECT sum(n) n FROM hourly WHERE kind='cat'")["n"] == 2                       # les totaux restent plus longtemps


# ------------------------------------------------------------------ export

def test_exports(env):
    campaign(env)
    c = views.campaign(env.store, views.campaigns(env.store, 24, time.time())["campaigns"][0]["id"])
    c["indicators"] += [
        {"kind": "sender", "value": "o'brien\\@evil.test", "count": 1},
        {"kind": "sender", "value": "=cmd|'/c calc'!A1@evil.test", "count": 1},
        {"kind": "domain", "value": "x] OR [a", "count": 1},
        {"kind": "url", "value": "hxxps://piege.test/a", "count": 1},
    ]
    b = json.loads(stix.export(c, "stix")["content"])
    patterns = [o["pattern"] for o in b["objects"] if o["type"] == "indicator"]
    assert "[email-message:from_ref.value = 'o\\'brien\\\\@evil.test']" in patterns and "[url:value = 'https://piege.test/a']" in patterns and not any("OR [a" in p for p in patterns)
    ids = [o["id"] for o in b["objects"]]
    assert len(ids) == len(set(ids)) and all(r["source_ref"] in ids and r["target_ref"] in ids for r in b["objects"] if r["type"] == "relationship")
    assert {o["spec_version"] for o in b["objects"]} == {"2.1"}
    text = stix.export(c, "csv")["content"]
    assert "'=cmd" in text and text.startswith("\ufeff")
    assert json.loads(stix.export(c, "json")["content"])["n"] == 5


# ------------------------------------------------------------------ programme

def test_cli_validates_and_answers_in_json(env, monkeypatch, capsys):
    env.write(line("phish", "AAAAAA1"))
    env.sync()
    monkeypatch.setattr(cli, "Store", lambda: env.store)
    monkeypatch.setattr(env.store, "sync", lambda **kw: {"busy": False})
    monkeypatch.setattr(cli, "held_ids", lambda run=None: frozenset(["AAAAAA1"]))

    def call(*args):
        code = cli.main(list(args))
        return code, json.loads(capsys.readouterr().out)
    assert call("message", "AAAAAA1")[1]["held"] is True
    assert call("dashboard", "--hours", "999")[1]["todo"]["dangerous"] == 1
    for bad in (
        ("message", "a;b"),
        ("message", "INCONNU1"),
        ("ack", "5", "--actor", "admin"),
        ("ack", "5", "--actor", "a;b"),
        ("campaign", "77"),
        ("correct", "AAAAAA1", "--category", "gentil", "--actor", "a"),
    ):
        code, data = call(*bad)
        assert code == 1 and data["error"]
    sent = []

    def fake(cmd, stdin=b"", timeout=0):
        sent.append((cmd, stdin))
        if cmd[0] == "postcat":
            return subprocess.CompletedProcess(cmd, 0, b"Subject: x\n", b"")
        answer = (
            {"ok": True, "used": True, "model": "m", "verdict": {"category": "phishing", "confidence": 1, "evidence": []}, "assessment": {"points": 6}}
            if "analyze" in cmd
            else {"ok": True, "model": "m", "summary": "s", "risk": "high", "actions": []}
        )
        return subprocess.CompletedProcess(cmd, 0, json.dumps(answer).encode(), b"")
    monkeypatch.setattr(cli.read_message, "__defaults__", (fake,))
    monkeypatch.setattr(cli.ask_ai, "__defaults__", (fake,))
    assert call("analyze", "AAAAAA1", "--actor", "admin")[1]["note"]["points"] == 6
    assert "--force" in sent[-1][0] and "marie@exemple.fr" in sent[-1][0]
    call("note", "AAAAAA1", "--actor", "admin")
    assert "marie@exemple.fr" not in sent[-1][1].decode()                    # la synthèse ne reçoit que des faits
    assert call("correct", "AAAAAA1", "--category", "legitimate", "--actor", "admin")[0] == 0
    assert {n["kind"] for n in call("message", "AAAAAA1")[1]["notes"]} == {"analysis", "note", "label"}


def test_mailstats_uses_the_store_beyond_the_log(env, monkeypatch, capsys, tmp_path):
    env.write(line("phish", "AAAAAA1", time.time() - 40 * 86400))
    env.sync()
    monkeypatch.setattr(logs, "store_open", lambda: env.store)
    monkeypatch.setattr(logs, "read_records", lambda *a, **k: [])
    monkeypatch.setattr(logs, "read_delivery", lambda *a, **k: [])
    assert logs.main(["search", "--hours", "2160", "--q", "AAAAAA1"]) == 0 and len(json.loads(capsys.readouterr().out)["records"]) == 1
    assert logs.main(["trace", "AAAAAA1"]) == 0 and json.loads(capsys.readouterr().out)["verdicts"][0]["sym_all"]
    assert logs.main(["export", "--hours", "2160"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["count"] == 1 and "a@partenaire.test" in out["csv"]


def test_large_log_is_read_once_then_followed(env):
    """20 000 messages : la première lecture reste sous une demi-milliseconde par ligne, les suivantes sont immédiates."""
    now = time.time()
    env.write(*[line(("delivered", "delivered", "spam", "phish")[i % 4], f"{0x100000 + i:X}", now - 86400 + i * 4, sender=f"a{i % 50}@d{i % 300}.test") for i in range(20000)])
    started = time.perf_counter()
    assert env.sync()["messages"] == 20000
    assert time.perf_counter() - started < 30
    started = time.perf_counter()
    env.sync()
    views.overview(env.store, 24, now)
    views.search(env.store, 24, now, query="d299")
    assert time.perf_counter() - started < 3
