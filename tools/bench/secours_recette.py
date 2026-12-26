"""Recette de la passerelle de secours sur deux bancs reliés (voir secours.sh) : appairage, principale arrêtée, serveur final arrêté, retour, rupture.
Sort avec le code 1 si un message manque, arrive deux fois, ou si un destinataire inconnu ou un domaine étranger est accepté."""
import email.utils
import glob
import json
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE, FINAL = Path(__file__).resolve().parent, "/srv/bench/sec-final"
PRINCIPALE, SECOURS = os.environ.get("BANC_PRINCIPALE", "secp"), os.environ.get("BANC_SECOURS", "secs")
MAIL = """import json, subprocess, sys
p = "/etc/spambuntu/mail.json"; c = json.load(open(p)); c.update(json.loads(sys.argv[1])); json.dump(c, open(p, "w")); subprocess.run(["spambuntu-mail", "apply"], check=True)"""
failed = []


def run(bench, *cmd, stdin=None):
    r = subprocess.run([str(HERE / "bench.sh"), "exec", bench, *cmd], capture_output=True, text=True, input=stdin)
    return r.stdout.strip()


def tool(bench, command, payload=None):
    return json.loads(run(bench, "spambuntu-secours", command, stdin=json.dumps(payload or {})))


def net(*args, stdin=None):
    return subprocess.run([str(HERE / "secours.sh"), *args], capture_output=True, text=True, input=stdin).stdout


def check(label, ok, detail=""):
    print("ok   " if ok else "ÉCHEC", label, "" if ok else detail)
    if not ok:
        failed.append(label)


def send(gateway, ident, to="marie@exemple.fr"):
    text = f"From: Paul <paul@souple.test>\nTo: {to}\nSubject: {ident}\nMessage-ID: <{ident}@souple.test>\nDate: {email.utils.formatdate()}\n\nBonjour, {ident}\n"
    out = json.loads(net("send", f"198.18.77.{gateway}", "--from", "paul@libre.test", "--to", to, stdin=text))
    return out.get("data") or out.get(f"rcpt {to}", "")


def count(ident):
    return sum(bool(re.search(rf"^Subject: {ident}$", Path(p).read_text(errors="replace"), re.M)) for p in glob.glob(f"{FINAL}/inbox/*.eml"))


def tick(bench=SECOURS, times=1):
    for _ in range(times):
        out = tool(bench, "tick")
    return out


run(PRINCIPALE, "python3", "-c", MAIL, json.dumps({"hostname": "mx1.exemple.test", "domains": [{"name": "exemple.fr", "relay": "10.77.0.9:25"}]}))
run(SECOURS, "python3", "-c", MAIL, json.dumps({"hostname": "mx2.exemple.test", "domains": [{"name": "ancien.fr", "relay": "10.77.0.9:25"}], "trusted_networks": ["10.77.0.0/24"]}))
before = run(SECOURS, "cat", "/etc/spambuntu/mail.json")
code = tool(PRINCIPALE, "code", {"address": "10.77.0.2", "keep_days": 14})["code"]
worker = threading.Thread(target=lambda: [time.sleep(2) or tick(PRINCIPALE) for _ in range(6)])
worker.start()
joined = json.loads(run(SECOURS, "spambuntu-secours", "join", "--gateway", "10.77.0.1", "--code", code))
worker.join()
check("appairage", joined["ok"], joined)
s = str(int(time.time()))
check("principale en service", send(1, f"a{s}").startswith("250") and send(1, f"b{s}", "claire@exemple.fr").startswith("250"))
run(PRINCIPALE, "rm", "-f", "/var/lib/spambuntu/secours-etat/published.json")
tick(PRINCIPALE)
tick()

run(PRINCIPALE, "postfix", "stop")
tick(times=2)
check("relais annoncé", bool(tool(SECOURS, "list")["relay_since"]))
check("principale arrêtée : accepté", send(2, f"c{s}").startswith("250"))
check("inconnu refusé (550)", send(2, "x", "inconnu@exemple.fr").startswith("550"))
check("autre domaine refusé", send(2, "x", "x@ailleurs.test").startswith("554"))
time.sleep(4)
check("livré une fois, sans la principale", count(f"c{s}") == 1, count(f"c{s}"))

net("halt")
tick()
check("serveur final arrêté aussi : adresse connue gardée", send(2, f"d{s}", "claire@exemple.fr").startswith("250"))
check("adresse jamais vérifiée différée, pas acceptée", send(2, "x", "nouveau@exemple.fr").startswith("450"))
time.sleep(2)
check("en file", "claire@exemple.fr" in run(SECOURS, "mailq"))
run(PRINCIPALE, "postfix", "start")
net("serve")
tick()
time.sleep(4)
check("livré une fois au retour", count(f"d{s}") == 1, count(f"d{s}"))
state = tool(SECOURS, "list")
check("fin du relais", not state["relay_since"] and state["takeovers"], state)
check("file vide des deux côtés", all("empty" in run(b, "mailq") for b in (PRINCIPALE, SECOURS)))
for ident, n in ((f"a{s}", 1), (f"b{s}", 1), (f"c{s}", 1), (f"d{s}", 1)):
    check(f"{ident[0]} : un exemplaire", count(ident) == n, count(ident))

net("halt")
net("serve", "refus")
run(SECOURS, "python3", "-c", "import json; p='/var/lib/spambuntu/secours-etat/live.json'; d=json.load(open(p)); [r.update(asked=0) for r in d['relays'].values()]; json.dump(d, open(p, 'w'))")
tick()
check("serveur qui refuse la seconde : différé, pas rejeté", send(2, "x", "claire@exemple.fr").startswith("450"))
tick(PRINCIPALE)
check("la principale le signale", any("refusée par le serveur" in p["title"] for p in tool(PRINCIPALE, "list")["problems"]))
net("halt")
net("serve")
tick()
check("accepté dès qu'il l'autorise", send(2, f"e{s}", "claire@exemple.fr").startswith("250"))
left = tool(SECOURS, "leave", {"force": True})
check("retour aux réglages d'avant", left["ok"] and json.loads(run(SECOURS, "cat", "/etc/spambuntu/mail.json"))["domains"] == json.loads(before)["domains"], left)
tick(PRINCIPALE)
check("la principale en est informée", tool(PRINCIPALE, "list")["role"] == "")
sys.exit(1 if failed else 0)
