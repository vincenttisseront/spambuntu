"""Recette de la passerelle de secours sur deux bancs reliés (voir secours.sh) : appairage, principale arrêtée, serveur final arrêté, retour, rupture.
Sort avec le code 1 si un message manque, arrive deux fois, ou si un destinataire inconnu ou un domaine étranger est accepté."""
import email.utils
import glob
import json
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE, FINAL = Path(__file__).resolve().parent, "/srv/bench/sec-final"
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


def tick(bench="secs", times=1):
    for _ in range(times):
        out = tool(bench, "tick")
    return out


run("secp", "python3", "-c", MAIL, json.dumps({"hostname": "mx1.exemple.test", "domains": [{"name": "exemple.fr", "relay": "10.77.0.9:25"}]}))
run("secs", "python3", "-c", MAIL, json.dumps({"hostname": "mx2.exemple.test", "domains": [{"name": "ancien.fr", "relay": "10.77.0.9:25"}], "trusted_networks": ["10.77.0.0/24"]}))
before = run("secs", "cat", "/etc/spambuntu/mail.json")
code = tool("secp", "code", {"address": "10.77.0.2", "keep_days": 14})["code"]
worker = threading.Thread(target=lambda: [time.sleep(2) or tick("secp") for _ in range(6)])
worker.start()
joined = json.loads(run("secs", "spambuntu-secours", "join", "--gateway", "10.77.0.1", "--code", code))
worker.join()
check("appairage", joined["ok"], joined)
s = str(int(time.time()))
check("principale en service", send(1, f"a{s}").startswith("250") and send(1, f"b{s}", "claire@exemple.fr").startswith("250"))
run("secp", "rm", "-f", "/var/lib/spambuntu/secours-etat/published.json")
tick("secp")
tick()

run("secp", "postfix", "stop")
tick(times=2)
check("relais annoncé", bool(tool("secs", "list")["relay_since"]))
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
check("en file", "claire@exemple.fr" in run("secs", "mailq"))
run("secp", "postfix", "start")
net("serve")
tick()
time.sleep(4)
check("livré une fois au retour", count(f"d{s}") == 1, count(f"d{s}"))
state = tool("secs", "list")
check("fin du relais", not state["relay_since"] and state["takeovers"], state)
check("file vide des deux côtés", all("empty" in run(b, "mailq") for b in ("secp", "secs")))
for ident, n in ((f"a{s}", 1), (f"b{s}", 1), (f"c{s}", 1), (f"d{s}", 1)):
    check(f"{ident[0]} : un exemplaire", count(ident) == n, count(ident))
left = tool("secs", "leave", {"force": True})
check("retour aux réglages d'avant", left["ok"] and json.loads(run("secs", "cat", "/etc/spambuntu/mail.json"))["domains"] == json.loads(before)["domains"], left)
tick("secp")
check("la principale en est informée", tool("secp", "list")["role"] == "")
sys.exit(1 if failed else 0)
