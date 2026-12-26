#!/usr/bin/env python3
"""Ordres de la passerelle au nœud Boîtes, sur deux bancs appairés par scenario_noeuds.sh. Sur l'hôte, en root :
    tools/bench/scenario_ordres.py PASSERELLE BOITES [--durci] [--rompre]
Chaque ordre part comme de la console : compte « spambuntu », sudo, ticket d'un administrateur connecté. --durci : rejoue une modification avec l'agent
limité comme par systemd (capacités, système en lecture seule), que le banc n'a pas. --rompre : rompt l'appairage à la fin. Dure deux minutes, dont une à attendre qu'un nœud arrêté soit réputé absent."""
import json, re, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

GW, BO = sys.argv[1:3]
BENCH, ROOT = Path(__file__).with_name("bench.sh"), Path(__file__).resolve().parents[2]
UNIT = "spambuntu-boxes-agent"
MOT = "mot de passe de Marie"
done = []


def sh(bench, script, stdin="", check=True):
    r = subprocess.run([str(BENCH), "exec", bench, "sh", "-c", script], input=stdin, capture_output=True, text=True)
    if check and r.returncode:
        sys.exit(f"ÉCHEC : {script[:200]}\n{r.stdout[-1500:]}{r.stderr[-1500:]}")
    return r.stdout.strip()


def py(bench, code):
    return sh(bench, "python3 -", code)


def console(program, verb, payload):
    return json.loads(sh(GW, f"runuser -u spambuntu -- sudo -n /usr/local/sbin/{program} {verb}", json.dumps(payload), check=False))


def order(command, args=None, **over):
    start = time.time()
    answer = console("spambuntu-nodes", "order", {"id": IDENT, "command": command, "args": args or {}, "ticket": TICKET, "ip": "203.0.113.5", **over})
    answer["seconds"] = round(time.time() - start, 1)
    return answer


def ok(what, condition, detail=""):
    print(("ok     " if condition else "ÉCHEC  ") + what + (f" : {detail}" if detail or not condition else ""), flush=True)
    done.append(bool(condition))


def reach(port):
    return py(GW, f"import socket; s = socket.socket(); s.settimeout(3); print(s.connect_ex(('10.77.0.2', {port})))") == "0"


def login(user, password):
    return py(GW, f"""import imaplib, ssl
c = ssl._create_unverified_context()
try:
    print(imaplib.IMAP4_SSL('10.77.0.2', 993, ssl_context=c, timeout=15).login({user!r}, {password!r})[0])
except imaplib.IMAP4.error:
    print('refusé')""")


def get(path, method="GET", headers=None):
    return json.loads(py(GW, f"""import http.client, json, ssl
c = http.client.HTTPSConnection('10.77.0.2', 443, context=ssl._create_unverified_context(), timeout=15)
c.request({method!r}, {path!r}, headers={headers or {}!r})
r = c.getresponse()
print(json.dumps([r.status, r.getheader('Content-Type'), r.getheader('Set-Cookie'), r.read(3000).decode('utf-8', 'replace')]))"""))


def accounts():
    return [a["address"] for a in json.loads(sh(BO, "spambuntu-boxes show"))["accounts"]]


TICKET = console("spambuntu-accounts", "login", {"user": "admin", "password": "banc-essai-2026", "ip": "127.0.0.1"})["ticket"]
(node,) = console("spambuntu-nodes", "list", {})["nodes"]
IDENT = node["id"]
sh(BO, f"systemctl start {UNIT}")
HASH = py(BO, f"import sys; sys.path.insert(0, '/opt/spambuntu/current/boxes'); import spambuntu_boxes as b; print(b.hash_password({MOT!r}))")
marie = {"address": "marie@boites.test", "name": "Marie", "quota_mb": 300, "enabled": True, "password_hash": HASH}

# --- lecture, et fermeture de la console locale par le premier ordre
r = order("console", {"open": True})
ok("console locale ouverte par la passerelle", r["ok"] and reach(8443), r)
r = order("console", {"open": False})
ok("console locale fermée ; SSH, webmail et IMAP restent ouverts", r["ok"] and not reach(8443) and reach(443) and reach(993), r)
ok("toujours joignable depuis le nœud lui-même", "200" in sh(BO, "curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/healthz"))
r = order("view")
ok("view", r["ok"] and r["data"]["config"]["hostname"] == "mail.boites.test" and r["data"]["console"] == "closed" and "ARGON" not in json.dumps(r), f"{r['seconds']} s")
ok("tous les services du nœud actifs", {s["state"] for s in r["data"]["services"]} == {"active"}, r["data"]["services"])

# --- un compte créé depuis la passerelle se connecte
if "marie@boites.test" in accounts():
    order("edit", {"name": "account.delete", "args": {"address": "marie@boites.test"}})
ok("mauvais compte refusé avant la création", login("marie@boites.test", MOT) == "refusé")
spy = subprocess.Popen([str(BENCH), "exec", GW, "sh", "-c", f"while ! cp /run/spambuntu-nodes/{IDENT}.json /tmp/ordre.json 2>/dev/null; do :; done"])
r = order("edit", {"name": "account.add", "args": marie})
spy.wait(20)
ok("compte créé", r["ok"] and "marie@boites.test" in [a["address"] for a in r["data"]["config"]["accounts"]], f"{r['seconds']} s")
ok("connexion IMAP avec ce compte, dès la réponse", login("marie@boites.test", MOT) == "OK")
journal = sh(GW, "cat /var/lib/spambuntu/audit/*.jsonl") + sh(BO, "cat /var/lib/spambuntu/audit/*.jsonl")
ok("journaux des deux côtés, sans empreinte", '"node.order"' in journal and '"link.order"' in journal and "ARGON" not in journal)
left = sh(GW, "ls /run/spambuntu-nodes; ls /var/lib/spambuntu/nodes | grep result; grep -rl ARGON2ID /var/lib/spambuntu/nodes /run/spambuntu-nodes; true")
ok("ni ordre ni réponse ne reste sur la passerelle", left == "", left)

# --- le service exposé garde l'ordre et le rejoue, seul ou modifié
r = order("edit", {"name": "account.delete", "args": {"address": "marie@boites.test"}})
ok("compte supprimé", r["ok"] and login("marie@boites.test", MOT) == "refusé")
mark = sh(BO, f"wc -c < /var/log/bench/{UNIT}.service.log")
sh(GW, f"cp /tmp/ordre.json /run/spambuntu-nodes/{IDENT}.json; chgrp spambuntu-nodes /run/spambuntu-nodes/{IDENT}.json; chmod 640 /run/spambuntu-nodes/{IDENT}.json; sleep 4; rm -f /run/spambuntu-nodes/{IDENT}.json")
said = sh(BO, f"tail -c +{int(mark) + 1} /var/log/bench/{UNIT}.service.log")
ok("ordre rejoué refusé, le compte ne revient pas", "déjà été reçu" in said and "marie@boites.test" not in accounts(), said[:200])
sh(GW, "sed -i 's/marie@/intrus@/' /tmp/ordre.json; rm -f /var/lib/spambuntu/nodes/result-*; "
       f"cp /tmp/ordre.json /run/spambuntu-nodes/{IDENT}.json; chgrp spambuntu-nodes /run/spambuntu-nodes/{IDENT}.json; chmod 640 /run/spambuntu-nodes/{IDENT}.json; sleep 4; rm -f /run/spambuntu-nodes/{IDENT}.json")
said = sh(BO, f"tail -c +{int(mark) + 1} /var/log/bench/{UNIT}.service.log")
ok("ordre modifié refusé", "pas signé" in said and "intrus@boites.test" not in accounts())
sh(GW, "rm -f /var/lib/spambuntu/nodes/result-*")               # réponses à ces deux faux ordres, que personne n'attendait
ok("le compte du service ne peut pas déposer un ordre", "Permission denied" in sh(GW, "runuser -u spambuntu-nodes -- sh -c 'echo x > /run/spambuntu-nodes/x.json' 2>&1; true"))
r = order("view", ticket=TICKET[:-1] + ("0" if TICKET[-1] != "0" else "1"))
ok("console sans ticket valable : rien ne part", not r["ok"] and r["reason"] == "refused", r.get("error"))

# --- profil de téléphone par le port 443, console fermée
r = order("mobile", {"address": "jean@boites.test"})
status, kind, cookie, body = get(r["data"]["path"])
ok("profil de téléphone par le port 443, console fermée", status == 200 and kind == "application/x-apple-aspen-config" and not cookie and "jean@boites.test" in body and not reach(8443), (status, kind))
ok("le jeton n'est pas dans le journal de nginx", r["data"]["path"] not in sh(BO, "cat /var/log/nginx/access.log"))
others = [get(p)[0] for p in ("/comptes", "/login", "/mobile/", r["data"]["path"] + "/../../comptes", "/healthz")]
ok("aucune autre adresse de la console sur 443", others == [404] * 5, others)
ok("jeton faux : 403 ; autre méthode que GET : 403", get(r["data"]["path"][:-3] + "AAA")[0] == 403 and get(r["data"]["path"], "POST")[0] == 403)

# --- deux administrateurs en même temps
with ThreadPoolExecutor() as pool:
    both = list(pool.map(lambda a: order("edit", {"name": "alias.add", "args": {"address": a, "targets": ["jean@boites.test"]}}), ("un@boites.test", "deux@boites.test")))
names = {a["address"] for a in json.loads(sh(BO, "spambuntu-boxes show"))["aliases"]}
ok("deux ordres en même temps : aucun n'efface l'autre", all(r["ok"] for r in both) and names >= {"un@boites.test", "deux@boites.test"}, [r["seconds"] for r in both])
for a in ("un@boites.test", "deux@boites.test"):
    order("edit", {"name": "alias.delete", "args": {"address": a}})

# --- application refusée : rien ne change ; puis tout remarche
before = sh(BO, "cat /etc/spambuntu/boxes.json /etc/dovecot/spambuntu/users /etc/postfix/spambuntu/vmailbox | sha256sum")
sh(BO, "systemctl stop postgresql")
r = order("edit", {"name": "account.add", "args": marie})
ok("base du webmail arrêtée : modification refusée et défaite", not r["ok"] and sh(BO, "cat /etc/spambuntu/boxes.json /etc/dovecot/spambuntu/users /etc/postfix/spambuntu/vmailbox | sha256sum") == before, r.get("error"))
sh(BO, "systemctl start postgresql")
r = order("edit", {"name": "account.add", "args": marie})
ok("base relancée : la même modification passe", r["ok"] and login("marie@boites.test", MOT) == "OK", r.get("error", ""))
r = order("edit", {"name": "settings", "args": {"gateway": "10.6.6.6"}})
ok("la passerelle du nœud ne se change pas à distance", not r["ok"] and r["reason"] == "refused", r.get("error"))

if "--durci" in sys.argv:
    # Le systemctl du banc lance les unités lui-même : hors du vrai systemd, il hériterait des limites. Un relais le remplace.
    unit = (ROOT / f"appliance/systemd/{UNIT}.service").read_text(encoding="utf-8")
    caps = ",".join("+" + c[4:].lower() for c in re.search(r"^CapabilityBoundingSet=(.*)$", unit, re.M).group(1).split())
    writable = [p for line in re.findall(r"^ReadWritePaths=(.*)$", unit, re.M) for p in line.split()]
    sh(BO, "cat > /tmp/relais.py", """import json, os, socketserver, subprocess, sys
class H(socketserver.StreamRequestHandler):
    def handle(self):
        r = subprocess.run(['/usr/bin/systemctl', *json.loads(self.rfile.readline())], capture_output=True, text=True)
        self.wfile.write(json.dumps([r.returncode, r.stdout, r.stderr]).encode())
socketserver.ThreadingUnixStreamServer('/run/relais.sock', H).serve_forever()""")
    sh(BO, "cat > /tmp/systemctl; chmod 755 /tmp/systemctl", """#!/usr/bin/python3
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.connect('/run/relais.sock'); s.sendall(json.dumps(sys.argv[1:]).encode() + b'\\n')
code, out, err = json.loads(b''.join(iter(lambda: s.recv(65536), b'')))
sys.stdout.write(out); sys.stderr.write(err); sys.exit(code)""")
    mounts = "; ".join(f"[ ! -e {p.lstrip('-')} ] || mount --bind {p.lstrip('-')} {p.lstrip('-')}" for p in writable)
    sh(BO, "cat > /tmp/durci.sh", f"""set -e
mount --make-rprivate /; {mounts}; mount --bind /tmp/systemctl /usr/bin/systemctl
mount -o remount,ro,bind /; mount -t tmpfs tmpfs /tmp
exec setpriv --no-new-privs --bounding-set=-all,{caps} --inh-caps=-all python3 -I /opt/spambuntu/current/boxes/spambuntu_boxes_orders.py""")
    sh(BO, f"systemctl stop {UNIT}; rm -f /run/relais.sock; setsid python3 /tmp/relais.py > /tmp/relais.log 2>&1 < /dev/null & sleep 1; setsid unshare -m sh /tmp/durci.sh > /tmp/durci.log 2>&1 < /dev/null & sleep 2")
    status = sh(BO, "p=$(pgrep -f '^python3 -I .*boxes_orders'); grep -E 'CapBnd|NoNewPrivs' /proc/$p/status | tr -s '\\t\\n' '  '; nsenter -t $p -m -r -w touch /usr/essai 2>&1; true")
    ok("agent limité comme par systemd", "NoNewPrivs: 1" in status and "Read-only" in status, status)
    r = order("edit", {"name": "account.update", "args": {"address": "marie@boites.test", "quota_mb": 301}})
    ok("modification appliquée malgré les limites", r["ok"], r.get("error", ""))
    ok("console, profil et état aussi", order("console", {"open": True})["ok"] and reach(8443) and order("console", {"open": False})["ok"] and not reach(8443)
       and order("mobile", {"address": "jean@boites.test"})["ok"] and order("view")["ok"] and order("update", {"now": False, "follow": False})["ok"])
    print("       journal de l'agent :", sh(BO, "grep -v '^ordre' /tmp/durci.log; true") or "rien d'anormal")
    sh(BO, f"pkill -f '^python3 -I .*boxes_orders'; pkill -f '^python3 /tmp/relais'; sleep 1; systemctl start {UNIT}")

# --- nœud arrêté, puis relancé
sh(BO, f"systemctl stop {UNIT}")
time.sleep(61)
r = order("view")
ok("nœud arrêté : dit tout de suite", not r["ok"] and r["reason"] == "offline" and r["seconds"] < 3, (r.get("error"), r["seconds"]))
sh(BO, f"systemctl start {UNIT}; sleep 1")
r = order("view")
ok("nœud relancé : il répond de nouveau", r["ok"], f"{r['seconds']} s")

# --- secours, puis rupture par la passerelle : la console locale rouvre d'elle-même
sh(BO, "spambuntu-boxes-link console open")
ok("secours en ligne de commande : console rouverte", reach(8443))
order("console", {"open": False})
if "--rompre" in sys.argv:
    console("spambuntu-nodes", "revoke", {"id": IDENT, "actor": "admin", "ip": ""})
    time.sleep(29)                                              # le temps que finisse l'attente en cours
    ok("appairage rompu par la passerelle : console rouverte, plus aucun ordre possible", reach(8443) and order("view")["reason"] == "refused")
print(f"{done.count(True)} réussis, {done.count(False)} en échec")
sys.exit(0 if all(done) else 1)
