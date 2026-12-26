#!/usr/bin/env python3
"""Archivage du courrier de bout en bout, à lancer DANS un banc : bench.sh exec NOM python3 /bench/archive.py

Tout passe par la vraie console (HTTPS, sudo, programmes root), Postfix et Rspamd. La minuterie ne tourne pas dans un banc : « tick » est lancé à la main."""
import glob, json, os, re, signal, subprocess, sys, time, zipfile

from recette import EXT, EICAR, BIN, deliver, msg
from scenario_admin import RESULTS, admin, check, make, run

SEGMENTS = "/var/lib/spambuntu/archive/segments"
LOG = "/var/log/rspamd/rspamd.log"


def tick():
    return run("spambuntu-archive tick")


def status():
    return json.loads(run("spambuntu-archive status").stdout)


def send(subject, **kw):
    started = time.time()
    try:
        answer = deliver(msg(subject, **kw), EXT, "alice@expediteur.test")
    except OSError as exc:
        answer = ("perdu", repr(exc))
    return answer, time.time() - started


def marks():
    time.sleep(1.5)
    return re.findall(r"SPAMBUNTU_ARCHIVE\(0\.00\)\{([^};]*)", open(LOG, encoding="utf-8", errors="replace").read())


def pid():
    return int(run("pgrep -u spambuntu-archive -f spambuntu_archived.py").stdout.split()[0])


def wait_service():
    for _ in range(40):
        if run("curl -s -m 1 http://127.0.0.1:11347/ping").stdout:
            return
        time.sleep(.25)


b = admin()
settings = {"enabled": "on", "inbound": "on", "outbound": "on", "quarantined": "on", "days": "30", "max_gb": "0", "min_free_gb": "1"}
code = b.post("/archivage", page="/archivage", **settings)[0]
check("activation refusée tant que l'organisation n'a pas confirmé", code == 422, code)
code = b.post("/archivage", page="/archivage", acknowledged="on", **settings)[0]
for _ in range(60):
    time.sleep(.5)
    if os.path.exists("/etc/rspamd/local.d/spambuntu-archive.json") and "en cours d'application" not in b.get("/archivage")[1]:
        break
check("activation par la console", code == 302 and os.path.exists("/etc/rspamd/local.d/spambuntu-archive.json"), code)
os.utime("/etc/rspamd/local.d/spambuntu-archive.json", (time.time() - 300,) * 2)          # délai de grâce de 60 s : sans attendre
time.sleep(4)
tick()                                                          # curseur posé à la fin du journal

print("   ", send("Compte rendu archivé"))
print("   ", send("Virus", files=[("test.com", EICAR, BIN)]))
send("Gros message", files=[("gros.bin", os.urandom(9_000_000), ("application", "pdf"))])
found = marks()
check("trois messages acceptés, trois copies", found == ["ok"] * 3, found)
blobs = glob.glob(SEGMENTS + "/*/d/*/*.bin")
check("fichiers chiffrés, au compte de l'archive", len(blobs) == 3 and all(b"Subject" not in open(x, "rb").read(400) and os.stat(x).st_mode & 0o77 == 0 for x in blobs), blobs)
check("la console et Rspamd ne lisent pas l'archive", all(run(["runuser", "-u", u, "--", "ls", SEGMENTS]).returncode for u in ("spambuntu", "_rspamd", "spambuntu-portal")))
check("le service ne lit pas la clé privée", run("runuser -u spambuntu-archive -- cat /etc/spambuntu-archive/keys/*.pem").returncode != 0)

service = pid()
os.kill(service, signal.SIGKILL)
stopped = [send("Service arrêté")]
run("systemctl restart spambuntu-archive.service")               # le systemctl d'un banc ne relance pas seul
wait_service()
os.kill(pid(), signal.SIGSTOP)                                  # service muet : le pire cas pour la durée
stopped += [send("Service muet 1"), send("Service muet 2"), send("Service muet 3")]
os.kill(pid(), signal.SIGCONT)
print("    durées avec un service arrêté puis muet :", [round(d, 1) for _, d in stopped], [a for a, _ in stopped])
check("aucun message refusé ni différé, attente bornée", all(a[0] == "accepté" for a, _ in stopped) and stopped[1][1] < 14 and stopped[-1][1] < 6, stopped)
print("    marques :", marks())
tick()
s = status()
check("les trous sont dits, avec leur cause", s["gaps_day"] >= 3 and s["problems"] and s["problems"][0]["key"] == "gap", s)
run("spambuntu-health collect")
check("l'alerte est levée", "sans copie" in run("spambuntu-alerts state").stdout or "sans copie" in run("spambuntu-health status").stdout, run("spambuntu-alerts state").stdout[:300])

lea = make(b, "lea", "archivist")
check("l'administrateur n'a pas la lecture d'office", b.get("/archive")[0] == 403)
check("l'archiviste n'a que l'archive", lea.get("/archive")[0] == 200 and lea.get("/quarantaine")[0] == 403)
code, text, _ = lea.post("/archive", page="/archive", address="exemple.fr", reason="")
check("pas de recherche sans motif", code == 422, code)
code, text, _ = lea.post("/archive", page="/archive", address="marie@exemple.fr", reason="demande de la direction")
check("recherche", code == 200 and "Compte rendu archivé" in text and "Sans copie" in text, (code, re.findall(r'role="alert"[^>]*>([^<]+)', text)))
refs = re.findall(r'name="ref" value="([^"]+)" form=', text)
code, text, _ = lea.post("/archive/message", page="/archive", ref=refs[-1], reason="demande de la direction")
check("lecture d'un message", code == 200 and "compte rendu de la réunion" in text and "Conforme à la chaîne" in text, (code, text[-300:]))
code, _, headers = lea.post("/archive/export", page="/archive", all="on", address="marie@exemple.fr", reason="réquisition 12")
code, data, _ = lea.request(headers.get("Location", "/"), raw=True)
open("/tmp/export.zip", "wb").write(data)
run("rm -rf /tmp/export; mkdir /tmp/export")
zipfile.ZipFile("/tmp/export.zip").extractall("/tmp/export")
r = run("python3 -I /tmp/export/verifier.py")
check("export vérifiable sans l'appliance", r.returncode == 0 and "0 erreur" in r.stdout, r.stdout + r.stderr)
print("   ", r.stdout.strip().replace("\n", "\n    "))
b2 = admin()
text = b2.get("/audit?type=archive")[1]
check("consultations au journal d'audit, avec leur motif", all(x in text for x in ("Archive : recherche", "Archive : message lu", "Archive : export", "demande de la direction")), text[-500:])

code = lea.post("/archive/gels", page="/archive/gels", name="Litige 1", address="marie@exemple.fr", reason="procédure en cours")[0]
check("gel ouvert", code == 302 and status()["holds"] == 1, code)
r = run("spambuntu-archive verify --full")
check("chaîne intacte, contenu relu", json.loads(r.stdout)["ok"], r.stdout)
victim = sorted(blobs)[0]
data = bytearray(open(victim, "rb").read()); data[50] ^= 1
open(victim, "wb").write(data)
check("un fichier modifié est découvert", not json.loads(run("spambuntu-archive verify --full").stdout)["ok"])
data[50] ^= 1; open(victim, "wb").write(data)
conf = "/etc/spambuntu-archive/archive.json"
raw = json.load(open(conf)); raw["min_free_gb"] = 9000; json.dump(raw, open(conf, "w"))
time.sleep(32)                                                  # fin de la pause ouverte par le service muet
answer, spent = send("Archive pleine")
check("archive pleine : message livré, trou inscrit", "plus de place" in marks()[-1] and spent < 6, (answer, spent))
print(f"{sum(RESULTS)}/{len(RESULTS)}")
sys.exit(0 if all(RESULTS) else 1)
