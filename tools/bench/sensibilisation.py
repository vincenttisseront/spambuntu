#!/usr/bin/env python3
"""Exercice d'hameçonnage de bout en bout, à lancer DANS un banc : bench.sh exec NOM python3 /bench/sensibilisation.py

Console (HTTPS, sudo), minuterie lancée à la main, Postfix, serveur final, portail. Rien ne sort du banc."""
import email, email.policy, glob, json, os, re, ssl, sys, time, urllib.request

from scenario_admin import RESULTS, admin, check, make, run

CTX = ssl.create_default_context(); CTX.check_hostname = False; CTX.verify_mode = ssl.CERT_NONE
HEADER = "X-Spambuntu-Simulation"


def inbox():
    out = []
    for path in sorted(glob.glob("/bench/inbox/*.eml")):
        m = email.message_from_bytes(open(path, "rb").read(), policy=email.policy.default)
        if m[HEADER]:
            out.append(m)
    return out


b = admin()
b.post("/administrateurs/compte/tom/supprimer", confirm="on")
tom = make(b, "tom", "trainer")
form = {"name": "Banc", "model": "colis", "domain": "exemple.fr", "scope": "list", "spread": "0", "days": "7", "informed": "on"}
people = [f"p{i}-{int(time.time())}@exemple.fr" for i in range(6)]
run(["sh", "-c", "rm -f /etc/spambuntu/conf.d/portal.json; spambuntu-config apply"])
code, text, _ = tom.post("/sensibilisation", page="/sensibilisation", addresses="\n".join(people), **form)
check("refusé sans adresse de portail", code == 422 and "adresse publique" in text, code)
for url, wanted in (("https://pirate.test:8445", 422), ("https://passerelle.exemple.test:8445", 302)):
    json.dump({"public_url": url}, open("/etc/spambuntu/conf.d/portal.json", "w"))
    run(["spambuntu-config", "apply"])
    code, text, _ = tom.post("/sensibilisation", page="/sensibilisation", addresses="\n".join(people), **form)
    check(f"portail à {url}", code == wanted, (code, re.findall(r'role="alert"[^>]*>([^<]+)', text)))
code, text, _ = tom.post("/sensibilisation", page="/sensibilisation", addresses="\n".join([*people, "victime@dehors.test"]), **form)
check("destinataire extérieur refusé", code == 422 and "jamais à l'extérieur" in text, code)
before = len(inbox())
print("   ", run("spambuntu-awareness tick").stdout.strip())
for _ in range(40):
    if len(inbox()) - before >= 6:
        break
    time.sleep(.5)
mails = inbox()[before:]
check("six messages remis au serveur final", len(mails) == 6 and {str(m["To"]) for m in mails} == set(people), len(mails))
m = mails[0]
url = re.search(r"https://\S+", m.get_body(("plain",)).get_content()).group(0)
check("lien vers la passerelle seulement, texte intact", url.startswith("https://passerelle.exemple.test:8445/sensibilisation/") and set(re.findall(r'https?://[^\s"<]+', m.get_body(("html",)).get_content())) == {url}, url)
page = urllib.request.urlopen(urllib.request.Request(url), timeout=20, context=CTX).read().decode()
main = page[page.index("<main"):page.index("</main>")]
check("page de sensibilisation", "Ceci était un exercice" in main and not re.search(r"<(form|input|button|a)\b", main), main[:300])
time.sleep(.5)
text = tom.get("/sensibilisation")[1]
check("un clic compté, sans nom", "1 (17 %)" in text and people[0] not in text, re.findall(r"Lien ouvert</dt><dd>([^<]*)", text))
check("le portail ne peut rien d'autre", run(["runuser", "-u", "spambuntu-portal", "--", "sudo", "-n", "/usr/local/sbin/spambuntu-awareness", "create"]).returncode != 0)
report = email.message.EmailMessage()
report["From"], report["To"], report["Subject"] = people[1], "abus@exemple.fr", "Tr : colis"
report.set_content("Bizarre")
report.add_attachment(mails[1])
done = run([sys.executable, "-c", "import sys; sys.path[:0]=['/opt/spambuntu/current/mail']; import spambuntu_reports as r, spambuntu_message as m; raw=sys.stdin.read().encode();"
            "print(r.awareness.reported(r.attached(m.parse(raw, m.MODERN))[0]))"], input=report.as_string())
check("message signalé reconnu", done.stdout.strip() == "True", done.stdout + done.stderr[-500:])
check("audit", "Exercice d'hameçonnage créé" in b.get("/audit?type=awareness")[1])
code = b.get("/sensibilisation")[0]
sec = make(b, "secu", "security")
check("droit dédié : Sécurité refusé", sec.get("/sensibilisation")[0] == 403 and code == 200)
print(f"{sum(RESULTS)}/{len(RESULTS)}")
sys.exit(0 if all(RESULTS) else 1)
