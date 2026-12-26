#!/usr/bin/python3
"""Assistant DMARC de bout en bout : rapports reçus par SMTP (vrais, faux, piégés), avis, publication dans le DNS simulé, étape suivante.

  tools/bench/bench.sh exec NOM python3 /bench/dmarc.py

Code de sortie : nombre d'échecs."""
import email.message, email.utils, gzip, io, json, os, smtplib, subprocess, sys, time, zipfile

ZONE, DB = "/bench/zone.json", "/var/lib/spambuntu/dmarc/reports.db"
DAY, NOW = 86400, int(time.time())
failed = []


def ok(name, condition, detail=""):
    failed.append(name) if not condition else None
    print(("OK    " if condition else "ÉCHEC ") + name + (f"   [{detail}]" if detail != "" else ""), flush=True)


def run(*args, **kw):
    return subprocess.run(args, capture_output=True, text=True, **kw)


def zone(**records):
    data = json.load(open(ZONE))
    data.update(records)
    json.dump(data, open(ZONE, "w"))


def report(day, policy="none", org="google.com", bad=0):
    begin = (NOW // DAY - day) * DAY
    line = lambda ip, n, result: (f"<record><row><source_ip>{ip}</source_ip><count>{n}</count><policy_evaluated><disposition>none</disposition><dkim>{result}</dkim><spf>{result}</spf></policy_evaluated></row>"      # noqa: E731
                                  f"<identifiers><header_from>exemple.fr</header_from></identifiers><auth_results><spf><domain>exemple.fr</domain><result>{result}</result></spf></auth_results></record>")
    return (f"<?xml version='1.0'?><feedback><report_metadata><org_name>{org}</org_name><email>noreply@{org}</email><report_id>{org}-{policy}-{day}-{NOW}</report_id><date_range><begin>{begin}</begin><end>{begin + DAY - 1}</end></date_range></report_metadata>"
            f"<policy_published><domain>exemple.fr</domain><p>{policy}</p></policy_published>{line('203.0.113.200', 40, 'pass')}{line('198.51.100.77', bad, 'fail') if bad else ''}</feedback>").encode()


def send(payloads, sender="noreply-dmarc-support@google.com", ip="203.0.113.10"):
    with smtplib.SMTP("127.0.0.1", 25, local_hostname="mail.expediteur.test", timeout=120, source_address=(ip, 0)) as s:
        for name, data in payloads:
            m = email.message.EmailMessage()
            m["From"], m["To"], m["Subject"] = sender, "dmarc@exemple.fr", f"Report domain: exemple.fr {name}"
            m["Date"], m["Message-ID"] = email.utils.formatdate(), email.utils.make_msgid(domain="google.com")
            m.set_content("Rapport")
            m.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
            s.sendmail(sender, ["dmarc@exemple.fr"], m.as_bytes())


def ingest(name, data):
    """Message remis directement au programme de réception, sans le filtre des pièces jointes (il retient déjà les bombes)."""
    m = email.message.EmailMessage()
    m["Authentication-Results"], m["From"], m["Subject"] = "passerelle; dmarc=pass", "noreply-dmarc-support@google.com", name
    m.set_content("x")
    m.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return subprocess.run(["spambuntu-dmarc", "ingest"], input=m.as_bytes(), capture_output=True).returncode


def guide():
    out = json.loads(run("spambuntu-dmarc", "guide").stdout)
    return next((d for d in out.get("domains", []) if d["domain"] == "exemple.fr"), out)


def count(expected, seconds=60):
    for _ in range(seconds * 2):
        n = int(run("sqlite3", DB, "SELECT count(*) FROM reports").stdout or 0) if run("which", "sqlite3").returncode == 0 else len(json.loads(run("spambuntu-dmarc", "overview", "--days", "60").stdout).get("reports", []))
        if n >= expected:
            return n
        time.sleep(0.5)
    return n


zone(**{"google.com": {"MX": ["10 mail.expediteur.test."], "TXT": ["v=spf1 ip4:203.0.113.0/24 -all"], "A": ["203.0.113.10"]}, "_dmarc.google.com": {"TXT": ["v=DMARC1; p=reject"]},
        "_dmarc.exemple.fr": {"TXT": ["v=DMARC1; p=none; rua=mailto:dmarc@exemple.fr"]}})
if os.path.exists(DB):
    os.unlink(DB)
cfg = json.loads(run("spambuntu-config", "show", "auth").stdout)
json.dump({**cfg, "report_in": True, "report_address": "dmarc@exemple.fr"}, open("/etc/spambuntu/conf.d/auth.json", "w"))
run("chown", "root:spambuntu", "/etc/spambuntu/conf.d/auth.json")
r = run("spambuntu-config", "apply")
ok("réception des rapports activée", r.returncode == 0, (r.stdout + r.stderr)[-200:] if r.returncode else "")
time.sleep(4)
s = guide()
ok("sans rapport : observer", s.get("stage") == "observe" and not s["next"]["ready"], s.get("error", s.get("stage")))

send([(f"r{d}.xml.gz", gzip.compress(report(d, bad=30 if d < 20 else 0))) for d in range(1, 30)])
n = count(29)
s = guide()
ok("29 rapports reçus par SMTP, expéditeur prouvé", n == 29 and s["days"] == 29, f"{n} rapports, {s['days']} jours, {s['reporters']}")
ok("une source inconnue bloque l'étape", not s["next"]["ready"] and [u["key"] for u in s["unknown"]] == ["198.51.100.0/24"], [c["text"] for c in s["criteria"] if not c["ok"]])

# Entrées piégées
buffer = io.BytesIO()
with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("a.xml", b"<feedback>" + b" " * 60_000_000)
start = time.time()
codes = [ingest("bombe.gz", gzip.compress(b"<feedback>" + b" " * 60_000_000)), ingest("bombe.zip", buffer.getvalue())]
send([("xxe.xml", b'<?xml version="1.0"?><!DOCTYPE f [<!ENTITY x SYSTEM "file:///etc/passwd">]><feedback><report_metadata><org_name>&x;</org_name></report_metadata></feedback>'),
      ("rires.xml", b'<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;">]><feedback>&b;</feedback>')])
send([(f"faux{d}.xml", report(d, org="google.com.pirate", bad=0)) for d in range(1, 30)], "rapports@expediteur.test")        # prouvé, mais inconnu
time.sleep(12)
view = json.loads(run("spambuntu-dmarc", "overview", "--days", "60").stdout)
reasons = [i["reason"] for i in view["ignored"]]
ok("bombes de décompression et entités XML (SMTP) refusées, sans renvoi", sum("trop volumineux" in r for r in reasons) == 2 and sum("DTD ou entités" in r for r in reasons) == 2 and "root:" not in json.dumps(view) and codes == [0, 0], f"{reasons}, {time.time() - start:.0f} s")
s = guide()
ok("rapports d'un expéditeur inconnu : comptés à part, ils ne valident rien", s["others"] == 29 and s["days"] == 29 and not s["next"]["ready"], f"{s['others']} autres, conformité {s['rate']} %")

run("spambuntu-dmarc", "classify", "--source", "198.51.100.0/24", "--as", "spoof")
s = guide()
ok("usurpation déclarée : quarantaine possible", s["next"]["ready"] and s["next"]["value"] == "v=DMARC1; p=quarantine; rua=mailto:dmarc@exemple.fr", s["next"])
zone(**{"_dmarc.exemple.fr": {"TXT": [s["next"]["value"]]}})
s = guide()
ok("publié dans le DNS : étape quarantaine, l'observation repart de zéro", s["stage"] == "quarantine" and s["held"] == 0 and not s["next"]["ready"], f"{s['stage']} {s['held']}")
print(f"\n{len(failed)} échec(s)")
sys.exit(len(failed))
