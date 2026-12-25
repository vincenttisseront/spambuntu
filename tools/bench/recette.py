#!/usr/bin/env python3
"""Recette de bout en bout, à lancer DANS un banc : envoie un corpus et compare le sort réel de chaque message au sort attendu.

  tools/bench/bench.sh exec NOM python3 /bench/recette.py [--only MOT]

Sorts : livré, marqué, quarantaine, rejeté, différé. Échantillons inoffensifs, fabriqués ici."""
import argparse, base64, email.message, email.utils, glob, io, json, os, re, smtplib, subprocess, sys, time, zipfile

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
EXT, OTHER, NOPOLICY, INSIDE = "203.0.113.10", "198.51.100.20", "192.0.2.30", "10.20.0.1"
COUNT = [0]


def msg(subject, sender="Alice Martin <alice@expediteur.test>", to="marie@exemple.fr", text="Bonjour Marie,\nvoici le compte rendu de la réunion de mardi.\nBonne journée,\nAlice\n", html=None, files=(), headers=None):
    m = email.message.EmailMessage()
    COUNT[0] += 1
    m["From"], m["To"], m["Subject"] = sender, to, subject
    m["Date"], m["Message-ID"] = email.utils.formatdate(localtime=True), f"<recette-{COUNT[0]}-{int(time.time())}@expediteur.test>"
    for k, v in (headers or {}).items():
        m[k] = v
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    for name, data, (main, sub) in files:
        m.add_attachment(data, maintype=main, subtype=sub, filename=name)
    return m


def zipped(members, comment=b""):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in members.items():
            z.writestr(name, data)
        z.comment = comment
    return buf.getvalue()


BIN = ("application", "octet-stream")
CASES = [
    # nom, message, ip, expéditeur d'enveloppe, sorts acceptés
    ("message sain", lambda: msg("Compte rendu"), EXT, "alice@expediteur.test", {"livré"}),
    ("message sain avec PDF", lambda: msg("Facture 2026-118", files=[("facture.pdf", b"%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n", ("application", "pdf"))]), EXT, "alice@expediteur.test", {"livré"}),
    ("SPF et DMARC en échec, p=reject", lambda: msg("Relance"), OTHER, "alice@expediteur.test", {"rejeté"}),
    ("DMARC en échec, p=quarantine", lambda: msg("Relance", "Bob <bob@souple.test>"), NOPOLICY, "bob@souple.test", {"livré", "marqué", "quarantaine"}),
    ("domaine sans politique", lambda: msg("Question", "Carl <carl@sanspolitique.test>"), NOPOLICY, "carl@sanspolitique.test", {"livré"}),
    ("virus de test en pièce jointe", lambda: msg("Document", files=[("test.com", EICAR, BIN)]), EXT, "alice@expediteur.test", {"quarantaine", "rejeté"}),
    ("virus de test dans une archive", lambda: msg("Archive", files=[("doc.zip", zipped({"a/b/test.txt": EICAR}), ("application", "zip"))]), EXT, "alice@expediteur.test", {"quarantaine", "rejeté"}),
    ("exécutable renommé en PDF", lambda: msg("Votre facture", files=[("facture.pdf", b"MZ" + b"\0" * 58 + b"\x40\0\0\0PE\0\0" + b"\0" * 400, ("application", "pdf"))]), EXT, "alice@expediteur.test", {"quarantaine", "rejeté"}),
    ("double extension dans une archive", lambda: msg("Scan", files=[("scan.zip", zipped({"scan.pdf.js": b"var s=new ActiveXObject('WScript.Shell');s.Run('cmd.exe /c echo');"}), ("application", "zip"))]), EXT, "alice@expediteur.test", {"quarantaine", "rejeté"}),
    ("destinataire inconnu", lambda: msg("Test", to="inconnu@exemple.fr"), EXT, "alice@expediteur.test", {"rejeté"}),
    ("relais interdit", lambda: msg("Test", to="victime@ailleurs.test"), EXT, "alice@expediteur.test", {"rejeté"}),
]


def deliver(m, ip, sender):
    try:
        with smtplib.SMTP("127.0.0.1", 25, local_hostname={EXT: "mail.expediteur.test", OTHER: "mail.souple.test", NOPOLICY: "mail.sanspolitique.test"}.get(ip, "interne.exemple.fr"), timeout=120, source_address=(ip, 0)) as s:
            s.ehlo()
            for code, text in (s.mail(sender), s.rcpt(email.utils.parseaddr(m["To"])[1]), s.data(m.as_bytes(policy=m.policy.clone(linesep="\r\n")))):
                if code >= 400:
                    return ("différé" if code < 500 else "rejeté"), text.decode(errors="replace")
        return "accepté", re.search(r"queued as (\w+)", text.decode()).group(1)
    except smtplib.SMTPException as exc:
        text = str(exc)
        return ("différé" if re.search(r"\(4\d\d", text) else "rejeté"), text


def fate(m, qid):
    for _ in range(80):
        for path in glob.glob("/bench/inbox/*.eml"):
            head = open(path, "rb").read(200000)
            if m["Message-ID"].encode() in head:
                return ("marqué" if re.search(rb"^X-Spam: Yes", head, re.M) else "livré"), path
        out = subprocess.run(["postqueue", "-j"], capture_output=True, text=True).stdout
        for line in out.splitlines():
            d = json.loads(line)
            if d["queue_id"] == qid and d["queue_name"] == "hold":
                return "quarantaine", qid
        time.sleep(0.25)
    return "perdu", qid


def rule_of(place, text):
    raw = open(text, "rb").read() if place in ("livré", "marqué") else subprocess.run(["postcat", "-qh", text], capture_output=True).stdout
    found = re.search(rb"^X-Spambuntu-Rule: (\S+)", raw, re.M)
    return found.group(1).decode() if found else "-"


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--only", default=""); args = ap.parse_args()
    bad = 0
    for name, build, ip, sender, expected in CASES:
        if args.only not in name:
            continue
        m, start = build(), time.time()
        result, detail = deliver(m, ip, sender)
        rule = ""
        if result == "accepté":
            result, detail = fate(m, detail)
            if result != "perdu":
                rule = rule_of(result, detail)
        ok = result in expected
        bad += not ok
        print(f"{'OK    ' if ok else 'ÉCHEC '} {name:42} {result:12} {rule:28} {time.time() - start:5.1f} s" + ("" if ok else f"   attendu : {', '.join(sorted(expected))} ({str(detail)[:120]})"))
    print(f"\n{'Tout est conforme' if not bad else str(bad) + ' écart(s)'}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
