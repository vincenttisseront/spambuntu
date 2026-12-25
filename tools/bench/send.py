#!/usr/bin/python3
"""Envoie un message à la passerelle du banc depuis une adresse IP choisie. Affiche la réponse SMTP finale en JSON."""
import argparse, json, smtplib, sys

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument("file", nargs="?", help="message .eml (sinon entrée standard)")
ap.add_argument("--ip", default="203.0.113.10", help="IP source : 203.0.113.10, 198.51.100.20, 192.0.2.30 (externes), 10.20.0.1 (interne)")
ap.add_argument("--helo", default="mail.expediteur.test")
ap.add_argument("--from", dest="sender", default="alice@expediteur.test")
ap.add_argument("--to", action="append")
ap.add_argument("--port", type=int, default=25)
a = ap.parse_args()
data = open(a.file, "rb").read() if a.file else sys.stdin.buffer.read()
out = {}
try:
    with smtplib.SMTP("127.0.0.1", a.port, local_hostname=a.helo, timeout=90, source_address=(a.ip, 0)) as s:
        s.ehlo()
        for step, call in (("mail", lambda: s.mail(a.sender)), *((f"rcpt {r}", lambda r=r: s.rcpt(r)) for r in a.to or ["marie@exemple.fr"]), ("data", lambda: s.data(data))):
            code, text = call()
            out[step] = f"{code} {text.decode(errors='replace')}"
            if code >= 400 and step in ("mail", "data"):
                break
except smtplib.SMTPException as exc:
    out["error"] = str(exc)
print(json.dumps(out, ensure_ascii=False))
