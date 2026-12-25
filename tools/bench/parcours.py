#!/usr/bin/env python3
"""Parcours complets, à lancer DANS un banc : ce qu'un utilisateur et un administrateur vivent, d'un bout à l'autre.

  tools/bench/bench.sh exec NOM python3 /bench/parcours.py

1. Un spam est retenu, le destinataire reçoit son résumé, suit le lien, confirme, et le message lui est livré.
2. Le lien ne sert qu'une fois, et ne vaut que pour ce destinataire.
3. Un message frauduleux (dirigeant usurpé) n'est jamais libérable depuis le résumé."""
import email, email.policy, email.utils, glob, html, http.cookiejar, json, re, smtplib, ssl, subprocess, sys, time, urllib.error, urllib.parse, urllib.request
from pathlib import Path

PORTAL = "https://passerelle.exemple.test:8445"
FAILS = []
BEFORE = set(glob.glob("/bench/inbox/*.eml"))        # messages d'un passage précédent : ignorés


def check(name, ok, detail=""):
    print(("OK    " if ok else "ÉCHEC ") + name + (f"   {detail}" if detail and not ok else ""))
    if not ok:
        FAILS.append(name)


def section(name, **values):
    """Applique des réglages comme le fait la console : lecture, fusion, validation, application."""
    path = Path(f"/etc/spambuntu/conf.d/{name}.json")
    cfg = json.loads(subprocess.run(["spambuntu-config", "show", name], capture_output=True, text=True, check=True).stdout)

    def merge(a, b):
        for k, v in b.items():
            a[k] = merge(a[k], v) if isinstance(v, dict) and isinstance(a.get(k), dict) else v
        return a
    path.write_text(json.dumps(merge(cfg, values)))
    subprocess.run(["chown", "root:spambuntu", str(path)], check=True)
    r = subprocess.run(["spambuntu-config", "apply"], capture_output=True, text=True)
    if r.returncode:
        sys.exit(f"{name} : {r.stderr or r.stdout}")


def send(subject, body, sender="Alice Martin <alice@expediteur.test>", to="marie@exemple.fr"):
    msg = email.message.EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = sender, to, subject
    msg["Date"], msg["Message-ID"] = email.utils.formatdate(), email.utils.make_msgid(domain="expediteur.test")
    msg.set_content(body)
    for attempt in range(60):                        # 451 pendant que Rspamd relit ses réglages : un vrai expéditeur réessaie aussi
        try:
            with smtplib.SMTP("127.0.0.1", 25, local_hostname="mx.expediteur.test", source_address=("203.0.113.10", 0), timeout=150) as s:
                return s.sendmail(email.utils.parseaddr(sender)[1], [to], msg.as_bytes())
        except smtplib.SMTPResponseException as exc:
            if exc.smtp_code // 100 != 4 or attempt == 59:
                raise
            time.sleep(10)


def inbox():
    return {f: email.message_from_bytes(Path(f).read_bytes(), policy=email.policy.default) for f in glob.glob("/bench/inbox/*.eml") if f not in BEFORE}


def wait(test, seconds=90):
    end = time.time() + seconds
    while time.time() < end:
        for path, msg in sorted(inbox().items(), reverse=True):
            if test(msg):
                return msg
        time.sleep(.5)
    return None


class Browser:
    def __init__(self):
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE       # certificat auto-signé du banc
        self.open_ = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx),
                                                 urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def get(self, url, data=None):
        req = urllib.request.Request(url, data=urllib.parse.urlencode(data).encode() if data is not None else None)
        try:
            with self.open_.open(req, timeout=30) as r:
                return r.status, r.read().decode("utf-8", "replace"), r.url
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode("utf-8", "replace"), url

    def submit(self, page, url, **more):
        form = re.search(r"<form[^>]*method=\"post\"[^>]*>.*?</form>", page, re.S | re.I)
        if not form:
            return 0, "", url
        action = re.search(r'action="([^"]*)"', form.group(0))
        fields = {}
        for tag in re.findall(r"<(?:input|button)[^>]*>", form.group(0)):
            name, value = re.search(r'name="([^"]*)"', tag), re.search(r'value="([^"]*)"', tag)
            if name:
                fields.setdefault(html.unescape(name.group(1)), html.unescape(value.group(1)) if value else "")
        return self.get(urllib.parse.urljoin(url, html.unescape(action.group(1))) if action and action.group(1) else url, {**fields, **more})


def links(msg):
    part = msg.get_body(preferencelist=("html",))
    return [(re.sub(r"<[^>]+>|\s+", " ", t).strip(), html.unescape(u)) for u, t in
            re.findall(r'<a[^>]*href="([^"]+)"[^>]*>(.*?)</a>', part.get_content(), re.S)] if part else []


def main():
    section("portal", public_url=PORTAL)
    section("digest", enabled=True, when="new", period="all", sender={"address": "quarantaine@exemple.fr"})
    mail = json.loads(Path("/etc/spambuntu/mail.json").read_text())
    mail["vip"] = [{"name": "Jean Dupont", "address": "jean.dupont@exemple.fr"}]
    rules = [r for r in mail.get("rules") or [] if r["id"] != "banc_promo"]
    if not rules:
        sys.path[:0] = ["/opt/spambuntu/current/mail"]
        import spambuntu_rules
        rules = spambuntu_rules.default_rules()
    rules.insert(0, {"id": "banc_promo", "enabled": True, "description": "Promotions", "match": "all", "disposition": "quarantine", "folder": "Spam",
                     "conditions": [{"field": "subject", "op": "contains", "value": "Promotion"}], "user_access": True, "headers": [], "explain": True})
    mail["rules"] = rules
    Path("/etc/spambuntu/mail.json").write_text(json.dumps(mail))
    subprocess.run(["spambuntu-config", "apply"], check=True, capture_output=True)
    time.sleep(2)

    mark = str(int(time.time()))
    send(f"Promotion {mark}", "Offre exceptionnelle, cliquez vite.")
    send(f"Virement {mark}", "Merci de faire un virement ce matin.", sender='"Jean Dupont" <jd@expediteur.test>')
    held = json.loads(subprocess.run(["spambuntu-quarantine", "list"], capture_output=True, text=True).stdout)["messages"]
    by = {m["subject"]: m for m in held}
    check("spam ordinaire retenu", f"Promotion {mark}" in by and by[f"Promotion {mark}"]["class"] == "user", str(by.get(f"Promotion {mark}")))
    check("dirigeant usurpé retenu, réservé à l'administrateur", by.get(f"Virement {mark}", {}).get("class") == "admin")

    subprocess.run(["spambuntu-digest", "run"], check=True, capture_output=True)
    digest = wait(lambda m: "quarantaine@exemple.fr" in str(m["From"]) and any("8445" in u for _, u in links(m)))
    check("résumé reçu par le destinataire", bool(digest))
    if not digest:
        return
    body = digest.get_body(preferencelist=("html",)).get_content()
    check("le spam est annoncé", f"Promotion {mark}" in body)
    check("le message frauduleux n'est pas listé avec une libération", f"Virement {mark}" not in body)
    release = next((u for t, u in links(digest) if re.search(r"lib[ée]rer", t, re.I)), None)
    check("lien de libération présent", bool(release), str([t for t, _ in links(digest)]))
    if not release:
        return
    web = Browser()
    status, page, url = web.get(release)
    check("ouvrir le lien demande une confirmation", status == 200 and "<form" in page and not wait(lambda m: m["Subject"] == f"Promotion {mark}", 2), str(status))
    status, page, url = web.submit(page, url)
    check("confirmation acceptée", status == 200, f"{status} {re.sub('<[^>]+>', ' ', page)[:300]}")
    check("message livré au destinataire", bool(wait(lambda m: str(m["Subject"]).endswith(f"Promotion {mark}") and "quarantaine@" not in str(m["From"]))))
    again, page2, _ = web.get(release)
    if again == 200 and "<form" in page2:
        again, page2, _ = web.submit(page2, release)
    text = re.sub(r"<[^>]+>|\s+", " ", page2)
    check("le même lien ne libère pas deux fois", again != 200 or bool(re.search(r"déjà|n'est plus|expir|utilis", text)), text[:300])
    forged = re.sub(r"[A-Za-z0-9](?=[^A-Za-z0-9]*$)", lambda m: "A" if m.group(0) != "A" else "B", release)
    check("lien modifié refusé", web.get(forged)[0] in (400, 403, 404, 410), str(web.get(forged)[0]))


main()
print("\nTout est conforme" if not FAILS else f"\n{len(FAILS)} écart(s)")
sys.exit(bool(FAILS))
