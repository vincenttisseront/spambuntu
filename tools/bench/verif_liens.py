"""Vérification de bout en bout des liens et des bannières, à lancer dans un banc :  tools/bench/bench.sh exec NOM python3 /bench/verif_liens.py

Installe de faux sites (fakeweb.py), autorise 203.0.113.0/24 au service par une variable d'environnement de l'unité (jamais par
la console), envoie de vrais messages par Postfix et contrôle ce que le serveur final a reçu. Code de sortie : nombre d'échecs."""
import base64, email, email.policy, email.utils, glob, hashlib, html, http.client, json, os, re, shutil, smtplib, socket, ssl, subprocess, sys, time

INBOX, PORTAL = "/bench/inbox", "https://passerelle.exemple.test:8445"
QR = base64.b64decode("""iVBORw0KGgoAAAANSUhEUgAAAJQAAACUAQAAAABdRz15AAABFUlEQVR42u2WsW3FQAxDn4L01AbefyxvQE3AFP5JkSBFoCtzxVlQQTxI4skVvp954+f5z/2aq6qu7uYJ13pKyG0zKDnAXM1Q1BPu9N6f
TysV+lxNp6j2Gb0YbHE/4UqvQoE+KUHe+iOJuZl5hSs+EkUghIEo3tZviMjNFSjWfEZyjJXoAN9lTLVxj2fPJ6xgYyfOjo9EIQSs5/LSb4NLrVvwWG7JF8Uhepqz78cw3SocGA7MM3IUS0IH+GyuYRrIfR2oXxzJQWTNRwIokCP+fYcADUXLzf69L9CEgavnwPwpkSWBcsIflOiUcBfb+XvlAjeXY/WRfTlKpUBzaL8VmnQP
+37wud9E2L5/r/n7Uv//T/xb7gPHzb/FSpleeQAAAABJRU5ErkJggg==""")
results = []


def ok(name, condition, detail=""):
    results.append(bool(condition))
    print(("OK    " if condition else "ÉCHEC ") + name + (f"   [{detail}]" if detail != "" else ""), flush=True)


def run(*args, **kw):
    return subprocess.run(args, capture_output=True, text=True, **kw)


def apply(section, **raw):
    path = f"/var/lib/spambuntu/conf/user/{section}-request.json"
    json.dump(raw, open(path, "w"))
    r = run("spambuntu-config", "apply", "--from-request")
    if r.returncode:
        print(r.stdout, r.stderr)
    return r.returncode == 0


def prepare():
    zone = json.load(open("/bench/zone.json"))
    for host, address in {"site-sain.test": "203.0.113.80", "hameconnage.test": "203.0.113.80", "redir.test": "203.0.113.80", "evolue.test": "203.0.113.80", "fichier.test": "203.0.113.80",
                          "lent.test": "203.0.113.80", "listes.test": "203.0.113.80", "interne.test": "10.20.0.1", "boucle.test": "127.0.0.1", "connu.test": "203.0.113.80"}.items():
        zone[host] = {"A": [address]}
    zone["mixte.test"] = {"A": ["203.0.113.80", "127.0.0.1"]}
    json.dump(zone, open("/bench/zone.json", "w"))
    open("/bench/menaces.txt", "w").write("# liste\nhttp://liste-noire.test/kit/index.php\ndomaine-liste.test\n0.0.0.0 hosts-liste.test\n")
    os.makedirs("/etc/systemd/system/spambuntu-linkd.service.d", exist_ok=True)
    open("/etc/systemd/system/spambuntu-linkd.service.d/banc.conf", "w").write("[Service]\nEnvironment=SPAMBUNTU_LINKD_TEST_NETS=203.0.113.0/24\n")
    if run("pgrep", "-f", "fakeweb.py").returncode:
        subprocess.Popen(["python3", "/bench/fakeweb.py"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    run("systemctl", "stop", "spambuntu-linkd")
    for path in [*glob.glob("/var/lib/spambuntu/links/*"), "/var/log/spambuntu/links/events.jsonl", "/bench/web-bascule"]:           # mémoire vierge
        if os.path.exists(path):
            os.unlink(path)
    run("systemctl", "start", "spambuntu-linkd")
    time.sleep(0.5)


def send(message, sender="alice@expediteur.test", ip="203.0.113.10", rcpts=("marie@exemple.fr",)):
    """Envoie un message brut ; renvoie (octets reçus par le serveur final ou None, réponse SMTP, durée)."""
    raw = message if isinstance(message, bytes) else message.encode()
    raw = re.sub(rb"\r?\n", b"\r\n", raw)
    before, started = len(glob.glob(INBOX + "/*.eml")), time.time()
    with smtplib.SMTP("127.0.0.1", 25, local_hostname="mail.expediteur.test", timeout=90, source_address=(ip, 0)) as s:
        s.ehlo()
        s.mail(sender, options=["BODY=8BITMIME"] if not raw.isascii() else [])
        for rcpt in rcpts:
            s.rcpt(rcpt)
        code, text = s.data(raw)
    spent = time.time() - started
    answer = f"{code} {text.decode(errors='replace')}"
    if code >= 400:
        return None, answer, spent
    for _ in range(80):
        if len(glob.glob(INBOX + "/*.json")) > before and len(glob.glob(INBOX + "/*.eml")) > before:
            time.sleep(0.05)
            return open(sorted(glob.glob(INBOX + "/*.eml"))[-1], "rb").read(), answer, spent
        time.sleep(0.1)
    return None, answer, spent


COUNT = [0]


def headers(subject="Compte rendu", ctype="text/plain; charset=utf-8", cte="8bit", sender="Alice Martin <alice@expediteur.test>", to="marie@exemple.fr"):
    COUNT[0] += 1
    return (f"From: {sender}\nTo: {to}\nSubject: {subject}\nMessage-ID: <m{COUNT[0]}.{time.time_ns()}@expediteur.test>\nDate: {email.utils.formatdate()}\n"
            f"MIME-Version: 1.0\nContent-Type: {ctype}\nContent-Transfer-Encoding: {cte}\n\n")


def symbols(raw):
    m = re.search(rb"X-Spamd-Result:.*?\n(?=\S)", raw or b"", re.S)
    return m.group(0).decode(errors="replace") if m else ""


def last_log():
    return run("sh", "-c", "grep rspamd_task_write_log /var/log/rspamd/rspamd.log | tail -1").stdout


def text_of(raw, ctype="text/plain"):
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    return next((p.get_content() for p in msg.walk() if p.get_content_type() == ctype and p.get_content_disposition() != "attachment"), "")


def click(url, follow=None, headers_=None, method="GET", body=None):
    """Ouvre une adresse du portail comme un navigateur ; renvoie (code, en-têtes, page)."""
    path = url.replace(PORTAL, "")
    conn = http.client.HTTPSConnection("127.0.0.1", 8445, context=ssl._create_unverified_context(), timeout=40)
    conn.request(method, path, body, headers_ or {})
    r = conn.getresponse()
    return r.status, dict(r.getheaders()), r.read().decode("utf-8", "replace")


def weblog(host):
    try:
        return [json.loads(line) for line in open("/bench/web.log") if json.loads(line)["host"] == host]
    except OSError:
        return []


LINKS = {"mode": "enforce", "portal_url": PORTAL, "rewrite": {"enabled": True, "which": "all"}, "explore": {"enabled": True, "which": "all", "timeout": 4}, "click": {"timeout": 4}}
BANNERS = {"enabled": True, "report_button": True, "prefix_enabled": True, "learning_days": 0}


def main():
    prepare()
    print("== réglages")
    ok("réglages appliqués", apply("links", **LINKS) and apply("banners", **BANNERS))

    print("== analyse")
    raw, answer, _ = send(headers() + "Bonjour Marie,\nvoici le compte rendu.\n")
    ok("message ordinaire livré", raw and "voici le compte rendu" in text_of(raw))
    apply("links", **{**LINKS, "explore": {"enabled": False}})
    html_ = '<html><body><p>Votre compte est suspendu.</p><a href="http://paypal.com.verif-compte.test/login?e=marie@exemple.fr">https://www.paypal.com/fr/connexion</a></body></html>'
    raw, answer, _ = send(headers("Action requise", "text/html; charset=utf-8") + html_)
    log = last_log()
    ok("hameçonnage retenu (texte trompeur et faux domaine)", raw is None and "SPAMBUNTU_URL_MALICIOUS" in log and "SPAMBUNTU_URL_MISMATCH" in log and "quarantine" in log)
    ok("décision de politique insérée", "SPAMBUNTU_POLICY_QUARANTINE_URL" in log)
    apply("links", **LINKS)
    boundary = "=_qr"
    body = (headers("Votre colis", f'multipart/mixed; boundary="{boundary}"', "7bit") + f"--{boundary}\nContent-Type: text/plain; charset=utf-8\n\nScannez le code.\n--{boundary}\n"
            f'Content-Type: image/png; name="code.png"\nContent-Transfer-Encoding: base64\nContent-Disposition: inline; filename="code.png"\n\n{base64.encodebytes(QR).decode()}--{boundary}--\n')
    raw, answer, _ = send(body)
    ok("code QR lu, page visitée, message retenu", raw is None and "SPAMBUNTU_URL_QRCODE" in last_log() and "SPAMBUNTU_URL_MALICIOUS" in last_log())
    raw, answer, _ = send(headers("lien masqué") + "Voir http://redir.test/vers?u=http://hameconnage.test/login\n")
    ok("redirection suivie jusqu'à la fausse page", raw is None and "SPAMBUNTU_URL_MALICIOUS" in last_log())
    raw, answer, _ = send(headers("fichier") + "Installez http://fichier.test/telecharger?id=1\n")
    ok("téléchargement direct d'un programme signalé", "SPAMBUNTU_URL_DOWNLOAD" in last_log(), re.findall(r"SPAMBUNTU_URL_\w+", last_log()))

    print("== SSRF")
    for name, target in {"réseau interne par redirection": "http://redir.test/vers?u=http://10.20.0.1/", "métadonnées par la page": "http://redir.test/meta?u=http://169.254.169.254/latest/",
                         "nom qui pointe vers 127.0.0.1": "http://boucle.test/", "nom à deux adresses, dont 127.0.0.1": "http://mixte.test/", "console locale": "http://redir.test/vers?u=https://127.0.0.1:8443/login",
                         "adresse décimale": "http://2130706433:8443/", "IPv4 dans IPv6": "http://[::ffff:127.0.0.1]:8443/", "port interdit": "http://site-sain.test:25/"}.items():
        r = json.loads(run("spambuntu-links", "check", "--explore", "--url", target).stdout)
        ok(f"refusé : {name}", r["visit"]["note"] and ("interne" in r["visit"]["note"] or "métadonnées" in r["visit"]["note"] or "port" in r["visit"]["note"]), r["visit"]["note"])
    started = time.time()
    r = json.loads(run("spambuntu-links", "check", "--explore", "--url", "http://lent.test/").stdout)
    ok("serveur trop lent abandonné", time.time() - started < 14 and r["visit"]["note"], f"{time.time() - started:.1f} s, {r['visit']['note']}")
    before = len(weblog("site-sain.test"))
    send(headers("lettre") + "Pour vous désabonner : http://site-sain.test/unsubscribe?id=42 ou confirmer http://site-sain.test/confirm?token=abcdef0123456789abcdef\n")
    ok("liens à effet de bord jamais visités", len(weblog("site-sain.test")) == before)

    print("== réécriture")
    pdf, image = os.urandom(40000), QR[:200] + os.urandom(3000)
    parts = {"pdf": base64.encodebytes(pdf).decode(), "img": base64.encodebytes(image).decode()}
    message = (headers("Réunion", 'multipart/mixed; boundary="ext"', "7bit").replace("Réunion", "=?utf-8?q?R=C3=A9union?=") + """--ext
Content-Type: multipart/related; boundary="rel"

--rel
Content-Type: multipart/alternative; boundary="alt"

--alt
Content-Type: text/plain; charset=iso-8859-1
Content-Transfer-Encoding: quoted-printable

D=E9tails : http://site-sain.test/page?a=3D1&b=3D2 (=E0 lire).
--alt
Content-Type: text/html; charset=iso-8859-1
Content-Transfer-Encoding: quoted-printable

<html><head><style>td{color:red}</style></head><body bgcolor=3D"#ffffff"><p>D=E9tails <a class=3D"x" href=3D"http://site-sain.test/page?a=3D1&amp;b=3D2">ici</a>=
</p><img src=3D"cid:logo"><!--[if mso]><v:roundrect href=3D"http://site-sain.test/vml"></v:roundrect><![endif]--></body></html>
--alt--
--rel
Content-Type: image/png
Content-ID: <logo>
Content-Transfer-Encoding: base64

""" + parts["img"] + """--rel--
--ext
Content-Type: application/pdf; name="rapport.pdf"
Content-Disposition: attachment; filename="rapport.pdf"
Content-Transfer-Encoding: base64

""" + parts["pdf"] + "--ext--\n")
    raw, answer, spent = send(message)
    ok("message multipart livré", raw is not None, answer)
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    plain, rich = text_of(raw), text_of(raw, "text/html")
    urls = re.findall(re.escape(PORTAL) + r'/l/[^\s"<)]+', rich)
    ok("texte : lien réécrit, accents et ponctuation gardés", "Détails : " + PORTAL + "/l/site-sain.test/" in plain and "(à lire)." in plain and "http://site-sain.test/page" not in plain)
    ok("HTML : lien et bouton Outlook réécrits, reste identique", len(urls) == 2 and 'class="x"' in rich and '<style>td{color:red}</style>' in rich and '<img src="cid:logo">' in rich and "Détails <a" in rich)
    ok("structure et encodages conservés", [p.get_content_type() for p in msg.walk()] == ["multipart/mixed", "multipart/related", "multipart/alternative", "text/plain", "text/html", "image/png", "application/pdf"]
       and [p["Content-Transfer-Encoding"] for p in msg.walk() if p.get_content_maintype() == "text"] == ["quoted-printable"] * 2)
    ok("image et pièce jointe identiques octet pour octet, encodage compris", parts["img"].encode() in raw and parts["pdf"].encode() in raw
       and [p.get_payload(decode=True) for p in msg.walk() if p.get_content_type() in ("image/png", "application/pdf")] == [image, pdf])
    ok("bannière « externe » en HTML et en texte", "Expéditeur externe" in html.unescape(rich) and "EXPÉDITEUR EXTERNE" in plain)
    ok("préfixe d'objet, accents compris", str(msg["Subject"]) == "[EXTERNE] Réunion", str(msg["Subject"]))
    ok("Authentication-Results conservé", b"Authentication-Results: passerelle.exemple.test" in raw and b"X-Spambuntu-Rewrite: liens=" in raw)
    again, _, _ = send(raw.split(b"\n\n", 1)[0].split(b"\nFrom: ")[0][:0] + re.sub(rb"(?s)\A.*?(?=^Subject:|^From:)", b"", raw, flags=re.M), sender="alice@expediteur.test")
    ok("second passage : rien n'est ajouté deux fois", again is not None and text_of(again, "text/html") == rich and text_of(again) == plain and str(email.message_from_bytes(again, policy=email.policy.default)["Subject"]) == "[EXTERNE] Réunion")

    print("== encodages")
    cases = {
        "ISO-8859-1 brut (8bit)": (headers("e1", "text/plain; charset=iso-8859-1").encode() + "Été à http://site-sain.test/é ok\n".encode("latin-1"), "Été à "),
        "UTF-8 en base64": (headers("e2", "text/plain; charset=utf-8", "base64").encode() + base64.encodebytes("Ça coûte 5 € : http://site-sain.test/x\n".encode()), "Ça coûte 5 € : "),
        "windows-1252 quoted-printable": (headers("e3", "text/plain; charset=windows-1252", "quoted-printable").encode() + b"Prix=A0: 5 =80 http://site-sain.test/y\n", "Prix\xa0: 5 € "),
        "us-ascii 7bit": (headers("e4", "text/plain; charset=us-ascii", "7bit").encode() + b"Hello http://site-sain.test/z\n", "Hello "),
        "japonais ISO-2022-JP": (headers("e5", "text/plain; charset=iso-2022-jp", "7bit").encode() + "会議 http://site-sain.test/j\n".encode("iso-2022-jp"), "会議 "),
        "UTF-16 en base64": (headers("e6", "text/plain; charset=utf-16", "base64").encode() + base64.encodebytes("Réunion http://site-sain.test/u\n".encode("utf-16")), "Réunion "),
    }
    for name, (data, expected) in cases.items():
        raw, answer, _ = send(data)
        body = text_of(raw) if raw else ""
        ok(name, expected + PORTAL + "/l/site-sain.test/" in body and "EXTERNE" in body.upper(), "" if raw else answer)
    broken = '<HTML><BODY><P>Voir <A HREF=http://site-sain.test/a>ici<TABLE><TR><TD><a href="http://site-sain.test/b" >là</a> texte http://site-sain.test/c &eacute;t&eacute; <b>gras'
    raw, answer, _ = send(headers("mal formé", "text/html; charset=utf-8").replace("mal formé", "html") + broken + "\n")
    rich = text_of(raw, "text/html") if raw else ""
    ok("HTML mal formé", rich.count(PORTAL + "/l/site-sain.test/") == 3 and "&eacute;t&eacute; <b>gras" in rich and rich.index("<BODY>") < rich.index("<!--spambuntu:"))

    print("== laissés intacts")
    run("sh", "-c", "cd /tmp && openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 30 -subj '/CN=alice@expediteur.test' 2>/dev/null; "
        "printf 'Content-Type: text/plain; charset=utf-8\\r\\n\\r\\nContrat : http://site-sain.test/contrat\\r\\n' > corps.txt; "
        "openssl smime -sign -in corps.txt -signer c.pem -inkey k.pem -out signe.eml")
    signed = re.sub(r"Content-Type: .*\nContent-Transfer-Encoding: .*\n\n\Z", "", headers("signé", "x/y").replace("signé", "signe")).replace("MIME-Version: 1.0\n", "") + open("/tmp/signe.eml").read()
    raw, answer, _ = send(signed)
    open("/tmp/recu.eml", "wb").write(raw or b"")
    check = run("openssl", "smime", "-verify", "-in", "/tmp/recu.eml", "-noverify")
    ok("S/MIME : signature toujours valide", "successful" in check.stderr.lower() and "http://site-sain.test/contrat" in check.stdout, check.stderr.strip()[:80])
    ics = headers("invitation", 'multipart/alternative; boundary="i"', "7bit") + ("--i\nContent-Type: text/html; charset=utf-8\n\n<html><body><a href=\"http://site-sain.test/visio\">Rejoindre</a></body></html>\n--i\n"
        "Content-Type: text/calendar; method=REQUEST; charset=utf-8\n\nBEGIN:VCALENDAR\nMETHOD:REQUEST\nEND:VCALENDAR\n--i--\n")
    raw, _, _ = send(ics)
    ok("invitation d'agenda intacte", raw and ics.split("\n\n", 1)[1].strip().encode() in raw)

    print("== clic")
    apply("links", **{**LINKS, "explore": {"enabled": False}, "feeds": {"urls": ["http://listes.test/menaces.txt"], "hours": 1}, "blocked": ["bloque.test"]})
    raw, _, _ = send(headers("liens") + "Sain http://site-sain.test/ok\nSuspect http://exemple.com.portail-rh.test@evolue.test/x\nEvolue http://evolue.test/page\nListe http://connu.test/plus-tard\n")
    urls = dict(zip(("sain", "suspect", "evolue", "liste"), re.findall(re.escape(PORTAL) + r"/l/\S+", text_of(raw))))
    code, head, page = click(urls["sain"])
    ok("lien sain : redirection vers l'adresse d'origine", code in (302, 303) and head.get("Location") == "http://site-sain.test/ok", f"{code} {head.get('Location')}")
    code, head, page = click(urls["suspect"])
    ok("lien suspect : avertissement avec la vraie adresse", code == 200 and "evolue.test" in page and "Location" not in head and "Continuer" in page, code)
    csrf = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page)
    cookie = head.get("Set-Cookie", "").split(";")[0]
    code, head, page = click(urls["suspect"], method="POST", body=f"csrf_token={csrf.group(1) if csrf else ''}", headers_={"Cookie": cookie, "Content-Type": "application/x-www-form-urlencoded"})
    ok("« Continuer » ouvre le site", code == 200 and "evolue.test/x" in page and ("Refresh" in head or "http-equiv" in page), code)
    for name, forged in {"signature modifiée": urls["sain"][:-3] + ("AAA" if not urls["sain"].endswith("AAA") else "BBB"), "site affiché modifié": urls["sain"].replace("/l/site-sain.test/", "/l/www.banque.fr/"),
                         "adresse remplacée": PORTAL + "/l/x.test/" + base64.urlsafe_b64encode(b"0\x1fhttp://mechant.test/\x1f\x1f").decode().rstrip("=") + "." + urls["sain"].rsplit(".", 1)[1], "paramètre libre": PORTAL + "/l/?url=http://mechant.test/"}.items():
        code, head, page = click(forged)
        ok(f"refusé : {name}", code in (400, 404) and "Location" not in head and "mechant" not in page, code)
    code, head, _ = click(urls["liste"])
    ok("lien pas encore connu : ouvert", code in (302, 303))
    open("/bench/menaces.txt", "a").write("http://connu.test/plus-tard\n")
    run("spambuntu-links", "refresh")
    time.sleep(2)
    code, head, page = click(urls["liste"])
    ok("même lien, ajouté depuis à une liste de menaces : bloqué", code == 403 and "Location" not in head and "liste de menaces" in page, code)
    apply("links", **{**LINKS, "click": {"timeout": 4}})
    code, head, _ = click(urls["evolue"])
    ok("page encore saine : ouverte", code in (302, 303), code)
    open("/bench/web-bascule", "w").close()
    subprocess.run(["sqlite3", "/var/lib/spambuntu/links/links.db", "UPDATE urls SET explored=0"], check=False) if shutil.which("sqlite3") else run("python3", "-c", "import sqlite3;c=sqlite3.connect('/var/lib/spambuntu/links/links.db');c.execute('UPDATE urls SET explored=0');c.commit()")
    code, head, page = click(urls["evolue"])
    ok("la page devient une fausse page PayPal après la livraison : bloquée", code == 403 and "PayPal" in page, code)
    os.unlink("/bench/web-bascule")
    clicks = json.loads(run("spambuntu-links", "clicks", "--limit", "50").stdout)
    ok("journal des clics : qui, quoi, verdict", clicks["total"] >= 6 and clicks["clicks"][0]["rcpt"] == "marie@exemple.fr" and clicks["clicks"][0]["verdict"] == "malicious", clicks.get("counts"))
    events = [json.loads(line) for line in open("/var/log/spambuntu/links/events.jsonl")]
    ok("événements émis, adresses neutralisées", {"click", "message", "rewrite"} <= {e["kind"] for e in events} and not any("http://" in json.dumps(e) for e in events))

    print("== pièces retirées, bannières")
    open("/etc/rspamd/spambuntu/banc_variables.lua", "w").write("""local id = rspamd_config:register_symbol({name = "BANC_VARIABLES", type = "postfilter", priority = 15, callback = function(task)
      local h = task:get_header("X-Banc-Strip"); if h then task:get_mempool():set_variable("spambuntu_strip", '["' .. h .. '"]') end
      local b = task:get_header("X-Banc-Banniere"); if b then task:get_mempool():set_variable("spambuntu_banner", b) end
      local p = task:get_header("X-Banc-Prefixe"); if p then task:get_mempool():set_variable("spambuntu_subject_prefix", p) end
      local n = task:get_header("X-Banc-Points"); if n then task:insert_result("BANC_POINTS", tonumber(n)) end end})
    rspamd_config:register_symbol({name = "BANC_POINTS", type = "virtual", parent = id, score = 1.0})\n""")
    lua = open("/etc/rspamd/rspamd.local.lua").read()
    if "banc_variables" not in lua:
        open("/etc/rspamd/rspamd.local.lua", "a").write('load("banc_variables.lua")\n')
    apply("links", **{**LINKS, "explore": {"enabled": False}})
    stripped = f"X-Banc-Strip: {hashlib.sha256(pdf).hexdigest()}\n" + message.replace("m1.", "m2.")
    raw, answer, _ = send(stripped)
    ok("pièce retirée, note à sa place, image conservée", raw and parts["pdf"].encode() not in raw and parts["img"].encode() in raw and "a été retirée de ce message" in raw.decode("latin-1").replace("=C3=A9", "é").encode("latin-1", "replace").decode("latin-1").replace("=\n", ""), answer)
    raw, _, _ = send("X-Banc-Banniere: paiement\nX-Banc-Prefixe: [RH]\n" + headers("prime") + "Bonjour\n")
    ok("bannière et préfixe demandés par une règle", raw and "DEMANDE SENSIBLE" in text_of(raw) and str(email.message_from_bytes(raw, policy=email.policy.default)["Subject"]).startswith("[RH] [EXTERNE] prime"), raw and email.message_from_bytes(raw)["Subject"])
    raw, _, _ = send("X-Banc-Points: 6\n" + headers("marque") + "Bonjour http://site-sain.test/marque\n")
    ok("message marqué indésirable : en-tête X-Spam, bannière et lien réécrit ensemble", raw and b"\nX-Spam: Yes" in raw and "PROBABLEMENT INDÉSIRABLE" in text_of(raw) and "/l/site-sain.test/" in text_of(raw))
    raw, _, _ = send(headers("premier").replace("alice@expediteur.test", f"nouveau{time.time_ns()}@expediteur.test") + "Bonjour\n")
    ok("premier contact", raw and "PREMIER MESSAGE DE CET EXPÉDITEUR" in text_of(raw))
    apply("banners", **{**BANNERS, "disclaimers": [{"domain": "exemple.fr", "text": "Exemple SA, 1 rue de l'Été.\nMessage confidentiel.", "enabled": True}]})
    raw, _, _ = send(headers("sortant", sender="Marie <marie@exemple.fr>", to="client@expediteur.test") + "Bonjour http://site-sain.test/s\n", sender="marie@exemple.fr", ip="10.20.0.1", rcpts=("marie@exemple.fr", "paul@exemple.fr"))
    ok("message interne : ni bannière, ni lien réécrit, ni mention", raw and "EXTERNE" not in text_of(raw) and "http://site-sain.test/s" in text_of(raw) and "confidentiel" not in text_of(raw))

    config = json.load(open("/etc/spambuntu/mail.json"))
    json.dump({**config, "trusted_networks": ["10.20.0.0/24"]}, open("/etc/spambuntu/mail.json", "w"))
    run("spambuntu-mail", "apply")
    open("/etc/postfix/spambuntu/transport", "a").write("client.test smtp:[127.0.0.1]:2525\n")
    run("sh", "-c", "mkdir -p /var/lib/rspamd/dkim && cd /var/lib/rspamd/dkim && openssl genrsa -out banc.key 2048 2>/dev/null && chown -R _rspamd:_rspamd . && chmod 640 banc.key")
    public = "".join(run("openssl", "rsa", "-in", "/var/lib/rspamd/dkim/banc.key", "-pubout").stdout.splitlines()[1:-1])
    zone = json.load(open("/bench/zone.json"))
    zone["banc._domainkey.exemple.fr"] = {"TXT": [f"v=DKIM1; k=rsa; p={public}"]}
    json.dump(zone, open("/bench/zone.json", "w"))
    signing = "/etc/rspamd/override.d/dkim_signing.conf"
    open(signing, "w").write('enabled = true; sign_local = true; sign_authenticated = true; use_domain = "header"; allow_username_mismatch = true;\n'
                             'domain { exemple.fr { selector = "banc"; path = "/var/lib/rspamd/dkim/banc.key"; } }\n')
    run("systemctl", "reload", "rspamd"), run("postfix", "reload")
    time.sleep(1)
    raw, answer, _ = send(headers("devis", "text/plain; charset=us-ascii", "7bit", sender="Marie <marie@exemple.fr>", to="client@client.test") + "Voici le devis http://site-sain.test/devis\n",
                          sender="marie@exemple.fr", ip="10.20.0.1", rcpts=("client@client.test",))
    ok("message sortant : mention légale ajoutée, liens intacts", raw and "1 rue de l'Été." in text_of(raw) and "http://site-sain.test/devis" in text_of(raw) and "EXTERNE" not in text_of(raw), answer)
    try:
        import dkim
        ok("message sortant : la signature DKIM porte sur le message modifié", raw and b"DKIM-Signature" in raw and dkim.verify(raw, dnsfunc=lambda name, timeout=5: f"v=DKIM1; k=rsa; p={public}".encode()))
    except ImportError:
        print("      (python3-dkim absent : signature non vérifiée)")
    arc = "/etc/rspamd/override.d/arc.conf"
    open(arc, "w").write('sign_inbound = true; sign_local = false; allow_hdrfrom_mismatch = true; allow_envfrom_empty = true; allow_username_mismatch = true; use_domain = "recipient"; try_fallback = false;\n'
                         'domain { exemple.fr { selector = "banc"; path = "/var/lib/rspamd/dkim/banc.key"; } }\n')
    run("systemctl", "reload", "rspamd")
    time.sleep(1.5)
    sealed, _, _ = send(headers("scelle") + "Bonjour http://site-sain.test/arc\n")
    try:
        import dkim
        checked = dkim.arc_verify(sealed, dnsfunc=lambda name, timeout=5: f"v=DKIM1; k=rsa; p={public}".encode()) if sealed else None
        ok("message reçu et réécrit : le sceau ARC porte sur le message modifié", checked and checked[0] == b"pass" and "/l/site-sain.test/" in text_of(sealed), checked and checked[2])
    except ImportError:
        pass
    os.unlink(arc)
    raw2, _, _ = send(headers("suite", "text/plain; charset=utf-8", sender="Marie <marie@exemple.fr>", to="client@client.test") + "Merci.\n> " + text_of(raw or b"").replace("\n", "\n> ") + "\n",
                      sender="marie@exemple.fr", ip="10.20.0.1", rcpts=("client@client.test",))
    ok("réponse qui cite déjà la mention : pas de doublon", raw2 and text_of(raw2).count("Message confidentiel") == 1)
    os.unlink(signing)
    json.dump(config, open("/etc/spambuntu/mail.json", "w"))
    run("spambuntu-mail", "apply")

    print("== service arrêté")
    run("systemctl", "stop", "spambuntu-linkd")
    raw, answer, spent = send(headers("panne") + "Bonjour http://site-sain.test/panne\n")
    ok("courrier livré intact", raw and text_of(raw) == "Bonjour http://site-sain.test/panne\n", f"{spent:.2f} s")
    raw, answer, _ = send(stripped)
    ok("pièce à retirer : message différé, jamais livré entier", raw is None and answer.startswith("451"), answer)
    code, head, page = click(urls["sain"])
    ok("clic : avertissement avec l'adresse réelle", code == 200 and "site-sain.test" in page and "Location" not in head, code)
    run("systemctl", "start", "spambuntu-linkd")

    print("== durée ajoutée (médiane de 15 messages multipart de 60 Ko)")
    measures = {}
    for name, links, banners in (("tout désactivé", {"mode": "off"}, {}), ("analyse seule", {"mode": "enforce"}, {}), ("analyse, réécriture, bannières", {**LINKS, "explore": {"enabled": False}}, BANNERS)):
        apply("links", **links), apply("banners", **banners)
        send(message)
        samples = sorted(send(message)[2] for _ in range(15))
        measures[name] = samples[len(samples) // 2] * 1000
        print(f"      {name} : {measures[name]:.0f} ms")
    ok("moins de 250 ms ajoutées", measures["analyse, réécriture, bannières"] - measures["tout désactivé"] < 250)
    print(f"\n{sum(results)}/{len(results)} vérifications réussies")
    return len(results) - sum(results)


if __name__ == "__main__":
    sys.exit(main())
