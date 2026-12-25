#!/usr/bin/env python3
"""Parcours réels de l'administration, à lancer DANS un banc : bench.sh exec NOM python3 /bench/scenario_admin.py [étape…]

Tout passe par la console en HTTPS (sudo, gunicorn à deux processus, programmes root, Postfix, Rspamd). Étapes : migration roles totp
blocage sessions audit file alertes siem systeme sauvegarde. « exporter FICHIER » puis « restaurer FICHIER » sur un banc neuf comparent
les deux configurations. Les minuteries ne tournent pas dans un banc : chaque passage est lancé à la main."""
import base64, glob, hashlib, hmac, html, http.cookiejar, json, os, re, shutil, socket, ssl, struct, subprocess, sys, tarfile, threading, time
import urllib.error, urllib.parse, urllib.request

BASE, ADMIN, PASSWORD, OTHER = "https://127.0.0.1:8443", "admin", "banc-essai-2026", "une autre phrase longue"
CTX = ssl.create_default_context(); CTX.check_hostname = False; CTX.verify_mode = ssl.CERT_NONE
RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append(bool(ok))
    print(f"{'OK ' if ok else 'KO '} {name}{'' if ok and not detail else ' : ' + str(detail)[:400]}", flush=True)
    return ok


def run(cmd, **kw):
    return subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, **kw)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Browser:
    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.open = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=CTX), urllib.request.HTTPCookieProcessor(self.jar)).open

    def request(self, path, data=None, headers=None, raw=False):
        body = data if isinstance(data, bytes) else urllib.parse.urlencode(data, doseq=True).encode() if data is not None else None
        try:
            r = self.open(urllib.request.Request(BASE + path, body, headers or {}), timeout=120)
        except urllib.error.HTTPError as exc:
            r = exc
        content = r.read()
        return r.status if hasattr(r, "status") else r.code, content if raw else html.unescape(content.decode("utf-8", "replace")), r.headers

    def get(self, path):
        return self.request(path)[:2]

    def token(self, path="/compte"):
        found = re.search(r'csrf-token" content="(\w+)"', self.get(path)[1])
        return found.group(1) if found else ""

    def post(self, path, page="/compte", **data):
        return self.request(path, {"csrf_token": self.token(page), **data})

    def login(self, user=ADMIN, password=PASSWORD):
        return self.request("/login", {"csrf_token": self.token("/login"), "username": user, "password": password})


def admin():
    b = Browser()
    status, text, headers = b.login()
    assert status == 302, (status, text[-600:])
    return b


def make(b, user, role):
    b.post(f"/administrateurs/compte/{user}/supprimer", confirm="on")
    status, text, _ = b.post("/administrateurs/nouveau", user=user, name="", email="", role=role)
    given = re.search(r'secret-key">([^<]+)<', text)
    assert given, (status, re.findall(r"banner[^>]*>([^<]+)", text))
    c = Browser()
    c.login(user, given.group(1))
    status = c.post("/compte/mot-de-passe", password=given.group(1), new=OTHER, again=OTHER)[0]
    assert status == 302, status
    return c


def events(text=""):
    out = run(["spambuntu-audit", "list"], input=json.dumps({"text": text, "limit": 50}))
    return json.loads(out.stdout)["entries"]


def collect(times=1):
    for _ in range(times):
        r = run("systemctl start spambuntu-health.service")
        assert r.returncode == 0, open("/var/log/bench/spambuntu-health.service.log").read()[-1500:]


def inbox(since, wait=15, count=1):
    end = time.time() + wait
    while time.time() < end:
        found = [p for p in sorted(glob.glob("/bench/inbox/*.eml")) if os.path.getmtime(p) >= since]
        if len(found) >= count:
            return [open(p, encoding="utf-8", errors="replace").read() for p in found]
        time.sleep(.3)
    return [open(p, encoding="utf-8", errors="replace").read() for p in glob.glob("/bench/inbox/*.eml") if os.path.getmtime(p) >= since]


def subject(mail):
    from email import message_from_string, header
    return "".join(p.decode(e or "ascii") if isinstance(p, bytes) else p for p, e in header.decode_header(message_from_string(mail)["Subject"]))


def apply(b, path, section, **data):
    """Enregistre un formulaire de réglages et attend le résultat de CETTE application."""
    state, start = f"/var/lib/spambuntu/conf/user/{section}", time.time()
    if os.path.exists(state + "-status.json"):
        os.remove(state + "-status.json")
    status, text, _ = b.post(path, page=path, **data)
    if status != 302:
        return {"ok": False, "message": f"{status} {re.findall(r'role=.alert.[^>]*>([^<]+)', text)}"}
    while time.time() - start < 90:
        if os.path.exists(state + "-status.json") and not os.path.exists(state + "-request.json"):
            return json.load(open(state + "-status.json"))
        time.sleep(.3)
    return {"ok": False, "message": "délai dépassé"}


# --------------------------------------------------------------------------- étapes

def migration():
    """Appliance 0.3.0 : webui.json seul. Le compte existant devient administrateur sans action."""
    for path in ("/etc/spambuntu/secrets/accounts.json", "/etc/spambuntu/console-accounts.json"):
        if os.path.exists(path):
            os.remove(path)
    b = admin()
    view = json.load(open("/etc/spambuntu/console-accounts.json"))["accounts"]
    check("0.3.0 : le compte de webui.json est administrateur", view["admin"]["role"] == "admin" and b.get("/administrateurs")[0] == 200)
    modes = {p: oct(os.stat(p).st_mode & 0o777) for p in ("/etc/spambuntu/secrets/accounts.json", "/etc/spambuntu/console-accounts.json", "/var/lib/spambuntu/audit")}
    check("secrets lisibles par root seul", list(modes.values()) == ["0o600", "0o640", "0o700"], modes)
    denied = run(["setpriv", "--reuid=spambuntu", "--regid=spambuntu", "--init-groups", "cat", "/etc/spambuntu/secrets/accounts.json"]).returncode != 0
    sudo = run(["setpriv", "--reuid=spambuntu", "--regid=spambuntu", "--init-groups", "sudo", "-n", "/usr/local/sbin/spambuntu-audit", "prune", "--months", "1"])
    check("la console ne lit pas les comptes et ne purge pas l'audit", denied and sudo.returncode != 0, sudo.stderr)
    passwd = run(["spambuntu-passwd", "--random", "--user", "secours"])
    found = re.search(r"seule fois\) : (\S+)", passwd.stdout)
    check("spambuntu-passwd crée un compte de secours", found and Browser().login("secours", found.group(1))[0] == 302, passwd.stderr)
    b.post("/administrateurs/compte/secours/supprimer", confirm="on")


def roles():
    """Chaque page et chaque action, pour chaque rôle, requêtes forgées comprises."""
    lister = run(["python3", "-c", """
import json, os, sys, tempfile
sys.path.insert(0, "/opt/spambuntu/current/webui")
d = tempfile.mkdtemp()
json.dump({"admin_user": "a", "password_hash": "x", "secret_key": "k"}, open(d + "/webui.json", "w"))
import app, spambuntu_accounts as acc
a = app.create_app(d + "/webui.json")
print(json.dumps({"roles": {k: list(v[2]) for k, v in acc.ROLES.items()}, "views": [[r.rule, sorted(r.methods & {"GET", "POST"}), a.view_functions[r.endpoint].permission]
    for r in a.url_map.iter_rules() if hasattr(a.view_functions[r.endpoint], "permission") and not getattr(a.view_functions[r.endpoint], "api_token", False)]}))"""])
    data = json.loads(lister.stdout)
    b = admin()
    values = {"user": "admin", "queue_id": "ABCDEF1234", "rule_id": "inbound_spam", "action": "release"}
    for role, rights in data["roles"].items():
        if role == "admin":
            continue
        c, bad, count = make(b, f"essai-{role}", role), [], 0
        token = c.token()
        for rule, methods, permission in data["views"]:
            path = re.sub(r"<any\((\w+)[^)]*\):\w+>", r"\1", rule)
            path = re.sub(r"<(?:(\w+):)?(\w+)>", lambda m: "1" if m.group(1) == "int" else values.get(m.group(2), "x"), path)
            allowed = permission in rights or permission == "account.self"
            for method in methods:
                if allowed and method == "POST":
                    continue
                status = c.request(path, {"csrf_token": token, "confirm": "on"} if method == "POST" else None)[0]
                count += 1
                if (status == 403) == allowed or status >= 500:
                    bad.append((method, path, status))
        check(f"rôle {role} : {count} requêtes conformes", not bad, bad)
    check("les refus sont au journal d'audit", any(e["event"] == "access.denied" for e in events("essai-reader")))


def totp_code(secret, shift=0):
    digest = hmac.new(base64.b32decode(secret), struct.pack(">Q", int(time.time()) // 30 + shift), hashlib.sha1).digest()
    o = digest[-1] & 15
    return str((struct.unpack(">I", digest[o:o + 4])[0] & 0x7fffffff) % 10 ** 6).zfill(6)


def totp():
    b = admin()
    c = make(b, "essai-totp", "reader")
    page = c.get("/compte/double-authentification")[1]
    secret = re.search(r'secret-key">([A-Z2-7 ]+)<', page).group(1).replace(" ", "")
    qr = re.search(r'class="qr" viewBox="0 0 (\d+) \1".*?<path d="([^"]+)"', page, re.S)
    if check("QR code présent dans la page", qr) and shutil.which("zbarimg"):
        side, scale = int(qr.group(1)), 6
        pixels = bytearray(b"\xff" * (side * scale) ** 2)
        for x, y, w in re.findall(r"M(\d+) (\d+)h(\d+)v1", qr.group(2)):
            for row in range(int(y) * scale, (int(y) + 1) * scale):
                pixels[row * side * scale + int(x) * scale:row * side * scale + (int(x) + int(w)) * scale] = b"\0" * (int(w) * scale)
        open("/tmp/qr.pgm", "wb").write(b"P5 %d %d 255\n" % (side * scale, side * scale) + pixels)
        read = run(["zbarimg", "-q", "--raw", "/tmp/qr.pgm"]).stdout.strip()
        check("le QR code se lit et contient la clé", f"secret={secret}" in read and read.startswith("otpauth://totp/Spambuntu"), read)
    text = c.post("/compte/double-authentification", code=totp_code(secret))[1]
    codes = re.findall(r"<li>([a-z2-7]{4}(?:-[a-z2-7]{4}){3})</li>", text)
    check("activation avec un vrai code, dix codes de secours", len(codes) == 10)
    d = Browser(); d.login("essai-totp", OTHER)
    check("le mot de passe seul n'ouvre rien", d.get("/")[0] == 302)
    send = lambda x, code: x.request("/login", {"csrf_token": x.token("/login"), "step": "code", "code": code})[0]  # noqa: E731
    check("code déjà utilisé refusé", send(d, totp_code(secret)) == 401)
    time.sleep(30 - time.time() % 30 + 1)
    code = totp_code(secret)
    check("code suivant accepté", send(d, code) == 302 and d.get("/")[0] == 200)
    e = Browser(); e.login("essai-totp", OTHER)
    check("rejeu depuis un autre navigateur refusé", send(e, code) == 401)
    check("code de secours accepté une fois", send(e, codes[0]) == 302)
    g = Browser(); g.login("essai-totp", OTHER)
    check("code de secours refusé la seconde fois", send(g, codes[0]) == 401)
    run(["spambuntu-passwd", "--user", "essai-totp", "--disable-totp"])
    h = Browser()
    check("spambuntu-passwd --disable-totp rend l'accès", h.login("essai-totp", OTHER)[0] == 302 and h.get("/")[0] == 200)
    check("et ferme les sessions ouvertes", d.get("/")[0] == 302)


def blocage():
    run("spambuntu-passwd --allow-all-networks")
    codes = [Browser().login("admin", "faux")[0] for _ in range(8)]
    after = [None] * 24

    def attempt(i):
        after[i] = Browser().login()[0]
    threads = [threading.Thread(target=attempt, args=(i,)) for i in range(24)]
    [t.start() for t in threads]; [t.join() for t in threads]
    workers = run("pgrep -c -P $(pgrep -o -f 'gunicorn.*app:create_app') ").stdout.strip()
    check("8 échecs puis blocage, dans tous les processus gunicorn", codes == [401] * 8 and set(after) == {429}, (codes, after))
    check("la console tourne avec deux processus", workers == "2", workers)
    text = Browser().login()[1]
    check("le message dit combien de temps attendre", re.search(r"réessayez dans \d+ (s|min)", text))
    run("spambuntu-passwd --allow-all-networks")
    check("spambuntu-passwd lève le blocage", Browser().login()[0] == 302)
    check("blocage inscrit au journal", any(e["event"] == "login.blocked" for e in events()))


def sessions():
    b = admin()
    c = make(b, "essai-session", "reader")
    page = b.get("/administrateurs/sessions")[1]
    ident = re.search(r'essai-session</a>.*?name="id" value="([0-9a-f]{64})"', page, re.S).group(1)
    check("session ouverte", c.get("/")[0] == 200)
    b.post("/administrateurs/sessions", id=ident)
    check("session fermée à distance", c.get("/")[0] == 302)
    c.login("essai-session", OTHER)
    b.post("/administrateurs/compte/essai-session/desactiver")
    check("compte désactivé : session morte, connexion refusée", c.get("/")[0] == 302 and Browser().login("essai-session", OTHER)[0] == 401)
    status, text, _ = b.post("/administrateurs/compte/admin/desactiver")
    check("le dernier administrateur ne peut pas être désactivé", status == 422)


def audit():
    b = admin()
    check("journal intact", "Journal intact" in b.get("/audit")[1])
    path = sorted(glob.glob("/var/lib/spambuntu/audit/*.jsonl"))[-1]
    saved = open(path, "rb").read()
    lines = saved.splitlines(True)
    for name, data, message in (("ligne modifiée", b"".join([*lines[:3], lines[3].replace(b'"actor": "', b'"actor": "x'), *lines[4:]]), "a été modifié"),
                                ("ligne retirée", b"".join([*lines[:3], *lines[4:]]), "manquant"), ("fin coupée", b"".join(lines[:-2]), "Fin du journal coupée")):
        open(path, "wb").write(data)
        text = b.get("/audit")[1]
        check(f"altération détectée : {name}", "Le journal a été altéré" in text and message in text)
        open(path, "wb").write(saved)
    check("journal rétabli", "Journal intact" in b.get("/audit")[1])
    status, text, headers = b.request("/audit/export.csv")
    check("export CSV", status == 200 and "text/csv" in headers["Content-Type"] and text.count("\n") > 5)


def send(sender="client@fournisseur.test", rcpt="marie@exemple.fr", text="Bonjour, voici le compte rendu.", subject_="Compte rendu"):
    msg = f"From: Client <{sender}>\nTo: {rcpt}\nSubject: {subject_}\nDate: {time.strftime('%a, %d %b %Y %H:%M:%S +0000', time.gmtime())}\nMessage-ID: <{time.time_ns()}@fournisseur.test>\n\n{text}\n"
    return run(["python3", "/bench/send.py", "--ip", "198.51.100.20", "--from", sender, "--to", rcpt], input=msg)


def file():
    """Un relais arrêté : messages différés, retenus, relâchés, supprimés, sans jamais toucher à la quarantaine."""
    b = admin()
    rcpt = f"file{int(time.time())}@exemple.fr"              # adresse neuve : Postfix garde quelques minutes un refus passé
    send(rcpt=rcpt, subject_="Adresse vérifiée")            # le serveur final répond : l'adresse est connue avant la panne
    run("pkill -f fakesmtp.py")
    for i in range(3):
        send(rcpt=rcpt, subject_=f"Différé {i}")
    end = time.time() + 30
    while time.time() < end and json.loads(run("spambuntu-health queue").stdout)["counts"]["deferred"] < 3:
        time.sleep(.5)
    q = json.loads(run("spambuntu-health queue").stdout)
    ids = [m["id"] for m in q["messages"]]
    text = b.get("/supervision/file")[1]
    check("messages différés listés avec leur motif", len(ids) >= 3 and "Connection refused" in text, q["reasons"])
    b.post("/supervision/file", action="hold", queue_id=ids[0])
    q = {m["id"]: m["queue"] for m in json.loads(run("spambuntu-health queue").stdout)["messages"]}
    quarantine = json.loads(run("spambuntu-quarantine list").stdout)
    check("message retenu, absent de la quarantaine", q.get(ids[0]) == "hold" and ids[0] not in [m["id"] for m in quarantine["messages"]], q)
    b.post("/supervision/file", action="release", queue_id=ids[0])
    check("message relâché", {m["id"]: m["queue"] for m in json.loads(run("spambuntu-health queue").stdout)["messages"]}.get(ids[0]) not in (None, "hold"))
    b.post("/supervision/file", action="delete", queue_id=ids[1], confirm="on")
    check("message supprimé", ids[1] not in [m["id"] for m in json.loads(run("spambuntu-health queue").stdout)["messages"]])
    subprocess.Popen("cd /bench && setsid python3 fakesmtp.py > /bench/fakesmtp.out 2>&1 < /dev/null &", shell=True)
    time.sleep(1)
    since = time.time() - 1
    b.post("/supervision/file", action="retry", portee="domaine", domaine="exemple.fr")
    check("relance du domaine : messages livrés", len(inbox(since, 30, 2)) >= 2)
    check("actions au journal d'audit", {"queue.hold", "queue.release", "queue.delete", "queue.retry"} <= {e["event"] for e in events()})


ALERTS = {"enabled": "on", "recipients": "admin@exemple.fr", "min_severity": "warning", "group_minutes": "0", "reminder_hours": "24", "recovery": "on", "quiet_start": "22:00", "quiet_end": "07:00",
          "checks": ["service"], "queue_max": "500", "disk_percent": "85", "signature_days": "3", "certificate_days": "21", "malware_hour": "50", "rejected_hour": "2000",
          "login_failures": "20", "webhook_format": "teams"}


def alertes():
    b = admin()
    if run("nc -z 127.0.0.1 2525").returncode:               # une étape précédente s'est arrêtée en route
        subprocess.Popen("cd /bench && setsid python3 fakesmtp.py > /bench/fakesmtp.out 2>&1 < /dev/null &", shell=True); time.sleep(1); run("postqueue -f"); time.sleep(3)
    result = apply(b, "/alertes", "alerts", **ALERTS)
    check("réglages d'alerte appliqués", result["ok"], result)
    since = time.time() - 1
    text = b.post("/alertes/essai", page="/alertes")[0]
    found = inbox(since)
    check("alerte d'essai reçue", text == 302 and found and "Essai des alertes" in subject(found[0]), [subject(m) for m in found])
    run("systemctl start spambuntu-ai.service"); collect(2)
    run("systemctl stop spambuntu-ai.service")
    since = time.time() - 1
    collect(1); time.sleep(1.5)
    check("un seul passage n'alerte pas", not inbox(since, 2))
    collect(1)
    found = inbox(since)
    check("service arrêté : alerte reçue", len(found) == 1 and subject(found[0]) == "[Spambuntu] Avertissement : Service « Analyse IA » arrêté", [subject(m) for m in found])
    collect(3); time.sleep(1.5)
    check("pas de répétition", len(inbox(since, 2)) == 1)
    check("problème visible dans la console", "Service « Analyse IA » arrêté" in b.get("/supervision")[1])
    run("systemctl start spambuntu-ai.service"); collect(2)
    found = inbox(since, count=2)
    check("retour à la normale reçu", len(found) == 2 and "Retour à la normale" in subject(found[-1]), [subject(m) for m in found])
    run("systemctl stop postfix.service")
    time.sleep(1.5); since = time.time()
    collect(2)
    found = inbox(since)
    check("Postfix arrêté : alerte remise directement au serveur final", len(found) == 1 and "Critique : Service « Postfix » arrêté" in subject(found[0]), [subject(m) for m in found])
    run("systemctl start postfix.service"); collect(2)
    check("puis retour à la normale", any("Retour à la normale" in subject(m) for m in inbox(since, count=2)))


class Syslog:
    """SIEM de test : longueur en tête, TCP ou TLS avec certificat client exigé."""
    def __init__(self, port, context=None):
        self.port, self.context, self.messages = port, context, []

    def start(self):
        self.sock = socket.create_server(("127.0.0.1", self.port), reuse_port=False)
        self.conns, self.readers, self.on = [], [], True
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while self.on:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.readers.append(threading.Thread(target=self.read, args=(c,), daemon=True)); self.readers[-1].start()

    def read(self, c):
        buffer = b""
        try:
            c = self.context.wrap_socket(c, server_side=True) if self.context else c
            self.conns.append(c)
            while True:
                data = c.recv(65536)
                if not data:
                    return
                buffer += data
                while b" " in buffer:
                    size, _, rest = buffer.partition(b" ")
                    if len(rest) < int(size):
                        break
                    self.messages.append(rest[:int(size)].decode()); buffer = rest[int(size):]
        except (OSError, ValueError):
            pass

    def stop(self):
        self.on = False
        self.sock.shutdown(socket.SHUT_RDWR)                # réveille accept() : sinon le noyau garde le port ouvert
        self.sock.close()
        for c in self.conns:
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        for reader in self.readers:                        # avant de fermer : sinon un lecteur en cours lirait le prochain descripteur du même numéro
            reader.join(5)
        for c in self.conns:
            c.close()

    def events(self):
        return [json.loads(m[m.index("{"):]) for m in list(self.messages)]


def siem():
    b, d = admin(), "/tmp/pki"
    shutil.rmtree(d, ignore_errors=True); os.makedirs(d)
    ec = "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes"
    run(f"cd {d} && openssl req -x509 {ec} -days 30 -subj /CN=AC -keyout ca.key -out ca.crt -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign && for n in server client; do "
        f"openssl req {ec} -subj /CN=$n -keyout $n.key -out $n.csr; printf 'subjectAltName=IP:127.0.0.1\\nauthorityKeyIdentifier=keyid\\n' > e; openssl x509 -req -in $n.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -extfile e -out $n.crt; done")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(f"{d}/server.crt", f"{d}/server.key"); context.load_verify_locations(f"{d}/ca.crt"); context.verify_mode = ssl.CERT_REQUIRED
    base = {"enabled": "on", "host": "127.0.0.1", "format": "json", "framing": "octet", "facility": "16", "streams": ["mail", "engines", "audit", "system"]}
    pem = lambda n: open(f"{d}/{n}").read()  # noqa: E731
    for name, port, server, extra in (("TCP", 6601, Syslog(6601), {"transport": "tcp"}),
                                      ("TLS avec certificat client", 6602, Syslog(6602, context), {"transport": "tls", "ca_pem": pem("ca.crt"), "client_cert": pem("client.crt"), "client_key": pem("client.key")})):
        server.start()
        result = apply(b, "/alertes/siem", "siem", **base, port=str(port), **extra)
        if not check(f"{name} : réglages appliqués", result["ok"], result):
            continue
        time.sleep(2)
        marks = []

        def traffic(count):
            for _ in range(count):
                marks.append(f"m{time.time_ns()}")
                run(["spambuntu-audit", "append"], input=json.dumps({"event": "siem.test", "actor": marks[-1]}))
        traffic(5); send(rcpt=f"siem{port}{int(time.time())}@exemple.fr", subject_=name)
        end = time.time() + 20
        while time.time() < end and not ({"mail", "audit"} <= {e["stream"] for e in server.events()} and len([e for e in server.events() if e.get("user") in marks]) >= 5):
            time.sleep(.3)
        check(f"{name} : décisions de courrier et audit reçus", {"mail", "audit"} <= {e["stream"] for e in server.events()}, {e["stream"] for e in server.events()})
        server.stop()
        traffic(15)
        time.sleep(3)
        live = b.get("/alertes/siem")[1]
        check(f"{name} : la coupure se voit dans la console", "Non connecté" in live)
        server.start()
        writer = threading.Thread(target=traffic, args=(15,)); writer.start(); writer.join()
        end = time.time() + 70
        while time.time() < end and len({e.get("user") for e in server.events()} & set(marks)) < len(marks):
            time.sleep(.5)
        time.sleep(2)
        got = [e.get("user") for e in server.events() if e.get("user") in marks]
        check(f"{name} : reprise sans perte ni doublon ({len(marks)} événements)", got == marks, (len(got), len(set(got)), len(marks)))
        numbers = [e["number"] for e in server.events() if e["stream"] == "audit"]
        check(f"{name} : numéros du journal d'audit continus", numbers == list(range(numbers[0], numbers[0] + len(numbers))), numbers[:60])
        r = b.post("/alertes/siem/essai", page="/alertes/siem")
        check(f"{name} : événement d'essai", any(e["type"] == "system.test" for e in server.events()))
        server.stop()
    check("CEF dans l'aperçu", "CEF:0|Spambuntu|" in b.get("/alertes/siem?exemple=cef")[1])
    result = apply(b, "/alertes/siem", "siem", **{**base, "port": "6602", "transport": "tcp", "enabled": ""}); time.sleep(1)
    check("désactivation : service arrêté sans être en panne", result["ok"] and any(s["unit"] == "spambuntu-siem.service" and s["state"] == "off" for s in json.loads(run("spambuntu-health status").stdout)["services"]))


def systeme():
    b = admin()
    s = json.loads(run("spambuntu-health status --fresh").stdout)
    check("services des manifestes tous en ordre", all(u["state"] in ("ok", "off") for u in s["services"]), [(u["unit"], u["state"], u["detail"]) for u in s["services"] if u["state"] not in ("ok", "off")])
    check("mesures plausibles", 0 < s["memory"]["percent"] < 100 and s["disks"] and s["host"]["cpus"], s["memory"])
    check("connexions vérifiées", s["external"] and all(e["state"] == "ok" for e in s["external"]), s["external"])
    check("certificats lus", {c["name"] for c in s["certificates"]} >= {"Console web", "Portail utilisateur"} and all(c["days"] for c in s["certificates"]), s["certificates"])
    pid = lambda: run("systemctl show --property=MainPID spambuntu-ai.service").stdout  # noqa: E731
    old = pid()
    b.post("/supervision/service", unit="spambuntu-ai.service")
    check("service redémarré depuis la console", pid() != old)
    check("unité étrangère refusée", "inconnu" in b.request("/supervision")[1] or b.post("/supervision/service", unit="cron.service")[0] == 302 and events("cron.service")[0]["detail"].get("refused"))
    collect(2)
    check("historique", "maintenant" in b.get("/supervision/historique")[1])
    check("journal de Rspamd lisible", "rspamd" in b.get("/supervision/journaux?service=rspamd.service")[1])
    status, _, headers = b.post("/supervision/diagnostic")
    status, data, _ = b.request(headers["Location"], raw=True)
    open("/tmp/diag.tar.gz", "wb").write(data)
    blob = b"".join(t.extractfile(m).read() for t in [tarfile.open("/tmp/diag.tar.gz")] for m in t if m.isfile())
    web = json.load(open("/etc/spambuntu/webui.json"))
    leaks = [n for n, v in (("clé de la console", web["secret_key"]), ("mot de passe", web["password_hash"]), ("clé du portail", open("/etc/spambuntu-portal/portal.key").read().strip()),
                            ("clé d'audit", open("/etc/spambuntu/secrets/audit.key").read().strip()), ("clé privée", "PRIVATE KEY-----\nM")) if v.encode() in blob]
    check(f"diagnostic téléchargé ({len(data)} octets), sans secret", status == 200 and len(blob) > 1000 and not leaks, leaks)
    for path in ("/supervision", "/supervision/file", "/supervision/journaux", "/supervision/machine", "/alertes", "/alertes/siem", "/sauvegarde", "/sauvegarde/restaurer", "/sauvegarde/planifier",
                 "/administrateurs", "/administrateurs/roles", "/administrateurs/acces", "/administrateurs/annuaire", "/administrateurs/jetons", "/audit", "/compte"):
        start = time.time(); status = b.get(path)[0]
        check(f"{path} répond", status == 200, f"{status}, {time.time() - start:.2f} s")
    page = b.post("/administrateurs/jetons", name="Zabbix", days="30", permissions=["system.read", "dashboard.read"])[1]
    token = re.search(r"spb_[\w-]+", page).group(0)
    for path in ("/api/v1/status", "/api/v1/stats", "/api/v1/threats"):
        status, text, _ = Browser().request(path, headers={"Authorization": f"Bearer {token}"})
        check(f"{path} avec un jeton", status == 200 and json.loads(text), text[:200])


PHRASE = "une phrase vraiment secrète"


def state():
    """Empreintes de la configuration sauvegardable (état propre à chaque machine exclu)."""
    sys.path.insert(0, "/opt/spambuntu/current/admin")
    import spambuntu_backup as backup
    out = {}
    for name, (data, mode, owner) in backup.collect().items():
        if name == "/etc/spambuntu/secrets/accounts.json":              # la dernière connexion change à chaque essai
            content = json.loads(data)
            for a in content["accounts"].values():
                a["last_login"] = a["last_ip"] = 0
            data = json.dumps(content, sort_keys=True).encode()
        out[name] = (hashlib.sha256(data).hexdigest()[:16], oct(mode), owner)
    return out


def export(path):
    b = admin()
    make(b, "sophie", "security")
    result = apply(b, "/alertes", "alerts", **{**ALERTS, "webhook": "on", "webhook_url": "https://hooks.exemple.test/secret-T0", "webhook_format": "slack"})
    check("réglages à sauvegarder", result["ok"], result)
    groups = ["mail", "sections", "ai", "dkim", "portal", "sandbox", "tls", "accounts", "system"]
    status, _, headers = b.post("/sauvegarde", page="/sauvegarde", passphrase=PHRASE, again=PHRASE, groups=groups)
    status, data, _ = b.request(headers["Location"], raw=True)
    check(f"sauvegarde téléchargée ({len(data)} octets)", status == 200 and data.startswith(b"SPAMBUNTU-BACKUP"))
    check("rien en clair", not any(x in data for x in (b"secret-T0", b"exemple.fr", b"sophie", b"PRIVATE")))
    open(path, "wb").write(data)
    json.dump(state(), open(path + ".json", "w"))


def upload(b, data, phrase):
    mark = "x7f3e2"
    fields = b"".join(f'--{mark}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode() for k, v in (("csrf_token", b.token()), ("passphrase", phrase)))
    body = fields + f'--{mark}\r\nContent-Disposition: form-data; name="file"; filename="s.sbk"\r\n\r\n'.encode() + data + f"\r\n--{mark}--\r\n".encode()
    return b.request("/sauvegarde/ouvrir", body, {"Content-Type": f"multipart/form-data; boundary={mark}"})


def restore(path):
    data, wanted = open(path, "rb").read(), {k: tuple(v) for k, v in json.load(open(path + ".json")).items()}
    b = admin()
    before = state()
    check("banc neuf : configuration différente au départ", before != wanted)
    status, text, _ = upload(b, data, "mauvaise phrase secrète")
    check("mauvaise phrase refusée", status == 422 and "Phrase secrète incorrecte" in text and state() == before)
    broken = bytearray(data); broken[len(data) // 2] ^= 1
    check("fichier abîmé refusé", upload(b, bytes(broken), PHRASE)[0] == 422)
    status, text, headers = upload(b, data, PHRASE)
    if not check("sauvegarde ouverte", status == 302, re.findall(r'role="alert"[^>]*>([^<]+)', text)):
        return
    ident = headers["Location"].rsplit("/", 1)[-1]
    text = b.get(headers["Location"])[1]
    items = re.findall(r'name="items" value="([^"]+)" data-row', text)
    check("aperçu du contenu", {"mail", "accounts", "section:alerts"} <= set(items), items)
    b.post(f"/sauvegarde/restaurer/{ident}", page=f"/sauvegarde/contenu/{ident}", items=items, confirm="on")
    status_path, end = "/var/lib/spambuntu/backup/user/restore-status.json", time.time() + 120
    while time.time() < end and json.load(open(status_path))["state"] in ("queued", "running"):
        time.sleep(.5)
    result = json.load(open(status_path))
    check("restauration terminée", result["state"] == "done", result)
    after = state()
    diff = {k: (wanted.get(k), after.get(k)) for k in {*wanted, *after} if wanted.get(k) != after.get(k)}
    check("configuration identique à l'originale", not diff, diff)
    time.sleep(8)
    end = time.time() + 30
    c = Browser()
    while time.time() < end:
        try:
            if c.login("sophie", OTHER)[0] == 302:
                break
        except OSError:
            pass
        time.sleep(1)
    check("connexion avec un compte restauré", c.get("/")[0] == 200)
    r = run("postfix check && rspamadm configtest && spambuntu-config apply")
    check("la configuration restaurée s'applique", r.returncode == 0, r.stdout + r.stderr)


def sauvegarde():
    """Sur place : sauvegarde planifiée, puis retour d'une copie faite avant une restauration."""
    b = admin()
    result = apply(b, "/sauvegarde/planifier", "backup", enabled="on", frequency="daily", weekday="6", hour="2", keep="3", target="local", sftp_port="22", passphrase=PHRASE)
    check("planification appliquée", result["ok"], result)
    for _ in range(4):
        run("spambuntu-backup scheduled --now"); time.sleep(1.1)
    listed = json.loads(run("spambuntu-backup list").stdout)
    check("sauvegardes planifiées, trois gardées", len(listed["planned"]) == 3 and listed["state"]["ok"], listed)
    check("rien à faire deux fois dans la même journée", "Rien à faire" in run("spambuntu-backup scheduled").stdout)
    secret = json.load(open("/etc/spambuntu/conf.d/backup.json"))
    check("phrase secrète hors de portée de la console", "passphrase" not in secret and PHRASE not in b.get("/sauvegarde/planifier")[1])


def sftp():
    """Copie vers un serveur SFTP (seulement si openssh-server est installé dans le banc)."""
    if not os.path.exists("/usr/sbin/sshd"):
        print("    ignoré : openssh-server absent du banc"); return
    def server():
        run(["pkill", "-f", "sshd -p 2222"]); time.sleep(.5); run(["/usr/sbin/sshd", "-p", "2222"]); time.sleep(.5)
    b = admin()
    os.makedirs("/run/sshd", exist_ok=True)
    run("id copies || useradd -m copies; mkdir -p ~copies/.ssh ~copies/depot; chown -R copies ~copies; chmod 700 ~copies/.ssh")
    server()
    form = dict(enabled="on", frequency="daily", weekday="6", hour="2", keep="2", target="sftp", sftp_host="127.0.0.1", sftp_port="2222", sftp_user="copies", sftp_path="depot", passphrase=PHRASE)
    status, text, _ = b.post("/sauvegarde/planifier", page="/sauvegarde/planifier", **form)
    wanted = run("ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub").stdout.split()[1]
    check("empreinte du serveur montrée avant tout envoi", status == 200 and wanted in text, wanted)
    host_key = re.search(r'name="sftp_host_key" value="([^"]+)"', text).group(1)
    public = re.search(r"(ssh-ed25519 \S+ spambuntu@\S+)<", text).group(1)
    result = apply(b, "/sauvegarde/planifier", "backup", **form, sftp_host_key=host_key)
    check("serveur accepté", result["ok"], result)
    first = json.loads(run("spambuntu-backup scheduled --now").stdout)
    check("clé pas encore installée : échec expliqué, copie locale gardée", not first["ok"] and "refuse la clé" in first["message"] and "copie locale" in first["message"], first)
    open("/home/copies/.ssh/authorized_keys", "w").write(public + "\n"); run("chown copies ~copies/.ssh/authorized_keys")
    for _ in range(3):
        last = json.loads(run("spambuntu-backup scheduled --now").stdout); time.sleep(1.1)
    remote = sorted(os.listdir("/home/copies/depot"))
    check("copies envoyées, deux gardées à distance, aucun fichier partiel", last["ok"] and len(remote) == 2 and all(n.endswith(".sbk") for n in remote), (last, remote))
    check("copie distante identique", open(f"/home/copies/depot/{remote[-1]}", "rb").read() == open(f"/var/lib/spambuntu/backup/planned/{remote[-1]}", "rb").read())
    run("rm /etc/ssh/ssh_host_ed25519_key*; ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/ssh_host_ed25519_key")
    server()
    last = json.loads(run("spambuntu-backup scheduled --now").stdout)
    check("clé du serveur changée : refus", not last["ok"] and "clé du serveur a changé" in last["message"], last)
    collect(1)
    check("échec signalé dans la console", "La dernière sauvegarde planifiée a échoué" in b.get("/supervision")[1] or "backup" not in json.load(open("/etc/spambuntu/conf.d/alerts.json"))["checks"])
    run(["pkill", "-f", "sshd -p 2222"])


STEPS = {"migration": migration, "roles": roles, "totp": totp, "sessions": sessions, "audit": audit, "file": file, "alertes": alertes, "siem": siem, "systeme": systeme, "sauvegarde": sauvegarde, "sftp": sftp, "blocage": blocage}

if __name__ == "__main__":
    args = sys.argv[1:]
    if args and args[0] in ("exporter", "restaurer"):
        {"exporter": export, "restaurer": restore}[args[0]](args[1])
    else:
        for name in args or list(STEPS):
            print(f"--- {name}", flush=True)
            try:
                STEPS[name]()
            except Exception as exc:  # noqa: BLE001 - une étape en panne n'empêche pas les suivantes
                import traceback
                traceback.print_exc()
                check(name, False, repr(exc))
    print(f"\n{sum(RESULTS)} contrôles réussis sur {len(RESULTS)}")
    sys.exit(0 if all(RESULTS) else 1)
