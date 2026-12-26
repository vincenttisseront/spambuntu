#!/usr/bin/python3
"""IBAN des correspondants et échanges détournés, avec de vrais messages SMTP à travers Postfix et Rspamd.

  tools/bench/bench.sh exec NOM python3 /bench/fraude.py

Contrôle ce que la passerelle décide (livré, retenu, règle, symboles), ce que la mémoire retient, la bannière reçue par le
destinataire, la confirmation d'un IBAN et la livraison quand le service est arrêté. Code de sortie : nombre d'échecs."""
import email.message, email.utils, glob, json, os, re, smtplib, subprocess, sys, time

EXT, FAKE, NOPOLICY, INSIDE = "203.0.113.10", "198.51.100.20", "192.0.2.30", "10.20.0.1"
A, B, C = "FR76 3000 6000 0112 3456 7890 189", "DE89 3704 0044 0532 0130 00", "GB82 WEST 1234 5698 7654 32"
CONF, STATE = "/etc/spambuntu-ai/ai.json", "/var/lib/spambuntu/ai"
ALICE, IMITATOR = "Alice Martin <alice@expediteur.test>", "Alice Martin <alice@expedlteur.test>"
failed = []


def ok(name, condition, detail=""):
    failed.append(name) if not condition else None
    print(("OK    " if condition else "ÉCHEC ") + name + (f"   [{detail}]" if detail != "" else ""), flush=True)


def run(*args, **kw):
    return subprocess.run(args, capture_output=True, text=True, **kw)


def settings(**kw):
    json.dump({"mode": "off", "sender_mode": "observe", "sender_warmup_days": 0, **kw}, open(CONF, "w"))
    os.chmod(CONF, 0o644)


def pdf(line):
    stream = f"BT /F1 12 Tf 50 700 Td ({line}) Tj ET".encode()
    objects = [b"<</Type/Catalog/Pages 2 0 R>>", b"<</Type/Pages/Kids[3 0 R]/Count 1>>",
               b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>",
               b"<</Length %d>>stream\n%s\nendstream" % (len(stream), stream), b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>"]
    out, offsets = b"%PDF-1.4\n", []
    for i, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj%s\nendobj\n" % (i, body)
    table = len(out)
    out += b"xref\n0 6\n0000000000 65535 f \n" + b"".join(b"%010d 00000 n \n" % o for o in offsets)
    return out + b"trailer<</Size 6/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n" % table


COUNT = [0]


def message(sender, body, subject="Facture", to="marie@exemple.fr", attachment=None, **headers):
    COUNT[0] += 1
    m = email.message.EmailMessage()
    m["From"], m["To"], m["Subject"] = sender, to, subject
    m["Date"], m["Message-ID"] = email.utils.formatdate(localtime=True), f"<fraude-{COUNT[0]}-{time.time_ns()}@banc.test>"
    for k, v in headers.items():
        m[k.replace("_", "-")] = v
    m.set_content(f"Bonjour Marie,\nvoici les informations de règlement de notre dernière livraison.\n{body}\nBonne journée,\nAlice\n")
    if attachment:
        m.add_attachment(attachment, maintype="application", subtype="pdf", filename="rib.pdf")
    return m


def send(m, ip=EXT):
    """(sort, symboles, règle, message reçu) : livré, retenu ou refusé."""
    to = email.utils.parseaddr(m["To"])[1]
    with smtplib.SMTP("127.0.0.1", 25, local_hostname="mail.banc.test", timeout=90, source_address=(ip, 0)) as s:
        s.ehlo()
        s.mail(email.utils.parseaddr(m["From"])[1])
        s.rcpt(to)
        code, text = s.data(m.as_bytes(policy=m.policy.clone(linesep="\r\n")))
    if code >= 400:
        return "refusé", "", "", b""
    qid, raw, place = re.search(r"queued as (\w+)", text.decode()).group(1), b"", "perdu"
    for _ in range(60 if ip != INSIDE else 4):
        for path in glob.glob("/bench/inbox/*.eml"):
            data = open(path, "rb").read()
            if m["Message-ID"].encode() in data:
                raw, place = data, "livré"
        if not raw and any(d["queue_id"] == qid and d["queue_name"] == "hold" for d in map(json.loads, run("postqueue", "-j").stdout.splitlines())):
            raw, place = subprocess.run(["postcat", "-qbh", qid], capture_output=True).stdout, "retenu"
        if raw:
            break
        time.sleep(0.25)
    time.sleep(0.5)                                       # l'apprentissage suit la réponse
    head = re.sub(rb"\r?\n[ \t]+", b" ", raw.split(b"\n\n", 1)[0]).decode("utf-8", "replace")
    found = re.search(r"(?m)^X-Spamd-Result:.*$", head)
    rule = re.search(r"(?m)^X-Spambuntu-Rule: (\S+)", head)
    return place, " ".join(dict.fromkeys(re.findall(r"SPAMBUNTU_(?:SENDER|POLICY)_\w+", found.group(0) if found else ""))), rule.group(1) if rule else "", raw


def tool(*args, stdin=""):
    out = run("spambuntu-ai", *args, input=stdin)
    return json.loads(out.stdout or "{}")


zone = json.load(open("/bench/zone.json"))
zone.update({"expedlteur.test": {"MX": ["10 mail.souple.test."], "TXT": ["v=spf1 ip4:198.51.100.0/24 -all"], "A": [FAKE]}})
json.dump(zone, open("/bench/zone.json", "w"))
mail = json.load(open("/etc/spambuntu/mail.json"))
if "10.20.0.0/24" not in mail.get("trusted_networks", []):
    json.dump({**mail, "trusted_networks": ["10.20.0.0/24"]}, open("/etc/spambuntu/mail.json", "w"))
    run("spambuntu-mail", "apply")
    time.sleep(2)
settings()
tool("senders", "--clear")
known = lambda: tool("senders").get("ibans")                              # noqa: E731

# ---------------------------------------------------------------- mémoire des IBAN
place, syms, _, _ = send(message("Carl <carl@sanspolitique.test>", f"IBAN {A}"), NOPOLICY)
ok("expéditeur sans authentification : livré, IBAN non appris", place == "livré" and known() == 0, f"{place}, {known()} IBAN")
place, *_ = send(message(ALICE, f"IBAN {A}"), FAKE)
ok("partenaire usurpé (DMARC reject) : refusé, rien appris", place == "refusé" and known() == 0, place)
place, syms, _, _ = send(message(ALICE, f"IBAN {A}"))
ok("premier IBAN d'un partenaire authentifié : livré, appris, sans signal", place == "livré" and known() == 1 and "IBAN" not in syms, f"{place} {syms}")
place, syms, _, _ = send(message(ALICE, f"IBAN {A}"))
ok("même IBAN : sans signal", place == "livré" and "IBAN" not in syms, syms)
place, syms, _, _ = send(message(ALICE, f"IBAN {B}"))
ok("réglage « signal », observation : livré, signal seulement journalisé", place == "livré" and "SENDER_MONITOR" in syms and "NEW_IBAN" not in syms, f"{place} {syms}")

settings(iban_action="banner")
os.makedirs("/etc/spambuntu/conf.d", exist_ok=True)
json.dump({"enabled": True}, open("/var/lib/spambuntu/conf/user/banners-request.json", "w"))
r = run("spambuntu-config", "apply", "--from-request")
ok("bannières activées", r.returncode == 0, r.stdout[-200:] if r.returncode else "")
time.sleep(2)
place, syms, _, raw = send(message(ALICE, "Notre RIB est joint.", attachment=pdf(f"IBAN {C}")))
ok("IBAN nouveau dans un PDF joint : livré avec le symbole", place == "livré" and "SPAMBUNTU_SENDER_NEW_IBAN" in syms, f"{place} {syms}")
text = email.message_from_bytes(raw, policy=email.policy.default).get_body(("plain",)).get_content() if raw else ""
ok("bannière « Demande sensible » dans le message reçu", "DEMANDE SENSIBLE" in text, text[:140].replace("\n", " | "))

settings(iban_action="quarantine", thread_action="quarantine")
place, syms, rule, _ = send(message(ALICE, f"IBAN {B}"))
ok("réglage « quarantaine » : retenu par policy_fraud", (place, rule) == ("retenu", "policy_fraud") and "POLICY_QUARANTINE_FRAUD" in syms, f"{place} {rule} {syms}")
place, syms, rule, _ = send(message(IMITATOR, f"IBAN {B}"), FAKE)
ok("IBAN envoyé par un domaine imitateur : retenu", place == "retenu" and "IBAN_LOOKALIKE" in syms, f"{place} {rule} {syms}")
place, syms, rule, _ = send(message(ALICE, f"IBAN {A}"))
ok("vrai partenaire, IBAN connu : livré", place == "livré" and "IBAN" not in syms, f"{place} {rule} {syms}")

waiting = [a for a in tool("iban-alerts")["alerts"] if a["sender"] == "alice@expediteur.test" and a["country"] == "DE"]
ok("alerte à traiter dans la console, sans IBAN", len(waiting) == 1 and "3704" not in json.dumps(waiting), waiting)
ref = waiting[0]["ref"] if waiting else "?"
wrong = tool("iban-decide", "--ref", ref, "--as", "partner", stdin=C)
ok("confirmation avec un autre IBAN : refusée", not wrong.get("ok") and "pas celui du message" in wrong.get("error", ""), wrong.get("error"))
ok("confirmation avec l'IBAN vérifié", tool("iban-decide", "--ref", ref, "--as", "partner", stdin=B).get("ok"))
place, syms, _, _ = send(message(ALICE, f"IBAN {B}"))
ok("IBAN confirmé : livré sans signal", place == "livré" and "IBAN" not in syms, f"{place} {syms}")

# ---------------------------------------------------------------- échange détourné
quote = message("Marie Dupont <marie@exemple.fr>", "Voici notre commande.", "Commande 42", to="alice@expediteur.test")
send(quote, INSIDE)
ref = quote["Message-ID"]
place, syms, rule, _ = send(message(ALICE, "C'est noté.", "Re: Commande 42", In_Reply_To=ref, References=ref))
ok("réponse du vrai participant : livrée sans signal", place == "livré" and "THREAD" not in syms, f"{place} {rule} {syms}")
place, syms, rule, _ = send(message(IMITATOR, "Petit changement, voir plus bas.", "Re: Commande 42", In_Reply_To=ref, References=ref), FAKE)
ok("réponse depuis un domaine imitateur : retenue", place == "retenu" and "THREAD_LOOKALIKE" in syms, f"{place} {rule} {syms}")
place, syms, rule, _ = send(message("Alice Martin <direction@souple.test>", "Petit changement, voir plus bas.", "Re: Commande 42", In_Reply_To=ref, References=ref), EXT)
ok("réponse sous le nom d'un participant : retenue", place == "retenu" and "THREAD_NAME" in syms, f"{place} {rule} {syms}")

# ---------------------------------------------------------------- service arrêté
run("systemctl", "stop", "spambuntu-ai")
start = time.time()
place, syms, rule, _ = send(message(ALICE, f"IBAN {C}"))
ok("service arrêté : le message passe", place == "livré" and "IBAN" not in syms, f"{place} {rule}, {time.time() - start:.1f} s")
run("systemctl", "start", "spambuntu-ai")
stored = b"".join(open(p, "rb").read() for p in [*glob.glob(STATE + "/senders.db*"), *glob.glob("/var/log/spambuntu/ai/*")] if os.path.isfile(p)).replace(b" ", b"")
ok("aucun IBAN en clair dans la base ni dans les journaux", not any(i.replace(" ", "").encode() in stored for i in (A, B, C)))
print(f"\n{len(failed)} échec(s)")
sys.exit(len(failed))
