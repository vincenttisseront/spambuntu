#!/usr/bin/python3
"""Banc du moteur de règles : chaque condition et chaque action avec un vrai message SMTP, à travers Postfix et Rspamd.

  tools/bench/bench.sh exec NOM python3 /bench/regles.py [conditions] [actions] [sortant] [fournies]

Remplace les règles du banc par des règles d'essai (chacune ne vise que le message qui porte son numéro dans « X-Cas »), envoie
les messages, puis compare le journal de Rspamd, les réponses SMTP et la boîte du serveur final à ce qui est attendu. Un module Lua de
banc (banc_regles.lua) insère des symboles d'essai (en-tête X-Symboles) et journalise les variables destinées à la réécriture.
"""
import base64, email.message, email.utils, glob, json, os, re, smtplib, subprocess, sys, time

sys.path[:0] = ["/opt/spambuntu/current/mail", "/opt/spambuntu/current/common"]
import spambuntu_logs as logs
import spambuntu_mail as mailcfg
import spambuntu_rules as rules

CONF, ZONE, LOG = "/etc/spambuntu/mail.json", "/bench/zone.json", "/var/log/rspamd/rspamd.log"
EXTERN, SOFT, NOPOLICY, INTERN = "203.0.113.10", "198.51.100.20", "192.0.2.30", "10.20.0.1"
LUA = r'''
local logger = require "rspamd_logger"
local names = {}
for _, a in ipairs({ "REJECT", "QUARANTINE", "TAG" }) do for _, e in ipairs({ "AUTH", "ATT", "URL", "REP" }) do names[#names + 1] = "SPAMBUNTU_POLICY_" .. a .. "_" .. e end end
for _, n in ipairs({ "SPAMBUNTU_USER_BLOCK", "SPAMBUNTU_USER_SAFE", "SPAMBUNTU_AI_BEC", "CLAM_VIRUS", "SPAMBUNTU_FIRST_CONTACT", "BANC_POINTS" }) do names[#names + 1] = n end
local id = rspamd_config:register_symbol({ name = "BANC_SYMBOLES", type = "callback", callback = function(task)
  for name in (task:get_header("X-Symboles") or ""):gmatch("[%w_]+") do task:insert_result(name, 1.0) end
end })
for _, n in ipairs(names) do pcall(function() rspamd_config:register_symbol({ name = n, type = "virtual", parent = id, score = n == "BANC_POINTS" and 9.0 or 0.0 }) end) end
rspamd_config:register_symbol({ name = "BANC_VARIABLES", type = "postfilter", priority = 30, flags = "ignore_passthrough", callback = function(task)
  local pool = task:get_mempool()
  for _, v in ipairs({ "spambuntu_strip", "spambuntu_banner", "spambuntu_subject_prefix" }) do
    local value = pool:get_variable(v)
    if value then logger.infox(task, "BANC %s %s=%s", task:get_message_id(), v, tostring(value)) end
  end
end })
'''


def install_lua():
    open("/etc/rspamd/spambuntu/banc_regles.lua", "w").write(LUA)
    loader = "/etc/rspamd/rspamd.local.lua"
    text = open(loader).read()
    if "banc_regles" not in text:
        open(loader, "w").write(text.replace('load("spambuntu_rules.lua")', 'load("banc_regles.lua")\nload("spambuntu_rules.lua")'))


def zone(**records):
    data = json.load(open(ZONE))
    data.update(records)
    json.dump(data, open(ZONE, "w"), indent=1)


def configure(inbound=(), outbound=(), lists=None, groups=(), networks=(), keep_defaults=False):
    cfg = json.load(open(CONF))
    base = rules.default_rules()
    cfg.update(rules=[*inbound, *base] if keep_defaults else [*inbound, base[0], *[r for r in base if r["id"] in ("inbound_safe", "inbound_notspam")]],
               rules_seen=[x[0] for x in rules.ADDED_RULES], rules_out=list(outbound), lists=lists or {"block": [], "safe": []}, trusted_networks=list(networks))
    json.dump(mailcfg.validate(cfg), open(CONF, "w"))
    os.makedirs("/etc/spambuntu/conf.d", exist_ok=True)
    json.dump({"groups": list(groups)}, open("/etc/spambuntu/conf.d/groups.json", "w"))
    out = subprocess.run(["spambuntu-mail", "apply"], capture_output=True, text=True)
    if out.returncode:
        sys.exit("configuration refusée : " + out.stderr)
    time.sleep(1)


def message(case, subject="Bonjour", body="Bonjour, voici le compte rendu de la réunion de ce matin. Bonne journée à tous.", sender="alice@expediteur.test", to="marie@exemple.fr",
            name="Alice", html=None, headers=(), files=()):
    m = email.message.EmailMessage()
    m["From"], m["To"], m["Subject"] = email.utils.formataddr((name, sender)), to, subject
    m["Date"], m["Message-ID"], m["X-Cas"] = email.utils.formatdate(localtime=True), f"<{case}.{time.time_ns()}@{sender.split('@')[1]}>", case
    for k, v in headers:
        m[k] = v
    m.set_content(body)
    if html:
        m.add_alternative(html, subtype="html")
    for fname, kind, data in files:
        main, sub = kind.split("/")
        m.add_attachment(data, maintype=main, subtype=sub, filename=fname)
    return m


def send(m, ip=EXTERN, helo="mail.expediteur.test", env=None, to=("marie@exemple.fr",), raw=None):
    env = env or email.utils.parseaddr(str(m["From"]))[1]
    try:
        with smtplib.SMTP("127.0.0.1", 25, local_hostname=helo, timeout=60, source_address=(ip, 0)) as s:
            s.ehlo(); s.mail(env)
            for r in to:
                code, text = s.rcpt(r)
                if code >= 400:
                    return f"{code} {text.decode()}"
            code, text = s.data(raw or m.as_bytes())
            return f"{code} {text.decode(errors='replace')}"
    except smtplib.SMTPException as exc:
        return str(exc)


def record(m, wait=8):
    ident = str(m["Message-ID"]).strip("<>")
    for _ in range(wait * 10):
        for line in reversed(open(LOG, errors="replace").readlines()):
            if ident in line and "rspamd_task_write_log" in line:
                return logs.parse_line(line)
        time.sleep(.1)
    return None


def delivered(m, wait=3):
    ident = str(m["Message-ID"])
    for _ in range(wait * 10):
        for path in glob.glob("/bench/inbox/*.eml"):
            text = open(path, "rb").read()
            if ident.encode() in text and os.path.exists(path[:-3] + "json"):
                try:
                    return json.load(open(path[:-3] + "json")), text.decode("utf-8", "replace")
                except ValueError:
                    pass
        time.sleep(.1)
    return None, ""


def variables(m):
    ident = str(m["Message-ID"]).strip("<>")
    return dict(re.findall(r"BANC \S+ (\w+)=(.*)", "\n".join(line for line in open(LOG, errors="replace") if ident in line and " BANC " in line)))


RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append(ok)
    print(("ok     " if ok else "ÉCHEC  ") + name + ("" if ok else f"  -> {detail}"), flush=True)


def cond(field, op, value, **more):
    return {"field": field, "op": op, "value": value, **more}


def rule(n, conditions, disposition="continue", folder="", **more):
    return rules._rule(n, f"Essai {n}", [cond("header", "equals", n, name="X-Cas"), *conditions], disposition, folder=folder, **more)


def signed(m, arc=False, tamper=False):
    """Signature DKIM (ou ARC) faite avec une clé publiée dans la zone du banc."""
    import dkim
    if not os.path.exists("/bench/dkim.pem"):
        subprocess.run(["openssl", "genrsa", "-out", "/bench/dkim.pem", "2048"], check=True, capture_output=True)
        pub = subprocess.run(["openssl", "rsa", "-in", "/bench/dkim.pem", "-pubout", "-outform", "DER"], check=True, capture_output=True).stdout
        zone(**{"banc._domainkey.expediteur.test": {"TXT": ["v=DKIM1; k=rsa; p=" + base64.b64encode(pub).decode()]}})
    raw, key = m.as_bytes(), open("/bench/dkim.pem", "rb").read()
    if arc:
        head = b"Authentication-Results: relais.test; spf=pass smtp.mailfrom=expediteur.test\r\n"
        raw = b"".join(dkim.arc_sign(head + raw, b"banc", b"expediteur.test", key, b"relais.test")) + head + raw
    else:
        raw = dkim.sign(raw, b"banc", b"expediteur.test", key, include_headers=[b"From", b"To", b"Subject"]) + raw
    return raw.replace(b"compte rendu", b"compte falsifi") if tamper else raw


EXE = b"MZ\x90\x00" + b"\0" * 60 + b"This program cannot be run in DOS mode" + b"\0" * 200
IBANS = "Virement sur FR76 3000 6000 0112 3456 7890 189 ou DE89370400440532013000."


def zipped():
    import io, zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("dossier/lancer.js", "WScript.Echo('banc')")
    return buf.getvalue()


def conditions():
    now = time.localtime()
    today, other = rules.fields.DAYS[now.tm_wday][0], rules.fields.DAYS[(now.tm_wday + 3) % 7][0]
    zone(**{f"{'.'.join(reversed(ip.split('.')))}.asn.rspamd.com": {"TXT": [f"6450{i}|{ip}/24|{cc}|ripencc|"]} for i, (ip, cc) in enumerate(((EXTERN, "FR"), (SOFT, "RU")))})
    lists = {"block": [], "safe": [], "named": [
        {"id": "domaines", "name": "Domaines", "kind": "domains", "entries": ["expediteur.test", {"value": "souple.test", "expires": "2020-01-01"}]},
        {"id": "relais", "name": "Relais", "kind": "ip", "entries": ["203.0.113.0/28"]},
        {"id": "mots", "name": "Mots", "kind": "words", "entries": ["virement urgent", "rib"]}]}
    groups = [{"id": "compta", "name": "Comptabilité", "members": ["marie@exemple.fr"]}, {"id": "partenaires", "name": "Partenaires", "members": ["expediteur.test"]}]
    # (condition, message où elle est vraie, message où elle est fausse) ; un message : (arguments de message(), arguments de send())
    links = {"html": '<p>Voir <a href="https://www.pirate.test/a">ici</a> et <a href="https://bit.example/b">là</a></p>'}
    jpg, exe, arch = ("photo.jpg", "image/jpeg", b"\xff\xd8\xff" + b"0" * 3000), ("facture.pdf.exe", "application/octet-stream", EXE), ("docs.zip", "application/zip", zipped())
    # Rspamd estime la langue et s'adapte au courrier reçu : seul un alphabet propre à une langue donne un essai répétable.
    russian = {"body": "Уважаемые коллеги, мы получили ваш заказ и обработаем его в ближайшее время. Если у вас есть вопросы, пожалуйста, свяжитесь с нами."}
    soft = {"ip": SOFT, "helo": "mail.souple.test"}
    cases = [
        (cond("spam", ">=", 40), ({"headers": [("X-Symboles", "BANC_POINTS")]}, {}), ({}, {})),
        (cond("malware", ">=", 50), ({"headers": [("X-Symboles", "CLAM_VIRUS")]}, {}), ({}, {})),
        (cond("score", ">=", 7), ({"headers": [("X-Symboles", "BANC_POINTS")]}, {}), ({}, {})),
        (cond("sender", "ends_with", "@expediteur.test"), ({}, {}), ({"sender": "x@souple.test"}, soft)),
        (cond("from_addr", "equals", "alice@expediteur.test"), ({}, {}), ({"sender": "bob@expediteur.test"}, {})),
        (cond("env_from", "starts_with", "bounce"), ({}, {"env": "bounce@expediteur.test"}), ({}, {})),
        (cond("from_name", "contains", "direction generale"), ({"name": "Direction Générale"}, {}), ({}, {})),
        (cond("sender_group", "in", "partenaires"), ({}, {}), ({"sender": "x@souple.test"}, soft)),
        (cond("sender", "in_list", "domaines"), ({}, {}), ({"sender": "x@souple.test"}, soft)),
        (cond("recipient", "equals", "marie@exemple.fr"), ({}, {}), ({}, {"to": ("paul@exemple.fr",)})),
        (cond("recipient_group", "in", "compta"), ({}, {}), ({}, {"to": ("paul@exemple.fr",)})),
        (cond("rcpt_count", ">=", 2), ({}, {"to": ("marie@exemple.fr", "paul@exemple.fr")}), ({}, {})),
        (cond("ip", "in", ["203.0.113.0/24"]), ({}, {}), ({"sender": "x@souple.test"}, soft)),
        (cond("ip", "in_list", "relais"), ({}, {}), ({"sender": "x@souple.test"}, soft)),
        (cond("country", "in", ["RU"]), ({"sender": "x@souple.test"}, soft), ({}, {})),
        (cond("country", "in", ["FR"], **{"not": True}), ({"sender": "x@souple.test"}, soft), ({"sender": "x@sanspolitique.test"}, {"ip": NOPOLICY})),
        (cond("hostname", "ends_with", ".souple.test"), ({"sender": "x@souple.test"}, soft), ({}, {})),
        (cond("helo", "contains", "etrange"), ({}, {"helo": "etrange.expediteur.test"}), ({}, {})),
        (cond("spf", "in", ["pass"]), ({}, {}), ({}, {"ip": NOPOLICY})),
        (cond("spf", "in", ["fail"]), ({}, {"ip": NOPOLICY}), ({}, {})),
        (cond("spf", "in", ["none"]), ({"sender": "x@sanspolitique.test"}, {"ip": NOPOLICY}), ({}, {})),
        (cond("dkim", "in", ["pass"]), ({}, {"sign": {}}), ({}, {})),
        (cond("dkim", "in", ["fail"]), ({}, {"sign": {"tamper": True}}), ({}, {"sign": {}})),
        (cond("dkim", "in", ["none"]), ({}, {}), ({}, {"sign": {}})),
        (cond("dmarc", "in", ["reject"]), ({}, {"ip": NOPOLICY}), ({}, {})),
        (cond("dmarc", "in", ["pass"]), ({}, {}), ({}, {"ip": NOPOLICY})),
        (cond("dmarc", "in", ["none"]), ({"sender": "x@sanspolitique.test"}, {"ip": NOPOLICY}), ({}, {})),
        (cond("dmarc_reject", "is", True), ({}, {"ip": NOPOLICY}), ({}, {})),
        (cond("arc", "in", ["pass"]), ({}, {"sign": {"arc": True}}), ({}, {})),
        (cond("arc", "in", ["none"]), ({}, {}), ({}, {"sign": {"arc": True}})),
        (cond("subject", "contains", "facture impayee"), ({"subject": "Relance : FACTURE Impayée"}, {}), ({}, {})),
        (cond("subject", "regex", r"dossier n° ?\d{4}"), ({"subject": "Dossier N°1234"}, {}), ({"subject": "Dossier N°12"}, {})),
        (cond("subject", "in_list", "mots"), ({"subject": "Votre RIB"}, {}), ({"subject": "Distribution"}, {})),
        (cond("body", "contains", "relevé de compte"), ({"body": "Voici votre RELEVÉ\nde compte du mois."}, {}), ({}, {})),
        (cond("body", "in_list", "mots"), ({"body": "C'est un virement urgent."}, {}), ({}, {})),
        (cond("body", "contains", "compte bloqué"), ({"html": "<p>Votre <b>compte</b> <span>bloqu&eacute;</span></p>"}, {}), ({}, {})),
        (cond("header", "contains", "outlook", name="X-Mailer"), ({"headers": [("X-Mailer", "Microsoft Outlook 16.0")]}, {}), ({}, {})),
        (cond("header", "exists", "", name="List-Id"), ({"headers": [("List-Id", "<liste.expediteur.test>")]}, {}), ({}, {})),
        (cond("language", "in", ["ru", "uk", "bg"]), (russian, {}), ({}, {})),
        (cond("size", ">=", 1), ({"files": [("gros.bin", "application/octet-stream", os.urandom(900000))]}, {}), ({}, {})),
        (cond("sensitive", "found", {"types": ["iban"], "min": 2}), ({"body": IBANS}, {}), ({"body": IBANS.replace("189", "188")}, {})),
        (cond("sensitive", "found", {"types": ["card"], "min": 1}), ({"body": "CB 4111 1111 1111 1111"}, {}), ({"body": "CB 4111 1111 1111 1112"}, {})),
        (cond("sensitive", "found", {"types": ["nir"], "min": 1}), ({"body": "NIR 2 55 08 14 168 025 38"}, {}), ({"body": "NIR 2 55 08 14 168 025 39"}, {})),
        (cond("sensitive", "found", {"types": ["custom"], "min": 2, "pattern": r"\bREF-\d{4}\b"}), ({"body": "REF-1234 et REF-5678"}, {}), ({"body": "REF-1234 et REF-1234"}, {})),
        (cond("att_present", "is", True), ({"files": [jpg]}, {}), ({}, {})),
        (cond("att_count", ">=", 2), ({"files": [jpg, arch]}, {}), ({"files": [jpg]}, {})),
        (cond("att_name", "contains", "facture"), ({"files": [exe]}, {}), ({"files": [jpg]}, {})),
        (cond("att_ext", "in", ["exe"]), ({"files": [exe]}, {}), ({"files": [jpg]}, {})),
        (cond("att_ext", "in", ["js"]), ({"files": [arch]}, {}), ({"files": [exe]}, {})),
        (cond("att_type", "starts_with", "image/"), ({"files": [jpg]}, {}), ({"files": [arch]}, {})),
        (cond("att_size", ">=", 0.5), ({"files": [("gros.bin", "application/octet-stream", os.urandom(600000))]}, {}), ({"files": [jpg]}, {})),
        (cond("url_domain", "ends_with", "pirate.test"), (links, {}), ({}, {})),
        (cond("url_count", ">=", 2), (links, {}), ({}, {})),
        (cond("verdict", "in", ["any_malware"]), ({"headers": [("X-Symboles", "CLAM_VIRUS")]}, {}), ({}, {})),
        (cond("verdict", "in", ["ai_bec"]), ({"headers": [("X-Symboles", "SPAMBUNTU_AI_BEC")]}, {}), ({}, {})),
        (cond("policy", "in", ["quarantine_att"]), ({"headers": [("X-Symboles", "SPAMBUNTU_POLICY_QUARANTINE_ATT")]}, {}), ({}, {})),
        (cond("symbol", "present", "R_SPF_ALLOW"), ({}, {}), ({}, {"ip": NOPOLICY})),
        (cond("first_contact", "is", True), ({"headers": [("X-Symboles", "SPAMBUNTU_FIRST_CONTACT")]}, {}), ({}, {})),
        (cond("schedule", "in", {"days": [today], "start": "00:00", "end": "00:00"}), ({}, {}), None),
        (cond("schedule", "in", {"days": [other], "start": "00:00", "end": "00:00"}), None, ({}, {})),
        ({"match": "any", "conditions": [cond("subject", "contains", "alpha"), cond("subject", "contains", "beta")]}, ({"subject": "beta"}, {}), ({"subject": "gamma"}, {})),
    ]
    configure([rule(f"cas_{i:02d}", [c]) for i, (c, _, _) in enumerate(cases)], lists=lists, groups=groups)
    try:
        import authres  # noqa: F401 - requis par python3-dkim pour signer ARC
        has_arc = True
    except ImportError:
        has_arc = False
        print("ignoré ARC « chaîne valide » : python3-authres absent du banc (pip download authres, puis copier authres/ dans /bench)")
    for i, (c, yes, no) in enumerate(cases):
        name = f"cas_{i:02d}"
        for wanted, spec in ((True, yes), (False, no)):
            if spec is None or (spec[1].get("sign", None) or {}).get("arc") and not has_arc:
                continue
            m = message(name, **spec[0])
            options = dict(spec[1])
            sign = options.pop("sign", None)
            answer = send(m, raw=signed(m, **sign) if sign is not None else None, **options)
            r = record(m)
            got = bool(r) and name in r["rules_with"]
            check(f"{rules.describe_block(c)}  [{'vraie' if wanted else 'fausse'}]", r is not None and got == wanted,
                  f"{answer} {[s['name'] for s in r['sym_all']] if r else 'pas de journal'}")


def actions():
    extra = {"subject_prefix": "[EXTERNE]", "banner": "externe", "strip": ["exe"], "bcc": ["archives@exemple.fr"], "remove_headers": ["X-Mailer"]}
    configure([
        rule("a_plus", [], "continue", headers=[{"name": "X-Classe", "value": "essai"}], **extra), rule("a_livrer", [], "deliver"), rule("a_marquer", [], "tag"),
        rule("a_quar", [], "quarantine", folder="Essai Été", user_access=True, notify=["secu@exemple.fr"], bcc=["archives@exemple.fr"]),
        rule("a_rejeter", [], "reject", message="Pièce jointe refusée, écrivez à postmaster"), rule("a_differer", [], "defer", message="Réessayez dans une heure"),
        rule("a_supprimer", [], "discard"), rule("a_rediriger", [], "redirect", redirect=["secu@exemple.fr"]),
        rule("a_observer", [], "reject", observe=True), rule("a_copier", [], "deliver", bcc=["archives@exemple.fr"])])
    if os.path.exists("/var/lib/spambuntu/mail/rules-notify.json"):              # un essai précédent retarderait l'alerte de quinze minutes
        os.unlink("/var/lib/spambuntu/mail/rules-notify.json")
    m = message("a_plus", headers=[("X-Mailer", "Essai"), ("X-Classe", "falsifié")], files=[("a.exe", "application/octet-stream", EXE), ("a.jpg", "image/jpeg", b"\xff\xd8\xff" + b"0" * 900)])
    answer = send(m); r = record(m); info, text = delivered(m); found = variables(m)
    check("Poursuivre : en-tête ajouté, l'original remplacé", answer.startswith("250") and "X-Classe: essai" in text and "falsifi" not in text, text[:600])
    check("Poursuivre : en-tête retiré", "X-Mailer" not in text, text[:600])
    check("Poursuivre : décision laissée à la suite", r and r["rule"] == "inbound_notspam" and r["rules_with"] == ["a_plus"], r and r["rule"])
    check("Copie cachée : livrée aux deux", info and sorted(info["to"]) == ["archives@exemple.fr", "marie@exemple.fr"] and "archives" not in text, info)
    import hashlib
    check("Réécriture : préfixe, bannière et empreinte transmis", found.get("spambuntu_subject_prefix") == "[EXTERNE]" and found.get("spambuntu_banner") == "externe"
          and json.loads(found.get("spambuntu_strip", "[]")) == [hashlib.sha256(EXE).hexdigest()], found)
    m = message("a_livrer", headers=[("X-Symboles", "BANC_POINTS BANC_POINTS")]); send(m); r = record(m); info, text = delivered(m)
    check("Livrer, malgré le score", info is not None and "X-Spambuntu-Rule: a_livrer" in text and "X-Spam: Yes" not in text, r)
    m = message("a_marquer"); send(m); info, text = delivered(m)
    check("Marquer", "X-Spam: Yes" in text, text[:400])
    m = message("a_quar"); answer = send(m); r = record(m); info, _ = delivered(m, 1)
    held = json.loads(subprocess.run(["spambuntu-quarantine", "list"], capture_output=True, text=True).stdout)["messages"]
    item = next((x for x in held if x["id"] == r["qid"]), {})
    check("Quarantaine : retenu, dossier et accès lus", info is None and item.get("folder_name") == "Essai Été" and item.get("class") == "user" and r["folder"] == "essai_ete", (answer, item))
    check("Quarantaine : pas de copie cachée", item.get("recipients") == ["marie@exemple.fr"], item)
    m = message("a_rejeter"); answer = send(m); check("Rejeter avec message", answer == "554 5.7.1 Piece jointe refusee, ecrivez a postmaster", answer)
    m = message("a_differer"); answer = send(m); check("Différer", answer == "451 4.7.1 Reessayez dans une heure", answer)
    m = message("a_supprimer"); answer = send(m); r = record(m); info, _ = delivered(m, 1)
    check("Supprimer sans prévenir", answer.startswith("250") and info is None and r["effect"] == "discard" and r["category"] == "rejected"
          and r["qid"] not in subprocess.run(["postqueue", "-p"], capture_output=True, text=True).stdout, (answer, r["effect"], info))
    m = message("a_rediriger"); answer = send(m, to=("marie@exemple.fr", "paul@exemple.fr")); info, text = delivered(m)
    check("Rediriger", info and info["to"] == ["secu@exemple.fr"] and "X-Spambuntu-Loop:" in text, info)
    mark = re.search(r"X-Spambuntu-Loop: (\w+)", text)[1]
    again = message("a_rediriger"); again.replace_header("Message-ID", str(m["Message-ID"])); again.replace_header("Date", str(m["Date"])); again["X-Spambuntu-Loop"] = mark
    send(again); time.sleep(1.5)
    got = [json.load(open(p[:-3] + "json"))["to"] for p in glob.glob("/bench/inbox/*.eml") if str(m["Message-ID"]) in open(p, errors="replace").read()]
    check("Redirection : le message qui revient n'est pas redirigé une deuxième fois", sorted(got) == [["marie@exemple.fr"], ["secu@exemple.fr"]], got)
    forged = message("a_rediriger", headers=[("X-Spambuntu-Loop", "0" * 40)]); send(forged); info, _ = delivered(forged)
    check("Redirection : une marque fabriquée ne l'empêche pas", info and info["to"] == ["secu@exemple.fr"], info)
    m = message("a_observer"); answer = send(m); r = record(m)
    check("Observation : comptée, sans effet", answer.startswith("250") and r["rules_watched"] == ["a_observer"] and r["rule"] == "inbound_notspam", (answer, r["rules_watched"]))
    subprocess.run(["spambuntu-rules-notify", "run"], check=False)
    m = message("a_quar"); send(m); record(m)
    before = len(glob.glob("/bench/inbox/*.eml"))
    out = subprocess.run(["spambuntu-rules-notify", "run"], capture_output=True, text=True)
    time.sleep(1.5)
    mails = [open(p, errors="replace").read() for p in sorted(glob.glob("/bench/inbox/*.eml"))[before:]]
    check("Prévenir l'administrateur", any("[Spambuntu]" in t and "To: secu@exemple.fr" in t for t in mails) and not any("X-Spambuntu-Rule" in t for t in mails), (out.stdout, out.stderr, mails))


def outbound():
    out_rules = [t[3] for t in rules.OUTBOUND_TEMPLATES]
    active = [{k: v for k, v in r.items() if k != "observe"} for r in out_rules]
    to = ("client@exemple.fr",)
    configure(networks=["10.20.0.0/24"])
    m = message("s_1", sender="marie@exemple.fr", body="Carte 4111 1111 1111 1111", headers=[("X-Symboles", "CLAM_VIRUS")])
    answer = send(m, ip=INTERN, to=to); r = record(m); info, text = delivered(m)
    check("Sortant sans règle : rien ne change", answer.startswith("250") and info and r["rule"] == "" and "X-Spambuntu" not in text, (answer, r))
    configure(outbound=out_rules, networks=["10.20.0.0/24"])
    m = message("s_2", sender="marie@exemple.fr", body="Carte 4111 1111 1111 1111"); answer = send(m, ip=INTERN, to=to); r = record(m); info, text = delivered(m)
    check("Sortant, modèles en observation : comptés, livrés", info and r["rules_watched"] == ["outbound_sensitive"], (answer, r["rules_watched"]))
    configure(outbound=active, networks=["10.20.0.0/24"])
    for name, kwargs, wanted in (("carte bancaire", {"body": "Carte 4111 1111 1111 1111"}, "outbound_sensitive"), ("virus", {"headers": [("X-Symboles", "CLAM_VIRUS")]}, "outbound_virus"),
                                 ("spam", {"headers": [("X-Symboles", "BANC_POINTS")]}, "outbound_spam"), ("ordinaire", {}, "")):
        m = message("s_3", sender="marie@exemple.fr", **kwargs); answer = send(m, ip=INTERN, to=to); r = record(m); info, _ = delivered(m, 2)
        check(f"Sortant actif, {name}", r["rule"] == wanted and (info is None) == bool(wanted), (answer, r["rule"], r["action"], info))
    m = message("s_4", body="Carte 4111 1111 1111 1111"); send(m); r = record(m)
    check("Un message entrant n'est pas jugé par les règles sortantes", r["rule"] == "inbound_notspam", r["rule"])
    m = message("s_5", sender="quarantaine@exemple.fr", body="Carte 4111 1111 1111 1111")
    subprocess.run(["/usr/sbin/sendmail", "-i", "-f", "quarantaine@exemple.fr", "--", "marie@exemple.fr"], input=m.as_bytes(), check=True)
    r = record(m); info, text = delivered(m)
    check("Message de la passerelle (sendmail) : jamais évalué", info and (r is None or r["rule"] == "") and "X-Spambuntu" not in text, r)


def provided():
    configure(keep_defaults=True)
    for symbol, wanted, code in (("SPAMBUNTU_POLICY_REJECT_ATT CLAM_VIRUS", "policy_reject", "554"), ("SPAMBUNTU_POLICY_QUARANTINE_AUTH", "policy_auth", "250"),
                                 ("SPAMBUNTU_POLICY_QUARANTINE_ATT", "policy_att", "250"), ("SPAMBUNTU_POLICY_QUARANTINE_URL", "policy_url", "250"),
                                 ("SPAMBUNTU_POLICY_QUARANTINE_REP", "policy_rep", "250"), ("SPAMBUNTU_POLICY_TAG_REP", "policy_tag", "250"), ("SPAMBUNTU_USER_BLOCK", "user_block", "250"),
                                 ("SPAMBUNTU_USER_SAFE BANC_POINTS", "user_safe", "250"), ("SPAMBUNTU_USER_SAFE CLAM_VIRUS", "inbound_malware", "250"), ("", "inbound_notspam", "250")):
        m = message("fournie", headers=[("X-Symboles", symbol)] if symbol else ()); answer = send(m); r = record(m)
        check(f"{symbol or 'aucun symbole'} -> {wanted}", r["rule"] == wanted and answer.startswith(code), (answer, r["rule"]))
    held = json.loads(subprocess.run(["spambuntu-quarantine", "list"], capture_output=True, text=True).stdout)["messages"]
    access = {x["rule"]: (x["folder_name"], x["class"]) for x in held}
    check("Dossiers des politiques", access.get("policy_att") == ("Pièces jointes", "admin") and access.get("policy_auth") == ("Authentification", "admin")
          and access.get("user_block") == ("Bloqués par l'utilisateur", "user"), access)


if __name__ == "__main__":
    backup = open(CONF).read()
    install_lua()
    subprocess.run(["systemctl", "restart", "rspamd"], check=True)
    try:
        wanted = sys.argv[1:] or ["conditions", "actions", "sortant", "fournies"]
        for name, step in (("conditions", conditions), ("actions", actions), ("sortant", outbound), ("fournies", provided)):
            if name in wanted:
                print(f"--- {name}")
                step()
    finally:
        open(CONF, "w").write(backup)
        subprocess.run(["spambuntu-mail", "apply"], check=False, capture_output=True)
    print(f"{sum(RESULTS)} réussis, {len(RESULTS) - sum(RESULTS)} échec(s)")
    sys.exit(0 if all(RESULTS) else 1)
