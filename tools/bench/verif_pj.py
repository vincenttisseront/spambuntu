#!/usr/bin/env python3
"""Pièces jointes, ClamAV et YARA : sort réel de messages d'essai, à lancer DANS un banc (Rspamd, filed et clamd réels).

  tools/bench/bench.sh exec NOM python3 /bench/verif_pj.py

Modifie les réglages « attachments » et « antivirus » du banc par le même chemin que la console, puis les remet à leur
valeur par défaut. Ajoute les règles policy_* si le moteur de règles du banc ne les a pas."""
import glob, hashlib, json, re, subprocess, sys, tempfile, time
from pathlib import Path

sys.path[:0] = ["/bench", "/opt/spambuntu/current/mail"]
import filesamples as s
import spambuntu_rules as rulescfg

EXT, OTHER, INSIDE = "203.0.113.10", "198.51.100.20", "10.20.0.1"
USER = Path("/var/lib/spambuntu/conf/user")
FAILED = []


def sh(command):
    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout.strip()


def conf(section, **changes):
    current = json.loads(sh(f"spambuntu-config show {section}"))
    for key, value in changes.items():
        current[key] = {**current[key], **value} if isinstance(value, dict) else value
    (USER / f"{section}-request.json").write_text(json.dumps(current))
    sh("systemctl start spambuntu-config-apply.service")
    status = json.loads((USER / f"{section}-status.json").read_text())
    if not status["ok"]:
        sys.exit(f"{section} : {status['message']}")
    sh("redis-cli --scan --pattern 'rs_clamav_*' | xargs -r redis-cli del")       # résultats de ClamAV gardés 30 min par Rspamd


def held():
    lines = [json.loads(line) for line in sh("postqueue -j").splitlines()]
    return {q["queue_id"] for q in lines if q["queue_name"] == "hold"}


def check(label, expected, symbols, raw, ip=EXT, sender="alice@expediteur.test", to="marie@exemple.fr"):
    """`expected` : sort attendu ; `symbols` : symboles qui doivent figurer dans l'analyse (précédés de « ! » : absents)."""
    before, queue, started = len(glob.glob("/bench/inbox/*.eml")), held(), time.monotonic()
    command = ["python3", "/bench/send.py", "--ip", ip, "--from", sender, *(x for a in to.split(",") for x in ("--to", a))]
    answer = json.loads(subprocess.run(command, input=raw, capture_output=True).stdout)
    ms, final = (time.monotonic() - started) * 1000, answer.get("data", answer.get("error", ""))
    head, fate = "", "rejeté" if final.startswith("5") else "différé"
    for _ in range(40):
        new = held() - queue
        if new:
            head, fate = sh(f"postcat -qh {new.pop()}"), "quarantaine"
        elif len(glob.glob("/bench/inbox/*.eml")) > before:
            head = open(sorted(glob.glob("/bench/inbox/*.eml"))[-1], errors="replace").read().split("\n\n", 1)[0]
            fate = "marqué" if re.search(r"^X-Spam: Yes", head, re.M) else "livré"
        elif fate == "différé":
            time.sleep(.1)
            continue
        break
    found = set(re.findall(r"SPAMBUNTU_\w+", head))
    wrong = [x for x in symbols.split() if (x.lstrip("!") in {n.removeprefix("SPAMBUNTU_") for n in found}) == x.startswith("!")] if fate != "rejeté" else []
    good = fate == expected and not wrong
    if not good:
        FAILED.append(label)
    print(f"{'ok ' if good else 'NON'} {label:52} {fate:12} {ms:5.0f} ms{'' if good else f'   attendu : {expected} {wrong} {sorted(found)}'}")


def seven(files, *options):
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "i").mkdir()
        for name, data in files.items():
            (Path(tmp) / "i" / name).write_bytes(data)
        subprocess.run(["7z", "a", "-bd", *options, "../o.7z", "."], cwd=f"{tmp}/i", check=True, capture_output=True)
        return (Path(tmp) / "o.7z").read_bytes()


def ensure_policy_rules():
    path = Path("/etc/spambuntu/mail.json")
    data = json.loads(path.read_text())
    if "SPAMBUNTU_POLICY_QUARANTINE_ATT" in Path("/etc/rspamd/local.d/spambuntu-rules.json").read_text():
        return
    rules = data.get("rules") or rulescfg.default_rules()
    rule = lambda name, symbol, action, **kw: rulescfg._rule(name, name, [{"field": "symbol", "op": "present", "value": symbol}], action, **kw)
    rules[1:1] = [rule("policy_reject", "SPAMBUNTU_POLICY_REJECT_ATT", "reject")]
    rules[3:3] = [rule("policy_att", "SPAMBUNTU_POLICY_QUARANTINE_ATT", "quarantine", folder="Pièces jointes")]
    rules[-1:-1] = [rule("policy_tag", "SPAMBUNTU_POLICY_TAG_ATT", "tag")]
    path.write_text(json.dumps({**data, "rules": rules}))
    sh("spambuntu-mail apply")


def main():
    ensure_policy_rules()
    zone = json.loads(Path("/bench/zone.json").read_text())
    zone.setdefault("partenaire.test", {"A": [EXT], "MX": ["10 mail.partenaire.test"], "TXT": [f"v=spf1 ip4:{EXT} -all"]})
    zone.setdefault("mail.partenaire.test", {"A": [EXT]})
    Path("/bench/zone.json").write_text(json.dumps(zone))
    defaults = {n: json.loads(sh(f"echo '{{}}' | spambuntu-config validate {n}")) for n in ("attachments", "antivirus")}
    conf("attachments", **defaults["attachments"])
    conf("antivirus", **defaults["antivirus"])
    m, exe, virus = s.message, [("facture.exe", s.fake_exe())], lambda mark: [("note.txt", mark + s.BENCH_VIRUS)]
    locked = seven({"a.txt": b"7z " + s.BENCH_VIRUS}, "-pBon2026", "-mhe=on")

    print("--- moteurs, réglages par défaut")
    check("message en texte", "livré", "!FILE_ERROR", m())
    check("docx et pdf ordinaires", "livré", "!FILE_SUSPICIOUS !POLICY_QUARANTINE_ATT !FILE_ERROR", m([("cr.docx", s.docx()), ("a.pdf", s.pdf())]))
    check("ClamAV : signature de test dans un docx", "quarantaine", "CLAMAV_MALWARE", m([("cr.docx", s.docx(extra={"word/media/x.txt": s.BENCH_VIRUS}))]))
    check("ClamAV et YARA : EICAR en zip", "quarantaine", "CLAMAV_MALWARE YARA_MALWARE", m([("e.zip", s.zipped({"eicar.com": s.EICAR}))]))
    check("virus dans un 7z, mot de passe dans le texte", "quarantaine", "CLAMAV_MALWARE", m([("a.7z", locked)], body="Le mot de passe est : Bon2026\n"))
    check("même 7z, sans mot de passe", "livré", "FILE_TYPE_ENCRYPTED !CLAMAV_MALWARE", m([("a.7z", locked)]))
    check("programme dans zip dans zip", "quarantaine", "POLICY_QUARANTINE_ATT", m([("a.zip", s.zipped({"b.zip": s.zipped({"facture.exe": s.fake_exe()})}))]))
    check("macro inoffensive (politique)", "quarantaine", "FILE_TYPE_OFFICE_MACRO !FILE_MALICIOUS", m([("t.docm", s.docm(s.HARMLESS_MACRO))]))
    check("macro qui télécharge (.doc)", "quarantaine", "FILE_MALICIOUS YARA_MALWARE", m([("t.doc", s.doc97())]))
    check("raccourci dans une image iso", "quarantaine", "FILE_MALICIOUS FILE_TYPE_SHORTCUT", m([("d.iso", s.iso("F.LNK", s.lnk()))]))
    check("HTML smuggling", "quarantaine", "YARA_MALWARE", m([("f.html", s.smuggling(s.zipped({"f.js": "x"})), "text/html")]))
    check("faux formulaire de connexion", "quarantaine", "FILE_PHISHING", m([("f.htm", s.PHISHING_PAGE, "text/html")]))
    check("PDF avec JavaScript caché", "quarantaine", "FILE_MALICIOUS FILE_TYPE_PDF_ACTIVE", m([("f.pdf", s.pdf_javascript(True), "application/pdf")]))
    check("programme déguisé en photo", "quarantaine", "FILE_DISGUISED", m([("photo.jpg", s.fake_exe(), "image/jpeg")]))
    check("courrier interne : non examiné", "livré", "!POLICY_QUARANTINE_ATT", m(exe), ip=INSIDE)

    print("--- actions de politique et exceptions")
    for action, expected, symbol in (("reject", "rejeté", ""), ("tag", "marqué", "POLICY_TAG_ATT"), ("strip", "livré", "FILE_STRIP"), ("allow", "livré", "FILE_TYPE_EXECUTABLE !POLICY_TAG_ATT")):
        conf("attachments", policy={"executable": action})
        check(f"programme, action « {action} »", expected, symbol, m(exe))
    partner = "paul@partenaire.test"
    conf("attachments", policy={"executable": "quarantine"}, exceptions=[{"type": "sender", "value": "partenaire.test", "families": ["executable"]}, {"type": "recipient", "value": "dev@exemple.fr", "families": []}])
    check("expéditeur excepté et authentifié", "livré", "!POLICY_QUARANTINE_ATT", m(exe, sender=partner), sender=partner)
    check("expéditeur excepté mais usurpé", "quarantaine", "POLICY_QUARANTINE_ATT", m(exe, sender=partner), sender=partner, ip=OTHER)
    check("expéditeur excepté, virus", "quarantaine", "CLAMAV_MALWARE", m(virus(b"exc "), sender=partner), sender=partner)
    check("destinataire excepté", "livré", "!POLICY_QUARANTINE_ATT", m(exe), to="dev@exemple.fr")
    check("destinataire excepté et un autre", "quarantaine", "POLICY_QUARANTINE_ATT", m(exe), to="dev@exemple.fr,marie@exemple.fr")

    print("--- noms, empreintes, analyse incomplète")
    conf("attachments", exceptions=[], blocked_extensions=["dwg"], blocked_extensions_action="reject", blocked_hashes=[{"sha256": hashlib.sha256(s.pdf()).hexdigest(), "note": "essai"}],
         allowed_hashes=[{"sha256": hashlib.sha256(b"sur " + s.BENCH_VIRUS).hexdigest(), "note": "essai"}], max_files=10, incomplete_action="quarantine")
    time.sleep(6)                                           # clamd relit ses signatures (empreintes autorisées)
    check("extension interdite dans un zip", "rejeté", "", m([("a.zip", s.zipped({"plan.dwg": "x"}))]))
    check("empreinte interdite dans un zip", "quarantaine", "HASH_BLOCKED", m([("a.zip", s.zipped({"b.pdf": s.pdf()}))]))
    check("empreinte autorisée, ClamAV compris", "livré", "HASH_ALLOWED !CLAMAV_MALWARE", m(virus(b"sur ")))
    check("trop de fichiers pour être analysé", "quarantaine", "FILE_INCOMPLETE", m([("a.zip", s.zipped({f"{n}.zip": s.zipped({"x": "y"}) for n in range(9)}))]))
    conf("attachments", **defaults["attachments"])
    hidden = ("doc.zip", s.zipped({"facture.exe": s.fake_exe()}))
    check("201 pièces devant un zip piégé", "quarantaine", "FILE_INCOMPLETE POLICY_QUARANTINE_ATT", m([*((f"{n}.txt", b"%d" % n) for n in range(201)), hidden]))
    check("zip de 600 fichiers", "quarantaine", "FILE_INCOMPLETE POLICY_QUARANTINE_ATT", m([("a.zip", s.zipped({f"{n}.txt": b"%d" % n for n in range(600)}))]))
    check("14 pièces en texte latin-1", "livré", "!FILE_INCOMPLETE", m([(f"liste{n}.csv", f"nom;prénom\nDélège;{n}\n".encode("latin-1")) for n in range(14)]))

    print("--- YARA et ClamAV")
    source = 'rule Zeus { meta: gravite = "malveillant" strings: $a = "projet-zeus" condition: $a }\n'
    zeus = m([("note.txt", b"le projet-zeus avance")])
    check("avant l'ajout d'une règle", "livré", "!YARA_MALWARE", zeus)
    conf("antivirus", yara_custom=[{"name": "essai", "enabled": True, "severity": "suspicious", "source": source}])
    check("règle ajoutée", "quarantaine", "YARA_MALWARE", zeus)
    for action, expected in (("reject", "rejeté"), ("tag", "marqué"), ("observe", "livré")):
        conf("antivirus", yara_custom=[], clamav_action=action)
        time.sleep(3)
        check(f"virus, action « {action} »", expected, "CLAMAV_OBSERVED", m(virus(action.encode())))
    conf("antivirus", **defaults["antivirus"])

    print("--- pannes : le courrier passe toujours")
    sh("systemctl stop spambuntu-filed")
    check("service d'analyse arrêté", "livré", "FILE_ERROR", m(exe))
    check("service d'analyse arrêté, virus", "quarantaine", "FILE_ERROR CLAMAV_MALWARE", m(virus(b"panne ")))
    for action, expected in (("quarantine", "quarantaine"), ("defer", "différé")):
        conf("attachments", service_down_action=action)
        check(f"service d'analyse arrêté, réglage « {action} »", expected, "FILE_ERROR POLICY_QUARANTINE_ATT" if action == "quarantine" else "", m([("cr.docx", s.docx(text=action))]))
    check("service d'analyse arrêté, sans pièce jointe", "livré", "!FILE_ERROR", m([]))
    conf("attachments", **defaults["attachments"])
    sh("systemctl start spambuntu-filed; systemctl stop clamav-daemon; sleep 2")
    check("clamd arrêté", "livré", "CLAMAV_ERROR", m([("cr.docx", s.docx(text="clamd"))]))
    check("clamd arrêté, programme", "quarantaine", "POLICY_QUARANTINE_ATT", m(exe))
    sh("spambuntu-clamav ensure")
    print(f"\n{len(FAILED)} échec(s)" + "".join(f"\n  - {label}" for label in FAILED))
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
