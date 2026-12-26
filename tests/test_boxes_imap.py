"""Nœud Boîtes : reprise d'un serveur IMAP (serveur simulé, honnête puis hostile), fichiers ICS et VCF, page « Migration »."""
import base64
import io
import json
import re
import socket
import ssl
import threading
import time
from pathlib import Path

import pytest

from test_boxes_migration import Doveadm, Webmail

from test_webui import web  # noqa: F401
from test_webui_boxes import admin, node  # noqa: F401

import spambuntu_boxes_imap as imap  # noqa: E402  (chemin ajouté par test_webui_boxes)
agenda, boxes, MigrationError = imap.agenda, imap.boxes, imap.MigrationError
PASSWORD = "Mot de passe d'origine é\"\\;"
JEAN = "jean@exemple.fr"


def body(n, extra=b""):
    return f"Subject: message {n}\r\nMessage-ID: <{n}@ext>\r\n\r\ncorps {n}\r\n".encode() + extra


def messages(vmail, address):
    """Chemin -> (contenu, drapeaux, date) de chaque message."""
    local, domain = address.split("@")
    return {str(p.relative_to(vmail)): (p.read_bytes(), p.name.partition(":2,")[2], int(p.stat().st_mtime))
            for p in (vmail / domain / local).rglob("cur/*")}


class Server(threading.Thread):
    """Serveur IMAP minimal. `folders` : nom brut -> (attributs, uidvalidity, {uid: [drapeaux, contenu]}). `lie(commande, socket)` : remplace la
    réponse par autre chose et rend vrai."""

    def __init__(self, folders, lie=None, capability="IMAP4rev1 AUTH=PLAIN NAMESPACE", delimiter="/"):
        super().__init__(daemon=True)
        self.folders, self.lie, self.capability, self.delimiter = folders, lie or (lambda line, sock: False), capability, delimiter
        self.commands, self.auth, self.sock = [], [], socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.start()

    def run(self):
        while True:
            try:
                client, _ = self.sock.accept()
            except OSError:
                return
            try:
                self.serve(client, client.makefile("rb"))
            except (OSError, ValueError):
                pass
            client.close()

    def serve(self, client, lines):
        def send(data):
            client.sendall(data)
        send(b"* OK bonjour\r\n")
        current = {}
        while line := lines.readline():
            tag, _, rest = line.rstrip(b"\r\n").partition(b" ")
            self.commands.append(rest)
            word = rest.split(b" ")[0].upper()
            if self.lie(rest, client):
                continue
            if word == b"CAPABILITY":
                send(b"* CAPABILITY " + self.capability.encode() + b"\r\n")
            elif word == b"AUTHENTICATE":
                send(b"+ \r\n")
                self.auth.append(base64.b64decode(lines.readline()))
                if PASSWORD.encode() not in self.auth[-1]:
                    send(tag + b" NO [AUTHENTICATIONFAILED] recu " + self.auth[-1].replace(b"\0", b" ") + b"\r\n")
                    continue
            elif word == b"LOGIN":
                self.auth.append(rest)
            elif word == b"NAMESPACE":
                send(b'* NAMESPACE (("" "/")) (("Autres/" "/")) (("Publics/" "/"))\r\n')
            elif word == b"LIST":
                for name, (attributes, _, _) in self.folders.items():
                    send(b"* LIST (" + attributes + b') "' + self.delimiter.encode() + b'" "' + name + b'"\r\n')
            elif word == b"EXAMINE":
                _, validity, current = self.folders[rest.split(b'"', 1)[1].rsplit(b'"', 1)[0]]
                send(b"* %d EXISTS\r\n* OK [UIDVALIDITY %d] ok\r\n" % (len(current), validity))
            elif word == b"FETCH":
                first, last = map(int, rest.split(b" ")[1].split(b":"))
                for n, (uid, (flags, data)) in enumerate(sorted(current.items()), 1):
                    if first <= n <= last:
                        send(b'* %d FETCH (UID %d FLAGS (%s) INTERNALDATE "01-Feb-2024 03:04:05 +0100" RFC822.SIZE %d)\r\n' % (n, uid, flags, len(data)))
            elif rest.upper().startswith(b"UID FETCH"):
                part = re.search(rb"<(\d+)\.(\d+)>", rest)
                for uid in map(int, rest.split(b" ")[2].split(b",")):
                    if uid in current:
                        data = current[uid][1]
                        mark = b""
                        if part:
                            data, mark = data[int(part[1]):int(part[1]) + int(part[2])], b"<%s>" % part[1]
                        send(b"* 1 FETCH (UID %d BODY[]%s {%d}\r\n%s)\r\n" % (uid, mark, len(data), data))
            send(tag + b" OK fait\r\n")


class LocalImap(imap._Imap):
    permitted = staticmethod(lambda address: True)


class Applier:
    applied = None

    def apply(self, cfg):
        self.applied = cfg

    def group(self, name):
        return None


@pytest.fixture
def site(tmp_path, monkeypatch):
    """Nœud avec un compte ; `site.start(dossiers)` démarre un serveur et enregistre les réglages."""
    monkeypatch.setattr(imap.Source, "factory", LocalImap)
    monkeypatch.setattr(imap, "MIN_FREE", 0)
    vmail, conf = tmp_path / "vmail", tmp_path / "boxes.json"
    vmail.mkdir()
    conf.write_text(json.dumps({"hostname": "", "gateway": "", "domains": ["exemple.fr"], "aliases": [], "accounts": [
        {"address": JEAN, "name": "", "password_hash": boxes.LOCKED_HASH, "quota_mb": 100, "enabled": True}]}))
    slept = []
    job = imap.Job(tmp_path / "state", conf, vmail, imap.Vault(tmp_path / "run/x.json"), run=Doveadm(vmail), applier=Applier(), owner=(None, None),
                   hasher=lambda p: "{ARGON2ID}$argon2id$v=19$m=65536,t=3,p=1$" + "a" * 22 + "$" + "a" * 43, sleep=slept.append)
    servers = []

    def start(folders, accounts=None, lie=None, capability="IMAP4rev1 AUTH=PLAIN NAMESPACE", delimiter="/", **settings):
        servers.append(Server(folders, lie, capability, delimiter))
        job.configure({"mode": "password", "host": "localhost", "port": servers[-1].port, "keep": True,
                       "accounts": accounts or [{"user": JEAN, "password": PASSWORD}], **settings})
        cfg = {**job.source(), "security": "essai"}                 # le serveur simulé ne parle pas TLS
        secrets = job.vault.load()
        boxes.write_atomic(job.work / imap.SOURCE_NAME, json.dumps(cfg))
        job.vault.path.write_text(json.dumps({**secrets, "target": imap.target_of(cfg)}))
        return servers[-1]
    job.start, job.slept = start, slept
    job.go = lambda action="import", **kw: (job.execute(action, out=lambda *_: None, **kw), job.status["accounts"][0])[1]
    job.box = lambda address=JEAN: messages(vmail, address)
    yield job
    for server in servers:
        server.sock.close()


def tree():
    return {b"INBOX": (b"", 7, {1: [b"\\Seen", body(1)], 4: [b"\\Flagged \\Recent", body(4)]}),
            b"&AMk-l&AOk-ments envoy&AOk-s": (b"\\HasNoChildren", 8, {1: [b"\\Seen", body(10)]}),
            b"Projets/2026": (b"", 9, {3: [b"\\Answered \\Seen", body(20)]})}


# ------------------------------------------------------------------ reprise

def test_plan_changes_nothing_anywhere(site):
    server = site.start(tree())
    done = site.go("plan")
    assert (done["messages"], done["exists"]) == (4, True)
    assert {f["source"]: f["dest"] for f in done["folders"]} == {"INBOX": "INBOX", "Éléments envoyés": "Sent", "Projets/2026": "Projets/2026"}
    assert not list(site.vmail.iterdir()) and site.applier.applied is None
    words = {c.split(b" ")[0].upper() for c in server.commands} | {c.split(b" ")[1].upper() for c in server.commands if c.upper().startswith(b"UID")}
    assert words <= {b"CAPABILITY", b"AUTHENTICATE", b"NAMESPACE", b"LIST", b"EXAMINE", b"FETCH", b"LOGOUT"}


def test_import_then_only_the_changes(site):
    folders = tree()
    server = site.start(folders)
    assert site.go()["mail"]["added"] == 4
    found = site.box()
    assert len(found) == 4 and all(b"BODY[]" not in c or b"PEEK" in c for c in server.commands)
    first = next(v for v in found.values() if v[0] == body(1))
    assert first[1:] == ("S", 1706753045)                                   # drapeaux et date de réception d'origine
    assert site.go()["mail"] == {"added": 0, "updated": 0, "moved": 0, "removed": 0, "unchanged": 4, "kept": 0, "gone": 0, "failed": 0}
    folders[b"INBOX"][2][1][0] = b"\\Seen \\Flagged"
    folders[b"Projets/2026"][2][9] = folders[b"INBOX"][2].pop(4)            # rangé à l'origine : déplacé ici, pas doublé
    folders[b"INBOX"][2][12] = [b"", body(12)]
    done = site.go()["mail"]
    assert (done["added"], done["updated"], done["moved"], done["unchanged"]) == (1, 1, 1, 2) and len(site.box()) == 5
    folders[b"INBOX"] = (b"", 70, {n + 100: v for n, v in folders[b"INBOX"][2].items()})        # dossier renuméroté
    done = site.go()["mail"]
    assert done["added"] == 0 and len(site.box()) == 5
    folders[b"INBOX"][2].clear()
    assert site.go()["mail"]["gone"] == 2 and len(site.box()) == 5          # jamais retiré sans « --mirror »
    assert site.go(mirror=True)["mail"]["removed"] == 2 and len(site.box()) == 3


def test_what_the_user_did_here_is_kept(site):
    folders = tree()
    site.start(folders)
    site.go()
    inbox = sorted((site.vmail / "exemple.fr/jean/Maildir/cur").iterdir())
    inbox[0].unlink()
    inbox[1].rename(inbox[1].with_name(inbox[1].name + "S"))
    before = site.box()
    folders[b"INBOX"][2][1][0] = folders[b"INBOX"][2][4][0] = b"\\Answered"
    assert site.go(mirror=True)["mail"]["kept"] == 2 and site.box() == before


def test_an_interrupted_import_starts_again_without_duplicates(site):
    folders = {b"INBOX": (b"", 1, {n: [b"", body(n)] for n in range(1, 121)})}
    cut = {"left": 2}

    def lie(line, client):
        if line.startswith(b"UID FETCH") and cut["left"]:
            cut["left"] -= 1
            if cut["left"] == 0:
                client.shutdown(socket.SHUT_RDWR)
                return True
        return False
    site.start(folders, lie=lie)
    assert "error" not in site.go() and site.slept == [5] and len(site.box()) == 120
    (site.work / f"{JEAN}.json").unlink()                                   # état perdu : les noms suffisent
    assert site.go()["mail"]["added"] == 0 and len(site.box()) == 120


def test_a_large_message_comes_in_parts(site, monkeypatch):
    monkeypatch.setattr(imap, "BATCH_BYTES", 1000)
    monkeypatch.setattr(imap, "PART", 1000)
    big = body(1, bytes(range(256)) * 12)
    server = site.start({b"INBOX": (b"", 1, {1: [b"", big], 2: [b"", body(2, b"x" * (2000 - len(body(2))))]})})
    site.go()
    assert big in [v[0] for v in site.box().values()] and len(site.box()) == 2
    assert sum(b"PEEK[]<" in c for c in server.commands) >= 5


def test_accounts_are_created_only_on_demand(site):
    accounts = [{"user": "NEUF", "address": "neuf@exemple.fr", "password": PASSWORD}]
    site.start(tree(), accounts)
    assert "n'existe pas" in site.go()["error"] and not site.box("neuf@exemple.fr")
    site.start(tree(), accounts, create=True)
    done = site.go()
    assert done["created"] and done["mail"]["added"] == 4 and len(site.box("neuf@exemple.fr")) == 4
    assert next(a for a in site.applier.applied["accounts"] if a["address"] == "neuf@exemple.fr")["password_hash"].endswith("a" * 43)


def test_quota_is_checked_before_writing(site):
    site.start({b"INBOX": (b"", 1, {1: [b"", body(1)]})}, lie=None)
    cfg = json.loads(site.conf.read_text())
    cfg["accounts"][0]["quota_mb"] = 1
    site.conf.write_text(json.dumps(cfg))
    big = site.vmail / "exemple.fr/jean/Maildir/cur"
    big.mkdir(parents=True)
    (big / "1.M1,S=1048576:2,").write_bytes(b"")
    assert "Quota insuffisant" in site.go()["error"] and len(site.box()) == 1


# ------------------------------------------------------------------ identifiants

def test_credentials_stay_in_memory_and_go_away(site):
    site.start(tree(), keep=False)
    assert site.vault.path.stat().st_mode & 0o777 == 0o600 and site.vault.path.parent.stat().st_mode & 0o777 == 0o700
    assert str(imap.SECRETS).startswith("/run/")
    site.go()
    stored = "".join(p.read_text(errors="replace") for p in Path(site.state_dir).rglob("*") if p.is_file())
    assert "origine é" not in stored and "origine \\u00e9" not in stored and not site.vault.path.exists()
    with pytest.raises(MigrationError, match="saisissez-les"):
        site.go()
    site.start(tree())
    site.vault.path.write_text(json.dumps({**json.loads(site.vault.path.read_text()), "expires": time.time() - 1}))
    assert site.vault.load() == {} and not site.vault.path.exists()


def test_a_password_is_never_sent_to_another_server(tmp_path):
    job = imap.Job(tmp_path / "s", vault=imap.Vault(tmp_path / "v/x"), applier=Applier())
    raw = {"mode": "master", "host": "a.fr", "master_user": "m", "master_password": "secret", "accounts": [{"user": JEAN}]}
    job.configure(raw)
    job.configure({**raw, "master_password": "", "exclude": ["X"]})
    assert job.vault.missing(job.source()) == []                            # même serveur : gardé
    job.configure({**raw, "master_password": "", "host": "b.fr"})
    assert job.vault.missing(job.source()) == [""] and "secret" not in job.vault.path.read_text()


def test_the_server_cannot_have_the_password_displayed(site):
    server = site.start(tree(), [{"user": JEAN, "password": "autre mot"}])
    done = site.go()
    assert done["error"] == "Identifiant ou mot de passe refusé" and b"autre mot" in server.auth[0] and site.slept == []
    assert "autre mot" not in json.dumps(site.status)


def test_login_forms(site):
    accounts = [{"user": JEAN}]
    server = site.start(tree(), accounts, mode="master", master_user="chef", master_password=PASSWORD)
    site.go("plan")
    assert server.auth == [f"{JEAN}\0chef\0{PASSWORD}".encode()]
    server = site.start(tree(), accounts, mode="master", master_user="chef", master_password=PASSWORD, login="DOM\\{master}\\{local}")
    site.go("plan")
    assert server.auth == [f"\0DOM\\chef\\jean\0{PASSWORD}".encode()]
    server = site.start(tree(), capability="IMAP4rev1")
    site.go("plan")
    assert server.auth == [b'LOGIN "jean@exemple.fr" "' + PASSWORD.encode().replace(b"\\", b"\\\\").replace(b'"', b'\\"') + b'"']
    site.start(tree(), capability="IMAP4rev1 LOGINDISABLED")
    assert "n'accepte pas" in site.go("plan")["error"]


def test_microsoft_365_token(monkeypatch):
    asked = []

    class Answer(io.BytesIO):
        pass

    def urlopen(request, timeout, context):
        asked.append((request.full_url, request.data.decode()))
        assert context.verify_mode == ssl.CERT_REQUIRED
        return Answer(json.dumps({"access_token": "jeton", "expires_in": 3600}).encode())
    monkeypatch.setattr(imap.urllib.request, "urlopen", urlopen)
    token = imap.Token("exemple.onmicrosoft.com", "id", "s&cret")
    assert token.get() == token.get() == "jeton" and len(asked) == 1
    assert asked[0][0] == "https://login.microsoftonline.com/exemple.onmicrosoft.com/oauth2/v2.0/token"
    assert "client_secret=s%26cret" in asked[0][1] and "outlook.office365.com%2F.default" in asked[0][1]
    token.until = 0

    def refuse(request, timeout, context):
        raise imap.urllib.error.HTTPError(request.full_url, 401, "", {}, io.BytesIO(b'{"error_description":"AADSTS7000215: secret s&cret"}'))
    monkeypatch.setattr(imap.urllib.request, "urlopen", refuse)
    with pytest.raises(imap.Refused, match="AADSTS7000215") as err:
        token.get()
    assert "s&cret" not in str(err.value)


# ------------------------------------------------------------------ serveur hostile

def test_hostile_folder_names_stay_inside_the_mailbox(site):
    names = [b"../../../etc", b"/etc/passwd", b"-A", b"~root", b"a.b", b"*", b"x" * 900, b"&ZZZ", b"&2D8-", b"INBOX/INBOX", b"inbox/Sent", b"Sent", b"\xc3\xa9",
             b"P\\\\Q", b"/".join([b"n"] * 200)]
    folders = {name: (b"", 1, {1: [b"", body(i)]}) for i, name in enumerate(names)}
    site.start(folders)
    done = site.go()
    assert "error" not in done and len(site.box()) == done["mail"]["added"] == len([n for n in names if n != b"P\\\\Q"]) + 1
    dests = [f["dest"] for f in done["folders"]]
    assert len({d.lower() for d in dests}) == len(dests)
    for dest in dests:
        parts = dest.split("/")
        assert not {"", ".", ".."} & set(parts) and not dest.startswith(("-", "~", "/")) and "." not in dest and len(dest) <= 200
    assert [p.name for p in site.vmail.iterdir()] == ["exemple.fr"] and [p.name for p in (site.vmail / "exemple.fr").iterdir()] == ["jean"]


def test_shared_virtual_and_non_mail_folders_are_left(site):
    site.start({**tree(), b"Autres/paul": (b"", 1, {1: [b"", body(1)]}), b"Publics/x": (b"", 1, {}), b"Tous": (b"\\All", 1, {1: [b"", body(1)]}),
                b"Calendrier": (b"", 1, {1: [b"", b"x"]}), b"Vieux/2009": (b"", 1, {1: [b"", body(9)]}), b"Racine": (b"\\Noselect", 1, {})}, exclude=["vieux/2009"])
    done = site.go("plan")
    assert done["messages"] == 4 and len(done["notes"]) == 5


@pytest.mark.parametrize("command, answer, expected", [
    (b"LIST", b"* LIST () \"/\" {99999999999}\r\n", "beaucoup plus de données"),
    (b"LIST", b"* LIST () \"/\" \"d%d\"\r\n" * 5000 + b"@TAG OK x\r\n", "dossiers annoncés|0 message"),
    (b"LIST", b"* " + b"x" * 1_500_000 + b"\r\n", "interrompue|incompréhensible|refuse"),
    (b"LIST", b"* BYE au revoir\r\n@CUT", "interrompue"),
    (b"EXAMINE", b"* 99999999999 EXISTS\r\n@TAG OK x\r\n", "messages annoncés|0"),
    (b"EXAMINE", b"@TAG NO non\r\n", "refuse"),
    (b"FETCH", b"* 1 FETCH (UID 1 FLAGS () INTERNALDATE \"x\" RFC822.SIZE 5)\r\n" * 400_000, "beaucoup plus de données"),
    (b"UID", b"* 1 FETCH (UID 1 BODY[] {900000000}\r\n", "beaucoup plus de données"),
    (b"UID", b"\xff\xfe\x00 n'importe quoi\r\n", "interrompue|incompréhensible|refuse"),
], ids=["litteral-geant", "trop-de-dossiers", "ligne-geante", "adieu", "existe-geant", "refus", "listing-sans-fin", "corps-geant", "binaire"])
def test_hostile_answers_end_in_an_error(site, command, answer, expected):
    def lie(line, client):
        if line.split(b" ")[0].upper() != command:
            return False
        tag = server.last
        client.sendall(answer.replace(b"@TAG", tag).split(b"@CUT")[0])
        if b"@CUT" in answer:
            client.shutdown(socket.SHUT_RDWR)
        return True
    server = site.start(tree(), lie=lie)
    original = server.serve

    def serve(client, lines):
        class Lines:
            def readline(self):
                line = lines.readline()
                server.last = line.split(b" ")[0]
                return line
        original(client, Lines())
    server.serve = serve
    imap.SOCKET_TIMEOUT, before = 2, imap.SOCKET_TIMEOUT
    try:
        done = site.go()
    finally:
        imap.SOCKET_TIMEOUT = before
    assert re.search(expected, done.get("error") or f"{done['messages']} message"), done
    assert not site.box()


def test_a_server_that_drips_is_cut(site, monkeypatch):
    monkeypatch.setattr(imap, "COMMAND_SECONDS", 1)

    def lie(line, client):
        if not line.startswith(b"LIST"):
            return False
        for _ in range(100):
            client.sendall(b"*")
            time.sleep(0.1)
        return True
    site.start(tree(), lie=lie)
    monkeypatch.setattr(imap, "RETRIES", ())
    started = time.monotonic()
    assert "interrompue" in site.go("plan")["error"] and time.monotonic() - started < 8


def test_lies_about_sizes_and_dates(site):
    def lie(line, client):
        return False
    site.start({b"INBOX": (b"", 1, {1: [b"\\Seen) X (", body(1)], 2: [b"", b""]})}, lie=lie)
    done = site.go()
    assert done["mail"]["added"] == 1 and done["mail"]["failed"] == 1
    now = int(time.time())
    for text in (b"", b'INTERNALDATE "99-Xxx-9999 99:99:99 +9999"', b'INTERNALDATE "01-Jan-1960 00:00:00 +0000"', b'INTERNALDATE "01-Jan-2990 00:00:00 +0000"'):
        assert imap.date_of(text, now) == now
    # Un message qui contient une fausse réponse IMAP reste un contenu.
    groups = imap.groups_of([(b"1 (UID 5 BODY[] {30}", b"* 2 FETCH (UID 6 BODY[] {1}\r\nx)"), b" FLAGS (\\Seen))"])
    assert len(groups) == 1 and imap.number(rb"UID (\d+)", groups[0][0]) == 5 and imap.flags_of(groups[0][0]) == "S"


def test_local_addresses_are_refused(site, monkeypatch):
    for bad in ("127.0.0.1", "127.9.9.9", "::1", "::ffff:127.0.0.1", "0.0.0.0", "169.254.169.254", "fe80::1%eth0", "224.0.0.1"):
        assert not imap.allowed_address(bad)
    assert imap.allowed_address("10.0.0.5") and imap.allowed_address("2001:db8::1")
    server = site.start(tree())
    monkeypatch.setattr(imap.Source, "factory", imap._Imap)
    assert "Adresse refusée" in site.go("plan")["error"] and not server.commands


def test_tls_is_always_checked():
    context = imap.tls_context("")
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname and context.minimum_version >= ssl.TLSVersion.TLSv1_2


@pytest.mark.parametrize("change", [
    {"mode": "x"}, {"host": "a b"}, {"host": ""}, {"host": "a.fr\r\nX"}, {"port": 70000}, {"port": "x"}, {"security": "aucun"}, {"ca": "pas un certificat"},
    {"accounts": []}, {"accounts": [{"user": "jean"}]}, {"accounts": [{"user": "a\r\nb", "address": JEAN}]}, {"accounts": [{"user": "x", "address": "../a@b.fr"}]},
    {"accounts": [{"user": "a", "address": JEAN}, {"user": "b", "address": JEAN}]}, {"accounts": [{"user": JEAN, "password": "a\nb"}]}, {"exclude": "x"},
    {"mode": "master", "master_user": ""}, {"mode": "master", "master_user": "m", "login": "fixe"}, {"mode": "m365", "tenant": "../x", "client_id": "y"}])
def test_hostile_settings(change):
    with pytest.raises(MigrationError):
        imap.validate({"mode": "password", "host": "a.fr", "accounts": [{"user": JEAN}], **change})


# ------------------------------------------------------------------ agendas et contacts

ICS = """BEGIN:VCALENDAR
VERSION:2.0
BEGIN:VTIMEZONE
TZID:Paris
END:VTIMEZONE
BEGIN:VEVENT
UID:a
DTSTART;TZID=Paris:20270101T090000
SUMMARY:Un titre
  replié
BEGIN:VALARM
UID:alarme
END:VALARM
END:VEVENT
BEGIN:VEVENT
UID:a
RECURRENCE-ID:20270108T090000
DTSTART:20270108T100000Z
END:VEVENT
BEGIN:VEVENT
SUMMARY:sans date
END:VEVENT
BEGIN:VTODO
SUMMARY:tâche sans identifiant
END:VTODO
END:VCALENDAR
"""


def test_ics_is_split_by_identifier():
    kind, objects, refused = agenda.parse(ICS.encode("utf-8-sig"))
    assert kind == "ics" and refused == 1 and [u.startswith("sans-uid") for u, _ in objects] == [False, True]
    first = objects[0][1]
    assert first.count("BEGIN:VEVENT") == 2 and "BEGIN:VTIMEZONE" in first and "SUMMARY:Un titre replié" in first and "\r\n" in first
    assert "VTIMEZONE" not in objects[1][1] and agenda.parse(ICS.encode())[1] == objects
    assert all(len(line.encode()) <= 75 for line in agenda.fold("X:" + "é" * 300).split("\r\n"))


def test_vcf_versions_and_encodings():
    old = ("BEGIN:VCARD\r\nVERSION:2.1\r\nN;CHARSET=Windows-1252;ENCODING=QUOTED-PRINTABLE:Lef=E8vre;Zo=E9\r\n"
           "NOTE;ENCODING=QUOTED-PRINTABLE:ligne 1=0D=0Aligne=\r\n 2\r\nTEL;WORK;VOICE:01\r\nEND:VCARD\r\nBEGIN:VCARD\r\nVERSION:3.0\r\nEND:VCARD\r\n")
    kind, objects, refused = agenda.parse(old.encode("cp1252"))
    assert (kind, len(objects), refused) == ("vcf", 1, 1)
    card = objects[0][1]
    assert "VERSION:3.0" in card and "FN:Zoé Lefèvre" in card and "N:Lefèvre;Zoé" in card and "TEL;TYPE=WORK,VOICE:01" in card and "ligne 1\\nligne 2" in card
    assert agenda.parse(old.encode("utf-16"))[1] == objects


def test_hostile_files(monkeypatch):
    for bad in (b"", b"bonjour", b"\0" * 1000, b"BEGIN:VCALENDAR\n" + b"BEGIN:X\n" * 50, b"BEGIN:VCARD\nFN:x\n"):
        with pytest.raises(MigrationError):
            agenda.parse(bad)
    monkeypatch.setattr(agenda, "OBJECT_MAX", 1000)
    with pytest.raises(MigrationError, match="démesurée"):
        agenda.parse(b"BEGIN:VCALENDAR\nX:" + b"\n aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" * 100)
    monkeypatch.setattr(agenda, "COUNT_MAX", 3)
    with pytest.raises(MigrationError, match="plus de 3"):
        agenda.parse(b"BEGIN:VCALENDAR\n" + b"BEGIN:VTODO\nEND:VTODO\n" * 5 + b"END:VCALENDAR")
    monkeypatch.setattr(agenda, "FILE_MAX", 10)
    with pytest.raises(MigrationError, match="trop grand"):
        agenda.parse(ICS.encode())


def test_files_are_imported_once(site):
    webmail = Webmail()

    def psql(sql, db="sogo"):
        return "" if "sogo_quick" in sql else webmail.psql(sql)
    site.psql, site.restore = psql, webmail.restore
    assert site.files(JEAN, [ICS.encode()], dry=True)["events"] == 2 and not (site.work / f"{JEAN}.json").exists()
    assert site.files(JEAN, [ICS.encode()])["added"] == 2
    again = site.files(JEAN, [ICS.encode()])
    assert (again["added"], again["unchanged"]) == (0, 2)
    changed = site.files(JEAN, [ICS.replace("Un titre", "Autre").encode()])
    assert (changed["updated"], changed["unchanged"]) == (1, 1)
    site.psql = lambda sql, db="sogo": "a\n" if "sogo_quick" in sql and sql.startswith("SELECT q") else psql(sql)
    (site.work / f"{JEAN}.json").unlink()
    assert site.files(JEAN, [ICS.encode()])["added"] == 0                   # déjà créé par un téléphone synchronisé
    with pytest.raises(MigrationError, match="compte actif"):
        site.files("inconnu@exemple.fr", [ICS.encode()])


# ------------------------------------------------------------------ console

def test_console_requests_never_return_a_secret(site):
    source = {"mode": "password", "host": "a.fr", "accounts": [{"user": JEAN, "password": PASSWORD}, {"user": "p@exemple.fr"}]}
    assert imap.console(site, {"action": "configure", "source": source}) == {}
    shown = imap.console(site, {"action": "show"})
    assert shown["missing"] == ["p@exemple.fr"] and "origine" not in json.dumps(shown, ensure_ascii=False)
    for bad in ({}, {"action": "import", "x": 1} | {"action": "execute"}, {"action": "configure"}, {"action": "files", "files": "x"},
                {"action": "files", "address": JEAN, "files": ["%%%"]}, {"action": "files-import"}):
        with pytest.raises(MigrationError):
            imap.console(site, bad)
    imap.console(site, {"action": "files", "address": JEAN, "files": [base64.b64encode(ICS.encode()).decode()]})
    assert imap.console(site, {"action": "show"})["deposit"]["events"] == 2
    assert (site.work / imap.DEPOSIT_NAME).stat().st_mode & 0o777 == 0o600
    imap.console(site, {"action": "files-cancel"})
    assert imap.console(site, {"action": "show"})["deposit"] is None
    imap.console(site, {"action": "forget"})
    assert not site.vault.path.exists()


def test_console_pages(admin):  # noqa: F811
    asked, answers, entries = [], {"show": {"source": None, "missing": [], "deposit": None}}, []

    def tool(program, args, timeout, stdin=None):
        assert (program, args) == ("spambuntu-boxes-imap", ["console"])
        asked.append(json.loads(stdin))
        return {"ok": True, **answers.get(asked[-1]["action"], {})}
    admin.app.config.update(TOOL_RUNNER=tool, AUDIT_HOOK=lambda event, actor, detail: entries.append(detail))
    page = admin.get("/migration/imap")
    assert "style=" not in page and "Microsoft 365" in page and "Importer</button>" not in page and "/migration/imap" in admin.get("/migration")
    form = {"mode": "password", "host": "vieux.fr", "port": "993", "security": "tls", "accounts": f"jean ; {JEAN} ; a;b\n\npaul@exemple.fr", "create": "on"}
    assert admin.post("/migration/imap", **form).status_code == 302
    sent = asked[-1]["source"]
    assert sent["accounts"] == [{"user": "jean", "address": JEAN, "password": "a;b"}, {"user": "paul@exemple.fr", "address": "", "password": ""}] and sent["create"]
    assert "a;b" not in json.dumps(entries)
    answers["configure"] = {"ok": False, "error": "Port invalide"}
    refused = admin.post("/migration/imap", **form)
    text = refused.get_data(as_text=True)
    assert refused.status_code == 422 and "Port invalide" in text and f"jean ; {JEAN}" in text and "a;b" not in text
    answers["show"] = {"source": {"mode": "password", "host": "vieux.fr", "accounts": [{"user": "jean", "address": JEAN}]}, "missing": [JEAN],
                       "deposit": {"address": JEAN, "events": 2, "contacts": 0, "refused": 0}}
    admin.state.mkdir(exist_ok=True)
    (admin.state / "imap-status.json").write_text(json.dumps({"action": "import", "running": False, "ok": False, "message": "1 compte(s) en erreur", "finished": 1, "accounts": [
        {"address": JEAN, "messages": 1, "bytes": 1, "notes": ["<i>n</i>"], "folders": [{"source": "<b>x", "dest": "x", "messages": 1}],
         "mail": {"added": 1, "updated": 0, "moved": 0, "unchanged": 0, "kept": 0}}, {"address": "p@exemple.fr", "error": "<u>refus</u>"}]}))
    page = admin.get("/migration/imap")
    assert "Mot de passe à saisir" in page and "&lt;b&gt;x" in page and "<b>x" not in page and "<u>" not in page and "<i>n" not in page
    for action in ("plan", "import", "forget"):
        admin.post(f"/migration/imap/{action}")
        assert asked[-1]["action"] == action
    assert admin.post("/migration/imap/autre").status_code == 404
    assert "2 rendez-vous" in admin.get("/migration/fichiers")
    admin.post("/migration/fichiers", address=JEAN, files=(io.BytesIO(ICS.encode()), "a.ics"))
    sent = next(a for a in reversed(asked) if a["action"] == "files")
    assert base64.b64decode(sent["files"][0]) == ICS.encode()
    admin.post("/migration/fichiers/importer")
    assert asked[-1]["action"] == "files-import"


# ------------------------------------------------------------------ relecture de sécurité

def test_the_nodes_own_network_address_is_refused(monkeypatch):
    bound = []

    class Probe(socket.socket):
        def bind(self, where):
            bound.append(where[0])
            if where[0] != "10.1.2.3":
                raise OSError(imap.errno.EADDRNOTAVAIL, "absente")
    monkeypatch.setattr(imap.socket, "socket", Probe)
    assert not imap.allowed_address("10.1.2.3") and not imap.allowed_address("::ffff:10.1.2.3") and imap.allowed_address("10.1.2.4")
    assert bound == ["10.1.2.3", "10.1.2.3", "10.1.2.4"]


@pytest.mark.parametrize("word,answer", [
    (b"EXAMINE", b"* OK [UIDVALIDITY 7] ok\r\n* 1 EXISTS\r\n* UIDVALIDITY {3}\r\nabc\r\n"), (b"EXAMINE", b"* EXISTS {1}\r\n1\r\n"),
    (b"CAPABILITY", b"* CAPABILITY {3}\r\nabc\r\n")])
def test_a_literal_where_a_number_is_expected_stops_only_this_account(site, word, answer):
    def lie(rest, sock):
        if rest.split(b" ")[0].upper() == word:
            sock.sendall(answer)
        return False
    site.start(tree(), lie=lie, accounts=[{"user": JEAN, "password": PASSWORD}, {"user": "anne@exemple.fr", "password": PASSWORD}])
    site.go("plan")
    assert len(site.status["accounts"]) == 2 and not site.status["running"] and "interrompue" not in site.status["message"]


def test_an_unexpected_failure_on_one_account_does_not_stop_the_others(site, monkeypatch):
    site.start(tree(), accounts=[{"user": JEAN, "password": PASSWORD}, {"user": "anne@exemple.fr", "password": PASSWORD}])
    monkeypatch.setattr(site, "one", lambda *a: {}["secret du serveur"])
    assert site.execute("plan", out=lambda *_: None) == 2
    assert [a["error"] for a in site.status["accounts"]] == ["erreur inattendue (KeyError)"] * 2


def test_a_greeting_sent_drop_by_drop_is_cut(monkeypatch):
    monkeypatch.setattr(imap, "COMMAND_SECONDS", 0.5)
    listener, stop = socket.create_server(("127.0.0.1", 0)), threading.Event()

    def drip():
        client, _ = listener.accept()
        with client:
            try:
                while not stop.wait(0.1):
                    client.sendall(b"x")
            except OSError:
                pass
    threading.Thread(target=drip, daemon=True).start()
    done = []

    def connect():
        try:
            LocalImap("127.0.0.1", listener.getsockname()[1], "essai", None)
        except (OSError, EOFError, imap.imaplib.IMAP4.error):
            done.append(True)
    client = threading.Thread(target=connect, daemon=True)
    client.start()
    client.join(5)
    stop.set()
    listener.close()
    assert done


def test_what_arrived_before_starttls_is_forgotten(site, monkeypatch):
    class Injected(LocalImap):
        def starttls(self, context):
            self.untagged_responses["LIST"] = [b'() "/" "Injecte"']
    monkeypatch.setattr(imap.Source, "factory", Injected)
    monkeypatch.setattr(imap, "SOCKET_TIMEOUT", 1)
    site.start(tree())
    cfg = {**site.source(), "security": "starttls"}
    boxes.write_atomic(site.work / imap.SOURCE_NAME, json.dumps(cfg))
    site.vault.path.write_text(json.dumps({**json.loads(site.vault.path.read_text()), "target": imap.target_of(cfg)}))
    assert "Injecte" not in [f["source"] for f in site.go("plan")["folders"]]


def test_a_message_cut_in_countless_pieces_costs_nothing():
    start = time.process_time()
    found = imap.groups_of([(b"1 (UID 9 A {0}", b""), *[(b" A {0}", b"")] * 300_000, b")"])
    assert len(found) == 1 and imap.number(rb"UID ([0-9]+)", found[0][0]) == 9 and time.process_time() - start < 5


def test_a_killed_run_does_not_block_the_console(site):
    site.start(tree())
    site.go("plan")
    path = site.state_dir / imap.STATUS_NAME
    for pid in (2 ** 22 + 1, None):
        path.write_text(json.dumps({**json.loads(path.read_text()), "running": True, "pid": pid} if pid else {"running": True, "accounts": []}))
        imap.console(site, {"action": "show"})
        assert json.loads(path.read_text())["running"] is False
    path.unlink()
    imap.console(site, {"action": "show"})
    assert not path.exists()


def test_hostile_files_cost_neither_time_nor_memory(monkeypatch):
    start = time.process_time()
    with pytest.raises(MigrationError, match="aucune fiche"):
        agenda.parse_vcf("QUOTED-PRINTABLE" * 200_000)
    assert "".join(agenda.fold("é" * 1_500_000).split("\r\n ")) == "é" * 1_500_000
    assert all(len(line.encode()) <= 75 for line in agenda.fold("é" * 500).split("\r\n"))
    with pytest.raises(MigrationError, match="démesurée"):
        agenda.parse_ics("BEGIN:VCALENDAR\n" + "X" * (agenda.OBJECT_MAX + 1))

    def ics(zone_lines, events):
        return ("BEGIN:VCALENDAR\nBEGIN:VTIMEZONE\nTZID:Z\n" + ("X-A:" + "a" * 70 + "\n") * zone_lines + "END:VTIMEZONE\n"
                + "".join(f"BEGIN:VEVENT\nUID:{i}\nDTSTART;TZID=Z:20240101T000000\nEND:VEVENT\n" for i in range(events)) + "END:VCALENDAR\n")
    assert agenda.parse_ics(ics(60_000, 2000)) == ([], 2000)                # chaque rendez-vous pèserait plus que la limite
    monkeypatch.setattr(agenda, "TOTAL_MAX", 2 ** 20)
    with pytest.raises(MigrationError, match="fuseaux"):
        agenda.parse_ics(ics(1000, 200))
    assert time.process_time() - start < 15


def test_control_characters_hidden_by_quoted_printable_are_removed():
    objects, refused = agenda.parse_vcf("BEGIN:VCARD\nVERSION:2.1\nFN;CHARSET=punycode;ENCODING=QUOTED-PRINTABLE:Jean=00=0B D=\nupont=0Ax\nEND:VCARD\n")
    assert refused == 0 and "FN:Jean Dupont\\nx" in objects[0][1]
