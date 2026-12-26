"""Rôle « boxes », lot 6 : sauvegarde, contrôle et restauration (données factices, commandes système simulées)."""
import gzip
import hashlib
import io
import json
import os
import stat
import subprocess
import tarfile
import time
from pathlib import Path

import pytest

from conftest import ROOT
from test_boxes import config
from test_boxes_socle import _load, boxes  # noqa: F401  (nœud installé dans une arborescence)
from test_tooling import repo_copy  # noqa: F401
from test_webui import web  # noqa: F401
from test_webui_boxes import admin, node  # noqa: F401

bk = _load("spambuntu_boxes_backup", ROOT / "appliance/boxes/spambuntu_boxes_backup.py")
VMAIL_USER = "var/vmail/exemple.fr/a"
MSG = f"{VMAIL_USER}/Maildir/cur/17.M1P1.boites,S=5:2,S"


class Runner:
    """Remplace systemctl, pg_dump et pg_restore. `fail` : sous-chaîne d'une commande qui doit échouer (une fois)."""

    def __init__(self):
        self.calls, self.fail, self.restored = [], None, []

    def __call__(self, cmd, stdin=None, stdout=None, **kw):
        line = " ".join(cmd)
        self.calls.append(line)
        if self.fail and self.fail in line:
            self.fail = None
            return subprocess.CompletedProcess(cmd, 1, b"", b"refus\ndonnees secretes")
        if "pg_dump" in line:
            stdout.write(b"PGDMP" + str(len(self.calls)).encode())
        if "pg_restore --clean" in line:
            self.restored.append(stdin.read())
        return subprocess.CompletedProcess(cmd, 0, b"", b"")


def put(root: Path, name: str, content: bytes = b"x", mode: int = 0o600):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    path.chmod(mode)
    return path


@pytest.fixture
def site(tmp_path):
    root = tmp_path / "root"
    put(root, "etc/spambuntu/role", b"boxes\n", 0o644)
    put(root, "etc/spambuntu/boxes.json", json.dumps(config()).encode(), 0o640)
    put(root, "etc/spambuntu/sogo-db.password", b"a" * 40)
    put(root, "etc/spambuntu/update-pubkey.pem", b"cle", 0o644)
    put(root, "etc/spambuntu/tls/mail.key", b"prive")
    put(root, "etc/letsencrypt/cert.pem", b"certificat")
    (root / "etc/spambuntu/tls/mail.crt").symlink_to(root / "etc/letsencrypt/cert.pem")
    put(root, "etc/dovecot/spambuntu/local.d/ipv4.conf", b"listen = *\n", 0o644)
    put(root, "etc/default/sogo", b"PREFORK=4\n", 0o644)
    os.utime(put(root, MSG, b"hello"), (1_600_000_000,) * 2)
    put(root, f"{VMAIL_USER}/Maildir/tmp/partiel")
    put(root, f"{VMAIL_USER}/sieve/f.sieve", b"keep;")
    (root / VMAIL_USER / ".dovecot.sieve").symlink_to("sieve/f.sieve")
    runner = Runner()
    b = bk.Backup(root, run=runner, min_free=0)
    b.runner = runner
    return b


def tree(root: Path) -> dict:
    """Contenu, droits et dates de tout ce qui est sauvegardé."""
    found = {}
    for top in bk.ROOTS:
        for path in sorted([root / top, *(root / top).rglob("*")]):
            rel = str(path.relative_to(root))
            if path.is_symlink():
                found[rel] = os.readlink(path)
            elif path.is_file():
                found[rel] = (path.read_bytes(), stat.S_IMODE(path.stat().st_mode), int(path.stat().st_mtime))
    return found


def folder(b):
    return b.find(None)


# ------------------------------------------------------------------ création

def test_backup_is_private_and_complete(site):
    old = os.umask(0)
    try:
        result = site.create()
    finally:
        os.umask(old)
    path = site.destination / result["name"]
    assert stat.S_IMODE(path.stat().st_mode) == 0o700
    assert {p.name: stat.S_IMODE(p.stat().st_mode) for p in path.iterdir()} == {
        "manifest.json": 0o600, "fichiers.tar.gz": 0o600, "sogo.dump": 0o600}
    with tarfile.open(path / "fichiers.tar.gz") as tar:
        names = tar.getnames()
        assert tar.extractfile("etc/spambuntu/tls/mail.crt").read() == b"certificat"        # le contenu, pas le lien
        assert tar.getmember(f"{VMAIL_USER}/.dovecot.sieve").linkname == "sieve/f.sieve"
    assert MSG in names and f"{VMAIL_USER}/Maildir/tmp" in names and f"{VMAIL_USER}/Maildir/tmp/partiel" not in names
    assert "runuser -u postgres -- pg_dump -Fc --exclude-table-data=sogo_openid sogo" in site.runner.calls


def test_vmail_content_cannot_pull_in_other_files(site, tmp_path):
    secret = put(tmp_path, "secret", b"empreintes")
    home = site.root / VMAIL_USER
    (home / "Maildir/cur/absolu").symlink_to(secret)
    (home / "Maildir/sortant").symlink_to("../../../../../etc/spambuntu")
    os.mkfifo(home / "Maildir/cur/tube")
    (site.root / "var/vmail/autre.fr").symlink_to(tmp_path)
    assert site.create()["skipped"] == 4
    assert b"empreintes" not in gzip.decompress((folder(site) / "fichiers.tar.gz").read_bytes())


def test_copies_with_the_same_name_in_two_folders_are_both_kept(site):
    """« doveadm copy » crée un lien physique du même nom dans l'autre dossier."""
    other = site.root / VMAIL_USER / "Maildir/.Projets/cur"
    other.mkdir(parents=True)
    os.link(site.root / MSG, other / Path(MSG).name)

    def messages():
        return {k: v for k, v in tree(site.root).items() if k.startswith(VMAIL_USER) and "cur/" in k}
    before = messages()
    site.create()
    site.restore(folder(site))
    assert len(before) == 2 and messages() == before


def test_message_renamed_or_moved_during_the_backup_is_not_lost(site, monkeypatch):
    cur = site.root / VMAIL_USER / "Maildir/cur"
    put(site.root, f"{VMAIL_USER}/Maildir/cur/20.M2:2,", b"lu")
    put(site.root, f"{VMAIL_USER}/Maildir/cur/30.M3:2,", b"deplace")
    archive = site.root / VMAIL_USER / "Maildir/.Archive/cur"
    archive.mkdir(parents=True)                                 # « .Archive » est parcouru avant « cur »
    original = bk.ArchiveWriter._entry

    def racing(self, fd, entry, child, follow):
        if entry.name == "20.M2:2," and (cur / entry.name).exists():
            os.rename(cur / "20.M2:2,", cur / "20.M2:2,S")
            os.rename(cur / "30.M3:2,", archive / "30.M3:2,")
        return original(self, fd, entry, child, follow)

    monkeypatch.setattr(bk.ArchiveWriter, "_entry", racing)
    site.create()
    with tarfile.open(folder(site) / "fichiers.tar.gz") as tar:
        names = [n.split("Maildir/")[1] for n in tar.getnames() if ".M2" in n or ".M3" in n]
    assert sorted(names) == [".Archive/cur/30.M3:2,", "cur/20.M2:2,S"]


def test_file_changing_size_keeps_the_archive_valid():
    assert bk.ExactReader(io.BytesIO(b"abc"), 5).read() == b"abc\0\0"
    assert bk.ExactReader(io.BytesIO(b"abcdef"), 2).read() == b"ab"


def test_failed_backup_leaves_nothing_and_keeps_the_old_ones(site):
    site.settings["keep"] = 1
    first = site.create()
    site.write_status(first)
    time.sleep(1.1)
    site.runner.fail = "pg_dump"
    with pytest.raises(bk.BackupError, match="base du webmail impossible : refus$") as err:
        bk.cmd_create(site)
    assert "secretes" not in str(err.value)
    assert [p.name for p in site.destination.iterdir()] == [first["name"]]
    status = json.loads((site.p(bk.boxes.STATE_DIR) / bk.STATUS_NAME).read_text())
    assert status["ok"] is False and status["last"]["name"] == first["name"] and "refus" in status["message"]


def test_retention(site):
    site.settings["keep"] = 3
    for day in range(1, 6):
        (site.destination / f"boites-2026010{day}T000000Z").mkdir(parents=True)
    (site.destination / "boites-20990101T000000Z").mkdir()      # horloge qui a reculé
    (site.destination / ".en-cours-boites-20260101T000000Z").mkdir()
    put(site.destination, "autre/fichier")
    result = site.create()
    assert site.names() == ["boites-20260105T000000Z", result["name"], "boites-20990101T000000Z"]
    assert (site.destination / "autre/fichier").exists()
    assert not list(site.destination.glob(".en-cours*"))


def test_stops_before_filling_the_volume(site):
    site.min_free = 2**62
    with pytest.raises(bk.BackupError, match="espace libre insuffisant"):
        site.create()
    assert site.names() == []


# ------------------------------------------------------------------ réglages

def test_settings(tmp_path):
    conf = tmp_path / "backup.conf"
    assert bk.load_settings(conf)["keep"] == bk.DEFAULT_KEEP
    conf.write_text((ROOT / "appliance/etc/backup.conf.example").read_text(encoding="utf-8"))
    assert bk.load_settings(conf) == {"destination": Path(bk.DEFAULT_DESTINATION), "keep": bk.DEFAULT_KEEP, "mount_point": None}
    for bad in ("keep = 0", "keep = -1", "destination = relatif", "destination = /mnt/../etc", "retention = 3",
                "destination = /ailleurs\nmount_point = /mnt/nas"):
        conf.write_text(f"[backup]\n{bad}\n")
        with pytest.raises(bk.BackupError):
            bk.load_settings(conf)


def test_unmounted_share_is_an_error(site):
    site.settings["mount_point"] = Path("/mnt/nas")
    (site.root / "mnt/nas").mkdir(parents=True)
    for action in (site.create, site.names):
        with pytest.raises(bk.BackupError, match="n'est pas monté"):
            action()


def test_destination_inside_the_data_is_refused(site):
    site.destination = site.root / "var/vmail/sauvegardes"
    with pytest.raises(bk.BackupError, match="dans les données"):
        site.create()


def test_private_files_are_never_opened_over_existing_ones(tmp_path):
    """Un lien vers /dev/null ou un fichier existant n'est jamais ouvert, donc jamais modifié ni changé de droits."""
    before = os.stat("/dev/null").st_mode
    (tmp_path / "lien").symlink_to("/dev/null")
    for path in (tmp_path / "lien", Path("/dev/null")):
        with pytest.raises(FileExistsError):
            bk.secure_create(path)
    with pytest.raises(OSError):
        bk.secure_open(tmp_path / "lien")
    with pytest.raises(bk.BackupError):
        bk.secure_open(Path("/dev/null"))
    assert os.stat("/dev/null").st_mode == before


# ------------------------------------------------------------------ restauration

def test_restore_keeps_the_audit_key_of_the_machine(site):
    """Le journal d'audit n'est pas sauvegardé : avec la clé d'une autre machine, sa chaîne paraîtrait falsifiée."""
    key = put(site.root, "etc/spambuntu/secrets/audit.key", b"machine d'origine", 0o600)
    put(site.root, "etc/spambuntu/secrets/accounts.json", b"{}", 0o600)
    key.parent.chmod(0o700)
    saved = site.destination / site.create()["name"]
    key.write_bytes(b"cette machine")
    site.restore(saved)
    assert key.read_bytes() == b"cette machine" and key.stat().st_mode & 0o777 == 0o600
    assert (key.parent / "accounts.json").read_bytes() == b"{}" and key.parent.stat().st_mode & 0o777 == 0o700
    key.unlink()
    time.sleep(1.1)                                                          # les données mises de côté portent l'heure, à la seconde
    site.restore(saved)
    assert not key.exists()                                                  # machine neuve : elle créera la sienne


def test_restore_after_total_loss(site):
    before = tree(site.root)
    saved = site.destination / site.create()["name"]
    dump = (saved / "sogo.dump").read_bytes()
    for name in ("etc/spambuntu", "etc/dovecot/spambuntu/local.d", "var/vmail/exemple.fr"):
        bk.shutil.rmtree(site.root / name)
    put(site.root, "etc/spambuntu/update-pubkey.pem", b"cle de cette version", 0o644)
    put(site.root, "var/vmail/exemple.fr/a/Maildir/cur/recent", b"apres la sauvegarde")
    pending = put(site.root, "var/lib/spambuntu/boxes/user/boxes-request.json")
    site.runner.calls.clear()
    site.restore(saved)
    after = tree(site.root)
    assert after.pop("etc/spambuntu/update-pubkey.pem")[0] == b"cle de cette version"
    assert set(json.loads(after.pop("etc/spambuntu/holders.json")[0])["accounts"]) == {"a@exemple.fr"}      # reconstitué
    aside = {k: after.pop(k) for k in list(after) if "avant-restauration" in k}
    assert [v[0] for v in aside.values()] == [b"apres la sauvegarde"]        # rien n'est détruit
    before.pop("etc/spambuntu/update-pubkey.pem")
    before.pop(f"{VMAIL_USER}/Maildir/tmp/partiel")
    before["etc/spambuntu/tls/mail.crt"] = after["etc/spambuntu/tls/mail.crt"]
    assert after == before and after["etc/spambuntu/tls/mail.crt"][0] == b"certificat"
    assert site.runner.restored == [dump] and not pending.exists()
    order = [next(i for i, c in enumerate(site.runner.calls) if text in c) for text in (
        "stop spambuntu-webui", "sogo.service postfix", "stop dovecot.service", "pg_dump", "restart spambuntu-boxes-firewall",
        "start spambuntu-boxes-sogo", "pg_restore --clean --if-exists", "spambuntu_boxes.py apply", "start sogo.service",
        "start spambuntu-webui")]
    assert order == sorted(order)
    assert not [p for p in site.root.rglob("*") if "spambuntu-restauration" in p.name or p.name.startswith(".restauration")]


@pytest.mark.parametrize("step", ["pg_restore --clean", "spambuntu_boxes.py apply", "start spambuntu-boxes-sogo"])
def test_failed_restore_puts_everything_back(site, step):
    saved = site.destination / site.create()["name"]
    put(site.root, "var/vmail/exemple.fr/a/Maildir/cur/recent", b"nouveau")
    put(site.root, "etc/default/sogo", b"PREFORK=9\n", 0o644)
    before = tree(site.root)
    site.runner.fail = step
    with pytest.raises(bk.BackupError, match="refus ; l'état précédent a été remis"):
        site.restore(saved)
    assert tree(site.root) == before
    assert site.runner.restored[-1] != (saved / "sogo.dump").read_bytes()        # la base d'avant, pas celle de la sauvegarde
    assert "systemctl start sogo.service" in site.runner.calls and "systemctl start dovecot.service" in site.runner.calls
    assert not [p for p in site.root.rglob("*") if "restauration" in p.name]


def test_damaged_backup_is_refused_before_touching_anything(site):
    saved = site.destination / site.create()["name"]
    data = bytearray((saved / "fichiers.tar.gz").read_bytes())
    data[len(data) // 2] ^= 1
    (saved / "fichiers.tar.gz").write_bytes(data)
    before = tree(site.root)
    for action in (site.verify, site.restore):
        with pytest.raises(bk.BackupError):
            action(saved)
    (saved / "fichiers.tar.gz").write_bytes(data[:50])
    with pytest.raises(bk.BackupError):
        site.verify(saved)
    assert tree(site.root) == before and not site.runner.restored


# ------------------------------------------------------------------ archives hostiles

def member(name, kind=tarfile.REGTYPE, data=b"", link=""):
    ti = tarfile.TarInfo(name)
    ti.type, ti.linkname, ti.size, ti.mode = kind, link, len(data), 0o755 if kind == tarfile.DIRTYPE else 0o600
    return ti, data


def forge(site, extra):
    """Sauvegarde dont le manifeste est juste, mais dont l'archive contient en plus les entrées `extra`."""
    path = site.destination / "boites-20260101T000000Z"
    path.mkdir(parents=True)
    members = [member("etc/spambuntu", tarfile.DIRTYPE), member("etc/spambuntu/role", data=b"boxes\n"),
               member("etc/spambuntu/boxes.json", data=json.dumps(config()).encode()),
               member("etc/spambuntu/sogo-db.password", data=b"a" * 40), member("var/vmail", tarfile.DIRTYPE),
               member("var/vmail/exemple.fr", tarfile.DIRTYPE), member(VMAIL_USER, tarfile.DIRTYPE), *extra]
    with tarfile.open(path / "fichiers.tar.gz", "w:gz") as tar:
        for ti, data in members:
            tar.addfile(ti, io.BytesIO(data))
    (path / "sogo.dump").write_bytes(b"PGDMP")

    def summary(name):
        data = (path / name).read_bytes()
        return {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    (path / "manifest.json").write_text(json.dumps({
        "format": 1, "created": 1, "version": "1", "hostname": "h", "entries": len(members),
        "bytes": sum(ti.size for ti, _ in members), "files": {n: summary(n) for n in ("fichiers.tar.gz", "sogo.dump")}}))
    return path


SYM, LNK, DIR = tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.DIRTYPE


@pytest.mark.parametrize("extra", [
    [member("../evade", data=b"x")],
    [member("/etc/cron.d/evade", data=b"x")],
    [member("etc/cron.d/evade", data=b"x")],
    [member("etc/spambuntu/../cron.d/evade", data=b"x")],
    [member("etc/spambuntu-autre", data=b"x")],
    [member(f"{VMAIL_USER}/../../../../etc/evade", data=b"x")],
    [member("var/vmail/.restauration/x", data=b"x")],
    [member("etc/spambuntu/passwd", SYM, link="/etc/passwd")],
    [member("etc/spambuntu/passwd", SYM, link="role")],
    [member(f"{VMAIL_USER}/l", SYM, link="/etc")],
    [member(f"{VMAIL_USER}/l", SYM, link="../b")],
    [member(f"{VMAIL_USER}/l", SYM, link="d/../../b")],
    [member("var/vmail/exemple.fr/b", SYM, link="a")],
    [member(f"{VMAIL_USER}/l", LNK, link="etc/spambuntu/sogo-db.password")],
    [member(f"{VMAIL_USER}/null", tarfile.CHRTYPE)],
    [member(f"{VMAIL_USER}/tube", tarfile.FIFOTYPE)],
    [member(f"{VMAIL_USER}/creux", tarfile.GNUTYPE_SPARSE)],
    [member("etc/default/sogo", DIR)],
    [member("etc/dovecot/spambuntu/local.d", data=b"x")],
    [member("etc/spambuntu/role", data=b"gateway\n")],                           # doublon
    [member(f"{VMAIL_USER}/s", SYM, link="d"), member(f"{VMAIL_USER}/s/x", data=b"x")],    # écriture à travers un lien
], ids=lambda e: f"{e[-1][0].name[:40]}-{e[-1][0].type.decode()}-{e[-1][0].linkname}".replace("/", "|"))
def test_hostile_archive_is_refused(site, extra):
    before = tree(site.root)
    path = forge(site, extra)
    for action in (site.verify, site.restore):
        with pytest.raises(bk.BackupError, match="refusée|illisible"):
            action(path)
    assert tree(site.root) == before
    assert not [p for p in site.root.rglob("*") if "evade" in p.name or "restauration" in p.name]


def test_hostile_modes_and_sizes(site):
    setuid = member("etc/spambuntu/outil", data=b"x")
    setuid[0].mode = 0o6777
    path = forge(site, [setuid])
    site.restore(path)
    assert stat.S_IMODE((site.root / "etc/spambuntu/outil").stat().st_mode) == 0o755
    manifest = json.loads((path / "manifest.json").read_text())
    for change in ({"bytes": 10}, {"entries": 3}, {"format": 2}, {"files": {}}, {"created": "x"}, {"hostname": "a\x1b[2J"}):
        (path / "manifest.json").write_text(json.dumps({**manifest, **change}))
        with pytest.raises(bk.BackupError):
            site.verify(path)


def test_backup_of_another_role_or_with_an_invalid_configuration(site):
    path = forge(site, [])
    data = json.loads((path / "manifest.json").read_text())
    assert site.verify(path) == data
    before = tree(site.root)
    bad = gzip.decompress((path / "fichiers.tar.gz").read_bytes()).replace(b"boxes\n", b"other\n")
    raw = gzip.compress(bad)
    (path / "fichiers.tar.gz").write_bytes(raw)
    data["files"]["fichiers.tar.gz"] = {"size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    (path / "manifest.json").write_text(json.dumps(data))
    with pytest.raises(bk.BackupError, match="ne vient pas d'un nœud Boîtes"):
        site.restore(path)
    assert tree(site.root) == before and "systemctl start sogo.service" in site.runner.calls


def test_find(site):
    with pytest.raises(bk.BackupError, match="aucune sauvegarde"):
        site.find(None)
    name = site.create()["name"]
    assert site.find(name) == site.find(None) == site.find(str(site.destination / name))
    for bad in ("..", "boites-inconnue", ".en-cours-x"):
        with pytest.raises(bk.BackupError, match="introuvable"):
            site.find(bad)


# ------------------------------------------------------------------ installation et console

def test_installed_parts(boxes):  # noqa: F811
    script, dest, _ = boxes
    conf = dest / "etc/spambuntu/backup.conf"
    assert "destination = /var/backups/spambuntu-boites" in conf.read_text(encoding="utf-8")
    unit = (dest / "etc/systemd/system/spambuntu-boxes-backup.service").read_text(encoding="utf-8")
    assert "ExecStart=/usr/local/sbin/spambuntu-boxes-backup create" in unit and "TimeoutStartSec=infinity" in unit
    assert "Persistent=true" in (dest / "etc/systemd/system/spambuntu-boxes-backup.timer").read_text(encoding="utf-8")
    assert "enable spambuntu-boxes-backup.timer" in (script.parent / "manifest.d/50-boites.conf").read_text(encoding="utf-8")
    allowed = [line for line in (dest / "etc/sudoers.d/spambuntu-boxes").read_text(encoding="utf-8").splitlines() if "backup" in line]
    assert [line.strip(" ,\\") for line in allowed] == ["/usr/local/sbin/spambuntu-boxes-backup console"]     # aucun argument libre


def test_console_shows_the_last_backup(admin):  # noqa: F811
    def card():
        return admin.get("/").split("<h2>Sauvegarde</h2>")[1].split("</section>")[0]
    status = admin.state / "backup-status.json"
    admin.state.mkdir(exist_ok=True)
    assert "Aucune" in card() and "jamais" in card()
    now = int(time.time())
    last = {"name": "boites-20260101T000000Z", "at": now, "size": 5 * 2**20}
    status.write_text(json.dumps({"ok": True, "at": now, "message": "", "last": last, "destination": "/mnt/nas", "same_volume": False}))
    assert "Réussie" in card() and "5,0 Mo" in card() and "/mnt/nas" in card() and "même volume" not in card()
    status.write_text(json.dumps({"ok": True, "at": now, "last": {**last, "at": now - 3 * 86400}, "same_volume": True}))
    assert "En retard" in card() and "même volume" in card()
    status.write_text(json.dumps({"ok": False, "at": now, "message": "partage <absent>", "last": last}))
    assert "En échec" in card() and "partage &lt;absent&gt;" in card()
    assert "<form" not in card()
