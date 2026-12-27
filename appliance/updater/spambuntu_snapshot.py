#!/usr/bin/python3 -I
"""État du système avant une mise à jour, pour un vrai retour arrière.

Changer le lien « current » ne suffit pas : Rspamd, Postfix, systemd et sudo lisent des fichiers hors de /opt/spambuntu, écrits par la
nouvelle version. « save » (pre-update.sh) les archive avant tout changement ; « restore » (post-update.sh lors d'un retour arrière)
remet exactement ces fichiers, arrête les services apparus depuis, puis fait appliquer par l'ancienne version la configuration ACTUELLE
(les domaines ajoutés depuis sont gardés). Si l'ancienne version la refuse, celle d'avant la mise à jour est remise, et l'actuelle
reste dans /var/lib/spambuntu/backups. Bibliothèque standard uniquement : ce fichier est aussi copié à côté des sauvegardes, pour les
versions qui ne le connaissent pas encore (0.3.0).
"""
from __future__ import annotations

import argparse
import io
import re
import shutil
import subprocess
import sys
import tarfile
import time
from pathlib import Path

# Volontairement absents : /etc/netplan et /etc/cloud. Le réseau réglé dans la console se lit sans Spambuntu ; revenir à une version ne change pas
# l'adresse de la machine.
SYSTEM = (   # remis à l'identique : un fichier de ces motifs absent de l'archive est supprimé
    "etc/rspamd/rspamd.local.lua", "etc/rspamd/local.d", "etc/rspamd/override.d", "etc/rspamd/spambuntu",
    "etc/postfix/main.cf", "etc/postfix/master.cf", "etc/postfix/spambuntu",
    "etc/systemd/system/spambuntu*", "etc/systemd/system/*.wants/spambuntu*", "etc/systemd/system/*.d/spambuntu*.conf",
    "etc/sudoers.d/spambuntu*", "usr/local/sbin/spambuntu*", "etc/logrotate.d/spambuntu", "etc/update-motd.d/90-spambuntu",
    "etc/clamav/clamd.conf", "etc/clamav/freshclam.conf", "etc/unbound/unbound.conf.d/spambuntu.conf",
    # Nœud Boîtes. Ni « etc/dovecot/spambuntu/local.d » (réglages de l'administrateur) ni sogo.conf (régénéré par SOGo à son démarrage).
    "etc/dovecot/dovecot.conf", "etc/dovecot/spambuntu/users", "etc/dovecot/spambuntu/sieve", "etc/nginx/sites-available/spambuntu*",
    "etc/nginx/sites-enabled/spambuntu*",
    "etc/nginx/spambuntu", "etc/dovecot/spambuntu/identite.conf", "etc/dovecot/spambuntu/webmail.principal",
    "etc/dovecot/spambuntu/partage.conf", "etc/sysctl.d/60-spambuntu*",
)
CONFIG = ("etc/spambuntu/mail.json", "etc/spambuntu/conf.d", "etc/spambuntu/boxes.json", "etc/spambuntu/identity.json",
          "etc/spambuntu/directory-accounts.json", "etc/spambuntu/access.json",
          "etc/spambuntu/access-enrolled.json", "etc/spambuntu/sharing.json")   # remis seulement si l'ancienne version refuse l'actuelle
BACKUPS = "var/lib/spambuntu/backups"
KEEP = 3
# Jamais arrêtées ni relancées ici : la mise à jour tourne dans l'une d'elles, et le moteur relance lui-même la console.
SPARED = re.compile(r"spambuntu-(update-.*|sandbox-update\..*|boxes-update[.-].*|webui\.service)")


def files(root: Path, patterns) -> list:
    """Fichiers et liens (chemins relatifs à la racine) couverts par ces motifs."""
    found = set()
    for pattern in patterns:
        for path in root.glob(pattern):
            if path.is_dir() and not path.is_symlink():
                found.update(p for p in path.rglob("*") if p.is_symlink() or p.is_file())
            else:
                found.add(path)
    return sorted(str(p.relative_to(root)) for p in found)


def archive(root: Path, dest: Path, patterns) -> int:
    dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    names = files(root, patterns)
    tmp = dest.with_name(f".{dest.name}.tmp")
    tmp.unlink(missing_ok=True)
    tmp.touch(mode=0o600)                                    # clés et secrets : root seul
    with open(tmp, "wb") as fh, tarfile.open(fileobj=fh, mode="w:gz") as tar:
        for name in names:
            tar.add(root / name, arcname=name, recursive=False)
        info = tarfile.TarInfo("COMPLET")                    # dernière entrée : une archive tronquée n'est jamais utilisée
        tar.addfile(info, io.BytesIO(b""))
    tmp.replace(dest)
    return len(names)


def path_for(root: Path, version: str) -> Path:
    if not re.fullmatch(r"[0-9A-Za-z.+-]{1,64}", version):
        raise SystemExit(f"version invalide : {version}")
    return root / BACKUPS / f"etat-{version}.tar.gz"


def save(root: Path, version: str) -> int:
    dest = path_for(root, version)
    count = archive(root, dest, SYSTEM + CONFIG)
    shutil.copyfile(__file__, dest.parent / "spambuntu_snapshot.py")
    for stale in sorted(dest.parent.glob("etat-*.tar.gz"), key=lambda p: p.stat().st_mtime)[:-KEEP]:
        stale.unlink()
    print(f"État du système avant la mise à jour gardé ({count} fichiers)")
    return 0


def run(root: Path, *cmd) -> bool:
    """Commande système ; ignorée hors du système réel (essais dans un DESTDIR)."""
    if root != Path("/"):
        return True
    done = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if done.returncode:
        print(f"{' '.join(cmd)} : {(done.stderr or done.stdout).strip()[-400:]}")
    return done.returncode == 0


def extract(root: Path, tar: tarfile.TarFile, patterns) -> None:
    wanted = [m for m in tar.getmembers() if any(Path(m.name).match(p) or m.name.startswith(p + "/") for p in patterns)]
    names = {m.name for m in wanted}
    for name in files(root, patterns):
        if name not in names:
            (root / name).unlink()
    for member in wanted:
        target = root / member.name
        if target.is_symlink() or target.exists():
            target.unlink()                                  # jamais d'écriture à travers un lien
        tar.extract(member, root, filter="tar")


def apply(root: Path) -> bool:
    if root != Path("/"):
        return True
    for program in ("spambuntu-config", "spambuntu-mail", "spambuntu-boxes"):   # la 0.3.0 n'a que le deuxième ; nœud Boîtes : le dernier
        if Path("/usr/local/sbin", program).exists():
            return run(root, f"/usr/local/sbin/{program}", "apply")
    return True                                              # nœud sandbox : pas de configuration de messagerie


def restore(root: Path, version: str) -> int:
    source = path_for(root, version)
    if not source.is_file():
        print(f"Aucun état gardé pour la version {version} : les fichiers système restent ceux de la version quittée")
        return 0
    with tarfile.open(source) as tar:
        names = set(tar.getnames())
        if "COMPLET" not in names:
            print("État du système illisible : il n'est pas utilisé")
            return 1
        kept = root / BACKUPS / f"avant-retour-{time.strftime('%Y%m%d-%H%M%S')}.tar.gz"
        archive(root, kept, SYSTEM + CONFIG)
        units = [Path(n).name for n in files(root, ["etc/systemd/system/spambuntu*"])]
        for unit in units:
            if f"etc/systemd/system/{unit}" not in names and not SPARED.fullmatch(unit) and "@" not in unit:
                run(root, "systemctl", "disable", "--now", unit)
        extract(root, tar, SYSTEM)
        run(root, "systemctl", "daemon-reload")
        ok = apply(root)
        if not ok:
            print("La version précédente refuse la configuration actuelle : celle d'avant la mise à jour est remise")
            extract(root, tar, CONFIG)
            ok = apply(root)
    for unit in sorted(n.rsplit("/", 1)[1] for n in names if re.fullmatch(r"etc/systemd/system/spambuntu[^/]*\.(service|timer)", n)):
        if not SPARED.fullmatch(unit):
            run(root, "systemctl", "try-restart", unit)      # relance l'ancien code ; sans effet sur une unité arrêtée
    for unit in ("rspamd.service", "postfix.service"):
        run(root, "systemctl", "try-restart", unit)
    print(f"Fichiers système de la version {version} remis (état quitté gardé dans /{BACKUPS}/{kept.name})")
    return 0 if ok else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-snapshot", description="état du système avant une mise à jour")
    ap.add_argument("action", choices=("save", "restore"))
    ap.add_argument("version")
    ap.add_argument("--root", type=Path, default=Path("/"), help="racine (essais)")
    a = ap.parse_args(argv)
    return (save if a.action == "save" else restore)(a.root, a.version)


if __name__ == "__main__":
    sys.exit(main())
