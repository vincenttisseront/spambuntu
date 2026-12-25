#!/usr/bin/env python3
"""Administration du sandbox sur la passerelle.

  spambuntu-sandboxctl analyze [--mode MODE] < message.eml    verdict statique JSON d'un message (sans cache)
  spambuntu-sandboxctl show | check                            configuration active | est-elle valide ?
  spambuntu-sandboxctl init                                    root : crée l'autorité des workers si elle n'existe pas

Commandes de la console (JSON, autorisées une à une dans sudoers/spambuntu-sandbox) :
  list [--verdict V] [--text T] [--days N] [--active] [--page N]    analyses et compteurs
  report ID | preview ID                                       rapport complet | aperçu PNG en base64
  submit NOM --file CHEMIN --actor NOM                         dépôt manuel (fichier déposé par la console, supprimé ensuite)
  rerun ID --actor NOM                                         relance une analyse
  workers | pair --actor NOM | revoke ID | forget ID           workers et appairage
  update-worker ID --actor NOM                                 demande à un worker de prendre la version de la passerelle

Lancé en root par sudo, ce programme abandonne ses droits (compte spambuntu-sandboxd) avant de lire la base ou un rapport.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import json
import os
import re
import sqlite3
import stat
import sys
import time
from pathlib import Path

sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), str(Path(__file__).resolve().parent.parent / "common")]     # exécuté avec python3 -I
import spambuntu_sandbox as sb  # noqa: E402
import spambuntu_sandbox_pki as pki  # noqa: E402
import spambuntu_sandbox_report as reports  # noqa: E402
import spambuntu_sandbox_store as storage  # noqa: E402

ACCOUNT = "spambuntu-sandboxd"
UPLOADS = Path("/var/lib/spambuntu/conf/user/sandbox-depot")        # inscriptible par la console seulement
UPLOAD_RE = re.compile(r"[0-9a-f]{32}\.depot")
ACTOR_RE = re.compile(r"[A-Za-z0-9._@-]{1,64}")
PER_PAGE = 50


def drop_privileges(account: str = ACCOUNT) -> None:
    os.umask(0o007)
    if os.geteuid() != 0:
        return
    import pwd
    user = pwd.getpwnam(account)
    os.initgroups(account, user.pw_gid)
    os.setgid(user.pw_gid)
    os.setuid(user.pw_uid)


def take_upload(path: str, limit: int, directory: Path = UPLOADS) -> bytes:
    """Lit puis supprime le fichier déposé par la console : fichier ordinaire, directement dans son répertoire, jamais un lien."""
    if Path(path).parent != directory or not UPLOAD_RE.fullmatch(Path(path).name):
        raise storage.StoreError("Fichier déposé introuvable")
    try:
        parent = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        raise storage.StoreError("Fichier déposé introuvable") from None
    try:
        fd = os.open(Path(path).name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                raise storage.StoreError("Fichier déposé invalide")
            data = fh.read(limit + 1)
    except OSError:
        raise storage.StoreError("Fichier déposé introuvable") from None
    finally:
        with contextlib.suppress(OSError):
            os.unlink(Path(path).name, dir_fd=parent)
        os.close(parent)
    if len(data) > limit:
        raise storage.StoreError(f"Fichier trop gros ({limit // 1048576} Mo au plus)")
    if not data:
        raise storage.StoreError("Fichier vide")
    return data


def version() -> str:
    """Version en service sur la passerelle."""
    try:
        return (Path(__file__).resolve().parent.parent / "VERSION").read_text(encoding="utf-8").strip()[:60]
    except OSError:
        return ""


def view(row: dict) -> dict:
    return {k: v for k, v in row.items() if k not in ("passwords", "lease", "lease_until")}


def report_view(store: storage.Store, ident: int) -> dict:
    row = store.get(ident)
    if row is None:
        raise storage.StoreError("Analyse introuvable")
    report, png = store.get_report(ident)
    names = {w["id"]: w["name"] for w in store.workers()}
    data = {**view(row), "ai": json.loads(row["ai"]) if row["ai"] else None, "worker_name": names.get(row["worker"], ""), "links": store.links(ident),
            "has_sample": store.has_sample(row["sha256"]), "has_preview": bool(png)}
    if report:
        data["report"] = {**report, "behaviors": reports.behaviors_of(report), "attack": reports.attack_of(report), "indicators": reports.indicators(report)}
    return data


def run(args, store: storage.Store) -> dict:
    if args.cmd == "list":
        since = time.time() - args.days * 86400
        rows, total = store.search(verdict=args.verdict, text=args.text[:100], since=since, state="actif" if args.active else "", offset=(args.page - 1) * PER_PAGE, limit=PER_PAGE)
        return {"analyses": rows, "total": total, "per_page": PER_PAGE, "counts": store.counts(since), "alive": store.alive()}
    if args.cmd == "lookup":
        return {"analyses": store.lookup(args.qid or "", args.arrived, args.sha256[:100])}
    if args.cmd == "report":
        return {"analysis": report_view(store, args.id)}
    if args.cmd == "preview":
        return {"png": base64.b64encode(store.get_report(args.id)[1]).decode("ascii")}
    if args.cmd == "submit":
        cfg = sb.load_config()
        name = sb.clean_name(re.split(r"[/\\]", args.name)[-1]) or "fichier"
        row = store.submit(args.data, name, sb.sniff(args.data, name), source="dépôt", actor=args.actor, priority=5, report_days=cfg["report_days"])
        return {"id": row["id"], "known": row["state"] not in storage.ACTIVE}
    if args.cmd == "rerun":
        return {"id": store.rerun(args.id, args.actor)}
    if args.cmd == "workers":
        now, mine, follow = time.time(), version(), sb.load_config()["workers_follow"]
        rows = [{**w, "online": not w["revoked"] and w["last_seen"] > now - storage.ALIVE,
                 **storage.update_view(w["info"], mine, now, follow, store.requested_update(w["id"], mine), w["busy"])} for w in store.workers()]
        return {"workers": rows, "pairing": store.pairing_state(), "ca_ready": (pki.DIRECTORY / "ca.crt").is_file(), "version": mine, "follow": follow}
    if args.cmd == "update-worker":
        store.request_update(args.id, version(), args.actor)
        return {"message": "Mise à jour demandée : ce worker la prendra dans les deux minutes, après son analyse en cours"}
    if args.cmd == "pair":
        try:
            authority, relay = pki.fingerprint((pki.DIRECTORY / "ca.crt").read_bytes()), pki.relay_key(pki.DIRECTORY)
        except OSError:
            raise storage.StoreError("L'autorité du sandbox n'est pas encore créée : redémarrez le service spambuntu-sandbox-gw") from None
        code, secret = pki.new_code(authority, relay)
        return {"code": code, "expires": store.new_pairing(secret, args.actor)}
    if args.cmd == "export-workers":
        return {"workers": store.export_workers()}
    if args.cmd == "import-workers":
        return {"added": store.import_workers(args.workers, args.replace)}
    if args.cmd == "revoke":
        store.revoke(args.id)
        return {"message": "Worker révoqué : son certificat est refusé dès maintenant"}
    store.forget(args.id)
    return {"message": "Worker retiré de la liste"}


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="spambuntu-sandboxctl", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    def bounded(low, high):
        def check(text):
            value = int(text)
            if not low <= value <= high:
                raise argparse.ArgumentTypeError(f"entre {low} et {high}")
            return value
        return check

    def actor(text):
        if not ACTOR_RE.fullmatch(text):
            raise argparse.ArgumentTypeError("nom d'acteur invalide")
        return text

    def matching(pattern, label):
        def check(text):
            if not re.fullmatch(pattern, text):
                raise argparse.ArgumentTypeError(f"{label} invalide")
            return text
        return check
    an = sub.add_parser("analyze")
    an.add_argument("--mode", choices=["monitor", "enforce"], default=None, help="force le mode (sinon : configuration active)")
    for name in ("show", "check", "init", "workers", "pair"):
        sub.add_parser(name)
    # Appelées par spambuntu-backup (root) seulement : absentes des commandes permises à la console.
    sub.add_parser("export-workers", help="workers appairés, pour la sauvegarde")
    sub.add_parser("import-workers", help="workers d'une sauvegarde, sur l'entrée standard").add_argument("--replace", action="store_true")
    ls = sub.add_parser("list")
    ls.add_argument("--verdict", choices=["", "clean", "suspicious", "malicious", "error"], default="")
    ls.add_argument("--text", default="")
    ls.add_argument("--days", type=bounded(1, 365), default=30)
    ls.add_argument("--active", action="store_true")
    ls.add_argument("--page", type=bounded(1, 100000), default=1)
    lk = sub.add_parser("lookup", help="analyses d'un message ou d'une empreinte")
    lk.add_argument("--qid", type=matching(r"[0-9A-Za-z]{6,25}", "identifiant"), default=None)
    lk.add_argument("--arrived", type=bounded(0, 1 << 40), default=0)
    lk.add_argument("--sha256", type=matching(r"[0-9a-f]{64}", "empreinte"), action="append", default=[])
    for name in ("report", "preview", "rerun", "revoke", "forget", "update-worker"):
        sub.add_parser(name).add_argument("id", type=bounded(1, 1 << 53))
    up = sub.add_parser("submit")
    up.add_argument("name")
    up.add_argument("--file", required=True)
    for name in ("submit", "rerun", "pair", "revoke", "update-worker"):
        sub.choices[name].add_argument("--actor", type=actor, default="console")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.cmd == "init":
        if os.geteuid() != 0:
            print("Erreur : cette commande doit être exécutée en root.", file=sys.stderr)
            return 1
        print("Autorité du sandbox créée." if pki.init() else "Autorité du sandbox déjà en place.")
        return 0
    if args.cmd == "analyze":
        cfg = sb.load_config()
        cfg = {**cfg, "mode": args.mode} if args.mode else cfg
        json.dump(sb.analyze_message(sys.stdin.buffer.read(), cfg), sys.stdout, ensure_ascii=False, indent=2)
        print()
        return 0
    if args.cmd == "show":
        json.dump(sb.load_config(), sys.stdout, ensure_ascii=False, indent=2)
        print()
        return 0
    if args.cmd == "check":
        try:
            sb.validate_config(json.loads(Path(sb.CONFIG_PATH).read_text(encoding="utf-8")))
        except FileNotFoundError:
            print("Aucune configuration : le sandbox est désactivé (mode off).")
            return 0
        except (OSError, ValueError, sb.SandboxError) as exc:
            print(f"Configuration invalide : {exc}", file=sys.stderr)
            return 1
        print("Configuration valide.")
        return 0
    try:
        if args.cmd == "submit":
            args.data = take_upload(args.file, sb.load_config()["max_file_mb"] * 1024 * 1024)
        if args.cmd == "import-workers":
            try:
                args.workers = json.loads(sys.stdin.buffer.read(1 << 20))
            except ValueError:
                raise storage.StoreError("Liste de workers illisible") from None
        drop_privileges()
        print(json.dumps({"ok": True, **run(args, storage.Store())}, ensure_ascii=False))
        return 0
    except (storage.StoreError, sqlite3.Error, OSError, KeyError) as exc:
        message = str(exc) if isinstance(exc, storage.StoreError) else f"Base du sandbox indisponible ({type(exc).__name__})"
        print(json.dumps({"ok": False, "error": message}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    sys.exit(main())
