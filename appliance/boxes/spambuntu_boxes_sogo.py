#!/usr/bin/env python3
"""Base de données du webmail SOGo sur le nœud Boîtes.

  spambuntu_boxes_sogo.py init   génère sogo.conf, crée le rôle, la base et les tables s'ils manquent, puis copie les
                                 comptes (root)
  spambuntu_boxes_sogo.py sync   copie les comptes actifs de boxes.json dans la base et vide le cache (root)

« init » est lancé par spambuntu-boxes-sogo.service avant chaque démarrage de SOGo (PostgreSQL ne tourne pas pendant
l'installation depuis l'ISO) ; « sync » par « spambuntu-boxes apply ». Les deux peuvent être relancés sans risque.

La table des comptes appartient à « postgres » : SOGo ne peut que la lire. Bibliothèque standard uniquement.
"""
from __future__ import annotations

import argparse
import os
import re
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))        # « python3 -I » n'ajoute pas le dossier du script
import spambuntu_boxes as boxes  # noqa: E402
import spambuntu_boxes_identity as identity  # noqa: E402
import spambuntu_boxes_sharing as sharing  # noqa: E402

DB = "sogo"
USERS_TABLE = "spambuntu_users"
PASSWORD_FILE = Path("/etc/spambuntu/sogo-db.password")         # créé par boxes/configure.sh, root 0600
CONF_TEMPLATE = Path(__file__).resolve().with_name("sogo") / "sogo.conf"
SOGO_CONF = Path("/etc/sogo/sogo.conf")
CACHE_SOCKET = "/run/spambuntu-boxes-cache/memcached.sock"
INIT_PORT = "127.0.0.1:20001"                                   # jamais publié par nginx
# Tables que SOGo crée lui-même à son premier démarrage (mode « tables communes » de sogo.conf).
SOGO_TABLES = ("sogo_user_profile", "sogo_folder_info", "sogo_store", "sogo_acl", "sogo_cache_folder",
               "sogo_sessions_folder", "sogo_admin", "sogo_quick_contact", "sogo_quick_appointment")
OPENID_TABLE = "sogo_openid"                                    # créée seulement avec le service de connexion


class SogoError(boxes.BoxesError):
    """Opération impossible (message destiné à l'administrateur)."""


def psql(sql: str, db: str = DB, run=subprocess.run) -> str:
    """Exécute du SQL en tant que « postgres » (socket local, aucun mot de passe). Le SQL passe par l'entrée standard :
    il contient des empreintes, et les arguments d'un processus sont lisibles par tous."""
    res = run(["runuser", "-u", "postgres", "--", "psql", "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-d", db],
              input=sql, capture_output=True, text=True, encoding="utf-8", timeout=120, check=False, cwd="/")
    if res.returncode != 0:
        # Première ligne seulement : la suite (LINE, CONTEXT) peut citer les données.
        raise SogoError(f"PostgreSQL : {((res.stderr or '').strip().splitlines() or ['erreur inconnue'])[0][:300]}")
    return res.stdout


def personal_aliases(cfg: dict) -> dict:
    """Alias qui ne mènent qu'à un seul compte : ses autres adresses d'expéditeur dans le webmail. Un alias partagé
    (contact@ vers plusieurs personnes) n'en fait pas partie : SOGo l'attribuerait à une seule d'entre elles."""
    result = {}
    accounts = {a["address"] for a in cfg["accounts"]}
    for alias in cfg["aliases"]:
        if len(alias["targets"]) == 1 and alias["targets"][0] in accounts:
            result.setdefault(alias["targets"][0], []).append(alias["address"])
    return result


def _copy(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r")


def users_sql(cfg: dict, passwords: dict | None = None) -> str:
    """Remplace d'un bloc le contenu de la table. Un compte désactivé n'y figure pas : aucune connexion possible. `passwords` : empreintes
    propres à SOGo pour les comptes de l'annuaire (identity.sogo_passwords)."""
    passwords = passwords or {}
    aliases = personal_aliases(cfg)
    rows = "".join(
        "\t".join(_copy(v) for v in (a["address"], a["address"], passwords.get(a["address"], a["password_hash"]), a["name"] or a["address"],
                                     a["address"], " ".join(aliases.get(a["address"], [])))) + "\n"
        # Une boîte partagée y figure, avec une empreinte impossible à satisfaire : SOGo lui connaît ainsi un agenda, un carnet et un nom.
        for a in cfg["accounts"] if a["enabled"] or a.get("shared"))
    return ("BEGIN;\n"
            f"DELETE FROM {USERS_TABLE};\n"         # et non TRUNCATE : SOGo continue de lire l'ancien contenu
            f"COPY {USERS_TABLE} (c_uid, c_name, c_password, c_cn, mail, aliases) FROM stdin;\n"
            f"{rows}\\.\n"
            "COMMIT;\n")


def flush_cache(path: str = CACHE_SOCKET) -> bool:
    """Vide le cache de SOGo : un mot de passe changé ou un compte retiré y resterait valable plusieurs minutes."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(5)
            s.connect(path)
            s.sendall(b"flush_all\r\n")
            return s.recv(64).startswith(b"OK")
    except (FileNotFoundError, ConnectionRefusedError):
        return True             # cache arrêté : il repartira vide
    except OSError:
        return False


def share(flush=flush_cache) -> None:
    """Droits et identités des boîtes partagées dans le webmail."""
    sharing.settle_webmail(psql)
    if not flush():
        raise SogoError("le cache du webmail n'a pas pu être vidé")


def sync(cfg: dict, run=subprocess.run, flush=flush_cache, passwords: dict | None = None) -> None:
    psql(users_sql(cfg, passwords), run=run)
    if not flush():
        raise SogoError("le cache du webmail n'a pas pu être vidé")


# --------------------------------------------------------------------------- création

def read_password(path: Path = PASSWORD_FILE) -> str:
    try:
        password = path.read_text(encoding="ascii").strip()
    except (OSError, ValueError) as exc:
        raise SogoError(f"{path} illisible : {exc}") from None
    if not re.fullmatch(r"[A-Za-z0-9]{24,128}", password):
        raise SogoError(f"mot de passe de base invalide ({path})")
    return password


def system_timezone(localtime: Path = Path("/etc/localtime")) -> str:
    """Fuseau de la machine, lu à chaque démarrage : l'installateur d'Ubuntu ne le règle qu'au premier."""
    try:
        name = os.readlink(localtime).partition("zoneinfo/")[2]
    except OSError:
        name = ""
    return name if re.fullmatch(r"[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*", name) else "Europe/Paris"


def read_identity(path: Path | None = None) -> str:
    """Réglages du service de connexion, écrits par « spambuntu-boxes apply » ; vide : SOGo vérifie lui-même les mots de passe."""
    try:
        return Path(path or identity.SOGO_EXTRA).read_text(encoding="utf-8")
    except FileNotFoundError:
        return ""


def render_conf(template: str, password: str, timezone: str, extra: str = "") -> str:
    if extra:
        extra += f'  OCSOpenIdURL = "@DB@/{OPENID_TABLE}";\n'
    return (template.replace("  /*@IDENTITE@*/\n", extra or "  SOGoSMTPAuthenticationType = PLAIN;\n")
            .replace("@DB@", f"postgresql://{DB}:{password}@127.0.0.1:5432/{DB}")
            .replace("@TIMEZONE@", timezone))


def setup_sql(password: str) -> str:
    return (f"SELECT 'CREATE ROLE {DB}' WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{DB}') \\gexec\n"
            f"ALTER ROLE {DB} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '{password}';\n"
            # template0 : l'encodage ne dépend pas de la langue choisie à l'installation d'Ubuntu.
            f"SELECT 'CREATE DATABASE {DB} TEMPLATE template0 ENCODING ''UTF8'' LOCALE ''C.UTF-8''' "
            f"WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = '{DB}') \\gexec\n"
            f"REVOKE ALL ON DATABASE {DB} FROM PUBLIC;\n"
            f"GRANT CONNECT, TEMPORARY ON DATABASE {DB} TO {DB};\n")


# SOGo crée ses tables, mais n'est propriétaire ni de la base ni du schéma : il ne peut pas remplacer celle des comptes.
SCHEMA_SQL = (f"GRANT USAGE, CREATE ON SCHEMA public TO {DB};\n"
              f"CREATE TABLE IF NOT EXISTS {USERS_TABLE} (c_uid text PRIMARY KEY, c_name text NOT NULL, "
              "c_password text NOT NULL, c_cn text NOT NULL, mail text NOT NULL, aliases text NOT NULL);\n"
              f"REVOKE ALL ON {USERS_TABLE} FROM PUBLIC, {DB};\n"
              f"GRANT SELECT ON {USERS_TABLE} TO {DB};\n")


# Personnes à qui `owner` a accordé l'envoi en son nom, dans le webmail. Seule chose que voit le compte du contrôle des envois
# (spambuntu_boxes_policy.py). La fonction appartient à « sogo », comme la table qu'elle lit : elle ne donne pas les droits de « postgres ».
DELEGATES_SQL = (f"SELECT 'CREATE ROLE \"{sharing.ACCOUNT}\" LOGIN' WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{sharing.ACCOUNT}') \\gexec\n"
                 "CREATE OR REPLACE FUNCTION public.spambuntu_delegates(owner text) RETURNS SETOF text LANGUAGE sql STABLE SECURITY DEFINER"
                 " SET search_path = pg_catalog, pg_temp AS $$ SELECT jsonb_array_elements_text(d.list) FROM (SELECT c_settings::jsonb #> '{Mail,DelegateTo}' AS list"
                 " FROM public.sogo_user_profile WHERE c_uid = owner AND c_settings <> '') d WHERE jsonb_typeof(d.list) = 'array' $$;\n"
                 f"ALTER FUNCTION public.spambuntu_delegates(text) OWNER TO {DB};\n"
                 "REVOKE ALL ON FUNCTION public.spambuntu_delegates(text) FROM PUBLIC;\n"
                 f"GRANT CONNECT ON DATABASE {DB} TO \"{sharing.ACCOUNT}\";\n"
                 f"GRANT USAGE ON SCHEMA public TO \"{sharing.ACCOUNT}\";\n"
                 f"GRANT EXECUTE ON FUNCTION public.spambuntu_delegates(text) TO \"{sharing.ACCOUNT}\";\n")


def missing_tables(run=subprocess.run) -> list:
    present = set(psql("SELECT tablename FROM pg_tables WHERE schemaname = 'public';\n", run=run).split())
    return [t for t in (*SOGO_TABLES, *([OPENID_TABLE] if read_identity() else [])) if t not in present]


def create_tables(timeout: int = 90) -> None:
    """Fait créer ses tables par SOGo avec UN SEUL processus : au premier démarrage normal, plusieurs les créent en même
    temps et certains échouent."""
    if not missing_tables():
        return
    proc = subprocess.Popen(["/usr/sbin/sogod", "-WONoDetach", "YES", "-WOWorkersCount", "1", "-WOPort", INIT_PORT,
                             "-WOPidFile", "/dev/null", "-WOLogFile", "-"],
                            cwd="/", start_new_session=True, user="sogo", group="sogo", extra_groups=[])
    try:
        deadline = time.monotonic() + timeout
        while missing := missing_tables():
            if proc.poll() is not None or time.monotonic() > deadline:
                raise SogoError(f"SOGo n'a pas créé ses tables : {', '.join(missing)}")
            time.sleep(0.5)
    finally:
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(proc.pid, sig)
                proc.wait(10)
            except ProcessLookupError:
                break
            except subprocess.TimeoutExpired:
                continue


def wait_ready(timeout: int = 60) -> None:
    deadline = time.monotonic() + timeout
    while True:
        try:
            psql("SELECT 1;\n", "postgres")
            return
        except SogoError:
            if time.monotonic() > deadline:
                raise
            time.sleep(1)


def init() -> None:
    password = read_password()
    boxes.write_atomic(SOGO_CONF, render_conf(CONF_TEMPLATE.read_text(encoding="utf-8"), password, system_timezone(), read_identity()),
                       0o640, "sogo")
    wait_ready()
    psql(setup_sql(password), "postgres")
    psql(SCHEMA_SQL)
    create_tables()
    psql(DELEGATES_SQL)
    sync(identity.load_effective(), passwords=identity.sogo_passwords())


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("action", choices=["init", "sync"])
    args = ap.parse_args(argv)
    if os.geteuid() != 0:
        print("Erreur : cette commande doit être exécutée en root", file=sys.stderr)
        return 1
    try:
        if args.action == "init":
            init()
            try:
                share()
            except (SogoError, boxes.BoxesError, OSError, ValueError, subprocess.SubprocessError) as exc:       # le webmail démarre quand même
                print(f"Boîtes partagées du webmail : {exc}", file=sys.stderr)
        else:
            sync(identity.load_effective(), passwords=identity.sogo_passwords())
            share()
    except (SogoError, boxes.BoxesError, OSError, subprocess.SubprocessError) as exc:
        print(f"Webmail : {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
