"""Rôle « boxes », lot 3 : webmail SOGo (configuration, comptes en base, nginx, cache)."""
import importlib.util
import os
import re
import shutil
import socket
import subprocess
import threading

import pytest

from conftest import ROOT
from test_boxes import HASH, account, config
from test_boxes_socle import boxes  # noqa: F401  (nœud installé dans une arborescence)
from test_tooling import repo_copy, run  # noqa: F401

BOXES = ROOT / "appliance" / "boxes"
spec = importlib.util.spec_from_file_location("spambuntu_boxes_sogo", BOXES / "spambuntu_boxes_sogo.py")
sogo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sogo)


def _rows(sql):
    block = sql.split("FROM stdin;\n")[1].split("\\.\n")[0]
    return [line.split("\t") for line in block.splitlines()]


def test_only_enabled_accounts_reach_the_database():
    cfg = sogo.boxes.validate(config(
        accounts=[account("a@exemple.fr", name="Ana"), account("b@exemple.fr", name=""), account("c@exemple.fr", enabled=False)],
        aliases=[{"address": "ana@exemple.fr", "targets": ["a@exemple.fr"]},
                 {"address": "tous@exemple.fr", "targets": ["a@exemple.fr", "b@exemple.fr"]}]))
    sql = sogo.users_sql(cfg)
    # L'alias partagé n'est attribué à personne : SOGo n'en ferait l'adresse que d'un seul compte.
    assert _rows(sql) == [["a@exemple.fr", "a@exemple.fr", HASH, "Ana", "a@exemple.fr", "ana@exemple.fr"],
                          ["b@exemple.fr", "b@exemple.fr", HASH, "b@exemple.fr", "b@exemple.fr", ""]]
    assert sql.startswith("BEGIN;\n") and sql.endswith("COMMIT;\n") and "c@exemple.fr" not in sql


def test_copy_format_is_escaped():
    assert sogo._copy("a\\.\tb\nc\r") == "a\\\\.\\tb\\nc\\r"


def test_sql_never_appears_in_arguments_nor_data_in_errors():
    calls = []

    def runner(cmd, **kw):
        calls.append((cmd, kw["input"]))
        return subprocess.CompletedProcess(cmd, 3, "", f"ERROR:  refusé\nCONTEXT:  COPY, line 1: \"{HASH}\"\n")

    with pytest.raises(sogo.SogoError) as err:
        sogo.sync(sogo.boxes.validate(config()), run=runner, flush=lambda: True)
    assert "refusé" in str(err.value) and "argon2id" not in str(err.value)
    assert "argon2id" not in " ".join(calls[0][0]) and "argon2id" in calls[0][1]


def test_sync_fails_when_the_cache_keeps_old_passwords():
    def ok(cmd, **kw):
        return subprocess.CompletedProcess(cmd, 0, "", "")
    with pytest.raises(sogo.SogoError, match="cache"):
        sogo.sync(sogo.boxes.validate(config()), run=ok, flush=lambda: False)


def test_flush_cache(tmp_path):
    path = str(tmp_path / "s")
    assert sogo.flush_cache(path) is True                       # cache arrêté : rien à vider
    received = []
    with socket.socket(socket.AF_UNIX) as srv:
        srv.bind(path)
        srv.listen(1)

        def serve():
            conn, _ = srv.accept()
            with conn:
                received.append(conn.recv(64))
                conn.sendall(b"OK\r\n")
        t = threading.Thread(target=serve)
        t.start()
        assert sogo.flush_cache(path) is True
        t.join(5)
    assert received == [b"flush_all\r\n"]


def test_database_password_is_checked(tmp_path):
    path = tmp_path / "p"
    for bad in ("", "court", "x" * 30 + "'; DROP"):
        path.write_text(bad)
        with pytest.raises(sogo.SogoError):
            sogo.read_password(path)
    path.write_text("a1" * 32 + "\n")
    assert sogo.read_password(path) == "a1" * 32


def test_sogo_only_reads_the_accounts_table():
    assert f"GRANT SELECT ON {sogo.USERS_TABLE} TO sogo;" in sogo.SCHEMA_SQL
    assert f"REVOKE ALL ON {sogo.USERS_TABLE} FROM PUBLIC, sogo;" in sogo.SCHEMA_SQL
    assert "OWNER" not in sogo.setup_sql("a" * 64) + sogo.SCHEMA_SQL     # propriétaire du schéma, il pourrait la remplacer


def test_configuration(tmp_path):
    conf = sogo.render_conf((BOXES / "sogo/sogo.conf").read_text(encoding="utf-8"), "secret", "Europe/Paris")
    assert "@DB@" not in conf and "@TIMEZONE@" not in conf
    tables = set(re.findall(r"/sogo/(sogo_\w+)\"", conf))
    assert tables | {"sogo_quick_contact", "sogo_quick_appointment"} == set(sogo.SOGO_TABLES)
    assert "SOGoTrustProxyAuthentication" not in conf and f"/{sogo.USERS_TABLE}\"" in conf
    # Envoi authentifié : Postfix contrôle l'expéditeur. Le port 25 local, lui, accepterait n'importe quelle adresse.
    assert "127.0.0.1:587/?tls=YES" in conf and "SOGoSMTPAuthenticationType = PLAIN" in conf
    assert f'SOGoMemcachedHost = "{sogo.CACHE_SOCKET}"' in conf
    unit = (ROOT / "appliance/systemd/spambuntu-boxes-cache.service").read_text()
    assert f"-s {sogo.CACHE_SOCKET} " in unit and "RuntimeDirectoryMode=0700" in unit


def test_timezone(tmp_path):
    link = tmp_path / "localtime"
    assert sogo.system_timezone(link) == "Europe/Paris"
    os.symlink("/usr/share/zoneinfo/America/Argentina/Ushuaia", link)
    assert sogo.system_timezone(link) == "America/Argentina/Ushuaia"
    link.unlink()
    os.symlink('/usr/share/zoneinfo/x"; y', link)
    assert sogo.system_timezone(link) == "Europe/Paris"


def test_installed_files(boxes):  # noqa: F811
    _, dest, _ = boxes
    secret = dest / "etc/spambuntu/sogo-db.password"
    assert oct(secret.stat().st_mode & 0o777) == "0o600"
    before = secret.read_text()
    run(["bash", str(BOXES / "configure.sh")], env={"DESTDIR": str(dest)})
    assert secret.read_text() == before
    enabled = dest / "etc/nginx/sites-enabled"
    assert [p.name for p in enabled.iterdir()] == ["spambuntu-boxes.conf"] and (enabled / "spambuntu-boxes.conf").is_file()
    dropin = (dest / "etc/systemd/system/sogo.service.d/spambuntu.conf").read_text()
    assert "Requires=spambuntu-boxes-sogo.service" in dropin            # tables créées avant les processus parallèles


def test_passwords_reach_sogo_through_the_checked_door_only():
    """/SOGo.woa/dav et /SOGo/dav/../ sont compris de SOGo, pas de « location ^~ /SOGo/dav »."""
    conf, sso = ((BOXES / f"nginx/{n}.conf").read_text(encoding="utf-8") for n in ("spambuntu-boxes", "sso"))
    assert conf.index("set $sogo_authorization $http_authorization;") < conf.index("include /etc/nginx/spambuntu/sso*.conf;")
    assert "proxy_set_header Authorization $sogo_authorization;" in conf and 'set $sogo_authorization "";' in sso


def test_nginx_never_forwards_an_identity_nor_activesync():
    conf = (BOXES / "nginx/spambuntu-boxes.conf").read_text(encoding="utf-8")
    assert 'proxy_set_header x-webobjects-remote-user "";' in conf
    assert "Microsoft-Server-ActiveSync { return 404; }" in conf
    assert re.findall(r"proxy_pass (\S+);", conf) == ["http://spambuntu_autoconf", "https://127.0.0.1:8443/mobile/$jeton", "http://spambuntu_autoconf"] and conf.count("sogo-proxy.inc") == 1 and "return 301 https://$host$request_uri;" in conf


@pytest.mark.skipif(shutil.which("nginx") is None or os.geteuid() != 0, reason="nginx absent ou non root")
def test_nginx_accepts_the_configuration(boxes, tmp_path):  # noqa: F811
    _, dest, _ = boxes
    site = (BOXES / "nginx/spambuntu-boxes.conf").read_text(encoding="utf-8")
    site = site.replace("/etc/spambuntu/tls", str(dest / "etc/spambuntu/tls"))
    if not os.path.exists("/proc/net/if_inet6"):
        site = re.sub(r"^\s*listen \[::\].*\n", "", site, flags=re.M)
    conf = tmp_path / "nginx.conf"
    conf.write_text(f"pid {tmp_path}/pid;\nerror_log stderr;\nevents {{}}\nhttp {{\n{site}\n}}\n")
    r = subprocess.run(["nginx", "-t", "-c", str(conf)], capture_output=True, text=True)
    assert "syntax is ok" in r.stderr, r.stderr


def test_punycode_of_the_ubuntu_package_is_repaired():
    """La version « node » livrée par Ubuntu finit par « module.exports = punycode; » : erreur dans la page Courrier du webmail."""
    conf = (BOXES / "nginx/spambuntu-boxes.conf").read_text(encoding="utf-8")
    assert 'sub_filter "module.exports = punycode;" "";' in conf
