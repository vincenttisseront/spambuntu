"""Rôle « boxes » (nœud Boîtes), lot 1 : installation, mises à jour, ISO, configuration Dovecot/Postfix, pare-feu."""
import os
import re
import shutil
import socket
import subprocess

import pytest

from conftest import ROOT
from test_sandbox_node import _extract, _hook_env, _install
from test_tooling import repo_copy, run  # noqa: F401  (fixture repo_copy)

BOXES = ROOT / "appliance" / "boxes"


def _load(name, path):
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


fw = _load("spambuntu_boxes_firewall", BOXES / "spambuntu_boxes_firewall.py")


def _mode(path):
    return oct(path.stat().st_mode & 0o777)


@pytest.fixture
def boxes(repo_copy, tmp_path):  # noqa: F811
    """Nœud Boîtes installé dans une arborescence. main.cf / master.cf minimaux pour exercer postconf."""
    script = _extract(repo_copy, tmp_path)
    dest = tmp_path / "dest"
    postfix = dest / "etc/postfix"
    postfix.mkdir(parents=True)
    (postfix / "main.cf").write_text("compatibility_level = 3.6\nrelayhost = [10.0.0.5]:25\nmydestination = localhost\n")
    (postfix / "master.cf").write_text("smtp inet n - y - - smtpd\n")
    result = _install(script, dest, "--role", "boxes")
    return script, dest, result


# ------------------------------------------------------------------ install.sh --role boxes

def test_boxes_role_installs_only_its_parts(boxes):
    _, dest, r = boxes
    assert "rôle : boxes" in r.stdout
    assert (dest / "etc/spambuntu/role").read_text() == "boxes\n"
    units = {p.name for p in (dest / "etc/systemd/system").iterdir() if p.is_file()}
    assert units == {"spambuntu-webui.service", "spambuntu-update-check.service", "spambuntu-update-check.timer",
                     "spambuntu-update-apply.service", "spambuntu-update-rollback.service", "spambuntu-update-recover.service", "spambuntu-local.service",
                     "spambuntu-boxes-apply.service", "spambuntu-boxes-firewall.service", "spambuntu-boxes-firewall.path",
                     "spambuntu-boxes-sogo.service", "spambuntu-boxes-cache.service",
                     "spambuntu-boxes-sessions.service", "spambuntu-boxes-sessions.timer",
                     "spambuntu-boxes-backup.service", "spambuntu-boxes-backup.timer",
                     "spambuntu-boxes-migrate-plan.service", "spambuntu-boxes-migrate.service",
                     "spambuntu-boxes-link.service", "spambuntu-boxes-link.path", "spambuntu-boxes-link.timer",
                     "spambuntu-boxes-autoconf.service", "spambuntu-boxes-clients.service", "spambuntu-boxes-clients.path",
                     "spambuntu-boxes-sso.service", "spambuntu-boxes-sso.socket", "spambuntu-boxes-directory.service",
                     "spambuntu-boxes-directory-check.service", "spambuntu-boxes-directory-check.timer",
                     "spambuntu-boxes-watch.service", "spambuntu-boxes-watch.timer",
                     "spambuntu-boxes-guard.service", "spambuntu-boxes-guard.socket", "spambuntu-boxes-guard-mail.service",
                     "spambuntu-boxes-guard-mail.path", "spambuntu-boxes-guard-mail.timer",
                     "spambuntu-boxes-access.service", "spambuntu-boxes-access.path", "spambuntu-boxes-access.timer",
                     "spambuntu-boxes-restore.service", "spambuntu-boxes-imap.service", "spambuntu-boxes-imap-plan.service",
                     "spambuntu-boxes-imap-forget.service", "spambuntu-boxes-imap-forget.timer",
                     "spambuntu-boxes-policy.service", "spambuntu-boxes-policy.socket", "spambuntu-boxes-revoke.service", "spambuntu-boxes-revoke.socket",
                     "spambuntu-boxes-update.service", "spambuntu-boxes-update-poll.service", "spambuntu-boxes-update.timer", "spambuntu-boxes-agent.service",
                     "spambuntu-boxes-settle.service", "spambuntu-boxes-repair.service",
                     "spambuntu-reseau.service", "spambuntu-reseau-essai.service", "spambuntu-reseau-retour.service", "spambuntu-reseau-retour.timer", "spambuntu-reseau-abandon.service"}

    wrappers = {p.name for p in (dest / "usr/local/sbin").iterdir()}
    assert wrappers == {"spambuntu-update", "spambuntu-passwd", "spambuntu-boxes", "spambuntu-boxes-firewall",
                        "spambuntu-boxes-backup", "spambuntu-boxes-migrate", "spambuntu-boxes-imap", "spambuntu-boxes-holder", "spambuntu-boxes-link", "spambuntu-boxes-clients",
                        "spambuntu-boxes-identity", "spambuntu-boxes-flow", "spambuntu-boxes-recall", "spambuntu-boxes-watch", "spambuntu-boxes-access",
                        "spambuntu-boxes-sharing", "spambuntu-list", "spambuntu-sieve-send",
                        "spambuntu-accounts", "spambuntu-audit", "spambuntu-local", "spambuntu-reseau"}
    assert (dest / "etc/spambuntu/webui.json").is_file()
    assert _mode(dest / "var/vmail") == "0o750"
    assert (dest / "var/lib/spambuntu/boxes/user").is_dir()
    assert not (dest / "var/lib/spambuntu/mail").exists() and not (dest / "etc/rspamd").exists()
    assert not (dest / "etc/spambuntu-portal").exists()
    assert _mode(dest / "etc/spambuntu/secrets") == "0o700" and _mode(dest / "var/lib/spambuntu/console") == "0o700"
    assert "/var/log/spambuntu/*.log" in (dest / "etc/logrotate.d/spambuntu").read_text()


def test_boxes_sudoers_only_start_known_units(boxes):
    _, dest, _ = boxes
    assert [p.name for p in (dest / "etc/sudoers.d").iterdir()] == ["spambuntu-boxes"]
    text = (dest / "etc/sudoers.d/spambuntu-boxes").read_text()
    assert re.findall(r"^\s+/usr/bin/systemctl start --no-block (\S+?)\.service", text, re.M) == [
        "spambuntu-update-apply", "spambuntu-update-rollback", "spambuntu-boxes-apply", "spambuntu-boxes-migrate-plan",
        "spambuntu-boxes-migrate", "spambuntu-boxes-clients", "spambuntu-boxes-directory"]
    commands = re.findall(r"^\s+(/\S+ \S+?),?(?: \\)?$", text.replace("start --no-block ", ""), re.M)
    assert [c for c in commands if "systemctl" not in c] == [f"/usr/local/sbin/spambuntu-{c}" for c in (
        "update source-request", "accounts login", "accounts code", "accounts self", "accounts manage", "audit append", "audit list", "audit verify",
        "boxes-link pair", "boxes-link unpair", "boxes-identity apply", "boxes-identity test", "boxes-identity accept",
        "boxes-flow set", "boxes-recall list", "boxes-recall restore", "boxes-watch list", "boxes-watch decide",
        "boxes-backup console", "boxes-imap console", "boxes-holder decide",
        "boxes-access apply", "boxes-access read", "boxes-access act", "boxes-sharing show", "boxes-sharing change",
        "reseau state", "reseau check", "reseau try", "reseau confirm", "reseau abandon")]
    assert len(re.findall(r"^\s+/", text, re.M)) == 38 and "*" not in text
    if shutil.which("visudo"):
        run(["visudo", "-cf", str(ROOT / "appliance/sudoers/spambuntu-boxes")])


def test_tls_certificate_is_never_overwritten(boxes):
    script, dest, _ = boxes
    tls = dest / "etc/spambuntu/tls"
    assert _mode(tls / "mail.key") == "0o600" and _mode(tls / "mail.crt") == "0o644"
    run(["openssl", "x509", "-in", str(tls / "mail.crt"), "-noout"])
    (tls / "mail.crt").write_text("certificat de l'administrateur")
    (tls / "mail.key").write_text("sa clé")
    _install(script, dest)
    assert (tls / "mail.crt").read_text() == "certificat de l'administrateur"
    (tls / "mail.crt").unlink()                                   # clé seule : conservée, simple avertissement
    r = _install(script, dest)
    assert "AVERTISSEMENT" in r.stderr and (tls / "mail.key").read_text() == "sa clé"
    assert not (tls / "mail.crt").exists()


def test_reinstall_and_refresh_keep_generated_accounts(boxes):
    script, dest, _ = boxes
    users = dest / "etc/dovecot/spambuntu/users"
    assert _mode(users) == "0o640"
    users.write_text("a@exemple.fr:{ARGON2ID}x::::::\n")
    (dest / "etc/postfix/spambuntu/vmailbox").write_text("a@exemple.fr exemple.fr/a/\n")
    local = dest / "etc/dovecot/spambuntu/local.d/perso.conf"
    local.write_text("mail_debug = yes\n")
    _install(script, dest)
    refresh = run(["bash", str(script), "--refresh"], env={"DESTDIR": str(dest)})
    assert "rôle : boxes" in refresh.stdout
    assert users.read_text().startswith("a@exemple.fr") and local.exists()
    assert (dest / "etc/postfix/spambuntu/vmailbox").read_text() == "a@exemple.fr exemple.fr/a/\n"
    assert _install(script, dest, "--role", "gateway", check=False).returncode != 0


def test_ubuntu_dovecot_conf_is_saved_once(boxes):
    script, dest, _ = boxes
    conf = dest / "etc/dovecot/dovecot.conf"
    assert not (conf.parent / "dovecot.conf.ubuntu").exists()
    conf.write_text("# origine\n")
    _install(script, dest)
    _install(script, dest)
    assert (conf.parent / "dovecot.conf.ubuntu").read_text() == "# origine\n"


def test_packages():
    names = [line for line in (ROOT / "appliance/packages-boxes.txt").read_text().splitlines()
             if line and not line.startswith("#")]
    assert {"postfix", "dovecot-imapd", "dovecot-lmtpd", "dovecot-sieve", "nftables", "gunicorn"} <= set(names)
    assert {"sogo", "postgresql", "nginx", "python3-qrcode", "logrotate"} <= set(names)
    assert not [n for n in names if re.search(r"activesync|rspamd|redis|pop3", n)]


# ------------------------------------------------------------------ mises à jour

def test_static_configuration_follows_the_version(boxes):
    """Une mise à jour (--refresh) repose la configuration statique, sans migration, et garde les réglages de l'administrateur."""
    script, dest, _ = boxes
    conf, local = dest / "etc/dovecot/dovecot.conf", dest / "etc/dovecot/spambuntu/local.d/perso.conf"
    expected = conf.read_text()
    conf.write_text("# Géré par Spambuntu\nancienne version\n")
    local.write_text("mail_debug = yes\n")
    run(["bash", str(script), "--refresh"], env={"DESTDIR": str(dest)})
    assert conf.read_text() == expected and local.read_text() == "mail_debug = yes\n"


def test_rollback_puts_back_the_files_of_the_node(tmp_path):
    snap = _load("spambuntu_snapshot", ROOT / "appliance/updater/spambuntu_snapshot.py")
    files = {"etc/dovecot/dovecot.conf": "v1", "etc/dovecot/spambuntu/sieve/avant.sieve": "v1", "etc/nginx/sites-available/spambuntu-boxes.conf": "v1",
             "etc/systemd/system/sogo.service.d/spambuntu.conf": "v1", "etc/sysctl.d/60-spambuntu-boxes.conf": "v1", "etc/spambuntu/boxes.json": "{}",
             "etc/dovecot/spambuntu/local.d/perso.conf": "admin 1"}
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    snap.save(tmp_path, "0.4.0")
    for name in files:
        (tmp_path / name).write_text("v2")
    assert snap.restore(tmp_path, "0.4.0") == 0
    kept = {"etc/spambuntu/boxes.json", "etc/dovecot/spambuntu/local.d/perso.conf"}      # réglages actuels : gardés
    assert {n for n in files if (tmp_path / n).read_text() == "v2"} == kept


def test_local_ports_are_closed_to_the_console_but_not_to_sieve():
    """Le port 25 local est de confiance : la console n'y a pas accès, les réponses d'absence de Dovecot (vmail) si."""
    local = _load("spambuntu_local", ROOT / "appliance/admin/spambuntu_local.py")
    wanted = local.declared(ROOT / "appliance", "boxes")
    assert wanted["confined"] == ["spambuntu", "spambuntu-sso", "spambuntu-guard", "spambuntu-partage"]
    assert wanted["accounts"] == ["spambuntu", "vmail", "spambuntu-sso", "spambuntu-guard", "spambuntu-partage"]
    rules = local.render(wanted, {"spambuntu": 900, "vmail": 5000}.get)
    assert "tcp dport { 25, 465, 587 } meta skuid { 900 } reject" in rules and "meta skuid 900 tcp dport != { 53 } reject" in rules
    assert "5000" not in rules
    # Service de connexion : nginx, SOGo et Dovecot seulement ; lui-même ne joint que SOGo et la surveillance.
    rules = local.render(wanted, {"spambuntu-sso": 901, "www-data": 33, "sogo": 105, "dovecot": 106}.get)
    assert "tcp dport 11350 meta skuid != { 0, 33, 105, 106 } reject" in rules and "tcp dport 20000 meta skuid != { 0, 33, 105, 901 } reject" in rules
    assert "meta skuid 901 tcp dport != { 53, 11351, 20000 } reject" in rules


def test_hooks_use_the_boxes_role(repo_copy, tmp_path):  # noqa: F811
    new, dest, marker, env = _hook_env(tmp_path, repo_copy, "boxes")
    (new / "hooks/migrations-boxes/0001-bx.sh").write_text(f'echo bx >> "{marker}"\n')
    run(["bash", str(new / "hooks/pre-update.sh")], env=env)
    run(["bash", str(new / "hooks/post-update.sh")], env=env)
    assert marker.read_text().split() == ["bx"]
    assert "packages-boxes.txt" in (new / "hooks/pre-update.sh").read_text()


# ------------------------------------------------------------------ ISO

def test_boxes_seed_and_iso_entry():
    yaml = pytest.importorskip("yaml")
    text = (ROOT / "iso/user-data-boxes").read_text(encoding="utf-8")
    data = yaml.safe_load(text)["autoinstall"]
    assert data["interactive-sections"] == ["identity", "network"]
    assert "password:" not in text
    commands = " ".join(data["late-commands"])
    assert "--role boxes" in commands and "SPAMBUNTU_PASSWORD_FILE=/root/spambuntu-console-password.txt" in commands
    script = (ROOT / "tools/build-iso.sh").read_text(encoding="utf-8")
    assert "Installer Spambuntu Boites" in script and "packages-boxes.txt" in script
    assert script.count("spambuntu-autoinstall-boxes") >= 5              # noyau, contrôle, md5, copie, aide


def _build_iso(repo, *args, **env):
    return subprocess.run(["bash", str(repo / "tools/build-iso.sh"), *args], capture_output=True, text=True, cwd=repo,
                          env={**os.environ, **env})


def test_each_iso_edition_has_its_ubuntu_base(repo_copy):  # noqa: F811
    r = _build_iso(repo_copy, "--edition", "autre")
    assert r.returncode != 0 and "édition inconnue" in r.stderr
    for edition, wrong, series in (("boites", "24.04.5", "26.04"), ("passerelle", "26.04.1", "24.04")):
        r = _build_iso(repo_copy, "--edition", edition, UBUNTU_ISO_VERSION=wrong)
        assert r.returncode != 0 and f"demande Ubuntu {series}" in r.stderr
    ps1 = (ROOT / "tools/make-iso.ps1").read_text(encoding="utf-8")
    assert "Edition = 'boites'; Name = 'spambuntu-boites'; Image = 'ubuntu:26.04'" in ps1
    assert "Edition = 'passerelle'; Name = 'spambuntu'; Image = 'ubuntu:24.04'" in ps1
    assert ps1.isascii()                                                # Windows PowerShell 5 lit ce fichier en ANSI


def test_boxes_role_requires_ubuntu_26_04():
    script = (ROOT / "appliance/install.sh").read_text(encoding="utf-8")
    assert '[ "$ubuntu" = ubuntu-26.04 ] || die' in script
    assert script.index("ubuntu-26.04 ]") < script.index("install_packages()")      # avant toute modification


# ------------------------------------------------------------------ Dovecot et Postfix

def test_dovecot_accepts_only_the_generated_accounts():
    conf = (BOXES / "dovecot/dovecot.conf").read_text()
    active = "\n".join(line for line in conf.splitlines() if not line.lstrip().startswith("#"))
    assert not re.search(r"\bpam\b", active) and "conf.d" not in active
    assert active.count("/etc/dovecot/spambuntu/users") == 2
    assert "ssl = required" in active and "auth_allow_cleartext = no" in active
    assert active.lstrip().startswith("dovecot_config_version = 2.4")       # exigé en tête par Dovecot 2.4
    assert "sieve_redirect_envelope_from = recipient" in active             # sinon la passerelle appairée refuse la redirection (550)
    # Restes de la syntaxe 2.3 : refusés, ou ignorés sans bruit, par la 2.4.
    assert not re.search(r"%[A-Za-z]{1,2}\b|\bplugin \{|quota_rule|mail_location|service_count|= <", active)


def _dovecot_24():
    if shutil.which("doveconf") is None or shutil.which("dovecot") is None:
        return False
    return subprocess.run(["dovecot", "--version"], capture_output=True, text=True).stdout.startswith("2.4")


@pytest.mark.skipif(not _dovecot_24(), reason="Dovecot 2.4 absent (Ubuntu 26.04)")
def test_dovecot_configuration_is_accepted(boxes, tmp_path):
    _, dest, _ = boxes
    tls = dest / "etc/spambuntu/tls"
    conf = tmp_path / "dovecot.conf"
    conf.write_text((dest / "etc/dovecot/dovecot.conf").read_text().replace("/etc/spambuntu/tls", str(tls)))
    r = run(["doveconf", "-n", "-c", str(conf)])
    assert "home = /var/vmail/%{user | domain | lower}/%{user | username | lower}" in r.stdout and "Error" not in r.stderr


@pytest.mark.skipif(shutil.which("sievec") is None, reason="pigeonhole absent")
def test_sieve_script_compiles(tmp_path):
    run(["sievec", str(BOXES / "dovecot/avant.sieve"), str(tmp_path / "avant.svbin")])


@pytest.mark.skipif(shutil.which("postconf") is None, reason="postfix absent")
def test_postfix_settings(boxes):
    script, dest, _ = boxes
    conf = str(dest / "etc/postfix")

    def get(key):
        return run(["postconf", "-c", conf, "-h", key]).stdout.strip()

    assert get("virtual_transport") == "lmtp:unix:private/dovecot-lmtp"
    assert get("mydestination") == ""
    assert get("mynetworks") == "127.0.0.0/8, [::1]/128"                  # la passerelle ne peut pas relayer par ici
    assert get("smtpd_relay_restrictions").endswith("reject_unauth_destination")
    assert get("smtpd_sasl_auth_enable") == "no"
    assert get("relayhost") == "[10.0.0.5]:25"                             # réglage du lot 2 : intact
    before = run(["postconf", "-c", conf, "-P"]).stdout
    for service, tls in (("submissions", "smtpd_tls_wrappermode = yes"), ("submission", "smtpd_tls_security_level = encrypt")):
        for option in (tls, "smtpd_sasl_auth_enable = yes", "smtpd_sender_restrictions = check_sasl_access,texthash:/etc/postfix/spambuntu/held,reject_sender_login_mismatch",
                       "smtpd_relay_restrictions = permit_sasl_authenticated,reject"):
            assert f"{service}/inet/{option}" in before
    assert "\nsmtp/inet/smtpd_sasl" not in "\n" + before
    _install(script, dest)
    assert run(["postconf", "-c", conf, "-P"]).stdout == before            # idempotent


@pytest.mark.skipif(shutil.which("postmap") is None, reason="postfix absent")
def test_sender_belongs_to_the_account_or_to_the_alias_targets(boxes):
    _, dest, _ = boxes
    tables = dest / "etc/postfix/spambuntu"
    (tables / "virtual").write_text("x@exemple.fr a@exemple.fr, b@exemple.fr\n")
    maps = run(["postconf", "-c", str(dest / "etc/postfix"), "-h", "smtpd_sender_login_maps"]).stdout.strip()
    maps = maps.replace("/etc/postfix/spambuntu", str(tables))

    def owners(address):
        out = run(["postmap", "-c", str(dest / "etc/postfix"), "-q", address, maps]).stdout
        return set(re.split(r"[,\s]+", out.strip()))

    assert owners("a@exemple.fr") == {"a@exemple.fr"}
    assert owners("x@exemple.fr") == {"x@exemple.fr", "a@exemple.fr", "b@exemple.fr"}


# ------------------------------------------------------------------ pare-feu

def test_firewall_opens_port_25_to_the_gateway_only():
    closed = fw.render()
    assert "policy drop" in closed and "dport 25 " not in closed
    assert "tcp dport { 22, 80, 443, 465, 587, 993, 8443 } accept" in closed
    assert "flush ruleset" not in closed
    assert "ip saddr 10.0.0.5 tcp dport 25 accept" in fw.render("10.0.0.5", ["10.0.0.5"])
    assert "ip6 saddr 2001:db8::5 tcp dport 25 accept" in fw.render("2001:db8::5", ["2001:db8::5"])


def test_firewall_reads_gateway_and_console_port(tmp_path):
    conf, env, saved = tmp_path / "boxes.json", tmp_path / "webui.env", tmp_path / "rules"
    assert "dport 25 " not in fw.build(conf, env, saved)                   # rien de configuré
    conf.write_text('{"gateway": "10.0.0.5"}')
    env.write_text("SPAMBUNTU_BIND=0.0.0.0:9443\n")
    text = fw.build(conf, env, saved)
    assert "ip saddr 10.0.0.5 tcp dport 25" in text and "9443" in text and "8443" not in text


@pytest.mark.parametrize("content", ["{pas du json", "[]", '{"gateway": 5}', '{"gateway": "10.0.0.5; accept"}',
                                     '{"gateway": "a\\nb"}'])
def test_firewall_stays_closed_on_invalid_configuration(tmp_path, content, capsys):
    conf = tmp_path / "boxes.json"
    conf.write_text(content)
    text = fw.build(conf, tmp_path / "env", tmp_path / "rules")
    assert "dport 25 " not in text and "policy drop" in text
    assert "AVERTISSEMENT" in capsys.readouterr().err


def test_firewall_keeps_known_addresses_when_dns_is_down(tmp_path):
    conf, env, saved = tmp_path / "boxes.json", tmp_path / "env", tmp_path / "rules"
    conf.write_text('{"gateway": "mx.exemple.fr"}')

    def down(*_):
        raise socket.gaierror("pas de réseau")

    assert "dport 25 " not in fw.build(conf, env, saved, down)
    saved.write_text(fw.build(conf, env, saved, lambda *_: [(0, 0, 0, "", ("10.0.0.7", 0))]))
    assert "ip saddr 10.0.0.7 tcp dport 25" in fw.build(conf, env, saved, down)
    conf.write_text('{"gateway": "autre.exemple.fr"}')                     # autre passerelle : anciennes adresses oubliées
    assert "dport 25 " not in fw.build(conf, env, saved, down)


def test_firewall_apply_keeps_previous_file_when_rules_are_refused(tmp_path):
    target = tmp_path / "boxes-nftables.conf"

    def runner(code):
        return lambda *a, **k: subprocess.CompletedProcess(a, code, "", "erreur")

    fw.apply("a", target, runner(0))
    assert target.read_text() == "a" and _mode(target) == "0o600"
    with pytest.raises(fw.FirewallError):
        fw.apply("b", target, runner(1))
    assert target.read_text() == "a" and not list(tmp_path.glob("*.tmp"))


@pytest.mark.skipif(shutil.which("nft") is None or os.geteuid() != 0, reason="nft absent ou non root")
def test_firewall_syntax_is_accepted_by_nft(tmp_path):
    f = tmp_path / "r.nft"
    f.write_text(fw.render("x", ["10.0.0.5", "2001:db8::5"]))
    r = subprocess.run(["nft", "-c", "-f", str(f)], capture_output=True, text=True)
    if "Operation not permitted" in r.stderr:
        pytest.skip("nftables indisponible ici")
    assert r.returncode == 0, r.stderr


def test_firewall_units_can_be_retriggered_and_do_not_loop_at_boot():
    unit = (ROOT / "appliance/systemd/spambuntu-boxes-firewall.service").read_text()
    assert not re.search(r"^RemainAfterExit", unit, re.M)
    assert "StartLimitIntervalSec=0" in unit                                # la passerelle ouvre et ferme la console : cinq fois en dix secondes, c'est vite fait
    assert "DefaultDependencies=no" in unit and "Before=network-pre.target" in unit
    path = (ROOT / "appliance/systemd/spambuntu-boxes-firewall.path").read_text()
    assert "PathChanged=/etc/spambuntu/boxes.json" in path and "PathChanged=/etc/spambuntu/link/link.json" in path
