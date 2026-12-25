import json
import os
import signal
import subprocess
import sys
import tarfile
import time
from pathlib import Path

import pytest

import spambuntu_update as upd
from conftest import make_bundle


# ------------------------------------------------------------------ versions

def test_version_ordering():
    order = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-beta", "1.0.0-rc.1", "1.0.0", "1.2.0", "1.10.0", "2.0.0"]
    keys = [upd.version_key(v) for v in order]
    assert keys == sorted(keys)
    assert upd.version_key("v1.2.3") == upd.version_key("1.2.3")
    for bad in ("1.2", "latest", "1.2.3.4", "../etc"):
        with pytest.raises(ValueError):
            upd.version_key(bad)


# ------------------------------------------------------------------ configuration

def test_config_rejects_plain_http_api(env):
    with pytest.raises(upd.UpdateError):
        env.cfg(api_base="http://api.example.com")
    with pytest.raises(upd.UpdateError):
        env.cfg(channel="nightly")
    with pytest.raises(upd.UpdateError):
        env.cfg(repo="pas un depot")


def test_health_url_auto_reads_webui_env(env):
    cfg = env.cfg(health_url="auto")
    assert cfg.resolve_health_url() == "http://127.0.0.1:8080/healthz"
    (env.etc / "webui.env").write_text("SPAMBUNTU_BIND=0.0.0.0:9443\n")
    assert env.cfg(health_url="auto").resolve_health_url() == "http://127.0.0.1:9443/healthz"
    assert env.cfg(health_url="none").resolve_health_url() is None


def test_health_url_is_https_when_console_has_a_certificate(env):
    (env.etc / "webui.env").write_text(
        "SPAMBUNTU_BIND=0.0.0.0:8443\n"
        "SPAMBUNTU_TLS_ARGS=--certfile=/etc/spambuntu/tls/console.crt --keyfile=/etc/spambuntu/tls/console.key\n")
    assert env.cfg(health_url="auto").resolve_health_url() == "https://127.0.0.1:8443/healthz"
    (env.etc / "webui.env").write_text("SPAMBUNTU_BIND=0.0.0.0:8443\nSPAMBUNTU_TLS_ARGS=\n")
    assert env.cfg(health_url="auto").resolve_health_url() == "http://127.0.0.1:8443/healthz"


def test_health_check_accepts_the_consoles_self_signed_certificate(env, tmp_path):
    """Contrôle de santé contre un vrai serveur HTTPS à certificat auto-signé (comme la console de l'appliance)."""
    import subprocess
    import threading
    from werkzeug.serving import make_server

    crt, key = tmp_path / "c.crt", tmp_path / "c.key"
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-days", "1", "-subj", "/CN=test", "-keyout", str(key), "-out", str(crt)],
                   check=True, capture_output=True)

    def wsgi(environ, start_response):
        body = json.dumps({"status": "ok", "version": env.current()}).encode()
        start_response("200 OK", [("Content-Type", "application/json"), ("Content-Length", str(len(body)))])
        return [body]

    server = make_server("127.0.0.1", 0, wsgi, ssl_context=(str(crt), str(key)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        cfg = env.cfg(health_url=f"https://127.0.0.1:{server.server_port}/healthz", health_timeout=5)
        progress = upd.Progress(cfg, "test", "0.1.0", "0.1.0")
        upd.wait_healthy(cfg, progress, "0.1.0")                    # ne lève pas
        with pytest.raises(upd.UpdateError):
            upd.wait_healthy(env.cfg(health_url=cfg.health_url, health_timeout=2), progress, "9.9.9")
    finally:
        server.shutdown()
        server.server_close()


# ------------------------------------------------------------------ détection

def test_check_detects_new_version(env):
    env.publish("0.2.0")
    result = upd.check(env.cfg())
    assert result["error"] is None
    assert result["current"] == "0.1.0"
    assert result["update_available"] is True
    assert result["latest"]["version"] == "0.2.0"
    assert (env.state / "user" / "check.json").exists()


def test_check_up_to_date(env):
    env.publish("0.1.0")
    result = upd.check(env.cfg())
    assert result["update_available"] is False


def test_check_channels(env):
    env.publish("0.2.0-rc.1", prerelease=True)
    assert upd.check(env.cfg(channel="stable"))["update_available"] is False
    beta = upd.check(env.cfg(channel="beta"))
    assert beta["update_available"] is True and beta["latest"]["prerelease"] is True


def test_check_ignores_drafts_and_unsigned_releases(env):
    env.publish("0.3.0", draft=True)
    env.publish("0.4.0", with_sig=False)
    env.publish("0.2.0")
    assert upd.check(env.cfg())["latest"]["version"] == "0.2.0"


def test_check_picks_highest_not_first(env):
    env.publish("0.2.0")
    env.publish("0.10.0")
    env.publish("0.9.0")
    assert upd.check(env.cfg())["latest"]["version"] == "0.10.0"


def test_check_network_error_keeps_last_known_result(env):
    env.publish("0.2.0")
    upd.check(env.cfg())
    env.github.fail_releases = True
    result = upd.check(env.cfg())
    assert "HTTP 500" in result["error"]
    assert result["latest"]["version"] == "0.2.0"
    assert result["update_available"] is True


def test_check_unreachable_server(env):
    result = upd.check(env.cfg(api_base="http://127.0.0.1:1"))
    assert result["error"] and "Connexion impossible" in result["error"]


def test_read_check_recomputes_availability_after_update(env):
    env.publish("0.2.0")
    upd.check(env.cfg())
    assert upd.read_check(env.cfg())["update_available"] is True
    assert env.apply() == 0
    assert upd.read_check(env.cfg())["update_available"] is False


# ------------------------------------------------------------------ mise à jour réussie

def test_apply_success(env):
    env.publish("0.2.0")
    assert env.apply() == 0
    assert env.current() == "0.2.0"
    assert env.previous() == "0.1.0"
    assert env.status()["state"] == "success"
    assert env.status()["percent"] == 100
    assert any("restart spambuntu-webui.service" in c for c in env.systemctl_calls())
    hooks = env.hook_log()
    assert hooks[0].startswith("pre from=0.1.0 to=0.2.0")
    assert hooks[1].startswith("post from=0.1.0 to=0.2.0")
    backups = list(env.backups.glob("config-0.1.0-to-0.2.0-*.tar.gz"))
    assert len(backups) == 1
    assert oct(backups[0].stat().st_mode & 0o777) == "0o600"
    with tarfile.open(backups[0]) as tar:
        assert "etc-spambuntu/settings.txt" in tar.getnames()
    assert not (env.state / "download").exists()
    assert not [d for d in env.release_dirs() if d.startswith(".staging")]


def test_apply_when_already_up_to_date(env):
    env.publish("0.1.0")
    assert env.apply() == 0
    assert "jour" in env.status()["message"]
    assert env.hook_log() == []


def test_apply_requested_version(env):
    env.publish("0.2.0")
    env.publish("0.3.0")
    assert env.apply(requested="0.2.0") == 0
    assert env.current() == "0.2.0"


def test_apply_without_any_release_fails_cleanly(env):
    assert env.apply() == 1
    assert env.status()["state"] == "failed"
    assert env.current() == "0.1.0"


def test_prune_keeps_current_previous_and_limit(env):
    for v in ("0.2.0", "0.3.0", "0.4.0", "0.5.0"):
        env.publish(v)
        assert env.apply() == 0
    dirs = env.release_dirs()
    assert len(dirs) == 3
    assert "0.5.0" in dirs and "0.4.0" in dirs


# ------------------------------------------------------------------ sécurité

def test_bad_signature_is_rejected(env):
    env.publish("0.2.0", signed_with=env.other_priv)
    assert env.apply() == 1
    assert "Signature invalide" in env.status()["message"]
    assert env.current() == "0.1.0"
    assert env.release_dirs() == ["0.1.0"]
    assert env.hook_log() == []


def test_tampered_bundle_is_rejected(env):
    env.publish("0.2.0")
    blob = bytearray(env.github.blobs[0])
    blob[len(blob) // 2] ^= 0xFF
    env.github.blobs[0] = bytes(blob)
    assert env.apply() == 1
    assert env.current() == "0.1.0"


def test_missing_public_key_refuses_update(env):
    env.publish("0.2.0")
    env.pubkey.unlink()
    assert env.apply() == 1
    assert "Clé publique" in env.status()["message"]
    assert env.current() == "0.1.0"


def test_signed_bundle_with_path_traversal_is_rejected(env):
    env.publish("0.2.0", evil_member="../../evil.txt")
    assert env.apply() == 1
    assert "dangereux" in env.status()["message"]
    assert not (env.tmp / "evil.txt").exists()
    assert env.current() == "0.1.0"


def test_signed_bundle_with_escaping_symlink_is_rejected(env):
    env.publish("0.2.0", symlink=("lien", "../../../../etc/passwd"))
    assert env.apply() == 1
    assert env.current() == "0.1.0"


def test_manifest_version_mismatch_is_rejected(env):
    env.publish("0.2.0", manifest_version="0.9.9")
    assert env.apply() == 1
    assert "ne correspond pas" in env.status()["message"]


def test_min_from_version_blocks_big_jumps(env):
    env.publish("0.3.0", min_from="0.2.0")
    assert env.apply() == 1
    assert "exige d'abord la version 0.2.0" in env.status()["message"]
    assert env.current() == "0.1.0"


def test_safe_extract_rejects_hardlinks_and_devices(tmp_path):
    import io
    for kind in (tarfile.LNKTYPE, tarfile.CHRTYPE):
        archive = tmp_path / f"bad-{kind.decode()}.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            info = tarfile.TarInfo("x/f")
            info.type = kind
            info.linkname = "/etc/passwd"
            tar.addfile(info, io.BytesIO())
        with pytest.raises(upd.UpdateError):
            upd.safe_extract(archive, tmp_path / f"out-{kind.decode()}")


def test_token_is_sent_to_api_but_dropped_on_cross_host_redirect(env):
    env.github.use_redirect = True
    env.publish("0.2.0")
    assert env.apply() == 0  # sans jeton, le téléchargement via redirection fonctionne aussi
    env.github.requests.clear()
    upd_cfg = env.cfg(token="s3cret")
    upd.check(upd_cfg)
    assert upd_cfg.token == "s3cret"
    assert any(path.startswith("/repos/") and auth == "Bearer s3cret" for _, path, auth in env.github.requests)
    # téléchargement : l'appel initial porte le jeton, la cible de la redirection (autre hôte) non
    env.github.requests.clear()
    bundle = env.tmp / "dl.bin"
    upd.download(upd_cfg, env.github.releases_json()[0]["assets"][0]["url"], bundle)
    by_path = {path.split("/")[1]: auth for _, path, auth in env.github.requests}
    assert by_path["redir"] == "Bearer s3cret"
    assert by_path["assets"] is None


def test_token_is_never_sent_to_an_address_chosen_by_an_answer(env, monkeypatch):
    env.publish("0.2.0")
    env.github.use_redirect = False
    real, other = env.github.releases_json, f"http://localhost:{env.github.server_address[1]}"
    monkeypatch.setattr(env.github, "releases_json", lambda: json.loads(json.dumps(real()).replace(f"{env.github.base}/assets", f"{other}/assets")))
    assert upd.apply_update(env.cfg(token="s3cret")) == 1 and "non chiffrée" in env.status()["message"]
    assert not any(host.startswith("localhost") for host, _, _ in env.github.requests)
    monkeypatch.setattr(env.github, "releases_json", lambda: json.loads(json.dumps(real()).replace(f"{env.github.base}/assets", "file:///etc")))
    assert upd.apply_update(env.cfg()) == 1 and "non chiffrée" in env.status()["message"]
    sent = []
    monkeypatch.setattr(upd, "_opener_for", lambda url: type("O", (), {"open": lambda self, req, timeout: sent.append(req)})())
    for url in ("https://api.github.com/repos/o/r", "https://pirate.example/x", "https://api.github.com.pirate.example/x", "https://x@api.github.com/x"):
        upd.http_open(upd.Config(token="s3cret"), url)
    assert [bool(r.get_header("Authorization")) for r in sent] == [True, False, False, False]


def test_token_from_file_and_env(env, monkeypatch):
    tokfile = env.tmp / "token"
    tokfile.write_text("from-file\n")
    assert env.cfg(token_file=tokfile).token == "from-file"
    monkeypatch.setenv("SPAMBUNTU_TOKEN", "from-env")
    assert env.cfg().token == "from-env"


# ------------------------------------------------------------------ retour arrière automatique

def test_rollback_when_health_check_fails(env):
    env.publish("0.2.0")
    env.health.broken_versions = {"0.2.0"}
    assert env.apply() == 1
    st = env.status()
    assert st["state"] == "rolled_back"
    assert env.current() == "0.1.0"
    assert env.previous() is None
    assert env.release_dirs() == ["0.1.0"]
    assert "Retour automatique" in st["message"]
    assert any("rollback=1" in h for h in env.hook_log())


def test_files_are_on_disk_before_the_switch_and_before_the_end(env, monkeypatch):
    """Coupure de courant : ext4 garde le lien « current » mais pas des données encore en mémoire (fichiers vides)."""
    seen = []
    monkeypatch.setattr(upd.os, "sync", lambda: seen.append((env.current(), (env.opt / "releases/0.2.0/VERSION").is_file(), env.status()["state"])))
    env.publish("0.2.0")
    assert env.apply() == 0
    assert seen == [("0.1.0", True, "running"), ("0.2.0", True, "running")]


def test_files_written_by_root_survive_a_power_loss(tmp_path, monkeypatch):
    """Un fichier neuf (clé du relais, archive des workers) resterait vide, et ne serait jamais refait."""
    real, synced = os.fsync, []
    monkeypatch.setattr(upd.os, "fsync", lambda fd: (synced.append((os.fstat(fd).st_ino, os.fstat(fd).st_size)), real(fd)))
    upd.write_bytes_atomic(tmp_path / "cle", b"abc", 0o600)
    assert synced == [((tmp_path / "cle").stat().st_ino, 3)] and (tmp_path / "cle").stat().st_mode & 0o777 == 0o600


def test_leftovers_of_a_power_loss_are_removed(env):
    stale = env.opt / "releases/.staging-0.2.0-4242"
    (stale / "x").mkdir(parents=True)
    env.publish("0.2.0")
    assert env.apply() == 0 and not stale.exists()


def test_rollback_restores_previous_link(env):
    env.publish("0.2.0")
    assert env.apply() == 0
    env.publish("0.3.0")
    env.health.broken_versions = {"0.3.0"}
    assert env.apply() == 1
    assert env.current() == "0.2.0"
    assert env.previous() == "0.1.0"
    assert "0.3.0" not in env.release_dirs()


def test_rollback_when_post_hook_fails(env, monkeypatch):
    env.publish("0.2.0")
    monkeypatch.setenv("TEST_FAIL_HOOK", "post")
    assert env.apply() == 1
    assert env.status()["state"] == "rolled_back"
    assert env.current() == "0.1.0"
    assert "post-update.sh" in env.status()["message"]


def test_rollback_when_restart_fails(env):
    env.publish("0.2.0")
    (env.tmp / "systemctl.fail").write_text("")
    # le redémarrage échoue aussi pendant le retour arrière (non bloquant), mais l'ancienne version reste active
    assert env.apply() == 1
    assert env.current() == "0.1.0"
    assert env.status()["state"] == "rolled_back"


def test_pre_hook_failure_aborts_before_any_change(env, monkeypatch):
    env.publish("0.2.0")
    monkeypatch.setenv("TEST_FAIL_HOOK", "pre")
    assert env.apply() == 1
    assert env.status()["state"] == "failed"
    assert env.current() == "0.1.0"
    assert env.release_dirs() == ["0.1.0"]
    assert env.previous() is None


# ------------------------------------------------------------------ retour arrière manuel

def test_manual_rollback_swaps_versions(env):
    env.publish("0.2.0")
    assert env.apply() == 0
    assert upd.manual_rollback(env.cfg()) == 0
    assert env.current() == "0.1.0"
    assert env.previous() == "0.2.0"
    assert env.status()["state"] == "success"
    assert upd.manual_rollback(env.cfg()) == 0
    assert env.current() == "0.2.0"


def test_manual_rollback_without_previous(env):
    with pytest.raises(upd.UpdateError):
        upd.manual_rollback(env.cfg())


# ------------------------------------------------------------------ demande de la console web

def test_apply_from_request(env):
    env.publish("0.2.0")
    env.publish("0.3.0")
    req = env.state / "user" / "apply-request.json"
    req.parent.mkdir(parents=True)
    req.write_text(json.dumps({"version": "0.2.0"}))
    assert env.apply(from_request=True) == 0
    assert env.current() == "0.2.0"
    assert not req.exists()


@pytest.mark.parametrize("payload", ['{"version": "../../etc/passwd"}', "pas du json", '{"autre": 1}', '{"version": 5}'])
def test_invalid_request_is_rejected(env, payload):
    env.publish("0.2.0")
    req = env.state / "user" / "apply-request.json"
    req.parent.mkdir(parents=True)
    req.write_text(payload)
    assert env.apply(from_request=True) == 1
    assert env.current() == "0.1.0"
    assert env.status()["state"] == "failed"


def test_the_console_cannot_ask_for_a_prerelease_on_the_stable_channel(env):
    env.publish("0.2.0-rc.1", prerelease=True)
    request = env.state / "user/apply-request.json"
    request.parent.mkdir(parents=True)
    for channel, version in (("stable", "0.1.0"), ("beta", "0.2.0-rc.1")):
        request.write_text('{"version": "0.2.0-rc.1"}')
        upd.apply_update(env.cfg(channel=channel), from_request=True)
        assert env.current() == version, env.status()["message"]


def test_request_file_symlink_is_not_followed(env):
    secret = env.tmp / "secret.json"
    secret.write_text(json.dumps({"version": "0.2.0"}))
    env.publish("0.2.0")
    req = env.state / "user" / "apply-request.json"
    req.parent.mkdir(parents=True)
    req.symlink_to(secret)
    assert env.apply(from_request=True) == 1
    assert env.current() == "0.1.0"


# ------------------------------------------------------------------ concurrence et état

def test_files_of_the_console_never_block_root(env):
    """Répertoire inscriptible par la console : un tube y bloquerait la mise à jour (verrou tenu) et la supervision, qui lit check.json."""
    cfg = env.cfg()
    cfg.user_dir.mkdir(parents=True)
    os.mkfifo(cfg.user_dir / "apply-request.json")
    os.mkfifo(cfg.user_dir / "check.json")
    r = subprocess.run([sys.executable, upd.__file__, "--conf", str(env.conf), "apply", "--from-request"], timeout=20, capture_output=True, text=True)
    assert r.returncode == 1 and "absente ou invalide" in r.stdout
    assert subprocess.run([sys.executable, upd.__file__, "--conf", str(env.conf), "status"], timeout=20, capture_output=True).returncode == 0
    for target in ("/dev/zero", str(env.conf)):
        (cfg.user_dir / "check.json").unlink()
        (cfg.user_dir / "check.json").symlink_to(target)
        assert upd.read_check(cfg)["latest"] is None
    assert (env.state / "apply.lock").stat().st_mode & 0o777 == 0o600


def test_concurrent_apply_is_refused(env):
    env.publish("0.2.0")
    lock = upd.acquire_lock(env.cfg())
    try:
        with pytest.raises(upd.UpdateError, match="déjà en cours"):
            env.apply()
        assert upd.main(["--conf", str(env.conf), "apply"]) == 1
    finally:
        lock.close()
    assert env.current() == "0.1.0"


def test_status_of_dead_process_is_reported_as_failed(env):
    env.state.mkdir(parents=True)
    (env.state / "status.json").write_text(json.dumps({"state": "running", "pid": 2**22 + 12345, "message": "x"}))
    st = upd.read_status(env.cfg())
    assert st["state"] == "failed"
    (env.state / "status.json").write_text(json.dumps({"state": "running", "pid": os.getpid()}))
    assert upd.read_status(env.cfg())["state"] == "running"


def test_a_reused_process_number_does_not_block_updates_forever(env):
    """Après un redémarrage de la machine, le numéro enregistré est celui d'un autre programme."""
    upd.Progress(env.cfg(), "update", "0.1.0", "0.2.0").step("download", 10, "x")
    assert upd.read_status(env.cfg())["state"] == "running"
    (env.state / "status.json").write_text(json.dumps({**env.status(), "pid": 1}))
    st = upd.read_status(env.cfg())
    assert st["state"] == "failed" and "incomplete" not in st                 # coupée avant la bascule : la version en place est entière


SLOW_HOOK = """#!/bin/bash
echo "post to=$SPAMBUNTU_TO rollback=$SPAMBUNTU_ROLLBACK" >> "$TEST_MARKER"
[ -n "$SPAMBUNTU_ROLLBACK" ] || exec sleep 20
"""


@pytest.mark.parametrize("number", [signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGKILL])
def test_an_update_stopped_after_the_switch_never_looks_finished(env, number):
    env.extra_conf.update(source="branch", branch="main")
    env.github.push("main", files={"appliance/hooks/post-update.sh": SLOW_HOOK})
    run = subprocess.Popen([sys.executable, upd.__file__, "--conf", str(env.write_conf()), "apply"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    deadline = time.monotonic() + 30
    while not any(line.startswith("post") for line in env.hook_log()) and time.monotonic() < deadline:
        time.sleep(0.05)
    os.killpg(run.pid, number)                                                # comme systemd : tout le groupe
    run.wait(30)
    st = upd.read_status(env.cfg())
    if number == signal.SIGKILL:                                              # ou coupure de courant : personne n'a pu revenir en arrière
        assert st["state"] == "failed" and st["incomplete"] and "incomplète" in st["message"] and st["to"] == env.current()
        broken = env.current()
        assert upd.main(["--conf", str(env.conf), "recover"]) == 0            # au démarrage suivant
        st = upd.read_status(env.cfg())
        assert st["state"] == "rolled_back" and "s'est arrêtée" in st["message"] and env.current() == "0.1.0" and not (env.opt / "releases" / broken).exists()
        assert env.hook_log()[-1].endswith("rollback=1")
        before = env.hook_log()
        assert upd.main(["--conf", str(env.conf), "recover"]) == 0 and env.hook_log() == before          # et plus rien ensuite
    else:
        assert st["state"] == "rolled_back" and number.name in st["message"] and env.current() == "0.1.0"
        assert env.hook_log()[-1].endswith("rollback=1")


def test_a_hook_that_takes_too_long_is_stopped_with_everything_it_started(env, monkeypatch, tmp_path):
    """Sinon il continuerait d'installer pendant le retour arrière."""
    monkeypatch.setattr(upd, "HOOK_SECONDS", 1)
    env.extra_conf.update(source="branch", branch="main")
    late = tmp_path / "trop-tard"
    env.github.push("main", files={"appliance/hooks/post-update.sh": f'[ -n "$SPAMBUNTU_ROLLBACK" ] || {{ (sleep 3; touch {late}) & sleep 30; }}\n'})
    started = time.monotonic()
    assert upd.apply_update(env.cfg()) == 1 and time.monotonic() - started < 15
    assert "a dépassé le délai" in env.status()["message"] and env.status()["state"] == "rolled_back" and env.current() == "0.1.0"
    time.sleep(3)
    assert not late.exists()


@pytest.mark.parametrize("switched", [False, True])
def test_a_rollback_cut_by_a_power_failure_is_finished_at_boot(env, switched):
    env.publish("0.2.0")
    assert upd.apply_update(env.cfg()) == 0 and env.current() == "0.2.0"
    if switched:                                                              # le lien est revenu, mais pas les fichiers système
        upd.set_link(env.opt / "current", "releases/0.1.0")
        upd.set_link(env.opt / "previous", "releases/0.2.0")
    (env.state / "status.json").write_text(json.dumps({"action": "rollback", "state": "running", "step": "rollback", "from": "0.2.0", "to": "0.1.0", "pid": 999999999}))
    assert upd.read_status(env.cfg())["incomplete"]
    assert upd.main(["--conf", str(env.write_conf()), "recover"]) == 0
    assert env.current() == "0.1.0" and upd.previous_dir(env.cfg()).name == "0.2.0" and upd.read_status(env.cfg())["state"] == "success"
    assert env.hook_log()[-1].endswith("rollback=1")


def test_apply_requires_root(env, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    with pytest.raises(upd.UpdateError, match="root"):
        upd.apply_update(env.cfg(allow_nonroot="no"))


def test_cli_check_and_version(env, capsys):
    env.publish("0.2.0")
    assert upd.main(["--conf", str(env.write_conf()), "check"]) == 0
    assert "0.1.0 → 0.2.0" in capsys.readouterr().out
    assert upd.main(["--conf", str(env.conf), "version"]) == 0
    assert capsys.readouterr().out.strip() == "0.1.0"
    assert upd.main(["--conf", str(env.conf), "status", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["current"] == "0.1.0"


# --------------------------------------------------------------------------- état du système (vrai retour arrière)

def _snapshot():
    import importlib.util
    path = Path(__file__).resolve().parents[1] / "appliance/updater/spambuntu_snapshot.py"
    spec = importlib.util.spec_from_file_location("spambuntu_snapshot", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_snapshot_puts_back_exactly_the_previous_system_files(tmp_path):
    snap = _snapshot()

    def put(name, text):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    loader = put("etc/rspamd/rspamd.local.lua", "v3")
    put("etc/rspamd/local.d/actions.conf", "v3")
    put("etc/spambuntu/mail.json", "avant")
    put("etc/hostname", "passerelle")
    wants = tmp_path / "etc/systemd/system/timers.target.wants"
    wants.mkdir(parents=True)
    (wants / "spambuntu-digest.timer").symlink_to("/etc/systemd/system/spambuntu-digest.timer")
    assert snap.main(["save", "0.3.0", "--root", str(tmp_path)]) == 0
    saved = tmp_path / "var/lib/spambuntu/backups/etat-0.3.0.tar.gz"
    assert saved.stat().st_mode & 0o777 == 0o600                                    # contient des clés

    loader.write_text("v4")
    added = put("etc/rspamd/local.d/worker-normal.inc", "v4")                       # fichier arrivé avec la nouvelle version
    unit = put("etc/systemd/system/spambuntu-filed.service", "v4")
    config = put("etc/spambuntu/mail.json", "domaine ajouté depuis")
    (tmp_path / "etc/hostname").write_text("autre")
    assert snap.main(["restore", "0.3.0", "--root", str(tmp_path)]) == 0
    assert loader.read_text() == "v3" and not added.exists() and not unit.exists()
    assert (wants / "spambuntu-digest.timer").is_symlink()
    assert config.read_text() == "domaine ajouté depuis"                            # la configuration de l'administrateur est gardée
    assert (tmp_path / "etc/hostname").read_text() == "autre"                       # rien d'autre n'est touché
    assert len(list((tmp_path / "var/lib/spambuntu/backups").glob("avant-retour-*.tar.gz"))) == 1


def test_snapshot_returns_to_the_old_settings_when_the_old_version_refuses_the_new_ones(tmp_path, monkeypatch):
    snap = _snapshot()
    config = tmp_path / "etc/spambuntu/mail.json"
    config.parent.mkdir(parents=True)
    config.write_text("ancienne")
    snap.main(["save", "0.3.0", "--root", str(tmp_path)])
    config.write_text("nouvelle syntaxe")
    monkeypatch.setattr(snap, "apply", lambda root: config.read_text() == "ancienne")
    assert snap.main(["restore", "0.3.0", "--root", str(tmp_path)]) == 0
    assert config.read_text() == "ancienne"


def test_snapshot_ignores_a_truncated_archive(tmp_path):
    snap = _snapshot()
    (tmp_path / "etc/spambuntu").mkdir(parents=True)
    (tmp_path / "etc/spambuntu/mail.json").write_text("x")
    snap.main(["save", "0.3.0", "--root", str(tmp_path)])
    import tarfile
    with tarfile.open(tmp_path / "var/lib/spambuntu/backups/etat-0.3.0.tar.gz", "w:gz"):
        pass
    assert snap.main(["restore", "0.3.0", "--root", str(tmp_path)]) == 1
    assert (tmp_path / "etc/spambuntu/mail.json").read_text() == "x"


def test_no_migration_overwrites_a_file_owned_by_the_installer():
    """Rejouée depuis la 0.3.0 après install.sh --refresh, une telle migration désactiverait tous les moteurs ajoutés depuis."""
    import re
    for script in (Path(__file__).resolve().parents[1] / "appliance/hooks").glob("migrations*/*.sh"):
        code = "\n".join(line for line in script.read_text(encoding="utf-8").splitlines() if not line.lstrip().startswith("#"))
        assert not re.search(r"/etc/rspamd|/etc/systemd/system|/usr/local/sbin/\S+\s*$|/etc/sudoers", re.sub(r"/usr/local/sbin/spambuntu-\S+ ", "", code)), script.name
