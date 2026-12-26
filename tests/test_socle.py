"""Socle : configuration par sections, manifestes d'installation, kit de la console, portail, jetons."""
import json
import re
import subprocess
from html import unescape
from pathlib import Path
from types import SimpleNamespace

import pytest

import kit as webkit
import portal_app
import spambuntu_config as config
import spambuntu_mail as mail
import spambuntu_tokens as tokens
from spambuntu_accounts import RESERVED as webkit_reserved
from test_mail import GOOD, FakeRun
from test_webui import auth, web  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
APPLIANCE = ROOT / "appliance"

SECTION = '''
from spambuntu_config import ConfigError, File, Plan, as_bool, as_text, merge_defaults
NAME, TITLE = "demo", "Démonstration"
DEFAULTS = {"enabled": False, "banner": "", "key": ""}
SECRETS = ("key",)
MANAGED = ("/etc/rspamd/local.d/demo.conf",)
def validate(raw):
    cfg = merge_defaults(raw, DEFAULTS, TITLE)
    as_bool(cfg["enabled"], "Activation")
    cfg["banner"] = as_text(cfg["banner"], "Bannière", max_len=20)
    cfg["key"] = as_text(cfg["key"], "Clé")
    return cfg
def render(cfg, ctx):
    if not cfg["enabled"]:
        return Plan()
    return Plan(files={"/etc/rspamd/local.d/demo.conf": File(f"banner = {cfg['banner']}; key = {cfg['key']}; {','.join(ctx.domains)}", 0o640)},
                postconf={"smtpd_banner": cfg["banner"]}, master={"demo/unix": "demo unix - n n - - pipe"},
                transport={"rapports@exemple.fr": "demo:"}, restart={"demo.service": ["/etc/rspamd/local.d/demo.conf"]})
'''


@pytest.fixture
def demo(tmp_path, monkeypatch):
    sections = tmp_path / "sections"
    sections.mkdir()
    (sections / "demo.py").write_text(SECTION, encoding="utf-8")
    monkeypatch.setattr(config.sections, "__defaults__", (sections,))
    conf = tmp_path / "mail.json"
    conf.write_text(json.dumps(GOOD))
    paths = {"conf_dir": tmp_path / "conf.d", "secrets_dir": tmp_path / "secrets", "mail_conf": conf}
    root = tmp_path / "root"
    applier = lambda **fail: mail.Applier(root=root, run=FakeRun(fail=fail or None) if fail else FakeRun())  # noqa: E731
    return SimpleNamespace(tmp=tmp_path, root=root, paths=paths, applier=applier, out=root / "etc/rspamd/local.d/demo.conf")


# ------------------------------------------------------------------ sections

def test_section_is_rendered_with_the_mail_configuration(demo):
    applier = demo.applier()
    config.apply_section("demo", {"enabled": True, "banner": "bonjour", "key": "s3cret"}, applier, **demo.paths)
    assert demo.out.read_text() == "banner = bonjour; key = s3cret; exemple.fr"
    assert "exemple.fr smtp:" in (demo.root / "etc/postfix/spambuntu/transport").read_text()
    assert "rapports@exemple.fr demo:" in (demo.root / "etc/postfix/spambuntu/transport").read_text()
    calls = [" ".join(c) for c in applier.run.calls]
    assert any("smtpd_banner=bonjour" in c for c in calls) and "postconf -M demo/unix=demo unix - n n - - pipe" in calls
    assert "systemctl restart demo.service" in calls


def test_secrets_are_stored_apart_and_kept_when_left_blank(demo):
    config.apply_section("demo", {"enabled": True, "key": "s3cret"}, demo.applier(), **demo.paths)
    public = (demo.paths["conf_dir"] / "demo.json").read_text()
    assert "s3cret" not in public and config.secrets_set("demo", demo.paths["conf_dir"]) == ["key"]
    assert (demo.paths["secrets_dir"] / "demo.json").stat().st_mode & 0o777 == 0o600
    config.apply_section("demo", {"enabled": True, "banner": "x", "key": ""}, demo.applier(), **demo.paths)
    assert "s3cret" in demo.out.read_text()                                  # laissé vide : conservé
    config.apply_section("demo", {"enabled": True, "__clear__": ["key"]}, demo.applier(), **demo.paths)
    assert "s3cret" not in demo.out.read_text() and config.secrets_set("demo", demo.paths["conf_dir"]) == []


@pytest.mark.parametrize("name, base, secret, change", [
    ("links", {"proxy": "http://proxy.fr:3128"}, {"proxy_auth": "u:s3cret"}, {"proxy": "http://ailleurs.test:3128"}),
    ("antivirus", {"proxy_host": "proxy.fr", "proxy_user": "u"}, {"proxy_password": "s3cret"}, {"proxy_host": "ailleurs.test"}),
    ("smtp", {"relay": {"host": "smtp.fr", "user": "u"}}, {"relay_password": "s3cret"}, {"relay": {"host": "ailleurs.test", "user": "u"}}),
    ("directory", {"servers": ["dc1.fr"], "bind_dn": "cn=x", "base_dn": "dc=fr"}, {"bind_password": "s3cret"}, {"servers": ["ailleurs.test"]}),
])
def test_a_stored_secret_never_follows_a_new_server(tmp_path, name, base, secret, change):
    """Vérifié en root : la console, même détournée, ne peut pas se faire envoyer un secret en changeant l'adresse du serveur."""
    conf = tmp_path / "mail.json"
    conf.write_text(json.dumps(GOOD))
    paths = {"conf_dir": tmp_path / "conf.d", "secrets_dir": tmp_path / "secrets", "mail_conf": conf}
    apply = lambda raw: config.apply_section(name, raw, mail.Applier(root=tmp_path / "root", run=FakeRun()), **paths)  # noqa: E731
    apply({**base, **secret})
    kept = (paths["secrets_dir"] / f"{name}.json").read_text()
    apply(base)
    assert "s3cret" in kept and (paths["secrets_dir"] / f"{name}.json").read_text() == kept
    for attempt in ({**base, **change}, {**base, **change, **({"enabled": False} if name == "directory" else {})}):
        with pytest.raises(config.ConfigError, match="le serveur a changé"):
            apply(attempt)
    apply({**base, **change, **{k: v.replace("s3cret", "neuf") for k, v in secret.items()}})
    if name != "directory":                                                       # serveur retiré : le secret est oublié, sans erreur
        assert apply({}) and (paths["secrets_dir"] / f"{name}.json").read_text().strip() == "{}"
    apply({**base, "__clear__": list(secret)})
    assert "s3cret" not in (paths["secrets_dir"] / f"{name}.json").read_text()


def test_managed_files_disappear_when_the_section_is_disabled(demo):
    config.apply_section("demo", {"enabled": True}, demo.applier(), **demo.paths)
    assert demo.out.exists()
    config.apply_section("demo", {"enabled": False}, demo.applier(), **demo.paths)
    assert not demo.out.exists()


def test_a_refused_configuration_changes_nothing(demo):
    config.apply_section("demo", {"enabled": True, "banner": "avant"}, demo.applier(), **demo.paths)
    main_cf = demo.root / "etc/postfix/main.cf"
    main_cf.write_text("avant = 1\n")
    with pytest.raises(mail.MailError, match="boom"):
        config.apply_section("demo", {"enabled": True, "banner": "apres"}, demo.applier(**{"rspamadm configtest": (1, "boom")}), **demo.paths)
    assert "avant" in demo.out.read_text() and main_cf.read_text() == "avant = 1\n"
    assert json.loads((demo.paths["conf_dir"] / "demo.json").read_text())["banner"] == "avant"


def test_requests_are_processed_and_reported(demo):
    console = demo.tmp / "console"
    console.mkdir(exist_ok=True)
    (console / "demo-request.json").write_text(json.dumps({"enabled": True, "banner": "ok"}))
    (console / "inconnue-request.json").write_text("{}")
    assert config.process_requests(console, demo.applier, **demo.paths) == 0
    assert json.loads((console / "demo-status.json").read_text())["ok"] is True and not (console / "demo-request.json").exists()
    (console / "demo-request.json").write_text(json.dumps({"banner": "x" * 50}))
    assert config.process_requests(console, demo.applier, **demo.paths) == 1
    assert "20 caractères" in json.loads((console / "demo-status.json").read_text())["message"]


def test_every_real_section_accepts_its_defaults_and_renders(monkeypatch):
    base = mail.validate(GOOD)
    overlay = config.build_overlay(Path("/nonexistent"), Path("/nonexistent"))
    plan = overlay(base, mail.render(base), "passerelle.exemple.fr", False)
    for path in plan.files:
        assert path.startswith("/etc/"), path
    for name, module in config.sections().items():
        assert module.validate({}) == module.validate(module.validate({})), name
        with pytest.raises(config.ConfigError):
            module.validate({"reglage_inconnu": 1})


@pytest.mark.parametrize("call", [
    lambda: config.as_text("a\nb", "x"), lambda: config.as_bool("on", "x"), lambda: config.as_int(1.5, "x", 0, 9),
    lambda: config.as_number("nan", "x", 0, 9), lambda: config.as_domain("exemple", "x"), lambda: config.as_host("1.2.3.999", "x"),
    lambda: config.as_email("a@b", "x"), lambda: config.as_network("0.0.0.0/0", "x"), lambda: config.as_choice("z", "x", ("a",)),
])
def test_validators_refuse_bad_values(call):
    with pytest.raises(config.ConfigError):
        call()


# ------------------------------------------------------------------ manifestes

def manifests():
    for path in sorted((APPLIANCE / "manifest.d").glob("*.conf")):
        lines = [line.split() for line in path.read_text(encoding="utf-8").splitlines() if line.strip() and not line.startswith("#")]
        yield path, lines


def test_manifests_are_consistent():
    known = {"role", "user", "dir", "wrapper", "lua", "seed", "enable", "port", "confine"}
    wrappers, users = {}, {"gateway": {"root"}, "sandbox": {"root"}, "boxes": {"root"}}
    for path, lines in manifests():
        assert lines[0][0] == "role" and lines[0][1] in ("gateway", "sandbox", "boxes"), path
        role = lines[0][1]
        for directive, *args in lines[1:]:
            assert directive in known, (path, directive)
            if directive == "user":
                users[role].add(args[0])
            if directive == "wrapper":
                assert (APPLIANCE / args[1]).is_file(), args
                assert (role, args[0]) not in wrappers, args
                wrappers[(role, args[0])] = args[1]
            if directive == "lua":
                assert (args[0] == "-" or args[0].isdigit()) and (APPLIANCE / args[1]).is_file(), args
            if directive == "seed":
                assert (APPLIANCE / args[3]).is_file(), args
            if directive == "enable" and args[0].startswith("spambuntu-"):
                assert (APPLIANCE / "systemd" / args[0]).is_file(), args
    for path, lines in manifests():
        for directive, *args in lines:
            if directive in ("dir", "seed"):
                assert args[1].split(":")[0] in users[lines[0][1]], (path, args)


def test_every_event_log_has_a_declared_directory():
    """Sans répertoire déclaré, un journal ne serait jamais tourné (install.sh, install_logrotate)."""
    declared = {line[3] for _, lines in manifests() for line in lines if line[0] == "dir"}
    engines = {e for path in APPLIANCE.rglob("*.py") for e in re.findall(r"""\bemit\(\s*"([a-z-]+)", """, path.read_text(encoding="utf-8")) if path.name != "spambuntu_quarantine.py"}
    engines.add("quarantine")                                               # sa fonction `emit` ajoute elle-même le nom du moteur
    assert len(engines) >= 10 and {f"/var/log/spambuntu/{e}" for e in engines} <= declared, engines


def test_every_program_allowed_by_sudo_exists():
    wrappers = {line[1] for _, lines in manifests() for line in lines if line[0] == "wrapper"}
    for path in (APPLIANCE / "sudoers").iterdir():
        text = path.read_text(encoding="utf-8")
        assert "NOPASSWD: ALL" not in text
        for program in re.findall(r"/usr/local/sbin/([\w-]+)", text):
            assert program in wrappers, (path.name, program)
        for unit in re.findall(r"systemctl start --no-block (\S+?)[,\s]", text + "\n"):
            assert (APPLIANCE / "systemd" / unit).is_file(), unit
        if subprocess.run(["sh", "-c", "command -v visudo"], capture_output=True).returncode == 0:
            assert subprocess.run(["visudo", "-cf", str(path)], capture_output=True).returncode == 0, path.name


# ------------------------------------------------------------------ console

def test_navigation_lists_every_page_once(auth):  # noqa: F811
    html = auth.client.get("/").get_data(as_text=True)
    kit = auth.app.extensions["spambuntu"]
    keys = [item.key for item in kit._nav]
    assert len(keys) == len(set(keys))
    for item in kit._nav:
        if item.when or item.permission in webkit_reserved:     # rubrique d'un nœud appairé (tests/test_webui_noeuds.py) ; droit que même un administrateur doit se faire donner
            assert f">{item.label}</a>" not in unescape(html), item.label
            continue
        assert f">{item.label}</a>" in unescape(html), item.label
        assert auth.client.get(next(r.rule for r in auth.app.url_map.iter_rules() if r.endpoint == item.endpoint)).status_code == 200, item.key


def test_every_view_requires_a_permission(auth):  # noqa: F811
    """Toute vue est protégée par kit.require, sauf celles qui sont publiques par nature ou protégées par un jeton signé."""
    public = {"static", "healthz", "login", "logout"} | auth.app.extensions["spambuntu"].public_endpoints
    signed = {"digest_confirm", "user_messages", "user_message"}
    for endpoint, view in auth.app.view_functions.items():
        if endpoint not in public | signed:
            assert getattr(view, "permission", None) in webkit.PERMISSIONS, endpoint


# ------------------------------------------------------------------ jetons et portail

KEY = bytes(range(32))


def test_tokens_are_bound_to_their_use_and_expire():
    token = tokens.sign(KEY, "liste", ["marie@exemple.fr"], 60, now=1000)
    assert tokens.verify(KEY, "liste", token, 1, now=1030) == ["marie@exemple.fr"]
    for key, scope, value, count, now in ((KEY, "clic", token, 1, 1030), (KEY[::-1], "liste", token, 1, 1030), (KEY, "liste", token, 2, 1030),
                                          (KEY, "liste", token, 1, 2000), (KEY, "liste", token[:-2], 1, 1030), (KEY, "liste", "x", 1, 1030)):
        with pytest.raises(tokens.TokenError):
            tokens.verify(key, scope, value, count, now=now)
    assert tokens.verify(KEY, "clic", tokens.sign(KEY, "clic", ["https://é.test/?a=1.2"], None), 1) == ["https://é.test/?a=1.2"]


def test_portal_refuses_posts_without_form_token_and_hides_the_console(tmp_path):
    client = portal_app.create_app(str(tmp_path)).test_client()
    assert client.get("/healthz").get_json()["status"] == "ok"
    assert client.get("/login").status_code == 404 and client.get("/quarantaine").status_code == 404
    assert client.post("/healthz").status_code in (403, 405)
    r = client.get("/nulle-part")
    assert r.headers["X-Robots-Tag"].startswith("noindex") and "script-src 'self'" in r.headers["Content-Security-Policy"]


# ------------------------------------------------------------------ journal d'événements

def test_events_are_written_per_engine_and_read_together(tmp_path):
    import spambuntu_events as events
    events.emit("yara", "match", root=tmp_path, now=100, qid="ABC123", verdict="malicious", threat="Regle\nX", detail={"n": 1})
    events.emit("sandbox", "report", root=tmp_path, now=50, verdict="clean")
    assert [(e["engine"], e["t"]) for e in events.read(0, 200, root=tmp_path)] == [("sandbox", 50), ("yara", 100)]
    assert events.read(0, 200, root=tmp_path)[1]["threat"] == "Regle X"
    assert events.read(60, 200, root=tmp_path, engines=["sandbox"]) == []
    for bad in ({"engine": "../x"}, {"engine": "yara", "verdict": "peut-etre"}, {"engine": "yara", "contenu": "x"}):
        with pytest.raises(ValueError):
            events.emit(bad.pop("engine"), "x", root=tmp_path, **bad)
