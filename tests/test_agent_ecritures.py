"""L'agent du nœud Boîtes n'écrit que là où son unité systemd le permet (appliance/systemd/spambuntu-boxes-agent.service).

Chaque modification que la passerelle peut demander est jouée avec chaque fonction du nœud, seule puis toutes ensemble. Toute écriture du programme est relevée
par le mécanisme d'audit de Python, d'où qu'elle vienne, et chaque commande lancée doit figurer dans COMMANDS : une commande hérite des limites de l'agent."""
import json
import re
import subprocess
import sys
from types import SimpleNamespace

import pytest

from test_boxes_identity import HASH, LOCAL, ROOT, factors, source, tree, user  # noqa: F401  (fixtures)

import spambuntu_boxes as boxes
import spambuntu_boxes_access as access
import spambuntu_boxes_edit as edits
import spambuntu_boxes_identity as identity
import spambuntu_boxes_orders as orders
import spambuntu_boxes_sharing as sharing

UNITS = ROOT / "appliance/systemd"
FEATURES = {"partage": "sharing", "force-brute": "guard", "double": "two_factor", "annuaire": "directory", "connexion-unique": "oidc"}
SETS = [(), *((f,) for f in FEATURES), tuple(FEATURES)]
# Commande -> ce qu'elle écrit, et pourquoi c'est permis à l'agent.
COMMANDS = {
    r"systemctl (start|stop|restart|reload|reload-or-restart|is-active|show)\b": "demande à systemd, qui agit hors des limites de l'agent",
    r"postconf -e ": "/etc/postfix/main.cf",
    r"postfix check$": "/etc/postfix, /var/spool/postfix, /var/lib/postfix",
    r"doveconf -n$": "rien : relit la configuration",
    r"doveadm (kick|-f tab who)\b": "rien : parle à Dovecot par son socket",
    r"kill -(TERM|KILL) ": "rien",
    r"\S+ -I \S+/spambuntu_boxes_sogo\.py sync$": "base du webmail, par le socket de PostgreSQL",
    r"runuser -u spambuntu-sso -- /usr/bin/python3 -I \S+/spambuntu_boxes_twofactor\.py ": "/var/lib/spambuntu/sso",
}
EDITS = (("account.add", {"address": "lea@exemple.fr", "name": "Léa", "quota_mb": 5, "enabled": True, "password_hash": HASH}),
         ("account.update", {"address": "lea@exemple.fr", "quota_mb": 9, "password_hash": HASH.replace("c" * 43, "d" * 43)}),
         ("alias.add", {"address": "info@exemple.fr", "targets": ["lea@exemple.fr"]}), ("alias.update", {"address": "info@exemple.fr", "targets": ["jean@exemple.fr"]}),
         ("alias.delete", {"address": "info@exemple.fr"}), ("domain.add", {"name": "autre.fr"}), ("domain.delete", {"name": "autre.fr"}),
         ("settings", {"hostname": "courrier.exemple.fr"}), ("account.update", {"address": "lea@exemple.fr", "enabled": False}), ("account.delete", {"address": "lea@exemple.fr"}))
written = None                                                  # liste en cours de relevé ; un crochet d'audit ne se retire pas


def watch(event, args):
    if written is None:
        return
    if event == "open" and isinstance(args[0], (str, bytes)) or event in ("os.remove", "os.mkdir", "os.rmdir", "os.chmod", "os.chown", "os.truncate"):
        if event != "open" or (args[2] or 0) & 0b11 or (args[2] or 0) & 0o100:         # O_WRONLY, O_RDWR, O_CREAT
            written.append(str(args[0]))
    elif event in ("os.rename", "os.link", "os.symlink"):
        written.extend(str(a) for a in args[:2])


sys.addaudithook(watch)


def allowed(unit="spambuntu-boxes-agent.service") -> list:
    text = (UNITS / unit).read_text(encoding="utf-8")
    assert re.search(r"^ProtectSystem=strict$", text, re.M)
    return [p.lstrip("-") for line in re.findall(r"^ReadWritePaths=(.*)$", text, re.M) for p in line.split()]


def inside(path: str, folders: list) -> bool:
    return any(path == f or path.startswith(f + "/") for f in folders)


def enable(tree, chosen):                                       # noqa: F811
    on = {FEATURES[f] for f in chosen}
    p = tree.p

    def put(path, data):
        path = path if str(path).startswith(str(p("/"))) else p(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    if "sharing" in on:
        # Une boîte partagée, dont le compte supprimé plus bas devient membre : son retrait laisse une suite à faire dans le courrier.
        put(sharing.SETTINGS_PATH, sharing.validate({"enabled": True, "delegation": True, "shared": [{"address": "ventes@exemple.fr", "members": [{"who": "jean@exemple.fr", "write": True, "send": True}]}],
                                                     "lists": [{"address": "equipe@exemple.fr", "name": "", "members": ["jean@exemple.fr"], "senders": "members", "allowed": []}]}))
        put(boxes.CONF_PATH, {**LOCAL, "accounts": [*LOCAL["accounts"], {"address": "ventes@exemple.fr", "name": "", "password_hash": boxes.LOCKED_HASH, "quota_mb": 10, "enabled": False}]})
    if on & {"guard", "two_factor"}:
        put(access.SETTINGS_PATH, access.validate({"guard": {"enabled": "guard" in on}, "two_factor": {"enabled": "two_factor" in on, "required": "all"}}))
    if on & {"directory", "oidc"}:
        put(identity.SETTINGS_PATH, identity.validate({
            **({"directory": {"enabled": True, "servers": ["dc1.corp.fr"], "bind_dn": "lecture@corp.fr", "base_dn": "DC=corp,DC=fr"}} if "directory" in on else {}),
            **({"oidc": {"enabled": True, "issuer": "https://sso.exemple.fr/x", "client_id": "boites"}} if "oidc" in on else {})}))
        if "directory" in on:
            put(identity.SOURCE_PATH, source({"marie@exemple.fr": user()}))
    if on - {"sharing"}:
        put(identity.SECRETS_PATH, {"relay_secret": "f" * 64, "bind_password": "x", "client_secret": "y"})


@pytest.mark.parametrize("chosen", SETS, ids=lambda s: "+".join(s) or "aucune")
def test_chaque_modification_reste_dans_les_dossiers_declares(factors, chosen, monkeypatch):    # noqa: F811
    global written
    tree, top = factors, str(factors.p("/")).rstrip("/")        # noqa: F811
    enable(tree, chosen)
    (boxes.STATE_DIR / "user").mkdir(parents=True)              # fait par l'installation
    boxes.Applier().apply(boxes.load_config())                  # activées sur la console du nœud, hors des limites de l'agent
    if "partage" in chosen:
        sharing.STATE_PATH.write_text('{"shared": ["ventes@exemple.fr"]}')
    agent = orders.Agent(boxes.Applier(), boxes._run)
    agent.applier.confined = True
    folders, seen = allowed(), set()
    for name, args in EDITS:
        tree.calls.clear()
        written = []
        try:
            answer = orders.edit(agent, {"name": name, "args": args})
        finally:
            paths, written = written, None
        assert answer["config"]["accounts"], name
        paths = {p.removeprefix(top) for p in paths if p.startswith(top)}
        assert paths, name
        assert not [p for p in paths if not inside(p, folders)], f"{name} : écriture hors des dossiers déclarés dans spambuntu-boxes-agent.service"
        seen |= paths
        for call in tree.calls:
            line = " ".join(map(str, call))
            assert call[0] == "factors" or any(re.match(c, line) for c in COMMANDS), f"{name} : commande à justifier dans COMMANDS : {line}"
    # Et rien de déclaré pour rien, quand tout est en service.
    if chosen == tuple(FEATURES):
        for folder in ("/etc/spambuntu-partage", "/etc/spambuntu-guard", "/etc/spambuntu-sso"):
            assert any(inside(p, [folder]) for p in seen), folder
    if "partage" in chosen:
        assert ["systemctl", "start", sharing.SETTLE_UNIT] in tree.calls


def test_ce_que_le_test_verrait(tmp_path):
    global written
    written = []
    try:
        (tmp_path / "a").write_text("x")
        (tmp_path / "a").read_text()
        (tmp_path / "a").rename(tmp_path / "b")
        (tmp_path / "b").unlink()
        (tmp_path / "d").mkdir()
    finally:
        paths, written = written, None
    assert paths == [str(tmp_path / n) for n in ("a", "a", "b", "b", "d")]
    assert inside("/etc/spambuntu/x", ["/etc/spambuntu"]) and not inside("/etc/spambuntu-sso/x", ["/etc/spambuntu"])


def test_un_echec_ne_touche_pas_ce_qui_n_a_pas_change(factors, monkeypatch):       # noqa: F811
    """nginx, SOGo et la configuration de Dovecot ne changent pas avec un compte : le retour arrière ne doit pas les récrire, l'agent ne le peut pas."""
    global written
    tree = factors                                              # noqa: F811
    enable(tree, tuple(FEATURES))
    boxes.Applier().apply(boxes.load_config())
    applier = boxes.Applier()
    applier.confined, tree.broken = True, True
    before = {p: p.read_bytes() for p in tree.p("/etc").rglob("*") if p.is_file()}
    cfg = boxes.load_config()
    edits.apply_edit(cfg, *EDITS[0])
    written = []
    try:
        with pytest.raises(boxes.BoxesError) as failure:
            boxes.install(boxes.validate(cfg), applier, boxes.CONF_PATH)
    finally:
        paths, written = written, None
    assert str(failure.value) == "Dovecot refuse"
    assert not [p for p in paths if "nginx" in p or p.endswith("sogo.conf") or p.endswith("identite.conf")]
    after = {p: p.read_bytes() for p in tree.p("/etc").rglob("*") if p.is_file()}
    assert {k: v for k, v in after.items() if k != boxes.CONF_PATH} == {k: v for k, v in before.items() if k != boxes.CONF_PATH}
    assert json.loads(after[boxes.CONF_PATH]) == json.loads(before[boxes.CONF_PATH])


# ------------------------------------------------------------------ suite dans le courrier

def test_la_suite_est_confiee_a_une_unite(factors, monkeypatch):                    # noqa: F811
    tree = factors                                              # noqa: F811
    enable(tree, ("partage",))
    path = boxes.STATE_DIR / sharing.PENDING_NAME
    path.parent.mkdir(parents=True, exist_ok=True)
    group = "boite.0123456789abcdef.e"
    users = f"jean@exemple.fr:{HASH}:::::: userdb_acl_groups={group} autre=1\nlea@exemple.fr:{HASH}::::::\n"
    sharing.hand_over(users, users.splitlines()[0] + "\n", boxes._run)
    assert HASH not in path.read_text() and path.stat().st_mode & 0o777 == 0o600
    assert json.loads(path.read_text()) == {"jean@exemple.fr": [group], "lea@exemple.fr": []}
    sharing.hand_over("zoe@exemple.fr:x::::::\n", "", boxes._run)                    # la suite précédente n'avait pas abouti : rien n'est oublié
    assert set(json.loads(path.read_text())) == {"jean@exemple.fr", "lea@exemple.fr", "zoe@exemple.fr"}
    gone = []
    monkeypatch.setattr(sharing, "forget_shares", lambda address, *a: gone.append(address))
    tree.p(boxes.USERS_PATH).parent.mkdir(parents=True, exist_ok=True)
    tree.p(boxes.USERS_PATH).write_text(users.splitlines()[0] + "\n")
    monkeypatch.setattr(boxes, "USERS_PATH", tree.p(boxes.USERS_PATH))
    assert sharing.cmd_settle() == {"ok": True}
    assert gone == ["lea@exemple.fr", "zoe@exemple.fr"] and not path.exists()
    gone.clear()
    assert sharing.cmd_settle() == {"ok": True} and gone == []


@pytest.mark.parametrize("text", ["", "[]", "{", '{"x@../../etc": []}', '{"../a@exemple.fr": []}', '{"a@exemple.fr": "x"}', '{"a@exemple.fr": ["boite.x.e"]}', '{"-A": []}', '{"a@exemple.fr\\n": []}'])
def test_une_suite_abimee_ne_designe_rien(tmp_path, text):
    path = tmp_path / "suite.json"
    path.write_text(text)
    assert sharing._pending(path) == {} and sharing._pending(tmp_path / "absent") == {}


def deleted(tree, monkeypatch, names=("lea", "zoe")):           # noqa: F811
    """Suite en attente pour ces comptes supprimés ; jean@ est en service."""
    enable(tree, ("partage",))
    users = tree.p(boxes.USERS_PATH)
    users.parent.mkdir(parents=True, exist_ok=True)
    users.write_text(f"jean@exemple.fr:{HASH}::::::\n")
    monkeypatch.setattr(boxes, "USERS_PATH", users)
    path = boxes.STATE_DIR / sharing.PENDING_NAME
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"jean@exemple.fr": [], **{f"{n}@exemple.fr": [] for n in names}}))
    return path


def test_un_effacement_qui_echoue_reste_en_attente(factors, monkeypatch, capsys):   # noqa: F811
    path, tried, broken = deleted(factors, monkeypatch), [], {"lea@exemple.fr"}

    def forget(address, *a):
        tried.append(address)
        if address in broken:
            raise boxes.BoxesError("PostgreSQL arrêté")
    monkeypatch.setattr(sharing, "forget_shares", forget)
    monkeypatch.setattr(sharing.os, "geteuid", lambda: 0)
    assert sharing.main(["settle"]) == 1 and "lea@exemple.fr" in json.loads(capsys.readouterr().out)["error"]
    assert tried == ["lea@exemple.fr", "zoe@exemple.fr"]        # l'échec de l'une n'arrête pas l'autre, et n'est pas retenté en boucle
    assert json.loads(path.read_text()) == {"lea@exemple.fr": []} and path.stat().st_mode & 0o777 == 0o600
    broken.clear()
    assert sharing.main(["settle"]) == 0 and tried[2:] == ["lea@exemple.fr"] and not path.exists()


def test_un_echec_sur_la_console_du_noeud_reste_aussi_en_attente(factors, monkeypatch):     # noqa: F811
    path = deleted(factors, monkeypatch)
    path.unlink()

    def forget(address, *a):
        raise boxes.BoxesError("PostgreSQL arrêté")
    monkeypatch.setattr(sharing, "forget_shares", forget)
    assert sharing.settle("lea@exemple.fr:x::::::\n", "", boxes._run) == {"lea@exemple.fr"}
    assert json.loads(path.read_text()) == {"lea@exemple.fr": []}


def test_une_suite_en_attente_est_reprise_meme_sans_partage(factors):               # noqa: F811
    path, calls = boxes.STATE_DIR / sharing.PENDING_NAME, []
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('{"lea@exemple.fr": []}')
    sharing.hand_over("", "", lambda cmd, **kw: calls.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", ""))
    assert calls == [["systemctl", "start", sharing.SETTLE_UNIT]] and "lea@exemple.fr" in json.loads(path.read_text())


def test_une_suite_trop_longue_se_dit(factors, capsys):                            # noqa: F811
    given = []

    def run(cmd, timeout=60, **kw):
        given.append(timeout)
        raise subprocess.TimeoutExpired(cmd, timeout)
    boxes.STATE_DIR.mkdir(parents=True, exist_ok=True)
    sharing.hand_over("lea@exemple.fr:x::::::\n", "", run)
    assert given == [sharing.SETTLE_WAIT] and 60 < sharing.SETTLE_WAIT < 150
    assert "toujours en cours" in capsys.readouterr().err and (boxes.STATE_DIR / sharing.PENDING_NAME).is_file()


def test_le_lanceur_accepte_un_autre_delai():
    with pytest.raises(subprocess.TimeoutExpired):
        boxes._run(["sleep", "5"], timeout=0.1)


def test_un_ordre_arrive_pendant_la_suite_n_est_pas_perdu(factors, monkeypatch):    # noqa: F811
    """zoe@ est supprimée juste avant que la suite en attente ne soit lue : les comptes en service doivent l'être après."""
    path, gone, real, seen = deleted(factors, monkeypatch, ("lea",)), [], sharing._pending, []
    boxes.USERS_PATH.write_text(boxes.USERS_PATH.read_text() + "zoe@exemple.fr:x::::::\n")

    def pending(where):
        seen.append(where)
        if len(seen) == 2:                                      # 1 : cmd_settle regarde s'il y a une suite ; 2 : settle la lit
            boxes.USERS_PATH.write_text(f"jean@exemple.fr:{HASH}::::::\n")
            path.write_text('{"jean@exemple.fr": [], "lea@exemple.fr": [], "zoe@exemple.fr": []}')
        return real(where)
    monkeypatch.setattr(sharing, "_pending", pending)
    monkeypatch.setattr(sharing, "forget_shares", lambda address, *a: gone.append(address))
    assert sharing.cmd_settle() == {"ok": True} and gone == ["lea@exemple.fr", "zoe@exemple.fr"] and not path.exists()


def test_une_application_coupee_est_reprise_hors_de_l_agent(factors):               # noqa: F811
    calls = []
    agent = orders.Agent(SimpleNamespace(confined=True), lambda cmd, **kw: calls.append(cmd) or subprocess.CompletedProcess(cmd, len(calls) - 1, "", ""))
    agent.repair()
    assert not calls
    boxes.STATE_DIR.mkdir(parents=True, exist_ok=True)
    boxes.unfinished(boxes.CONF_PATH).write_text("null")
    agent.repair()
    assert calls == [["systemctl", "start", orders.REPAIR]] and (UNITS / orders.REPAIR).is_file()
    with pytest.raises(boxes.BoxesError, match="journalctl"):
        agent.repair()


def test_portee_des_unites():
    agent, settle = allowed(), allowed(sharing.SETTLE_UNIT)
    assert not any(inside("/var/vmail", [f]) or inside(f, ["/var/vmail"]) for f in agent) and "/etc" not in agent and "/" not in agent
    assert set(settle) == {"/var/vmail", "/etc/spambuntu", "/var/lib/spambuntu/boxes"}
    text = (UNITS / "spambuntu-boxes-agent.service").read_text(encoding="utf-8")
    assert re.findall(r"^CapabilityBoundingSet=(.*)$", text, re.M) == ["CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_SETUID CAP_SETGID CAP_KILL CAP_AUDIT_WRITE CAP_SYS_RESOURCE"]
    assert orders.Agent().applier.confined
