#!/usr/bin/env python3
"""Cloisonnement des services locaux, à lancer DANS un banc : chaque compte de service essaie chaque port, pour de vrai.

  tools/bench/bench.sh exec NOM python3 /bench/cloisonnement.py

Attendu : les manifestes. Vérifie aussi que les règles de l'administrateur ne bougent pas, que les règles reviennent si on vide
nftables, que le retour vers une version qui ne les connaît pas les retire, et qu'une machine sans nft continue de recevoir le courrier."""
import json, os, pwd, smtplib, socket, subprocess, sys, threading
from pathlib import Path

RELEASE = Path("/opt/spambuntu/current")
sys.path.insert(0, str(RELEASE / "admin"))
import spambuntu_local as local

FAILS = []
OTHERS = {22: "SSH", 25: "SMTP", 8443: "console", 8445: "portail", 11434: "modèles d'IA"}
TRY = """
import socket, sys
for item in sys.argv[1:]:
    port, proto = item.split("/")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM); s.settimeout(3)
    try:
        s.connect(("127.0.0.1", int(port)))
        if proto == "udp": s.send(b"x"); s.recv(10)
        print(item, 1)
    except OSError: print(item, 0)
"""


def ok(name, condition, detail=""):
    print(f"{'ok   ' if condition else 'ÉCHEC'} {name}{'' if condition else ' : ' + str(detail)[:300]}", flush=True)
    if not condition:
        FAILS.append(name)


def listen(port, kind):
    """Écoute le temps de l'essai là où aucun service ne tourne : « fermé » doit venir des règles, pas d'un port vide."""
    s = socket.socket(socket.AF_INET, kind)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("127.0.0.1", port))
    except OSError:
        return
    if kind == socket.SOCK_STREAM:
        s.listen(50)
    else:
        def echo():
            while True:
                data, peer = s.recvfrom(100)
                s.sendto(data, peer)
        threading.Thread(target=echo, daemon=True).start()
    KEEP.append(s)


KEEP = []


def reach(account, items):
    pw = pwd.getpwnam(account)
    r = subprocess.run([sys.executable, "-c", TRY, *items], capture_output=True, text=True, timeout=120, user=pw.pw_uid, group=pw.pw_gid, extra_groups=[], cwd="/")
    return {line.split()[0]: line.split()[1] == "1" for line in r.stdout.splitlines()}


def matrix():
    wanted = local.declared(RELEASE)
    items = {f"{p}/{proto}": names for (p, proto), names in wanted["ports"].items()}
    for (port, proto) in wanted["ports"]:
        listen(port, socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM)
    listen(22, socket.SOCK_STREAM)
    listen(9999, socket.SOCK_DGRAM)
    accounts = [a for a in dict.fromkeys([*wanted["accounts"], "_rspamd", "postfix", "unbound", "clamav", "redis", "nobody", "syslog", "root"]) if local.uid_of(a) is not None]
    services = {*wanted["accounts"]} - {*local.SMTP_CLIENTS}
    for account in accounts:
        expected = {i: account == "root" or account in names for i, names in items.items()}
        for port in OTHERS:
            expected[f"{port}/tcp"] = account not in wanted["confined"] and not (port == 25 and account in services)
        expected["9999/udp"] = account not in wanted["confined"]
        got = reach(account, expected)
        wrong = {i: ("ouvert" if got.get(i) else "fermé") for i in expected if got.get(i) != expected[i]}
        opened = " ".join(i.removesuffix("/tcp") for i, v in expected.items() if v) or "rien"
        ok(f"{account} : {opened if account != 'root' else 'tout'}", not wrong, wrong)
    names = {f"{p}/{proto}" for p, proto in wanted["ports"]}
    ok("chaque port est essayé par chaque compte", len(names) == len(items) and len(accounts) >= 14, (len(names), len(accounts)))


def smtp():
    with smtplib.SMTP("127.0.0.1", 25, timeout=20) as s:
        return s.noop()[0]


def loaded():
    return subprocess.run(["nft", "list", "table", "inet", local.TABLE], capture_output=True).returncode == 0


def systemctl(*args):
    return subprocess.run(["systemctl", *args], capture_output=True, text=True).returncode


def supervision():
    r = subprocess.run(["/usr/local/sbin/spambuntu-health", "status", "--fresh"], capture_output=True, text=True)
    return next(s for s in json.loads(r.stdout)["services"] if s["unit"] == local.UNIT)


def life():
    subprocess.run(["nft", "-f", "-"], input="table inet administrateur { chain c { type filter hook input priority 0; policy accept; tcp dport 4242 drop; }; }\n", text=True, check=True)
    ok("règles posées à l'installation", loaded() and supervision()["state"] == "ok", supervision())
    ok("le portail ne lit plus l'historique de Rspamd", not reach("spambuntu-portal", ["11334/tcp"])["11334/tcp"])
    systemctl("restart", local.UNIT)
    admin = subprocess.run(["nft", "list", "table", "inet", "administrateur"], capture_output=True, text=True).stdout
    ok("les règles de l'administrateur ne bougent pas", loaded() and "4242" in admin, admin)
    subprocess.run(["nft", "flush", "ruleset"], check=True)
    state = supervision()
    ok("Supervision signale des règles vidées", state["state"] == "error" and "absentes" in state["detail"], state)
    systemctl("restart", local.UNIT)
    ok("redémarrer le service les remet", loaded() and supervision()["state"] == "ok")
    subprocess.run(["nft", "add", "table", "inet", local.TABLE], check=True)
    ok("rechargement répété sans doublon", subprocess.run(["/usr/local/sbin/spambuntu-local", "apply"]).returncode == 0
       and subprocess.run(["nft", "list", "table", "inet", local.TABLE], capture_output=True, text=True).stdout.count("dport 6379 ") == 1)


def without_nft():
    hidden = "/usr/sbin/nft.absent"
    systemctl("stop", local.UNIT)
    ok("arrêter le service retire les règles", not loaded())
    os.rename("/usr/sbin/nft", hidden)
    try:
        r = subprocess.run(["/usr/local/sbin/spambuntu-local", "apply"], capture_output=True, text=True)
        ok("sans nft : avertissement", r.returncode == 1 and "AVERTISSEMENT" in r.stderr and "n'est pas installé" in r.stderr, r.stderr)
        code = systemctl("start", local.UNIT)
        ok("sans nft : le service échoue, le courrier passe", code != 0 and smtp() == 250 and supervision()["state"] == "error", supervision())
    finally:
        os.rename(hidden, "/usr/sbin/nft")
    systemctl("start", local.UNIT)
    ok("nft revenu : règles posées", loaded())


def rollback():
    """Retour vers une version qui ne connaît pas ces règles : état gardé sans l'unité ni la commande, puis « restore »."""
    unit, wrapper, version = Path("/etc/systemd/system") / local.UNIT, Path("/usr/local/sbin/spambuntu-local"), "0.0.9"
    tool = [sys.executable, "-I", str(RELEASE / "updater/spambuntu_snapshot.py")]
    kept = {p: p.read_bytes() for p in (unit, wrapper)}
    for p in kept:
        p.unlink()
    subprocess.run([*tool, "save", version], check=True, capture_output=True)
    for p, data in kept.items():
        p.write_bytes(data)
        p.chmod(0o755 if p == wrapper else 0o644)
    program = RELEASE.resolve() / "admin/spambuntu_local.py"
    away = program.with_suffix(".ancienne")
    program.rename(away)                                     # « current » désigne déjà l'ancienne version à ce moment
    try:
        r = subprocess.run([*tool, "restore", version], capture_output=True, text=True)
        ok("retour arrière : table retirée, unité disparue", r.returncode == 0 and not loaded() and not unit.exists() and not wrapper.exists(), r.stdout + r.stderr)
        ok("retour arrière : rien ne reste bloqué", all(reach("spambuntu-portal", ["6379/tcp", "11334/tcp"]).values()) and smtp() == 250)
    finally:
        away.rename(program)
        (Path("/var/lib/spambuntu/backups") / f"etat-{version}.tar.gz").unlink(missing_ok=True)
    subprocess.run(["bash", str(RELEASE / "install.sh"), "--refresh"], check=True, capture_output=True)
    subprocess.run(["bash", str(RELEASE / "install.sh"), "--services"], check=True, capture_output=True)
    ok("nouvelle mise à jour : règles de retour", loaded() and supervision()["state"] == "ok", supervision())


if __name__ == "__main__":
    life()
    matrix()
    without_nft()
    rollback()
    print(f"{len(FAILS)} échec(s)" if FAILS else "Tout est conforme")
    sys.exit(len(FAILS))
