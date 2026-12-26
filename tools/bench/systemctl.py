#!/usr/bin/python3
"""systemctl minimal pour le banc d'essai : lance les unités sans systemd (User, Environment, ExecStart, oneshot, reload)."""
import glob, grp, json, os, pwd, re, shlex, signal, subprocess, sys, time

DIRS = ("/etc/systemd/system", "/run/base-units", "/lib/systemd/system")
STATE = "/run/bench-units"
os.makedirs(STATE, exist_ok=True)


def unit_file(name):
    template = re.sub(r"@[^.]*\.", "@.", name)
    for d in DIRS:
        for n in (name, template):
            p = f"{d}/{n}"
            if os.path.isfile(p):
                return p
    return None


def parse(name):
    path, out = unit_file(name), {}
    if not path:
        return None
    files = [path] + sorted(glob.glob(f"/etc/systemd/system/{name}.d/*.conf"))
    for f in files:
        text = re.sub(r"\\\n\s*", " ", open(f, encoding="utf-8").read())
        for line in text.splitlines():
            if "=" in line and not line.startswith(("#", ";", "[")):
                k, v = line.split("=", 1)
                if v.strip() == "":
                    out[k.strip()] = []
                else:
                    out.setdefault(k.strip(), []).append(v.strip())
    return out


def environment(u):
    env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}
    for v in u.get("Environment", []):
        for item in shlex.split(v):
            k, _, val = item.partition("=")
            env[k] = val
    for f in u.get("EnvironmentFile", []):
        try:
            for line in open(f.lstrip("-"), encoding="utf-8"):
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, _, val = line.partition("=")
                    env[k] = val.strip('"')
        except OSError:
            pass
    return env


def expand(cmd, env):
    out = []
    for word in shlex.split(cmd.lstrip("-+!@:")):
        m = re.fullmatch(r"\$([A-Za-z_]\w*)", word)
        if m:
            out += shlex.split(env.get(m.group(1), ""))
        else:
            out.append(re.sub(r"\$\{(\w+)\}|\$(\w+)", lambda x: env.get(x.group(1) or x.group(2), ""), word))
    return out


def demote(u):
    user = (u.get("User") or ["root"])[-1]
    group = (u.get("Group") or [""])[-1]

    def run():
        os.setsid()
        os.umask(int((u.get("UMask") or ["0022"])[-1], 8))
        if user != "root" or group:
            pw = pwd.getpwnam(user)
            gid = grp.getgrnam(group).gr_gid if group else pw.pw_gid
            os.setgroups(sorted(set(os.getgrouplist(user, gid)) | {grp.getgrnam(g).gr_gid for v in u.get("SupplementaryGroups", []) for g in v.split()}))
            os.setgid(gid)
            os.setuid(pw.pw_uid)
    return run


def state(name):
    try:
        return json.load(open(f"{STATE}/{name}.json"))
    except (OSError, ValueError):
        return {}


def save(name, **kw):
    json.dump({**state(name), **kw}, open(f"{STATE}/{name}.json", "w"))


def pid_alive(pid):
    try:
        os.kill(pid, 0)
        return open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[0] != "Z"
    except (OSError, IndexError):
        return False


NEW_POSTFIX = os.path.isfile("/lib/systemd/system/postfix@.service") and "debian-systemd-start" in open("/lib/systemd/system/postfix@.service").read()     # Ubuntu 26.04
PG = ["/usr/bin/pg_ctlcluster", "--skip-systemctl-redirect", *(os.listdir("/etc/postgresql")[:1] if os.path.isdir("/etc/postgresql") else []), "main"]
os.environ.update(MAIL_CONFIG="/etc/postfix", INVOCATION_ID="banc")


def special(name):
    return {"postfix.service": (["/usr/sbin/postfix", "debian-systemd-start" if NEW_POSTFIX else "start"], ["/usr/sbin/postfix", "stop"], ["/usr/sbin/postfix", "reload"], ["/usr/sbin/postfix", "status"]),
            "postgresql.service": tuple([*PG, verb] for verb in ("start", "stop", "reload", "status"))}.get(name)


def remains(u):
    return (u.get("Type") or ["simple"])[-1] == "oneshot" and (u.get("RemainAfterExit") or ["no"])[-1] == "yes"


def active(name):
    if special(name):
        return subprocess.run(special(name)[3], capture_output=True).returncode == 0
    return pid_alive(state(name).get("pid", 0)) or bool(state(name).get("timer") or state(name).get("done"))


def log(name):
    os.makedirs("/var/log/bench", exist_ok=True)
    return open(f"/var/log/bench/{name}.log", "ab")


def start(name):
    if active(name):
        return 0
    if name.endswith(".path") and parse(name):
        p = subprocess.Popen([sys.argv[0], "surveiller", name], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        save(name, pid=p.pid)
        return 0
    if name.endswith((".timer", ".path")):
        save(name, timer=True)
        return 0
    if special(name):
        return subprocess.run(special(name)[0], stdout=log(name), stderr=log(name)).returncode
    u = parse(name)
    if u is None:
        print(f"Unit {name} not found.", file=sys.stderr)
        return 5
    for needed in " ".join(u.get("Requires", [])).split():
        if needed.startswith("spambuntu-") and start(needed):
            return 1
    env = environment(u)
    for kind, base in (("RuntimeDirectory", "/run"), ("StateDirectory", "/var/lib"), ("CacheDirectory", "/var/cache"), ("LogsDirectory", "/var/log")):
        for d in " ".join(u.get(kind, [])).split():
            os.makedirs(f"{base}/{d}", exist_ok=True)
            user = (u.get("User") or ["root"])[-1]
            os.chown(f"{base}/{d}", pwd.getpwnam(user).pw_uid, pwd.getpwnam(user).pw_gid)
            os.chmod(f"{base}/{d}", int((u.get(kind + "Mode") or ["0755"])[-1], 8))
    cwd = (u.get("WorkingDirectory") or ["/"])[-1].lstrip("-")
    for pre in u.get("ExecStartPre", []):
        r = subprocess.run(expand(pre, env), env=env, cwd=cwd, stdout=log(name), stderr=log(name), preexec_fn=None if pre.startswith(("+", "!")) else demote(u))
        if r.returncode and "-" not in re.match(r"[-+!@:]*", pre)[0]:
            return r.returncode
    kind = (u.get("Type") or ["simple"])[-1]
    if kind == "oneshot":
        for cmd in u.get("ExecStart", []):
            r = subprocess.run(expand(cmd, env), env=env, cwd=cwd, stdin=subprocess.DEVNULL, stdout=log(name), stderr=log(name), preexec_fn=demote(u))
            save(name, result=r.returncode)
            if r.returncode and not cmd.startswith("-"):
                print(f"Job for {name} failed (journal : /var/log/bench/{name}.log)", file=sys.stderr)
                return 1
        if remains(u):
            save(name, done=True)
        return 0
    p = subprocess.Popen(expand(u["ExecStart"][-1], env), env=env, cwd=cwd, stdin=subprocess.DEVNULL, stdout=log(name), stderr=log(name), preexec_fn=demote(u))
    time.sleep(0.7)
    pid = p.pid
    if kind == "forking" or p.poll() == 0:
        pidfile = (u.get("PIDFile") or [""])[-1]
        for _ in range(50):
            if pidfile and os.path.exists(pidfile):
                pid = int(open(pidfile).read().split()[0])
                break
            time.sleep(0.1)
    elif p.poll() is not None:
        print(f"{name} s'est arrêté (journal : /var/log/bench/{name}.log)", file=sys.stderr)
        return 1
    save(name, pid=pid)
    if name == "rspamd.service":            # premier démarrage : compilation des expressions, plusieurs secondes
        for _ in range(300):
            if not pid_alive(pid) or subprocess.run(["nc", "-z", "127.0.0.1", "11332"]).returncode == 0:
                break
            time.sleep(0.1)
    return 0


def watch(name):
    """Unité .path : démarre son unité quand un fichier surveillé change."""
    u = parse(name)
    paths = u.get("PathChanged", []) + u.get("PathModified", [])
    unit = (u.get("Unit") or [name.replace(".path", ".service")])[-1]

    def marks():
        return [os.stat(p).st_mtime_ns if os.path.exists(p) else 0 for p in paths]
    seen = marks()
    while True:
        time.sleep(0.3)
        if marks() != seen:
            seen = marks()
            start(unit)


def stop(name):
    if special(name):
        subprocess.run(special(name)[1], stdout=log(name), stderr=log(name))
        return 0
    s = state(name)
    if s.get("timer"):
        save(name, timer=False)
    if s.get("done"):
        u = parse(name) or {}
        for cmd in u.get("ExecStop", []):
            subprocess.run(expand(cmd, environment(u)), stdin=subprocess.DEVNULL, stdout=log(name), stderr=log(name))
        save(name, done=False)
    pid = s.get("pid", 0)
    if pid_alive(pid):
        for sig, wait in ((signal.SIGTERM, 60), (signal.SIGKILL, 20)):
            try:
                os.killpg(os.getpgid(pid), sig)
            except OSError:
                pass
            for _ in range(wait):
                if not pid_alive(pid):
                    break
                time.sleep(0.1)
            if not pid_alive(pid):
                break
    save(name, pid=0)
    return 0


def reload(name, restart=False):
    if not active(name):
        return start(name) if restart else 1
    if special(name):
        return subprocess.run(special(name)[2], stdout=log(name), stderr=log(name)).returncode
    u = parse(name) or {}
    if not u.get("ExecReload"):
        return (stop(name) or start(name)) if restart else 1
    env = {**environment(u), "MAINPID": str(state(name)["pid"])}
    code = 0
    for cmd in u["ExecReload"]:
        code = subprocess.run(expand(cmd, env), env=env, stdout=log(name), stderr=log(name)).returncode or code
    time.sleep(1.5)
    if not active(name) and (u.get("Restart") or ["no"])[-1] != "no":       # systemd le relancerait
        return start(name)
    return code


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    flags = [a for a in sys.argv[1:] if a.startswith("-")]
    cmd = args[0] if args else ""
    units = [a if "." in a.rsplit("/", 1)[-1] else a + ".service" for a in args[1:]]
    if cmd == "daemon-reload":
        return 0
    if cmd == "surveiller":
        watch(args[1])
    if cmd == "start" and "--no-block" in flags:
        subprocess.Popen([sys.argv[0], "start", *units], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        return 0
    if cmd == "show":
        wanted = next((f.split("=", 1)[1] for f in flags if f.startswith("--property=")), "") or (args[2] if "-p" in flags else "")
        props = wanted.split(",") if wanted else ["ActiveState"]
        for n in units[:1] if "-p" not in flags else [args[1] if "." in args[1] else args[1] + ".service"]:
            values = {"ActiveState": "active" if active(n) else "inactive", "SubState": "running" if active(n) else "dead", "Id": n,
                      "LoadState": "loaded" if unit_file(n) or special(n) else "not-found", "MainPID": str(state(n).get("pid", 0)), "UnitFileState": "enabled"}
            for p in props:
                v = values.get(p, "")
                print(v if "--value" in flags else f"{p}={v}")
        return 0
    if cmd in ("is-active", "status"):
        ok = [active(n) for n in units]
        if "--quiet" not in flags and "-q" not in flags:
            print("\n".join("active" if o else "inactive" for o in ok))
        return 0 if all(ok) else 3
    if cmd in ("enable", "disable"):
        code = 0
        for n in units:
            if not unit_file(n) and not special(n):
                print(f"Unit {n} not found.", file=sys.stderr)
                code = 1
            elif "--now" in flags and cmd == "enable":
                code = start(n) or code
            elif "--now" in flags:
                stop(n)
        return code
    actions = {"start": start, "stop": stop, "restart": lambda n: stop(n) or start(n), "reload": reload,
               "reload-or-restart": lambda n: reload(n, True), "try-restart": lambda n: (stop(n) or start(n)) if active(n) else 0}
    if cmd not in actions:
        return 0
    code = 0
    for n in units:
        code = actions[cmd](n) or code
    return code


sys.exit(main())
