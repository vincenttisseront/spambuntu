"""Côté passerelle de « vm.sh boxes --passerelle » (dans le banc) : donne un code d'appairage à la machine virtuelle et lui envoie des ordres."""
import http.server, json, subprocess, sys, time

sys.path[:0] = [f"/opt/spambuntu/current/{d}" for d in ("admin", "common", "config", "mail")]


def tool(*args, **payload):
    out = subprocess.run(["/usr/local/sbin/spambuntu-nodes", *args], input=json.dumps(payload), capture_output=True, text=True, timeout=300)
    try:
        return json.loads(out.stdout)
    except ValueError:
        return {"ok": False, "error": (out.stdout + out.stderr)[-500:]}


def ticket():
    out = subprocess.run(["/usr/local/sbin/spambuntu-accounts", "login"], input=json.dumps({"user": "admin", "password": "banc-essai-2026", "ip": "127.0.0.1"}), capture_output=True, text=True)
    return json.loads(out.stdout)["ticket"]


def order(command, **args):
    started = time.time()
    r = tool("order", id=tool("list")["nodes"][0]["id"], command=command, args=args, ticket=ticket(), ip="127.0.0.1")
    return r, round(time.time() - started, 1)


def trials():
    """Une ligne par ordre : « OK » ou « ÉCHEC », la durée, puis l'essentiel de la réponse."""
    import argon2
    mark = "{ARGON2ID}" + argon2.PasswordHasher(time_cost=3, memory_cost=65536, parallelism=1).hash("motdepasse-de-paul")
    for command, args in (("view", {}), ("edit", {"name": "account.add", "args": {"address": f"p{int(time.time())}@boites.test", "name": "Paul", "quota_mb": 100, "enabled": True, "password_hash": mark}}),
                          ("mobile", {"address": "jean@boites.test"}), ("backup", {}), ("console", {"open": True}), ("console", {"open": False}),
                          ("edit", {"name": "account.delete", "args": {"address": "jean@ailleurs.test"}})):
        r, seconds = order(command, **args)
        expected = args.get("name") != "account.delete"
        yield f"{'OK   ' if r.get('ok') is expected else 'ÉCHEC'} {command} ({seconds} s) {json.dumps(r, ensure_ascii=False)[:300]}"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/code":
            body = tool("pair", domains=["boites.test"], address="").get("code", "")
        else:
            body = "\n".join(trials()) + "\n"
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body.encode())


http.server.HTTPServer(("10.77.0.1", 8098), Handler).serve_forever()
