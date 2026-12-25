#!/usr/bin/env python3
"""Mises à jour depuis la console, à lancer DANS un banc préparé par tools/bench/github.py : tout passe par les pages, comme un administrateur."""
import json, os, re, subprocess, sys, time

sys.path.insert(0, "/bench")
from scenario_admin import RESULTS, Browser, admin, check, events, make, run

BRANCH = "essai"


def joignable():
    """Le pare-feu local interdit à la console les ports de la machine, dont le faux GitHub : il lui est ouvert ici (le vrai est sur Internet)."""
    if "dport 8099 accept" not in run("nft list chain inet spambuntu_local tcp_local").stdout:
        run("nft insert rule inet spambuntu_local tcp_local tcp dport 8099 accept")


def status(b):
    code, text = b.get("/api/update/status")
    return json.loads(text) if code == 200 else None


def call(b, path, body=None):
    joignable()
    code, text, _ = b.request(path, json.dumps(body or {}).encode(), {"X-CSRF-Token": b.token(), "Content-Type": "application/json"})
    try:
        return code, json.loads(text)
    except ValueError:
        return code, text[:200]


def wait(b, since, limit=240):
    """Attend la fin de l'opération en cours ; la console redémarre pendant ce temps."""
    end = time.time() + limit
    while time.time() < end:
        try:
            s = status(b)
            a = (s or {}).get("apply") or {}
            if a.get("started_at") and a["started_at"] > since and a["state"] not in ("queued", "running"):
                return s
        except OSError:
            pass
        time.sleep(1)
    raise SystemExit("opération jamais terminée")


def install(b):
    s = status(b)
    before = (s["apply"] or {}).get("started_at") or ""
    code, answer = call(b, "/api/update/apply", {"version": s["check"]["latest"]["version"]})
    check("demande acceptée", code == 202, answer)
    return wait(b, before)


def commit():
    return json.load(open("/opt/spambuntu/current/manifest.json")).get("commit")


def source(b, **data):
    joignable()
    return b.post("/system/update/source", page="/system/update/source", **data)


def suivre():
    b = admin()
    op = make(b, "operatrice", "security")
    code, _, _ = source(op, source="branch", branch=BRANCH)
    check("un responsable sécurité ne change pas la source", code == 403, code)
    r = run(["runuser", "-u", "spambuntu", "--", "sudo", "-n", "/usr/local/sbin/spambuntu-update", "source-request"],
            input=json.dumps({"ticket": "faux", "source": "branch", "channel": "beta", "branch": BRANCH}))
    check("la console compromise ne change pas la source sans administrateur", '"ok": false' in r.stdout.lower() or r.returncode, r.stdout + r.stderr)
    check("source inchangée", status(b)["source"]["kind"] == "releases")
    code, text, _ = source(b, source="branch", branch="n'importe quoi")
    check("nom de branche invalide refusé", code == 422, code)
    joignable()
    code, text = b.get("/api/update/branches")
    check("branches proposées", BRANCH in json.loads(text)["branches"], text)
    code, _, headers = source(b, source="branch", branch=BRANCH)
    s = status(b)
    check("un administrateur choisit la branche", code == 302 and s["source"]["kind"] == "branch", (code, s["source"]))
    check("modifications listées", s["check"]["update_available"] and s["check"]["changes"]["commits"], s["check"])
    check("inscrit au journal des actions", "system.update_source" in json.dumps(events()), events()[:2])
    code, _ = call(b, "/api/update/apply", {"version": "9.9.9"})
    check("version différente de celle affichée refusée", code == 400, code)


def installer():
    b = admin()
    s = status(b)
    old, target = s["current_label"], s["check"]["latest"]["commit"]
    s = install(b)
    check("installation réussie", s["apply"]["state"] == "success", (s["apply"], s["log"][-8:]))
    check("commit installé", commit() == target, (commit(), target))
    check("console relancée dans la nouvelle version", s["running_version"] == s["current"], (s["running_version"], s["current"]))
    code, s = call(b, "/api/update/check")
    check("à jour ensuite", not s["check"]["update_available"] and not s["check"]["error"], s["check"])
    check("retour possible", s["can_rollback"] and s["previous_label"] == old, (s["previous_label"], old))


def panne():
    b = admin()
    before = commit()
    s = call(b, "/api/update/check")[1]
    check("nouvelle modification vue", s["check"]["update_available"] and len(s["check"]["changes"]["commits"]) == 1 and s["check"]["changes"]["complete"], s["check"])
    s = install(b)
    check("version qui ne démarre pas : retour automatique", s["apply"]["state"] == "rolled_back" and commit() == before, (s["apply"], commit()))
    print("   message :", s["apply"]["message"])


def retour():
    b = admin()
    s = status(b)
    want, before = s["previous_label"], (s["apply"] or {}).get("started_at") or ""
    code, answer = call(b, "/api/update/rollback")
    check("retour demandé", code == 202, answer)
    s = wait(b, before)
    check("retour à la version précédente", s["apply"]["state"] == "success" and s["current_label"] == want, (s["apply"], s["current_label"], want))
    code, _, _ = source(b, source="releases")
    check("de nouveau les versions publiées", code == 302 and status(b)["source"]["kind"] == "releases", code)


if __name__ == "__main__":
    for step in sys.argv[1:] or ["suivre", "installer"]:
        print(f"--- {step}")
        globals()[step]()
    sys.exit(0 if all(RESULTS) else 1)
