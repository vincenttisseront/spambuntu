"""API en lecture (/api/v1) pour la supervision et les tableaux de bord externes. Un jeton par logiciel, à droits limités."""
from __future__ import annotations

import hmac
import re
import time
from functools import wraps

from flask import jsonify, request

import spambuntu_accounts as accounts

PER_MINUTE = 60
THREAT_CLASSES = (("malware", "Logiciel malveillant"), ("phish", "Hameçonnage"), ("impostor", "Usurpation d'identité"))


def register(app, kit):

    def error(status: int, text: str):
        response = jsonify(error=text)
        response.status_code = status
        if status == 401:
            response.headers["WWW-Authenticate"] = "Bearer"
        return response

    def token_required(permission: str):
        """Vue réservée aux jetons qui ont ce droit. Sans session, sans cookie : aucune action possible, seulement des lectures."""
        def decorate(view):
            @wraps(view)
            def wrapper(*args, **kwargs):
                found = re.fullmatch(r"Bearer (spb_[A-Za-z0-9_-]{20,100})", request.headers.get("Authorization", ""))
                digest = accounts.hash_token(found.group(1)) if found else ""
                ident, token = next(((i, t) for i, t in kit.view.get()["tokens"].items() if digest and hmac.compare_digest(t["hash"], digest)), ("", None))
                ip = request.remote_addr or ""
                if token is None:                                       # 256 bits d'aléa : rien à deviner, donc pas de blocage à compter
                    return error(401, "Jeton absent ou inconnu")
                if token["expires_at"] and token["expires_at"] < time.time():
                    return error(401, "Jeton expiré")
                if permission not in token["permissions"]:
                    return error(403, f"Ce jeton n'a pas le droit « {accounts.PERMISSIONS[permission]} »")
                if not kit.access.count_call(ident, PER_MINUTE, ip):
                    return error(429, f"{PER_MINUTE} appels par minute au plus")
                return view(*args, **kwargs)
            wrapper.permission, wrapper.api_token = permission, True
            return wrapper
        return decorate

    def hours(limit: int = 336) -> int:
        try:
            return max(1, min(int(request.args.get("hours", "24")), limit))
        except ValueError:
            return 24

    @app.get("/api/v1/status")
    @token_required("system.read")
    def api_v1_status():
        s, problems = kit.tool("spambuntu-health", ["status"]), kit.tool("spambuntu-alerts", ["state"])
        if not s.get("ok"):
            return error(503, s.get("error") or "État indisponible")
        found = [{k: p[k] for k in ("key", "severity", "title", "first")} for p in problems.get("problems", [])] if problems.get("ok") else []
        level = "critical" if any(p["severity"] == "critical" for p in found) or any(u["state"] == "error" and u.get("critical") for u in s["services"]) \
            else "warning" if any(p["severity"] == "warning" for p in found) or any(u["state"] == "error" for u in s["services"]) else "ok"
        return jsonify(status=level, at=s["at"], version=s["host"]["version"], hostname=s["host"]["hostname"], uptime=s["host"]["uptime"], cpu_percent=s["cpu"],
                       memory_percent=s["memory"]["percent"], load=s["host"]["load"], disks=[{"path": d["path"], "percent": d["percent"], "free": d["free"]} for d in s["disks"]],
                       queue={k: s["queue"][k] for k in ("waiting", "deferred", "quarantine")}, services={u["unit"]: u["state"] for u in s["services"]},
                       connections=[{k: e[k] for k in ("name", "target", "state", "detail")} for e in s["external"]],
                       certificates=[{"name": c["name"], "days": c["days"]} for c in s["certificates"]], problems=found)

    @app.get("/api/v1/stats")
    @token_required("dashboard.read")
    def api_v1_stats():
        data = kit.stats(["summary", "--hours", str(hours())])
        if not data.get("ok"):
            return error(503, data.get("error") or "Statistiques indisponibles")
        return jsonify({k: data.get(k) for k in ("hours", "total", "counts", "step", "timeline", "top_sender_domains", "top_ips", "top_symbols", "rule_hits")})

    @app.get("/api/v1/threats")
    @token_required("dashboard.read")
    def api_v1_threats():
        """Messages arrêtés parce que malveillants, hameçonnage ou usurpation (classe à 80 ou plus), sans objet ni contenu."""
        found = []
        for action in ("quarantined", "rejected"):
            data = kit.stats(["search", "--hours", str(hours()), "--limit", "500", "--action", action])
            if not data.get("ok"):
                return error(503, data.get("error") or "Journal indisponible")
            for r in data.get("records", []):
                scores = r.get("class_scores") or {}
                name, label = max(THREAT_CLASSES, key=lambda c: scores.get(c[0], 0))
                if scores.get(name, 0) >= 80:
                    found.append({"at": r["ts"], "action": action, "class": name, "label": label, "score": scores[name], "sender": r["sender"], "recipients": r["rcpts"],
                                  "client_ip": r["ip"], "queue_id": r["qid"], "rule": r.get("rule", "")})
        found.sort(key=lambda x: -x["at"])
        counts = {name: sum(1 for f in found if f["class"] == name) for name, _ in THREAT_CLASSES}
        return jsonify(hours=hours(), counts=counts, threats=found[:500])
