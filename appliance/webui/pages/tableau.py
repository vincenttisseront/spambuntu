"""Tableau de bord : ce qui demande une action, volumes et tendances, menaces récentes, état des moteurs."""
from __future__ import annotations

from flask import render_template, request, url_for

import charts
import spambuntu_ai as aicfg
import spambuntu_sandbox as sandbox
import spambuntu_update as upd

PERIODS = {"24h": 24, "7j": 168, "30j": 720}
PERIOD_OF = {v: k for k, v in PERIODS.items()}
VOLUMES = (("delivered", "Livrés", "c-1"), ("tagged", "Marqués", "c-4"), ("quarantined", "En quarantaine", "c-7"), ("rejected", "Rejetés", "c-8"), ("deferred", "Différés", "c-0"))

# Moteurs : (nom affiché, section de configuration, vue de la page, service local). Une section absente de cette version est ignorée.
ENGINES = (
    ("Authentification", "auth", "auth_page", ""), ("Réputation", "reputation", "reputation_page", ""), ("Pièces jointes", "attachments", "files_page", "attachments"),
    ("Antivirus", "antivirus", "antivirus_page", "clamav"), ("Sandbox", "sandbox", "sandbox_page", "sandbox"), ("Liens", "links", "links_page", "links"),
)
STATES = {
    "off": ("off", "Arrêté"),
    "monitor": ("warn", "Observation"),
    "observe": ("warn", "Observation"),
    "shadow": ("warn", "Observation"),
    "active": ("ok", "Actif"),
    "enforce": ("ok", "Actif"),
    "on": ("ok", "Actif"),
}


def period(args) -> int:
    return PERIODS.get(args.get("periode", "24h"), 24)


def mode_of(cfg: dict) -> str:
    """État déduit des réglages d'une section, quel que soit le nom de son interrupteur ; "" s'il n'y en a pas."""
    if "policies" in cfg:                                       # authentification : SPF, DKIM et DMARC sont toujours vérifiés
        return "active"
    if isinstance(cfg.get("lists"), dict):                      # réputation : active dès qu'une liste est interrogée
        return "active" if any(v.get("enabled") for v in cfg["lists"].values()) else "off"
    if "clamav" in cfg:                                         # antivirus : « auto » démarre dès que possible
        return "off" if cfg["clamav"] == "off" else "active"
    for key in ("mode", "enabled", "active"):
        value = cfg.get(key)
        if isinstance(value, bool):
            return "active" if value else "off"
        if value in STATES:
            return value
    return ""


def engine_states(kit, app, services: dict) -> list:
    """[{name, level, text, endpoint}] : réglage de chaque moteur, et panne si son service ne répond pas."""
    out = []

    def add(name, mode, endpoint, service="", detail=""):
        level, text = STATES[mode]
        if mode != "off" and service and services.get(service) is False:
            level, text, detail = "error", "En panne", "Le service local ne répond pas : le courrier passe sans cette analyse."
            if service == "clamav":
                level, text, detail = "warn", "En attente", "ClamAV démarre dès que ses signatures sont téléchargées et que la mémoire suffit ; YARA et les empreintes agissent déjà."
        out.append({"name": name, "level": level, "text": text, "detail": detail, "endpoint": endpoint if endpoint in app.view_functions else ""})
    if services.get("rspamd") is False:
        add("Rspamd", "active", "", "rspamd")
        out[-1]["detail"] = "Le moteur d'analyse ne répond pas : le courrier entrant est différé."
    add("Usurpation d'identité", "active" if kit.mail_config()["identity_enabled"] else "off", "mail_page")
    try:
        ai = aicfg.load_config(app.config["AI_CONF"])
    except aicfg.AIError:
        ai = aicfg.validate({})
    add("Contexte de l'expéditeur", ai["sender_mode"], "ai_senders", "ai")
    add("Analyse IA", ai["mode"], "ai_page", "ai")
    known = kit_sections()
    for name, section, endpoint, service in ENGINES:
        if section in known:
            mode = mode_of(kit.load(section))
            if mode:
                add(name, mode, endpoint, service)
        elif section == "sandbox":
            add(name, sandbox.load_config()["mode"], endpoint, service)
    return out


def kit_sections() -> dict:
    import spambuntu_config
    return spambuntu_config.sections()


def register(app, kit):
    charts.register(app)
    kit.nav("", "index", "Tableau de bord", "dashboard", "index", order=10, permission="dashboard.read")

    @app.get("/")
    @kit.require("dashboard.read")
    def index():
        hours = period(request.args)
        data = kit.tool("spambuntu-threats", ["dashboard", "--hours", hours])
        ok = bool(data.get("ok"))
        stats = data.get("summary") if ok else None
        base = dict(
            active="index",
            check=upd.read_check(kit.update_conf()),
            hours=hours,
            periods=PERIOD_OF,
            data=data if ok else None,
            stats=stats,
            engines=engine_states(kit, app, data.get("services", {})),
            domains=len(kit.mail_config()["domains"]),
            requests_url=url_for("quarantine_requests") if "quarantine_requests" in app.view_functions else "",
        )
        if not stats:
            return render_template("index.html", chart=None, trends={}, error=data.get("error"), **base)
        known, now, before = stats["has_previous"], stats["counts"], stats["previous"]
        stopped = lambda c: c["quarantined"] + c["rejected"]  # noqa: E731
        trends = {
            "total": charts.trend(stats["total"], stats["previous_total"], known),
            "delivered": charts.trend(now["delivered"] + now["tagged"], before["delivered"] + before["tagged"], known),
            "stopped": charts.trend(stopped(now), stopped(before), known),
            "severe": charts.trend(data["threats"]["severe"], data["threats"]["severe_previous"], known),
        }
        return render_template(
            "index.html",
            chart=charts.columns(stats["timeline"], [s for s in VOLUMES if s[0] != "deferred" or now["deferred"]], stats["step"]),
            trends=trends,
            error=None,
            **base,
        )
