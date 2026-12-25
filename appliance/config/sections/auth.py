"""Authentification des expéditeurs : politiques SPF, DKIM, DMARC et ARC, exceptions, exigences, rapports DMARC.

Les points de Rspamd (poids des symboles) sont écrits dans policies_group.conf ; les actions marquer, quarantaine,
rejeter et différer sont exécutées par spambuntu_auth.lua. Les valeurs par défaut reproduisent celles de Rspamd : une
mise à jour ne change le sort d'aucun message.
"""
from __future__ import annotations

import ipaddress
import json

import spambuntu_dkim as dkimkeys
from spambuntu_config import (ConfigError, File, Plan, as_bool, as_choice, as_domain, as_email, as_int, as_list, as_network, as_number, as_text,
                              merge_defaults, ucl_string)

NAME, TITLE = "auth", "Authentification"
ORDER = 40

# (clé, famille, symbole Rspamd, action par défaut, points par défaut, différable, libellé, explication)
RESULTS = (
    ("spf_fail", "SPF", "R_SPF_FAIL", "score", 1.0, False, "Échec", "Le domaine interdit cette adresse IP (« -all »)."),
    ("spf_softfail", "SPF", "R_SPF_SOFTFAIL", "none", 0.0, False, "Échec souple", "L'adresse n'est pas listée, le domaine reste indulgent (« ~all »)."),
    ("spf_neutral", "SPF", "R_SPF_NEUTRAL", "none", 0.0, False, "Neutre", "Le domaine ne se prononce pas (« ?all »)."),
    ("spf_none", "SPF", "R_SPF_NA", "none", 0.0, False, "Absent", "Le domaine ne publie pas de SPF."),
    ("spf_permerror", "SPF", "R_SPF_PERMFAIL", "none", 0.0, False, "Invalide", "L'enregistrement SPF du domaine est inutilisable (mal écrit, redirection cassée)."),
    ("spf_temperror", "SPF", "R_SPF_DNSFAIL", "none", 0.0, True, "Invérifiable", "Le DNS du domaine ne répond pas pour le moment."),
    ("dkim_invalid", "DKIM", "R_DKIM_REJECT", "score", 1.0, False, "Signature fausse", "Le message a été modifié ou la clé ne correspond pas. Sans effet si une autre signature est valide."),
    ("dkim_none", "DKIM", "R_DKIM_NA", "none", 0.0, False, "Signature absente", "Le message n'est pas signé."),
    ("dkim_permerror", "DKIM", "R_DKIM_PERMFAIL", "none", 0.0, False, "Clé introuvable", "La clé publique n'existe pas ou est mal écrite."),
    ("dkim_temperror", "DKIM", "R_DKIM_TEMPFAIL", "none", 0.0, True, "Invérifiable", "Le DNS du signataire ne répond pas pour le moment."),
    ("dmarc_quarantine", "DMARC", "DMARC_POLICY_QUARANTINE", "score", 1.5, False, "Échec, p=quarantine", "Le domaine demande de mettre le message à l'écart."),
    ("dmarc_none", "DMARC", "DMARC_POLICY_SOFTFAIL", "score", 0.1, False, "Échec, p=none", "Le domaine observe sans demander d'action."),
    ("dmarc_missing", "DMARC", "DMARC_NA", "none", 0.0, False, "Aucune politique", "Le domaine ne publie pas de DMARC."),
    ("dmarc_invalid", "DMARC", "DMARC_BAD_POLICY", "none", 0.0, False, "Politique invalide", "L'enregistrement DMARC est mal écrit ou en double."),
    ("dmarc_temperror", "DMARC", "DMARC_DNSFAIL", "none", 0.0, True, "Invérifiable", "Le DNS du domaine ne répond pas pour le moment."),
    ("arc_invalid", "ARC", "ARC_REJECT", "score", 1.0, False, "Chaîne fausse", "Un transitaire a scellé le message, mais la vérification échoue."),
    ("arc_malformed", "ARC", "ARC_INVALID", "score", 0.5, False, "Chaîne mal formée", "Les en-têtes ARC sont incomplets ou incohérents."),
    ("auth_missing", "ENSEMBLE", "AUTH_NA", "score", 1.0, False, "Rien du tout", "Ni SPF, ni DKIM, ni DMARC, ni ARC : rien n'identifie l'expéditeur."),
)
KEYS = tuple(r[0] for r in RESULTS)
ACTIONS = {"none": "Ne rien faire", "score": "Ajouter des points", "tag": "Marquer", "quarantine": "Quarantaine", "reject": "Rejeter", "defer": "Différer"}
SPOOF_ACTIONS = {"observe": "Observer", "score": "Ajouter des points", "tag": "Marquer", "quarantine": "Quarantaine", "reject": "Rejeter"}
REQUIRE_ACTIONS = {"tag": "Marquer", "quarantine": "Quarantaine", "reject": "Rejeter"}
IGNORABLE = {"spf": "SPF", "dkim": "DKIM", "dmarc": "DMARC", "spoof": "Exigence d'authentification"}
NEEDS = {"any": "SPF ou DKIM aligné", "dkim": "DKIM aligné"}
MAX_POINTS = 20
MAX_ENTRIES = 500
REPORT_TRANSPORT = "spambuntu-dmarc"

DEFAULTS = {
    "policies": {r[0]: {"action": r[3], "points": r[4]} for r in RESULTS},
    "dmarc_reject_points": 2.0,
    "direct_spf_points": 3.5,           # SPF en échec et message remis sans serveur relais (ou sans TLS)
    "dmarc_pass_wins": True,            # DMARC conforme : un échec SPF ou DKIM isolé ne marque ni ne retient
    "defer_hours": 4,
    "own_spoof": {"action": "observe", "points": 3.0},
    "exceptions": [],                   # {"domain", "ignore": ["spf", "dkim", "dmarc", "spoof"], "networks": [], "note"}
    "requirements": [],                 # {"domain", "need": "any" | "dkim", "action", "note"}
    "arc_trusted": [],
    "arc_seal": False,
    "gateway_addresses": [],            # adresses publiques de la passerelle (contrôle DNS)
    "dns_resolver": "",
    "report_in": False,
    "report_address": "",
    "report_retention_days": 400,
    "report_out": False,
    "report_out_from": "",
    "report_out_org": "",
}
MANAGED = (
    "/etc/rspamd/local.d/spambuntu-auth.json", "/etc/rspamd/local.d/policies_group.conf", "/etc/rspamd/local.d/composites.conf",
    "/etc/rspamd/override.d/dmarc.conf", "/etc/rspamd/override.d/arc.conf", "/etc/spambuntu-dmarc/config.json",
)


# --------------------------------------------------------------------------- validation

def _object(value, defaults: dict, label: str) -> dict:
    if not isinstance(value, dict) or set(value) - set(defaults):
        raise ConfigError(f"{label} : réglage mal formé")
    return {**defaults, **value}


def _exception(value, label: str) -> dict:
    item = _object(value, {"domain": "", "ignore": [], "networks": [], "note": ""}, label)
    domain = as_domain(item["domain"], label)
    ignore = as_list(item["ignore"], label, lambda v, what: as_choice(v, what, IGNORABLE), max_items=len(IGNORABLE))
    if not ignore:
        raise ConfigError(f"Exception {domain} : choisissez au moins un contrôle à ignorer")
    networks = as_list(item["networks"], f"Exception {domain}, adresses d'envoi", as_network, max_items=50)
    if "spoof" in ignore and not networks:
        raise ConfigError(f"Exception {domain} : indiquez les adresses d'envoi, sinon n'importe qui pourrait usurper ce domaine")
    return {"domain": domain, "ignore": [i for i in IGNORABLE if i in ignore], "networks": networks, "note": as_text(item["note"], f"Exception {domain}, note", max_len=120)}


def _requirement(value, label: str) -> dict:
    item = _object(value, {"domain": "", "need": "any", "action": "quarantine", "note": ""}, label)
    domain = as_domain(item["domain"], label)
    return {"domain": domain, "need": as_choice(item["need"], f"Exigence {domain}", NEEDS), "action": as_choice(item["action"], f"Exigence {domain}, action", REQUIRE_ACTIONS),
            "note": as_text(item["note"], f"Exigence {domain}, note", max_len=120)}


def _address(value, label: str) -> str:
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        raise ConfigError(f"{label} : adresse IP invalide « {str(value)[:60]} »") from None


def validate(raw) -> dict:
    cfg = merge_defaults(raw, DEFAULTS, TITLE)
    if not isinstance(cfg["policies"], dict) or set(cfg["policies"]) - set(KEYS):
        raise ConfigError("Politiques : résultat d'authentification inconnu")
    policies = {}
    for key, family, _, action, points, deferrable, label, _ in RESULTS:
        name = f"{family}, {label.lower()}"
        item = _object(cfg["policies"].get(key, {}), {"action": action, "points": points}, name)
        chosen = as_choice(item["action"], name, ACTIONS)
        if chosen == "defer" and not deferrable:
            raise ConfigError(f"{name} : différer n'a de sens que pour un contrôle invérifiable")
        policies[key] = {"action": chosen, "points": float(as_number(item["points"], f"{name}, points", 0, MAX_POINTS))}
    cfg["policies"] = policies
    cfg["dmarc_reject_points"] = float(as_number(cfg["dmarc_reject_points"], "DMARC, échec p=reject, points", 0, MAX_POINTS))
    cfg["direct_spf_points"] = float(as_number(cfg["direct_spf_points"], "SPF en échec sans relais, points", 0, MAX_POINTS))
    as_bool(cfg["dmarc_pass_wins"], "Priorité à DMARC")
    cfg["defer_hours"] = as_int(cfg["defer_hours"], "Durée maximale de report", 1, 24)
    spoof = _object(cfg["own_spoof"], DEFAULTS["own_spoof"], "Usurpation de vos domaines")
    cfg["own_spoof"] = {"action": as_choice(spoof["action"], "Usurpation de vos domaines", SPOOF_ACTIONS),
                        "points": float(as_number(spoof["points"], "Usurpation de vos domaines, points", 0, MAX_POINTS))}
    cfg["exceptions"] = as_list(cfg["exceptions"], "Exceptions", _exception, max_items=MAX_ENTRIES)
    cfg["requirements"] = as_list(cfg["requirements"], "Domaines à authentifier", _requirement, max_items=MAX_ENTRIES)
    seen = [r["domain"] for r in cfg["requirements"]]
    if len(set(seen)) != len(seen):
        raise ConfigError(f"Domaines à authentifier : {next(d for d in seen if seen.count(d) > 1)} apparaît deux fois")
    cfg["arc_trusted"] = as_list(cfg["arc_trusted"], "Transitaires de confiance", as_domain, max_items=100)
    as_bool(cfg["arc_seal"], "Scellement ARC")
    cfg["gateway_addresses"] = as_list(cfg["gateway_addresses"], "Adresses publiques de la passerelle", _address, max_items=20)
    cfg["dns_resolver"] = _address(cfg["dns_resolver"], "Serveur DNS du contrôle") if cfg["dns_resolver"] else ""
    as_bool(cfg["report_in"], "Réception des rapports DMARC")
    as_bool(cfg["report_out"], "Envoi des rapports DMARC")
    for key, label in (("report_address", "Adresse de réception des rapports"), ("report_out_from", "Expéditeur des rapports")):
        cfg[key] = as_email(cfg[key], label) if cfg[key] else ""
    cfg["report_retention_days"] = as_int(cfg["report_retention_days"], "Durée de conservation des rapports", 30, 800)
    # Ce nom finit dans un en-tête de message et dans du XML : lettres simples seulement.
    cfg["report_out_org"] = as_text(cfg["report_out_org"], "Organisation", max_len=60, pattern=r"[A-Za-z0-9][A-Za-z0-9 .&'_-]*")
    if cfg["report_in"] and not cfg["report_address"]:
        raise ConfigError("Indiquez l'adresse de réception des rapports DMARC")
    if cfg["report_out"] and not (cfg["report_out_from"] and cfg["report_out_org"]):
        raise ConfigError("Indiquez l'expéditeur et le nom de votre organisation pour envoyer des rapports DMARC")
    return cfg


# --------------------------------------------------------------------------- rendu

def weights(cfg: dict) -> dict:
    """{symbole Rspamd: poids}. Une action ferme garde les points d'origine ; « ne rien faire » vaut 0."""
    out = {"DMARC_POLICY_REJECT": cfg["dmarc_reject_points"]}
    for key, _, symbol, _, points, _, _, _ in RESULTS:
        policy = cfg["policies"][key]
        out[symbol] = {"score": policy["points"], "none": 0.0}.get(policy["action"], points)
    return out


def _composites(cfg: dict, points: dict) -> str:
    """Règles composées de Rspamd qui dépendent de ces résultats. Rien si elles gardent leur comportement d'origine."""
    changes: dict = {}
    if points["AUTH_NA"] != 1.0:
        changes.update({name: [f"score = {points['AUTH_NA']:g};"] for name in ("AUTH_NA", "AUTH_NA_OR_FAIL")})
    if any(points[s] for s in ("R_SPF_NA", "R_SPF_DNSFAIL", "R_DKIM_NA", "R_DKIM_TEMPFAIL", "R_DKIM_PERMFAIL", "DMARC_NA")):
        for name in ("AUTH_NA", "AUTH_NA_OR_FAIL"):                 # sinon ces règles annulent les points choisis ligne par ligne
            changes.setdefault(name, []).append('policy = "leave";')
    if not cfg["dmarc_pass_wins"]:
        changes["DMARC_POLICY_ALLOW_WITH_FAILURES"] = ['policy = "leave";']
    if cfg["direct_spf_points"] != 3.5:
        changes["VIOLATED_DIRECT_SPF"] = [f"score = {cfg['direct_spf_points']:g};"]
    return "".join(f"{name} {{ {' '.join(settings)} }}\n" for name, settings in changes.items())


def _covered(address: str, domains: list) -> bool:
    return bool(address) and address.rpartition("@")[2] in domains


def receives(cfg: dict, domains: list) -> bool:
    """L'adresse de réception est-elle active ? (son domaine doit être relayé par la passerelle)"""
    return cfg["report_in"] and _covered(cfg["report_address"], domains)


def render(cfg, ctx):
    header = "# Géré par Spambuntu : ne pas modifier\n"
    points = weights(cfg)
    firm = [{"symbol": symbol, "action": cfg["policies"][key]["action"], "label": f"{'AUTH' if family == 'ENSEMBLE' else family}={key.partition('_')[2]}"}
            for key, family, symbol, *_ in RESULTS if cfg["policies"][key]["action"] in ("tag", "quarantine", "reject", "defer")]
    lua = {
        "domains": ctx.domains, "policies": firm, "dmarc_pass_wins": cfg["dmarc_pass_wins"], "defer_hours": cfg["defer_hours"], "own_spoof": cfg["own_spoof"],
        "exceptions": [{k: e[k] for k in ("domain", "ignore", "networks")} for e in cfg["exceptions"]],
        "requirements": [{k: r[k] for k in ("domain", "need", "action")} for r in cfg["requirements"]], "arc_trusted": cfg["arc_trusted"],
    }
    receiving = receives(cfg, ctx.domains)
    files = {
        "/etc/rspamd/local.d/spambuntu-auth.json": File(json.dumps(lua, indent=2, ensure_ascii=False) + "\n"),
        "/etc/rspamd/local.d/policies_group.conf": File(header + "symbols {\n" + "".join(
            f'  "{symbol}" {{ weight = {weight:g}; }}\n' for symbol, weight in sorted(points.items()) if symbol != "AUTH_NA") + "}\n"),
        "/etc/spambuntu-dmarc/config.json": File(json.dumps({
            "domains": ctx.domains, "receive": receiving, "address": cfg["report_address"], "retention_days": cfg["report_retention_days"],
            "send": cfg["report_out"], "resolver": cfg["dns_resolver"]}, indent=2) + "\n"),
    }
    composites = _composites(cfg, points)
    if composites:
        files["/etc/rspamd/local.d/composites.conf"] = File(header + composites)
    if cfg["report_out"]:
        host = ctx.postconf.get("myhostname") or ctx.hostname
        files["/etc/rspamd/override.d/dmarc.conf"] = File(header + "reporting {\n" + "".join(f"  {k} = {v};\n" for k, v in (
            ("enabled", "true"), ("email", ucl_string(cfg["report_out_from"])), ("domain", ucl_string(cfg["report_out_from"].rpartition("@")[2])),
            ("org_name", ucl_string(cfg["report_out_org"])), ("from_name", ucl_string(cfg["report_out_org"])), ("helo", ucl_string(host)), ("msgid_from", ucl_string(host)),
            ("smtp", '"127.0.0.1"'), ("smtp_port", "25"), ("max_entries", "10000"))) + "}\n")
    if cfg["arc_seal"]:
        # Scellement avec la clé RSA qui signe déjà (Rspamd ne scelle pas en Ed25519) ; un domaine sans clé n'est pas scellé.
        keys = {d: next((k for k in found if k["type"] == "rsa"), None) for d, found in dkimkeys.active_keys(ctx.domains).items()}
        entries = "".join(f'  {ucl_string(d)} {{ selector = {ucl_string(k["selector"])}; path = {ucl_string(dkimkeys.key_path(d, k["selector"]))}; }}\n' for d, k in keys.items() if k)
        if entries:
            files["/etc/rspamd/override.d/arc.conf"] = File(
                header + "sign_inbound = true;\nsign_local = false;\nsign_authenticated = false;\nuse_domain = \"recipient\";\nuse_esld = false;\n"
                "try_fallback = false;\nallow_hdrfrom_mismatch = true;\n" + "domain {\n" + entries + "}\n")
    service = f"{REPORT_TRANSPORT}/unix"
    return Plan(files=files,
                master={service: f"{REPORT_TRANSPORT} unix - n n - 1 pipe flags=R user=spambuntu-dmarc argv=/usr/local/sbin/spambuntu-dmarc ingest" if receiving else None},
                transport={cfg["report_address"]: f"{REPORT_TRANSPORT}:"} if receiving else {})
