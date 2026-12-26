"""Réputation : listes DNS d'adresses IP et de domaines, résolveur DNS, pays et réseaux, ancienneté des domaines, premier
contact, apprentissage (filtre bayésien, empreintes floues, réseau neuronal)."""
from __future__ import annotations

import ipaddress
import json
import re

import spambuntu_secours as secours
from spambuntu_config import (ConfigError, File, Plan, as_bool, as_choice, as_host, as_int, as_list, as_number, as_text, mailcfg,
                              merge_defaults, ucl_string)

NAME, TITLE, ORDER = "reputation", "Réputation", 30
SECRETS = ("dqs_key",)

# Listes fournies par Rspamd : nom de la règle -> titre, zone, nature, point de test (nom interrogé, sans la zone), règles et points d'origine.
# Le point de test est « toujours listé » : sans réponse, la liste est muette depuis cette appliance.
LISTS = {
    "spamhaus": {"title": "Spamhaus ZEN", "zone": "zen.spamhaus.org", "kind": "ip", "test": "2.0.0.127", "url": "https://www.spamhaus.org/", "dqs": "zen",
                 "group": "rbl", "scores": {"RBL_SPAMHAUS_SBL": 4.0, "RBL_SPAMHAUS_CSS": 2.0, "RBL_SPAMHAUS_XBL": 4.0, "RBL_SPAMHAUS_PBL": 2.0,
                                            "RBL_SPAMHAUS_DROP": 7.0, "RECEIVED_SPAMHAUS_SBL": 3.0, "RECEIVED_SPAMHAUS_CSS": 1.0,
                                            "RECEIVED_SPAMHAUS_XBL": 1.0, "RECEIVED_SPAMHAUS_DROP": 6.0}},
    "mailspike": {"title": "Mailspike", "zone": "rep.mailspike.net", "kind": "ip", "test": "2.0.0.127", "url": "https://www.mailspike.org/", "group": "rbl",
                  "scores": {"RBL_MAILSPIKE_WORST": 2.0, "RBL_MAILSPIKE_VERYBAD": 1.5, "RBL_MAILSPIKE_BAD": 1.0, "RWL_MAILSPIKE_GOOD": -0.1,
                             "RWL_MAILSPIKE_VERYGOOD": -0.2, "RWL_MAILSPIKE_EXCELLENT": -0.4}},
    "senderscore": {"title": "Validity Sender Score", "zone": "bl.score.senderscore.com", "kind": "ip", "test": "2.0.0.127", "url": "https://www.senderscore.org/",
                    "group": "rbl", "scores": {"RBL_SENDERSCORE": 2.0}},
    "sem": {"title": "Spam Eating Monkey", "zone": "bl.spameatingmonkey.net", "kind": "ip", "test": "2.0.0.127", "url": "https://spameatingmonkey.com/",
            "group": "rbl", "scores": {"RBL_SEM": 1.0}},
    "blocklistde": {"title": "Blocklist.de", "zone": "bl.blocklist.de", "kind": "ip", "test": "2.0.0.127", "url": "https://www.blocklist.de/", "group": "rbl",
                    "scores": {"RBL_BLOCKLISTDE": 4.0, "RECEIVED_BLOCKLISTDE": 3.0}},
    "virusfree": {"title": "VirusFree.cz", "zone": "bip.virusfree.cz", "kind": "ip", "test": "2.0.0.127", "url": "https://www.virusfree.cz/", "group": "rbl",
                  "scores": {"RBL_VIRUSFREE_BOTNET": 2.0}},
    "nixspam": {"title": "NiX Spam (arrêtée en janvier 2025)", "zone": "ix.dnsbl.manitu.net", "kind": "ip", "test": "2.0.0.127", "url": "https://www.nixspam.net/", "group": "rbl",
                "scores": {"RBL_NIXSPAM": 4.0}},
    "dnswl": {"title": "DNSWL (liste blanche)", "zone": "list.dnswl.org", "kind": "ip", "test": "2.0.0.127", "url": "https://www.dnswl.org/", "group": "rbl",
              "scores": {"RCVD_IN_DNSWL_LOW": -0.1, "RCVD_IN_DNSWL_MED": -0.2, "RCVD_IN_DNSWL_HI": -0.5}},
    "DBL": {"title": "Spamhaus DBL", "zone": "dbl.spamhaus.org", "kind": "domain", "test": "dbltest.com", "url": "https://www.spamhaus.org/", "dqs": "dbl",
            "group": "surbl", "scores": {"DBL_SPAM": 6.5, "DBL_PHISH": 7.5, "DBL_MALWARE": 7.5, "DBL_BOTNET": 7.5, "DBL_ABUSE": 5.0,
                                         "DBL_ABUSE_REDIR": 5.0, "DBL_ABUSE_PHISH": 6.5, "DBL_ABUSE_MALWARE": 6.5, "DBL_ABUSE_BOTNET": 6.5}},
    "SURBL_MULTI": {"title": "SURBL", "zone": "multi.surbl.org", "kind": "domain", "test": "test.surbl.org", "url": "https://www.surbl.org/", "group": "surbl",
                    "scores": {"PH_SURBL_MULTI": 7.5, "MW_SURBL_MULTI": 7.5, "ABUSE_SURBL": 5.0, "CRACKED_SURBL": 5.0}},
    "URIBL_MULTI": {"title": "URIBL.com", "zone": "multi.uribl.com", "kind": "domain", "test": "2.0.0.127", "url": "https://uribl.com/", "group": "surbl",
                    "scores": {"URIBL_BLACK": 7.5, "URIBL_RED": 3.5, "URIBL_GREY": 1.5}},
    "RSPAMD_URIBL": {"title": "Rspamd (liens)", "zone": "uribl.rspamd.com", "kind": "domain", "test": "", "url": "https://rspamd.com/", "group": "surbl",
                     "scores": {"RSPAMD_URIBL": 4.5}},
    "SEM_URIBL_UNKNOWN": {"title": "Spam Eating Monkey (liens)", "zone": "uribl.spameatingmonkey.net", "kind": "domain", "test": "2.0.0.127",
                          "url": "https://spameatingmonkey.com/", "group": "surbl", "scores": {"SEM_URIBL": 3.5}},
    "SEM_URIBL_FRESH15_UNKNOWN": {"title": "Spam Eating Monkey (domaines de moins de 15 jours)", "zone": "fresh15.spameatingmonkey.net", "kind": "domain",
                                  "test": "2.0.0.127", "url": "https://spameatingmonkey.com/", "group": "surbl", "scores": {"SEM_URIBL_FRESH15": 3.0}},
    "RSPAMD_EMAILBL": {"title": "Rspamd (adresses)", "zone": "email.rspamd.com", "kind": "email", "test": "", "url": "https://rspamd.com/", "group": "surbl",
                       "scores": {"RSPAMD_EMAILBL": 2.5}},
    "MSBL_EBL": {"title": "MSBL EBL (adresses)", "zone": "ebl.msbl.org", "kind": "email", "test": "", "url": "https://www.msbl.org/", "group": "surbl",
                 "scores": {"MSBL_EBL": 7.5, "MSBL_EBL_GREY": 0.5}},
}
KINDS = {"ip": "Adresses IP", "domain": "Domaines et liens", "email": "Adresses de messagerie"}
RULE_MODES = {"observe": "Observer", "score": "Ajouter des points", "tag": "Marquer", "quarantine": "Mettre en quarantaine", "reject": "Rejeter"}
ACTIONS = {"": "Aucune", "tag": "Marquer", "quarantine": "Mettre en quarantaine", "reject": "Rejeter"}
DNS_MODES = {"system": "Celui du système", "servers": "Serveurs choisis", "local": "Résolveur récursif local (recommandé)"}
LOCAL_DNS = "127.0.0.10"                             # adresse d'écoute d'unbound (l'adresse 127.0.0.53 est celle de systemd-resolved)

DEFAULTS = {
    "lists": {name: {"enabled": name != "nixspam", "weight": 1} for name in LISTS},
    "custom": [],                                    # {"zone": "bl.exemple.net", "kind": "ip" | "domain", "points": 3, "codes": ["127.0.0.2"]}
    "dqs_enabled": False, "dqs_key": "",
    "dns": {"mode": "system", "servers": [], "private": [], "postfix": False},
    "countries": [], "asns": [],                     # {"value": "RU", "mode": "score", "points": 2}
    "age": {"mode": "observe", "wait": 1.0, "links": True, "tiers": [{"days": 7, "points": 4}, {"days": 30, "points": 2}],
            "action": "", "action_days": 3, "exempt": [], "server": ""},
    "first_contact": {"enabled": True, "days": 180, "warmup": 14},
    "bayes": {"enabled": True, "weight": 1, "min_learns": 200, "autolearn": False, "spam_threshold": 12.0, "ham_threshold": -2.0, "expire_days": 100},
    "fuzzy": {"public": True, "weight": 1, "local": False},
    "neural": False,
}
LOCAL_D, OVERRIDE_D = "/etc/rspamd/local.d", "/etc/rspamd/override.d"
RSPAMD_JSON = f"{LOCAL_D}/spambuntu-reputation.json"
AGE_JSON = "/etc/spambuntu-rep/age.json"
UNBOUND_CONF = "/etc/unbound/unbound.conf.d/spambuntu.conf"
POSTFIX_RESOLV = "/etc/spambuntu/postfix-resolv.conf"             # copié dans l'environnement confiné de Postfix (spambuntu-smtpctl postfix-dns)
MANAGED = (f"{LOCAL_D}/rbl.conf", f"{LOCAL_D}/rbl_group.conf", f"{LOCAL_D}/surbl_group.conf", f"{OVERRIDE_D}/options.inc", f"{LOCAL_D}/classifier-bayes.conf",
           f"{LOCAL_D}/statistics_group.conf", f"{LOCAL_D}/fuzzy_check.conf", f"{LOCAL_D}/fuzzy_group.conf", f"{LOCAL_D}/worker-fuzzy.inc",
           f"{LOCAL_D}/neural_group.conf", POSTFIX_RESOLV)
HEAD = "# Géré par Spambuntu : ne pas modifier\n"


# --------------------------------------------------------------------------- validation

def _sub(value, defaults: dict, label: str) -> dict:
    return merge_defaults(value, defaults, f"{TITLE}, {label}")


def as_nameserver(value, label: str) -> str:
    """« 192.0.2.53 » ou « 192.0.2.53:5353 » (IPv4)."""
    text = as_text(value, label, max_len=30, empty=False)
    host, sep, port = text.partition(":")
    try:
        ipaddress.IPv4Address(host)
        if sep and not 1 <= int(port) <= 65535:
            raise ValueError
    except ValueError:
        raise ConfigError(f"{label} : adresse IPv4 attendue, avec un port facultatif « {text[:40]} »") from None
    return f"{host}:{int(port)}" if sep else host


def _private(value, label: str) -> dict:
    if not isinstance(value, dict) or set(value) != {"zone", "servers"}:
        raise ConfigError(f"{label} : zone mal formée")
    zone = as_text(value["zone"], label, max_len=253, empty=False).lower()
    zone = zone if zone == "." else zone.rstrip(".")     # « . » : tout passe par ces serveurs
    if zone != "." and not mailcfg.HOSTNAME_RE.fullmatch(zone):
        raise ConfigError(f"{label} : zone invalide « {zone[:60]} »")
    servers = as_list(value["servers"], f"{label}, {zone}", as_nameserver, max_items=5)
    if not servers:
        raise ConfigError(f"{label} : indiquez au moins un serveur pour {zone}")
    return {"zone": zone, "servers": servers}


def _custom(value, label: str) -> dict:
    if not isinstance(value, dict) or set(value) - {"zone", "kind", "points", "codes"}:
        raise ConfigError(f"{label} : liste mal formée")
    zone = as_host(value.get("zone"), label)
    if "." not in zone or not re.search(r"[a-z]", zone):
        raise ConfigError(f"{label} : zone DNS invalide « {zone[:60]} »")

    def code(item, what):
        text = as_text(item, what, max_len=15, empty=False)
        try:
            address = ipaddress.IPv4Address(text)
        except ValueError:
            address = None
        if address is None or not text.startswith("127.") or text.startswith("127.255."):
            raise ConfigError(f"{what} : code de réponse invalide « {text} » (exemple : 127.0.0.2)")
        return text
    return {"zone": zone, "kind": as_choice(value.get("kind", "ip"), f"{label}, nature de {zone}", ("ip", "domain")),
            "points": as_number(value.get("points", 2), f"{label}, points de {zone}", -20, 20),
            "codes": as_list(value.get("codes", []), f"{label}, codes de {zone}", code, max_items=20)}


def _rule(pattern: str, example: str):
    def check(value, label: str) -> dict:
        if not isinstance(value, dict) or set(value) - {"value", "mode", "points"}:
            raise ConfigError(f"{label} : règle mal formée")
        text = as_text(str(value.get("value", "")), label, max_len=12, empty=False).upper().removeprefix("AS" if "0-9" in pattern else "")
        if not re.fullmatch(pattern, text):
            raise ConfigError(f"{label} : valeur invalide « {text} » (exemple : {example})")
        return {"value": text, "mode": as_choice(value.get("mode"), f"{label}, {text}", RULE_MODES),
                "points": as_number(value.get("points", 0), f"{label}, points de {text}", -20, 20)}
    return check


def _unique(rules: list, label: str) -> list:
    values = [r["value"] for r in rules]
    twice = next((v for v in values if values.count(v) > 1), None)
    if twice:
        raise ConfigError(f"{label} : {twice} apparaît deux fois")
    return rules


def _domain(value, label: str) -> str:
    text = as_text(value, label, max_len=253, empty=False).lower()
    if not mailcfg.DOMAIN_RE.fullmatch(text):
        raise ConfigError(f"{label} : domaine invalide « {text[:60]} »")
    return text


def validate(raw) -> dict:
    cfg = merge_defaults(raw, DEFAULTS, TITLE)
    if not isinstance(cfg["lists"], dict) or set(cfg["lists"]) - set(LISTS):
        raise ConfigError("Listes DNS : liste inconnue")
    lists = {}
    for name, spec in LISTS.items():
        item = _sub(cfg["lists"].get(name), DEFAULTS["lists"][name], spec["title"])
        lists[name] = {"enabled": as_bool(item["enabled"], spec["title"]), "weight": as_number(item["weight"], f"Poids de {spec['title']}", 0, 5)}
    cfg["lists"] = lists
    cfg["custom"] = as_list(cfg["custom"], "Listes personnalisées", _custom, max_items=30)
    zones = [c["zone"] for c in cfg["custom"]]
    if len(zones) != len(set(zones)):
        raise ConfigError("Listes personnalisées : une zone est présente deux fois")
    as_bool(cfg["dqs_enabled"], "Service de requêtes Spamhaus (DQS)")
    cfg["dqs_key"] = as_text(cfg["dqs_key"], "Clé Spamhaus DQS", max_len=64, pattern=r"[A-Za-z0-9]{20,64}")

    dns = _sub(cfg["dns"], DEFAULTS["dns"], "résolveur")
    cfg["dns"] = {"mode": as_choice(dns["mode"], "Résolveur DNS", DNS_MODES),
                  "servers": as_list(dns["servers"], "Serveurs DNS", as_nameserver, max_items=5),
                  "private": as_list(dns["private"], "Domaines internes", _private, max_items=100),
                  "postfix": as_bool(dns["postfix"], "Résolveur local pour Postfix")}
    if cfg["dns"]["mode"] == "servers" and not cfg["dns"]["servers"]:
        raise ConfigError("Indiquez au moins un serveur DNS")
    if cfg["dns"]["mode"] != "local":
        cfg["dns"]["postfix"] = False

    cfg["countries"] = _unique(as_list(cfg["countries"], "Pays", _rule(r"[A-Z]{2}", "RU"), max_items=250), "Pays")
    cfg["asns"] = _unique(as_list(cfg["asns"], "Réseaux (AS)", _rule(r"[1-9][0-9]{0,9}", "64500"), max_items=1000), "Réseaux (AS)")

    age = _sub(cfg["age"], DEFAULTS["age"], "ancienneté des domaines")

    def tier(value, label):
        if not isinstance(value, dict) or set(value) != {"days", "points"}:
            raise ConfigError(f"{label} : palier mal formé")
        return {"days": as_int(value["days"], label, 1, 3650), "points": as_number(value["points"], f"{label}, points", 0, 20)}
    server = as_text(age["server"], "Serveur RDAP", max_len=200)
    if server and not re.fullmatch(r"https://[A-Za-z0-9.-]+(:\d{1,5})?(/[A-Za-z0-9._~/-]*)?", server):
        raise ConfigError("Serveur RDAP : adresse https:// attendue")
    cfg["age"] = {"mode": as_choice(age["mode"], "Ancienneté des domaines", ("off", "observe", "score")),
                  "wait": as_number(age["wait"], "Attente maximale (secondes)", 0, 2), "links": as_bool(age["links"], "Domaines des liens"),
                  "tiers": sorted(as_list(age["tiers"], "Paliers d'ancienneté", tier, max_items=6), key=lambda t: t["days"]),
                  "action": as_choice(age["action"], "Politique des domaines récents", ACTIONS),
                  "action_days": as_int(age["action_days"], "Âge déclenchant la politique", 1, 365),
                  "exempt": as_list(age["exempt"], "Domaines exemptés", _domain, max_items=1000),
                  "server": server.rstrip("/") + "/" if server else ""}
    if len({t["days"] for t in cfg["age"]["tiers"]}) != len(cfg["age"]["tiers"]):
        raise ConfigError("Paliers d'ancienneté : deux paliers ont le même nombre de jours")
    if cfg["age"]["mode"] != "off" and not cfg["age"]["tiers"]:
        raise ConfigError("Ancienneté des domaines : indiquez au moins un palier")
    if cfg["age"]["action"] and cfg["age"]["action_days"] > max((t["days"] for t in cfg["age"]["tiers"]), default=0):
        raise ConfigError("L'âge qui déclenche la politique doit être couvert par un palier")

    contact = _sub(cfg["first_contact"], DEFAULTS["first_contact"], "premier contact")
    cfg["first_contact"] = {"enabled": as_bool(contact["enabled"], "Premier contact"), "days": as_int(contact["days"], "Mémoire des correspondants (jours)", 7, 730),
                            "warmup": as_int(contact["warmup"], "Période d'apprentissage (jours)", 0, 90)}
    bayes = _sub(cfg["bayes"], DEFAULTS["bayes"], "filtre bayésien")
    cfg["bayes"] = {"enabled": as_bool(bayes["enabled"], "Filtre bayésien"), "weight": as_number(bayes["weight"], "Poids du filtre bayésien", 0, 3),
                    "min_learns": as_int(bayes["min_learns"], "Messages à apprendre avant usage", 10, 10000),
                    "autolearn": as_bool(bayes["autolearn"], "Apprentissage automatique"),
                    "spam_threshold": as_number(bayes["spam_threshold"], "Score d'apprentissage du spam", 5, 50),
                    "ham_threshold": as_number(bayes["ham_threshold"], "Score d'apprentissage du courrier légitime", -20, 1),
                    "expire_days": as_int(bayes["expire_days"], "Durée de conservation (jours)", 7, 3650)}
    fuzzy = _sub(cfg["fuzzy"], DEFAULTS["fuzzy"], "empreintes floues")
    cfg["fuzzy"] = {"public": as_bool(fuzzy["public"], "Empreintes publiques"), "weight": as_number(fuzzy["weight"], "Poids des empreintes", 0, 3),
                    "local": as_bool(fuzzy["local"], "Empreintes locales")}
    as_bool(cfg["neural"], "Réseau neuronal")
    return cfg


# --------------------------------------------------------------------------- rendu

def _scores(items: dict) -> str:
    return HEAD + "symbols = {\n" + "".join(f'  "{name}" {{ weight = {value:g}; }}\n' for name, value in items.items()) + "}\n"


def custom_symbol(zone: str) -> str:
    return "SPAMBUNTU_LIST_" + re.sub(r"[^A-Z0-9]+", "_", zone.upper()).strip("_")[:45]


def _rbl(cfg: dict) -> dict:
    """Fichiers rbl.conf, rbl_group.conf et surbl_group.conf : seulement ce qui diffère des réglages de Rspamd."""
    dqs = cfg["dqs_key"] if cfg["dqs_enabled"] else ""
    rules, scores = [], {"rbl": {}, "surbl": {}}
    for name, spec in LISTS.items():
        item, lines = cfg["lists"][name], []
        if not item["enabled"]:
            lines.append("enabled = false;")
        elif dqs and spec.get("dqs"):
            lines.append("rbl = " + ucl_string(f"{dqs}.{spec['dqs']}.dq.spamhaus.net") + ";")
        if lines:
            rules.append(f'  "{name}" {{ {" ".join(lines)} }}\n')
        if item["enabled"] and item["weight"] != 1:
            scores[spec["group"]].update({sym: round(points * item["weight"], 3) for sym, points in spec["scores"].items()})
    if dqs:
        rules.append('  "SPAMHAUS_ZRD" {\n    ignore_defaults = true; no_ip = true; rbl = ' + ucl_string(f"{dqs}.zrd.dq.spamhaus.net") + ";\n"
                     "    checks = ['emails', 'dkim', 'helo', 'rdns', 'replyto', 'urls']; emails_domainonly = true;\n"
                     '    returncodes = { ZRD_VERY_FRESH_DOMAIN = ["127.0.2.2", "127.0.2.3", "127.0.2.4"]; ZRD_FRESH_DOMAIN = ['
                     + ", ".join(f'"127.0.2.{n}"' for n in range(5, 25)) + "]; }\n  }\n")
        weight = cfg["lists"]["DBL"]["weight"]
        scores["surbl"].update({"ZRD_VERY_FRESH_DOMAIN": 7.0 * weight, "ZRD_FRESH_DOMAIN": 4.0 * weight})
    for item in cfg["custom"]:
        symbol = custom_symbol(item["zone"])
        checks = "['from']" if item["kind"] == "ip" else "['emails', 'dkim', 'urls']; emails_domainonly = true; ignore_defaults = true; no_ip = true"
        # Sans code indiqué : toute réponse 127.0.0.0/16 compte, jamais les refus (127.255.255.x) des listes publiques.
        codes = [re.escape(c).replace("\\", "%") for c in item["codes"]] or ["127%.0%.%d+%.%d+"]
        rules.append(f'  "{symbol}" {{\n    rbl = {ucl_string(item["zone"])}; checks = {checks}; unknown = false; returncodes_matcher = "luapattern";\n'
                     f'    returncodes = {{ {symbol} = [{", ".join(ucl_string(c) for c in codes)}]; }}\n  }}\n')
        scores["rbl" if item["kind"] == "ip" else "surbl"][symbol] = item["points"]
    files = {}
    if rules:
        files[f"{LOCAL_D}/rbl.conf"] = File(HEAD + "rbls {\n" + "".join(rules) + "}\n", 0o640, "root:_rspamd")      # peut contenir la clé DQS
    for group, items in scores.items():
        if items:
            files[f"{LOCAL_D}/{group}_group.conf"] = File(_scores(items))
    return files


def _dns(cfg: dict) -> dict:
    dns = cfg["dns"]
    # Unbound tourne toujours (au repos s'il n'est pas choisi) : le diagnostic compare les deux résolveurs avant de changer.
    zones = ""
    for item in dns["private"]:                          # « . » : tout est délégué, unbound ne valide plus rien lui-même
        zones += 'server:\n  module-config: "iterator"\n' if item["zone"] == "." else f'server:\n  domain-insecure: "{item["zone"]}"\n'
        zones += f'forward-zone:\n  name: "{item["zone"]}"\n' + "".join("  forward-addr: %s\n" % s.replace(":", "@") for s in item["servers"])
    files = {UNBOUND_CONF: File(HEAD + "server:\n"
                                f"  interface: {LOCAL_DNS}\n  port: 53\n  access-control: 127.0.0.0/8 allow\n  do-ip6: no\n  do-not-query-localhost: no\n"
                                "  hide-identity: yes\n  hide-version: yes\n  qname-minimisation: yes\n  prefetch: yes\n  serve-expired: yes\n  serve-expired-ttl: 3600\n"
                                "  num-threads: 1\n  msg-cache-size: 16m\n  rrset-cache-size: 32m\n  cache-max-negative-ttl: 900\n"
                                '  local-zone: "10.in-addr.arpa." nodefault\n  local-zone: "168.192.in-addr.arpa." nodefault\n  local-zone: "test." nodefault\n' + zones)}
    options = secours.rspamd_options()
    servers = {"system": [], "servers": dns["servers"], "local": [LOCAL_DNS]}[dns["mode"]]
    if servers:
        names = ", ".join(ucl_string(s if ":" in s else f"{s}:53") for s in servers)
        options += f"dns {{\n  nameserver = [{names}];\n  timeout = 1s;\n  sockets = 16;\n  retransmits = 5;\n}}\n"
    if options:
        files[f"{OVERRIDE_D}/options.inc"] = File(HEAD + options)
    if dns["postfix"]:                                   # trust-ad : Postfix a besoin du drapeau « réponse validée » pour DANE
        files[POSTFIX_RESOLV] = File(f"{HEAD}nameserver {LOCAL_DNS}\noptions edns0 trust-ad\n")
    return files


def render(cfg: dict, ctx) -> Plan:
    files = {**_rbl(cfg), **_dns(cfg)}
    age, bayes = cfg["age"], cfg["bayes"]
    learn = {"spam": bayes["spam_threshold"], "ham": bayes["ham_threshold"]} if bayes["autolearn"] or cfg["neural"] else None
    files[RSPAMD_JSON] = File(json.dumps({"countries": cfg["countries"], "asns": cfg["asns"], "learn": learn,
                                          "age": {k: v for k, v in age.items() if k != "server"}, "first_contact": cfg["first_contact"]},
                                         indent=1, ensure_ascii=False) + "\n")
    files[AGE_JSON] = File(json.dumps({"enabled": age["mode"] != "off", "wait": age["wait"], "server": age["server"]}) + "\n")
    if bayes != DEFAULTS["bayes"]:
        learn = (f"autolearn {{\n  spam_threshold = {bayes['spam_threshold']};\n  ham_threshold = {bayes['ham_threshold']};\n  check_balance = true;\n"
                 "  min_balance = 0.9;\n}\n") if bayes["autolearn"] else ""
        files[f"{LOCAL_D}/classifier-bayes.conf"] = File(f"{HEAD}min_learns = {bayes['min_learns']};\nexpire = {bayes['expire_days'] * 86400};\n{learn}")
    weight = bayes["weight"] if bayes["enabled"] else 0
    if weight != 1:
        files[f"{LOCAL_D}/statistics_group.conf"] = File(_scores({"BAYES_SPAM": round(5.1 * weight, 3), "BAYES_HAM": round(-3.0 * weight, 3)}))
    fuzzy, scores = cfg["fuzzy"], {}
    rules = "" if fuzzy["public"] else 'rule "rspamd.com" { enabled = false; }\n'
    if fuzzy["public"] and fuzzy["weight"] != 1:
        scores = {n: round(p * fuzzy["weight"], 3) for n, p in {"FUZZY_UNKNOWN": 5.0, "FUZZY_DENIED": 12.0, "FUZZY_PROB": 5.0, "FUZZY_WHITE": -2.1}.items()}
    if fuzzy["local"]:
        rules += ('rule "local" {\n  algorithm = "mumhash";\n  servers = "127.0.0.1:11335";\n  symbol = "LOCAL_FUZZY_UNKNOWN";\n  mime_types = ["*"];\n'
                  "  max_score = 20.0;\n  read_only = no;\n  skip_unknown = yes;\n  short_text_direct_hash = true;\n  min_length = 64;\n"
                  "  fuzzy_map = {\n    LOCAL_FUZZY_DENIED { max_score = 20.0; flag = 11; }\n    LOCAL_FUZZY_WHITE { max_score = 2.0; flag = 13; }\n  }\n}\n")
        scores.update({n: round(p * fuzzy["weight"], 3) for n, p in {"LOCAL_FUZZY_DENIED": 12.0, "LOCAL_FUZZY_WHITE": -2.1, "LOCAL_FUZZY_UNKNOWN": 0.0}.items()})
        files[f"{LOCAL_D}/worker-fuzzy.inc"] = File(f"{HEAD}count = 1;\nbackend = \"redis\";\nexpire = 90d;\nallow_update = [\"127.0.0.1\"];\n")
    if rules:
        files[f"{LOCAL_D}/fuzzy_check.conf"] = File(HEAD + rules)
    if scores:
        files[f"{LOCAL_D}/fuzzy_group.conf"] = File(_scores(scores))
    files[f"{LOCAL_D}/neural.conf"] = File(HEAD + "enabled = false;\n")      # sinon Rspamd l'entraîne sans jamais s'en servir
    if cfg["neural"]:
        files[f"{LOCAL_D}/neural.conf"] = File(
            f'{HEAD}enabled = true;\nrules {{\n  "LONG" {{\n    train {{ max_trains = 5000; max_usages = 200; max_iterations = 25; learning_rate = 0.01; }}\n'
            '    symbol_spam = "NEURAL_SPAM_LONG"; symbol_ham = "NEURAL_HAM_LONG"; ann_expire = 100d;\n  }\n'
            '  "SHORT" {\n    train { max_trains = 100; max_usages = 2; max_iterations = 25; learning_rate = 0.01; }\n'
            '    symbol_spam = "NEURAL_SPAM_SHORT"; symbol_ham = "NEURAL_HAM_SHORT"; ann_expire = 1d;\n  }\n}\n')
        files[f"{LOCAL_D}/neural_group.conf"] = File(_scores({"NEURAL_SPAM_LONG": 3.0, "NEURAL_HAM_LONG": -3.0, "NEURAL_SPAM_SHORT": 2.0, "NEURAL_HAM_SHORT": -1.0}))
    return Plan(files=files, restart={"unbound.service": [UNBOUND_CONF], "spambuntu-postfix-dns.service": [POSTFIX_RESOLV]})
