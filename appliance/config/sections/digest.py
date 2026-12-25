"""Section « digest » : résumé de quarantaine envoyé aux destinataires (planification, contenu, présentation, limites).

Le programme spambuntu-digest relit cette section à chaque passage (toutes les 5 minutes) ; le portail et la
quarantaine y lisent ce qu'un utilisateur a le droit de faire. Les anciens champs `digest_*` de mail.json servent de
point de départ (`from_mail`) tant que la section n'a jamais été enregistrée.
"""
import base64
import binascii
import re
import struct
import zlib

import spambuntu_mail as mailcfg
import spambuntu_schedule as schedule
from spambuntu_config import (ConfigError, Plan, as_bool, as_choice, as_domain, as_email, as_int, as_list, as_number,
                              as_text, merge_defaults)

NAME, TITLE = "digest", "Résumé de quarantaine"
WHEN = ("new", "pending", "always")
PERIODS = {"last": 8 * 86400, "24h": 86400, "48h": 2 * 86400, "7j": 7 * 86400, "all": None}     # durée couverte, en secondes
RESERVED = ("none", "count", "list")
GROUPS = ("folder", "date", "none")
SORTS = ("date", "score", "sender")
COLUMNS = ("date", "score", "folder", "size", "expiry")
ACTIONS = ("release", "approve", "block", "delete", "report", "request", "portal")
LANGUAGES = ("fr", "en")
APPROVAL = ("none", "all")
FREQUENCIES = ("all", "daily", "weekly", "never")
VARIABLES = {"nombre": "nombre de messages", "date": "date d'envoi", "organisation": "nom de l'organisation", "destinataire": "adresse du destinataire"}
LOGO_MAX = 120 * 1024
FOLDER_RE = r"[a-z0-9_]{1,30}"
GROUP_RE = re.compile(r"[^\s,;:<>\"'\x00-\x1f\x7f]{1,80}")
COLOR_RE = r"#[0-9A-Fa-f]{6}"

DEFAULTS = {
    "enabled": False,
    "schedule": {"times": ["07:30"], "days": [0, 1, 2, 3, 4, 5, 6], "skip_holidays": False, "alsace": False, "timezone": ""},
    "when": "new",                      # new : du nouveau ; pending : tant qu'il reste des messages ; always : même sans message
    "period": "last",
    "content": {"excluded_folders": [], "reserved": "count", "group": "folder", "sort": "date", "columns": ["date", "score", "expiry"],
                "max_items": 50, "reasons": True, "reminder": False},
    "actions": {"release": True, "approve": True, "block": True, "delete": True, "report": True, "request": False, "portal": True},
    "link_hours": 72,
    "brand": {"name": "", "color": "#1D4ED8", "logo": ""},                                   # logo : PNG en base64
    "texts": {lang: {"subject": "", "intro": "", "footer": ""} for lang in ("fr", "en")},      # vide : texte fourni
    "sender": {"address": "", "name": "", "reply_to": ""},
    "language": {"default": "fr", "rules": []},                                              # [{"target": "exemple.com" ou "groupe:id", "lang": "en"}]
    "recipients": {"mode": "all", "domains": [], "groups": [], "exclude": [], "redirect": [], "unsubscribe": False, "frequency": True},
    "limits": {"max_score": 10.0, "blocked_folders": [], "daily": 0, "approval": "none", "notify": [], "notify_refusal": True},
    "console_url": "",                  # 0.3.0 : adresse de la console ; sert tant que l'adresse du portail est vide
}


def from_mail(mail: dict) -> dict:
    """Réglages équivalents aux champs `digest_*` de mail.json (versions antérieures à 0.4.0)."""
    return {
        "enabled": bool(mail.get("digest_enabled", False)),
        "sender": {"address": mail.get("digest_from", "") or ""},
        "limits": {"max_score": mail.get("digest_release_max_score", 10.0)},
        "console_url": mail.get("digest_base_url", "") or "",
    }


# --------------------------------------------------------------------------- logo

def check_png(data: bytes) -> tuple:
    """Vérifie la structure d'un PNG sans le décoder : signature, blocs autorisés, sommes de contrôle, dimensions."""
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ConfigError("Logo : image PNG attendue")
    pos, size, seen = 8, None, []
    while pos + 12 <= len(data):
        length, kind = struct.unpack(">I4s", data[pos:pos + 8])
        body = data[pos + 8:pos + 8 + length]
        if len(body) != length or pos + 12 + length > len(data):
            break
        if zlib.crc32(kind + body) != struct.unpack(">I", data[pos + 8 + length:pos + 12 + length])[0]:
            raise ConfigError("Logo : image abîmée")
        if kind not in (b"IHDR", b"PLTE", b"tRNS", b"IDAT", b"IEND"):
            raise ConfigError("Logo : image non normalisée (déposez-la à nouveau dans la console)")
        if kind == b"IHDR":
            size = struct.unpack(">II", body[:8])
        seen.append(kind)
        pos += 12 + length
        if kind == b"IEND":
            break
    if not seen or seen[0] != b"IHDR" or seen[-1] != b"IEND" or pos != len(data) or b"IDAT" not in seen:
        raise ConfigError("Logo : image abîmée")
    if not (1 <= size[0] <= 600 and 1 <= size[1] <= 300):
        raise ConfigError("Logo : 600 × 300 pixels au plus")
    return size


def logo_bytes(text: str) -> bytes:
    if not text:
        return b""
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise ConfigError("Logo : données illisibles") from None


# --------------------------------------------------------------------------- validation

def _paragraph(value, label: str) -> str:
    """Texte libre sur plusieurs lignes (affiché en texte, jamais interprété comme du HTML)."""
    if not isinstance(value, str) or len(value) > 1500:
        raise ConfigError(f"{label} : 1500 caractères au plus")
    value = value.replace("\r\n", "\n").replace("\r", "\n").strip()
    if re.search(r"[\x00-\x09\x0b-\x1f\x7f]", value):
        raise ConfigError(f"{label} : caractère non autorisé")
    return re.sub(r"\n{3,}", "\n\n", value)


def _subject(value, label: str) -> str:
    value = as_text(value, label, max_len=150)
    for name in re.findall(r"\{([^{}]*)\}", value):
        if name not in VARIABLES:
            raise ConfigError(f"{label} : variable inconnue « {{{name[:30]}}} » (variables : {', '.join('{%s}' % v for v in VARIABLES)})")
    return value


def _folder(value, label: str) -> str:
    return as_text(value, label, empty=False, max_len=30, pattern=FOLDER_RE)


def _group(value, label: str) -> str:
    if not isinstance(value, str) or not GROUP_RE.fullmatch(value.strip()):
        raise ConfigError(f"{label} : groupe invalide « {str(value)[:60]} »")
    return value.strip()


def _target(value, label: str) -> str:
    """Domaine, adresse ou « groupe:identifiant »."""
    text = value.strip() if isinstance(value, str) else ""
    if text.lower().startswith("groupe:"):
        return "groupe:" + _group(text[7:], label)
    return as_email(text, label) if "@" in text else as_domain(text, label)


def _time(value, label: str) -> str:
    text = value.strip() if isinstance(value, str) else ""
    m = schedule.TIME_RE.fullmatch(text)
    if not m:
        raise ConfigError(f"{label} : horaire invalide « {str(value)[:20]} » (exemple : 07:30)")
    if int(m.group(2)) % schedule.STEP_MINUTES:
        raise ConfigError(f"{label} : les horaires vont de {schedule.STEP_MINUTES} en {schedule.STEP_MINUTES} minutes (« {text} »)")
    return text


def _console(value) -> str:
    if value == "":
        return ""
    try:
        return mailcfg.validate({"digest_base_url": value})["digest_base_url"]
    except mailcfg.MailError as exc:
        raise ConfigError(str(exc)) from None


def validate(raw) -> dict:
    cfg = merge_defaults(raw, DEFAULTS, TITLE)
    for key in ("schedule", "content", "actions", "brand", "sender", "language", "recipients", "limits"):
        cfg[key] = merge_defaults(cfg[key], DEFAULTS[key], TITLE)
    as_bool(cfg["enabled"], "Activation du résumé")

    plan = cfg["schedule"]
    plan["times"] = sorted(as_list(plan["times"], "Horaires", _time, max_items=12))
    if not plan["times"]:
        raise ConfigError("Horaires : au moins un envoi par jour")
    plan["days"] = sorted(as_list(plan["days"], "Jours", lambda v, label: as_int(v, label, 0, 6), max_items=7))
    if not plan["days"]:
        raise ConfigError("Jours : au moins un jour de la semaine")
    as_bool(plan["skip_holidays"], "Jours fériés")
    as_bool(plan["alsace"], "Jours fériés d'Alsace-Moselle")
    if not schedule.valid_zone(plan["timezone"]):
        raise ConfigError(f"Fuseau horaire inconnu : « {str(plan['timezone'])[:40]} » (exemple : Europe/Paris)")
    as_choice(cfg["when"], "Condition d'envoi", WHEN)
    as_choice(cfg["period"], "Période couverte", PERIODS)

    content = cfg["content"]
    content["excluded_folders"] = as_list(content["excluded_folders"], "Dossiers exclus", _folder, max_items=100)
    as_choice(content["reserved"], "Messages réservés à l'administrateur", RESERVED)
    as_choice(content["group"], "Regroupement", GROUPS)
    as_choice(content["sort"], "Tri", SORTS)
    content["columns"] = [c for c in COLUMNS if c in as_list(content["columns"], "Informations affichées", lambda v, label: as_choice(v, label, COLUMNS), max_items=len(COLUMNS))]
    content["max_items"] = as_int(content["max_items"], "Nombre maximal de messages", 5, 200)
    as_bool(content["reasons"], "Motif en clair")
    as_bool(content["reminder"], "Rappel des messages déjà signalés")

    for name, value in cfg["actions"].items():
        as_bool(value, f"Action {name}")
    cfg["link_hours"] = as_int(cfg["link_hours"], "Validité des liens (heures)", 1, 720)

    brand = cfg["brand"]
    brand["name"] = as_text(brand["name"], "Nom de l'organisation", max_len=60)
    brand["color"] = as_text(brand["color"], "Couleur", empty=False, max_len=7, pattern=COLOR_RE).upper()
    if not isinstance(brand["logo"], str) or len(brand["logo"]) > LOGO_MAX * 4 // 3 + 8:
        raise ConfigError(f"Logo : {LOGO_MAX // 1024} Ko au plus après conversion")
    if brand["logo"]:
        check_png(logo_bytes(brand["logo"]))

    if not isinstance(cfg["texts"], dict) or set(cfg["texts"]) - set(LANGUAGES):
        raise ConfigError("Textes : langue inconnue")
    cfg["texts"] = {lang: merge_defaults(cfg["texts"].get(lang), DEFAULTS["texts"][lang], TITLE) for lang in LANGUAGES}
    for lang, texts in cfg["texts"].items():
        texts["subject"] = _subject(texts["subject"], f"Objet ({lang})")
        texts["intro"] = _paragraph(texts["intro"], f"Introduction ({lang})")
        texts["footer"] = _paragraph(texts["footer"], f"Pied de page ({lang})")

    sender = cfg["sender"]
    sender["address"] = as_email(sender["address"], "Expéditeur du résumé") if sender["address"] else ""
    sender["reply_to"] = as_email(sender["reply_to"], "Adresse de réponse") if sender["reply_to"] else ""
    sender["name"] = as_text(sender["name"], "Nom de l'expéditeur", max_len=80)

    language = cfg["language"]
    as_choice(language["default"], "Langue", LANGUAGES)
    if not isinstance(language["rules"], list) or len(language["rules"]) > 100:
        raise ConfigError("Langues par domaine ou groupe : 100 lignes au plus")
    rules, seen = [], set()
    for rule in language["rules"]:
        if not isinstance(rule, dict) or set(rule) != {"target", "lang"}:
            raise ConfigError("Langues par domaine ou groupe : ligne mal formée")
        target = _target(rule["target"], "Langue")
        if target not in seen:
            seen.add(target)
            rules.append({"target": target, "lang": as_choice(rule["lang"], f"Langue de {target}", LANGUAGES)})
    language["rules"] = rules

    people = cfg["recipients"]
    as_choice(people["mode"], "Destinataires", ("all", "selected"))
    people["domains"] = as_list(people["domains"], "Domaines concernés", as_domain, max_items=200)
    people["groups"] = as_list(people["groups"], "Groupes concernés", _group, max_items=200)
    people["exclude"] = as_list(people["exclude"], "Exclusions", _target, max_items=1000)
    if people["mode"] == "selected" and not people["domains"] and not people["groups"]:
        raise ConfigError("Destinataires : choisissez au moins un domaine ou un groupe")
    if not isinstance(people["redirect"], list) or len(people["redirect"]) > 500:
        raise ConfigError("Redirections : 500 lignes au plus")
    redirects, seen = [], set()
    for item in people["redirect"]:
        if not isinstance(item, dict) or set(item) != {"from", "to"}:
            raise ConfigError("Redirections : ligne mal formée")
        source, target = as_email(item["from"], "Redirection"), as_email(item["to"], "Redirection")
        if source == target:
            raise ConfigError(f"Redirection : {source} pointe vers elle-même")
        if source in seen:
            raise ConfigError(f"Redirection : {source} figure deux fois")
        seen.add(source)
        redirects.append({"from": source, "to": target})
    people["redirect"] = redirects
    as_bool(people["unsubscribe"], "Désinscription")
    as_bool(people["frequency"], "Fréquence choisie par l'utilisateur")

    limits = cfg["limits"]
    limits["max_score"] = as_number(limits["max_score"], "Score maximal libérable", 0, 100)
    limits["blocked_folders"] = as_list(limits["blocked_folders"], "Dossiers non libérables", _folder, max_items=100)
    limits["daily"] = as_int(limits["daily"], "Libérations par jour", 0, 1000)
    as_choice(limits["approval"], "Validation des libérations", APPROVAL)
    limits["notify"] = as_list(limits["notify"], "Adresses à prévenir", as_email, max_items=10)
    as_bool(limits["notify_refusal"], "Avis de refus")
    cfg["console_url"] = _console(cfg["console_url"])
    return cfg


def render(cfg, ctx) -> Plan:
    """Rien à écrire pour Postfix ni Rspamd : les programmes lisent la section. La marque part au portail (section portal)."""
    return Plan()
