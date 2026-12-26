"""Règles de filtrage de Spambuntu : listes ordonnées de règles (conditions -> actions), à la manière des « Spam Rules »
et « Policy Rules » d'une passerelle professionnelle. Source de vérité du modèle ; le moteur qui les applique au courrier
est écrit en Lua pour Rspamd (rspamd/rules_lib.lua) et doit rester équivalent à `evaluate` ci-dessous
(tests de parité sur tests/data/rules_golden.json).

Principe
  1. Rspamd note le message (SPF, DKIM, DMARC, réputation, contenu, identité, IA...) ; chaque moteur ajoute ses symboles.
  2. Le moteur calcule des scores par classe, de 0 à 100 : spam, malware, phish, impostor, bulk.
  3. Les règles actives sont évaluées dans l'ordre. La première dont les conditions sont satisfaites décide ; une règle
     « continuer » ajoute ses effets et laisse la suite décider ; une règle en observation est seulement comptée.
     La dernière règle entrante (inbound_notspam) est toujours satisfaite.
  4. Un message mis en quarantaine garde le nom de la règle et de son dossier. Un dossier peut être accessible à
     l'utilisateur ou réservé à l'administrateur ; les signaux de danger (programme malveillant, hameçonnage...)
     rendent un message réservé à l'administrateur quel que soit le dossier (voir spambuntu_quarantine).

Deux listes : `rules` (courrier entrant) et `rules_out` (réseaux de confiance et utilisateurs authentifiés). La liste
sortante est vide par défaut : le courrier sortant garde alors le traitement de Rspamd seul.

Une règle ne contient les réglages facultatifs (OPTIONAL) que s'ils servent : une règle écrite par la 0.3.0 se relit à
l'identique. Tout ce que ce module accepte est validé ici, à nouveau, par le programme root qui installe la configuration.
"""
from __future__ import annotations

import copy
import functools
import ipaddress
import re
import unicodedata

import spambuntu_engines as engines
import spambuntu_lists as listcfg
import spambuntu_rulefields as fields
from spambuntu_lists import MAX_LIST, entry_kind as _entry_kind, validate_list, validate_lists
from spambuntu_rulefields import (FIELD_SHORT, FIELDS, OP_LABELS, OPS, SYMBOL_RE, TEXT_VALUE_RE, RulesError, describe_condition,
                                  number as _number, validate_condition)

MAX_RULES = 200                 # par liste (entrante, sortante)
MAX_CONDITIONS = 20             # par règle, tous blocs confondus
MAX_HEADERS = 3
MAX_ADDRESSES = 5               # redirection, copie, alerte
MAX_REGEX_RULES = 60            # expressions régulières pour l'ensemble des règles

CLASSES = (
    ("spam", "Spam"),
    ("malware", "Logiciel malveillant"),
    ("phish", "Hameçonnage"),
    ("impostor", "Usurpation et fraude"),
    ("bulk", "Courrier en masse"),
)
CLASS_LABELS = dict(CLASSES)

# Signaux des classes (hors « spam », calculé à partir du score Rspamd) : (type de correspondance, nom, points).
# Les points d'une classe s'additionnent, plafonnés à 100. « contains » = le nom de la règle contient le texte.
SIGNALS = {
    "malware": (
        ("contains", "VIRUS", 100), ("contains", "MALWARE", 100), ("contains", "TROJAN", 100),
        ("contains", "RANSOM", 100), ("contains", "EXPLOIT", 100),
        ("exact", "MIME_DOUBLE_BAD_EXTENSION", 60), ("exact", "MIME_BAD_EXTENSION", 40),
        ("exact", "MIME_ARCHIVE_IN_ARCHIVE", 40), ("exact", "MIME_ENCRYPTED_ARCHIVE", 40),
        ("exact", "MIME_OBFUSCATED_ARCHIVE", 40), ("exact", "SPAMBUNTU_AI_MALWARE_LURE", 60),
        ("exact", "SPAMBUNTU_SANDBOX_MALICIOUS", 100), ("exact", "SPAMBUNTU_SANDBOX_SUSPICIOUS", 60),
    ),
    "phish": (
        ("contains", "PHISH", 100), ("exact", "SPAMBUNTU_AI_PHISHING", 85), ("exact", "SPAMBUNTU_AI_CREDENTIALS", 60),
        ("exact", "SEM_URIBL_FRESH15", 30), ("exact", "HTML_META_REFRESH_URL", 20),
        ("exact", "SPAMBUNTU_SANDBOX_URL_MALICIOUS", 100), ("exact", "SPAMBUNTU_SANDBOX_URL_SUSPICIOUS", 60),
    ),
    "impostor": (
        ("exact", "SPAMBUNTU_VIP_SPOOF", 100), ("exact", "SPAMBUNTU_LOOKALIKE", 90), ("exact", "SPAMBUNTU_IDN_HOMOGLYPH", 90),
        ("exact", "SPAMBUNTU_BRAND_IN_DOMAIN", 40), ("exact", "SPOOF_DISPLAY_NAME", 60), ("exact", "DMARC_POLICY_REJECT", 60),
        ("exact", "SPOOF_REPLYTO", 50), ("exact", "FORGED_SENDER", 30), ("exact", "FROM_NEQ_DISPLAY_NAME", 30),
        ("exact", "SPAMBUNTU_AI_IMPERSONATION", 80), ("exact", "SPAMBUNTU_AI_BEC", 90), ("exact", "SPAMBUNTU_AI_INVOICE_CHANGE", 70),
        ("exact", "SPAMBUNTU_AI_GIFT_CARDS", 70), ("exact", "SPAMBUNTU_AI_SCAM", 60), ("exact", "SPAMBUNTU_AI_PAYMENT", 40),
    ),
    "bulk": (
        ("exact", "MAILLIST", 60), ("exact", "PRECEDENCE_BULK", 60), ("exact", "BULK_HEADER", 60), ("exact", "HAS_LIST_UNSUB", 40),
    ),
}


def all_signals() -> dict:
    """Signaux de base et signaux déclarés par les moteurs d'analyse (symbols.d)."""
    out = {cls: list(items) for cls, items in SIGNALS.items()}
    for name, spec in engines.declared().items():
        for cls, points in spec["signals"].items():
            out[cls].append(("exact", name, points))
    return out


DISPOSITIONS = {
    "deliver": "Livrer le message et arrêter l'évaluation",
    "tag": "Livrer en marquant le message comme indésirable (X-Spam: Yes)",
    "quarantine": "Mettre en quarantaine",
    "redirect": "Rediriger vers une autre adresse, à la place des destinataires",
    "reject": "Rejeter le message (refus SMTP définitif, l'expéditeur est prévenu)",
    "defer": "Différer (refus temporaire : le serveur d'envoi réessaiera)",
    "discard": "Supprimer sans prévenir (ni livraison, ni avis à l'expéditeur)",
    "continue": "Poursuivre avec la règle suivante",
}
DISPOSITION_SHORT = {"deliver": "Livrer", "tag": "Marquer", "quarantine": "Quarantaine", "redirect": "Rediriger", "reject": "Rejeter",
                     "defer": "Différer", "discard": "Supprimer", "continue": "Poursuivre"}
DELIVERING = ("deliver", "tag", "redirect", "continue")       # dispositions après lesquelles le message peut encore être modifié

RULE_ID_RE = re.compile(r"[a-z][a-z0-9_]{2,39}")
FOLDER_RE = re.compile(r"[^\W_][\w .'-]{0,39}")           # lettres (accents compris), chiffres, espace . ' - _
HEADER_NAME_RE = re.compile(r"X-[A-Za-z0-9][A-Za-z0-9-]{0,49}")
HEADER_VALUE_RE = re.compile(r"[\x20-\x7e]{1,200}")
DESCRIPTION_RE = re.compile(r"[^\x00-\x1f\x7f<>]{1,80}")
MESSAGE_RE = re.compile(r"[^\x00-\x1f\x7f%]{1,200}")
PREFIX_RE = re.compile(r"[^\x00-\x1f\x7f]{1,40}")
BANNER_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,39}")
RESERVED_HEADERS = ("x-spambuntu-rule", "x-spambuntu-scores", "x-spambuntu-loop", "x-spam", "x-spamd-result", "x-rspamd-action", "x-rspamd-pre-result")
# En-têtes dont le retrait casserait le message, sa signature ou la détection des boucles.
KEPT_HEADERS = ("from", "to", "cc", "subject", "date", "message-id", "received", "return-path", "mime-version", "sender", "resent-from", "resent-to",
                "authentication-results", *RESERVED_HEADERS)

REQUIRED = {"id", "enabled", "description", "match", "conditions", "disposition", "folder", "user_access", "headers", "explain"}
OPTIONAL = {"observe", "message", "redirect", "bcc", "notify", "external", "subject_prefix", "banner", "strip", "remove_headers"}

# Règles fournies avec l'appliance : jamais supprimées si « protected » ; « inbound_notspam » est toujours la dernière.
PROTECTED = ("inbound_blocked", "inbound_safe", "inbound_notspam")
LAST_RULE = "inbound_notspam"
DANGER_RULES = ("inbound_malware", "inbound_impostor", "inbound_phish")


def _cond(field, op, value):
    return {"field": field, "op": op, "value": value}


def _policy(*keys):
    return [_cond("policy", "in", list(keys))]


LOCKED_CONDITIONS = {   # conditions non modifiables de ces règles
    "inbound_blocked": [_cond("blocklist", "is", True)],
    "inbound_safe": [_cond("safelist", "is", True)],
    "inbound_notspam": [_cond("spam", ">=", 0)],
    "policy_reject": _policy("reject_auth", "reject_att", "reject_url", "reject_rep"),
    "policy_auth": _policy("quarantine_auth"),
    "policy_att": _policy("quarantine_att"),
    "policy_url": _policy("quarantine_url"),
    "policy_fraud": _policy("quarantine_fraud"),
    "policy_rep": _policy("quarantine_rep"),
    "policy_tag": _policy("tag_auth", "tag_att", "tag_url", "tag_rep"),
    "user_block": [_cond("symbol", "present", "SPAMBUNTU_USER_BLOCK")],
    "user_safe": [_cond("symbol", "present", "SPAMBUNTU_USER_SAFE")],
}
LOCKED_DISPOSITIONS = {   # actions autorisées pour les règles fournies (les autres ne feraient aucun sens)
    "inbound_blocked": ("reject", "quarantine", "discard"),
    "inbound_safe": ("deliver",),
    "inbound_notspam": ("deliver",),
    "user_block": ("quarantine", "reject", "tag", "discard"),
    "user_safe": ("deliver",),
}
PROVIDED_HELP = {   # d'où vient la décision : affiché dans l'éditeur sous la condition verrouillée
    "inbound_blocked": "elle s'appuie sur la liste de blocage",
    "inbound_safe": "elle s'appuie sur la liste sûre (expéditeur authentifié)",
    "inbound_notspam": "tout message arrive ici s'il n'a été retenu par aucune règle précédente",
    "policy_reject": "elle applique les réglages « rejeter » des pages Authentification, Pièces jointes, Liens et Réputation",
    "policy_auth": "elle applique les réglages « quarantaine » de la page Authentification",
    "policy_att": "elle applique les réglages « quarantaine » de la page Pièces jointes",
    "policy_url": "elle applique les réglages « quarantaine » de la page Liens",
    "policy_fraud": "elle applique les réglages « quarantaine » de la page Analyse IA, Contexte de l'expéditeur (IBAN, échanges détournés)",
    "policy_rep": "elle applique les réglages « quarantaine » de la page Réputation",
    "policy_tag": "elle applique les réglages « marquer » des pages Authentification, Pièces jointes, Liens et Réputation",
    "user_block": "elle s'appuie sur les listes personnelles des destinataires (portail)",
    "user_safe": "elle s'appuie sur les listes personnelles des destinataires (portail), expéditeur authentifié",
}


def _rule(rule_id, description, conditions, disposition, *, folder="", user_access=False, headers=(), explain=True, enabled=True, match="all", **more):
    return {"id": rule_id, "enabled": enabled, "description": description, "match": match,
            "conditions": [copy.deepcopy(c) for c in conditions], "disposition": disposition, "folder": folder,
            "user_access": user_access, "headers": [dict(h) for h in headers], "explain": explain, **more}


def _provided(rule_id, description, disposition, **kwargs):
    return _rule(rule_id, description, LOCKED_CONDITIONS[rule_id], disposition, **kwargs)


def default_rules(dmarc_action: str = "reject") -> list:
    """Règles par défaut. Elles reproduisent les seuils de la page « Messagerie » (marquage, quarantaine, rejet)."""
    dmarc = _rule("inbound_dmarc", "Échec DMARC (politique « reject » de l'expéditeur)", [_cond("dmarc_reject", "is", True)], "reject")
    if dmarc_action == "quarantine":
        dmarc.update(disposition="quarantine", folder="Usurpation de domaine")
    elif dmarc_action == "score":
        dmarc["enabled"] = False
    return [
        _provided("inbound_blocked", "Liste de blocage", "reject"),
        _provided("policy_reject", "Refus demandé par une politique", "reject"),
        _rule("inbound_malware", "Logiciel malveillant ou pièce jointe dangereuse", [_cond("malware", ">=", 50)], "quarantine", folder="Malware"),
        _rule("inbound_impostor", "Usurpation d'identité et fraude", [_cond("impostor", ">=", 80)], "quarantine", folder="Usurpation"),
        _rule("inbound_phish", "Hameçonnage", [_cond("phish", ">=", 80)], "quarantine", folder="Hameçonnage"),
        _provided("policy_att", "Politique des pièces jointes", "quarantine", folder="Pièces jointes"),
        _provided("policy_url", "Politique des liens", "quarantine", folder="Liens"),
        _provided("policy_fraud", "IBAN inhabituel ou échange détourné", "quarantine", folder="Fraude au virement"),
        _provided("user_block", "Expéditeur bloqué par le destinataire", "quarantine", folder="Bloqués par l'utilisateur", user_access=True),
        _provided("inbound_safe", "Liste sûre", "deliver"),
        dmarc,
        _provided("policy_auth", "Politique d'authentification", "quarantine", folder="Authentification"),
        _provided("policy_rep", "Politique de réputation", "quarantine", folder="Réputation"),
        _provided("user_safe", "Expéditeur sûr pour le destinataire", "deliver"),
        _rule("inbound_spam_definite", "Spam certain", [_cond("spam", ">=", 100)], "reject"),
        _rule("inbound_spam", "Spam mis en quarantaine", [_cond("spam", ">=", 50)], "quarantine", folder="Spam", user_access=True),
        _provided("policy_tag", "Marquage demandé par une politique", "tag"),
        _rule("inbound_junk", "Courrier indésirable probable", [_cond("spam", ">=", 25)], "tag"),
        _rule("inbound_bulk", "Courrier en masse", [_cond("bulk", ">=", 80)], "quarantine", folder="Courrier en masse", user_access=True, enabled=False),
        _rule("inbound_lowpriority", "Faible priorité", [_cond("bulk", ">=", 80)], "continue",
              headers=[{"name": "X-Spambuntu-Tag", "value": "lowpriority"}], enabled=False),
        _provided("inbound_notspam", "Courrier légitime", "deliver"),
    ]


PROVIDED = tuple(r["id"] for r in default_rules())
# Règles fournies arrivées après la 0.3.0 : (identifiant, à placer après celles-ci, sinon avant celles-ci). Ajoutées une seule fois
# à une configuration existante, voir merge_provided.
_AFTER_DANGER = ("inbound_blocked", "policy_reject", *DANGER_RULES)
_AFTER_SAFE = (*_AFTER_DANGER, "policy_att", "policy_url", "policy_fraud", "user_block", "inbound_safe", "inbound_dmarc")
ADDED_RULES = (
    ("policy_reject", ("inbound_blocked",), ()),
    ("policy_att", _AFTER_DANGER, ("inbound_safe",)),
    ("policy_url", (*_AFTER_DANGER, "policy_att"), ("inbound_safe",)),
    ("policy_fraud", (*_AFTER_DANGER, "policy_att", "policy_url"), ("inbound_safe",)),
    ("user_block", (*_AFTER_DANGER, "policy_att", "policy_url", "policy_fraud"), ("inbound_safe",)),
    ("policy_auth", _AFTER_SAFE, ("inbound_spam_definite", "inbound_spam", "inbound_junk")),
    ("policy_rep", (*_AFTER_SAFE, "policy_auth"), ("inbound_spam_definite", "inbound_spam", "inbound_junk")),
    ("user_safe", (*_AFTER_SAFE, "policy_auth", "policy_rep"), ("inbound_spam_definite", "inbound_spam", "inbound_junk")),
    ("policy_tag", ("inbound_spam_definite", "inbound_spam"), ("inbound_junk",)),
)
RECENT_RULES = ("policy_fraud",)              # ajoutées après la 0.5.0, qui ne connaît pas leur condition et refuserait tout mail.json

OUTBOUND_TEMPLATES = (   # modèles proposés dans l'onglet « Sortant » ; ajoutés en observation, l'administrateur les active ensuite
    ("outbound_virus", "Programme malveillant envoyé depuis votre réseau",
     "Retient un message sortant porteur d'un programme malveillant : un poste est sans doute infecté.",
     _rule("outbound_virus", "Programme malveillant sortant", [_cond("malware", ">=", 50)], "quarantine", folder="Sortant - malware", observe=True)),
    ("outbound_spam", "Spam envoyé depuis votre réseau",
     "Retient les messages sortants qui ont un score de spam élevé : un compte piraté envoie du spam en votre nom.",
     _rule("outbound_spam", "Spam sortant (compte compromis ?)", [_cond("spam", ">=", 50)], "quarantine", folder="Sortant - spam", observe=True)),
    ("outbound_sensitive", "Données sensibles envoyées à l'extérieur",
     "Retient un message sortant qui contient un numéro de carte bancaire, un numéro de sécurité sociale ou plusieurs IBAN.",
     _rule("outbound_sensitive", "Contenu sensible sortant",
           [_cond("sensitive", "found", {"types": ["card", "nir"], "min": 1}), _cond("sensitive", "found", {"types": ["iban"], "min": 3})],
           "quarantine", folder="Sortant - données", match="any", observe=True)),
)

# Courrier entre boîtes d'un nœud Boîtes appairé (mail/rspamd/internal_lib.lua). Règles fixes : seul un danger avéré arrête un message entre
# collègues, ou un programme que la page Pièces jointes arrête. Les autres politiques par type (macros, archive chiffrée…), l'authentification, la réputation et le spam ordinaire n'y ont pas cours.
INTERNAL_RULES = (
    _rule("internal_malware", "Programme malveillant dans le courrier interne", [_cond("malware", ">=", 50)], "quarantine", folder="Interne - malware"),
    _rule("internal_phish", "Hameçonnage dans le courrier interne (compte compromis ?)", [_cond("phish", ">=", 80)], "quarantine", folder="Interne - hameçonnage"),
    _rule("internal_program", "Programme, script, raccourci ou image disque que vos réglages arrêtent",
          [_policy("reject_att", "quarantine_att")[0], {"match": "any", "conditions": [_cond("symbol", "present", f"SPAMBUNTU_FILE_TYPE_{k}")
                                                                                   for k in ("EXECUTABLE", "SCRIPT", "SHORTCUT", "DISK_IMAGE")]}],
          "quarantine", folder="Interne - politique"),
    _rule("internal_policy", "Pièce ou lien que vos réglages refusent", _policy("reject_att", "reject_url"), "quarantine", folder="Interne - politique"),
    _rule("internal_spam", "Courrier interne qui a tout d'un spam", [_cond("spam", ">=", 100)], "tag"),
    _rule("internal_ok", "Courrier interne", [_cond("spam", ">=", 0)], "deliver", explain=False),
)


# --------------------------------------------------------------------------- validation

def folder_id(name: str) -> str:
    """Identifiant ASCII d'un dossier (sert dans les en-têtes Rspamd, où les accents sont évités)."""
    text = unicodedata.normalize("NFKD", name or "").encode("ascii", "ignore").decode()
    text = re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")[:30]
    return text or "dossier"


def is_group(cond) -> bool:
    return isinstance(cond, dict) and "conditions" in cond


def flat_conditions(rule: dict) -> list:
    """Toutes les conditions d'une règle, blocs dépliés."""
    out = []
    for cond in rule.get("conditions", []):
        out += cond["conditions"] if is_group(cond) else [cond]
    return out


def validate_conditions(raw, match: str) -> list:
    """Conditions d'une règle ; un bloc {"match", "conditions"} combine ses conditions dans l'autre sens que la règle."""
    if not isinstance(raw, list) or not raw:
        raise RulesError(f"Une règle a de 1 à {MAX_CONDITIONS} conditions")
    out = []
    for item in raw:
        if not is_group(item):
            out.append(validate_condition(item))
            continue
        if set(item) - {"match", "conditions"} or item.get("match") not in ("all", "any") or not isinstance(item["conditions"], list) or not item["conditions"]:
            raise RulesError("Bloc de conditions mal formé")
        if any(is_group(c) for c in item["conditions"]):
            raise RulesError("Un bloc de conditions ne contient pas d'autre bloc")
        inner = [validate_condition(c) for c in item["conditions"]]
        if len(inner) == 1 or item["match"] == match:           # bloc sans effet : ses conditions remontent d'un niveau
            out += inner
        else:
            out.append({"match": item["match"], "conditions": inner})
    if sum(len(c["conditions"]) if is_group(c) else 1 for c in out) > MAX_CONDITIONS:
        raise RulesError(f"Une règle a de 1 à {MAX_CONDITIONS} conditions")
    return out


def validate_header(raw) -> dict:
    if not isinstance(raw, dict) or set(raw) - {"name", "value"}:
        raise RulesError("En-tête mal formé")
    name, value = raw.get("name"), raw.get("value")
    if not isinstance(name, str) or not HEADER_NAME_RE.fullmatch(name.strip()):
        raise RulesError(f"Nom d'en-tête invalide : {str(name)[:40]!r} (il doit commencer par X-)")
    if name.strip().lower() in RESERVED_HEADERS:
        raise RulesError(f"En-tête réservé : {name.strip()}")
    if not isinstance(value, str) or not HEADER_VALUE_RE.fullmatch(value.strip()):
        raise RulesError("Valeur d'en-tête invalide (texte ASCII de 1 à 200 caractères)")
    return {"name": name.strip(), "value": value.strip()}


def _addresses(raw, label: str) -> list:
    if not isinstance(raw, list) or len(raw) > MAX_ADDRESSES:
        raise RulesError(f"{label} : {MAX_ADDRESSES} adresses au plus")
    out = []
    for item in raw:
        address = item.strip().lower() if isinstance(item, str) else ""
        if len(address) > 254 or not listcfg.ADDRESS_RE.fullmatch(address):
            raise RulesError(f"{label} : adresse invalide {str(item)[:60]!r}")
        out.append(address)
    return list(dict.fromkeys(out))


def _text(raw, pattern, message: str) -> str:
    if not isinstance(raw, str) or (raw.strip() and not pattern.fullmatch(raw.strip())):
        raise RulesError(message)
    return raw.strip()


def _optional(raw: dict, disposition: str) -> dict:
    """Réglages facultatifs utiles à cette règle ; ceux qui n'auraient pas d'effet sont retirés."""
    out: dict = {}
    for flag in ("observe", "external"):
        if not isinstance(raw.get(flag, False), bool):
            raise RulesError(f"Option invalide : {flag}")
    if raw.get("observe"):
        out["observe"] = True
    message = _text(raw.get("message", ""), MESSAGE_RE, "Message renvoyé à l'expéditeur invalide (200 caractères au plus, sur une ligne, sans %)")
    if message and disposition in ("reject", "defer"):
        out["message"] = message
    redirect = _addresses(raw.get("redirect", []), "Redirection")
    if disposition == "redirect":
        if not redirect:
            raise RulesError("Redirection : indiquez au moins une adresse")
        out["redirect"] = redirect
    bcc = _addresses(raw.get("bcc", []), "Copie cachée")
    prefix = _text(raw.get("subject_prefix", ""), PREFIX_RE, "Préfixe d'objet invalide (40 caractères au plus, sur une ligne)")
    banner = _text(raw.get("banner", ""), BANNER_RE, "Identifiant de bannière invalide")
    strip = raw.get("strip", "")
    if isinstance(strip, list):
        strip = [str(x).strip().lower().lstrip(".*") for x in strip]
        if not 1 <= len(strip) <= fields.MAX_TOKENS or not all(fields.EXT_RE.fullmatch(x) for x in strip):
            raise RulesError("Pièces à retirer : extensions séparées par des virgules attendues (exe, js, iso)")
        strip = list(dict.fromkeys(strip))
    elif strip not in ("", "all"):
        raise RulesError("Pièces à retirer : choix invalide")
    if disposition in DELIVERING:
        out.update({k: v for k, v in (("bcc", bcc), ("subject_prefix", prefix), ("banner", banner), ("strip", strip)) if v})
    notify = _addresses(raw.get("notify", []), "Alerte")
    if notify:
        out["notify"] = notify
    names = raw.get("remove_headers", [])
    if not isinstance(names, list) or len(names) > 10:
        raise RulesError("En-têtes à retirer : 10 au plus")
    removed = []
    for name in names:
        clean = name.strip().rstrip(":") if isinstance(name, str) else ""
        if not fields.HEADER_FIELD_RE.fullmatch(clean):
            raise RulesError(f"En-tête à retirer invalide : {str(name)[:40]!r}")
        if clean.lower() in KEPT_HEADERS or clean.lower().startswith(("content-", "dkim-", "arc-")):
            raise RulesError(f"L'en-tête {clean} ne peut pas être retiré")
        removed.append(clean)
    if removed:
        out["remove_headers"] = list(dict.fromkeys(removed))
    if raw.get("external") and (out.get("redirect") or out.get("bcc") or out.get("notify")):
        out["external"] = True
    return out


def validate_rule(raw) -> dict:
    if not isinstance(raw, dict) or set(raw) - REQUIRED - OPTIONAL:
        raise RulesError("Règle mal formée")
    rule_id = raw.get("id")
    if not isinstance(rule_id, str) or not RULE_ID_RE.fullmatch(rule_id):
        raise RulesError("Classification invalide : minuscules, chiffres et _ (3 à 40 caractères, commence par une lettre)")
    description = raw.get("description", "")
    if not isinstance(description, str) or not DESCRIPTION_RE.fullmatch(description.strip()):
        raise RulesError("Description invalide (1 à 80 caractères)")
    match = raw.get("match", "all")
    if match not in ("all", "any"):
        raise RulesError("Mode de combinaison invalide (all ou any)")
    disposition = raw.get("disposition")
    if disposition not in DISPOSITIONS:
        raise RulesError("Action invalide")
    for flag in ("enabled", "user_access", "explain"):
        if not isinstance(raw.get(flag, False), bool):
            raise RulesError(f"Option invalide : {flag}")
    headers = raw.get("headers", [])
    if not isinstance(headers, list) or len(headers) > MAX_HEADERS:
        raise RulesError(f"Au plus {MAX_HEADERS} en-têtes personnalisés")
    folder = raw.get("folder", "")
    if disposition == "quarantine":
        if not isinstance(folder, str) or not FOLDER_RE.fullmatch(folder.strip()):
            raise RulesError("Nom de dossier invalide (1 à 40 caractères : lettres, chiffres, espace, . ' - _)")
        folder = " ".join(folder.split())
    else:
        folder = ""
    names = [h.get("name", "").lower() for h in headers if isinstance(h, dict) and isinstance(h.get("name"), str)]
    if len(set(names)) != len(names):
        raise RulesError("Deux en-têtes portent le même nom")
    return {
        "id": rule_id, "enabled": raw.get("enabled", True), "description": " ".join(description.split()),
        "match": match, "conditions": validate_conditions(raw.get("conditions"), match),
        "disposition": disposition, "folder": folder,
        "user_access": raw.get("user_access", False) if disposition == "quarantine" else False,
        "headers": [validate_header(h) for h in headers], "explain": raw.get("explain", True),
        **_optional(raw, disposition),
    }


def _validate_items(raw, what: str = "règles") -> list:
    if not isinstance(raw, list) or len(raw) > MAX_RULES:
        raise RulesError(f"Liste de {what} invalide (maximum {MAX_RULES})")
    rules, seen = [], set()
    for item in raw:
        try:
            rule = validate_rule(item)
        except RulesError as exc:
            ident = item.get("id") if isinstance(item, dict) else None
            raise RulesError(f"Règle « {ident} » : {exc}" if len(raw) > 1 and isinstance(ident, str) and RULE_ID_RE.fullmatch(ident) else str(exc)) from None
        if rule["id"] in seen:
            raise RulesError(f"Classification en double : {rule['id']}")
        seen.add(rule["id"])
        rules.append(rule)
    return rules


def validate_rules(raw, dmarc_action: str = "reject") -> list:
    """Valide la liste entrante. Absente (None) : règles par défaut. Garantit l'invariant « inbound_notspam est la dernière »."""
    if raw is None:
        return default_rules(dmarc_action)
    rules = _validate_items(raw)
    seen = {r["id"] for r in rules}
    for rule in rules:
        outbound_only = [c for c in flat_conditions(rule) if FIELDS[c["field"]].get("dir") == "out"]
        if outbound_only:
            raise RulesError(f"« {FIELD_SHORT[outbound_only[0]['field']]} » n'existe que pour le courrier sortant")
    fallback = next((r for r in rules if r["id"] == LAST_RULE), None) or provided_rule(LAST_RULE)
    rules = [r for r in rules if r["id"] != LAST_RULE]
    for rule in rules:
        allowed = LOCKED_DISPOSITIONS.get(rule["id"])
        if allowed and rule["disposition"] not in allowed:
            raise RulesError(f"Action impossible pour la règle « {rule['id']} »")
        if rule["id"] in LOCKED_CONDITIONS:
            rule["conditions"], rule["match"] = copy.deepcopy(LOCKED_CONDITIONS[rule["id"]]), "all"
    fallback["conditions"], fallback["match"] = copy.deepcopy(LOCKED_CONDITIONS[LAST_RULE]), "all"
    fallback.update(enabled=True, disposition="deliver", folder="", user_access=False)
    fallback.pop("observe", None)
    rules.append(fallback)
    # Règles fournies manquantes (configuration ancienne ou abîmée) : liste de blocage en tête, liste sûre avant la dernière.
    if "inbound_blocked" not in seen:
        rules.insert(0, provided_rule("inbound_blocked"))
    if "inbound_safe" not in seen:
        rules.insert(len(rules) - 1, provided_rule("inbound_safe"))
    # Un destinataire ne peut pas faire livrer un programme malveillant, un hameçonnage ou une usurpation.
    order = [r["id"] for r in rules]
    floor = max((order.index(i) for i in DANGER_RULES if i in order), default=-1)
    if "user_safe" in order and order.index("user_safe") < floor:
        rules.insert(floor, rules.pop(order.index("user_safe")))
    return rules


def validate_outbound(raw) -> list:
    """Valide la liste sortante. Absente (None) : vide."""
    rules = _validate_items([] if raw is None else raw, "règles sortantes")
    for rule in rules:
        for cond in flat_conditions(rule):
            if FIELDS[cond["field"]].get("dir") == "in":
                raise RulesError(f"Règle « {rule['id']} » : « {FIELD_SHORT[cond['field']]} » n'existe que pour le courrier entrant")
        if rule["id"] in PROVIDED:
            raise RulesError(f"« {rule['id']} » est réservé à une règle entrante fournie")
        rule["user_access"] = False                  # le destinataire est à l'extérieur : dossier réservé à l'administrateur
    return rules


def provided_rule(rule_id: str) -> dict:
    """Règle fournie dans son état d'origine."""
    rule = next((r for r in default_rules() if r["id"] == rule_id), None)
    if rule is None:
        raise RulesError("Cette règle n'est pas fournie avec l'appliance")
    return rule


def _insert_provided(rules: list, rule_id: str) -> list:
    """Place une règle fournie au bon endroit d'une liste éventuellement personnalisée."""
    _, after, before = next((x for x in ADDED_RULES if x[0] == rule_id), (rule_id, (), ()))
    order = [r["id"] for r in rules]
    if not after and not before:                                 # règle de la 0.3.0 : à sa place relative dans la liste d'origine
        rank = PROVIDED.index(rule_id)
        after = PROVIDED[:rank]
    spots = [order.index(i) + 1 for i in after if i in order]
    if spots:
        at = max(spots)
    else:
        at = min((order.index(i) for i in before if i in order), default=len(rules) - 1)
    out = copy.deepcopy(rules)
    out.insert(min(at, len(rules) - 1), provided_rule(rule_id))
    return out


def merge_provided(rules: list, seen) -> tuple:
    """(règles, identifiants déjà proposés) : ajoute les règles fournies que cette configuration n'a encore jamais eues.

    `seen` (mail.json : rules_seen) retient toutes les règles fournies déjà ajoutées une fois. Une règle absente mais déjà vue a été
    supprimée par l'administrateur : elle ne revient pas. Une configuration de la 0.3.0 n'a pas de `rules_seen` : elle reçoit
    les nouvelles règles une seule fois, l'enregistrement suivant garde la trace."""
    first_time = seen is None
    seen = [] if first_time else seen
    if not isinstance(seen, list) or not all(isinstance(i, str) and RULE_ID_RE.fullmatch(i) for i in seen) or len(seen) > 100:
        raise RulesError("Suivi des règles fournies invalide")
    for rule_id, _, _ in ADDED_RULES:
        if rule_id not in seen and not any(r["id"] == rule_id for r in rules) and len(rules) < MAX_RULES:
            rules = _insert_provided(rules, rule_id)
    return rules, sorted({*seen, *(x[0] for x in ADDED_RULES)})


def storable(rules: list, seen: list) -> tuple:
    """(règles, identifiants déjà proposés) à écrire dans mail.json. Une règle récente restée telle que fournie, à sa place, n'est pas écrite : merge_provided
    la remet à la lecture, et un retour à la version précédente garde la configuration. Modifiée, déplacée ou supprimée, elle est écrite comme telle."""
    for ident in RECENT_RULES:
        less = [r for r in rules if r["id"] != ident], [i for i in seen if i != ident]
        if merge_provided(*less) == (rules, sorted(seen)):
            rules, seen = less
    return rules, seen


def free_reserved_names(raw, seen):
    """Règles brutes d'une version précédente : une règle personnelle qui portait déjà le nom d'une nouvelle règle fournie est renommée,
    pour garder ses conditions."""
    seen = [] if seen is None else seen
    if not isinstance(seen, list) or not isinstance(raw, list):
        return raw
    out, taken = [], {r.get("id") for r in raw if isinstance(r, dict)}
    for rule in raw:
        ident = rule.get("id") if isinstance(rule, dict) else None
        if any(ident == x[0] for x in ADDED_RULES) and ident not in seen and rule.get("conditions") != LOCKED_CONDITIONS[ident]:
            fresh = next(n for n in (f"{ident}_perso", *(f"{ident}_perso{i}" for i in range(2, 300))) if n not in taken)
            taken.add(fresh)
            rule = {**rule, "id": fresh}
        out.append(rule)
    return out


def check_together(rules: list, rules_out: list, domains: list) -> None:
    """Contrôles qui portent sur l'ensemble : identifiants uniques, adresses de destination, nombre d'expressions régulières."""
    twice = {r["id"] for r in rules} & {r["id"] for r in rules_out}
    if twice:
        raise RulesError(f"Classification utilisée à la fois en entrée et en sortie : {sorted(twice)[0]}")
    patterns = 0
    for rule in (*rules, *rules_out):
        for cond in flat_conditions(rule):
            patterns += cond["op"] == "regex" or (cond["field"] == "sensitive" and "custom" in cond["value"]["types"])
        outside = external_addresses(rule, domains)
        if outside and not rule.get("external"):
            raise RulesError(f"Règle « {rule['id']} » : {outside[0]} n'appartient pas à vos domaines. "
                             "Cochez « Autoriser l'envoi hors de mes domaines » si c'est voulu.")
    if patterns > MAX_REGEX_RULES:
        raise RulesError(f"{MAX_REGEX_RULES} expressions régulières au plus pour l'ensemble des règles")


def external_addresses(rule: dict, domains: list) -> list:
    addresses = [*rule.get("redirect", []), *rule.get("bcc", []), *rule.get("notify", [])]
    return [a for a in addresses if a.rpartition("@")[2] not in set(domains)]


# --------------------------------------------------------------------------- opérations sur la liste ordonnée

def _index(rules: list, rule_id: str) -> int:
    for i, rule in enumerate(rules):
        if rule["id"] == rule_id:
            return i
    raise RulesError("Règle introuvable")


def _is_out(rules: list) -> bool:
    return not rules or rules[-1]["id"] != LAST_RULE


def _checked(rules: list, out: bool) -> list:
    return validate_outbound(rules) if out else validate_rules(rules)


def upsert(rules: list, rule: dict, original_id: str | None = None, position: int | None = None) -> list:
    """Ajoute la règle (en dernière position utile) ou remplace `original_id` à sa place. `position` : rang voulu, à partir de 1."""
    rules, out = copy.deepcopy(rules), _is_out(rules)
    if any(r["id"] == rule["id"] for r in rules) and rule["id"] != original_id:
        raise RulesError(f"La classification « {rule['id']} » existe déjà")
    end = len(rules) if out else len(rules) - 1
    if original_id is None:
        i = end
        rules.insert(i, rule)
        end += 1
    else:
        i = _index(rules, original_id)
        if original_id in PROTECTED and rule["id"] != original_id:
            raise RulesError("La classification d'une règle fournie ne peut pas être renommée")
        rules[i] = rule
    if position is not None and (out or rule["id"] != LAST_RULE):
        rules.insert(max(0, min(position, end) - 1), rules.pop(i))
    return _keep_safe_order(_checked(rules, out), rules)


def _keep_safe_order(clean: list, asked: list) -> list:
    if [r["id"] for r in clean if r["id"] == "user_safe"] and [r["id"] for r in clean] != [r["id"] for r in asked] and len(clean) == len(asked):
        if clean[-1]["id"] == asked[-1]["id"]:
            raise RulesError("« user_safe » reste après les règles de logiciel malveillant, d'usurpation et d'hameçonnage")
    return clean


def toggle(rules: list, rule_id: str) -> list:
    if rule_id == LAST_RULE:
        raise RulesError("Cette règle est toujours active")
    rules, out = copy.deepcopy(rules), _is_out(rules)
    rule = rules[_index(rules, rule_id)]
    rule["enabled"] = not rule["enabled"]
    return _checked(rules, out)


def activate(rules: list, rule_id: str) -> list:
    """Fait passer une règle de l'observation à l'action."""
    rules, out = copy.deepcopy(rules), _is_out(rules)
    rule = rules[_index(rules, rule_id)]
    rule["enabled"] = True
    rule.pop("observe", None)
    return _checked(rules, out)


def move(rules: list, rule_id: str, delta: int) -> list:
    if rule_id == LAST_RULE:
        raise RulesError("Cette règle reste toujours en dernier")
    rules, out = copy.deepcopy(rules), _is_out(rules)
    i = _index(rules, rule_id)
    j = i + (1 if delta > 0 else -1)
    if j < 0 or j >= len(rules) - (0 if out else 1):       # la dernière position est réservée à inbound_notspam
        return rules
    rules[i], rules[j] = rules[j], rules[i]
    return _keep_safe_order(_checked(rules, out), rules)


def delete(rules: list, rule_id: str) -> list:
    if rule_id in PROTECTED:
        raise RulesError("Cette règle fait partie des règles fournies : désactivez-la plutôt que de la supprimer")
    rules, out = copy.deepcopy(rules), _is_out(rules)
    del rules[_index(rules, rule_id)]
    return _checked(rules, out)


def clone(rules: list, rule_id: str, taken=()) -> tuple:
    """(nouvelle liste, identifiant de la copie). La copie est insérée juste après l'original, désactivée."""
    rules, out = copy.deepcopy(rules), _is_out(rules)
    i = _index(rules, rule_id)
    if rule_id == LAST_RULE:
        raise RulesError("Cette règle ne peut pas être clonée")
    copy_rule = copy.deepcopy(rules[i])
    base = rule_id[:33]
    new_id, n = f"{base}_copie", 2
    while any(r["id"] == new_id for r in rules) or new_id in taken:
        new_id, n = f"{base}_copie{n}", n + 1
    copy_rule.update(id=new_id, enabled=False, description=(copy_rule["description"] + " (copie)")[:80])
    rules.insert(i + 1, copy_rule)
    return _checked(rules, out), new_id


def reset(rules: list, rule_id: str) -> list:
    """Remet une règle fournie dans son état d'origine, à sa place actuelle ; la rétablit si elle a été supprimée."""
    fresh = provided_rule(rule_id)
    if any(r["id"] == rule_id for r in rules):
        rules = copy.deepcopy(rules)
        rules[_index(rules, rule_id)] = fresh
        return validate_rules(rules)
    return validate_rules(_insert_provided(rules, rule_id))


def missing_provided(rules: list) -> list:
    """Règles fournies que l'administrateur a supprimées."""
    present = {r["id"] for r in rules}
    return [r for r in default_rules() if r["id"] not in present]


def is_modified(rule: dict) -> bool:
    """Règle fournie dont le contenu diffère de l'original (l'activation ne compte pas)."""
    if rule["id"] not in PROVIDED:
        return False
    originals = [next(r for r in default_rules(a) if r["id"] == rule["id"]) for a in ("reject", "quarantine")]
    return not any({**rule, "enabled": True} == {**o, "enabled": True} for o in originals)


def rule_warnings(rule: dict, domains: list | None = None) -> list:
    """Avertissements (non bloquants) sur une règle : réglage légitime mais risqué."""
    out = []
    if rule["disposition"] == "deliver" and rule["id"] not in PROTECTED and rule["id"] not in LOCKED_CONDITIONS:
        blocks = [c["conditions"] if is_group(c) else [c] for c in rule["conditions"]]
        by_sender = [all(c["field"] in ("sender", "from_addr", "env_from", "from_name", "sender_group") for c in block) for block in blocks]
        senders = [c for c in flat_conditions(rule) if c["field"] in ("sender", "from_addr", "env_from", "from_name", "sender_group")]
        if senders and (rule["match"] == "any" or all(by_sender)):
            out.append("Cette règle livre le courrier d'après l'adresse de l'expéditeur, qui se falsifie facilement : "
                       "elle passe avant les règles suivantes, y compris celles qui détectent un programme malveillant. "
                       "La liste sûre, elle, exige que l'expéditeur soit authentifié (SPF ou DMARC).")
    if rule["disposition"] == "discard" and not rule.get("observe"):
        out.append("Cette règle supprime le courrier sans prévenir personne : un message légitime serait perdu sans trace pour son expéditeur. "
                   "Mettez-la d'abord en observation.")
    outside = external_addresses(rule, domains) if domains is not None else []
    if outside:
        out.append(f"Cette règle envoie du courrier hors de vos domaines ({', '.join(outside)}).")
    return out


def folders(rules: list) -> list:
    """Dossiers de quarantaine définis par les règles : [{"id", "name", "user_access"}], sans doublon."""
    seen, out = set(), []
    for rule in rules:
        if rule["disposition"] == "quarantine" and folder_id(rule["folder"]) not in seen:
            seen.add(folder_id(rule["folder"]))
            out.append({"id": folder_id(rule["folder"]), "name": rule["folder"], "user_access": rule["user_access"]})
    return out


def references(rules: list, kind: str) -> dict:
    """{identifiant: [règles]} des listes nommées (kind = « list ») ou des groupes (kind = « group ») utilisés par des règles."""
    out: dict = {}
    for rule in rules:
        for cond in flat_conditions(rule):
            used = cond["op"] == "in_list" if kind == "list" else FIELDS[cond["field"]]["type"] == "group"
            if used and rule["id"] not in out.setdefault(cond["value"], []):
                out[cond["value"]].append(rule["id"])
    return out


# --------------------------------------------------------------------------- description en français

def describe_block(cond: dict, names: dict | None = None) -> str:
    if not is_group(cond):
        return describe_condition(cond, names)
    joiner = " ET " if cond["match"] == "all" else " OU "
    return "(" + joiner.join(describe_condition(c, names) for c in cond["conditions"]) + ")"


def describe_conditions(rule: dict, names: dict | None = None) -> str:
    joiner = " ET " if rule["match"] == "all" else " OU "
    parts = [describe_block(c, names) for c in rule["conditions"]]
    return parts[0][1:-1] if len(parts) == 1 and is_group(rule["conditions"][0]) else joiner.join(parts)


def describe_actions(rule: dict) -> list:
    lines = []
    if rule["explain"]:
        lines.append("Ajouter les en-têtes X-Spambuntu-*.")
    lines += [f"Ajouter l'en-tête {h['name']}: {h['value']}." for h in rule["headers"]]
    if rule.get("remove_headers"):
        lines.append(f"Retirer les en-têtes {', '.join(rule['remove_headers'])}.")
    if rule.get("subject_prefix"):
        lines.append(f"Ajouter « {rule['subject_prefix']} » devant l'objet.")
    if rule.get("banner"):
        lines.append(f"Ajouter la bannière « {rule['banner']} ».")
    if rule.get("strip"):
        lines.append("Retirer toutes les pièces jointes." if rule["strip"] == "all" else f"Retirer les pièces jointes {', '.join(rule['strip'])}.")
    if rule.get("bcc"):
        lines.append(f"Envoyer une copie cachée à {', '.join(rule['bcc'])}.")
    if rule.get("notify"):
        lines.append(f"Prévenir {', '.join(rule['notify'])}.")
    d = rule["disposition"]
    if d == "quarantine":
        who = "accessible à l'utilisateur" if rule["user_access"] else "réservé à l'administrateur"
        lines.append(f"Mettre en quarantaine, dossier [{rule['folder']}] ({who}).")
    elif d == "redirect":
        lines.append(f"Rediriger vers {', '.join(rule['redirect'])}, à la place des destinataires.")
    else:
        text = {"deliver": "Livrer le message sans évaluer les règles suivantes.",
                "tag": "Livrer le message en le marquant (X-Spam: Yes).",
                "reject": "Rejeter le message (refus SMTP définitif).",
                "defer": "Différer le message (refus temporaire).",
                "discard": "Supprimer le message sans prévenir l'expéditeur.",
                "continue": "Poursuivre avec la règle suivante."}[d]
        lines.append(text[:-1] + f" : « {rule['message']} »." if rule.get("message") else text)
    return lines


def _lower(text: str) -> str:
    return text[0].lower() + text[1:] if text[:1].isupper() and not text[1:2].isupper() else text


def describe_rule(rule: dict, names: dict | None = None) -> str:
    """Une phrase : « Si … , alors … »."""
    words = {"all": " et ", "any": " ou "}
    parts = []
    for cond in rule["conditions"]:
        if is_group(cond):
            inner = words[cond["match"]].join(_lower(describe_condition(c, names)) for c in cond["conditions"])
            parts.append(f"({inner})" if len(rule["conditions"]) > 1 else inner)
        else:
            parts.append(_lower(describe_condition(cond, names)))
    actions = [_lower(line.rstrip(".")) for line in describe_actions(rule) if not line.startswith("Ajouter les en-têtes X-Spambuntu")]
    then = ", ".join(actions)
    if rule.get("observe"):
        then = f"seulement compter le message (une fois l'observation terminée : {then})"
    return f"Si {words[rule['match']].join(parts)}, alors {then}."


# --------------------------------------------------------------------------- évaluation (équivalent Python du moteur Lua)

def spam_score(raw: float, th: dict) -> int:
    """Score de spam 0-100 : le seuil de marquage vaut 25, de quarantaine 50, de rejet 100 (interpolation linéaire)."""
    if raw <= 0:
        return 0
    if raw >= th["reject"]:
        return 100
    points = ((0.0, 0.0), (th["tag"], 25.0), (th["quarantine"], 50.0), (th["reject"], 100.0))
    for (x0, y0), (x1, y1) in zip(points, points[1:]):
        if raw < x1:
            return int(y0 + (raw - x0) / (x1 - x0) * (y1 - y0))
    return 100


def class_scores(symbols, raw: float, th: dict) -> dict:
    names = set(symbols)
    out = {"spam": spam_score(raw, th)}
    for cls, signals in all_signals().items():
        total = 0
        for kind, name, points in signals:
            if (kind == "exact" and name in names) or (kind == "contains" and any(name in s for s in names)):
                total += points
        out[cls] = min(100, total)
    return out


def _domains_of(value: str) -> list:
    parts = value.rpartition("@")[2].split(".")
    return [".".join(parts[i:]) for i in range(len(parts) - 1)]


def _alive(limit, now) -> bool:
    return limit is not None and (limit == 0 or not now or now < limit)


def _entry_matches(table: dict, value: str, now) -> bool:
    if not value:
        return False
    return ("@" in value and _alive(table.get(value), now)) or any(_alive(table.get(d), now) for d in _domains_of(value))


def _net_matches(entries, ip, now, limits=None) -> bool:
    for entry in entries:
        net = ipaddress.ip_network(entry, strict=False)
        if net.version == ip.version and ip in net and _alive((limits or {}).get(entry, 0), now):
            return True
    return False


def _parse_ip(text):
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def in_list(entries: list, addrs: list, ip: str, now=None, until: dict | None = None) -> bool:
    until = until or {}
    table = {e: until.get(e, 0) for e in entries}
    named = {e: limit for e, limit in table.items() if "@" in e or _entry_kind(e) == "domain"}
    if any(_entry_matches(named, a, now) for a in addrs):
        return True
    client = _parse_ip(ip) if ip else None
    return client is not None and _net_matches([e for e in table if "@" not in e and _entry_kind(e) == "ip"], client, now, table)


def _aligned(a: str, b: str) -> bool:
    return bool(a) and bool(b) and (a == b or a.endswith("." + b) or b.endswith("." + a))


def _extension(name: str) -> str:
    m = re.search(r"\.([^.\s/\\]+)\s*$", name.lower())
    return m.group(1) if m else ""


def build_context(*, symbols, raw: float, th: dict, lists: dict, mime_from: str = "", env_from: str = "", rcpts=(), ip: str = "", groups: dict | None = None,
                  now: dict | None = None, attachments=(), **more) -> dict:
    """Faits d'un message, tels que les conditions les lisent (mêmes noms que DERIVED et READERS côté Lua)."""
    names, rendered = set(symbols), listcfg.render(lists)
    until, ts = rendered["lists_until"], (now or {}).get("ts")
    mime_from, env_from = (mime_from or "").lower(), (env_from or "").lower()
    from_domain, env_domain = mime_from.rpartition("@")[2], env_from.rpartition("@")[2]
    authenticated = "DMARC_POLICY_ALLOW" in names or ("R_SPF_ALLOW" in names and _aligned(from_domain, env_domain))
    outer = [a for a in attachments if not a.get("inner")]
    exts = []
    for a in attachments:
        ext, real = _extension(a.get("name", "")), a.get("ext", "").lower()
        exts += [e for e in (ext, real if real != ext else "") if e]
    recipients = [r.lower() for r in rcpts if r]
    return {
        "scores": class_scores(names, raw, th), "raw": raw, "symbols": names, "named": rendered["named"], "groups": groups or {},
        "blocklist": in_list(lists["block"], [mime_from, env_from], ip, ts, until.get("block")),
        "safelist": in_list(lists["safe"], [], ip, ts, until.get("safe")) or (authenticated and in_list(lists["safe"], [mime_from], "", ts, until.get("safe"))),
        "dmarc_reject": "DMARC_POLICY_REJECT" in names, "first_contact": bool(names & {"SPAMBUNTU_FIRST_CONTACT", "SPAMBUNTU_SENDER_FIRST_CONTACT"}),
        "senders": [a for a in (mime_from, env_from) if a], "from_addr": [mime_from] if mime_from else [], "env_from": [env_from] if env_from else [],
        "recipients": recipients, "rcpt_count": len(recipients), "ip": ip, "now": now or {},
        "att_count": len(outer), "att_present": bool(outer), "att_max_size": max((a.get("size", 0) for a in outer), default=0), "att_exts": exts,
        "att_names": [a["name"] for a in outer if a.get("name")], "att_types": [a["type"].lower() for a in outer if a.get("type")],
        "headers": {}, "url_hosts": [], "url_count": 0, "size": 0, "languages": [], "looped": False,
        **{k: "" for k in ("from_name", "auth_user", "hostname", "helo", "country", "subject", "body")}, **more,
    }


def _values(cond: dict, ctx: dict) -> list:
    if cond["f"] == "headers":
        return ctx["headers"].get(cond["name"], [])
    value = ctx[cond["f"]]
    return value if isinstance(value, list) else [value] if value else []


def _has_phrase(text: str, phrase: str) -> bool:
    word = lambda c: ord(c) >= 128 or c.isalnum()                              # noqa: E731
    at = text.find(phrase)
    while at >= 0:
        end = at + len(phrase)
        if not (at and word(phrase[0]) and word(text[at - 1])) and not (end < len(text) and word(phrase[-1]) and word(text[end])):
            return True
        at = text.find(phrase, at + 1)
    return False


# Contenu sensible : mêmes algorithmes que dans rules_lib.lua (recherche sur le texte aux espaces réduits).
IBAN_LENGTH = dict(AD=24, AE=23, AL=28, AT=20, AZ=28, BA=20, BE=16, BG=22, BH=22, BR=29, BY=28, CH=21, CR=22, CY=28, CZ=24, DE=22, DK=18, DO=28, EE=20, EG=29,
                   ES=24, FI=18, FO=18, FR=27, GB=22, GE=22, GI=23, GL=18, GR=27, GT=28, HR=21, HU=28, IE=22, IL=23, IQ=23, IS=26, IT=27, JO=30, KW=30, KZ=20,
                   LB=28, LC=32, LI=21, LT=20, LU=20, LV=21, LY=25, MC=27, MD=24, ME=22, MK=19, MR=27, MT=31, MU=30, NL=18, NO=15, PK=24, PL=28, PS=29, PT=25,
                   QA=29, RO=24, RS=22, SA=24, SC=31, SD=18, SE=24, SI=19, SK=24, SM=27, ST=25, SV=28, TN=24, TR=26, UA=29, VA=22, VG=24, XK=20)


def _collect(text: str, at: int, count: int, allowed: str):
    out, gap = "", False
    while len(out) < count:
        c = text[at:at + 1]
        if c and c in allowed:
            out, gap = out + c, False
        elif not gap and out and c and c in " -.":
            gap = True
        else:
            return None, at
        at += 1
    return out, at


def iban_ok(value: str) -> bool:
    return int("".join(str(int(c, 36)) for c in value[4:] + value[:4])) % 97 == 1


def luhn_ok(value: str) -> bool:
    total = sum(int(c) if i % 2 == 0 else sum(divmod(int(c) * 2, 10)) for i, c in enumerate(reversed(value)))
    return total % 10 == 0 and len(set(value)) > 1


def nir_ok(value: str) -> bool:
    m = re.fullmatch(r"([12378][0-9]{2})([0-9]{2})([0-9]{2}|2[AB])([0-9]{6})([0-9]{2})", value)
    if not m or m[4][3:] == "000":
        return False
    month = int(m[2])
    if not (1 <= month <= 12 or month == 20 or 30 <= month <= 42 or month >= 50):
        return False
    return 97 - int(m[1] + m[2] + {"2A": "19", "2B": "18"}.get(m[3], m[3]) + m[4]) % 97 == int(m[5])


def _card_lengths(head: str) -> tuple:
    n2, n3, n4 = int(head[:2]), int(head[:3]), int(head)
    if head[0] == "4":
        return (19, 16, 13)
    if 51 <= n2 <= 55 or 2221 <= n4 <= 2720 or n4 == 6011 or n2 == 65 or 644 <= n3 <= 649 or 3528 <= n4 <= 3589:
        return (16,)
    return (15,) if n2 in (34, 37) else (14,) if n2 in (36, 38) or 300 <= n3 <= 305 else ()


def count_sensitive(kind: str, text: str, pattern: str = "") -> int:
    """Nombre de valeurs différentes d'un type de contenu sensible."""
    digits, alnum = "0123456789", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    free = lambda i: not (0 <= i < len(text) and text[i] in alnum)               # noqa: E731
    found = set()
    if kind == "custom":
        return min(1000, len({m.group(0) for m in re.finditer(pattern, text, re.I)})) if pattern else 0
    starts = {"iban": r"(?=[A-Za-z]{2}[0-9]{2})", "card": r"(?=[2-6])", "nir": r"(?=[12378])"}[kind]
    for m in re.finditer(starts, text):
        at = m.start()
        if not free(at - 1):
            continue
        if kind == "iban":
            sizes, allowed, test = (IBAN_LENGTH.get(text[at:at + 2].upper(), 0),), alnum, iban_ok
        elif kind == "nir":
            sizes, allowed, test = (15,), digits + "ABab", nir_ok
        else:
            head, _ = _collect(text, at, 4, digits)
            sizes, allowed, test = _card_lengths(head) if head else (), digits, luhn_ok
        for size in sizes:
            value, end = _collect(text, at, size, allowed) if size else (None, at)
            if value and free(end) and test(value.upper()):
                found.add(value.upper())
                break
    return min(1000, len(found))


def _check(c: dict, ctx: dict) -> bool:
    kind, neg, now = c["t"], c.get("neg", False), ctx["now"].get("ts")
    if kind == "num":
        value = ctx["scores"][c["f"]] if c["f"] in ctx["scores"] else ctx[c["f"]]
        return value >= c["v"] if c["op"] == ">=" else value <= c["v"] if c["op"] == "<=" else value == c["v"]
    if kind == "bool":
        return bool(ctx[c["f"]]) == c["v"]
    if kind == "sym":
        if c.get("known") and not ctx["symbols"] & set(c["known"]):
            return False
        return (any(n in ctx["symbols"] for n in c["any"]) or any(t in n for t in c["has"] for n in ctx["symbols"])) != neg
    if kind == "text":
        op, want, values = c["op"], c["v"], _values(c, ctx)
        if op == "exists":
            return bool(values) != neg
        if op == "in_list":
            named = ctx["named"].get(want)
            if named is None:
                return False
            if named["kind"] == "words":
                texts, alive = [fields.fold(v) for v in values], [w for w, limit in named["e"].items() if _alive(limit, now)]
                return any(_has_phrase(t, w) for t in texts for w in alive) != neg
            return any(_entry_matches(named["e"], v.lower(), now) for v in values) != neg
        if op == "regex":
            return any(re.search(want, fields.squeeze(v), re.I) for v in values) != neg
        test = {"contains": lambda v: want in v, "equals": lambda v: v == want, "starts_with": lambda v: v.startswith(want), "ends_with": lambda v: v.endswith(want)}[op]
        return any(test(fields.fold(v)) for v in values) != neg
    if kind == "set":
        values = _values(c, ctx)
        return False if c.get("known") and not values else any(v in c["v"] for v in values) != neg
    if kind == "ip":
        ip, named = _parse_ip(ctx["ip"]), ctx["named"].get(c["v"], {}).get("e") if c["op"] == "in_list" else None
        if ip is None or (c["op"] == "in_list" and named is None):
            return False
        return _net_matches(c["v"] if named is None else named, ip, now, named) != neg
    if kind == "group":
        members = ctx["groups"].get(c["v"])
        return False if members is None else in_list(list(members), ctx[c["f"]], "") != neg
    if kind == "time":
        day, minute, start, end = ctx["now"].get("day"), ctx["now"].get("minute"), c["from"], c["to"]
        if day is None:
            return False
        if start == end:
            hit = day in c["days"]
        elif start < end:
            hit = day in c["days"] and start <= minute < end
        else:
            hit = (day in c["days"] and minute >= start) or ((day + 5) % 7 + 1 in c["days"] and minute < end)
        return hit != neg
    text = fields.squeeze(ctx["subject"] + "\n" + ctx["body"])
    return (sum(count_sensitive(k, text, c["re"]) for k in c["kinds"]) >= c["min"]) != neg


def condition_matches(cond: dict, ctx: dict) -> bool:
    """Condition validée (ou bloc de conditions) : vraie pour ce message ?"""
    if is_group(cond):
        results = (condition_matches(c, ctx) for c in cond["conditions"])
        return any(results) if cond["match"] == "any" else all(results)
    return _check(fields.compile_condition(cond), ctx)


def evaluate(rules: list, ctx: dict) -> dict:
    """{"matched": [règles satisfaites, dans l'ordre], "watched": [règles en observation], "final": règle qui décide (ou None)}."""
    matched, watched, final = [], [], None
    for rule in rules:
        if not rule["enabled"] or (rule["disposition"] == "redirect" and ctx.get("looped")):
            continue
        results = (condition_matches(c, ctx) for c in rule["conditions"])
        if not (all(results) if rule["match"] == "all" else any(results)):
            continue
        if rule.get("observe"):
            watched.append(rule)
            continue
        matched.append(rule)
        if rule["disposition"] != "continue":
            final = rule
            break
    return {"matched": matched, "watched": watched, "final": final}


# --------------------------------------------------------------------------- rendu pour Rspamd

def ascii_text(text: str) -> str:
    """Réponse SMTP : ASCII seulement, accents retirés."""
    text = re.sub(r"«\s*|\s*»", '"', text).replace("’", "'").replace("œ", "oe").replace("Œ", "OE")
    return " ".join(unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode().split())


def compile_rule(rule: dict) -> dict:
    """Règle telle que le moteur Lua la lit : conditions traduites, réglages facultatifs seulement s'ils servent."""
    conditions = [{"m": c["match"], "c": [fields.compile_condition(x) for x in c["conditions"]]} if is_group(c) else fields.compile_condition(c)
                  for c in rule["conditions"]]
    out = {"id": rule["id"], "match": rule["match"], "conditions": conditions, "disposition": rule["disposition"],
           "folder": folder_id(rule["folder"]) if rule["disposition"] == "quarantine" else "",
           "access": "user" if rule["user_access"] else "admin", "headers": rule["headers"], "explain": rule["explain"]}
    for key, name in (("observe", "observe"), ("redirect", "redirect"), ("bcc", "bcc"), ("subject_prefix", "prefix"), ("banner", "banner"),
                      ("strip", "strip"), ("remove_headers", "remove_headers")):
        if rule.get(key):
            out[name] = rule[key]
    if rule.get("message"):
        out["message"] = ascii_text(rule["message"])
    return out


@functools.lru_cache(maxsize=1)
def _tables() -> dict:
    return {"fold": fields.FOLD, "clean": fields.CLEAN}


def render(rules: list, lists: dict, thresholds: dict, quarantine_enabled: bool, outbound=()) -> dict:
    """Configuration lue par le moteur Lua (/etc/rspamd/local.d/spambuntu-rules.json). `rules` et `outbound` ne contiennent que les règles
    actives (ou en observation) ; `off` et `off_out`, les règles désactivées, ne servent qu'à la page « Tester les règles »."""
    signals = {cls: [{"kind": k, "name": n, "points": p} for k, n, p in items] for cls, items in all_signals().items()}
    return {"enabled": True, "quarantine_enabled": quarantine_enabled, "thresholds": thresholds, "signals": signals, **listcfg.render(lists),
            "rules": [compile_rule(r) for r in rules if r["enabled"]], "off": [compile_rule(r) for r in rules if not r["enabled"]],
            "outbound": [compile_rule(r) for r in outbound if r["enabled"]], "off_out": [compile_rule(r) for r in outbound if not r["enabled"]],
            "internal": [compile_rule(r) for r in INTERNAL_RULES], **_tables()}


__all__ = ["MAX_LIST", "OPS", "OP_LABELS", "SYMBOL_RE", "TEXT_VALUE_RE", "RulesError", "validate_list", "validate_lists", "_number"]
