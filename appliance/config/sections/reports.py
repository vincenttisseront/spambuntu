"""Signalements : adresse dédiée, contrôle des auteurs, réponse au signalant, conservation."""
from __future__ import annotations

import json
import re

from spambuntu_config import ConfigError, File, Plan, as_bool, as_email, as_int, as_list, merge_defaults

NAME, TITLE = "reports", "Signalements"
RSPAMD_FILE = "/etc/rspamd/local.d/spambuntu-reports.json"
MANAGED = (RSPAMD_FILE,)
TRANSPORT = "spambuntu-reports"
DEFAULTS = {
    "addresses": [],                # adresses de signalement reçues par la passerelle ; vide : désactivé
    "accept_external": False,       # accepter aussi les signalements de l'extérieur (jamais d'effet automatique ni de réponse)
    "max_per_sender_hour": 20,
    "max_per_hour": 300,
    "auto_analyze": True,           # nouvelle analyse par les moteurs, et par l'IA si elle est activée
    "learn": True,                  # la décision entraîne le filtre bayésien
    "keep_days": 30,                # conservation du contenu signalé
    "reply_enabled": True,          # réponse au signalant, une fois la décision prise
    "reply_from": "",               # expéditeur ; vide : securite@<premier domaine>
    "reply_phishing": "Bonjour,\n\nMerci pour votre signalement du {date}. Le message « {objet} » est bien une tentative d'hameçonnage : supprimez-le et ne répondez pas à son expéditeur.\nSi vous avez cliqué sur un lien, ouvert une pièce jointe ou saisi un mot de passe, prévenez tout de suite votre service informatique.\n\nL'équipe sécurité",
    "reply_spam": "Bonjour,\n\nMerci pour votre signalement du {date}. Le message « {objet} » est du courrier indésirable, sans danger particulier. Vous pouvez le supprimer ; les messages semblables seront mieux filtrés.\n\nL'équipe sécurité",
    "reply_legitimate": "Bonjour,\n\nMerci pour votre signalement du {date}. Après vérification, le message « {objet} » est légitime : vous pouvez y donner suite normalement.\nEn cas de doute, continuez à nous signaler les messages suspects.\n\nL'équipe sécurité",
}
TEMPLATES = ("reply_phishing", "reply_spam", "reply_legitimate")


def _template(value, label: str) -> str:
    """Texte de plusieurs lignes : ne sert que de corps de message, jamais dans un fichier de configuration."""
    if not isinstance(value, str) or len(value) > 3000:
        raise ConfigError(f"{label} : 3000 caractères au plus")
    value = value.replace("\r\n", "\n").strip()
    if not value or re.search(r"[\x00-\x08\x0b-\x1f\x7f]", value):
        raise ConfigError(f"{label} : texte obligatoire, sans caractère de contrôle")
    unknown = set(re.findall(r"\{([^{}]*)\}", value)) - {"date", "objet", "expediteur"}
    if unknown or "{" in re.sub(r"\{(?:date|objet|expediteur)\}", "", value):
        raise ConfigError(f"{label} : seuls {{date}}, {{objet}} et {{expediteur}} sont remplacés")
    return value


def validate(raw):
    cfg = merge_defaults(raw, DEFAULTS, TITLE)
    cfg["addresses"] = as_list(cfg["addresses"], "Adresse de signalement", as_email, max_items=10)
    for key, label in (("accept_external", "Signalements extérieurs"), ("auto_analyze", "Analyse automatique"), ("learn", "Apprentissage"), ("reply_enabled", "Réponse au signalant")):
        as_bool(cfg[key], label)
    cfg["max_per_sender_hour"] = as_int(cfg["max_per_sender_hour"], "Signalements par personne et par heure", 1, 500)
    cfg["max_per_hour"] = as_int(cfg["max_per_hour"], "Signalements par heure", 10, 10000)
    cfg["keep_days"] = as_int(cfg["keep_days"], "Conservation", 1, 365)
    cfg["reply_from"] = as_email(cfg["reply_from"], "Expéditeur des réponses") if cfg["reply_from"] else ""
    for key, label in zip(TEMPLATES, ("Réponse « hameçonnage »", "Réponse « spam »", "Réponse « légitime »"), strict=True):
        cfg[key] = _template(cfg[key], label)
    return cfg


def render(cfg, ctx):
    # Une adresse dont le domaine n'est plus protégé est ignorée : elle ne doit pas empêcher de retirer ce domaine.
    addresses = [a for a in cfg["addresses"] if a.rpartition("@")[2] in ctx.domains]
    if not addresses:
        return Plan()
    conf = {"addresses": addresses, "accept_external": cfg["accept_external"], "domains": ctx.domains}
    return Plan(
        files={RSPAMD_FILE: File(json.dumps(conf, indent=2) + "\n")},
        # Le programme reçoit le message sur son entrée standard, sous un compte sans droit : il ne fait que le déposer.
        master={f"{TRANSPORT}/unix": f"{TRANSPORT} unix - n n - 2 pipe flags=Rq user=spambuntu-reports argv=/usr/local/sbin/spambuntu-reports receive --sender=${{sender}} --recipient=${{recipient}}"},
        transport={address: f"{TRANSPORT}:" for address in addresses},
        postconf={f"{TRANSPORT}_destination_recipient_limit": "1"},
    )
