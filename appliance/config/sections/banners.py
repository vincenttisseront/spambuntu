"""Bannières d'avertissement, préfixe d'objet et mention légale. Rendu par la section « links » (même service, même passage)."""
import re
import sys
from pathlib import Path

from spambuntu_config import ConfigError, Plan, as_bool, as_choice, as_domain, as_email, as_int, as_list, as_text, merge_defaults

sys.path.append(str(Path(__file__).resolve().parents[2] / "links"))
import spambuntu_banners as bn  # noqa: E402

NAME, TITLE = "banners", "Bannières"
DEFAULTS = {
    "enabled": False,
    "language": "fr",                                    # fr, en ou both
    "banners": bn.default_banners(),                     # ordre = priorité : la première qui s'applique est la seule affichée
    "report_button": False,
    "learning_days": 14,                                 # « premier contact » : période d'apprentissage après l'installation
    "exclude_senders": [], "exclude_recipients": [], "apply_domains": [],
    "prefix_enabled": False, "prefix": "[EXTERNE]",
    "disclaimers": [],                                   # [{"domain": "exemple.fr" ou "*", "text": "...", "enabled": true}]
}
KEYS = {"id", "enabled", "trigger", "values", "fill", "border", "ink", "title_fr", "text_fr", "title_en", "text_en"}
VALUE_TRIGGERS = ("symbols", "senders", "recipients")


def as_target(value, label: str) -> str:
    return as_email(value, label) if isinstance(value, str) and "@" in value.strip().lstrip("@") else as_domain(str(value).strip().lstrip("@"), label)


def as_symbol(value, label: str) -> str:
    return as_text(str(value).strip().upper(), label, max_len=64, empty=False, pattern=r"[A-Z][A-Z0-9_]{2,63}")


def validate_banner(raw) -> dict:
    if not isinstance(raw, dict) or set(raw) - KEYS:
        raise ConfigError("Bannière mal formée")
    ident = as_text(raw.get("id", ""), "Identifiant de la bannière", max_len=31, empty=False, pattern=r"[a-z][a-z0-9_]{1,30}")
    label = f"Bannière « {ident} »"
    out = {"id": ident, "enabled": as_bool(raw.get("enabled", True), label), "trigger": as_choice(raw.get("trigger"), label, bn.TRIGGERS)}
    item = as_symbol if out["trigger"] == "symbols" else as_target
    out["values"] = as_list(raw.get("values", []), label, item, max_items=200) if out["trigger"] in VALUE_TRIGGERS else []
    if out["trigger"] in VALUE_TRIGGERS and out["enabled"] and not out["values"]:
        raise ConfigError(f"{label} : indiquez au moins une valeur pour la condition « {bn.TRIGGERS[out['trigger']][0]} »")
    for key in ("fill", "border", "ink"):
        out[key] = as_text(str(raw.get(key, "")).lower(), f"{label}, couleur", max_len=7, empty=False, pattern=r"#[0-9a-f]{6}")
    for lang in ("fr", "en"):
        out[f"title_{lang}"] = as_text(raw.get(f"title_{lang}", ""), f"{label}, titre", max_len=80)
        out[f"text_{lang}"] = as_text(raw.get(f"text_{lang}", ""), f"{label}, texte", max_len=600)
    if not out["title_fr"] and not out["text_fr"]:
        raise ConfigError(f"{label} : écrivez un titre ou un texte en français")
    return out


def validate_disclaimer(raw) -> dict:
    if not isinstance(raw, dict) or set(raw) - {"domain", "text", "enabled"}:
        raise ConfigError("Mention légale mal formée")
    domain = "*" if raw.get("domain") == "*" else as_domain(raw.get("domain", ""), "Mention légale")
    text = raw.get("text", "")
    if not isinstance(text, str) or len(text) > 4000 or re.search(r"[\x00-\x08\x0b-\x1f\x7f]", text.replace("\r\n", "\n")):
        raise ConfigError("Mention légale : 4000 caractères au plus")
    text = text.replace("\r\n", "\n").strip()
    if not text:
        raise ConfigError(f"Mention légale de {'tous les domaines' if domain == '*' else domain} : le texte est vide")
    return {"domain": domain, "text": text, "enabled": as_bool(raw.get("enabled", True), "Mention légale")}


def validate(raw):
    cfg = merge_defaults(raw, DEFAULTS, TITLE)
    for key, label in (("enabled", "Bannières"), ("report_button", "Bouton « Signaler »"), ("prefix_enabled", "Préfixe d'objet")):
        as_bool(cfg[key], label)
    as_choice(cfg["language"], "Langue", ("fr", "en", "both"))
    if not isinstance(cfg["banners"], list) or len(cfg["banners"]) > 30:
        raise ConfigError("Bannières : 30 au plus")
    cfg["banners"] = [validate_banner(b) for b in cfg["banners"]]
    ids = [b["id"] for b in cfg["banners"]]
    if len(set(ids)) != len(ids):
        raise ConfigError("Deux bannières portent le même identifiant")
    cfg["learning_days"] = as_int(cfg["learning_days"], "Période d'apprentissage", 0, 90)
    for key, label in (("exclude_senders", "Expéditeurs exclus"), ("exclude_recipients", "Destinataires exclus"), ("apply_domains", "Destinataires concernés")):
        cfg[key] = as_list(cfg[key], label, as_target)
    cfg["prefix"] = as_text(cfg["prefix"], "Préfixe d'objet", max_len=40)
    if cfg["prefix_enabled"] and not cfg["prefix"]:
        raise ConfigError("Préfixe d'objet : écrivez le texte à ajouter")
    if not isinstance(cfg["disclaimers"], list) or len(cfg["disclaimers"]) > 200:
        raise ConfigError("Mentions légales : 200 au plus")
    cfg["disclaimers"] = [validate_disclaimer(d) for d in cfg["disclaimers"]]
    domains = [d["domain"] for d in cfg["disclaimers"]]
    if len(set(domains)) != len(domains):
        raise ConfigError("Un domaine n'a qu'une mention légale")
    return cfg


def render(cfg, ctx):
    return Plan()                                        # la section « links » écrit la configuration du service
