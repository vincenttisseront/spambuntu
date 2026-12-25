"""Menaces : durée de conservation, regroupement en campagnes, délai d'analyse laissé aux moteurs."""
from __future__ import annotations

from spambuntu_config import ConfigError, File, Plan, as_bool, as_int, merge_defaults

NAME, TITLE = "threats", "Menaces"
DEFAULTS = {
    "messages_days": 90,            # métadonnées des messages (journal, fiches, campagnes)
    "aggregates_days": 400,         # totaux horaires (graphiques, tendances)
    "campaign_window_days": 14,     # un message rejoint une campagne active depuis moins de N jours
    "campaign_min": 3,              # messages à partir desquels un groupe est montré comme une campagne
    "campaign_similarity": 60,      # ressemblance minimale, en pour cent
    "keep_subjects": True,          # objet anonymisé des campagnes, pour les reconnaître
}
WORKER, PROXY = "/etc/rspamd/local.d/worker-normal.inc", "/etc/rspamd/local.d/worker-proxy.inc"
MANAGED = (WORKER, PROXY)
# Rspamd abandonne l'analyse d'un message après 8 s par défaut, SANS évaluer les règles de filtrage : un serveur d'IA ou un
# sandbox lent suffisait à livrer un message dangereux. Les moteurs se partagent donc un budget plus court (budget_lib.lua : 150 s),
# et le reste revient aux règles, à la rétention et à la réécriture. Postfix, lui, attend le milter 300 s.
# Le délai du proxy se règle dans « upstream » : ailleurs, Rspamd garde 120 s, puis recommence l'analyse depuis le début.
TASK_TIMEOUT, PROXY_TIMEOUT = 200, 230


def validate(raw):
    cfg = merge_defaults(raw, DEFAULTS, TITLE)
    cfg["messages_days"] = as_int(cfg["messages_days"], "Conservation des messages", 7, 366)
    cfg["aggregates_days"] = as_int(cfg["aggregates_days"], "Conservation des totaux", 30, 1830)
    cfg["campaign_window_days"] = as_int(cfg["campaign_window_days"], "Durée d'une campagne", 1, 60)
    cfg["campaign_min"] = as_int(cfg["campaign_min"], "Taille minimale d'une campagne", 2, 100)
    cfg["campaign_similarity"] = as_int(cfg["campaign_similarity"], "Ressemblance", 40, 95)
    as_bool(cfg["keep_subjects"], "Conserver l'objet anonymisé")
    if cfg["aggregates_days"] < cfg["messages_days"]:
        raise ConfigError("Les totaux doivent être conservés au moins aussi longtemps que les messages")
    if cfg["campaign_window_days"] > cfg["messages_days"]:
        raise ConfigError("Une campagne ne peut pas durer plus longtemps que la conservation des messages")
    return cfg


def render(cfg, ctx):
    note = "# Géré par Spambuntu (section « threats ») : ne pas modifier\n"
    return Plan(files={WORKER: File(note + f"task_timeout = {TASK_TIMEOUT}s;\n"), PROXY: File(note + f"timeout = {PROXY_TIMEOUT}s;\nupstream \"local\" {{\n  timeout = {PROXY_TIMEOUT}s;\n}}\n")})
