"""Nœuds Boîtes appairés : tables de Postfix tirées de ce que l'administrateur a accordé (mail/spambuntu_nodes.py). Aucun réglage ici :
la page « Nœuds Boîtes » passe par le programme root spambuntu-nodes. Sans nœud appairé, la section ne produit rien."""
from __future__ import annotations

import spambuntu_nodes as nodes
from spambuntu_config import ConfigError, File, Plan, merge_defaults

NAME, TITLE, ORDER = "nodes", "Nœuds Boîtes", 36
DEFAULTS: dict = {}
MANAGED = (nodes.RECIPIENTS, nodes.DOMAINS, nodes.STRIP, nodes.CLIENTS, *(nodes.senders_path(n) for n in range(1, nodes.MAX_NODES + 1)))


def validate(raw):
    return merge_defaults(raw, DEFAULTS, TITLE)


def render(cfg, ctx):
    try:
        state = nodes.load_state()
    except nodes.NodesError as exc:                 # jamais ignoré : l'adresse du nœud resterait de confiance sans sa restriction
        raise ConfigError(str(exc)) from None
    if not state["used"]:
        return Plan()
    return Plan(files={path: File(text) for path, text in nodes.tables(ctx.mail, state).items()}, postconf=nodes.class_settings(state))
