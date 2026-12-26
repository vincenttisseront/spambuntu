"""Nœuds Boîtes appairés : tables de Postfix tirées de ce que l'administrateur a accordé (mail/spambuntu_nodes.py). Aucun réglage ici :
la page « Nœuds Boîtes » passe par le programme root spambuntu-nodes. Sans nœud appairé, la section ne produit rien."""
from __future__ import annotations

import json

import spambuntu_config as config
import spambuntu_nodes as nodes
from spambuntu_config import ConfigError, File, Plan, merge_defaults

NAME, TITLE, ORDER = "nodes", "Nœuds Boîtes", 36
DEFAULTS: dict = {}
INTERNAL = "/etc/rspamd/local.d/spambuntu-internal.json"       # lu par internal_lib.lua : d'où vient le courrier entre boîtes
SERVED = "/etc/spambuntu-nodes/served.json"                    # lu par le service des nœuds
MANAGED = (INTERNAL, SERVED, nodes.RECIPIENTS, nodes.DOMAINS, nodes.STRIP, nodes.CLIENTS, *(nodes.senders_path(n) for n in range(1, nodes.MAX_NODES + 1)))


def validate(raw):
    return merge_defaults(raw, DEFAULTS, TITLE)


def render(cfg, ctx):
    try:
        state = nodes.load_state()
    except nodes.NodesError as exc:                 # jamais ignoré : l'adresse du nœud resterait de confiance sans sa restriction
        raise ConfigError(str(exc)) from None
    if not state["used"]:
        return Plan()
    smtp = ctx.sections.get("smtp")
    shared = [d["name"] for d in ctx.mail["domains"] if smtp and len(config.get("smtp").servers_of(d, smtp)) > 1]
    files = {path: File(text) for path, text in nodes.tables(ctx.mail, state).items()}
    files[SERVED] = File(json.dumps(nodes.returned(ctx.mail, state, shared)) + "\n", 0o640, f"root:{nodes.ACCOUNT}")
    files[INTERNAL] = File(json.dumps({"nodes": [{"address": a, "domains": d} for a, d in nodes.signing_limits(ctx.mail, state).items()]}) + "\n")
    return Plan(files=files, postconf=nodes.class_settings(state))
