"""Retrait après livraison : faut-il l'avis de l'administrateur quand un moteur reconnaît un danger trop tard ? (mail/spambuntu_recall.py)"""
from __future__ import annotations

from spambuntu_config import Plan, as_bool, merge_defaults

NAME, TITLE = "recall", "Retrait après livraison"
DEFAULTS = {"auto": False}          # non : l'administrateur décide, message par message


def validate(raw):
    cfg = merge_defaults(raw, DEFAULTS, TITLE)
    as_bool(cfg["auto"], "Retrait automatique")
    return cfg


def render(cfg, ctx):
    return Plan()
