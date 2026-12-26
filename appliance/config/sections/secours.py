"""Passerelle de secours : contrôle des destinataires d'après les listes de la principale, et aucun réseau de confiance (mail/spambuntu_secours.py).
Aucun réglage ici : tout vient de l'appairage. Sur la principale, et sans appairage, la section ne produit rien."""
from __future__ import annotations

import spambuntu_secours as secours
from spambuntu_config import ConfigError, File, Plan, merge_defaults

NAME, TITLE, ORDER = "secours", "Passerelle de secours", 95          # après toutes les autres : elle complète ce que « smtp » a décidé
DEFAULTS: dict = {}
MANAGED = (secours.KNOWN, secours.NODE, secours.SEEN, secours.CLOSED, secours.STRIP, secours.REFUSED)


def validate(raw):
    return merge_defaults(raw, DEFAULTS, TITLE)


def render(cfg, ctx):
    try:
        if secours.load_state()["role"] != "secours":
            return Plan()
        files = {path: File(text) for path, text in secours.tables(ctx.mail, ctx.sections["smtp"]).items()}
        wanted = secours.restrictions(ctx.postconf["smtpd_recipient_restrictions"])
    except secours.SecoursError as exc:                     # jamais ignoré : elle accepterait des destinataires que la principale refuse
        raise ConfigError(str(exc)) from None
    # Même si mail.json a été modifié à la main : personne n'envoie vers l'extérieur par une passerelle de secours.
    classes = [c for c in (ctx.postconf.get("smtpd_restriction_classes", ""), secours.VALID if secours.VALID in wanted else "") if c]
    return Plan(files=files, postconf={"mynetworks": "127.0.0.0/8, [::1]/128", "relay_recipient_maps": "", **wanted, "smtpd_relay_restrictions": "permit_mynetworks, reject_unauth_destination",
                                       "smtpd_restriction_classes": ", ".join(classes)})
