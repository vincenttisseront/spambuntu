"""Bannières d'avertissement, préfixe d'objet et mention légale : choix et rendu. Aucune dépendance au service.

Le HTML d'un courriel n'est pas celui d'une page : tableau, styles en ligne et attributs `bgcolor` pour Outlook, `!important`
pour qu'une feuille de style du message ne puisse pas masquer l'avertissement, entités numériques pour ne dépendre d'aucun encodage.
"""
from __future__ import annotations

import html
import re
import unicodedata

TRIGGERS = {   # condition : (libellé, aide)
    "impostor": ("Usurpation possible", "Nom d'un dirigeant, domaine imitateur ou adresse trompeuse (page Identité, analyse IA)"),
    "payment": ("Demande de paiement ou d'identifiants", "Relevée par l'analyse IA (virement, cartes cadeaux, mot de passe), ou IBAN différent de ceux du correspondant"),
    "link": ("Lien suspect", "Un lien du message est jugé suspect (page Liens, mode actif)"),
    "auth_fail": ("Échec d'authentification", "Le message ne prouve pas qu'il vient du domaine affiché (SPF, DKIM, DMARC)"),
    "spam": ("Message marqué indésirable", "Une règle a marqué le message (X-Spam: Yes) sans le retenir"),
    "new_domain": ("Domaine récent", "Le domaine de l'expéditeur a été enregistré récemment"),
    "first_contact": ("Premier contact", "Aucun des destinataires n'a encore reçu de message de cet expéditeur"),
    "external": ("Expéditeur externe", "Le message vient de l'extérieur de l'organisation"),
    "symbols": ("Règle Rspamd déclenchée", "L'une des règles indiquées est déclenchée"),
    "senders": ("Expéditeur précis", "L'expéditeur est l'une des adresses ou l'un des domaines indiqués"),
    "recipients": ("Destinataire précis", "Un destinataire est l'une des adresses ou l'un des domaines indiqués"),
    "rule": ("À la demande d'une règle", "La bannière est ajoutée seulement par une règle de filtrage qui la désigne"),
}
SYMBOLS = {
    "impostor": ("SPAMBUNTU_VIP_SPOOF", "SPAMBUNTU_LOOKALIKE", "SPAMBUNTU_IDN_HOMOGLYPH", "SPAMBUNTU_BRAND_IN_DOMAIN", "SPOOF_DISPLAY_NAME", "SPOOF_REPLYTO",
                 "SPAMBUNTU_AI_IMPERSONATION", "SPAMBUNTU_AI_BEC", "SPAMBUNTU_SENDER_THREAD_LOOKALIKE", "SPAMBUNTU_SENDER_THREAD_NAME"),
    "payment": ("SPAMBUNTU_AI_PAYMENT", "SPAMBUNTU_AI_CREDENTIALS", "SPAMBUNTU_AI_GIFT_CARDS", "SPAMBUNTU_AI_INVOICE_CHANGE",
                "SPAMBUNTU_SENDER_NEW_IBAN", "SPAMBUNTU_SENDER_IBAN_LOOKALIKE"),
    "link": ("SPAMBUNTU_URL_SUSPICIOUS", "SPAMBUNTU_URL_MALICIOUS", "SPAMBUNTU_URL_MALWARE"),
    "auth_fail": ("DMARC_POLICY_REJECT", "DMARC_POLICY_QUARANTINE", "DMARC_POLICY_SOFTFAIL", "SPAMBUNTU_AUTH_FAIL"),
}
LEVELS = {   # couleurs proposées : (fond, bordure, texte)
    "danger": ("#fef2f2", "#b91c1c", "#450a0a"), "warning": ("#fffbeb", "#b45309", "#451a03"),
    "info": ("#eff6ff", "#1d4ed8", "#172554"), "neutral": ("#f8fafc", "#475569", "#0f172a"),
}
REPORT_LABEL = {"fr": "Signaler ce message", "en": "Report this message"}


def _banner(ident, trigger, level, fr, en, enabled=True) -> dict:
    fill, border, ink = LEVELS[level]
    return {"id": ident, "enabled": enabled, "trigger": trigger, "values": [], "fill": fill, "border": border, "ink": ink,
            "title_fr": fr[0], "text_fr": fr[1], "title_en": en[0], "text_en": en[1]}


def default_banners() -> list:
    """Bannières fournies, de la plus grave à la moins grave : l'ordre de la liste est la priorité."""
    return [
        _banner("usurpation", "impostor", "danger", ("Expéditeur suspect", "Le nom affiché ou le domaine imite une personne ou une société que vous connaissez. L'adresse réelle est {adresse}. Ne répondez pas : vérifiez par téléphone."),
                ("Suspicious sender", "The display name or domain imitates a person or company you know. The real address is {adresse}. Do not reply: check by phone.")),
        _banner("paiement", "payment", "danger", ("Demande sensible", "Ce message semble demander un paiement, un changement de coordonnées bancaires ou des identifiants. Vérifiez auprès de l'expéditeur par un autre moyen avant d'agir."),
                ("Sensitive request", "This message appears to ask for a payment, a change of bank details or credentials. Check with the sender by another channel before acting.")),
        _banner("lien", "link", "danger", ("Lien suspect", "Un lien de ce message paraît trompeur. Ne l'ouvrez pas et ne saisissez aucun mot de passe."),
                ("Suspicious link", "A link in this message looks deceptive. Do not open it and do not enter any password.")),
        _banner("authentification", "auth_fail", "warning", ("Expéditeur non vérifié", "Rien ne prouve que ce message vient bien de {domaine}. Méfiez-vous des liens et des pièces jointes."),
                ("Unverified sender", "Nothing proves that this message really comes from {domaine}. Be careful with links and attachments.")),
        _banner("indesirable", "spam", "warning", ("Probablement indésirable", "Ce message ressemble à du courrier indésirable."), ("Probably unwanted", "This message looks like junk mail.")),
        _banner("domaine_recent", "new_domain", "warning", ("Domaine récent", "Le domaine {domaine} existe depuis peu. Les campagnes d'hameçonnage utilisent souvent des domaines neufs."),
                ("Recently created domain", "The domain {domaine} was registered recently. Phishing campaigns often use brand-new domains.")),
        _banner("premier_contact", "first_contact", "info", ("Premier message de cet expéditeur", "Vous n'avez encore jamais reçu de message de {adresse}."),
                ("First message from this sender", "You have never received a message from {adresse} before.")),
        _banner("externe", "external", "neutral", ("Expéditeur externe", "Ce message vient de l'extérieur de votre organisation."),
                ("External sender", "This message comes from outside your organisation.")),
    ]


# --------------------------------------------------------------------------- choix

def listed(address: str, entries) -> bool:
    """`entries` : adresses complètes ou domaines (avec leurs sous-domaines)."""
    address = address.lower()
    domain = address.rsplit("@", 1)[-1]
    return any(address == e or "@" not in e and (domain == e or domain.endswith("." + e)) for e in entries)


def matches(banner: dict, meta: dict, first_contact) -> bool:
    symbols, trigger = set(meta.get("symbols", ())), banner["trigger"]
    if trigger == "external":
        return True
    if trigger == "first_contact":
        return "SPAMBUNTU_FIRST_CONTACT" in symbols or first_contact()
    if trigger == "spam":
        return meta.get("action") in ("add header", "rewrite subject")
    if trigger == "auth_fail":
        return bool(symbols & set(SYMBOLS[trigger])) or "R_SPF_FAIL" in symbols and "R_DKIM_ALLOW" not in symbols
    if trigger == "new_domain":
        domain = meta.get("from", "").rsplit("@", 1)[-1]                     # celui de l'expéditeur, pas d'un lien
        return any(domain == d or domain.endswith("." + d) for d in meta.get("new_domains", ()))
    if trigger == "symbols":
        return bool(symbols & set(banner["values"]))
    if trigger == "senders":
        return listed(meta.get("from", ""), banner["values"])
    if trigger == "recipients":
        return any(listed(r, banner["values"]) for r in meta.get("rcpts", ()))
    return bool(symbols & set(SYMBOLS.get(trigger, ())))


def concerned(cfg: dict, meta: dict) -> bool:
    """Le message entre-t-il dans le champ des bannières et du préfixe ? Une exclusion d'expéditeur exige qu'il soit authentifié."""
    if not cfg.get("enabled") or meta.get("internal"):
        return False
    if listed(meta.get("from", ""), cfg.get("exclude_senders", ())) and meta.get("authenticated"):
        return False
    rcpts = [r for r in meta.get("rcpts", ()) if not listed(r, cfg.get("exclude_recipients", ()))]
    return bool(rcpts) and (not cfg.get("apply_domains") or any(listed(r, cfg["apply_domains"]) for r in rcpts))


def choose(cfg: dict, meta: dict, first_contact=lambda: False) -> dict | None:
    """La plus grave des bannières applicables (la première de la liste). `meta["banner"]` : bannière demandée par une règle."""
    if not cfg.get("enabled") or meta.get("internal"):
        return None
    inside = concerned(cfg, meta)
    for banner in cfg.get("banners", ()):
        if banner["id"] == meta.get("banner"):
            return banner
        if inside and banner["enabled"] and banner["trigger"] != "rule" and matches(banner, meta, first_contact):
            return banner
    return None


# --------------------------------------------------------------------------- rendu

def texts(banner: dict, language: str, meta: dict) -> list:
    """[(langue, titre, texte)] avec les variables remplacées."""
    address = re.sub(r"[\x00-\x20\x7f<>]", "", meta.get("from", ""))[:120] or "?"
    values = {"adresse": address, "domaine": address.rsplit("@", 1)[-1]}
    fill = lambda s: re.sub(r"\{(adresse|domaine)\}", lambda m: values[m.group(1)], s)  # noqa: E731
    out = [(lang, fill(banner[f"title_{lang}"]), fill(banner[f"text_{lang}"])) for lang in (("fr", "en") if language == "both" else (language,))]
    return [t for t in out if t[1] or t[2]] or [("fr", fill(banner["title_fr"]), fill(banner["text_fr"]))]


def entities(text: str) -> str:
    """Texte échappé, en ASCII pur."""
    return html.escape(text).encode("ascii", "xmlcharrefreplace").decode("ascii")


def render_html(banner: dict, language: str, meta: dict, report_url: str = "", marker: str = "") -> str:
    base = "font-family:Arial,Helvetica,sans-serif!important;text-align:left!important;visibility:visible!important;opacity:1!important;"
    ink, rows = banner["ink"], []
    for lang, title, text in texts(banner, language, meta):
        rows.append(f'<div lang="{lang}" style="display:block!important;{base}font-size:14px!important;line-height:20px!important;color:{ink}!important;margin:0!important;padding:0!important;">'
                    f'<strong style="color:{ink}!important;font-weight:bold!important;">{entities(title)}</strong>{"&#160;: " if lang == "fr" and title and text else ": " if title and text else ""}{entities(text)}</div>')
    if report_url:
        label = REPORT_LABEL["en" if language == "en" else "fr"]
        rows.append(f'<div style="display:block!important;{base}font-size:13px!important;line-height:20px!important;margin:0!important;padding:4px 0 0 0!important;">'
                    f'<a href="{html.escape(report_url)}" style="color:{ink}!important;text-decoration:underline!important;">{entities(label)}</a></div>')
    comment = f"<!--spambuntu:{marker}-->" if marker else ""
    return (f'{comment}<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="{banner["fill"]}" '
            f'style="display:table!important;width:100%!important;max-width:100%!important;height:auto!important;position:static!important;visibility:visible!important;opacity:1!important;'
            f'border-collapse:collapse!important;background:{banner["fill"]}!important;margin:0 0 16px 0!important;">'
            f'<tr style="display:table-row!important;"><td width="5" bgcolor="{banner["border"]}" style="display:table-cell!important;width:5px!important;background:{banner["border"]}!important;padding:0!important;font-size:1px!important;line-height:1px!important;">&#160;</td>'
            f'<td style="display:table-cell!important;padding:10px 14px!important;background:{banner["fill"]}!important;{base}">{"".join(rows)}</td></tr></table>')


def render_text(banner: dict, language: str, meta: dict, report_url: str = "") -> str:
    """Version texte (sauts de ligne « \\n »), terminée par un filet."""
    lines = []
    for lang, title, text in texts(banner, language, meta):
        lines.append(f"{title.upper()}{' : ' if lang == 'fr' else ': '}{text}" if title and text else title.upper() or text)
    if report_url:
        lines += [REPORT_LABEL["en" if language == "en" else "fr"] + (" : " if language != "en" else ": ") + report_url]
    return "\n".join(["-" * 60, *lines, "-" * 60, "", ""])


def disclaimer_html(text: str) -> str:
    body = "<br>".join(entities(line) for line in text.splitlines())
    return ('<div style="margin:16px 0 0 0;padding:8px 0 0 0;border-top:1px solid #cbd5e1;font-family:Arial,Helvetica,sans-serif;'
            f'font-size:12px;line-height:17px;color:#475569;">{body}</div>')


def ascii_only(text: str) -> str:
    """Dernier recours quand l'encodage du message n'a pas nos caractères : « Expéditeur » devient « Expediteur »."""
    text = text.translate(str.maketrans({"’": "'", "‘": "'", "«": '"', "»": '"', "“": '"', "”": '"', "–": "-", "—": "-", "…": "...", "œ": "oe", "Œ": "OE", "æ": "ae", "€": "EUR", "\u00a0": " ", "\u202f": " "}))
    return unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii")
