"""Pourquoi un message est retenu, en phrases : pour son destinataire (portail, résumé) et pour l'administrateur (console).

Tout vient de l'en-tête d'analyse de Rspamd (symboles, règle appliquée) et des règles configurées : aucun service externe, aucun
texte du message, aucun texte rédigé par l'IA (il dépend du message, donc de l'attaquant).

Destinataire : une raison par grande famille, jamais un nom de règle, un score, un seuil, une liste ni l'indice précis qui a trahi
le message. Une boîte de l'organisation peut être tenue ou lue par l'attaquant : la phrase aide à se méfier, pas à corriger l'envoi.
Administrateur : la règle, ce qui l'a déclenchée et les indices relevés.
"""
from __future__ import annotations

import re

import spambuntu_engines as engines

# code : (français, anglais). L'ordre est la priorité : le plus grave d'abord.
REASONS = {
    "blocked": ("Vous avez bloqué cet expéditeur : ses messages sont retenus dès leur arrivée.",
        "You blocked this sender: their messages are held on arrival."),
    "malware": ("Une pièce jointe ou un lien de ce message peut installer un programme dangereux.",
        "An attachment or a link in this message could install a dangerous program."),
    "iban": ("Ce message contient des coordonnées bancaires inhabituelles pour cet expéditeur. Ne payez rien sans l'avoir appelé à un numéro que vous connaissez déjà.",
        "This message contains bank details that are unusual for this sender. Pay nothing before calling them on a number you already know."),
    "thread": ("Ce message reprend une vraie conversation, mais semble venir de quelqu'un d'autre que votre correspondant habituel.",
        "This message continues a real conversation, but seems to come from someone other than your usual contact."),
    "impostor": ("L'expéditeur semble se faire passer pour une personne ou une société que vous connaissez.",
        "The sender seems to pretend to be a person or company you know."),
    "phish": ("Ce message semble vouloir vous faire donner un mot de passe, de l'argent ou des informations personnelles.",
        "This message seems designed to obtain a password, money or personal information from you."),
    "attachment": ("Une pièce jointe est d'un type que votre organisation n'accepte pas, ou n'a pas pu être vérifiée entièrement.",
        "An attachment is of a type your organisation does not accept, or could not be fully checked."),
    "links": ("Un lien de ce message mène à un site signalé ou douteux.",
        "A link in this message leads to a reported or doubtful site."),
    "identity": ("Rien ne prouve que ce message vient bien de l'adresse affichée.",
        "Nothing proves that this message really comes from the address shown."),
    "org_block": ("Votre organisation bloque cet expéditeur.",
        "Your organisation blocks this sender."),
    "org_rule": ("Une règle propre à votre organisation retient ce genre de message.",
        "A rule specific to your organisation holds this kind of message."),
    "sender": ("Les adresses de l'expéditeur ne concordent pas : votre réponse pourrait partir chez quelqu'un d'autre.",
        "The sender's addresses do not match: your reply could go to someone else."),
    "reputation": ("Le serveur qui a envoyé ce message a mauvaise réputation.",
        "The server that sent this message has a bad reputation."),
    "bayes": ("Ce message ressemble à d'autres, déjà classés indésirables.",
        "This message is similar to others already marked as unwanted."),
    "hidden": ("Une partie du texte est cachée ou remplacée par des images.",
        "Part of the text is hidden or replaced with images."),
    "bulk": ("Ce message fait partie d'un envoi en masse.",
        "This message is part of a bulk mailing."),
    "server": ("Le serveur qui a envoyé ce message est mal configuré.",
        "The server that sent this message is badly configured."),
    "content": ("Ce message a la présentation habituelle du courrier indésirable.",
        "This message has the typical layout of unwanted mail."),
}
DEFAULT = ("Dans son ensemble, ce message ressemble à du courrier indésirable.", "Overall, this message looks like unwanted mail.")
ORDER = tuple(REASONS)
GRAVE = ("malware", "iban", "thread", "impostor", "phish")
MAX_CODES = 3

# Symbole -> code. Premier motif qui correspond. Les symboles de Spambuntu sont souvent posés avec zéro point : ils comptent quand même.
_SYMBOLS = tuple((re.compile(pattern), code) for pattern, code in (
    (r"^SPAMBUNTU_USER_BLOCK$", "blocked"),
    (r"^SPAMBUNTU_SENDER_(?:NEW_IBAN|IBAN_LOOKALIKE)$|^SPAMBUNTU_AI_INVOICE_CHANGE$", "iban"),
    (r"^SPAMBUNTU_SENDER_THREAD_", "thread"),
    (r"^SPAMBUNTU_(?:VIP_SPOOF|LOOKALIKE|IDN_HOMOGLYPH|BRAND_IN_DOMAIN|SENDER_NAME_NEW_ADDRESS|AI_IMPERSONATION|AI_BEC)$|^SPOOF_DISPLAY_NAME$", "impostor"),
    (r"^SPAMBUNTU_AI_(?:PHISHING|CREDENTIALS|SCAM|GIFT_CARDS|PAYMENT)$|PHISH", "phish"),
    (r"VIRUS|MALWARE|TROJAN|RANSOM|EXPLOIT|^SPAMBUNTU_(?:FILE_MALICIOUS|HASH_BLOCKED|SANDBOX_MALICIOUS)$", "malware"),
    (r"^SPAMBUNTU_POLICY_\w+_ATT$|^MIME_(?:DOUBLE_)?BAD_EXTENSION$|^MIME_(?:ENCRYPTED|OBFUSCATED)_ARCHIVE$|^MIME_ARCHIVE_IN_ARCHIVE$", "attachment"),
    (r"^SPAMBUNTU_POLICY_\w+_URL$|^SPAMBUNTU_URL_(?:SUSPICIOUS|MALICIOUS)$|^(?:URIBL_|SURBL_|DBL_|SEM_URIBL|HTML_SHORT_LINK)", "links"),
    (r"^SPAMBUNTU_(?:POLICY_\w+_AUTH|AUTH_OWN_SPOOF|AUTH_REQUIRED|SENDER_AUTH_BREAK)$|^(?:R_SPF_(?:SOFT)?FAIL|R_DKIM_REJECT|VIOLATED_DIRECT_SPF|AUTH_NA)|^DMARC_POLICY_(?:REJECT|QUARANTINE|SOFTFAIL)", "identity"),
    (r"^SPAMBUNTU_POLICY_\w+_REP$|^(?:RBL_|FUZZY_|IP_SCORE|LOCAL_FUZZY_DENIED)", "reputation"),
    (r"^BAYES_SPAM$|^NEURAL_SPAM", "bayes"), (r"^(?:SPAMBUNTU_IMAGE_ONLY|R_SUSPICIOUS_IMAGES|ZERO_FONT|R_MIXED_CHARSET)$", "hidden"),
    (r"^(?:FORGED_|SPOOF|REPLYTO_|FREEMAIL_REPLYTO|FROM_NEQ)", "sender"), (r"^(?:BULK_HEADER|MAILLIST|PRECEDENCE_BULK|HAS_LIST_UNSUB)$", "bulk"),
    (r"^(?:HFILTER_|RDNS_|RCVD_|MISSING_|DATE_IN|INVALID_)", "server"), (r"^(?:SUBJ|BODY_|MIME_HTML_ONLY|HTML_|MANY_|PHONE)", "content"),
))
# La règle appliquée dit ce qui a compté : sa raison passe en premier.
_RULES = {"user_block": "blocked", "inbound_blocked": "org_block", "inbound_malware": "malware", "inbound_impostor": "impostor", "inbound_phish": "phish", "policy_att": "attachment",
          "policy_url": "links", "policy_auth": "identity", "inbound_dmarc": "identity", "policy_rep": "reputation", "inbound_bulk": "bulk",
          "internal_malware": "malware", "internal_phish": "phish"}
_NEUTRAL_RULES = ("policy_fraud", "policy_reject", "policy_tag", "internal_policy", "internal_spam", "internal_ok", "inbound_spam", "inbound_spam_definite", "inbound_junk", "inbound_safe", "user_safe", "inbound_lowpriority", "inbound_notspam")


_CATEGORIES = {"Pièces jointes": "attachment", "Sandbox": "malware", "Liens": "links", "Authentification": "identity", "Identité": "impostor", "Réputation": "reputation"}


def _code_of(name: str) -> str:
    code = next((c for pattern, c in _SYMBOLS if pattern.search(name)), "")
    spec = engines.declared().get(name)
    if code or not spec or not spec["danger"]:                    # un symbole sans danger déclaré n'est qu'une information
        return code
    strongest = max(spec["signals"], key=spec["signals"].get, default="")
    return strongest if strongest in ("malware", "phish", "impostor") and spec["signals"][strongest] >= 60 else _CATEGORIES.get(spec["category"], "")


def codes(symbols: list, rule: str = "") -> list:
    """Raisons d'un message retenu : `symbols` = [{"name", "score"}] ; `rule` : identifiant de la règle appliquée. Trois au plus."""
    found = set()
    for sym in symbols:
        name, score = str(sym.get("name", "")), sym.get("score") or 0
        if score > 0 or score == 0 and (name.startswith("SPAMBUNTU_") or name == "DMARC_POLICY_REJECT"):
            code = _code_of(name)
            if code:
                found.add(code)
    ranked = sorted(found, key=ORDER.index)
    first = _RULES.get(rule) or ("org_rule" if rule and rule not in _NEUTRAL_RULES else "")
    if first == "impostor" and found & {"iban", "thread"}:       # plus parlant que « se fait passer pour un autre »
        first = ""
    if first:
        ranked = [first, *(c for c in ranked if c != first)]
    if "blocked" in ranked:                                      # le destinataire l'a demandé : rien d'autre à expliquer
        return ["blocked"]
    # À côté d'un danger, « serveur mal configuré » ou « envoi en masse » n'apprend rien et banalise.
    if ranked and ranked[0] in GRAVE:
        ranked = [c for c in ranked if ORDER.index(c) <= ORDER.index("identity")]
    # Indices faibles : utiles seulement faute de mieux.
    return ([c for c in ranked if c not in ("server", "content")] or ranked)[:MAX_CODES]


def _known(item: dict) -> list:
    """Raisons gardées par l'index, complétées si un moteur a reclassé le message depuis son arrivée."""
    out = [c for c in item.get("why") or () if c in REASONS]
    if any("sandbox" in str(d).lower() for d in item.get("danger") or ()) and "malware" not in out:
        out = ["malware", *out]
    return out


def sentences(item: dict, lang: str = "fr") -> list:
    """Phrases destinées au destinataire du message."""
    column = 0 if lang == "fr" else 1
    return [REASONS[c][column] for c in _known(item)[:MAX_CODES]] or [DEFAULT[column]]


# --------------------------------------------------------------------------- administrateur

_CLASS_TEXT = {"spam": "de spam", "malware": "de logiciel malveillant", "phish": "d'hameçonnage", "impostor": "d'usurpation et de fraude", "bulk": "de courrier en masse"}


def for_admin(message: dict, rules: list) -> dict:
    """{"decision": phrase, "because": [phrases], "signals": [phrases], "check": [phrases]} pour la fiche d'un message retenu.

    `message` : résultat de spambuntu_quarantine.show ; `rules` : règles configurées aujourd'hui (elles ont pu changer depuis)."""
    import spambuntu_rules as rulescfg
    import spambuntu_symbols as symdoc
    rule = next((r for r in rules if r["id"] == message.get("rule")), None)
    folder, scores = message.get("folder_name") or "", message.get("class_scores") or {}
    where = f", dossier « {folder} »" if folder else ""
    out: dict = {"decision": "", "because": [], "signals": [], "check": []}
    if message.get("decided_by"):
        out["decision"] = f"Classement décidé après l'arrivée par {message['decided_by']}{where}."
    elif rule:
        out["decision"] = f"La règle « {rule['description']} » retient ce message{where}."
    elif message.get("rule"):
        out["decision"] = f"La règle {message['rule']} a retenu ce message{where} ; elle n'existe plus ou a changé de nom."
    else:
        out["decision"] = f"Aucune règle de filtrage n'est indiquée{where} : le message a été retenu par un moteur ou par le score de Rspamd seul."
    classes = []
    for cond in rulescfg.flat_conditions(rule) if rule else ():
        if cond["field"] in _CLASS_TEXT and cond["op"] == ">=" and scores.get(cond["field"], -1) >= cond["value"]:
            classes.append(cond["field"])
            out["because"].append(f"Son score {_CLASS_TEXT[cond['field']]} est de {scores[cond['field']]} sur 100 ; la règle agit à partir de {cond['value']}.")
    if rule and not classes and not rulescfg.is_modified(rule) and rule["id"] in rulescfg.PROVIDED_HELP:
        help_text = rulescfg.PROVIDED_HELP[rule["id"]]
        out["because"].append(help_text[:1].upper() + help_text[1:] + ".")
    elif rule and not classes:
        out["because"].append(f"Condition{'s' if len(rulescfg.flat_conditions(rule)) > 1 else ''} de la règle : {rulescfg.describe_conditions(rule)}.")
    # Les indices, ceux de la classe qui a décidé d'abord. Un symbole sans texte connu n'est pas une explication.
    weights = {name: points for cls in classes for kind, name, points in rulescfg.all_signals().get(cls, ()) if kind == "exact"}
    ranked = []
    for sym in message.get("symbols") or ():
        name, score = sym["name"], sym.get("score") or 0
        _, text = symdoc.describe(name)
        declared = engines.declared().get(name, {})
        points = weights.get(name, 0) + (100 if declared.get("danger") else 0) + (20 * score if "spam" in classes or not classes else score)
        minor = score > 0 and (not classes or "spam" in classes)       # un score d'usurpation ne s'explique pas par un serveur mal nommé
        if text and (minor or name in weights or declared.get("signals") or name.startswith("SPAMBUNTU_POLICY_")):
            ranked.append((-points, text))
    out["signals"] = [f"{t[:1].upper()}{t[1:]}." for t in dict.fromkeys(t for _, t in sorted(ranked))][:6]
    why = codes(message.get("symbols") or (), message.get("rule") or "")
    if "iban" in why:
        out["check"].append("Appelez le correspondant à un numéro que vous connaissez déjà, puis confirmez ou refusez l'IBAN dans Analyse IA, « IBAN et échanges détournés ».")
    if "thread" in why or "impostor" in why:
        out["check"].append("Comparez l'adresse complète de l'expéditeur à celle de vos échanges précédents, lettre par lettre.")
    if "malware" in why or "attachment" in why:
        out["check"].append("N'ouvrez pas la pièce jointe sur votre poste : demandez un autre format à l'expéditeur, ou passez-la au sandbox.")
    if not out["check"] and message.get("class") != "user":
        out["check"].append("Demandez au destinataire s'il attendait ce message avant de le libérer.")
    return out
