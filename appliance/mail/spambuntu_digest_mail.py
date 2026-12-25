"""Composition du résumé de quarantaine et des avis : objet, version HTML et version texte, en français ou en anglais.

Fonctions pures : la console s'en sert pour l'aperçu (aucun secret, aucun accès à la quarantaine), le programme
spambuntu-digest pour les vrais envois. Le HTML vise Outlook, Gmail et les téléphones : tableaux, styles en ligne,
600 px au plus, aucune ressource distante (le logo est joint). Tout texte venu d'un message est échappé et rendu
inerte : ni lien ni adresse cliquable fabriqués à partir d'un objet de spam.
"""
from __future__ import annotations

import email.headerregistry
import email.message
import email.utils
import html
import re
import time
from dataclasses import dataclass, field

import spambuntu_schedule as schedule

VERBS = ("release", "approve", "block", "delete", "report")

T = {
    "fr": {
        "subject": "{nombre} message(s) en quarantaine", "subject_empty": "Aucun message en quarantaine",
        "title": "{n} message retenu", "title_n": "{n} messages retenus", "title_empty": "Aucun message retenu",
        "intro": "Ces messages vous étaient destinés. Le filtre les a retenus car ils ressemblent à du courrier indésirable. Libérez ceux que vous attendiez ; les autres seront supprimés automatiquement.",
        "intro_empty": "Aucun message ne vous attend en quarantaine.",
        "footer": "Ne transférez pas ce courriel : ses liens agissent en votre nom.",
        "auto": "Message automatique de la passerelle de messagerie.", "valid": "Les liens sont valables jusqu'au {date}. Une page vous demande toujours de confirmer.",
        "box": "Boîte concernée : {address}", "from": "De", "no_subject": "(sans objet)", "received": "Reçu le", "score": "score", "expires": "supprimé le", "why": "Motif",
        "release": "Libérer", "approve": "Libérer et approuver l'expéditeur", "block": "Bloquer l'expéditeur", "delete": "Supprimer", "report": "Signaler",
        "request": "Demander à l'administrateur", "portal": "Voir tous mes messages", "prefs": "Régler ce résumé", "unsubscribe": "Ne plus recevoir ce résumé",
        "new": "Nouveaux messages", "reminder": "Déjà signalés, toujours retenus", "other": "Autres messages", "spam": "Courrier indésirable",
        "more_1": "1 autre message n'est pas affiché ici.", "more_n": "{n} autres messages ne sont pas affichés ici.",
        "reserved_1": "1 autre message a été bloqué par mesure de sécurité. L'administrateur l'examine.",
        "reserved_n": "{n} autres messages ont été bloqués par mesure de sécurité. L'administrateur les examine.",
        "reserved": "Bloqués par mesure de sécurité", "reserved_help": "L'administrateur examine ces messages. Ne cherchez pas à les ouvrir par un autre moyen.",
        "reason_ai": "analyse du contenu : {text}", "reason_default": "ressemble à du courrier indésirable", "today": "aujourd'hui", "yesterday": "hier", "older": "avant hier",
        "hello": "Bonjour,", "size": "taille", "units": ("o", "Ko", "Mo"),
    },
    "en": {
        "subject": "{nombre} quarantined message(s)", "subject_empty": "No quarantined messages",
        "title": "{n} message held", "title_n": "{n} messages held", "title_empty": "No messages held",
        "intro": "These messages were addressed to you. The filter held them because they look like unwanted mail. Release the ones you were expecting; the others are deleted automatically.",
        "intro_empty": "There are no messages waiting for you in quarantine.",
        "footer": "Do not forward this email: its links act on your behalf.",
        "auto": "Automatic message from the mail gateway.", "valid": "Links are valid until {date}. A page always asks you to confirm.",
        "box": "Mailbox: {address}", "from": "From", "no_subject": "(no subject)", "received": "Received", "score": "score", "expires": "deleted on", "why": "Reason",
        "release": "Release", "approve": "Release and approve sender", "block": "Block sender", "delete": "Delete", "report": "Report",
        "request": "Ask the administrator", "portal": "See all my messages", "prefs": "Change this digest", "unsubscribe": "Stop receiving this digest",
        "new": "New messages", "reminder": "Already listed, still held", "other": "Other messages", "spam": "Unwanted mail",
        "more_1": "1 more message is not shown here.", "more_n": "{n} more messages are not shown here.",
        "reserved_1": "1 more message was blocked for security reasons. The administrator is reviewing it.",
        "reserved_n": "{n} more messages were blocked for security reasons. The administrator is reviewing them.",
        "reserved": "Blocked for security reasons", "reserved_help": "The administrator is reviewing these messages. Do not try to open them another way.",
        "reason_ai": "content analysis: {text}", "reason_default": "looks like unwanted mail", "today": "today", "yesterday": "yesterday", "older": "earlier",
        "hello": "Hello,", "size": "size", "units": ("B", "KB", "MB"),
    },
}


# Raisons calculées par spambuntu_quarantine.user_reasons, dans les mots d'un destinataire.
REASONS = {
    "blocked": ("vous avez bloqué cet expéditeur", "you blocked this sender"), "bulk": ("envoi en masse", "bulk mailing"),
    "links": ("contient un lien vers un site signalé ou douteux", "contains a link to a reported or doubtful site"), "reputation": ("le serveur d'envoi a mauvaise réputation", "the sending server has a bad reputation"),
    "bayes": ("ressemble à des messages déjà classés indésirables", "similar to messages already marked as unwanted"), "hidden": ("texte caché ou remplacé par des images", "text hidden or replaced with images"),
    "identity": ("l'identité de l'expéditeur n'est pas vérifiée", "the sender's identity is not verified"), "sender": ("les adresses de l'expéditeur ne concordent pas", "the sender's addresses do not match"),
    "server": ("le serveur d'envoi est mal configuré", "the sending server is badly configured"), "content": ("présentation habituelle du courrier indésirable", "typical layout of unwanted mail"),
}


@dataclass
class Letter:
    """Tout ce qu'il faut pour composer le résumé d'un destinataire."""
    recipient: str                                       # boîte concernée (celle des messages)
    to: str                                              # adresse qui reçoit le résumé (différente en cas de redirection)
    lang: str
    fresh: list                                          # messages nouveaux : dictionnaires de `view`, avec « expires » et « actions »
    old: list = field(default_factory=list)               # messages déjà signalés et toujours retenus
    reserved: list = field(default_factory=list)          # messages réservés à l'administrateur
    total: int = 0                                       # nombre de messages gérables, y compris ceux qui ne sont pas affichés
    now: float = 0.0
    names: dict = field(default_factory=dict)


class Links:
    """Adresses du résumé. `None` : le résumé reste informatif."""
    expires = 0.0

    def action(self, verb: str, qid: str, recipient: str):
        return None

    def portal(self, recipient: str, page: str = "messages"):
        return None


class SampleLinks(Links):
    """Aperçu et essai : l'emplacement des liens, sans aucun effet."""

    def __init__(self, now: float, hours: int, href: str = "#"):
        self.expires, self.href = now + hours * 3600, href

    def action(self, verb, qid, recipient):
        return self.href

    def portal(self, recipient, page="messages"):
        return self.href


# --------------------------------------------------------------------------- textes

def clean(text, limit: int) -> str:
    """Une ligne, sans caractère de contrôle ni inversion du sens d'écriture, bornée."""
    text = re.sub(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]+", " ", str(text or "")).strip()
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def inert(text: str) -> str:
    """Empêche les messageries de rendre cliquables une adresse web ou un domaine cités dans un objet."""
    text = re.sub(r"\bhttp(s?)://", r"hxxp\1://", text, flags=re.I)
    return re.sub(r"(?<=\w)\.(?=[A-Za-z]{2})", ".\u200c", text)


def fold_variables(template: str, values: dict) -> str:
    return re.sub(r"\{(\w+)\}", lambda m: str(values.get(m.group(1), m.group(0))), template)


def _count(t: dict, key: str, n: int) -> str:
    return t[f"{key}_{'1' if n == 1 else 'n'}"].format(n=n)


def day_text(ts: float, lang: str, tz: str, year: bool = False) -> str:
    here = schedule.local(ts, tz)
    return here.strftime(("%d/%m/%Y" if year else "%d/%m") if lang == "fr" else ("%Y-%m-%d" if year else "%b %d"))


def when_text(ts: float, lang: str, tz: str) -> str:
    here = schedule.local(ts, tz)
    return here.strftime("%d/%m à %H:%M" if lang == "fr" else "%b %d at %H:%M")


def size_text(size: int, lang: str) -> str:
    units = T[lang]["units"]
    if size < 1024:
        return f"{size} {units[0]}"
    return f"{size / 1024:.0f} {units[1]}" if size < 1024 * 1024 else f"{size / 1048576:.1f} {units[2]}"


def reason_of(item: dict, lang: str = "fr") -> str:
    """Motif compréhensible par un destinataire (jamais de nom de règle technique)."""
    t = T[lang]
    if item.get("ai"):
        return t["reason_ai"].format(text=clean(item["ai"], 160))
    found = [REASONS[code][0 if lang == "fr" else 1] for code in item.get("why") or () if code in REASONS]
    return ", ".join(found[:2]) or t["reason_default"]


def score_text(score, lang: str) -> str:
    return "?" if score is None else (f"{score:.1f}".replace(".", ",") if lang == "fr" else f"{score:.1f}")


def ink_on(color: str) -> str:
    """Noir ou blanc, selon ce qui se lit le mieux sur cette couleur (WCAG)."""
    channel = lambda v: v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4  # noqa: E731
    r, g, b = (channel(int(color[i:i + 2], 16) / 255) for i in (1, 3, 5))
    luminance = 0.2126 * r + 0.7152 * g + 0.0722 * b
    return "#FFFFFF" if 1.05 / (luminance + 0.05) >= (luminance + 0.05) / 0.05 else "#0F172A"


def link_color(color: str) -> str:
    """Couleur de la marque si elle reste lisible sur fond blanc, sinon un bleu sombre."""
    return color if ink_on(color) == "#FFFFFF" else "#1E3A8A"


# --------------------------------------------------------------------------- regroupement et tri

def sorted_items(items: list, sort: str) -> list:
    keys = {"score": lambda m: (-(m["score"] or 0), -m["arrived"]), "sender": lambda m: (clean(m["from"] or m["sender"], 80).lower(), -m["arrived"])}
    return sorted(items, key=keys.get(sort, lambda m: -m["arrived"]))


def grouped(items: list, group: str, sort: str, lang: str, now: float, tz: str) -> list:
    """[(titre, messages)] ; un titre vide quand il n'y a pas de regroupement."""
    items, t = sorted_items(items, sort), T[lang]
    if group == "none" or not items:
        return [("", items)] if items else []
    out: dict = {}
    if group == "folder":
        for m in items:
            out.setdefault(clean(m.get("folder_name") or m.get("folder") or t["spam"], 60), []).append(m)
        return sorted(out.items(), key=lambda kv: kv[0].lower())
    today = schedule.day_start(now, tz)
    for m in items:
        age = 0 if m["arrived"] >= today else (1 if m["arrived"] >= today - 86400 else 2)
        out.setdefault(age, []).append(m)
    names = (t["today"], t["yesterday"], t["older"])
    return [(names[age][:1].upper() + names[age][1:], out[age]) for age in sorted(out)]


# --------------------------------------------------------------------------- HTML

FONT = "font-family:'Segoe UI',Roboto,Helvetica,Arial,sans-serif;"
MUTED, INK, LINE = "#5B6777", "#0F172A", "#E2E8F0"


def _paragraphs(text: str) -> str:
    return "<br>".join(html.escape(line) for line in text.split("\n"))


def _button(href: str, label: str, color: str) -> str:
    return (f'<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="border-collapse:separate;"><tr><td bgcolor="{color}" style="background-color:{color};border-radius:6px;">'
            f'<a href="{html.escape(href)}" style="{FONT}display:inline-block;padding:9px 18px;font-size:14px;line-height:18px;font-weight:600;color:{ink_on(color)};text-decoration:none;border-radius:6px;">{html.escape(label)}</a></td></tr></table>')


def _meta(m: dict, letter: Letter, cfg: dict) -> list:
    t, tz, columns = T[letter.lang], cfg["schedule"]["timezone"], cfg["content"]["columns"]
    out = []
    if "date" in columns:
        out.append(f"{t['received']} {when_text(m['arrived'], letter.lang, tz)}")
    if "folder" in columns and m.get("folder_name"):
        out.append(clean(m["folder_name"], 60))
    if "score" in columns:
        out.append(f"{t['score']} {score_text(m['score'], letter.lang)}")
    if "size" in columns:
        out.append(size_text(m["size"], letter.lang))
    if "expiry" in columns and m.get("expires"):
        out.append(f"{t['expires']} {day_text(m['expires'], letter.lang, tz)}")
    return out


def _row(m: dict, letter: Letter, cfg: dict, links: Links, actions: bool = True) -> str:
    t, color = T[letter.lang], cfg["brand"]["color"]
    who = inert(clean(m["from"] or m["sender"] or "?", 120))
    subject = inert(clean(m["subject"] or t["no_subject"], 160))
    parts = [f'<div class="s" style="{FONT}font-size:15px;line-height:21px;font-weight:600;color:{INK};word-break:break-word;">{html.escape(subject)}</div>',
             f'<div class="i" style="{FONT}font-size:14px;line-height:20px;color:{INK};word-break:break-word;">{html.escape(who)}</div>']
    meta = _meta(m, letter, cfg)
    if meta:
        parts.append(f'<div class="m" style="{FONT}font-size:13px;line-height:19px;color:{MUTED};">{html.escape(" · ".join(meta))}</div>')
    if cfg["content"]["reasons"] and actions:
        parts.append(f'<div class="m" style="{FONT}font-size:13px;line-height:19px;color:{MUTED};">{html.escape(t["why"])} : {html.escape(inert(reason_of(m, letter.lang)))}</div>'
                     if letter.lang == "fr" else
                     f'<div class="m" style="{FONT}font-size:13px;line-height:19px;color:{MUTED};">{html.escape(t["why"])}: {html.escape(inert(reason_of(m, letter.lang)))}</div>')
    found = [(verb, links.action(verb, m["id"], letter.recipient)) for verb in m.get("actions", ())]
    found = [(verb, href) for verb, href in found if href]
    if found:
        verb, href = found[0]
        rest = "".join(f'<a href="{html.escape(h)}" style="{FONT}display:inline-block;padding:7px 14px 7px 0;font-size:14px;line-height:20px;color:{link_color(color)};text-decoration:underline;">{html.escape(t[v])}</a>'
                       for v, h in found[1:])
        parts.append(f'<div style="height:9px;line-height:9px;font-size:9px;">&nbsp;</div>{_button(href, t[verb], color)}{f"<div>{rest}</div>" if rest else ""}')
    return (f'<tr><td class="cell" style="padding:16px 28px;border-top:1px solid {LINE};">{"".join(parts)}</td></tr>')


def _heading(text: str, count: int | None = None) -> str:
    suffix = f' <span style="color:{MUTED};font-weight:400;">({count})</span>' if count else ""
    return (f'<tr><td class="cell" bgcolor="#F8FAFC" style="background-color:#F8FAFC;padding:9px 28px;border-top:1px solid {LINE};{FONT}font-size:13px;line-height:18px;font-weight:600;color:{INK};">{html.escape(text)}{suffix}</td></tr>')


def _note(text: str) -> str:
    return f'<tr><td class="cell" style="padding:14px 28px;border-top:1px solid {LINE};{FONT}font-size:14px;line-height:20px;color:{MUTED};">{html.escape(text)}</td></tr>'


def subject_of(letter: Letter, cfg: dict) -> str:
    t, texts = T[letter.lang], cfg["texts"][letter.lang]
    count = letter.total or len(letter.fresh) + len(letter.old)
    template = texts["subject"] or (t["subject"] if count else t["subject_empty"])
    if not texts["subject"] and count:
        template = {"fr": "{nombre} message%s en quarantaine", "en": "{nombre} quarantined message%s"}[letter.lang] % ("s" if count > 1 else "")
    values = {"nombre": count, "date": day_text(letter.now, letter.lang, cfg["schedule"]["timezone"], True), "organisation": cfg["brand"]["name"] or "Spambuntu",
              "destinataire": letter.recipient}
    return clean(fold_variables(template, values), 180)


def _title(letter: Letter) -> str:
    t, count = T[letter.lang], letter.total or len(letter.fresh) + len(letter.old)
    return t["title_empty"] if not count else (t["title"] if count == 1 else t["title_n"]).format(n=count)


def _intro(letter: Letter, cfg: dict) -> str:
    t = T[letter.lang]
    if not letter.fresh and not letter.old:
        return t["intro_empty"]
    return cfg["texts"][letter.lang]["intro"] or t["intro"]


def _sections(letter: Letter, cfg: dict) -> list:
    """[(titre, messages)] dans l'ordre d'affichage."""
    t, content = T[letter.lang], cfg["content"]
    split = lambda items: grouped(items, content["group"], content["sort"], letter.lang, letter.now, cfg["schedule"]["timezone"])  # noqa: E731
    fresh, old = split(letter.fresh), split(letter.old)
    if letter.fresh and letter.old:
        name = lambda prefix, title: f"{prefix} · {title}" if title else prefix  # noqa: E731
        return [*((name(t["new"], title), items) for title, items in fresh), *((name(t["reminder"], title), items) for title, items in old)]
    if letter.old:
        return [(f"{t['reminder']} · {title}" if title else t["reminder"], items) for title, items in old]
    return fresh


def render_html(letter: Letter, cfg: dict, links: Links, logo_src: str = "") -> str:
    t, brand, tz = T[letter.lang], cfg["brand"], cfg["schedule"]["timezone"]
    name, color = brand["name"] or "Spambuntu", brand["color"]
    rows = []
    for title, items in _sections(letter, cfg):
        if title:
            rows.append(_heading(title, len(items)))
        rows += [_row(m, letter, cfg, links) for m in items]
    hidden = letter.total - len(letter.fresh) - len(letter.old)
    if hidden > 0:
        rows.append(_note(_count(t, "more", hidden)))
    if letter.reserved and cfg["content"]["reserved"] == "list":
        rows += [_heading(t["reserved"], len(letter.reserved)), _note(t["reserved_help"]), *(_row(m, letter, cfg, links, actions=False) for m in letter.reserved[:20])]
    elif letter.reserved and cfg["content"]["reserved"] == "count":
        rows.append(_note(_count(t, "reserved", len(letter.reserved))))
    portal = links.portal(letter.recipient) if cfg["actions"]["portal"] else None
    if portal:
        rows.append(f'<tr><td class="cell" style="padding:20px 28px;border-top:1px solid {LINE};"><a href="{html.escape(portal)}" style="{FONT}font-size:15px;line-height:21px;font-weight:600;color:{link_color(color)};">{html.escape(t["portal"])}</a></td></tr>')
    foot = [_paragraphs(cfg["texts"][letter.lang]["footer"] or t["footer"])]
    if links.expires:
        foot.append(html.escape(t["valid"].format(date=when_text(links.expires, letter.lang, tz))))
    prefs = links.portal(letter.recipient, "preferences") if cfg["recipients"]["frequency"] or cfg["recipients"]["unsubscribe"] else None
    if prefs:
        label = t["unsubscribe"] if cfg["recipients"]["unsubscribe"] and not cfg["recipients"]["frequency"] else t["prefs"]
        foot.append(f'<a href="{html.escape(prefs)}" style="color:{MUTED};text-decoration:underline;">{html.escape(label)}</a>')
    foot.append(html.escape(t["auto"]))
    box = f'<div style="{FONT}font-size:14px;line-height:20px;color:{MUTED};padding-top:6px;">{html.escape(t["box"].format(address=letter.recipient))}</div>' if letter.to != letter.recipient else ""
    logo = (f'<img src="{html.escape(logo_src)}" alt="{html.escape(name)}" height="40" style="display:block;border:0;height:40px;width:auto;max-width:220px;">' if logo_src
            else f'<span style="{FONT}font-size:17px;line-height:24px;font-weight:700;color:{INK};">{html.escape(name)}</span>')
    # Texte d'aperçu dans la liste des messages : évite « Voir tous mes messages… » comme premier texte visible.
    preview = clean(", ".join(clean(m["from"] or m["sender"], 40) for m in (letter.fresh or letter.old)[:3]), 120)
    page = f"""<!doctype html>
<html lang="{letter.lang}" xmlns="http://www.w3.org/1999/xhtml">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light">
<meta name="supported-color-schemes" content="light">
<meta name="format-detection" content="telephone=no,date=no,address=no,email=no,url=no">
<title>{html.escape(subject_of(letter, cfg))}</title>
<style>
body {{ margin:0; padding:0; }}
@media only screen and (max-width:620px) {{ .wrap {{ width:100% !important; }} .outer {{ padding:0 !important; }} .cell {{ padding-left:18px !important; padding-right:18px !important; }} }}
</style>
</head>
<body bgcolor="#EEF2F7" style="margin:0;padding:0;background-color:#EEF2F7;-webkit-text-size-adjust:100%;">
<div style="display:none;max-height:0;overflow:hidden;mso-hide:all;">{html.escape(inert(preview))}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="#EEF2F7" style="background-color:#EEF2F7;"><tr><td class="outer" align="center" style="padding:24px 12px;">
<table role="presentation" class="wrap" width="600" cellpadding="0" cellspacing="0" border="0" bgcolor="#FFFFFF" style="width:600px;max-width:600px;background-color:#FFFFFF;border-collapse:collapse;">
<tr><td height="5" bgcolor="{color}" style="height:5px;line-height:5px;font-size:5px;background-color:{color};">&nbsp;</td></tr>
<tr><td class="cell" style="padding:20px 28px 0 28px;">{logo}</td></tr>
<tr><td class="cell" style="padding:16px 28px 18px 28px;"><h1 style="{FONT}margin:0;font-size:22px;line-height:28px;font-weight:700;color:{INK};">{html.escape(_title(letter))}</h1>{box}
<div style="{FONT}font-size:15px;line-height:22px;color:#334155;padding-top:8px;">{_paragraphs(_intro(letter, cfg))}</div></td></tr>
{chr(10).join(rows)}
<tr><td class="cell" bgcolor="#F8FAFC" style="background-color:#F8FAFC;padding:16px 28px;border-top:1px solid {LINE};{FONT}font-size:12px;line-height:18px;color:{MUTED};">{"<br>".join(foot)}</td></tr>
</table>
</td></tr></table>
</body>
</html>
"""
    return _typography(page) if letter.lang == "fr" else page


def _typography(page: str) -> str:
    """Espace insécable avant « : ; ? ! » et dans les guillemets, pour qu'un signe ne passe pas seul à la ligne suivante."""
    return re.sub(r"(?<=[\w>)»]) (?=[:;?!»](?:\s|<))|(?<=«) ", "&nbsp;", page)


# --------------------------------------------------------------------------- texte

def _text_row(m: dict, letter: Letter, cfg: dict, links: Links, actions: bool = True) -> list:
    t, colon = T[letter.lang], " :" if letter.lang == "fr" else ":"
    lines = [f"- {inert(clean(m['subject'] or t['no_subject'], 160))}", f"  {t['from']}{colon} {inert(clean(m['from'] or m['sender'] or '?', 120))}"]
    meta = _meta(m, letter, cfg)
    if meta:
        lines.append("  " + ", ".join(meta))
    if cfg["content"]["reasons"] and actions:
        lines.append(f"  {t['why']}{colon} {inert(reason_of(m, letter.lang))}")
    for verb in m.get("actions", ()):
        href = links.action(verb, m["id"], letter.recipient)
        if href:
            lines.append(f"  {t[verb]}{colon} {href}")
    return [*lines, ""]


def render_text(letter: Letter, cfg: dict, links: Links) -> str:
    t, colon = T[letter.lang], " :" if letter.lang == "fr" else ":"
    lines = [t["hello"], "", _title(letter)]
    if letter.to != letter.recipient:
        lines.append(t["box"].format(address=letter.recipient))
    lines += ["", _intro(letter, cfg), ""]
    for title, items in _sections(letter, cfg):
        if title:
            lines += [f"== {title} ({len(items)}) ==", ""]
        for m in items:
            lines += _text_row(m, letter, cfg, links)
    hidden = letter.total - len(letter.fresh) - len(letter.old)
    if hidden > 0:
        lines += [_count(t, "more", hidden), ""]
    if letter.reserved and cfg["content"]["reserved"] == "list":
        lines += [f"== {t['reserved']} ({len(letter.reserved)}) ==", t["reserved_help"], ""]
        for m in letter.reserved[:20]:
            lines += _text_row(m, letter, cfg, links, actions=False)
    elif letter.reserved and cfg["content"]["reserved"] == "count":
        lines += [_count(t, "reserved", len(letter.reserved)), ""]
    portal = links.portal(letter.recipient) if cfg["actions"]["portal"] else None
    if portal:
        lines += [f"{t['portal']}{colon} {portal}", ""]
    lines += ["-- ", cfg["texts"][letter.lang]["footer"] or t["footer"]]
    if links.expires:
        lines.append(t["valid"].format(date=when_text(links.expires, letter.lang, cfg["schedule"]["timezone"])))
    prefs = links.portal(letter.recipient, "preferences") if cfg["recipients"]["frequency"] or cfg["recipients"]["unsubscribe"] else None
    if prefs:
        lines.append(f"{t['prefs']}{colon} {prefs}")
    return "\n".join([*lines, t["auto"]]) + "\n"


# --------------------------------------------------------------------------- message complet

def envelope(cfg: dict, hostname: str, to: str, subject: str, now: float) -> email.message.EmailMessage:
    """En-têtes communs au résumé et aux avis : expéditeur configuré, réponses automatiques découragées."""
    sender = cfg["sender"]["address"] or f"quarantaine@{hostname}"
    msg = email.message.EmailMessage()
    # Address, et non formataddr : le Python 3.12 d'Ubuntu perd les guillemets d'un nom accentué qui contient une virgule.
    msg["From"] = email.headerregistry.Address(clean(cfg["sender"]["name"] or cfg["brand"]["name"], 80), addr_spec=sender)
    msg["To"] = to
    msg["Subject"] = clean(subject, 180)
    if cfg["sender"]["reply_to"]:
        msg["Reply-To"] = cfg["sender"]["reply_to"]
    msg["Date"] = email.utils.formatdate(now, localtime=False)
    msg["Message-ID"] = email.utils.make_msgid(domain=sender.rsplit("@", 1)[-1])
    msg["Auto-Submitted"] = "auto-generated"
    msg["X-Auto-Response-Suppress"] = "All"
    return msg


def attach_logo(msg: email.message.EmailMessage, logo: bytes) -> None:
    """Joint le logo à la version HTML (référence cid:), sans qu'il apparaisse comme une pièce jointe."""
    part = msg.get_payload()[-1]
    part.add_related(logo, maintype="image", subtype="png", cid="<logo@spambuntu>", disposition="inline", filename="logo.png")


def compose(letter: Letter, cfg: dict, links: Links, hostname: str, logo: bytes = b"") -> email.message.EmailMessage:
    msg = envelope(cfg, hostname, letter.to, subject_of(letter, cfg), letter.now or time.time())
    msg.set_content(render_text(letter, cfg, links))
    msg.add_alternative(render_html(letter, cfg, links, "cid:logo@spambuntu" if logo else ""), subtype="html")
    if logo:
        attach_logo(msg, logo)
    return msg


def compose_notice(cfg: dict, hostname: str, to: str, lang: str, subject: str, paragraphs: list, button: tuple | None, now: float, logo: bytes = b"") -> email.message.EmailMessage:
    """Avis court (lien d'accès, demande, refus) dans la même présentation. `button` : (adresse, libellé)."""
    name, color = cfg["brand"]["name"] or "Spambuntu", cfg["brand"]["color"]
    msg = envelope(cfg, hostname, to, subject, now)
    text = "\n\n".join(paragraphs)
    msg.set_content(text + (f"\n\n{button[1]} : {button[0]}" if button else "") + f"\n\n-- \n{name}\n{T[lang]['auto']}\n")
    head = (f'<img src="cid:logo@spambuntu" alt="{html.escape(name)}" height="40" style="display:block;border:0;height:40px;width:auto;max-width:220px;">' if logo
            else f'<span style="{FONT}font-size:17px;line-height:24px;font-weight:700;color:{INK};">{html.escape(name)}</span>')
    body = "".join(f'<div style="{FONT}font-size:15px;line-height:22px;color:#334155;padding:0 0 12px 0;word-break:break-word;">{_paragraphs(p)}</div>' for p in paragraphs)
    msg.add_alternative(f"""<!doctype html>
<html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="light"><title>{html.escape(clean(subject, 180))}</title>
<style>@media only screen and (max-width:620px) {{ .wrap {{ width:100% !important; }} .outer {{ padding:0 !important; }} }}</style></head>
<body bgcolor="#EEF2F7" style="margin:0;padding:0;background-color:#EEF2F7;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="#EEF2F7"><tr><td class="outer" align="center" style="padding:24px 12px;">
<table role="presentation" class="wrap" width="600" cellpadding="0" cellspacing="0" border="0" bgcolor="#FFFFFF" style="width:600px;max-width:600px;background-color:#FFFFFF;">
<tr><td height="5" bgcolor="{color}" style="height:5px;line-height:5px;font-size:5px;background-color:{color};">&nbsp;</td></tr>
<tr><td style="padding:20px 28px 14px 28px;">{head}</td></tr>
<tr><td style="padding:0 28px 8px 28px;">{body}{_button(button[0], button[1], color) if button else ""}</td></tr>
<tr><td style="padding:14px 28px 18px 28px;{FONT}font-size:12px;line-height:18px;color:{MUTED};">{html.escape(T[lang]["auto"])}</td></tr>
</table></td></tr></table></body></html>
""", subtype="html")
    if logo:
        attach_logo(msg, logo)
    return msg


# --------------------------------------------------------------------------- exemple (aperçu, essai)

def sample_letter(recipient: str, lang: str, now: float, cfg: dict, folder: tuple = ("spam", "Spam")) -> Letter:
    """Messages d'exemple, présentés comme tels par la console : ils n'existent pas dans la quarantaine."""
    base = {"sender": "", "size": 24_000, "ai": "", "why": [], "folder": folder[0], "folder_name": folder[1], "class": "user", "danger": [], "actions": ["release"]}
    fr = lang == "fr"
    rows = [
        ("Maison Lavande <promo@lavande.example>", "-40 % sur toute la collection, dernier jour" if fr else "40% off the whole collection, last day", 9.2, 2, ["bulk", "links"], ""),
        ("Salon Industrie 2027 <contact@salon.example>", "Votre badge visiteur est prêt" if fr else "Your visitor badge is ready", 8.4, 5, ["server"], ""),
        ("Bureau Conseil <offre@conseil.example>", "Suite à notre échange, une proposition pour votre équipe" if fr else "Following up: a proposal for your team", 8.9, 26, [], "démarchage commercial non sollicité" if fr else "unsolicited sales outreach"),
    ]
    limits = cfg["limits"]
    fresh = []
    for i, (who, subject, score, hours, why, ai) in enumerate(rows):
        actions = [a for a in VERBS if cfg["actions"][a]] if score <= limits["max_score"] and folder[0] not in limits["blocked_folders"] else (["request"] if cfg["actions"]["request"] else [])
        fresh.append({**base, "id": f"EXEMPLE{i}", "from": who, "subject": subject, "score": score, "arrived": now - hours * 3600, "why": why, "ai": ai,
                      "expires": now + 30 * 86400 - hours * 3600, "actions": actions})
    old = []
    if cfg["content"]["reminder"]:
        old = [{**base, "id": "EXEMPLE8", "from": "Loterie <info@gagnez.example>", "subject": "Vous avez été tiré au sort" if fr else "You have been selected", "score": 9.7,
                "arrived": now - 3 * 86400, "expires": now + 27 * 86400, "actions": [a for a in VERBS if cfg["actions"][a]]}]
    reserved = [{**base, "id": "EXEMPLE9", "from": "Service paie <paie@rh.example>", "subject": "Mise à jour de vos coordonnées bancaires" if fr else "Update your bank details", "score": 14.0,
                 "arrived": now - 4 * 3600, "expires": now + 30 * 86400, "class": "admin", "actions": ["request"] if cfg["actions"]["request"] else []}]
    return Letter(recipient=recipient, to=recipient, lang=lang, fresh=fresh, old=old, reserved=reserved, total=len(fresh) + len(old), now=now)
