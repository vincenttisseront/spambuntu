"""Contrôle des liens au moment du clic, et bouton « Signaler ce message » des bannières.

  /l/<site>/<jeton>      lien d'un message réécrit : le service spambuntu-linkd juge l'adresse maintenant, puis la page redirige, avertit ou bloque
  /signaler/<jeton>      signalement d'un message par son destinataire

Seul un jeton signé par la passerelle redirige : aucune adresse n'est jamais lue dans l'URL. Le site écrit en clair avant le jeton
sert au lecteur ; s'il ne correspond pas à l'adresse signée, la page refuse. Si le service d'analyse ne répond pas, le réglage
« fallback » décide (ouvrir, avertir, bloquer).
"""
from __future__ import annotations

import http.client
import json
import re
import urllib.parse

import spambuntu_tokens as tokens
from flask import redirect, request

LINKD = ("127.0.0.1", 11343)
SCOPE_LINK, SCOPE_REPORT = "lien", "signalement"
EMAIL_RE = re.compile(r"[^\s@<>\"'\x00-\x1f]{1,64}@[^\s@<>\"'\x00-\x1f]{1,253}")
QID_RE = re.compile(r"[A-Za-z0-9]{5,20}")

TEXTS = {
    "fr": {
        "warn_title": "Ce lien paraît suspect", "warn_lead": "Vérifiez l'adresse avant de continuer. En cas de doute, fermez cette page.",
        "down_title": "Ce lien n'a pas pu être vérifié", "down_lead": "Le contrôle des liens est momentanément indisponible. N'ouvrez ce site que si vous reconnaissez son adresse.",
        "block_title": "Ce lien est bloqué", "block_lead": "Votre organisation bloque ce site : l'ouvrir mettrait vos données ou votre poste en danger.",
        "down_block": "Le contrôle des liens est momentanément indisponible. Réessayez dans quelques minutes.",
        "address": "Adresse réelle du lien", "site": "Site", "why": "Pourquoi", "continue": "Continuer vers ce site", "continue_note": "Votre choix est enregistré.",
        "never": "Ne saisissez jamais votre mot de passe ni vos coordonnées bancaires sur une page ouverte depuis un message.",
        "contact": "Si vous pensez que c'est une erreur, contactez votre administrateur en lui indiquant l'adresse ci-dessus.",
        "leaving": "Ouverture du site…", "leaving_lead": "Si rien ne se passe, ouvrez l'adresse vous-même :",
        "slow": "Trop de demandes en peu de temps : patientez une minute, puis rouvrez le lien.",
        "report_title": "Signaler ce message", "report_lead": "Vous pensez que ce message est dangereux ou indésirable ? Votre administrateur recevra une copie pour l'examiner.",
        "report_who": "Votre adresse", "report_who_hint": "Ce message a été envoyé à plusieurs personnes : indiquez l'adresse à laquelle vous l'avez reçu.",
        "report_send": "Signaler ce message", "report_done": "Message signalé", "report_done_lead": "Merci. Votre administrateur va l'examiner. Vous pouvez supprimer ce message.",
        "report_unknown": "Cette adresse ne figure pas parmi les destinataires de ce message.", "report_failed": "Le signalement n'a pas pu être enregistré. Réessayez plus tard ou contactez votre administrateur.",
    },
    "en": {
        "warn_title": "This link looks suspicious", "warn_lead": "Check the address before you continue. If in doubt, close this page.",
        "down_title": "This link could not be checked", "down_lead": "Link checking is temporarily unavailable. Only open this site if you recognise its address.",
        "block_title": "This link is blocked", "block_lead": "Your organisation blocks this site: opening it would put your data or your computer at risk.",
        "down_block": "Link checking is temporarily unavailable. Try again in a few minutes.",
        "address": "Real address of the link", "site": "Site", "why": "Why", "continue": "Continue to this site", "continue_note": "Your choice is recorded.",
        "never": "Never type your password or bank details on a page opened from a message.",
        "contact": "If you think this is a mistake, contact your administrator and give them the address above.",
        "leaving": "Opening the site…", "leaving_lead": "If nothing happens, open the address yourself:",
        "slow": "Too many requests in a short time: wait a minute, then open the link again.",
        "report_title": "Report this message", "report_lead": "Do you think this message is dangerous or unwanted? Your administrator will receive a copy to review.",
        "report_who": "Your address", "report_who_hint": "This message was sent to several people: enter the address at which you received it.",
        "report_send": "Report this message", "report_done": "Message reported", "report_done_lead": "Thank you. Your administrator will review it. You can delete this message.",
        "report_unknown": "This address is not among the recipients of this message.", "report_failed": "The report could not be saved. Try again later or contact your administrator.",
    },
}


def ask_linkd(path: str, data: dict, timeout: float) -> dict:
    """Réponse du service des liens, ou {} s'il ne répond pas."""
    conn = http.client.HTTPConnection(*LINKD, timeout=timeout)
    try:
        conn.request("POST", path, json.dumps(data).encode(), {"Content-Type": "application/json"})
        reply = conn.getresponse()
        result = json.loads(reply.read(65536)) if reply.status == 200 else {}
        return result if isinstance(result, dict) and result.get("ok") else {}
    except (OSError, ValueError, http.client.HTTPException):
        return {}
    finally:
        conn.close()


def safe_target(url: str) -> bool:
    """Dernier contrôle avant de rediriger : une adresse web complète, sans caractère qui casserait un en-tête."""
    parts = urllib.parse.urlsplit(url) if re.fullmatch(r"[\x21-\x7e]{1,16384}", url) else None
    return bool(parts and parts.scheme in ("http", "https") and parts.hostname)


def register(app, kit):
    app.config.setdefault("LINKD", ask_linkd)

    def words() -> dict:
        lang = kit.lang() if hasattr(kit, "lang") else request.accept_languages.best_match(["fr", "en"], default="fr")
        lang = lang if lang in TEXTS else "fr"
        return {"words": TEXTS[lang], "words_lang": lang}

    def key() -> bytes:
        return tokens.load_key(kit.conf_dir / "links.key")

    def shown(url: str) -> dict:
        """Adresse découpée pour l'affichage : le site en évidence."""
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname or ""
        before, _, after = url.partition(host)
        try:
            readable = ".".join(p[4:].encode("ascii").decode("punycode") if p.startswith("xn--") else p for p in host.split("."))
        except (UnicodeError, ValueError):
            readable = host
        return {"before": before, "host": host, "after": after[:600] + ("…" if len(after) > 600 else ""), "readable": readable if readable != host else ""}

    def leave(url: str):
        """Redirection : 302 pour un clic direct."""
        response = redirect(url, 302)
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.route("/l/<token>", methods=["GET", "POST"], defaults={"site": None})
    @app.route("/l/<site>/<token>", methods=["GET", "POST"])
    def link_click(site, token):
        ctx, conf = words(), kit.conf("links")
        value, qid, rcpt = tokens.verify(key(), SCOPE_LINK, token, 3)
        host = urllib.parse.urlsplit(value).hostname or "" if not value.startswith("@") else ""
        if site is not None and host and site.strip("[]").lower() != host.strip("[]"):
            raise tokens.TokenError("Ce lien n'est pas valide")
        if request.method == "HEAD":                                         # aperçu d'une messagerie : rien à décider, rien à journaliser
            return "", 204
        if not kit.allow("clic", 240):
            return kit.page("clic.html", 429, state="slow", **ctx)
        stage = "continue" if request.method == "POST" else "open"
        answer = app.config["LINKD"]("/click", {"url": value, "qid": qid, "rcpt": rcpt, "stage": stage, "ip": request.remote_addr or ""}, float(conf.get("timeout", 6)) + 4)
        if not answer:
            url, action = value, {"open": "open", "warn": "warn", "block": "block"}.get(conf.get("fallback"), "warn")
            if value.startswith("@"):                                        # adresse très longue, gardée par le service : inconnue sans lui
                url, action = "", "block"
            if action == "warn" and stage == "continue" and conf.get("allow_continue", True):
                action = "continue"
            down, reasons = True, []
        else:
            url, action, down, reasons = str(answer.get("url", "")), str(answer.get("action", "warn")), False, [str(r) for r in answer.get("reasons", [])][:4]
        if action in ("open", "continue") and not safe_target(url):
            raise tokens.TokenError("Ce lien n'est pas valide")
        if action == "open":
            return leave(url)
        if action == "continue":                                             # la CSP du portail interdit à un formulaire de mener ailleurs : passage par une page
            response = kit.page("clic.html", 200, state="leaving", url=url, target=shown(url), **ctx)
            response.headers["Refresh"] = f"0; url={url}"
            return response
        blocked = action == "block"
        return kit.page("clic.html", (503 if down else 403) if blocked else 200, state="block" if blocked else "warn", down=down, target=shown(url) if url else None, reasons=reasons,
                        allow_continue=not blocked and conf.get("allow_continue", True), **ctx)

    @app.route("/signaler/<token>", methods=["GET", "POST"])
    def link_report(token):
        ctx = words()
        qid, rcpt = tokens.verify(key(), SCOPE_REPORT, token, 2)
        if not QID_RE.fullmatch(qid):
            raise tokens.TokenError("Ce lien n'est pas valide")
        if not kit.allow("signaler", 20):
            return kit.page("clic.html", 429, state="slow", **ctx)
        if request.method != "POST":
            return kit.page("signaler.html", state="ask", ask_address=not rcpt, rcpt=rcpt, **ctx)
        address = rcpt
        if not address:
            address = (request.form.get("address") or "").strip().lower()
            if not EMAIL_RE.fullmatch(address) or not app.config["LINKD"]("/report", {"qid": qid, "address": address}, 5).get("match"):
                return kit.page("signaler.html", 422, state="ask", ask_address=True, address=address[:200], error=ctx["words"]["report_unknown"], **ctx)
        result = kit.tool("spambuntu-reports", ["submit", "--recipient", address, "--qid", qid, "--source", "portail"])
        if not result.get("ok"):
            return kit.page("signaler.html", 502, state="ask", ask_address=not rcpt, address=address, rcpt=rcpt, error=ctx["words"]["report_failed"], **ctx)
        return kit.page("signaler.html", state="done", rcpt=address, **ctx)
