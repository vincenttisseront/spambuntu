#!/usr/bin/env python3
"""Espace des utilisateurs : programme root appelé par le portail (groupe « user ») et par la console (groupe « admin »).

Portail, toujours pour UN destinataire (l'adresse vient d'un jeton signé que le portail a vérifié) :
  spambuntu-portalctl user messages    --recipient ADRESSE
  spambuntu-portalctl user message     --recipient ADRESSE --id ID
  spambuntu-portalctl user act         --recipient ADRESSE --id ID --action release|approve|block|delete|report|request [--via resume|portail] [--token EMPREINTE]
  spambuntu-portalctl user lists       --recipient ADRESSE [--add safe|block | --remove safe|block] [--entry ADRESSE_OU_DOMAINE]
  spambuntu-portalctl user prefs       --recipient ADRESSE [--lang fr|en] [--freq all|daily|weekly|never]
  spambuntu-portalctl user link        --recipient ADRESSE [--client IP]    envoie un lien d'accès ; même réponse et même durée que la boîte existe ou non
Console :
  spambuntu-portalctl admin requests [--closed]
  spambuntu-portalctl admin decide --number N --verdict accept|refuse --actor NOM [--comment TEXTE] [--confirm-danger]
  spambuntu-portalctl admin people [--search TEXTE]            listes et préférences enregistrées
  spambuntu-portalctl admin person --recipient ADRESSE
  spambuntu-portalctl admin set    --recipient ADRESSE --actor NOM [--add LISTE | --remove LISTE] [--entry E] [--lang L] [--freq F]
  spambuntu-portalctl admin status                             certificat, port, listes transmises à Rspamd

Toutes les limites fixées par l'administrateur sont vérifiées ici, à partir des sections « digest » et « portal » : le
portail, exposé aux utilisateurs, ne peut pas les contourner. Sortie : JSON.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
sys.path[:0] = [str(HERE), str(HERE.parent / "common")]                # exécuté avec python3 -I
import spambuntu_digest as digest  # noqa: E402
import spambuntu_digest_mail as letters  # noqa: E402
import spambuntu_explain as explain  # noqa: E402
import spambuntu_quarantine as quarantine  # noqa: E402
import spambuntu_users as users  # noqa: E402

CERTIFICATE = Path("/etc/spambuntu-portal/portal.crt")
LINK_DELAY = 1.5                    # durée fixe d'une demande de lien : elle ne trahit pas l'existence d'une boîte
QUARANTINE_LOG = quarantine.LOG_FILE
MAX_USER_MESSAGES = 1000


def report_message(recipient: str, qid: str) -> str:
    """Signalement par l'utilisateur."""
    try:
        res = subprocess.run([str(digest.REPORTS), "submit", "--recipient", recipient, "--qid", qid, "--source", "portail"],
                             capture_output=True, text=True, timeout=60, check=False, stdin=subprocess.DEVNULL)
        data = json.loads(res.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        raise quarantine.QuarantineError("Le signalement n'a pas pu être enregistré : réessayez plus tard") from None
    if not data.get("ok"):
        raise quarantine.QuarantineError(letters.clean(data.get("error") or "Signalement refusé", 200))
    return letters.clean(data.get("message") or "", 200)


def can_report() -> bool:
    return digest.REPORTS.is_file()


def profile(box: str, settings, store, people) -> dict:
    """Ce que le portail affiche autour de chaque page : langue, préférences et droits."""
    prefs, rules = store.prefs(box), settings.digest["recipients"]
    return {
        "recipient": box, "lang": users.language_of(box, settings.digest, people, prefs["lang"]), "prefs": prefs,
        "rights": {"safe": settings.portal["lists"]["safe"], "block": settings.portal["lists"]["block"], "domains": settings.portal["lists"]["domains"],
                   "frequency": rules["frequency"], "unsubscribe": rules["unsubscribe"], "digest": settings.digest["enabled"], "approval": settings.digest["limits"]["approval"] == "all"},
    }


def user_messages(box: str, settings, store, people, index, now: float) -> dict:
    """Messages retenus pour cette boîte. Les messages réservés suivent le réglage du résumé : rien, un nombre ou une liste."""
    addresses, since = people.addresses(box), quarantine.purge_since(index, settings.quarantine, now)
    asked, reports = store.pending_requests(box), can_report()
    limits, shown = settings.digest["limits"], settings.digest["content"]["reserved"]
    mine, reserved, blocked = [], [], 0
    for m in quarantine.listing(index=index, limit=None):
        if quarantine.undecided(m) or not any(r.lower() in addresses for r in quarantine.waiting(m)):
            continue
        entry = {"id": m["id"], "from": m["from"] or m["sender"], "subject": m["subject"], "arrived": m["arrived"], "size": m["size"], "folder": m["folder_name"],
                 "expires": quarantine.expiry_of(m, settings.quarantine, since) if settings.quarantine["purge"] else None,
                 "actions": quarantine.user_actions(m, settings, reports), "requested": m["id"] in asked,
                 "reasons": explain.sentences(m, "fr"), "reasons_en": explain.sentences(m, "en")}
        if quarantine.releasable(m, limits["max_score"], limits["blocked_folders"]):
            mine.append({**entry, "score": m["score"]})
        else:
            blocked += 1
            if shown == "list":
                reserved.append(entry)
    return {"messages": mine[:MAX_USER_MESSAGES], "total": len(mine), "blocked": 0 if shown == "none" else blocked, "reserved": reserved[:200]}


def user_message(box: str, qid: str, settings, store, people, index, now: float) -> dict:
    found = user_messages(box, settings, store, people, index, now)
    entry = next((m for m in found["messages"] if m["id"] == qid), None)
    if entry is None:
        # Un message réservé qui lui est adressé, sinon parti, déjà traité ou destiné à d'autres : ces trois cas ne se distinguent pas.
        mine = any(m["id"] == qid and any(r.lower() in people.addresses(box) for r in quarantine.waiting(m)) for m in quarantine.listing(index=index, limit=None))
        raise quarantine.QuarantineError("Ce message est examiné par l'administrateur : il ne peut pas être géré depuis votre espace" if mine
                                         else "Ce message n'est plus en quarantaine, ou vous l'avez déjà traité")
    item = quarantine.lookup(qid, index=index)
    return {"message": {**entry, "from_addr": item["from_addr"], "auth": item["auth"], "single": item["single"], "recipients": len(item["recipients"]),
                        "content": quarantine.excerpt(qid, item["size"], chars=3000)}}


def user_command(args) -> dict:
    now = time.time()
    settings, people = users.load_settings(), users.People()
    if not quarantine.RCPT_RE.fullmatch(args.recipient):
        raise users.UserError("Adresse invalide")
    box = people.primary(args.recipient)
    if not settings.portal["enabled"]:
        raise users.UserError("Le portail est fermé par votre administrateur")
    with users.Store() as store:
        if args.what == "link":
            slow = not store.allow_client(args.client, now)              # avant tout regard sur la boîte : ce refus-là peut être dit
            if not slow and settings.portal["request_link"] and settings.portal["public_url"]:
                try:
                    digest.send_link(settings, args.recipient, store, people, now)
                except Exception as exc:       # noqa: BLE001 - même réponse quoi qu'il arrive ; la cause va dans le journal
                    print(f"spambuntu-portalctl : lien non envoyé ({type(exc).__name__}: {exc})", file=sys.stderr)
            time.sleep(max(0.0, LINK_DELAY - (time.time() - now)))
            return {"slow": True} if slow else {}
        if box.rsplit("@", 1)[-1] not in settings.domains:
            raise users.UserError("Cette adresse n'est pas gérée par la passerelle")
        around = {"user": profile(box, settings, store, people)}
        if args.what == "prefs":
            if args.lang is not None or args.freq is not None:
                store.set_prefs(box, args.lang, args.freq, settings.digest, now)
                around = {"user": profile(box, settings, store, people)}
            return around
        if args.what == "lists":
            message = ""
            if args.add or args.remove:
                entry = users.change_list(box, args.add or args.remove, args.entry, bool(args.add), settings, people=people)
                store.record(box, ("add:" if args.add else "remove:") + (args.add or args.remove), "", entry, "portail", now)
                quarantine.audit(f"portail ({box})", f"{'ajoute' if args.add else 'retire'}:{args.add or args.remove}:{entry}", "-", True, QUARANTINE_LOG)
                message = entry
            mine = users.read_lists().get(box, {"safe": [], "block": []})
            return {**around, "lists": mine, "max_entries": settings.portal["lists"]["max_entries"], "entry": message}
        with quarantine.open_index() as index:
            if args.what == "messages":
                return {**around, **user_messages(box, settings, store, people, index, now)}
            if args.what == "message":
                return {**around, **user_message(box, args.id, settings, store, people, index, now)}
            if args.via == "resume" and not re.fullmatch(r"[0-9a-f]{64}", args.token):
                raise users.UserError("Ce lien n'est pas valide")
            result = quarantine.user_act(args.action, args.id, args.recipient, index=index, store=store, settings=settings, people=people, via=args.via,
                                         token=args.token, reports=report_message if can_report() else None, now=now)
            return {**around, **result}


# ----------------------------------------------------------------------------- console

def decide(number: int, verdict: str, actor: str, comment: str, confirm: bool, settings, store, people, index, now: float) -> str:
    rows = store.rows("SELECT * FROM requests WHERE id = ? AND status = 'pending'", number)
    if not rows:
        raise users.UserError("Cette demande a déjà été traitée")
    request, comment = rows[0], letters.clean(comment, 300)
    if verdict == "refuse":
        store.close_request(number, "refused", actor, comment, now)
        quarantine.audit(actor, f"refuse:{request['rcpt']}", request["qid"], True)
        told = settings.digest["limits"]["notify_refusal"] and digest.send_refusal(settings, request, comment, store, people, now)
        return f"Demande de {request['rcpt']} refusée" + (", il en est informé" if told else "")
    try:
        item = quarantine.lookup(request["qid"], index=index)
    except quarantine.QuarantineError:
        store.close_request(number, "expired", actor, comment, now)
        raise
    targets = [r for r in quarantine.waiting(item) if r.lower() in people.addresses(request["rcpt"])]
    if not targets:
        store.close_request(number, "done", actor, comment, now)
        raise users.UserError("Ce destinataire a déjà reçu ou supprimé ce message")
    message = quarantine.act("release", request["qid"], actor, index=index, to=targets if len(targets) != len(item["recipients"]) or item["served"] else (),
                             confirm_danger=confirm)
    store.close_request(number, "accepted", actor, comment, now)
    if request["approve"] and item["class"] == "user" and item["from_addr"]:
        try:
            users.change_list(request["rcpt"], "safe", item["from_addr"], True, settings, people=people)
            message += f" ; {item['from_addr']} est ajouté à sa liste sûre"
        except users.UserError as exc:
            message += f" ; expéditeur non approuvé ({exc})"
    return message


def certificate() -> dict:
    try:
        res = subprocess.run(["openssl", "x509", "-in", str(CERTIFICATE), "-noout", "-subject", "-issuer", "-enddate", "-ext", "subjectAltName", "-nameopt", "RFC2253"],
                             capture_output=True, text=True, timeout=10, check=False, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return {}
    if res.returncode != 0:
        return {}
    grab = lambda name: (re.search(rf"^{name}=\s*(.+)$", res.stdout, re.M) or ["", ""])[1].strip()  # noqa: E731
    names = re.findall(r"DNS:([^,\s]+)", res.stdout)
    out = {"subject": grab("subject"), "issuer": grab("issuer"), "names": names[:10], "self_signed": grab("subject") == grab("issuer")}
    try:
        import calendar
        out["expires"] = calendar.timegm(time.strptime(grab("notAfter"), "%b %d %H:%M:%S %Y GMT"))
    except ValueError:
        out["expires"] = None
    return out


def admin_command(args) -> dict:
    now, settings, people = time.time(), users.load_settings(), users.People()
    if args.what == "status":
        lists = users.read_lists()
        return {"certificate": certificate(), "reports": can_report(), "directory": len(people.known),
                "lists": {"people": len(lists), "safe": sum(len(v["safe"]) for v in lists.values()), "block": sum(len(v["block"]) for v in lists.values())},
                "listening": subprocess.run(["systemctl", "is-active", "--quiet", "spambuntu-portal.service"], check=False, stdin=subprocess.DEVNULL).returncode == 0}
    with users.Store() as store:
        if args.what == "requests":
            rows = store.requests("closed" if args.closed else "pending")
            with quarantine.open_index() as index:
                held = {m["id"]: m for m in quarantine.listing(index=index, limit=None)} if rows else {}
            for r in rows:
                m = held.get(r["qid"])
                r["held"] = bool(m)
                r.update({"class": m["class"], "danger": m["danger"], "score": m["score"], "folder_name": m["folder_name"]} if m else {"class": "", "danger": [], "score": None, "folder_name": ""})
            return {"requests": rows, "pending": store.value("SELECT COUNT(*) FROM requests WHERE status = 'pending'")}
        if args.what == "decide":
            if not quarantine.ACTOR_RE.fullmatch(args.actor):
                raise users.UserError("Nom d'acteur invalide")
            with quarantine.open_index() as index:
                return {"message": decide(args.number, args.verdict, args.actor, args.comment, args.confirm_danger, settings, store, people, index, now)}
        if args.what == "people":
            lists, prefs = users.read_lists(), store.all_prefs()
            last = {r["rcpt"]: r["at"] for r in store.rows("SELECT rcpt, at FROM digests")}
            needle, out = args.search.lower().strip(), []
            for box in sorted({*lists, *prefs, *last}):
                mine = lists.get(box, {"safe": [], "block": []})
                if needle and needle not in box and not any(needle in e for e in (*mine["safe"], *mine["block"])):
                    continue
                out.append({"address": box, "safe": len(mine["safe"]), "block": len(mine["block"]), **prefs.get(box, {"lang": "", "freq": ""}), "last": last.get(box)})
            return {"people": out[:300], "total": len(out)}
        if not quarantine.RCPT_RE.fullmatch(args.recipient):
            raise users.UserError("Adresse invalide")
        box = people.primary(args.recipient)
        if args.what == "set":
            if not quarantine.ACTOR_RE.fullmatch(args.actor):
                raise users.UserError("Nom d'acteur invalide")
            if args.add or args.remove:
                entry = users.change_list(box, args.add or args.remove, args.entry, bool(args.add), settings, people=people)
                quarantine.audit(f"{args.actor} pour {box}", f"{'ajoute' if args.add else 'retire'}:{args.add or args.remove}:{entry}", "-", True, QUARANTINE_LOG)
            if args.lang is not None or args.freq is not None:
                store.set_prefs(box, args.lang, args.freq, None, now)
        return {"address": box, "aliases": sorted(people.addresses(box) - {box}), "lists": users.read_lists().get(box, {"safe": [], "block": []}), "prefs": store.prefs(box),
                "lang": users.language_of(box, settings.digest, people, store.prefs(box)["lang"]), "concerned": digest.concerned(box, settings, people),
                "last": (store.rows("SELECT at, messages FROM digests WHERE rcpt = ?", box) or [None])[0],
                "history": store.rows("SELECT at, action, qid, sender, via FROM actions WHERE rcpt = ? ORDER BY at DESC LIMIT 25", box)}


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="spambuntu-portalctl", description=__doc__.split("\n\n")[0])
    groups = ap.add_subparsers(dest="group", required=True)
    user = groups.add_parser("user").add_subparsers(dest="what", required=True)
    for name in ("messages", "message", "act", "lists", "prefs", "link"):
        p = user.add_parser(name)
        p.add_argument("--recipient", required=True)
        if name in ("message", "act"):
            p.add_argument("--id", required=True)
        if name == "act":
            p.add_argument("--action", required=True, choices=quarantine.USER_ACTIONS)
            p.add_argument("--via", choices=("resume", "portail"), default="portail")
            p.add_argument("--token", default="")
        if name == "lists":
            p.add_argument("--add", choices=users.KINDS, default="")
            p.add_argument("--remove", choices=users.KINDS, default="")
            p.add_argument("--entry", default="")
        if name == "link":
            p.add_argument("--client", default="")
        if name == "prefs":
            p.add_argument("--lang", choices=("", "fr", "en"))
            p.add_argument("--freq", choices=("", *users.FREQUENCIES))
    admin = groups.add_parser("admin").add_subparsers(dest="what", required=True)
    admin.add_parser("status")
    admin.add_parser("requests").add_argument("--closed", action="store_true")
    d = admin.add_parser("decide")
    d.add_argument("--number", type=int, required=True)
    d.add_argument("--verdict", choices=("accept", "refuse"), required=True)
    d.add_argument("--actor", required=True)
    d.add_argument("--comment", default="")
    d.add_argument("--confirm-danger", action="store_true")
    admin.add_parser("people").add_argument("--search", default="")
    admin.add_parser("person").add_argument("--recipient", required=True)
    s = admin.add_parser("set")
    s.add_argument("--recipient", required=True)
    s.add_argument("--actor", required=True)
    s.add_argument("--add", choices=users.KINDS, default="")
    s.add_argument("--remove", choices=users.KINDS, default="")
    s.add_argument("--entry", default="")
    s.add_argument("--lang", choices=("", "fr", "en"))
    s.add_argument("--freq", choices=("", *users.FREQUENCIES))
    return ap


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    try:
        data = {"ok": True, **(user_command(args) if args.group == "user" else admin_command(args))}
    except Exception as exc:       # noqa: BLE001 - l'appelant attend toujours une réponse JSON ; le détail va dans le journal
        known = isinstance(exc, (quarantine.QuarantineError, users.UserError, digest.DigestError, digest.tokens.TokenError)) or type(exc).__name__ in ("ConfigError", "MailError")
        if not known:
            print(f"spambuntu-portalctl : {type(exc).__name__}: {exc}", file=sys.stderr)
        data = {"ok": False, "error": str(exc) if known else "Erreur interne : réessayez, puis prévenez votre administrateur"}
    print(json.dumps(data, ensure_ascii=False))
    return 0 if data["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
