#!/usr/bin/env python3
"""Résumé de quarantaine : un courriel par destinataire, avec des liens signés pour gérer ses messages.

  spambuntu-digest tick                         passage de la minuterie (toutes les 5 minutes) : envois prévus, avis
  spambuntu-digest run [--dry-run]              envoi immédiat, hors planification
  spambuntu-digest status                       dernier et prochain envoi (JSON)
  spambuntu-digest test --to ADRESSE [--lang fr|en]    résumé d'exemple
  spambuntu-digest preview --recipient ADRESSE  résumé que cette boîte recevrait maintenant (JSON, liens neutralisés)
  spambuntu-digest migrate                      reprend les réglages de la 0.3.0 (mail.json)

Exécuté en root. Chaque destinataire ne voit que ses propres messages. Les réglages sont ceux de la section « digest ».
Un lien d'action contient un jeton signé (portail : spambuntu_tokens) qui désigne une action, un message et un
destinataire ; le portail demande une confirmation avant d'agir, et le programme de quarantaine vérifie toutes les
limites. Les anciens liens de la 0.3.0 (servis par la console) restent valables jusqu'à leur expiration : `make_token`
et `verify_token`, signés avec une clé dérivée de la clé secrète de la console.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import email.message
import email.utils
import fcntl
import hashlib
import hmac
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
sys.path[:0] = [str(HERE), str(HERE.parent / "common")]                # exécuté avec python3 -I
import spambuntu_digest_mail as letters  # noqa: E402
import spambuntu_inject as injector  # noqa: E402
import spambuntu_quarantine as quarantine  # noqa: E402
import spambuntu_schedule as schedule  # noqa: E402
import spambuntu_tokens as tokens  # noqa: E402

WEBUI_CONF = Path("/etc/spambuntu/webui.json")
STATE_FILE = Path("/var/lib/spambuntu/mail/digest-state.json")        # 0.3.0 : messages déjà signalés
LOCK_FILE = Path("/run/lock/spambuntu-digest.lock")
TOKEN_TTL = 3 * 86400                                                  # anciens liens
RETRY = 3600                                                           # un envoi en échec est retenté pendant une heure
MAX_RECIPIENTS = 20000
SENDMAIL = "/usr/sbin/sendmail"
SCOPE_ACTION, SCOPE_ENTRY = "resume", "entree"


class DigestError(Exception):
    pass


# ----------------------------------------------------------------------------- anciens jetons (0.3.0, servis par la console)

def _key(secret: str) -> bytes:
    return hmac.new(secret.encode(), b"spambuntu-digest-v1", hashlib.sha256).digest()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def make_token(secret: str, queue_id: str, recipient: str, now: float | None = None, scope: str = "r") -> str:
    """scope « r » : libérer un message ; « l » : consulter la liste de ses messages (queue_id = « - »)."""
    payload = _b64(f"{scope}|{queue_id}|{recipient}|{int((now or time.time()) + TOKEN_TTL)}".encode())
    return payload + "." + _b64(hmac.new(_key(secret), payload.encode(), hashlib.sha256).digest()[:16])


def verify_token(secret: str, token: str, now: float | None = None, scope: str = "r") -> tuple:
    """Retourne (identifiant de file, destinataire) ou lève DigestError. Le jeton doit être de la portée demandée."""
    try:
        payload, sig = token.split(".")
        good = _b64(hmac.new(_key(secret), payload.encode(), hashlib.sha256).digest()[:16])
        if not hmac.compare_digest(sig, good):
            raise ValueError
        token_scope, queue_id, recipient, expires = _unb64(payload).decode().split("|")
        if token_scope != scope:
            raise ValueError
        if int(expires) < (now or time.time()):
            raise DigestError("Ce lien a expiré")
    except DigestError:
        raise
    except (ValueError, UnicodeError):
        raise DigestError("Lien invalide") from None
    if not quarantine.RCPT_RE.fullmatch(recipient) or not (queue_id == "-" if scope == "l" else quarantine.QUEUE_ID_RE.fullmatch(queue_id)):
        raise DigestError("Lien invalide")
    return queue_id, recipient


def load_secret(path: Path = WEBUI_CONF) -> str:
    try:
        return str(json.loads(path.read_text(encoding="utf-8"))["secret_key"])
    except (OSError, ValueError, KeyError):
        raise DigestError("Clé de la console illisible") from None


# ----------------------------------------------------------------------------- liens

class PortalLinks(letters.Links):
    """Liens du portail. Un lien d'action sert une fois ; le lien d'entrée ouvre une session courte."""

    def __init__(self, base: str, key: bytes, generation: int, hours: int, now: float):
        self.base, self.key, self.generation, self.ttl, self.now = base, key, generation, hours * 3600, now
        self.expires = now + self.ttl

    def action(self, verb, qid, recipient):
        return f"{self.base}/a/{tokens.sign(self.key, SCOPE_ACTION, [self.generation, verb, qid, recipient], self.ttl, self.now)}"

    def portal(self, recipient, page="messages"):
        return f"{self.base}/e/{tokens.sign(self.key, SCOPE_ENTRY, [self.generation, recipient, page], self.ttl, self.now)}"


class ConsoleLinks(letters.Links):
    """Liens de la 0.3.0, tant que l'adresse publique du portail n'est pas renseignée : libérer et voir ses messages."""

    def __init__(self, base: str, secret: str, now: float):
        self.base, self.secret, self.now, self.expires = base, secret, now, now + TOKEN_TTL

    def action(self, verb, qid, recipient):
        return f"{self.base}/digest/{make_token(self.secret, qid, recipient, self.now)}" if verb == "release" else None

    def portal(self, recipient, page="messages"):
        return f"{self.base}/mes-messages/{make_token(self.secret, '-', recipient, self.now, 'l')}" if page == "messages" else None


def links_for(settings, now: float, key_path: Path | None = None, webui_conf: Path | None = None) -> letters.Links:
    if settings.portal["enabled"] and settings.portal["public_url"]:
        key = tokens.load_key(key_path or tokens.KEY_PATH)
        return PortalLinks(settings.portal["public_url"], key, settings.portal["generation"], settings.digest["link_hours"], now)
    if settings.digest["console_url"]:
        return ConsoleLinks(settings.digest["console_url"], load_secret(webui_conf or WEBUI_CONF), now)
    return letters.Links()


# ----------------------------------------------------------------------------- qui reçoit quoi

def concerned(address: str, settings, people) -> bool:
    """La boîte reçoit-elle le résumé, d'après les réglages de l'administrateur ?"""
    rules = settings.digest["recipients"]
    if any(people.matches(address, target) for target in rules["exclude"]):
        return False
    if rules["mode"] == "all":
        return True
    return any(people.matches(address, target) for target in [*rules["domains"], *(f"groupe:{g}" for g in rules["groups"])])


def wants(address: str, settings, prefs: dict, last: float, now: float) -> bool:
    """Fréquence choisie par l'utilisateur, si l'administrateur la laisse choisir. `last` : son dernier résumé."""
    rules, freq, tz = settings.digest["recipients"], prefs.get("freq", ""), settings.digest["schedule"]["timezone"]
    if freq == "never":
        return not rules["unsubscribe"]
    if not rules["frequency"]:
        return True
    if freq == "daily":
        return last < schedule.day_start(now, tz)
    if freq == "weekly":
        return last < schedule.week_start(now, tz)
    return True


def prepare(settings, items: list, store, people, now: float, *, since: float = 0.0, scheduled: bool = True, only: str = "") -> list:
    """Résumés à envoyer : [Letter]. `scheduled` : applique la fréquence choisie par chacun ; `only` : une seule boîte, sans condition."""
    digest, content = settings.digest, settings.digest["content"]
    window = users().config.get("digest").PERIODS[digest["period"]]
    boxes: dict = {}
    for m in items:
        if m["folder"] in content["excluded_folders"] or quarantine.undecided(m):
            continue
        for rcpt in quarantine.waiting(m):
            if quarantine.RCPT_RE.fullmatch(rcpt) and rcpt.lower().rsplit("@", 1)[-1] in settings.domains:
                box = people.primary(rcpt)
                boxes.setdefault(box if box.rsplit("@", 1)[-1] in settings.domains else rcpt.lower(), {})[m["id"]] = m
    history = {r["rcpt"]: r for r in store.rows("SELECT rcpt, at, slot FROM digests")}
    if digest["when"] == "always":
        for address in (*people.known, *history):
            if address.rsplit("@", 1)[-1] in settings.domains:
                boxes.setdefault(address, {})
    prefs, everyone = store.all_prefs(), {r["qid"] for r in store.rows("SELECT qid FROM seen WHERE rcpt = '*'")}
    redirect = {r["from"]: r["to"] for r in digest["recipients"]["redirect"]}
    expiry = (lambda m: quarantine.expiry_of(m, settings.quarantine, since)) if settings.quarantine["purge"] else (lambda m: None)
    out = []
    for box in sorted([only] if only else boxes):
        mine = list(boxes.get(box, {}).values())
        my_prefs, last = prefs.get(box, {}), history.get(box, {}).get("at", 0)
        if not only and (not concerned(box, settings, people) or scheduled and not wants(box, settings, my_prefs, last, now)):
            continue
        to = redirect.get(box, box)
        if to.rsplit("@", 1)[-1] not in settings.domains:
            continue                                     # jamais vers l'extérieur, même par une redirection
        seen = everyone | {r["qid"] for r in store.rows("SELECT qid FROM seen WHERE rcpt = ?", box)}
        fresh, old, reserved, novelty = [], [], [], False
        for m in mine:
            actions = quarantine.user_actions(m, settings, REPORTS.is_file())
            entry = {**m, "actions": [a for a in actions if digest["actions"].get(a)], "expires": expiry(m)}
            recent = window is None or now - m["arrived"] <= window
            if not quarantine.releasable(m, digest["limits"]["max_score"], digest["limits"]["blocked_folders"]):
                if recent and (m["id"] not in seen or digest["period"] != "last"):
                    reserved.append(entry)
                    novelty |= m["id"] not in seen and content["reserved"] == "list"
            elif recent and (m["id"] not in seen or digest["period"] != "last"):
                fresh.append(entry)
                novelty |= m["id"] not in seen
            elif content["reminder"] or digest["when"] != "new" or only:
                old.append(entry)
        if not only and (digest["when"] == "new" and not novelty or digest["when"] == "pending" and not fresh and not old and not (reserved and novelty)):
            continue
        room, sort = content["max_items"], content["sort"]
        shown = letters.sorted_items(fresh, sort)[:room]
        shown_old = letters.sorted_items(old, sort)[: room - len(shown)]
        lang = users().language_of(box, digest, people, my_prefs.get("lang", ""))
        out.append(letters.Letter(recipient=box, to=to, lang=lang, fresh=shown, old=shown_old, reserved=letters.sorted_items(reserved, sort),
                                  total=len(fresh) + len(old), now=now))
    return out[:MAX_RECIPIENTS]


REPORTS = Path("/usr/local/sbin/spambuntu-reports")     # signalement par les utilisateurs (chantier « menaces »)


def users():
    import spambuntu_users
    return spambuntu_users


# ----------------------------------------------------------------------------- envoi

def hostname_of(settings) -> str:
    return settings.mail["hostname"] or socket.getfqdn()


def logo_of(settings) -> bytes:
    return base64.b64decode(settings.digest["brand"]["logo"]) if settings.digest["brand"]["logo"] else b""


def send(msg: email.message.EmailMessage) -> bool:
    """Remet un courriel par le service interne de Postfix ; à défaut (configuration pas encore appliquée), par sendmail."""
    sender = email.utils.parseaddr(str(msg["From"]))[1]
    to = email.utils.parseaddr(str(msg["To"]))[1]
    if injector.available():
        try:
            injector.deliver(sender, [to], msg.as_bytes())
            return True
        except injector.InjectError as exc:
            print(f"Remise à {to} impossible : {exc}", file=sys.stderr)
            return False
    try:
        res = subprocess.run([SENDMAIL, "-i", "-f", sender, "--", to], input=msg.as_bytes(), capture_output=True, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return res.returncode == 0


def send_all(settings, items: list, store, people, now: float, *, kind: str = "scheduled", slot: float | None = None, since: float = 0.0,
             sender=send, links: letters.Links | None = None, dry_run: bool = False) -> dict:
    """Compose et envoie les résumés. Un destinataire est noté comme servi dès que son courriel est accepté : une panne au milieu
    ne provoque ni oubli ni doublon."""
    links = links or links_for(settings, now)
    report = {"recipients": 0, "messages": 0, "failed": 0}
    done = {r["rcpt"] for r in store.rows("SELECT rcpt FROM digests WHERE slot = ?", slot)} if slot else set()
    host, logo = hostname_of(settings), logo_of(settings)
    for letter in prepare(settings, items, store, people, now, since=since, scheduled=kind == "scheduled"):
        if letter.recipient in done:
            continue
        if not dry_run and not sender(letters.compose(letter, settings.digest, links, host, logo)):
            report["failed"] += 1
            continue
        report["recipients"] += 1
        report["messages"] += len(letter.fresh) + len(letter.old)
        if dry_run:
            continue
        store.db.execute("BEGIN")
        store.db.executemany("INSERT OR REPLACE INTO seen VALUES (?, ?, ?)", [(letter.recipient, m["id"], now) for m in (*letter.fresh, *letter.old, *letter.reserved)])
        store.db.execute("INSERT OR REPLACE INTO digests VALUES (?, ?, ?, ?)", (letter.recipient, now, slot or 0, letter.total))
        store.db.execute("COMMIT")
    if not dry_run:
        store.db.execute("INSERT INTO runs VALUES (?, ?, ?, ?, ?, ?, '')", (now, kind, slot, report["recipients"], report["messages"], report["failed"]))
    return report


def notify_requests(settings, store, now: float, sender=send) -> int:
    """Prévient les administrateurs des nouvelles demandes de libération : un seul courriel par passage de la minuterie."""
    fresh = store.rows("SELECT * FROM requests WHERE status = 'pending' AND notified = 0 ORDER BY at LIMIT 500")
    addresses = settings.digest["limits"]["notify"]
    if not fresh:
        return 0
    if not addresses:
        return 0
    lines = [f"- {r['rcpt']} demande « {letters.inert(letters.clean(r['subject'], 90)) or '(sans objet)'} » de {letters.inert(letters.clean(r['sender'], 80))}"
             + (" (message réservé à l'administrateur)" if r["kind"] == "reserved" else "") for r in fresh[:20]]
    if len(fresh) > 20:
        lines.append(f"… et {len(fresh) - 20} autre(s).")
    count = len(fresh)
    subject = f"{count} demande{'s' if count > 1 else ''} de libération à traiter"
    ok = False
    for address in addresses:
        msg = letters.compose_notice(settings.digest, hostname_of(settings), address, "fr", subject,
                                     ["Des utilisateurs demandent la remise de messages retenus :", "\n".join(lines),
                                      "Ouvrez la console, page Quarantaine, onglet Demandes, pour accepter ou refuser."], None, now, logo_of(settings))
        ok = sender(msg) or ok
    if ok:
        store.db.executemany("UPDATE requests SET notified = 1 WHERE id = ?", [(r["id"],) for r in fresh])
    return count if ok else 0


def send_link(settings, address: str, store, people, now: float, sender=send) -> bool:
    """Envoie un lien d'accès au portail à une boîte d'un domaine protégé. False si rien n'est parti (l'appelant ne le dit pas)."""
    box = people.primary(address)
    if box.rsplit("@", 1)[-1] not in settings.domains or (people.known and box not in people.known) or not store.allow_link(box, now, box in people.known):
        return False
    lang = users().language_of(box, settings.digest, people, store.prefs(box)["lang"])
    url = PortalLinks(settings.portal["public_url"], tokens.load_key(), settings.portal["generation"], 1, now).portal(box)
    name = settings.digest["brand"]["name"] or "Spambuntu"
    if lang == "en":
        subject, body, label = f"Your access to the {name} mail portal", ["You asked for access to your held messages. This link works for one hour.",
                                                                       "If you did not ask for it, ignore this email: nobody else received the link."], "Open my messages"
    else:
        subject, body, label = f"Votre accès au portail de messagerie {name}", ["Vous avez demandé à consulter vos messages retenus. Ce lien est valable une heure.",
                                                                               "Si vous n'êtes pas à l'origine de cette demande, ignorez ce courriel : personne d'autre n'a reçu le lien."], "Ouvrir mes messages"
    return sender(letters.compose_notice(settings.digest, hostname_of(settings), box, lang, subject, body, (url, label), now, logo_of(settings)))


def send_refusal(settings, request: dict, comment: str, store, people, now: float, sender=send) -> bool:
    lang = users().language_of(request["rcpt"], settings.digest, people, store.prefs(request["rcpt"])["lang"])
    subject, sender_text = letters.inert(letters.clean(request["subject"], 120)), letters.inert(letters.clean(request["sender"], 100))
    if lang == "en":
        title, body = "Your request was declined", [f"The administrator decided not to deliver “{subject}” from {sender_text}."]
        body += [f"Comment: {comment}"] if comment else []
    else:
        title, body = "Votre demande a été refusée", [f"L'administrateur a décidé de ne pas remettre « {subject} » de {sender_text}."]
        body += [f"Commentaire : {comment}"] if comment else []
    return sender(letters.compose_notice(settings.digest, hostname_of(settings), request["rcpt"], lang, title, body, None, now, logo_of(settings)))


# ----------------------------------------------------------------------------- minuterie

@contextlib.contextmanager
def exclusive(path: Path = LOCK_FILE):
    """Un seul envoi à la fois : la minuterie et « Envoyer maintenant » ne se doublent pas."""
    with open(path, "a", encoding="utf-8") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        yield


def import_old_state(store, path: Path = STATE_FILE) -> None:
    """Messages déjà signalés par la 0.3.0 : ils ne sont pas annoncés comme nouveaux après la mise à jour."""
    if store.get_meta("old_state"):
        return
    with contextlib.suppress(OSError, ValueError, AttributeError):
        sent = json.loads(path.read_text(encoding="utf-8")).get("sent", {})
        store.db.executemany("INSERT OR IGNORE INTO seen VALUES ('*', ?, ?)", [(str(q), float(t)) for q, t in sent.items() if quarantine.QUEUE_ID_RE.fullmatch(str(q))])
    store.set_meta("old_state", "1")


def tick(settings, load_items, store, people, now: float, sender=send, links=None) -> dict:
    """Un passage de la minuterie. `load_items()` rend (messages retenus, début du nettoyage) : appelé seulement s'il y a un envoi."""
    report = {"requests": notify_requests(settings, store, now, sender)}
    plan = settings.digest["schedule"]
    if not settings.digest["enabled"]:
        store.set_meta("last_slot", "")
        return report
    last = store.get_meta("last_slot")
    if not last:                                          # résumé activé à l'instant : le premier envoi est le prochain horaire
        store.set_meta("last_slot", now)
        return report
    slot = schedule.due(plan, float(last), now)
    if slot is None:
        return report
    import_old_state(store)
    items, since = load_items()
    report.update(send_all(settings, items, store, people, now, slot=slot, since=since, sender=sender, links=links))
    if not report["failed"] or now - slot > RETRY:
        store.set_meta("last_slot", slot)
    return report


def status(settings, items: list, store, people, now: float, since: float) -> dict:
    waiting = prepare(settings, items, store, people, now, since=since, scheduled=False)
    mode = "portal" if settings.portal["enabled"] and settings.portal["public_url"] else ("console" if settings.digest["console_url"] else "none")
    return {
        "enabled": settings.digest["enabled"], "next": schedule.next_slot(settings.digest["schedule"], now) if settings.digest["enabled"] else None,
        "timezone": settings.digest["schedule"]["timezone"] or schedule.system_zone_name(), "links": mode,
        "runs": store.rows("SELECT at, kind, slot, recipients, messages, failed FROM runs ORDER BY at DESC LIMIT 15"),
        "waiting": {"recipients": len(waiting), "messages": sum(x.total for x in waiting)},
        "unsubscribed": store.value("SELECT COUNT(*) FROM prefs WHERE freq = 'never'"),
    }


def migrate(conf_dir: Path | None = None) -> str:
    """Enregistre la section « digest » à partir de mail.json, une seule fois."""
    config = users().config
    conf_dir = Path(conf_dir or config.CONF_DIR)
    if (conf_dir / "digest.json").exists():
        return "Réglages du résumé déjà en place"
    config.store("digest", users().load_settings(conf_dir).digest, conf_dir, config.SECRETS_DIR)
    return "Réglages du résumé repris de la configuration de messagerie"


# ----------------------------------------------------------------------------- ligne de commande

def _items(settings) -> tuple:
    with quarantine.open_index() as index:
        items = quarantine.listing(index=index, limit=None)
        return items, quarantine.purge_since(index, settings.quarantine, time.time())


def command(args) -> dict:
    u, now = users(), time.time()
    if args.cmd == "migrate":
        return {"message": migrate()}
    settings, people = u.load_settings(), u.People()
    if args.cmd == "test":
        lang = args.lang or u.language_of(args.to, settings.digest, people)
        if not quarantine.RCPT_RE.fullmatch(args.to) or args.to.lower().rsplit("@", 1)[-1] not in settings.domains:
            raise DigestError("L'essai ne peut partir que vers une adresse de vos domaines")
        links = letters.SampleLinks(now, settings.digest["link_hours"], settings.portal["public_url"] or "https://portail.invalid/")
        letter = letters.sample_letter(args.to.lower(), lang, now, settings.digest)
        if not send(letters.compose(letter, settings.digest, links, hostname_of(settings), logo_of(settings))):
            raise DigestError("Postfix n'a pas accepté le message d'essai (voir le journal)")
        return {"message": f"Résumé d'essai envoyé à {args.to}"}
    with u.Store() as store:
        if args.cmd == "tick":
            with exclusive():
                with contextlib.suppress(u.UserError, OSError):
                    u.publish_lists(settings, people=people)          # l'annuaire a pu changer (alias)
                return tick(settings, lambda: _items(settings), store, people, now)
        items, since = _items(settings)
        if args.cmd == "status":
            return status(settings, items, store, people, now, since)
        if args.cmd == "preview":
            box = people.primary(args.recipient)
            if box.rsplit("@", 1)[-1] not in settings.domains:
                raise DigestError("Cette adresse n'appartient pas à vos domaines")
            letter = prepare(settings, items, store, people, now, since=since, only=box)[0]
            links = letters.SampleLinks(now, settings.digest["link_hours"])
            return {"subject": letters.subject_of(letter, settings.digest), "html": letters.render_html(letter, settings.digest, links, "cid:logo" if logo_of(settings) else ""),
                    "text": letters.render_text(letter, settings.digest, links), "to": letter.to}
        with exclusive():
            import_old_state(store)
            return send_all(settings, items, store, people, now, kind="manual", since=since, dry_run=args.dry_run)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-digest", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("tick", help="passage de la minuterie")
    r = sub.add_parser("run", help="envoi immédiat")
    r.add_argument("--dry-run", action="store_true", help="compte les destinataires sans rien envoyer")
    sub.add_parser("status")
    sub.add_parser("migrate")
    t = sub.add_parser("test")
    t.add_argument("--to", required=True)
    t.add_argument("--lang", choices=("fr", "en"), default="")
    p = sub.add_parser("preview")
    p.add_argument("--recipient", required=True)
    args = ap.parse_args(argv)
    try:
        data = {"ok": True, **command(args)}
    except Exception as exc:       # noqa: BLE001 - la console attend toujours une réponse JSON ; le détail va dans le journal
        known = isinstance(exc, (DigestError, quarantine.QuarantineError, tokens.TokenError)) or type(exc).__name__ in ("ConfigError", "MailError", "UserError")
        print(f"spambuntu-digest : {type(exc).__name__}: {exc}", file=sys.stderr)
        data = {"ok": False, "error": str(exc) if known else "Erreur interne du résumé (voir le journal de spambuntu-digest)"}
    print(json.dumps(data, ensure_ascii=False))
    return 0 if data["ok"] and not data.get("failed") else 1


if __name__ == "__main__":
    sys.exit(main())
