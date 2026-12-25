#!/usr/bin/env python3
"""Outils des pages Connexion SMTP, TLS et Réputation. Sortie : JSON.

  spambuntu-smtpctl relay-test --server HÔTE:PORT --domain D [--recipient R] [--tls may|encrypt|secure|none]
                                           dialogue SMTP avec un serveur de destination, sans envoyer de message
  spambuntu-smtpctl certs [--watch]        certificats en place ; --watch signale ceux qui expirent bientôt (minuterie)
  spambuntu-smtpctl csr --name N... [--org O] [--country FR] [--type ec|rsa]    clé et demande de signature
  spambuntu-smtpctl csr-show               dernière demande de signature
  spambuntu-smtpctl activity --hours N     refus et observations à la connexion
  spambuntu-smtpctl lists --resolver active|system|local                        diagnostic des listes DNS
  spambuntu-smtpctl bayes | bayes-reset    état et remise à zéro du filtre bayésien
  spambuntu-smtpctl postfix-dns            donne à Postfix le résolveur choisi (unité spambuntu-postfix-dns)

Lancé en root par la console (sudoers), sous-commande par sous-commande : chaque argument est validé ici.
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import contextlib
import datetime
import json
import os
import re
import secrets
import smtplib
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
sys.path[:0] = [str(HERE), str(HERE.parent / "config"), str(HERE.parent / "common")]
import spambuntu_certs as certs  # noqa: E402
import spambuntu_config as config  # noqa: E402
import spambuntu_events as events  # noqa: E402
import spambuntu_logs as logs  # noqa: E402
import spambuntu_mail as mailcfg  # noqa: E402

CSR_FILE = Path("/var/lib/spambuntu/mail/tls-request.csr")
WATCH_FILE = Path("/var/lib/spambuntu/mail/cert-watch.json")
WARN_DAYS = 30
SMTP_TIMEOUT = 10


class ToolError(Exception):
    """Argument ou opération refusés (message destiné à l'administrateur)."""


# --------------------------------------------------------------------------- essai d'un serveur de destination

def _said(reply) -> str:
    code, text = reply
    return f"{code} {text.decode('utf-8', 'replace') if isinstance(text, bytes) else text}".replace("\n", " · ")[:300]


def relay_test(server: str, domain: str, recipient: str = "", tls: str = "may", hostname: str = "", private_ca: str = "") -> dict:
    """Dialogue SMTP jusqu'à RCPT, jamais DATA. Chaque étape : {"name", "level", "detail"}."""
    host, port = server.rsplit(":", 1)
    steps: list = []

    def step(level: str, name: str, detail: str = "") -> None:
        steps.append({"level": level, "name": name, "detail": detail[:400]})

    def result() -> dict:
        return {"ok": True, "server": server, "reachable": not any(s["level"] == "error" for s in steps), "steps": steps}
    try:
        address = socket.getaddrinfo(host, int(port), socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    except OSError:
        step("error", "Nom du serveur", f"{host} est introuvable dans le DNS de l'appliance")
        return result()
    started = time.monotonic()
    session = smtplib.SMTP(timeout=SMTP_TIMEOUT, local_hostname=hostname or None)
    session._host = host                                 # nom attendu par starttls() ; connect() ne le retient pas
    try:
        code, banner = session.connect(host, int(port))
    except (OSError, smtplib.SMTPException) as exc:
        text = "aucune réponse (pare-feu ?)" if isinstance(exc, TimeoutError) else "connexion refusée : aucun service sur ce port" if isinstance(exc, ConnectionRefusedError) else str(exc)
        step("error", "Connexion", f"{address}, port {port} : {text}")
        return result()
    try:
        step("ok" if code == 220 else "error", "Connexion", f"{address}, port {port}, {round((time.monotonic() - started) * 1000)} ms · {_said((code, banner))}")
        if code != 220:
            return result()
        reply = session.ehlo()
        if reply[0] != 250:
            reply = session.helo()
        step("ok" if reply[0] == 250 else "error", "EHLO", _said(reply).split(" · ")[0])
        if session.has_extn("starttls") and tls != "none":
            context = ssl.create_default_context()
            if private_ca:
                context.load_verify_locations(cadata=private_ca)
            if tls != "secure":
                context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
            try:
                session.starttls(context=context)
                session.ehlo()
                sock = session.sock
                info = certs.describe(ssl.DER_cert_to_PEM_cert(sock.getpeercert(True)), host)
                step("ok", "TLS", f"{sock.version()}, {sock.cipher()[0]} · certificat de {', '.join(info['names'][:3]) or info['subject']}, expire dans {info['days_left']} jours"
                     + (" · vérifié" if tls == "secure" else " · auto-signé" if info["self_signed"] else ""))
                if tls != "secure" and (info["expired"] or not info["covers_host"]):
                    step("warn", "Certificat", "expiré" if info["expired"] else f"il ne couvre pas le nom {host} : « Certificat vérifié » refuserait ce serveur")
            except ssl.SSLCertVerificationError as exc:
                step("error", "TLS", f"certificat refusé : {exc.verify_message}")
                return result()
            except (ssl.SSLError, OSError, smtplib.SMTPException, certs.CertError) as exc:
                step("error" if tls in ("encrypt", "secure") else "warn", "TLS", f"négociation impossible : {exc}")
                return result()
        elif tls in ("encrypt", "secure"):
            step("error", "TLS", "le serveur ne propose pas STARTTLS alors que le chiffrement est exigé")
        else:
            step("ok" if tls == "none" else "warn", "TLS", "désactivé pour ce domaine" if tls == "none" else "non proposé : le courrier circulera en clair jusqu'à ce serveur")
        size = session.esmtp_features.get("size", "")
        if size.isdigit() and int(size):
            step("ok", "Taille maximale", f"{int(size) // 1048576} Mo")
        reply = session.mail("")
        if reply[0] != 250:
            step("error", "Expéditeur", _said(reply))
            return result()
        if recipient:
            reply = session.rcpt(recipient)
            step("ok" if reply[0] in (250, 251) else "error", f"Destinataire {recipient}", _said(reply))
        unknown = f"verification-{secrets.token_hex(5)}@{domain}"
        reply = session.rcpt(unknown)
        if reply[0] in (250, 251):
            step("warn", "Destinataire inexistant", "accepté : ce serveur dit oui à toute adresse. La vérification auprès du serveur de destination est sans effet ; utilisez l'annuaire.")
        else:
            step("ok" if reply[0] >= 500 else "warn", "Destinataire inexistant", f"refusé, la vérification des destinataires fonctionne · {_said(reply)}" if reply[0] >= 500 else _said(reply))
    except (OSError, smtplib.SMTPException) as exc:
        step("error", "Dialogue interrompu", str(exc) or type(exc).__name__)
    finally:
        with contextlib.suppress(OSError, smtplib.SMTPException):
            session.quit()
    return result()


# --------------------------------------------------------------------------- certificats

def cert_report(cfg: dict, hostname: str) -> dict:
    section = config.get("tls")
    out = []
    for name, (crt, key, *_rest) in section.FILES.items():
        item = {"service": name, "title": section.TARGETS[name], "managed": name in cfg["cert_targets"]}
        try:
            text = crt.read_text(encoding="ascii")
            item.update(certs.describe(text, hostname), present=True)
            item["key_ok"] = certs.matches(certs.load_chain(text)[0], certs.load_key(key.read_text(encoding="ascii")))
        except FileNotFoundError:
            item["present"] = False
        except (OSError, ValueError, certs.CertError) as exc:
            item.update(present=False, error=str(exc))
        out.append(item)
    return {"ok": True, "hostname": hostname, "certificates": out}


def watch(report: dict, now: float | None = None, path: Path = WATCH_FILE, emit=events.emit) -> list:
    """Signale une fois par jour les certificats qui expirent dans moins de 30 jours (journal d'événements : alertes, SIEM)."""
    today = time.strftime("%Y-%m-%d", time.localtime(now))
    if (mailcfg.read_json(path, {}) or {}).get("day") == today:
        return []
    found = [c for c in report["certificates"] if c.get("present") and c["days_left"] < WARN_DAYS]
    for c in found:
        emit("tls", "certificate", detail={"service": c["service"], "days_left": c["days_left"], "subject": c["subject"], "sha256": c["sha256"]})
    mailcfg.write_atomic(path, json.dumps({"day": today, "expiring": [c["service"] for c in found]}))
    return found


def make_csr(names: list, org: str, country: str, kind: str) -> dict:
    names = list(dict.fromkeys(config.as_host(n, "Nom d'hôte") if not n.startswith("*.") else "*." + config.as_domain(n[2:], "Nom d'hôte") for n in names))
    if not 1 <= len(names) <= 20:
        raise ToolError("Indiquez de 1 à 20 noms d'hôte")
    org = config.as_text(org, "Organisation", max_len=64)
    country = config.as_text(country, "Pays", max_len=2, pattern="[A-Z]{2}")
    csr, key = certs.make_csr(names, org, country, kind)
    mailcfg.write_atomic(config.get("tls").PENDING_KEY, key, 0o600)
    mailcfg.write_atomic(CSR_FILE, csr, 0o644)
    return {"ok": True, "csr": csr, "names": names}


# --------------------------------------------------------------------------- activité à la connexion (journal de Postfix)

IP = r"\[([0-9a-fA-F:.]+)\]"
CLASSES = (                                              # (clé, libellé, expression ; le groupe 1 est l'adresse du client)
    ("pregreet", "Client qui parle avant la bannière", re.compile(rf"PREGREET \d+ after [\d.]+ from {IP}")),
    ("dnsbl", "Adresse listée (filtre d'entrée)", re.compile(rf"DNSBL rank \d+ for {IP}")),
    ("protocol", "Protocole SMTP non respecté", re.compile(rf"(?:COMMAND PIPELINING|NON-SMTP COMMAND|BARE NEWLINE).*? from {IP}")),
    ("concurrent", "Trop de connexions simultanées", re.compile(rf"Connection concurrency limit exceeded: \d+ from \S*{IP}")),
    ("rate", "Trop de connexions par minute", re.compile(rf"Connection rate limit exceeded: \d+ from \S*{IP}")),
    ("errors", "Trop d'erreurs dans une session", re.compile(rf"too many errors after \S+(?: \(\d+ bytes\))? from \S*{IP}")),
)
REJECT_RE = re.compile(rf"NOQUEUE: reject(?:_warning)?: \S+ from \S*{IP}(?::\d+)?: (\d{{3}}) \S+ (.*)$")
REASONS = (
    ("dnsbl_refused", "Adresse listée : refusée par le filtre d'entrée", re.compile(r"blocked using")),
    ("protocol_refused", "Client trop pressé : refusé par le filtre d'entrée", re.compile(r"Protocol error")),
    ("helo", "HELO refusé", re.compile(r"Helo command rejected")),
    ("harvest", "Récolte d'adresses", re.compile(r"Too many unknown recipients")),
    ("blocked", "Adresse bloquée par l'administrateur", re.compile(r"Access denied by local policy|Service (?:denied|unavailable|currently unavailable)")),
    ("rdns", "Nom inverse absent ou incohérent", re.compile(r"cannot find your (?:reverse )?hostname|Reverse host name")),
    ("sender", "Domaine expéditeur inexistant", re.compile(r"Sender address rejected: (?:Domain not found|Malformed DNS|Unknown)")),
    ("plaintext", "Session non chiffrée", re.compile(r"[Ss]ession encryption is required")),
    ("recipient", "Destinataire inconnu", re.compile(r"User unknown|undeliverable address|Recipient address rejected")),
    ("relay", "Domaine non pris en charge", re.compile(r"Relay access denied")),
)


def classify(line: str):
    """(clé, libellé, adresse IP, refusé ?) d'une ligne du journal, ou None."""
    m = REJECT_RE.search(line)
    if m:
        ip, code, text = m.groups()
        for key, label, regex in REASONS:
            if regex.search(text):
                return key, label, ip, True
        return "other", "Autre refus", ip, True
    for key, label, regex in CLASSES:
        m = regex.search(line)
        if m:
            return key, label, m.group(1), key in ("concurrent", "rate", "errors")
    return None


def _stamp(line: str, now: float) -> float | None:
    text = line.split(" ", 1)[0]
    try:
        return datetime.datetime.fromisoformat(text).timestamp()
    except ValueError:
        pass
    try:                                                 # ancien format de syslog, sans année
        parsed = time.strptime(f"{time.localtime(now).tm_year} {line[:15]}", "%Y %b %d %H:%M:%S")
        value = time.mktime(parsed)
        return value - 365 * 86400 if value > now + 86400 else value
    except ValueError:
        return None


OBSERVABLE = tuple(f"SPAMBUNTU_{x}" for x in ("HELO_", "RDNS_", "SENDER_DOMAIN", "IP_BLOCKED", "COUNTRY", "ASN", "NEW_DOMAIN"))      # peuvent aussi valoir des points


def observed(hours: int, now: float, rspamd_log: Path | None = None) -> list:
    """Contrôles en observation ou en points : nombre de messages reçus où chaque symbole est apparu."""
    names = json.loads((HERE / "symbols.d" / "reputation.json").read_text(encoding="utf-8"))
    counts, clients, points = collections.Counter(), collections.defaultdict(collections.Counter), {}
    for record in logs.read_records(hours, now, rspamd_log or logs.LOG_FILE):
        for symbol in {s["name"]: s["score"] for s in record["sym_all"] if s["name"] in names and s["name"].startswith("SPAMBUNTU_")}.items():
            counts[symbol[0]] += 1
            clients[symbol[0]][record["ip"]] += 1
            points[symbol[0]] = symbol[1]
    return [{"symbol": n, "label": names[n]["text"], "count": c, "points": points[n], "observed": n.startswith(OBSERVABLE), "clients": [{"ip": ip, "count": k} for ip, k in clients[n].most_common(5)],
             "distinct": len(clients[n])} for n, c in counts.most_common()]


def activity(hours: int, now: float | None = None, mail_log: Path | None = None, rspamd_log: Path | None = None) -> dict:
    now = now or time.time()
    since, counts, labels, clients = now - hours * 3600, collections.Counter(), {}, collections.defaultdict(collections.Counter)
    for path in logs.log_files(mail_log or logs.MAIL_LOG, since):
        try:
            with logs._open(path) as fh:
                for line in fh:
                    if "postfix/" not in line or not (found := classify(line)):
                        continue
                    stamp = _stamp(line, now)
                    if stamp is None or not since <= stamp <= now + 60:
                        continue
                    key, label, ip, _refused = found
                    counts[key] += 1
                    labels[key] = label
                    clients[key][ip] += 1
        except OSError:
            continue
    return {"ok": True, "hours": hours, "observed": observed(hours, now, rspamd_log), "rows": [{"key": k, "label": labels[k], "count": n, "clients": [{"ip": ip, "count": c} for ip, c in clients[k].most_common(5)],
                                                  "distinct": len(clients[k])} for k, n in counts.most_common()]}


# --------------------------------------------------------------------------- diagnostic des listes DNS

REFUSALS = {"127.255.255.254": "refuse les requêtes venues d'un résolveur public ou partagé",
            "127.255.255.255": "refuse : trop de requêtes depuis ce résolveur",
            "127.255.255.252": "signale une erreur dans le nom de la zone"}
REFUSED_ONE = ("multi.uribl.com", "multi.surbl.org", "uribl.spameatingmonkey.net", "fresh15.spameatingmonkey.net")       # 127.0.0.1 : requête refusée


def interpret(zone: str, addresses: list, test: bool) -> tuple:
    """(niveau, explication) de la réponse d'une liste à son point de test."""
    for address in addresses:
        if address in REFUSALS:
            return "error", REFUSALS[address]
    if zone in REFUSED_ONE and "127.0.0.1" in addresses:
        return "error", "refuse les requêtes : limite dépassée ou résolveur public"
    if zone.endswith("dnswl.org") and any(a == "127.0.0.255" or a.startswith("127.0.10.") for a in addresses):
        return "error", "refuse les requêtes : limite dépassée ou résolveur public"
    if any(not a.startswith("127.") for a in addresses):
        return "error", "réponse falsifiée : ce résolveur redirige les noms inexistants, les listes DNS y sont inutilisables"
    if addresses:
        return "ok", "répond"
    return ("warn", "ne reconnaît pas son point de test : liste muette, arrêtée ou filtrée") if test else ("ok", "répond")


def check_list(resolver, zone: str, test: str) -> tuple:
    import dns.exception
    import dns.resolver
    started = time.monotonic()
    try:
        if test:
            answer = [r.address for r in resolver.resolve(f"{test}.{zone}.", "A")]
        else:                                            # pas de point de test public : la zone existe-t-elle ?
            resolver.resolve(f"{zone}.", "SOA")
            answer = []
        level, text = interpret(zone, answer, bool(test))
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        answer = []
        level, text = interpret(zone, [], True) if test else ("error", "zone introuvable depuis ce résolveur")
    except dns.resolver.NoNameservers:
        answer, level, text = [], "error", "aucun serveur de la liste ne répond, ou la requête est refusée"
    except dns.exception.DNSException as exc:
        answer, level, text = [], "error", "aucune réponse à temps" if "ifetime" in type(exc).__name__ or "imeout" in type(exc).__name__ else type(exc).__name__
    return level, text, answer, round((time.monotonic() - started) * 1000)


def list_report(cfg: dict, which: str) -> dict:
    """Interroge chaque liste active, comme Rspamd le ferait. La clé DQS n'est jamais renvoyée."""
    import dns.resolver
    section = config.get("reputation")
    mode = cfg["dns"]["mode"] if which == "active" else which
    if mode == "system":
        resolver = dns.resolver.Resolver()
        servers = [str(s) for s in resolver.nameservers]
    else:
        resolver, servers = dns.resolver.Resolver(configure=False), [section.LOCAL_DNS] if mode == "local" else cfg["dns"]["servers"]
        resolver.nameservers = [dns.nameserver.Do53Nameserver(s.partition(":")[0], int(s.partition(":")[2] or 53)) for s in servers]
    resolver.timeout, resolver.lifetime, resolver.cache = 2, 5, None
    dqs = cfg["dqs_key"] if cfg["dqs_enabled"] else ""
    todo = []
    for name, spec in section.LISTS.items():
        if cfg["lists"][name]["enabled"]:
            zone = f"{dqs}.{spec['dqs']}.dq.spamhaus.net" if dqs and spec.get("dqs") else spec["zone"]
            todo.append((name, spec["title"], spec["zone"] + (" (DQS)" if zone != spec["zone"] else ""), zone, spec["test"]))
    if dqs:
        todo.append(("SPAMHAUS_ZRD", "Spamhaus ZRD", "zrd.dq.spamhaus.net (DQS)", f"{dqs}.zrd.dq.spamhaus.net", "dbltest.com"))
    todo += [(c["zone"], c["zone"], c["zone"], c["zone"], "2.0.0.127" if c["kind"] == "ip" else "") for c in cfg["custom"]]
    with concurrent.futures.ThreadPoolExecutor(12) as pool:
        found = list(pool.map(lambda item: check_list(resolver, item[3], item[4]), todo))
    rows = [{"id": item[0], "title": item[1], "zone": item[2], "level": level, "text": text, "answer": answer[:4], "ms": ms}
            for item, (level, text, answer, ms) in zip(todo, found)]
    return {"ok": True, "resolver": mode, "servers": servers, "at": int(time.time()), "rows": rows}


# --------------------------------------------------------------------------- résolveur de Postfix

def _resolves(resolver, host: str) -> bool:
    import dns.exception
    for kind in ("A", "AAAA"):
        with contextlib.suppress(dns.exception.DNSException):
            if resolver.resolve(host + ".", kind):
                return True
    return False


def lost_hosts(hosts: list, local, system) -> list:
    """Serveurs de destination que le résolveur du système connaît, mais pas le résolveur local (domaine interne non déclaré)."""
    names = [h for h in dict.fromkeys(hosts) if not re.fullmatch(r"[0-9.]+", h)]
    return [h for h in names if not _resolves(local, h) and _resolves(system, h)]


def postfix_dns(run=mailcfg._run) -> dict:
    """Installe le resolv.conf choisi dans l'environnement confiné de Postfix. Relancé par spambuntu-postfix-dns.path : le démarrage de
    Postfix et les scripts réseau d'Ubuntu y recopient celui du système."""
    section = config.get("reputation")
    chosen, system = Path(section.POSTFIX_RESOLV), Path("/etc/resolv.conf")
    local = chosen.is_file()
    if local:
        import dns.resolver
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers, resolver.timeout, resolver.lifetime = [section.LOCAL_DNS], 2, 6
        smtp, mail = config.load("smtp"), mailcfg.load_config()
        hosts = [s.rsplit(":", 1)[0] for d in mail["domains"] for s in config.get("smtp").servers_of(d, smtp)] + ([smtp["relay"]["host"]] if smtp["relay"]["host"] else [])
        lost = lost_hosts(hosts, resolver, dns.resolver.Resolver())
        if lost:
            raise ToolError(f"Le résolveur local ne trouve pas {', '.join(lost[:5])} : déclarez son domaine dans « Domaines internes », sinon le courrier resterait en attente")
    root = Path(run(["postconf", "-hx", "queue_directory"]).stdout.strip() or "/var/spool/postfix")
    target = root / "etc" / "resolv.conf"
    text = (chosen if local else system).read_text(encoding="utf-8", errors="replace")
    if target.is_file() and target.read_text(encoding="utf-8", errors="replace") == text:
        return {"ok": True, "changed": False}
    mailcfg.write_atomic(target, text)
    run(["postfix", "reload"])
    return {"ok": True, "changed": True}


# --------------------------------------------------------------------------- filtre bayésien (Redis)

def _redis(*args, run=subprocess.run) -> str:
    try:
        r = run(["redis-cli", "--raw", *args], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        raise ToolError("Redis ne répond pas") from None
    if r.returncode != 0 or r.stdout.startswith(("ERR ", "NOAUTH")):
        raise ToolError(f"Redis : {(r.stdout or r.stderr).strip()[:200]}")
    return r.stdout


def bayes_state(redis=_redis) -> dict:
    fields = redis("HGETALL", "RS").split("\n")
    data = dict(zip(fields[::2], fields[1::2]))
    tokens = sum(1 for key in redis("--scan", "--pattern", "RS_*").split("\n") if key)
    return {"ok": True, "spam": int(data.get("learns_spam", 0) or 0), "ham": int(data.get("learns_ham", 0) or 0), "tokens": tokens}


def bayes_reset(redis=_redis) -> dict:
    keys = [k for k in redis("--scan", "--pattern", "RS_*").split("\n") if re.fullmatch(r"RS_\d+", k)]
    keys += ["RS", "RS_z", "BAYES_SPAM_keys", "BAYES_HAM_keys", *[k for k in redis("--scan", "--pattern", "learned_ids*").split("\n") if k]]
    for start in range(0, len(keys), 500):
        redis("UNLINK", *keys[start:start + 500])
    return {"ok": True, "removed": len(keys), "message": "Filtre bayésien remis à zéro"}


# --------------------------------------------------------------------------- commande

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-smtpctl", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("relay-test")
    r.add_argument("--server", required=True)
    r.add_argument("--domain", required=True)
    r.add_argument("--recipient", default="")
    r.add_argument("--tls", choices=("may", "encrypt", "secure", "none"), default="may")
    c = sub.add_parser("certs")
    c.add_argument("--watch", action="store_true")
    q = sub.add_parser("csr")
    q.add_argument("--name", action="append", required=True)
    q.add_argument("--org", default="")
    q.add_argument("--country", default="")
    q.add_argument("--type", choices=("ec", "rsa"), default="ec")
    sub.add_parser("csr-show")
    a = sub.add_parser("activity")
    a.add_argument("--hours", type=int, default=24)
    li = sub.add_parser("lists")
    li.add_argument("--resolver", choices=("active", "system", "local"), default="active")
    sub.add_parser("bayes")
    sub.add_parser("bayes-reset")
    sub.add_parser("postfix-dns")
    args = ap.parse_args(argv)
    try:
        if os.geteuid() != 0:
            raise ToolError("Cette commande doit être exécutée en root")
        mail = mailcfg.load_config()
        hostname = mail["hostname"] or socket.gethostname()
        if args.cmd == "relay-test":
            domain = config.as_domain(args.domain, "Domaine")
            recipient = config.as_email(args.recipient, "Destinataire") if args.recipient else ""
            tls = config.load("tls")
            result = relay_test(mailcfg._relay(args.server), domain, recipient, args.tls, hostname, tls["private_ca"])
        elif args.cmd == "certs":
            result = cert_report(config.load("tls"), hostname)
            if args.watch:
                result = {"ok": True, "expiring": [c["service"] for c in watch(result)]}
        elif args.cmd == "csr":
            result = make_csr(args.name, args.org, args.country, args.type)
        elif args.cmd == "csr-show":
            result = {"ok": True, "csr": CSR_FILE.read_text(encoding="ascii") if CSR_FILE.is_file() else ""}
        elif args.cmd == "activity":
            if not 1 <= args.hours <= logs.MAX_HOURS:
                raise ToolError("Période invalide")
            result = activity(args.hours)
        elif args.cmd == "lists":
            result = list_report(config.load("reputation", secrets_dir=config.SECRETS_DIR), args.resolver)
        elif args.cmd == "postfix-dns":
            result = postfix_dns()
        elif args.cmd == "bayes":
            result = bayes_state()
        else:
            result = bayes_reset()
    except ImportError as exc:
        result = {"ok": False, "error": f"Module Python manquant : {exc.name}"}
    except (ToolError, certs.CertError, config.ConfigError, mailcfg.MailError) as exc:
        result = {"ok": False, "error": str(exc)}
    print(json.dumps(result, ensure_ascii=False))
    if args.cmd == "postfix-dns" and not result["ok"]:       # unité systemd : un échec annule la configuration en cours
        print(result["error"], file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
