#!/usr/bin/env python3
"""Surveillance des connexions du nœud Boîtes (spambuntu-boxes-guard.service, 127.0.0.1:11351, compte « spambuntu-guard »).

  /politique      Dovecot (IMAP, envoi, mots de passe locaux du webmail et des agendas) : annonce de chaque essai, avant et après
  /evenement      service de connexion et console : ce que Dovecot ne voit pas
  /avis           service de connexion et root : un changement de second facteur dont la personne doit être prévenue
  /blocages, /deblocage, /journal     console (par spambuntu-boxes-access, root) et portail de l'utilisateur
  spambuntu_boxes_guard.py mail       envoie les avis en attente (spambuntu-boxes-guard-mail.service)

Qui est bloqué, et comment ne pas bloquer un innocent :
  - ce qui compte est le nombre de mots de passe DIFFÉRENTS : un téléphone resté sur l'ancien mot de passe en répète un seul, toute la journée ;
  - une adresse d'où personne ne s'est jamais connecté est coupée par le pare-feu (table nftables à part, ports des clients seulement) ;
  - une adresse d'où quelqu'un s'est connecté depuis 30 jours (bureau derrière une seule adresse IP) n'est JAMAIS coupée : les essais sont
    refusés pour le seul compte visé, et le mot de passe déjà accepté pour ce compte continue de passer ;
  - la passerelle, la machine elle-même et les exceptions de l'administrateur ne sont jamais bloquées ; SSH et le port 25 non plus.
  - IPv6 : un visiteur dispose de tout son /64 ; quatre /64 bloqués dans un même /48 font bloquer le /48.
Si ce service s'arrête, Dovecot et le webmail continuent sans lui et les blocages sont levés : il ne peut pas couper la messagerie.
"""
from __future__ import annotations

import collections
import contextlib
import email.message
import email.policy
import email.utils
import ipaddress
import json
import os
import re
import secrets
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path

CONFIG_DIR = Path("/etc/spambuntu-guard")
STATE_DIR = Path("/var/lib/spambuntu/guard")
TABLE = "spambuntu_guard"
DAY = 86400
KNOWN_DAYS = 30                 # une connexion réussie rend une adresse « connue » pendant ce délai
LEARNING = 7 * DAY              # avant d'avertir d'un nouveau réseau, le temps que les habitudes du compte soient vues
MAX_VISITORS, MAX_TRIES, MAX_MARKS = 50000, 500, 12
MAX_BLOCK = DAY
MAX_ROWS = 500000
PAGE = 100
GUESSED = 5                     # mots de passe différents refusés avant une réussite depuis un réseau inconnu : sans doute deviné
CODES = 3                       # codes faux après le BON mot de passe, depuis un réseau inconnu : le mot de passe a fui
TARGETED = 60                   # mots de passe différents refusés pour un compte en une heure, toutes adresses confondues
SPOOL_MAX = 1000
SERVICES = {"imap": "imap", "smtp": "smtp", "submission": "smtp", "webmail": "webmail", "dav": "dav", "sieve": "imap", "console": "console"}
METHODS = ("", "motdepasse", "application", "code", "secours", "oidc", "windows")


def log(text: str) -> None:
    print(text, file=sys.stderr, flush=True)


# --------------------------------------------------------------------------- adresses

def address(value):
    """Adresse IP, ou None. Une adresse IPv4 écrite en IPv6 (::ffff:…) est la même machine."""
    try:
        found = ipaddress.ip_address(value if isinstance(value, str) else "")
    except ValueError:
        return None
    return getattr(found, "ipv4_mapped", None) or (found if not getattr(found, "scope_id", None) else ipaddress.ip_address(str(found).partition("%")[0]))


def visitor(ip):
    return ipaddress.ip_network((ip, 32 if ip.version == 4 else 64), strict=False)


def surroundings(ip) -> str:
    """Réseau « habituel » d'une personne : large, car les opérateurs changent souvent l'adresse d'un abonné."""
    return str(ipaddress.ip_network((ip, 16 if ip.version == 4 else 32), strict=False))


# --------------------------------------------------------------------------- décision

class Judge:
    """En mémoire, borné. `known` : {réseau d'un visiteur: dernière connexion réussie}, repris du journal au démarrage."""

    def __init__(self, cfg: dict, known: dict | None = None, gateway=lambda name: []):
        self.cfg, self.known = cfg, dict(known or {})
        self.exceptions = [ipaddress.ip_network(n) for n in ("127.0.0.0/8", "::1/128", "fe80::/10", *cfg["exceptions"])]
        self.gateway: list = []
        self.resolver = gateway
        self.tries: collections.OrderedDict = collections.OrderedDict()     # visiteur -> {(compte, empreinte): date}
        self.good: collections.OrderedDict = collections.OrderedDict()      # compte -> {empreinte acceptée: date}
        self.refused: dict = {}                                             # (visiteur, compte) -> fin
        self.blocks: dict = {}                                              # réseau -> fin
        self.strikes: dict = {}                                             # réseau ou (visiteur, compte) -> (nombre, date)
        self.targets: collections.OrderedDict = collections.OrderedDict()   # compte -> {empreinte: date}
        self.refresh_gateway()

    def refresh_gateway(self) -> None:
        found = self.resolver(self.cfg.get("gateway") or "")
        self.gateway = found or self.gateway                                # nom momentanément introuvable : on garde

    def exempt(self, network) -> bool:
        """Réseau (ou adresse) jamais bloqué, ni en partie."""
        network = ipaddress.ip_network(network)
        return any(network.version == other.version and network.overlaps(other) for other in [*self.exceptions, *(ipaddress.ip_network(g) for g in self.gateway)])

    def is_known(self, network, now: float) -> bool:
        return now - self.known.get(str(network), 0) < KNOWN_DAYS * DAY

    def _duration(self, key, now: float) -> int:
        """Double à chaque récidive dans la journée."""
        count, at = self.strikes.get(key, (0, 0))
        count = count + 1 if now - at < DAY + MAX_BLOCK else 1
        self.strikes[key] = (count, now)
        return min(self.cfg["block_minutes"] * 60 * 2 ** min(count - 1, 12), MAX_BLOCK)

    def allow(self, ip, user: str, mark: str, now: float) -> bool:
        if not self.cfg["enabled"]:
            return True
        net = visitor(ip)
        if self.exempt(net):
            return True
        if self.blocked(ip, now):                       # le pare-feu a pu échouer, ou la connexion passer par un autre chemin
            return False
        return self.refused.get((str(net), user), 0) <= now or bool(mark and mark in self.good.get(user, ()))

    def blocked(self, ip, now: float) -> bool:
        return any(until > now and ip.version == net.version and ip in net for net, until in ((ipaddress.ip_network(n), u) for n, u in self._around(ip)))

    def _around(self, ip):
        for prefix in ((32,) if ip.version == 4 else (64, 48)):
            name = str(ipaddress.ip_network((ip, prefix), strict=False))
            if name in self.blocks:
                yield name, self.blocks[name]

    def succeeded(self, ip, user: str, mark: str, now: float, final: bool = True) -> None:
        if mark:
            marks = self.good.setdefault(user, collections.OrderedDict())
            marks[mark] = now
            marks.move_to_end(mark)
            while len(marks) > MAX_MARKS:
                marks.popitem(last=False)
            self.good.move_to_end(user)
            while len(self.good) > MAX_VISITORS:
                self.good.popitem(last=False)
        if final:
            self.known[str(visitor(ip))] = now

    def failed(self, ip, user: str, mark: str, now: float) -> dict:
        """Compte un échec. Renvoie ce qu'il déclenche : {"block": (réseau, durée)} ou {"refuse": durée}, "targeted", "spray"."""
        net, name = visitor(ip), str(visitor(ip))
        mark = mark or f"?{secrets.token_hex(4)}"       # essai sans empreinte (code à 6 chiffres, console) : toujours compté
        self.good.get(user, {}).pop(mark, None)         # l'ancien mot de passe vient d'être refusé
        tries = self.tries.setdefault(name, {})
        fresh = (user, mark) not in tries
        tries.pop((user, mark), None)
        tries[(user, mark)] = now
        self.tries.move_to_end(name)
        while len(tries) > MAX_TRIES:
            tries.pop(next(iter(tries)))
        while len(self.tries) > MAX_VISITORS:
            self.tries.popitem(last=False)
        out: dict = {}
        marks = self.targets.setdefault(user, {})
        if fresh:
            marks[mark] = now
            self.targets.move_to_end(user)
            while len(self.targets) > MAX_VISITORS:
                self.targets.popitem(last=False)
            if len(marks) >= TARGETED * 2 or len(marks) % 10 == 0:
                for old in [m for m, at in marks.items() if now - at > 3600]:
                    del marks[old]
            while len(marks) > TARGETED * 2:
                marks.pop(next(iter(marks)))
            if sum(now - at < 3600 for at in marks.values()) >= TARGETED:
                out["targeted"] = True
        if not self.cfg["enabled"] or not fresh or self.exempt(net):
            return out
        recent = [u for (u, _), at in tries.items() if now - at < self.cfg["window"] * 60]
        limit = self.cfg["failures"]
        if self.is_known(net, now):
            if recent.count(user) >= limit and self.refused.get((name, user), 0) <= now:
                seconds = self._duration((name, user), now)
                self.refused[(name, user)] = now + seconds
                out["refuse"] = seconds
            if len(set(recent)) >= limit * 2:           # un mot de passe courant essayé sur beaucoup de comptes
                out["spray"] = len(set(recent))
        elif len(recent) >= limit and not self.blocked(ip, now):
            out["block"] = self.block(net, now)
        return out

    def block(self, net, now: float) -> tuple:
        if net.version == 6:
            wide = net.supernet(new_prefix=48)
            others = [n for n, until in self.blocks.items() if until > now and ":" in n and ipaddress.ip_network(n).subnet_of(wide)]
            if len(others) >= 3 and not self.exempt(wide) and not any(":" in n and self.is_known(n, now) and ipaddress.ip_network(n).subnet_of(wide) for n in self.known):
                net = wide
        seconds = self._duration(str(net), now)
        self.blocks[str(net)] = now + seconds
        return str(net), seconds

    def unblock(self, network: str) -> bool:
        """Lève le blocage de ce réseau, et de tout ce qu'il contient ou qui le contient."""
        wanted = ipaddress.ip_network(network)

        def concerned(name: str) -> bool:
            other = ipaddress.ip_network(name)
            return other.version == wanted.version and other.overlaps(wanted)
        blocks = [n for n in self.blocks if concerned(n)]
        pairs = [k for k in self.refused if concerned(k[0])]
        for name in blocks:
            del self.blocks[name]
        for key in pairs:
            del self.refused[key]
        for key in [k for k in self.strikes if concerned(k if isinstance(k, str) else k[0])]:
            del self.strikes[key]
        for name in [n for n in self.tries if concerned(n)]:
            del self.tries[name]
        return bool(blocks or pairs)

    def guesses(self, ip, user: str, now: float) -> int:
        """Mots de passe différents refusés à ce visiteur pour ce compte depuis 24 heures."""
        return sum(u == user and now - at < DAY for (u, _), at in self.tries.get(str(visitor(ip)), {}).items())

    def clean(self, now: float) -> None:
        for store in (self.blocks, self.refused):
            for key in [k for k, until in store.items() if until <= now]:
                del store[key]
        for name in [n for n, tries in self.tries.items() if not tries or now - max(tries.values()) > DAY]:
            del self.tries[name]
        for name in [n for n, marks in self.targets.items() if not marks or now - max(marks.values()) > 3600]:
            del self.targets[name]
        for key in [k for k, (_, at) in self.strikes.items() if now - at > DAY + MAX_BLOCK]:
            del self.strikes[key]
        for name in [n for n, at in self.known.items() if now - at > KNOWN_DAYS * DAY]:
            del self.known[name]


# --------------------------------------------------------------------------- pare-feu

class Firewall:
    """Table nftables à part : ni celle du nœud (spambuntu-boxes-firewall la recrée) ni celles de l'administrateur ne sont touchées. Les blocages
    expirent dans le noyau, sans dépendre de ce programme."""

    def __init__(self, ports, run=subprocess.run):
        self.ports, self.run = sorted(ports), run

    def _nft(self, text: str) -> bool:
        try:
            done = self.run(["/usr/sbin/nft", "-f", "-"], input=text, capture_output=True, text=True, timeout=20, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            log(f"Pare-feu : {type(exc).__name__}")
            return False
        if done.returncode:
            log(f"Pare-feu : {' '.join(done.stderr.split())[:300]}")
        return done.returncode == 0

    @staticmethod
    def _element(network: str) -> tuple:
        net = ipaddress.ip_network(network)
        return ("bloques4", str(net.network_address)) if net.version == 4 else (f"bloques{net.prefixlen}", str(net.network_address))

    def rebuild(self, blocks: dict, now: float) -> bool:
        lines = [f"table inet {TABLE}", f"delete table inet {TABLE}", f"table inet {TABLE} {{"]
        for name, kind in (("bloques4", "ipv4_addr"), ("bloques64", "ipv6_addr"), ("bloques48", "ipv6_addr")):
            lines.append(f"  set {name} {{ type {kind}; flags timeout; size 65536; }}")
        ports = "tcp dport { " + ", ".join(map(str, self.ports)) + " }"
        lines += ["  chain entree {", "    type filter hook input priority filter - 10; policy accept;", '    iifname "lo" accept',
                  f"    {ports} ip saddr @bloques4 drop", f"    {ports} ip6 saddr & ffff:ffff:ffff:ffff:: @bloques64 drop",
                  f"    {ports} ip6 saddr & ffff:ffff:ffff:: @bloques48 drop", "  }", "}"]
        lines += [self._add(n, int(until - now)) for n, until in blocks.items() if until - now >= 1]
        return self._nft("\n".join(lines) + "\n")

    def _add(self, network: str, seconds: int) -> str:
        name, start = self._element(network)
        return f"add element inet {TABLE} {name} {{ {start} timeout {max(seconds, 1)}s }}"

    def add(self, network: str, seconds: int, blocks: dict, now: float) -> bool:
        # Table disparue (l'administrateur a rechargé nftables, qui vide tout) : elle est refaite avec tous les blocages.
        return self._nft(self._add(network, seconds) + "\n") or self.rebuild(blocks, now)

    def remove(self) -> None:
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            self.run(["/usr/sbin/nft", "delete", "table", "inet", TABLE], capture_output=True, timeout=20, check=False)


# --------------------------------------------------------------------------- journal

class Journal:
    """Une ligne par heure, compte, service, adresse et résultat : un logiciel qui se reconnecte sans cesse n'en fait qu'une."""

    SCHEMA = """
    CREATE TABLE IF NOT EXISTS connexions (heure INTEGER NOT NULL, compte TEXT NOT NULL, service TEXT NOT NULL, ip TEXT NOT NULL, ok INTEGER NOT NULL,
        methode TEXT NOT NULL, debut INTEGER NOT NULL, fin INTEGER NOT NULL, nombre INTEGER NOT NULL, nouveau INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (heure, compte, service, ip, ok, methode)) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS connexions_fin ON connexions (fin);
    CREATE INDEX IF NOT EXISTS connexions_compte ON connexions (compte, fin);
    CREATE TABLE IF NOT EXISTS reseaux (compte TEXT NOT NULL, reseau TEXT NOT NULL, debut INTEGER NOT NULL, fin INTEGER NOT NULL, PRIMARY KEY (compte, reseau)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS blocages (reseau TEXT PRIMARY KEY, debut INTEGER NOT NULL, fin INTEGER NOT NULL, essais INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS avis (cle TEXT PRIMARY KEY, date INTEGER NOT NULL);
    """

    def __init__(self, path: Path):
        self.lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=10)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;" + self.SCHEMA)

    def run(self, sql: str, *args) -> list:
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def add(self, user: str, service: str, ip: str, ok: bool, method: str, now: float, new: bool = False) -> None:
        now = int(now)
        self.run("INSERT INTO connexions VALUES (?,?,?,?,?,?,?,?,1,?) ON CONFLICT DO UPDATE SET fin = excluded.fin, nombre = nombre + 1, "
                 "nouveau = max(nouveau, excluded.nouveau)", now // 3600, user, service, ip, int(ok), method, now, now, int(new))

    def visited(self, user: str, network: str, now: float) -> str:
        """« connu », « premier » (habitudes encore inconnues) ou « nouveau »."""
        now = int(now)
        with self.lock:
            if self.run("UPDATE reseaux SET fin = ? WHERE compte = ? AND reseau = ? RETURNING 1", now, user, network):
                return "connu"
            since = self.run("SELECT min(debut) FROM reseaux WHERE compte = ?", user)[0][0]
            self.run("INSERT INTO reseaux VALUES (?,?,?,?)", user, network, now, now)
        return "premier" if since is None or now - since < LEARNING else "nouveau"

    def seen(self, user: str, network: str) -> bool:
        return bool(self.run("SELECT 1 FROM reseaux WHERE compte = ? AND reseau = ?", user, network))

    def once(self, key: str, delay: int, now: float) -> bool:
        """Vrai si cet avis n'a pas été donné depuis `delay` secondes."""
        return bool(self.run("INSERT INTO avis VALUES (?,?) ON CONFLICT DO UPDATE SET date = excluded.date WHERE avis.date < ? RETURNING 1",
                             key[:400], int(now), int(now) - delay))

    def known(self, now: float) -> dict:
        found: dict = {}
        for row in self.run("SELECT ip, max(fin) AS fin FROM connexions WHERE ok = 1 AND fin > ? GROUP BY ip", int(now) - KNOWN_DAYS * DAY):
            ip = address(row["ip"])
            if ip:
                name = str(visitor(ip))
                found[name] = max(found.get(name, 0), row["fin"])
        return found

    def page(self, user: str, failed: bool, page: int) -> dict:
        where, args = ["1"], []
        if user:
            where.append("compte = ?")
            args.append(user)
        if failed:
            where.append("ok = 0")
        rows = self.run(f"SELECT compte, service, ip, ok, methode, debut, fin, nombre, nouveau FROM connexions WHERE {' AND '.join(where)} ORDER BY fin DESC LIMIT ? OFFSET ?",
                        *args, PAGE + 1, (page - 1) * PAGE)
        return {"rows": [dict(r) for r in rows[:PAGE]], "more": len(rows) > PAGE, "page": page}

    def clean(self, now: float, days: int) -> None:
        now = int(now)
        self.run("DELETE FROM connexions WHERE fin < ?", now - days * DAY)
        extra = self.run("SELECT count(*) FROM connexions")[0][0] - MAX_ROWS
        if extra > 0:                                   # une attaque répartie ne remplit pas le disque : les plus vieux échecs partent d'abord
            self.run("DELETE FROM connexions WHERE (heure, compte, service, ip, ok, methode) IN "
                     "(SELECT heure, compte, service, ip, ok, methode FROM connexions ORDER BY ok, fin LIMIT ?)", extra + MAX_ROWS // 10)
        self.run("DELETE FROM reseaux WHERE fin < ?", now - 180 * DAY)
        self.run("DELETE FROM blocages WHERE fin < ?", now)
        self.run("DELETE FROM avis WHERE date < ?", now - 30 * DAY)


# --------------------------------------------------------------------------- avis

LABELS = {"imap": "courrier (IMAP)", "smtp": "envoi de courrier (SMTP)", "webmail": "webmail", "dav": "agendas et contacts", "console": "console d'administration", "autre": "autre"}


def moment(now: float) -> str:
    return time.strftime("le %d/%m/%Y à %H:%M", time.localtime(now))


CHANGES = {
    "activation": ("Double authentification activée", "Un code de vérification est maintenant demandé à l'ouverture de votre messagerie. Votre mot de passe habituel ne fonctionne plus dans Outlook, sur "
                   "un téléphone ou dans un agenda : créez-y un mot de passe d'application."),
    "retrait": ("Double authentification retirée", "Aucun code de vérification n'est plus attaché à votre messagerie."),
    "application": ("Mot de passe d'application créé", "Un nouveau mot de passe d'application ouvre votre messagerie, vos agendas et vos contacts, sans code de vérification."),
    "secours": ("Code de secours utilisé", "Votre messagerie a été ouverte avec un code de secours, qui ne peut plus servir."),
    "codes": ("Codes de secours renouvelés", "De nouveaux codes de secours ont été créés. Les anciens ne fonctionnent plus."),
}


def compose(kind: str, fields: dict, for_user: bool) -> tuple:
    """(objet, texte). `fields` ne contient que des valeurs contrôlées par ce programme : date, adresse IP, compte connu, nombres."""
    where = f"Service : {LABELS.get(fields.get('service'), 'autre')}\nAdresse IP : {fields.get('ip', '')}\nDate : {moment(fields['at'])} (heure du serveur)\n"
    act = ("Si c'est vous, il n'y a rien à faire.\nSinon, prévenez tout de suite votre administrateur : votre mot de passe est connu de quelqu'un d'autre.\n")
    if kind == "nouvelle":
        return "Connexion depuis un nouvel endroit", f"Votre messagerie vient d'être ouverte depuis un réseau que vous n'aviez pas encore utilisé.\n\n{where}\n{act}"
    if kind == "devinee":
        head = "Votre messagerie" if for_user else f"La boîte {fields['user']}"
        text = f"{head} vient d'être ouverte depuis un réseau inconnu, après {fields['count']} mots de passe refusés. Le mot de passe a peut-être été deviné.\n\n{where}\n"
        return "Connexion suspecte", text + (act if for_user else "Vérifiez auprès de la personne ; dans le doute, désactivez le compte puis changez son mot de passe.\n")
    if kind == "code":
        head = "votre messagerie" if for_user else f"la boîte {fields['user']}"
        return "Mot de passe connu d'un tiers ?", (f"Quelqu'un a donné le bon mot de passe pour {head}, puis plusieurs codes de vérification faux. La messagerie n'a pas été ouverte.\n\n{where}\n"
                                                    "Si ce n'est pas la personne elle-même, son mot de passe est connu : changez-le.\n")
    if kind == "enrolement":
        return "Double authentification activée depuis un endroit inconnu", (f"Un second facteur vient d'être enregistré pour la boîte {fields['user']}, depuis une adresse d'où personne ne s'était connecté.\n\n{where}\n"
                                                                               "Vérifiez auprès de la personne, de vive voix : celui qui connaît son mot de passe a pu enregistrer son propre téléphone. Dans ce cas, "
                                                                               "changez le mot de passe, puis réinitialisez le second facteur dans la console.\n")
    if kind in CHANGES:
        subject, text = CHANGES[kind]
        who = "Opération faite par votre administrateur." if fields.get("by") == "administrateur" else f"Adresse IP : {fields.get('ip') or 'inconnue'}"
        return subject, f"{text}\n\n{who}\nDate : {moment(fields['at'])} (heure du serveur)\n\nSi vous n'y êtes pour rien, prévenez tout de suite votre administrateur.\n"
    if kind == "blocage":
        return "Adresse bloquée", (f"L'adresse {fields['network']} a essayé trop de mots de passe : elle est bloquée {fields['minutes']} minutes.\n\nDernier service visé : "
                                   f"{LABELS.get(fields.get('service'), 'autre')}\nDate : {moment(fields['at'])} (heure du serveur)\n\nLes autres blocages de l'heure qui vient ne feront pas l'objet d'un message. "
                                   "La liste est dans la console, page « Protection des accès ».\n")
    if kind == "ciblee":
        return "Un compte est attaqué", (f"Beaucoup de mots de passe différents sont essayés sur la boîte {fields['user']}, depuis plusieurs adresses. Rien n'est ouvert et la personne "
                                         "peut continuer à travailler. Vérifiez que son mot de passe est long et ne sert qu'ici.\n")
    if kind == "balayage":
        return "Essais sur de nombreux comptes", (f"Depuis {fields['ip']}, des mots de passe sont essayés sur {fields['count']} comptes. Cette adresse n'est pas bloquée, parce que des personnes "
                                                  "s'y connectent aussi (bureau, box) : cherchez un poste infecté sur ce réseau.\n")
    raise ValueError(kind)


class Mailbag:
    """Avis en attente : un fichier par message, envoyé par une autre unité (Postfix demande un droit que ce service n'a pas)."""

    def __init__(self, folder: Path):
        self.folder = folder
        folder.mkdir(mode=0o700, exist_ok=True)

    def put(self, to: str, subject: str, text: str) -> bool:
        with contextlib.suppress(OSError):
            if sum(1 for _ in os.scandir(self.folder)) >= SPOOL_MAX:
                return False
            name = f"{time.time_ns()}-{secrets.token_hex(4)}"
            tmp = self.folder / f".{name}"
            tmp.write_text(json.dumps({"to": to, "subject": subject, "text": text}, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, self.folder / f"{name}.json")
            return True
        return False


def send_mail(folder: Path, config_dir: Path, run=subprocess.run, now: float | None = None) -> int:
    """Envoie les avis en attente. Un avis qui ne part pas est réessayé au passage suivant, puis abandonné au bout d'un jour."""
    try:
        domains = sorted({a.rpartition("@")[2] for a in json.loads((config_dir / "comptes.json").read_text(encoding="utf-8"))})
    except (OSError, ValueError):
        domains = []
    left = 0
    for path in sorted([*folder.glob("*.json"), *(folder / "attente").glob("*.json")]):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            own = data["to"].rpartition("@")[2]
            message = email.message.EmailMessage(policy=email.policy.SMTP.clone(linesep="\n"))
            message["From"] = email.utils.formataddr(("Sécurité de la messagerie", f"postmaster@{own if own in domains or not domains else domains[0]}"))
            message["To"], message["Subject"] = data["to"], data["subject"]
            message["Date"], message["Message-ID"] = email.utils.formatdate(localtime=True), email.utils.make_msgid(domain=own)
            message["Auto-Submitted"] = "auto-generated"
            message.set_content(data["text"])
            sent = run(["/usr/sbin/sendmail", "-i", "-f", "", "--", data["to"]], input=message.as_bytes(), capture_output=True, timeout=60, check=False).returncode == 0
        except (ValueError, KeyError, TypeError, AttributeError):
            sent = True                                         # avis illisible : retiré
        except (OSError, subprocess.SubprocessError):
            sent = False
        with contextlib.suppress(OSError):
            if sent or (now or time.time()) - path.stat().st_mtime > DAY:
                path.unlink()
            else:
                left += 1
                (folder / "attente").mkdir(mode=0o700, exist_ok=True)
                os.replace(path, folder / "attente" / path.name)    # l'unité surveille le dossier : un avis qui y resterait la relancerait sans fin
    return left


# --------------------------------------------------------------------------- service

def resolve(name: str) -> list:
    if not name:
        return []
    with contextlib.suppress(OSError, UnicodeError):
        return sorted({info[4][0].partition("%")[0] for info in socket.getaddrinfo(name, None)})
    return []


class Guard:
    def __init__(self, config_dir: Path, state_dir: Path, run=subprocess.run, resolver=resolve):
        self.cfg = json.loads((config_dir / "config.json").read_text(encoding="utf-8"))
        self.accounts_path, self.accounts_mark, self.known_accounts = config_dir / "comptes.json", None, frozenset()
        self.journal = Journal(state_dir / "journal.db")
        self.mailbag = Mailbag(state_dir / "avis")
        self.lock = threading.RLock()
        now = time.time()
        self.judge = Judge(self.cfg, self.journal.known(now), resolver)
        for row in self.journal.run("SELECT reseau, fin FROM blocages WHERE fin > ?", int(now)):
            if self.cfg["enabled"] and not self.judge.exempt(row["reseau"]):
                self.judge.blocks[row["reseau"]] = row["fin"]
        self.firewall = Firewall(self.cfg["ports"], run)
        if self.cfg["enabled"]:
            self.firewall.rebuild(self.judge.blocks, now)
        self.cleaned = 0.0

    def account(self, user: str) -> bool:
        with contextlib.suppress(OSError, ValueError, TypeError):
            st = os.stat(self.accounts_path)
            mark = (st.st_ino, st.st_mtime_ns, st.st_size)
            if mark != self.accounts_mark:
                self.known_accounts, self.accounts_mark = frozenset(json.loads(self.accounts_path.read_text(encoding="utf-8"))), mark
        return user in self.known_accounts

    def allow(self, ip: str, user: str, mark: str) -> bool:
        found = address(ip)
        if found is None or found.is_loopback:                  # SOGo, au nom d'une session déjà ouverte
            return True
        with self.lock:
            return self.judge.allow(found, user, mark, time.time())

    def event(self, service: str, user: str, ip: str, ok: bool, mark: str = "", method: str = "", rejected: bool = False, final: bool = True) -> None:
        """Un essai. `rejected` : refusé par notre propre décision, donc pas compté une deuxième fois. `final` faux : le mot de passe est bon, la connexion n'est
        pas encore ouverte (webmail : le service de connexion annoncera la suite)."""
        found, now = address(ip), time.time()
        if found is None or found.is_loopback:
            return
        service, method = SERVICES.get(service, "autre"), method if method in METHODS else ""
        exists = self.account(user) and service != "console"
        # Un nom inconnu n'est pas gardé : c'est parfois un mot de passe tapé dans la mauvaise case.
        shown = user if exists else ""
        with self.lock:
            if ok:
                self.judge.succeeded(found, user, mark, now, final)
                if not final:
                    return
                guesses, usual = (self.judge.guesses(found, user, now), self.judge.exempt(visitor(found))) if exists else (0, True)
                state = self.journal.visited(user, surroundings(found), now) if exists else "connu"
                self.journal.add(shown, service, str(found), True, method, now, new=state == "nouveau" and not usual)
                if state != "connu" and not usual:
                    fields = {"at": now, "ip": str(found), "service": service, "user": user, "count": guesses}
                    if guesses >= GUESSED:
                        self.notify("devinee", fields, user, True, DAY)
                    elif state == "nouveau":
                        self.notify("nouvelle", fields, user, False, DAY)
                return
            self.journal.add(shown, service, str(found), False, method, now)
            if rejected:
                return
            result = self.judge.failed(found, user, mark, now)
            if method == "code" and exists and self.judge.guesses(found, user, now) >= CODES and not self.journal.seen(user, surroundings(found)) and not self.judge.exempt(visitor(found)):
                self.notify("code", {"at": now, "ip": str(found), "service": service, "user": user}, user, True, DAY)
            if "block" in result:
                network, seconds = result["block"]
                self.firewall.add(network, seconds, self.judge.blocks, now)
                self.journal.run("INSERT OR REPLACE INTO blocages VALUES (?,?,?,?)", network, int(now), int(now + seconds), self.cfg["failures"])
                log(f"Adresse bloquée {seconds // 60} minutes : {network}")
                self.notify("blocage", {"at": now, "network": network, "minutes": seconds // 60, "service": service}, "", True, 3600)
            if "refuse" in result:
                log(f"Essais refusés {result['refuse'] // 60} minutes pour un compte depuis {found} (adresse connue, non bloquée)")
            if "targeted" in result and exists:
                self.notify("ciblee", {"at": now, "user": user}, "", True, DAY, user)
            if "spray" in result:
                self.notify("balayage", {"at": now, "ip": str(found), "count": result["spray"]}, "", True, DAY, str(visitor(found)))

    def notify(self, kind: str, fields: dict, user: str, admin: bool, delay: int, key: str = "") -> None:
        """`user` : aussi à la personne concernée ; `admin` : à l'administrateur."""
        targets = [(user, True)] if user and self.cfg["notify_user"] else []
        if admin and self.cfg["admin_email"] and self.cfg["admin_email"] != user:
            targets.append((self.cfg["admin_email"], False))
        for to, for_user in targets:
            if self.journal.once(f"{kind}|{key or user}|{to}", delay, fields["at"]):
                self.mailbag.put(to, *compose(kind, fields, for_user))

    def changed(self, kind: str, user: str, ip: str, by: str) -> bool:
        """Changement de second facteur : la personne est toujours prévenue, quels que soient les réglages des avis."""
        if kind not in CHANGES or not self.account(user):
            return False
        found, now = address(ip), time.time()
        if kind == "activation" and found and by != "administrateur":
            with self.lock:
                usual = self.journal.seen(user, surroundings(found)) or self.judge.exempt(visitor(found)) or self.judge.is_known(visitor(found), now)
                if not usual:               # la personne serait prévenue dans une boîte que l'intrus vient de prendre
                    self.notify("enrolement", {"at": now, "ip": str(found), "service": "webmail", "user": user}, "", True, DAY, user)
        return self.mailbag.put(user, *compose(kind, {"at": time.time(), "ip": str(found) if found else "", "by": by}, True))

    def blocks(self) -> list:
        now = time.time()
        with self.lock:
            rows = {r["reseau"]: r["debut"] for r in self.journal.run("SELECT reseau, debut FROM blocages")}
            out = [{"network": n, "since": rows.get(n, 0), "until": int(until), "user": ""} for n, until in self.judge.blocks.items() if until > now]
            # Refus limité à un compte, depuis une adresse où d'autres se connectent.
            out += [{"network": n, "since": 0, "until": int(until), "user": user if self.account(user) else "compte inconnu"} for (n, user), until in self.judge.refused.items() if until > now]
        return sorted(out, key=lambda b: -b["until"])[:500]

    def unblock(self, network: str) -> bool:
        with self.lock:
            done = self.judge.unblock(network)
            if done:
                for row in self.journal.run("SELECT reseau FROM blocages"):
                    if row["reseau"] not in self.judge.blocks:
                        self.journal.run("DELETE FROM blocages WHERE reseau = ?", row["reseau"])
                self.firewall.rebuild(self.judge.blocks, time.time())
            return done

    def tick(self) -> None:
        now = time.time()
        self.judge.refresh_gateway()
        with self.lock:
            self.judge.clean(now)
        if now - self.cleaned > 3600:
            self.cleaned = now
            self.journal.clean(now, self.cfg["retention_days"])

    def watch(self) -> None:
        while True:
            time.sleep(300)
            try:
                self.tick()
            except Exception as exc:                            # noqa: BLE001 - le ménage ne doit jamais arrêter la surveillance
                log(f"Ménage : {type(exc).__name__}")


def create_app(config_dir: Path = CONFIG_DIR, state_dir: Path = STATE_DIR, background: bool = True, **options):
    from flask import Flask, jsonify, request
    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
    guard = app.extensions["guard"] = Guard(Path(config_dir), Path(state_dir), **options)
    if background:
        threading.Thread(target=guard.watch, daemon=True).start()

    def body() -> dict:
        data = request.get_json(force=True, silent=True)
        return data if isinstance(data, dict) else {}

    def text(data: dict, name: str, limit: int = 254) -> str:
        value = data.get(name)
        return value[:limit] if isinstance(value, str) else ""

    def login(data: dict) -> str:
        return text(data, "login").strip().lower()

    @app.post("/politique")
    def policy():
        data, command = body(), request.args.get("command")
        service, mark = text(data, "protocol", 20), text(data, "pwhash", 16)
        if command == "allow":
            ok = guard.allow(text(data, "remote", 60), login(data), mark)
            return jsonify(status=0 if ok else -1, msg="" if ok else "Trop d'essais : attendez")
        # Annuaire ou service de connexion injoignable : ce n'est pas un mauvais mot de passe.
        if command == "report" and text(data, "fail_type", 20) != "internal":
            guard.event(service, login(data), text(data, "remote", 60), data.get("success") is True, mark, "", data.get("policy_reject") is True, final=service != "webmail")
        return jsonify(status=0, msg="")

    @app.post("/evenement")
    def event():
        data = body()
        guard.event(text(data, "service", 20), login(data), text(data, "remote", 60), data.get("success") is True, text(data, "pwhash", 16), text(data, "method", 20),
                    data.get("policy_reject") is True, data.get("final") is not False)
        return jsonify(ok=True)

    @app.post("/avis")
    def notice():
        data = body()
        return jsonify(ok=guard.changed(text(data, "kind", 20), login(data), text(data, "remote", 60), text(data, "by", 20)))

    @app.get("/blocages")
    def blocks():
        return jsonify(blocks=guard.blocks())

    @app.post("/deblocage")
    def unblock():
        try:
            network = str(ipaddress.ip_network(text(body(), "network", 60), strict=False))
        except ValueError:
            return jsonify(ok=False), 400
        return jsonify(ok=guard.unblock(network))

    @app.get("/journal")
    def journal():
        page = request.args.get("page", "1")
        return jsonify(guard.journal.page(request.args.get("user", "")[:254].strip().lower(), bool(request.args.get("failed")), int(page) if re.fullmatch(r"[1-9][0-9]{0,5}", page) else 1))

    return app


if __name__ == "__main__":
    if sys.argv[1:] != ["mail"]:
        sys.exit("Usage : spambuntu_boxes_guard.py mail")
    remaining = send_mail(STATE_DIR / "avis", CONFIG_DIR)
    if remaining:
        log(f"{remaining} avis non envoyés, nouvel essai plus tard")
