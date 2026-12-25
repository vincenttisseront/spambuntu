#!/usr/bin/env python3
"""Service local de réputation (127.0.0.1 seulement, compte spambuntu-repd). Trois fonctions indépendantes :

  11344  HTTP       POST /age {"domains": [...]} -> {"ages": {"exemple.fr": 5421}} : ancienneté des domaines (RDAP), pour Rspamd
  11345  socketmap  politiques MTA-STS des destinataires, pour Postfix (smtp_tls_policy_maps)
  11346  politique  récolte d'adresses : bloque un client qui essaie trop de destinataires inconnus, pour Postfix

Réglages : /etc/spambuntu-rep/{age,sts,harvest}.json, relus quand ils changent. Échec ouvert : sans réponse, Rspamd et Postfix
continuent. Requêtes sortantes : HTTPS seulement, vers des adresses publiques, tailles et durées bornées ; le contenu des
messages ne sort jamais, seulement des noms de domaine.
"""
from __future__ import annotations

import collections
import concurrent.futures
import http.client
import http.server
import ipaddress
import json
import os
import re
import socket
import socketserver
import sqlite3
import ssl
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlsplit

HERE = Path(os.path.abspath(__file__)).parent
sys.path.insert(0, str(HERE.parent / "common"))
import spambuntu_events as events  # noqa: E402

CONF_DIR, STATE_DIR = Path("/etc/spambuntu-rep"), Path("/var/lib/spambuntu/reputation")
AGE_PORT, STS_PORT, POLICY_PORT = 11344, 11345, 11346
BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
DOMAIN_RE = re.compile(r"(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]")
MAX_DOMAINS, MAX_PENDING, WORKERS = 12, 500, 4
MAX_RDAP, MAX_STS = 512 * 1024, 64 * 1024
DAY = 86400


class FetchError(Exception):
    """Requête sortante impossible. `status` : code HTTP s'il y en a un."""

    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status


# --------------------------------------------------------------------------- réglages, requêtes sortantes, mémoire

class Settings:
    """Fichier JSON relu quand il change ; `default` s'il est absent ou illisible."""

    def __init__(self, path: Path, default: dict):
        self.path, self.default, self.stamp, self.value = path, default, None, default

    def get(self) -> dict:
        try:
            stamp = self.path.stat().st_mtime_ns
            if stamp != self.stamp:
                data = json.loads(self.path.read_text(encoding="utf-8"))
                self.value, self.stamp = {**self.default, **data}, stamp
        except (OSError, ValueError, TypeError):
            self.value, self.stamp = self.default, None
        return self.value


def public_address(host: str, port: int, resolver=socket.getaddrinfo) -> str:
    """Adresse publique de `host`. Refuse tout nom qui mène au réseau local (SSRF)."""
    try:
        found = [info[4][0] for info in resolver(host, port, type=socket.SOCK_STREAM)]
    except (OSError, UnicodeError):
        raise FetchError(f"{host} : nom introuvable") from None
    if not found:
        raise FetchError(f"{host} : nom introuvable")
    for address in found:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
        mapped = getattr(ip, "ipv4_mapped", None) or ip
        if not mapped.is_global or mapped.is_multicast:
            raise FetchError(f"{host} : adresse interne refusée")
    return found[0]


class _Connection(http.client.HTTPSConnection):
    """HTTPS vers une adresse IP déjà contrôlée, certificat vérifié pour le nom demandé."""

    def __init__(self, host, port, address, timeout, context):
        super().__init__(host, port, timeout=timeout, context=context)
        self._address = address

    def connect(self):
        sock = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def fetch(url: str, limit: int, timeout: float = 6, redirects: int = 0, internal: bool = False, context=None) -> tuple:
    """GET borné : (corps, type). `internal` : serveur choisi par l'administrateur, autorisé sur le réseau local."""
    context = context or ssl.create_default_context()
    deadline = time.monotonic() + timeout * 1.5
    for _ in range(redirects + 1):
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname:
            raise FetchError("seul HTTPS est accepté")
        port = parts.port or 443
        address = parts.hostname if internal else public_address(parts.hostname, port)
        conn = _Connection(parts.hostname, port, address, timeout, context)
        try:
            conn.request("GET", (parts.path or "/") + (f"?{parts.query}" if parts.query else ""),
                         headers={"Accept": "application/rdap+json, application/json, text/plain", "User-Agent": "mail-gateway-reputation/1.0"})
            response = conn.getresponse()
            if response.status in (301, 302, 303, 307, 308) and redirects:
                url, internal = urljoin(url, response.getheader("Location") or ""), False
                continue
            if response.status != 200:
                raise FetchError(f"réponse HTTP {response.status}", response.status)
            body = b""
            while chunk := response.read(16384):
                body += chunk
                if len(body) > limit:
                    raise FetchError("réponse trop longue")
                if time.monotonic() > deadline:
                    raise FetchError("réponse trop lente")
            return body, (response.getheader("Content-Type") or "").split(";")[0].strip().lower()
        except (OSError, http.client.HTTPException, ValueError) as exc:
            raise FetchError(f"{type(exc).__name__}") from None
        finally:
            conn.close()
    raise FetchError("trop de redirections")


class Store:
    """Mémoire persistante (SQLite) : dates de création des domaines, annuaire RDAP, politiques MTA-STS."""

    def __init__(self, path):
        self.lock = threading.Lock()
        try:
            self.db = self._open(path)
        except sqlite3.DatabaseError:                    # fichier abîmé (coupure de courant) : ce n'est qu'un cache
            Path(path).unlink(missing_ok=True)
            self.db = self._open(path)

    @staticmethod
    def _open(path):
        db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("CREATE TABLE IF NOT EXISTS cache (kind TEXT, key TEXT, value TEXT, expires REAL, PRIMARY KEY (kind, key))")
        return db

    def get(self, kind: str, key: str, now: float | None = None):
        with self.lock:
            row = self.db.execute("SELECT value, expires FROM cache WHERE kind=? AND key=?", (kind, key)).fetchone()
        return json.loads(row[0]) if row and row[1] > (now or time.time()) else None

    def put(self, kind: str, key: str, value, ttl: float, now: float | None = None) -> None:
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO cache VALUES (?,?,?,?)", (kind, key, json.dumps(value), (now or time.time()) + ttl))

    def purge(self, keep: int = 500000) -> None:
        with self.lock:
            self.db.execute("DELETE FROM cache WHERE expires < ?", (time.time(),))
            self.db.execute("DELETE FROM cache WHERE rowid IN (SELECT rowid FROM cache ORDER BY expires DESC LIMIT -1 OFFSET ?)", (keep,))


# --------------------------------------------------------------------------- ancienneté des domaines (RDAP)

def creation_date(data) -> float | None:
    """Date d'enregistrement d'une réponse RDAP (secondes), ou None."""
    for event in (data.get("events") if isinstance(data, dict) else None) or []:
        if isinstance(event, dict) and event.get("eventAction") == "registration":
            text = str(event.get("eventDate", ""))[:40].replace("Z", "+00:00")
            try:
                when = datetime.fromisoformat(text)
            except ValueError:
                continue
            return (when if when.tzinfo else when.replace(tzinfo=timezone.utc)).timestamp()
    return None


class Ages:
    def __init__(self, settings: Settings, store: Store, fetcher=fetch):
        self.settings, self.store, self.fetch = settings, store, fetcher
        self.pool = concurrent.futures.ThreadPoolExecutor(WORKERS, thread_name_prefix="rdap")
        self.pending: dict = {}
        self.lock = threading.Lock()
        self.paused: dict = {}                           # serveur RDAP -> heure de reprise (trop de requêtes, panne)

    def _bootstrap(self) -> dict:
        """{"fr": "https://rdap.nic.fr/"} : annuaire officiel de l'IANA, gardé une semaine."""
        table = self.store.get("rdap", "bootstrap")
        if table is None:
            data = json.loads(self.fetch(BOOTSTRAP_URL, 1024 * 1024)[0])
            table = {}
            for service in data.get("services", []):
                base = next((u for u in service[1] if isinstance(u, str) and u.startswith("https://")), None)
                for tld in service[0] if base else []:
                    table[str(tld).lower()] = base if base.endswith("/") else base + "/"
            self.store.put("rdap", "bootstrap", table, 7 * DAY)
        return table

    def _lookup(self, domain: str) -> None:
        """Interroge le registre et range le résultat : {"created": secondes} ou {} (inconnu)."""
        try:
            now, forced = time.time(), self.settings.get().get("server") or ""
            base = forced or self._bootstrap().get(domain.rsplit(".", 1)[1])
            if not base:                                 # extension sans service RDAP (.de, .eu…)
                self.store.put("age", domain, {}, 30 * DAY)
                return
            if self.paused.get(base, 0) > now:
                return
            try:
                body, _ = self.fetch(f"{base}domain/{domain}", MAX_RDAP, redirects=3, internal=bool(forced))
                created = creation_date(json.loads(body))
            except FetchError as exc:
                if exc.status == 404:                    # domaine inexistant ou tout juste créé : revérifié bientôt
                    self.store.put("age", domain, {}, 3600)
                    return
                self.paused[base] = now + (900 if exc.status == 429 else 60)
                raise
            if created is None or created > now + DAY:
                self.store.put("age", domain, {}, 7 * DAY)
            else:                                        # un vieux domaine ne rajeunit que s'il est réenregistré
                self.store.put("age", domain, {"created": created}, 30 * DAY if now - created > 365 * DAY else 2 * DAY)
        except (FetchError, ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError) as exc:
            print(f"RDAP {domain} : {exc}", flush=True)
        finally:
            with self.lock:
                self.pending.pop(domain, None)

    def ages(self, domains: list, wait: float | None = None) -> dict:
        """{domaine: âge en jours} pour ce qui est connu avant la fin de l'attente ; le reste est cherché pour les messages suivants."""
        conf = self.settings.get()
        if not conf.get("enabled"):
            return {}
        names = list(dict.fromkeys(d.lower() for d in domains if isinstance(d, str) and DOMAIN_RE.fullmatch(d.lower())))[:MAX_DOMAINS]
        found, futures = {}, []
        for name in names:
            entry = self.store.get("age", name)
            if entry is not None:
                found[name] = entry
                continue
            with self.lock:
                if name not in self.pending and len(self.pending) < MAX_PENDING:
                    self.pending[name] = self.pool.submit(self._lookup, name)
                if name in self.pending:
                    futures.append(self.pending[name])
        if futures:
            concurrent.futures.wait(futures, timeout=min(2.0, float(conf.get("wait", 1) if wait is None else wait)))
            for name in names:
                if name not in found and (entry := self.store.get("age", name)) is not None:
                    found[name] = entry
        now = time.time()
        return {n: max(0, int((now - e["created"]) / DAY)) for n, e in found.items() if "created" in e}


class AgeHandler(http.server.BaseHTTPRequestHandler):
    ages: Ages
    timeout = 10

    def log_message(self, *args):
        pass

    def _reply(self, code: int, data: dict) -> None:
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._reply(200, {"ok": True}) if self.path == "/healthz" else self._reply(404, {"error": "inconnu"})

    def do_POST(self):
        try:
            size = int(self.headers.get("Content-Length", 0))
            if self.path != "/age" or not 0 < size <= 16384:
                return self._reply(400, {"error": "requête invalide"})
            domains = json.loads(self.rfile.read(size))["domains"]
            if not isinstance(domains, list):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            return self._reply(400, {"error": "requête invalide"})
        self._reply(200, {"ages": self.ages.ages(domains)})


# --------------------------------------------------------------------------- MTA-STS (RFC 8461)

def parse_policy(text: str) -> dict:
    """{"mode", "mx", "max_age"} ; lève ValueError si la politique est invalide."""
    fields, mx = {}, []
    for line in text.replace("\r\n", "\n").split("\n")[:200]:
        name, sep, value = line.partition(":")
        name, value = name.strip().lower(), value.strip()
        if not sep:
            continue
        if name == "mx":
            if not re.fullmatch(r"(\*\.)?[a-z0-9]([a-z0-9.-]{0,250}[a-z0-9])?", value.lower()):
                raise ValueError("serveur invalide")
            mx.append(value.lower())
        else:
            fields.setdefault(name, value)
    if fields.get("version") != "STSv1" or fields.get("mode") not in ("enforce", "testing", "none") or not re.fullmatch(r"\d{1,10}", fields.get("max_age", "")):
        raise ValueError("politique incomplète")
    if fields["mode"] != "none" and not mx:
        raise ValueError("politique sans serveur")
    return {"mode": fields["mode"], "mx": mx[:50], "max_age": min(int(fields["max_age"]), 31557600)}


def txt_records(name: str) -> list:
    import dns.exception
    import dns.resolver
    try:
        return [b"".join(r.strings).decode("ascii", "replace") for r in dns.resolver.resolve(name, "TXT", lifetime=5)]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.exception.DNSException as exc:
        raise FetchError(f"DNS : {type(exc).__name__}") from None


class Sts:
    RECHECK = 3600                                       # délai avant de relire l'enregistrement DNS d'un domaine connu

    def __init__(self, settings: Settings, store: Store, fetcher=fetch, txt=txt_records):
        self.settings, self.store, self.fetch, self.txt = settings, store, fetcher, txt

    def policy(self, domain: str) -> dict | None:
        known = self.store.get("sts", domain)
        if self.store.get("sts-checked", domain):
            return known
        self.store.put("sts-checked", domain, 1, self.RECHECK)
        try:
            records = [r for r in self.txt(f"_mta-sts.{domain}") if r.startswith("v=STSv1")]
            found = re.search(r"\bid=([A-Za-z0-9]{1,32})", records[0]) if len(records) == 1 else None
            if not found:
                return known                             # politique encore valable en mémoire : elle continue de s'appliquer (RFC 8461, 5.1)
            if known and known["id"] == found.group(1):
                self.store.put("sts", domain, known, known["max_age"])
                return known
            body, kind = self.fetch(f"https://mta-sts.{domain}/.well-known/mta-sts.txt", MAX_STS)
            if kind != "text/plain":
                raise ValueError("type de contenu inattendu")
            policy = {**parse_policy(body.decode("utf-8", "replace")), "id": found.group(1)}
            self.store.put("sts", domain, policy, max(DAY, policy["max_age"]))
            return policy
        except (FetchError, ValueError) as exc:
            print(f"MTA-STS {domain} : {exc}", flush=True)
            return known

    def answer(self, key: str) -> str:
        """Réponse socketmap pour une destination de Postfix."""
        domain = key.strip().lower()
        if not self.settings.get().get("enabled") or not DOMAIN_RE.fullmatch(domain):
            return "NOTFOUND "
        policy = self.policy(domain)
        if not policy or policy["mode"] != "enforce":
            return "NOTFOUND "
        return "OK secure match=" + ":".join(m[1:] if m.startswith("*.") else m for m in policy["mx"]) + " servername=hostname"


class StsHandler(socketserver.StreamRequestHandler):
    sts: Sts
    timeout = 300

    def handle(self):
        try:
            while True:                                  # « 14:sts exemple.com, » (netstring)
                head = b""
                while not head.endswith(b":"):
                    char = self.rfile.read(1)
                    if not char or len(head) > 6:
                        return
                    head += char
                size = int(head[:-1])
                if size > 1000:
                    return
                data = self.rfile.read(size + 1)
                if data[-1:] != b",":
                    return
                _, _, key = data[:-1].decode("utf-8", "replace").partition(" ")
                out = self.sts.answer(key).encode()
                self.wfile.write(b"%d:%s," % (len(out), out))
        except (OSError, ValueError):
            return


# --------------------------------------------------------------------------- récolte d'adresses

class Harvest:
    """Compte, par adresse IP, les destinataires essayés puis non validés. Postfix appelle deux fois : avant et après sa vérification."""
    MAX_CLIENTS = 50000

    def __init__(self, settings: Settings, emit=events.emit, clock=time.monotonic):
        self.settings, self.emit, self.clock = settings, emit, clock
        self.tries: collections.OrderedDict = collections.OrderedDict()
        self.blocked: dict = {}
        self.lock = threading.Lock()

    def decide(self, request: dict) -> str:
        conf, client = self.settings.get(), request.get("client_address", "")
        mode = conf.get("mode", "off")
        if mode == "off" or not client or request.get("protocol_state") != "RCPT":
            return "DUNNO"
        now = self.clock()
        with self.lock:
            if request.get("policy_context") == "after":     # destinataire reconnu : l'essai ne compte pas
                if self.tries.get(client):
                    self.tries[client].pop()
                return "DUNNO"
            if self.blocked.get(client, 0) > now:
                return self._refusal(mode)
            self.blocked.pop(client, None)
            tries = self.tries.setdefault(client, collections.deque(maxlen=2000))
            self.tries.move_to_end(client)
            while len(self.tries) > self.MAX_CLIENTS:
                self.tries.popitem(last=False)
            while tries and tries[0] < now - conf.get("window", 10) * 60:
                tries.popleft()
            if len(tries) < conf.get("threshold", 10):
                tries.append(now)
                return "DUNNO"
            count = len(tries)
            tries.clear()
            if len(self.blocked) >= self.MAX_CLIENTS:
                self.blocked.clear()
            if mode != "observe":
                self.blocked[client] = now + conf.get("block", 60) * 60
        self.emit("reputation", "harvest", detail={"client": client, "unknown": count, "action": mode})
        print(f"récolte d'adresses : {client}, {count} destinataires inconnus ({mode})", flush=True)
        return self._refusal(mode)

    @staticmethod
    def _refusal(mode: str) -> str:
        return {"defer": "421 4.7.0 Too many unknown recipients, try again later", "refuse": "521 5.7.1 Too many unknown recipients"}.get(mode, "DUNNO")


class PolicyHandler(socketserver.StreamRequestHandler):
    harvest: Harvest
    timeout = 1200

    def handle(self):
        request: dict = {}
        try:
            while line := self.rfile.readline(2048):
                text = line.decode("utf-8", "replace").rstrip("\n")
                if text:
                    name, _, value = text.partition("=")
                    if len(request) < 100:
                        request[name] = value
                    continue
                self.wfile.write(f"action={self.harvest.decide(request)}\n\n".encode())
                request = {}
        except OSError:
            return


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128


def main() -> int:
    store = Store(STATE_DIR / "cache.sqlite")
    AgeHandler.ages = Ages(Settings(CONF_DIR / "age.json", {"enabled": False, "wait": 1, "server": ""}), store)
    StsHandler.sts = Sts(Settings(CONF_DIR / "sts.json", {"enabled": False}), store)
    PolicyHandler.harvest = Harvest(Settings(CONF_DIR / "harvest.json", {"mode": "off"}))
    for port, handler in ((AGE_PORT, AgeHandler), (STS_PORT, StsHandler), (POLICY_PORT, PolicyHandler)):
        threading.Thread(target=Server(("127.0.0.1", port), handler).serve_forever, daemon=True).start()
    print("Service de réputation prêt", flush=True)
    while True:
        store.purge()
        time.sleep(6 * 3600)


if __name__ == "__main__":
    sys.exit(main())
