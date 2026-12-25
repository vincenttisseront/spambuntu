"""Exploration d'un lien : client HTTP écrit pour visiter des sites hostiles, puis analyse de la page finale.

Une requête ne peut atteindre que des serveurs publics. À CHAQUE saut (redirection HTTP, `meta refresh`, redirection par script) :
  * le nom est résolu ici, TOUTES ses adresses sont contrôlées, et la connexion se fait vers l'adresse contrôlée (le nom n'est
    pas résolu une seconde fois : un DNS qui change de réponse entre-temps ne sert à rien) ;
  * sont refusés : réseaux privés, locaux, réservés, multidiffusion, métadonnées des hébergeurs, IPv6 qui encapsulent une IPv4,
    adresses de cette machine, réseaux exclus par l'administrateur, ports autres que 80, 443, 8080 et 8443 ;
  * taille, nombre de sauts et durée totale sont bornés (un minuteur ferme la connexion d'un serveur trop lent).
Les adresses à effet de bord (désabonnement, confirmation, connexion à usage unique) ne sont jamais visitées.

SPAMBUNTU_LINKD_TEST_NETS (variable d'environnement de l'unité) : réseaux réservés autorisés, pour le banc d'essai seulement.
"""
from __future__ import annotations

import base64
import concurrent.futures
import http.client
import ipaddress
import os
import re
import socket
import ssl
import threading
import time
import urllib.parse
import zlib
from dataclasses import dataclass, field

import spambuntu_html as htm
import spambuntu_links as lk

PORTS = (80, 443, 8080, 8443)
MAX_HOPS = 8
MAX_PAGE = 768 * 1024
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
CLOUD_METADATA = [ipaddress.ip_network(n) for n in ("168.63.129.16/32", "169.254.0.0/16", "100.100.100.200/32", "fd00:ec2::254/128")]
RESERVED = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
    "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    "::/16", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "5f00::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8")]
PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]
# Adresses à ne jamais ouvrir à la place du destinataire : une simple visite agit (désabonnement, validation, code à usage unique).
UNSUBSCRIBE_RE = re.compile(r"(?i)unsub|d[ée]sabon|d[ée]sinscri|opt-?out|remove[_-]?me")
SIDE_EFFECT_RE = re.compile(r"""(?ix) magic-?link | one-?(?:time|click) | passwordless | double-?opt | (?<![a-z])(?:
    confirm\w* | valid(?:er|ate|ation) | activat\w* | activer | verif\w* | subscribe | abonne\w* | reset\w* | forgot\w* | r[ée]initialis\w* | accept\w* | decline | refuser |
    approve | approuver | reject | rsvp | vote | invit\w* | join | delete | supprimer | cancel | annuler | logout | deconnexion | pay | payer | checkout)(?![a-z])""")
IDENTIFIER_RE = re.compile(r"(?=[\w-]*\d)(?=[\w-]*[A-Za-z])[\w-]{12,}|\d{6,}|[\w.+-]+@[\w-]+\.\w")
TOKEN_PARAMS = frozenset("token key code otp sig signature auth hash secret ticket nonce jwt access_token id_token magic pin state session sid apikey api_key confirmation_token invitation_token".split())
CAPTCHA_RE = re.compile(rb"(?i)challenges\.cloudflare\.com/turnstile|cf-turnstile|hcaptcha\.com/1/api|h-captcha|google\.com/recaptcha|g-recaptcha|recaptcha/api\.js|arkoselabs|geetest")
OBFUSCATION_RE = re.compile(rb"(?i)eval\s*\(\s*(?:atob|unescape|function\s*\(p,a,c,k|string\.fromcharcode)|document\.write\s*\(\s*(?:atob|unescape|decodeuricomponent)\s*\(|"
                            rb"\\x[0-9a-f]{2}(?:\\x[0-9a-f]{2}){80,}|(?:%[0-9a-f]{2}){200,}|_0x[0-9a-f]{4,6}\s*=\s*_0x[0-9a-f]{4,6}")
JS_REDIRECT_RE = re.compile(rb"""(?i)(?:window\.|document\.|top\.|self\.|parent\.)?location(?:\.href)?\s*=\s*["'](https?:[^"'\s]{4,2000})["']|location\.(?:replace|assign)\s*\(\s*["'](https?:[^"'\s]{4,2000})["']""")
ASSET_HOSTS = {"Microsoft": (b"aadcdn.msauth.net", b"aadcdn.msftauth.net", b"logincdn.msauth.net", b"acctcdn.msauth.net"), "PayPal": (b"paypalobjects.com",),
               "Netflix": (b"assets.nflxext.com",), "Dropbox": (b"cfl.dropboxstatic.com",), "DocuSign": (b"docucdn-a.akamaihd.net",)}
EXECUTABLE_MAGIC = ((b"MZ", ".exe"), (b"\x7fELF", ".elf"), (b"PK\x03\x04", ".zip"), (b"Rar!", ".rar"), (b"7z\xbc\xaf", ".7z"), (b"MSCF", ".cab"), (b"\xd0\xcf\x11\xe0", ".ole"), (b"L\x00\x00\x00\x01\x14\x02\x00", ".lnk"))


class FetchError(Exception):
    """Exploration impossible (message court en français). `code` : signal à ajouter au lien, le cas échéant."""

    def __init__(self, message: str, code: str = ""):
        super().__init__(message)
        self.code = code


# --------------------------------------------------------------------------- adresses autorisées

def test_networks(env=os.environ) -> list:
    out = []
    for item in env.get("SPAMBUNTU_LINKD_TEST_NETS", "").split(","):
        try:
            out.append(ipaddress.ip_network(item.strip()))
        except ValueError:
            continue
    return out


def local_addresses() -> set:
    """Adresses portées par cette machine (publiques comprises : la passerelle ne se visite pas elle-même)."""
    out = set()
    try:
        trie = open("/proc/net/fib_trie", encoding="ascii").read()
        out |= {m.group(1) for m in re.finditer(r"\|-- (\d+\.\d+\.\d+\.\d+)\n\s+/32 host LOCAL", trie)}
    except OSError:
        pass
    try:
        for line in open("/proc/net/if_inet6", encoding="ascii"):
            out.add(str(ipaddress.IPv6Address(int(line.split()[0], 16))))
    except (OSError, ValueError, IndexError):
        pass
    return out


def check_address(address: str, deny=(), private_ok: bool = False, allow_test: list | None = None, own: set | None = None) -> str:
    """Raison du refus d'une adresse IP, ou chaîne vide si elle est joignable sans risque."""
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return "adresse illisible"
    if any(ip.version == n.version and ip in n for n in deny):
        return "réseau exclu par l'administrateur"
    if any(ip.version == n.version and ip in n for n in (test_networks() if allow_test is None else allow_test)):
        return ""
    if any(ip.version == n.version and ip in n for n in CLOUD_METADATA):
        return "service de métadonnées"
    if private_ok and any(ip.version == n.version and ip in n for n in PRIVATE):
        return ""
    if any(ip.version == n.version and ip in n for n in RESERVED) or not ip.is_global or ip.is_multicast or getattr(ip, "ipv4_mapped", None):
        return "adresse interne ou réservée"
    if str(ip) in (local_addresses() if own is None else own):
        return "adresse de cette passerelle"
    return ""


_RESOLVER = concurrent.futures.ThreadPoolExecutor(max_workers=8, thread_name_prefix="dns")


def resolve(host: str, port: int, timeout: float) -> list:
    """Adresses IP d'un nom (IPv4 d'abord). `getaddrinfo` n'a pas de délai : l'attente est bornée ici."""
    try:
        infos = _RESOLVER.submit(socket.getaddrinfo, host, port, 0, socket.SOCK_STREAM).result(timeout=max(0.2, timeout))
    except (OSError, UnicodeError, concurrent.futures.TimeoutError):
        raise FetchError("nom de site introuvable") from None
    return list(dict.fromkeys(i[4][0] for i in sorted(infos, key=lambda i: i[0] != socket.AF_INET)))


# --------------------------------------------------------------------------- client HTTP

@dataclass
class Reply:
    status: int
    headers: dict
    body: bytes
    truncated: bool = False
    tls_invalid: bool = False
    address: str = ""


class Client:
    """Une instance par exploration : durée totale, cookies et tailles bornés."""

    def __init__(self, *, budget: float = 8.0, agent: str = "", proxy: str = "", proxy_auth: str = "", deny=(), private_ok: bool = False, ports=PORTS):
        self.deadline = time.monotonic() + budget
        self.agent = agent or USER_AGENT
        self.proxy, self.proxy_auth = proxy, proxy_auth
        self.deny = [n if not isinstance(n, str) else ipaddress.ip_network(n) for n in deny]
        self.private_ok, self.ports = private_ok, ports
        self.cookies: dict = {}

    def left(self) -> float:
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise FetchError("délai dépassé")
        return left

    def _address(self, url: lk.Url) -> str:
        if self.ports and url.effective_port not in self.ports:
            raise FetchError(f"port {url.effective_port} refusé")
        addresses = [url.host] if lk._is_ip(url.host) else resolve(url.host, url.effective_port, min(5.0, self.left()))
        own = local_addresses()
        for address in addresses:                                            # une seule adresse interdite suffit à refuser le nom
            reason = check_address(address, self.deny, self.private_ok, own=own)
            if reason:
                raise FetchError(reason, "private_target")
        if not addresses:
            raise FetchError("nom de site introuvable")
        return addresses[0]

    def _connect(self, address: str, port: int) -> socket.socket:
        timeout = min(5.0, self.left())
        try:
            if not self.proxy:
                return socket.create_connection((address, port), timeout)
            proxy = urllib.parse.urlsplit(self.proxy)
            sock = socket.create_connection((proxy.hostname, proxy.port or 3128), timeout)
            target = f"[{address}]:{port}" if ":" in address else f"{address}:{port}"
            auth = f"Proxy-Authorization: Basic {base64.b64encode(self.proxy_auth.encode()).decode()}\r\n" if self.proxy_auth else ""
            sock.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{auth}\r\n".encode("latin-1"))
            head = b""
            while b"\r\n\r\n" not in head and len(head) < 8192:
                chunk = sock.recv(1)
                if not chunk:
                    break
                head += chunk
            if not re.match(rb"HTTP/1\.[01] 200", head):
                sock.close()
                raise FetchError("proxy sortant : connexion refusée")
            return sock
        except OSError as exc:
            raise FetchError("proxy sortant injoignable" if self.proxy else f"site injoignable ({type(exc).__name__})") from None

    def get(self, url: lk.Url, limit: int = MAX_PAGE, headers: dict | None = None) -> Reply:
        """Une requête GET, sans suivre les redirections. Un certificat invalide est signalé, pas refusé : la page est étudiée, rien ne lui est confié."""
        address = self._address(url)
        for verify in (True, False):
            sock = self._connect(address, url.effective_port)
            live = [sock]                                                    # wrap_socket remplace l'objet : le minuteur vise le bon
            timer = threading.Timer(self.left(), _abort, (live,))
            timer.daemon = True
            timer.start()
            try:
                if url.scheme == "https":
                    ctx = ssl.create_default_context()
                    if not verify:
                        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
                    try:
                        sock = live[0] = ctx.wrap_socket(sock, server_hostname=url.host)
                    except ssl.SSLCertVerificationError:
                        sock.close()
                        continue
                return self._request(sock, url, limit, headers or {}, address, not verify)
            except (OSError, http.client.HTTPException, ValueError) as exc:
                raise FetchError("délai dépassé" if time.monotonic() >= self.deadline or isinstance(exc, TimeoutError) else f"réponse illisible ({type(exc).__name__})") from None
            finally:
                timer.cancel()
                sock.close()
        raise FetchError("certificat refusé")

    def _request(self, sock, url: lk.Url, limit: int, extra: dict, address: str, tls_invalid: bool) -> Reply:
        lines = {"Host": url.netloc, "User-Agent": self.agent, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8", "Accept-Language": "fr-FR,fr;q=0.9,en;q=0.6",
                 "Accept-Encoding": "gzip, identity", "Connection": "close", **extra}
        jar = self.cookies.get(url.host, {})
        if jar:
            lines["Cookie"] = "; ".join(f"{k}={v}" for k, v in jar.items())
        head = f"GET {url.target} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in lines.items()) + "\r\n"
        sock.settimeout(min(6.0, self.left()))
        sock.sendall(head.encode("ascii", "ignore"))
        response = http.client.HTTPResponse(sock, method="GET")
        response.begin()
        for value in (response.headers.get_all("Set-Cookie") or [])[:20]:
            name, _, content = value.split(";", 1)[0].partition("=")
            if re.fullmatch(r"[\x21-\x3a\x3c-\x7e]{1,100}", name.strip()) and re.fullmatch(r"[\x20-\x3a\x3c-\x7e]{0,1000}", content.strip()):
                self.cookies.setdefault(url.host, {})[name.strip()] = content.strip()
        body, truncated = bytearray(), False
        while True:
            self.left()
            chunk = response.read1(65536)
            if not chunk:
                break
            body += chunk
            if len(body) > limit:
                truncated = True
                break
        self.left()                                                          # connexion fermée par le minuteur : pas une fin de page
        data = bytes(body[:limit])
        if "gzip" in (response.headers.get("Content-Encoding") or "").lower():
            try:
                data = zlib.decompressobj(47).decompress(data, limit)
            except zlib.error:
                data = b""
        return Reply(response.status, {k.lower(): v[:4000] for k, v in response.headers.items()}, data, truncated, tls_invalid, address)


def _abort(live: list) -> None:
    try:
        live[0].shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


# --------------------------------------------------------------------------- exploration d'un lien

def has_side_effect(url: lk.Url) -> bool:
    """Une simple visite pourrait-elle agir à la place du destinataire ? Désabonnement, jeton de connexion, ou verbe d'action
    accompagné d'un identifiant personnel. Un verbe seul (« /confirm-account/ ») ne suffit pas : les hameçonneurs en abusent."""
    text = urllib.parse.unquote(url.target)
    if UNSUBSCRIBE_RE.search(text) or SIDE_EFFECT_RE.search(text) and IDENTIFIER_RE.search(text):
        return True
    if url.query.count("&") >= 200:
        return False
    params = urllib.parse.parse_qs(url.query[:8000], errors="replace")
    return any(name.lower() in TOKEN_PARAMS and any(len(v) >= 12 for v in values) for name, values in params.items())


@dataclass
class Visit:
    chain: list = field(default_factory=list)        # adresses visitées, dans l'ordre
    codes: list = field(default_factory=list)
    title: str = ""
    text: str = ""
    file: bytes = b""
    filename: str = ""
    error: str = ""
    skipped: str = ""

    def add(self, code: str, *args) -> None:
        if not any(c[0] == code for c in self.codes):
            self.codes.append([code, *[str(a)[:120] for a in args]])


def explore(url: lk.Url, client: Client, excluded=frozenset(), max_file: int = 10 * 1024 * 1024) -> Visit:
    """Suit les redirections jusqu'à la page finale et l'analyse. Ne lève jamais : `error` ou `skipped` disent ce qui a manqué."""
    visit = Visit()
    try:
        for _ in range(MAX_HOPS):
            if lk.in_domains(url.host, excluded):
                visit.skipped = "site exclu de l'exploration"
                return visit
            if has_side_effect(url):
                visit.skipped = "lien à effet de bord (désabonnement, confirmation, usage unique) : jamais visité"
                return visit
            if url.text(False) in visit.chain:
                visit.skipped = "redirection en boucle"
                return visit
            visit.chain.append(url.text(False))
            reply = client.get(url, max(MAX_PAGE, max_file))
            if reply.tls_invalid:
                visit.add("tls_invalid")
            target = None
            if reply.status in (301, 302, 303, 307, 308) and reply.headers.get("location"):
                target = lk.parse_url(reply.headers["location"].encode("latin-1", "replace").decode("utf-8", "replace"), url.text())
            elif _is_page(reply):
                target = _page_redirect(reply, url)
            if target is None:
                _inspect(visit, reply, url)
                return visit
            url = target
        visit.skipped = f"plus de {MAX_HOPS} redirections"
    except FetchError as exc:
        visit.error = str(exc)
        if exc.code:
            visit.add(exc.code)
    return visit


def _is_page(reply: Reply) -> bool:
    ctype = reply.headers.get("content-type", "").lower()
    if "attachment" in reply.headers.get("content-disposition", "").lower():
        return False
    return "html" in ctype or (not ctype or ctype.startswith("text/plain")) and b"<html" in reply.body[:2000].lower()


def _page_redirect(reply: Reply, url: lk.Url):
    """Redirection par la page elle-même : `meta refresh`, ou script d'une page presque vide."""
    found = htm.scan(reply.body[:200_000], _charset(reply))
    for ref in found.refs:
        if ref.kind == "refresh":
            return lk.parse_url(ref.value, found.base or url.text())
    if len(htm.to_text(reply.body[:200_000])) < 400:
        m = JS_REDIRECT_RE.search(reply.body[:100_000])
        if m:
            return lk.parse_url((m.group(1) or m.group(2)).decode("utf-8", "replace").replace("\\/", "/"))
    return None


def _charset(reply: Reply) -> str:
    m = re.search(r"charset=[\"']?([\w-]{1,40})", reply.headers.get("content-type", ""), re.I)
    return m.group(1) if m else "utf-8"


def _inspect(visit: Visit, reply: Reply, url: lk.Url) -> None:
    if not _is_page(reply):
        name = _download_name(reply, url)
        ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
        magic = next((e for m, e in EXECUTABLE_MAGIC if reply.body.startswith(m)), "")
        if magic or ext in lk.EXECUTABLE_EXT | lk.DOWNLOAD_EXT | {"pdf", "doc", "xls", "ppt", "docx", "xlsx"}:
            visit.file, visit.filename = reply.body if not reply.truncated else b"", name or f"fichier{magic}"
            if magic in (".exe", ".elf", ".lnk") or ext in lk.EXECUTABLE_EXT:
                visit.add("page_download")
        return
    analyze_page(visit, reply.body, url, _charset(reply))


def _download_name(reply: Reply, url: lk.Url) -> str:
    m = re.search(r"filename\*?=(?:utf-8'')?[\"']?([^\"';]{1,200})", reply.headers.get("content-disposition", ""), re.I)
    name = urllib.parse.unquote(m.group(1) if m else url.path.rsplit("/", 1)[-1])
    return re.sub(r"[\x00-\x1f/\\]", "_", name)[:120]


def analyze_page(visit: Visit, body: bytes, url: lk.Url, charset: str = "utf-8") -> None:
    """Signaux du contenu d'une page : mot de passe demandé, marque imitée, CAPTCHA, code masqué."""
    data, charset = lk.as_ascii_superset(body[:MAX_PAGE], charset)
    page = htm.scan(data, charset)
    visit.title, visit.text = page.title[:200], htm.to_text(data, charset, 6000)
    scripts = data if b"<script" in data.lower() else b""
    password = page.password or bool(re.search(rb"""(?i)type\s*=\s*\\?["']?password""", scripts))
    if password:
        visit.add("page_password")
    lower = data[:400_000].lower()
    for brand, (names, domains) in lk.BUILTIN_BRANDS.items():
        if lk.in_domains(url.host, set(domains)):
            continue
        name = "|".join(re.escape(n) for n in names)
        titled = bool(re.search(rf"(?<!\w)(?:{name})(?!\w)", visit.title.lower()))
        # « Continuer avec Google » figure sur bien des pages légitimes : dans le texte, il faut une mention de propriétaire ou ses images.
        claimed = bool(re.search(rf"(?:©|\(c\)|copyright)[^.]{{0,40}}(?<!\w)(?:{name})(?!\w)|(?<!\w)(?:{name})\s*(?:®|™|corporation|inc\b)", visit.text.lower()))
        assets = any(host in lower for host in ASSET_HOSTS.get(brand, ()))
        if password and (titled or claimed or assets):
            visit.add("page_brand", brand)
            break
        if titled and len(visit.text) < 1500:
            visit.add("page_brand_soft", brand)
            break
    if CAPTCHA_RE.search(data) and len(visit.text) < 1200:
        visit.add("page_captcha")
    if OBFUSCATION_RE.search(data[:400_000]):
        visit.add("page_obfuscated")
