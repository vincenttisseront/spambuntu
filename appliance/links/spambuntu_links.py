"""Analyse des liens d'un message : normalisation des adresses, extraction, signaux, verdict. Aucun accès au réseau.

Une adresse est d'abord ramenée à ce que le navigateur ouvrirait vraiment (barres inversées, tabulations, adresse IP écrite en
décimal ou en hexadécimal, lettres pleine chasse, identifiants avant « @ »...). Chaque anomalie donne un code et des points ;
le total décide : `malicious` à partir de 80, `suspicious` à partir de 40. Les textes affichés sont dans CODES.
"""
from __future__ import annotations

import base64
import functools
import hashlib
import ipaddress
import json
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path

import spambuntu_html as htm
import spambuntu_message as msgs
import spambuntu_mime as mime

CONF_PATH = Path("/etc/spambuntu-links/links.json")
SUFFIX_FILE = Path("/usr/share/rspamd/effective_tld_names.dat")
MALICIOUS, SUSPICIOUS = 80, 40
VERDICTS = ("clean", "suspicious", "malicious")
MAX_URL = htm.MAX_URL
MAX_LINKS = 400
MAX_TEXT_PART = 4 * 1024 * 1024

# code : (points, texte affiché dans la console, la page de clic et le journal)
CODES = {
    "blocked": (100, "Site bloqué par l'administrateur"),
    "feed": (100, "Adresse présente dans une liste de menaces"),
    "known_bad": (100, "Adresse déjà reconnue dangereuse"),
    "homoglyph": (80, "Le nom du site imite {0} avec des lettres d'un autre alphabet"),
    "mixed_script": (50, "Le nom du site mélange plusieurs alphabets"),
    "lookalike_own": (80, "Le nom du site imite votre domaine {0}"),
    "near_own": (45, "Le nom du site est très proche de votre domaine {0}"),
    "lookalike": (60, "Le nom du site imite {0}"),
    "near_brand": (35, "Le nom du site est très proche de {0}"),
    "deceptive_host": (55, "Le nom {0} sert de façade : le vrai site est {1}"),
    "brand_in_domain": (35, "Le nom de {0} figure dans un site qui ne lui appartient pas"),
    "userinfo": (45, "L'adresse contient des identifiants avant « @ », qui masquent le vrai site"),
    "ip_hidden": (60, "Adresse IP écrite de façon à ne pas être reconnue"),
    "ip": (40, "Adresse IP à la place d'un nom de site"),
    "text_mismatch": (25, "Le texte affiche {0}, mais le lien ouvre {1}"),
    "text_brand": (45, "Le texte affiche {0}, mais le lien ouvre {1}"),
    "shortener": (20, "Adresse raccourcie : la destination est masquée"),
    "redirector": (20, "Redirection par un autre site : la destination est {0}"),
    "freehost": (20, "Site hébergé gratuitement, sans propriétaire identifié"),
    "form_host": (25, "Formulaire en ligne ouvert à tous"),
    "executable": (45, "Le lien télécharge un programme ({0})"),
    "download": (15, "Le lien télécharge un fichier ({0})"),
    "port": (15, "Port inhabituel ({0})"),
    "targeted": (15, "L'adresse du destinataire figure dans le lien"),
    "many_labels": (10, "Nom de site anormalement long"),
    "encoded_host": (30, "Nom de site encodé pour ne pas être lisible"),
    "script": (50, "Le lien exécute du code au lieu d'ouvrir une page"),
    "refresh": (45, "Le message redirige automatiquement vers un site"),
    "form": (25, "Le message contient un formulaire envoyé à un autre site"),
    "form_password": (60, "Le message demande un mot de passe dans un formulaire"),
    "qrcode": (20, "Lien placé dans un code QR"),
    "new_domain": (30, "Nom de domaine enregistré récemment"),
    # exploration
    "page_password": (15, "La page demande un mot de passe"),
    "page_brand": (75, "La page imite {0} et demande un mot de passe, sur un site qui ne lui appartient pas"),
    "page_brand_soft": (25, "La page se présente comme {0}, sur un site qui ne lui appartient pas"),
    "page_download": (40, "Le lien télécharge directement un programme"),
    "file_malicious": (100, "Le fichier téléchargé est malveillant ({0})"),
    "file_suspicious": (45, "Le fichier téléchargé est suspect ({0})"),
    "page_captcha": (20, "La page se protège des analyses par un test « je ne suis pas un robot »"),
    "page_obfuscated": (30, "Le code de la page est masqué"),
    "page_ai": (50, "L'analyse IA juge la page trompeuse"),
    "tls_invalid": (20, "Le certificat du site n'est pas valide"),
    "private_target": (25, "Le lien mène à une adresse interne ou réservée"),
}
MALWARE_CODES = ("file_malicious",)

SHORTENERS = frozenset("""bit.ly bitly.com tinyurl.com t.co goo.gl ow.ly is.gd v.gd buff.ly rebrand.ly cutt.ly shorturl.at rb.gy t.ly tiny.cc s.id
 lnkd.in urlz.fr urlr.me shorte.st adf.ly bl.ink soo.gd qr.ae trib.al dlvr.it x.co u.to clck.ru vk.cc kutt.it short.io tr.im 2no.co iplogger.org
 grabify.link yourls.org qrco.de qr.link qrs.ly me-qr.com linktr.ee n9.cl shorturl.gg ouo.io lc.cx zpr.io""".split())
FREE_HOSTS = frozenset("""000webhostapp.com weebly.com wixsite.com wordpress.com blogspot.com github.io gitlab.io pages.dev workers.dev web.app
 firebaseapp.com netlify.app vercel.app herokuapp.com glitch.me repl.co replit.app surge.sh render.com onrender.com square.site godaddysites.com
 webflow.io mystrikingly.com yolasite.com jimdosite.com site123.me notion.site gitbook.io azurewebsites.net blob.core.windows.net web.core.windows.net
 r2.dev backblazeb2.com s3.amazonaws.com amplifyapp.com fly.dev trycloudflare.com ngrok.io ngrok-free.app ngrok.app loca.lt duckdns.org ddns.net
 hopto.org zapto.org sytes.net no-ip.org my.id framer.app carrd.co tilda.ws ucoz.com infinityfreeapp.com rf.gd byethost.com atwebpages.com ipfs.io
 dweb.link cloudflare-ipfs.com telegra.ph sharepoint-my.com sway.office.com sites.google.com""".split())
FORM_HOSTS = frozenset("""docs.google.com/forms forms.gle forms.office.com typeform.com jotform.com formstack.com wufoo.com surveymonkey.com cognitoforms.com
 formspree.io formsubmit.co 123formbuilder.com zohopublic.com hsforms.com tally.so airtable.com/shr form.jotform.com forms.zoho.com paperform.co""".split())
# (domaine, chemin, paramètres) : adresses de redirection connues ; la destination est lue dans le paramètre et analysée aussi.
REDIRECTORS = (
    ("google.com", r"^/(?:url|amp/s?|aclk|travel/clk|maps/url)", ("q", "url", "adurl", "pcurl")), ("google.fr", r"^/url", ("q", "url")),
    ("youtube.com", r"^/(?:redirect|attribution_link)", ("q", "u")), ("bing.com", r"^/ck/a|^/fd/ls", ("u", "url")), ("facebook.com", r"^/(?:l|flx/warn)", ("u",)),
    ("instagram.com", r"^/", ("u",)), ("linkedin.com", r"^/(?:redir|authwall|slink|safety/go)", ("url", "sessionRedirect", "code")),
    ("doubleclick.net", r"", ("adurl", "url", "ds_dest_url")), ("googleadservices.com", r"", ("adurl",)), ("yahoo.com", r"", ("RU", "url")),
    ("safelinks.protection.outlook.com", r"", ("url",)), ("urldefense.com", r"^/v2/", ("u",)), ("urldefense.proofpoint.com", r"", ("u",)),
    ("baidu.com", r"^/link", ("url",)), ("vk.com", r"^/away", ("to",)), ("steamcommunity.com", r"^/linkfilter", ("url", "u")),
    ("medium.com", r"^/r/", ("url",)), ("slack-redir.net", r"", ("url",)), ("adform.net", r"", ("redirecturl", "url")),
)
REDIRECT_PARAMS = ("url", "u", "redirect", "redirect_uri", "redirect_url", "redir", "next", "dest", "destination", "target", "goto", "return", "returnurl", "continue", "link", "to", "r", "q")
EXECUTABLE_EXT = frozenset("""exe scr com pif msi msix msixbundle appx appinstaller bat cmd ps1 psm1 vbs vbe js jse wsf wsh hta cpl jar lnk url reg dll
 xll apk dmg pkg deb rpm chm one iqy slk library-ms search-ms""".split())
DOWNLOAD_EXT = frozenset("zip rar 7z tar gz tgz bz2 xz cab ace arj lzh iso img vhd vhdx docm xlsm pptm xlsb dotm xltm rtf".split())
USUAL_PORTS = {None, 80, 443}
BUILTIN_BRANDS = {   # marque : (noms recherchés dans les pages et les sous-domaines, domaines légitimes)
    "Microsoft": (("microsoft", "office365", "office 365", "outlook", "onedrive", "sharepoint", "microsoft 365"),
                  ("microsoft.com", "office.com", "live.com", "outlook.com", "microsoftonline.com", "sharepoint.com", "office365.com", "windows.net", "windows.com",
                   "msauth.net", "msftauth.net", "azure.com", "microsoft365.com", "onedrive.com", "microsoft.net", "msn.com", "bing.com", "skype.com", "cloud.microsoft", "aka.ms")),
    "Google": (("google", "gmail"), ("google.com", "google.fr", "gmail.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "withgoogle.com", "youtube.com", "goo.gl", "g.co", "blogspot.com")),
    "Apple": (("apple", "icloud", "apple id"), ("apple.com", "icloud.com", "me.com", "cdn-apple.com")),
    "Amazon": (("amazon",), ("amazon.com", "amazon.fr", "amazon.de", "amazon.co.uk", "amazon.es", "amazon.it", "amazonaws.com", "media-amazon.com", "amazon.eu")),
    "PayPal": (("paypal",), ("paypal.com", "paypal.fr", "paypalobjects.com", "paypal.me")),
    "Netflix": (("netflix",), ("netflix.com", "nflxext.com")),
    "Facebook": (("facebook", "instagram", "whatsapp"), ("facebook.com", "fb.com", "instagram.com", "whatsapp.com", "meta.com", "facebookmail.com", "fbcdn.net")),
    "LinkedIn": (("linkedin",), ("linkedin.com", "licdn.com", "lnkd.in")),
    "Dropbox": (("dropbox",), ("dropbox.com", "dropboxusercontent.com", "dropbox.tech")),
    "DocuSign": (("docusign",), ("docusign.com", "docusign.net", "docusign.fr")),
    "Adobe": (("adobe",), ("adobe.com", "adobesign.com", "acrobat.com", "adobelogin.com")),
    "DHL": (("dhl",), ("dhl.com", "dhl.fr", "dhl.de")),
    "La Poste": (("laposte", "la poste", "colissimo", "chronopost", "digiposte"), ("laposte.fr", "laposte.net", "colissimo.fr", "chronopost.fr", "digiposte.fr", "labanquepostale.fr", "laposte.info")),
    "Ameli": (("ameli", "assurance maladie"), ("ameli.fr", "assurance-maladie.fr")),
    "Impôts": (("impots.gouv", "impots gouv", "direction générale des finances"), ("impots.gouv.fr", "gouv.fr")),
    "FranceConnect": (("franceconnect",), ("franceconnect.gouv.fr", "gouv.fr", "service-public.fr")),
    "Orange": (("orange.fr", "orange bank"), ("orange.fr", "orange.com", "orangebank.fr")),
    "Free": (("free mobile",), ("free.fr", "mobile.free.fr")),
    "SFR": (("sfr",), ("sfr.fr", "sfr.com")),
    "OVHcloud": (("ovhcloud", "ovh"), ("ovh.com", "ovhcloud.com", "ovh.net")),
    "Crédit Agricole": (("credit agricole", "crédit agricole", "credit-agricole", "creditagricole"), ("credit-agricole.fr", "ca-paris.fr", "credit-agricole.com")),
    "BNP Paribas": (("bnp paribas", "bnpparibas"), ("bnpparibas", "bnpparibas.com", "bnpparibas.net", "hellobank.fr")),
    "Société Générale": (("société générale", "societe generale", "societegenerale"), ("societegenerale.fr", "societegenerale.com", "sg.fr")),
    "Caisse d'Épargne": (("caisse d'épargne", "caisse-epargne", "caisse d'epargne"), ("caisse-epargne.fr", "groupebpce.com")),
}


# --------------------------------------------------------------------------- domaines

@functools.lru_cache(maxsize=2)
def suffixes(path: Path = SUFFIX_FILE) -> tuple:
    """(règles, exceptions) de la liste des suffixes publics fournie avec Rspamd ; courte liste de secours si elle manque."""
    rules, exceptions = set(), set()
    try:
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            rule = line.split("//", 1)[0].strip().lower()
            if rule:
                (exceptions if rule.startswith("!") else rules).add(_ascii(rule.lstrip("!")) or rule.lstrip("!"))
    except OSError:
        rules = set("""gouv.fr asso.fr com.fr co.uk org.uk ac.uk gov.uk com.au net.au org.au co.nz co.jp co.za com.br com.cn com.tr com.mx co.in co.kr
 github.io gitlab.io pages.dev workers.dev web.app firebaseapp.com netlify.app vercel.app herokuapp.com blogspot.com""".split())
    return frozenset(rules), frozenset(exceptions)


def _ascii(host: str) -> str:
    """Forme ASCII d'un nom (« xn-- »), ou chaîne vide s'il est impossible."""
    if host.isascii():
        return host.lower()
    try:
        return ".".join(label if label.isascii() else "xn--" + label.encode("punycode").decode("ascii")
                        for label in unicodedata.normalize("NFKC", host).lower().split("."))
    except (UnicodeError, ValueError):
        return ""


def display_host(host: str) -> str:
    """Nom lisible : étiquettes « xn-- » décodées."""
    out = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode")
            except (UnicodeError, ValueError):
                pass
        out.append(label)
    return ".".join(out)


def registrable(host: str) -> str:
    """Domaine enregistrable : « a.b.exemple.co.uk » -> « exemple.co.uk ». Une adresse IP reste entière."""
    if _is_ip(host):
        return host
    labels = host.split(".")
    rules, exceptions = suffixes()
    for i in range(len(labels)):
        candidate = ".".join(labels[i:])
        if candidate in exceptions:
            return candidate
        if candidate in rules or ".".join(["*", *labels[i + 1:]]) in rules and i + 1 < len(labels):
            return ".".join(labels[max(0, i - 1):])
    return ".".join(labels[-2:])


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def in_domains(host: str, domains) -> bool:
    """Le site est-il l'un de ces domaines ou l'un de leurs sous-domaines ? `domains` : ensemble."""
    labels = host.split(".")
    return any(".".join(labels[i:]) in domains for i in range(len(labels)))


# --------------------------------------------------------------------------- adresses

@dataclass(frozen=True)
class Url:
    scheme: str
    host: str                      # ASCII, minuscules ; IPv6 sans crochets
    port: int | None               # None : port habituel du protocole
    path: str                      # commence par « / »
    query: str
    fragment: str
    user: str = ""                 # identifiants écrits avant « @ »
    hidden_ip: bool = False        # adresse IP écrite autrement qu'en notation habituelle
    encoded_host: bool = False

    @property
    def netloc(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host + (f":{self.port}" if self.port else "")

    @property
    def effective_port(self) -> int:
        return self.port or (443 if self.scheme == "https" else 80)

    @property
    def target(self) -> str:
        return self.path + (f"?{self.query}" if self.query else "")

    def text(self, fragment: bool = True) -> str:
        user = f"{self.user}@" if self.user else ""
        return f"{self.scheme}://{user}{self.netloc}{self.target}" + (f"#{self.fragment}" if fragment and self.fragment else "")


def _quote(text: str) -> str:
    """Encode ce qui n'a pas le droit de figurer dans une adresse, sans toucher aux séquences %XX déjà présentes."""
    return urllib.parse.quote(text, safe="%/:?#[]@!$&'()*+,;=-._~|")


def _ipv4(host: str):
    """(adresse, écrite autrement ?) pour les écritures acceptées par les navigateurs : 2130706433, 0x7f.1, 0177.0.0.1."""
    parts = host.rstrip(".").split(".")
    if not 1 <= len(parts) <= 4 or not re.fullmatch(r"0[xX][0-9a-fA-F]*|\d+", parts[-1]):
        return None
    numbers = []
    for part in parts:
        if not re.fullmatch(r"0[xX][0-9a-fA-F]*|\d+", part) or len(part) > 40:
            return None
        try:
            numbers.append(int(part[2:] or "0", 16) if part[:2].lower() == "0x" else int(part, 8) if len(part) > 1 and part[0] == "0" else int(part))
        except ValueError:
            return None
    if any(n > 255 for n in numbers[:-1]) or numbers[-1] >= 256 ** (5 - len(numbers)):
        return None
    value = numbers[-1] + sum(n << (8 * (3 - i)) for i, n in enumerate(numbers[:-1]))
    address = str(ipaddress.IPv4Address(value))
    return address, address != host.rstrip(".")


def parse_url(text: str, base: str = "") -> Url | None:
    """Adresse web telle que le navigateur la comprendrait, ou None (courriel, ancre, protocole non web, adresse illisible)."""
    if not text or len(text) > MAX_URL * 2:
        return None
    text = re.sub(r"[\t\r\n]", "", text).strip("".join(map(chr, range(33))) + "\u200b\ufeff\u00a0")
    m = re.match(r"(?i)(https?)\s*:", text)
    if m:
        scheme, rest = m.group(1).lower(), re.sub(r"^[/\\]*", "", text[m.end():])
    elif re.match(r"[/\\]{2}", text):
        scheme, rest = "https", text.lstrip("/\\")
    elif re.match(r"(?i)www\.[a-z0-9]", text):
        scheme, rest = "http", text
    elif base and not re.match(r"(?i)[a-z][a-z0-9+.-]*:|#", text):
        parent = parse_url(base)
        if parent is None:
            return None
        try:
            return parse_url(urllib.parse.urljoin(parent.text(), text.replace("\\", "/")))
        except ValueError:
            return None
    else:
        return None
    m = re.match(r"([^/\\?#]*)([^?#]*)(?:\?([^#]*))?(?:#(.*))?", rest, re.S)
    authority, path, query, fragment = m.group(1), m.group(2).replace("\\", "/"), m.group(3) or "", m.group(4) or ""
    user, _, hostport = authority.rpartition("@")
    encoded = "%" in hostport
    if encoded:
        hostport = urllib.parse.unquote(hostport)
    port = None
    m = re.fullmatch(r"(\[[0-9a-fA-F:.%]+\]|[^:\[\]]*)(?::(\d{0,5}))?", hostport)
    if not m:
        return None
    if m.group(2):
        port = int(m.group(2))
        if not 0 < port < 65536:
            return None
        port = None if port == (443 if scheme == "https" else 80) else port
    host, hidden = m.group(1), False
    if host.startswith("["):
        try:
            host = str(ipaddress.IPv6Address(host[1:-1].split("%")[0]))
        except ValueError:
            return None
    else:
        plain = unicodedata.normalize("NFKC", host).replace("。", ".").replace("\u00ad", "").replace("\u200b", "")
        encoded = encoded or (plain != host and plain.isascii())             # lettres pleine chasse
        host = _ascii(plain).rstrip(".")
        ip = _ipv4(host)
        if ip:
            host, hidden = ip
        elif not re.fullmatch(r"[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_-]{1,63})*", host) or len(host) > 253 or "." not in host:
            return None
    return Url(scheme, host, port, _quote(path) or "/", _quote(query), _quote(fragment), _quote(user)[:300], hidden, encoded)


def url_key(url: Url) -> bytes:
    """Empreinte d'une adresse (sans fragment), pour le cache et les listes de menaces."""
    return digest(f"{url.host}{f':{url.port}' if url.port else ''}{url.target}")


def digest(text: str) -> bytes:
    return hashlib.blake2b(text.encode("utf-8", "surrogateescape"), digest_size=12).digest()


def defang(text: str) -> str:
    """Adresse neutralisée pour les journaux : ni cliquable, ni ouverte par erreur."""
    m = re.match(r"(?is)http(s?)://([^/?#]*)(.*)", text or "")
    text = f"hxxp{m.group(1).lower()}://{m.group(2).replace('.', '[.]')}{m.group(3)}" if m else text or ""
    return re.sub(r"(?i)http(s?)(://|%3a%2f%2f)", r"hxxp\1\2", text)           # adresse imbriquée dans une redirection


# --------------------------------------------------------------------------- ressemblances

CONFUSABLES = {ord(pair[0]): pair[1] for pair in """аa еe оo рp сc уy хx ѕs іi јj ӏl кk һh ԁd ԛq ԝw ѵv ьb АA ВB ЕE КK МM НH ОO РP СC ТT ХX ІI ЈJ ЅS
 αa οo ρp νv ιi κk υu ΑA ΒB ΕE ΖZ ΗH ΙI ΚK ΜM ΝN ΟO ΡP ΤT ΥY ΧX օo սu հh ɡg ɑa ıi""".split()}


def skeleton(text: str) -> str:
    """Empreinte visuelle : deux noms qui se ressemblent à l'œil ont la même."""
    text = "".join(c for c in unicodedata.normalize("NFKD", text.translate(CONFUSABLES)) if not unicodedata.combining(c)).lower().translate(CONFUSABLES)
    text = re.sub(r"[-_.]", "", text).replace("rn", "m").replace("vv", "w").replace("cl", "d")
    return text.translate(str.maketrans("01i3457", "olleast"))


def distance(a: str, b: str, limit: int) -> int:
    """Distance d'édition avec transposition, abandonnée au-delà de `limit`."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    before, prev = [], list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            v = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                v = min(v, before[j - 2] + 1)
            cur.append(v)
        if min(cur) > limit:
            return limit + 1
        before, prev = prev, cur
    return prev[-1]


RANK = {"": 0, "brand_in_domain": 1, "near_brand": 2, "near_own": 3, "lookalike": 4, "lookalike_own": 5, "homoglyph": 6}
CHEAP_TLDS = frozenset("tk ml ga cf gq cc ws pw su ru cn to la vu cm".split())


@functools.lru_cache(maxsize=4096)
def imitation(host: str, own: tuple, brands: tuple) -> tuple:
    """(code, domaine imité) si le nom ressemble à un domaine protégé, sinon ("", ""). `own` et `brands` : domaines protégés."""
    reg = registrable(host)
    if in_domains(host, set(own)) or in_domains(host, set(brands)):
        return "", ""
    label = display_host(reg).split(".", 1)[0]
    suffix = reg.partition(".")[2]
    foreign = [c for c in label if not c.isascii()]
    skel, tokens = skeleton(label), [t for t in re.split(r"[-_]", label) if t]
    best = ("", "")
    for domain, mine in [*((d, True) for d in own), *((d, False) for d in brands)]:
        target, _, target_suffix = registrable(domain).partition(".")
        pskel, code = skeleton(target), ""
        if label == target:
            if mine and suffix != target_suffix and len(target) >= 4:
                code = "near_own"
            elif not mine and len(target) >= 5 and not in_domains(host, brand_domains(domain)) and (len(suffix.split(".")[-1]) > 2 or suffix in CHEAP_TLDS):
                code = "brand_in_domain"                                     # google.be est légitime, google-securite.xyz ou google.tk non
        elif len(target) >= 4 and skel == pskel:
            code = "homoglyph" if foreign else "lookalike_own" if mine else "lookalike"
        elif len(target) >= (5 if mine else 6) and len(label) >= 5 and distance(label, target, 2 if len(target) >= 9 else 1) <= (2 if len(target) >= 9 else 1):
            code = "near_own" if mine else "near_brand"
        if len(tokens) > 1 and len(target) >= 5 and RANK[code] < RANK["lookalike"]:
            if any(t != target and skeleton(t) == pskel for t in tokens):
                code = "lookalike_own" if mine else "lookalike"
            elif not code and target in tokens:
                code = "brand_in_domain"
        if RANK[code] > RANK[best[0]]:
            best = (code, domain)
    if not best[0] and foreign:
        scripts = {unicodedata.name(c, "").split(" ")[0] for c in label if c.isalpha()}
        if len(scripts & {"LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE"}) > 1:
            return "mixed_script", ""
    return best


# --------------------------------------------------------------------------- configuration et contexte

DEFAULT_CONF = {"mode": "off", "own_domains": [], "brand_domains": [], "trusted": [], "blocked": []}


def load_config(path: Path = CONF_PATH) -> dict:
    """Configuration écrite par les sections « links » et « banners ». Fichier absent ou abîmé : tout est désactivé."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    return {**DEFAULT_CONF, **(data if isinstance(data, dict) else {})}


@dataclass
class Context:
    """Ce qu'il faut savoir du message pour juger ses liens."""
    own: tuple = ()
    brands: tuple = ()
    trusted: frozenset = frozenset()
    blocked: frozenset = frozenset()
    rcpts: tuple = ()
    sender_domain: str = ""                      # domaine de l'expéditeur affiché...
    authenticated: bool = False                  # ...prouvé (DMARC, ou SPF ou DKIM du même domaine)
    new_domains: frozenset = frozenset()         # domaines récents signalés par un autre moteur
    portal_host: str = ""

    @classmethod
    def from_conf(cls, cfg: dict, **kw) -> "Context":
        brands = list(cfg["brand_domains"]) + [d for _, domains in BUILTIN_BRANDS.values() for d in domains[:1]]
        return cls(own=tuple(cfg["own_domains"]), brands=tuple(dict.fromkeys(b for b in brands if b not in cfg["own_domains"])),
                   trusted=frozenset(cfg["trusted"]) | frozenset(cfg["own_domains"]), blocked=frozenset(cfg["blocked"]),
                   portal_host=portal_host(cfg.get("portal_url", "")), **kw)


def portal_host(url: str) -> str:
    return (urllib.parse.urlsplit(url).netloc if url else "").lower()


@dataclass
class Link:
    url: Url | None
    raw: str                                     # adresse telle qu'elle figure dans le message
    where: str = "text"                          # text, html, form, refresh, qr, pdf, attachment, header
    shown: str = ""                              # texte affiché
    codes: list = field(default_factory=list)    # [[code, arg...]]
    final: str = ""                              # adresse finale après exploration

    def add(self, code: str, *args) -> None:
        if not any(c[0] == code for c in self.codes):
            self.codes.append([code, *[str(a)[:120] for a in args]])

    @property
    def points(self) -> int:
        return points(self.codes)

    @property
    def verdict(self) -> str:
        return verdict_of(self.codes)


def points(codes) -> int:
    return min(100, sum(CODES[c[0]][0] for c in codes if c[0] in CODES))


def verdict_of(codes) -> str:
    total = points(codes)
    return "malicious" if total >= MALICIOUS else "suspicious" if total >= SUSPICIOUS else "clean"


def describe(codes) -> list:
    """Phrases correspondant aux codes, les plus graves d'abord."""
    out = []
    for code, *args in sorted((c for c in codes if c and c[0] in CODES), key=lambda c: -CODES[c[0]][0]):
        try:
            out.append(CODES[code][1].format(*args))
        except IndexError:
            out.append(re.sub(r"\{\d\}", "?", CODES[code][1]))
    return out


# --------------------------------------------------------------------------- signaux

def hosted_on(url: Url, hosts) -> bool:
    if in_domains(url.host, hosts):
        return True
    return any("/" in h and (url.host == h.split("/", 1)[0] and url.path.startswith("/" + h.split("/", 1)[1])) for h in hosts)


def redirect_target(url: Url) -> Url | None:
    """Destination écrite en clair dans une adresse de redirection connue, ou dans un paramètre usuel de redirection."""
    params = urllib.parse.parse_qs(url.query, max_num_fields=60, errors="replace") if url.query.count("&") < 60 else {}
    for domain, path, names in REDIRECTORS:
        if in_domains(url.host, {domain}) and re.search(path, url.path):
            for name in names:
                for value in params.get(name, [])[:1]:
                    if "urldefense" in domain:                               # Proofpoint v2 : « - » pour « % », « _ » pour « / »
                        value = urllib.parse.unquote(value.replace("-", "%").replace("_", "/"))
                    target = parse_url(value) or parse_url(_b64_url(value))
                    if target:
                        return target
            m = re.search(r"^/amp/(s/)?(.+)", url.path) if domain == "google.com" else None
            if m:
                return parse_url(("https://" if m.group(1) else "http://") + m.group(2))
    for name in REDIRECT_PARAMS:
        for value in params.get(name, [])[:1]:
            if re.match(r"(?i)\s*(?:https?:)?[/\\]{2}\S", value):
                target = parse_url(value)
                if target and registrable(target.host) != registrable(url.host):
                    return target
    return None


def _b64_url(value: str) -> str:
    """Bing : « a1 » suivi de l'adresse en base64."""
    try:
        return base64.urlsafe_b64decode(value[2:] + "=" * (-len(value[2:]) % 4)).decode("utf-8") if value.startswith("a1") else ""
    except (ValueError, UnicodeError):
        return ""


@functools.lru_cache(maxsize=256)
def _needles(rcpts: tuple) -> tuple:
    """Écritures possibles d'une adresse dans un lien : en clair, ou en base64 à n'importe quelle position."""
    plain, encoded = [], []
    for rcpt in rcpts[:20]:
        if "@" in rcpt:
            plain.append(rcpt.lower())
            for shift, skip in ((0, 0), (1, 2), (2, 3)):
                core = base64.b64encode(b"\0" * shift + rcpt.encode("utf-8")).decode("ascii").rstrip("=")[skip:-1]
                encoded += [core, core.replace("+", "-").replace("/", "_")] if len(core) >= 8 else []
    return tuple(plain), tuple(dict.fromkeys(encoded))


def contains_address(url: Url, rcpts) -> bool:
    """L'adresse d'un destinataire est-elle dans le lien, en clair ou en base64 ?"""
    raw = url.target + "#" + url.fragment
    plain, encoded = _needles(tuple(rcpts))
    text = urllib.parse.unquote(raw).lower()
    return any(p in text for p in plain) or any(e in raw for e in encoded)


def shown_host(text: str) -> str:
    """Nom de site affiché dans le texte d'un lien (« www.banque.fr/compte »), ou chaîne vide."""
    text = text.strip()
    m = re.match(r"(?i)(?:https?\s*:\s*//)?((?:[\w-]{1,63}\.)+[a-z]{2,24})(?=[/:?#\s]|$)", text)
    if not m or "@" in text.split("/")[0] or not re.match(r"(?i)https?:|www\.", text) and len(text.split()) > 1:
        return ""
    host = _ascii(m.group(1).lower())
    if not text.lower().startswith(("http", "www.")) and host.rsplit(".", 1)[-1] in EXECUTABLE_EXT | DOWNLOAD_EXT | {"pdf", "doc", "docx", "xls", "xlsx", "txt", "html", "htm", "php", "png", "jpg"}:
        return ""                                                            # nom de fichier
    rules, _ = suffixes()
    return host if host and (host.rsplit(".", 1)[-1] in rules or len(rules) < 200) else ""


def assess(link: Link, ctx: Context, lookup=None, depth: int = 0) -> Link:
    """Ajoute à `link` les signaux de son adresse. `lookup(url)` : codes issus du stockage (listes de menaces, verdicts connus)."""
    url = link.url
    if url is None:
        if re.match(r"(?i)[\s\x00-\x1f]*(?:javascript|vbscript|data:text/html|data:application)", link.raw):
            link.add("script")
        return link
    host, reg = url.host, registrable(url.host)
    if in_domains(host, ctx.blocked):
        link.add("blocked")
    if ctx.portal_host and url.netloc == ctx.portal_host:
        return link
    trusted = in_domains(host, ctx.trusted)
    target = redirect_target(url) if depth < 3 else None
    if target is not None and (not trusted or in_domains(host, ctx.own)):
        link.add("redirector", target.host)
        nested = assess(Link(target, target.text()), ctx, lookup, depth + 1)
        for code in nested.codes:
            if code[0] not in ("text_mismatch", "targeted"):
                link.add(*code)
    if trusted:
        return link
    for code in (lookup(url) if lookup else []):
        link.add(*code)
    is_ip = _is_ip(host)
    if url.hidden_ip:
        link.add("ip_hidden")
    elif is_ip:
        link.add("ip")
    if url.encoded_host:
        link.add("encoded_host")
    if url.user:
        link.add("userinfo")
    if not is_ip:
        code, target_name = imitation(host, ctx.own, ctx.brands)
        if code:
            link.add(code, target_name)
        else:
            sub = host[: -len(reg)].rstrip(".")
            for domain in (*ctx.own, *ctx.brands):
                if sub and (f".{sub}." .find(f".{domain}.") >= 0 or re.search(rf"(?:^|[.-]){re.escape(domain.replace('.', '-'))}(?:[.-]|$)", sub)):
                    link.add("deceptive_host", domain, reg)
                    break
                name = domain.split(".")[0]
                if sub and len(name) >= 6 and re.search(rf"(?:^|[.-]){re.escape(name)}(?:[.-]|$)", sub) and not in_domains(host, brand_domains(domain)):
                    link.add("brand_in_domain", domain)
                    break
        if host.count(".") >= 6 or len(host) > 90:
            link.add("many_labels")
    if hosted_on(url, SHORTENERS):
        link.add("shortener")
    elif hosted_on(url, FORM_HOSTS):
        link.add("form_host")
    elif hosted_on(url, FREE_HOSTS):
        link.add("freehost")
    ext = re.search(r"\.([a-z0-9-]{2,12})$", urllib.parse.unquote(url.path).lower().rstrip("/"))
    if ext and ext.group(1) in EXECUTABLE_EXT - {"com", "one", "url"}:
        link.add("executable", "." + ext.group(1))
    elif ext and ext.group(1) in DOWNLOAD_EXT:
        link.add("download", "." + ext.group(1))
    if url.port not in USUAL_PORTS:
        link.add("port", url.port)
    if reg in ctx.new_domains or host in ctx.new_domains:
        link.add("new_domain")
    if depth:
        return link
    if ctx.rcpts and contains_address(url, ctx.rcpts):
        link.add("targeted")
    seen = shown_host(link.shown)
    if seen and registrable(seen) != reg and not (target and registrable(target.host) == registrable(seen)):
        protected = in_domains(seen, {*ctx.own, *ctx.brands}) and not _same_brand(seen, host)
        same_sender = ctx.authenticated and registrable(ctx.sender_domain or "-") == registrable(seen)
        if not _same_brand(seen, host) and not same_sender:                  # lien de suivi d'un expéditeur authentifié : habituel
            link.add("text_brand" if protected else "text_mismatch", display_host(seen), display_host(host))
    if link.where == "refresh":
        link.add("refresh")
    elif link.where == "form":
        link.add("form")
    elif link.where == "qr":
        link.add("qrcode")
    return link


def brand_domains(domain: str) -> set:
    return next((set(domains) for _, domains in BUILTIN_BRANDS.values() if domain in domains), {domain})


def _same_brand(a: str, b: str) -> bool:
    return any(in_domains(a, set(domains)) and in_domains(b, set(domains)) for _, domains in BUILTIN_BRANDS.values())


# --------------------------------------------------------------------------- extraction

ASCII_SAFE = re.compile(r"(?i)(?:us-ascii|ascii|utf-?8|iso-?8859-\d+|latin-?\d|(?:windows|cp)-?125\d|koi8-[ru]|gb2312|gbk|gb18030|big5|euc-(?:kr|jp|tw)|shift_?jis|sjis|macintosh|cp(?:437|850|858))\Z")


def as_ascii_superset(data: bytes, charset: str) -> tuple:
    """(octets, encodage) où les balises se lisent en ASCII ; convertit en UTF-8 les encodages à états (UTF-16, UTF-7, ISO-2022)."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        charset = "utf-16"
    if not charset or ASCII_SAFE.match(charset):
        return data, charset or "utf-8"
    try:
        return data.decode(charset, "replace").encode("utf-8", "replace"), "utf-8"
    except (LookupError, ValueError):
        return data, "utf-8"


def text_parts(root: mime.Part):
    """Parties de texte du message, y compris celles des messages joints."""
    for part in root.walk():
        if not part.children and part.ctype in ("text/plain", "text/html", "text/x-amp-html", "text/calendar", "text/xml", "application/xhtml+xml"):
            yield part


def opened(root: mime.Part, left: int = 5):
    """Parties du message, y compris celles d'un message joint encodé, ou signé en bloc par S/MIME (lu à part : il n'est jamais modifié)."""
    for part in root.walk():
        yield part
        if part.ctype in msgs.SMIME and left and (content := msgs.signed_content(part.decoded())):
            yield from opened(mime.parse(content), left - 1)
        if part.ctype == "message/rfc822" and not part.children and left and part.cte in ("base64", "quoted-printable"):
            yield from opened(mime.parse(part.decoded()), left - 1)


def extract(root: mime.Part) -> tuple:
    """(liens, images, pdf) du message. images : [(origine, octets)] à soumettre à la lecture de codes QR."""
    links, images, pdfs, seen = [], [], [], {}

    def push(raw: str, where: str, shown: str = "", base: str = "") -> None:
        if len(links) >= MAX_LINKS or not raw or re.match(r"(?i)\s*(?:mailto|tel|sms|cid|mid|about|file|callto|skype|geo):|\s*#", raw):
            return
        url = parse_url(raw, base)
        if url is None and not re.match(r"(?i)[\s\x00-\x1f]*(?:javascript|vbscript|data):", raw):
            return
        key = (url.text() if url else raw[:200], where in ("form", "refresh", "qr"), shown_host(shown))
        if key not in seen:
            seen[key] = Link(url, raw[:MAX_URL], where, shown)
            links.append(seen[key])

    for part in opened(root):
        if part.children:
            continue
        size = part.end - part.body
        if part.ctype in ("text/html", "application/xhtml+xml", "text/x-amp-html") or part.filename.lower().endswith((".html", ".htm", ".shtml", ".xhtml", ".svg")):
            data, charset = as_ascii_superset(part.decoded(MAX_TEXT_PART), part.charset)
            found = htm.scan(data, charset)
            for ref in found.refs:
                push(ref.value, {"link": "html", "text": "html"}.get(ref.kind, ref.kind) if not part.is_attachment else "attachment", ref.text, found.base)
            if found.password:
                form = next((k for k in links if k.where == "form"), None)
                if form is None:
                    form = Link(None, "formulaire dans le message", "form")
                    links.append(form)
                form.add("form_password")
            for uri in found.images:
                head, _, payload = uri.partition(",")
                if ";base64" in head.lower() and len(payload) < 4 * 1024 * 1024:
                    images.append(("image incorporée", mime.b64_lenient(payload.encode("ascii", "ignore"))))
        elif part.ctype in ("text/plain", "text/calendar", "text/xml") and size <= MAX_TEXT_PART * 3 // 2:
            data, charset = as_ascii_superset(part.decoded(MAX_TEXT_PART), part.charset)
            for start, end in htm.text_urls(data):
                push(htm._text(data[start:end], charset), "text" if not part.is_attachment else "attachment")
        elif part.ctype.startswith("image/") or part.filename.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tif", ".tiff")):
            if 200 <= size <= 8 * 1024 * 1024:
                images.append((part.filename or "image", part))
        elif part.ctype == "application/pdf" or part.filename.lower().endswith(".pdf"):
            if size <= 24 * 1024 * 1024:
                pdfs.append((part.filename or "document.pdf", part))
    subject = mime.header_text(root, "Subject").encode("utf-8")
    for start, end in list(htm.text_urls(subject))[:5]:
        push(subject[start:end].decode("utf-8", "replace"), "header")
    return links, images, pdfs


# --------------------------------------------------------------------------- symboles Rspamd

SYMBOL_OF = {
    "BLOCKED": ("blocked",), "FEED": ("feed", "known_bad"), "HOMOGLYPH": ("homoglyph", "mixed_script"),
    "LOOKALIKE": ("lookalike_own", "lookalike", "near_own", "near_brand", "deceptive_host", "brand_in_domain"),
    "OBFUSCATED": ("userinfo", "ip_hidden", "ip", "encoded_host", "port"), "MISMATCH": ("text_mismatch", "text_brand"),
    "SHORTENER": ("shortener",), "REDIRECTOR": ("redirector",), "FREEHOST": ("freehost", "form_host"), "DOWNLOAD": ("executable", "page_download"),
    "TARGETED": ("targeted",), "ACTIVE": ("script", "refresh", "form", "form_password"), "QRCODE": ("qrcode",), "NEW_DOMAIN": ("new_domain",),
    "PAGE": ("page_brand", "page_brand_soft", "page_captcha", "page_obfuscated", "page_ai", "private_target"),
}
PREFIX = "SPAMBUNTU_URL_"
POLICIES = ("none", "tag", "quarantine", "reject")


def summary(links: list) -> dict:
    """Verdict du message : celui de son lien le plus dangereux."""
    worst = max(links, key=lambda k: k.points, default=None)
    codes = worst.codes if worst else []
    return {"verdict": verdict_of(codes), "score": points(codes), "codes": codes, "reasons": describe(codes)[:4], "malware": any(c[0] in MALWARE_CODES for c in codes),
            "url": (worst.url.text() if worst.url else worst.raw)[:300] if worst else ""}


def symbols(links: list, result: dict, cfg: dict) -> list:
    """[(symbole, option)] à insérer dans Rspamd. En observation, aucun symbole ne pèse sur la décision."""
    found = {c[0] for k in links for c in k.codes}
    out = [(PREFIX + name, "") for name, codes in SYMBOL_OF.items() if found & set(codes)]
    verdict, reason = result["verdict"], "; ".join(result["reasons"][:2])
    if verdict == "clean":
        return out
    if cfg["mode"] != "enforce":
        return [*out, (PREFIX + "MONITOR", f"{verdict}: {reason}")]
    out.append((PREFIX + ("MALWARE" if result["malware"] else verdict.upper()), reason))
    action = (cfg.get("policy") or {}).get(verdict, "none")
    if action in POLICIES[1:]:
        out.append((f"SPAMBUNTU_POLICY_{action.upper()}_URL", reason))
    return out
