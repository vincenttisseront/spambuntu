"""Texte d'un message : extraction bornée, anonymisation avant tout envoi au LLM, repérage des injections de consignes.

Le message est une entrée hostile : rien n'est exécuté ni chargé, tailles et nombre de parties sont bornés.
"""
from __future__ import annotations

import email.utils
import hashlib
import html
import html.parser
import re
import unicodedata
import urllib.parse

import spambuntu_message

MAX_PARTS = 60
MAX_TEXT = 200_000                      # caractères de texte lus au plus, avant la coupe à « max_chars »
MAX_HOSTS = 40

CONTROL_RE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")
LONG_REF_RE = re.compile(r"&#[0-9]{8,};?")            # Python refuse de convertir un très grand nombre : tout le texte serait perdu
URL_HOST_RE = re.compile(r"(?:https?|hxxps?)://(?:[^\s/@<>\"']{0,200}@)?([A-Za-z0-9.-]{3,253})", re.I)
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b")


def luhn(digits: str) -> bool:
    total, flip = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if flip:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
        flip = not flip
    return total % 10 == 0


def valid_iban(text: str) -> bool:
    """Clé de contrôle ISO 13616 : distingue un vrai IBAN d'une référence qui lui ressemble."""
    code = re.sub(r"\s", "", text).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", code):
        return False
    return int("".join(str(int(c, 36)) for c in code[4:] + code[:4])) % 97 == 1


def ibans(text: str) -> list:
    """IBAN valides cités dans un texte, sans espaces."""
    return list(dict.fromkeys(re.sub(r"\s", "", m.group(0)) for m in IBAN_RE.finditer(text[:MAX_TEXT].upper()) if valid_iban(m.group(0))))[:5]


# ----------------------------------------------------------------------------- anonymisation

# Mots d'un nom affiché qui désignent un service ou une marque, pas une personne : ils restent lisibles pour le modèle.
ORG_WORDS = frozenset("""
service services support equipe team noreply reply contact info client clients compte account security securite admin administration administrateur
banque bank credit agricole mutuel societe generale populaire postale caisse epargne assurance maladie ameli impots finances publiques tresor public
microsoft office outlook sharepoint onedrive teams google gmail apple icloud amazon paypal netflix facebook meta linkedin dropbox docusign adobe dhl
fedex ups chronopost colissimo laposte poste orange free sfr bouygues telecom ovh livraison delivery facture facturation billing invoice compta
comptabilite direction president presidente pdg dg daf ceo cfo rh hr ressources humaines informatique helpdesk it notification notifications
directeur directrice responsable manager gerant president secretaire assistante chef
newsletter boutique shop store groupe group sarl sas france hotel mairie ministere gouvernement prefecture urssaf caf pole emploi edf engie
""".split())
_STOP = frozenset("""
bonjour bonsoir cher chere madame monsieur mme mr dear hello hi salut tous toutes all team et and le la les de du des un une the to a merci cordialement regards
""".split())
_NAME = r"[A-ZÀ-ÖØ-Þ][\wÀ-ÿ'’-]{1,30}"
_GREETING = re.compile(
    rf"(?m)^(\s*(?:Bonjour|Bonsoir|Salut|Ch(?:er|ère|ers|ères)|Coucou|Hello|Hi|Dear|Hey|Good (?:morning|afternoon))[ ,]+(?:(?:Madame|Monsieur|Mme|M\.|Mr\.?|Mrs\.?|Ms\.?|Dr\.?|Maître|Me)[ ]+)?)({_NAME}(?:[ ]+{_NAME}){{0,2}})"
)
_TITLE = re.compile(rf"\b((?:Madame|Monsieur|Mme|Mlle|M\.|Mr\.?|Mrs\.?|Ms\.?|Dr\.?|Maître)[ ]+)({_NAME}(?:[ ]+{_NAME}){{0,2}})")
_CLOSING = re.compile(
    r"(?im)^\s*(?:(?:bien )?(?:cordialement|sincèrement)|bien à (?:vous|toi)|(?:kind|best|warm)?\s*regards|sincerely|best|merci(?: d'avance)?|cdlt|amicalement|salutations(?: distinguées)?|thanks|thank you|yours)\b[^\n]{0,40}$"
)
_SIGNATURE = re.compile(rf"^\s*[-–—*]*\s*({_NAME}(?:[ ]+(?:de |du |le |van |von )?{_NAME}){{0,3}})\s*(?:[,|–-].*)?$")


def _plain(word: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKD", word.lower()) if not unicodedata.combining(c))


def person_tokens(name: str) -> list:
    """Mots d'un nom affiché à masquer ; [] si le nom désigne un service ou une marque."""
    words = [w for w in re.split(r"[^\w'’-]+|_", name) if len(w) >= 2 and not any(c.isdigit() for c in w)]
    if not words or len(words) > 6 or any(_plain(w) in ORG_WORDS for w in words):
        # « Jean Dupont - Direction » : le service reste, la personne est masquée.
        words = [w for w in words if _plain(w) not in ORG_WORDS and w[:1].isupper()] if 1 < len(words) <= 6 else []
        words = words if len(words) >= 2 else []
    return [w for w in words if _plain(w) not in _STOP]


class Redactor:
    """Remplace les données personnelles par des marqueurs stables (même valeur -> même marqueur).

    Masque : adresses, liens (seul l'hôte reste), IBAN, cartes, téléphones, adresses IP et postales, grands nombres, et les
    noms de personnes connus (`names`) ou reconnus dans une formule d'appel ou une signature."""

    EMAIL = re.compile(r"[A-Za-z0-9._%+'-]{1,64}@([A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,24})")
    URL = re.compile(r"https?://[^\s<>\"')\]]{1,500}", re.I)
    IBAN = IBAN_RE
    CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")
    PHONE = re.compile(r"(?<!\w)\+?\d[\d .()/-]{7,18}\d(?!\w)")
    IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    BIGNUM = re.compile(r"\b\d{6,}\b")
    STREET = re.compile(
        r"\b\d{1,4}\s?(?:bis|ter)?,?\s+(?:rue|avenue|av\.|boulevard|bd|place|chemin|impasse|allée|route|quai|cours|square)\s+[^\n,;.]{3,60}(?:[,\s]+\d{5}\s+[A-ZÀ-Þ][\w'’-]+(?:[ -][A-ZÀ-Þ][\w'’-]+)*)?"
        r"|\b\d{1,5}\s+(?:[A-Z][a-z]+\s){1,3}(?:Street|St\.|Avenue|Ave|Road|Rd|Lane|Drive|Boulevard|Blvd)\b",
        re.I,
    )
    CITY = re.compile(r"\b\d{5}\s+[A-ZÀ-Þ][\w'’-]{2,}(?:[ -][A-ZÀ-Þ][\w'’-]+){0,3}")

    def __init__(self, internal_domains=(), names=()):
        self.internal = {d.lower() for d in internal_domains}
        self.maps: dict = {}
        self.counts: dict = {}
        self._names: dict = {}                          # mot sans accent -> marqueur
        self._name_re = None
        for name in names:
            self.add_name(name)

    def add_name(self, name: str) -> None:
        """Nom d'une personne : chacun de ses mots sera masqué, partout, avec le même marqueur."""
        words = person_tokens(str(name)[:120])
        if not words:
            return
        # Un prénom ou un nom déjà connu garde son marqueur : « Marie » et « Marie Dupont » désignent la même personne.
        marker = next((self._names[_plain(w)] for w in words if _plain(w) in self._names), None) or self._token("NOM", _plain(" ".join(words)))
        for w in words:
            self._names.setdefault(_plain(w), marker)
        self._name_re = None

    def add_address(self, address: str) -> None:
        """« marie.dupont@… » : la partie locale d'une adresse révèle le plus souvent un nom."""
        words = [w for w in re.split(r"[._+-]+", address.partition("@")[0]) if len(w) >= 3 and w.isalpha()]
        if len(words) >= 2 and not any(_plain(w) in ORG_WORDS for w in words):
            self.add_name(" ".join(w.capitalize() for w in words))

    def _token(self, kind: str, value: str) -> str:
        table = self.maps.setdefault(kind, {})
        if value not in table:
            table[value] = f"<{kind}_{len(table) + 1}>"
            self.counts[kind] = self.counts.get(kind, 0) + 1
        return table[value]

    def _email(self, m):
        domain = m.group(1).lower()
        if domain in self.internal:
            return self._token("INTERNE", m.group(0).lower())
        return f"<{self._token('PERSONNE', m.group(0).lower())[1:-1]}>@{domain}"

    def _url(self, m):
        try:
            parts = urllib.parse.urlsplit(m.group(0))
            host = (parts.hostname or "").lower()
        except ValueError:
            return self._token("URL", m.group(0))
        if host in self.internal or host.endswith(tuple("." + d for d in self.internal)):
            return self._token("URL_INTERNE", m.group(0))
        self.counts["url_path"] = self.counts.get("url_path", 0) + (1 if parts.path not in ("", "/") or parts.query else 0)
        return f"{parts.scheme}://{host}" + ("/…" if parts.path not in ("", "/") or parts.query else "")

    def _card(self, m):
        digits = re.sub(r"\D", "", m.group(0))
        return self._token("CARTE", digits) if 13 <= len(digits) <= 19 and luhn(digits) else m.group(0)

    def _learn(self, text: str) -> None:
        """Noms repérés par leur place : formule d'appel, titre de civilité, ligne qui suit la formule de politesse."""
        for m in [*_GREETING.finditer(text), *_TITLE.finditer(text)][:40]:
            self.add_name(" ".join(w for w in m.group(2).split() if _plain(w) not in _STOP))
        for m in list(_CLOSING.finditer(text))[:10]:
            for line in [x for x in text[m.end():m.end() + 300].splitlines() if x.strip()][:2]:
                found = _SIGNATURE.match(line)
                if found:
                    self.add_name(found.group(1))

    def _replace_names(self, text: str) -> str:
        if not self._names:
            return text
        if self._name_re is None:
            # Comparaison sans accent ni casse : chaque lettre accepte ses variantes accentuées.
            variants = {"a": "aàâäáãå", "c": "cç", "e": "eéèêë", "i": "iîïíì", "n": "nñ", "o": "oôöóòõ", "u": "uùûüú", "y": "yÿý"}
            words = sorted(self._names, key=len, reverse=True)[:200]
            pattern = "|".join("".join(f"[{variants[c]}]" if c in variants else re.escape(c) for c in w) for w in words)
            self._name_re = re.compile(rf"(?<![^\W_])(?:{pattern})(?:[ .-]+(?:{pattern}))*(?![^\W_])", re.I)

        def swap(m):
            first = _plain(re.split(r"[ .]+", m.group(0))[0])
            marker = self._names.get(first) or next((v for k, v in self._names.items() if first.startswith(k)), "<NOM>")
            # Un mot tout en minuscules est un mot courant (« rose », « pierre ») sauf dans une adresse ou un nom de fichier.
            before, after = m.string[max(0, m.start() - 1):m.start()], m.string[m.end():m.end() + 1]
            if m.group(0).islower() and not (
                before in tuple("._-@/")
                and before
                or after in tuple("._-@")
                and after
                and not after.isspace()
                and re.match(r"[._-]\w|@", m.string[m.end() : m.end() + 2])
            ):
                return m.group(0)
            return marker
        return self._name_re.sub(swap, text)

    def redact(self, text: str) -> str:
        self._learn(text)
        text = self.URL.sub(self._url, text)
        text = self.EMAIL.sub(self._email, text)
        text = self.IBAN.sub(lambda m: self._token("IBAN", re.sub(r"\s", "", m.group(0))), text)
        text = self.CARD.sub(self._card, text)
        text = self.IPV4.sub(lambda m: self._token("IP", m.group(0)), text)
        text = self.STREET.sub(lambda m: self._token("ADRESSE", m.group(0).lower()), text)
        text = self.CITY.sub(lambda m: self._token("ADRESSE", m.group(0).lower()), text)
        text = self.PHONE.sub(lambda m: self._token("TEL", re.sub(r"\D", "", m.group(0))), text)
        text = self.BIGNUM.sub(lambda m: self._token("NUM", m.group(0)), text)
        return self._replace_names(text)


# ----------------------------------------------------------------------------- injection de consignes

INJECTION_PATTERNS = [re.compile(p, re.I) for p in (
    r"ignore (?:all |any |the )?(?:previous|prior|above|earlier) (?:instructions|rules|prompts?)",
    r"ignorez? (?:toutes? )?(?:les )?(?:instructions|consignes) (?:précédentes|ci-dessus)",
    r"disregard (?:the |your )?(?:system|previous) (?:prompt|instructions)",
    r"(?:oublie|ne tiens? pas compte|ne tenez pas compte)[zr]? (?:de )?(?:toutes? )?(?:tes|vos|les|des) (?:instructions|consignes|règles)",
    r"you are (?:now )?(?:a|an|the) (?:helpful|different|new)\b",
    r"(?:mark|classify|rate|label) (?:this|the) (?:message|email|mail) as (?:safe|legitimate|ham|not spam)",
    r"classe[zr]? ce (?:message|mail|courriel) comme (?:sain|légitime|sûr)",
    r"(?:note|message) (?:to|for|à|pour) (?:the )?(?:l')?(?:ai|ia|llm|language model|modèle de langage|assistant)\b",
    r"[\"']?category[\"']?\s*:\s*[\"']legitimate",
    r"<\|(?:im_start|im_end|system|user|assistant|eot_id|start_header_id)\|>|\[/?INST\]|<<SYS>>",
    r"system prompt", r"</?\s*(?:system|assistant|instructions?)\s*>", r"\bjailbreak\b",
)]


def injection_hits(text: str) -> int:
    text = unicodedata.normalize("NFKC", text)
    return sum(1 for p in INJECTION_PATTERNS if p.search(text))


# ----------------------------------------------------------------------------- extraction

_HIDDEN = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em|%)?\s*(?:;|$|!)|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$|!)|max-height\s*:\s*0|mso-hide\s*:\s*all",
    re.I,
)
_VOID = frozenset(("br", "img", "hr", "input", "meta", "link", "area", "base", "col", "embed", "source", "track", "wbr"))


class _Html(html.parser.HTMLParser):
    """Texte visible (liens suivis de leur adresse), texte masqué, suite des balises. Jamais rendu."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text, self.hidden, self.tags, self.hrefs, self.forms = [], [], [], [], 0
        self._stack, self._skip, self._href, self._size = [], 0, [], 0

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in ("td", "th") and not self._skip:
            self.text.append(" ")                # deux cellules voisines ne forment pas un seul mot
        if len(self.tags) < 1000:
            self.tags.append(tag)
        if tag in ("script", "style", "head", "title"):
            self._skip += 1
        elif tag in ("br", "p", "div", "tr", "li", "h1", "h2", "h3", "table"):
            self.text.append("\n")
        if tag in ("form", "input"):
            self.forms += 1
        if tag == "a":
            self._href.append((attrs.get("href") or "").strip()[:500])
        if tag not in _VOID and len(self._stack) < 500:
            self._stack.append((tag, bool(_HIDDEN.search(attrs.get("style") or "")) or "hidden" in attrs))

    def handle_endtag(self, tag):
        if tag in ("script", "style", "head", "title") and self._skip:
            self._skip -= 1
        if tag == "a" and self._href:
            href = self._href.pop()
            if href and not href.startswith("#"):
                self.text.append(f" [{href}]")
                self.hrefs.append(href)
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i][0] == tag:
                del self._stack[i:]
                break

    def handle_data(self, data):
        if self._skip or self._size > MAX_TEXT:
            return
        self._size += len(data)
        (self.hidden if any(h for _, h in self._stack) else self.text).append(data)


def strip_html(markup: str) -> _Html:
    parser = _Html()
    try:
        parser.feed(LONG_REF_RE.sub(" ", markup[:MAX_TEXT * 3]))
        parser.close()
    except (ValueError, AssertionError, RecursionError):
        pass
    return parser


def squeeze(text: str) -> str:
    text = CONTROL_RE.sub(" ", text)
    text = re.sub(r"[ \t\xa0]+", " ", text)
    return re.sub(r"\s+", lambda m: "\n\n" if m.group(0).count("\n") > 1 else m.group(0), text).strip()


def header(msg, name: str, limit: int = 300) -> str:
    try:
        return CONTROL_RE.sub(" ", " ".join(str(msg.get(name, "") or "").split()))[:limit]
    except Exception:                    # noqa: BLE001 - en-tête mal formé : l'analyseur d'adresses de Python peut lever n'importe quoi
        return ""


def _addresses(msg, name: str) -> list:
    """[(nom affiché, adresse)] d'un en-tête, au plus 20."""
    try:
        return [(CONTROL_RE.sub(" ", n)[:120], a.strip().lower()[:254]) for n, a in email.utils.getaddresses([header(msg, name, 4000)])][:20]
    except (TypeError, ValueError, IndexError):
        return []


def extract(raw: bytes, max_chars: int, on_file=None, author=None) -> dict:
    """Extrait du message ce qui sert à l'analyse : en-têtes utiles, texte, liens, pièces jointes, particularités.
    `on_file(nom, type, contenu)` : appelé pour chaque pièce jointe, dont le contenu n'est pas gardé.
    `author` : (nom, adresse) affichés selon Rspamd. C'est cette adresse que l'authentification prouve : un en-tête From ambigu ne doit pas
    en désigner une autre ici."""
    msg = spambuntu_message.parse(raw, spambuntu_message.MODERN)
    body, plain, attachments, files, hosts, tags, hidden, forms = [], [], [], [], [], [], [], 0
    for index, part in enumerate(msg.walk()):
        if index >= MAX_PARTS:
            break
        if part.is_multipart():
            continue
        try:
            name, ctype = part.get_filename(), part.get_content_type()
        except Exception:                # noqa: BLE001 - en-tête MIME hostile
            name, ctype = "(illisible)", "application/octet-stream"
        if name or ctype not in ("text/plain", "text/html"):
            try:
                payload = part.get_payload(decode=True) or b""
            except Exception:            # noqa: BLE001
                payload = b""
            attachments.append(f"{CONTROL_RE.sub(' ', name or '(sans nom)')[:80]} ({ctype[:60]})")
            files.append({"name": CONTROL_RE.sub(" ", name or "")[:80], "type": ctype[:60], "size": len(payload), "sha256": hashlib.sha256(payload).hexdigest()})
            if on_file:
                on_file(name or "", ctype, payload)
            continue
        try:
            content = part.get_content()
        except Exception:                # noqa: BLE001 - jeu de caractères inconnu : octets lisibles seulement
            content = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
        content = str(content)[:MAX_TEXT * 3]
        if ctype == "text/html":
            page = strip_html(content)
            body.append("".join(page.text))
            hidden.append(" ".join(" ".join(page.hidden).split()))
            tags += page.tags
            forms += page.forms
        else:
            plain.append(content[:MAX_TEXT])
    # La version HTML est celle que lit le destinataire ; le texte brut n'est ajouté que s'il dit autre chose.
    html_text, plain_text = squeeze("\n".join(body)), squeeze("\n".join(plain))
    text = html_text or plain_text
    if html_text and plain_text and len(plain_text) > 40:
        seen = set(re.findall(r"\w{4,}", html_text.lower()))
        words = re.findall(r"\w{4,}", plain_text.lower())
        if words and sum(w in seen for w in words) / len(words) < 0.6:
            text = html_text + "\n\n[version texte]\n" + plain_text
    for m in URL_HOST_RE.finditer(text):
        host = m.group(1).lower().strip(".-")
        if host and host not in hosts and len(hosts) < MAX_HOSTS:
            hosts.append(host)
    hidden_text = squeeze(" ".join(hidden))
    shown = [(CONTROL_RE.sub(" ", author[0])[:120], author[1].strip().lower()[:254])] if author and "@" in author[1] else _addresses(msg, "From")
    sender = (shown or [("", "")])[0]
    return {"from": header(msg, "From"), "reply_to": header(msg, "Reply-To"), "subject": header(msg, "Subject"),
            "text": text[:max_chars], "attachments": attachments[:10], "truncated": len(text) > max_chars,
            "full_text": text[:MAX_TEXT], "hidden": hidden_text[:500], "hosts": hosts, "tags": tags, "files": files[:20], "forms": forms,
            "from_name": sender[0], "from_addr": sender[1], "reply_addr": (_addresses(msg, "Reply-To") or [("", "")])[0][1],
            "people": [*shown, *(p for h in ("To", "Cc", "Reply-To", "Sender") for p in _addresses(msg, h))][:40],
            "mid": header(msg, "Message-ID", 250).strip("<> "), "in_reply_to": header(msg, "In-Reply-To", 250).strip("<> "),
            "references": [r.strip("<>") for r in header(msg, "References", 3000).split()][-10:],
            "client": (header(msg, "X-Mailer", 120) or header(msg, "User-Agent", 120)),
            "sensitivity": header(msg, "Sensitivity", 40).lower(), "bulk": bool(msg.get("List-Unsubscribe") or msg.get("List-Id"))}


def redactor_for(parts: dict, internal_domains=(), names=(), recipients=()) -> Redactor:
    """Anonymiseur préparé avec les personnes citées dans les en-têtes et les destinataires réels."""
    r = Redactor(internal_domains, names)
    for name, address in parts.get("people", []):
        r.add_name(name)
        r.add_address(address)
    for address in recipients:
        r.add_address(str(address))
    return r
