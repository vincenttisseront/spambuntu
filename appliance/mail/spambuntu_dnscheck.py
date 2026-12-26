"""Contrôle DNS des domaines protégés : SPF, DKIM, DMARC, MX, MTA-STS, TLS-RPT, BIMI ; et, si la passerelle remet elle-même le
courrier sortant, ce que les destinataires vérifient de la machine : port 25, nom annoncé, nom inverse, listes noires.

Lecture seule, sans privilège : la console l'appelle directement. `check_domain` renvoie, pour chaque point, un état
(ok, warn, error, off), des explications et l'enregistrement exact à publier. Toutes les requêtes passent par `Resolver`,
borné en durée ; une panne DNS donne « non vérifié », jamais un faux diagnostic.
"""
from __future__ import annotations

import concurrent.futures
import functools
import ipaddress
import json
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

PSL_FILE = Path("/usr/share/rspamd/effective_tld_names.dat")
QUERY_TIMEOUT = 2.0
QUERY_LIFETIME = 4.0
TOTAL_TIME = 14.0               # la console répond en moins de 30 s, même si le DNS est muet
MAX_TERMS = 60                  # termes lus dans un enregistrement SPF
MAX_NODES = 60                  # enregistrements SPF visités en suivant les « include »
SPF_LIMIT, VOID_LIMIT = 10, 2   # RFC 7208, 4.6.4
COMMON_SELECTORS = ("selector1", "selector2", "google", "default", "dkim", "mail", "k1", "k2", "s1", "s2", "smtp", "mandrill", "mailjet", "sib")
MULTI_SUFFIX = {"gouv.fr", "asso.fr", "com.fr", "nom.fr", "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "co.nz", "co.jp", "com.br", "co.za"}
SELECTOR_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?){0,3}")


class DnsError(Exception):
    """Réponse impossible à obtenir (délai, panne) : le point n'est pas vérifié."""


# --------------------------------------------------------------------------- résolveur

def _system_lookup(server: str = ""):
    """Recherche réelle avec dnspython. Renvoie une fonction (nom, type) -> [valeurs]."""
    try:
        import dns.exception
        import dns.resolver
    except ImportError:
        raise DnsError("Le paquet python3-dnspython manque : relancez la mise à jour de l'appliance") from None
    resolver = dns.resolver.Resolver(configure=not server)
    if server:
        resolver.nameservers = [server]
    resolver.timeout, resolver.lifetime = QUERY_TIMEOUT, QUERY_LIFETIME
    resolver.use_edns(0, 0, 1232)

    def lookup(name: str, rtype: str) -> list:
        try:
            answer = resolver.resolve(name, rtype, search=False, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN:
            return []
        except dns.exception.DNSException as exc:
            raise DnsError(f"{name} ({rtype}) : pas de réponse du DNS ({type(exc).__name__})") from None
        out = []
        for rdata in answer.rrset or ():
            if rtype == "TXT":
                out.append(b"".join(rdata.strings).decode("utf-8", "replace"))
            else:
                out.append(rdata.to_text())
        return out
    return lookup


class Resolver:
    """Requêtes DNS mises en cache, avec une échéance globale. `lookup` est remplaçable (tests)."""

    def __init__(self, server: str = "", total: float = TOTAL_TIME, lookup=None):
        self._lookup = lookup or _system_lookup(server)
        self._deadline = time.monotonic() + total
        self._cache: dict = {}
        self._lock = threading.Lock()

    def query(self, name: str, rtype: str) -> list:
        name = str(name).strip().rstrip(".").lower()
        labels = name.split(".")
        if not name or len(name) > 253 or any(not label or len(label) > 63 for label in labels):
            return []
        key = (name, rtype)
        with self._lock:
            known = self._cache.get(key)
        if known is None:
            if time.monotonic() > self._deadline:
                raise DnsError("Délai dépassé : relancez le contrôle")
            try:
                known = list(self._lookup(name, rtype))
            except DnsError as exc:
                known = exc
            with self._lock:
                self._cache[key] = known
        if isinstance(known, DnsError):
            raise known
        return known

    def txt(self, name: str, prefix: str = "") -> list:
        return [t for t in self.query(name, "TXT") if t.lower().startswith(prefix.lower())]

    def addresses(self, host: str) -> list:
        out = []
        for rtype in ("A", "AAAA"):
            out += [ipaddress.ip_address(v) for v in self.query(host, rtype) if _is_ip(v)]
        return out

    def reverse(self, ip: str) -> tuple:
        """(nom inverse, confirmé) : confirmé si le nom redonne bien cette adresse."""
        address = ipaddress.ip_address(ip)
        names = [n.rstrip(".").lower() for n in self.query(address.reverse_pointer, "PTR")]
        for name in names[:3]:
            if re.fullmatch(r"[a-z0-9._-]{1,253}", name) and address in self.addresses(name):
                return name, True
        clean = next((n for n in names if re.fullmatch(r"[a-z0-9._-]{1,253}", n)), "")
        return clean, False


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


@functools.lru_cache(maxsize=1)
def _suffixes() -> frozenset:
    try:
        lines = PSL_FILE.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return frozenset()
    return frozenset(line.strip() for line in lines if line.strip() and not line.startswith("//"))


def org_domain(domain: str) -> str:
    """Domaine organisationnel (liste des suffixes publics de Rspamd ; à défaut, règle simple)."""
    labels = domain.lower().strip(".").split(".")
    if len(labels) <= 2:
        return ".".join(labels)
    rules = _suffixes()
    if not rules:
        take = 3 if ".".join(labels[-2:]) in MULTI_SUFFIX else 2
        return ".".join(labels[-take:])
    size = 1
    for i in range(len(labels)):
        candidate = ".".join(labels[i:])
        if "!" + candidate in rules:
            size = len(labels) - i - 1
            break
        if candidate in rules or (i + 1 < len(labels) and "*." + ".".join(labels[i + 1:]) in rules):
            size = len(labels) - i
            break
    return ".".join(labels[-(size + 1):])


def parse_tags(record: str) -> dict:
    """« a=b; c=d » -> {"a": "b", "c": "d"} (étiquettes en minuscules, la première gagne)."""
    out: dict = {}
    for part in record.split(";"):
        name, sep, value = part.partition("=")
        if sep and re.fullmatch(r"[a-z][a-z0-9_]*", name.strip().lower()):
            out.setdefault(name.strip().lower(), value.strip())
    return out


# --------------------------------------------------------------------------- SPF

_SPF_COST = ("include", "a", "mx", "ptr", "exists")
_SPF_KNOWN = (*_SPF_COST, "all", "ip4", "ip6")
_QUALIFIERS = {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}


def parse_spf(record: str) -> dict:
    """{"terms": [{"q", "mech", "value", "text"}], "redirect": str, "errors": [...], "invalid": [termes à retirer]}"""
    terms, errors, invalid, redirect = [], [], [], ""

    def refuse(reason: str, text: str) -> None:
        errors.append(f"{reason} : « {text[:60]} »")
        invalid.append(text)
    for text in record.split()[1:][:MAX_TERMS]:
        m = re.fullmatch(r"([+\-~?]?)([A-Za-z0-9]+)(?:([:/])(.*))?", text)
        if "=" in text and not (m and m.group(3)):
            name, _, value = text.partition("=")
            if name.lower() == "redirect":
                if redirect:
                    errors.append("« redirect » apparaît deux fois")
                redirect = value
            elif not re.fullmatch(r"[A-Za-z][A-Za-z0-9._-]*", name):
                refuse("terme incompris", text)
            continue
        if not m or m.group(2).lower() not in _SPF_KNOWN:
            refuse("terme incompris", text)
            continue
        q, mech, sep, value = m.group(1) or "+", m.group(2).lower(), m.group(3), m.group(4) or ""
        if sep == "/":
            value = "/" + value
        if mech in ("ip4", "ip6"):
            try:
                net = ipaddress.ip_network(value, strict=False)
                if net.version != (4 if mech == "ip4" else 6):
                    raise ValueError
            except ValueError:
                refuse("adresse invalide", text)
                continue
        elif mech in ("include", "exists") and not value:
            refuse("domaine absent", text)
            continue
        elif mech == "all" and value:
            refuse("« all » n'accepte pas de valeur", text)
            continue
        terms.append({"q": q, "mech": mech, "value": value, "text": text})
    return {"terms": terms, "redirect": redirect, "errors": errors, "invalid": invalid}


def _split_cidr(value: str, domain: str) -> tuple:
    """« hôte/24//64 » -> (hôte, 24, 64)."""
    host, _, rest = value.partition("/")
    v4, _, v6 = rest.partition("/")
    v6 = v6.lstrip("/")
    return host or domain, int(v4) if v4.isdigit() and int(v4) <= 32 else 32, int(v6) if v6.isdigit() and int(v6) <= 128 else 128


class Spf:
    """Analyse complète d'une politique SPF : décompte réel des requêtes (tous les « include ») et résultat pour une adresse."""

    def __init__(self, resolver: Resolver, domain: str):
        self.resolver, self.domain = resolver, domain
        self.lookups = self.void = self.nodes = 0
        self.errors: list = []
        self.record, self.count = "", 0
        self.tree: list = []
        self.all = None
        self.parsed = parse_spf("")
        self.broken: list = []                              # termes de premier niveau à retirer
        records = [t for t in resolver.query(domain, "TXT") if re.match(r"v=spf1(\s|$)", t, re.I)]
        self.count = len(records)
        if records:
            self.record = records[0]
            self.tree = self._walk(domain, records[0], (domain,), top=True)

    def _walk(self, domain: str, record: str, seen: tuple, top: bool = False) -> list:
        self.nodes += 1
        parsed = parse_spf(record)
        where = "" if top else f"{domain} : "
        self.errors += [where + e for e in parsed["errors"]]
        if top:
            self.parsed, self.broken = parsed, list(parsed["invalid"])
        out = []
        for term in parsed["terms"]:
            if term["mech"] == "all" and top:
                self.all = self.all or term["q"]
            if term["mech"] not in _SPF_COST:
                continue
            before = self.lookups
            self.lookups += 1
            children = []
            if term["mech"] == "include":
                errors = len(self.errors)
                children = self._follow(term["value"], seen, where)
                if top and not children and len(self.errors) > errors:
                    self.broken.append(term["text"])
            elif "%" not in term["value"] and term["mech"] in ("a", "mx"):
                host = _split_cidr(term["value"], domain)[0]
                if not self.resolver.query(host, "A" if term["mech"] == "a" else "MX") and not (term["mech"] == "a" and self.resolver.query(host, "AAAA")):
                    self.void += 1
            out.append({"term": term["text"], "cost": self.lookups - before, "children": children})
        if parsed["redirect"] and not any(t["mech"] == "all" for t in parsed["terms"]):
            before = self.lookups
            self.lookups += 1
            children = self._follow(parsed["redirect"], seen, where, inherit=top)
            out.append({"term": f"redirect={parsed['redirect']}", "cost": self.lookups - before, "children": children})
        return out

    def _follow(self, target: str, seen: tuple, where: str, inherit: bool = False) -> list:
        target = target.rstrip(".").lower()
        if "%" in target:
            return []
        if target in seen:
            self.errors.append(f"{where}boucle : « {target} » s'inclut lui-même")
            return []
        if self.nodes >= MAX_NODES or len(seen) > SPF_LIMIT:
            self.errors.append("trop d'enregistrements SPF imbriqués")
            return []
        records = [t for t in self.resolver.query(target, "TXT") if re.match(r"v=spf1(\s|$)", t, re.I)]
        if len(records) != 1:
            self.void += 0 if records else 1
            self.errors.append(f"{where}« {target} » " + ("publie plusieurs enregistrements SPF" if records else "ne publie pas d'enregistrement SPF"))
            return []
        if inherit:
            tail = next((t["q"] for t in parse_spf(records[0])["terms"] if t["mech"] == "all"), None)
            self.all = self.all or tail
        return self._walk(target, records[0], (*seen, target))

    def result(self, ip, domain: str | None = None, depth: int = 0) -> str:
        """pass, fail, softfail, neutral, none ou permerror pour cette adresse (macros non évaluées ; « +all » ne compte pas
        comme une autorisation : il sera retiré)."""
        domain = domain or self.domain
        records = [t for t in self.resolver.query(domain, "TXT") if re.match(r"v=spf1(\s|$)", t, re.I)]
        if not records:
            return "none"
        if len(records) > 1 or depth > SPF_LIMIT:
            return "permerror"
        parsed = parse_spf(records[0])
        for term in parsed["terms"]:
            if self._matches(term, ip, domain, depth):
                if term["mech"] == "all" and term["q"] == "+":
                    return "neutral"
                return _QUALIFIERS[term["q"]]
        if parsed["redirect"] and "%" not in parsed["redirect"]:
            return self.result(ip, parsed["redirect"].rstrip(".").lower(), depth + 1)
        return "neutral"

    def _matches(self, term: dict, ip, domain: str, depth: int) -> bool:
        mech, value = term["mech"], term["value"]
        if mech == "all":
            return True
        if mech in ("ip4", "ip6"):
            return ip in ipaddress.ip_network(value, strict=False)
        if "%" in value or mech in ("ptr", "exists"):
            return False
        if mech == "include":
            return self.result(ip, value.rstrip(".").lower(), depth + 1) == "pass"
        host, v4, v6 = _split_cidr(value, domain)
        hosts = [host] if mech == "a" else [v.split()[-1] for v in self.resolver.query(host, "MX")[:10]]
        for name in hosts:
            for address in self.resolver.addresses(name):
                if ip.version == address.version and ip in ipaddress.ip_network((address, v4 if address.version == 4 else v6), strict=False):
                    return True
        return False


def _with_mechanism(record: str, mechanism: str) -> str:
    """Ajoute un mécanisme juste avant « all » (ou « redirect »), sinon à la fin."""
    parts = record.split()
    at = next((i for i, p in enumerate(parts) if p.lstrip("+-~?").lower() == "all" or p.lower().startswith("redirect=")), len(parts))
    return " ".join([*parts[:at], mechanism, *parts[at:]])


# --------------------------------------------------------------------------- résultats

def _point(level: str, text: str) -> dict:
    return {"level": level, "text": text.replace("« ", "«\u00a0").replace(" »", "\u00a0»").replace(" %", "\u00a0%")}


def _record(name: str, value: str, rtype: str = "TXT", note: str = "") -> dict:
    return {"name": name, "type": rtype, "value": value, "note": note}


ORDER = {"ok": 0, "off": 0, "warn": 1, "error": 2}


def _check(key: str, title: str, points: list, summary: str = "", found=(), recommended=(), level: str = "") -> dict:
    worst = level or max((p["level"] for p in points), key=lambda x: ORDER[x], default="ok")
    if not level and worst in ("ok", "off"):
        worst = "ok" if any(p["level"] == "ok" for p in points) or not points else "off"
    return {"key": key, "title": title, "level": worst, "summary": summary or (points[0]["text"] if points else ""), "points": points,
            "found": list(found), "recommended": list(recommended)}


def check_spf(domain: str, resolver: Resolver, ctx: dict) -> dict:
    spf, points, recommended = Spf(resolver, domain), [], []
    gateway = ctx.get("gateway_ips", [])
    mechanisms = [f"ip{ip.version}:{ip}" for ip in gateway] if ctx.get("emits") else []
    if not spf.record:
        value = " ".join(["v=spf1", *(mechanisms or ["mx"]), "~all"])
        return _check("spf", "SPF", [_point("error", "Aucun enregistrement SPF : n'importe quel serveur peut se présenter comme votre domaine.")],
                      recommended=[_record(domain, value, note="Ajoutez vos autres services d'envoi (messagerie hébergée, facturation, lettres d'information) avant « ~all ».")])
    if spf.count > 1:
        points.append(_point("error", f"{spf.count} enregistrements SPF publiés : un seul est permis, sinon tous les contrôles échouent. Réunissez-les."))
    points += [_point("error", f"Erreur : {e}.") for e in list(dict.fromkeys(spf.errors))[:6]]
    if spf.lookups > SPF_LIMIT:
        points.append(_point("error", f"{spf.lookups} requêtes DNS nécessaires, {SPF_LIMIT} au plus sont permises : les destinataires répondent « permerror ». "
                                      "Retirez des « include » inutiles ou remplacez-les par des adresses."))
    elif spf.lookups > SPF_LIMIT - 2:
        points.append(_point("warn", f"{spf.lookups} requêtes DNS sur {SPF_LIMIT} permises : le prochain service ajouté peut rendre l'enregistrement invalide."))
    if spf.void > VOID_LIMIT:
        points.append(_point("error", f"{spf.void} noms cités n'existent pas ({VOID_LIMIT} au plus sont tolérés)."))
    removed = {*spf.broken, *(t["text"] for t in spf.parsed["terms"] if t["mech"] == "ptr")}
    fixed = " ".join(p for p in spf.record.split() if p not in removed)
    if spf.all == "+":
        points.append(_point("error", "« +all » autorise le monde entier à envoyer pour votre domaine."))
        fixed = re.sub(r"(^|\s)\+?all(?=\s|$)", r"\1~all", fixed, flags=re.I)
    elif spf.all is None:
        points.append(_point("warn", "Pas de terme « all » : les adresses non listées ne sont pas refusées."))
        fixed = f"{fixed} ~all"
    elif spf.all == "?":
        points.append(_point("warn", "« ?all » ne dit rien des adresses non listées : utilisez « ~all » ou « -all »."))
        fixed = re.sub(r"\?all(?=\s|$)", "~all", fixed, flags=re.I)
    if any(t["mech"] == "ptr" for t in spf.parsed["terms"]):
        points.append(_point("warn", "Le mécanisme « ptr » est déconseillé : lent et ignoré par de grands destinataires."))
    if ctx.get("emits"):
        if not gateway:
            points.append(_point("warn", "La passerelle envoie du courrier, mais son adresse publique est inconnue : indiquez-la plus bas pour vérifier qu'elle est autorisée."))
        missing = [ip for ip in gateway if spf.result(ip) != "pass"]
        if missing:
            points.append(_point("error", f"La passerelle ({', '.join(str(ip) for ip in missing)}) envoie du courrier pour vous mais n'est pas autorisée."))
            for ip in missing:
                fixed = _with_mechanism(fixed, f"ip{ip.version}:{ip}")
        elif gateway:
            points.append(_point("ok", f"La passerelle ({', '.join(str(ip) for ip in gateway)}) est autorisée."))
    if fixed != " ".join(spf.record.split()) and spf.count == 1:
        note = "Remplace l'enregistrement actuel."
        if removed:
            note += f" Termes retirés : {', '.join(sorted(removed))[:200]}."
        if spf.lookups - sum(t["cost"] for t in spf.tree if t["term"] in removed) > SPF_LIMIT:
            note += " Il dépasse encore la limite de requêtes : retirez aussi un service."
        recommended.append(_record(domain, fixed, note=note))
    if not any(p["level"] in ("warn", "error") for p in points):
        points.insert(0, _point("ok", f"Enregistrement valide, {spf.lookups} requête{'s' if spf.lookups > 1 else ''} DNS sur {SPF_LIMIT}, politique « {spf.all}all »."))
    result = _check("spf", "SPF", points, found=[spf.record], recommended=recommended)
    result["lookups"], result["tree"] = spf.lookups, spf.tree
    return result


def dkim_record(kind: str, public: str) -> str:
    return f"v=DKIM1; k={kind}; p={public}"


def compare_dkim(domain: str, selector: str, kind: str, public: str, resolver: Resolver) -> tuple:
    """(état, détail) de l'enregistrement publié : ok, missing, mismatch ou error (DNS injoignable)."""
    name = f"{selector}._domainkey.{domain}"
    try:
        records = [t for t in resolver.query(name, "TXT") if "p=" in t]
    except DnsError as exc:
        return "error", str(exc)
    if not records:
        return "missing", f"rien n'est publié à {name}."
    if len(records) > 1:
        return "mismatch", f"{len(records)} enregistrements sont publiés à {name} : gardez-en un seul."
    tags = parse_tags(records[0])
    published = re.sub(r"\s+", "", tags.get("p", ""))
    if not published:
        return "mismatch", "la clé publiée est vide : elle est révoquée."
    if (tags.get("k") or "rsa").lower() != kind or published != public:
        return "mismatch", "la clé publiée n'est pas celle de la passerelle."
    if "y" in (tags.get("t") or "").lower().split(":"):
        return "ok", "clé publiée, mais en mode test (t=y) : retirez cette option."
    return "ok", "clé publiée, identique à celle de la passerelle."


def check_dkim(domain: str, resolver: Resolver, ctx: dict) -> dict:
    keys = [k for k in ctx.get("keys", []) if k["domain"] == domain and k["state"] in ("active", "pending")]
    points, found, recommended = [], [], []
    for key in keys:
        state, detail = compare_dkim(domain, key["selector"], key["type"], key["public"], resolver)
        label = f"Sélecteur « {key['selector']} »"
        if key["state"] == "active":
            points.append(_point({"ok": "ok", "error": "warn"}.get(state, "error"), f"{label} : {detail}"
                                 + ("" if state in ("ok", "error") else " Les messages signés sont invalides chez les destinataires.")))
        else:
            points.append(_point("ok" if state == "ok" else "warn", f"{label} (en attente) : {detail}"))
        if state in ("missing", "mismatch"):
            recommended.append(_record(f"{key['selector']}._domainkey.{domain}", dkim_record(key["type"], key["public"])))
        else:
            found.append(f"{key['selector']}._domainkey.{domain}")
    others = []
    for selector in COMMON_SELECTORS:
        if any(k["selector"] == selector for k in keys):
            continue
        try:
            if any("p=" in t for t in resolver.query(f"{selector}._domainkey.{domain}", "TXT")):
                others.append(selector)
        except DnsError:
            break
    if others:
        points.append(_point("ok", f"Autres sélecteurs publiés, utilisés par vos autres services : {', '.join(others)}."))
    if not keys:
        if ctx.get("emits"):
            points.insert(0, _point("warn", "La passerelle envoie du courrier pour ce domaine sans le signer : créez une clé dans l'onglet « Signature DKIM »."))
        else:
            points.append(_point("off", "La passerelle ne signe pas pour ce domaine. C'est normal si elle ne fait que recevoir : la signature revient alors à votre serveur d'envoi."))
    return _check("dkim", "DKIM", points, found=found, recommended=recommended)


def dmarc_policy(domain: str, resolver: Resolver) -> tuple:
    """(enregistrement, étiquettes, domaine où il est publié, nombre d'enregistrements) ; repli sur le domaine organisationnel."""
    for name in dict.fromkeys((domain, org_domain(domain))):
        records = resolver.txt(f"_dmarc.{name}", "v=dmarc1")
        if records:
            return records[0], parse_tags(records[0]), name, len(records)
    return "", {}, domain, 0


def dmarc_record(tags: dict, where: str, domain: str, rua: str, policy: str) -> str:
    """Enregistrement à publier pour une nouvelle politique ; les autres étiquettes déjà publiées sont gardées. Jamais « pct » : la RFC 9989
    (2026) l'a retiré, les destinataires à jour l'ignorent et appliquent donc la politique à tous les messages."""
    base = {k: v for k, v in tags.items() if k not in ("v", "p", "pct", "t")}
    if where != domain:                                      # politique héritée du domaine parent : « sp » n'a de sens que là-bas
        base.pop("sp", None)
    base.setdefault("rua", f"mailto:{rua}")
    return "; ".join(["v=DMARC1", f"p={policy}", *(f"{k}={v}" for k, v in base.items())])


def check_dmarc(domain: str, resolver: Resolver, ctx: dict) -> dict:
    record, tags, where, count = dmarc_policy(domain, resolver)
    rua = ctx.get("report_address") or f"dmarc@{domain}"
    stats = (ctx.get("rates") or {}).get(domain) or {}
    name = f"_dmarc.{domain}"
    if not record:
        return _check("dmarc", "DMARC", [_point("error", "Aucune politique DMARC : rien n'indique aux destinataires quoi faire d'un message qui usurpe votre domaine.")],
                      recommended=[_record(name, f"v=DMARC1; p=none; rua=mailto:{rua}", note="Première étape : observer sans rien bloquer, et recevoir les rapports.")])
    points, recommended = [], []
    policy = (tags.get("sp") if where != domain and tags.get("sp") else tags.get("p", "")).lower()
    if count > 1:
        points.append(_point("error", f"{count} enregistrements DMARC publiés : ils sont tous ignorés. Gardez-en un seul."))
    if where != domain:
        points.append(_point("ok", f"Politique héritée de {where}."))
    if policy not in ("none", "quarantine", "reject"):
        points.append(_point("error", f"Politique « {policy[:20] or 'absente'} » invalide : p doit valoir none, quarantine ou reject."))
        policy = "none"
    pct = tags.get("pct", "100")
    if not pct.isdigit() or int(pct) > 100:
        points.append(_point("error", f"pct={pct[:10]} est invalide (0 à 100)."))
        pct = "100"
    elif int(pct) < 100 and policy != "none":
        points.append(_point("warn", f"pct={pct} n'existe plus dans la norme (RFC 9989) : les destinataires à jour appliquent la politique à tous les échecs, les autres à {pct} %."))
    if tags.get("t", "n").lower() == "y" and policy != "none":
        points.append(_point("warn", "t=y : politique à l'essai, les destinataires à jour appliquent le niveau inférieur."))
    targets = [u.strip().split("!")[0] for u in tags.get("rua", "").split(",") if u.strip()]
    if not targets:
        points.append(_point("warn", "Aucune adresse de rapports (rua) : vous ne voyez pas qui envoie pour votre domaine."))
    for target in targets[:5]:
        m = re.fullmatch(r"mailto:[^@\s]+@([a-z0-9.-]+)", target, re.I)
        if not m:
            points.append(_point("error", f"Adresse de rapports invalide : « {target[:60]} »."))
        elif org_domain(m.group(1)) != org_domain(where) and not resolver.txt(f"{where}._report._dmarc.{m.group(1)}", "v=dmarc1") \
                and not resolver.txt(f"*._report._dmarc.{m.group(1)}", "v=dmarc1"):
            points.append(_point("warn", f"{m.group(1)} n'a pas publié l'autorisation de recevoir vos rapports : ils ne seront pas envoyés."))
    if tags.get("adkim", "r").lower() == "s" or tags.get("aspf", "r").lower() == "s":
        points.append(_point("ok", "Alignement strict : un sous-domaine ne vaut pas pour le domaine."))

    def proposal(p: str, note: str) -> None:
        recommended.append(_record(name, dmarc_record(tags, where, domain, rua, p), note=note))
    ready = not stats.get("blockers") and stats.get("total", 0) > 0 and stats.get("days", 0) >= 28 and stats.get("rate", 0) >= 98
    count_text = f"{stats.get('total', 0):,}".replace(",", "\u00a0")
    seen = (f"Sur {stats['days']} jour{'s' if stats['days'] > 1 else ''} de rapports, {stats['rate']:g} % de ".replace(".", ",") + f"{count_text} messages sont conformes."
            if stats.get("total") else "Aucun rapport reçu pour l'instant.")
    if policy == "none":
        points.append(_point("warn", "p=none : la politique observe, elle ne protège pas. " + seen))
        if not targets:
            proposal("none", "Ajoutez une adresse de rapports avant de durcir la politique.")
        elif ready:
            proposal("quarantine", "Étape suivante : la conformité est suffisante. L'onglet « Assistant DMARC » détaille ce que cela change.")
        else:
            points.append(_point("ok", "Avant de passer à « quarantine » : 28 jours de rapports de grands destinataires, 98 % de conformité, aucune source à traiter."))
    elif policy == "quarantine":
        points.append(_point("ok", "p=quarantine : les messages qui usurpent votre domaine sont mis à l'écart. " + seen))
        if int(pct) < 100 or tags.get("t", "n").lower() == "y":
            proposal("quarantine", "Étape suivante : appliquer la politique partout de la même façon.")
        elif ready:
            proposal("reject", "Étape suivante : faire refuser les messages qui usurpent votre domaine. Restez en quarantaine si vos utilisateurs écrivent à des listes de diffusion.")
    else:
        points.append(_point("ok", "p=reject : les messages qui usurpent votre domaine sont refusés. " + seen))
    result = _check("dmarc", "DMARC", points, found=[record], recommended=recommended)
    result["policy"], result["pct"] = policy, int(pct)
    return result


def check_mx(domain: str, resolver: Resolver, ctx: dict) -> dict:
    hostname, ips = ctx.get("hostname", ""), ctx.get("gateway_ips", [])
    records = []
    for value in resolver.query(domain, "MX"):
        priority, _, host = value.partition(" ")
        records.append((int(priority) if priority.isdigit() else 0, host.strip().rstrip(".").lower()))
    records.sort()
    recommended = [_record(domain, f"10 {hostname}.", "MX")] if hostname else []
    if not records:
        return _check("mx", "MX", [_point("error", "Aucun serveur de messagerie déclaré : le domaine ne peut pas recevoir de courrier de façon fiable.")], recommended=recommended)
    ours, others, broken, backup = [], [], [], []
    for priority, host in records[:20]:
        addresses = resolver.addresses(host)
        if addresses and host == ctx.get("backup") and host != hostname:
            backup.append((priority, host))
        elif host == hostname or any(a in ips for a in addresses):
            ours.append((priority, host))
        elif not addresses:
            broken.append((priority, host))
        else:
            others.append((priority, host))
    points = []
    if ours:
        points.append(_point("ok", f"Le courrier arrive sur la passerelle ({', '.join(h for _, h in ours)})."))
    else:
        points.append(_point("error", "Aucun MX ne désigne la passerelle : le courrier ne passe pas par l'antispam. Si elle est derrière une traduction d'adresse, "
                                      "indiquez son adresse publique plus bas."))
    if backup and ours and backup[0][0] <= min(p for p, _ in ours):
        points.append(_point("warn", f"{backup[0][1]}, votre passerelle de secours, doit porter un nombre plus grand que la passerelle principale."))
    elif backup:
        points.append(_point("ok", f"{backup[0][1]} est votre passerelle de secours : elle applique les mêmes filtres."))
    if others:
        names = ", ".join(f"{h} (priorité {p})" for p, h in others)
        text = f"Contournement possible : {names} reçoit aussi le courrier. Les spammeurs visent volontiers le MX le moins prioritaire." if ours else f"MX actuels : {names}."
        points.append(_point("error" if ours else "warn", text))
    for _, host in broken:
        points.append(_point("warn", f"{host} n'a pas d'adresse IP."))
    return _check("mx", "MX", points, found=[f"{p} {h}" for p, h in records], recommended=recommended if others or not ours else [])


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch_policy(domain: str, resolver: Resolver) -> str:
    """Lit la politique MTA-STS publiée (HTTPS, certificat vérifié, sans redirection, 64 Ko au plus)."""
    host = f"mta-sts.{domain}"
    addresses = resolver.addresses(host)
    if not addresses:
        raise DnsError(f"{host} n'a pas d'adresse IP")
    if any(not a.is_global for a in addresses):
        raise DnsError(f"{host} désigne une adresse interne")
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()), urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"https://{host}/.well-known/mta-sts.txt", timeout=4) as response:
            data, until = b"", time.monotonic() + 6
            while len(data) < 65536 and time.monotonic() < until:
                chunk = response.read1(8192)
                if not chunk:
                    break
                data += chunk
            return data[:65536].decode("utf-8", "replace")
    except (OSError, ValueError, urllib.error.URLError) as exc:
        raise DnsError(f"https://{host}/.well-known/mta-sts.txt est illisible ({getattr(exc, 'reason', None) or type(exc).__name__})") from None


def check_mta_sts(domain: str, resolver: Resolver, ctx: dict) -> dict:
    hosts = [v.split()[-1].rstrip(".").lower() for v in resolver.query(domain, "MX")]
    records = resolver.txt(f"_mta-sts.{domain}", "v=stsv1")
    ident = time.strftime("%Y%m%d%H%M", time.gmtime())
    policy = "\n".join(["version: STSv1", "mode: testing", *(f"mx: {h}" for h in hosts[:10]), "max_age: 604800"])
    if not records:
        return _check("mta_sts", "MTA-STS", [_point("off", "Non publié. MTA-STS oblige les autres serveurs à chiffrer vers vous et à vérifier votre certificat.")],
                      recommended=[_record(f"_mta-sts.{domain}", f"v=STSv1; id={ident}"),
                                   _record(f"https://mta-sts.{domain}/.well-known/mta-sts.txt", policy, "Fichier", "À servir en HTTPS avec un certificat public valide.")])
    points = []
    if len(records) > 1 or not re.fullmatch(r"[A-Za-z0-9]{1,32}", parse_tags(records[0]).get("id", "")):
        points.append(_point("error", "L'enregistrement est invalide : un seul est permis, avec un identifiant « id » alphanumérique."))
    try:
        text = ctx.get("fetch", fetch_policy)(domain, resolver)
    except DnsError as exc:
        return _check("mta_sts", "MTA-STS", [*points, _point("error", f"Politique introuvable : {exc}.")], found=records)
    fields: dict = {}
    for line in text.splitlines()[:200]:
        key, sep, value = line.partition(":")
        if sep:
            fields.setdefault(key.strip().lower(), []).append(value.strip().lower())
    mode, patterns = (fields.get("mode") or [""])[0], fields.get("mx", [])
    if (fields.get("version") or [""])[0] != "stsv1" or mode not in ("none", "testing", "enforce"):
        points.append(_point("error", "Le fichier de politique est invalide (version ou mode)."))
    uncovered = [h for h in hosts if not any(h == p or (p.startswith("*.") and h.partition(".")[2] == p[2:]) for p in patterns)]
    if uncovered and mode != "none":
        points.append(_point("error", f"La politique ne couvre pas {', '.join(uncovered[:5])} : en mode « enforce », le courrier n'arriverait plus."))
    if mode == "testing":
        points.append(_point("warn", "Mode « testing » : les échecs sont signalés, pas bloqués. Passez à « enforce » quand les rapports TLS sont propres."))
    elif mode == "enforce" and not uncovered:
        points.append(_point("ok", "Politique appliquée (enforce) et cohérente avec vos MX."))
    elif mode == "none":
        points.append(_point("off", "Politique désactivée (mode none)."))
    return _check("mta_sts", "MTA-STS", points, found=records)


def check_tls_rpt(domain: str, resolver: Resolver, ctx: dict) -> dict:
    records = resolver.txt(f"_smtp._tls.{domain}", "v=tlsrptv1")
    if not records:
        return _check("tls_rpt", "TLS-RPT", [_point("off", "Non publié. TLS-RPT vous signale les échecs de chiffrement constatés par les autres serveurs.")],
                      recommended=[_record(f"_smtp._tls.{domain}", f"v=TLSRPTv1; rua=mailto:tls@{domain}", note="Choisissez une boîte lue par une personne.")])
    rua = parse_tags(records[0]).get("rua", "")
    if len(records) > 1 or not re.match(r"(mailto:[^@\s]+@|https://)", rua, re.I):
        return _check("tls_rpt", "TLS-RPT", [_point("error", "Enregistrement invalide : un seul est permis, avec une adresse « rua=mailto:… » ou « rua=https://… ».")], found=records)
    return _check("tls_rpt", "TLS-RPT", [_point("ok", f"Les rapports TLS sont envoyés à {rua[:80]}.")], found=records)


def check_bimi(domain: str, resolver: Resolver, ctx: dict) -> dict:
    records = resolver.txt(f"default._bimi.{domain}", "v=bimi1")
    _, tags, _, _ = dmarc_policy(domain, resolver)
    enforced = tags.get("p", "").lower() in ("quarantine", "reject") and tags.get("pct", "100") == "100"
    if not records:
        text = "Non publié. BIMI affiche votre logo à côté de vos messages dans certaines messageries."
        if not enforced:
            text += " Il exige d'abord une politique DMARC « quarantine » ou « reject » appliquée à 100 %."
        return _check("bimi", "BIMI", [_point("off", text)],
                      recommended=[_record(f"default._bimi.{domain}", f"v=BIMI1; l=https://{domain}/logo.svg", note="Logo carré au format SVG Tiny PS ; Gmail exige en plus un certificat (a=).")] if enforced else [])
    tags, points = parse_tags(records[0]), []
    if not tags.get("l", "").lower().startswith("https://"):
        points.append(_point("error", "L'adresse du logo (l=) doit commencer par https://."))
    if not enforced:
        points.append(_point("warn", "Sans effet : votre politique DMARC doit être « quarantine » ou « reject » à 100 %."))
    if not tags.get("a"):
        points.append(_point("warn", "Pas de certificat (a=) : Gmail et Apple n'afficheront pas le logo."))
    if not points:
        points.append(_point("ok", "Logo et certificat publiés."))
    return _check("bimi", "BIMI", points, found=records)


# --------------------------------------------------------------------------- envoi direct (aucun relais sortant)

PROBE_DOMAINS = ("gmail.com", "outlook.com")
BLOCKLISTS = (("zen.spamhaus.org", True), ("bl.spamcop.net", False))          # (zone, accepte les adresses IPv6)


def smtp_banner(address: str, timeout: float = 4.0) -> str:
    with socket.create_connection((address, 25), timeout=timeout) as sock:
        return sock.recv(512).decode("ascii", "replace")


def check_port25(resolver: Resolver, ctx: dict) -> dict:
    """Une connexion réelle vers de grands destinataires, refermée sans rien envoyer."""
    probe, tried = ctx.get("probe", smtp_banner), []
    for domain in PROBE_DOMAINS:
        try:
            host = min((int(p) if p.isdigit() else 0, h.rstrip(".")) for p, _, h in (v.partition(" ") for v in resolver.query(domain, "MX")))[1]
            address = next(str(a) for a in resolver.addresses(host) if a.version == 4)
            if probe(address).startswith("220"):
                return _check("port25", "Port 25 sortant", [_point("ok", f"Connexion établie avec {host}.")])
            tried.append(f"{host} : réponse inattendue")
        except (ValueError, StopIteration):
            tried.append(f"{domain} : serveur introuvable dans le DNS")
        except (OSError, DnsError) as exc:
            tried.append(f"{domain} : {exc or type(exc).__name__}")
    return _check("port25", "Port 25 sortant", [_point("error", f"Aucune connexion possible, le pare-feu ou l'opérateur bloque sans doute ce port ({' ; '.join(tried)}). "
                                                                "Faites-le ouvrir, ou passez par un relais sortant.")])


def check_host_name(resolver: Resolver, ctx: dict) -> dict:
    """Le nom annoncé (HELO) mène à la passerelle, et l'adresse de la passerelle mène à un nom qui la confirme."""
    title, hostname, points, recommended = "Nom de la passerelle", ctx.get("hostname", ""), [], []
    public = [ip for ip in ctx.get("gateway_ips", []) if ip.is_global]
    if "." not in hostname:
        points.append(_point("error", "Le nom d'hôte n'est pas complet : renseignez-le dans Messagerie (exemple : mail.exemple.fr)."))
    if not public:
        points.append(_point("error", "Adresse publique de la passerelle inconnue : indiquez-la plus bas."))
    known = resolver.addresses(hostname) if "." in hostname else []
    for ip in public:
        if "." in hostname and ip not in known:
            points.append(_point("error", f"{hostname}, le nom annoncé aux destinataires, ne mène pas à {ip}."))
            recommended.append(_record(hostname, str(ip), "A" if ip.version == 4 else "AAAA"))
        name, confirmed = resolver.reverse(str(ip))
        if confirmed and name == hostname:
            points.append(_point("ok", f"{ip} et {hostname} se confirment l'un l'autre."))
        elif confirmed:
            points.append(_point("warn", f"Le nom inverse de {ip} est {name}, pas {hostname} : quelques destinataires demandent le même nom."))
        else:
            points.append(_point("error", f"{ip} " + (f"a pour nom inverse {name}, qui ne mène pas à cette adresse" if name else "n'a pas de nom inverse") + " : Gmail et Outlook refusent ce courrier."))
            recommended.append(_record(ipaddress.ip_address(ip).reverse_pointer, f"{hostname}.", "PTR", "Se règle chez le fournisseur de l'adresse IP, pas dans votre zone."))
    return _check("ptr", title, points, recommended=recommended)


def check_blocklists(resolver: Resolver, ctx: dict) -> dict:
    points = []
    for ip in (i for i in ctx.get("gateway_ips", []) if i.is_global):
        for zone, v6 in BLOCKLISTS:
            if ip.version == 6 and not v6:
                continue
            answers = resolver.query(f"{ip.reverse_pointer.removesuffix('.in-addr.arpa').removesuffix('.ip6.arpa')}.{zone}", "A")
            if not answers:
                points.append(_point("ok", f"{ip} n'est pas dans {zone}."))
            elif all(a.startswith("127.255.") for a in answers):               # refus de répondre : résolveur public, quota
                points.append(_point("warn", f"{zone} refuse de répondre à ce résolveur : vérifiez {ip} sur son site, ou utilisez le résolveur local."))
            else:
                points.append(_point("error", f"{ip} est dans {zone} ({', '.join(answers[:5])}) : demandez son retrait sur le site de la liste."))
    return _check("blocklists", "Listes noires", points or [_point("warn", "Non vérifié : adresse publique inconnue.")])


SENDING = (("port25", "Port 25 sortant", check_port25), ("ptr", "Nom de la passerelle", check_host_name), ("blocklists", "Listes noires", check_blocklists))


def blockers(result: dict) -> list:
    """Ce qui empêche de passer à l'envoi direct : la machine, le SPF et la signature DKIM de chaque domaine. DMARC seul n'empêche rien."""
    out = [f"{c['title']} : {p['text']}" for c in (result.get("sending") or {}).get("checks", []) for p in c["points"] if p["level"] == "error" or c.get("unknown")]
    for domain, entry in result["domains"].items():
        for c in entry["checks"]:
            if (c["key"] == "spf" and (c["level"] == "error" or c.get("unknown"))) or (c["key"] == "dkim" and c["level"] in ("warn", "error")):
                out += [f"{c['title']} de {domain} : {p['text']}" for p in c["points"] if p["level"] in ("warn", "error")][:2]
    return out


CHECKS = (("mx", "MX", check_mx), ("spf", "SPF", check_spf), ("dkim", "DKIM", check_dkim), ("dmarc", "DMARC", check_dmarc),
          ("mta_sts", "MTA-STS", check_mta_sts), ("tls_rpt", "TLS-RPT", check_tls_rpt), ("bimi", "BIMI", check_bimi))


def run(domains: list, ctx: dict, resolver: Resolver | None = None, now: float | None = None) -> dict:
    """Contrôle tous les domaines en parallèle. {"at", "domains": {domaine: {"level", "checks": [...]}}, "sending": {…} ou None}.

    ctx : hostname, gateway_addresses (adresses publiques), emits (la passerelle envoie), relay (relais sortant : l'envoi direct n'est alors
    pas contrôlé), keys (clés DKIM), report_address, rates."""
    resolver = resolver or Resolver(ctx.get("resolver", ""))
    ctx = dict(ctx)
    ips = [ipaddress.ip_address(i) for i in ctx.get("gateway_addresses", [])]
    if not ips and ctx.get("hostname"):
        try:
            ips = [a for a in resolver.addresses(ctx["hostname"]) if not a.is_loopback]
        except DnsError:
            ips = []
    ctx["gateway_ips"] = ips

    def one(job):
        domain, (key, title, function) = job
        try:
            return domain, function(domain, resolver, ctx) if domain else function(resolver, ctx)
        except DnsError as exc:
            return domain, {**_check(key, title, [_point("warn", f"Non vérifié : {exc}")]), "unknown": True}
    direct = bool(ctx.get("emits")) and not ctx.get("relay")
    jobs = [("", c) for c in SENDING if direct] + [(d, c) for d in domains for c in CHECKS]
    out = {"at": int(now or time.time()), "gateway": [str(i) for i in ips], "hostname": ctx.get("hostname", ""), "domains": {d: {"checks": []} for d in domains},
           "sending": {"checks": []} if direct else None}
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        for domain, result in pool.map(one, jobs):
            (out["domains"][domain] if domain else out["sending"])["checks"].append(result)
    for entry in [*out["domains"].values(), *([out["sending"]] if direct else [])]:
        entry["level"] = max((c["level"] for c in entry["checks"]), key=lambda x: ORDER[x], default="ok")
    return out


def load_cache(path: Path) -> dict | None:
    """Dernier résultat enregistré par la console, ou None."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) and isinstance(data.get("domains"), dict) else None
    except (OSError, ValueError):
        return None
