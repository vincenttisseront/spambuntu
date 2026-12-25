"""Envoi direct : enregistrements DNS à publier et contrôles préalables.

Tout est en lecture seule (requêtes DNS et connexions sortantes sur le port 25) : ce module est utilisé par la console,
sans privilège. Les clés DKIM sont créées par spambuntu_mail, en root ; seules les clés publiques sont lues ici.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from concurrent.futures import ThreadPoolExecutor, wait
from pathlib import Path

PROBE_DOMAINS = ("gmail.com", "outlook.com")
BLOCKLISTS = ("zen.spamhaus.org", "bl.spamcop.net")
DEADLINE = 20          # secondes : reste sous le délai de garde de gunicorn (30 s)
SPF_MAX_LOOKUPS = 10   # limite de la RFC 7208


class DnsError(Exception):
    """Le résolveur n'a pas répondu (à distinguer d'un enregistrement absent)."""


class Dns:
    def __init__(self, timeout: float = 3.0):
        import dns.resolver            # paquet python3-dnspython
        self._mod = dns.resolver
        self.resolver = dns.resolver.Resolver()
        self.resolver.lifetime = timeout

    def _query(self, name: str, rtype: str) -> list:
        import dns.exception
        try:
            return list(self.resolver.resolve(name, rtype))
        except (self._mod.NXDOMAIN, self._mod.NoAnswer):
            return []
        except dns.exception.DNSException as exc:
            raise DnsError(f"Requête DNS {rtype} {name} sans réponse") from exc

    def txt(self, name):
        return [b"".join(r.strings).decode("utf-8", "replace") for r in self._query(name, "TXT")]

    def a(self, name):
        return [r.address for r in self._query(name, "A")]

    def mx(self, name):
        return [str(r.exchange).rstrip(".") for r in sorted(self._query(name, "MX"), key=lambda r: r.preference)]

    def ptr(self, ip):
        return [str(r).rstrip(".").lower() for r in self._query(ipaddress.ip_address(ip).reverse_pointer, "PTR")]


def read_public_keys(state_dir: Path, domains: list, selector: str) -> dict:
    keys = {}
    for domain in domains:
        try:
            keys[domain] = (Path(state_dir) / "dkim" / f"{domain}.{selector}.pub").read_text(encoding="ascii").strip()
        except (OSError, ValueError):
            pass
    return keys


def records(cfg: dict, public_keys: dict) -> list:
    """Enregistrements à publier. Le PTR se règle chez le fournisseur de l'adresse IP, pas dans la zone du domaine."""
    ip, host, selector = cfg["public_ip"], cfg["hostname"], cfg["dkim_selector"]
    if not (ip and host and selector):
        return []
    out = [{"type": "A", "name": host, "value": ip}, {"type": "PTR", "name": ip, "value": host}]
    for domain in (d["name"] for d in cfg["domains"]):
        key = public_keys.get(domain)
        out.append({"type": "TXT", "name": domain, "value": f"v=spf1 ip4:{ip} -all"})
        out.append({"type": "TXT", "name": f"{selector}._domainkey.{domain}",
                    "value": f"v=DKIM1; k=rsa; p={key}" if key else "(clé en cours de création)"})
        out.append({"type": "TXT", "name": f"_dmarc.{domain}", "value": f"v=DMARC1; p=none; rua=mailto:postmaster@{domain}"})
    return out


def spf_allows(dns, domain: str, ip: str, budget: list | None = None) -> bool:
    """Évaluation simplifiée : l'IP est-elle autorisée (ip4, a, mx, include, redirect) ? Les macros sont ignorées."""
    budget = [SPF_MAX_LOOKUPS] if budget is None else budget
    found = [t for t in dns.txt(domain) if t.lower() == "v=spf1" or t.lower().startswith("v=spf1 ")]
    if len(found) != 1:
        return False
    address, redirect = ipaddress.ip_address(ip), None
    for term in found[0].lower().split()[1:]:
        if term.startswith("redirect="):
            redirect = term[9:]
            continue
        qualifier, mech = (term[0], term[1:]) if term[0] in "+-~?" else ("+", term)
        name, _, arg = mech.partition(":")
        matched = False
        if name == "ip4":
            try:
                matched = address in ipaddress.ip_network(arg, strict=False)
            except ValueError:
                return False
        elif name == "all":
            matched = True
        elif name in ("a", "mx", "include"):
            if budget[0] <= 0:
                return False
            budget[0] -= 1
            target = arg or domain
            if name == "include":
                matched = spf_allows(dns, target, ip, budget)
            elif name == "a":
                matched = ip in dns.a(target)
            else:
                matched = any(ip in dns.a(mx) for mx in dns.mx(target)[:10])
        if matched:
            return qualifier == "+"
    if redirect and budget[0] > 0:
        budget[0] -= 1
        return spf_allows(dns, redirect, ip, budget)
    return False


def smtp_banner(host: str, timeout: float = 5.0) -> str:
    with socket.create_connection((host, 25), timeout=timeout) as sock:
        return sock.recv(512).decode("ascii", "replace")


def _result(check_id, label, status, detail):
    return {"id": check_id, "label": label, "status": status, "detail": detail}


def check_port25(dns, probe) -> dict:
    label, errors = "Port 25 sortant", []
    for domain in PROBE_DOMAINS:
        try:
            host = dns.mx(domain)[0]
            if probe(host).startswith("220"):
                return _result("port25", label, "ok", f"Connexion établie avec {host}")
            errors.append(f"{host} : réponse inattendue")
        except (OSError, DnsError, IndexError) as exc:
            errors.append(f"{domain} : {exc or 'aucun serveur MX'}")
    return _result("port25", label, "fail", "Bloqué par le pare-feu ou le fournisseur d'accès. " + " ; ".join(errors))


def check_a(dns, host, ip) -> dict:
    found = dns.a(host)
    if ip in found:
        return _result("a", f"Enregistrement A de {host}", "ok", ip)
    return _result("a", f"Enregistrement A de {host}", "fail", f"Attendu {ip}, trouvé {', '.join(found) or 'rien'}")


def check_ptr(dns, host, ip) -> dict:
    found = dns.ptr(ip)
    if host in found:
        return _result("ptr", f"PTR de {ip}", "ok", host)
    return _result("ptr", f"PTR de {ip}", "fail", f"Attendu {host}, trouvé {', '.join(found) or 'rien'}")


def check_blocklist(dns, zone, ip) -> dict:
    label = f"Liste noire {zone}"
    answers = dns.a(".".join(reversed(ip.split("."))) + "." + zone)
    if not answers:
        return _result(zone, label, "ok", "Adresse non listée")
    if all(a.startswith("127.255.") for a in answers):     # refus de répondre (résolveur public, quota)
        return _result(zone, label, "warn", "La liste refuse de répondre à ce résolveur : à vérifier sur son site")
    return _result(zone, label, "fail", f"Adresse listée ({', '.join(answers)})")


def check_spf(dns, domain, ip) -> dict:
    label = f"SPF de {domain}"
    if spf_allows(dns, domain, ip):
        return _result(f"spf:{domain}", label, "ok", f"{ip} est autorisée")
    return _result(f"spf:{domain}", label, "fail",
                   f"{ip} n'est pas autorisée. Ajoutez ip4:{ip} à l'enregistrement existant (un seul SPF par domaine)")


def check_dkim(dns, domain, selector, key) -> dict:
    label = f"DKIM de {domain}"
    if not key:
        return _result(f"dkim:{domain}", label, "fail", "Clé pas encore créée : relancez l'étape 1")
    for text in dns.txt(f"{selector}._domainkey.{domain}"):
        published = re.search(r"(?:^|;)\s*p=([A-Za-z0-9+/=\s]+)", text)
        if published and "".join(published.group(1).split()) == key:
            return _result(f"dkim:{domain}", label, "ok", "Clé publiée conforme")
    return _result(f"dkim:{domain}", label, "fail", "Clé absente ou différente dans le DNS")


def check_dmarc(dns, domain) -> dict:
    label = f"DMARC de {domain}"
    for text in dns.txt(f"_dmarc.{domain}"):
        if text.lower().startswith("v=dmarc1"):
            return _result(f"dmarc:{domain}", label, "ok", text[:120])
    return _result(f"dmarc:{domain}", label, "warn", "Absent (recommandé, exigé par certains fournisseurs)")


def run_checks(cfg: dict, public_keys: dict, dns=None, probe=smtp_banner, deadline: float = DEADLINE) -> list:
    ip, host, selector = cfg["public_ip"], cfg["hostname"], cfg["dkim_selector"]
    try:
        dns = dns or Dns()
    except ImportError:
        return [_result("dns", "Contrôles DNS", "fail", "Paquet python3-dnspython absent")]
    jobs = [("Port 25 sortant", check_port25, (dns, probe)), (f"A de {host}", check_a, (dns, host, ip)),
            (f"PTR de {ip}", check_ptr, (dns, host, ip))]
    jobs += [(f"Liste noire {zone}", check_blocklist, (dns, zone, ip)) for zone in BLOCKLISTS]
    for domain in (d["name"] for d in cfg["domains"]):
        jobs += [(f"SPF de {domain}", check_spf, (dns, domain, ip)),
                 (f"DKIM de {domain}", check_dkim, (dns, domain, selector, public_keys.get(domain))),
                 (f"DMARC de {domain}", check_dmarc, (dns, domain))]
    pool = ThreadPoolExecutor(max_workers=8)
    futures = [pool.submit(func, *args) for _, func, args in jobs]
    done, _ = wait(futures, timeout=deadline)
    pool.shutdown(wait=False, cancel_futures=True)
    results = []
    for (label, _, _), future in zip(jobs, futures):
        if future not in done:
            results.append(_result(label, label, "fail", "Délai dépassé"))
        elif isinstance(future.exception(), DnsError):
            results.append(_result(label, label, "fail", str(future.exception())))
        else:
            results.append(future.result())
    return results


def blocking(results: list) -> list:
    return [r for r in results if r["status"] == "fail"]
