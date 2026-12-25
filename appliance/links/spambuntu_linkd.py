#!/usr/bin/env python3
"""Service local des liens (127.0.0.1:11343) : analyse, réécriture des messages, contrôle au clic, listes de menaces.

  POST /analyze   message brut                -> verdict et symboles (module Lua spambuntu_links)
  POST /rewrite   message brut                -> message réécrit (module Lua spambuntu_rewrite)
  POST /seen                                   -> note que ces correspondants se connaissent (bannière « premier contact »)
  POST /click     {"url", "qid", "rcpt"...}   -> décision au moment du clic (portail)
  POST /report    {"qid", "address"}          -> l'adresse a-t-elle reçu ce message ? (bouton « Signaler », portail)
  POST /check     {"url", "explore"}          -> analyse d'un lien pour la console
  POST /refresh                                -> actualise les listes de menaces
  GET  /ping, /status

La configuration est relue à chaque requête. Toute panne donne une réponse neutre : le courrier n'est jamais bloqué.
"""
from __future__ import annotations

import base64
import concurrent.futures
import gzip
import http.client
import http.server
import io
import json
import os
import re
import sys
import threading
import time
import zipfile
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(os.path.dirname(HERE), "common")]          # exécuté avec python3 -I
import spambuntu_events as events  # noqa: E402
import spambuntu_linkfetch as lf  # noqa: E402
import spambuntu_links as lk  # noqa: E402
import spambuntu_linkstore as ls  # noqa: E402
import spambuntu_mime as mime  # noqa: E402
import spambuntu_qr as qr  # noqa: E402
import spambuntu_rewrite as rw  # noqa: E402
import spambuntu_tokens as tokens  # noqa: E402

BIND = ("127.0.0.1", 11343)
KEY_PATH = Path("/etc/spambuntu-links/links.key")
MAX_BODY = 160 * 1024 * 1024
MAX_FEED = 48 * 1024 * 1024
FILED, AID = ("127.0.0.1", 11342), ("127.0.0.1", 11340)
BIG = threading.BoundedSemaphore(3)                    # gros messages traités à la fois : la mémoire du service reste bornée
QID_RE = re.compile(r"[A-Za-z0-9]{5,20}")


class Service:
    """État du service. `cfg` est relu à chaque requête ; les tests injectent leurs propres dépendances."""

    def __init__(self, store: ls.Store, conf: Path = lk.CONF_PATH, key: Path = KEY_PATH, client=lf.Client, scan_file=None, ask_ai=None, emit=events.emit):
        self.store, self.conf, self.key_path, self.client = store, conf, key, client
        self.scan_file, self.ask_ai, self.emit = scan_file or scan_with_filed, ask_ai or ask_aid, emit
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=8, thread_name_prefix="visite")
        self.refreshing = threading.Lock()

    def cfg(self) -> dict:
        cfg = lk.load_config(self.conf)
        groups = (cfg.get("rewrite") or {}).get("apply_groups")
        if groups:                                                           # membres écrits à part : l'annuaire change sans que les réglages changent
            try:
                members = json.loads(self.conf.with_name("groups.json").read_text(encoding="utf-8"))
                cfg["rewrite"]["members"] = [m for g in groups for m in members.get(g, ())]
            except (OSError, ValueError, AttributeError, TypeError):
                cfg["rewrite"]["members"] = []
        return cfg

    def key(self) -> bytes:
        try:
            return tokens.load_key(self.key_path)
        except tokens.TokenError:
            return b""

    def lookup(self, url: lk.Url) -> list:
        feed = self.store.feed_hit(url)
        return [["feed", feed]] if feed else [["known_bad"]] if self.store.is_bad(url) else []

    # ------------------------------------------------------------------ analyse d'un message

    def analyze(self, raw: bytes, meta: dict) -> dict:
        cfg, started = self.cfg(), time.monotonic()
        if cfg["mode"] == "off":
            return {"ok": True, "mode": "off", "verdict": "none", "symbols": []}
        root = mime.parse(raw)
        links, images, pdfs = lk.extract(root)
        if cfg.get("scan_qr", True) and (images or pdfs):
            codes, found = qr.collect(images, pdfs, started + 10)
            for origin, texts in (("qr", codes), ("pdf", found)):
                for name, text in texts:
                    url = lk.parse_url(text)
                    if url and len(links) < lk.MAX_LINKS and not any(k.url and k.url == url and k.where == origin for k in links):
                        links.append(lk.Link(url, text, origin, name if origin == "qr" else ""))
        symbols = set(meta.get("symbols", ()))
        ctx = lk.Context.from_conf(cfg, rcpts=tuple(meta.get("rcpts", ()))[:20], sender_domain=meta.get("from", "").rsplit("@", 1)[-1].lower(),
                                   authenticated=bool({"DMARC_POLICY_ALLOW", "R_DKIM_ALLOW"} & symbols), new_domains=frozenset(meta.get("new_domains", ())))
        for link in links:
            if link.where == "qr":
                link.shown, shown = "", link.shown                            # nom de l'image : ce n'est pas le texte du lien
                lk.assess(link, ctx, self.lookup)
                link.shown = shown
            else:
                lk.assess(link, ctx, self.lookup)
        if (cfg.get("explore") or {}).get("enabled"):
            self.explore_all(links, cfg)
        result = lk.summary(links)
        self.store.record_links(links)
        self.store.record_message(clean_qid(meta.get("qid")), meta.get("mid", ""), meta.get("from", ""), meta.get("rcpts", []))
        ms = int((time.monotonic() - started) * 1000)
        if result["verdict"] != "clean":
            self.emit("links", "message", qid=meta.get("qid", ""), mid=meta.get("mid", ""), sender=meta.get("from", ""), rcpts=meta.get("rcpts", []), verdict=result["verdict"],
                      score=result["score"], threat=result["reasons"][0] if result["reasons"] else "", url=lk.defang(result["url"]), ms=ms,
                      detail={"mode": cfg["mode"], "liens": len(links), "motifs": "; ".join(result["reasons"][:3])})
        return {"ok": True, "mode": cfg["mode"], "verdict": result["verdict"], "score": result["score"], "reasons": result["reasons"], "links": len(links),
                "url": lk.defang(result["url"]), "symbols": [{"name": n, "option": o} for n, o in lk.symbols(links, result, cfg)], "ms": ms}

    # ------------------------------------------------------------------ exploration

    def new_client(self, cfg: dict, budget: float, **kw):
        explore = cfg.get("explore") or {}
        return self.client(budget=budget, agent=explore.get("agent", ""), proxy=cfg.get("proxy", ""), proxy_auth=cfg.get("proxy_auth", ""), deny=cfg.get("deny_networks", ()), **kw)

    def explorable(self, link: lk.Link, cfg: dict) -> bool:
        if link.url is None or lk.in_domains(link.url.host, {*cfg["trusted"], *cfg["own_domains"]}) or link.verdict == "malicious" or link.where == "header":
            return False
        which = cfg["explore"].get("which", "unknown")
        return which == "all" or link.points > 0 or which == "unknown" and not self.store.familiar(link.url.host)

    def explore_all(self, links: list, cfg: dict) -> None:
        """Visite les liens les plus douteux, en parallèle, dans le temps imparti. Ce qui dépasse est repris au clic."""
        explore = cfg["explore"]
        todo = sorted((k for k in links if self.explorable(k, cfg)), key=lambda k: -k.points)[:explore.get("max_links", 5)]
        budget = float(explore.get("timeout", 8))
        jobs = [self.pool.submit(self.visit, link, cfg, budget) for link in todo]
        concurrent.futures.wait(jobs, timeout=budget + 2)

    def visit(self, link: lk.Link, cfg: dict, budget: float, fresh: float = 1800) -> dict:
        """Visite un lien (ou reprend une visite récente) et ajoute ses signaux."""
        known = self.store.known(link.url)
        if self.store.now() - known["explored"] < fresh:
            for code in known["page"]:
                link.add(*code)
            link.final = known["final"]
            return {"final": known["final"], "note": known["note"], "cached": True, "title": "", "chain": []}
        started = time.monotonic()
        visit = lf.explore(link.url, self.new_client(cfg, budget), frozenset(cfg["explore"].get("exclude", ())), cfg["explore"].get("max_file_mb", 10) * 1024 * 1024)
        codes, final = list(visit.codes), visit.chain[-1] if visit.chain else ""
        for hop in visit.chain[1:]:                                          # chaque adresse de la chaîne est jugée comme un lien
            url = lk.parse_url(hop)
            extra = lk.assess(lk.Link(url, hop), lk.Context.from_conf(cfg), self.lookup).codes if url else []
            codes += [c for c in extra if c[0] not in {k[0] for k in codes} | {"redirector", "shortener", "form_host"}]
        if visit.file and cfg["explore"].get("scan_files", True):
            verdict, name = self.scan_file(visit.file, visit.filename)
            if verdict in ("malicious", "suspicious"):
                codes.append([f"file_{verdict}", name or visit.filename])
        if cfg["explore"].get("ai") and visit.text and not visit.error and lk.verdict_of([*link.codes, *codes]) != "malicious":
            opinion = self.ask_ai(final, visit, max(2.0, budget - (time.monotonic() - started)))
            if opinion:
                codes.append(["page_ai"])
        for code in codes:
            link.add(*code)
        link.final = final
        note = visit.error or visit.skipped
        self.store.record_page(link.url, codes, final, note)
        if lk.verdict_of(codes) == "malicious":
            reason, last = lk.describe(codes)[0], lk.parse_url(final)
            direct = last is None or lk.url_key(last) == lk.url_key(link.url)
            self.store.mark_bad(link.url, reason, family=direct)
            if not direct:                                                   # la page d'arrivée est la vraie coupable
                self.store.mark_bad(last, reason, family=True)
        return {"final": final, "note": note, "cached": False, "title": visit.title, "chain": visit.chain}

    # ------------------------------------------------------------------ réécriture

    def rewrite(self, raw: bytes, meta: dict) -> tuple:
        """(réponse JSON, message réécrit ou b"")."""
        cfg = self.cfg()
        if meta.get("held"):                                                 # message retenu : ses liens seulement, au cas où il serait libéré
            cfg, meta = {**cfg, "banners": {}}, {**meta, "strip": [], "banner": "", "subject_prefix": ""}
        result = rw.rewrite(raw, meta, cfg, self.key(), self.store)
        if not meta.get("internal") and not meta.get("held"):
            self.store.contact(meta.get("from", ""), meta.get("rcpts", []))
        if result.changed:
            self.store.record_message(clean_qid(meta.get("qid")), meta.get("mid", ""), meta.get("from", ""), meta.get("rcpts", []))
            self.emit("links", "rewrite", qid=meta.get("qid", ""), mid=meta.get("mid", ""), sender=meta.get("from", ""), rcpts=meta.get("rcpts", []),
                      detail={"liens": result.links, "banniere": result.banner, "objet": result.subject, "pieces": ", ".join(result.stripped), "mention": result.disclaimer})
        return {"ok": True, "changed": result.changed, "headers": result.headers, "links": result.links, "banner": result.banner, "stripped": len(result.stripped),
                "kept": result.kept, "missing": result.missing}, result.raw if result.changed else b""

    # ------------------------------------------------------------------ clic

    def click(self, data: dict) -> dict:
        """Décision au moment du clic : listes et verdicts d'aujourd'hui, pas ceux de la livraison."""
        cfg = self.cfg()
        text = str(data.get("url", ""))
        if text.startswith("@"):
            text = self.store.long(text[1:])
        url = lk.parse_url(text)
        if url is None:
            return {"ok": False, "error": "adresse inconnue"}
        clicks, qid = cfg.get("click") or {}, clean_qid(data.get("qid"))
        known = self.store.known(url)
        link = lk.Link(url, text, codes=[list(c) for c in known["codes"]])
        ctx = lk.Context.from_conf(cfg)
        if lk.in_domains(url.host, ctx.trusted):
            link.codes = []
        lk.assess(link, ctx, self.lookup)
        note = ""
        if clicks.get("explore") and (cfg.get("explore") or {}).get("enabled") and not lk.in_domains(url.host, ctx.trusted) and link.verdict != "malicious":
            note = self.visit(link, cfg, float(clicks.get("timeout", 6)), fresh=600)["note"]
        elif not lk.in_domains(url.host, ctx.trusted):
            for code in known["page"]:
                link.add(*code)
        verdict, reasons = link.verdict, lk.describe(link.codes)[:4]
        action = {"clean": "open", "suspicious": clicks.get("suspicious", "warn"), "malicious": clicks.get("malicious", "block")}[verdict]
        if action == "warn" and data.get("stage") == "continue" and clicks.get("allow_continue", True):
            action = "continue"
        self._log_click(cfg, data, url, qid, verdict, action, reasons)
        return {"ok": True, "url": url.text(), "host": url.host, "shown": lk.display_host(url.host), "verdict": verdict, "action": action, "reasons": reasons, "note": note}

    def _log_click(self, cfg: dict, data: dict, url: lk.Url, qid: str, verdict: str, action: str, reasons: list) -> None:
        mode, message = (cfg.get("click") or {}).get("log", "full"), self.store.message(qid) if qid else {}
        if mode == "off":
            return
        rcpt = str(data.get("rcpt", ""))[:200] if mode == "full" else ""
        others = max(0, len(message.get("rcpts", [])) - 1) if mode == "full" and not rcpt else 0
        if mode == "full" and not rcpt and message.get("rcpts"):
            rcpt = message["rcpts"][0]
        shown = url.text(False) if mode == "full" else f"{url.scheme}://{url.netloc}/"
        self.store.record_click(qid=qid, sender=message.get("sender", ""), rcpt=rcpt, others=others, url=shown, host=url.host, verdict=verdict, action=action, reasons=reasons,
                                ip=str(data.get("ip", ""))[:45] if (cfg.get("click") or {}).get("log_ip") and mode == "full" else "")
        self.emit("links", "click", qid=qid, mid=message.get("mid", ""), sender=message.get("sender", ""), rcpts=[rcpt] if rcpt else [], verdict=verdict,
                  threat=reasons[0] if reasons else "", url=lk.defang(shown), detail={"action": action})

    def report(self, data: dict) -> dict:
        """Vérifie que l'adresse saisie sur la page « Signaler » figure bien parmi les destinataires du message."""
        message = self.store.message(clean_qid(data.get("qid")))
        address = str(data.get("address", "")).strip().lower()
        return {"ok": True, "known": bool(message), "match": address in [r.lower() for r in message.get("rcpts", [])], "single": len(message.get("rcpts", [])) == 1}

    # ------------------------------------------------------------------ console

    def check(self, data: dict) -> dict:
        cfg = self.cfg()
        url = lk.parse_url(str(data.get("url", ""))[:lk.MAX_URL])
        if url is None:
            return {"ok": False, "error": "Cette adresse n'est pas une adresse web"}
        link, ctx = lk.Link(url, url.text(), codes=[c for c in self.store.known(url)["codes"]]), lk.Context.from_conf(cfg)
        trusted = lk.in_domains(url.host, ctx.trusted)
        if trusted:
            link.codes = []
        lk.assess(link, ctx, self.lookup)
        known, visit = self.store.known(url), {}
        if data.get("explore"):
            visit = self.visit(link, {**cfg, "explore": {**(cfg.get("explore") or {})}}, 12.0, fresh=0)
        elif not trusted:
            for code in known["page"]:
                link.add(*code)
        return {"ok": True, "url": url.text(), "host": lk.display_host(url.host), "domain": lk.registrable(url.host), "trusted": trusted, "verdict": link.verdict, "score": link.points,
                "signals": [{"points": lk.CODES[c[0]][0], "text": lk.describe([c])[0]} for c in sorted(link.codes, key=lambda c: -lk.CODES[c[0]][0]) if c[0] in lk.CODES],
                "seen": known["seen"], "familiar": self.store.familiar(url.host), "side_effect": lf.has_side_effect(url), "visit": visit}

    def status(self) -> dict:
        cfg = self.cfg()
        return {"ok": True, "mode": cfg["mode"], "tools": qr.available(), "test_networks": [str(n) for n in lf.test_networks()], "key": bool(self.key()),
                "feeds": [{**{k: f[k] for k in ("tried", "fetched", "count", "error")}, "url": f["url"], "name": ls.feed_name(f["url"])} for f in self.store.feeds()],
                "refreshing": self.refreshing.locked(), "age_days": round(self.store.age_days(), 1)}

    # ------------------------------------------------------------------ listes de menaces

    def refresh(self, force: bool = True) -> None:
        """Télécharge les listes échues. Une liste en échec garde son contenu précédent."""
        if not self.refreshing.acquire(blocking=False):
            return
        try:
            cfg = self.cfg()
            feeds = cfg.get("feeds") or {}
            self.store.sync_feeds(list(feeds.get("urls", ())))
            period = float(feeds.get("hours", 6)) * 3600
            for feed in self.store.feeds():
                wait = period if not feed["error"] else min(period, 1800)
                if force or self.store.now() - feed["tried"] >= wait:
                    self._fetch_feed(feed, cfg)
        finally:
            self.refreshing.release()

    def _fetch_feed(self, feed: dict, cfg: dict) -> None:
        try:
            url = lk.parse_url(feed["url"])
            client = self.new_client(cfg, 180.0, private_ok=bool((cfg.get("feeds") or {}).get("private")), ports=())
            headers = {"If-None-Match": feed["etag"]} if feed["etag"] and feed["count"] else {}
            for _ in range(5):
                reply = client.get(url, MAX_FEED, headers)
                if reply.tls_invalid:
                    raise lf.FetchError("certificat du serveur invalide")
                if reply.status not in (301, 302, 303, 307, 308):
                    break
                url = lk.parse_url(reply.headers.get("location", ""), url.text())
                if url is None:
                    raise lf.FetchError("redirection illisible")
            if reply.status == 304:
                self.store.feed_unchanged(feed["url"])
                return
            if reply.status != 200:
                raise lf.FetchError(f"le serveur répond {reply.status}")
            if reply.truncated:
                raise lf.FetchError(f"liste trop grande (plus de {MAX_FEED // 1024 // 1024} Mo)")
            entries = list(ls.parse_feed(unpack(reply.body).decode("utf-8", "replace")))
            if not entries:
                raise lf.FetchError("aucune adresse reconnue dans ce fichier")
            self.store.replace_feed(feed["url"], entries, reply.headers.get("etag", ""))
        except lf.FetchError as exc:
            self.store.feed_failed(feed["url"], str(exc))
        except Exception as exc:                                             # noqa: BLE001 - une liste illisible n'arrête pas les autres
            self.store.feed_failed(feed["url"], f"liste illisible ({type(exc).__name__})")

    def maintain(self, stop: threading.Event | None = None) -> None:
        """Tâche de fond : listes de menaces et purge."""
        purged = 0.0
        while not (stop and stop.is_set()):
            try:
                self.refresh(force=False)
                if time.time() - purged > 86400:
                    self.store.purge(int((self.cfg().get("click") or {}).get("keep_days", 90)))
                    purged = time.time()
            except Exception as exc:                                         # noqa: BLE001
                print(f"entretien : {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
            (stop or threading.Event()).wait(60)


# --------------------------------------------------------------------------- services voisins

def clean_qid(value) -> str:
    return value if isinstance(value, str) and QID_RE.fullmatch(value) else ""


def _post(address: tuple, path: str, body: bytes, headers: dict, timeout: float) -> dict:
    conn = http.client.HTTPConnection(*address, timeout=timeout)
    try:
        conn.request("POST", path, body, headers)
        reply = conn.getresponse()
        data = json.loads(reply.read(262144)) if reply.status == 200 else {}
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError, http.client.HTTPException):
        return {}
    finally:
        conn.close()


def scan_with_filed(data: bytes, name: str) -> tuple:
    """(verdict, menace) du service des pièces jointes ; ("", "") s'il ne répond pas."""
    result = _post(FILED, "/test", data, {"X-Name": base64.b64encode(name.encode("utf-8", "replace")).decode("ascii"), "Content-Type": "application/octet-stream"}, 20)
    verdict = result.get("verdict", "")
    return (verdict if verdict in ("malicious", "suspicious", "clean") else ""), str(result.get("threat") or result.get("explanation") or "")[:100]


def ask_aid(url: str, visit, timeout: float) -> bool:
    """Avis du service IA sur une page, présentée comme un message : même anonymisation, même budget, même réponse contrôlée.
    Vrai seulement si l'IA est active et juge la page trompeuse."""
    try:
        conf = json.loads(Path("/etc/spambuntu-ai/ai.json").read_text(encoding="utf-8"))
        low, high = float(conf.get("ambiguous_min", 3)), float(conf.get("ambiguous_max", 12))
    except (OSError, ValueError, TypeError, AttributeError):
        return False
    if conf.get("mode") != "active":
        return False
    from email.message import EmailMessage
    message = EmailMessage()
    message["From"], message["Subject"] = "page-web@liens.invalid", "Page web : " + re.sub(r"[\x00-\x1f\x7f]", " ", visit.title)[:150]
    message.set_content(f"Contenu de la page {url} ouverte par un lien d'un message.\n\n{visit.text[:5000]}")
    result = _post(AID, "/analyze", message.as_bytes(), {"X-Score": str((low + high) / 2), "X-Symbols": "PAGE_WEB"}, timeout)
    return bool(result.get("used")) and bool({"SPAMBUNTU_AI_PHISHING", "SPAMBUNTU_AI_MALWARE_LURE", "SPAMBUNTU_AI_SCAM"} & set(result.get("symbols") or ()))


def unpack(data: bytes) -> bytes:
    """Liste compressée (gzip ou zip à un seul fichier), taille décompressée bornée."""
    if data[:2] == b"\x1f\x8b":
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as fh:
            return fh.read(MAX_FEED * 3)
    if data[:4] == b"PK\x03\x04":
        with zipfile.ZipFile(io.BytesIO(data)) as archive, archive.open(archive.namelist()[0]) as fh:
            return fh.read(MAX_FEED * 3)
    return data


# --------------------------------------------------------------------------- serveur

def read_meta(value: str) -> dict:
    """Métadonnées du message, déposées par le module Lua (JSON en base64). Types contrôlés, tailles bornées."""
    try:
        data = json.loads(base64.b64decode(value or "e30=", validate=True))
    except (ValueError, UnicodeError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    out = {k: str(data.get(k) or "")[:400] for k in ("qid", "mid", "from", "action", "banner", "subject_prefix")}
    out.update({k: bool(data.get(k)) for k in ("internal", "held")})
    for key, limit in (("rcpts", 1000), ("symbols", 400), ("strip", 200), ("new_domains", 50)):
        items = data.get(key)
        out[key] = [str(v)[:320] for v in items if isinstance(v, (str, int))][:limit] if isinstance(items, list) else []
    out["rcpts"] = [r.lower() for r in out["rcpts"] if "@" in r]
    out["from"] = out["from"].lower()
    return out


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "spambuntu-linkd"
    service: Service

    def log_message(self, *args):
        pass

    def _reply(self, code: int, payload: dict, message: bytes = b"") -> None:
        """Réponse JSON ; pour une réécriture, le message suit sur la ligne d'après."""
        body = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/octet-stream" if message else "application/json")
        self.send_header("X-Json-Length", str(len(body)))
        self.send_header("Content-Length", str(len(body) + (1 + len(message) if message else 0)))
        self.end_headers()
        self.wfile.write(body)
        if message:
            self.wfile.write(b"\n")
            self.wfile.write(message)

    def do_GET(self):
        if self.path == "/ping":
            return self._reply(200, {"status": "ok"})
        if self.path == "/status":
            return self._reply(200, self.service.status())
        return self._reply(404, {"ok": False})

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self._reply(400, {"ok": False, "error": "longueur manquante"})
        if not 0 <= length <= (MAX_BODY if self.path in ("/analyze", "/rewrite") else 128 * 1024):
            return self._reply(413, {"ok": False, "error": "message trop gros"})
        if length > 4 * 1024 * 1024:
            with BIG:
                return self._answer(self.rfile.read(length))
        return self._answer(self.rfile.read(length))

    def _answer(self, raw: bytes) -> None:
        try:
            if self.path == "/analyze":
                return self._reply(200, self.service.analyze(raw, read_meta(self.headers.get("X-Meta", ""))))
            if self.path == "/rewrite":
                return self._reply(200, *self.service.rewrite(raw, read_meta(self.headers.get("X-Meta", ""))))
            if self.path == "/seen":
                meta = read_meta(self.headers.get("X-Meta", ""))
                return self._reply(200, {"ok": True, "first": self.service.store.contact(meta["from"], meta["rcpts"])})
            if self.path == "/refresh":
                threading.Thread(target=self.service.refresh, daemon=True).start()
                return self._reply(200, {"ok": True})
            action = {"/click": self.service.click, "/report": self.service.report, "/check": self.service.check}.get(self.path)
            if action is None:
                return self._reply(404, {"ok": False})
            data = json.loads(raw)
            return self._reply(200, action(data) if isinstance(data, dict) else {"ok": False, "error": "demande illisible"})
        except (BrokenPipeError, ConnectionResetError):
            return None
        except Exception as exc:                                             # noqa: BLE001 - jamais de blocage du courrier
            print(f"{self.path} : {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
            return self._reply(500, {"ok": False, "error": f"erreur interne ({type(exc).__name__})"})


def make_server(service: Service, bind=BIND):
    handler = type("BoundHandler", (Handler,), {"service": service})
    http.server.ThreadingHTTPServer.daemon_threads = True
    return http.server.ThreadingHTTPServer(bind, handler)


def main() -> int:
    service = Service(ls.Store())
    threading.Thread(target=service.maintain, daemon=True).start()
    make_server(service).serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
