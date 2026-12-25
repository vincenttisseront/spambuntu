"""Réécriture d'un message livré, en un seul passage : liens protégés, bannière, préfixe d'objet, pièces retirées, mention légale.

Le message d'origine n'est jamais reconstruit : seules les tranches modifiées changent (voir spambuntu_mime). Une partie de texte
modifiée garde son encodage de transfert et son jeu de caractères, sauf si le texte ajouté ne peut pas s'y écrire.
Laissés intacts : messages signés ou chiffrés (S/MIME, PGP) et invitations d'agenda, sauf réglage contraire ; messages joints ;
pièces jointes. Une seconde application du même traitement ne change plus rien.

Résultat : le nouveau message complet, et la liste des en-têtes principaux modifiés (le protocole milter les transmet à part du corps).
"""
from __future__ import annotations

import base64
import binascii
import email.header
import hashlib
import re
from dataclasses import dataclass, field

import spambuntu_banners as bn
import spambuntu_html as htm
import spambuntu_links as lk
import spambuntu_mime as mime
import spambuntu_tokens as tokens

SCOPE_LINK, SCOPE_REPORT, SCOPE_BANNER = "lien", "signalement", "banniere"
MAX_LINE = 990
MAX_PATH = 3400                                # au-delà, l'adresse est gardée par la passerelle et le jeton n'en porte que l'identifiant
PGP_RE = re.compile(rb"-----BEGIN PGP (?:SIGNED )?MESSAGE-----")
MARK_RE = re.compile(rb"<!--spambuntu:([\w.-]{20,400})-->")
HEADER_MARK = "X-Spambuntu-Rewrite"


@dataclass
class Result:
    raw: bytes
    headers: list = field(default_factory=list)        # [{"name", "value"}] : en-têtes principaux à remplacer (valeur None : à supprimer)
    links: int = 0
    banner: str = ""
    subject: bool = False
    stripped: list = field(default_factory=list)
    disclaimer: bool = False
    missing: int = 0                                   # pièces à retirer introuvables dans le message
    kept: str = ""                                     # raison pour laquelle le contenu est resté intact

    @property
    def changed(self) -> bool:
        return bool(self.links or self.banner or self.subject or self.stripped or self.disclaimer)


class Rewriter:
    def __init__(self, raw: bytes, meta: dict, cfg: dict, key: bytes, store=None):
        self.raw, self.meta, self.cfg, self.key, self.store = raw, meta, cfg, key, store
        self.root = mime.parse(raw)
        self.nl = mime.newline_of(raw)
        self.edits: list = []
        self.result = Result(raw)
        self.portal = cfg.get("portal_url", "").rstrip("/")
        rcpts = meta.get("rcpts") or []
        self.rcpt = rcpts[0] if len(rcpts) == 1 else ""        # message à plusieurs destinataires : le clic ne désigne personne en particulier

    # ------------------------------------------------------------------ jetons

    def protected(self, url: lk.Url) -> str:
        """Adresse du portail pour ce lien. Le nom du site y figure en clair : le destinataire voit où il va."""
        text = url.text()
        path = self._link_path(url.host, text)
        if len(path) > MAX_PATH and self.store is not None:
            path = self._link_path(url.host, "@" + self.store.keep_long(text))
        return self.portal + path if len(path) <= MAX_PATH else ""

    def _link_path(self, host: str, value: str) -> str:
        return f"/l/{host}/" + tokens.sign(self.key, SCOPE_LINK, [value, self.meta.get("qid", ""), self.rcpt], None)

    def report_url(self) -> str:
        if not (self.portal and self.meta.get("qid") and self.cfg.get("banners", {}).get("report_button")):
            return ""
        return f"{self.portal}/signaler/" + tokens.sign(self.key, SCOPE_REPORT, [self.meta["qid"], self.rcpt], 90 * 86400)

    def wanted(self, url: lk.Url | None) -> bool:
        """Ce lien doit-il passer par le portail ?"""
        links = self.cfg.get("rewrite") or {}
        if url is None or url.netloc == lk.portal_host(self.portal) or lk.in_domains(url.host, set(links.get("exclude", ()))):
            return False
        if links.get("which") == "all":
            return True
        if lk.in_domains(url.host, {*self.cfg["trusted"], *self.cfg["own_domains"]}):
            return False
        return not (links.get("which") == "unknown" and self.store is not None and self.store.familiar(url.host))

    # ------------------------------------------------------------------ ce qui doit rester intact

    def locked(self, part: mime.Part) -> str:
        """Raison de ne pas toucher à cette partie, ou chaîne vide."""
        node, keep_signed = part, not self.cfg.get("rewrite_signed")
        while node is not None:
            if node.ctype == "multipart/encrypted" or node.ctype in ("application/pkcs7-mime", "application/x-pkcs7-mime"):
                return "message chiffré ou signé (S/MIME)"
            if node.ctype == "multipart/signed" and keep_signed:
                return "message signé"
            if node.ctype == "message/rfc822":
                return "message joint"
            node = node.parent
        if keep_signed and part.ctype.startswith("text/") and PGP_RE.search(part.decoded(200_000)):
            return "message PGP"
        return ""

    def keep_all(self) -> str:
        """Raison de laisser tout le contenu intact."""
        if self.cfg.get("keep_invites", True):
            for part in self.root.walk():
                if part.ctype in ("text/calendar", "application/ics") and not part.children and not self._inside_message(part):
                    return "invitation d'agenda"
        return self.locked(self.root)

    @staticmethod
    def _inside_message(part: mime.Part) -> bool:
        node = part.parent
        while node is not None:
            if node.ctype == "message/rfc822":
                return True
            node = node.parent
        return False

    # ------------------------------------------------------------------ parties affichées

    def shown(self, part: mime.Part | None = None) -> list:
        """Parties qui s'affichent en premier : là où va la bannière."""
        part = part or self.root
        if not part.children:
            return [part] if part.ctype in ("text/plain", "text/html") and not part.is_attachment and not self.locked(part) else []
        if part.ctype == "message/rfc822":
            return []
        if part.ctype == "multipart/alternative":
            return [p for child in part.children for p in self.shown(child)]
        for child in part.children:
            found = self.shown(child)
            if found or child.is_attachment or part.ctype == "multipart/related" or not child.ctype.startswith(("multipart/", "text/")) or self.locked(child):
                return found
        return []

    def run(self) -> Result:
        links, banner_cfg = self.cfg.get("rewrite") or {}, self.cfg.get("banners") or {}
        inbound = not self.meta.get("internal")
        self._strip()
        kept = self.keep_all()
        banner = bn.choose(banner_cfg, self.meta, self._first_contact) if inbound else None
        footer = self._disclaimer(banner_cfg) if not inbound else ""
        rewrite = bool(links.get("enabled") and inbound and self.portal and self.key and self._in_scope(links))
        shown = [] if kept else self.shown()
        taken = {e[0] for e in self.edits}
        if kept and (banner or rewrite or footer):
            self.result.kept = kept
        elif banner or rewrite or footer:
            for part in self.root.walk():
                if part.children or part.body in taken or part.ctype not in ("text/plain", "text/html", "text/x-amp-html") or part.is_attachment or self.locked(part):
                    continue
                main = part in shown and part.ctype != "text/x-amp-html"
                self._text_part(part, rewrite, banner if main else None, footer if main else "")
            if banner and not self.result.banner:
                self._add_banner_part(banner)
        self._subject(banner_cfg)
        if self.result.changed:
            self._mark()
        self.result.raw = mime.apply_edits(self.raw, self.edits)
        return self.result

    def _first_contact(self) -> bool:
        return bool(self.store and self.store.age_days() >= (self.cfg.get("banners") or {}).get("learning_days", 14)
                    and self.store.contact(self.meta.get("from", ""), self.meta.get("rcpts", []), learn=False))

    def _in_scope(self, links: dict) -> bool:
        """Réécriture limitée à certains destinataires : un seul destinataire concerné suffit (le message est commun à tous)."""
        rcpts = [r for r in self.meta.get("rcpts", ()) if not bn.listed(r, links.get("exclude_recipients", ()))]
        return bool(rcpts) and (links.get("apply_to", "all") == "all" or any(bn.listed(r, (*links.get("apply_domains", ()), *links.get("members", ()))) for r in rcpts))

    # ------------------------------------------------------------------ texte et HTML

    def _text_part(self, part: mime.Part, rewrite: bool, banner: dict | None, footer: str) -> None:
        if part.end - part.body > lk.MAX_TEXT_PART * 3 // 2:
            return
        original = part.decoded(lk.MAX_TEXT_PART)
        data, charset = lk.as_ascii_superset(original, part.charset)
        converted, edits = data is not original and data != original, []
        rich = part.ctype != "text/plain"
        nl = b"\r\n" if b"\r\n" in data[:20000] or b"\n" not in data[:20000] and self.nl == b"\r\n" else b"\n"
        links, top, bottom = 0, b"", b""
        page = htm.scan(data, charset) if rich else None
        if rewrite:
            for start, end, value in self._link_edits(data, charset, page):
                edits.append((start, end, value))
                links += 1
        new_charset = "utf-8" if converted else ""
        if banner and not (rich and self._marked(data)):                     # marque présente : bannière déjà ajoutée à ce message
            if rich:
                top = bn.render_html(banner, self.cfg["banners"]["language"], self.meta, self.report_url(), self._marker()).encode("ascii")
            else:
                text = bn.render_text(banner, self.cfg["banners"]["language"], self.meta, self.report_url())
                top, changed = self._fit(text.replace("\n", nl.decode()), charset, part, data)
                new_charset = new_charset or changed
                if data.startswith(top[:200]):                               # déjà ajoutée par un premier passage
                    top = b""
        if footer and not self._has_text(data, charset, footer, rich):
            if rich:
                bottom = bn.disclaimer_html(footer).encode("ascii")
            else:
                bottom, changed = self._fit(nl.decode() + "-- " + nl.decode() + footer.replace("\n", nl.decode()) + nl.decode(), charset, part, data)
                bottom = (b"" if data.endswith(b"\n") else nl) + bottom
                new_charset = new_charset or changed
        if top:
            at = 0
            if rich:
                at = page.body_at if page.body_at is not None else page.head_end or 0
            edits.append((at, at, top))
            self.result.banner = banner["id"]
        if bottom:
            at = page.body_close if rich and page.body_close is not None and page.body_close >= (page.body_at or 0) else len(data)
            edits.append((at, at, bottom))
            self.result.disclaimer = True
        if not edits:
            return
        new = mime.apply_edits(data, edits)
        if new == data:
            return
        self.result.links += links
        self._replace_body(part, new, new_charset)

    def _link_edits(self, data: bytes, charset: str, page) -> list:
        out = []
        if page is None:
            for start, end in htm.text_urls(data):
                url = lk.parse_url(htm._text(data[start:end], charset))
                target = self.protected(url) if self.wanted(url) else ""
                if target:
                    out.append((start, end, target.encode("ascii")))
            return out
        for ref in page.refs:
            url = lk.parse_url(ref.value, page.base)
            target = self.protected(url) if self.wanted(url) else ""
            if not target:
                continue
            value = target.encode("ascii")
            if ref.kind == "text":                                           # adresse en clair : la messagerie en ferait un lien direct
                value = b'<a href="' + value + b'">' + data[ref.start:ref.end] + b"</a>"
            out.append((ref.start, ref.end, value))
        return out

    def _fit(self, text: str, charset: str, part: mime.Part, data: bytes) -> tuple:
        """(octets du texte ajouté, nouveau jeu de caractères ou "") : celui de la partie si possible, sinon UTF-8, sinon ASCII."""
        if part.charset and part.charset not in ("us-ascii", "ascii"):
            try:
                return text.encode(charset), ""
            except (UnicodeEncodeError, LookupError):
                return bn.ascii_only(text).encode("ascii"), ""
        if text.isascii():
            return text.encode("ascii"), ""
        if data.isascii():
            return text.encode("utf-8"), "utf-8"
        return bn.ascii_only(text).encode("ascii"), ""

    @staticmethod
    def _has_text(data: bytes, charset: str, footer: str, rich: bool) -> bool:
        """La mention figure-t-elle déjà dans le message (réponse à un échange) ?"""
        flat = lambda s: re.sub(r"[\W_]+", "", s).lower()  # noqa: E731
        return flat(footer) in flat(htm.to_text(data, charset, 400_000) if rich else htm._text(data[:400_000], charset))

    def _replace_body(self, part: mime.Part, data: bytes, new_charset: str) -> None:
        cte = part.cte
        if cte not in ("base64", "quoted-printable"):
            longest = max((len(line) for line in data.split(b"\n")), default=0)
            if longest > MAX_LINE or not data.isascii() and cte == "7bit":
                cte = "quoted-printable"
        if cte == "base64":
            body = b64_lines(data, self.nl)
        elif cte == "quoted-printable":
            body = qp_encode(data, self.nl)
        else:
            body = data
        # Une fin de ligne après un corps encodé en base64 appartient à la mise en forme : gardée telle quelle.
        tail = self.raw[part.body:part.end]
        if cte == "base64" and tail.endswith(b"\n") and not body.endswith(b"\n"):
            body += self.nl
        self.edits.append((part.body, part.end, body))
        if new_charset:
            params = "".join(f"; {k}={v}" for k, v in _params(part) if k in ("format", "delsp", "reply-type"))
            self._set_header(part, "Content-Type", f"{part.ctype}; charset={new_charset}{params}")
        if cte != part.cte:
            self._set_header(part, "Content-Transfer-Encoding", cte)

    def _set_header(self, part: mime.Part, name: str, value: str) -> None:
        line = f"{name}: {value}".encode("utf-8").replace(b"\n", self.nl) + self.nl
        spans = mime.header_span(part, name)
        for n, (start, end) in enumerate(spans):
            self.edits.append((start, end, line if n == 0 else b""))
        if not spans:
            self.edits.append((part.head_end, part.head_end, line))
        if part is self.root:
            self.result.headers.append({"name": name, "value": value})

    # ------------------------------------------------------------------ bannière

    def _marker(self) -> str:
        """Marque signée, liée à l'identifiant du message : seule la nôtre dispense d'une nouvelle bannière."""
        return tokens.sign(self.key, SCOPE_BANNER, [hashlib.sha256(self.meta.get("mid", "").encode()).hexdigest()[:24]], None) if self.key else ""

    def _marked(self, data: bytes) -> bool:
        mine = self._marker().encode("ascii")
        return bool(mine) and any(m.group(1) == mine for m in list(MARK_RE.finditer(data))[:50])

    def _add_banner_part(self, banner: dict) -> None:
        """Message sans texte (pièces jointes seules) : la bannière devient une première partie."""
        root = self.root
        if root.ctype != "multipart/mixed" or not root.children or self.shown() or any(p.body in {e[0] for e in self.edits} for p in root.children[:1]):
            return
        boundary = root.head.get_boundary()
        first = root.children[0]
        if MARK_RE.search(self.raw, first.start, first.end) and self._marked(self.raw[first.start:first.end]):
            return
        content = bn.render_html(banner, self.cfg["banners"]["language"], self.meta, self.report_url(), self._marker()).encode("ascii")
        part = self.nl.join([b"Content-Type: text/html; charset=utf-8", b"Content-Transfer-Encoding: quoted-printable", b"", qp_encode(b"<html><body>" + content + b"</body></html>", self.nl),
                             b"--" + boundary.encode("utf-8", "surrogateescape"), b""])
        self.edits.append((first.start, first.start, part))
        self.result.banner = banner["id"]

    # ------------------------------------------------------------------ objet

    def _subject(self, cfg: dict) -> None:
        prefixes = [self.meta.get("subject_prefix", "")]
        if cfg.get("prefix_enabled") and bn.concerned(cfg, self.meta):
            prefixes.append(cfg.get("prefix", ""))
        text = mime.header_text(self.root, "Subject")
        prefixes = [p for p in dict.fromkeys(re.sub(r"[\x00-\x1f\x7f]", "", p).strip()[:60] for p in prefixes) if p and p.lower() not in text.lower()]
        if not prefixes:
            return
        prefix = " ".join(prefixes)
        spans = mime.header_span(self.root, "Subject")
        value = re.sub(rb"\r\n", b"\n", self.raw[spans[0][0]:spans[0][1]].partition(b":")[2]).strip(b" \t\n") if spans else b""
        try:
            original = value.decode("ascii")
        except UnicodeDecodeError:                                           # en-tête en octets bruts : réécrit proprement
            original = _encoded_words(text)
        if prefix.isascii():
            head = prefix
        else:
            head = _encoded_words(prefix + (" " if original.startswith("=?") else ""))
        self._set_header(self.root, "Subject", f"{head} {original}".rstrip())
        self.result.subject = True

    # ------------------------------------------------------------------ pièces retirées, mention légale, trace

    def _strip(self) -> None:
        wanted = {str(s).lower() for s in self.meta.get("strip", ())}
        if not wanted:
            return
        found = set()
        for part in self.root.walk():
            if part.children and part.ctype != "message/rfc822" or any(start <= part.start < end for start, end, _ in self.edits):
                continue
            content = part.decoded()
            # Une pièce en texte n'a pas la même empreinte selon la fin de ligne ou la dernière ligne retenue par le moteur d'analyse.
            flat = content.replace(b"\r\n", b"\n")
            forms = [content] if part.cte == "base64" else [content, flat, flat.replace(b"\n", b"\r\n"), content.rstrip(b"\r\n"), flat.rstrip(b"\n"), content + b"\r\n", flat + b"\n"]
            match = wanted & {hashlib.sha256(f).hexdigest() for f in forms}
            if not match:
                continue
            found |= match
            name = part.filename or "sans nom"
            size = f"{len(content) / 1024:.0f} Ko" if len(content) >= 1024 else f"{len(content)} octets"
            text = (f"La pièce jointe « {name} » ({size}) a été retirée de ce message par la passerelle de messagerie,\nconformément à la politique de sécurité de votre organisation.\n"
                    "Si vous l'attendiez, demandez à l'expéditeur de vous la transmettre autrement ou contactez votre administrateur.\n\n"
                    f"The attachment \"{name}\" was removed from this message by your organisation's mail gateway.\n")
            headers = {"Content-Type": 'text/plain; charset=utf-8; name="piece-retiree.txt"', "Content-Transfer-Encoding": "quoted-printable",
                       "Content-Disposition": 'inline; filename="piece-retiree.txt"'}
            for header, value in headers.items():
                self._set_header(part, header, value)
            for header in ("Content-Description", "Content-MD5"):
                self.edits += [(a, b, b"") for a, b in mime.header_span(part, header)]
            self.edits.append((part.body, part.end, qp_encode(text.replace("\n", self.nl.decode()).encode("utf-8"), self.nl)))
            self.result.stripped.append(name)
        self.result.missing = len(wanted - found)

    def _disclaimer(self, cfg: dict) -> str:
        """Mention légale du domaine de l'expéditeur (« * » : tous vos domaines), pour un message envoyé vers l'extérieur."""
        domain = self.meta.get("from", "").rsplit("@", 1)[-1].lower()
        own = set(self.cfg["own_domains"])
        if domain not in own or all(r.rsplit("@", 1)[-1].lower() in own for r in self.meta.get("rcpts", ())):
            return ""
        found = {d["domain"]: d["text"] for d in cfg.get("disclaimers", ()) if d["enabled"]}
        return (found.get(domain) or found.get("*") or "").replace("\r\n", "\n").strip()

    def _mark(self) -> None:
        r = self.result
        done = [f"liens={r.links}" if r.links else "", f"banniere={r.banner}" if r.banner else "", "objet" if r.subject else "",
                f"pieces-retirees={len(r.stripped)}" if r.stripped else "", "mention" if r.disclaimer else ""]
        self._set_header(self.root, HEADER_MARK, "; ".join(d for d in done if d))


def rewrite(raw: bytes, meta: dict, cfg: dict, key: bytes, store=None) -> Result:
    return Rewriter(raw, meta, cfg, key, store).run()


def _params(part: mime.Part) -> list:
    return [(k.lower(), v) for k, v in (mime.Part._safe(lambda: part.head.get_params(), None) or [])[1:] if re.fullmatch(r"[\w-]+", str(v))]


def _encoded_words(text: str) -> str:
    return email.header.Header(text, "utf-8", maxlinelen=70).encode(linesep="\n")


def b64_lines(data: bytes, nl: bytes) -> bytes:
    encoded = base64.b64encode(data)
    return nl.join(encoded[i:i + 76] for i in range(0, len(encoded), 76))


def qp_encode(data: bytes, nl: bytes) -> bytes:
    """Quoted-printable ligne par ligne : les fins de ligne du texte restent des fins de ligne."""
    return nl.join(binascii.b2a_qp(line, istext=True).replace(b"=\n", b"=" + nl) for line in re.split(rb"\r?\n", data))
