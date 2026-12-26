"""Lecture d'un filtre Sieve : ce qu'il expédie et ce qu'il cache. Aucune exécution, aucun privilège.

Lecteur volontairement tolérant : le filtre a déjà été accepté par Dovecot. Ce qu'il ne comprend pas est ignoré, jamais une erreur."""
from __future__ import annotations

import contextlib
import os
import re
import stat

MAX_SCRIPT = 1 << 20                            # sieve_max_script_size de Dovecot
MAX_TOKENS = 50_000
MAX_DEPTH = 32
MAX_INCLUDES = 20
TOO_LONG = "filtre trop long pour être lu en entier"
# Ce qui n'est pas refermé va jusqu'au bout (\Z) : la lecture reste linéaire, même sur un fichier écrit pour la ralentir.
TOKEN_RE = re.compile(r'\s+|#[^\n]*|/\*.*?(?:\*/|\Z)|(?P<text>text:[ \t]*(?:#[^\n]*)?\r?\n.*?(?:\n\.\r?(?:\n|\Z)|\Z))|"(?P<string>(?:[^"\\]|\\.)*)(?:"|\\?\Z)'
                      r"|(?P<word>[A-Za-z_][A-Za-z0-9_]*)|(?P<tag>:[A-Za-z_][A-Za-z0-9_]*)|(?P<number>\d+[KMGkmg]?)|(?P<mark>[{}()\[\],;])|.", re.S)
HIDING = re.compile(r"(?i)^(trash|corbeille|deleted.*|éléments supprimés|junk|spam|rss.*|flux rss.*|archives?|conversation history)$")
SEEN = re.compile(r"(?i)\\+seen")
SUSPECT = re.compile(r"(?i)factur|invoice|virement|paiement|payment|\biban\b|\brib\b|bank|banque|password|mot de passe|s[ée]curit|hack|phish|hame[cç]on|pirat|fraud|"
                     r"spam|virus|mailer-daemon|undeliver|non[- ]?remis|delivery")


def decoded(value: str) -> str:
    """Extension « encoded-character » : « ${hex:40} » vaut « @ »."""
    def one(m):
        with contextlib.suppress(ValueError, OverflowError):
            codes = [int(x, 16) for x in m[2].split()]
            return bytes(codes).decode("utf-8", "replace") if m[1].lower() == "hex" else "".join(map(chr, codes))
        return m[0]
    return re.sub(r"(?i)\$\{(hex|unicode):([0-9a-f\s]{1,2000})\}", one, value)


def tokens(text: str) -> list:
    out, coded = [], "encoded-character" in text
    for m in TOKEN_RE.finditer(text[:MAX_SCRIPT]):
        kind = m.lastgroup
        if kind:
            value = re.sub(r"\\(.)", r"\1", m["string"], flags=re.S) if kind == "string" else m[kind]
            if kind == "text":                      # sans la première ligne : elle peut porter un commentaire
                value = re.sub(r"(?:\A|\n)\.\r?\n?\Z", "", value.partition("\n")[2])
            if coded and kind in ("string", "text"):
                value = decoded(value)
            out.append(("string" if kind == "text" else kind, value))
            if len(out) >= MAX_TOKENS:
                break
    return out


def commands(text: str) -> list:
    """Actions du filtre : [{"name", "tags", "strings", "tests"}]. `tests` : textes des conditions qui y mènent, vide si l'action vaut pour tout le
    courrier (« if true », hors de tout « if »)."""
    out, stack = [], []                         # stack : conditions des blocs ouverts
    words: list = []
    previous: tuple = ("", [])                  # dernier « if » fermé : « elsif » et « else » en dépendent
    for kind, value in tokens(text):
        if kind != "mark" or value not in "{};":
            words.append((kind, value))
            continue
        name = next((v.lower() for k, v in words if k == "word"), "")
        strings, tags = [v for k, v in words if k == "string"], [v.lower() for k, v in words if k == "tag"]
        if value == "{":
            tests = [v.lower() for k, v in words if k == "word"][1:]
            always = name == "if" and (set(tests) <= {"true", "allof", "anyof"} or not {"allof", "not"} & set(tests) and
                                       (":matches" in tags and "*" in strings or ":contains" in tags and "" in strings))
            condition = [] if always else strings or [" ".join(tests) or "condition"]
            if name in ("elsif", "else"):
                condition = [*previous[1], *(condition if name == "elsif" else [])] or ["condition"]
            if len(stack) < MAX_DEPTH:
                stack.append(condition)
        elif value == "}":
            previous = ("if", stack.pop() if stack else [])
        elif name and name not in ("require", "if", "elsif", "else", "set"):
            out.append({"name": name, "tags": tags, "strings": strings, "tests": [t for block in stack for t in block]})
        words = []
    return out


ADDRESS_RE = re.compile(r"[^\s<>@,;:\"()]{1,64}@[A-Za-z0-9.-]{1,253}")


def addresses(value: str) -> list:
    return [a.lower() for a in ADDRESS_RE.findall(value) if a.isprintable()]


def outside(value: str, hosted) -> list:
    """Destinations hors des domaines hébergés que désigne ce texte. Ce qui n'est pas une adresse simple (variable, commentaire, nom entre guillemets) est
    montré tel quel : un filtre qui cache sa destination mérite d'être vu."""
    if "@" not in value and "${" not in value:
        return []
    found = addresses(value)
    away = [a for a in found if a.rpartition("@")[2] not in hosted]
    if away or found and value.count("@") == 1 and "${" not in value and "%" not in value:
        return away
    return ["".join(c if c.isprintable() else "?" for c in value.strip())[:80]]


def redirects(text: str) -> list:
    """Adresses vers lesquelles le filtre expédie."""
    return list(dict.fromkeys(a for c in commands(text) if c["name"] == "redirect" for a in addresses("".join(c["strings"][-1:]))))


def findings(text: str, hosted) -> list:
    """Ce qu'un pirate ferait de ce filtre : [{"kind": "forward" | "hide", "target", "always"}].

    forward : expédie à une adresse hors des domaines hébergés. hide : supprime, range à l'abri des regards ou marque comme lu, soit tout le courrier, soit celui
    qui parle d'argent, de sécurité ou de non-remise. Ranger une lettre d'information dans un dossier n'en fait pas partie."""
    out, hosted = {}, set(hosted)
    if len(text) >= MAX_SCRIPT or len(tokens(text)) >= MAX_TOKENS:
        out[("forward", TOO_LONG)] = True
    for c in commands(text):
        always = not c["tests"]
        if c["name"] in ("redirect", "notify") and c["strings"]:            # notify "mailto:…" envoie aussi un courriel, contenu compris s'il le veut
            for target in outside(re.sub(r"[?&=]", " ", c["strings"][-1]) if c["name"] == "notify" else c["strings"][-1], hosted):
                out[("forward", target)] = out.get(("forward", target), False) or always
            continue
        folder = c["strings"][-1] if c["name"] == "fileinto" and c["strings"] else ""
        hides = (c["name"] == "discard" or c["name"] == "fileinto" and HIDING.match(folder.rpartition("/")[2])
                 or c["name"] in ("addflag", "setflag", "fileinto", "keep") and any(SEEN.search(s) for s in c["strings"]))
        # Une règle « Trash, puis stop » pour tout le courrier, ou pour des mots bien choisis.
        if hides and (always or any(SUSPECT.search(t) for t in c["tests"])):
            target = "supprimé" if c["name"] == "discard" else f"dossier {folder}" if folder else "marqué comme lu"
            out[("hide", target[:80])] = out.get(("hide", target[:80]), False) or always
    return [{"kind": k, "target": t, "always": a} for (k, t), a in out.items()]


def read_active(home: str) -> str | None:
    """Filtre actif d'un compte (~/.dovecot.sieve, lien vers sieve/<nom>.sieve), suivi des filtres du compte qu'il inclut ; None s'il n'y en a pas. Root lit un dossier qui appartient à « vmail » :
    chaque étape est ouverte sans suivre de lien, et le lien du filtre ne peut désigner qu'un fichier de sieve/."""
    try:
        fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        return None
    sub = -1
    try:
        name, where = ".dovecot.sieve", fd
        with contextlib.suppress(OSError):
            sub = os.open("sieve", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        with contextlib.suppress(OSError):
            m = re.fullmatch(r"(?:\./)?sieve/([^/\0]{1,255})", os.readlink(name, dir_fd=fd))
            if not m or m.group(1) in (".", "..") or sub < 0:
                return None
            name, where = m.group(1), sub
        text = read_script(name, where)
        todo, seen = included(text or ""), set()
        while todo and sub >= 0 and len(seen) < MAX_INCLUDES and len(text) < MAX_SCRIPT:
            other = todo.pop(0)
            if other not in seen:
                seen.add(other)
                more = read_script(f"{other}.sieve", sub) or ""
                text, todo = f"{text}\n{more}", todo + included(more)
        return text
    finally:
        os.close(fd)
        if sub >= 0:
            os.close(sub)


def included(text: str) -> list:
    """Autres filtres du compte appelés par celui-ci (extension « include »)."""
    if "include" not in text:
        return []
    return [c["strings"][-1] for c in commands(text) if c["name"] == "include" and c["strings"] and ":global" not in c["tags"]
            and re.fullmatch(r"[^/\0]{1,240}", c["strings"][-1])]


def read_script(name: str, where: int) -> str | None:
    try:
        script = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=where)
        with os.fdopen(script, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                return None
            return fh.read(MAX_SCRIPT).decode("utf-8", "replace")
    except (OSError, ValueError):
        return None
