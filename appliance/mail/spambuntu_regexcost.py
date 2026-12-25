#!/usr/bin/env python3
"""Coût d'une expression régulière saisie dans l'éditeur de règles, mesuré sur des textes hostiles tirés de l'expression elle-même.

`validate_regex` refuse les constructions dont le coût explose à coup sûr, pour toutes les règles et à chaque application. Il ne voit pas
qu'une suite de répétitions bornées (« a{0,1000}a{0,1000}:x ») occupe Rspamd des minutes. Cette mesure-ci n'est faite qu'à
l'enregistrement d'une expression nouvelle ou modifiée : elle ne remet jamais en cause une règle en place.

La mesure tourne dans un processus à part, que le noyau arrête quand un texte dépasse le temps processeur accordé. Python est parfois
plus lent que PCRE sur « .* » : avant de refuser, Rspamd est chronométré sur les mêmes textes s'il est installé.
"""
from __future__ import annotations

import functools
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time

SIZE = 65536                    # caractères par texte ; Rspamd en examine jusqu'à MESSAGE (MAX_TEXT)
MESSAGE = 262144
LIMIT = 3.0                     # secondes de processeur pour un texte
TOTAL = 10.0                    # et pour tous : au-delà, aucun n'ayant dépassé LIMIT, l'expression est acceptée
WALL = 25.0                     # attente de la page, toutes expressions comprises
RSPAMADM, RSPAMD_LIMIT, RSPAMD_WAIT = "/usr/bin/rspamadm", 5.0, 8.0       # sur un message entier : par texte, et pour tous
POOL = "a0 .-_@é/:,xe"
_REPEATS = ("MAX_REPEAT", "MIN_REPEAT")


def _bodies(tree):
    for op, arg in tree:
        name = str(op)
        if name in _REPEATS:
            yield arg
            yield from _bodies(arg[2])
        elif name == "SUBPATTERN":
            yield from _bodies(arg[-1])
        elif name == "BRANCH":
            for branch in arg[1]:
                yield from _bodies(branch)


def _literals(tree) -> str:
    out = ""
    for op, arg in tree:
        name = str(op)
        if name == "LITERAL":
            out += chr(arg)
        elif name == "IN":
            out += "".join(chr(v) for o, v in arg if str(o) == "LITERAL")
        elif name in _REPEATS:
            out += _literals(arg[2])
        elif name == "SUBPATTERN":
            out += _literals(arg[-1])
        elif name == "BRANCH":
            out += "".join(_literals(b) for b in arg[1])
    return out


def _accepts(node, tree, pool: str) -> str:
    """Caractères de `pool` acceptés par un élément d'un seul caractère."""
    part = re._parser.SubPattern(tree.state, [node])                                  # noqa: SLF001 - seule façon de réutiliser l'expression lue
    compiled = re._compiler.compile(part, re.I)                                       # noqa: SLF001
    return "".join(c for c in pool if compiled.fullmatch(c))


def _witness(tree, pool: str) -> str:
    """Un texte court accepté par `tree` (sans tenir compte des limites de mots et des ancres)."""
    out = ""
    for node in tree:
        name, arg = str(node[0]), node[1]
        if name in _REPEATS:
            out += _witness(arg[2], pool) * max(int(arg[0]), 1 if len(out) < 200 else 0)
        elif name == "SUBPATTERN":
            out += _witness(arg[-1], pool)
        elif name == "BRANCH":
            out += _witness(arg[1][0], pool)
        elif name != "AT":
            out += (_accepts(node, tree, pool) or "?")[0]
    return out[:2000]


def _prefixes(tree, pool: str, before: str = ""):
    """(texte qui mène à la répétition, corps de la répétition), dans l'ordre."""
    for i, (op, arg) in enumerate(tree):
        name = str(op)
        here = before + _witness(tree[:i], pool)
        if name in _REPEATS:
            yield here, arg[2]
            yield from _prefixes(arg[2], pool, here)
        elif name == "SUBPATTERN":
            yield from _prefixes(arg[-1], pool, here)
        elif name == "BRANCH":
            for branch in arg[1]:
                yield from _prefixes(branch, pool, here)


def hostile(pattern: str, size: int = SIZE) -> list:
    """Textes qui font travailler l'expression : un caractère accepté par le plus de répétitions possible, répété sans fin, seul ou après ce
    qui mène à chaque répétition ; et l'expression elle-même, presque entière, répétée."""
    tree = re._parser.parse(pattern, re.I)                                            # noqa: SLF001
    pool = "".join(dict.fromkeys(POOL + _literals(tree)))[:80]
    singles = [_accepts(sub[0], tree, pool) for _, _, sub in _bodies(tree) if len(sub) == 1 and str(sub[0][0]) not in (*_REPEATS, "SUBPATTERN", "BRANCH")]
    chars: dict = {}
    for c in pool:
        chars.setdefault(tuple(c in s for s in singles), c)
    best = [c for key, c in sorted(chars.items(), key=lambda item: -sum(item[0])) if any(key)][:6]
    out = [c * size for c in best]
    for before, sub in list(_prefixes(tree, pool))[:12]:
        for c in best[:3]:
            out += [before + c * size, (before + c * 2000) * (size // (len(before) + 2000) + 1)]
        unit = before + _witness(sub, pool)
        out += [unit * (size // len(unit) + 1)] if unit else []
        out += [_witness(sub, pool) * (size // max(1, len(_witness(sub, pool))) + 1)]
    # À la fin, chaque caractère fixe de l'expression : sans eux, un moteur voit d'avance qu'elle ne peut pas correspondre et ne cherche pas.
    tail = " " + " ".join(reversed(dict.fromkeys(_literals(tree))))
    # Les règles réduisent chaque suite d'espaces à une seule avant de chercher (rules_lib.lua).
    return [re.sub(r"\s+", " ", t[:size]) + tail for t in dict.fromkeys(out)]


def _compiled(pattern: str):
    """L'expression, sans le défaut propre à Python : PCRE ne recommence pas « [a-z]+@ » à chaque lettre d'un même mot."""
    tree = re._parser.parse(pattern, re.I)                                            # noqa: SLF001
    first = tree[0]
    while str(first[0]) == "SUBPATTERN" and len(first[1][-1]):
        first = first[1][-1][0]
    if str(first[0]) == "MAX_REPEAT" and int(first[1][1]) >= int(re._constants.MAXREPEAT) and len(first[1][2]) == 1:      # noqa: SLF001
        tree.data.insert(0, (re._constants.ASSERT_NOT, (-1, first[1][2])))            # noqa: SLF001
    return re._compiler.compile(tree, re.I)                                           # noqa: SLF001


def worth_measuring(pattern: str) -> bool:
    """Deux répétitions de longueur variable au moins : seule leur combinaison coûte cher."""
    return sum(int(high) - int(low) >= 5 for low, high, _ in _bodies(re._parser.parse(pattern, re.I))) >= 2      # noqa: SLF001


@functools.lru_cache(maxsize=500)
def _measured(pattern: str, wait: float) -> bool:
    """Vrai si le coût reste raisonnable. TimeoutExpired n'est pas mémorisée : la machine était peut-être chargée."""
    r = subprocess.run([sys.executable, "-I", __file__], input=json.dumps(pattern).encode(), capture_output=True, timeout=wait, check=False)
    return r.returncode != -signal.SIGPROF or _fast_in_rspamd(pattern)


def _fast_in_rspamd(pattern: str) -> bool:
    if not os.path.exists(RSPAMADM):
        return False
    with tempfile.TemporaryDirectory() as work:
        path = os.path.join(work, "textes.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"pattern": pattern, "texts": hostile(pattern, MESSAGE), "limit": RSPAMD_LIMIT}, fh, ensure_ascii=False)
        try:
            r = subprocess.run([RSPAMADM, "lua", os.path.join(os.path.dirname(os.path.abspath(__file__)), "regexcost.lua")], stdin=subprocess.DEVNULL, capture_output=True,
                               timeout=RSPAMD_WAIT, check=False, env={"PATH": "/usr/bin:/bin", "HOME": work, "LANG": "C.UTF-8", "SPAMBUNTU_TEXTES": path})
        except (OSError, subprocess.TimeoutExpired):
            return False
    return b"rapide" in r.stdout


def too_slow(patterns) -> str:
    """Première expression au coût démesuré, ou impossible à mesurer à temps ; « » sinon. Expressions déjà acceptées par `validate_regex`."""
    end = time.monotonic() + WALL
    for pattern in patterns:
        if not worth_measuring(pattern):
            continue
        try:
            if time.monotonic() > end or not _measured(pattern, WALL):
                return pattern
        except (OSError, subprocess.TimeoutExpired):
            return pattern
    return ""


def measure(pattern: str) -> None:
    compiled, spent = _compiled(pattern), 0.0
    for text in hostile(pattern):
        signal.setitimer(signal.ITIMER_PROF, LIMIT)             # sans gestionnaire : le noyau arrête le processus
        compiled.search(text)
        spent += LIMIT - signal.setitimer(signal.ITIMER_PROF, 0)[0]
        if spent > TOTAL:
            return


if __name__ == "__main__":
    measure(json.loads(sys.stdin.buffer.read(10000)))
