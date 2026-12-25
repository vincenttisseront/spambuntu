#!/usr/bin/env python3
"""Règles YARA de Spambuntu : catalogue fourni, règles de l'administrateur, compilation contrôlée, analyse bornée.

  python3 spambuntu_yara.py check < {"source": "...", "name": "..."}     contrôle d'un jeu de règles (réponse JSON)

Un jeu de règles vient de la console : il est compilé une première fois dans un processus séparé, sans privilège, avec un
temps et une mémoire limités (`check_source`). Les `include` (lecture de fichiers) et les modules inutiles à la passerelle
sont refusés. Gravité d'une règle : métadonnée `gravite` ou `severity` ; à défaut, celle du jeu qui la contient.
"""
from __future__ import annotations

import json
import os
import re
import resource
import subprocess
import sys
import time
from pathlib import Path

RULES_DIR = Path(__file__).resolve().parent / "rules"
MODULES = ("pe", "elf", "macho", "dex", "dotnet", "hash", "math", "time", "string")
EXTERNALS = {"filename": "", "filepath": "", "extension": "", "filetype": "", "owner": ""}
SEVERITIES = {"malicious": "Malveillant", "suspicious": "Suspect", "observe": "Observation"}
_SEVERITY_WORDS = {"malveillant": "malicious", "malicious": "malicious", "critical": "malicious", "critique": "malicious", "high": "malicious", "elevee": "malicious",
                   "suspect": "suspicious", "suspicious": "suspicious", "medium": "suspicious", "moyenne": "suspicious", "low": "suspicious",
                   "observation": "observe", "observe": "observe", "info": "observe", "informational": "observe"}
MAX_SOURCE = 256 * 1024
SCAN_TIMEOUT = 5


class YaraError(Exception):
    """Jeu de règles refusé (message destiné à l'administrateur)."""


def severity_of(meta: dict, default: str = "suspicious") -> str:
    for key in ("gravite", "severity", "threat_level"):
        word = str(meta.get(key, "")).strip().lower().replace("é", "e")
        if word in _SEVERITY_WORDS:
            return _SEVERITY_WORDS[word]
    if isinstance(meta.get("score"), int):                  # usage répandu : score de 0 à 100
        return "malicious" if meta["score"] >= 75 else "suspicious" if meta["score"] >= 40 else "observe"
    return default


def catalogue(directory: Path = RULES_DIR) -> list:
    """Règles fournies : [{"name", "description", "severity", "family", "file"}] (lecture des métadonnées, sans compiler)."""
    out = []
    for path in sorted(Path(directory).glob("*.yar")):
        for found in re.finditer(r"^rule (\w+)[^{]*\{\s*meta:(.*?)^\s*(?:strings|condition):", path.read_text(encoding="utf-8"), re.S | re.M):
            meta = dict(re.findall(r'(\w+)\s*=\s*"([^"]*)"', found.group(2)))
            out.append({"name": found.group(1), "description": meta.get("description", ""), "severity": severity_of(meta), "family": meta.get("famille", "Autres"), "file": path.stem})
    return out


# --------------------------------------------------------------------------- contrôle d'un jeu de règles

_TRANSLATIONS = (
    (r'undefined string "([^"]+)"', r"la chaîne \1 est utilisée mais pas définie"), (r'undefined identifier "([^"]+)"', r"identifiant inconnu : \1"),
    (r'duplicated identifier "([^"]+)"', r"nom déjà utilisé : \1"), (r'unreferenced string "([^"]+)"', r"la chaîne \1 est définie mais jamais utilisée"),
    (r'duplicated string identifier "([^"]+)"', r"chaîne définie deux fois : \1"), (r"syntax error, unexpected (.+?), expecting (.+)", r"erreur de syntaxe : \1 trouvé, \2 attendu"),
    (r"syntax error, unexpected (.+)", r"erreur de syntaxe près de \1"), (r"syntax error", "erreur de syntaxe"), (r"unterminated string", "guillemet fermant absent"),
    (r'unknown module "([^"]+)"', r"module inconnu : \1"), (r'invalid field name "([^"]+)"', r"champ inconnu : \1"), (r"wrong type", "type incorrect"),
    (r"invalid regular expression", "expression régulière invalide"), (r'invalid hex string "([^"]+)"', r"chaîne hexadécimale invalide : \1"),
    (r"includes are disabled", "les inclusions sont interdites"), (r"empty string", "chaîne vide"), (r"end of file|_END_OF_FILE_", "fin du fichier"),
)


def translate(message: str) -> str:
    """Message du compilateur YARA -> « ligne 12 : … » en français."""
    found = re.search(r"(?:\w*[(]|line )(\d+)\)?: (.+)", message)
    line, text = (int(found.group(1)), found.group(2)) if found else (0, message)
    for pattern, french in _TRANSLATIONS:
        text = re.sub(pattern, french, text)
    return f"ligne {line} : {text}" if line else text


def precheck(source: str) -> None:
    """Refuse ce qui ne doit même pas atteindre le compilateur."""
    if not isinstance(source, str) or not source.strip():
        raise YaraError("Le jeu de règles est vide")
    if len(source.encode("utf-8", "replace")) > MAX_SOURCE:
        raise YaraError(f"Jeu de règles trop long ({MAX_SOURCE // 1024} Ko au plus)")
    if "\x00" in source:
        raise YaraError("Le fichier n'est pas un texte")
    gap = r"(?:\s|/\*.*?\*/|//[^\n]*\n)*"
    for word in ("include", "import"):
        for found in re.finditer(rf'(?<![\w$#@!"]){word}{gap}"([^"\n]*)"', source, re.S):
            line = source.count("\n", 0, found.start()) + 1
            if word == "include":
                raise YaraError(f"Ligne {line} : « include » est interdit, copiez les règles dans ce jeu")
            if found.group(1) not in MODULES:
                raise YaraError(f"Ligne {line} : le module « {found.group(1)[:30]} » n'est pas autorisé (permis : {', '.join(MODULES)})")


def _limits():
    os.setsid()
    resource.setrlimit(resource.RLIMIT_CPU, (15, 15))
    resource.setrlimit(resource.RLIMIT_AS, (1024 ** 3, 1024 ** 3))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    if os.geteuid() == 0:                                   # programme root qui applique la configuration : jamais de compilation en root
        os.setgroups([])
        os.setgid(65534)
        os.setuid(65534)


def check_source(source: str, name: str = "regles") -> dict:
    """Compile et essaie un jeu de règles dans un processus sans privilège -> {"rules": [...], "warnings": [...]}. Lève YaraError."""
    precheck(source)
    try:
        run = subprocess.run([sys.executable, "-I", str(Path(__file__).resolve()), "check"], input=json.dumps({"source": source, "name": name}).encode(),
                             capture_output=True, timeout=20, cwd="/", env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}, preexec_fn=_limits)
        answer = json.loads(run.stdout)
    except subprocess.TimeoutExpired:
        raise YaraError("Règles trop lentes : la compilation ou l'essai dépasse le temps autorisé") from None
    except (OSError, ValueError):
        raise YaraError("Les règles n'ont pas pu être contrôlées (trop complexes, ou YARA absent)") from None
    if not answer.get("ok"):
        raise YaraError(str(answer.get("error", "Règles refusées"))[:400])
    return answer


def _check(payload: dict) -> dict:
    """Dans le processus sans privilège : compile, puis mesure sur un échantillon de 2 Mo."""
    import yara
    try:
        precheck(payload["source"])
        rules = yara.compile(source=payload["source"], externals=EXTERNALS, includes=False)
    except YaraError as exc:
        return {"ok": False, "error": str(exc)}
    except yara.Error as exc:
        return {"ok": False, "error": translate(str(exc))}
    found = [{"name": r.identifier, "severity": severity_of(r.meta, ""), "description": str(r.meta.get("description", ""))[:200]} for r in rules]
    if not found:
        return {"ok": False, "error": "Aucune règle dans ce texte"}
    sample = (b"MZ<html><script>var a='" + bytes(range(256)) * 8 + b"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=" * 40 + b"';</script>\r\n") * 600
    started = time.monotonic()
    try:
        rules.match(data=sample[: 2 * 1024 * 1024], externals=EXTERNALS, timeout=SCAN_TIMEOUT, fast=True)
    except yara.TimeoutError:
        return {"ok": False, "error": f"Règles trop lentes : plus de {SCAN_TIMEOUT} s pour analyser 2 Mo"}
    except yara.Error as exc:
        return {"ok": False, "error": translate(str(exc))}
    warnings = [translate(str(w)).replace("may slow down scanning", "peut ralentir l'analyse").replace("string ", "la chaîne ") for w in getattr(rules, "warnings", [])][:10]
    return {"ok": True, "rules": found[:2000], "warnings": warnings, "ms": int((time.monotonic() - started) * 1000)}


# --------------------------------------------------------------------------- analyse

class Scanner:
    """Règles compilées pour l'analyse. Un jeu illisible est écarté et signalé, les autres continuent de servir."""

    def __init__(self, config: dict, directory: Path = RULES_DIR):
        self.errors: list = []
        self.count = 0
        self.disabled = set(config.get("disabled", []))
        self.default = {}
        self.sets = []
        self.timeouts = 0
        if not config.get("enabled"):
            return
        try:
            import yara
        except ImportError:
            self.errors.append("le paquet python3-yara n'est pas installé")
            return
        self._yara = yara
        sources = [(f"spambuntu:{path.stem}", path.read_text(encoding="utf-8"), "suspicious") for path in sorted(Path(directory).glob("*.yar"))]
        sources += [(f"local:{item['name']}", item["source"], item.get("severity", "suspicious")) for item in config.get("custom", []) if item.get("enabled", True)]
        for namespace, source, severity in sources:
            try:
                precheck(source)
                rules = yara.compile(sources={namespace: source}, externals=EXTERNALS, includes=False)
            except (YaraError, yara.Error) as exc:
                self.errors.append(f"{namespace.split(':', 1)[1]} : {translate(str(exc))}")
                continue
            self.sets.append(rules)
            self.default[namespace] = severity
            self.count += sum(1 for r in rules if r.identifier not in self.disabled and not r.identifier.startswith("_"))

    def scan(self, data: bytes, filetype: str = "", name: str = "", timeout: float = SCAN_TIMEOUT) -> list:
        """[{"rule", "severity", "text", "local"}] : règles déclenchées, dans l'ordre des jeux."""
        out = []
        extension = name.rpartition(".")[2].lower() if "." in name else ""
        externals = {"filename": name[:200], "filepath": name[:200], "extension": f".{extension}" if extension else "", "filetype": filetype, "owner": ""}
        deadline = time.monotonic() + timeout
        for rules in self.sets:
            left = deadline - time.monotonic()
            if left <= 0:
                self.timeouts += 1
                break
            try:
                matches = rules.match(data=data, externals=externals, timeout=max(1, int(left + 0.5)), fast=True)
            except self._yara.TimeoutError:
                self.timeouts += 1
                continue
            except self._yara.Error:
                continue
            for match in matches:
                if match.rule in self.disabled or match.rule.startswith("_"):
                    continue
                out.append({"rule": match.rule, "severity": severity_of(match.meta, self.default.get(match.namespace, "suspicious")),
                            "text": str(match.meta.get("description", ""))[:200], "local": match.namespace.startswith("local:")})
        return out


if __name__ == "__main__":
    if sys.argv[1:] == ["check"]:
        json.dump(_check(json.loads(sys.stdin.buffer.read(4 * MAX_SOURCE))), sys.stdout, ensure_ascii=False)
    else:
        sys.exit(__doc__)
