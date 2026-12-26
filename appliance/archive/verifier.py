#!/usr/bin/env python3
"""Vérifie un export de l'archive Spambuntu, sans l'appliance : python3 verifier.py [répertoire]. Bibliothèque standard uniquement."""
import hashlib
import json
import re
import sys
from pathlib import Path


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def check(root):
    """(erreurs, messages contrôlés, premier maillon, dernier maillon)"""
    errors, entries, previous = [], {}, None
    for line in (root / "chaine.jsonl").read_text(encoding="ascii").splitlines():
        entry = json.loads(line)
        body = json.dumps({k: v for k, v in entry.items() if k != "h"}, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        if sha256(body.encode("ascii")) != entry["h"]:
            errors.append(f"n° {entry['n']} : ligne de la chaîne modifiée")
        if previous and (entry["n"] != previous["n"] + 1 or entry["p"] != previous["h"]):
            errors.append(f"n° {entry['n']} : la chaîne est rompue")
        entries[entry["n"]] = previous = entry
    count, gaps = 0, set()
    names = sorted(p.name for p in (root / "messages").iterdir())
    for name in names:
        if not re.fullmatch(r"[1-9][0-9]*\.(json|eml)", name):
            errors.append(f"{name} : fichier étranger à l'export, non vérifiable")
    for path in sorted((root / "messages" / n for n in names if re.fullmatch(r"[1-9][0-9]*\.json", n)), key=lambda p: int(p.stem)):
        plain, entry = path.read_bytes(), entries.get(int(path.stem))
        if entry is None or sha256(plain) != entry.get("m"):
            errors.append(f"{path.name} : ne correspond pas à la chaîne")
            continue
        if entry["k"] == "msg":
            mail = path.with_suffix(".eml")
            if not mail.is_file() or sha256(mail.read_bytes()) != json.loads(plain)["sha256"]:
                errors.append(f"{mail.name} : message différent de son empreinte")
        else:
            gaps.add(path.stem)
        count += 1
    for path in (root / "messages").glob("*.eml"):
        if not path.with_suffix(".json").is_file():
            errors.append(f"{path.name} : sans métadonnées, non vérifiable")
        elif path.stem in gaps:
            errors.append(f"{path.name} : la chaîne dit que ce message n'a pas été copié, ce fichier n'en vient pas")
    for line in (root / "ancrages.jsonl").read_text(encoding="ascii").splitlines():
        anchor = json.loads(line)
        if anchor["n"] in entries and entries[anchor["n"]]["h"] != anchor["h"]:
            errors.append(f"n° {anchor['n']} : l'ancrage ne correspond pas à la chaîne")
    return errors, count, entries[min(entries)], previous


def main():
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent
    errors, count, _, last = check(root)
    for error in errors:
        print("ERREUR ", error)
    print(f"{count} message(s) contrôlé(s), {len(errors)} erreur(s).")
    print(f"Dernier maillon : n° {last['n']}, empreinte {last['h']}")
    print("Comparez cette empreinte (ou celle d'un ancrage) avec une copie gardée hors de l'appliance : jeton d'horodatage, journal du SIEM.")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
