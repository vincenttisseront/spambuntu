"""Tableaux de saisie sans script : des lignes de champs répétés, dont quelques-unes vides à la fin. Les lignes vides sont ignorées."""
from __future__ import annotations


def points(value) -> str:
    """« 1 point », « 2,5 points », « -3 points »."""
    number = round(float(value), 1)
    return f"{number:g}".replace(".", ",") + (" point" if abs(number) < 2 else " points")


def rows(form, prefix: str, fields: tuple, key: str) -> list:
    """`prefix-champ` répétés -> [{champ: valeur}] ; une ligne sans `key` est ignorée."""
    columns = {f: form.getlist(f"{prefix}-{f}") for f in fields}
    count = max((len(v) for v in columns.values()), default=0)
    out = []
    for i in range(min(count, 2000)):
        row = {f: (columns[f][i] if i < len(columns[f]) else "").strip() for f in fields}
        if row[key]:
            out.append(row)
    return out


def lines(form, name: str) -> list:
    """Zone de texte, une valeur par ligne ; « # » commence un commentaire. [(numéro, texte)]"""
    out = []
    for number, line in enumerate((form.get(name) or "").splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if line:
            out.append((number, line))
    return out
