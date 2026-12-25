"""Suivi d'un journal ligne à ligne, malgré sa rotation (renommage, copie puis troncature, compression), sans perte ni doublon.

Un curseur est un petit dictionnaire à conserver : {"head": empreinte de la première ligne du fichier lu, "offset": octets
lus, "t": date}. La première ligne identifie un fichier même renommé ou compressé. Utilisé par la supervision et l'export SIEM.
"""
from __future__ import annotations

import gzip
import hashlib
import time
from pathlib import Path

MAX_LINE = 1024 * 1024


def _open(path: Path):
    return gzip.open(path, "rb") if path.suffix == ".gz" else open(path, "rb")


def first_line_mark(path: Path) -> str:
    """Empreinte de la première ligne complète, ou « » si le fichier est vide, illisible ou n'a pas encore de ligne complète."""
    try:
        with _open(path) as fh:
            line = fh.readline(MAX_LINE)
    except (OSError, EOFError):
        return ""
    return hashlib.sha256(line).hexdigest()[:32] if line.endswith(b"\n") else ""


class Follower:
    def __init__(self, path: Path, cursor: dict | None = None):
        self.path = Path(path)
        self.cursor = dict(cursor) if cursor else {}
        self.lost = False                       # vrai si la suite a été purgée avant d'être lue

    def files(self) -> list:
        """Fichiers tournés puis fichier courant, du plus ancien au plus récent."""
        found = []
        for p in self.path.parent.glob(self.path.name + "*"):
            if p != self.path and p.name[len(self.path.name)] in ".-" and p.is_file():
                try:
                    found.append((p.stat().st_mtime, p))
                except OSError:
                    continue
        return [p for _, p in sorted(found, key=lambda x: (x[0], x[1].name))] + ([self.path] if self.path.is_file() else [])

    def start_at_end(self) -> dict:
        """Curseur placé à la fin du journal : seules les lignes suivantes seront lues."""
        mark, offset = first_line_mark(self.path), 0
        if mark:
            with open(self.path, "rb") as fh:
                size = fh.seek(0, 2)
                back = min(size, MAX_LINE)
                fh.seek(size - back)
                tail = fh.read(back)
                offset = size - (len(tail) - tail.rfind(b"\n") - 1)
        self.cursor = {"head": mark, "offset": offset, "t": time.time()}
        return self.cursor

    def read(self, limit: int = 500) -> list:
        """Au plus `limit` lignes nouvelles : [(texte, curseur à conserver une fois la ligne traitée)]."""
        out, files = [], self.files()
        marks = {}
        head, offset = self.cursor.get("head", ""), int(self.cursor.get("offset", 0))
        if head:
            start = None
            # Du plus récent au plus ancien : le fichier courant convient presque toujours, les archives ne sont ouvertes que s'il le faut.
            for i in range(len(files) - 1, -1, -1):
                marks[i] = first_line_mark(files[i])
                if marks[i] == head:
                    start = i
                    break
            if start is None:                   # fichier purgé avant la fin de sa lecture : reprise au plus ancien fichier postérieur au curseur
                self.lost, offset = True, 0
                start = next((i for i, p in enumerate(files) if p.stat().st_mtime >= self.cursor.get("t", 0)), len(files) - 1)
        else:                                   # journal absent ou vide jusqu'ici : tout ce qui est écrit depuis est nouveau
            since = self.cursor.get("t")
            start = 0 if since is None else next((i for i, p in enumerate(files) if p.stat().st_mtime >= since), len(files) - 1)
            offset = 0
        for i in range(max(start, 0), len(files)):
            mark = marks.get(i) or first_line_mark(files[i])
            if not mark:
                continue
            try:
                with _open(files[i]) as fh:
                    fh.seek(offset)
                    while len(out) < limit:
                        line = fh.readline(MAX_LINE)
                        if not line:
                            break
                        if not line.endswith(b"\n"):
                            if len(line) < MAX_LINE:
                                break           # ligne en cours d'écriture : à relire plus tard
                            while line and not line.endswith(b"\n"):
                                line = fh.readline(MAX_LINE)            # ligne démesurée : ignorée
                            offset = fh.tell()
                            continue
                        offset = fh.tell()
                        out.append((line.decode("utf-8", "replace").rstrip("\r\n"), {"head": mark, "offset": offset, "t": time.time()}))
            except (OSError, EOFError):
                pass
            if len(out) >= limit:
                break
            offset = 0
        if out:
            self.cursor = out[-1][1]
        return out
