"""Logo de l'organisation : tout dépôt (PNG, JPEG, SVG) est redessiné en un PNG neuf et petit avant d'être enregistré.

Le fichier d'origine n'est jamais conservé ni servi : ni script de SVG, ni métadonnée, ni charge cachée. La conversion est
faite par la console, sans privilège ; le programme root ne reçoit que le résultat et en vérifie la structure.
"""
from __future__ import annotations

import io
import re
import subprocess

from kit import config

MAX_UPLOAD = 2 * 1024 * 1024
MAX_WIDTH, MAX_HEIGHT = 440, 96         # deux fois la taille affichée (220 × 48), pour les écrans denses
MAX_PIXELS = 25_000_000
FORBIDDEN = re.compile(rb"<!DOCTYPE|<!ENTITY|<\?xml-stylesheet|<script|<foreignObject|<iframe|<image|javascript:|\bon\w+\s*=|@import|url\s*\(\s*['\"]?\s*(?!#)", re.I)
EXTERNAL = re.compile(rb"href\s*=\s*['\"]\s*(?!#)", re.I)


def _svg(data: bytes) -> bytes:
    """SVG -> PNG par rsvg-convert, lu sur l'entrée standard : il n'a ni répertoire de base ni accès au réseau."""
    if len(data) > 512 * 1024 or FORBIDDEN.search(data) or EXTERNAL.search(data):
        raise config.ConfigError("Logo : ce SVG contient du code ou des références externes. Exportez-le en tracés simples, ou déposez un PNG")
    try:
        res = subprocess.run(["rsvg-convert", "--format=png", f"--width={MAX_WIDTH * 2}", f"--height={MAX_HEIGHT * 2}", "--keep-aspect-ratio"],
                             input=data, capture_output=True, timeout=20, check=False, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
    except FileNotFoundError:
        raise config.ConfigError("Logo : la conversion des SVG n'est pas installée sur cette appliance (paquet librsvg2-bin). Déposez un PNG") from None
    except (OSError, subprocess.TimeoutExpired):
        raise config.ConfigError("Logo : la conversion du SVG a échoué. Déposez un PNG") from None
    if res.returncode != 0 or not res.stdout:
        raise config.ConfigError("Logo : ce SVG est illisible. Déposez un PNG")
    return res.stdout


def to_png(data: bytes) -> bytes:
    """PNG normalisé (RGBA, 440 × 96 au plus, sans métadonnée). ConfigError si le fichier n'est pas une image utilisable."""
    try:
        from PIL import Image, UnidentifiedImageError
    except ImportError:
        raise config.ConfigError("Logo : la bibliothèque d'images n'est pas installée sur cette appliance (paquet python3-pil)") from None
    if not data:
        raise config.ConfigError("Logo : fichier vide")
    if len(data) > MAX_UPLOAD:
        raise config.ConfigError(f"Logo : {MAX_UPLOAD // 1024 // 1024} Mo au plus")
    if not data.startswith((b"\x89PNG", b"\xff\xd8\xff")):
        if b"<svg" not in data[:4096].lower():
            raise config.ConfigError("Logo : déposez un fichier PNG, JPEG ou SVG")
        data = _svg(data)
    try:
        with Image.open(io.BytesIO(data), formats=("PNG", "JPEG")) as image:
            if image.width * image.height > MAX_PIXELS:
                raise config.ConfigError("Logo : image trop grande (25 mégapixels au plus)")
            image.load()
            clean = image.convert("RGBA")
    except (UnidentifiedImageError, OSError, ValueError, SyntaxError, Image.DecompressionBombError):
        raise config.ConfigError("Logo : image illisible") from None
    box = clean.getbbox()                               # rogne les marges transparentes : le logo s'aligne sur le texte
    if box:
        clean = clean.crop(box)
    clean.thumbnail((MAX_WIDTH, MAX_HEIGHT))
    fresh = Image.new("RGBA", clean.size)               # image neuve : aucune métadonnée de l'original ne suit
    fresh.paste(clean)
    out = io.BytesIO()
    fresh.save(out, "PNG", optimize=True)
    return out.getvalue()
