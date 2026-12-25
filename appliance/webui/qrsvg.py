"""QR code en SVG, généré côté serveur : aucun script, aucune image externe (CSP stricte)."""
from __future__ import annotations


def modules(text: str) -> dict | None:
    """{"size": côté en modules, marge comprise, "path": tracé SVG des modules noirs}, ou None sans python3-qrcode."""
    try:
        import qrcode
        from qrcode.constants import ERROR_CORRECT_M
    except ImportError:
        return None
    code = qrcode.QRCode(error_correction=ERROR_CORRECT_M, border=4)
    code.add_data(text)
    code.make(fit=True)
    matrix = code.get_matrix()
    path = []
    for y, row in enumerate(matrix):
        x = 0
        while x < len(row):
            if row[x]:
                start = x
                while x < len(row) and row[x]:
                    x += 1
                path.append(f"M{start} {y}h{x - start}v1h-{x - start}z")       # une barre par suite de modules noirs
            else:
                x += 1
    return {"size": len(matrix), "path": "".join(path)}
