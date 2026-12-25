"""Ouvre un document dans LibreOffice comme le ferait une victime imprudente (macros autorisées, liens mis à jour), attend,
exporte la première page puis referme. Lancé sous le compte « victime » ; LibreOffice, lui, tourne sous strace.

  office_uno.py DOCUMENT SORTIE.pdf JOURNAL ATTENTE_S DÉLAI_S     journal : une ligne JSON par étape {"step", "t", …}
"""
import json
import sys
import time

import uno
from com.sun.star.beans import PropertyValue

path, pdf, journal, dwell, limit = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4]), time.time() + float(sys.argv[5])


def log(step, **data):
    with open(journal, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"step": step, "t": time.time(), **data}) + "\n")


def prop(name, value):
    p = PropertyValue()
    p.Name, p.Value = name, value
    return p


local = uno.getComponentContext()
resolver = local.ServiceManager.createInstanceWithContext("com.sun.star.bridge.UnoUrlResolver", local)
while True:
    try:
        ctx = resolver.resolve("uno:pipe,name=spambuntu;urp;StarOffice.ComponentContext")
        break
    except Exception:                       # noqa: BLE001 - LibreOffice n'a pas fini de démarrer
        if time.time() > limit:
            log("no_office")
            sys.exit(1)
        time.sleep(0.3)
desktop = ctx.ServiceManager.createInstanceWithContext("com.sun.star.frame.Desktop", ctx)
log("load")
doc = None
try:
    doc = desktop.loadComponentFromURL(uno.systemPathToFileUrl(path), "_blank", 0, (
        prop("MacroExecutionMode", 4), prop("UpdateDocMode", 3), prop("Silent", True)))      # pas « Hidden » : l'événement d'ouverture ne partirait pas
except Exception as exc:                    # noqa: BLE001
    log("load_error", text=str(exc)[:300])
log("loaded", ok=doc is not None)
if doc is not None:
    sources = []
    try:
        libs = doc.BasicLibraries
        for name in libs.ElementNames[:20]:
            libs.loadLibrary(name)
            lib = libs.getByName(name)
            for module in lib.ElementNames[:40]:
                text = lib.getByName(module)
                if isinstance(text, str) and len(text.strip()) > 30:
                    sources.append({"name": f"{name}.{module}", "text": text[:200000]})
    except Exception:                       # noqa: BLE001 - document sans macro
        pass
    log("macros", modules=sources)
    time.sleep(dwell)
    try:
        kind = next((f for s, f in (("com.sun.star.sheet.SpreadsheetDocument", "calc_pdf_Export"), ("com.sun.star.presentation.PresentationDocument", "impress_pdf_Export"),
                                    ("com.sun.star.drawing.DrawingDocument", "draw_pdf_Export")) if doc.supportsService(s)), "writer_pdf_Export")
        pages = uno.Any("[]com.sun.star.beans.PropertyValue", (prop("PageRange", "1"),))
        log("export")
        doc.storeToURL(uno.systemPathToFileUrl(pdf), (prop("FilterName", kind), prop("FilterData", pages)))
        log("exported")
    except Exception as exc:                # noqa: BLE001
        log("export_error", text=str(exc)[:300])
    try:
        doc.close(True)
    except Exception:                       # noqa: BLE001
        pass
log("done")
try:
    desktop.terminate()
except Exception:                           # noqa: BLE001 - le pipe se ferme avant la réponse
    pass
