#!/usr/bin/env python3
"""Capture une page de la console (ou du portail) d'un banc, avec le navigateur de l'hôte.

  tools/bench/shot.py NOM /regles sortie.png [--width 1440] [--height 900] [--dark] [--portal] [--no-full]
Signale les erreurs de la console du navigateur et les débordements horizontaux."""
import argparse, os, re, socket, subprocess, sys, threading
from pathlib import Path
from playwright.sync_api import sync_playwright

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument("name"); ap.add_argument("path"); ap.add_argument("out")
ap.add_argument("--width", type=int, default=1440); ap.add_argument("--height", type=int, default=900)
ap.add_argument("--dark", action="store_true"); ap.add_argument("--portal", action="store_true"); ap.add_argument("--no-full", action="store_true")
a = ap.parse_args()
pid = Path(f"{os.environ.get('BENCH_BASE', '/srv/bench')}/run/{a.name}/pid").read_text().strip()
port = 8445 if a.portal else 8443
relay = socket.create_server(("127.0.0.1", 0))


def pipe(conn):
    p = subprocess.Popen(["nsenter", "-t", pid, "-n", "nc", "127.0.0.1", str(port)], stdin=conn.fileno(), stdout=conn.fileno())
    p.wait(); conn.close()


def accept():
    while True:
        c, _ = relay.accept()
        threading.Thread(target=pipe, args=(c,), daemon=True).start()


threading.Thread(target=accept, daemon=True).start()
base = f"https://127.0.0.1:{relay.getsockname()[1]}"
exe = next(iter(sorted(Path("/opt/pw-browsers").glob("chromium*/chrome-linux*/chrome"))), None)
with sync_playwright() as p:
    b = p.chromium.launch(**({"executable_path": str(exe)} if exe else {}), args=["--no-proxy-server"])
    ctx = b.new_context(ignore_https_errors=True, viewport={"width": a.width, "height": a.height}, color_scheme="dark" if a.dark else "light", locale="fr-FR")
    page = ctx.new_page()
    page.on("console", lambda m: print("console:", m.type, m.text) if m.type in ("error", "warning") else None)
    page.on("pageerror", lambda e: print("erreur JS:", e))
    if not a.portal:
        page.goto(base + "/login")
        page.fill("[name=username]", "admin"); page.fill("[name=password]", "banc-essai-2026"); page.click("button[type=submit]")
        page.wait_for_load_state()
    r = page.goto(base + a.path)
    page.wait_for_timeout(400)
    print("HTTP", r.status if r else "?", page.title())
    over = page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
    if over > 0:
        print(f"DÉBORDEMENT horizontal de {over} px")
    page.screenshot(path=a.out, full_page=not a.no_full)
    b.close()
