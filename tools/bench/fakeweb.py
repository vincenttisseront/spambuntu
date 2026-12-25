"""Faux sites web du banc (http et https sur 203.0.113.80) pour essayer l'analyse des liens. Journal : /bench/web.log.

  site-sain.test            page ordinaire                  hameconnage.test/login    fausse page PayPal avec mot de passe
  redir.test/vers?u=...     redirection HTTP                redir.test/meta?u=...     redirection par la page
  evolue.test/page          saine, puis hameçonnage dès que le fichier /bench/web-bascule existe
  fichier.test/setup.exe    programme                       lent.test                 un octet par seconde
  listes.test/menaces.txt   liste de menaces (/bench/menaces.txt)
"""
import http.server, json, os, ssl, threading, time, urllib.parse

PHISH = """<html><head><title>PayPal - Connexion à votre compte</title></head><body><h1>Connexion</h1>
<form action="/vol" method="post"><input name="login"><input name="mdp" type="password"><button>Se connecter</button></form></body></html>"""
CLEAN = "<html><head><title>Site ordinaire</title></head><body><h1>Bienvenue</h1><p>Le compte rendu de la réunion est en ligne.</p></body></html>"


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, body, code=200, ctype="text/html; charset=utf-8", **headers):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(body)))
        for k, v in headers.items():
            self.send_header(k.replace("_", "-"), v)
        self.end_headers(); self.wfile.write(body)

    def do_GET(self):
        host, url = self.headers.get("Host", "").split(":")[0], urllib.parse.urlsplit(self.path)
        target = urllib.parse.parse_qs(url.query).get("u", [""])[0]
        with open("/bench/web.log", "a") as fh:
            fh.write(json.dumps({"t": time.time(), "host": host, "path": self.path, "agent": self.headers.get("User-Agent")}) + "\n")
        if host == "hameconnage.test" or host == "evolue.test" and os.path.exists("/bench/web-bascule"):
            return self.send(PHISH)
        if host == "redir.test" and url.path == "/vers":
            return self.send("", 302, Location=target)
        if host == "redir.test" and url.path == "/meta":
            return self.send(f'<html><head><meta http-equiv="refresh" content="0; url={target}"></head></html>')
        if host == "fichier.test":
            return self.send(b"MZ" + b"\0" * 2000, ctype="application/octet-stream", Content_Disposition='attachment; filename="setup.exe"')
        if host == "listes.test":
            return self.send(open("/bench/menaces.txt").read() if os.path.exists("/bench/menaces.txt") else "", ctype="text/plain")
        if host == "lent.test":
            self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
            for _ in range(60):
                self.wfile.write(b"<"); self.wfile.flush(); time.sleep(1)
            return None
        return self.send(CLEAN)


def serve(port, tls=False):
    srv = http.server.ThreadingHTTPServer(("203.0.113.80", port), H)
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain("/bench/ca.pem", "/bench/ca.key")
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()


if os.path.exists("/bench/ca.key"):
    threading.Thread(target=serve, args=(443, True), daemon=True).start()
serve(80)
