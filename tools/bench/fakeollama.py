"""Faux serveur Ollama du banc : https://127.0.0.1:11434/api/chat, autorité /bench/ca.pem.
Réponse : /bench/ollama.json (contenu JSON renvoyé tel quel comme réponse du modèle, relu à chaque appel) ; journal : /bench/ollama.log"""
import http.server, json, ssl, subprocess, time

subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-days", "30", "-subj", "/CN=ollama.banc.test",
                "-addext", "subjectAltName=DNS:ollama.banc.test,DNS:localhost,IP:127.0.0.1", "-keyout", "/bench/ca.key", "-out", "/bench/ca.pem"], check=True, capture_output=True)


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.reply({"models": [{"name": "llama3.2:3b"}, {"name": "qwen2.5:14b"}]})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        with open("/bench/ollama.log", "a") as fh:
            fh.write(json.dumps({"t": time.time(), "path": self.path, "body": body}, ensure_ascii=False) + "\n")
        self.reply({"model": body.get("model"), "message": {"role": "assistant", "content": open("/bench/ollama.json").read()}, "done": True})

    def reply(self, data):
        out = json.dumps(data).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 11434), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain("/bench/ca.pem", "/bench/ca.key")
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
