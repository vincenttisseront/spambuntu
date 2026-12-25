"""Serveur de messagerie final du banc : accepte tout sauf inconnu@*, range les messages dans /bench/inbox."""
import json, os, socketserver, threading, time

INBOX, LOCK = "/bench/inbox", threading.Lock()


class SMTP(socketserver.StreamRequestHandler):
    def say(self, text):
        self.wfile.write(text.encode() + b"\r\n")

    def handle(self):
        self.say("220 final.exemple.test ESMTP")
        sender, rcpts = "", []
        while True:
            line = self.rfile.readline()
            if not line:
                return
            cmd = line.decode("utf-8", "replace").strip()
            verb = cmd.upper()
            if verb.startswith("EHLO"):
                self.say("250-final.exemple.test"); self.say("250-SIZE 104857600"); self.say("250 8BITMIME")
            elif verb.startswith("MAIL FROM:"):
                sender, rcpts = cmd[10:].split(">")[0].strip(" <"), []
                self.say("250 ok")
            elif verb.startswith("RCPT TO:"):
                rcpt = cmd[8:].split(">")[0].strip(" <")
                if rcpt.startswith("inconnu@"):
                    self.say("550 5.1.1 unknown user"); continue
                rcpts.append(rcpt); self.say("250 ok")
            elif verb == "DATA":
                self.say("354 go")
                body = []
                while True:
                    line = self.rfile.readline()
                    if line in (b".\r\n", b".\n", b""):
                        break
                    body.append(line[1:] if line.startswith(b"..") else line)
                with LOCK:
                    n = len([f for f in os.listdir(INBOX) if f.endswith(".eml")]) + 1
                    base = f"{INBOX}/{n:04d}"
                    open(base + ".eml", "wb").write(b"".join(body).replace(b"\r\n", b"\n"))
                    json.dump({"from": sender, "to": rcpts, "at": time.time()}, open(base + ".json", "w"))
                self.say("250 ok")
            elif verb == "QUIT":
                self.say("221 bye"); return
            else:
                self.say("250 ok")


socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer(("127.0.0.1", 2525), SMTP).serve_forever()
