"""Remise interne par le socket privé de Postfix : octets exacts, refus, service absent."""
import socketserver
import threading

import pytest

import spambuntu_config as config
import spambuntu_inject as inject


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        say = lambda t: self.wfile.write(t + b"\r\n")  # noqa: E731
        say(b"220 pret")
        while line := self.rfile.readline():
            verb = line.strip().upper()
            self.server.seen.append(line.strip().decode())
            if verb.startswith(b"EHLO"):
                say(b"250-banc")
                say(b"250 8BITMIME")
            elif verb.startswith(b"RCPT") and b"REFUSE" in verb:
                say(b"550 inconnu")
            elif verb == b"DATA":
                say(b"354 allez-y")
                body = b""
                while (line := self.rfile.readline()) != b".\r\n":
                    body += line[1:] if line.startswith(b"..") else line
                self.server.body = body
                say(b"250 ok" if not self.server.full else b"452 disque plein")
            elif verb == b"QUIT":
                say(b"221 au revoir")
                return
            else:
                say(b"250 ok")


@pytest.fixture
def smtpd(tmp_path):
    server = socketserver.ThreadingUnixStreamServer(str(tmp_path / "s"), Handler)
    server.seen, server.body, server.full, server.path = [], b"", False, tmp_path / "s"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


def test_message_arrives_byte_for_byte(smtpd):
    raw = "Subject: été\n\n.\n..deux points\nfin sans saut".encode()
    inject.deliver("", ["marie@exemple.fr", "paul@exemple.fr"], raw, smtpd.path)
    assert smtpd.body == raw.replace(b"\n", b"\r\n") + b"\r\n"
    assert "MAIL FROM:<> BODY=8BITMIME" in [s.upper() for s in smtpd.seen] and sum(s.lower().startswith("rcpt") for s in smtpd.seen) == 2 and inject.available(smtpd.path)


def test_refusals_are_reported(smtpd, tmp_path):
    with pytest.raises(inject.InjectError, match="refuse@exemple.fr"):
        inject.deliver("a@b.fr", ["refuse@exemple.fr"], b"x", smtpd.path)
    assert smtpd.body == b""                                                   # rien n'est remis à moitié
    smtpd.full = True
    with pytest.raises(inject.InjectError, match="disque plein"):
        inject.deliver("a@b.fr", ["x@exemple.fr"], b"x", smtpd.path)
    for call in (lambda: inject.deliver("a@b.fr", ["x@y.fr"], b"x", tmp_path / "absent"), lambda: inject.deliver("a@b.fr", [], b"x", smtpd.path)):
        with pytest.raises(inject.InjectError):
            call()
    assert not inject.available(tmp_path / "absent")


def test_the_postfix_service_is_private_and_unfiltered():
    module = config.get("quarantine")
    line = module.render(module.validate({}), None).master["spambuntu-inject/unix"]
    fields = line.split()
    assert fields[:8] == ["spambuntu-inject", "unix", "y", "-", "n", "-", "10", "smtpd"]                # « y » : socket dans private/
    assert "smtpd_milters=" in fields and "smtpd_relay_restrictions=permit_mynetworks,reject" in fields and all(f == "-o" for f in fields[8::2])


@pytest.mark.parametrize("bad", [{"days": 0}, {"days": 400}, {"folders": {"../x": 3}}, {"folders": {"spam": "x"}}, {"max_mb": 5}, {"purge": 1}, {"x": 1}])
def test_retention_values_are_checked(bad):
    with pytest.raises(config.ConfigError):
        config.get("quarantine").validate(bad)
