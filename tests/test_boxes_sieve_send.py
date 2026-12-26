"""Messages produits par les filtres Sieve : une réponse ne part qu'au nom du compte."""
import io
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "appliance" / "boxes")]
import spambuntu_boxes_sieve_send as sieve  # noqa: E402

TOP = b"X-Sieve: Pigeonhole Sieve 2.4.2\r\n"
AUTO = b"Auto-Submitted: auto-replied (vacation)\r\n"


class Sendmail:
    """Remplace subprocess.Popen."""
    def __init__(self, code=0):
        self.code, self.command, self.sent = code, None, b""

    def __call__(self, command, stdin):
        self.command, self.stdin = command, io.BytesIO()
        close = self.stdin.close
        self.stdin.close = lambda: (setattr(self, "sent", self.stdin.getvalue()), close())
        return self

    def wait(self):
        return self.code


@pytest.fixture
def send(tmp_path, monkeypatch):
    table = tmp_path / "virtual"
    table.write_text("alicia@ex.fr alice@ex.fr\ninfo@ex.fr alice@ex.fr, bob@ex.fr\nbobby@ex.fr bob@ex.fr\n", encoding="utf-8")
    monkeypatch.setattr(sieve, "addresses_of", lambda account, real=sieve.addresses_of: real(account, table))

    def run(data, account="alice@ex.fr", code=0):
        out, said = Sendmail(code), []
        return sieve.main([f"--account={account}", "-i", "-f", "<>", "--", "z@ailleurs.fr"], io.BytesIO(data), out, said.append), out, said
    return run


@pytest.mark.parametrize("sender", [b"Alice <alice@ex.fr>", b"Alicia@ex.fr", b"info@ex.fr", b"alice+x@ex.fr", b"=?utf-8?q?Alic=C3=A9?= <alice@ex.fr>"])
def test_own_answers_leave_unchanged(send, sender):
    data = TOP + b"From: " + sender + b"\r\n" + AUTO + b"\r\nabsente\r\nFrom: bob@ex.fr\r\n"
    code, out, said = send(data)
    assert code == 0 and out.sent == data and out.command == ["/usr/sbin/sendmail", "-i", "-f", "<>", "--", "z@ailleurs.fr"] and not said


@pytest.mark.parametrize("headers", [
    b"From: Bob <bob@ex.fr>\r\n", b"From: x@banque.fr\r\n", b"From: alice@ex.fr\r\nFrom: bob@ex.fr\r\n", b"From : alice@ex.fr, bob@ex.fr\r\n", b"From: Alice\r\n", b"",
    b"From: alice@ex.fr\r\nSender: bob@ex.fr\r\n", b"From: postmaster@ex.fr\r\n", b"From:\r\n bob@ex.fr\r\n", b"From: " + b"a" * 9000 + b" alice@ex.fr\r\n",
    b"From: bob@ex.fr\r\nX-Sieve-Redirected-From: alice@ex.fr\r\n"])                # ajouté par « vacation :mime »
def test_answers_in_the_name_of_another_are_dropped(send, headers):
    code, out, said = send(TOP + headers + AUTO + b"\r\nx")
    assert code == 0 and out.command is None and "alice@ex.fr" in said[0]


def test_redirections_and_refusals_written_by_dovecot_leave(send):
    code, out, _ = send(TOP + b"X-Sieve-Redirected-From: alice@ex.fr\r\nFrom: client@ailleurs.fr\r\n\r\nx", code=75)
    assert code == 75 and out.sent.endswith(b"x")
    assert send(TOP + b"From: Postmaster <postmaster@ex.fr>\r\nAuto-Submitted: auto-replied (rejected)\r\n\r\nx")[1].sent


def test_odd_calls():
    for argv in ([], ["-i"], ["--account="], ["--account=-x@ex.fr"], ["--account=a b@ex.fr"]):
        assert sieve.main(argv, io.BytesIO(b"")) == sieve.EX_USAGE
    assert sieve.addresses_of("alice@ex.fr", Path("/absent")) == {"alice@ex.fr"}
    assert len(sieve.read_head(io.BytesIO(b"a" * (sieve.MAX_HEAD * 2)))) == sieve.MAX_HEAD


def test_dovecot_and_postfix_use_it():
    conf = (ROOT / "appliance/boxes/dovecot/dovecot.conf").read_text(encoding="utf-8")
    assert "\nsendmail_path = /usr/local/sbin/spambuntu-sieve-send --account=%{user}\n" in conf and "submission_host" not in conf
    assert "\nauthorized_submit_users = root, vmail, spambuntu-partage, spambuntu-guard\n" in (ROOT / "appliance/boxes/postfix/main.settings").read_text(encoding="utf-8")
    manifest = (ROOT / "appliance/manifest.d/50-boites.conf").read_text(encoding="utf-8")
    assert "\nwrapper spambuntu-sieve-send boxes/spambuntu_boxes_sieve_send.py\n" in manifest and "\nport 25 postfix\n" in manifest
