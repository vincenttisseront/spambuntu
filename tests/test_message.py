"""Lecture tolérante d'un message : ce que la messagerie du destinataire décode doit être vu par tous les moteurs."""
import base64
import quopri
import sys

import pytest

from conftest import ROOT

sys.path += [str(ROOT / "appliance" / d) for d in ("files", "links")]
import spambuntu_ai_text as ai_text  # noqa: E402
import spambuntu_links as lk  # noqa: E402
import spambuntu_message as msgs  # noqa: E402
import spambuntu_mime as mime  # noqa: E402
import spambuntu_sandbox as sb  # noqa: E402
import spambuntu_unpack as up  # noqa: E402

CONTENT = b"MZ" + bytes(range(256)) * 4
HEAD = "From: a@b.fr\nTo: c@d.fr\nSubject: x\nMIME-Version: 1.0\n"


def mixed(*parts, head=HEAD, b="B"):
    return (head + f'Content-Type: multipart/mixed; boundary="{b}"\n\n' + "".join(f"--{b}\n{p}\n" for p in parts) + f"--{b}--\n")


def piece(encoding, data=CONTENT, name="doc.bin"):
    return f'Content-Type: application/octet-stream; name="{name}"\n{encoding}\n\n' + base64.encodebytes(data).decode()


def seen(raw):
    raw = raw.encode()
    return [p.data for p in up.read_mail(raw)[0] if p.data], [p["data"] for p in sb.extract(raw, sb.validate_config({"mode": "enforce"}))["parts"]]


@pytest.mark.parametrize("encoding", ["Content-Transfer-Encoding: " + v for v in (
    "base64", "base64 ", "base64;", "BASE64", '"base64"', "base64 (x)", "(x) base64", "base64\n ", "base-64", "7bit\nContent-Transfer-Encoding: base64")])
def test_nonstandard_encoding_is_decoded(encoding):
    files, sandbox = seen(mixed("Content-Type: text/plain\n\nbonjour", piece(encoding)))
    assert files == [CONTENT] and sandbox == [CONTENT]
    part = next(p for p in mime.parse(mixed(piece(encoding)).encode()).walk() if p.filename)
    assert part.decoded() == CONTENT


def test_plain_encodings_are_left_alone():
    text = "Content-Type: text/x-log; name=\"a.log\"\nContent-Transfer-Encoding: 7bit\n\n" + "QUJD" * 30
    assert [p.data for p in up.read_mail(mixed(text).encode())[0]] == [b"QUJD" * 30]
    assert msgs.transfer_encoding([]) == "" and msgs.transfer_encoding(["8bit"]) == "8bit" and msgs.transfer_encoding(["inconnu"], "bonjour") == "7bit"


@pytest.mark.parametrize("encoding", ["base64", "quoted-printable"])
def test_encoded_attached_message_is_opened(encoding):
    inner = mixed("Content-Type: text/html\n\n<a href=\"https://piege.exemple/login\">ici</a>", piece("Content-Transfer-Encoding: base64"), b="I")
    code = base64.encodebytes(inner.encode()) if encoding == "base64" else quopri.encodestring(inner.encode())
    raw = mixed("Content-Type: text/plain\n\nbonjour", f"Content-Type: message/rfc822\nContent-Transfer-Encoding: {encoding}\n\n{code.decode()}")
    files, sandbox = seen(raw)
    assert files == [CONTENT] and sandbox == [CONTENT]
    assert "piege.exemple" in {k.url.host for k in lk.extract(mime.parse(raw.encode()))[0] if k.url}


@pytest.mark.parametrize("nest", ["Content-Type: message/rfc822\n\nFrom: a@b.fr\n", None])
def test_endless_nesting_does_not_hide_the_attachment(nest):
    deep = nest * 3000 if nest else "".join(f'Content-Type: multipart/mixed; boundary="n{i}"\n\n--n{i}\n' for i in range(3000))
    raw = mixed("Content-Type: text/plain\n\nbonjour", piece("Content-Transfer-Encoding: base64"), deep + "\nx")
    parts, _, truncated = up.read_mail(raw.encode())
    assert CONTENT in [p.data for p in parts] and truncated
    assert CONTENT in seen(raw)[1]
    assert ai_text.extract(raw.encode(), 6000)["text"].startswith("bonjour")


def test_attachment_twelve_levels_down_is_read():
    inner = piece("Content-Transfer-Encoding: base64")
    for i in range(12):
        inner = f'Content-Type: multipart/mixed; boundary="n{i}"\n\n--n{i}\n{inner}\n--n{i}--\n'
    parts, _, truncated = up.read_mail((HEAD + inner).encode())
    assert [p.data for p in parts] == [CONTENT] and not truncated
