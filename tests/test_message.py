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


def test_raw_accents_in_the_file_name_do_not_stop_the_sandbox():
    raw = mixed("Content-Type: text/plain\n\nbonjour", 'Content-Type: application/octet-stream\nContent-Disposition: attachment; filename="récap.bin"\nContent-Transfer-Encoding: base64\n\n'
                + base64.encodebytes(CONTENT).decode())
    assert [p["data"] for p in sb.extract(raw.encode("latin-1"), sb.validate_config({"mode": "enforce"}))["parts"]] == [CONTENT]


def test_endless_parentheses_in_a_header():
    raw = (HEAD + "Content-Type: text/plain; " + "((" * 40000 + "\n\nbonjour").encode()
    assert "bonjour" in ai_text.extract(raw, 6000)["text"]


def test_attachment_twelve_levels_down_is_read():
    inner = piece("Content-Transfer-Encoding: base64")
    for i in range(12):
        inner = f'Content-Type: multipart/mixed; boundary="n{i}"\n\n--n{i}\n{inner}\n--n{i}--\n'
    parts, _, truncated = up.read_mail((HEAD + inner).encode())
    assert [p.data for p in parts] == [CONTENT] and not truncated


def _mail(kind, body):
    return (HEAD + f"Content-Type: {kind}; charset=utf-8\n\n" + body).encode()


HOSTILE = {
    "lignes vides après « mdp »": _mail("text/plain", "le mot de passe" + "\n" * 60000 + "< a"),
    "styles jamais fermés": _mail("text/html", "<style\n" * 60000),
    "styles ouverts sans fin": _mail("text/html", "<style>" * 60000),
    "chevrons": _mail("text/html", "<" * 200000),
    "mot sans espace": _mail("text/plain", "0" * 200000),
    "espaces cadratin": _mail("text/plain", "\u2003" * 60000 + "x"),
    "destinataires illisibles": HEAD.replace("c@d.fr", "1 " * 45000).encode() + b"\nbonjour",
    "type MIME illisible": _mail("text/plain; " + "a " * 45000, "bonjour"),
}


@pytest.mark.parametrize("name", HOSTILE)
def test_hostile_text_has_a_bounded_cost(name):
    import time

    import spambuntu_quarantine as quarantine
    import spambuntu_sandboxd as sandboxd
    import spambuntu_similarity as similar
    raw = HOSTILE[name]

    def ai():
        parts = ai_text.extract(raw, 6000)
        similar.fingerprint(parts["subject"], parts["full_text"], parts["tags"], parts["hosts"])
    for step in (lambda: up.find_passwords(up.read_mail(raw)[1]), lambda: sandboxd.passwords_of(raw), ai, lambda: quarantine.content_preview(raw, 4000)):
        started = time.process_time()
        step()
        assert time.process_time() - started < 2


@pytest.mark.parametrize("kind, name, line", [("url", "a.url", "\n"), ("text", "a.csv", "\t"), ("text", "a.csv", "\n ")])
def test_blank_file_has_a_bounded_cost(kind, name, line):
    import time

    import spambuntu_static as static
    started = time.process_time()
    static.examine((line * 200000).encode(), kind, name)
    assert time.process_time() - started < 2


def test_passwords_and_visible_text_are_still_found():
    assert "Soleil-2026" in up.find_passwords("Le mot de passe est :\n\n\n\n\n   Soleil-2026\n")
    text = up.read_mail(_mail("text/html", "<STYLE>p{}</STYLE><p>Mot de passe</p><script>var a='<p>x</p>'</script><b>Lune42</b>"))[1]
    assert "p{}" not in text and "var a" not in text and "Mot de passe" in text and "Lune42" in text
    assert ai_text.squeeze("a \n \n\n b\n c") == "a\n\nb\n c"


@pytest.mark.parametrize("options", [[], ["-stream"]])
def test_opaque_signed_message_is_read(tmp_path, options):
    """Signé en bloc (S/MIME), un message s'ouvre sans clé sur le poste : pièces et liens doivent être vus."""
    import shutil
    import subprocess
    if not shutil.which("openssl"):
        pytest.skip("openssl absent")
    run = lambda *a: subprocess.run(["openssl", *a], cwd=tmp_path, check=True, capture_output=True)      # noqa: E731
    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "k.pem", "-out", "c.pem", "-subj", "/CN=essai", "-days", "2")
    inner = mixed("Content-Type: text/html\n\n<a href=\"https://piege.exemple/login\">ici</a>", piece("Content-Transfer-Encoding: base64"), head="", b="I")
    (tmp_path / "in.txt").write_text(inner)
    run("cms", "-sign", "-in", "in.txt", "-signer", "c.pem", "-inkey", "k.pem", "-nodetach", "-binary", "-outform", "SMIME", "-out", "out.eml", *options)
    raw = "From: a@b.fr\nTo: c@d.fr\nSubject: x\n" + (tmp_path / "out.eml").read_text()
    assert "pkcs7-mime" in raw and seen(raw) == ([CONTENT], [CONTENT])
    assert "piege.exemple" in {k.url.host for k in lk.extract(mime.parse(raw.encode()))[0] if k.url}
    run("cms", "-encrypt", "-in", "in.txt", "-out", "chiffre.eml", "c.pem")
    parts = up.read_mail(("From: a@b.fr\n" + (tmp_path / "chiffre.eml").read_text()).encode())[0]
    assert len(parts) == 1 and parts[0].content_type == "application/pkcs7-mime"


def test_hostile_signed_envelope_is_harmless():
    import random
    rng = random.Random(1)
    for size in (0, 1, 2, 30, 500):
        for _ in range(300):
            assert msgs.signed_content(b"\x30\x80" + msgs._SIGNED + bytes(rng.choice(b"\x30\x80\xa0\x04\x24\x00\x02\x31\xff\x84") for _ in range(size))) is not None
