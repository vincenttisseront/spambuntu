"""Autorité interne du sandbox : elle ne signe que le certificat de la passerelle (port 8444) et ceux des workers.

Créée une fois, sur la passerelle, par `spambuntu-sandboxctl init` (root, avant le démarrage du service). La clé n'est
lisible que par root et par le compte du service. Le droit d'un worker tient à l'empreinte de son certificat, enregistrée
à l'appairage : la révocation est donc immédiate et ne dépend d'aucune liste à distribuer.

Le code d'appairage contient un secret (60 bits, à usage unique) et le début (100 bits) d'une empreinte de l'autorité et de la
clé qui signe les versions transmises aux workers : le worker vérifie qu'il parle à la bonne passerelle avant de lui envoyer
quoi que ce soit. Le code vient de root par la console : le service exposé, qui détient la clé de l'autorité, ne peut donc pas
glisser sa propre clé de signature à un nouveau worker.

La liaison avec un nœud Boîtes (mail/spambuntu_nodes.py) reprend ces fonctions avec sa propre autorité et ses propres noms.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import os
import re
import secrets
import ssl
import subprocess
import tempfile
from pathlib import Path

DIRECTORY = Path("/etc/spambuntu-sandbox/pki")
SERVER_NAME = "passerelle.sandbox.spambuntu.internal"
ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"           # base32 de Crockford : ni I, ni L, ni O, ni U
SECRET_CHARS, CA_CHARS = 12, 20
DAYS = "3650"


class PkiError(Exception):
    pass


def _openssl(*args: str, stdin: bytes | None = None) -> bytes:
    r = subprocess.run(["openssl", *args], input=stdin, capture_output=True, check=False, timeout=60)
    if r.returncode != 0:
        raise PkiError(f"openssl {args[0]} : {r.stderr.decode('utf-8', 'replace').strip().splitlines()[-1][:200] if r.stderr else 'échec'}")
    return r.stdout


def fingerprint(pem_or_der: bytes) -> str:
    """SHA-256 d'un certificat. En PEM, un seul certificat : Python 3.12 (Ubuntu 24.04) ignore ce qui suit le premier, alors qu'OpenSSL ferait
    confiance aux deux. Une fausse passerelle passerait en ajoutant sa propre autorité derrière la vraie, qui est publique."""
    der = pem_or_der
    if b"-----BEGIN" in pem_or_der:
        found = re.fullmatch(rb"\s*-----BEGIN CERTIFICATE-----\s([A-Za-z0-9+/\s]+={0,2})\s*-----END CERTIFICATE-----\s*", pem_or_der)
        try:
            der = base64.b64decode(b"".join(found.group(1).split()), validate=True) if found else b""
        except ValueError:
            der = b""
        if not der:
            raise PkiError("Certificat illisible, ou accompagné d'un autre")
    return hashlib.sha256(der).hexdigest()


def new_key(path: Path, mode: int = 0o600) -> None:
    data = _openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.chmod(path, mode)


def init(directory: Path = DIRECTORY, group: str = "spambuntu-sandbox-gw", server_name: str = SERVER_NAME, label: str = "Sandbox Spambuntu") -> bool:
    """Crée l'autorité et le certificat de la passerelle s'ils n'existent pas. Renvoie True s'ils viennent d'être créés. Les droits sont remis à
    chaque fois : l'unité systemd qui lance ce programme restreint ceux des nouveaux fichiers (UMask), et le service ne lirait pas les siens."""
    files = [directory / n for n in ("ca.crt", "ca.key", "passerelle.crt", "passerelle.key")]
    created = not all(f.is_file() for f in files)
    if created:
        directory.mkdir(parents=True, exist_ok=True)
        if not (directory / "ca.crt").is_file():
            new_key(directory / "ca.key")
            _openssl("req", "-x509", "-new", "-key", str(directory / "ca.key"), "-days", DAYS, "-subj", f"/O=Spambuntu/CN={label} " + secrets.token_hex(4),
                     "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", str(directory / "ca.crt"))
        new_key(directory / "passerelle.key")
        public = _openssl("pkey", "-in", str(directory / "passerelle.key"), "-pubout")
        (directory / "passerelle.crt").write_bytes(sign(public, "/O=Spambuntu/CN=passerelle", f"subjectAltName=DNS:{server_name}\nextendedKeyUsage=serverAuth", directory))
    gid = -1
    with contextlib.suppress(KeyError, ImportError):
        import grp
        gid = grp.getgrnam(group).gr_gid
    for path in (directory, *files):
        with contextlib.suppress(PermissionError):
            os.chown(path, 0, gid)
        os.chmod(path, 0o750 if path == directory else 0o640)
    return created


def verify(directory: Path = DIRECTORY) -> None:
    """Ces quatre fichiers forment-ils une autorité utilisable ? PkiError sinon (sauvegarde abîmée ou incomplète)."""
    try:
        for name in ("ca", "passerelle"):
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(directory / f"{name}.crt", directory / f"{name}.key", password="")        # la clé va avec le certificat
        _openssl("verify", "-CAfile", str(directory / "ca.crt"), "-verify_hostname", SERVER_NAME, str(directory / "passerelle.crt"))
    except (OSError, ssl.SSLError, PkiError):
        raise PkiError("L'autorité des workers est incomplète ou incohérente") from None


def verify_relay(key: Path) -> None:
    """Clé qui signe les versions transmises aux workers, venue d'une sauvegarde."""
    try:
        if b"ED25519" not in _openssl("pkey", "-in", str(key), "-passin", "pass:", "-noout", "-text"):
            raise PkiError
    except PkiError:
        raise PkiError("La clé qui signe les versions transmises aux workers est illisible") from None


def signing_key(path: Path) -> bytes:
    """Clé Ed25519 de root : elle signe les versions transmises aux autres machines et les ordres aux nœuds Boîtes. Créée si elle manque ; renvoie
    sa partie publique (PEM)."""
    if not path.is_file():
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent)                 # 0600
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(_openssl("genpkey", "-algorithm", "ED25519"))
                fh.flush()
                os.fsync(fh.fileno())
            with contextlib.suppress(FileExistsError):              # deux programmes à la fois : la première clé posée reste
                os.link(tmp, path)
        finally:
            os.unlink(tmp)
    return _openssl("pkey", "-in", str(path), "-pubout")


def sign_text(key: Path, text: bytes) -> str:
    """Signature Ed25519 en base64 : même texte, même signature. openssl ne signe en Ed25519 que ce qui est dans un fichier : celui-ci n'existe
    qu'en mémoire, car un ordre peut porter l'empreinte d'un mot de passe."""
    with open(os.memfd_create("spambuntu-signe"), "wb") as source:
        source.write(text)
        source.flush()
        return base64.b64encode(_openssl("pkeyutl", "-sign", "-rawin", "-inkey", str(key), "-in", f"/proc/{os.getpid()}/fd/{source.fileno()}")).decode("ascii")


def verify_text(public: Path, text: bytes, signature: str) -> bool:
    with tempfile.TemporaryDirectory(prefix="spambuntu-signe-") as tmp:
        source, sig = Path(tmp) / "s", Path(tmp) / "s.sig"
        source.write_bytes(text)
        try:
            sig.write_bytes(base64.b64decode(signature, validate=True))
            return b"Verified" in _openssl("pkeyutl", "-verify", "-pubin", "-inkey", str(public), "-rawin", "-in", str(source), "-sigfile", str(sig))
        except (PkiError, ValueError):
            return False


def sign_as(key: Path, text: bytes) -> str:
    """Signature (base64) d'une machine appairée, avec la clé de son certificat (P-256)."""
    with tempfile.TemporaryDirectory(prefix="spambuntu-signe-") as tmp:
        source, signature = Path(tmp) / "s", Path(tmp) / "s.sig"
        source.write_bytes(text)
        _openssl("dgst", "-sha256", "-sign", str(key), "-out", str(signature), str(source))
        return base64.b64encode(signature.read_bytes()).decode("ascii")


def verify_as(certificate: bytes, mark: str, text: bytes, signature: str) -> bool:
    """`text` est-il signé par la machine dont le certificat (DER) a l'empreinte `mark`, retenue à l'appairage ?"""
    if hashlib.sha256(certificate).hexdigest() != mark:
        return False
    with tempfile.TemporaryDirectory(prefix="spambuntu-signe-") as tmp:
        source, sig, public = (Path(tmp) / n for n in ("s", "s.sig", "s.pub"))
        source.write_bytes(text)
        try:
            sig.write_bytes(base64.b64decode(signature, validate=True))
            public.write_bytes(_openssl("x509", "-inform", "DER", "-noout", "-pubkey", stdin=certificate))
            _openssl("dgst", "-sha256", "-verify", str(public), "-signature", str(sig), str(source))
            return True
        except (PkiError, ValueError):
            return False


def sign(public_key: bytes, subject: str, extensions: str, directory: Path = DIRECTORY) -> bytes:
    """Certificat (PEM) pour une clé publique ; sujet et extensions choisis ici, jamais par le demandeur."""
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "pub.pem").write_bytes(public_key)
        (Path(tmp) / "ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n" + extensions + "\n", encoding="ascii")
        return _openssl("x509", "-new", "-force_pubkey", f"{tmp}/pub.pem", "-subj", subject, "-CA", str(directory / "ca.crt"), "-CAkey", str(directory / "ca.key"),
                        "-set_serial", "0x" + secrets.token_hex(16).lstrip("0"), "-days", DAYS, "-extfile", f"{tmp}/ext")


def sign_request(csr: bytes, directory: Path = DIRECTORY, prefix: str = "worker") -> bytes:
    """Certificat client d'un worker (ou d'un nœud Boîtes) à partir de sa demande (seule sa clé publique est reprise, après contrôle de sa signature)."""
    if len(csr) > 4096 or not re.fullmatch(rb"\s*-----BEGIN CERTIFICATE REQUEST-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE REQUEST-----\s*", csr):
        raise PkiError("Demande de certificat invalide")
    public = _openssl("req", "-verify", "-noout", "-pubkey", stdin=csr)
    text = _openssl("pkey", "-pubin", "-noout", "-text", stdin=public)
    if b"prime256v1" not in text:
        raise PkiError("Type de clé refusé")
    return sign(public, f"/O=Spambuntu/CN={prefix}-" + secrets.token_hex(4), "extendedKeyUsage=clientAuth", directory)


def new_request(key: Path) -> bytes:
    return _openssl("req", "-new", "-key", str(key), "-subj", "/CN=worker")


# --------------------------------------------------------------------------- code d'appairage

def _encode(value: int, count: int) -> str:
    return "".join(ALPHABET[value >> (5 * i) & 31] for i in reversed(range(count)))


def relay_key(directory: Path = DIRECTORY) -> bytes:
    """Clé publique qui vérifie les versions transmises aux autres machines, et les ordres aux nœuds Boîtes. Écrite par root ; vide si la passerelle
    n'en a pas encore."""
    try:
        return (directory / "relay.pub").read_bytes()
    except FileNotFoundError:
        return b""


def ca_mark(ca_fingerprint: str, relay: bytes = b"") -> str:
    """Marque de l'autorité et de la clé de signature des versions (`relay`, PEM ; vide : passerelle qui n'en a pas)."""
    if relay:
        ca_fingerprint = hashlib.sha256(bytes.fromhex(ca_fingerprint) + hashlib.sha256(relay).digest()).hexdigest()
    return _encode(int(ca_fingerprint, 16) >> (256 - 5 * CA_CHARS), CA_CHARS)


def new_code(ca_fingerprint: str, relay: bytes = b"") -> tuple:
    """(code affiché, secret)."""
    secret = _encode(secrets.randbits(5 * SECRET_CHARS), SECRET_CHARS)
    text = secret + ca_mark(ca_fingerprint, relay)
    return "-".join(text[i: i + 4] for i in range(0, len(text), 4)), secret


def read_code(code: str) -> tuple:
    """(secret, marque de l'autorité). Tolère minuscules, espaces, et les confusions I/L/O."""
    text = re.sub(r"[\s-]", "", code).upper().translate(str.maketrans("ILO", "110"))
    if len(text) != SECRET_CHARS + CA_CHARS or set(text) - set(ALPHABET):
        raise PkiError(f"Code d'appairage mal recopié ({SECRET_CHARS + CA_CHARS} caractères attendus)")
    return text[:SECRET_CHARS], text[SECRET_CHARS:]
