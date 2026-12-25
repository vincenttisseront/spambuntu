"""Certificats TLS de l'appliance : lecture, contrôle de la chaîne et de la clé, demande de signature.

Utilisé par la section « tls » (validation, rendu), la commande spambuntu-smtpctl et la console. Les fonctions ne
lisent que ce qu'on leur donne ; une erreur lève CertError avec un message destiné à l'administrateur."""
from __future__ import annotations

import datetime
import ipaddress
import re
import warnings
from pathlib import Path

MAX_PEM = 64 * 1024
MAX_CHAIN = 10
SYSTEM_CA = Path("/etc/ssl/certs/ca-certificates.crt")
PEM_CERT = re.compile(r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----")
# « [ ] » : la construction des versions refuse tout fichier où figure l'en-tête exact d'une clé.
PEM_KEY = re.compile(r"-----BEGIN (?:RSA |EC |ENCRYPTED )?PRIVATE[ ]KEY-----[A-Za-z0-9+/=\s:,-]+?-----END (?:RSA |EC |ENCRYPTED )?PRIVATE[ ]KEY-----")


class CertError(Exception):
    """Certificat ou clé refusé (message destiné à l'administrateur)."""


def _x509():
    try:
        from cryptography import x509
    except ImportError:
        raise CertError("Le paquet python3-cryptography n'est pas installé") from None
    return x509


def load_chain(text) -> list:
    """Certificats d'un texte PEM, dans l'ordre du texte."""
    if not isinstance(text, str) or len(text) > MAX_PEM:
        raise CertError("Certificat : texte PEM de 64 Ko au plus attendu")
    x509, out = _x509(), []
    for block in PEM_CERT.findall(text)[:MAX_CHAIN + 1]:
        try:
            out.append(x509.load_pem_x509_certificate(block.encode()))
        except ValueError:
            raise CertError("Certificat illisible : vérifiez que le fichier est complet") from None
    if not out:
        raise CertError("Aucun certificat au format PEM (« -----BEGIN CERTIFICATE----- ») dans ce fichier")
    if len(out) > MAX_CHAIN:
        raise CertError(f"Plus de {MAX_CHAIN} certificats dans la chaîne")
    return out


def load_key(text):
    """Clé privée PEM non chiffrée, RSA (2048 bits au moins) ou EC."""
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    if not isinstance(text, str) or len(text) > MAX_PEM:
        raise CertError("Clé privée : texte PEM de 64 Ko au plus attendu")
    found = PEM_KEY.search(text)
    if not found:
        raise CertError("Aucune clé privée au format PEM dans ce fichier")
    try:
        key = load_pem_private_key(found.group(0).encode(), password=None)
    except TypeError:
        raise CertError("La clé privée est protégée par un mot de passe : déchiffrez-la d'abord (openssl pkey -in cle.pem -out cle-claire.pem)") from None
    except ValueError:
        raise CertError("Clé privée illisible") from None
    if isinstance(key, rsa.RSAPrivateKey) and key.key_size >= 2048 or isinstance(key, ec.EllipticCurvePrivateKey):
        return key
    raise CertError("Clé privée refusée : RSA de 2048 bits au moins, ou courbe elliptique")


def _public(obj) -> bytes:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return obj.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def matches(cert, key) -> bool:
    return _public(cert) == _public(key)


def pem(chain: list) -> str:
    from cryptography.hazmat.primitives.serialization import Encoding
    return "".join(c.public_bytes(Encoding.PEM).decode() for c in chain)


def key_pem(key) -> str:
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
    return key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()


def order_chain(chain: list) -> list:
    """Remet la chaîne dans l'ordre (serveur, intermédiaires, racine) ; les certificats étrangers à la chaîne sont refusés."""
    leaves = [c for c in chain if not any(o is not c and o.issuer == c.subject and o.subject != o.issuer for o in chain)]
    ends = [c for c in leaves if c.subject != c.issuer] or leaves
    if len(ends) != 1:
        raise CertError("La chaîne contient des certificats sans lien entre eux : gardez le certificat du serveur et ses intermédiaires")
    out, left = [ends[0]], [c for c in chain if c is not ends[0]]
    while left:
        current = out[-1]
        parent = next((c for c in left if c.subject == current.issuer), None)
        if parent is None or current.subject == current.issuer:
            raise CertError("La chaîne contient un certificat qui ne signe pas le précédent")
        try:
            current.verify_directly_issued_by(parent)
        except Exception:                                # InvalidSignature, ValueError, TypeError : signature qui ne correspond pas
            raise CertError("La chaîne est incohérente : un certificat n'est pas signé par le suivant") from None
        out.append(parent)
        left = [c for c in left if c is not parent]
    return out


def names_of(cert) -> list:
    """Noms couverts : noms alternatifs, sinon nom commun."""
    x509 = _x509()
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = [str(n) for n in [*san.get_values_for_type(x509.DNSName), *san.get_values_for_type(x509.IPAddress)]]
    except (x509.ExtensionNotFound, ValueError):
        names = []
    return names or [str(a.value) for a in cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)]


def covers(cert, host: str) -> bool:
    host = host.lower().rstrip(".")
    return any(n.lower() == host or (n.startswith("*.") and "." in host and host.split(".", 1)[1] == n[2:].lower()) for n in names_of(cert))


def not_after(cert) -> datetime.datetime:
    if hasattr(cert, "not_valid_after_utc"):
        return cert.not_valid_after_utc
    return cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)


def not_before(cert) -> datetime.datetime:
    if hasattr(cert, "not_valid_before_utc"):
        return cert.not_valid_before_utc
    return cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)


def _known_issuer(cert, bundle: Path) -> bool:
    """L'émetteur est-il une autorité du système ? (comparaison des sujets, puis de la signature)"""
    x509 = _x509()
    try:
        text = bundle.read_text(encoding="ascii", errors="replace")
    except OSError:
        return False
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")                  # d'anciennes racines ont un numéro de série que la bibliothèque signale
        for block in PEM_CERT.findall(text):
            try:
                root = x509.load_pem_x509_certificate(block.encode())
                if root.subject == cert.issuer:
                    cert.verify_directly_issued_by(root)
                    return True
            except Exception:                            # autorité au format inhabituel : on passe à la suivante
                continue
    return False


def describe(text: str, host: str = "", now: datetime.datetime | None = None, bundle: Path = SYSTEM_CA) -> dict:
    """Résumé affichable d'un certificat (avec sa chaîne)."""
    from cryptography.hazmat.primitives import hashes
    chain = load_chain(text)
    cert, now = chain[0], now or datetime.datetime.now(datetime.timezone.utc)
    end = not_after(cert)
    self_signed = cert.subject == cert.issuer
    last = chain[-1]
    trusted = not self_signed and (_known_issuer(last, bundle) or (last.subject == last.issuer and len(chain) > 1 and _known_issuer(chain[-2], bundle)))
    return {"subject": cert.subject.rfc4514_string()[:300], "issuer": cert.issuer.rfc4514_string()[:300], "names": names_of(cert)[:50],
            "not_after": int(end.timestamp()), "days_left": (end - now).days, "expired": end < now, "early": not_before(cert) > now,
            "self_signed": self_signed, "trusted": trusted, "covers_host": covers(cert, host) if host else None,
            "serial": f"{cert.serial_number:x}"[:60], "sha256": cert.fingerprint(hashes.SHA256()).hex(),
            "chain": [c.subject.rfc4514_string()[:200] for c in chain[1:]]}


def check_pair(cert_text: str, key_text: str = "", importing: bool = False) -> tuple:
    """Contrôle un certificat (et sa clé) ; renvoie (chaîne PEM ordonnée, clé PEM ou ""). `importing` refuse aussi un certificat
    expiré : un certificat déjà en place qui expire ne doit pas empêcher d'appliquer les autres réglages."""
    chain = order_chain(load_chain(cert_text))
    if importing and not_after(chain[0]) < datetime.datetime.now(datetime.timezone.utc):
        raise CertError(f"Ce certificat a expiré le {not_after(chain[0]).strftime('%d/%m/%Y')}")
    if not key_text:
        return pem(chain), ""
    key = load_key(key_text)
    if not matches(chain[0], key):
        raise CertError("La clé privée ne correspond pas à ce certificat")
    return pem(chain), key_pem(key)


def self_signed(host: str, days: int = 3650) -> tuple:
    """(certificat, clé) auto-signés pour `host`."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    x509 = _x509()
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, host[:64])])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(hours=1)).not_valid_after(now + datetime.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False).sign(key, hashes.SHA256()))
    return pem([cert]), key_pem(key)


def make_csr(names: list, organization: str = "", country: str = "", kind: str = "ec") -> tuple:
    """(demande de signature, clé) ; le premier nom est le nom commun."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    x509 = _x509()
    if not names:
        raise CertError("Indiquez au moins un nom d'hôte")
    key = ec.generate_private_key(ec.SECP256R1()) if kind == "ec" else rsa.generate_private_key(public_exponent=65537, key_size=3072)
    attributes = [x509.NameAttribute(x509.NameOID.COMMON_NAME, names[0][:64])]
    if organization:
        attributes.append(x509.NameAttribute(x509.NameOID.ORGANIZATION_NAME, organization[:64]))
    if country:
        attributes.append(x509.NameAttribute(x509.NameOID.COUNTRY_NAME, country))
    alternatives = []
    for name in names:
        try:
            alternatives.append(x509.IPAddress(ipaddress.ip_address(name)))
        except ValueError:
            alternatives.append(x509.DNSName(name))
    csr = (x509.CertificateSigningRequestBuilder().subject_name(x509.Name(attributes))
           .add_extension(x509.SubjectAlternativeName(alternatives), critical=False).sign(key, hashes.SHA256()))
    return csr.public_bytes(serialization.Encoding.PEM).decode(), key_pem(key)
