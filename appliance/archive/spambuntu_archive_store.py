"""Archive du courrier : format sur disque, écriture en ajout seul, lecture et contrôle. Partagé par le service d'écriture et l'outil root.

  /var/lib/spambuntu/archive/segments/20261226-001/      un segment par jour (et par démarrage du service)
      key.json       clé du segment, chiffrée pour la clé publique de l'archive : le service qui écrit ne peut pas relire les segments fermés
      chain.jsonl    une ligne par événement, sans donnée personnelle ; n, t (heure de la machine), k (genre), p (empreinte précédente), h
      meta.idx       « identifiant base64 » : enveloppe, objet, empreinte du message ; chiffré
      d/ab/<id>.bin  message tel que reçu par la passerelle, compressé et chiffré (AES-256-GCM)

Chaque ligne de la chaîne porte l'empreinte de la précédente, d'un segment à l'autre : modifier, retirer ou insérer une ligne rompt la suite. Pour un
message (k = msg), elle engage `d` (fichier chiffré), `e` (ligne chiffrée de meta.idx) et `m` (métadonnées en clair, qui contiennent l'empreinte du message
et un sel aléatoire). `m` se vérifie donc hors de l'appliance à partir d'un export, sans rien révéler à qui n'a que la chaîne.
Un message effacé à son échéance y laisse sa ligne ; l'effacement est lui-même une ligne (k = purge). Un trou aussi (k = gap).

Limite : qui est root peut tout réécrire. Seule une empreinte déjà sortie de la machine (SIEM, horodatage par un tiers) le révèle.
"""
from __future__ import annotations

import base64
import bisect
import contextlib
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import threading
import time
import zlib
from pathlib import Path

BASE = Path("/var/lib/spambuntu/archive")
ETC = Path("/etc/spambuntu-archive")
PUBLIC_KEY, KEYS_DIR = ETC / "public.pem", ETC / "keys"
SEGMENT_RE = re.compile(r"\d{8}-\d{3,6}")
ID_RE = re.compile(r"[0-9a-f]{32}")
HASH_RE = re.compile(r"[0-9a-f]{64}")
ZERO = "0" * 64
MAGIC = b"SBA1"
MAX_BODY = 160 * 1024 * 1024
MAX_LINE = 1024 * 1024
COMPRESS_MAX = 8 * 1024 * 1024                  # au-delà, la compression retarderait le message pour peu de gain


class ArchiveError(Exception):
    """Archive illisible, pleine ou demande refusée (message destiné à l'administrateur)."""


class Full(ArchiveError):
    """Plus de place : le message n'est pas archivé, il est livré quand même."""


# --------------------------------------------------------------------------- chiffrement

def new_keys(etc: Path = ETC) -> str:
    """Crée la paire de clés si aucune n'existe. La clé privée ne sert qu'à lire : root seul. Renvoie l'identifiant de la clé en service."""
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
    public = etc / "public.pem"
    if public.is_file():
        ident = key_id(load_public(public))
        if not (etc / "keys" / f"{ident}.pem").is_file():
            raise ArchiveError(f"La clé privée de l'archive ({ident}) est absente : restaurez-la depuis une sauvegarde avant d'archiver, sinon rien ne sera lisible")
        return ident
    key = X25519PrivateKey.generate()
    ident = key_id(key.public_key())
    (etc / "keys").mkdir(parents=True, exist_ok=True, mode=0o700)
    private = etc / "keys" / f"{ident}.pem"
    fd = os.open(private, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        fh.flush()
        os.fsync(fh.fileno())
    tmp = etc / ".public.tmp"                   # la clé publique en dernier : elle n'existe jamais sans sa clé privée
    tmp.write_bytes(key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
    tmp.chmod(0o644)
    tmp.replace(public)
    return ident


def load_public(path: Path = PUBLIC_KEY):
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    try:
        key = load_pem_public_key(Path(path).read_bytes())
    except (OSError, ValueError) as exc:
        raise ArchiveError(f"Clé publique de l'archive illisible ({type(exc).__name__})") from None
    if not isinstance(key, X25519PublicKey):
        raise ArchiveError("Clé publique de l'archive : type inattendu")
    return key


def _raw(public) -> bytes:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return public.public_bytes(Encoding.Raw, PublicFormat.Raw)


def key_id(public) -> str:
    return hashlib.sha256(_raw(public)).hexdigest()[:16]


def _wrap_key(shared: bytes, ephemeral: bytes, public: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=ephemeral + public, info=b"spambuntu-archive-v1").derive(shared)


def seal(key: bytes, public, segment: str) -> dict:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    ephemeral = X25519PrivateKey.generate()
    epk = _raw(ephemeral.public_key())
    wrapped = AESGCM(_wrap_key(ephemeral.exchange(public), epk, _raw(public))).encrypt(bytes(12), key, segment.encode())     # clé à usage unique : nonce fixe
    return {"v": 1, "kid": key_id(public), "epk": epk.hex(), "key": wrapped.hex()}


def unseal(sealed: dict, segment: str, keys_dir: Path = KEYS_DIR) -> bytes:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    try:
        ident = str(sealed["kid"])
        if not re.fullmatch(r"[0-9a-f]{16}", ident):
            raise ValueError
        try:
            private = load_pem_private_key((Path(keys_dir) / f"{ident}.pem").read_bytes(), None)
        except OSError:
            raise ArchiveError(f"Clé privée {ident} absente : le segment {segment} est illisible sans elle") from None
        if not isinstance(private, X25519PrivateKey):
            raise ValueError
        epk = bytes.fromhex(sealed["epk"])
        shared = private.exchange(X25519PublicKey.from_public_bytes(epk))
        return AESGCM(_wrap_key(shared, epk, _raw(private.public_key()))).decrypt(bytes(12), bytes.fromhex(sealed["key"]), segment.encode())
    except (KeyError, ValueError, TypeError, InvalidTag):
        raise ArchiveError(f"Clé du segment {segment} illisible") from None


def encrypt(key: bytes, data: bytes, bound: str) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key).encrypt(nonce, data, bound.encode())


def decrypt(key: bytes, data: bytes, bound: str) -> bytes:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    try:
        return AESGCM(key).decrypt(data[:12], data[12:], bound.encode())
    except (InvalidTag, ValueError):
        raise ArchiveError("Contenu chiffré altéré") from None


# --------------------------------------------------------------------------- chaîne

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(entry: dict) -> bytes:
    return json.dumps({k: v for k, v in entry.items() if k != "h"}, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


def link(entry: dict) -> dict:
    return {**entry, "h": sha256(canonical(entry))}


def segments(base: Path = BASE) -> list:
    try:
        return sorted((p.name for p in (Path(base) / "segments").iterdir() if SEGMENT_RE.fullmatch(p.name)), key=lambda n: (n[:8], int(n[9:])))
    except OSError:
        return []


def read_regular(path: Path, limit: int) -> bytes:
    """Fichier ordinaire, sans suivre de lien ni rester bloqué : root lit ici un répertoire qui appartient au service."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            raise ArchiveError(f"Fichier inattendu dans l'archive : {path.name}")
        return fh.read(limit + 1)


def read_lines(path: Path):
    """Lignes complètes (octets, sans saut de ligne). La dernière, si elle est en cours d'écriture, est ignorée."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise ArchiveError(f"Fichier inattendu dans l'archive : {path.name}")
        while line := fh.readline(MAX_LINE):
            if not line.endswith(b"\n"):
                return
            yield line[:-1]


def chain(segment: str, base: Path = BASE):
    """Entrées de la chaîne d'un segment ; lève ArchiveError sur une ligne illisible."""
    for number, line in enumerate(read_lines(Path(base) / "segments" / segment / "chain.jsonl"), 1):
        try:
            entry = json.loads(line)
            if not isinstance(entry, dict) or not isinstance(entry["n"], int) or not HASH_RE.fullmatch(entry["h"]):
                raise ValueError
        except (ValueError, KeyError, TypeError, RecursionError):
            raise ArchiveError(f"Segment {segment}, ligne {number} : entrée illisible") from None
        yield entry


def ranges(numbers) -> list:
    out = []
    for n in sorted(numbers):
        if out and n == out[-1][1] + 1:
            out[-1][1] = n
        else:
            out.append([n, n])
    return out


# --------------------------------------------------------------------------- périmètre (service, et contrôle des trous)

def _person(address: str) -> tuple:
    """« Jean+x@Exemple.fr » -> (« jean@exemple.fr », « exemple.fr »)."""
    local, _, domain = str(address).strip().lower().rpartition("@")
    return f"{local.split('+', 1)[0]}@{domain}", domain


def in_scope(conf: dict, meta: dict) -> bool:
    """Ce message est-il à archiver ? Une adresse exclue ne l'empêche que si aucune autre personne concernée n'est dans le périmètre."""
    way = meta.get("dir")
    if not conf.get("enabled") or not conf.get({"in": "inbound", "out": "outbound"}.get(way, "")):
        return False
    if meta.get("action") == "quarantine" and not conf.get("quarantined"):
        return False
    hosted, excluded = set(conf.get("only") or conf.get("domains") or []), set(conf.get("exclude") or [])
    sender = meta.get("from") or ""
    if way == "out" and not sender:                             # avis de non-remise émis par vos serveurs : personne à exclure
        return True
    for address in ([sender] if way == "out" else meta.get("rcpts") or []):
        person, domain = _person(address)
        if (domain in hosted or way == "out" and not conf.get("only")) and person not in excluded and domain not in excluded:
            return True
    return False


# --------------------------------------------------------------------------- écriture (service, compte « spambuntu-archive »)

def _sync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Writer:
    """Écrit la chaîne. Une seule instance par machine (le service). Rien n'est annoncé « archivé » avant d'être sur le disque."""

    def __init__(self, base: Path = BASE, public: Path = PUBLIC_KEY):
        self.base, self.public_path = Path(base), Path(public)
        self.lock = threading.RLock()
        (self.base / "segments").mkdir(parents=True, exist_ok=True)
        self.segment, self.key, self._chain, self._meta = "", b"", None, None
        self.n, self.head, self.head_at = 0, ZERO, 0.0
        self._recover()
        self.used = self._usage()

    def _usage(self) -> int:
        total = 0
        for root, _, names in os.walk(self.base / "segments"):
            for name in names:
                try:
                    total += os.lstat(os.path.join(root, name)).st_size
                except OSError:
                    continue
        return total

    def _recover(self) -> None:
        """Reprend au dernier maillon. Une ligne coupée par un arrêt brutal n'a jamais été confirmée : elle est retirée."""
        for name in reversed(segments(self.base)):
            directory = self.base / "segments" / name
            path, last, known = directory / "chain.jsonl", None, set()
            if not path.exists():
                continue
            data = path.read_bytes()
            end = data.rfind(b"\n") + 1
            if end != len(data):
                os.truncate(path, end)
            for entry in chain(name, self.base):
                last = entry
                if entry.get("k") in ("msg", "gap"):
                    known.add(entry.get("id"))
            if last is None:
                continue
            self.n, self.head, self.head_at = last["n"], last["h"], float(last["t"])
            for orphan in (directory / "d").glob("*/*"):        # écrit, mais jamais enchaîné ni confirmé
                if orphan.name.split(".")[0] not in known:
                    orphan.unlink(missing_ok=True)
            lines = list(read_lines(directory / "meta.idx"))
            kept = [line for line in lines if line.split(b" ", 1)[0].decode("ascii", "replace") in known]
            if len(kept) != len(lines):
                self._replace_meta(directory, kept)
            return

    @staticmethod
    def _replace_meta(directory: Path, lines: list) -> None:
        tmp = directory / ".meta.tmp"
        with open(tmp, "wb") as fh:
            fh.write(b"".join(line + b"\n" for line in lines))
            fh.flush()
            os.fsync(fh.fileno())
        tmp.replace(directory / "meta.idx")

    def _open(self, now: float) -> None:
        """Nouveau segment : nouvelle clé, gardée en mémoire seulement le temps du segment."""
        day = time.strftime("%Y%m%d", time.localtime(now))
        existing = segments(self.base)
        if existing:                                            # horloge reculée : le nom des segments ne recule pas
            day = max(day, existing[-1][:8])
        number = max([int(s[9:]) for s in existing if s[:8] == day], default=0) + 1
        name = f"{day}-{number:03d}"
        public, key = load_public(self.public_path), secrets.token_bytes(32)
        directory = self.base / "segments" / name
        sealed = json.dumps(seal(key, public, name), sort_keys=True).encode()
        self.close()
        directory.mkdir(mode=0o700)
        try:
            (directory / "d").mkdir(mode=0o700)
            with open(directory / "key.json", "xb") as fh:
                fh.write(sealed)
                fh.flush()
                os.fsync(fh.fileno())
            self._chain, self._meta = open(directory / "chain.jsonl", "ab"), open(directory / "meta.idx", "ab")     # noqa: SIM115 - gardés ouverts
            _sync_dir(directory)
            _sync_dir(directory.parent)
            self.segment, self.key = name, key
            self._append("open", now, seg=name, key=sha256(sealed))
        except OSError:                                         # disque plein : un segment vide ne reste pas derrière chaque essai
            self.close()
            shutil.rmtree(directory, ignore_errors=True)
            raise

    def close(self) -> None:
        for fh in (self._chain, self._meta):
            if fh:
                fh.close()
        self._chain = self._meta = None
        self.segment, self.key = "", b""

    def ready(self, now: float) -> None:
        day = time.strftime("%Y%m%d", time.localtime(now))
        if not self.segment or self.segment[:8] < day:
            self._open(now)

    def _append(self, kind: str, now: float, **fields) -> dict:
        entry = link({"n": self.n + 1, "t": round(now, 3), "k": kind, "p": self.head, **fields})
        line = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
        size = os.fstat(self._chain.fileno()).st_size
        try:
            self._chain.write(line)
            self._chain.flush()
            os.fsync(self._chain.fileno())
        except OSError:
            path = self.base / "segments" / self.segment / "chain.jsonl"
            self._close_quietly()
            with contextlib.suppress(OSError):
                os.truncate(path, size)                         # peut-être écrite en entier, mais jamais confirmée : son message va être retiré
            self._abandon()
            raise
        self.n, self.head, self.head_at = entry["n"], entry["h"], now
        return entry

    def _abandon(self) -> None:
        """Écriture interrompue (disque plein) : le segment est fermé, son éventuelle ligne incomplète retirée."""
        self._close_quietly()
        self._chain = self._meta = None
        self.segment, self.key = "", b""
        self._recover()

    def _close_quietly(self) -> None:
        for fh in (self._chain, self._meta):
            with contextlib.suppress(OSError, AttributeError):
                fh.close()

    def _write_meta(self, ident: str, meta: dict) -> dict:
        plain = json.dumps(meta, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        line = ident.encode() + b" " + base64.b64encode(encrypt(self.key, plain, f"{self.segment}|{ident}|m"))
        if len(line) >= MAX_LINE:
            raise ArchiveError("Métadonnées trop longues")
        try:
            self._meta.write(line + b"\n")
            self._meta.flush()
            os.fsync(self._meta.fileno())
        except OSError:
            self._abandon()
            raise
        self.used += len(line)
        return {"id": ident, "m": sha256(plain), "e": sha256(line)}

    def message(self, raw: bytes, meta: dict, now: float | None = None) -> dict:
        now = now or time.time()
        if len(raw) > MAX_BODY:
            raise ArchiveError("Message trop volumineux pour l'archive")
        ident = secrets.token_hex(16)
        with self.lock:
            self.ready(now)
            segment, key = self.segment, self.key
        packed = b"\x01" + zlib.compress(raw, 1) if len(raw) <= COMPRESS_MAX else b"\x00" + raw
        blob = MAGIC + encrypt(key, packed, f"{segment}|{ident}|d")
        directory = self.base / "segments" / segment / "d" / ident[:2]
        path = directory / f"{ident}.bin"
        try:
            directory.mkdir(mode=0o700, exist_ok=True)
            with open(path, "xb") as fh:
                fh.write(blob)
                fh.flush()
                os.fsync(fh.fileno())
            _sync_dir(directory)
            _sync_dir(directory.parent)
            with self.lock:
                if self.segment != segment:                     # le segment a changé pendant l'écriture : ce fichier porte l'ancienne clé
                    path.unlink(missing_ok=True)
                    return self.message(raw, meta, now)
                known = self._write_meta(ident, {**meta, "id": ident, "t": round(now, 3), "kind": "msg", "size": len(raw), "sha256": sha256(raw), "salt": secrets.token_hex(16)})
                entry = self._append("msg", now, d=sha256(blob), s=len(blob), **known)
                self.used += len(blob)
                return entry
        except BaseException:
            path.unlink(missing_ok=True)
            raise

    def gap(self, meta: dict, now: float | None = None) -> dict:
        """Message livré sans copie : la chaîne le dit, avec ce que le journal de la passerelle en sait."""
        now = now or time.time()
        with self.lock:
            self.ready(now)
            ident = secrets.token_hex(16)
            known = self._write_meta(ident, {**meta, "id": ident, "t": round(now, 3), "kind": "gap", "salt": secrets.token_hex(16)})
            return self._append("gap", now, **known)

    def note(self, kind: str, now: float | None = None, **fields) -> dict:
        now = now or time.time()
        with self.lock:
            self.ready(now)
            return self._append(kind, now, **fields)

    def purge(self, segment: str, ids: list, now: float | None = None) -> int:
        """Efface ces messages d'un segment : d'abord inscrit dans la chaîne, puis fait. Relancé, il termine un effacement interrompu."""
        if not SEGMENT_RE.fullmatch(segment) or segment not in segments(self.base) or not all(isinstance(i, str) and ID_RE.fullmatch(i) for i in ids):
            raise ArchiveError("Demande d'effacement invalide")
        wanted, directory = set(ids), self.base / "segments" / segment
        with self.lock:
            numbers = [e["n"] for e in chain(segment, self.base) if e.get("k") in ("msg", "gap") and e.get("id") in wanted]
            if not numbers:
                return 0
            self.note("purge", now, seg=segment, c=len(numbers), r=ranges(numbers))
            if segment == self.segment:                         # le journal des métadonnées va être remplacé
                self.close()
            for ident in wanted:                                # les fichiers d'abord : après un arrêt, meta.idx dit encore ce qu'il reste à effacer
                path = directory / "d" / ident[:2] / f"{ident}.bin"
                try:
                    size = path.lstat().st_size
                    path.unlink()
                    self.used -= size
                except FileNotFoundError:
                    continue
            kept = [line for line in read_lines(directory / "meta.idx") if line.split(b" ", 1)[0].decode("ascii", "replace") not in wanted]
            self._replace_meta(directory, kept)
            if not kept and segment != self.segment:            # plus rien à lire : la clé du segment part avec le reste
                (directory / "key.json").unlink(missing_ok=True)
            _sync_dir(directory)
            return len(numbers)


# --------------------------------------------------------------------------- lecture (root)

class Reader:
    def __init__(self, base: Path = BASE, keys_dir: Path = KEYS_DIR):
        self.base, self.keys_dir, self._keys = Path(base), Path(keys_dir), {}
        self._index = ("", {}, {})              # dernier segment consulté : chaîne et lignes chiffrées, par identifiant

    def key(self, segment: str) -> bytes:
        if segment not in self._keys:
            try:
                sealed = json.loads(read_regular(self.base / "segments" / segment / "key.json", 10000))
            except (OSError, ValueError):
                raise ArchiveError(f"Clé du segment {segment} absente") from None
            self._keys[segment] = unseal(sealed if isinstance(sealed, dict) else {}, segment, self.keys_dir)
        return self._keys[segment]

    def plain_metas(self, segment: str):
        """(identifiant, octets en clair, ligne chiffrée) des messages encore présents."""
        for line in read_lines(self.base / "segments" / segment / "meta.idx"):
            yield (*self.open_line(segment, line), line)

    def open_line(self, segment: str, line: bytes) -> tuple:
        ident, _, text = line.decode("ascii", "replace").partition(" ")
        try:
            if not ID_RE.fullmatch(ident):
                raise ValueError
            return ident, decrypt(self.key(segment), base64.b64decode(text, validate=True), f"{segment}|{ident}|m")
        except ValueError:
            raise ArchiveError(f"Segment {segment} : métadonnées altérées") from None

    def metas(self, segment: str):
        for _, plain, _ in self.plain_metas(segment):
            data = json.loads(plain)
            yield {**data, "seg": segment}

    def find(self, segment: str, ident: str) -> tuple:
        """(entrée de la chaîne, métadonnées en clair, message ou None). Tout est comparé à la chaîne avant d'être rendu."""
        if not SEGMENT_RE.fullmatch(segment or "") or not ID_RE.fullmatch(ident or "") or segment not in segments(self.base):
            raise ArchiveError("Ce message n'est pas dans l'archive")
        if self._index[0] != segment:
            entries: dict = {}
            for e in chain(segment, self.base):
                if e.get("k") in ("msg", "gap"):
                    if e["id"] in entries:                      # le service n'écrit jamais deux fois le même : la seconde ligne masquerait la première
                        raise ArchiveError(f"Segment {segment} : deux entrées portent le même identifiant, l'archive a été altérée")
                    entries[e["id"]] = e
            self._index = (segment, entries,
                           {line.split(b" ", 1)[0].decode("ascii", "replace"): line for line in read_lines(self.base / "segments" / segment / "meta.idx")})
        entry, line = self._index[1].get(ident), self._index[2].get(ident)
        if entry is None or line is None:
            raise ArchiveError("Ce message n'est pas dans l'archive, ou sa durée de conservation est écoulée")
        plain = self.open_line(segment, line)[1]
        if sha256(line) != entry["e"] or sha256(plain) != entry["m"] or link(entry)["h"] != entry["h"]:
            raise ArchiveError("Métadonnées différentes de la chaîne d'empreintes : ce message a été altéré")
        if entry["k"] != "msg":
            return entry, plain, None
        raw = self.body(segment, ident, entry["d"])
        if sha256(raw) != json.loads(plain).get("sha256"):
            raise ArchiveError("Message différent de son empreinte : il a été altéré")
        return entry, plain, raw

    def body(self, segment: str, ident: str, digest: str) -> bytes:
        try:
            blob = read_regular(self.base / "segments" / segment / "d" / ident[:2] / f"{ident}.bin", MAX_BODY + 1024)
        except OSError:
            raise ArchiveError("Le fichier de ce message manque dans l'archive") from None
        if sha256(blob) != digest or not blob.startswith(MAGIC):
            raise ArchiveError("Fichier différent de la chaîne d'empreintes : ce message a été altéré")
        packed = decrypt(self.key(segment), blob[len(MAGIC):], f"{segment}|{ident}|d")
        if packed[:1] == b"\x00":
            return packed[1:]
        inflater = zlib.decompressobj()
        try:
            raw = inflater.decompress(packed[1:], MAX_BODY)
        except zlib.error:
            raise ArchiveError("Contenu compressé illisible") from None
        if inflater.unconsumed_tail:
            raise ArchiveError("Contenu compressé illisible")
        return raw


def reaches(segment: str, entry: dict, anchor: dict, base: Path = BASE) -> bool:
    """La chaîne est-elle continue de cette entrée jusqu'au maillon ancré ? Sans cela, un ancrage ne dit rien de l'entrée."""
    names, previous = segments(base), None
    try:
        for name in names[names.index(segment):]:
            for e in chain(name, base):
                if e["n"] < entry["n"]:
                    continue
                if link(e)["h"] != e["h"] or (e != entry if previous is None else e["n"] != previous["n"] + 1 or e.get("p") != previous["h"]):
                    return False
                if e["n"] == anchor["n"]:
                    return e["h"] == anchor["h"]
                previous = e
    except (ArchiveError, OSError, ValueError, TypeError):
        return False
    return False


class Spans:
    """Numéros couverts par une liste d'intervalles."""

    def __init__(self, spans):
        self.low, self.high = [], []
        for low, high in sorted(spans):
            if self.high and low <= self.high[-1] + 1:
                self.high[-1] = max(self.high[-1], high)
            else:
                self.low.append(low)
                self.high.append(high)

    def __contains__(self, n: int) -> bool:
        i = bisect.bisect_right(self.low, n) - 1
        return i >= 0 and n <= self.high[i]


def verify(base: Path = BASE, anchors=(), full: bool = False, limit: int = 50, decided: dict | None = None) -> dict:
    """Contrôle de toute la chaîne, sans clé : suite des empreintes, présence et taille des fichiers (`full` : leur contenu aussi), effacements
    déclarés, empreintes déjà ancrées (`anchors` : [{"n", "h"}]). `decided` : {segment: intervalles} des effacements décidés par root ; le service qui
    écrit la chaîne ne peut alors pas en déclarer d'autres. Ne lève pas : {"ok", "errors", "messages", "gaps", "purged", "n", "h"}."""
    base = Path(base)
    errors, wanted = [], {a["n"]: a["h"] for a in anchors}
    n, head, count, gaps, purged, waiting, opened, declared = 0, ZERO, 0, 0, 0, {}, {}, {}
    total = 0

    def bad(text: str) -> None:
        nonlocal total
        total += 1
        if len(errors) < limit:
            errors.append(text)

    names = segments(base)
    for name in names:
        items = waiting.setdefault(name, {})
        try:
            for entry in chain(name, base):
                if entry["n"] != n + 1 or entry.get("p") != head:
                    bad(f"Segment {name} : la chaîne est rompue au n° {entry['n']} (le n° {n + 1} était attendu)")
                if link(entry)["h"] != entry["h"]:
                    bad(f"Segment {name} : l'entrée n° {entry['n']} a été modifiée")
                n, head = entry["n"], entry["h"]
                if n in wanted and wanted.pop(n) != head:
                    bad(f"L'entrée n° {n} n'est plus celle qui avait été ancrée : la chaîne a été réécrite")
                kind = entry.get("k")
                if kind == "open":
                    opened[str(entry.get("seg"))] = entry.get("key")
                elif kind in ("msg", "gap"):
                    if not isinstance(entry.get("id"), str) or not ID_RE.fullmatch(entry["id"]):
                        raise ArchiveError(f"Segment {name} : l'entrée n° {n} n'a pas d'identifiant")
                    if entry["id"] in items:
                        bad(f"Segment {name} : le n° {n} reprend l'identifiant du n° {items[entry['id']]['n']}, écrit deux fois")
                    else:
                        items[entry["id"]] = entry
                    count, gaps = count + (kind == "msg"), gaps + (kind == "gap")
                elif kind == "purge":
                    declared.setdefault(str(entry.get("seg")), []).extend((int(low), min(int(high), n - 1)) for low, high in entry["r"])      # jamais d'avance
        except (ArchiveError, OSError, ValueError, TypeError, KeyError) as exc:
            bad(str(exc) or f"Segment {name} illisible")
    for number in sorted(wanted):
        if number > n:
            bad(f"La fin de la chaîne manque : l'entrée n° {number}, ancrée, n'existe plus")
        else:
            bad(f"L'entrée n° {number}, ancrée, n'existe plus")
    for name in names:
        directory, spans = base / "segments" / name, Spans(declared.get(name, []))
        gone = {e["n"] for e in waiting[name].values() if e["n"] in spans}
        purged += len(gone)
        if decided is not None and gone:
            ordered = Spans(decided.get(name, []))
            for low, high in ranges(number for number in gone if number not in ordered):
                bad(f"Segment {name}, n° {low}{f' à {high}' if high > low else ''} : effacement inscrit dans la chaîne mais jamais décidé par spambuntu-archive")
        try:
            present = {line.split(b" ", 1)[0].decode("ascii", "replace"): sha256(line) for line in read_lines(directory / "meta.idx")}
        except (ArchiveError, OSError) as exc:
            bad(f"Segment {name} : {exc}")
            continue
        for ident, entry in waiting[name].items():
            if entry["n"] in gone:
                continue
            if present.get(ident) != entry.get("e"):
                bad(f"Segment {name}, n° {entry['n']} : métadonnées {'altérées' if ident in present else 'absentes, sans effacement déclaré'}")
            if entry["k"] != "msg":
                continue
            path = directory / "d" / str(ident)[:2] / f"{ident}.bin"
            try:
                if full:
                    if sha256(read_regular(path, MAX_BODY + 1024)) != entry.get("d"):
                        bad(f"Segment {name}, n° {entry['n']} : message altéré")
                elif path.lstat().st_size != entry.get("s"):
                    bad(f"Segment {name}, n° {entry['n']} : message altéré (taille différente)")
            except (OSError, ArchiveError):
                bad(f"Segment {name}, n° {entry['n']} : message absent, sans effacement déclaré")
        extra = set(present) - set(waiting[name])
        if extra and name != names[-1]:                         # dernier segment : un message peut être en cours d'écriture
            bad(f"Segment {name} : {len(extra)} entrée(s) de métadonnées inconnue(s) de la chaîne")
        if len(gone) < len(waiting[name]):
            try:
                if sha256(read_regular(directory / "key.json", 10000)) != opened.get(name):
                    bad(f"Segment {name} : clé du segment remplacée")
            except (OSError, ArchiveError):
                bad(f"Segment {name} : clé du segment absente, ses messages sont illisibles")
    return {"ok": not total, "errors": errors, "error_count": total, "messages": count, "gaps": gaps, "purged": purged, "n": n, "h": head, "full": full, "segments": len(names)}
