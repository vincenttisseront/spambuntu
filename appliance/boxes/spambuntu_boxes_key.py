"""Clé de secours des sauvegardes du nœud Boîtes : chiffrement par « age » (paquet Ubuntu) et authentification du manifeste.

La clé de secours est une identité age (AGE-SECRET-KEY-1…, 256 bits aléatoires). Elle sert à deux choses :
  * age chiffre l'archive et la base pour elle, et elle seule les déchiffre (même à la main : « age -d -i cle fichier.age ») ;
  * une clé HMAC-SHA256 en est dérivée et scelle le manifeste, qui porte l'empreinte des fichiers chiffrés. age seul ne dit pas QUI
    a chiffré : sans ce sceau, celui qui écrit sur le partage pourrait y déposer une sauvegarde de sa fabrication.

Le nœud garde la clé (root, 0600) pour sauvegarder et restaurer sans personne. Elle n'entre jamais dans une sauvegarde : si le
nœud est perdu, seule la copie de l'administrateur ouvre encore les sauvegardes. Une clé neuve ne sert donc qu'après confirmation :
l'administrateur en recopie la fin, preuve qu'il l'a sous les yeux ailleurs que dans la console.
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import re
import subprocess
import threading
from pathlib import Path

SECRETS = Path("/etc/spambuntu/secrets")
ACTIVE, PENDING = "backup.key", "backup-attente.key"
KEY_FILE_RE = re.compile(r"backup(-attente|-ancienne-[0-9a-f]{12})?\.key")
IDENTITY_RE = re.compile(r"AGE-SECRET-KEY-1[02-9AC-HJ-NP-Z]{58}")
TAIL = 8                    # caractères à recopier pour confirmer
CHUNK = 1024 * 1024
AGE_MISSING = "le programme « age » n'est pas installé (paquet Ubuntu « age ») : ni chiffrement ni déchiffrement possible"


class BackupError(Exception):
    """Opération impossible (message destiné à l'administrateur)."""


def parse_identity(text: str) -> str:
    """Clé saisie, ou lue dans un fichier où l'administrateur a pu garder aussi l'avertissement qui l'accompagne."""
    text = str(text)[:8192].upper()
    lines = [re.sub(r"\s+", "", line) for line in text.splitlines()]
    found = [line for line in lines if IDENTITY_RE.fullmatch(line)] or [v for v in ("".join(lines),) if IDENTITY_RE.fullmatch(v)]
    if len(set(found)) != 1:
        raise BackupError("clé de secours invalide : elle commence par AGE-SECRET-KEY-1 et compte 74 caractères")
    return found[0]


def key_id(identity: str) -> str:
    """Nom public de la clé, écrit dans les sauvegardes : ne révèle rien de la clé."""
    return hmac.new(identity.encode(), b"spambuntu-boites identifiant", hashlib.sha256).hexdigest()[:12]


def seal(identity: str, data: bytes) -> str:
    key = hmac.new(identity.encode(), b"spambuntu-boites manifeste v1", hashlib.sha256).digest()
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def generate() -> str:
    try:
        res = subprocess.run(["age-keygen"], capture_output=True, text=True, timeout=30, check=False)
    except FileNotFoundError:
        raise BackupError(AGE_MISSING) from None
    if res.returncode != 0:
        raise BackupError("age-keygen a échoué")
    return parse_identity(res.stdout)


class Keyring:
    """Clés gardées par le nœud. L'ancienne clé reste après un remplacement : les sauvegardes d'avant en dépendent."""

    def __init__(self, folder: Path = SECRETS):
        self.folder = Path(folder)

    def _read(self, name: str) -> str | None:
        try:
            return parse_identity((self.folder / name).read_text(encoding="ascii"))
        except FileNotFoundError:
            return None
        except (OSError, ValueError, BackupError):
            raise BackupError(f"{self.folder / name} illisible : la sauvegarde ne peut pas être chiffrée") from None

    def _write(self, name: str, identity: str) -> None:
        self.folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = self.folder / f".{name}.tmp"
        tmp.unlink(missing_ok=True)
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "w") as fh:
            fh.write(identity + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.folder / name)

    def active(self) -> str | None:
        return self._read(ACTIVE)

    def pending(self) -> str | None:
        return self._read(PENDING)

    def find(self, ident: str) -> str | None:
        if not self.folder.is_dir():
            return None
        for path in sorted(self.folder.iterdir()):
            if KEY_FILE_RE.fullmatch(path.name) and path.name != PENDING:
                identity = self._read(path.name)
                if identity and key_id(identity) == ident:
                    return identity
        return None

    def create(self) -> str:
        """Nouvelle clé en attente : elle ne chiffre rien avant d'être confirmée."""
        identity = generate()
        self._write(PENDING, identity)
        return identity

    def confirm(self, tail: str) -> str:
        identity = self.pending()
        if identity is None:
            raise BackupError("aucune clé n'attend de confirmation")
        given = re.sub(r"\s+", "", str(tail)[:200]).upper()
        if len(given) < TAIL or not hmac.compare_digest(identity[-len(given):].encode(), given.encode("ascii", "replace")):
            raise BackupError(f"ces caractères ne sont pas les {TAIL} derniers de la clé : reprenez votre copie")
        self.install(identity)
        return identity

    def install(self, identity: str) -> None:
        """Rend cette clé active ; la précédente est gardée pour lire les sauvegardes déjà faites."""
        current = self.active()
        if current and current != identity:
            self._write(f"backup-ancienne-{key_id(current)}.key", current)
        self._write(ACTIVE, identity)
        (self.folder / PENDING).unlink(missing_ok=True)

    def disable(self) -> None:
        current = self.active()
        if current:
            self._write(f"backup-ancienne-{key_id(current)}.key", current)
            (self.folder / ACTIVE).unlink()


@contextlib.contextmanager
def _identity_file(identity: str):
    """La clé ne passe ni par un argument ni par un fichier sur disque."""
    fd = os.memfd_create("cle")
    try:
        os.write(fd, identity.encode() + b"\n")
        yield fd
    finally:
        os.close(fd)


def _start(args: list, identity: str, **kw) -> subprocess.Popen:
    with _identity_file(identity) as fd:
        try:
            proc = subprocess.Popen(["age", *args, "-i", f"/proc/self/fd/{fd}"], pass_fds=(fd,), stderr=subprocess.PIPE, **kw)
        except FileNotFoundError:
            raise BackupError(AGE_MISSING) from None
    return proc         # le fils garde sa propre copie du descripteur


@contextlib.contextmanager
def encrypting(identity: str, out):
    """Flux d'écriture dont le contenu arrive chiffré dans le fichier `out`."""
    proc = _start(["-e"], identity, stdin=subprocess.PIPE, stdout=out)
    try:
        yield proc.stdin
        proc.stdin.close()
        if proc.wait(600) != 0:
            raise BackupError("le chiffrement a échoué : " + _reason(proc))
    except BrokenPipeError:
        raise BackupError("le chiffrement s'est arrêté : " + _reason(proc)) from None
    finally:
        _close(proc)


def _reason(proc) -> str:
    with contextlib.suppress(subprocess.TimeoutExpired):
        proc.wait(10)
    text = (proc.stderr.read(2000) if proc.poll() is not None else b"").decode("utf-8", "replace")
    return ((text.strip().splitlines() or ["erreur inconnue"])[0])[:200]


def _close(proc) -> None:
    if proc.poll() is None:
        proc.kill()
        proc.wait()
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            with contextlib.suppress(OSError):
                stream.close()


class Decrypting:
    """Lecture d'un fichier chiffré. `source` (HashReader) voit passer chaque octet chiffré : son empreinte, scellée par le manifeste, est
    contrôlée par `finish`. Rien de ce qui a été lu ne doit servir avant."""

    def __init__(self, identity: str, source):
        self.proc = _start(["-d"], identity, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.source, self.error = source, None
        self.thread = threading.Thread(target=self._pump, daemon=True)
        self.thread.start()

    def _pump(self) -> None:
        try:
            while data := self.source.read(CHUNK):
                self.proc.stdin.write(data)
        except (OSError, ValueError) as exc:        # age s'est arrêté (fichier abîmé), ou le partage a disparu
            self.error = exc
        finally:
            with contextlib.suppress(OSError):
                self.proc.stdin.close()

    def read(self, n: int = -1) -> bytes:
        return self.proc.stdout.read(n)

    def finish(self) -> None:
        while self.proc.stdout.read(CHUNK):
            pass
        self.thread.join()
        if self.proc.wait(60) != 0 or self.error:
            raise BackupError("déchiffrement impossible : fichier abîmé ou falsifié")

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
        self.thread.join()
        _close(self.proc)
