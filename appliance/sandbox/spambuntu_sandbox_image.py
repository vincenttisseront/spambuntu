"""Image de détonation du worker : installation, vérification, version active.

Une image est une archive produite par tools/build-sandbox-image.sh : manifest.json (sommes SHA-256 de chaque fichier),
manifest.json.sig (signature Ed25519 du manifeste par la clé des mises à jour), noyau, racine et, en option, Firecracker.

Deux contrôles : la signature, à l'installation ; puis, avant chaque usage, l'empreinte du manifeste (notée par root dans
/etc/spambuntu/sandbox/image.pin) et la somme de chaque fichier (recalculée si le fichier a bougé).
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

STORE = Path("/var/lib/spambuntu/sandbox/images")
PIN = Path("/etc/spambuntu/sandbox/image.pin")
PUBKEY = Path("/etc/spambuntu/update-pubkey.pem")
FILES = {"kernel": "vmlinux", "rootfs": "rootfs.squashfs", "packages": "packages.txt", "firecracker": "firecracker", "jailer": "jailer"}
REQUIRED = ("kernel", "rootfs")
MAX_SIZE = 3 * 1024**3
VERSION_RE = re.compile(r"[0-9]{8}-[0-9a-f]{8}")
_VERIFIED: dict = {}


class ImageError(Exception):
    """Image absente, altérée ou refusée (message pour l'administrateur du worker)."""


def sha256(path: Path) -> str:
    with open(path, "rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def read_manifest(raw: bytes) -> dict:
    try:
        data = json.loads(raw)
        if data["schema"] != 1 or not VERSION_RE.fullmatch(data["version"]):
            raise ValueError
        for key, name in FILES.items():
            entry = data.get(key)
            if entry is None and key not in REQUIRED:
                continue
            if entry["file"] != name or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]):
                raise ValueError
    except (ValueError, KeyError, TypeError):
        raise ImageError("Manifeste de l'image invalide") from None
    return data


def check_signature(manifest: bytes, signature: bytes, pubkey: Path = PUBKEY) -> bool:
    if not pubkey.is_file():
        raise ImageError(f"Clé publique absente ({pubkey}) : signature invérifiable")
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "m").write_bytes(manifest)
        (Path(tmp) / "s").write_bytes(signature)
        r = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pubkey), "-rawin", "-in", f"{tmp}/m", "-sigfile", f"{tmp}/s"],
                           capture_output=True, check=False)
    return r.returncode == 0


def verified(store: Path = STORE, pin: Path = PIN) -> tuple:
    """(répertoire de l'image active, manifeste) après contrôle. Lève ImageError."""
    directory = store / "current"
    try:
        raw = (directory / "manifest.json").read_bytes()
    except OSError:
        raise ImageError("Aucune image de détonation installée (spambuntu-sandbox image install FICHIER)") from None
    try:
        expected = pin.read_text(encoding="ascii").split()[0]
    except (OSError, IndexError):
        raise ImageError("Empreinte de l'image absente : réinstallez l'image") from None
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ImageError("Le manifeste de l'image a été modifié : réinstallez l'image")
    data, directory = read_manifest(raw), directory.resolve()
    for key, name in FILES.items():
        if key not in data:
            continue
        path = directory / name
        try:
            st = path.stat()
        except OSError:
            raise ImageError(f"Fichier manquant dans l'image : {name}") from None
        identity = (str(path), st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino)
        if _VERIFIED.get(name) == (identity, data[key]["sha256"]):
            continue
        if sha256(path) != data[key]["sha256"]:
            raise ImageError(f"Somme SHA-256 incorrecte pour {name} : image altérée ou corrompue")
        _VERIFIED[name] = (identity, data[key]["sha256"])
    return directory, data


def install(archive: Path, store: Path = STORE, pin: Path = PIN, pubkey: Path = PUBKEY, unsigned: bool = False, group: str = "spambuntu-sandbox-vm") -> dict:
    """Installe une archive d'image et l'active. Les images précédentes sont supprimées après l'activation."""
    allowed = {"manifest.json", "manifest.json.sig", *FILES.values()}
    store.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=".installation-", dir=store))
    try:
        try:
            with tarfile.open(archive, "r:") as tar:
                total = 0
                for member in tar:
                    if member.name not in allowed or not member.isreg():
                        raise ImageError(f"Contenu inattendu dans l'archive : {member.name[:60]!r}")
                    total += member.size
                    if total > MAX_SIZE:
                        raise ImageError("Archive trop volumineuse")
                    with tar.extractfile(member) as src, open(work / member.name, "wb") as dst:
                        shutil.copyfileobj(src, dst, 1 << 20)
        except (tarfile.TarError, OSError) as exc:
            raise ImageError(f"Archive illisible : {exc}") from None
        try:
            raw = (work / "manifest.json").read_bytes()
        except OSError:
            raise ImageError("Archive sans manifeste") from None
        data = read_manifest(raw)
        signature = work / "manifest.json.sig"
        if signature.is_file():
            if not check_signature(raw, signature.read_bytes(), pubkey):
                raise ImageError("Signature de l'image invalide : archive refusée")
        elif not unsigned:
            raise ImageError("Image non signée : ajoutez --unsigned si vous l'avez construite vous-même")
        for key, name in FILES.items():
            if key in data and (not (work / name).is_file() or sha256(work / name) != data[key]["sha256"]):
                raise ImageError(f"Somme SHA-256 incorrecte pour {name} : archive altérée")
            if key not in data and (work / name).exists():
                raise ImageError(f"Fichier absent du manifeste : {name}")
        for path in work.iterdir():
            os.chmod(path, 0o755 if path.name in ("firecracker", "jailer") else 0o644)
        os.chmod(work, 0o755)
        dest = store / data["version"]
        if dest.exists():
            shutil.rmtree(dest)
        os.rename(work, dest)
        pin.parent.mkdir(parents=True, exist_ok=True)
        tmp = pin.with_suffix(".tmp")
        tmp.write_text(hashlib.sha256(raw).hexdigest() + "\n", encoding="ascii")
        os.chmod(tmp, 0o644)
        link = store / ".current"
        with contextlib.suppress(FileNotFoundError):
            link.unlink()
        link.symlink_to(data["version"])
        os.replace(tmp, pin)
        os.replace(link, store / "current")
        for old in store.iterdir():
            if VERSION_RE.fullmatch(old.name) and old.name != data["version"]:
                shutil.rmtree(old, ignore_errors=True)
        return {**data, "signed": signature.name in os.listdir(dest)}
    finally:
        shutil.rmtree(work, ignore_errors=True)
