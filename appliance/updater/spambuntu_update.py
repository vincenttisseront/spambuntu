#!/usr/bin/env python3
"""Moteur de mise à jour de l'appliance Spambuntu (bibliothèque standard uniquement).

Commandes :
    check      cherche une nouvelle version et écrit le résultat (utilisateur non privilégié)
    apply      télécharge, vérifie, installe et active une version (root)
    rollback   revient à la version précédente (root)
    recover    au démarrage : termine ou annule une opération coupée par un arrêt de la machine (root)
    source     affiche ou choisit la source : versions publiées, ou branche du dépôt (root)
    relay      prépare pour les autres machines une copie signée de la version en service (root, passerelle)
    node       met cette machine à la version de sa passerelle (root, worker ou nœud Boîtes ; voir spambuntu_update_node.py)
    status     affiche l'état courant
    version    affiche la version installée

Deux sources :
  * « releases » (par défaut) : versions publiées sur GitHub, signées ;
  * « branch » : dernier commit d'une branche du dépôt configuré, pour essayer chaque modification sans publier de version.
    Ce code n'est PAS signé : sa seule garantie est la connexion HTTPS à GitHub et la protection du dépôt. Le choix demande
    un administrateur ; le dépôt lui-même ne se change qu'en root, dans update.conf. Root retrouve seul le commit de la
    branche : la console ne peut faire installer ni un autre commit, ni une pull request.

Principes de sécurité :
  * une release n'est installée que si son archive porte une signature Ed25519 valide
    (clé publique locale) : sans clé publique, la mise à jour est refusée ;
  * l'archive est extraite avec des contrôles anti-traversée de chemin ;
  * l'activation est atomique (bascule du lien symbolique « current ») ;
  * si les hooks, le redémarrage ou le contrôle de santé échouent, retour arrière automatique.
"""
from __future__ import annotations

import argparse
import configparser
import contextlib
import fcntl
import gzip
import hashlib
import http.client
import io
import json
import os
import re
import shlex
import shutil
import signal
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

DEFAULT_CONF = "/etc/spambuntu/update.conf"
USER_AGENT = "spambuntu-updater"
MAX_BUNDLE_BYTES = 1024**3
MAX_EXTRACTED_BYTES = 2 * 1024**3
API_SECONDS = 60                            # durée totale d'une réponse de l'API, quel que soit son débit
BAD_ANSWER = (KeyError, TypeError, ValueError, AttributeError, OverflowError)       # réponse JSON valide, mais pas du type attendu
UNSEEN = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff]")   # commandes, sens d'écriture inversé, UTF-16 isolé
MAX_API_BYTES = 16 * 1024**2
HOOK_SECONDS = 1800                         # paquets Ubuntu à télécharger, disque lent
MAX_CHECK_BYTES = 1024**2                   # check.json : cinquante modifications ou des notes, bornées
SOURCES = ("releases", "branch")
REQUIRED = ("install.sh", "updater/spambuntu_update.py", "hooks/pre-update.sh", "hooks/post-update.sh")
RELAY_KEY = "secrets/relay.pem"             # sous config_dir, root seul : signe la version transmise aux autres machines
RELAY_PUBS = (Path("/etc/spambuntu-sandbox/pki/relay.pub"), Path("/etc/spambuntu-nodes/pki/relay.pub"))      # pour les services qui parlent aux workers et aux nœuds Boîtes
REQUEST_MAX_AGE = 600  # secondes : une demande plus ancienne n'est plus exécutée
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}


class UpdateError(Exception):
    """Erreur attendue, message lisible destiné à l'administrateur."""


class RolledBack(UpdateError):
    """La nouvelle version a échoué après sa mise en place ; la précédente est de nouveau en service."""


# --------------------------------------------------------------------------- versions

_SEMVER = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


def normalize(text: str) -> str:
    text = text.strip()
    return text[1:] if text.startswith("v") else text


def version_key(text: str):
    """Clé de tri SemVer : une préversion est antérieure à la version finale."""
    m = _SEMVER.match(text.strip())
    if not m:
        raise ValueError(f"version invalide : {text!r}")
    major, minor, patch, pre = m.groups()
    if pre is None:
        pre_key = (1,)
    else:
        pre_key = (0, tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")))
    return (int(major), int(minor), int(patch), pre_key)


def valid_branch(name) -> bool:
    """Nom de branche simple : lettres, chiffres, point, tiret, souligné et barre oblique."""
    return (isinstance(name, str) and bool(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._/-]{0,99}", name))
            and not re.search(r"\.\.|//|/\.|\.lock(/|$)|[./]$", name))


def branch_version(base: str, when: datetime, sha: str) -> str:
    """Version donnée à un commit : après la dernière version connue du dépôt, avant la suivante, et triée par date.
    0.4.0-rc.1 -> 0.4.0-rc.1.dev.20261225191533.gf620152 ; 0.4.0 -> 0.4.1-dev.20261225191533.gf620152"""
    m = _SEMVER.match(base.strip())
    if not m:
        raise UpdateError("Le fichier VERSION de la branche est illisible")
    major, minor, patch, pre = m.groups()
    mark = f"dev.{when.astimezone(timezone.utc):%Y%m%d%H%M%S}.g{sha[:7]}"
    return f"{major}.{minor}.{patch}-{pre}.{mark}" if pre else f"{major}.{minor}.{int(patch) + 1}-{mark}"


def version_label(version: str) -> str:
    """Version telle qu'on la lit, avec celle du fichier VERSION de la branche : « 0.4.0-rc.1.dev.20261225191533.gf620152 » -> « 0.4.0-rc.1,
    modification f620152 » ; « 0.4.1-dev.20261225191533.gf620152 » -> « 0.4.0, modification f620152 »."""
    m = re.fullmatch(r"(.+?)([.-])dev\.\d{14}\.g([0-9a-f]{7})", version)
    if not m:
        return version
    base, after, commit = m.groups()
    if after == "-" and (final := re.fullmatch(r"(\d+\.\d+)\.([1-9]\d*)", base)):          # l'inverse de branch_version
        base = f"{final.group(1)}.{int(final.group(2)) - 1}"
    return f"{base}, modification {commit}"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# --------------------------------------------------------------------------- fichiers

def read_json(path: Path, default=None):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def read_console_file(path: Path, limit: int, max_age: float = 0) -> bytes:
    """Fichier déposé par la console, lu aussi par root : ordinaire et borné. Un lien, un tube ou un périphérique mis à sa place est refusé
    au lieu de bloquer le lecteur."""
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit or (max_age and time.time() - st.st_mtime > max_age):
            raise ValueError("fichier refusé")
        return fh.read(limit)


def write_json_atomic(path: Path, obj, mode: int = 0o644) -> None:
    write_bytes_atomic(path, json.dumps(obj, ensure_ascii=False, indent=2).encode("utf-8", "replace"), mode)


def write_bytes_atomic(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            os.fchmod(fh.fileno(), mode)        # sur le fichier ouvert, jamais par son nom (répertoires de la console)
            fh.flush()
            os.fsync(fh.fileno())               # sinon une coupure de courant peut laisser un fichier neuf en place, mais vide
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def set_link(link: Path, target: str) -> None:
    """Crée ou remplace un lien symbolique de façon atomique."""
    tmp = link.with_name(f".{link.name}.tmp")
    with contextlib.suppress(FileNotFoundError):
        tmp.unlink()
    tmp.symlink_to(target)
    os.replace(tmp, link)


# --------------------------------------------------------------------------- configuration

@dataclass
class Config:
    repo: str = "vincenttisseront/spambuntu"
    channel: str = "stable"
    source: str = "releases"
    branch: str = "main"
    token: str = ""
    api_base: str = "https://api.github.com"
    opt_dir: Path = Path("/opt/spambuntu")
    state_dir: Path = Path("/var/lib/spambuntu/update")
    backup_dir: Path = Path("/var/lib/spambuntu/backups")
    config_dir: Path = Path("/etc/spambuntu")
    log_file: Path = Path("/var/log/spambuntu/update.log")
    pubkey: Path = Path("/etc/spambuntu/update-pubkey.pem")
    health_url: str = "auto"
    health_timeout: int = 60
    restart_units: list = field(default_factory=lambda: ["spambuntu-webui.service"])
    keep_releases: int = 3
    systemctl: list = field(default_factory=lambda: ["systemctl"])
    allow_nonroot: bool = False

    @property
    def releases_dir(self) -> Path:
        return self.opt_dir / "releases"

    @property
    def current_link(self) -> Path:
        return self.opt_dir / "current"

    @property
    def previous_link(self) -> Path:
        return self.opt_dir / "previous"

    @property
    def user_dir(self) -> Path:
        """Répertoire inscriptible par la console web (jamais lu en confiance par root)."""
        return self.state_dir / "user"

    @property
    def relay_dir(self) -> Path:
        """Copie signée de la version en service, lue par les services des workers et des nœuds Boîtes."""
        return self.state_dir / "relay"

    @classmethod
    def load(cls, path: str | None = None) -> "Config":
        path = path or os.environ.get("SPAMBUNTU_CONF", DEFAULT_CONF)
        cp = configparser.ConfigParser(interpolation=None)
        try:
            cp.read(path, encoding="utf-8")
        except (configparser.Error, UnicodeDecodeError) as exc:
            raise UpdateError(f"{path} est illisible : {str(exc).splitlines()[0]}") from None
        sec = cp["update"] if cp.has_section("update") else {}
        cfg = cls()

        def val(key):
            v = sec.get(key)
            return v.strip() if v and v.strip() else None

        for key in ("repo", "channel", "source", "branch", "api_base", "health_url"):
            if val(key):
                setattr(cfg, key, val(key))
        for key in ("opt_dir", "state_dir", "backup_dir", "config_dir", "log_file", "pubkey"):
            if val(key):
                setattr(cfg, key, Path(val(key)))
        for key in ("health_timeout", "keep_releases"):
            if val(key):
                try:
                    setattr(cfg, key, int(val(key)))
                except ValueError:
                    raise UpdateError(f"{key} doit être un entier") from None
        if sec.get("restart_units") is not None:
            cfg.restart_units = sec.get("restart_units").replace(",", " ").split()
        if val("systemctl"):
            cfg.systemctl = shlex.split(val("systemctl"))
        cfg.allow_nonroot = (val("allow_nonroot") or "").lower() in ("1", "true", "yes")

        cfg.token = val("token") or ""
        if not cfg.token and val("token_file"):
            with contextlib.suppress(OSError):
                cfg.token = Path(val("token_file")).read_text().strip()
        cfg.token = cfg.token or os.environ.get("SPAMBUNTU_TOKEN", "")

        cfg.validate()
        return cfg

    def validate(self) -> None:
        if self.channel not in ("stable", "beta"):
            raise UpdateError("channel doit valoir « stable » ou « beta »")
        if self.source not in SOURCES:
            raise UpdateError("source doit valoir « releases » ou « branch »")
        if not valid_branch(self.branch):
            raise UpdateError("branch : nom de branche invalide")
        if not re.fullmatch(r"[\w.-]+/[\w.-]+", self.repo):
            raise UpdateError("repo doit avoir la forme « propriétaire/dépôt »")
        parsed = urllib.parse.urlparse(self.api_base)
        if parsed.scheme != "https" and not (parsed.scheme == "http" and parsed.hostname in LOOPBACK_HOSTS):
            raise UpdateError("api_base doit utiliser https")

    def resolve_health_url(self):
        """URL du contrôle de santé, ou None si désactivé."""
        url = self.health_url
        if url.lower() == "none":
            return None
        if url != "auto":
            if urllib.parse.urlparse(url).scheme not in ("http", "https"):
                raise UpdateError("health_url doit être une URL http(s)")
            return url
        bind, scheme = "127.0.0.1:8080", "http"
        try:
            for line in (self.config_dir / "webui.env").read_text().splitlines():
                m = re.match(r"\s*SPAMBUNTU_BIND\s*=\s*(\S+)", line)
                if m:
                    bind = m.group(1).strip("\"'")
                m = re.match(r"\s*SPAMBUNTU_TLS_ARGS\s*=(.*)", line)
                if m:
                    scheme = "https" if "--certfile" in m.group(1) else "http"
        except OSError:
            pass
        host, _, port = bind.rpartition(":")
        if host in ("", "0.0.0.0", "::", "[::]"):
            host = "127.0.0.1"
        return f"{scheme}://{host}:{port}/healthz"


# --------------------------------------------------------------------------- versions installées

def current_dir(cfg: Config):
    link = cfg.current_link
    return link.resolve() if link.exists() else None


def current_version(cfg: Config) -> str:
    d = current_dir(cfg)
    if d:
        with contextlib.suppress(OSError, ValueError):
            v = (d / "VERSION").read_text().strip()
            version_key(v)
            return v
    return "0.0.0"


def installed_commit(cfg: Config) -> str:
    """Commit de la version installée, écrit dans son manifeste (vide s'il est inconnu)."""
    d = current_dir(cfg)
    commit = (read_json(d / "manifest.json", None) or {}).get("commit") if d else None
    return commit if isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40}", commit) else ""


def previous_dir(cfg: Config):
    link = cfg.previous_link
    return link.resolve() if link.is_symlink() and link.exists() else None


# --------------------------------------------------------------------------- journal / progression

class Progress:
    """Écrit status.json (consulté par la console web) et le journal."""

    def __init__(self, cfg: Config, action: str, from_version: str, to_version: str):
        self.cfg = cfg
        self._last = 0.0
        self.data = {
            "action": action,
            "state": "running",
            "step": "start",
            "percent": 0,
            "message": "",
            "from": from_version,
            "to": to_version,
            "pid": os.getpid(),
            "process": _process_id(os.getpid()),
            "started_at": now_iso(),
            "finished_at": None,
        }
        self._flush()

    def _flush(self) -> None:
        self._last = time.monotonic()
        with contextlib.suppress(OSError):
            write_json_atomic(self.cfg.state_dir / "status.json", self.data)

    def log(self, message: str) -> None:
        with contextlib.suppress(OSError):              # terminal fermé en cours de route : le journal continue
            print(message, flush=True)
        with contextlib.suppress(OSError):
            self.cfg.log_file.parent.mkdir(parents=True, exist_ok=True)
            with open(self.cfg.log_file, "a", encoding="utf-8") as fh:
                fh.write(f"{now_iso()} {message}\n")

    def step(self, step: str, percent: float, message: str) -> None:
        self.data.update(step=step, percent=int(percent), message=message)
        self.log(message)
        self._flush()

    def progress(self, percent: float) -> None:
        if time.monotonic() - self._last >= 0.5:
            self.data["percent"] = int(percent)
            self._flush()

    def finish(self, state: str, message: str) -> None:
        os.sync()                               # une coupure de courant après « terminée » ne doit plus rien perdre
        self.data.update(
            state=state,
            message=message,
            finished_at=now_iso(),
            percent=100 if state == "success" else self.data["percent"],
        )
        self.log(message)
        self._flush()


def _pid_alive(pid) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _process_id(pid) -> str:
    """Identité d'un processus. Son numéro resservira, surtout après un redémarrage de la machine ; son heure de lancement, non."""
    with contextlib.suppress(OSError, IndexError):
        started = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace").rpartition(")")[2].split()[19]
        return f"{Path('/proc/sys/kernel/random/boot_id').read_text().strip()}:{started}"
    return ""


def read_status(cfg: Config):
    st = read_json(cfg.state_dir / "status.json", None)
    if not isinstance(st, dict):
        return None
    if st.get("state") == "running" and not (_pid_alive(st.get("pid")) and st.get("process") in (None, _process_id(st.get("pid")))):
        st = {**st, "state": "failed", "message": "Opération interrompue (le processus s'est arrêté)"}
        current = current_version(cfg)
        if st.get("to") == current or st.get("step") == "rollback":     # après la bascule : unités, migrations ou services pas tous faits
            st.update(incomplete=True, message=f"Opération interrompue avant la fin : la version {version_label(current)} est en service, mais son installation est "
                                               "incomplète. Revenez à la version précédente, ou installez-en une autre.")
    return st


def stop_cleanly() -> None:
    """Arrêt demandé en pleine opération (délai de systemd, extinction, Ctrl+C, terminal fermé) : c'est un échec comme un autre, donc un
    retour à la version précédente, que les signaux suivants n'interrompent pas."""
    signals = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)

    def stop(number, _frame):
        for s in signals:
            signal.signal(s, lambda *_: None)
        raise UpdateError(f"opération arrêtée par le système ({signal.Signals(number).name})")
    for s in signals:
        signal.signal(s, stop)


def log_tail(cfg: Config, lines: int = 40) -> list:
    try:
        with open(cfg.log_file, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - 65536))
            data = fh.read().decode("utf-8", errors="replace")
    except OSError:
        return []
    return data.splitlines()[-lines:]


# --------------------------------------------------------------------------- réseau / GitHub

class _DropAuthOnCrossHostRedirect(urllib.request.HTTPRedirectHandler):
    """Ne transmet jamais le jeton à un autre hôte (ex. stockage des assets GitHub)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if req.full_url.startswith("https:") and not newurl.startswith("https:"):
            raise urllib.error.URLError("redirection vers une adresse non chiffrée")
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urllib.parse.urlparse(newurl).netloc != urllib.parse.urlparse(req.full_url).netloc:
            new.headers.pop("Authorization", None)
        return new


_OPENER = urllib.request.build_opener(_DropAuthOnCrossHostRedirect())
# Adresses de boucle locale uniquement (contrôle de santé de la console) : pas de proxy, et le certificat
# auto-signé de la console est accepté. Aucune vérification n'est relâchée pour un autre hôte.
_LOCAL_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    urllib.request.HTTPSHandler(context=ssl._create_unverified_context()),  # noqa: S323
    _DropAuthOnCrossHostRedirect(),
)


def _opener_for(url: str):
    host = urllib.parse.urlparse(url).hostname
    return _LOCAL_OPENER if host in LOOPBACK_HOSTS else _OPENER


def http_open(cfg: Config, url: str, accept: str = "application/vnd.github+json", missing: str = ""):
    headers = {"User-Agent": USER_AGENT, "Accept": accept, "X-GitHub-Api-Version": "2022-11-28"}
    api, target = urllib.parse.urlparse(cfg.api_base), urllib.parse.urlparse(url)
    if (target.scheme, target.netloc) == (api.scheme, api.netloc):      # l'adresse d'une archive vient d'une réponse : jamais de jeton ailleurs
        if cfg.token:
            headers["Authorization"] = f"Bearer {cfg.token}"
    elif target.scheme != "https":
        raise UpdateError("GitHub a renvoyé une adresse non chiffrée : refusée")
    try:
        return _opener_for(url).open(urllib.request.Request(url, headers=headers), timeout=30)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            hint = "" if cfg.token else " (dépôt privé : renseignez un jeton en lecture dans update.conf)"
            raise UpdateError(missing or f"Dépôt ou ressource introuvable{hint}") from None
        if exc.code in (401, 403):
            raise UpdateError(f"Accès refusé par GitHub (HTTP {exc.code}) : jeton invalide ou limite d'API atteinte") from None
        raise UpdateError(f"Erreur HTTP {exc.code} lors de l'appel à GitHub") from None
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise UpdateError(f"Connexion impossible à GitHub : {getattr(exc, 'reason', exc)}") from None


def parse_release(rel: dict):
    """Transforme une release GitHub en dictionnaire exploitable, ou None si inutilisable."""
    with contextlib.suppress(*BAD_ANSWER):
        return _release(rel)
    return None


def _release(rel: dict):
    if rel.get("draft"):
        return None
    tag = str(rel.get("tag_name") or "")[:100]
    try:
        version_key(tag)
    except ValueError:
        return None
    version = normalize(tag)
    assets = {a.get("name"): a for a in rel.get("assets") or [] if isinstance(a, dict)}
    bundle = assets.get(f"spambuntu-{version}.tar.gz")
    sig = assets.get(f"spambuntu-{version}.tar.gz.sig")
    if not bundle or not sig:
        return None
    if any(a.get("state", "uploaded") != "uploaded" or not isinstance(a["url"], str) for a in (bundle, sig)):
        return None
    return {
        "version": version,
        "tag": tag,
        "name": str(rel.get("name") or tag)[:200],
        "notes": str(rel.get("body") or "")[:20_000],
        "published_at": str(rel.get("published_at") or "")[:40],
        "html_url": str(rel.get("html_url") or "")[:300],
        "prerelease": bool(rel.get("prerelease")),
        "size": int(bundle.get("size") or 0),
        "asset_url": bundle["url"],
        "sig_url": sig["url"],
    }


def find_release(cfg: Config, version: str | None = None):
    candidates = [r for r in map(parse_release, api_json(cfg, "/releases?per_page=30", list)) if r]
    if version:
        wanted = normalize(version)
        return next((r for r in candidates if r["version"] == wanted), None)
    if cfg.channel == "stable":
        candidates = [r for r in candidates if not r["prerelease"]]
    return max(candidates, key=lambda r: version_key(r["version"]), default=None)


# --------------------------------------------------------------------------- suivi d'une branche du dépôt

def api_get(cfg: Config, path: str, accept: str = "application/vnd.github+json", missing: str = "") -> bytes:
    body, deadline = bytearray(), time.monotonic() + API_SECONDS
    with http_open(cfg, f"{cfg.api_base.rstrip('/')}/repos/{cfg.repo}{path}", accept, missing) as resp:
        try:
            while chunk := resp.read1(1 << 16):
                body += chunk
                if len(body) > MAX_API_BYTES:
                    raise UpdateError("Réponse GitHub trop longue")
                if time.monotonic() > deadline:
                    raise UpdateError("GitHub répond trop lentement")
        except (OSError, http.client.HTTPException) as exc:
            raise UpdateError(f"Connexion à GitHub coupée : {exc}") from None
        if resp.length:
            raise UpdateError("Réponse GitHub incomplète")
    return bytes(body)


def api_json(cfg: Config, path: str, kind: type, missing: str = ""):
    try:
        data = json.loads(api_get(cfg, path, missing=missing))
    except (ValueError, RecursionError):
        raise UpdateError("Réponse GitHub illisible") from None
    if not isinstance(data, kind):
        raise UpdateError("Réponse GitHub inattendue")
    return data


def _commit(raw: dict) -> dict:
    """Commit tel que l'affiche la console : champs connus, bornés."""
    sha, meta = raw["sha"], raw["commit"]
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError(sha)
    when = datetime.fromisoformat(str(meta["committer"]["date"]).replace("Z", "+00:00"))
    title = (str(meta["message"]).strip().splitlines() or [""])[0]
    return {"commit": sha, "title": UNSEEN.sub(" ", title)[:200], "date": when.astimezone(timezone.utc).isoformat(timespec="seconds"),
            "author": UNSEEN.sub(" ", str((meta.get("author") or {}).get("name") or ""))[:80]}


def list_branches(cfg: Config) -> list:
    return [b["name"] for b in api_json(cfg, "/branches?per_page=100", list) if isinstance(b, dict) and valid_branch(b.get("name"))]


def find_commit(cfg: Config) -> dict:
    """Dernier commit de la branche suivie. L'adresse « /branches/ » ne connaît que les branches du dépôt : ni les pull requests, ni
    les copies faites par d'autres personnes."""
    try:
        tip = _commit(api_json(cfg, f"/branches/{urllib.parse.quote(cfg.branch, safe='')}", dict, f"Branche « {cfg.branch} » introuvable dans {cfg.repo}")["commit"])
        base = api_get(cfg, f"/contents/VERSION?ref={tip['commit']}", "application/vnd.github.raw+json").decode("ascii", "replace")[:64]
    except BAD_ANSWER:
        raise UpdateError("Réponse GitHub inattendue") from None
    version = branch_version(base, datetime.fromisoformat(tip["date"]), tip["commit"])
    return {"kind": "branch", "branch": cfg.branch, "commit": tip["commit"], "version": version, "name": tip["title"], "notes": "", "published_at": tip["date"],
            "html_url": f"https://github.com/{cfg.repo}/commit/{tip['commit']}", "prerelease": True, "size": 0,
            "asset_url": f"{cfg.api_base.rstrip('/')}/repos/{cfg.repo}/tarball/{tip['commit']}"}


def list_changes(cfg: Config, tip: str, installed: str, limit: int = 50) -> dict:
    """Modifications arrivées depuis la version installée, de la plus récente à la plus ancienne."""
    try:
        found = [_commit(c) for c in api_json(cfg, f"/commits?sha={tip}&per_page={limit}", list)]
    except BAD_ANSWER:
        raise UpdateError("Réponse GitHub inattendue") from None
    known = next((i for i, c in enumerate(found) if c["commit"] == installed), None)
    return {"commits": found if known is None else found[:known], "complete": known is not None}


def find_latest(cfg: Config, version: str | None = None):
    if cfg.source == "releases":
        return find_release(cfg, version)
    latest = find_commit(cfg)
    if version and latest["version"] != normalize(version):
        raise UpdateError("La branche a changé depuis la recherche : relancez-la, puis installez")
    return latest


def is_newer(cfg: Config, latest, current: str) -> bool:
    """Une branche se compare par son commit, pas par son numéro : revenir à un commit plus ancien est aussi une mise à jour."""
    if not isinstance(latest, dict):
        return False
    if latest.get("kind") == "branch":
        return cfg.source == "branch" and latest.get("branch") == cfg.branch and bool(latest.get("commit")) and latest["commit"] != installed_commit(cfg)
    with contextlib.suppress(ValueError, KeyError, TypeError):
        return cfg.source == "releases" and version_key(latest["version"]) > version_key(current)
    return False


def read_check(cfg: Config) -> dict:
    """Dernier résultat de recherche, avec la disponibilité recalculée par rapport à la version installée et à la source choisie."""
    try:
        data = json.loads(read_console_file(cfg.user_dir / "check.json", MAX_CHECK_BYTES))
    except (OSError, ValueError, RecursionError):
        data = None
    current = current_version(cfg)
    if not isinstance(data, dict):
        return {"checked_at": None, "current": current, "latest": None, "update_available": False, "error": None}
    latest = data.get("latest")
    if isinstance(latest, dict) and ((latest.get("kind") == "branch") != (cfg.source == "branch") or latest.get("branch", cfg.branch) != cfg.branch):
        data = {**data, "latest": None, "checked_at": None, "error": None, "changes": None}        # résultat d'une autre source
        latest = None
    return {**data, "current": current, "update_available": is_newer(cfg, latest, current)}


def check(cfg: Config) -> dict:
    current = current_version(cfg)
    old = read_json(cfg.user_dir / "check.json", None)
    result = {**(old if isinstance(old, dict) else {})}
    result.update(checked_at=now_iso(), current=current, channel=cfg.channel, repo=cfg.repo, error=None)
    try:
        latest = find_latest(cfg)
        result["latest"], result["changes"] = latest, None
        result["update_available"] = is_newer(cfg, latest, current)
        if latest and latest.get("kind") == "branch" and result["update_available"]:
            result["changes"] = list_changes(cfg, latest["commit"], installed_commit(cfg))
    except UpdateError as exc:
        result["error"] = str(exc)
        result["update_available"] = False
    try:
        write_json_atomic(cfg.user_dir / "check.json", result)
    except OSError as exc:
        print(f"Avertissement : impossible d'écrire check.json ({exc})", file=sys.stderr)
    return read_check(cfg) | {"error": result["error"], "checked_at": result["checked_at"]}


# --------------------------------------------------------------------------- téléchargement / vérification

def download(cfg: Config, url: str, dest: Path, on_progress=None, expected_size: int = 0, accept: str = "application/octet-stream") -> None:
    done = 0
    with http_open(cfg, url, accept) as resp, open(dest, "wb") as out:
        total = int(resp.headers.get("Content-Length") or expected_size or 0)
        while True:
            chunk = resp.read(1 << 16)
            if not chunk:
                break
            done += len(chunk)
            if done > MAX_BUNDLE_BYTES:
                raise UpdateError("Archive anormalement volumineuse")
            out.write(chunk)
            if on_progress and total:
                on_progress(done / total)
    if expected_size and done != expected_size:
        raise UpdateError(f"Téléchargement incomplet ({done} octets reçus sur {expected_size})")


def verify_signature(cfg: Config, bundle: Path, sig: Path) -> None:
    if not cfg.pubkey.is_file():
        raise UpdateError(f"Clé publique de signature absente ({cfg.pubkey}) : mise à jour refusée")
    cmd = ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(cfg.pubkey),
           "-rawin", "-in", str(bundle), "-sigfile", str(sig)]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise UpdateError(f"Vérification de signature impossible : {exc}") from None
    if r.returncode != 0 or "Verified" not in r.stdout:
        raise UpdateError("Signature invalide : l'archive n'a pas été signée par la clé de confiance, installation refusée")


def safe_extract(archive: Path, dest: Path) -> None:
    dest.mkdir(parents=True)
    total = 0
    with tarfile.open(archive, "r:gz") as tar:
        members = tar.getmembers()
        for m in members:
            p = PurePosixPath(m.name)
            if p.is_absolute() or ".." in p.parts:
                raise UpdateError(f"Chemin dangereux dans l'archive : {m.name}")
            if m.isdev() or m.isfifo() or m.islnk():
                raise UpdateError(f"Type de fichier interdit dans l'archive : {m.name}")
            if m.issym():
                if PurePosixPath(m.linkname).is_absolute():
                    raise UpdateError(f"Lien symbolique absolu interdit : {m.name}")
                resolved = os.path.normpath(os.path.join(os.path.dirname(m.name), m.linkname))
                if resolved.startswith(".."):
                    raise UpdateError(f"Lien symbolique sortant de l'archive : {m.name}")
            total += max(m.size, 0)
            if total > MAX_EXTRACTED_BYTES:
                raise UpdateError("Archive trop volumineuse une fois extraite")
        try:
            tar.extractall(dest, members=members, filter="data")
        except TypeError:  # Python < 3.12 sans backport du paramètre filter
            tar.extractall(dest, members=members)


def read_manifest(top: Path, version: str) -> dict:
    manifest = read_json(top / "manifest.json", None)
    if not isinstance(manifest, dict):
        raise UpdateError("manifest.json manquant ou illisible dans l'archive")
    try:
        file_version = (top / "VERSION").read_text().strip()
    except OSError:
        raise UpdateError("Fichier VERSION manquant dans l'archive") from None
    if normalize(str(manifest.get("version", ""))) != version or file_version != version:
        raise UpdateError("Le contenu de l'archive ne correspond pas à la version annoncée")
    return manifest


def fetch_release(cfg: Config, p: Progress, release: dict, work: Path, staging: Path) -> Path:
    """Télécharge et vérifie une version publiée. Renvoie son répertoire, prêt à installer."""
    if not cfg.pubkey.is_file():
        raise UpdateError(f"Clé publique de signature absente ({cfg.pubkey}) : mise à jour refusée")
    target = release["version"]
    bundle = work / f"spambuntu-{target}.tar.gz"
    sig = work / f"{bundle.name}.sig"
    p.step("download", 8, f"Téléchargement de la version {target}…")
    download(cfg, release["asset_url"], bundle, lambda f: p.progress(8 + 52 * f), release["size"])
    download(cfg, release["sig_url"], sig)
    p.step("verify", 62, "Vérification de la signature…")
    verify_signature(cfg, bundle, sig)
    p.log("Signature valide")
    p.step("extract", 68, "Extraction de l'archive…")
    safe_extract(bundle, staging)
    top = staging / f"spambuntu-{target}"
    if not top.is_dir():
        raise UpdateError("Structure d'archive inattendue")
    return top


def fetch_branch(cfg: Config, p: Progress, release: dict, work: Path, staging: Path) -> Path:
    """Télécharge le code d'un commit et en fait une version installable, comme tools/build-bundle.sh."""
    target, commit = release["version"], release["commit"]
    archive = work / "source.tar.gz"
    p.step("download", 8, f"Téléchargement de la branche {release['branch']} ({commit[:7]})…")
    download(cfg, release["asset_url"], archive, lambda f: p.progress(8 + 52 * f), accept="application/vnd.github+json")
    p.step("verify", 62, "Contrôle du code reçu…")
    try:
        with tarfile.open(archive, "r:gz") as tar:
            received = tar.pax_headers.get("comment", "")          # commit écrit par « git archive »
    except (tarfile.TarError, OSError, EOFError):
        raise UpdateError("Archive illisible") from None
    if received != commit:
        raise UpdateError("GitHub a envoyé un autre commit que celui de la branche : installation refusée")
    p.log(f"Code non signé : branche {release['branch']} de {cfg.repo}, commit {commit}")
    p.step("extract", 68, "Extraction de l'archive…")
    safe_extract(archive, staging)
    tops = [d for d in staging.iterdir() if d.is_dir() and not d.is_symlink()]
    if len(tops) != 1 or not (tops[0] / "appliance").is_dir() or (tops[0] / "appliance").is_symlink():
        raise UpdateError("Cette branche ne contient pas Spambuntu (répertoire « appliance » absent)")
    min_from = "0.0.0"
    with contextlib.suppress(OSError):
        min_from = (tops[0] / "MIN_FROM_VERSION").read_text().strip() or min_from
    top = staging / f"spambuntu-{target}"
    os.rename(tops[0] / "appliance", top)
    (top / "VERSION").write_text(target + "\n")
    write_json_atomic(top / "manifest.json", {"version": target, "min_from_version": min_from, "commit": commit, "source": "branch", "branch": release["branch"]})
    for name in REQUIRED:
        if not (top / name).is_file():
            raise UpdateError(f"Fichier attendu absent de la branche : {name}")
    return top


# --------------------------------------------------------------------------- étapes d'installation

def run_hook(p: Progress, release: Path, name: str, env_extra: dict) -> None:
    script = release / "hooks" / name
    if not script.is_file():
        return
    p.log(f"Exécution du hook {name}")
    try:
        # Session à part : arrêté en route, le hook l'est avec tout ce qu'il a lancé, et ne continue pas pendant le retour arrière.
        with subprocess.Popen(["/bin/bash", str(script)], env={**os.environ, **env_extra}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, errors="replace", cwd=str(release), start_new_session=True) as r:
            try:
                stdout, stderr = r.communicate(timeout=HOOK_SECONDS)
            except BaseException:
                with contextlib.suppress(OSError):
                    os.killpg(r.pid, signal.SIGKILL)
                raise
    except subprocess.TimeoutExpired:
        raise UpdateError(f"Le hook {name} a dépassé le délai de {HOOK_SECONDS // 60} minutes") from None
    for line in (stdout + stderr).splitlines():
        p.log(f"  {line}")
    if r.returncode != 0:
        reasons = [line.partition(":")[2].strip() for line in (stdout + "\n" + stderr).splitlines() if re.match(r"\s*erreur\s*:", line, re.I)]
        p.log(f"Le hook {name} a échoué (code {r.returncode})")
        raise UpdateError(reasons[-1][:600] if reasons else f"Le hook {name} a échoué (code {r.returncode})")


def backup_config(cfg: Config, old: str, new: str) -> Path:
    cfg.backup_dir.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(cfg.backup_dir, 0o700)
    dest = cfg.backup_dir / f"config-{old}-to-{new}-{datetime.now().strftime('%Y%m%d-%H%M%S')}.tar.gz"
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh, tarfile.open(fileobj=fh, mode="w:gz") as tar:
        if cfg.config_dir.is_dir():
            tar.add(cfg.config_dir, arcname="etc-spambuntu")
    backups = sorted(cfg.backup_dir.glob("config-*.tar.gz"), key=lambda f: f.stat().st_mtime)
    for stale in backups[:-5]:
        stale.unlink(missing_ok=True)
    return dest


def restart_services(cfg: Config, p: Progress, strict: bool = True) -> None:
    for unit in cfg.restart_units:
        p.log(f"Redémarrage de {unit}")
        error = None
        try:
            r = subprocess.run([*cfg.systemctl, "restart", unit], capture_output=True, text=True, timeout=180)
            if r.returncode != 0:
                error = (r.stderr or r.stdout).strip() or f"code {r.returncode}"
        except (OSError, subprocess.TimeoutExpired) as exc:
            error = str(exc)
        if error:
            message = f"Le redémarrage de {unit} a échoué : {error}"
            if strict:
                raise UpdateError(message)
            p.log(f"AVERTISSEMENT : {message}")


def console_error(url: str, version: str) -> str:
    """Pourquoi la console locale ne répond pas dans cette version ; vide si elle répond."""
    try:
        with _opener_for(url).open(urllib.request.Request(url, headers={"User-Agent": USER_AGENT}), timeout=5) as resp:
            data = json.load(resp)
        return "" if data.get("status") == "ok" and data.get("version") == version else f"le service annonce la version {data.get('version')!r}"
    except (OSError, http.client.HTTPException, ValueError, AttributeError) as exc:
        return str(exc)


def wait_healthy(cfg: Config, p: Progress, version: str) -> None:
    url = cfg.resolve_health_url()
    if not url:
        p.log("Contrôle de santé désactivé")
        return
    deadline = time.monotonic() + cfg.health_timeout
    while True:
        last = console_error(url, version)
        if not last:
            p.log(f"Le service répond correctement en version {version}")
            return
        if time.monotonic() >= deadline:
            raise UpdateError(f"Le service ne répond pas correctement après {cfg.health_timeout} s ({last})")
        time.sleep(1.0)


def prune_releases(cfg: Config, p: Progress) -> None:
    keep = {d for d in (current_dir(cfg), previous_dir(cfg)) if d}
    dirs = []
    for d in cfg.releases_dir.iterdir():
        if d.is_dir() and not d.name.startswith("."):
            with contextlib.suppress(ValueError):
                dirs.append((version_key(d.name), d))
    spare = max(cfg.keep_releases - len(keep), 0)
    for _, d in sorted(dirs, key=lambda t: t[0], reverse=True):
        if d.resolve() in keep:
            continue
        if spare > 0:
            spare -= 1
            continue
        p.log(f"Suppression de l'ancienne version {d.name}")
        shutil.rmtree(d, ignore_errors=True)


def acquire_lock(cfg: Config):
    cfg.state_dir.mkdir(parents=True, exist_ok=True)
    fh = open(cfg.state_dir / "apply.lock", "a+")
    os.fchmod(fh.fileno(), 0o600)               # flock accepte un fichier ouvert en lecture : la console pourrait garder le verrou
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        fh.close()
        raise UpdateError("Une opération de mise à jour est déjà en cours") from None
    # Un réglage réseau à l'essai (admin/spambuntu_reseau.py) peut rendre l'ancienne adresse à tout moment, avec un programme que la mise à jour remplace.
    # Cherché une fois le verrou pris : le programme du réseau écrit essai.json, puis regarde ce verrou. L'un des deux voit toujours l'autre.
    if (cfg.state_dir.parent / "reseau" / "essai.json").exists():
        fh.close()
        raise UpdateError("Un réglage du réseau est à l'essai : confirmez-le ou attendez le retour de l'ancien, puis recommencez")
    return fh


def require_root(cfg: Config) -> None:
    if os.geteuid() != 0 and not cfg.allow_nonroot:
        raise UpdateError("Cette commande doit être exécutée en root")


def read_request(cfg: Config) -> str:
    """Lit (et consomme) la demande déposée par la console web. Seule une version SemVer stricte est acceptée."""
    path = cfg.user_dir / "apply-request.json"
    try:
        version = normalize(str(json.loads(read_console_file(path, 1024, REQUEST_MAX_AGE))["version"]))
        version_key(version)
        return version
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        raise UpdateError("Demande de mise à jour absente ou invalide") from None
    finally:
        with contextlib.suppress(OSError):
            path.unlink()


# --------------------------------------------------------------------------- retour arrière

def rollback_to(cfg: Config, p: Progress, target: Path, restore_previous, failed_dir=None, healthy=wait_healthy) -> None:
    version = (target / "VERSION").read_text().strip()
    p.step("rollback", 95, f"Retour à la version {version_label(version)}…")
    set_link(cfg.current_link, os.path.relpath(target, cfg.opt_dir))
    if restore_previous:
        set_link(cfg.previous_link, os.path.relpath(restore_previous, cfg.opt_dir))
    else:
        with contextlib.suppress(FileNotFoundError):
            cfg.previous_link.unlink()
    env = {"SPAMBUNTU_FROM": "", "SPAMBUNTU_TO": version, "SPAMBUNTU_NEW_DIR": str(target),
           "SPAMBUNTU_OLD_DIR": "", "SPAMBUNTU_ROLLBACK": "1"}
    try:
        run_hook(p, target, "post-update.sh", env)
    except UpdateError as exc:
        p.log(f"AVERTISSEMENT : {exc}")
    restart_services(cfg, p, strict=False)
    healthy(cfg, p, version)
    if failed_dir and failed_dir.exists():
        shutil.rmtree(failed_dir, ignore_errors=True)


# --------------------------------------------------------------------------- installation

def check_space(cfg: Config, size: int) -> None:
    cfg.releases_dir.mkdir(parents=True, exist_ok=True)
    needed = size * 3 + 200 * 1024 * 1024
    free = shutil.disk_usage(cfg.releases_dir).free
    if free < needed:
        raise UpdateError(f"Espace disque insuffisant ({free // 2**20} Mo libres, {needed // 2**20} Mo requis)")


@contextlib.contextmanager
def workspace(cfg: Config, target: str):
    """(répertoire de téléchargement, répertoire d'extraction pas encore créé), effacés à la fin quoi qu'il arrive."""
    work, staging = cfg.state_dir / "download", cfg.releases_dir / f".staging-{target}-{os.getpid()}"
    for stale in (work, *cfg.releases_dir.glob(".staging-*")):          # restes d'une coupure : le verrou est tenu, personne ne s'en sert
        shutil.rmtree(stale, ignore_errors=True)
    work.mkdir(parents=True)
    try:
        yield work, staging
    finally:
        for path in (staging, work):
            shutil.rmtree(path, ignore_errors=True)


def explain(exc: BaseException) -> str:
    return str(exc) if isinstance(exc, UpdateError) else f"{type(exc).__name__} : {exc}"


def install_tree(cfg: Config, p: Progress, top: Path, target: str, healthy=wait_healthy, older: bool = False) -> None:
    """Installe une version déjà vérifiée et extraite dans `top` : sauvegarde, hooks, bascule, redémarrage, contrôle de santé. Commun à la
    passerelle et aux workers. RolledBack si elle a échoué après la bascule (version précédente remise) ; toute autre erreur : rien n'a changé.
    `older` : version plus ancienne que celle en place, acceptée ; ses fichiers système sont remis tels qu'elle les avait laissés."""
    current, old_dir, prev_before = current_version(cfg), current_dir(cfg), previous_dir(cfg)
    min_from = read_manifest(top, target).get("min_from_version")
    if min_from and not older and version_key(current) < version_key(str(min_from)):
        raise UpdateError(f"Cette version exige d'abord la version {min_from} (installée : {current})")

    p.step("backup", 72, "Sauvegarde de la configuration…")
    p.log(f"Sauvegarde : {backup_config(cfg, current, target)}")
    env = {"SPAMBUNTU_FROM": current, "SPAMBUNTU_TO": target, "SPAMBUNTU_NEW_DIR": str(top),
           "SPAMBUNTU_OLD_DIR": str(old_dir or ""), "SPAMBUNTU_ROLLBACK": "1" if older else ""}
    run_hook(p, top, "pre-update.sh", env)

    p.step("install", 78, "Installation de la nouvelle version…")
    final, swapped = cfg.releases_dir / target, False
    try:
        if final.exists():
            if old_dir and final.resolve() == old_dir:
                raise UpdateError(f"La version {target} est déjà active")
            shutil.rmtree(final)
        os.rename(top, final)
        os.sync()                               # sinon une coupure de courant laisse « current » sur des fichiers encore vides
        swapped = True
        if old_dir:
            set_link(cfg.previous_link, os.path.relpath(old_dir, cfg.opt_dir))
        set_link(cfg.current_link, f"releases/{target}")

        env["SPAMBUNTU_NEW_DIR"] = str(final)
        p.step("migrate", 84, "Migrations et mise à jour des unités système…")
        run_hook(p, final, "post-update.sh", env)
        p.step("restart", 90, "Redémarrage des services…")
        restart_services(cfg, p)
        p.step("health", 94, "Contrôle de santé…")
        healthy(cfg, p, target)
        prune_releases(cfg, p)
    except Exception as exc:  # noqa: BLE001 - toute erreur doit déclencher le retour arrière
        if not (swapped and old_dir):
            raise
        message = explain(exc)
        p.log(f"ERREUR : {message}")
        try:
            rollback_to(cfg, p, old_dir, prev_before, failed_dir=final, healthy=healthy)
        except Exception as rb_exc:  # noqa: BLE001
            raise UpdateError(f"Échec ({message}) puis échec du retour arrière ({rb_exc}) : intervention manuelle requise") from None
        raise RolledBack(f"Échec de la mise à jour ({message}). Retour automatique à la version {version_label(current)}.") from None


# --------------------------------------------------------------------------- commandes

def apply_update(cfg: Config, requested: str | None = None, from_request: bool = False, force: bool = False) -> int:
    require_root(cfg)
    lock = acquire_lock(cfg)
    current = current_version(cfg)
    p = Progress(cfg, "update", current, requested or "?")
    try:
        if from_request:
            requested = read_request(cfg)
            p.data["to"] = requested
        p.step("lookup", 2, "Recherche de la version à installer…")
        release = find_latest(cfg, requested)
        if not release:
            raise UpdateError(f"Version {requested} introuvable" if requested else "Aucune version publiée")
        if from_request and cfg.source == "releases" and cfg.channel == "stable" and release["prerelease"]:
            raise UpdateError("Cette préversion n'est pas proposée sur le canal « stable »")      # le canal se choisit avec un ticket d'administrateur
        target = release["version"]
        p.data["to"] = target
        if not is_newer(cfg, release, current) and not force:
            p.finish("success", f"Déjà à jour (version {version_label(current)})")
            return 0
        if target == current:
            raise UpdateError(f"La version {version_label(target)} est déjà installée")

        p.step("preflight", 5, f"Préparation de la mise à jour {version_label(current)} → {version_label(target)}…")
        if cfg.source == "releases" and not cfg.pubkey.is_file():
            raise UpdateError(f"Clé publique de signature absente ({cfg.pubkey}) : mise à jour refusée")
        check_space(cfg, release["size"])
        with workspace(cfg, target) as (work, staging):
            install_tree(cfg, p, (fetch_branch if cfg.source == "branch" else fetch_release)(cfg, p, release, work, staging), target)
        p.finish("success", f"Mise à jour vers la version {version_label(target)} terminée")
        return 0
    except RolledBack as exc:
        p.finish("rolled_back", str(exc))
        return 1
    except Exception as exc:  # noqa: BLE001
        p.log(f"ERREUR : {explain(exc)}")
        p.finish("failed", explain(exc))
        return 1
    finally:
        lock.close()


def verify_release(cfg: Config, requested: str | None = None) -> dict:
    """Contrôle sans rien installer qu'une release publiée est utilisable par cette appliance :
    elle existe, son archive se télécharge, sa signature correspond à la clé publique installée,
    l'archive est saine et son manifeste cohérent. N'exige pas les droits root."""
    if not cfg.pubkey.is_file():
        raise UpdateError(f"Clé publique de signature absente ({cfg.pubkey}) : aucune mise à jour ne serait acceptée")
    release = find_release(cfg, requested)
    if not release:
        raise UpdateError(f"Version {requested} introuvable" if requested else "Aucune version publiée")
    version = release["version"]
    work = Path(tempfile.mkdtemp(prefix="spambuntu-verify-"))
    try:
        bundle = work / f"spambuntu-{version}.tar.gz"
        sig = work / f"{bundle.name}.sig"
        download(cfg, release["asset_url"], bundle, None, release["size"])
        download(cfg, release["sig_url"], sig)
        verify_signature(cfg, bundle, sig)
        staging = work / "extract"
        safe_extract(bundle, staging)
        top = staging / f"spambuntu-{version}"
        if not top.is_dir():
            raise UpdateError("Structure d'archive inattendue")
        manifest = read_manifest(top, version)
        for required in REQUIRED:
            if not (top / required).is_file():
                raise UpdateError(f"Fichier attendu absent de l'archive : {required}")
        current = current_version(cfg)
        min_from = manifest.get("min_from_version")
        return {
            "version": version, "current": current, "size": release["size"],
            "signature": "valide", "min_from_version": min_from,
            "installable_from_current": not min_from or version_key(current) >= version_key(str(min_from)),
            "newer_than_current": version_key(version) > version_key(current),
        }
    finally:
        shutil.rmtree(work, ignore_errors=True)


def manual_rollback(cfg: Config) -> int:
    require_root(cfg)
    lock = acquire_lock(cfg)
    try:
        cur, prev = current_dir(cfg), previous_dir(cfg)
        if not prev or not cur:
            raise UpdateError("Aucune version précédente disponible")
        prev_v = (prev / "VERSION").read_text().strip()
        p = Progress(cfg, "rollback", current_version(cfg), prev_v)
        try:
            rollback_to(cfg, p, prev, restore_previous=cur)
            p.finish("success", f"Retour à la version {version_label(prev_v)} effectué")
            return 0
        except Exception as exc:  # noqa: BLE001
            p.finish("failed", f"Échec du retour arrière : {exc}")
            return 1
    finally:
        lock.close()


def node_module():
    """updater/spambuntu_update_node.py, lié à ce module-ci même quand il est lancé comme programme."""
    sys.modules.setdefault("spambuntu_update", sys.modules[__name__])
    if str(Path(__file__).resolve().parent) not in sys.path:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
    import spambuntu_update_node
    return spambuntu_update_node


def recover(cfg: Config) -> int:
    """Au démarrage. Opération coupée après la bascule (courant, SIGKILL) : la version en service n'est pas entièrement installée. Une mise à
    jour est annulée, comme après tout autre échec ; un retour arrière est mené à son terme."""
    require_root(cfg)
    st = read_status(cfg) or {}
    if not st.get("incomplete"):
        return 0
    if st.get("action") == "node" and (node := node_module()).paired(cfg):   # version reçue de la passerelle : même reprise que celle de la minuterie
        return node.run(cfg)
    lock = acquire_lock(cfg)
    try:
        cur, prev, update = current_dir(cfg), previous_dir(cfg), st.get("action") == "update"
        switched = st.get("to") == current_version(cfg)
        if update and switched:
            target, then, failed = prev, None, cur                  # la nouvelle version s'efface
        elif update or switched:
            target, then, failed = cur, prev, None                  # le lien était déjà revenu : le reste est rejoué
        else:
            target, then, failed = prev, cur, None                  # retour arrière à peine commencé
        if not target:
            raise UpdateError("Aucune version précédente disponible")
        version = (target / "VERSION").read_text().strip()
        p = Progress(cfg, "rollback", current_version(cfg), version)
        try:
            rollback_to(cfg, p, target, restore_previous=then, failed_dir=failed)
        except Exception as exc:  # noqa: BLE001
            p.finish("failed", f"Échec du retour à la version {version_label(version)} après un arrêt de la machine : {explain(exc)}")
            return 1
        if update:
            p.finish("rolled_back", f"La machine s'est arrêtée pendant l'installation de la version {version_label(str(st.get('to')))}. "
                                    f"Retour automatique à la version {version_label(version)}.")
        else:
            p.finish("success", f"Retour à la version {version_label(version)} effectué, après un arrêt de la machine")
        return 0
    finally:
        lock.close()


# --------------------------------------------------------------------------- choix de la source

def write_source(path: Path, values: dict) -> None:
    """Remplace des réglages dans update.conf sans toucher au reste (commentaires, jeton), ni à ses droits."""
    text = path.read_text(encoding="utf-8")
    for key, value in values.items():
        line, found = f"{key} = {value}", re.compile(rf"(?mi)^{key}[ \t]*[=:].*(?:\n[ \t]+\S.*)*$")
        if found.search(text):
            text = found.sub(lambda _: line, text, count=1)
        else:
            text, count = re.subn(r"(?m)^\[update\][ \t]*$", lambda m: f"{m.group(0)}\n{line}", text, count=1)
            if not count:
                raise UpdateError(f"{path} : section [update] absente")
    parser = configparser.ConfigParser(interpolation=None)
    with contextlib.suppress(configparser.Error):
        parser.read_string(text)
    if not parser.has_section("update") or any(parser["update"].get(key) != value for key, value in values.items()):
        raise UpdateError(f"{path} est écrit d'une façon que la console ne sait pas modifier : changez-y {', '.join(values)} à la main")
    st = path.stat()
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".update-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            os.fchmod(fh.fileno(), st.st_mode & 0o777)
            if os.geteuid() == 0:
                os.fchown(fh.fileno(), st.st_uid, st.st_gid)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def choose_source(cfg: Config, path: Path, source, channel=None, branch=None) -> dict:
    """Vérifie puis enregistre la source des mises à jour. Le dépôt n'est jamais modifiable ici."""
    wanted = replace(cfg, source=source, channel=channel or cfg.channel, branch=branch or cfg.branch)
    if not all(isinstance(v, str) for v in (wanted.source, wanted.channel, wanted.branch)):
        raise UpdateError("Choix de la source invalide")
    wanted.validate()
    latest = find_commit(wanted) if wanted.source == "branch" else None                  # la branche existe et contient Spambuntu
    values = {"source": wanted.source, "channel": wanted.channel, **({"branch": wanted.branch} if latest else {})}
    write_source(path, values)
    return {"ok": True, **values}


def source_request(cfg: Config, path: Path, raw: str) -> dict:
    """Demande de la console : le ticket d'un compte qui gère les administrateurs est exigé, car une branche n'est pas signée."""
    here = Path(__file__).resolve().parent.parent
    sys.path[:0] = [str(here / d) for d in ("admin", "common", "config", "mail")]
    import spambuntu_accounts as accounts
    try:
        payload = json.loads(raw)
        store = accounts.Store()
        with store.open() as data:
            actor = store._verify(data, "ticket", payload.get("ticket"), time.time())["u"]
            if "admin.users" not in store.permissions_of(data, actor):
                raise UpdateError("Changer la source des mises à jour est réservé aux rôles qui gèrent les administrateurs")
        result = choose_source(cfg, path, payload.get("source"), payload.get("channel"), payload.get("branch"))
        # Inscrit ici et non par la console : compromise, elle pourrait se servir du ticket d'un administrateur sans laisser de trace.
        store._log("system.update_source", actor, str(payload.get("ip") or ""), before=cfg.source, **{k: v for k, v in result.items() if k != "ok"})
        return result
    except (ValueError, AttributeError, TypeError):
        raise UpdateError("Demande illisible") from None
    except accounts.AccountError as exc:
        raise UpdateError(str(exc)) from None


# --------------------------------------------------------------------------- copie pour les autres machines

def pack_release(release: Path, version: str) -> bytes:
    """Archive d'une version installée, identique à chaque construction."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        def add(name: str, data: bytes, mode: int) -> None:
            info = tarfile.TarInfo(f"spambuntu-{version}/{name}")
            info.size, info.mode = len(data), mode
            tar.addfile(info, io.BytesIO(data))
        if not (release / "manifest.json").is_file():
            add("manifest.json", json.dumps({"version": version, "min_from_version": "0.0.0", "commit": ""}).encode(), 0o644)
        for path in sorted(release.rglob("*")):
            if path.is_file() and not path.is_symlink() and "__pycache__" not in path.parts:
                add(str(path.relative_to(release)), path.read_bytes(), 0o755 if path.stat().st_mode & 0o100 else 0o644)
    return gzip.compress(raw.getvalue(), 6, mtime=0)


def _signer(name: str, *args):
    """Clé de root et signature, communes avec les ordres aux nœuds Boîtes (sandbox/spambuntu_sandbox_pki.py)."""
    sys.path.append(str(Path(__file__).resolve().parent.parent / "sandbox"))
    import spambuntu_sandbox_pki as pki
    try:
        return getattr(pki, name)(*args)
    except (pki.PkiError, OSError, subprocess.TimeoutExpired) as exc:
        raise UpdateError(f"Clé des versions : {exc}") from None


def publish_relay(cfg: Config, *pubs: Path) -> dict:
    """Prépare la version en service pour les workers et les nœuds Boîtes : archive et déclaration signée par une clé que seul root lit. Les
    services qui la distribuent ne peuvent donc ni la modifier, ni en fabriquer une autre. Sans effet si la copie est déjà à jour."""
    cfg.relay_dir.mkdir(parents=True, exist_ok=True)
    with open(cfg.state_dir / "relay.lock", "a") as lock:            # les deux services démarrent ensemble : une seule clé, un seul numéro d'ordre
        os.fchmod(lock.fileno(), 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX)
        return _publish_relay(cfg, pubs or tuple(p for p in RELAY_PUBS if p.parent.is_dir()))


def _publish_relay(cfg: Config, pubs) -> dict:
    here, version = current_dir(cfg), current_version(cfg)
    if not here:
        raise UpdateError("Aucune version installée")
    key, folder = cfg.config_dir / RELAY_KEY, cfg.relay_dir
    public = _signer("signing_key", key)
    for pub in pubs:
        if not pub.is_file() or pub.read_bytes() != public:
            write_bytes_atomic(pub, public)
    data = pack_release(here, version)
    digest = hashlib.sha256(data).hexdigest()
    facts, said = {"format": 1, "version": version, "commit": installed_commit(cfg), "sha256": digest, "size": len(data)}, {}
    with contextlib.suppress(ValueError, KeyError, TypeError):
        said = json.loads(read_json(folder / "relay.json", {})["statement"])
    # Numéro d'ordre : un worker refuse une déclaration plus ancienne que la dernière reçue, pourtant bien signée elle aussi. L'heure, pour
    # qu'il avance encore après une réinstallation ; jamais moins que le précédent, si l'horloge recule.
    serial = said.get("serial", 0)
    facts["serial"] = serial if serial and {**facts, "serial": serial} == said else max(int(time.time()), serial + 1)
    statement = json.dumps(facts, sort_keys=True, separators=(",", ":"))
    signature = _signer("sign_text", key, statement.encode("ascii"))
    name = f"{digest[:24]}.tar.gz"
    if read_json(folder / "relay.json", None) != {"statement": statement, "signature": signature, "file": name} or not (folder / name).is_file():
        write_bytes_atomic(folder / name, data)
        write_json_atomic(folder / "relay.json", {"statement": statement, "signature": signature, "file": name})
        for stale in folder.glob("*.tar.gz"):
            if stale.name != name:
                stale.unlink()
    return {"ok": True, "version": version, "size": len(data)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-update", description=__doc__.split("\n\n")[0])
    ap.add_argument("--conf", help=f"fichier de configuration (défaut : {DEFAULT_CONF})")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="rechercher une nouvelle version")
    c.add_argument("--json", action="store_true")
    a = sub.add_parser("apply", help="installer une version (root)")
    a.add_argument("--version", help="version précise (défaut : la plus récente du canal)")
    a.add_argument("--from-request", action="store_true", help="version demandée par la console web")
    a.add_argument("--force", action="store_true", help="autoriser une version identique ou antérieure")
    sub.add_parser("rollback", help="revenir à la version précédente (root)")
    sub.add_parser("recover", help="au démarrage : annuler une installation coupée par un arrêt de la machine (root)")
    o = sub.add_parser("source", help="afficher ou choisir la source des mises à jour (root pour choisir)")
    o.add_argument("choice", nargs="?", choices=SOURCES, help="releases : versions publiées et signées ; branch : dernier commit d'une branche, NON signé")
    o.add_argument("--branch", help="branche à suivre (défaut : celle d'update.conf)")
    o.add_argument("--channel", choices=("stable", "beta"), help="versions finales, ou aussi les préversions")
    sub.add_parser("source-request", help=argparse.SUPPRESS)         # demande de la console, sur l'entrée standard
    sub.add_parser("relay", help="préparer la version en service pour les workers et les nœuds Boîtes (root, passerelle)")
    n = sub.add_parser("node", help="mettre cette machine à la version de sa passerelle (root, worker ou nœud Boîtes)")
    n.add_argument("--now", action="store_true", help="tout de suite : même une version qui vient d'échouer ; nœud Boîtes : même sans suivi automatique")
    n.add_argument("--probe", action="store_true", help="vérifier seulement que cette version sait demander une mise à jour")
    s = sub.add_parser("status", help="afficher l'état")
    s.add_argument("--json", action="store_true")
    sub.add_parser("version", help="afficher la version installée")
    v = sub.add_parser("verify", help="contrôler (sans installer) qu'une release publiée est utilisable")
    v.add_argument("--version", help="version précise (défaut : la plus récente du canal)")
    v.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    try:
        cfg = Config.load(args.conf)
        if args.cmd == "version":
            print(current_version(cfg))
        elif args.cmd == "check":
            result = check(cfg)
            if args.json:
                print(json.dumps(result, ensure_ascii=False, indent=2))
            elif result["error"]:
                print(f"Erreur : {result['error']}", file=sys.stderr)
            elif result["update_available"]:
                print(f"Mise à jour disponible : {result['current']} → {result['latest']['version']}")
            else:
                print(f"À jour (version {result['current']})")
            return 1 if result["error"] else 0
        elif args.cmd == "status":
            out = {"current": current_version(cfg), "check": read_check(cfg), "apply": read_status(cfg)}
            print(json.dumps(out, ensure_ascii=False, indent=2) if args.json else
                  f"Version installée : {out['current']}\nDernière opération : {(out['apply'] or {}).get('message', 'aucune')}")
        elif args.cmd == "verify":
            result = verify_release(cfg, args.version)
            if args.json:
                print(json.dumps(result, ensure_ascii=False, indent=2))
            else:
                print(f"Release {result['version']} : signature valide, archive saine "
                      f"({result['size'] // 1024} Ko), installable depuis {result['current']} : "
                      f"{'oui' if result['installable_from_current'] else 'NON'}")
        elif args.cmd == "apply":
            stop_cleanly()
            return apply_update(cfg, args.version, args.from_request, args.force)
        elif args.cmd == "rollback":
            stop_cleanly()
            return manual_rollback(cfg)
        elif args.cmd == "recover":
            return recover(cfg)
        elif args.cmd == "source":
            path = Path(args.conf or os.environ.get("SPAMBUNTU_CONF", DEFAULT_CONF))
            if args.choice:
                require_root(cfg)
                choose_source(cfg, path, args.choice, args.channel, args.branch)
                cfg = Config.load(args.conf)
            print(f"Branche {cfg.branch} du dépôt {cfg.repo} (code non signé)" if cfg.source == "branch" else
                  f"Versions publiées et signées de {cfg.repo} (canal {cfg.channel})")
        elif args.cmd == "source-request":
            require_root(cfg)
            try:
                result = source_request(cfg, Path(args.conf or os.environ.get("SPAMBUNTU_CONF", DEFAULT_CONF)), sys.stdin.read(65536))
            except UpdateError as exc:
                result = {"ok": False, "error": str(exc)}
            print(json.dumps(result, ensure_ascii=False))
        elif args.cmd == "relay":
            require_root(cfg)
            print(json.dumps(publish_relay(cfg), ensure_ascii=False))
        elif args.cmd == "node":
            require_root(cfg)
            node = node_module()
            return node.probe(cfg) if args.probe else node.run(cfg, now=args.now)
    except UpdateError as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
