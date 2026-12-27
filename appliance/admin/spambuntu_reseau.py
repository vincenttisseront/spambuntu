#!/usr/bin/env python3
"""Réseau de cette machine, réglé depuis la console : adresses, passerelle, DNS. Passerelle et nœud Boîtes, chacun pour soi.

  spambuntu-reseau state               réglages, état réel et essai en cours (JSON)
  spambuntu-reseau check   < JSON      contrôle une demande et dit ce qui en dépend, sans rien changer
  spambuntu-reseau try     < JSON      met la demande à l'essai pendant DELAY secondes
  spambuntu-reseau confirm < JSON      garde le réglage à l'essai {"id"}
  spambuntu-reseau abandon < JSON      revient tout de suite à l'ancien {"id"}
  spambuntu-reseau revert              la même chose, au clavier de la machine (root ; pas ouvert à la console)
  spambuntu-reseau apply|expire|boot   réservé aux unités spambuntu-reseau*

On ne peut pas s'enfermer dehors. Avant de toucher à quoi que ce soit, « try » écrit sur le disque, dans un seul fichier (essai.json), le contenu
exact des fichiers en place, puis arme une minuterie de systemd. Sans confirmation, elle remet ces fichiers : que la console, ce programme ou le
navigateur soient encore là ou non. Si la machine s'arrête, spambuntu-reseau.service les remet au démarrage, avant le réseau.

Une demande vient de la console : le ticket d'un compte qui a le droit « system.write » est exigé, chaque valeur est relue par ipaddress ou par
un motif strict, et le fichier est produit par un encodeur YAML. Seule l'interface demandée est récrite ; le reste de la configuration est repris tel
quel, et on vérifie que netplan en tire bien les mêmes fichiers.

Un seul fichier à la fin, /etc/netplan/90-spambuntu.yaml : netplan additionne les siens, garder celui de l'installation donnerait deux adresses.
cloud-init, qui pourrait le récrire, est prié de ne plus s'occuper du réseau. Les fichiers remplacés restent dans /var/lib/spambuntu/reseau/historique.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import fcntl
import fnmatch
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent

DELAY = 300                                             # secondes ; aussi dans spambuntu-reseau-retour.timer
RIGHT = "system.write"
OURS = "etc/netplan/90-spambuntu.yaml"
CLOUD = "etc/cloud/cloud.cfg.d/99-spambuntu-reseau.cfg"
CLOUD_TEXT = "# Écrit par Spambuntu : le réseau se règle dans la console (page Réseau)\nnetwork: {config: disabled}\n"
MANAGED = ("etc/netplan/*.yaml", "etc/systemd/network/*.network", "etc/systemd/network/*.network.d/*.conf", CLOUD)
FOREIGN = ("run/netplan/*.yaml", "lib/netplan/*.yaml", "usr/lib/netplan/*.yaml")
STATE = "var/lib/spambuntu/reseau"
MARK = "run/spambuntu-reseau.json"                      # essai en cours, lisible par la console : bandeau et compte à rebours
UPDATE_LOCK = "var/lib/spambuntu/update/apply.lock"
APPLY_UNIT, TIMER = "spambuntu-reseau-essai.service", "spambuntu-reseau-retour.timer"
IFACE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")
LABEL_RE = re.compile(r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?")
ID_RE = re.compile(r"[0-9a-f]{16}")
SECRET_RE = re.compile(r"passw|secret|private|shared|psk|^auth$|^keys?$|key[0-9]*$", re.I)       # « keys » : tunnels (input, output)
DEFAULTS = {4: ("default", "0.0.0.0/0", "0.0.0.0/0.0.0.0"), 6: ("default", "::/0")}
KEPT_HISTORY, MAX_DNS, MAX_SEARCH = 10, 6, 6
RESERVE = 1 << 20                                       # place gardée pendant l'essai : un disque qui se remplit n'empêche pas le retour


class NetworkError(Exception):
    """Demande refusée ou opération impossible (message destiné à l'administrateur). `raw` : sortie du programme, jamais affichée ni inscrite."""

    def __init__(self, message: str, raw: str = ""):
        super().__init__(message)
        self.raw = raw


def run(cmd: list, timeout: int = 60) -> subprocess.CompletedProcess:
    env = {"PATH": "/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8", "HOME": "/root"}
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env, cwd="/", stdin=subprocess.DEVNULL, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return subprocess.CompletedProcess(cmd, 127, "", f"{cmd[0]} : {type(exc).__name__}")


def said(done) -> str:
    return " ".join((done.stderr or done.stdout or "").split())[-400:] or f"code {done.returncode}"


def netplan_error(done) -> str:
    """Où netplan a buté, sans sa phrase : il cite la ligne fautive, qui peut être un mot de passe Wi-Fi, et ce message arrive aux comptes en lecture seule
    et dans les journaux."""
    found = re.search(r"/etc/netplan/([A-Za-z0-9_.-]{1,100}\.yaml):([0-9]{1,6}):[0-9]+", f"{done.stderr}\n{done.stdout}")
    where = f"erreur dans /etc/netplan/{found.group(1)}, ligne {found.group(2)}" if found else f"code {done.returncode}"
    return f"{where} (détail sur la machine : sudo netplan generate)"


def yaml_text(text: str):
    """YAML où un nom reste ce qui est écrit : l'interface « 10.10 » lue comme un nombre deviendrait « 10.1 ». Seuls oui/non, vide et entiers simples sont convertis."""
    import yaml

    class Loader(yaml.SafeLoader):
        yaml_implicit_resolvers = {}

        def construct_mapping(self, node, deep=False):
            if not isinstance(node, yaml.MappingNode) or not all(isinstance(k, yaml.ScalarNode) for k, _ in node.value):
                raise yaml.constructor.ConstructorError(None, None, "clé inattendue")
            return {k.value: self.construct_object(v, deep=True) for k, v in node.value}
    Loader.add_implicit_resolver("tag:yaml.org,2002:bool", re.compile(r"^(?:true|false|yes|no|on|off)$", re.I), list("tTfFyYnNoO"))
    Loader.add_implicit_resolver("tag:yaml.org,2002:null", re.compile(r"^(?:~|null|)$"), ["~", "n", ""])
    Loader.add_implicit_resolver("tag:yaml.org,2002:int", re.compile(r"^(?:0|[1-9][0-9]*)$"), list("0123456789"))
    Loader.add_constructor("tag:yaml.org,2002:map", lambda loader, node: loader.construct_mapping(node))
    return yaml.load(text, Loader)  # noqa: S506 (dérivé de SafeLoader)


# --------------------------------------------------------------------------- lecture stricte d'une demande

def _text(value, label: str) -> str:
    if not isinstance(value, (str, int)) or isinstance(value, bool):
        raise NetworkError(f"{label} : valeur illisible")
    value = str(value).strip()
    if len(value) > 253 or not value.isascii() or not value.isprintable():
        raise NetworkError(f"{label} : valeur illisible")
    return value


def host_address(value, version: int, label: str, link_local: bool = False):
    text = _text(value, label)
    if not text:
        raise NetworkError(f"{label} : à remplir")
    try:
        if "%" in text:
            raise ValueError
        ip = (ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address)(text)
    except ValueError:
        raise NetworkError(f"{label} : « {text[:60]} » n'est pas une adresse IPv{version}, par exemple {'192.0.2.10' if version == 4 else '2001:db8::10'}") from None
    wrong = ip.is_unspecified or ip.is_loopback or ip.is_multicast or (ip.is_link_local and not link_local)
    wrong = wrong or (int(ip) >> 24 in (0, *range(240, 256)) if version == 4 else ip.ipv4_mapped is not None)
    if wrong:
        raise NetworkError(f"{label} : {ip} ne peut pas être l'adresse d'une machine")
    return ip


def _prefix(value, version: int, label: str) -> int:
    text, low, high = _text(value, label), *((8, 31) if version == 4 else (16, 128))
    if not re.fullmatch(r"[0-9]{1,3}", text) or not low <= int(text) <= high:
        raise NetworkError(f"{label} : un nombre de {low} à {high} est attendu")
    return int(text)


def clean_family(raw, version: int) -> dict:
    """{"mode", "address", "prefix", "gateway"} d'une demande : ip (texte normalisé), préfixe (nombre) et passerelle (texte, éventuellement vide)."""
    name, modes = f"IPv{version}", ("dhcp", "static", "off") if version == 4 else ("auto", "static", "off")
    if not isinstance(raw, dict) or set(raw) - {"mode", "address", "prefix", "gateway"} or raw.get("mode") not in modes:
        raise NetworkError(f"{name} : demande illisible")
    out = {"mode": raw["mode"], "address": "", "prefix": 0, "gateway": ""}
    if raw["mode"] != "static":
        return out
    ip, prefix = host_address(raw.get("address", ""), version, f"Adresse {name}"), _prefix(raw.get("prefix", ""), version, f"Préfixe {name}")
    network = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)

    def edge(address) -> bool:                              # adresse du réseau lui-même, ou de diffusion
        return version == 4 and prefix <= 30 and address in (network.network_address, network.broadcast_address)
    if edge(ip):
        raise NetworkError(f"Adresse {name} : {ip} désigne le réseau {network} lui-même, pas une machine")
    out.update(address=str(ip), prefix=prefix)
    if _text(raw.get("gateway", ""), f"Passerelle {name}"):
        gateway = host_address(raw["gateway"], version, f"Passerelle {name}", link_local=version == 6)
        if gateway == ip:
            raise NetworkError(f"Passerelle {name} : c'est l'adresse de cette machine")
        if not gateway.is_link_local and (gateway not in network or edge(gateway)):
            raise NetworkError(f"Passerelle {name} : {gateway} n'est pas joignable depuis {ip}/{prefix} (réseau {network}). Vérifiez l'adresse ou le préfixe.")
        out["gateway"] = str(gateway)
    return out


def clean_dns(raw) -> dict:
    if not isinstance(raw, dict) or set(raw) - {"servers", "search"} or not all(isinstance(raw.get(k, []), list) for k in ("servers", "search")):
        raise NetworkError("DNS : demande illisible")
    servers, search = [], []
    for value in raw.get("servers", []):
        text = _text(value, "Serveur DNS")
        ip = host_address(text, 6 if ":" in text else 4, "Serveur DNS")
        if str(ip) not in servers:
            servers.append(str(ip))
    for value in raw.get("search", []):
        name = _text(value, "Domaine de recherche").lower().rstrip(".")
        if not name or not all(LABEL_RE.fullmatch(part) for part in name.split(".")):
            raise NetworkError(f"Domaine de recherche : « {name[:60]} » n'est pas un nom de domaine, par exemple exemple.fr")
        if name not in search:
            search.append(name)
    if len(servers) > MAX_DNS or len(search) > MAX_SEARCH:
        raise NetworkError(f"{MAX_DNS} serveurs DNS et {MAX_SEARCH} domaines de recherche au plus")
    return {"servers": servers, "search": search}


def clean_request(raw: dict) -> tuple:
    """(interface, réglages normalisés)."""
    name = raw.get("interface")
    if not isinstance(name, str) or not IFACE_RE.fullmatch(name):
        raise NetworkError("Interface inconnue")
    return name, {"ipv4": clean_family(raw.get("ipv4"), 4), "ipv6": clean_family(raw.get("ipv6"), 6), "dns": clean_dns(raw.get("dns"))}


# --------------------------------------------------------------------------- netplan <-> formulaire

BLANK = {"ipv4": {"mode": "off", "address": "", "prefix": 0, "gateway": ""}, "ipv6": {"mode": "off", "address": "", "prefix": 0, "gateway": ""},
         "dns": {"servers": [], "search": []}}
# Conservés tels quels quand l'interface est récrite : la page ne les montre pas, ils ne changent pas l'adresse.
CARRIED = {"optional": lambda v: isinstance(v, bool), "wakeonlan": lambda v: isinstance(v, bool), "mtu": lambda v: isinstance(v, int) and 576 <= v <= 9216,
           "dhcp-identifier": lambda v: v in ("mac", "duid"), "set-name": lambda v: isinstance(v, str) and bool(IFACE_RE.fullmatch(v)),
           "match": lambda v: isinstance(v, dict) and set(v) == {"macaddress"} and bool(re.fullmatch(r"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", str(v["macaddress"])))}


def read_definition(d: dict) -> tuple:
    """Définition netplan d'une carte -> (réglages du formulaire, ce que le formulaire ne sait pas représenter)."""
    model, lost = json.loads(json.dumps(BLANK)), []
    known = {"dhcp4", "dhcp6", "accept-ra", "link-local", "addresses", "routes", "gateway4", "gateway6", "nameservers", "dhcp4-overrides", "ra-overrides", *CARRIED}
    for key in sorted(set(d) - known, key=str):
        if d[key] not in (None, [], {}) and not (key == "renderer" and d[key] == "networkd"):
            lost.append(f"réglage « {key} »")
    lost += [f"réglage « {k} »" for k, valid in CARRIED.items() if k in d and not valid(d[k])]
    found: dict = {4: [], 6: []}
    for item in d.get("addresses") or []:
        try:
            address = ipaddress.ip_interface(item if isinstance(item, str) else "")
            found[address.version].append(address)
        except ValueError:
            lost.append("adresse avec options")
    gateways: dict = {4: [], 6: []}
    for version in (4, 6):
        if d.get(f"gateway{version}"):
            gateways[version].append(str(d[f"gateway{version}"]))
    for route in d.get("routes") or []:
        via, to = (str(route.get("via", "")), str(route.get("to", ""))) if isinstance(route, dict) else ("", "")
        version = 6 if ":" in via or ":" in to else 4
        if isinstance(route, dict) and set(route) == {"to", "via"} and to in DEFAULTS[version]:
            gateways[version].append(via)
        else:
            lost.append(f"route vers {to[:60] or '?'}")
    for version, dynamic in ((4, bool(d.get("dhcp4"))), (6, bool(d.get("dhcp6")) or d.get("accept-ra") is True)):
        family = model[f"ipv{version}"]
        if found[version]:
            family.update(mode="static", address=str(found[version][0].ip), prefix=found[version][0].network.prefixlen, gateway=(gateways[version] or [""])[0])
            if len(found[version]) > 1:
                lost.append(f"plusieurs adresses IPv{version}")
            if len(gateways[version]) > 1:
                lost.append(f"plusieurs passerelles IPv{version}")
            if dynamic or (version == 6 and d.get("accept-ra") is not False):
                lost.append("DHCP en plus de l'adresse fixe" if version == 4 else "adresses IPv6 automatiques en plus de l'adresse fixe")
            try:
                clean_family(family, version)
            except NetworkError:
                lost.append(f"passerelle IPv{version} hors du réseau de la machine")
        elif gateways[version]:
            lost.append(f"passerelle IPv{version} sans adresse fixe")
    if model["ipv4"]["mode"] == "off" and d.get("dhcp4"):
        model["ipv4"]["mode"] = "dhcp"
    local = d.get("link-local")
    if model["ipv6"]["mode"] == "off" and local != [] and d.get("accept-ra") is not False:
        model["ipv6"]["mode"] = "auto"                                   # le réglage d'Ubuntu quand rien n'est dit
    elif model["ipv6"]["mode"] == "off" and local != []:
        lost.append("IPv6 limité au réseau local")
    if local not in (None, [], ["ipv6"]):
        lost.append("adresses locales automatiques")
    names = d.get("nameservers") or {}
    try:
        model["dns"] = clean_dns({"servers": names.get("addresses") or [], "search": names.get("search") or []})
        if set(names) - {"addresses", "search"}:
            lost.append("options DNS")
    except NetworkError:
        lost.append("serveurs ou domaines DNS particuliers")
    own = {"use-dns": False} if model["dns"]["servers"] else None
    if d.get("dhcp4") and d.get("dhcp4-overrides") != own:
        lost.append("options du DHCP" if d.get("dhcp4-overrides") else "serveurs DNS ajoutés à ceux du DHCP")
    if d.get("ra-overrides") not in (None, {"use-dns": False}):
        lost.append("options des annonces IPv6")
    return model, list(dict.fromkeys(lost))


def write_definition(model: dict, old: dict) -> dict:
    d = {k: old[k] for k, valid in CARRIED.items() if k in old and valid(old[k])}
    v4, v6, dns = model["ipv4"], model["ipv6"], model["dns"]
    d.update({"dhcp4": v4["mode"] == "dhcp", "accept-ra": v6["mode"] == "auto"})
    if v6["mode"] == "off":
        d["link-local"] = []
    static = [f for f in (v4, v6) if f["mode"] == "static"]
    if static:
        d["addresses"] = [f"{f['address']}/{f['prefix']}" for f in static]
    routes = [{"to": "default", "via": f["gateway"]} for f in static if f["gateway"]]
    if routes:
        d["routes"] = routes
    names = {k: v for k, v in (("addresses", dns["servers"]), ("search", dns["search"])) if v}
    if names:
        d["nameservers"] = names
    if dns["servers"] and d["dhcp4"]:
        d["dhcp4-overrides"] = {"use-dns": False}
    if dns["servers"] and d["accept-ra"]:
        d["ra-overrides"] = {"use-dns": False}
    if v4["mode"] == v6["mode"] == "off":
        d["optional"] = True                                             # ne pas l'attendre au démarrage
    return d


def describe(model: dict) -> dict:
    def family(f, words) -> str:
        if f["mode"] != "static":
            return words[f["mode"]]
        return f"{f['address']}/{f['prefix']}, " + (f"passerelle {f['gateway']}" if f["gateway"] else "sans passerelle")
    dynamic = model["ipv4"]["mode"] == "dhcp" or model["ipv6"]["mode"] == "auto"
    return {"IPv4": family(model["ipv4"], {"dhcp": "automatique (DHCP)", "off": "aucune adresse"}), "IPv6": family(model["ipv6"], {"auto": "automatique", "off": "désactivé"}),
            "Serveurs DNS": ", ".join(model["dns"]["servers"]) or ("ceux annoncés par le réseau" if dynamic else "aucun"),
            "Domaines de recherche": ", ".join(model["dns"]["search"]) or "aucun"}


def mask(value, key: str = ""):
    """Configuration à afficher : jamais une clé ni un mot de passe (Wi-Fi, 802.1X, tunnels)."""
    if key and SECRET_RE.search(key):
        return "(masqué)"
    if isinstance(value, dict):
        return {k: mask(v, str(k)) for k, v in value.items()}
    return [mask(v) for v in value] if isinstance(value, list) else value


# --------------------------------------------------------------------------- machine

class Machine:
    """`root` et `runner` : remplacés dans les tests."""

    def __init__(self, root: Path = Path("/"), runner=run):
        self.root, self.run = Path(root), runner
        self.dir = self.root / STATE
        self.trial_path, self.last_path, self.reserve = self.dir / "essai.json", self.dir / "dernier.json", self.dir / "reserve"

    # ------------------------------------------------------------------ fichiers

    def names(self, patterns=MANAGED) -> list:
        return sorted({str(p.relative_to(self.root)) for pattern in patterns for p in self.root.glob(pattern) if p.is_symlink() or p.is_file()})

    def digest(self) -> str:
        """Empreinte des fichiers en place : une demande préparée sur une autre configuration est refusée."""
        h = hashlib.sha256()
        for name in self.names():
            with contextlib.suppress(OSError):
                h.update(name.encode() + b"\0" + (self.root / name).read_bytes() + b"\0")
        return h.hexdigest()

    def capture(self) -> list:
        out = []
        for name in self.names():
            path = self.root / name
            if path.is_symlink():
                out.append({"path": name, "link": os.readlink(path)})
                continue
            info = path.stat()
            out.append({"path": name, "mode": info.st_mode & 0o7777, "uid": info.st_uid, "gid": info.st_gid, "mtime": info.st_mtime_ns,
                        "data": base64.b64encode(path.read_bytes()).decode()})
        return out

    def write(self, path: Path, data: bytes, mode: int = 0o600, owner=None, mtime: int | None = None) -> None:
        """Écriture atomique, gardée par le disque avant de rendre la main : une coupure de courant ne laisse ni moitié de fichier, ni fichier vide."""
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                if owner and os.geteuid() == 0:
                    os.fchown(fh.fileno(), *owner)
                os.fchmod(fh.fileno(), mode)
                fh.flush()
                if mtime is not None:
                    os.utime(fh.fileno(), ns=(mtime, mtime))
                os.fsync(fh.fileno())
            os.replace(tmp, path)
        except BaseException:
            with contextlib.suppress(OSError):
                tmp.unlink()
            raise
        self.settle(path.parent)

    @staticmethod
    def settle(directory: Path) -> None:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def write_json(self, path: Path, data: dict, mode: int = 0o600) -> None:
        self.write(path, json.dumps(data, ensure_ascii=False).encode(), mode)

    def restore(self, saved: list) -> None:
        """Remet exactement ces fichiers. Rejouable : interrompu, il se reprend du début."""
        wanted = {f["path"] for f in saved}
        for f in saved:                                                  # d'abord ce qui manque : jamais un moment sans configuration
            path = self.root / f["path"]
            if "link" in f:
                with contextlib.suppress(FileNotFoundError):
                    path.unlink()
                path.parent.mkdir(parents=True, exist_ok=True)
                path.symlink_to(f["link"])
            else:
                self.write(path, base64.b64decode(f["data"]), f["mode"], (f["uid"], f["gid"]), f["mtime"])
        self.remove([n for n in self.names() if n not in wanted])

    def remove(self, names: list) -> None:
        for name in names:
            (self.root / name).unlink(missing_ok=True)
        for directory in {(self.root / n).parent for n in names}:
            self.settle(directory)

    def keep(self, files: list) -> str:
        """Range ces fichiers [(chemin relatif, contenu)] dans l'historique, les plus anciens dossiers s'en vont. Rend le dossier."""
        base = self.dir / "historique"
        stamp = time.strftime("%Y%m%d-%H%M%S")
        folder = next(f for n in range(1000) if not (f := base / (f"{stamp}-{n}" if n else stamp)).exists())
        for name, data in files:
            self.write(folder / name, data)
        for stale in sorted(base.glob("*"))[:-KEPT_HISTORY]:
            shutil.rmtree(stale, ignore_errors=True)
        return "/" + str(folder.relative_to(self.root))

    def rescue(self, trial: dict) -> str:
        """Avant d'effacer : garde ce que quelqu'un a écrit à la main depuis le début de l'essai. Ne lève jamais : le retour du réseau passe d'abord."""
        known = {f["path"]: base64.b64decode(f["data"]) for f in trial["before"] if "data" in f}
        links = {f["path"] for f in trial["before"] if "link" in f}
        ours = {OURS: base64.b64decode(trial["after"]), CLOUD: CLOUD_TEXT.encode()}
        found = []
        for name in self.names():
            with contextlib.suppress(OSError):
                data = (self.root / name).read_bytes()
                if data not in (known.get(name), ours.get(name)) and not (name in links and (self.root / name).is_symlink()):
                    found.append((name, data))
        if not found:
            return ""
        try:
            where = self.keep(found)
        except OSError as exc:                           # disque plein : renommer sur place ne demande rien, et netplan ne lit pas ce nom
            print(f"AVERTISSEMENT : fichiers modifiés pendant l'essai non rangés ({exc})", file=sys.stderr)
            for name, _ in found:
                with contextlib.suppress(OSError):
                    os.replace(self.root / name, self.root / f"{name}.ecarte")
            where = "leur dossier, renommés en « .ecarte »"
        return f" Fichiers modifiés à la main pendant l'essai ({', '.join('/' + n for n, _ in found)}) : gardés dans {where}."

    @contextlib.contextmanager
    def lock(self, wait: float = 20):
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        with open(self.dir / "verrou", "a", encoding="ascii") as fh:
            end = time.monotonic() + wait
            while True:
                try:
                    fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    if time.monotonic() > end:
                        raise NetworkError("Une autre opération sur le réseau est en cours : réessayez dans un instant") from None
                    time.sleep(0.2)
            yield

    # ------------------------------------------------------------------ essai

    def boot(self) -> str:
        try:
            return (self.root / "proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        except OSError:
            return ""

    def trial(self) -> dict | None:
        try:
            data = json.loads(self.trial_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            raise NetworkError(f"Essai en cours illisible ({self.trial_path})") from None
        return data

    def remaining(self, trial: dict) -> int:
        """Secondes avant le retour ; horloge qui ne recule pas, comme celle de la minuterie."""
        return max(0, int(trial["start"] + DELAY - time.monotonic())) if trial["boot"] == self.boot() else 0

    def publish(self, trial: dict | None) -> None:
        path = self.root / MARK
        if trial is None:
            path.unlink(missing_ok=True)
        else:
            self.write_json(path, {k: trial[k] for k in ("id", "start", "state", "interface")}, 0o644)

    def free(self) -> None:
        """Rend la place gardée. Le répertoire est synchronisé : ext4 ne la redonne qu'ensuite."""
        if self.reserve.exists():
            self.reserve.unlink()
            self.settle(self.dir)

    def finish(self, trial: dict, outcome: str, message: str) -> None:
        """L'essai est terminé (gardé, ou fichiers déjà remis) : bilan, puis effacement de essai.json, dans cet ordre."""
        self.free()
        self.write_json(self.last_path, {**{k: trial.get(k) for k in ("id", "actor", "interface", "summary", "impacts")}, "outcome": outcome, "message": message, "at": int(time.time())})
        self.trial_path.unlink(missing_ok=True)
        self.settle(self.dir)
        self.publish(None)

    # ------------------------------------------------------------------ lecture

    def interfaces(self) -> dict:
        """Cartes réseau réelles (un périphérique derrière, Ethernet, pas de Wi-Fi) -> {nom: {"mac", "carrier", "speed"}}."""
        out = {}
        for path in sorted((self.root / "sys/class/net").glob("*")):
            def read(name, path=path) -> str:
                try:
                    return (path / name).read_text(encoding="ascii").strip()
                except (OSError, ValueError):
                    return ""
            if not (path / "device").exists() or read("type") != "1" or (path / "wireless").exists() or (path / "phy80211").exists() or not IFACE_RE.fullmatch(path.name):
                continue
            speed = read("speed")
            out[path.name] = {"mac": read("address").lower(), "carrier": read("carrier") == "1", "speed": int(speed) if re.fullmatch(r"[1-9][0-9]{0,6}", speed) else 0}
        return out

    def _ip(self, *args) -> list:
        done = self.run(["ip", "-j", *args], 10)
        try:
            data = json.loads(done.stdout or "[]")
        except ValueError:
            return []
        return [x for x in data if isinstance(x, dict) and x] if isinstance(data, list) else []

    def addresses(self) -> dict:
        out: dict = {}
        for link in self._ip("address", "show"):
            for a in link.get("addr_info") or []:
                if a.get("local") and link.get("ifname") != "lo":
                    out.setdefault(str(link["ifname"]), []).append({"address": str(a["local"]), "prefix": int(a.get("prefixlen", 0)), "global": a.get("scope") == "global",
                                                                    "dynamic": bool(a.get("dynamic")), "ready": not a.get("tentative") and not a.get("dadfailed")})
        return out

    def routes(self) -> list:
        out = []
        for family in ("-4", "-6"):
            for r in self._ip(family, "route", "show"):
                if r.get("dev") != "lo" and not str(r.get("dst", "")).startswith(("fe80:", "ff00:")):
                    out.append({"to": "par défaut" if r.get("dst") == "default" else str(r.get("dst", "")), "via": str(r.get("gateway", "")), "dev": str(r.get("dev", ""))})
        return out[:100]

    def resolver(self) -> dict:
        for name in ("run/systemd/resolve/resolv.conf", "etc/resolv.conf"):
            try:
                text = (self.root / name).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            return {"servers": re.findall(r"^\s*nameserver\s+(\S+)", text, re.M)[:10], "search": [d for d in " ".join(re.findall(r"^\s*search\s+(.+)", text, re.M)).split() if d != "."][:10]}
        return {"servers": [], "search": []}

    def obstacle(self) -> str:
        """Pourquoi cette page ne peut rien régler ici, ou ''."""
        if not any((self.root / d / "netplan").exists() for d in ("usr/sbin", "sbin", "usr/bin")):
            return "netplan n'est pas installé : le réseau de cette machine se règle autrement"
        if self.run(["systemctl", "is-active", "systemd-networkd.service"], 10).stdout.strip() != "active":
            return "systemd-networkd ne gère pas le réseau de cette machine"
        if self.run(["systemctl", "is-active", "NetworkManager.service"], 10).stdout.strip() == "active":
            return "NetworkManager gère le réseau de cette machine"
        foreign = self.names(FOREIGN)
        return f"un autre programme fournit une partie du réseau (/{foreign[0]})" if foreign else ""

    def netplan(self) -> dict:
        """Configuration de netplan, tous fichiers réunis."""
        import yaml
        done = self.run(["netplan", "get", "all"], 30)
        if done.returncode:
            raise NetworkError(f"La configuration de netplan est refusée : {netplan_error(done)}.")
        try:
            data = yaml_text(done.stdout) or {}
            network = data.get("network") or {}
        except (yaml.YAMLError, AttributeError):
            raise NetworkError("La configuration de netplan est illisible") from None
        if not isinstance(network, dict) or not isinstance(network.get("ethernets") or {}, dict):
            raise NetworkError("La configuration de netplan est illisible")
        return network

    def read(self) -> dict:
        """{"network", "cards": {nom: {"model", "lost", "key", …}}, "other"} : tout ce qu'il faut pour afficher ou préparer une demande."""
        network, cards = self.netplan(), self.interfaces()
        definitions = network.get("ethernets") or {}
        aliases = {str(link.get("ifname")): link.get("altnames") or [] for link in self._ip("link", "show")}          # « enp0s3 » pour ens3 : networkd les accepte aussi
        for name, card in cards.items():
            card.update(model=json.loads(json.dumps(BLANK)), lost=[], key=name, defined=False, shared=[])
            for key, d in definitions.items():
                d = d if isinstance(d, dict) else {}
                match = d.get("match") if isinstance(d.get("match"), dict) else None
                if match is None:
                    hit = key == name or key in aliases.get(name, [])
                else:
                    hit = (d.get("set-name") == name or not match.get("macaddress") or str(match["macaddress"]).lower() == card["mac"]) and \
                        (not match.get("name") or fnmatch.fnmatchcase(name, str(match["name"]))) and bool(match)
                if not hit:
                    continue
                if card["defined"]:
                    card["lost"].append(f"deux définitions ({card['key']} et {key})")
                    continue
                card["model"], card["lost"] = read_definition(d)
                card.update(key=str(key), defined=True)
            users = [f"{kind[:-1]} {k}" for kind in ("bonds", "bridges", "vlans", "vrfs") for k, v in (network.get(kind) or {}).items()
                     if isinstance(v, dict) and (str(v.get("link")) == card["key"] or card["key"] in map(str, v.get("interfaces") or []))]
            card["member"] = next((u for u in users if not u.startswith("vlan ")), "")
        for name, card in cards.items():
            card["shared"] = [n for n, c in cards.items() if n != name and c["defined"] and c["key"] == card["key"]]
            if card["defined"] and set((definitions[card["key"]] or {}).get("match") or {}) - {"macaddress"}:
                card["lost"] = [x for x in card["lost"] if x != "réglage « match »"] + ["une seule définition pour plusieurs cartes ou un motif de nom"]
        native = [n for n in self.names() if n.startswith("etc/systemd/network/")]
        if native:
            for card in cards.values():
                card["lost"].append("fichiers de systemd-networkd écrits à la main (" + ", ".join("/" + n for n in native[:3]) + ")")
        return {"network": network, "cards": cards, "native": native}

    # ------------------------------------------------------------------ préparation d'une demande

    def generated(self, files: dict) -> dict:
        """Fichiers que netplan tire de cette configuration, dans un répertoire à part."""
        with tempfile.TemporaryDirectory(prefix="spambuntu-reseau-") as tmp:
            target = Path(tmp) / "etc/netplan"
            target.mkdir(parents=True)
            for name, data in files.items():
                fd = os.open(target / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
            done = self.run(["netplan", "generate", "--root-dir", tmp], 30)
            if done.returncode:
                raise NetworkError(f"netplan refuse cette configuration : {netplan_error(done)}", raw=f"{done.stderr}{done.stdout}")
            run = Path(tmp) / "run"                                      # « netplan/ » : Wi-Fi et 802.1X (wpa_supplicant)
            return {**{p.name: p.read_bytes() for p in (run / "systemd/network").glob("*") if p.is_file()},
                    **{f"netplan/{p.name}": p.read_bytes() for p in (run / "netplan").glob("*") if p.is_file()}}

    def compose(self, now: dict, name: str, model: dict) -> tuple:
        """(contenu de 90-spambuntu.yaml, ce qui serait perdu ailleurs que sur cette carte)."""
        import yaml
        network, card = json.loads(json.dumps(now["network"], default=str)), now["cards"][name]
        ethernets = network.setdefault("ethernets", {}) or {}
        network["ethernets"], network["version"] = ethernets, 2
        old = ethernets.get(card["key"]) or {} if card["defined"] else {}
        key = card["key"]
        if set(old.get("match") or {}) - {"macaddress"}:                 # motif commun à plusieurs cartes : une définition par carte
            shared = {k: v for k, v in ethernets.pop(key).items() if k not in ("match", "set-name")}
            ethernets.update({other: dict(shared) for other in card["shared"]})
            old, key = shared, name
        ethernets[key] = write_definition(model, old)

        def text(config) -> bytes:
            return ("# Écrit par Spambuntu (console, page Réseau) : les changements faits ici à la main y restent visibles\n"
                    + yaml.safe_dump({"network": config}, sort_keys=False, allow_unicode=True, default_flow_style=False)).encode()
        before = self.generated({Path(n).name: (self.root / n).read_bytes() for n in self.names(("etc/netplan/*.yaml",))})
        try:
            after = self.generated({Path(OURS).name: text(network)})
        except NetworkError as exc:
            if "ra-overrides" not in exc.raw:                           # netplan 1.0 (24.04 jamais mis à jour) ne connaît pas ce réglage
                raise
            ethernets[key].pop("ra-overrides", None)
            after = self.generated({Path(OURS).name: text(network)})
        # Le reste est repris tel quel : netplan doit en tirer les mêmes fichiers. Sinon, on le dit.
        radio = sorted(n.removeprefix("netplan/wpa-").removesuffix(".conf") for n in before.keys() | after.keys() if n.startswith("netplan/") and before.get(n) != after.get(n))
        if radio:                                                        # « password: » seul vaut WPA2 et WPA3 ; « netplan get » le rend en WPA2 seul. Jamais d'affaiblissement, même avec un accord
            raise NetworkError(f"Réunir les fichiers de netplan changerait la sécurité ou les clés de {', '.join(radio)} (Wi-Fi ou 802.1X) : cette page ne le fait pas. Réglez cette machine dans ses fichiers.")
        mine = {f"10-netplan-{k}" for k in (card["key"], key, *card["shared"])}
        changed = sorted({n.rsplit(".", 1)[0] for n in before.keys() | after.keys() if before.get(n) != after.get(n)} - mine)
        return text(network), [f"réglage de {n.removeprefix('10-netplan-')}" for n in changed]

    def cross_checks(self, now: dict, name: str, model: dict) -> None:
        """Cohérence avec les autres cartes."""
        others = {n: c["model"] for n, c in now["cards"].items() if n != name and c["defined"]}
        live = self.addresses()
        for version in (4, 6):
            mine = model[f"ipv{version}"]
            if mine["mode"] != "static":
                continue
            network = ipaddress.ip_network(f"{mine['address']}/{mine['prefix']}", strict=False)
            for other, theirs in others.items():
                known = [f"{a['address']}/{a['prefix']}" for a in live.get(other, []) if a["global"] and (":" in a["address"]) == (version == 6)]
                f = theirs[f"ipv{version}"]
                known += [f"{f['address']}/{f['prefix']}"] if f["mode"] == "static" else []
                if any(network.overlaps(ipaddress.ip_network(k, strict=False)) for k in known):
                    raise NetworkError(f"Le réseau {network} est déjà celui de l'interface {other} : deux cartes ne peuvent pas porter le même réseau")
                if mine["gateway"] and f["mode"] == "static" and f["gateway"]:
                    raise NetworkError(f"L'interface {other} a déjà une passerelle IPv{version} ({f['gateway']}) : une seule carte peut mener à Internet. Laissez ce champ vide ici.")
        every = [model, *others.values()]
        if all(m["ipv4"]["mode"] == m["ipv6"]["mode"] == "off" for m in every):
            raise NetworkError("La machine n'aurait plus aucune adresse")
        automatic = any(m["ipv4"]["mode"] == "dhcp" or (m["ipv4"]["mode"] == "off" and m["ipv6"]["mode"] == "auto") for m in every)
        if not automatic and not any(m["dns"]["servers"] for m in every):
            raise NetworkError("Indiquez au moins un serveur DNS : sans DHCP, la machine n'en aurait aucun et le courrier s'arrêterait")

    def answers(self, address: str, name: str) -> bool:
        """Une machine répond-elle à cette adresse sur ce câble (ARP ou découverte de voisins) ? Aucun message ne l'atteint : le port est « discard »."""
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        for _ in range(3):
            with contextlib.suppress(OSError), socket.socket(family, socket.SOCK_DGRAM) as s:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, name.encode())
                s.sendto(b"", (address, 9))
            time.sleep(0.4)
            for n in self._ip("neighbour", "show", address, "dev", name):
                if n.get("lladdr") and not {"FAILED", "INCOMPLETE"} & set(n.get("state") or []):
                    return True
        return False

    def dns_answers(self, server: str) -> bool:
        query = secrets.token_bytes(2) + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"\x00\x00\x02\x00\x01"        # NS de la racine
        for _ in range(2):
            with contextlib.suppress(OSError), socket.socket(socket.AF_INET6 if ":" in server else socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(2)
                s.sendto(query, (server, 53))
                if s.recvfrom(4096)[0][:2] == query[:2]:
                    return True
        return False

    def bind(self) -> tuple:
        """(adresse d'écoute de la console, port) d'après webui.env."""
        try:
            text = (self.root / "etc/spambuntu/webui.env").read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
        found = re.findall(r"^\s*SPAMBUNTU_BIND=[\"']?(.*?):(\d{1,5})[\"']?\s*$", text, re.M)
        host, port = found[-1] if found else ("127.0.0.1", "8080")
        return host.strip("[]"), int(port)

    def prepare(self, raw: dict) -> dict:
        """Tout ce que « try » fera, sans rien changer. Lève NetworkError si la demande ne peut pas être appliquée."""
        name, model = clean_request(raw)
        why = self.obstacle()
        if why:
            raise NetworkError(f"Cette page ne peut pas régler le réseau : {why}")
        now = self.read()
        if name not in now["cards"]:
            raise NetworkError(f"L'interface {name} n'existe pas sur cette machine, ou n'est pas une carte réseau")
        card = now["cards"][name]
        if card["member"]:
            raise NetworkError(f"L'interface {name} fait partie d'un ensemble ({card['member']}) : c'est lui qui porte l'adresse. Il se règle dans les fichiers de netplan.")
        self.cross_checks(now, name, model)
        text, elsewhere = self.compose(now, name, model)
        lost = [*card["lost"], *elsewhere]
        before, after = describe(card["model"]), describe(model)
        summary = [{"label": k, "before": before[k], "after": after[k]} for k in after if before[k] != after[k]]
        live = [a for a in self.addresses().get(name, []) if a["global"]]
        gone = []
        for version in (4, 6):
            f = model[f"ipv{version}"]
            same = f["mode"] == card["model"][f"ipv{version}"]["mode"] != "static"          # toujours automatique : la même adresse revient
            gone += [a["address"] for a in live if (":" in a["address"]) == (version == 6) and not same and a["address"] != f["address"]]
        host, port = self.bind()
        if host in gone:
            raise NetworkError(f"La console n'écoute que sur {host}, qui disparaîtrait : elle ne serait plus joignable. Mettez d'abord SPAMBUNTU_BIND=0.0.0.0:{port} dans "
                               "/etc/spambuntu/webui.env, puis « systemctl restart spambuntu-webui ».")
        fixed = [model[k]["address"] for k in ("ipv4", "ipv6") if model[k]["mode"] == "static"]
        shown = [host] if host not in ("0.0.0.0", "::", "") else [a for a in fixed]
        local = host == "localhost" or host.startswith("127.") or host == "::1"
        notes = []
        for a in fixed:
            here = [x for x in live if (":" in x["address"]) == (":" in a) and ipaddress.ip_address(a) in ipaddress.ip_network(f"{x['address']}/{x['prefix']}", strict=False)]
            if here and a not in [x["address"] for x in live] and self.answers(a, name):
                raise NetworkError(f"L'adresse {a} est déjà utilisée par une autre machine de ce réseau")
            gateway = model["ipv6" if ":" in a else "ipv4"]["gateway"]
            if gateway and any(ipaddress.ip_address(gateway) in ipaddress.ip_network(f"{x['address']}/{x['prefix']}", strict=False) for x in here) and not self.answers(gateway, name):
                notes.append({"title": f"La passerelle {gateway} ne répond pas", "text": "Aucune machine ne porte cette adresse sur ce câble en ce moment. Vérifiez-la avant de continuer."})
        if not now["cards"][name]["carrier"]:
            notes.append({"title": f"Aucun câble actif sur {name}", "text": "L'essai ne pourra rien prouver tant que cette carte n'est pas branchée."})
        new = next((f for f in fixed if "." in f), "")
        impacts = notes + (Impacts(self, gone, new).list() if gone else [])
        if model["ipv4"]["mode"] == "dhcp" and card["model"]["ipv4"]["mode"] != "dhcp":
            impacts.append({"title": "Adresse attribuée par le DHCP", "text": "Elle peut changer. Réservez-la à cette machine dans votre serveur DHCP : le DNS, les serveurs de messagerie et les "
                                                                             "autres nœuds doivent la retrouver toujours au même endroit."})
        files = self.names()
        mark = hashlib.sha256(json.dumps([self.digest(), name, model, lost], sort_keys=True).encode()).hexdigest()
        return {"interface": name, "summary": summary, "lost": lost, "files": files, "gone": gone, "impacts": impacts, "mark": mark, "text": text,
                "same": not summary and not lost, "urls": [] if local else [f"https://{f'[{a}]' if ':' in a else a}:{port}/reseau" for a in shown], "proxied": local, "port": port,
                "automatic": model["ipv4"]["mode"] == "dhcp", "gateways": [model[k]["gateway"] for k in ("ipv4", "ipv6") if model[k]["gateway"]], "expected": fixed,
                "dns": model["dns"]["servers"]}


# --------------------------------------------------------------------------- ce qui dépend de l'adresse de la machine

class Impacts:
    """Ce qu'il faudra refaire si ces adresses disparaissent. Une lecture qui échoue le dit, sans empêcher le reste."""

    def __init__(self, machine: Machine, gone: list, new: str):
        self.m, self.gone, self.new = machine, gone, new
        self.old = next((a for a in gone if "." in a), gone[0])
        self.etc = machine.root / "etc"
        self.out: list = []

    def add(self, title: str, text: str) -> None:
        self.out.append({"title": title, "text": text})

    def json(self, path: str):
        try:
            return json.loads((self.etc / path).read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except (OSError, ValueError):
            self.add("Lecture impossible", f"/etc/{path} n'a pas pu être lu : vérifiez vous-même ce qui dépend de {self.old}.")
            return {}

    def list(self) -> list:
        try:
            role = (self.etc / "spambuntu/role").read_text(encoding="utf-8").strip() or "gateway"
        except OSError:
            role = "gateway"
        self.target = self.new or "la nouvelle adresse"
        paired = (self.link,) if role == "boxes" else (self.nodes, self.workers, self.backup, self.trusted)
        for part in (paired if "." in self.old else ()) + (self.dns, self.console, self.certificates, self.elsewhere):       # les liaisons entre machines sont en IPv4
            try:
                part(role)
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                self.add("Contrôle incomplet", f"Une partie des réglages n'a pas pu être lue ({part.__name__}) : vérifiez vous-même ce qui dépend de {self.old}.")
        return self.out

    def nodes(self, _role) -> None:
        names = [str(n.get("name", ""))[:60] for n in self.json("spambuntu-nodes/nodes.json").get("nodes") or []]
        if names:
            self.add(f"Nœuds Boîtes appairés : {', '.join(names)}", f"Un nœud appairé avec {self.old} ne joindra plus cette passerelle : ni ordres, ni courrier sortant. Rompez l'appairage puis refaites-le avec "
                     f"{self.target} (page Nœuds). Un nœud appairé avec un nom suit le DNS : il suffit de changer l'enregistrement.")

    def workers(self, _role) -> None:
        done = self.m.run(["/usr/local/sbin/spambuntu-sandboxctl", "workers"], 30)
        names = [str(w.get("name", ""))[:60] for w in (json.loads(done.stdout or "{}").get("workers") or [])] if done.returncode == 0 else []
        if names:
            self.add(f"Workers du sandbox : {', '.join(names)}", f"Un worker appairé avec {self.old} ne prendra plus de fichier, et son pare-feu n'ouvre que l'ancienne adresse. Appairez-le de nouveau avec {self.target} (page Sandbox).")

    def backup(self, _role) -> None:
        state = self.json("spambuntu-secours/state.json")
        if state.get("role") == "principal":
            self.add("Passerelle de secours", f"Elle joint celle-ci à l'adresse saisie lors de l'appairage. Si c'est {self.old}, elle croira cette passerelle arrêtée et prendra le relais. Rompez l'appairage "
                     f"puis refaites-le avec {self.target} (page Passerelle de secours).")
        elif state.get("role") == "secours":
            self.add("Cette machine est la passerelle de secours", f"Dans la console de la principale, page Passerelle de secours, adoptez {self.target} : d'ici là, les nœuds Boîtes refusent le courrier de celle-ci. Changez aussi l'adresse "
                     "publiée pour son nom MX.")

    def link(self, _role) -> None:
        if self.json("spambuntu/link/link.json").get("gateway"):
            self.add("Passerelle appairée", f"Elle livre le courrier à {self.old} et n'accepte les envois que de cette adresse. Tout de suite après avoir confirmé, ouvrez sa console, page Nœuds, et adoptez {self.target}. "
                     "D'ici là, le courrier attend des deux côtés.")
        elif self.json("spambuntu/boxes.json").get("gateway"):
            self.add("Passerelle reliée à la main", f"Dans sa console, page Messagerie, remplacez {self.old} par {self.target} comme destination des domaines et dans les réseaux de confiance.")

    def trusted(self, _role) -> None:
        mail = self.json("spambuntu/mail.json")
        networks = [ipaddress.ip_network(n, strict=False) for n in mail.get("trusted_networks") or []]

        def inside(address, network) -> bool:
            ip = ipaddress.ip_address(address)
            return ip.version == network.version and ip in network
        around = [str(n) for n in networks if n.num_addresses > 1 and any(inside(a, n) for a in self.gone)]
        if around and not (self.new and any(inside(self.new, n) for n in networks)):
            self.add("Réseaux de confiance", f"{', '.join(around)} entoure l'ancienne adresse. Si vos serveurs changent aussi de réseau, corrigez la page Messagerie : une adresse oubliée resterait autorisée à envoyer par cette passerelle.")
        relays = [str(d.get("name", "")) for d in mail.get("domains") or []]
        if relays:
            self.add("Serveurs de messagerie", f"Vos serveurs envoient sans doute leur courrier à {self.old} et n'acceptent le courrier entrant que d'elle : changez leur connecteur d'envoi et leur liste d'adresses autorisées.")

    def dns(self, role) -> None:
        name = str(self.json("spambuntu/boxes.json" if role == "boxes" else "spambuntu/mail.json").get("hostname") or "")[:253]
        what = "utilisateurs, webmail et téléphones l'utilisent" if role == "boxes" else "MX, SPF et DNS inverse en dépendent si cette adresse est publique"
        self.add("DNS et redirections de votre routeur", f"Remplacez {self.old} dans l'enregistrement {f'de {name}' if name else 'du nom de cette machine'} ({what}) et dans les règles de votre pare-feu qui y mènent.")

    def console(self, _role) -> None:
        policy = self.json("spambuntu/console-accounts.json").get("policy") or {}
        if policy.get("allowed_networks"):
            self.add("Accès à la console limité", f"Seuls ces réseaux peuvent l'ouvrir : {', '.join(map(str, policy['allowed_networks'][:10]))}. Si vous devez vous reconnecter depuis un autre réseau, ajoutez-le d'abord (Administrateurs, "
                     "Règles d'accès) : sans cela vous ne pourrez pas confirmer, et l'ancien réglage reviendra.")

    def certificates(self, _role) -> None:
        for path, label in (("spambuntu/tls/console.crt", "console"), ("spambuntu/tls/mail.crt", "messagerie"), ("spambuntu/tls/smtp.crt", "SMTP"), ("spambuntu-portal/portal.crt", "portail")):
            if (self.etc / path).is_file():
                done = self.m.run(["openssl", "x509", "-in", str(self.etc / path), "-noout", "-ext", "subjectAltName"], 10)
                named = {str(ipaddress.ip_address(a)) for a in re.findall(r"IP Address:([0-9A-Fa-f.:]+)", done.stdout)}
                if named & set(self.gone):
                    self.add(f"Certificat ({label})", f"Il a été émis pour l'adresse {', '.join(sorted(named & set(self.gone)))} : demandez-en un autre, sinon les navigateurs et les logiciels de messagerie le refuseront.")

    def elsewhere(self, _role) -> None:
        """Réglages où l'ancienne adresse est écrite en toutes lettres."""
        found = []
        paths = [self.etc / "hosts", *(self.etc / "spambuntu" / n for n in ("mail.json", "boxes.json", "identity.json", "update.conf")), *sorted((self.etc / "spambuntu/conf.d").glob("*.json"))]
        for path in paths:
            with contextlib.suppress(OSError):
                text = path.read_text(encoding="utf-8", errors="replace")
                if any(re.search(rf"(?<![0-9A-Fa-f:.]){re.escape(a)}(?![0-9A-Fa-f:]|\.[0-9])", text) for a in self.gone):
                    found.append(LABELS.get(path.name, "/" + str(path.relative_to(self.m.root))))
        if found:
            self.add("Réglages qui citent l'ancienne adresse", f"{', '.join(dict.fromkeys(found))} : corrigez-les après avoir confirmé.")


LABELS = {"mail.json": "page Messagerie", "boxes.json": "page Réglages", "identity.json": "page Annuaire", "update.conf": "source des mises à jour", "auth.json": "page Authentification", "digest.json": "page Digest et portail",
          "portal.json": "portail", "links.json": "page Liens", "smtp.json": "page Connexion SMTP", "directory.json": "page Annuaire", "siem.json": "export SIEM", "alerts.json": "page Alertes et export", "backup.json": "page Sauvegarde",
          "reputation.json": "page Réputation"}


# --------------------------------------------------------------------------- commandes

def audit(event: str, actor: str, ip: str, **detail) -> None:
    """Journal d'audit ; au démarrage ou disque plein, un journal muet n'empêche pas de remettre l'ancien réseau."""
    try:
        sys.path.insert(0, str(HERE))
        import spambuntu_audit as auditlog
        auditlog.Audit().append(event, actor, ip, detail)
    except Exception as exc:  # noqa: BLE001
        print(f"AVERTISSEMENT : journal d'audit indisponible ({exc})", file=sys.stderr)


def compact(summary: list) -> list:
    return [f"{s['label']} : {s['before']} → {s['after']}" for s in summary or []]


def cmd_state(m: Machine) -> dict:
    out: dict = {"ok": True, "obstacle": m.obstacle(), "error": "", "interfaces": [], "raw": "", "files": ["/" + n for n in m.names()], "routes": m.routes(), "dns": m.resolver(), "trial": None, "last": None, "delay": DELAY}
    live, cards = m.addresses(), m.interfaces()
    if not out["obstacle"]:
        try:
            now = m.read()
            cards = now["cards"]
            import yaml
            out["raw"] = yaml.safe_dump({"network": mask(now["network"])}, sort_keys=False, allow_unicode=True)[:20000]
        except NetworkError as exc:
            out["error"] = str(exc)
    for name, card in cards.items():
        out["interfaces"].append({"name": name, "mac": card["mac"], "carrier": card["carrier"], "speed": card["speed"], "addresses": live.pop(name, []), "model": card.get("model"),
                                  "shown": describe(card["model"]) if card.get("model") else {}, "lost": card.get("lost", []), "member": card.get("member", ""), "defined": card.get("defined", False)})
    out["others"] = [{"name": n, "addresses": a} for n, a in sorted(live.items())]
    trial = m.trial()
    if trial:
        out["trial"] = {**{k: trial.get(k) for k in ("id", "actor", "interface", "state", "summary", "impacts", "urls", "automatic", "gone", "port", "proxied", "checks")}, "remaining": m.remaining(trial)}
    with contextlib.suppress(OSError, ValueError):
        out["last"] = json.loads(m.last_path.read_text(encoding="utf-8"))
    return out


def view(plan: dict) -> dict:
    return {"ok": True, **{k: plan[k] for k in ("interface", "summary", "lost", "gone", "impacts", "mark", "same", "urls", "proxied", "port", "automatic")}, "files": ["/" + n for n in plan["files"]], "delay": DELAY}


def updating(m: Machine) -> bool:
    try:
        with open(m.root / UPDATE_LOCK, "r+", encoding="ascii") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return False


def cmd_try(m: Machine, raw: dict, actor: str, ip: str) -> dict:
    with m.lock():
        if m.trial():
            raise NetworkError("Un réglage est déjà à l'essai : confirmez-le ou revenez à l'ancien d'abord")
        if updating(m):
            raise NetworkError("Une mise à jour est en cours : attendez sa fin")
        plan = m.prepare(raw)
        if plan["same"]:
            raise NetworkError("Ce sont déjà les réglages en place")
        if raw.get("mark") != plan["mark"]:
            raise NetworkError("La configuration a changé depuis que vous avez relu cette page : relisez-la, puis confirmez de nouveau")
        if plan["lost"] and raw.get("replace") is not True:
            raise NetworkError("Cette carte a des réglages que la page ne sait pas représenter : cochez la case qui accepte de les perdre")
        trial = {"id": secrets.token_hex(8), "actor": actor, "ip": ip, "at": int(time.time()), "start": time.monotonic(), "boot": m.boot(), "state": "pending", "checks": [],
                 **{k: plan[k] for k in ("interface", "summary", "impacts", "urls", "automatic", "gone", "port", "proxied", "gateways", "expected", "dns")},
                 "before": m.capture(), "after": base64.b64encode(plan["text"]).decode()}
        audit("network.try", actor, ip, interface=plan["interface"], changes=compact(plan["summary"]), lost=plan["lost"])
        # L'ordre fait la sûreté : l'ancien état sur le disque, la minuterie armée, et seulement ensuite le changement.
        m.write(m.reserve, bytes(max(RESERVE, 4 * sum(len(f.get("data", "")) for f in trial["before"]))))
        m.write_json(m.trial_path, trial)
        if updating(m):                                  # commencée pendant le contrôle ; la mise à jour, elle, prend son verrou puis cherche essai.json
            m.trial_path.unlink()
            m.free()
            raise NetworkError("Une mise à jour est en cours : attendez sa fin")
        m.publish(trial)
        done = m.run(["systemctl", "restart", TIMER], 20)
        if done.returncode == 0:
            done = m.run(["systemctl", "start", "--no-block", APPLY_UNIT], 20)
        if done.returncode:
            m.finish(trial, "failed", "L'essai n'a pas pu commencer : rien n'a changé.")
            m.run(["systemctl", "stop", TIMER], 20)
            raise NetworkError(f"L'essai n'a pas pu commencer, rien n'a changé : {said(done)}")
    return {"ok": True, "id": trial["id"], "delay": DELAY}


def activate(m: Machine) -> None:
    """Applique les fichiers en place, puis fait relire ses adresses à Postfix."""
    done = m.run(["netplan", "apply"], 60)
    if done.returncode:
        raise NetworkError(f"netplan apply : {netplan_error(done)}")
    m.run(["systemctl", "try-reload-or-restart", "postfix.service"], 60)


def cmd_apply(m: Machine) -> int:
    with m.lock():
        trial = m.trial()
        if not trial or trial["state"] != "pending" or not m.remaining(trial):
            return 0
        trial["state"] = "applying"
        m.write_json(m.trial_path, trial)
        m.publish(trial)
        try:
            aside = m.rescue(trial)                      # écrits dans les quelques secondes entre la demande et maintenant
            if aside:
                print(aside.strip())
            m.write(m.root / OURS, base64.b64decode(trial["after"]))
            if (m.root / CLOUD).parent.is_dir():
                m.write(m.root / CLOUD, CLOUD_TEXT.encode(), 0o644)
            m.remove([n for n in m.names() if n not in (OURS, CLOUD)])
            activate(m)
        except (NetworkError, OSError) as exc:
            print(f"Erreur : {exc}", file=sys.stderr)
            undo(m, trial, "failed", f"Le nouveau réglage n'a pas pu être appliqué, l'ancien est remis. {exc}")
            return 1
        end = time.monotonic() + 30
        while time.monotonic() < end:
            seen = [a["address"] for a in m.addresses().get(trial["interface"], []) if a["global"] and a["ready"]]
            if set(trial["expected"]) <= set(seen) and (seen or not trial["automatic"]):
                break
            time.sleep(1)
        checks = [{"ok": bool(seen), "text": f"Adresse de {trial['interface']} : {', '.join(seen) or 'aucune reçue pour le moment'}"}]
        for gateway in trial["gateways"]:
            ok = m.answers(gateway, trial["interface"])
            checks.append({"ok": ok, "text": f"La passerelle {gateway} {'répond' if ok else 'ne répond pas : la machine ne sort sans doute pas de son réseau'}"})
        for server in trial["dns"]:
            ok = m.dns_answers(server)
            checks.append({"ok": ok, "text": f"Le serveur DNS {server} {'répond' if ok else 'ne répond pas : sans DNS, le courrier ne part plus'}"})
        trial.update(state="active", checks=checks)
        m.write_json(m.trial_path, trial)
        m.publish(trial)
    print("Réglage à l'essai : " + " ; ".join(c["text"] for c in checks))
    return 0


def undo(m: Machine, trial: dict, outcome: str, message: str, live: bool = True, actor: str = "") -> None:
    """Remet les fichiers d'avant. L'essai n'est effacé qu'une fois le réseau revenu : en cas d'échec, l'unité recommence."""
    m.free()
    message += m.rescue(trial)
    m.restore(trial["before"])
    if live:
        try:
            activate(m)
        except NetworkError as exc:                      # les bons fichiers sont là : relancer networkd suffit à les faire lire
            print(f"AVERTISSEMENT : {exc}", file=sys.stderr)
            if m.run(["netplan", "generate"], 60).returncode or m.run(["systemctl", "restart", "systemd-networkd.service"], 60).returncode:
                raise
    else:                                                # au démarrage, avant systemd-networkd : il suffit qu'il lise les bons fichiers
        done = m.run(["netplan", "generate"], 60)
        if done.returncode:
            print(f"AVERTISSEMENT : netplan generate : {netplan_error(done)}", file=sys.stderr)
    m.finish(trial, outcome, message)
    if live:
        m.run(["systemctl", "stop", TIMER], 20)
    audit("network.revert", actor or trial.get("actor", ""), trial.get("ip", ""), interface=trial["interface"], reason=message)
    print(message)


def cmd_confirm(m: Machine, raw: dict, actor: str, ip: str) -> dict:
    with m.lock():
        trial = current(m, raw)
        if trial["state"] != "active":
            raise NetworkError("Le nouveau réglage n'est pas encore en place : patientez quelques secondes")
        if not m.remaining(trial):
            raise NetworkError("Le délai est dépassé : l'ancien réglage revient")
        folder = m.keep([(f["path"], base64.b64decode(f["data"])) for f in trial["before"] if "data" in f])
        os.sync()
        m.finish({**trial, "actor": actor}, "kept", f"Réglage gardé. Les fichiers d'avant sont dans {folder}.")
        m.run(["systemctl", "stop", TIMER], 20)
        audit("network.confirm", actor, ip, interface=trial["interface"], changes=compact(trial["summary"]))
    return {"ok": True}


def current(m: Machine, raw: dict) -> dict:
    trial, ident = m.trial(), raw.get("id")
    if not trial or not isinstance(ident, str) or not ID_RE.fullmatch(ident) or ident != trial["id"]:
        raise NetworkError("Cet essai est terminé : l'ancien réglage est peut-être déjà revenu")
    return trial


def cmd_abandon(m: Machine, raw: dict, actor: str, _ip: str) -> dict:
    with m.lock():
        current(m, raw)
    # La réponse doit partir avant que l'adresse ne change : la minuterie fait le travail, tout de suite.
    done = m.run(["systemctl", "start", "--no-block", "spambuntu-reseau-abandon.service"], 20)
    if done.returncode:
        raise NetworkError(f"Le retour n'a pas pu commencer : {said(done)}. Sans confirmation, il aura lieu à la fin du délai.")
    audit("network.abandon", actor, _ip)
    return {"ok": True}


def cmd_back(m: Machine, message: str) -> int:
    with m.lock(wait=200):                              # l'application en cours finit ou échoue d'abord
        trial = m.trial()
        if trial:
            undo(m, trial, "reverted", message)
    return 0


def cmd_boot(m: Machine) -> int:
    with m.lock():
        try:
            trial = m.trial()
        except NetworkError as exc:                     # écrit d'un bloc et synchronisé : n'arrive que si le disque est abîmé
            print(f"AVERTISSEMENT : {exc}", file=sys.stderr)
            return 1
        if trial and trial["boot"] != m.boot():
            undo(m, trial, "reverted", "La machine s'est arrêtée pendant l'essai : l'ancien réglage est revenu au démarrage.", live=False)
        elif trial and m.run(["systemctl", "start", "--no-block", TIMER], 20).returncode:
            # Même noyau (« systemctl soft-reboot ») : la minuterie a disparu avec les autres unités. Déjà armée, cet ordre n'y change rien.
            return 1                                     # OnFailure : retour immédiat
    return 0


def authorize(payload: dict) -> tuple:
    """(compte, adresse) de celui qui demande."""
    sys.path.insert(0, str(HERE))
    import spambuntu_accounts as accounts
    try:
        return accounts.Store().holder(payload.get("ticket"), RIGHT), str(payload.get("ip") or "")[:45]
    except accounts.AccountError as exc:
        raise NetworkError(str(exc)) from None


def read_stdin() -> dict:
    raw = sys.stdin.buffer.read(65537)
    try:
        data = json.loads(raw) if len(raw) <= 65536 else None
    except (ValueError, RecursionError):
        data = None
    if not isinstance(data, dict):
        raise NetworkError("Demande illisible")
    return data


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-reseau", description="réseau de cette machine, réglé depuis la console")
    ap.add_argument("command", choices=("state", "check", "try", "confirm", "abandon", "revert", "apply", "expire", "boot"))
    command, m = ap.parse_args(argv).command, Machine()
    system = command in ("revert", "apply", "expire", "boot")
    try:
        if os.geteuid() != 0:
            raise NetworkError("Cette commande doit être exécutée en root")
        if system:
            return {"revert": lambda: cmd_back(m, "Ancien réglage remis à la demande d'un administrateur."), "apply": lambda: cmd_apply(m), "boot": lambda: cmd_boot(m),
                    "expire": lambda: cmd_back(m, "Personne n'a confirmé dans le délai : l'ancien réglage est revenu.")}[command]()
        if command == "state":
            result = cmd_state(m)
        else:
            payload = read_stdin()
            actor, ip = authorize(payload)
            result = view(m.prepare(payload)) if command == "check" else {"try": cmd_try, "confirm": cmd_confirm, "abandon": cmd_abandon}[command](m, payload, actor, ip)
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except (NetworkError, OSError) as exc:
        if system:
            print(f"Erreur : {exc}", file=sys.stderr)
        else:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    sys.exit(main())
