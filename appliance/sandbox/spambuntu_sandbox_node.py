#!/usr/bin/env python3
"""Nœud « sandbox » de Spambuntu (rôle installé par l'entrée « Installer Spambuntu Sandbox » de l'ISO).

  spambuntu-sandbox status | check [--json]                 état du nœud ; prérequis de détonation (moteur, image, appairage)
  spambuntu-sandbox pair --gateway HÔTE --code CODE          appairage avec la passerelle (code donné par sa console)
  spambuntu-sandbox unpair                                   oublie la passerelle
  spambuntu-sandbox image install FICHIER [--unsigned]       installe ou met à jour l'image de détonation
  spambuntu-sandbox image show                               image installée
  spambuntu-sandbox configure [--engine M] [--slots N] [--memory MO] [--vcpus N]
  spambuntu-sandbox test [FICHIER]                           détonation locale (sans fichier : échantillon inoffensif fourni)
  spambuntu-sandbox firewall render|apply --gateway IP […]   règles nftables (« pair » les pose tout seul)

Ce nœud n'a ni console web ni service ouvert : il ne fait que joindre la passerelle (modèle « tirer »).
Les contrôles s'appuient sur des chemins injectables pour être testés sans matériel.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # exécuté avec python3 -I
import spambuntu_sandbox_image as images  # noqa: E402
import spambuntu_sandbox_pki as pki  # noqa: E402
import spambuntu_sandbox_report as reports  # noqa: E402
import spambuntu_sandbox_vmm as vmm  # noqa: E402
import spambuntu_sandbox_worker as worker  # noqa: E402

DEFAULT_GATEWAY_PORT = 8444
GROUP = "spambuntu-sandbox"
SERVICES = ("spambuntu-sandbox-vmm.service", "spambuntu-sandbox-worker.service")


class NodeError(Exception):
    """Opération impossible (message pour l'administrateur du worker)."""


@dataclass
class Paths:
    root: Path = Path("/")

    def p(self, rel: str) -> Path:
        return self.root / rel.lstrip("/")

    @property
    def cpuinfo(self) -> Path: return self.p("/proc/cpuinfo")
    @property
    def meminfo(self) -> Path: return self.p("/proc/meminfo")
    @property
    def kvm(self) -> Path: return self.p("/dev/kvm")
    @property
    def qemu(self) -> Path: return self.p(vmm.QEMU)
    @property
    def images(self) -> Path: return self.p("/var/lib/spambuntu/sandbox/images")
    @property
    def etc(self) -> Path: return self.p("/etc/spambuntu")
    @property
    def role_file(self) -> Path: return self.etc / "role"
    @property
    def conf_dir(self) -> Path: return self.etc / "sandbox"
    @property
    def worker_conf(self) -> Path: return self.conf_dir / "worker.json"
    @property
    def vmm_conf(self) -> Path: return self.conf_dir / "vmm.json"
    @property
    def nft_conf(self) -> Path: return self.conf_dir / "nftables.conf"
    @property
    def pin(self) -> Path: return self.conf_dir / "image.pin"
    @property
    def relay_key(self) -> Path: return self.conf_dir / "relay.pub"
    @property
    def update_state(self) -> Path: return self.p(str(worker.UPDATE_STATE))
    @property
    def pubkey(self) -> Path: return self.etc / "update-pubkey.pem"
    @property
    def version_file(self) -> Path: return self.p("/opt/spambuntu/current/VERSION")


@dataclass
class Check:
    id: str
    level: str           # ok | warn | error
    message: str
    hint: str = ""

    def as_dict(self) -> dict:
        return {"id": self.id, "level": self.level, "message": self.message, "hint": self.hint}


VMWARE_HINT = ("VMware : éteindre la VM, Modifier les paramètres > Processeur > cocher « Exposer la virtualisation "
               "assistée par le matériel au système d'exploitation invité » (vhv.enable = TRUE), puis la rallumer.")


def _cpu_flags(cpuinfo: Path) -> set[str]:
    try:
        for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("flags"):
                return set(line.partition(":")[2].split())
    except OSError:
        pass
    return set()


def _memory_mb(meminfo: Path) -> int:
    try:
        return int(re.search(r"MemTotal:\s+(\d+) kB", meminfo.read_text(encoding="ascii"))[1]) // 1024
    except (OSError, TypeError, ValueError):
        return 0


def run_checks(paths: Paths | None = None) -> list[Check]:
    paths = paths or Paths()
    out: list[Check] = []
    conf = vmm.load_conf(paths.vmm_conf)

    # Sans virtualisation matérielle, l'émulation prend le relais : c'est lent, mais le nœud reste utilisable.
    flags = _cpu_flags(paths.cpuinfo)
    has_qemu = os.access(paths.qemu, os.X_OK)
    missing = "warn" if has_qemu else "error"
    if flags & {"vmx", "svm"}:
        out.append(Check("cpu_virt", "ok", "Le processeur expose la virtualisation matérielle (VT-x / AMD-V)."))
    else:
        out.append(Check("cpu_virt", missing, "Le processeur n'expose pas VT-x / AMD-V.",
                         VMWARE_HINT if "hypervisor" in flags else "Activer VT-x / AMD-V dans le BIOS de la machine."))
    if not paths.kvm.exists():
        out.append(Check("kvm", missing, "/dev/kvm est absent.", "Charger le module kvm_intel ou kvm_amd ; voir le contrôle précédent."))
    elif not os.access(paths.kvm, os.R_OK | os.W_OK):
        out.append(Check("kvm", missing, "/dev/kvm n'est pas accessible en lecture/écriture.", "Vérifier le groupe kvm du compte spambuntu-sandbox-vm."))
    else:
        out.append(Check("kvm", "ok", "/dev/kvm est disponible."))
    out.append(Check("qemu", "ok", "QEMU est installé.") if has_qemu else Check("qemu", "error", "QEMU n'est pas installé.", "sudo apt install qemu-system-x86"))

    image = None
    try:
        image, manifest = images.verified(paths.images, paths.pin)
        out.append(Check("images", "ok", f"Image de détonation {manifest['version']} (Ubuntu {manifest.get('ubuntu', '?')}, noyau {manifest.get('kernel_release', '?')}) présente et vérifiée."))
    except images.ImageError as exc:
        out.append(Check("images", "error", str(exc)))

    pool = vmm.engines(paths.kvm, str(paths.qemu))
    reason = pool[0].unavailable(image) if image else "aucune image installée"
    out.append(Check("firecracker", "ok", "Firecracker est disponible.") if not reason else Check("firecracker", "ok", f"Firecracker non utilisé ({reason}) : QEMU le remplace."))
    try:
        engine = vmm.choose(image or paths.images, conf["engine"], pool)
        if engine.name == "qemu-tcg":
            out.append(Check("engine", "warn", "Moteur : émulation logicielle (QEMU TCG). Les analyses marchent, mais prennent quatre à dix fois plus de temps.", VMWARE_HINT))
        else:
            out.append(Check("engine", "ok", f"Moteur : {reports.ENGINES[engine.name]}."))
    except vmm.VmError as exc:
        out.append(Check("engine", "error", str(exc)))

    total, needed = _memory_mb(paths.meminfo), conf["slots"] * (conf["memory_mb"] + 256) + 700
    if total and total < needed:
        out.append(Check("memory", "warn", f"{total} Mo de mémoire pour {conf['slots']} analyse(s) simultanée(s) : {needed} Mo conseillés.", "spambuntu-sandbox configure --slots 1"))
    if paths.worker_conf.is_file():
        try:
            data = json.loads(paths.worker_conf.read_text(encoding="utf-8"))
            out.append(Check("pairing", "ok", f"Ce nœud est appairé à la passerelle {data.get('gateway', '')}."))
            told = worker.update_state(paths.update_state)
            if not paths.relay_key.is_file():
                out.append(Check("update", "warn", "Ce worker ne peut pas suivre la version de la passerelle : il a été appairé avant cette fonction.", "Appairer de nouveau ce worker."))
            elif told["state"] == "failed":
                out.append(Check("update", "warn", f"Mise à jour vers la version {told['version']} en échec : {told['message']}", "sudo spambuntu-update node --now"))
            else:
                out.append(Check("update", "ok", "Ce worker suit la version de la passerelle."))
        except (OSError, ValueError):
            out.append(Check("pairing", "error", "Le fichier d'appairage est illisible.", "Relancer l'appairage."))
    else:
        out.append(Check("pairing", "warn", "Ce nœud n'est pas encore appairé à une passerelle.",
                         "Console de la passerelle > Sandbox > Workers > Appairer un worker."))
    return out


# ------------------------------------------------------------------ pare-feu

def _ip(value: str):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        raise ValueError(f"adresse IP invalide : {value!r}") from None


def _net(value: str):
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        raise ValueError(f"réseau invalide : {value!r}") from None


def _port(value) -> int:
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"port invalide : {value!r}") from None
    if not 1 <= port <= 65535:
        raise ValueError(f"port invalide : {value!r}")
    return port


def _addr_rule(addr, direction: str) -> str:
    family = "ip6" if addr.version == 6 else "ip"
    return f"{family} {direction} {addr}"


def render_firewall(gateway: str, port: int = DEFAULT_GATEWAY_PORT, ssh_from: list[str] | None = None,
                    extra: list[str] | None = None) -> str:
    """Jeu de règles nftables du worker : tout est refusé, sauf SSH d'administration, et vers la passerelle.

    Le trafic des microVM (forward) est refusé : leur sortie réseau n'est ouverte que par le worker, jamais ici.
    `extra` : « IP:protocole:port » (par exemple un serveur NTP ou DNS interne).
    """
    gw = _ip(gateway)
    port = _port(port)
    lines = [
        "# Géré par Spambuntu : ne pas modifier (spambuntu-sandbox firewall apply)",
        "table inet spambuntu_sandbox",                 # (re)création idempotente de NOTRE table seulement
        "delete table inet spambuntu_sandbox",
        "table inet spambuntu_sandbox {",
        "  chain input {",
        "    type filter hook input priority 0; policy drop;",
        "    ct state established,related accept",
        '    iifname "lo" accept',
        "    ip protocol icmp accept",
        "    meta l4proto ipv6-icmp accept",
        "    udp sport 67 udp dport 68 accept",             # bail DHCP (renouvellement)
    ]
    if ssh_from:
        for net in ssh_from:
            n = _net(net)
            lines.append(f"    {_addr_rule(n, 'saddr')} tcp dport 22 accept")
    else:
        lines.append("    tcp dport 22 accept")
    lines += [
        "  }",
        "  chain forward {",
        "    type filter hook forward priority 0; policy drop;",
        "  }",
        "  chain output {",
        "    type filter hook output priority 0; policy drop;",
        "    ct state established,related accept",
        '    oifname "lo" accept',
        "    ip protocol icmp accept",
        "    meta l4proto ipv6-icmp accept",
        "    udp sport 68 udp dport 67 accept",
        f"    {_addr_rule(gw, 'daddr')} tcp dport {port} accept",
    ]
    for item in extra or []:
        parts = item.split(":")
        if len(parts) < 3:
            raise ValueError(f"règle supplémentaire invalide : {item!r} (attendu IP:protocole:port)")
        addr_text, proto, port_text = ":".join(parts[:-2]), parts[-2].lower(), parts[-1]
        if proto not in ("tcp", "udp"):
            raise ValueError(f"protocole invalide : {proto!r}")
        lines.append(f"    {_addr_rule(_ip(addr_text), 'daddr')} {proto} dport {_port(port_text)} accept")
    lines += ["  }", "}", ""]
    return "\n".join(lines)


def apply_firewall(text: str, paths: Paths | None = None, load: bool = True) -> Path:
    paths = paths or Paths()
    paths.nft_conf.parent.mkdir(parents=True, exist_ok=True)
    tmp = paths.nft_conf.with_suffix(".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.chmod(tmp, 0o600)
    if load:
        check = subprocess.run(["nft", "-c", "-f", str(tmp)], capture_output=True, text=True)
        if check.returncode != 0:
            tmp.unlink(missing_ok=True)
            raise RuntimeError(f"règles nftables refusées : {check.stderr.strip()}")
    os.replace(tmp, paths.nft_conf)
    if load:
        subprocess.run(["nft", "-f", str(paths.nft_conf)], check=True)
    return paths.nft_conf


# ------------------------------------------------------------------ état

def read_role(paths: Paths | None = None) -> str:
    paths = paths or Paths()
    try:
        value = paths.role_file.read_text(encoding="utf-8").strip()
    except OSError:
        return "gateway"
    return value if value in ("gateway", "sandbox") else "gateway"


def status(paths: Paths | None = None) -> dict:
    paths = paths or Paths()
    try:
        version = paths.version_file.read_text(encoding="utf-8").strip()
    except OSError:
        version = "?"
    checks = run_checks(paths)
    return {"role": read_role(paths), "version": version, "paired": paths.worker_conf.is_file(),
            "ready": not any(c.level == "error" for c in checks) and paths.worker_conf.is_file(),
            "checks": [c.as_dict() for c in checks]}


def _print_checks(checks: list[Check]) -> None:
    marks = {"ok": "[ OK ]", "warn": "[ !! ]", "error": "[FAIL]"}
    for c in checks:
        print(f"{marks[c.level]} {c.message}")
        if c.hint and c.level != "ok":
            print(f"       -> {c.hint}")


# ------------------------------------------------------------------ écriture des réglages

def _write(path: Path, data: bytes, mode: int) -> None:
    """Fichier lisible par root et, selon `mode`, par le compte du worker."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    with contextlib.suppress(KeyError, PermissionError, ImportError):
        import grp
        os.chown(tmp, 0, grp.getgrnam(GROUP).gr_gid)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def restart_services(names=SERVICES) -> None:
    if Path("/run/systemd/system").is_dir():
        for name in names:
            subprocess.run(["systemctl", "restart", name], check=False)


def configure(paths: Paths, changes: dict) -> dict:
    conf = vmm.validate_conf({**vmm.load_conf(paths.vmm_conf), **{k: v for k, v in changes.items() if v is not None}})
    _write(paths.vmm_conf, json.dumps(conf).encode(), 0o644)
    return conf


# ------------------------------------------------------------------ appairage

def resolve(gateway: str) -> tuple:
    """(nom saisi, adresse IP, port). L'adresse est figée : le pare-feu du worker bloque ensuite le DNS."""
    text, port = gateway.strip(), DEFAULT_GATEWAY_PORT
    if m := re.fullmatch(r"\[([0-9a-fA-F:.]+)\](?::(\d+))?", text):
        text, port = m.group(1), _port(m.group(2) or port)
    elif text.count(":") == 1:
        text, _, number = text.partition(":")
        port = _port(number)
    if not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", text):
        raise NodeError(f"Adresse de passerelle invalide : {gateway[:80]!r}")
    try:
        return text, str(ipaddress.ip_address(text)), port
    except ValueError:
        pass
    try:
        return text, socket.getaddrinfo(text, port, type=socket.SOCK_STREAM)[0][4][0], port
    except OSError:
        raise NodeError(f"Nom de passerelle introuvable : {text} (utilisez son adresse IP)") from None


def fetch_ca(address: str, port: int) -> tuple:
    """Certificat de l'autorité annoncé par la passerelle, PAS ENCORE vérifié, et écart d'horloge en secondes."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE      # vérifié juste après par l'empreinte contenue dans le code
    gateway = worker.Gateway.__new__(worker.Gateway)
    gateway.host, gateway.port, gateway.context = address, port, context
    code, content = gateway.request("GET", "/v1/ca", timeout=20, limit=16384)
    try:
        data = json.loads(content)
        if code != 200 or not isinstance(data["ca"], str):
            raise ValueError
        return data["ca"].encode("ascii"), int(data["time"]) - int(time.time())
    except (ValueError, KeyError, TypeError, UnicodeEncodeError):
        raise NodeError("Cette adresse ne répond pas comme une passerelle Spambuntu") from None


def pair(gateway: str, code: str, name: str = "", ssh_from=(), allow=(), paths: Paths | None = None, firewall: bool = True) -> dict:
    """Appairage complet. Rien n'est remplacé tant que la passerelle n'a pas délivré le certificat."""
    paths = paths or Paths()
    host, address, port = resolve(gateway)
    try:
        secret, mark = pki.read_code(code)
    except pki.PkiError as exc:
        raise NodeError(str(exc)) from None
    rules = render_firewall(address, port, list(ssh_from), list(allow)) if firewall else ""
    previous = paths.nft_conf.read_text(encoding="utf-8") if firewall and paths.nft_conf.is_file() else ""
    if previous:
        apply_firewall(rules, paths)                                      # réappairage : la nouvelle passerelle doit être joignable
    try:
        ca, skew = fetch_ca(address, port)
        if pki.ca_mark(pki.fingerprint(ca)) != mark:
            raise NodeError("L'autorité de cette passerelle ne correspond pas au code : mauvaise adresse, code mal recopié ou connexion interceptée. Rien n'a été envoyé.")
        with tempfile.TemporaryDirectory() as tmp:
            key, trusted = Path(tmp) / "worker.key", Path(tmp) / "ca.crt"
            pki.new_key(key)
            trusted.write_bytes(ca)
            label = re.sub(r"[^\w.-]", "", name or socket.gethostname())[:60] or "worker"
            answer = worker.Gateway(address, port, trusted, None, None).call("/v1/pair", {"code": secret, "csr": pki.new_request(key).decode("ascii"), "name": label}, 30)
            cert, relay = str(answer.get("cert", "")).encode("ascii", "replace"), str(answer.get("relay", "")).encode("ascii", "replace")
            if b"BEGIN CERTIFICATE" not in cert:
                raise NodeError("Réponse d'appairage invalide")
            _write(paths.conf_dir / "worker.key", key.read_bytes(), 0o640)
        _write(paths.conf_dir / "worker.crt", cert, 0o644)
        _write(paths.conf_dir / "gateway-ca.crt", ca, 0o644)
        if relay.startswith(b"-----BEGIN PUBLIC KEY-----") and len(relay) < 1000:
            _write(paths.relay_key, relay, 0o644)                          # clé qui signera les versions transmises par cette passerelle
        else:
            paths.relay_key.unlink(missing_ok=True)
        _write(paths.worker_conf, json.dumps({"gateway": host, "address": address, "port": port, "name": label, "worker": answer.get("worker")}, ensure_ascii=False).encode(), 0o640)
    except (NodeError, worker.WorkerError, ssl.SSLError) as exc:
        if previous:
            apply_firewall(previous, paths)
        hint = " L'horloge de ce nœud est décalée : réglez-la." if isinstance(exc, worker.WorkerError) and "not yet valid" in str(exc) else ""
        raise NodeError(f"{exc}{hint}") from None
    if firewall and not previous:
        apply_firewall(rules, paths)
    return {"gateway": host, "address": address, "port": port, "name": label, "skew": skew}


def unpair(paths: Paths | None = None) -> None:
    paths = paths or Paths()
    for name in ("worker.json", "worker.key", "worker.crt", "gateway-ca.crt", "relay.pub"):
        with contextlib.suppress(FileNotFoundError):
            (paths.conf_dir / name).unlink()


# ------------------------------------------------------------------ essai local

SAMPLE = b"""#!/bin/sh
# Echantillon inoffensif de Spambuntu : ecrit un fichier et tente une connexion (vers le faux reseau de la microVM).
echo essai > /tmp/essai-sandbox.txt
curl -s http://essai.sandbox.test/fichier > /dev/null
"""


def local_test(path: Path | None, ask=vmm.ask) -> dict:
    import spambuntu_sandbox as sb
    data = path.read_bytes() if path else SAMPLE
    if len(data) > worker.MAX_SAMPLE:
        raise NodeError("Fichier trop gros")
    name = path.name if path else "essai.sh"
    task = {"sha256": hashlib.sha256(data).hexdigest(), "name": name, "kind": sb.sniff(data, name), "timeout": 90}
    result = worker.detonate(data, task, ask)
    report = result["guest"]
    score = reports.score_of(report)
    return {"engine": result["engine"], "seconds": result["duration_ms"] // 1000, "score": score, "verdict": reports.verdict_of(score), "report": report,
            "behaviors": reports.behaviors_of(report)}


# ------------------------------------------------------------------ ligne de commande

def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="spambuntu-sandbox", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, text in (("check", "prérequis de détonation"), ("status", "état du nœud")):
        sub.add_parser(name, help=text).add_argument("--json", action="store_true")
    pa = sub.add_parser("pair", help="appairage avec la passerelle")
    pa.add_argument("--gateway", required=True, metavar="HÔTE[:PORT]")
    pa.add_argument("--code", required=True, help="code affiché par la console de la passerelle (15 minutes, un seul usage)")
    pa.add_argument("--name", default="", help="nom affiché dans la console (par défaut : nom de la machine)")
    pa.add_argument("--no-firewall", action="store_true", help="ne touche pas au pare-feu (essais)")
    sub.add_parser("unpair", help="oublie la passerelle")
    im = sub.add_parser("image", help="image de détonation")
    im.add_argument("action", choices=["install", "show"])
    im.add_argument("file", nargs="?")
    im.add_argument("--unsigned", action="store_true", help="accepte une image non signée (construite par vous)")
    co = sub.add_parser("configure", help="moteur et ressources")
    co.add_argument("--engine", choices=vmm.ENGINES)
    co.add_argument("--slots", type=int, help="analyses simultanées")
    co.add_argument("--memory", type=int, dest="memory_mb", help="mémoire d'une microVM, en Mo")
    co.add_argument("--vcpus", type=int, help="processeurs d'une microVM")
    te = sub.add_parser("test", help="détonation locale")
    te.add_argument("file", nargs="?")
    te.add_argument("--json", action="store_true")
    fw = sub.add_parser("firewall", help="règles nftables")
    fw.add_argument("action", choices=["render", "apply"])
    fw.add_argument("--gateway", required=True)
    fw.add_argument("--port", type=int, default=DEFAULT_GATEWAY_PORT)
    for p in (pa, fw):
        p.add_argument("--ssh-from", action="append", default=[], metavar="RÉSEAU")
        p.add_argument("--allow", action="append", default=[], metavar="IP:tcp|udp:PORT")
    return ap


def run(args) -> int:
    if args.cmd == "check":
        checks = run_checks(Paths())
        if args.json:
            print(json.dumps([c.as_dict() for c in checks], ensure_ascii=False, indent=2))
        else:
            _print_checks(checks)
        return 1 if any(c.level == "error" for c in checks) else 0
    if args.cmd == "status":
        st = status(Paths())
        if args.json:
            print(json.dumps(st, ensure_ascii=False, indent=2))
        else:
            print(f"Rôle : {st['role']} · version {st['version']} · {'appairé' if st['paired'] else 'non appairé'}")
            _print_checks([Check(**c) for c in st["checks"]])
        return 0
    if args.cmd == "firewall" and args.action == "render":
        print(render_firewall(args.gateway, args.port, args.ssh_from, args.allow), end="")
        return 0
    if args.cmd == "image" and args.action == "show":
        directory, data = images.verified(Paths().images, Paths().pin)
        print(f"Image {data['version']} · noyau {data['kernel_release']} · Firecracker : {data.get('firecracker_version', 'absent')} · "
              f"{'signée' if (directory / 'manifest.json.sig').is_file() else 'non signée'} · {directory}")
        return 0
    if os.geteuid() != 0:
        raise NodeError("cette commande doit être exécutée en root")
    if args.cmd == "firewall":
        print(f"Règles écrites et chargées : {apply_firewall(render_firewall(args.gateway, args.port, args.ssh_from, args.allow))}")
    elif args.cmd == "pair":
        done = pair(args.gateway, args.code, args.name, args.ssh_from, args.allow, firewall=not args.no_firewall)
        print(f"Appairé avec {done['gateway']} ({done['address']}:{done['port']}) sous le nom « {done['name']} ».")
        if abs(done["skew"]) > 300:
            print(f"Attention : l'horloge de ce nœud est décalée de {abs(done['skew']) // 60} minutes par rapport à la passerelle.")
        restart_services()
        _print_checks([c for c in run_checks() if c.level != "ok"])
    elif args.cmd == "unpair":
        unpair()
        restart_services(SERVICES[1:])
        print("Passerelle oubliée. Révoquez aussi ce worker dans la console de la passerelle.")
    elif args.cmd == "image":
        if not args.file:
            raise NodeError("indiquez l'archive de l'image")
        data = images.install(Path(args.file), Paths().images, Paths().pin, Paths().pubkey, args.unsigned)
        print(f"Image {data['version']} installée ({'signature vérifiée' if data['signed'] else 'non signée'}).")
    elif args.cmd == "configure":
        conf = configure(Paths(), {k: getattr(args, k) for k in vmm.DEFAULTS})
        restart_services()
        print(" · ".join(f"{k} = {v}" for k, v in conf.items()))
    elif args.cmd == "test":
        result = local_test(Path(args.file) if args.file else None)
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(f"{reports.VERDICT_LABELS[result['verdict']]} (score {result['score']}) en {result['seconds']} s avec {reports.ENGINES[result['engine']]}")
            for b in result["behaviors"]:
                print(f"  {b['points']:3}  {b['title']}" + (f" : {b['evidence'][0]}" if b["evidence"] else ""))
            for note in result["report"]["notes"]:
                print(f"       note : {note}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        return run(args)
    except (NodeError, ValueError, RuntimeError, OSError, subprocess.CalledProcessError, images.ImageError, vmm.VmError, pki.PkiError, worker.WorkerError, reports.ReportError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
