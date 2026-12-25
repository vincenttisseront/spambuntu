#!/usr/bin/env python3
"""Lanceur de microVM du worker Spambuntu (service root `spambuntu-sandbox-vmm`, socket Unix local).

Séparation des rôles : le worker, qui parle au réseau et détient la clé, n'a aucun privilège et ne touche jamais au
moniteur de machine virtuelle ; ce programme, qui a les privilèges, n'a pas de réseau et n'interprète rien de ce que la
microVM rend. Le moniteur (QEMU ou Firecracker) tourne sous un troisième compte, `spambuntu-sandbox-vm`, sans réseau.

Protocole (une demande par connexion) : une ligne JSON {"op": "run", "size": N, "timeout": S} puis N octets (disque
d'entrée). Réponse : une ligne JSON {"ok", "engine", "end", "seconds", "console", "size"} puis `size` octets (disque de
rapport brut, à traiter comme une entrée hostile). {"op": "status"} : moteurs disponibles et image installée.

Chaque microVM : racine en lecture seule, disque d'entrée en lecture seule, disque de rapport de taille fixe, aucune carte
réseau, mémoire et processeurs bornés, arrêt forcé au terme du délai, répertoire supprimé ensuite.
"""
from __future__ import annotations

import contextlib
import grp
import json
import os
import pwd
import resource
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # exécuté avec python3 -I
import spambuntu_sandbox_image as images  # noqa: E402
import spambuntu_sandbox_report as reports  # noqa: E402

SOCKET = Path("/run/spambuntu-sandbox/vmm.sock")
VM_DIR = Path("/var/lib/spambuntu/sandbox/vm")
CONF = Path("/etc/spambuntu/sandbox/vmm.json")
VM_USER, WORKER_USER = "spambuntu-sandbox-vm", "spambuntu-sandbox"
QEMU = "/usr/bin/qemu-system-x86_64"
KVM = Path("/dev/kvm")
MAX_INPUT = 160 * 1024 * 1024
DEFAULTS = {"engine": "auto", "memory_mb": 1024, "vcpus": 2, "slots": 1}
ENGINES = ("auto", "firecracker", "qemu-kvm", "qemu-tcg")
TCG_FACTOR = 4                          # l'émulation logicielle est lente : les délais sont multipliés d'autant


class VmError(Exception):
    pass


def validate_conf(raw) -> dict:
    cfg = {**DEFAULTS, **(raw if isinstance(raw, dict) else {})}
    if set(cfg) != set(DEFAULTS) or cfg["engine"] not in ENGINES:
        raise VmError("Moteur ou réglage inconnu")
    for key, low, high in (("memory_mb", 768, 8192), ("vcpus", 1, 8), ("slots", 1, 8)):
        if isinstance(cfg[key], bool) or not isinstance(cfg[key], int) or not low <= cfg[key] <= high:
            raise VmError(f"{key} : entier entre {low} et {high} attendu")
    return cfg


def load_conf(path: Path = CONF) -> dict:
    try:
        return validate_conf(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError, VmError):
        return dict(DEFAULTS)


# --------------------------------------------------------------------------- moteurs

class Vm:
    """Fichiers et limites d'une microVM."""

    def __init__(self, directory: Path, image: Path, conf: dict, ident: str = "vm"):
        self.dir, self.image, self.ident = Path(directory), Path(image), ident
        self.memory, self.vcpus = conf["memory_mb"], conf["vcpus"]
        self.input, self.report = self.dir / "entree.img", self.dir / "rapport.img"


def host_khz(cpuinfo: Path = Path("/proc/cpuinfo")) -> int:
    try:
        for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("cpu MHz"):
                return max(500_000, min(8_000_000, int(float(line.partition(":")[2]) * 1000)))
    except (OSError, ValueError):
        pass
    return 2_000_000


def _kvm(kvm: Path) -> str:
    if not kvm.exists():
        return "/dev/kvm absent"
    return "" if os.access(kvm, os.R_OK | os.W_OK) else "/dev/kvm inaccessible"


class Qemu:
    """QEMU, machine « microvm ». KVM si possible ; sinon émulation logicielle (TCG), lente mais sans prérequis matériel."""

    def __init__(self, accel: str, binary: str = QEMU, kvm: Path = KVM):
        self.accel, self.binary, self.kvm, self.name = accel, binary, kvm, f"qemu-{accel}"

    def unavailable(self, image: Path | None = None) -> str:
        """Raison pour laquelle ce moteur ne peut pas servir, ou ""."""
        if not os.access(self.binary, os.X_OK):
            return "qemu-system-x86_64 n'est pas installé"
        return _kvm(self.kvm) if self.accel == "kvm" else ""

    def boot_args(self) -> str:
        args = "console=ttyS0 root=/dev/vda ro rootfstype=squashfs init=/sbin/spambuntu-init quiet loglevel=3 panic=-1 reboot=t random.trust_cpu=on"
        # En émulation, le noyau n'arrive pas toujours à étalonner son horloge (il se fige alors au démarrage) : on lui donne la fréquence.
        return args if self.accel == "kvm" else f"{args} tsc_early_khz={host_khz()}"

    def prepare(self, vm: Vm, uid: int, gid: int) -> None:
        pass

    def command(self, vm: Vm, uid: int, gid: int) -> list:
        accel = ["-accel", "kvm", "-cpu", "host"] if self.accel == "kvm" else ["-accel", "tcg,thread=multi,tb-size=256", "-cpu", "max"]
        cmd = [self.binary, "-M", "microvm,isa-serial=on,rtc=on", *accel, "-m", str(vm.memory), "-smp", str(vm.vcpus if self.accel == "kvm" else 1),
               "-no-user-config", "-nodefaults", "-nographic", "-no-reboot", "-monitor", "none", "-serial", "stdio",
               "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
               "-kernel", str(vm.image / "vmlinux"), "-append", self.boot_args()]
        for ident, path, readonly in (("racine", vm.image / "rootfs.squashfs", True), ("entree", vm.input, True), ("rapport", vm.report, False)):
            cmd += ["-drive", f"id={ident},file={path},format=raw,if=none,readonly={'on' if readonly else 'off'}", "-device", f"virtio-blk-device,drive={ident}"]
        return cmd

    privileged = False


class Firecracker:
    """Firecracker (KVM obligatoire), enfermé par son « jailer » quand il est fourni : chroot, compte dédié, cgroup."""

    name = "firecracker"
    CHROOT = "chroot"

    def __init__(self, kvm: Path = KVM):
        self.kvm = kvm

    def unavailable(self, image: Path | None = None) -> str:
        if image is None or not os.access(image / "firecracker", os.X_OK):
            return "Firecracker n'est pas fourni avec cette image"
        return _kvm(self.kvm)

    @staticmethod
    def jailed(vm: Vm) -> bool:
        return os.access(vm.image / "jailer", os.X_OK)

    def config(self, vm: Vm) -> dict:
        """Configuration JSON (--config-file). Aucune interface réseau, aucun vsock, aucun service de métadonnées."""
        base = Path("/") if self.jailed(vm) else None

        def path(real: Path) -> str:
            return str(base / real.name) if base else str(real)
        drives = [("racine", vm.image / "rootfs.squashfs", True), ("entree", vm.input, True), ("rapport", vm.report, False)]
        return {
            "boot-source": {"kernel_image_path": path(vm.image / "vmlinux"),
                            "boot_args": "console=ttyS0 root=/dev/vda ro rootfstype=squashfs init=/sbin/spambuntu-init quiet loglevel=3 reboot=k panic=1 pci=off"},
            "drives": [{"drive_id": ident, "path_on_host": path(real), "is_root_device": False, "is_read_only": ro} for ident, real, ro in drives],
            "machine-config": {"vcpu_count": vm.vcpus, "mem_size_mib": vm.memory, "smt": False},
        }

    def jail(self, vm: Vm) -> Path:
        return vm.dir / self.CHROOT / "firecracker" / vm.ident / "root"

    def prepare(self, vm: Vm, uid: int, gid: int) -> None:
        text = json.dumps(self.config(vm))
        if not self.jailed(vm):
            (vm.dir / "vm.json").write_text(text, encoding="utf-8")
            return
        root = self.jail(vm)
        root.mkdir(parents=True)
        for source in (vm.image / "vmlinux", vm.image / "rootfs.squashfs", vm.input, vm.report):
            os.link(source, root / source.name)              # même système de fichiers : aucun octet recopié
        (root / "vm.json").write_text(text, encoding="utf-8")

    def command(self, vm: Vm, uid: int, gid: int) -> list:
        if not self.jailed(vm):
            return [str(vm.image / "firecracker"), "--no-api", "--config-file", str(vm.dir / "vm.json")]
        memory = (vm.memory + 128) * 1024 * 1024
        return [str(vm.image / "jailer"), "--id", vm.ident, "--exec-file", str(vm.image / "firecracker"), "--uid", str(uid), "--gid", str(gid),
                "--chroot-base-dir", str(vm.dir / self.CHROOT), "--cgroup-version", "2", "--cgroup", f"memory.max={memory}", "--cgroup", "pids.max=64",
                "--resource-limit", f"fsize={reports.REPORT_DISK}", "--resource-limit", "no-file=256", "--", "--no-api", "--config-file", "/vm.json"]

    @property
    def privileged(self) -> bool:                                  # le jailer a besoin de root ; il abandonne ses droits lui-même
        return True


def engines(kvm: Path = KVM, qemu: str = QEMU) -> list:
    """Du plus rapide et du mieux isolé au plus lent."""
    return [Firecracker(kvm), Qemu("kvm", qemu, kvm), Qemu("tcg", qemu, kvm)]


def choose(image: Path | None, wanted: str = "auto", available=None):
    """Moteur à utiliser. Un moteur demandé explicitement n'est jamais remplacé en silence par un autre."""
    pool = available or engines()
    if wanted != "auto":
        engine = next(e for e in pool if e.name == wanted)
        reason = engine.unavailable(image)
        if reason:
            raise VmError(f"{reports.ENGINES[wanted]} : {reason}")
        return engine
    for engine in pool:
        if not engine.unavailable(image):
            return engine
    raise VmError("Aucun moteur de microVM utilisable (QEMU absent)")


# --------------------------------------------------------------------------- exécution

CLONE_NEWIPC, CLONE_NEWNET = 0x08000000, 0x40000000
PR_SET_PDEATHSIG, PR_SET_NO_NEW_PRIVS = 1, 38


def _confine(vm: Vm, uid: int, gid: int, groups: list, drop: bool, cpu_seconds: int):
    import ctypes                                                   # ici seulement : le worker importe ce module sous des restrictions mémoire strictes
    libc = ctypes.CDLL(None, use_errno=True)

    def run():                                                      # dans le processus fils, avant exec
        libc.prctl(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0)        # la microVM ne survit pas au lanceur
        os.unshare(CLONE_NEWNET | CLONE_NEWIPC)
        os.nice(5)
        os.umask(0o077)
        for limit, value in ((resource.RLIMIT_CORE, 0), (resource.RLIMIT_FSIZE, reports.REPORT_DISK), (resource.RLIMIT_CPU, cpu_seconds)):
            resource.setrlimit(limit, (value, value))
        if drop:
            resource.setrlimit(resource.RLIMIT_AS, ((vm.memory + 2560) * 1024 * 1024,) * 2)
            os.setgroups(groups)
            os.setgid(gid)
            os.setuid(uid)
            libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
    return run


def _progress(disk) -> int:
    """0 : l'agent n'a rien écrit ; 1 : analyse en cours ; 2 : rapport final (en-têtes seulement : rien d'autre n'est interprété ici)."""
    heads = []
    for offset in (0, reports.SLOT):
        disk.seek(offset)
        heads.append(reports.read_header(disk.read(reports.HEADER.size)))
    return 2 if any(h and h[3] for h in heads) else 1 if any(heads) else 0


def run_vm(*args, tries: int = 3, **kwargs) -> dict:
    """Lance une microVM (voir _run_once). Un démarrage manqué, avant que l'échantillon ait pu agir, est retenté."""
    for left in reversed(range(tries)):
        result = _run_once(*args, **kwargs)
        if result.pop("booted") or not left or result["end"] == "annulé":
            return result
        print(f"microVM non démarrée ({result['end']}, code {result['status']}) : nouvel essai", file=sys.stderr, flush=True)
    return result


def _run_once(engine, image: Path, payload: bytes, timeout: int, conf: dict, vm_dir: Path = VM_DIR, user: str = VM_USER, stop=None) -> dict:
    """Lance une microVM sur `payload` ; renvoie {"engine", "end": fin|délai|arrêt|annulé, "status", "seconds", "console", "disk", "booted"}."""
    account = pwd.getpwnam(user)
    uid, gid = account.pw_uid, account.pw_gid
    groups = [grp.getgrnam("kvm").gr_gid] if KVM.exists() and any(g.gr_name == "kvm" for g in grp.getgrall()) else []
    ident = secrets.token_hex(6)
    directory = vm_dir / ident
    vm_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(vm_dir, 0o711)
    directory.mkdir(mode=0o711)
    started, end, tail = time.time(), "arrêt", bytearray()
    slow = TCG_FACTOR if engine.name == "qemu-tcg" else 1
    boot, hard = 30 * slow, timeout + 25 * slow                     # démarrage du noyau ; analyse et dernier rapport compris
    booted = 0
    try:
        vm = Vm(directory, image, conf, ident)
        with open(vm.input, "wb") as fh:
            fh.write(payload + b"\0" * (-len(payload) % 512))
        with open(vm.report, "wb") as fh:
            fh.truncate(reports.REPORT_DISK)
        for path, mode in ((vm.input, 0o440), (vm.report, 0o660)):
            os.chown(path, uid if path == vm.report else 0, gid)
            os.chmod(path, mode)
        engine.prepare(vm, uid, gid)
        proc = subprocess.Popen(engine.command(vm, uid, gid), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd="/",
                                env={"PATH": "/usr/bin:/bin"}, start_new_session=True,
                                preexec_fn=_confine(vm, uid, gid, groups, not engine.privileged, hard * vm.vcpus + 60))

        def drain():
            for chunk in iter(lambda: proc.stdout.read1(4096), b""):
                tail.extend(chunk)
                del tail[:-8192]
        reader = threading.Thread(target=drain, daemon=True)
        reader.start()
        try:
            with open(vm.report, "rb", buffering=0) as disk:
                while True:
                    ended, elapsed = proc.poll() is not None, time.time() - started
                    booted = max(booted, _progress(disk))
                    if ended or booted == 2:
                        end = "fin" if booted == 2 else "arrêt"
                        break
                    if stop is not None and stop.is_set():
                        end = "annulé"
                        break
                    if elapsed > hard or (not booted and elapsed > boot):
                        end = "délai"
                        break
                    time.sleep(0.25)
        finally:
            status = proc.poll()                                    # None : toujours en marche, donc arrêté par nous
            with contextlib.suppress(OSError):
                os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
            reader.join(2)
        with open(vm.report, "rb") as disk:
            content = disk.read(reports.REPORT_DISK)
        return {"engine": engine.name, "end": end, "status": status, "seconds": round(time.time() - started, 1), "console": bytes(tail).decode("utf-8", "replace")[-4000:], "disk": content, "booted": booted > 0}
    finally:
        shutil.rmtree(directory, ignore_errors=True)


# --------------------------------------------------------------------------- service

class Service:
    def __init__(self, store: Path = images.STORE, pin: Path = images.PIN, conf: Path = CONF):
        self.store, self.pin, self.conf_path = store, pin, conf
        self.lock, self.busy, self.stopping = threading.Lock(), 0, threading.Event()

    def status(self) -> dict:
        conf, out = load_conf(self.conf_path), {"ok": True, "image": "", "engine": "", "error": ""}
        image = None
        try:
            image, manifest = images.verified(self.store, self.pin)
            out["image"] = manifest["version"]
        except images.ImageError as exc:
            out["error"] = str(exc)
        out["engines"] = {e.name: e.unavailable(image) for e in engines()}
        try:
            out["engine"] = choose(image, conf["engine"]).name if image else ""
        except VmError as exc:
            out["error"] = str(exc)
        return {**out, "slots": conf["slots"], "memory_mb": conf["memory_mb"], "vcpus": conf["vcpus"], "factor": TCG_FACTOR if out["engine"] == "qemu-tcg" else 1}

    def run(self, payload: bytes, timeout: int) -> dict:
        conf = load_conf(self.conf_path)
        image, _ = images.verified(self.store, self.pin)
        engine = choose(image, conf["engine"])
        with self.lock:
            if self.busy >= conf["slots"]:
                raise VmError("Toutes les places sont occupées")
            self.busy += 1
        try:
            return run_vm(engine, image, payload, timeout, conf, stop=self.stopping)
        finally:
            with self.lock:
                self.busy -= 1

    def handle(self, conn: socket.socket) -> None:
        with conn, conn.makefile("rwb") as stream:
            conn.settimeout(60)
            try:
                request = json.loads(stream.readline(4096))
                if request.get("op") == "status":
                    answer, disk = self.status(), b""
                elif request.get("op") == "run":
                    size, timeout = request.get("size"), request.get("timeout")
                    if not isinstance(size, int) or not 0 < size <= MAX_INPUT or not isinstance(timeout, int) or not 10 <= timeout <= 3600:
                        raise VmError("Demande hors limites")
                    payload = stream.read(size)
                    if len(payload) != size:
                        raise VmError("Demande incomplète")
                    result = self.run(payload, timeout)
                    disk = result.pop("disk")
                    answer = {"ok": True, **result}
                else:
                    raise VmError("Demande inconnue")
            except (VmError, images.ImageError, OSError, ValueError, KeyError, AttributeError) as exc:
                answer, disk = {"ok": False, "error": str(exc) or type(exc).__name__}, b""
            with contextlib.suppress(OSError):
                stream.write(json.dumps({**answer, "size": len(disk)}, ensure_ascii=False).encode() + b"\n" + disk)
                stream.flush()


def _peer_allowed(conn: socket.socket) -> bool:
    uid = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
    try:
        return uid in (0, pwd.getpwnam(WORKER_USER).pw_uid)
    except KeyError:
        return uid == 0


def serve(path: Path = SOCKET, service: Service | None = None) -> None:
    service = service or Service()
    path.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(FileNotFoundError):
        path.unlink()
    shutil.rmtree(VM_DIR, ignore_errors=True)                       # restes d'un arrêt brutal
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    with contextlib.suppress(KeyError, PermissionError):
        os.chown(path, 0, grp.getgrnam(WORKER_USER).gr_gid)
        os.chmod(path, 0o660)
    server.listen(16)

    def stop(*_):
        service.stopping.set()
        server.close()
    signal.signal(signal.SIGTERM, stop)
    while not service.stopping.is_set():
        try:
            conn, _ = server.accept()
        except OSError:
            break
        if not _peer_allowed(conn):
            conn.close()
            continue
        threading.Thread(target=service.handle, args=(conn,), daemon=False).start()


def ask(request: dict, payload: bytes = b"", path: Path = SOCKET, timeout: float = 30) -> tuple:
    """Client (worker) : (réponse, disque de rapport brut). Lève VmError si le lanceur ne répond pas."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(timeout)
            conn.connect(str(path))
            with conn.makefile("rwb") as stream:
                stream.write(json.dumps({**request, "size": len(payload)}).encode() + b"\n" + payload)
                stream.flush()
                answer = json.loads(stream.readline(65536))
                disk = stream.read(answer.get("size", 0)) if 0 < answer.get("size", 0) <= reports.REPORT_DISK else b""
    except (OSError, ValueError) as exc:
        raise VmError(f"Le lanceur de microVM ne répond pas ({type(exc).__name__})") from None
    if not answer.get("ok"):
        raise VmError(str(answer.get("error", "échec du lanceur"))[:300])
    return answer, disk


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.exit("spambuntu-sandbox-vmm doit être lancé en root")
    serve()
