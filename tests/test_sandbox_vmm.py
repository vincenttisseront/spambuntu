"""Moteurs de microVM (commandes et configurations générées, sans rien lancer) et image de détonation."""
import hashlib
import io
import json
import os
import subprocess
import tarfile

import pytest

import spambuntu_sandbox_image as images
import spambuntu_sandbox_report as rep
import spambuntu_sandbox_vmm as vmm
from conftest import gen_keypair, sign

CONTENT = {"kernel": ("vmlinux", b"noyau"), "rootfs": ("rootfs.squashfs", b"racine"), "packages": ("packages.txt", b"liste")}


def make_image(directory, key=None, firecracker=False, alter=None, extra=None, version="20261225-0a1b2c3d"):
    directory.mkdir(parents=True, exist_ok=True)
    content = dict(CONTENT)
    if firecracker:
        content.update(firecracker=("firecracker", b"#!/bin/sh\n"), jailer=("jailer", b"#!/bin/sh\n"))
    manifest = {"schema": 1, "version": version, "ubuntu": "24.04", "kernel_release": "6.8.0-1-generic", "firecracker_version": "absent",
                **{k: {"file": n, "sha256": hashlib.sha256(d).hexdigest(), "size": len(d)} for k, (n, d) in content.items()}}
    raw = json.dumps(manifest).encode()
    files = {"manifest.json": raw, **{n: d for n, d in content.values()}, **(alter or {})}
    if key:
        files["manifest.json.sig"] = sign(raw, key, directory)
    path = directory / f"image-{len(files)}-{bool(alter)}.tar"
    with tarfile.open(path, "w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        if extra:
            tar.addfile(*extra)
    return path


@pytest.fixture
def store(tmp_path):
    priv, pub = gen_keypair(tmp_path / "cles")
    images._VERIFIED.clear()
    return {"store": tmp_path / "images", "pin": tmp_path / "etc" / "image.pin", "pubkey": pub}, priv


# --------------------------------------------------------------------------- image

def test_a_signed_image_is_installed_verified_and_replaced(store, tmp_path):
    where, key = store
    with pytest.raises(images.ImageError, match="Aucune image"):
        images.verified(where["store"], where["pin"])
    assert images.install(make_image(tmp_path / "a", key), **where)["signed"] is True
    directory, data = images.verified(where["store"], where["pin"])
    assert (directory / "vmlinux").read_bytes() == b"noyau" and data["version"] == "20261225-0a1b2c3d"
    images.install(make_image(tmp_path / "b", key, version="20270101-ffffffff"), **where)
    assert images.verified(where["store"], where["pin"])[1]["version"] == "20270101-ffffffff"
    assert sorted(p.name for p in where["store"].iterdir()) == ["20270101-ffffffff", "current"]


def test_unsigned_or_wrongly_signed_images_are_refused(store, tmp_path):
    where, key = store
    other, _ = gen_keypair(tmp_path / "autre")
    with pytest.raises(images.ImageError, match="non signée"):
        images.install(make_image(tmp_path / "a"), **where)
    for unsigned in (False, True):                                          # « --unsigned » n'excuse pas une signature fausse
        with pytest.raises(images.ImageError, match="Signature"):
            images.install(make_image(tmp_path / "b", other), unsigned=unsigned, **where)
    assert images.install(make_image(tmp_path / "a"), unsigned=True, **where)["signed"] is False


def test_altered_or_hostile_archives_are_refused(store, tmp_path):
    where, _ = store
    link = tarfile.TarInfo("rootfs.squashfs")
    link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
    cases = [dict(alter={"rootfs.squashfs": b"alteree"}), dict(alter={"../evasion": b"x"}), dict(alter={"autre": b"x"}), dict(extra=(link,)), dict(alter={"manifest.json": b"{"}),
             dict(alter={"manifest.json": b'{"schema": 1, "version": "../../etc"}'}), dict(alter={"firecracker": b"non declare"})]
    for i, case in enumerate(cases):
        with pytest.raises(images.ImageError):
            images.install(make_image(tmp_path / f"c{i}", **case), unsigned=True, **where)
    (tmp_path / "pas-une-archive").write_bytes(b"x" * 100)
    with pytest.raises(images.ImageError):
        images.install(tmp_path / "pas-une-archive", unsigned=True, **where)
    assert not (tmp_path / "evasion").exists() and not any(p.name.startswith(".installation") for p in where["store"].iterdir())


def test_an_image_modified_after_installation_is_refused(store, tmp_path):
    where, _ = store
    images.install(make_image(tmp_path / "a"), unsigned=True, **where)
    directory, _ = images.verified(where["store"], where["pin"])
    (directory / "rootfs.squashfs").write_bytes(b"racinE")
    with pytest.raises(images.ImageError, match="SHA-256"):
        images.verified(where["store"], where["pin"])
    (directory / "rootfs.squashfs").write_bytes(b"racine")
    images.verified(where["store"], where["pin"])
    (directory / "manifest.json").write_text((directory / "manifest.json").read_text() + " ")
    with pytest.raises(images.ImageError, match="modifié"):
        images.verified(where["store"], where["pin"])


# --------------------------------------------------------------------------- moteurs

def make_vm(tmp_path, jailer=False):
    image = tmp_path / "image"
    image.mkdir()
    for name in ("vmlinux", "rootfs.squashfs", "firecracker", *(["jailer"] if jailer else [])):
        (image / name).write_bytes(b"x")
        (image / name).chmod(0o755)
    directory = tmp_path / "vm"
    directory.mkdir()
    vm = vmm.Vm(directory, image, vmm.DEFAULTS, "abc123")
    vm.input.write_bytes(b"entree")
    vm.report.write_bytes(b"\0" * 16)
    return vm


def test_qemu_has_no_network_and_a_read_only_root(tmp_path):
    vm = make_vm(tmp_path)
    for accel in ("kvm", "tcg"):
        cmd = vmm.Qemu(accel).command(vm, 1, 1)
        text = " ".join(cmd)
        assert "microvm" in text and "-nodefaults" in cmd and "-net" not in text and "-nic" not in text and "vsock" not in text and "9p" not in text
        assert "rootfs.squashfs,format=raw,if=none,readonly=on" in text and "entree.img,format=raw,if=none,readonly=on" in text and "rapport.img,format=raw,if=none,readonly=off" in text
        assert "spawn=deny" in text and "elevateprivileges=deny" in text and f"-accel {accel}" in text
    assert "tsc_early_khz=" in " ".join(vmm.Qemu("tcg").command(vm, 1, 1)) and "tsc_early_khz=" not in " ".join(vmm.Qemu("kvm").command(vm, 1, 1))
    assert not vmm.Qemu("kvm").privileged


def test_firecracker_configuration(tmp_path):
    vm, engine = make_vm(tmp_path), vmm.Firecracker()
    cfg = engine.config(vm)
    assert set(cfg) == {"boot-source", "drives", "machine-config"}                  # ni réseau, ni vsock, ni métadonnées
    assert cfg["machine-config"] == {"vcpu_count": 2, "mem_size_mib": 1024, "smt": False}
    assert [(d["drive_id"], d["is_read_only"], d["is_root_device"]) for d in cfg["drives"]] == [("racine", True, False), ("entree", True, False), ("rapport", False, False)]
    assert "root=/dev/vda ro" in cfg["boot-source"]["boot_args"] and "init=/sbin/spambuntu-init" in cfg["boot-source"]["boot_args"] and "pci=off" in cfg["boot-source"]["boot_args"]
    engine.prepare(vm, os.getuid(), os.getgid())
    assert json.loads((vm.dir / "vm.json").read_text()) == cfg
    assert engine.command(vm, 1, 1) == [str(vm.image / "firecracker"), "--no-api", "--config-file", str(vm.dir / "vm.json")]


def test_firecracker_runs_in_its_jail_when_the_jailer_is_there(tmp_path):
    vm, engine = make_vm(tmp_path, jailer=True), vmm.Firecracker()
    engine.prepare(vm, 990, 991)
    root = engine.jail(vm)
    assert sorted(p.name for p in root.iterdir()) == ["entree.img", "rapport.img", "rootfs.squashfs", "vm.json", "vmlinux"]
    cfg = json.loads((root / "vm.json").read_text())
    assert cfg["boot-source"]["kernel_image_path"] == "/vmlinux" and [d["path_on_host"] for d in cfg["drives"]] == ["/rootfs.squashfs", "/entree.img", "/rapport.img"]
    assert (root / "rapport.img").stat().st_ino == vm.report.stat().st_ino              # lien : le lanceur lit ce que la microVM écrit
    cmd = engine.command(vm, 990, 991)
    assert cmd[0].endswith("/jailer") and cmd[cmd.index("--uid") + 1] == "990" and cmd[cmd.index("--gid") + 1] == "991" and cmd[cmd.index("--"):] == ["--", "--no-api", "--config-file", "/vm.json"]
    assert root == vmm.Path(cmd[cmd.index("--chroot-base-dir") + 1]) / "firecracker" / cmd[cmd.index("--id") + 1] / "root"


class Fake:
    def __init__(self, name, reason=""):
        self.name, self.reason = name, reason

    def unavailable(self, image=None):
        return self.reason


def test_engine_choice_falls_back_but_never_overrides_an_explicit_one():
    pool = [Fake("firecracker", "absent"), Fake("qemu-kvm", "pas de kvm"), Fake("qemu-tcg")]
    assert vmm.choose(None, "auto", pool).name == "qemu-tcg" and vmm.choose(None, "auto", [Fake("firecracker"), *pool]).name == "firecracker"
    with pytest.raises(vmm.VmError, match="pas de kvm"):
        vmm.choose(None, "qemu-kvm", pool)
    with pytest.raises(vmm.VmError):
        vmm.choose(None, "auto", pool[:2])


def test_engines_explain_why_they_are_unavailable(tmp_path):
    kvm = tmp_path / "kvm"
    fc, qk, qt = vmm.engines(kvm, str(tmp_path / "qemu"))
    assert "installé" in qk.unavailable() and "installé" in qt.unavailable() and "fourni" in fc.unavailable(tmp_path)
    (tmp_path / "qemu").write_text("")
    (tmp_path / "qemu").chmod(0o755)
    assert "absent" in qk.unavailable() and qt.unavailable() == ""
    kvm.write_text("")
    assert qk.unavailable() == ""


def test_settings_are_bounded():
    assert vmm.validate_conf({}) == vmm.DEFAULTS
    for bad in ({"slots": 0}, {"slots": True}, {"memory_mb": 100}, {"vcpus": 99}, {"engine": "xen"}, {"autre": 1}):
        with pytest.raises(vmm.VmError):
            vmm.validate_conf(bad)


# --------------------------------------------------------------------------- déroulement (faux moteur, sans machine virtuelle)

class Shell:
    """Moteur factice : la « microVM » est un script qui écrit sur le disque de rapport."""
    name, privileged = "qemu-kvm", True

    def __init__(self, script):
        self.script = script

    def prepare(self, vm, uid, gid):
        pass

    def command(self, vm, uid, gid):
        return ["python3", "-c", "import sys,time\nsys.path.insert(0, %r)\nimport spambuntu_sandbox_report as rep\npath = %r\ndef write(n, data, final):\n    f = open(path, 'r+b', buffering=0)\n    f.seek(rep.SLOT * (n %% 2)); f.write(rep.pack_slot(n, data, b'', final))\n%s"
                % (os.path.dirname(rep.__file__), str(vm.report), self.script)]


needs_root = pytest.mark.skipif(os.geteuid() != 0, reason="root requis (espaces de noms)")


def launch(tmp_path, script, timeout=5, **kwargs):
    return vmm.run_vm(Shell(script), tmp_path, b"entree", timeout, vmm.DEFAULTS, vm_dir=tmp_path / "vm", user="nobody", **kwargs)


@needs_root
def test_the_launcher_stops_as_soon_as_the_report_is_final(tmp_path, monkeypatch):
    r = launch(tmp_path, "write(1, b'{}', False); print('console', flush=True); time.sleep(0.5); write(2, b'{\"a\":1}', True); time.sleep(60)")
    assert r["end"] == "fin" and r["seconds"] < 10 and rep.unpack_disk(r["disk"])[0] == b'{"a":1}' and "console" in r["console"] and list((tmp_path / "vm").iterdir()) == []


@needs_root
def test_a_stuck_analysis_is_killed_and_keeps_its_partial_report(tmp_path, monkeypatch):
    monkeypatch.setattr(vmm.time, "sleep", lambda s, real=vmm.time.sleep: real(min(s, 0.05)))
    clock = {"t": 0.0}
    monkeypatch.setattr(vmm, "time", type("T", (), {"time": staticmethod(lambda: clock.__setitem__("t", clock["t"] + 1.0) or clock["t"]), "sleep": staticmethod(vmm.time.sleep)}))
    r = launch(tmp_path, "write(1, b'{\"p\":1}', False)\nwhile True: pass", timeout=3)
    assert r["end"] == "délai" and r["status"] is None and rep.unpack_disk(r["disk"]) == (b'{"p":1}', b"", False)


@needs_root
def test_a_failed_boot_is_retried_then_reported(tmp_path, capsys):
    flag = tmp_path / "deja"
    r = launch(tmp_path, f"import os\nif not os.path.exists({str(flag)!r}):\n    open({str(flag)!r}, 'w').close(); sys.exit(1)\nwrite(1, b'{{}}', True)")
    assert r["end"] == "fin" and "nouvel essai" in capsys.readouterr().err
    r = launch(tmp_path, "sys.exit(3)")
    assert r["end"] == "arrêt" and r["status"] == 3
    with pytest.raises(rep.ReportError):
        rep.unpack_disk(r["disk"])


@needs_root
def test_the_disk_cannot_grow(tmp_path):
    r = launch(tmp_path, "write(1, b'{}', False)\nf = open(path, 'r+b', buffering=0); f.seek(0, 2)\ntry:\n    [f.write(b'x' * 1000000) for _ in range(100)]\nfinally:\n    write(2, b'{}', True)")
    assert len(r["disk"]) == rep.REPORT_DISK


@needs_root
def test_launcher_protocol(tmp_path, monkeypatch):
    import threading
    path = tmp_path / "s" / "vmm.sock"
    service = vmm.Service(tmp_path / "images", tmp_path / "pin", tmp_path / "conf")
    monkeypatch.setattr(vmm, "VM_DIR", tmp_path / "vm")
    monkeypatch.setattr(vmm.signal, "signal", lambda *a: None)
    threading.Thread(target=vmm.serve, args=(path, service), daemon=True).start()
    for _ in range(100):
        if path.exists():
            break
        vmm.time.sleep(0.02)
    status, _ = vmm.ask({"op": "status"}, path=path)
    assert status["engine"] == "" and "Aucune image" in status["error"]
    monkeypatch.setattr(service, "run", lambda payload, timeout: {"engine": "qemu-tcg", "end": "fin", "seconds": 1, "console": "", "disk": payload[::-1]})
    assert vmm.ask({"op": "run", "timeout": 30}, b"abc", path=path) == ({"ok": True, "engine": "qemu-tcg", "end": "fin", "seconds": 1, "console": "", "size": 3}, b"cba")
    for request, payload in (({"op": "run", "timeout": 5}, b"x"), ({"op": "run", "timeout": 30}, b""), ({"op": "autre"}, b""), ({"op": "run", "timeout": "1"}, b"x")):
        with pytest.raises(vmm.VmError):
            vmm.ask(request, payload, path=path)
    with pytest.raises(vmm.VmError, match="ne répond pas"):
        vmm.ask({"op": "status"}, path=tmp_path / "absent")


def test_real_qemu_accepts_the_command_line(tmp_path):
    if not os.access(vmm.QEMU, os.X_OK):
        pytest.skip("QEMU absent")
    out = subprocess.run([vmm.QEMU, "-M", "help"], capture_output=True, text=True, check=False).stdout
    assert "microvm" in out
