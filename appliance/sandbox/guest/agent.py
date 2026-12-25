"""Agent de détonation : choisit un scénario selon le type de fichier, observe et rend un rapport borné.

Tourne en root dans la microVM jetable, lancé par /sbin/spambuntu-init. Le code malveillant, lui, tourne sous le compte
« victime ». L'agent n'attribue ni score ni verdict : il rend des identifiants de comportement et leurs preuves
(catalogue : spambuntu_sandbox_report.py). Disque /dev/vdb : entrée ; /dev/vdc : rapport, réécrit pendant l'analyse pour
qu'un arrêt forcé laisse le dernier état connu.
"""
import hashlib
import html
import html.parser
import json
import os
import re
import shutil
import signal
import struct
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import deob  # noqa: E402
import observe  # noqa: E402
import spambuntu_sandbox as static  # noqa: E402

VERSION = "1.0"
BASE = "/run/spambuntu"
WORK = f"{BASE}/travail"
HOME = observe.HOME
DESK = f"{HOME}/Downloads"
MAGIC = b"SPBXRPT1"                          # même format que spambuntu_sandbox_report.pack_slot
HEADER = struct.Struct("<8sIIII32s")
SLOT = 4 * 1024 * 1024
SAFE_NAME = re.compile(r"[^\w.() -]")


def text_of(value, limit: int) -> str:
    return str(value).encode("utf-8", "replace").decode("utf-8")[:limit]


class Report:
    """Rapport en cours : ajouts bornés, écriture sur le disque de sortie."""

    def __init__(self, job: dict, start: float, device: str = "/dev/vdc"):
        self.start, self.device, self.lock = start, device, threading.RLock()
        self.sequence, self.png = 0, b""
        self.data = {"schema": 1, "agent": VERSION, "complete": False, "timed_out": False, "duration_ms": 0,
                     "sample": {"sha256": job["sha256"], "size": job["size"], "kind": job["kind"]},
                     "scenarios": [], "urls": [], "notes": [], "behaviors": [], "processes": [], "files": [], "network": [], "members": [], "code": []}

    def now(self) -> int:
        return observe.clock_ms(self.start)

    def behavior(self, ident: str, evidence: str = "", member: str = "", t: int | None = None) -> None:
        evidence, member = text_of(" ".join(str(evidence).split()), 400), text_of(member, 300)
        with self.lock:
            for b in self.data["behaviors"]:
                if b["id"] == ident and b["member"] == member:
                    if evidence and evidence not in b["evidence"] and len(b["evidence"]) < 10:
                        b["evidence"].append(evidence)
                    return
            if len(self.data["behaviors"]) < 80:
                self.data["behaviors"].append({"id": ident, "t": self.now() if t is None else t, "evidence": [evidence] if evidence else [], "member": member})

    def has(self, ident: str) -> bool:
        return any(b["id"] == ident for b in self.data["behaviors"])

    def append(self, key: str, item, limit: int) -> None:
        with self.lock:
            if len(self.data[key]) < limit and item not in self.data[key]:
                self.data[key].append(item)

    def note(self, text: str) -> None:
        self.append("notes", text_of(text, 400), 30)

    def scenario(self, name: str) -> None:
        self.append("scenarios", text_of(name, 120), 40)

    def urls(self, found) -> None:
        for u in found:
            self.append("urls", text_of(u, 500), 200)

    def code(self, title: str, language: str, text: str) -> None:
        text = text.strip()
        if text:
            self.append("code", {"title": text_of(title, 200), "language": language, "text": text_of(text, 6000)}, 12)

    def process(self, pid: int, ppid: int, cmd: str, t: int, ok: bool = True, simulated: bool = False) -> None:
        self.append("processes", {"pid": pid, "ppid": ppid, "cmd": text_of(cmd, 1000), "t": t, "ok": ok, "simulated": simulated}, 300)

    def file(self, path: str, op: str, size: int = 0, sha256: str = "", t: int | None = None) -> None:
        self.append("files", {"path": text_of(path, 500), "op": op, "size": size, "sha256": sha256, "t": self.now() if t is None else t}, 300)

    def network(self, proto: str, host: str = "", ip: str = "", port: int = 0, detail: str = "", t: int | None = None) -> None:
        with self.lock:
            entry = {"proto": proto, "host": text_of(host, 255), "ip": ip, "port": port, "detail": text_of(detail, 600), "t": self.now() if t is None else t}
            if not any({**e, "t": 0} == {**entry, "t": 0} for e in self.data["network"]):
                self.append("network", entry, 300)

    def flush(self, final: bool = False) -> None:
        with self.lock:
            self.data["duration_ms"], self.data["complete"] = self.now(), final
            payload, png = json.dumps(self.data, ensure_ascii=False).encode("utf-8"), self.png
            self.sequence += 1
            blob = HEADER.pack(MAGIC, self.sequence, len(payload), len(png), int(final), hashlib.sha256(payload + png).digest()) + payload + png
            fd = os.open(self.device, os.O_WRONLY)
            try:
                os.lseek(fd, SLOT * (self.sequence % 2), os.SEEK_SET)
                view = memoryview(blob + b"\0" * (-len(blob) % 512))
                while view:
                    view = view[os.write(fd, view):]
                os.fsync(fd)
            finally:
                os.close(fd)


# --------------------------------------------------------------------------- exécution observée

LO_PROFILE = f"{HOME}/.lo"
IGNORED = (LO_PROFILE, f"{HOME}/.cache", f"{HOME}/.config/libreoffice", "/tmp/lu", "/tmp/OSL_PIPE", "/tmp/hsperfdata")
PERSISTENCE = (
    (re.compile(r"^/etc/cron|^/var/spool/cron"), "persistence_cron"),
    (re.compile(rf"^{HOME}/\.(bashrc|profile|bash_profile|bash_login|zshrc)$|^/etc/(profile|bash\.bashrc|environment)"), "persistence_shell"),
    (re.compile(rf"^/(etc|lib|usr/lib)/systemd/|^{HOME}/\.config/systemd/|^/etc/(init\.d|rc\.local)"), "persistence_service"),
    (re.compile(r"/\.ssh/authorized_keys$"), "persistence_ssh"),
    (re.compile(rf"^{HOME}/\.config/autostart/|^/etc/xdg/autostart/"), "persistence_autostart"),
    (re.compile(r"^/etc/ld\.so\.preload$"), "process_injection"),
)
USUAL_PORTS = {53, 80, 443, 8080}


class Agent:
    def __init__(self, job: dict, device: str = "/dev/vdc"):
        self.job, self.start = job, time.time()
        self.deadline = self.start + job["timeout"]
        self.factor = job.get("factor", 1)
        self.report = Report(job, self.start, device)
        self.runs, self.analyzed, self.decoys = 0, 0, {}

    def left(self) -> float:
        return self.deadline - time.time()

    # ---- préparation

    def setup(self) -> None:
        os.makedirs(WORK, exist_ok=True)
        for path in (f"{BASE}/depot", DESK):
            os.makedirs(path, exist_ok=True)
        self.decoys = observe.plant_decoys()
        for path in (f"{BASE}/depot", DESK):
            os.chown(path, observe.VICTIM, observe.VICTIM)
        os.chmod(WORK, 0o711)
        os.chmod(BASE, 0o711)
        self.net = observe.FakeNet(self.on_network, WORK)
        for note in self.net.start():
            self.report.note(note)

    def on_network(self, e: dict) -> None:
        self.report.network(e["proto"], e["host"], e["ip"] if not e["host"] else "", e["port"], e["detail"])
        where = e["host"] or e["ip"]
        if e["proto"] == "dns":
            self.report.behavior("network_contact", f"{where} (DNS)")
            return
        self.report.behavior("network_contact", e["detail"] if e["proto"] in ("http", "https") else f"{where}:{e['port']}")
        if e["port"] not in USUAL_PORTS:
            self.report.behavior("network_unusual", f"{where}:{e['port']} ({e['detail'][:120]})")
        if e.get("upload", 0) > 512:
            self.report.behavior("network_upload", e["detail"])

    def traced(self, cmd: list, limit: float, cwd: str = DESK, env: dict | None = None, wait=None) -> tuple:
        """Lance `cmd` sous strace avec le compte « victime ». Renvoie (Trace, terminé dans les temps, sortie)."""
        self.runs += 1
        directory = f"{WORK}/trace{self.runs}"
        os.makedirs(directory, mode=0o700, exist_ok=True)
        environment = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": HOME, "USER": "victime", "LOGNAME": "victime", "LANG": "C.UTF-8", "SHELL": "/bin/bash", "TERM": "dumb", **(env or {})}
        began, output = time.time(), f"{directory}.out"
        limits = ("--nproc=400", "--fsize=100000000", "--core=0", "--nofile=2048")
        with open(output, "wb") as sink:
            proc = subprocess.Popen(["prlimit", *limits, "strace", "-ff", "-y", "-ttt", "-s", "400", "--seccomp-bpf", "-u", "victime", "-e", "trace=" + observe.TRACE,
                                     "-e", "signal=none", "-o", f"{directory}/t", "--", *cmd], cwd=cwd, env=environment, stdin=subprocess.DEVNULL, stdout=sink, stderr=sink)
            finished = True
            try:
                if wait:
                    wait()
                proc.wait(max(1.0, min(limit, self.left() - 4)))
            except subprocess.TimeoutExpired:
                finished = False
            self.kill_victim()
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                proc.kill()
        with open(output, "rb") as fh:
            shown = fh.read(20000).decode("utf-8", "replace")
        trace = observe.Trace(directory, self.start).load()
        if not trace.processes:
            self.report.note("L'observation n'a pas démarré : " + (shown.strip().splitlines() or ["cause inconnue"])[-1][:200])
        return trace, finished, shown, began

    @staticmethod
    def kill_victim() -> None:
        for _ in range(5):
            if subprocess.run(["pkill", "-KILL", "-u", "victime"], check=False).returncode != 0:
                return
            time.sleep(0.2)

    def quiet(self, cmd: list, limit: float = 60, user: bool = True, cwd: str = DESK) -> tuple:
        """Outil d'analyse (qpdf, 7z, qjs…) lancé sans trace, sous le compte « victime » : (code, sortie)."""
        prefix = ["prlimit", "--fsize=200000000", "--nproc=400", "--cpu=300", "setpriv", "--reuid=1000", "--regid=1000", "--clear-groups", "--no-new-privs"] if user else []
        env = {"PATH": "/usr/bin:/bin:/usr/lib/7zip", "HOME": HOME, "LANG": "C.UTF-8"}
        try:
            r = subprocess.run([*prefix, *cmd], capture_output=True, timeout=max(1.0, min(limit * self.factor, self.left() - 3)), check=False, env=env, cwd=cwd, stdin=subprocess.DEVNULL)
            return r.returncode, (r.stdout + r.stderr).decode("utf-8", "replace")
        except subprocess.TimeoutExpired:
            self.kill_victim()
            return -1, "délai dépassé"

    # ---- interprétation d'une trace

    def interpret(self, trace, member: str, before: dict, sample: str, document: bool = False, since: float = 0.0, skip=frozenset()) -> None:
        r, floor = self.report, max(0, int((since - self.start) * 1000))
        first = True
        for p in trace.processes:
            cmd = " ".join(p["argv"])
            name = os.path.basename(p["path"] or p["argv"][0])
            if document and (p["t"] < floor or name in skip or name == "sh" and re.search(r"\b(paperconf|lpstat|gpgconf|xdg-\w+)\b", cmd)):
                continue
            r.process(p["pid"], p["ppid"], cmd, p["t"], p["ok"])
            if first and not document:
                first = False
                continue
            if document:
                r.behavior("doc_spawns_process", cmd, member, p["t"])
            for ident, evidence in deob.classify(cmd):
                r.behavior(ident, evidence, member, p["t"])
            r.urls(deob.urls_of(cmd))
            if p["path"].startswith((HOME, "/tmp", "/var/tmp", "/dev/shm")) and p["path"] != sample and self.is_bait(p["path"]):
                r.behavior("download_exec", cmd, member, p["t"])
        for o in trace.opens:
            if o["t"] < floor or o["path"].startswith(IGNORED):
                continue
            if o["write"]:
                for rx, ident in PERSISTENCE:
                    if rx.search(o["path"]):
                        r.behavior(ident, o["path"] + ("" if o["ok"] else " (refusé : droits insuffisants)"), member, o["t"])
                        r.file(o["path"], "modified", t=o["t"])
            elif o["path"] in observe.SECRET_PATHS:
                r.behavior("reads_credentials", o["path"], member, o["t"])
            elif "/dmi/" in o["path"]:
                r.behavior("evasion_check", f"lit {o['path']}", member, o["t"])
        for u in trace.unlinks:
            if u["path"] == sample and u["ok"]:
                r.behavior("self_delete", u["path"], member, u["t"])
        for s in trace.special:
            if s["kind"] != "memfd":
                r.behavior(s["kind"], s["text"], member, s["t"])
        for c in trace.connects:
            if c["ip"].startswith("127.") or c["ip"] in ("::1", "0.0.0.0", observe.RESOLVER) or c["port"] == 0 or c["t"] < floor:
                continue
            if c["udp"] and c["port"] != 53:
                r.network("udp", self.net.ips.get(c["ip"], ""), c["ip"], c["port"], "Envoi UDP", c["t"])
                r.behavior("network_unusual", f"{self.net.ips.get(c['ip'], c['ip'])}:{c['port']} (UDP)", member, c["t"])
            elif not self.net.redirect:
                r.network("tcp", self.net.ips.get(c["ip"], ""), c["ip"], c["port"], "Connexion tentée", c["t"])
        if trace.sleep_ms > 120000:
            r.behavior("evasion_delay", f"{trace.sleep_ms // 1000} s d'attente demandées", member)
        self.files_changed(before, member, sample)

    def is_bait(self, path: str) -> bool:
        try:
            with open(path, "rb") as fh:
                return observe.BAIT in fh.read(4096)
        except OSError:
            return False

    def files_changed(self, before: dict, member: str, sample: str) -> None:
        r, after, created = self.report, observe.snapshot(IGNORED), []
        for path, meta in after.items():
            old = before.get(path)
            if old == meta or path == sample or path in self.decoys:
                continue
            try:
                digest, size = observe.digest_file(path)
                with open(path, "rb") as fh:
                    head = fh.read(65536)
            except OSError:
                continue
            created.append(path)
            r.file(path, "created" if old is None else "modified", size, digest)
            executable = os.access(path, os.X_OK) or os.stat(path).st_mode & 0o111
            if head[:4] == b"\x7fELF" or head[:2] == b"MZ" or (head[:2] == b"#!" and executable):
                r.behavior("drops_executable", path, member)
            if len(head) < 60000 and any(i == "ransom_note" for i, _ in deob.classify(head.decode("utf-8", "replace"))):
                r.behavior("ransom_note", path, member)
        fate = observe.check_decoys(self.decoys, created)
        for path in fate["encrypted"]:
            r.file(path, "encrypted")
        for path in fate["deleted"]:
            r.file(path, "deleted")
        for path in fate["modified"]:
            r.file(path, "modified")
        if len(fate["encrypted"]) >= 2:
            r.behavior("encrypts_files", ", ".join(os.path.basename(p) for p in fate["encrypted"][:6]), member)
        if len(fate["deleted"]) >= 2:
            r.behavior("deletes_files", ", ".join(os.path.basename(p) for p in fate["deleted"][:6]), member)
        for path in fate["encrypted"] + fate["deleted"] + fate["modified"]:
            self.decoys.pop(path, None)

    # ---- choix du scénario

    def place(self, source: str, name: str) -> str:
        """Copie le fichier à analyser là où la victime l'aurait enregistré."""
        safe = SAFE_NAME.sub("_", os.path.basename(name.replace("\\", "/")))[-80:].lstrip(".-") or "piece_jointe"
        dest = f"{DESK}/{safe}"
        for i in range(1, 100):
            if not os.path.exists(dest):
                break
            dest = f"{DESK}/{i}_{safe}"
        shutil.copyfile(source, dest)
        os.chown(dest, observe.VICTIM, observe.VICTIM)
        os.chmod(dest, 0o644)
        return dest

    def analyze(self, source: str, name: str, depth: int = 0, member: str = "") -> None:
        if self.left() < 8:
            self.report.data["timed_out"] = True
            return
        self.analyzed += 1
        with open(source, "rb") as fh:
            data = fh.read(100 * 1024 * 1024)
        kind = static.sniff(data, name)
        ext = static.ext_of(name)
        if data.startswith(b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d"):
            kind = "office"                                                    # OneNote
        if depth == 0:
            self.report.data["sample"]["kind"] = kind if kind in ("office", "pdf", "archive", "script", "lnk", "iso", "html", "executable", "rtf", "image") else "other"
        if static.EICAR in data[:4096]:
            self.report.behavior("eicar", "", member)
            return
        chain = name.lower().rsplit("/", 1)[-1].split(".")
        if len(chain) >= 3 and chain[-1] in static._EXEC_EXT and chain[-2] in static._DOC_EXT:
            self.report.behavior("double_extension", name, member)
        if ext in static._DOC_EXT and kind in ("executable", "script", "lnk", "iso"):
            self.report.behavior("type_mismatch", f".{ext} annoncé, contenu : {kind}", member)
        if kind == "other" and re.match(rb"#!\s*/\S+", data[:64]):
            kind = "script"
        handler = {"office": self.office, "rtf": self.office, "pdf": self.pdf, "html": self.page, "script": self.script, "lnk": self.shortcut,
                   "executable": self.program, "archive": self.archive, "iso": self.archive}.get(kind)
        if handler is None:
            self.report.scenario("aucun scénario pour ce type")
            return
        path = self.place(source, name)
        try:
            handler(path, name, data, depth, member)
        except (OSError, ValueError, KeyError, IndexError, struct.error, subprocess.SubprocessError, RecursionError) as exc:
            self.report.note(f"Scénario interrompu ({type(exc).__name__}: {str(exc)[:120]})")
        self.report.flush()

    def children(self, found: list, depth: int, member: str) -> None:
        """Analyse des fichiers contenus : les plus risqués d'abord, dans la limite du nombre, de la profondeur et du temps."""
        rank = {"executable": 0, "script": 1, "lnk": 1, "office": 2, "rtf": 2, "html": 3, "pdf": 3, "iso": 4, "archive": 4}
        items = []
        for path, name in found[:200]:
            try:
                with open(path, "rb") as fh:
                    kind = static.sniff(fh.read(1 << 20) if os.path.getsize(path) < 1 << 20 else fh.read(), name)
                digest, size = observe.digest_file(path)
            except OSError:
                continue
            items.append((rank.get(kind, 9), len(items), path, name, kind if kind in rank else "image" if kind == "image" else "other", digest, size))
        for order, _, path, name, kind, digest, size in sorted(items):
            inner = f"{member} › {name}" if member else name
            chosen = order < 9 and depth < self.job.get("max_depth", 3) and self.analyzed < self.job.get("max_members", 15)
            self.report.append("members", {"path": text_of(inner, 300), "kind": kind, "size": size, "sha256": digest,
                                           "scenario": "analysé" if chosen else "non analysé" if order < 9 else "sans risque connu"}, 100)
            if chosen:
                self.analyze(path, name, depth + 1, inner)

    # ---- documents

    LO_CHILDREN = frozenset(("soffice", "soffice.bin", "oosplash", "javaldx", "gpgconf", "gpg", "gpgsm", "gpg-agent", "lpstat", "paperconf", "locale", "fc-list", "uname", "sed",
                             "dirname", "basename", "ls", "grep", "cat", "head", "xdg-user-dir", "pagein", "gdb", "ps", "env"))

    def office(self, path, name, data, depth, member) -> None:
        r = self.report
        self.office_static(path, data, depth, member)
        if self.left() < 30 * self.factor:
            r.note("Temps insuffisant pour ouvrir le document dans LibreOffice.")
            return
        r.scenario("ouverture dans LibreOffice, macros autorisées")
        journal, pdf = f"{BASE}/depot/journal{self.runs}.jsonl", f"{BASE}/depot/apercu{self.runs}.pdf"
        os.makedirs(f"{LO_PROFILE}/user", exist_ok=True)
        with open(f"{LO_PROFILE}/user/registrymodifications.xcu", "w", encoding="utf-8") as fh:
            fh.write('<?xml version="1.0" encoding="UTF-8"?><oor:items xmlns:oor="http://openoffice.org/2001/registry" xmlns:xs="http://www.w3.org/2001/XMLSchema">'
                     '<item oor:path="/org.openoffice.Office.Common/Security/Scripting"><prop oor:name="MacroSecurityLevel" oor:op="fuse"><value>0</value></prop></item>'
                     '<item oor:path="/org.openoffice.Setup/Office"><prop oor:name="ooSetupInstCompleted" oor:op="fuse"><value>true</value></prop></item></oor:items>')
        subprocess.run(["chown", "-R", "victime:victime", LO_PROFILE], check=False)
        before = observe.snapshot(IGNORED)
        limit = min(self.left() - 6, 150 * self.factor)

        def drive():
            self.quiet(["python3", f"{HERE}/office_uno.py", path, pdf, journal, str(3 * min(self.factor, 3)), str(limit)], limit / self.factor)

        trace, finished, _, _ = self.traced(["/usr/bin/soffice", "--headless", "--norestore", "--nologo", "--nodefault", "--nolockcheck",
                                             f"-env:UserInstallation=file://{LO_PROFILE}", "--accept=pipe,name=spambuntu;urp"], 15 * self.factor, wait=drive)
        steps = []
        try:
            with open(journal, encoding="utf-8") as fh:
                steps = [json.loads(line) for line in fh.read(5_000_000).splitlines()]
        except (OSError, ValueError):
            pass
        loaded = next((s["t"] for s in steps if s["step"] == "load"), 0)
        if not loaded:
            r.note("LibreOffice n'a pas démarré dans le temps imparti : le document n'a pas été ouvert.")
            return
        if any(s["step"] == "loaded" and not s["ok"] for s in steps):
            r.note("LibreOffice n'a pas pu ouvrir le document (format abîmé ou protégé).")
        for s in steps:
            if s["step"] == "macros":
                for module in s["modules"]:
                    self.macro(module["name"], module["text"], member)
        ends = {name: next((s["t"] for s in steps if s["step"] == name), 0) for name in ("export", "exported")}
        trace.processes = [p for p in trace.processes if not (ends["export"] and ends["export"] <= self.start + p["t"] / 1000 <= (ends["exported"] or 9e12) and os.path.basename(p["argv"][0]) in self.LO_CHILDREN)]
        self.interpret(trace, member, before, path, document=True, since=loaded, skip=self.LO_CHILDREN)
        if r.has("doc_spawns_process") or (r.has("network_contact") and r.has("macro_risky")):
            r.behavior("macro_executed", "La macro a agi pendant l'ouverture", member)
        if os.path.exists(pdf):
            self.preview(pdf)

    def macro(self, title: str, source: str, member: str) -> None:
        r, plain = self.report, deob.visual_basic(source)
        r.code(title, "vba", plain)
        if deob.VBA_AUTO.search(plain) or re.search(r"\bsub\s+main\b", plain, re.I):
            r.behavior("macro_auto", next((m.group(1) for m in deob.VBA_AUTO.finditer(plain)), title), member)
        risk = sorted({" ".join(m.group(0).split()).strip("( \"").lower() for m in deob.VBA_RISK.finditer(plain)})
        if risk:
            r.behavior("macro_risky", ", ".join(risk[:12]), member)
        for ident, evidence in deob.classify(plain):
            r.behavior(ident, evidence, member)
        r.urls(deob.urls_of(plain))
        if len(re.findall(r"\bchr[wb]?\$?\(", source, re.I)) > 15 or (deob.urls_of(plain) and not deob.urls_of(source)):
            r.behavior("obfuscation", f"macro {title}", member)

    def office_static(self, path, data, depth, member) -> None:
        r, inner = self.report, []
        dest = self.unpack_dir()
        if data[:2] == b"PK":
            import zipfile
            with zipfile.ZipFile(path) as zf:
                for info in zf.infolist()[:2000]:
                    low = info.filename.lower()
                    if info.file_size > 50_000_000 or info.is_dir():
                        continue
                    if low.endswith("vbaproject.bin"):
                        self.vba_streams(zf.read(info), member)
                    elif "/embeddings/" in low or low.startswith("object "):
                        r.behavior("embedded_object", info.filename, member)
                        inner.append(self.keep(dest, len(inner), zf.read(info), info.filename))
                    elif low.endswith(".rels"):
                        for target in re.findall(r'<Relationship\b[^>]*TargetMode="External"[^>]*>', zf.read(info).decode("utf-8", "replace"), re.I)[:50]:
                            url = html.unescape((re.search(r'Target="([^"]+)"', target) or [None, ""])[1])
                            r.urls([url] if url.startswith("http") else [])
                            if re.search(r'Type="[^"]*/(attachedTemplate|oleObject|frame|externalLink\w*|subDocument)"', target, re.I):
                                r.behavior("remote_template", url, member)
                    elif low in ("word/document.xml", "xl/sharedstrings.xml", "content.xml") or low.startswith(("word/header", "word/footer", "xl/worksheets/")):
                        body = re.sub(r"<[^>]+>", "", zf.read(info)[:10_000_000].decode("utf-8", "replace"))
                        if m := re.search(r"DDE(?:AUTO)?\s+[\"'\\\w][^\n]{3,200}", body):
                            r.behavior("dde", html.unescape(m.group(0)), member)
                    if low == "content.xml" and b"<script:event-listener" in zf.read(info)[:10_000_000]:
                        r.behavior("macro_auto", "macro liée à un événement du document", member)
                    if "/macrosheets/" in low:
                        r.behavior("macro_risky", "feuille de macros Excel 4.0", member)
        elif data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
            inner += self.ole(path, dest, member)
        elif data[:4] == b"{\\rt":
            text = data[:20_000_000]
            for i, m in enumerate(list(re.finditer(rb"\\objdata\b", text))[:10]):
                raw = re.sub(rb"\\[a-z]+-?\d* ?|\\\*", b"", text[m.end(): m.end() + 8_000_000].split(b"}", 1)[0])
                digits = re.sub(rb"[^0-9a-fA-F]", b"", raw)
                r.behavior("embedded_object", f"objet OLE n° {i + 1}", member)
                inner += self.package(bytes.fromhex(digits[: len(digits) // 2 * 2].decode()), dest, len(inner))
            if re.search(rb"\\(?:object\S*)?objupdate|\\objautlink|equation\.3", text, re.I):
                r.behavior("remote_template" if b"objautlink" in text else "embedded_object", "objet activé à l'ouverture", member)
            if m := re.search(rb"\\\*\\template\s*(https?://[^}\s]+)", text):
                r.behavior("remote_template", m.group(1).decode("latin-1"), member)
        else:                                                                  # OneNote : fichiers incorporés
            guid, pos = bytes.fromhex("e716e3bd65261145a4c48d4d0b7a9eac"), 0
            while (pos := data.find(guid, pos)) != -1 and len(inner) < 20:
                size = struct.unpack_from("<Q", data, pos + 16)[0]
                inner.append(self.keep(dest, len(inner), data[pos + 36: pos + 36 + min(size, 50_000_000)], f"piece-{len(inner) + 1}"))
                r.behavior("embedded_object", f"fichier incorporé de {size} octets", member)
                pos += 36
        if inner:
            self.children(inner, depth, member)

    def unpack_dir(self) -> str:
        dest = f"{WORK}/extrait{self.analyzed}"
        os.makedirs(dest, exist_ok=True)
        os.chown(dest, observe.VICTIM, observe.VICTIM)
        return dest

    @staticmethod
    def keep(dest: str, index: int, blob: bytes, name: str) -> tuple:
        path = f"{dest}/{index}"
        with open(path, "wb") as fh:
            fh.write(blob)
        return path, name

    def package(self, blob: bytes, dest: str, index: int) -> list:
        """Objet « Package » (Ole10Native) : fichier incorporé avec son nom d'origine."""
        pos = blob.find(b"\x02\x00")
        while pos != -1 and pos < len(blob) - 20:
            try:
                fields = blob[pos + 2:].split(b"\x00", 2)
                label, rest = fields[0].decode("cp1252"), fields[2]
                if 0 < len(label) < 260 and label.isprintable() and "." in label:
                    skip = struct.unpack_from("<I", rest, 4)[0]
                    size = struct.unpack_from("<I", rest, 8 + skip)[0]
                    content = rest[12 + skip: 12 + skip + size]
                    if 0 < size < 50_000_000 and len(content) == size:
                        return [self.keep(dest, index, content, label)]
            except (struct.error, IndexError, UnicodeDecodeError):
                pass
            pos = blob.find(b"\x02\x00", pos + 1)
        for magic in (b"MZ", b"PK\x03\x04", b"\xd0\xcf\x11\xe0"):
            if (at := blob.find(magic)) != -1:
                return [self.keep(dest, index, blob[at:], "objet")]
        return []

    def vba_streams(self, blob: bytes, member: str) -> None:
        import io

        import olefile
        try:
            ole = olefile.OleFileIO(io.BytesIO(blob))
            streams = [ole.openstream(s).read() for s in ole.listdir()[:200]]
        except Exception:                       # noqa: BLE001 - conteneur abîmé : on lit les octets bruts
            streams = [blob]
        found = [m for s in streams for m in deob.vba_modules(s)]
        for i, source in enumerate(found):
            if len(source.strip()) > 10:
                self.macro(f"module VBA {i + 1}", source, member)

    def ole(self, path: str, dest: str, member: str) -> list:
        import olefile
        inner = []
        with olefile.OleFileIO(path) as ole:
            for entry in ole.listdir()[:500]:
                name = "/".join(entry)
                if ole.get_size(entry) > 50_000_000:
                    continue
                blob = ole.openstream(entry).read()
                for i, source in enumerate(deob.vba_modules(blob)):
                    if len(source.strip()) > 10:
                        self.macro(name, source, member)
                if entry[-1].lower().endswith("ole10native"):
                    self.report.behavior("embedded_object", name, member)
                    inner += self.package(b"\x02\x00" + blob[6:] if blob[4:6] == b"\x02\x00" else blob, dest, len(inner))
                elif blob[:2] == b"MZ":                                          # MSI : binaires rangés dans des flux
                    inner.append(self.keep(dest, len(inner), blob, "programme.exe"))
                if m := re.search(rb"DDE(?:AUTO)?\s+[\"\\\w][^\x00-\x1f\x13-\x15]{3,200}", blob):
                    self.report.behavior("dde", m.group(0).decode("cp1252", "replace"), member)
        return inner

    def preview(self, pdf: str) -> None:
        if self.report.png:
            return
        base = f"{BASE}/depot/page{self.runs}"
        self.quiet(["pdftoppm", "-png", "-singlefile", "-f", "1", "-l", "1", "-scale-to", "900", pdf, base], 40)
        try:
            with open(base + ".png", "rb") as fh:
                png = fh.read(1024 * 1024 + 1)
            if len(png) <= 1024 * 1024:
                self.report.png = png
        except OSError:
            pass

    def pdf(self, path, name, data, depth, member) -> None:
        r = self.report
        r.scenario("lecture du PDF et exécution de son JavaScript")
        plain = f"{BASE}/depot/clair{self.runs}-{self.analyzed}.pdf"
        code, _ = self.quiet(["qpdf", "--qdf", "--object-streams=disable", "--stream-data=uncompress", "--decrypt", path, plain], 60)
        text = data
        if code in (0, 3) and os.path.exists(plain):
            with open(plain, "rb") as fh:
                text = fh.read(50_000_000)
        else:
            r.note("Le PDF est abîmé ou protégé : lecture directe, sans décompression.")
        scripts = []
        for m in re.finditer(rb"/JS\s*(\((?:\\.|[^\\()]|\((?:\\.|[^\\()])*\))*\)|<[0-9A-Fa-f\s]+>|(\d+) 0 R)", text):
            token = m.group(1)
            if m.group(2):
                obj = re.search(rb"(?m)^" + m.group(2) + rb" 0 obj\b(.*?)endobj", text, re.S)
                body = re.search(rb"stream\r?\n(.*?)\r?\nendstream", obj.group(1), re.S) if obj else None
                token = body.group(1) if body else (obj.group(1).strip() if obj else b"")
                scripts.append(pdf_string(token) if token[:1] in (b"(", b"<") else deob.decode_text(token))
            else:
                scripts.append(pdf_string(token))
        if m := re.search(rb"/S\s*/Launch\b(?:(?!endobj).){0,600}", text, re.S):
            target = " ".join(pdf_string(s) for s in re.findall(rb"\((?:\\.|[^\\()])*\)", m.group(0))[:4])
            r.behavior("pdf_launch", target or "action /Launch", member)
            for ident, evidence in deob.classify(target):
                r.behavior(ident, evidence, member)
        uris = [pdf_string(u) for u in re.findall(rb"/URI\s*(\((?:\\.|[^\\()])*\))", text)[:100]]
        r.urls([u for u in uris if u.startswith(("http", "ftp"))])
        if re.search(rb"/S\s*/SubmitForm", text):
            r.behavior("network_upload", "formulaire envoyé vers un serveur", member)
        if scripts:
            joined = "\n;\n".join(scripts)[:2_000_000]
            r.behavior("pdf_script", f"{len(scripts)} script(s)", member)
            r.code("JavaScript du PDF", "javascript", joined)
            self.javascript([joined], "pdf", member, depth)
        if b"/EmbeddedFile" in text:
            dest = self.unpack_dir()
            self.quiet(["pdfdetach", "-saveall", "-o", dest, path], 30)
            found = [(os.path.join(dest, f), f) for f in sorted(os.listdir(dest))]
            for _, n in found[:5]:
                r.behavior("embedded_object", n, member)
            self.children(found, depth, member)
        self.preview(path)

    # ---- pages et scripts

    def javascript(self, sources: list, mode: str, member: str, depth: int, page: str = "") -> None:
        r = self.report
        drops, events = f"{BASE}/depot/js{self.runs}-{self.analyzed}", f"{BASE}/depot/evenements{self.runs}-{self.analyzed}"
        self.runs += 1
        os.makedirs(drops, exist_ok=True)
        os.chown(drops, observe.VICTIM, observe.VICTIM)
        files = []
        if page:
            files.append(f"{drops}/0.page")
            with open(files[0], "w", encoding="utf-8") as fh:
                fh.write(page)
        for i, source in enumerate(sources[:60]):
            files.append(f"{drops}/s{i}.js")
            with open(files[-1], "w", encoding="utf-8", errors="replace") as fh:
                fh.write(source)
        found, log = [], []
        for flavor in (mode, mode + "+natif"):
            began = r.now()
            code, output = self.quiet(["qjs", "--std", "--stack-size", "4194304", f"{HERE}/jsemu.js", flavor, events, drops, *files], 45, cwd=drops)
            try:
                with open(events, encoding="utf-8", errors="replace") as fh:
                    log = [json.loads(line) for line in fh.read(30_000_000).splitlines() if line.startswith("{")]
            except (OSError, ValueError):
                log = []
            if code == -1:
                r.behavior("no_end", "le script JavaScript ne se termine pas", member)
                break
            # Un eval() local perd ses variables quand il est instrumenté : seconde passe avec l'eval d'origine.
            if not (any(e["kind"] == "code" for e in log) and any(e["kind"] == "error" and "ReferenceError" in e.get("text", "") for e in log)):
                break
        if not any(e["kind"] == "end" for e in log):
            r.note("Le JavaScript s'est arrêté avant la fin : " + (output.strip().splitlines() or ["cause inconnue"])[-1][:200])
        layers, slept = 0, 0
        for e in log:
            kind = e["kind"]
            if kind == "exec":
                r.process(1000 + len(r.data["processes"]), 0, e["cmd"], began, simulated=True)
                r.behavior("script_runs_command" if mode != "pdf" else "pdf_launch", f"{e['cmd'][:300]} ({e['how']})", member)
                if e["downloaded"]:
                    r.behavior("download_exec", e["cmd"], member)
                elif e["dropped"]:
                    r.behavior("drops_executable", e["cmd"], member)
                self.command(e["cmd"], member)
            elif kind == "net":
                parts = urllib.parse.urlsplit(e["url"] if "://" in e["url"] else "http://" + e["url"].lstrip("/"))
                try:
                    port = parts.port or (443 if parts.scheme == "https" else 80)
                except ValueError:
                    port = 0
                r.network("simulated", parts.hostname or "", "", port, f"{e['method']} {e['url']}")
                r.urls([e["url"]] if e["url"].startswith("http") else [])
                r.behavior("network_contact" if mode != "dom" else "remote_content", e["url"], member)
                if mode == "wscript" or re.search(r"\.(exe|dll|scr|zip|js|vbs|ps1|msi|iso)(\?|$)", e["url"], re.I):
                    r.behavior("download", e["url"], member)
                if e["sent"] > 512:
                    r.behavior("network_upload", e["url"], member)
            elif kind == "drop":
                path = f"{drops}/{e['index']}"
                try:
                    digest, size = observe.digest_file(path)
                except OSError:
                    continue
                r.file(e["path"], "simulated", size, digest)
                label = e["path"].replace("\\", "/").rsplit("/", 1)[-1]
                if re.search(r"start-?up|démarrage", e["path"], re.I):
                    r.behavior("persistence_startup", e["path"], member)
                if static.ext_of(label) in static._EXEC_EXT:
                    r.behavior("drops_executable", e["path"], member)
                if not e["downloaded"]:
                    found.append((path, label))
            elif kind == "smuggling":
                r.behavior("html_smuggling", f"{e['name'] or 'fichier sans nom'} ({e['size']} octets)", member)
            elif kind == "object" and mode != "pdf":
                r.behavior("script_windows_objects", e["progid"], member)
                if re.search(r"schedule\.service", e["progid"], re.I):
                    r.behavior("persistence_task", e["progid"], member)
            elif kind == "registry":
                if e["op"] == "write":
                    r.file("registre : " + e["key"], "simulated")
                    ident = "persistence_registry" if re.search(r"\\run(once)?(\\|$)", e["key"], re.I) else None
                    if ident:
                        r.behavior(ident, f"{e['key']} = {e.get('value', '')}", member)
            elif kind == "shortcut":
                r.behavior("persistence_startup" if re.search(r"start-?up", e["path"], re.I) else "drops_executable", f"{e['path']} → {e['target']}", member)
            elif kind == "task":
                r.behavior("persistence_task", e["command"], member)
            elif kind == "wmi":
                r.behavior("evasion_check" if re.search(r"win32_(bios|computersystem|videocontroller|diskdrive)|antivirus", e["query"], re.I) else "system_discovery", e["query"], member)
            elif kind == "delete":
                r.file(e["path"], "simulated")
                if "piece_jointe" in e["path"]:
                    r.behavior("self_delete", e["path"], member)
            elif kind == "navigate":
                r.urls([e["url"]] if e["url"].startswith("http") else [])
                r.network("simulated", urllib.parse.urlsplit(e["url"]).hostname or "", "", 0, f"Ouvre {e['url']}")
                r.behavior("redirects", f"{e['url']} ({e['how']})", member)
            elif kind == "submit":
                r.behavior("network_upload", f"formulaire envoyé à {e['action']}", member)
            elif kind == "pdf_export":
                r.behavior("pdf_launch" if e["launch"] else "drops_executable", f"extrait « {e['name']} »" + (" et l'ouvre" if e["launch"] else ""), member)
            elif kind == "exploit":
                r.behavior("pdf_exploit", e["name"], member)
            elif kind == "clipboard":
                r.behavior("script_runs_command" if deob.classify(e["text"]) else "remote_content", f"copie dans le presse-papiers : {e['text'][:300]}", member)
                self.command(e["text"], member)
            elif kind == "code":
                layers += 1
                r.code(f"Code produit pendant l'exécution ({e['origin']})", "javascript", e["text"])
                self.source(e["text"], member)
            elif kind == "html":
                r.code(f"Page écrite par le script ({e['origin']})", "html", e["text"])
                self.markup(e["text"], member)
            elif kind == "sleep":
                slept += e["ms"]
        if slept > 60000:
            r.behavior("evasion_delay", f"{slept // 1000} s d'attente demandées", member)
        whole = "\n".join(sources)
        if layers and max((len(e["text"]) for e in log if e["kind"] == "code"), default=0) > 200 or looks_obfuscated(whole):
            r.behavior("obfuscation", "code JavaScript", member)
        self.children(found, depth, member)

    def command(self, cmd: str, member: str) -> None:
        """Commande que le code voulait lancer (jamais lancée) : couches PowerShell ou cmd, puis comportements."""
        r, plain = self.report, deob.batch(cmd)
        layers = deob.powershell(plain) if re.search(r"powershell|pwsh", plain, re.I) else [plain]
        for i, layer in enumerate(layers):
            self.source(layer, member)
            if i:
                r.code(f"Commande décodée (couche {i})", "powershell", layer)
        if len(layers) > 1:
            r.behavior("obfuscation", "commande encodée", member)

    def source(self, text: str, member: str) -> None:
        for ident, evidence in deob.classify(text):
            self.report.behavior(ident, evidence, member)
        self.report.urls(deob.urls_of(text))

    def markup(self, text: str, member: str) -> None:
        """Formulaires, redirections et contenus distants d'un fragment HTML."""
        r, page = self.report, Page()
        page.feed(text[:5_000_000])
        for url in page.refresh:
            r.behavior("redirects", f"{url} (meta refresh)", member)
        r.urls([u for u in page.links + page.remote + page.refresh + page.actions if u.startswith("http")])
        if page.remote:
            r.behavior("remote_content", ", ".join(page.remote[:4]), member)
        if page.password and (page.scripts or any(a.startswith(("http", "//")) for a in page.actions)):
            r.behavior("credential_form", "envoi vers " + ", ".join(page.actions[:3]) if page.actions else "envoi par le script de la page", member)
        return page

    def page(self, path, name, data, depth, member) -> None:
        r, text = self.report, deob.decode_text(data)
        r.scenario("page ouverte dans un navigateur simulé")
        if re.match(rb"(?i)(from|mime-version|content-type):", data[:200].lstrip()):   # MHTML
            import email
            for i, part in enumerate(email.message_from_bytes(data).walk()):
                if part.get_content_type() == "text/html" and i < 20:
                    text = deob.decode_text(part.get_payload(decode=True) or b"")
                    break
        page = self.markup(text, member)
        blobs = []
        dest = self.unpack_dir()
        for m in list(re.finditer(r"[A-Za-z0-9+/]{400,}={0,2}", text))[:20]:
            blob = deob.b64(m.group(0))
            if static.sniff(blob, "") in ("executable", "archive", "office", "pdf", "iso", "lnk"):
                blobs.append(self.keep(dest, len(blobs), blob, f"donnees-{len(blobs) + 1}.{static.sniff(blob, '')}"))
        if page.scripts or page.handlers:
            for source in page.scripts:
                self.source(source, member)
            handlers = [f"addEventListener('load', function () {{ {h}\n}});" for h in page.handlers[:30]]
            self.javascript(page.scripts + handlers, "dom", member, depth, page=text)
        if blobs and not r.has("html_smuggling"):
            r.behavior("embedded_object", f"{len(blobs)} fichier(s) encodé(s) dans la page", member)
            self.children(blobs, depth, member)

    def script(self, path, name, data, depth, member) -> None:
        r, text, ext = self.report, deob.decode_text(data), static.ext_of(name)
        r.behavior("script_file", name, member)
        shebang = re.match(r"#!\s*\S*/(?:env\s+)?(\w+)", text)
        lang = shebang.group(1) if shebang else ""
        if "#@~^" in text[:2000]:
            r.behavior("encoded_script", name, member)
            r.note("Script encodé par Microsoft Script Encoder : contenu non décodé.")
        if ext in ("ps1", "psm1", "psd1"):
            r.scenario("PowerShell : lecture et désobfuscation, sans exécution")
            layers = deob.powershell(text)
            for i, layer in enumerate(layers):
                self.source(layer, member)
                r.code("Script simplifié" if i == 0 else f"Couche décodée {i}", "powershell", layer)
            if len(layers) > 1 or text.count("`") > 20:
                r.behavior("obfuscation", "script PowerShell", member)
        elif ext in ("bat", "cmd"):
            r.scenario("Fichier de commandes Windows : lecture et désobfuscation, sans exécution")
            plain = deob.batch(text)
            r.code("Commandes simplifiées", "batch", plain)
            self.source(plain, member)
            for line in plain.splitlines()[:300]:
                if re.search(r"powershell|pwsh", line, re.I):
                    self.command(line, member)
            if text.count("^") > 20 or text.count("%") > 200:
                r.behavior("obfuscation", "fichier de commandes", member)
        elif ext in ("vbs", "vbe"):
            r.scenario("VBScript : lecture et désobfuscation, sans exécution")
            self.basic(text, member)
        elif ext in ("wsf", "hta", "sct", "wsc"):
            r.scenario("Script Windows (HTA, WSF) : JavaScript exécuté, VBScript lu")
            page = self.markup(text, member)
            for source in page.basic:
                self.basic(source, member)
            if page.scripts:
                self.javascript(page.scripts, "dom" if ext == "hta" else "wscript", member, depth, page=text if ext == "hta" else "")
        elif ext in ("js", "jse") or (not lang and re.search(r"\b(ActiveXObject|WScript)\b", text)):
            browser = re.search(r"\b(document|window|navigator)\s*[.\[]", text) and not re.search(r"\b(ActiveXObject|WScript|WSH)\b", text)
            r.scenario("JavaScript exécuté " + ("dans un navigateur simulé" if browser else "dans un Windows Script Host simulé"))
            self.source(text, member)
            self.javascript([text], "dom" if browser else "wscript", member, depth)
        else:
            runner = {"py": "python3", "pl": "perl", "sh": "bash", "bash": "bash"}.get(ext) or {"python": "python3", "python3": "python3", "perl": "perl", "bash": "bash", "sh": "sh", "dash": "sh"}.get(lang)
            self.source(text, member)
            r.code("Script", {"python3": "python", "perl": "perl"}.get(runner or "", "shell"), text)
            if not runner:
                r.scenario("Script : lecture seule (interpréteur absent de l'image)")
                return
            r.scenario(f"script exécuté avec {runner}")
            self.execute([runner, path], path, member)

    def basic(self, text: str, member: str) -> None:
        r, plain = self.report, deob.visual_basic(text)
        r.code("VBScript simplifié", "vba", plain)
        self.source(plain, member)
        risk = sorted({" ".join(m.group(0).split()).strip("( \"").lower() for m in deob.VBA_RISK.finditer(plain)})
        if risk:
            r.behavior("script_windows_objects", ", ".join(risk[:10]), member)
        for m in re.finditer(r"(?:\.run|\.exec|shellexecute)\s*\(?\s*\"([^\"]{4,2000})\"", plain, re.I):
            r.behavior("script_runs_command", m.group(1), member)
            self.command(m.group(1), member)
        if len(re.findall(r"\bchr[wb]?\(", text, re.I)) > 15 or re.search(r"\bexecute(global)?\b", plain, re.I):
            r.behavior("obfuscation", "VBScript", member)

    # ---- programmes

    def execute(self, cmd: list, path: str, member: str) -> None:
        os.chmod(path, 0o755)
        before = observe.snapshot(IGNORED)
        trace, finished, output, _ = self.traced(cmd, min(self.left() - 5, 60 * self.factor))
        if not finished:
            self.report.behavior("no_end", "encore en cours à la fin de l'observation", member)
        if len(set(trace.parents) - set(trace.threads)) > 120 or "Resource temporarily unavailable" in output:
            self.report.behavior("resource_abuse", f"{len(trace.parents)} processus créés", member)
        if any(i == "ransom_note" for i, _ in deob.classify(output)):
            self.report.behavior("ransom_note", output[:200], member)
        self.interpret(trace, member, before, path)

    def program(self, path, name, data, depth, member) -> None:
        r = self.report
        if data[:4] == b"\x7fELF":
            r.behavior("linux_program", name, member)
            self.binary_strings(data, member)
            if len(data) > 20 and struct.unpack_from("<H", data, 18)[0] in (62, 3):
                r.scenario("programme Linux exécuté")
                self.execute([path], path, member)
            else:
                r.scenario("programme Linux d'une autre architecture : lecture seule")
        elif data[:2] == b"MZ":
            r.scenario("programme Windows : analyse statique (Windows n'est pas émulé)")
            r.behavior("windows_program", name, member)
            r.note("Programme Windows analysé sans exécution : son comportement réel n'a pas été observé.")
            self.windows(path, data, member)
        else:
            r.scenario("programme d'un autre système : lecture seule")
            self.binary_strings(data, member)

    def binary_strings(self, data: bytes, member: str) -> list:
        strings = deob.strings_of(data)
        joined = "\n".join(strings)
        for ident, evidence in deob.classify(joined):
            if ident not in ("system_discovery", "lolbin", "powershell", "evasion_delay"):
                self.report.behavior(ident, f"texte du programme : {evidence}", member)
        self.report.urls(deob.urls_of(joined, 40))
        return strings

    IMPORTS = {
        "process_injection": ("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtMapViewOfSection", "QueueUserAPC", "SetThreadContext", "NtUnmapViewOfSection"),
        "keylogger": ("SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyboardState"),
        "download": ("URLDownloadToFileA", "URLDownloadToFileW", "InternetReadFile", "WinHttpReadData", "HttpOpenRequestA", "HttpOpenRequestW"),
        "evasion_check": ("IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess"),
        "persistence_service": ("CreateServiceA", "CreateServiceW"),
        "encrypts_files": (),
    }

    def windows(self, path: str, data: bytes, member: str) -> None:
        import pefile
        r = self.report
        self.binary_strings(data, member)
        try:
            pe = pefile.PE(path, fast_load=False)
        except pefile.PEFormatError as exc:
            r.note(f"En-tête Windows illisible : {exc}")
            return
        names = {i.name.decode("ascii", "replace") for d in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) for i in d.imports if i.name}
        for ident, wanted in self.IMPORTS.items():
            found = sorted(names & set(wanted))
            if len(found) >= (2 if ident in ("process_injection", "evasion_check") else 1):
                r.behavior(ident, "fonctions importées : " + ", ".join(found), member)
        dotnet = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress != 0 if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 14 else False
        dense = [s.Name.rstrip(b"\0").decode("ascii", "replace") for s in pe.sections if s.SizeOfRawData > 1024 and observe.entropy(s.get_data()[:1_000_000]) > 7.2]
        sections = [s.Name.rstrip(b"\0").decode("ascii", "replace") for s in pe.sections]
        if any(s.lower().startswith(("upx", ".aspack", ".themida", ".vmp", ".petite", ".mpress")) for s in sections) or (dense and len(names) < 15 and not dotnet):
            r.behavior("packed", "sections : " + ", ".join(dense or sections), member)
        overlay = pe.get_overlay_data_start_offset()
        info = {"Architecture": {0x14C: "32 bits", 0x8664: "64 bits", 0xAA64: "ARM 64 bits"}.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine)),
                "Type": "bibliothèque (DLL)" if pe.is_dll() else ".NET" if dotnet else "programme", "Compilé le": time.strftime("%Y-%m-%d", time.gmtime(pe.FILE_HEADER.TimeDateStamp)),
                "Sections": ", ".join(sections), "Fonctions importées": str(len(names)), "Données ajoutées à la fin": f"{len(data) - overlay} octets" if overlay else "aucune",
                "Signature numérique": "présente (non vérifiée)" if pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size else "absente"}
        for block in getattr(pe, "FileInfo", [])[:2]:
            for item in block:
                for table in getattr(item, "StringTable", []):
                    for k, v in list(table.entries.items())[:12]:
                        info[k.decode("utf-8", "replace")[:40]] = v.decode("utf-8", "replace")[:120]
        r.code("Description du programme", "texte", "\n".join(f"{k} : {v}" for k, v in info.items()))

    def shortcut(self, path, name, data, depth, member) -> None:
        r = self.report
        r.scenario("raccourci Windows : lecture de sa cible, sans exécution")
        if data[:4] != b"L\x00\x00\x00":                                         # .url, .scf : texte
            text = deob.decode_text(data)
            r.code("Raccourci", "texte", text[:2000])
            r.urls(deob.urls_of(text))
            for m in re.finditer(r"(?im)^(?:URL|IconFile)\s*=\s*((?:file:|\\\\|https?:)\S+)", text):
                r.behavior("remote_content", m.group(1), member)
            self.source(text, member)
            return
        link = parse_lnk(data)
        cmd = " ".join(v for v in (link.get("target") or link.get("relative", ""), link.get("arguments", "")) if v)
        r.code("Cible du raccourci", "texte", "\n".join(f"{k} : {v}" for k, v in link.items()))
        r.process(1, 0, cmd, r.now(), simulated=True)
        if re.search(r"\b(cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|conhost|forfiles|msiexec|curl|ssh)(\.exe)?\b", cmd, re.I):
            r.behavior("lnk_command", cmd, member)
        self.command(cmd, member)
        if link.get("target", "").startswith("\\\\") or "http" in link.get("icon", ""):
            r.behavior("remote_content", link.get("target") or link.get("icon"), member)

    # ---- archives

    def archive(self, path, name, data, depth, member) -> None:
        r = self.report
        r.scenario("archive ouverte, chaque fichier analysé")
        dest, passwords = self.unpack_dir(), self.job.get("passwords", [])
        opened = locked = False
        for i, password in enumerate(["", *passwords, "infected", "1234", "12345", "password"]):
            _, out = self.quiet(["/usr/lib/7zip/7z", "x", "-y", "-bd", f"-p{password}", f"-o{dest}", path], 60)
            encrypted = re.search(r"wrong password|encrypted archive|data error in encrypted", out, re.I)
            if i == 0 and encrypted:
                r.behavior("encrypted_archive", name, member)
            locked = bool(encrypted)
            if not encrypted:
                opened = any(files for _, _, files in os.walk(dest))
                if i and opened and password in passwords:
                    r.behavior("password_in_mail", "archive ouverte avec le mot de passe trouvé dans le message", member)
                break
            subprocess.run(["find", dest, "-mindepth", "1", "-delete"], check=False)
        if not opened and not locked:
            self.quiet(["bsdtar", "-x", "-f", path, "-C", dest, "--no-same-owner", "--no-same-permissions"], 60)
            opened = any(files for _, _, files in os.walk(dest))
        if not opened:
            if locked:
                r.behavior("unopened", name, member)
            else:
                r.note("Archive illisible : contenu non analysé.")
            return
        found = []
        for base, dirs, files in os.walk(dest):
            for f in sorted(files):
                full = os.path.join(base, f)
                if os.path.islink(full) or not os.path.isfile(full):
                    continue
                found.append((full, os.path.relpath(full, dest)))
        self.children(found, depth, member)


# --------------------------------------------------------------------------- lecture de formats

class Page(html.parser.HTMLParser):
    """Scripts, gestionnaires, formulaires et adresses d'une page HTML ou SVG."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.scripts, self.basic, self.handlers, self.actions, self.links, self.remote, self.refresh = [], [], [], [], [], [], []
        self.password, self._script = False, None

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        for k, v in a.items():
            if k.startswith("on") and v.strip() and len(self.handlers) < 100:
                self.handlers.append(v)
        if tag == "script":
            lang = (a.get("language", "") + a.get("type", "")).lower()
            self._script = [] if "json" not in lang else None
            self._vb = "vb" in lang
            if a.get("src", "").startswith(("http", "//")):
                self.remote.append(a["src"])
        elif tag == "form" or (tag in ("button", "input") and a.get("formaction")):
            self.actions.append(a.get("action") or a.get("formaction") or "")
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            if m := re.search(r"url\s*=\s*['\"]?([^'\"]+)", a.get("content", ""), re.I):
                self.refresh.append(m.group(1).strip())
        elif tag in ("a", "area"):
            href = a.get("href") or a.get("xlink:href", "")
            if href.lower().startswith("javascript:"):
                self.handlers.append(href[11:])
            elif href:
                self.links.append(href)
        elif tag in ("iframe", "frame", "embed", "object", "img", "link", "image") and len(self.remote) < 100:
            src = a.get("src") or a.get("data") or a.get("href") or a.get("xlink:href", "")
            if src.startswith(("http", "//")):
                self.remote.append(src)
        if tag == "input" and a.get("type", "").lower() == "password":
            self.password = True

    handle_startendtag = handle_starttag

    def handle_endtag(self, tag):
        if tag == "script" and self._script is not None:
            source = "".join(self._script)
            source = re.sub(r"^\s*<!\[CDATA\[|\]\]>\s*$", "", source)
            if source.strip():
                (self.basic if self._vb else self.scripts).append(source)
            self._script = None

    def handle_data(self, data):
        if self._script is not None:
            self._script.append(data)

    def unknown_decl(self, data):                    # <![CDATA[ … ]]> d'un SVG
        if self._script is not None and data.startswith("CDATA["):
            self._script.append(data[6:])


def pdf_string(token: bytes) -> str:
    if token[:1] == b"<":
        raw = re.sub(rb"[^0-9A-Fa-f]", b"", token)
        data = bytes.fromhex((raw + b"0" * (len(raw) % 2)).decode())
    else:
        escapes = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f"}
        data = re.sub(rb"\\([0-7]{1,3}|\r?\n|.)", lambda m: bytes([int(m.group(1), 8) & 255]) if m.group(1)[:1].isdigit() else b"" if m.group(1).endswith(b"\n")
                      else escapes.get(m.group(1), m.group(1)), token[1:-1] if token[:1] == b"(" else token, flags=re.S)
    return data.decode("utf-16", "replace") if data[:2] in (b"\xfe\xff", b"\xff\xfe") else data.decode("latin-1")


def looks_obfuscated(text: str) -> bool:
    sample = text[:500_000]
    if len(sample) < 400:
        return False
    escapes = len(re.findall(r"\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|%[0-9a-fA-F]{2}|_0x[0-9a-f]{4,}", sample))
    codes = len(re.findall(r"fromCharCode|unescape\(|parseInt\(", sample))
    return escapes * 4 > len(sample) * 0.25 or codes > 5 or len(re.findall(r"_0x[0-9a-f]{4,}", sample)) > 30


def parse_lnk(data: bytes) -> dict:
    """Cible, arguments et icône d'un raccourci (MS-SHLLINK)."""
    flags, pos, out = struct.unpack_from("<I", data, 20)[0], 76, {}
    if flags & 1:
        pos += 2 + struct.unpack_from("<H", data, pos)[0]
    if flags & 2:
        size, header, _, _, local, _, suffix = struct.unpack_from("<7I", data, pos)
        info = data[pos: pos + size]
        if local and local < size:
            out["target"] = info[local:].split(b"\0", 1)[0].decode("cp1252", "replace")
        if suffix and suffix < size:
            out["target"] = out.get("target", "") + info[suffix:].split(b"\0", 1)[0].decode("cp1252", "replace")
        pos += size
    for bit, key in ((4, "description"), (8, "relative"), (16, "folder"), (32, "arguments"), (64, "icon")):
        if flags & bit:
            count = struct.unpack_from("<H", data, pos)[0]
            width = 2 if flags & 128 else 1
            raw = data[pos + 2: pos + 2 + count * width]
            out[key] = raw.decode("utf-16-le" if width == 2 else "cp1252", "replace")
            pos += 2 + count * width
    if not out.get("target") and (m := re.search(rb"(?:[\x20-\x7e]\x00){4,260}\.\x00[eE]\x00[xX]\x00[eE]\x00", data[pos:])):
        out["target"] = m.group(0).decode("utf-16-le")
    return {k: " ".join(v.split())[:4000] for k, v in out.items()}


def main() -> int:
    with open(f"{BASE}/job.json", encoding="utf-8") as fh:
        job = json.load(fh)
    agent = Agent(job)
    done = threading.Event()

    def beat():
        while not done.wait(5 * agent.factor):
            try:
                agent.report.flush()
            except OSError:
                pass

    def stop(*_):
        agent.report.data["timed_out"] = True
        raise TimeoutError
    signal.signal(signal.SIGALRM, stop)
    signal.alarm(max(5, int(job["timeout"])))
    os.nice(-10)
    try:
        agent.report.flush()                    # signale au lanceur que la microVM a démarré
        agent.setup()
        threading.Thread(target=beat, daemon=True).start()
        agent.analyze(f"{BASE}/echantillon", job["name"])
    except TimeoutError:
        agent.report.behavior("no_end", "analyse interrompue à la fin du temps imparti")
        agent.kill_victim()
    except Exception as exc:                    # noqa: BLE001 - un défaut de l'agent ne doit pas faire perdre ce qui a été observé
        traceback.print_exc()
        agent.report.note(f"Analyse incomplète ({type(exc).__name__}: {str(exc)[:200]})")
    signal.alarm(0)
    done.set()
    agent.report.flush(final=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
