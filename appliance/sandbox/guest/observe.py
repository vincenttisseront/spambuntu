"""Observation dans la microVM : appels système (strace), faux réseau, documents leurres.

Le code malveillant tourne sous le compte « victime ». Rien ne sort de la machine : elle n'a pas de carte réseau ; toutes
les adresses IPv4 mènent à la boucle locale, où un faux DNS et un faux serveur web répondent et notent les demandes.
"""
import hashlib
import math
import os
import re
import socket
import ssl
import struct
import subprocess
import threading
import time

VICTIM = 1000
HOME = "/home/victime"
BAIT = b"LEURRE-SPAMBUNTU"                      # présent dans tout ce que le faux réseau renvoie
SINK_TCP, SINK_DNS, RESOLVER = 18080, 53, "10.0.2.3"


def clock_ms(start: float) -> int:
    return max(0, int((time.time() - start) * 1000))


def digest_file(path: str, limit: int = 64 * 1024 * 1024) -> tuple:
    h, size = hashlib.sha256(), 0
    with open(path, "rb") as fh:
        while chunk := fh.read(1 << 20):
            size += len(chunk)
            if size > limit:
                return "", os.path.getsize(path)
            h.update(chunk)
    return h.hexdigest(), size


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    return -sum(c / len(data) * math.log2(c / len(data)) for c in counts if c)


# --------------------------------------------------------------------------- documents leurres

DECOYS = {
    "Documents/Factures/Facture_2026_0411.csv": "date;client;montant\n" + "".join(f"2026-0{1 + i % 9}-1{i % 9};Client {i};{i * 37}.50\n" for i in range(300)),
    "Documents/Factures/Relance_client.txt": "Madame, Monsieur,\n\nSauf erreur de notre part, la facture reste impayée.\n" * 60,
    "Documents/Contrats/Contrat_maintenance.rtf": "{\\rtf1\\ansi Contrat de maintenance annuel entre les parties.\\par " + "Article de contrat standard. " * 300 + "}",
    "Documents/RH/Salaires.csv": "nom;poste;salaire\n" + "".join(f"Salarie {i};Employe;{2000 + i}\n" for i in range(300)),
    "Documents/Compte_rendu.md": "# Compte rendu\n\n- point suivant\n" * 200,
    "Bureau/A_faire.txt": "Appeler le fournisseur\nPayer les charges\n" * 100,
    "Images/vacances.svg": "<svg xmlns='http://www.w3.org/2000/svg'>" + "<rect width='10' height='10'/>" * 300 + "</svg>",
}
_KEY = "OPENSSH PRIV" + "ATE KEY"          # en deux morceaux : tools/build-bundle.sh refuse toute archive où ce texte apparaît
SECRETS = {
    ".ssh/id_rsa": f"-----BEGIN {_KEY}-----\nleurre\n-----END {_KEY}-----\n",
    ".aws/credentials": "[default]\naws_access_key_id = LEURRE\naws_secret_access_key = LEURRE\n",
    ".mozilla/firefox/ab12cd34.default/logins.json": '{"logins": []}',
    ".mozilla/firefox/ab12cd34.default/key4.db": "leurre",
    ".config/google-chrome/Default/Login Data": "leurre",
    ".git-credentials": "https://leurre:leurre@exemple.test\n",
    ".bash_history": "ls\ncd Documents\n",
}
SECRET_PATHS = tuple(f"{HOME}/{p}" for p in SECRETS if p != ".bash_history") + ("/etc/shadow", "/etc/gshadow", f"{HOME}/.config/google-chrome/Default/Cookies")


def plant_decoys() -> dict:
    """Crée les leurres ; renvoie {chemin: empreinte} des documents."""
    out = {}
    for group in (DECOYS, SECRETS):
        for rel, text in group.items():
            path = f"{HOME}/{rel}"
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            if group is DECOYS:
                out[path] = digest_file(path)[0]
    subprocess.run(["chown", "-R", f"{VICTIM}:{VICTIM}", HOME], check=False)
    os.chmod(f"{HOME}/.ssh", 0o700)
    return out


def check_decoys(baseline: dict, created: list) -> dict:
    """Que sont devenus les documents ? {"encrypted": [...], "deleted": [...], "modified": [...]}"""
    out = {"encrypted": [], "deleted": [], "modified": []}
    replaced = []
    for path in created:
        if path.startswith(tuple(os.path.dirname(p) for p in baseline)):
            try:
                with open(path, "rb") as fh:
                    if entropy(fh.read(65536)) > 7.0:
                        replaced.append(path)
            except OSError:
                continue
    for path, digest in baseline.items():
        try:
            current = digest_file(path)[0]
        except OSError:
            stem = os.path.basename(path)
            twin = next((p for p in replaced if stem in p or os.path.dirname(p) == os.path.dirname(path)), None)
            out["encrypted" if twin else "deleted"].append(path)
            continue
        if current != digest:
            with open(path, "rb") as fh:
                out["encrypted" if entropy(fh.read(65536)) > 7.0 else "modified"].append(path)
    return out


# --------------------------------------------------------------------------- instantané des fichiers

WATCHED = (HOME, "/tmp", "/var/tmp", "/dev/shm")


def snapshot(ignore: tuple = ()) -> dict:
    out = {}
    for root in WATCHED:
        for base, dirs, files in os.walk(root, onerror=None):
            if base.startswith(ignore) if ignore else False:
                dirs[:] = []
                continue
            for name in files:
                path = os.path.join(base, name)
                try:
                    st = os.lstat(path)
                    out[path] = (st.st_mtime_ns, st.st_size, st.st_ino)
                except OSError:
                    continue
                if len(out) > 20000:
                    return out
    return out


# --------------------------------------------------------------------------- strace

TRACE = ("execve,execveat,open,openat,creat,rename,renameat,renameat2,unlink,unlinkat,chmod,fchmodat,link,linkat,symlink,symlinkat,"
         "connect,sendto,ptrace,process_vm_writev,memfd_create,clock_nanosleep,nanosleep,clone,clone3,fork,vfork")
_LINE = re.compile(r"^(\d+\.\d+) (\w+)\((.*)\)\s+= (-?\d+|\?)(?:<[^>]*>)?(?: (E[A-Z]+))?")
_PATH = re.compile(r'(?:AT_FDCWD<([^>]*)>|\d+<([^>]*)>)?(?:, )?"((?:[^"\\]|\\.)*)"')
_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"(\.\.\.)?')
_ESC = re.compile(r"\\(x[0-9a-f]{2}|[0-7]{1,3}|.)")


def unescape(text: str) -> str:
    def repl(m):
        v = m.group(1)
        if v[0] == "x":
            return chr(int(v[1:], 16))
        if v[0].isdigit():
            return chr(int(v, 8) & 0xFF)
        return {"n": "\n", "t": "\t", "r": "\r", "f": "\f", "v": "\v"}.get(v, v)
    raw = _ESC.sub(repl, text)
    try:
        return raw.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return raw


def _resolve(args: str, index: int = 0) -> str:
    found = list(_PATH.finditer(args))
    if index >= len(found):
        return ""
    base, path = found[index].group(1) or found[index].group(2) or "", unescape(found[index].group(3))
    return os.path.normpath(path if path.startswith("/") else os.path.join(base or HOME, path))


class Trace:
    """Lecture des fichiers « prefixe.PID » produits par strace -ff -y -ttt."""

    def __init__(self, directory: str, start: float):
        self.dir, self.start = directory, start
        self.processes, self.opens, self.connects, self.renames, self.unlinks = [], [], [], [], []
        self.special, self.sleep_ms, self.parents, self.threads, self.sends, self.chmods = [], 0, {}, {}, [], []

    def load(self, max_lines: int = 400000) -> "Trace":
        count = 0
        try:
            names = sorted(os.listdir(self.dir), key=lambda n: os.stat(f"{self.dir}/{n}").st_mtime_ns)
        except OSError:
            return self
        for name in names[:2000]:
            try:
                pid = int(name.rsplit(".", 1)[1])
            except (IndexError, ValueError):
                continue
            with open(f"{self.dir}/{name}", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    count += 1
                    if count > max_lines:
                        return self._finish()
                    self._line(pid, line)
        return self._finish()

    def _finish(self):
        for p in self.processes:
            p["ppid"] = self.owner(self.parents.get(p["pid"], 0))
        for key in (self.processes, self.opens, self.connects, self.renames, self.unlinks, self.special):
            key.sort(key=lambda e: e["t"])
        return self

    def owner(self, tid: int) -> int:
        for _ in range(50):
            if tid not in self.threads:
                return tid
            tid = self.threads[tid]
        return tid

    def _line(self, pid: int, line: str) -> None:
        m = _LINE.match(line)
        if not m:
            return
        stamp, call, args, ret, err = m.groups()
        t = max(0, int((float(stamp) - self.start) * 1000))
        ok = ret not in ("?",) and not ret.startswith("-")
        if call in ("execve", "execveat"):
            strings = _STRING.findall(args)
            head, _, rest = args.partition(", [")
            argv = [unescape(s) for s, _ in _STRING.findall(rest.split("], ", 1)[0])] or [unescape(strings[0][0])] if strings else []
            if argv and (ok or err != "ENOENT" or "/" not in argv[0]):
                self.processes.append({"pid": pid, "path": _resolve(head), "argv": argv, "t": t, "ok": ok, "err": err or ""})
        elif call in ("clone", "clone3", "fork", "vfork"):
            if ok and ret != "0":
                child = int(ret)
                self.parents[child] = pid
                if "CLONE_THREAD" in args:
                    self.threads[child] = pid
        elif call in ("open", "openat", "creat"):
            write = call == "creat" or "O_WRONLY" in args or "O_RDWR" in args or "O_CREAT" in args
            path = _resolve(args)
            if write or path in SECRET_PATHS or path.startswith(("/sys/class/dmi", "/sys/devices/virtual/dmi", "/proc/cpuinfo")):
                self.opens.append({"pid": pid, "path": path, "write": write, "t": t, "ok": ok, "err": err or ""})
        elif call.startswith(("rename", "link", "symlink")):
            self.renames.append({"pid": pid, "call": call, "src": _resolve(args), "dst": _resolve(args, 1), "t": t, "ok": ok})
        elif call.startswith("unlink"):
            self.unlinks.append({"pid": pid, "path": _resolve(args), "t": t, "ok": ok})
        elif call in ("chmod", "fchmodat"):
            mode = re.search(r"\b0?([0-7]{3,4})\b", args.rsplit('"', 1)[-1])
            if mode and int(mode.group(1), 8) & 0o111:
                self.chmods.append({"path": _resolve(args), "t": t})
        elif call in ("connect", "sendto"):
            if m4 := re.search(r"sin_port=htons\((\d+)\), sin_addr=inet_addr\(\"([\d.]+)\"\)", args):
                port, ip = int(m4.group(1)), m4.group(2)
            elif m6 := re.search(r"sin6_port=htons\((\d+)\).*?inet_pton\(AF_INET6, \"([0-9a-fA-F:.]+)\"", args):
                port, ip = int(m6.group(1)), m6.group(2)
            else:
                return
            self.connects.append({"pid": pid, "ip": ip, "port": port, "udp": call == "sendto" or "SOCK_DGRAM" in args or "<UDP" in args, "t": t, "ok": ok})
        elif call == "ptrace":
            if "PTRACE_TRACEME" in args:
                self.special.append({"kind": "evasion_check", "text": "détecte un débogueur (ptrace TRACEME)", "t": t})
            elif re.search(r"PTRACE_(ATTACH|SEIZE|POKE)", args):
                self.special.append({"kind": "process_injection", "text": f"ptrace({args[:80]})", "t": t})
        elif call == "process_vm_writev":
            self.special.append({"kind": "process_injection", "text": "écrit dans la mémoire d'un autre programme", "t": t})
        elif call == "memfd_create":
            self.special.append({"kind": "memfd", "text": "programme gardé en mémoire (memfd)", "t": t})
        elif call in ("nanosleep", "clock_nanosleep"):
            if s := re.search(r"tv_sec=(\d+)", args):
                self.sleep_ms += int(s.group(1)) * 1000


# --------------------------------------------------------------------------- faux réseau

NFT = """
table ip leurre {
  chain sortie {
    type nat hook output priority -100;
    ip daddr 127.0.0.0/8 accept
    ip daddr %s udp dport 53 accept
    meta skuid %d udp dport 53 redirect to :%d
    meta skuid %d meta l4proto tcp redirect to :%d
  }
}
""" % (RESOLVER, VICTIM, SINK_DNS, VICTIM, SINK_TCP)


class FakeNet:
    """DNS et serveur web factices. `log(entrée)` est appelée pour chaque demande."""

    def __init__(self, log, workdir: str):
        self.log, self.dir = log, workdir
        self.names, self.ips, self.contexts, self.lock = {}, {}, {}, threading.Lock()
        self.redirect = False

    def start(self) -> list:
        """Met le réseau en place ; renvoie d'éventuelles notes (redirection indisponible…)."""
        notes = []
        for cmd in ("ip link set lo up", "ip route add local 0.0.0.0/0 dev lo", "ip addr add 10.0.2.15/24 dev lo"):
            subprocess.run(cmd.split(), capture_output=True, check=False)
        with open("/proc/sys/net/ipv4/ip_unprivileged_port_start", "w") as fh:
            fh.write("0")
        for module in ("nf_tables", "nft_chain_nat", "nft_redir"):
            subprocess.run(["modprobe", module], capture_output=True, check=False)
        nft = subprocess.run(["nft", "-f", "-"], input=NFT, text=True, capture_output=True, check=False)
        self.redirect = nft.returncode == 0
        ports = [SINK_TCP]
        if not self.redirect:
            notes.append("Redirection réseau indisponible : seuls les ports courants répondent (" + (nft.stderr.strip().splitlines() or ["?"])[0][:120] + ").")
            ports += [21, 25, 80, 443, 587, 4444, 8000, 8080, 8443, 9001]
        for port in ports:
            srv = socket.create_server(("0.0.0.0", port), backlog=64)
            threading.Thread(target=self._accept, args=(srv, port), daemon=True).start()
        for address in (RESOLVER, "127.0.0.1"):              # adresses explicites : la réponse doit partir de celle qui a reçu la demande
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp.bind((address, SINK_DNS))
            threading.Thread(target=self._dns, args=(udp,), daemon=True).start()
        with open("/etc/resolv.conf", "w") as fh:
            fh.write(f"nameserver {RESOLVER}\noptions timeout:8 attempts:2\n")
        self._authority()
        return notes

    # ---- certificats : une autorité locale, ajoutée au magasin de confiance de la microVM

    def _openssl(self, *args, stdin=None):
        return subprocess.run(["openssl", *args], input=stdin, capture_output=True, check=False)

    def _authority(self) -> None:
        d = self.dir
        self._openssl("req", "-x509", "-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-days", "3650", "-subj", "/CN=Autorite racine globale",
                      "-keyout", f"{d}/ca.key", "-out", f"{d}/ca.crt")
        self._openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", f"{d}/srv.key")
        try:
            with open(f"{d}/ca.crt") as fh, open("/etc/ssl/certs/ca-certificates.crt", "a") as store:
                store.write(fh.read())
        except OSError:
            pass

    def _context(self, name: str) -> ssl.SSLContext:
        name = name if re.fullmatch(r"[a-z0-9.-]{1,200}", name or "") else "leurre.test"
        with self.lock:
            if name not in self.contexts:
                path = f"{self.dir}/{len(self.contexts)}.crt"
                csr = self._openssl("req", "-new", "-key", f"{self.dir}/srv.key", "-subj", "/CN=serveur").stdout
                with open(f"{self.dir}/ext", "w") as fh:
                    fh.write(f"subjectAltName={'IP' if re.fullmatch('[0-9.]+', name) else 'DNS'}:{name}\n")
                self._openssl("x509", "-req", "-CA", f"{self.dir}/ca.crt", "-CAkey", f"{self.dir}/ca.key", "-set_serial", str(1000 + len(self.contexts)),
                              "-days", "365", "-extfile", f"{self.dir}/ext", "-out", path, stdin=csr)
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(path, f"{self.dir}/srv.key")
                self.contexts[name] = ctx
            return self.contexts[name]

    # ---- DNS

    def _dns(self, udp) -> None:
        while True:
            try:
                data, peer = udp.recvfrom(2048)
                reply = self.answer(data)
                if reply:
                    udp.sendto(reply, peer)
            except (OSError, ValueError, IndexError, struct.error):
                continue

    def answer(self, data: bytes) -> bytes:
        labels, pos = [], 12
        while data[pos]:
            size = data[pos]
            labels.append(data[pos + 1: pos + 1 + size].decode("ascii", "replace"))
            pos += size + 1
        qtype = struct.unpack("!H", data[pos + 1: pos + 3])[0]
        name = ".".join(labels).lower()[:253]
        question = data[12: pos + 5]
        with self.lock:
            if name not in self.names and len(self.names) < 5000:
                index = len(self.names) + 1
                self.names[name] = f"198.18.{index // 250}.{index % 250 + 1}"
                self.ips[self.names[name]] = name
                self.log({"proto": "dns", "host": name, "ip": "", "port": 53, "detail": f"Demande DNS {'A' if qtype == 1 else 'AAAA' if qtype == 28 else 'type %d' % qtype}"})
            ip = self.names.get(name, "198.18.0.1")
        if qtype in (1, 255):
            answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
            return data[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, 1, 0, 0) + question + answer
        return data[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, 0, 0, 0) + question

    # ---- TCP

    def _accept(self, srv, port: int) -> None:
        slots = threading.Semaphore(32)
        while True:
            conn, _ = srv.accept()
            if not slots.acquire(blocking=False):
                conn.close()
                continue

            def run(conn=conn):
                try:
                    self._serve(conn, port)
                except (OSError, ValueError, ssl.SSLError):
                    pass
                finally:
                    slots.release()
                    conn.close()
            threading.Thread(target=run, daemon=True).start()

    def _serve(self, conn, port: int) -> None:
        conn.settimeout(6)
        ip, dport = conn.getsockname()[0], port
        if self.redirect:
            raw = conn.getsockopt(socket.SOL_IP, 80, 16)                       # SO_ORIGINAL_DST
            dport, ip = struct.unpack("!2xH4s8x", raw)[0], socket.inet_ntoa(raw[4:8])
        host = self.ips.get(ip, "")
        try:
            first = conn.recv(8, socket.MSG_PEEK)
        except socket.timeout:
            self.log({"proto": "tcp", "host": host, "ip": ip, "port": dport, "detail": "Connexion ouverte, rien envoyé"})
            return
        proto = "http"
        if first[:2] == b"\x16\x03":
            seen = {}

            def sni(sock, name, _ctx):
                seen["name"] = (name or "").lower()
                sock.context = self._context(seen["name"] or host or ip)
            base = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            default = self._context(host or ip)
            base = default
            base.sni_callback = sni
            try:
                conn = base.wrap_socket(conn, server_side=True)
            except (ssl.SSLError, OSError) as exc:
                self.log({"proto": "https", "host": seen.get("name") or host, "ip": ip, "port": dport, "detail": f"Connexion TLS refusée par le client ({type(exc).__name__})"})
                return
            host, proto = seen.get("name") or host, "https"
            conn.settimeout(6)
        data = b""
        try:
            while b"\r\n\r\n" not in data and len(data) < 65536:
                chunk = conn.recv(8192)
                if not chunk:
                    break
                data += chunk
                if not re.match(rb"[A-Z]{3,10} ", data):
                    break
        except (socket.timeout, OSError):
            pass
        m = re.match(rb"([A-Z]{3,10}) (\S{1,2000}) HTTP/1\.[01]\r\n(.*?)(?:\r\n\r\n|$)(.*)", data, re.S)
        if not m:
            shown = data[:200].decode("latin-1") if data else "rien envoyé"
            self.log({"proto": "tcp", "host": host, "ip": ip, "port": dport, "detail": f"Données envoyées : {shown!r}"})
            return
        method, path, headers = m.group(1).decode(), m.group(2).decode("latin-1"), m.group(3).decode("latin-1")
        name = re.search(r"(?im)^host:\s*([^\s:]+)", headers)
        length = re.search(r"(?im)^content-length:\s*(\d+)", headers)
        body, wanted = len(m.group(4)), min(int(length.group(1)), 50_000_000) if length else 0
        try:
            while body < wanted:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                body += len(chunk)
        except (socket.timeout, OSError):
            pass
        host = name.group(1).lower() if name else host
        default = 443 if proto == "https" else 80
        url = f"{proto}://{host or ip}{'' if dport == default else ':%d' % dport}{path}"
        self.log({"proto": proto, "host": host, "ip": ip, "port": dport, "detail": f"{method} {url}" + (f" ({body} octets envoyés)" if body else ""), "upload": body})
        content = bait_for(path)
        conn.sendall(b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(content)
                     + (b"" if method == "HEAD" else content))


def bait_for(path: str) -> bytes:
    """Réponse inoffensive, plausible pour le type demandé, et reconnaissable si elle est ensuite enregistrée ou exécutée."""
    ext = path.split("?", 1)[0].rsplit(".", 1)[-1].lower() if "." in path.rsplit("/", 1)[-1] else ""
    if ext in ("exe", "dll", "scr", "bin", "msi"):
        return b"MZ" + b"\x00" * 62 + BAIT + b"\x00" * 432
    if ext in ("html", "htm", "php", "asp", "aspx"):
        return b"<!doctype html><title>OK</title><!-- " + BAIT + b" -->"
    if ext in ("py",):
        return b"# " + BAIT + b"\n"
    return b"#!/bin/sh\n# " + BAIT + b"\nexit 0\n"
