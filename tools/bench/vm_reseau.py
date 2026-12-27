#!/usr/bin/env python3
"""Réglage du réseau depuis la console, dans une vraie machine virtuelle : noyau, systemd-networkd, netplan et cloud-init d'Ubuntu, coupures de courant comprises.

  tools/bench/vm_reseau.py gateway|boxes [--garder] [--jusqua ESSAI]     à lancer en root, après « vm.sh gateway|boxes --modele »

Tout se passe dans un espace réseau à part : rien ne touche au réseau de l'hôte. Un pont y relie les deux cartes de la machine virtuelle à un serveur DHCP et
DNS (dnsmasq). Le script joue l'administrateur : il ouvre la console par le réseau, comme un navigateur, et regarde la machine par un port série, qui marche même
quand elle n'a plus d'adresse. Comptez une heure sans KVM : le délai de confirmation (5 minutes) est celui du produit."""
import argparse, base64, http.cookiejar, json, os, re, shutil, signal, socket, ssl, subprocess, sys, time, urllib.error, urllib.parse, urllib.request
from pathlib import Path

BASE = Path(os.environ.get("BENCH_BASE", "/srv/bench"))
REPO = Path(__file__).resolve().parents[2]
CARTES = ("52:54:00:12:34:56", "52:54:00:12:34:57")         # rien que des chiffres : YAML pourrait y lire un nombre
AGENT = r'''
import base64, json, subprocess, termios, tty
port = open("/dev/ttyS1", "r+b", buffering=0); tty.setraw(port.fileno())
buf = b""
while True:
    c = port.read(1)
    if c != b"\n":
        buf += c or b""; continue
    line, buf = buf, b""
    try:
        ident, line = line.split(b":")
        r = subprocess.run(["bash", "-c", base64.b64decode(line).decode()], capture_output=True, text=True, timeout=600)
        out = [r.returncode, r.stdout + r.stderr]
    except ValueError:
        continue
    except Exception as e:
        out = [255, repr(e)]
    port.write(b"=" + ident + b":" + base64.b64encode(json.dumps(out).encode()) + b"\n")
'''


def sh(*cmd, **kw):
    return subprocess.run(cmd, check=True, **kw)


def dans(racine, *cmd):
    """Comme « curtin in-target » (voir vm.sh)."""
    code = ('root="$1"; shift; mount --make-rprivate /; mount -t proc proc "$root/proc"; mount -t sysfs -o ro sysfs "$root/sys"; mount --rbind /dev "$root/dev"; '
            'mount -t tmpfs tmpfs "$root/run"; exec chroot "$root" env -i "$@"')
    subprocess.run(["unshare", "--mount", "--pid", "--fork", "bash", "-c", code, "dans", str(racine), "PATH=/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "LANG=C.UTF-8", *cmd],
                   check=True)


def disque(role, w):
    modele, r = BASE / "vm" / ("modele-boxes" if role == "boxes" else "modele"), w / "racine"
    if not (modele / "pret").exists():
        sys.exit(f"modèle absent : tools/bench/vm.sh {role} --modele")
    shutil.rmtree(w, ignore_errors=True); w.mkdir(parents=True)
    sh("cp", "-a", str(modele / "racine"), str(r))
    (r / "usr/sbin/policy-rc.d").unlink(missing_ok=True); (r / "etc/resolv.conf").unlink(missing_ok=True)
    (r / "etc/resolv.conf").symlink_to("../run/systemd/resolve/stub-resolv.conf")
    (r / "etc/hostname").write_text("vm-reseau\n"); (r / "etc/hosts").write_text("127.0.0.1 localhost\n127.0.1.1 vm-reseau\n"); (r / "etc/fstab").write_text("/dev/vda / ext4 defaults 0 1\n")
    (r / "etc/machine-id").write_text("")
    # Ce que laisse l'installateur d'Ubuntu : le réseau est confié à cloud-init, qui écrit lui-même /etc/netplan/50-cloud-init.yaml au premier démarrage.
    c = r / "etc/cloud/cloud.cfg.d"
    (c / "90-installer-network.cfg").write_text("network:\n  ethernets:\n    ens3:\n      addresses: [10.50.0.10/24]\n      nameservers: {addresses: [10.50.0.1], search: [exemple.test]}\n"
                                                "      routes: [{to: default, via: 10.50.0.1}]\n  version: 2\n")
    (c / "99-installer.cfg").write_text("datasource_list: [None]\ndatasource: {None: {metadata: {instance-id: iid-banc}}}\npackage_update: false\n")
    src = r / "root/spambuntu-install"; shutil.copytree(REPO / "appliance", src, ignore=shutil.ignore_patterns("__pycache__")); shutil.copy(REPO / "VERSION", src / "VERSION")
    dans(r, "SKIP_PACKAGES=1", "SPAMBUNTU_PASSWORD_FILE=/root/mdp.txt", "bash", "/root/spambuntu-install/install.sh", "--no-start", "--role", role)
    shutil.rmtree(src)
    mdp = re.search(r"Mot de passe : (\S+)", (r / "root/mdp.txt").read_text()).group(1)
    (r / "root/agent.py").write_text(AGENT)
    (r / "etc/systemd/system/banc-agent.service").write_text("[Unit]\nDefaultDependencies=no\nAfter=local-fs.target\n[Service]\nExecStart=/usr/bin/python3 /root/agent.py\nRestart=always\n[Install]\nWantedBy=sysinit.target\n")
    dans(r, "systemctl", "enable", "banc-agent.service")
    for lourd in ("rspamd", "clamav-daemon", "clamav-freshclam", "spambuntu-clamav", "unbound", "sogo", "spambuntu-boxes-sogo"):       # sans rapport, et très lents sous émulation
        unite = r / f"etc/systemd/system/{lourd}.service"
        unite.unlink(missing_ok=True); unite.symlink_to("/dev/null")
    (r / "etc/systemd/system/spambuntu-webui.service.d").mkdir()
    (r / "etc/systemd/system/spambuntu-webui.service.d/lent.conf").write_text("[Service]\nEnvironment=GUNICORN_CMD_ARGS=--timeout=600\n")     # émulation : tout est vingt fois plus lent
    sh("truncate", "-s", "7G", str(w / "disque.img")); sh("mkfs.ext4", "-q", "-F", "-d", str(r), str(w / "disque.img")); shutil.rmtree(r)
    return modele, mdp


class VM:
    def __init__(self, role, w, modele):
        self.role, self.w, self.modele, self.n, self.p = role, w, modele, 0, None

    def allumer(self):
        self.n += 1
        port = self.w / "agent.sock"; port.unlink(missing_ok=True)
        nics = [a for i, mac in enumerate(CARTES) for a in ("-netdev", f"tap,id=n{i},ifname=tap{i},script=no,downscript=no", "-device", f"virtio-net-pci,netdev=n{i},mac={mac},addr={i + 3}")]
        kvm = os.access("/dev/kvm", os.W_OK)
        self.p = subprocess.Popen(["qemu-system-x86_64", "-accel", "kvm" if kvm else "tcg,thread=multi", "-cpu", "host" if kvm else "max", "-smp", "2", "-m", os.environ.get("VM_MEM", "2048"),
                                   "-kernel", str(self.modele / "vmlinuz"), "-append", "root=/dev/vda rw console=ttyS0 systemd.default_timeout_start_sec=900 systemd.show_status=1",
                                   "-drive", f"file={self.w}/disque.img,format=raw,if=virtio,cache=none", *nics, "-display", "none", "-no-reboot",
                                   "-serial", f"file:{self.w}/serie-{self.n}.log", "-serial", f"unix:{port},server=on,wait=off"], stdin=subprocess.DEVNULL)
        for _ in range(100):
            if port.exists():
                break
            time.sleep(0.1)
        self.s = socket.socket(socket.AF_UNIX); self.s.connect(str(port)); self.f = self.s.makefile("rwb", buffering=0)
        for _ in range(120):                                     # l'agent répond dès que les disques sont montés
            try:
                if self.sh("echo pret", 10)[1].strip() == "pret":
                    break
            except TimeoutError:
                pass
        self.attendre("systemctl is-active spambuntu-webui.service | grep -qx active", 900, "console démarrée")

    def sh(self, commande, delai=300):
        self.s.settimeout(delai)
        self.ident = getattr(self, "ident", 0) + 1
        self.f.write(f"{self.ident}:".encode() + base64.b64encode(commande.encode()) + b"\n")
        recu, debut = b"", f"={self.ident}:".encode()              # le début du port série peut porter l'écho d'avant l'agent, ou une réponse abandonnée
        while not (debut in recu and recu.endswith(b"\n")):
            recu += self.s.recv(65536)
        code, texte = json.loads(base64.b64decode(recu.split(debut)[-1]))
        return code, texte

    def lire(self, commande):
        return self.sh(commande)[1].strip()

    def attendre(self, commande, delai, quoi):
        fin = time.time() + delai
        while time.time() < fin:
            if self.sh(commande)[0] == 0:
                return
            time.sleep(2)
        raise AssertionError(f"délai dépassé : {quoi}\n" + self.lire("ip -br a; systemctl --failed --no-legend; journalctl -b --no-pager -u 'spambuntu-reseau*' | tail -30"))

    def couper(self):
        """Coupure de courant : rien n'est prévenu."""
        self.p.send_signal(signal.SIGKILL); self.p.wait(); self.s.close()

    def redemarrer(self):
        self.sh("systemctl reboot --no-block"); self.p.wait(600); self.s.close(); self.allumer()

    def adresses(self, carte="ens3"):
        return sorted(f"{a['local']}/{a['prefixlen']}" for l in json.loads(self.lire(f"ip -j a show {carte}") or "[]") for a in l.get("addr_info", []) if a["scope"] == "global")

    def fichiers(self):
        """Contenu, droits, propriétaire et date de tout ce qui décide du réseau."""
        return self.lire("cd /etc; for f in $(find netplan systemd/network cloud/cloud.cfg.d ! -type d | sort); do stat -c '%n %a %u:%g %Y' $f; sha256sum < $f; done")


class Console:
    """Un navigateur : cookies, jeton CSRF, formulaires."""

    def __init__(self, ip, mdp):
        self.ip, self.base, self.mdp = ip, f"https://{f'[{ip}]' if ':' in ip else ip}:8443", mdp
        ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE        # certificat d'essai de la machine virtuelle
        self.o = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.jeton = ""

    def aller(self, chemin, champs=None, delai=400):
        corps = urllib.parse.urlencode({**champs, "csrf_token": self.jeton}, doseq=True).encode() if champs is not None else None
        try:
            r = self.o.open(self.base + chemin, corps, timeout=delai)
        except urllib.error.HTTPError as e:
            r = e
        texte = r.read().decode(); m = re.search(r'name="csrf-token" content="([^"]*)"', texte)
        self.jeton = m.group(1) if m else self.jeton
        return r.status, texte

    def repond(self, delai=4):
        try:
            return self.aller("/healthz", delai=delai)[0] == 200
        except OSError:
            return False

    def entrer(self, attente=240):
        fin = time.time() + attente
        while not self.repond():
            assert time.time() < fin, f"la console ne répond pas sur {self.ip}"
            time.sleep(1)
        self.aller("/login"); code, page = self.aller("/login", {"username": "admin", "password": self.mdp})
        assert "Déconnexion" in page, "connexion refusée"
        return self

    def essayer(self, carte="ens3", accord=None, **champs):
        """Demande, relit la page de vérification, donne son accord. Rend la page de vérification."""
        saisie = {"mode4": "static", "address4": "", "prefix4": "24", "gateway4": "10.50.0.1", "mode6": "auto", "address6": "", "prefix6": "", "gateway6": "", "servers": "10.50.0.1", "search": "exemple.test", **champs}
        code, page = self.aller(f"/reseau/{carte}", saisie)
        assert code == 200 and 'name="mark"' in page, (code, re.sub(r"<[^>]+>|\s+", " ", page)[-1500:])
        marque = re.search(r'name="mark" value="([0-9a-f]{64})"', page).group(1)
        code, suite = self.aller(f"/reseau/{carte}", {**saisie, "confirm": "on", "mark": marque, **(accord or {})})
        assert code == 200 and "Réglage à l'essai" in suite, (code, re.sub(r"<[^>]+>|\s+", " ", suite)[-1500:])
        return page

    def garder(self):
        fin = time.time() + 200
        while True:
            code, page = self.aller("/reseau")
            if "Garder ce réglage" in page:
                break
            assert time.time() < fin, "le réglage n'est jamais devenu actif"
            time.sleep(2)
        ident = re.search(r'name="id" value="([0-9a-f]{16})"', page).group(1)
        code, apres = self.aller("/reseau/essai/garder", {"id": ident})
        assert "Réglage gardé" in apres, re.sub(r"<[^>]+>|\s+", " ", apres)[-800:]
        return page


def scenario(vm, mdp, jusqua, v6):
    fait = []

    def titre(nom):
        if jusqua and fait and fait[-1] == jusqua:
            raise StopIteration
        fait.append(nom); print(f"\n== {nom}  [{time.strftime('%H:%M:%S')}]", flush=True)

    def ok(texte):
        print("   ok", texte, flush=True)

    def rien_en_cours():
        assert vm.sh("test ! -e /var/lib/spambuntu/reseau/essai.json && test ! -e /run/spambuntu-reseau.json")[0] == 0, "essai encore là"
        assert vm.lire("systemctl is-active spambuntu-reseau-retour.timer") != "active", "minuterie encore armée"

    def revenu(adresses, fichiers, delai=420):
        fin = time.time() + delai
        while vm.adresses() != adresses or vm.sh("test -e /var/lib/spambuntu/reseau/essai.json")[0] == 0:
            assert time.time() < fin, (vm.adresses(), vm.lire("journalctl -b --no-pager -u 'spambuntu-reseau*' | tail -20"))
            time.sleep(2)
        assert vm.fichiers() == fichiers, "les fichiers ne sont pas ceux d'avant :\n" + vm.fichiers() + "\n---\n" + fichiers
        rien_en_cours()

    titre("démarrage")
    print(vm.lire("grep PRETTY /etc/os-release; dpkg-query -W netplan.io cloud-init systemd; ls /etc/netplan; cat /etc/netplan/*.yaml; systemd-analyze"))
    cycles = vm.lire("journalctl -b --no-pager -o cat | grep -iE 'ordering cycle|to break ordering'")
    assert not cycles, cycles
    assert vm.adresses() == ["10.50.0.10/24"], vm.adresses()
    c = Console("10.50.0.10", mdp).entrer()
    code, page = c.aller("/reseau")
    assert code == 200 and "10.50.0.10/24" in page and "Configuration écrite à la main" not in page and "ens4" in page, re.sub(r"<[^>]+>|\s+", " ", page)
    ok("la page lit la configuration de l'installateur sans la croire écrite à la main")
    depart = vm.fichiers()

    titre("saisies refusées")
    for champs, attendu in (({"address4": "10.50.0.300"}, "pas une adresse IPv4"), ({"address4": "10.50.0.20", "gateway4": "10.60.0.1"}, "pas joignable"), ({"address4": "10.50.0.255"}, "le réseau"),
                            ({"address4": "10.50.0.20; reboot"}, "pas une adresse IPv4"), ({"address4": "10.50.0.20", "search": "x$(id)"}, "pas un nom de domaine"), ({"address4": "10.50.0.20", "servers": ""}, "au moins un serveur DNS"),
                            ({"address4": "10.50.0.1", "gateway4": ""}, "déjà utilisée"), ({"mode4": "off", "mode6": "off"}, "plus aucune adresse")):
        saisie = {"mode4": "static", "prefix4": "24", "gateway4": "10.50.0.1", "mode6": "auto", "servers": "10.50.0.1", "search": "", **champs}
        code, page = c.aller("/reseau/ens3", saisie)
        assert code == 422 and attendu in page, (champs, code, re.sub(r"<[^>]+>|\s+", " ", page)[-900:])
    assert c.aller("/reseau/lo")[0] == 404 and vm.fichiers() == depart and vm.adresses() == ["10.50.0.10/24"]
    code, brut = vm.sh("runuser -u spambuntu -- sudo -n /usr/local/sbin/spambuntu-reseau try <<< '{\"interface\":\"ens3\"}'; runuser -u spambuntu -- sudo -n /usr/local/sbin/spambuntu-reseau apply")
    assert "reconnectez-vous" in brut and "password is required" in brut, brut
    ok("huit saisies fausses, une carte inconnue, un appel sans ticket et une sous-commande interdite : refusés, rien n'a bougé")

    titre("changement confirmé")
    page = c.essayer(address4="10.50.0.20")
    assert "10.50.0.10 ne répondra plus" in page and "https://10.50.0.20:8443/reseau" in page
    n = Console("10.50.0.20", mdp).entrer()
    assert not c.repond(), "l'ancienne adresse répond encore"
    code, accueil = n.aller("/")
    assert "Réglage du réseau à l'essai" in accueil
    page = n.garder()
    assert "La passerelle 10.50.0.1 répond" in page and "Le serveur DNS 10.50.0.1 répond" in page
    assert vm.adresses() == ["10.50.0.20/24"]
    rien_en_cours()
    print(vm.lire("ls -l /etc/netplan /etc/cloud/cloud.cfg.d; cat /etc/netplan/90-spambuntu.yaml; find /var/lib/spambuntu/reseau/historique -type f; resolvectl dns; systemctl is-active postfix"))
    ok("nouvelle adresse seule en service, passerelle et DNS vérifiés, minuterie arrêtée")
    garde = vm.fichiers()

    titre("redémarrage après confirmation")
    vm.redemarrer()
    assert vm.adresses() == ["10.50.0.20/24"] and vm.fichiers() == garde, (vm.adresses(), vm.fichiers())
    assert vm.sh("test -e /etc/netplan/50-cloud-init.yaml")[0] != 0
    n = Console("10.50.0.20", mdp).entrer()
    ok("adresse gardée, cloud-init n'a rien récrit")

    titre("coupure de courant pendant l'essai")
    n.essayer(address4="10.50.1.30", gateway4="10.50.1.1", servers="10.50.1.1")
    Console("10.50.1.30", mdp).entrer()                       # en service, mais pas confirmé
    assert vm.adresses() == ["10.50.1.30/24"]
    vm.couper(); vm.allumer()
    revenu(["10.50.0.20/24"], garde, 60)
    print(vm.lire("journalctl -b --no-pager -u spambuntu-reseau.service | tail -4; systemctl show -p ActiveEnterTimestampMonotonic,ExecMainExitTimestampMonotonic spambuntu-reseau.service systemd-networkd.service"))
    n = Console("10.50.0.20", mdp).entrer()
    assert "s'est arrêtée pendant l'essai" in n.aller("/reseau")[1].replace("&#39;", "'")
    ok("ancien réglage dès le démarrage, fichiers identiques (contenu, droits, dates)")

    titre("coupure de courant pendant l'écriture")
    n.essayer(address4="10.50.0.40")
    vm.attendre("test $(ls /etc/netplan/ | wc -l) -ge 1 && grep -q 10.50.0.40 /etc/netplan/90-spambuntu.yaml", 60, "nouveau fichier écrit")
    vm.couper(); vm.allumer()
    revenu(["10.50.0.20/24"], garde, 60)
    n = Console("10.50.0.20", mdp).entrer()
    ok("ancien réglage")

    titre("personne ne confirme, console arrêtée")
    n.essayer(mode4="dhcp", address4="", gateway4="", servers="")
    vm.attendre("grep -q '\"active\"' /run/spambuntu-reseau.json", 200, "essai actif")
    recue = vm.adresses(); assert recue and recue != ["10.50.0.20/24"], recue
    print("   adresse reçue du DHCP :", recue)
    vm.sh("systemctl stop spambuntu-webui.service; echo '# travail en cours' > /etc/netplan/99-pendant.yaml")
    t = time.time(); revenu(["10.50.0.20/24"], garde)
    vm.sh("systemctl start spambuntu-webui.service")
    print(vm.lire("journalctl -b --no-pager -u 'spambuntu-reseau*' -o short-monotonic | tail -12"))
    assert vm.sh("grep -rq 'travail en cours' /var/lib/spambuntu/reseau/historique/*/etc/netplan/99-pendant.yaml")[0] == 0
    ok(f"ancien réglage revenu par la minuterie, console arrêtée, fichier écrit à la main pendant l'essai gardé ({time.time() - t:.0f} s d'attente)")

    titre("programme tué pendant l'application")
    n = Console("10.50.0.20", mdp).entrer(); n.essayer(address4="10.50.0.50")
    vm.attendre("grep -q applying /run/spambuntu-reseau.json", 60, "application commencée")
    vm.sh("sleep 1; systemctl kill -s KILL spambuntu-reseau-essai.service")
    revenu(["10.50.0.20/24"], garde)
    ok("ancien réglage revenu par la minuterie")

    titre("retour demandé par l'administrateur")
    n = Console("10.50.0.20", mdp).entrer(); n.essayer(address4="10.50.0.60")
    m = Console("10.50.0.60", mdp).entrer()
    vm.attendre("grep -q '\"active\"' /run/spambuntu-reseau.json", 200, "essai actif")
    ident = re.search(r'name="id" value="([0-9a-f]{16})"', m.aller("/reseau")[1]).group(1)
    code, page = m.aller("/reseau/essai/revenir", {"id": ident})
    assert "revient dans quelques secondes" in page
    revenu(["10.50.0.20/24"], garde, 90)
    ok("ancien réglage revenu tout de suite")

    titre("configuration écrite à la main")
    vm.sh("cat > /etc/netplan/95-main.yaml <<'X'\n# à la main\nnetwork:\n  version: 2\n  ethernets:\n    ens4:\n      addresses: [10.51.0.5/24, 10.51.0.6/24]\n      routes: [{to: 10.99.0.0/16, via: 10.51.0.1}]\n"
          "  vlans:\n    10.10: {id: 7, link: ens4, addresses: [10.57.0.5/24]}\nX\nchmod 600 /etc/netplan/95-main.yaml; netplan apply; sleep 5")
    main = vm.fichiers()
    n = Console("10.50.0.20", mdp).entrer()
    page = n.aller("/reseau")[1]
    assert "Configuration écrite à la main" in page and "plusieurs adresses IPv4" in page and "route vers 10.99.0.0/16" in page
    saisie = {"mode4": "static", "address4": "10.51.0.5", "prefix4": "24", "gateway4": "", "mode6": "off", "servers": "", "search": ""}
    page = n.aller("/reseau/ens4", saisie)[1]
    marque = re.search(r'name="mark" value="([0-9a-f]{64})"', page).group(1)
    page = n.aller("/reseau/ens4", {**saisie, "confirm": "on", "mark": marque})[1]             # sans accepter la perte
    assert "Réglage à l'essai" not in page and "accepte de perdre" in page and vm.fichiers() == main
    ok("affichée, signalée, et rien n'est remplacé sans l'accord")
    n.essayer("ens4", {"replace": "on"}, **{**saisie, "prefix6": "", "address6": "", "gateway6": ""})
    n.garder()
    assert vm.adresses("ens4") == ["10.51.0.5/24"] and vm.adresses("10.10") == ["10.57.0.5/24"] and vm.adresses() == ["10.50.0.20/24"], (vm.adresses("ens4"), vm.adresses("10.10"))
    assert "10.99.0.0" not in vm.lire("ip route") and "fe80" not in vm.lire("ip -6 a show ens4")
    assert vm.sh("grep -rq 'à la main' /var/lib/spambuntu/reseau/historique")[0] == 0
    print(vm.lire("cat /etc/netplan/*.yaml"))
    ok("avec l'accord : adresse seule, VLAN voisin intact, original gardé")

    titre("Wi-Fi WPA3 et erreur de netplan")
    vm.sh("cat > /etc/netplan/96-wifi.yaml <<'X'\nnetwork:\n  version: 2\n  wifis:\n    w0: {access-points: {maison: {auth: {key-management: sae, password: tres-secret-1}}}}\nX\nchmod 600 /etc/netplan/96-wifi.yaml")
    code, page = n.aller("/reseau/ens3", {"mode4": "static", "address4": "10.50.0.77", "prefix4": "24", "gateway4": "10.50.0.1", "mode6": "auto", "servers": "10.50.0.1", "search": ""})
    assert (code == 422 and "la sécurité ou les clés de w0" in page) or (code == 200 and "tres-secret-1" not in page), (code, re.sub(r"<[^>]+>|\s+", " ", page)[-900:])
    print("   ", "refusé" if code == 422 else "accepté : ce netplan garde WPA3")
    vm.sh("sed -i 's/password:/passwordx:/' /etc/netplan/96-wifi.yaml")
    code, page = n.aller("/reseau")
    assert "96-wifi.yaml, ligne" in page and "tres-secret-1" not in page and "passwordx" not in page, re.sub(r"<[^>]+>|\s+", " ", page)[-900:]
    vm.sh("rm /etc/netplan/96-wifi.yaml")
    ok("sécurité du Wi-Fi jamais changée en silence ; erreur située sans citer la ligne")

    titre("IPv6 fixe")
    n.essayer(address4="10.50.0.20", mode6="static", address6="2001:db8:50::20", prefix6="64", gateway6="2001:db8:50::1", servers="2001:db8:50::1\n10.50.0.1")
    page = Console("2001:db8:50::20" if v6 else "10.50.0.20", mdp).entrer().garder()
    assert f"La passerelle 2001:db8:50::1 {'répond' if v6 else 'ne répond pas'}" in page and vm.adresses() == ["10.50.0.20/24", "2001:db8:50::20/64"], vm.adresses()
    ok("console jointe en IPv6, passerelle IPv6 vérifiée" if v6 else "adresse IPv6 posée ; hôte sans IPv6 : console jointe en IPv4, passerelle IPv6 signalée muette")

    titre("journal d'audit et services")
    print(vm.lire("grep -ho '\"event\": \"network[^}]*' /var/lib/spambuntu/audit/*.jsonl | cut -c1-230; systemctl --failed --no-legend --plain; journalctl -b --no-pager -o cat | grep -iE 'ordering cycle'"))
    vm.redemarrer()
    assert vm.adresses() == ["10.50.0.20/24", "2001:db8:50::20/64"]
    ok("tout est encore là après un dernier redémarrage")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0]); ap.add_argument("role", choices=("gateway", "boxes")); ap.add_argument("--garder", action="store_true"); ap.add_argument("--jusqua", default="")
    a = ap.parse_args()
    if os.geteuid():
        sys.exit("à lancer en root")
    if os.environ.get("BANC_RESEAU") != "dedans":                 # espace réseau à part, pour ce script et tout ce qu'il lance ; tout meurt avec lui
        os.execvpe("unshare", ["unshare", "--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc", sys.executable, os.path.abspath(__file__), *sys.argv[1:]], {**os.environ, "BANC_RESEAU": "dedans"})
    w = BASE / "vm" / f"reseau-{a.role}"
    print("== Installation (comme l'ISO)", flush=True)
    sh("ip", "link", "set", "lo", "up")                            # Postfix, à l'installation, exige une interface active
    modele, mdp = disque(a.role, w)
    for cmd in ("link add pont type bridge", "tuntap add tap0 mode tap", "tuntap add tap1 mode tap", "link set tap0 master pont", "link set tap1 master pont",
                "addr add 10.50.0.1/24 dev pont", "addr add 10.50.1.1/24 dev pont", "link set tap0 up", "link set tap1 up", "link set pont up"):
        sh("ip", *cmd.split())
    v6 = subprocess.run("ip addr add 2001:db8:50::1/64 dev pont nodad".split(), stderr=subprocess.DEVNULL, check=False).returncode == 0       # noyau de l'hôte sans IPv6 : sans voisin IPv6
    subprocess.Popen(["dnsmasq", "--keep-in-foreground", "--conf-file=/dev/null", "--no-resolv", "--no-hosts", "--interface=pont", "--dhcp-range=10.50.0.100,10.50.0.150,1h", "--dhcp-leasefile=" + str(w / "baux"),
                      "--address=/#/10.50.0.1", "--auth-server=racine.test", "--pid-file=", "--user=root"], stdout=open(w / "dnsmasq.log", "w"), stderr=subprocess.STDOUT)
    vm = VM(a.role, w, modele)
    code = 1
    try:
        vm.allumer(); scenario(vm, mdp, a.jusqua, v6); code = 0
    except StopIteration:
        code = 0
    except Exception:  # noqa: BLE001
        import traceback; traceback.print_exc()
        try:
            print(vm.sh("ip a; ip r; ls -la /etc/netplan; cat /etc/netplan/*; cat /run/systemd/network/*; journalctl -b --no-pager -u 'spambuntu-reseau*' -u systemd-networkd -u spambuntu-webui | tail -60", 60)[1])
        except Exception as e:  # noqa: BLE001
            print("machine muette", e)
    if a.garder:
        print("machine gardée ; Ctrl-C pour finir", flush=True); signal.pause()
    vm.p.kill()
    print(f"\n=== FIN {code}", flush=True)
    sys.exit(code)


if __name__ == "__main__":
    main()
