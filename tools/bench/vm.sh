#!/usr/bin/env bash
# Vraie machine virtuelle : le système de base des bancs, un noyau Ubuntu, le vrai systemd, cloud-init et AppArmor. Installe Spambuntu
# avec les commandes de l'ISO, démarre sous QEMU (KVM si possible, sinon émulation), exécute vm_essai.sh au démarrage et rend son
# compte rendu par la console série. Complète bench.sh, dont le systemctl est simulé. À lancer en root.
#
#   tools/bench/vm.sh gateway [--boots 2]     passerelle ; --boots : nombre de démarrages successifs
#   tools/bench/vm.sh sandbox                 worker (sans image de détonation)
#   tools/bench/vm.sh boxes --passerelle BANC nœud Boîtes (Ubuntu 26.04) relié à une passerelle de bench.sh : appairage, ordres, redémarrage (vm_noeud.sh)
#   tools/bench/vm.sh gateway --boites BANC   l'inverse : la passerelle en machine virtuelle, le nœud Boîtes dans un banc (vm_principal.sh)
#   tools/bench/vm.sh gateway|boxes --depuis ARCHIVE.tar.gz   installe une version publiée, puis passe à celle du dépôt comme le ferait la console (vm_version.sh)
#   tools/bench/vm.sh gateway --maj           mise à jour par une branche, puis coupure de courant en pleine installation (vm_maj.sh)
set -euo pipefail
BASE="${BENCH_BASE:-/srv/bench}"; REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ROLE="${1:?gateway ou sandbox}"; BOOTS=1; ESSAI=vm_essai.sh; [ "${2:-}" != --boots ] || BOOTS="$3"
NET=user; ICI=10.77.0.2; LA=10.77.0.1
[ "${2:-}" != --boites ] || { ESSAI=vm_principal.sh; NET=tap,ifname=vm0,script=no,downscript=no; PID="$(cat "$BASE/run/$3/pid")"; ICI=10.77.0.1; LA=10.77.0.2; }
[ "${2:-}" != --passerelle ] || { BOOTS=2; ESSAI=vm_noeud.sh; NET=tap,ifname=vm0,script=no,downscript=no; PID="$(cat "$BASE/run/$3/pid")"; }
[ "${2:-}" != --maj ] || { BOOTS=2; ESSAI=vm_maj.sh; }
[ "${2:-}" != --depuis ] || { BOOTS=2; ESSAI=vm_version.sh; ARCHIVE="$(realpath "$3")"; }
W="$BASE/vm/$ROLE"; R="$W/racine"; SYSTEME=base; MODELE="$BASE/vm/modele"
[ "$ROLE" != boxes ] || { SYSTEME=base-boxes; MODELE="$BASE/vm/modele-boxes"; }
[ "$(id -u)" -eq 0 ] || { echo "à lancer en root" >&2; exit 1; }
[ -d "$BASE/$SYSTEME" ] || { echo "système de base absent : lancez « bench.sh base »" >&2; exit 1; }
in_root() {   # comme « curtin in-target » : /proc, /sys et /dev montés, dans un espace de montage à part qui disparaît ensuite
    unshare --mount --pid --fork bash -c 'root="$1"; shift; mount --make-rprivate /; mount -t proc proc "$root/proc"; mount -t sysfs -o ro sysfs "$root/sys"
        mount --rbind /dev "$root/dev"; mount -t tmpfs tmpfs "$root/run"; exec chroot "$root" env -i "$@"' in_root "${R:?}" \
        PATH=/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 DEBIAN_FRONTEND=noninteractive http_proxy="${http_proxy:-}" "$@"
}

if [ ! -f "$MODELE/pret" ]; then            # système de base complété, une seule fois
    M="$MODELE"; mkdir -p "$M"; [ -d "$M/racine" ] || cp -a "$BASE/$SYSTEME" "$M/racine"
    R="$M/racine"
    rm -f "$R/etc/resolv.conf"; cp -L /etc/resolv.conf "$R/etc/resolv.conf"
    in_root apt-get update -q >/dev/null
    in_root apt-get install -y -q --no-install-recommends systemd-sysv dbus udev kmod netplan.io cloud-init openssh-server systemd-resolved \
        systemd-timesyncd apparmor cron nftables >/dev/null
    rm -f "$R/etc/resolv.conf"; cp -L /etc/resolv.conf "$R/etc/resolv.conf"        # systemd-resolved vient de le remplacer par un lien
    KERNEL="$(in_root apt-cache depends linux-image-generic | awk '/Depends: linux-image-[0-9]/ {print $2; exit}')"
    mkdir -p "$M/noyau"
    in_root sh -c "cd /tmp && apt-get -o APT::Sandbox::User=root download -q $KERNEL ${KERNEL/image/modules}" >/dev/null
    for deb in "$R"/tmp/linux-*.deb; do dpkg -x "$deb" "$M/noyau"; done; rm -f "$R"/tmp/linux-*.deb
    cp "$M"/noyau/boot/vmlinuz-* "$M/vmlinuz"; mkdir -p "$R/lib/modules"; cp -a "$M"/noyau/lib/modules/* "$R/lib/modules/" 2>/dev/null || cp -a "$M"/noyau/usr/lib/modules/* "$R/lib/modules/"
    in_root depmod "${KERNEL#linux-image-}"
    in_root apt-get clean
    touch "$M/pret"
fi
LISTE="$REPO/appliance/packages.txt"; [ "$ROLE" != boxes ] || LISTE="$REPO/appliance/packages-boxes.txt"
if ! cmp -s "$LISTE" "$MODELE/paquets"; then      # paquets ajoutés depuis la préparation du système de base
    R="$MODELE/racine"; rm -f "$R/etc/resolv.conf"; cp -L /etc/resolv.conf "$R/etc/resolv.conf"
    in_root apt-get update -q >/dev/null
    grep -v '^ *\(#\|$\)' "$LISTE" | awk '{print $1}' | in_root xargs apt-get install -y -q --no-install-recommends >/dev/null
    in_root apt-get clean; cp "$LISTE" "$MODELE/paquets"
fi
[ "${2:-}" != --modele ] || exit 0
R="$W/racine"; rm -rf "${W:?}"; mkdir -p "$W"; cp -a "$MODELE/racine" "$R"
rm -f "$R/usr/sbin/policy-rc.d" "$R/etc/resolv.conf"; ln -s ../run/systemd/resolve/stub-resolv.conf "$R/etc/resolv.conf"
echo "vm-$ROLE" > "$R/etc/hostname"; printf '127.0.0.1 localhost\n127.0.1.1 vm-%s.exemple.test vm-%s\n' "$ROLE" "$ROLE" > "$R/etc/hosts"
echo '/dev/vda / ext4 defaults 0 1' > "$R/etc/fstab"
mkdir -p "$R/etc/netplan" "$R/etc/cloud/cloud.cfg.d"
printf 'network:\n  version: 2\n  ethernets:\n    tout:\n      match: {name: "e*"}\n      %s\n' "$([ "$NET" = user ] && echo 'dhcp4: true' || echo "addresses: [$ICI/24]")" > "$R/etc/netplan/50-vm.yaml"; chmod 600 "$R/etc/netplan/50-vm.yaml"
printf 'datasource_list: [None]\nnetwork: {config: disabled}\npackage_update: false\npackage_upgrade: false\ncloud_init_modules: []\ncloud_config_modules: []\ncloud_final_modules: []\n' > "$R/etc/cloud/cloud.cfg.d/99-vm.cfg"
: > "$R/etc/machine-id"
mkdir -p "$R/root/spambuntu-install" "$R/bench/inbox"; 
if [ "$ESSAI" = vm_version.sh ]; then tar -xzf "$ARCHIVE" -C "$R/root/spambuntu-install" --strip-components=1
else cp -a "$REPO/appliance/." "$R/root/spambuntu-install/"; cp "$REPO/VERSION" "$R/root/spambuntu-install/VERSION"; fi
find "$R/root/spambuntu-install" -name __pycache__ -prune -exec rm -rf {} +
cp "$REPO"/tools/bench/*.py "$REPO"/tools/bench/*.json "$REPO"/tools/bench/vm_*.sh "$R/bench/"; chmod -R a+rX "$R/bench"; chmod 1777 "$R/bench/inbox"
echo "== Installation (comme l'ISO)"
if [ "$ROLE" = boxes ]; then in_root SKIP_PACKAGES=1 SPAMBUNTU_PASSWORD_FILE=/root/spambuntu-console-password.txt bash /root/spambuntu-install/install.sh --no-start --role boxes
elif [ "$ROLE" = sandbox ]; then in_root SKIP_PACKAGES=1 bash /root/spambuntu-install/install.sh --no-start --role sandbox
    # Pare-feu posé comme après un appairage : on vérifie qu'il est chargé avant le réseau.
    in_root python3 -c 'import sys; sys.path[:0] = ["/opt/spambuntu/current/sandbox", "/opt/spambuntu/current/common"]
import spambuntu_sandbox_node as n; n.apply_firewall(n.render_firewall("10.0.2.2"), load=False)'
else in_root SKIP_PACKAGES=1 SPAMBUNTU_PASSWORD_FILE=/root/spambuntu-console-password.txt bash /root/spambuntu-install/install.sh --no-start; fi
rm -rf "$R/root/spambuntu-install"
cat > "$R/etc/systemd/system/vm-essai.service" <<UNIT
[Unit]
Description=Essai de la machine virtuelle
After=multi-user.target
[Service]
Type=oneshot
ExecStart=/bin/bash /bench/$ESSAI $ROLE
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS0
TimeoutStartSec=4200
[Install]
WantedBy=graphical.target
UNIT
if [ "$ESSAI" = vm_maj.sh ]; then       # deux versions servies par un faux GitHub : une bonne, puis une dont l'installation ne finit pas
    T="$(mktemp -d)"; git clone -q --shared "$REPO" "$T/depot"; G=(git -C "$T/depot" -c user.name=banc -c user.email=banc@exemple.test)
    for nom in bonne coupee; do
        "${G[@]}" checkout -q -B "$nom"
        [ "$nom" = bonne ] || sed -i '2i touch /bench/hook; [ -n "${SPAMBUNTU_ROLLBACK:-}" ] || sleep 3600' "$T/depot/appliance/hooks/post-update.sh"
        "${G[@]}" commit -q --allow-empty -am "Version $nom"
    done
    "$REPO/tools/bench/github.py" - --racine "$R" --depot "$T/depot" --branche bonne --branche coupee; rm -rf "${T:?}"
fi
if [ "$ESSAI" = vm_version.sh ]; then   # la version du dépôt, signée avec une clé d'essai et servie comme une release GitHub
    T="$(mktemp -d)"; "$REPO/tools/build-bundle.sh" "$T" >/dev/null; A="$(ls "$T"/spambuntu-*.tar.gz)"
    openssl genpkey -algorithm ED25519 -out "$T/cle.pem"; openssl pkeyutl -sign -inkey "$T/cle.pem" -rawin -in "$A" -out "$A.sig"
    openssl pkey -in "$T/cle.pem" -pubout -out "$R/etc/spambuntu/update-pubkey.pem"
    sed -i 's/^health_timeout *=.*/health_timeout = 900/' "$R/etc/spambuntu/update.conf"        # émulation : tout est vingt fois plus lent
    in_root dpkg --purge --force-depends python3-argon2 python3-argon2-cffi-bindings 2>/dev/null | tail -n 1          # paquet que la 0.4.0 n'installait pas
    [ "$ROLE" != boxes ] || touch "$R/etc/cloud/cloud-init.disabled"        # sans quoi la 0.4.0 se fige au démarrage
    "$REPO/tools/bench/github.py" - --racine "$R" --release "$A"; rm -rf "${T:?}"
fi
in_root systemctl enable vm-essai.service 2>/dev/null; in_root systemctl set-default graphical.target 2>/dev/null
truncate -s 8G "$W/disque.img"; mkfs.ext4 -q -F -d "$R" "$W/disque.img"; rm -rf "${R:?}"
dans=()
if [ "$NET" != user ]; then           # la machine virtuelle est branchée sur le réseau du banc de la passerelle
    dans=(nsenter -t "$PID" -n)
    "${dans[@]}" sh -c "ip link del vm0 2>/dev/null; ip tuntap add vm0 mode tap && ip addr add $LA/24 dev vm0 && ip link set vm0 up"
    [ "$2" = --boites ] || "$REPO/tools/bench/bench.sh" exec "$3" sh -c 'nc -z 10.77.0.1 8098 || setsid python3 /bench/vm_passerelle.py > /bench/vm_passerelle.out 2>&1 < /dev/null &'
fi
if [ "${2:-}" = --boites ]; then      # le nœud attend le code que la machine virtuelle écrit sur sa console série
    ( for _ in $(seq 1500); do
        code="$(tr -d '\r' < "$W/serie-1.log" 2>/dev/null | sed -n 's/^CODE //p' | head -1)"
        [ -z "$code" ] || ! "$REPO/tools/bench/bench.sh" exec "$3" spambuntu-boxes-link pair --gateway 10.77.0.1 --code "$code" || break
        sleep 2
    done ) &
fi
accel=tcg,thread=multi; cpu=max; [ ! -w /dev/kvm ] || { accel=kvm; cpu=host; }
code=0
for i in $(seq "$BOOTS"); do
    echo "== Démarrage $i ($accel)"
    timeout 4500 "${dans[@]}" qemu-system-x86_64 -accel "$accel" -cpu "$cpu" -smp 2 -m "${VM_MEM:-2560}" -kernel "$MODELE/vmlinuz" -append "root=/dev/vda rw console=ttyS0 systemd.default_timeout_start_sec=900 systemd.show_status=0 quiet net.ifnames=1" \
        -drive "file=$W/disque.img,format=raw,if=virtio" -nic "$NET,model=virtio-net-pci" -nographic -no-reboot < /dev/null > "$W/serie-$i.log" 2>&1 || true
    sed -n '/^=== DEBUT/,/^=== FIN/p' "$W/serie-$i.log" | tr -d '\r'
    grep -q '^=== FIN 0' "$W/serie-$i.log" || code=1
done
exit "$code"
