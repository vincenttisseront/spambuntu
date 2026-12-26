#!/usr/bin/env bash
# Banc d'essai : installe une VRAIE passerelle Spambuntu (Postfix, Rspamd, Redis, ClamAV, console, portail) dans un
# système Ubuntu 24.04 isolé (overlay + espaces de noms montage, PID et réseau), sans toucher à la machine hôte.
# Chaque banc a son propre réseau : plusieurs peuvent tourner en même temps avec les mêmes ports. À lancer en root.
#
#   tools/bench/bench.sh base [boxes]         construit le système de base (une fois ; accès à archive.ubuntu.com requis) ; boxes : Ubuntu 26.04
#   tools/bench/bench.sh up NOM [--role sandbox|boxes]  installe le dépôt courant et démarre les services
#   tools/bench/bench.sh sync NOM             recopie le code, rejoue l'installation et redémarre les services
#   tools/bench/bench.sh exec NOM CMD...      exécute une commande dans le banc
#   tools/bench/bench.sh link A B             relie deux bancs par un réseau : A en 10.77.0.1, B en 10.77.0.2
#   tools/bench/bench.sh down NOM             arrête et supprime le banc
#   tools/bench/bench.sh list                 bancs en cours
#
# Dans un banc :
#   DNS simulé        /bench/zone.json (relu à chaque requête), résolveur 127.0.0.1:53
#   serveur final     127.0.0.1:2525, messages livrés dans /bench/inbox/NNNN.eml (.json : enveloppe)
#   envoi             /bench/send.py --ip 203.0.113.10 --from a@b.test --to marie@exemple.fr fichier.eml
#   faux Ollama       https://127.0.0.1:11434 (réponse dans /bench/ollama.json, requêtes dans /bench/ollama.log)
#   console           https://127.0.0.1:8443, admin / banc-essai-2026 ; portail https://127.0.0.1:8445
# Capture d'une page : tools/bench/shot.py NOM /regles sortie.png [--width 390] [--dark] (navigateur de l'hôte)
set -euo pipefail
BASE="${BENCH_BASE:-/srv/bench}"
ROOTFS="$BASE/base"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
EXTRA="clamav-daemon clamav-freshclam clamdscan yara python3-yara 7zip zbar-tools poppler-utils python3-dnspython python3-dkim
 python3-cryptography python3-argon2 python3-ldap3 python3-defusedxml python3-pytest python3-yaml python3-lxml lua5.1 rsyslog nftables strace less curl
 iproute2 procps netcat-openbsd ca-certificates systemd"
die() { echo "Erreur : $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "à lancer en root"
name_ok() { [[ "${1:-}" =~ ^[a-z0-9-]{1,24}$ ]] || die "nom de banc invalide"; }
pid_of() { cat "$BASE/run/$1/pid" 2>/dev/null; }
alive() { local p; p="$(pid_of "$1")" && [ -n "$p" ] && kill -0 "$p" 2>/dev/null; }
running() { local d c=0; for d in "$BASE"/run/*/; do if [ -d "$d" ] && alive "$(basename "$d")"; then c=$((c + 1)); fi; done; echo "$c"; }
inside() { local n="$1"; shift; nsenter -t "$(pid_of "$n")" -m -n -p -u -i -r -w --  env -i PATH=/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 TERM="${TERM:-dumb}" "$@"; }

base() {
    local release=noble lists="$REPO/appliance/packages.txt $REPO/appliance/packages-optional.txt" script=""
    if [ "${1:-}" = boxes ]; then
        release=resolute; lists="$REPO/appliance/packages-boxes.txt"; ROOTFS="$BASE/base-boxes"; script=/usr/share/debootstrap/scripts/gutsy
        EXTRA="python3-argon2 python3-cryptography python3-pytest rsyslog strace less curl iproute2 procps netcat-openbsd systemd"
    fi
    [ ! -d "$ROOTFS" ] || die "$ROOTFS existe déjà"
    command -v debootstrap >/dev/null || die "installez debootstrap"
    mkdir -p "$BASE"
    # shellcheck disable=SC2086
    debootstrap --variant=minbase --include=ca-certificates "$release" "$ROOTFS" http://archive.ubuntu.com/ubuntu $script
    printf 'deb http://archive.ubuntu.com/ubuntu %s main universe restricted multiverse\n' "$release" "$release-updates" "$release-security" > "$ROOTFS/etc/apt/sources.list"
    printf '#!/bin/sh\nexit 101\n' > "$ROOTFS/usr/sbin/policy-rc.d"; chmod +x "$ROOTFS/usr/sbin/policy-rc.d"
    chroot "$ROOTFS" debconf-set-selections < "$REPO/appliance/debconf.preseed"
    # shellcheck disable=SC2086,SC2046
    chroot "$ROOTFS" env DEBIAN_FRONTEND=noninteractive sh -c 'apt-get update -q && apt-get install -y -q --no-install-recommends "$@" && apt-get clean' sh \
        $(grep -vhE '^\s*(#|$)' $lists) $EXTRA
}

copy_code() {
    local dest="$1/opt/src"
    rm -rf "$dest"; mkdir -p "$dest"
    cp -a "$REPO/appliance/." "$dest/"
    find "$dest" -name __pycache__ -prune -exec rm -rf {} +
    cp "$REPO/VERSION" "$dest/VERSION"
}

up() {
    local n="$1" role=gateway; name_ok "$n"; shift
    [ "${1:-}" != --role ] || role="$2"
    [ "$role" != boxes ] || ROOTFS="$BASE/base-boxes"
    alive "$n" && die "le banc $n tourne déjà"
    [ -d "$ROOTFS" ] || die "système de base absent : lancez « bench.sh base »"
    # Au plus BENCH_MAX bancs à la fois (mémoire et processeur de l'hôte) : attend qu'une place se libère.
    local waited=0
    while [ "$(running)" -ge "${BENCH_MAX:-5}" ]; do
        [ "$waited" -lt 1200 ] || die "trop de bancs en cours ($(bash "$0" list | tr '\n' ' '))"
        [ "$waited" -gt 0 ] || echo "En attente d'une place (${BENCH_MAX:-5} bancs au plus)…" >&2
        sleep 5; waited=$((waited + 5))
    done
    local run="$BASE/run/$n"
    rm -rf "$run"; mkdir -p "$run/data"
    # Les couches sont dans un tmpfs du banc : tout disparaît avec lui.
    unshare --mount --pid --net --uts --ipc --fork --mount-proc=/proc bash -c '
        set -e; run="$1"; rootfs="$2"
        mount --make-rprivate /; mount -t tmpfs -o size=2g tmpfs "$run/data"; mkdir "$run"/data/{u,w,m}
        mount -t overlay overlay -o "lowerdir=$rootfs,upperdir=$run/data/u,workdir=$run/data/w" "$run/data/m"; m="$run/data/m"
        mount -t proc proc "$m/proc"; mount -t tmpfs tmpfs "$m/run"; mount -t tmpfs tmpfs "$m/tmp"; chmod 1777 "$m/tmp"; mkdir -p "$m/dev"; mount -t tmpfs tmpfs "$m/dev"
        for d in null zero random urandom tty full; do touch "$m/dev/$d"; mount --bind "/dev/$d" "$m/dev/$d"; done
        ln -s /proc/self/fd "$m/dev/fd"; ln -s fd/0 "$m/dev/stdin"; ln -s fd/1 "$m/dev/stdout"; ln -s fd/2 "$m/dev/stderr"; mkdir "$m/dev/shm" "$m/dev/pts"; mount -t tmpfs tmpfs "$m/dev/shm"; mount -t devpts -o newinstance,ptmxmode=0666 devpts "$m/dev/pts"; ln -s pts/ptmx "$m/dev/ptmx"
        mkdir -p "$m/run/lock" "$m/run/systemd/system" "$m/host"; mount --bind "$run" "$m/host"
        hostname passerelle.exemple.test; echo passerelle.exemple.test > "$m/etc/hostname"
        printf "127.0.0.1 localhost passerelle.exemple.test passerelle\n" > "$m/etc/hosts"
        rm -f "$m/etc/resolv.conf"; echo "nameserver 127.0.0.1" > "$m/etc/resolv.conf"
        exec chroot "$m" /bin/bash -c "ip link set lo up; ip addr add 203.0.113.10/24 dev lo; ip addr add 198.51.100.20/24 dev lo; ip addr add 192.0.2.30/24 dev lo; ip addr add 10.20.0.1/24 dev lo; ip addr add 2001:db8:1::10/64 dev lo 2>/dev/null; touch /run/pret; exec sleep infinity"
    ' bench "$run" "$ROOTFS" > "$run/log" 2>&1 &
    local outer=$!
    for _ in $(seq 50); do
        local child; child="$(pgrep -P "$outer" | head -1 || true)"
        if [ -n "$child" ] && [ -e "/proc/$child/root/run/pret" ]; then echo "$child" > "$run/pid"; break; fi
        kill -0 "$outer" 2>/dev/null || { cat "$run/log"; die "le banc n'a pas démarré"; }
        sleep .1
    done
    alive "$n" || die "le banc n'a pas démarré (voir $run/log)"
    local r; r="/proc/$(pid_of "$n")/root"
    mkdir -p "$r/bench/inbox"; cp "$REPO"/tools/bench/*.py "$REPO"/tools/bench/zone.json "$REPO"/tools/bench/ollama.json "$r/bench/"; chmod -R a+rX "$r/bench"; chmod 1777 "$r/bench/inbox"
    rm -f "$r/usr/bin/systemctl"; cp "$REPO/tools/bench/systemctl.py" "$r/usr/bin/systemctl"; chmod 0755 "$r/usr/bin/systemctl"
    cp -r "$ROOTFS/lib/systemd/system" "$r/run/base-units" 2>/dev/null || true
    if [ "$role" = gateway ]; then
        inside "$n" sh -c 'cd /bench; for p in fakedns fakesmtp fakeollama; do setsid python3 "$p.py" > "/bench/$p.out" 2>&1 < /dev/null & done; setsid /usr/sbin/rsyslogd -n > /dev/null 2>&1 < /dev/null &'
        # Bases ClamAV minimales : la signature EICAR et une signature de test (les vraies bases viennent de freshclam).
        printf '44d88612fea8a8f36de82e1278abb02f:68:Eicar-Test-Signature\n' > "$r/var/lib/clamav/banc.hdb"
        printf 'Banc.Test.Virus:0:*:%s\n' "$(printf 'SPAMBUNTU-VIRUS-DE-TEST' | od -An -tx1 | tr -d ' \n')" > "$r/var/lib/clamav/banc.ndb"
        inside "$n" chown -R clamav:clamav /var/lib/clamav
    fi
    # Hôte sans IPv6 : le paquet Postfix laisse alors inet_protocols vide, et n'écoute nulle part.
    [ "$role" != gateway ] || [ -e /proc/net/if_inet6 ] || inside "$n" postconf -e inet_protocols=ipv4
    if [ "$role" = boxes ]; then mkdir -p "$r/etc/dovecot/spambuntu/local.d"; echo 'listen = *' > "$r/etc/dovecot/spambuntu/local.d/banc.conf"; fi     # noyau sans IPv6
    copy_code "$r"
    inside "$n" env SKIP_PACKAGES=1 SPAMBUNTU_PASSWORD_FILE=/root/console-password bash /opt/src/install.sh --role "$role"
    [ "$role" = sandbox ] || inside "$n" python3 /bench/setup.py "$role"
    echo "Banc $n prêt"
}

sync() {
    local n="$1" r; name_ok "$n"; alive "$n" || die "le banc $n ne tourne pas"; r="/proc/$(pid_of "$n")/root"
    cp "$REPO"/tools/bench/*.py "$r/bench/"
    copy_code "$r"
    inside "$n" env SKIP_PACKAGES=1 bash /opt/src/install.sh
}

link() {
    local a="$1" b="$2" i=0 n; name_ok "$a"; name_ok "$b"; alive "$a" && alive "$b" || die "les deux bancs doivent tourner"
    ip link add bx0 type veth peer name bx1
    for n in "$a" "$b"; do
        ip link set "bx$i" netns "$(pid_of "$n")"; inside "$n" ip addr add "10.77.0.$((i + 1))/24" dev "bx$i"; inside "$n" ip link set "bx$i" up; i=$((i + 1))
    done
}

down() {
    local n="$1"; name_ok "$n"
    if alive "$n"; then kill -9 "$(pid_of "$n")"; fi
    sleep .3; rm -rf "${BASE:?}/run/$n"
}

cmd="${1:-}"; shift || true
case "$cmd" in
    base) base "$@" ;;
    up) up "$@" ;;
    sync) sync "$@" ;;
    exec) n="$1"; name_ok "$n"; shift; alive "$n" || die "le banc $n ne tourne pas"; inside "$n" "$@" ;;
    link) link "$@" ;;
    down) down "$@" ;;
    list) for d in "$BASE"/run/*/; do n="$(basename "$d")"; alive "$n" && echo "$n (pid $(pid_of "$n"))"; done || true ;;
    *) sed -n '2,24p' "${BASH_SOURCE[0]}"; exit 2 ;;
esac
