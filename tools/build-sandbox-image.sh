#!/usr/bin/env bash
# Construit l'image de détonation du worker Spambuntu : noyau Ubuntu extrait + système Ubuntu 24.04 minimal en
# lecture seule (squashfs), dans une archive unique avec son manifeste (SHA-256) et, si une clé est fournie, sa signature.
#
#   sudo tools/build-sandbox-image.sh [--output FICHIER.tar] [--sign-key CLÉ_PRIVÉE.pem] [--mirror URL]
#                                     [--work RÉPERTOIRE] [--firecracker FICHIER.tgz] [--no-firecracker] [--pin-firecracker]
#
#   --sign-key         clé Ed25519 des releases (tools/gen-signing-key.sh) : le worker n'accepte ensuite
#                      « spambuntu-sandbox image install » que pour une image signée (ou avec --unsigned)
#   --mirror           dépôt Ubuntu. Construction reproductible : https://snapshot.ubuntu.com/ubuntu/AAAAMMJJT000000Z
#   --firecracker      archive officielle déjà téléchargée (sa somme doit être épinglée)
#   --no-firecracker   image pour QEMU seulement
#   --pin-firecracker  télécharge l'archive officielle et sa somme publiée, les compare, puis écrit la somme dans
#                      tools/sandbox-image/firecracker.pin (à relire et à committer). Ne construit rien.
#
# À lancer en root sur Ubuntu 24.04 (ou dans un conteneur Docker ordinaire, sans --privileged : aucun montage).
# Prérequis : debootstrap, squashfs-tools, zstd, curl, openssl, python3, dpkg-dev. Compter 2 Go et 5 à 10 minutes.
# Reproductible : mêmes versions de paquets et même SOURCE_DATE_EPOCH donnent les mêmes fichiers.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATA="$ROOT/tools/sandbox-image"
SUITE=noble
MIRROR="http://archive.ubuntu.com/ubuntu"
OUTPUT=""
WORK=""
SIGN_KEY=""
FIRECRACKER=auto
FC_ARCHIVE=""
PIN=0

die() { echo "Erreur : $*" >&2; exit 1; }
note() { echo "==> $*" >&2; }

while [ $# -gt 0 ]; do
    case "$1" in
        --output) OUTPUT="${2:?}"; shift 2 ;;
        --work) WORK="${2:?}"; shift 2 ;;
        --mirror) MIRROR="${2:?}"; shift 2 ;;
        --sign-key) SIGN_KEY="${2:?}"; shift 2 ;;
        --firecracker) FC_ARCHIVE="${2:?}"; shift 2 ;;
        --no-firecracker) FIRECRACKER=no; shift ;;
        --pin-firecracker) PIN=1; shift ;;
        -h | --help) sed -n '2,22p' "${BASH_SOURCE[0]}"; exit 0 ;;
        *) die "option inconnue : $1" ;;
    esac
done

# --- Firecracker : version et somme épinglées dans firecracker.pin ----------------------------------------------
FC_VERSION="$(awk '$1 == "version" {print $2}' "$DATA/firecracker.pin" | tr -d '\r')"
FC_SHA256="$(awk '$1 == "sha256" {print $2}' "$DATA/firecracker.pin" | tr -d '\r')"
FC_NAME="firecracker-$FC_VERSION-x86_64.tgz"
FC_URL="${FIRECRACKER_BASE_URL:-https://github.com/firecracker-microvm/firecracker/releases/download}/$FC_VERSION/$FC_NAME"
[[ "$FC_VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "firecracker.pin : version invalide"

if [ "$PIN" -eq 1 ]; then
    tmp="$(mktemp -d)"
    trap 'rm -rf "${tmp:?}"' EXIT
    curl -fsSL -o "$tmp/fc.tgz" "$FC_URL" || die "téléchargement impossible : $FC_URL"
    curl -fsSL -o "$tmp/fc.sum" "$FC_URL.sha256.txt" || die "somme publiée introuvable : $FC_URL.sha256.txt"
    published="$(grep -oE '^[0-9a-f]{64}' "$tmp/fc.sum" | head -1)"
    actual="$(sha256sum "$tmp/fc.tgz" | awk '{print $1}')"
    [ -n "$published" ] && [ "$published" = "$actual" ] || die "la somme publiée ne correspond pas à l'archive téléchargée"
    sed -i -e '/^sha256 /d' "$DATA/firecracker.pin"
    echo "sha256 $actual" >> "$DATA/firecracker.pin"
    echo "Firecracker $FC_VERSION épinglé : $actual"
    echo "Relisez tools/sandbox-image/firecracker.pin puis committez-le."
    exit 0
fi

[ "$(id -u)" -eq 0 ] || die "à lancer en root (debootstrap)"
for tool in debootstrap mksquashfs zstd curl openssl python3 dpkg; do
    command -v "$tool" >/dev/null 2>&1 || die "outil manquant : $tool"
done
[ -z "$SIGN_KEY" ] || openssl pkey -in "$SIGN_KEY" -noout 2>/dev/null || die "clé de signature illisible : $SIGN_KEY"
OUTPUT="${OUTPUT:-$ROOT/dist/spambuntu-sandbox-image.tar}"
mkdir -p "$(dirname "$OUTPUT")"
OUTPUT="$(cd "$(dirname "$OUTPUT")" && pwd)/$(basename "$OUTPUT")"
if [ -z "$WORK" ]; then
    WORK="$(mktemp -d)"
    trap 'rm -rf --one-file-system "${WORK:?}"' EXIT
else
    mkdir -p "$WORK"
    [ -z "$(ls -A "$WORK")" ] || die "$WORK n'est pas vide"
fi
R="$WORK/rootfs"
OUT="$WORK/image"
mkdir -p "$OUT"
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
in_root() { chroot "${R:?}" env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LC_ALL=C DEBIAN_FRONTEND=noninteractive "$@"; }

# --- Système de base et paquets ----------------------------------------------------------------------------------
note "Système de base (debootstrap $SUITE)"
# « container=docker » : debootstrap ne monte alors ni /proc ni /sys, et le script marche dans un conteneur ordinaire.
container=docker debootstrap --variant=minbase --include=ca-certificates "$SUITE" "$R" "$MIRROR" > "$WORK/debootstrap.log" 2>&1 ||
    { tail -20 "$WORK/debootstrap.log" >&2; die "debootstrap a échoué"; }
printf 'deb %s %s main universe\n' "$MIRROR" "$SUITE" "$MIRROR" "$SUITE-updates" "$MIRROR" "$SUITE-security" > "$R/etc/apt/sources.list"
rm -f "${R:?}"/etc/apt/sources.list.d/*
printf '#!/bin/sh\nexit 101\n' > "$R/usr/sbin/policy-rc.d"
chmod 0755 "$R/usr/sbin/policy-rc.d"
rm -f "${R:?}/etc/resolv.conf"
cp -L /etc/resolv.conf "$R/etc/resolv.conf"
cp -L /etc/hosts "$R/etc/hosts"
# La documentation et les traductions ne servent à rien ici : elles ne sont même pas dépaquetées.
cat > "$R/etc/dpkg/dpkg.cfg.d/spambuntu" <<'CFG'
path-exclude=/usr/share/doc/*
path-exclude=/usr/share/man/*
path-exclude=/usr/share/info/*
path-exclude=/usr/share/locale/*
path-exclude=/usr/share/help/*
path-exclude=/usr/share/icons/*
path-exclude=/usr/share/lintian/*
CFG
note "Paquets de l'image"
mapfile -t packages < <(grep -vE '^\s*(#|$)' "$DATA/packages.txt" | tr -d '\r')
in_root apt-get update -q > "$WORK/apt.log" 2>&1 || { tail -20 "$WORK/apt.log" >&2; die "dépôts Ubuntu inaccessibles"; }
in_root apt-get install -y -q --no-install-recommends "${packages[@]}" >> "$WORK/apt.log" 2>&1 ||
    { tail -30 "$WORK/apt.log" >&2; die "installation des paquets impossible"; }

# --- Noyau Ubuntu : extrait des paquets, jamais installé --------------------------------------------------------------
KERNEL="$(in_root apt-cache depends linux-image-generic | awk '/Depends: linux-image-[0-9]/ {print $2; exit}')"
KVER="${KERNEL#linux-image-}"
[[ "$KVER" =~ ^[0-9][0-9.]+-[0-9]+-generic$ ]] || die "version de noyau inattendue : $KVER"
note "Noyau $KVER"
in_root sh -c "cd /tmp && apt-get download -q 'linux-image-$KVER' 'linux-modules-$KVER'" >> "$WORK/apt.log" 2>&1 ||
    die "téléchargement du noyau impossible"
mkdir "$WORK/kernel"
for deb in "$R"/tmp/linux-*.deb; do dpkg -x "$deb" "$WORK/kernel"; done
rm -f "${R:?}"/tmp/linux-*.deb
# Firecracker demande un noyau ELF non compressé : on l'extrait du bzImage (charge utile zstd).
python3 -I - "$WORK/kernel/boot/vmlinuz-$KVER" "$OUT/vmlinux" <<'PY'
import subprocess, sys
data = open(sys.argv[1], "rb").read()
start = data.find(b"\x28\xb5\x2f\xfd")
while start != -1:
    out = subprocess.run(["zstd", "-dcq"], input=data[start:], capture_output=True).stdout
    if out[:4] == b"\x7fELF":
        open(sys.argv[2], "wb").write(out)
        sys.exit(0)
    start = data.find(b"\x28\xb5\x2f\xfd", start + 4)
sys.exit("noyau ELF introuvable dans le bzImage")
PY
# Seuls modules utiles : couche jetable et redirection du trafic vers le faux réseau.
for module in fs/overlayfs net/netfilter net/ipv4/netfilter net/ipv6/netfilter; do
    src="$WORK/kernel/lib/modules/$KVER/kernel/$module"
    [ -d "$src" ] || continue
    mkdir -p "$R/lib/modules/$KVER/kernel/$module"
    cp -r "$src/." "$R/lib/modules/$KVER/kernel/$module/"
done
mkdir -p "$R/lib/modules/$KVER/kernel/lib"
cp "$WORK/kernel/lib/modules/$KVER/kernel/lib/libcrc32c.ko.zst" "$R/lib/modules/$KVER/kernel/lib/"
cp "$WORK/kernel/lib/modules/$KVER"/modules.{builtin,builtin.modinfo,order} "$R/lib/modules/$KVER/"
in_root depmod "$KVER"

# --- Nettoyage et compte de la « victime » -----------------------------------------------------------------------------
note "Nettoyage"
in_root useradd --create-home --shell /bin/bash --uid 1000 victime
install -m 0755 "$DATA/init" "$R/sbin/spambuntu-init"
sed -i 's/\r$//' "$R/sbin/spambuntu-init"
mkdir -p "$R/overlay"
in_root dpkg-query -W -f '${Package} ${Version}\n' | sort > "$OUT/packages.txt"
echo "linux-image $KVER" >> "$OUT/packages.txt"
in_root python3 -m compileall -q --invalidation-mode unchecked-hash /usr/lib/python3 /usr/lib/python3.12 > /dev/null 2>&1 || true
# Nettoyage fait DANS l'image (chroot) : aucun chemin de la machine hôte n'est en jeu.
in_root sh -c '
    for dir in /var/lib/apt/lists /var/cache/apt /var/log /tmp /run /usr/share/doc /usr/share/man /usr/share/info /usr/share/help \
               /usr/share/lintian /usr/share/locale /usr/share/icons /var/cache/ldconfig; do
        [ ! -d "$dir" ] || find "$dir" -xdev -mindepth 1 -delete
    done
    rm -f /var/cache/debconf/*-old /var/lib/dpkg/*-old /usr/sbin/policy-rc.d /etc/passwd- /etc/group- /etc/shadow- /etc/gshadow- /etc/subuid- /etc/subgid-
    find / -xdev -perm /6000 -type f -exec chmod ug-s {} +'
printf 'PC-COMPTA-07\n' > "$R/etc/hostname"
printf '127.0.0.1 localhost PC-COMPTA-07\n' > "$R/etc/hosts"
printf 'nameserver 127.0.0.1\n' > "$R/etc/resolv.conf"
: > "$R/etc/machine-id"
# Pas de fichier de périphérique dans l'image (/dev vient du noyau).
find "${R:?}/dev" -xdev -mindepth 1 -delete

note "Compression (squashfs)"
EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$ROOT" log -1 --format=%ct 2>/dev/null || echo 0)}"
env -u SOURCE_DATE_EPOCH mksquashfs "$R" "$OUT/rootfs.squashfs" -noappend -quiet -no-progress -comp zstd -Xcompression-level 15 \
    -mkfs-time "$EPOCH" -all-time "$EPOCH" -no-exports -no-xattrs > "$WORK/squashfs.log" 2>&1 || { tail "$WORK/squashfs.log" >&2; die "mksquashfs a échoué"; }

# --- Firecracker (facultatif : sans lui, le worker utilise QEMU) --------------------------------------------------------
FC_NOTE="absent"
if [ "$FIRECRACKER" != no ]; then
    if [ -z "$FC_SHA256" ]; then
        note "Firecracker ignoré : aucune somme épinglée (tools/build-sandbox-image.sh --pin-firecracker). Le worker utilisera QEMU."
    else
        [ -n "$FC_ARCHIVE" ] || { FC_ARCHIVE="$WORK/$FC_NAME"; curl -fsSL -o "$FC_ARCHIVE" "$FC_URL" || FC_ARCHIVE=""; }
        if [ -z "$FC_ARCHIVE" ]; then
            note "Firecracker ignoré : téléchargement impossible ($FC_URL). Le worker utilisera QEMU."
        else
            [ "$(sha256sum "$FC_ARCHIVE" | awk '{print $1}')" = "$FC_SHA256" ] || die "somme SHA-256 de Firecracker incorrecte : $FC_ARCHIVE"
            mkdir "$WORK/fc"
            tar -xzf "$FC_ARCHIVE" -C "$WORK/fc" --no-same-owner
            for name in firecracker jailer; do
                file="$(find "$WORK/fc" -type f -name "$name-$FC_VERSION-x86_64" | head -1)"
                [ -n "$file" ] || die "$name absent de l'archive Firecracker"
                install -m 0755 "$file" "$OUT/$name"
            done
            FC_NOTE="$FC_VERSION"
        fi
    fi
fi

# --- Manifeste, signature, archive -------------------------------------------------------------------------------------
python3 -I - "$OUT" "$KVER" "$EPOCH" "$FC_NOTE" <<'PY'
import hashlib, json, sys, time
from pathlib import Path
out, kver, epoch, firecracker = Path(sys.argv[1]), sys.argv[2], int(sys.argv[3]), sys.argv[4]
files = {"kernel": "vmlinux", "rootfs": "rootfs.squashfs", "packages": "packages.txt", "firecracker": "firecracker", "jailer": "jailer"}
data = {"schema": 1, "ubuntu": "24.04", "kernel_release": kver, "firecracker_version": firecracker}
for key, name in files.items():
    path = out / name
    if path.is_file():
        with open(path, "rb") as fh:
            data[key] = {"file": name, "sha256": hashlib.file_digest(fh, "sha256").hexdigest(), "size": path.stat().st_size}
digest = hashlib.sha256("".join(data[k]["sha256"] for k in ("kernel", "rootfs")).encode()).hexdigest()
data["version"] = time.strftime("%Y%m%d", time.gmtime(epoch)) + "-" + digest[:8]
(out / "manifest.json").write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
PY
members=(manifest.json)
if [ -n "$SIGN_KEY" ]; then
    openssl pkeyutl -sign -rawin -inkey "$SIGN_KEY" -in "$OUT/manifest.json" -out "$OUT/manifest.json.sig"
    members+=(manifest.json.sig)
else
    note "Image non signée : « spambuntu-sandbox image install --unsigned » sera nécessaire hors de l'ISO"
fi
for name in packages.txt vmlinux rootfs.squashfs firecracker jailer; do [ ! -f "$OUT/$name" ] || members+=("$name"); done
tar --mtime="@$EPOCH" --owner=0 --group=0 --numeric-owner -C "$OUT" -cf "$OUTPUT.part" "${members[@]}"
mv -f "$OUTPUT.part" "$OUTPUT"
note "Image : $OUTPUT ($(du -h "$OUTPUT" | cut -f1), noyau $KVER, Firecracker : $FC_NOTE)"
