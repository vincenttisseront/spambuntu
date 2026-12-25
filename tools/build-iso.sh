#!/usr/bin/env bash
# Construit l'ISO d'installation de Spambuntu à partir de l'ISO officielle Ubuntu Server.
#
#   tools/build-iso.sh [--edition passerelle|boites] [--base ISO] [--output FICHIER.iso] [--work RÉPERTOIRE]
#                      [--pubkey FICHIER.pem] [--online-install] [--ci-test]
#                      [--sandbox-image FICHIER.tar | --no-sandbox-image]
#
# Deux éditions, car les rôles n'ont pas la même base Ubuntu (même release Spambuntu dans les deux) :
#   passerelle (par défaut)  Ubuntu 24.04 : passerelle antispam et nœud sandbox   -> spambuntu-X.Y.Z-amd64.iso
#   boites                   Ubuntu 26.04 : nœud Boîtes (SOGo a été retiré de la 24.04) -> spambuntu-boites-X.Y.Z-amd64.iso
#
# L'ISO produite est l'ISO Ubuntu inchangée, plus :
#   /spambuntu/                 la release Spambuntu (bundle + dépôt apt embarqué des paquets manquants)
#   /spambuntu-autoinstall/     configuration d'installation de la passerelle (autoinstall, voir iso/user-data)
#   /spambuntu-autoinstall-sandbox/   celle du nœud sandbox (iso/user-data-sandbox ; absente des ISO -CITEST)
#   /spambuntu-sandbox/image.tar      l'image de détonation (Ubuntu minimal lancé en microVM par le nœud sandbox)
#   /spambuntu-autoinstall-boxes/     celle du nœud Boîtes (iso/user-data-boxes) : seule présente dans l'édition boites
#   et une entrée de menu GRUB par rôle : « Installer Spambuntu » (passerelle antispam, par défaut) et « Installer
#   Spambuntu Sandbox » (worker de détonation), ou « Installer Spambuntu Boites » (messagerie, webmail, agendas).
# Au démarrage, l'installateur Ubuntu demande confirmation avant d'effacer le disque et crée le compte
# administrateur ; Spambuntu est ensuite installé (sans accès à internet si l'ISO embarque ses paquets).
#
# Prérequis : xorriso, gnupg, curl, python3, dpkg-dev, apt (accès aux dépôts Ubuntu), sur la MÊME version d'Ubuntu que
# l'ISO (24.04 ou 26.04 selon l'édition) : les paquets embarqués viennent des dépôts de la machine de construction. Pour
# l'image de détonation (édition passerelle) : root, debootstrap, squashfs-tools, zstd, openssl (voir
# tools/build-sandbox-image.sh ; aucun montage).
#
# La clé publique de signature (appliance/etc/update-pubkey.pem) est OBLIGATOIRE : sans elle,
# une appliance installée refuserait toute mise à jour. --pubkey permet d'utiliser une autre clé
# (tests uniquement : le nom de l'ISO porte alors le suffixe « -TEST »).
#   --online-install  n'embarque pas les paquets : l'installation exige alors un accès aux dépôts Ubuntu
#   --sandbox-image   image de détonation déjà construite. Sans cette option, elle est construite (5 à 10 minutes) puis
#                     gardée dans le cache tant que sa recette ne change pas (supprimez-la pour rafraîchir ses paquets)
#   --no-sandbox-image  ISO sans image : le nœud sandbox devra en recevoir une (spambuntu-sandbox image install)
#   --ci-test         ajoute « autoinstall » au noyau et un compte jetable : installation SANS question,
#                     pour les tests automatisés. NE JAMAIS DISTRIBUER (suffixe « -CITEST »).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

EDITION=passerelle
CACHE="${ISO_CACHE:-$ROOT/.iso-cache}"
BASE=""
OUTPUT=""
WORK=""
PUBKEY="$ROOT/appliance/etc/update-pubkey.pem"
CUSTOM_PUBKEY=0
EMBED_DEBS=1
CI_TEST=0
SANDBOX_IMAGE=auto

die() { echo "Erreur : $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --edition) EDITION="${2:?}"; shift 2 ;;
        --base) BASE="${2:?}"; shift 2 ;;
        --output) OUTPUT="${2:?}"; shift 2 ;;
        --work) WORK="${2:?}"; shift 2 ;;
        --pubkey) PUBKEY="${2:?}"; CUSTOM_PUBKEY=1; shift 2 ;;
        --online-install) EMBED_DEBS=0; shift ;;
        --ci-test) CI_TEST=1; shift ;;
        --sandbox-image) SANDBOX_IMAGE="${2:?}"; shift 2 ;;
        --no-sandbox-image) SANDBOX_IMAGE=""; shift ;;
        -h | --help) sed -n '2,36p' "${BASH_SOURCE[0]}"; exit 0 ;;
        *) die "option inconnue : $1" ;;
    esac
done

case "$EDITION" in
    passerelle) SERIES=24.04; NAME=spambuntu; UBUNTU_ISO_VERSION="${UBUNTU_ISO_VERSION:-24.04.5}" ;;
    boites) SERIES=26.04; NAME=spambuntu-boites; UBUNTU_ISO_VERSION="${UBUNTU_ISO_VERSION:-26.04.1}"
        CACHE="$CACHE/$SERIES"                  # chaque base a son fichier SHA256SUMS
        [ "$CI_TEST" -eq 0 ] || die "--ci-test n'existe que pour l'édition passerelle" ;;
    *) die "édition inconnue : « $EDITION » (attendu : passerelle ou boites)" ;;
esac
case "$UBUNTU_ISO_VERSION" in "$SERIES" | "$SERIES".*) ;; *) die "l'édition $EDITION demande Ubuntu $SERIES (UBUNTU_ISO_VERSION=$UBUNTU_ISO_VERSION)" ;; esac
UBUNTU_ISO_BASE_URL="${UBUNTU_ISO_BASE_URL:-https://releases.ubuntu.com/$SERIES}"

[ -f "$PUBKEY" ] || die "clé publique de signature introuvable ($PUBKEY). Générez-la avec tools/gen-signing-key.sh puis commitez appliance/etc/update-pubkey.pem"
grep -q 'BEGIN PUBLIC KEY' "$PUBKEY" || die "$PUBKEY n'est pas une clé publique PEM"
if grep -q 'PRIVATE KEY' "$PUBKEY"; then die "$PUBKEY contient une clé PRIVÉE : abandon"; fi

for tool in xorriso gpg curl python3 sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || die "outil manquant : $tool"
done
[ "$EMBED_DEBS" -eq 0 ] || command -v dpkg-scanpackages >/dev/null 2>&1 || die "outil manquant : dpkg-scanpackages (paquet dpkg-dev)"

if [ "$EMBED_DEBS" -eq 1 ]; then
    host="$(. /etc/os-release; echo "${VERSION_ID:-}")"
    [ "$host" = "$SERIES" ] || die "l'édition $EDITION se construit sur Ubuntu $SERIES (ici : ${host:-inconnu}), par exemple dans un conteneur ubuntu:$SERIES"
fi

VERSION="$(tr -d '[:space:]' < VERSION)"
SUFFIX=""
[ "$CUSTOM_PUBKEY" -eq 0 ] || SUFFIX="-TEST"
[ "$CI_TEST" -eq 0 ] || SUFFIX="-CITEST"
OUTPUT="${OUTPUT:-$ROOT/dist/$NAME-${VERSION}${SUFFIX}-amd64.iso}"
mkdir -p "$(dirname "$OUTPUT")" "$CACHE"

# --- 1. ISO Ubuntu de base, vérifiée (signature GPG de la liste des sommes, puis SHA-256) ---------
ISO_NAME="ubuntu-${UBUNTU_ISO_VERSION}-live-server-amd64.iso"
if [ -z "$BASE" ]; then
    BASE="$CACHE/$ISO_NAME"
    for f in SHA256SUMS SHA256SUMS.gpg; do
        [ -f "$CACHE/$f" ] || curl -fsSL -o "$CACHE/$f" "$UBUNTU_ISO_BASE_URL/$f"
    done
    [ -f "$BASE" ] || { echo "Téléchargement de $ISO_NAME ..."; curl -fL -o "$BASE.part" "$UBUNTU_ISO_BASE_URL/$ISO_NAME"; mv "$BASE.part" "$BASE"; }
fi
[ -f "$BASE" ] || die "ISO de base introuvable : $BASE"

KEYRING="${UBUNTU_KEYRING:-/usr/share/keyrings/ubuntu-archive-keyring.gpg}"
[ -f "$CACHE/SHA256SUMS" ] && [ -f "$CACHE/SHA256SUMS.gpg" ] || die "SHA256SUMS(.gpg) absents de $CACHE"
# La clé de signature des images Ubuntu (« Ubuntu CD Image Automatic Signing Key (2012) ») est dans le trousseau Ubuntu.
status="$(gpg --no-default-keyring --keyring "$KEYRING" --status-fd 1 --verify "$CACHE/SHA256SUMS.gpg" "$CACHE/SHA256SUMS" 2>/dev/null || true)"
echo "$status" | grep -q '^\[GNUPG:\] VALIDSIG ' || die "signature de SHA256SUMS invalide ou clé Ubuntu absente ($KEYRING)"
expected="$(awk -v n="*$(basename "$BASE")" '$2 == n {print $1}' "$CACHE/SHA256SUMS")"
[ -n "$expected" ] || die "$(basename "$BASE") absent de SHA256SUMS (mauvais UBUNTU_ISO_VERSION ?)"
actual="$(sha256sum "$BASE" | awk '{print $1}')"
[ "$expected" = "$actual" ] || die "somme SHA-256 de l'ISO de base incorrecte"
echo "ISO de base vérifiée : $(basename "$BASE")"

# --- 2. Espace de travail ----------------------------------------------------------------------------
if [ -z "$WORK" ]; then
    WORK="$(mktemp -d)"
    trap 'rm -rf "$WORK"' EXIT
else
    [ ! -e "$WORK" ] || [ -z "$(ls -A "$WORK" 2>/dev/null)" ] || die "$WORK n'est pas vide"
    mkdir -p "$WORK"
fi
PAYLOAD="$WORK/payload"
SEED="$WORK/seed"
SEED_SANDBOX="$WORK/seed-sandbox"
SEED_BOXES="$WORK/seed-boxes"
mkdir -p "$PAYLOAD" "$WORK/extract"

# --- 3. Release Spambuntu (même archive que celle de la release GitHub) ---------------------------------
"$ROOT/tools/build-bundle.sh" "$WORK/bundle" >/dev/null
tar -xzf "$WORK/bundle/spambuntu-$VERSION.tar.gz" -C "$WORK/extract"
cp -a "$WORK/extract/spambuntu-$VERSION/." "$PAYLOAD/"
if [ "$CUSTOM_PUBKEY" -eq 1 ]; then
    install -m 0644 "$PUBKEY" "$PAYLOAD/etc/update-pubkey.pem"
fi
cmp -s "$PUBKEY" "$PAYLOAD/etc/update-pubkey.pem" || die "clé publique de la release différente de celle de l'ISO"

# --- 4. Paquets Ubuntu manquants (dépôt apt embarqué) ---------------------------------------------------
LISTINGS=("$ROOT/appliance/packages.txt" "$ROOT/appliance/packages-optional.txt" "$ROOT/appliance/packages-sandbox.txt")
[ "$EDITION" = passerelle ] || LISTINGS=("$ROOT/appliance/packages-boxes.txt")
if [ "$EMBED_DEBS" -eq 1 ]; then
    xorriso -osirrox on -indev "$BASE" \
        -extract /casper/ubuntu-server-minimal.manifest "$WORK/minimal.manifest" \
        -extract /casper/ubuntu-server-minimal.ubuntu-server.manifest "$WORK/server.manifest" >/dev/null 2>&1 \
        || die "manifestes introuvables dans l'ISO de base"
    python3 -B "$ROOT/tools/iso_debs.py" "$WORK/minimal.manifest" "$WORK/server.manifest" \
        --packages "${LISTINGS[@]}" --out "$PAYLOAD/debs"
fi

# --- 4 bis. Image de détonation du nœud sandbox --------------------------------------------------------------
[ "$CI_TEST" -eq 0 ] || SANDBOX_IMAGE=""      # les ISO de test automatisé ne contiennent que la passerelle
[ "$EDITION" = passerelle ] || SANDBOX_IMAGE=""      # l'édition boites n'a pas de nœud sandbox
if [ "$SANDBOX_IMAGE" = auto ]; then
    recipe="$(cat "$ROOT/tools/build-sandbox-image.sh" "$ROOT"/tools/sandbox-image/* | sha256sum | cut -c1-12)"
    SANDBOX_IMAGE="$CACHE/sandbox-image-$recipe.tar"
    if [ ! -f "$SANDBOX_IMAGE" ]; then
        [ "$(id -u)" -eq 0 ] || die "l'image de détonation se construit en root : relancez avec sudo, ou avec --no-sandbox-image"
        echo "Construction de l'image de détonation ..."
        "$ROOT/tools/build-sandbox-image.sh" --output "$SANDBOX_IMAGE"
    fi
fi
if [ -n "$SANDBOX_IMAGE" ]; then
    [ -f "$SANDBOX_IMAGE" ] || die "image de détonation introuvable : $SANDBOX_IMAGE"
    [ "$(tar -tf "$SANDBOX_IMAGE" manifest.json 2>/dev/null)" = manifest.json ] || die "$SANDBOX_IMAGE n'est pas une image de détonation"
fi

# --- 5. Configuration d'installation et GRUB ----------------------------------------------------------
WITH_GATEWAY=1 WITH_SANDBOX=1 WITH_BOXES=0
[ "$CI_TEST" -eq 0 ] || WITH_SANDBOX=0        # les ISO de test automatisé ne contiennent que la passerelle
[ "$EDITION" = passerelle ] || { WITH_GATEWAY=0; WITH_SANDBOX=0; WITH_BOXES=1; }
if [ "$WITH_GATEWAY" -eq 1 ]; then
    mkdir -p "$SEED"
    cp "$ROOT/iso/meta-data" "$SEED/meta-data"
    cp "$ROOT/iso/user-data" "$SEED/user-data"
fi
KERNEL_ARGS='ds=nocloud\;s=/cdrom/spambuntu-autoinstall/'
KERNEL_ARGS_SANDBOX='ds=nocloud\;s=/cdrom/spambuntu-autoinstall-sandbox/'
KERNEL_ARGS_BOXES='ds=nocloud\;s=/cdrom/spambuntu-autoinstall-boxes/'
if [ "$WITH_SANDBOX" -eq 1 ]; then
    mkdir -p "$SEED_SANDBOX"
    cp "$ROOT/iso/meta-data" "$SEED_SANDBOX/meta-data"
    cp "$ROOT/iso/user-data-sandbox" "$SEED_SANDBOX/user-data"
fi
if [ "$WITH_BOXES" -eq 1 ]; then
    mkdir -p "$SEED_BOXES"
    cp "$ROOT/iso/meta-data" "$SEED_BOXES/meta-data"
    cp "$ROOT/iso/user-data-boxes" "$SEED_BOXES/user-data"
fi
if [ "$CI_TEST" -eq 1 ]; then
    KERNEL_ARGS="autoinstall console=ttyS0,115200n8 $KERNEL_ARGS"
    python3 -B "$ROOT/tools/iso_citest.py" "$SEED/user-data"
fi

xorriso -osirrox on -indev "$BASE" -extract /boot/grub/grub.cfg "$WORK/grub.orig" >/dev/null 2>&1 || die "grub.cfg introuvable dans l'ISO"
chmod u+w "$WORK/grub.orig"
{
    echo "set timeout=${GRUB_TIMEOUT:-10}"
    echo 'set default=0'
    echo 'loadfont unicode'
    echo 'set menu_color_normal=white/black'
    echo 'set menu_color_highlight=black/light-gray'
    echo
    if [ "$WITH_GATEWAY" -eq 1 ]; then
        echo "menuentry \"Installer Spambuntu $VERSION\" {"
        echo '    set gfxpayload=keep'
        echo "    linux /casper/vmlinuz $KERNEL_ARGS ---"
        echo '    initrd /casper/initrd'
        echo '}'
        echo
    fi
    if [ "$WITH_BOXES" -eq 1 ]; then
        echo "menuentry \"Installer Spambuntu Boites $VERSION (messagerie, webmail, agendas)\" {"
        echo '    set gfxpayload=keep'
        echo "    linux /casper/vmlinuz $KERNEL_ARGS_BOXES ---"
        echo '    initrd /casper/initrd'
        echo '}'
        echo
    fi
    if [ "$WITH_SANDBOX" -eq 1 ]; then
        echo "menuentry \"Installer Spambuntu Sandbox $VERSION (noeud de detonation)\" {"
        echo '    set gfxpayload=keep'
        echo "    linux /casper/vmlinuz $KERNEL_ARGS_SANDBOX ---"
        echo '    initrd /casper/initrd'
        echo '}'
        echo
    fi
    # Le reste du menu d'origine (noyau HWE, firmware, mémoire ...) est conservé tel quel.
    sed -e '/^set timeout=/d' -e '/^loadfont unicode/d' -e '/^set menu_color_/d' "$WORK/grub.orig"
} > "$WORK/grub.cfg"
grep -q 'ds=nocloud' "$WORK/grub.cfg" || die "grub.cfg généré invalide"
if [ "$WITH_SANDBOX" -eq 1 ]; then
    grep -q 'spambuntu-autoinstall-sandbox' "$WORK/grub.cfg" || die "entrée GRUB du nœud sandbox absente"
fi
if [ "$WITH_BOXES" -eq 1 ]; then
    grep -q 'spambuntu-autoinstall-boxes' "$WORK/grub.cfg" || die "entrée GRUB du nœud Boîtes absente"
fi

# --- 6. md5sum.txt (utilisé par « vérifier le disque ») ----------------------------------------------
xorriso -osirrox on -indev "$BASE" -extract /md5sum.txt "$WORK/md5sum.orig" >/dev/null 2>&1 || true
if [ -f "$WORK/md5sum.orig" ]; then
    chmod u+w "$WORK/md5sum.orig"
    {
        grep -v -F -e ' ./boot/grub/grub.cfg' "$WORK/md5sum.orig"
        (cd "$WORK" && md5sum ./grub.cfg | sed 's| \./grub.cfg| ./boot/grub/grub.cfg|')
        (cd "$PAYLOAD" && find . -type f -print0 | sort -z | xargs -0 md5sum | sed 's| \./| ./spambuntu/|')
        if [ "$WITH_GATEWAY" -eq 1 ]; then
            (cd "$SEED" && find . -type f -print0 | sort -z | xargs -0 md5sum | sed 's| \./| ./spambuntu-autoinstall/|')
        fi
        if [ "$WITH_SANDBOX" -eq 1 ]; then
            (cd "$SEED_SANDBOX" && find . -type f -print0 | sort -z | xargs -0 md5sum | sed 's| \./| ./spambuntu-autoinstall-sandbox/|')
        fi
        [ -z "$SANDBOX_IMAGE" ] || md5sum < "$SANDBOX_IMAGE" | sed 's| -$| ./spambuntu-sandbox/image.tar|'
        if [ "$WITH_BOXES" -eq 1 ]; then
            (cd "$SEED_BOXES" && find . -type f -print0 | sort -z | xargs -0 md5sum | sed 's| \./| ./spambuntu-autoinstall-boxes/|')
        fi
    } > "$WORK/md5sum.txt"
fi

# --- 7. Reconstruction de l'ISO (secteurs de démarrage BIOS + UEFI d'origine rejoués) ---------------
rm -f "$OUTPUT"
VOLID="$(tr 'a-z-' 'A-Z_' <<<"$NAME")_${VERSION//[^0-9A-Za-z]/_}"
args=(-indev "$BASE" -outdev "$OUTPUT" -volid "${VOLID:0:32}" -boot_image any replay
      -map "$WORK/grub.cfg" /boot/grub/grub.cfg
      -map "$PAYLOAD" /spambuntu)
[ "$WITH_GATEWAY" -eq 0 ] || args+=(-map "$SEED" /spambuntu-autoinstall)
[ "$WITH_SANDBOX" -eq 0 ] || args+=(-map "$SEED_SANDBOX" /spambuntu-autoinstall-sandbox)
[ -z "$SANDBOX_IMAGE" ] || args+=(-map "$SANDBOX_IMAGE" /spambuntu-sandbox/image.tar)
[ "$WITH_BOXES" -eq 0 ] || args+=(-map "$SEED_BOXES" /spambuntu-autoinstall-boxes)
[ ! -f "$WORK/md5sum.txt" ] || args+=(-map "$WORK/md5sum.txt" /md5sum.txt)
xorriso "${args[@]}" -commit >"$WORK/xorriso.log" 2>&1 || { tail -20 "$WORK/xorriso.log" >&2; die "échec de xorriso"; }

( cd "$(dirname "$OUTPUT")" && sha256sum "$(basename "$OUTPUT")" > "$(basename "$OUTPUT").sha256" )
echo "ISO générée : $OUTPUT ($(du -h "$OUTPUT" | cut -f1))"
cat "$OUTPUT.sha256"
