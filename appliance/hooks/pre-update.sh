#!/bin/bash
# Exécuté AVANT l'activation d'une nouvelle version, depuis la version décompressée.
# Tout échec ici annule la mise à jour sans rien avoir modifié.
# Variables : SPAMBUNTU_FROM, SPAMBUNTU_TO, SPAMBUNTU_NEW_DIR, SPAMBUNTU_OLD_DIR
set -euo pipefail

NEW="${SPAMBUNTU_NEW_DIR:?SPAMBUNTU_NEW_DIR manquant}"

echo "Contrôle de la syntaxe des composants"
python3 - "$NEW/webui/app.py" "$NEW/updater/spambuntu_update.py" <<'PY'
import ast
import sys

for path in sys.argv[1:]:
    with open(path, encoding="utf-8") as fh:
        ast.parse(fh.read(), path)
PY
bash -n "$NEW/install.sh"

# Dépendances système déclarées par la nouvelle version (ignorées avec DESTDIR, comme install.sh)
pkgfile="packages.txt"
if [ "$(cat "${DESTDIR:-}/etc/spambuntu/role" 2>/dev/null | tr -d '[:space:]' || true)" = sandbox ]; then
    pkgfile="packages-sandbox.txt"                                # nœud sandbox : jeu de paquets réduit
fi
if [ -z "${DESTDIR:-}" ] && [ -f "$NEW/$pkgfile" ]; then
    mapfile -t packages < <(grep -vE '^\s*(#|$)' "$NEW/$pkgfile")
    missing=()
    for pkg in "${packages[@]}"; do
        dpkg -s "$pkg" >/dev/null 2>&1 || missing+=("$pkg")
    done
    if [ "${#missing[@]}" -gt 0 ] && [ "$pkgfile" = packages-sandbox.txt ]; then
        # Le pare-feu du worker n'ouvre que la passerelle : apt n'aboutirait pas, après de longues minutes.
        echo "Erreur : cette version demande des paquets Ubuntu absents de ce worker, qui n'a pas accès à Internet : ${missing[*]}." \
             "Sur une machine Ubuntu 24.04 connectée, lancez « apt-get download » avec leurs dépendances, copiez les fichiers .deb sur le" \
             "worker par SSH, puis « sudo apt install ./*.deb ». La mise à jour reprendra d'elle-même. Rien n'a été modifié." >&2
        exit 1
    fi
    if [ "${#missing[@]}" -gt 0 ]; then
        echo "Installation des paquets manquants : ${missing[*]}"
        DEBIAN_FRONTEND=noninteractive apt-get update -q
        DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "${missing[@]}"
    fi
    if [ "$pkgfile" = packages.txt ] && [ -f "$NEW/packages-optional.txt" ]; then
        while read -r pkg; do
            dpkg -s "$pkg" >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "$pkg" ||
                echo "AVERTISSEMENT : paquet facultatif non installé : $pkg"
        done < <(grep -vE '^\s*(#|$)' "$NEW/packages-optional.txt")
    fi
fi

# Fichiers système de la version en place, pour pouvoir y revenir vraiment (voir updater/spambuntu_snapshot.py)
if [ -n "${SPAMBUNTU_FROM:-}" ]; then
    python3 -I "$NEW/updater/spambuntu_snapshot.py" save "$SPAMBUNTU_FROM" --root "${DESTDIR:-/}"
fi

echo "Contrôles préalables réussis"
