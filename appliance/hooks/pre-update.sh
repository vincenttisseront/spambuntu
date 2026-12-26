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
case "$(cat "${DESTDIR:-}/etc/spambuntu/role" 2>/dev/null | tr -d '[:space:]' || true)" in
    sandbox) pkgfile="packages-sandbox.txt" ;;                    # nœud sandbox : jeu de paquets réduit
    boxes) pkgfile="packages-boxes.txt" ;;                        # nœud Boîtes : Dovecot et SOGo, sans Rspamd
    *) pkgfile="packages.txt" ;;
esac
if [ -z "${DESTDIR:-}" ] && [ -f "$NEW/$pkgfile" ]; then
    mapfile -t packages < <(grep -vE '^\s*(#|$)' "$NEW/$pkgfile")
    missing=()
    for pkg in "${packages[@]}"; do
        dpkg -s "$pkg" >/dev/null 2>&1 || missing+=("$pkg")
    done
    if [ "${#missing[@]}" -gt 0 ] && [ "$pkgfile" = packages-sandbox.txt ]; then
        # Le pare-feu du worker n'ouvre que la passerelle : apt n'aboutirait pas, après de longues minutes.
        echo "Erreur : Paquets Ubuntu absents de ce worker, qui n'a pas accès à Internet : ${missing[*]}. Copiez-y leurs fichiers .deb et ceux" \
             "de leurs dépendances par SSH, puis lancez « sudo apt install ./*.deb ». La mise à jour reprendra seule ; rien n'a été modifié" >&2
        exit 1
    fi
    if [ "${#missing[@]}" -gt 0 ]; then
        echo "Installation des paquets manquants : ${missing[*]}"
        export DEBIAN_FRONTEND=noninteractive
        said="$( (apt-get update -q && apt-get install -y -q --no-install-recommends "${missing[@]}") 2>&1)" || {
            echo "$said"
            echo "Erreur : Paquets Ubuntu impossibles à installer (${missing[*]}) : $(grep -m1 '^E: ' <<< "$said" | cut -c4-200)." \
                 "Vérifiez l'accès de cette machine aux dépôts Ubuntu, puis réessayez ; la version en place n'a pas changé" >&2
            exit 1
        }
        echo "$said"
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
