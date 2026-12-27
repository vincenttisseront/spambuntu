#!/usr/bin/env bash
# Installe ou rafraîchit Spambuntu à partir du répertoire de release qui contient ce script.
#
#   sudo ./install.sh              installation complète (Ubuntu : paquets, utilisateur, services)
#   sudo ./install.sh --refresh    réinstalle seulement unités, sudoers et wrappers (utilisé par
#                                  les mises à jour : comptes et répertoires manquants compris, rien n'est redémarré)
#   sudo ./install.sh --services   active et redémarre les services de cette version (sauf la console)
#   --no-start                     n'active pas / ne démarre pas les services (construction d'ISO)
#   --role gateway|sandbox|boxes   rôle de cette machine : « gateway » (passerelle antispam, par défaut),
#                                  « sandbox » (worker de détonation) ou « boxes » (nœud Boîtes : comptes, IMAP,
#                                  webmail). Mémorisé dans /etc/spambuntu/role : une mise à jour (--refresh)
#                                  conserve le rôle déjà installé.
#   DESTDIR=/chemin ./install.sh   installe dans une arborescence sans toucher au système
#                                  (ni paquets, ni utilisateur, ni systemctl) : ISO et tests
#   SPAMBUNTU_PASSWORD_FILE=/root/spambuntu-console-password.txt
#                                  écrit le mot de passe initial de la console dans ce fichier
#                                  (0600) au lieu de l'afficher : installation depuis l'ISO
set -euo pipefail

MODE=fresh
START=1
ROLE="${SPAMBUNTU_ROLE:-}"
while [ $# -gt 0 ]; do
    case "$1" in
        --refresh) MODE=refresh ;;
        --services) MODE=services ;;
        --no-start) START=0 ;;
        --role) [ $# -ge 2 ] || { echo "--role demande une valeur (gateway, sandbox ou boxes)" >&2; exit 2; }
                ROLE="$2"; shift ;;
        --role=*) ROLE="${1#--role=}" ;;
        -h | --help) sed -n '2,17p' "${BASH_SOURCE[0]}"; exit 0 ;;
        *) echo "Option inconnue : $1" >&2; exit 2 ;;
    esac
    shift
done

die() { echo "Erreur : $*" >&2; exit 1; }

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -f "$SRC/VERSION" ] || die "VERSION introuvable : lancez ce script depuis une release (archive spambuntu-X.Y.Z), pas depuis un clone brut du dépôt"
VERSION="$(tr -d '[:space:]' < "$SRC/VERSION")"

D="${DESTDIR:-}"
if [ -z "$D" ] && [ "$(id -u)" -ne 0 ]; then
    die "ce script doit être exécuté en root"
fi

OPT="$D/opt/spambuntu"
ETC="$D/etc/spambuntu"
SBIN="$D/usr/local/sbin"
UNITS="$D/etc/systemd/system"
SUDOERS="$D/etc/sudoers.d"

# Rôle : option, sinon rôle déjà installé, sinon passerelle (les installations antérieures à 0.4.0 n'ont pas de fichier).
if [ -z "$ROLE" ] && [ -f "$ETC/role" ]; then ROLE="$(tr -d '[:space:]' < "$ETC/role")"; fi
ROLE="${ROLE:-gateway}"
case "$ROLE" in gateway | sandbox | boxes) ;; *) die "rôle inconnu : « $ROLE » (attendu : gateway, sandbox ou boxes)" ;; esac
if [ "$MODE" = fresh ] && [ -f "$ETC/role" ] && [ "$(tr -d '[:space:]' < "$ETC/role")" != "$ROLE" ]; then
    die "cette machine est déjà installée avec le rôle « $(tr -d '[:space:]' < "$ETC/role") » : réinstallez-la pour changer de rôle"
fi

# Le nœud Boîtes exige Ubuntu 26.04 (SOGo, Dovecot 2.4) ; la passerelle et le sandbox restent en 24.04.
if [ "$ROLE" = boxes ] && [ -z "$D" ] && [ "$MODE" = fresh ]; then
    ubuntu="$(. /etc/os-release 2>/dev/null; echo "${ID:-}-${VERSION_ID:-}")"
    [ "$ubuntu" = ubuntu-26.04 ] || die "le rôle « boxes » demande Ubuntu 26.04 LTS (système trouvé : $ubuntu)"
fi

own() { [ -n "$D" ] || chown "$@"; }                     # pas de chown dans un DESTDIR
mkd() {                                                   # mkd MODE USER:GROUP CHEMIN
    local parent
    parent="$(stat -L -c %U "$(dirname "$3")" 2>/dev/null || echo root)"
    if [ -n "$D" ] || [ "$parent" = root ]; then install -d -m "$1" "$3"; own "$2" "$3"; return; fi
    # Le parent appartient à un compte de service, qui peut y placer un lien vers un répertoire de root : c'est lui qui crée, avec
    # ses seuls droits. Root n'y change jamais ni droits ni propriétaire.
    [ "$2" = "$parent:$parent" ] || die "manifeste : $3 doit appartenir à $parent, comme son répertoire parent"
    if ! runuser -u "$parent" -- sh -c '[ ! -L "$2" ] || rm -f -- "$2"; exec install -d -m "$1" -- "$2"' sh "$1" "$3"; then
        echo "AVERTISSEMENT : $3 n'a pas pu être créé" >&2
    fi
}
have_systemd() { [ -z "$D" ] && [ -d /run/systemd/system ]; }

install_packages() {
    [ -z "$D" ] || return 0
    [ -z "${SKIP_PACKAGES:-}" ] || return 0
    export DEBIAN_FRONTEND=noninteractive
    local pkgfile="packages.txt"
    [ "$ROLE" = gateway ] || pkgfile="packages-$ROLE.txt"
    mapfile -t packages < <(grep -vE '^\s*(#|$)' "$SRC/$pkgfile")
    if [ -f "$SRC/debconf.preseed" ] && command -v debconf-set-selections >/dev/null 2>&1; then
        debconf-set-selections "$SRC/debconf.preseed"
    fi
    if [ -f "$SRC/debs/Packages" ]; then
        # Dépôt apt embarqué (ISO) : installation possible sans accès à internet.
        # Seule cette source est consultée ; les paquets déjà installés ne sont pas rétrogradés.
        local list
        list="$(mktemp)"
        echo "deb [trusted=yes] file:$SRC/debs ./" > "$list"
        local opts=(-o "Dir::Etc::sourcelist=$list" -o "Dir::Etc::sourceparts=-" -o "APT::Get::List-Cleanup=0" -o "APT::Sandbox::User=root")
        apt-get "${opts[@]}" update -q
        apt-get "${opts[@]}" install -y -q --no-install-recommends "${packages[@]}"
        install_optional "${opts[@]}"
        rm -f "$list"
    else
        apt-get update -q
        apt-get install -y -q --no-install-recommends "${packages[@]}"
        install_optional
    fi
}

install_optional() {   # OPTIONS_APT... : paquets facultatifs, chacun son tour
    [ "$ROLE" = gateway ] || return 0
    local pkg
    while read -r pkg; do
        apt-get "$@" install -y -q --no-install-recommends "$pkg" || echo "AVERTISSEMENT : paquet facultatif non installé : $pkg" >&2
    done < <(grep -vE '^\s*(#|$)' "$SRC/packages-optional.txt")
}

# --- manifestes (manifest.d/*.conf) : comptes, répertoires, commandes, modules Rspamd, services ---
# Affiche les lignes « directive … » des manifestes du rôle courant, sans la directive.
manifest() {
    local f
    for f in "$SRC"/manifest.d/*.conf; do
        [ "$(awk '$1 == "role" { print $2; exit }' "$f")" = "$ROLE" ] || continue
        awk -v d="$1" '$1 == d { $1 = ""; sub(/^ +/, ""); print }' "$f"
    done
}

create_users() {
    [ -z "$D" ] || return 0
    local name home groups number group
    while read -r name home groups number; do
        if [ -n "$number" ]; then                            # numéro imposé : les données se restaurent telles quelles sur une autre machine
            getent group "$name" >/dev/null 2>&1 || groupadd --gid "$number" "$name"
            id "$name" >/dev/null 2>&1 ||
                useradd --uid "$number" --gid "$name" --home-dir "$home" --no-create-home --shell /usr/sbin/nologin "$name"
        fi
        id "$name" >/dev/null 2>&1 ||
            useradd --system --home-dir "$home" --no-create-home --shell /usr/sbin/nologin "$name"
        [ "$groups" != - ] || groups=""
        for group in ${groups//,/ }; do
            if getent group "$group" >/dev/null 2>&1; then usermod -aG "$group" "$name"; fi
        done
    done < <(manifest user)
}

setup_dirs() {
    local mode owner path source
    while read -r mode owner path; do mkd "$mode" "$owner" "$D$path"; done < <(manifest dir)
    while read -r mode owner path source; do
        [ -s "$D$path" ] || { install -D -m "$mode" "$SRC/$source" "$D$path"; own "$owner" "$D$path"; }
    done < <(manifest seed)
}

# Une installation neuve est déjà dans l'état que les migrations construisent : les rejouer plus tard serait inutile.
mark_migrations() {
    local done_file="$D/var/lib/spambuntu/migrations.done" dir="$SRC/hooks/migrations" script
    [ ! -e "$OPT/current" ] && [ ! -e "$done_file" ] || return 0
    [ "$ROLE" = gateway ] || dir="$SRC/hooks/migrations-$ROLE"
    mkdir -p "$(dirname "$done_file")"
    for script in "$dir"/*.sh; do [ ! -f "$script" ] || basename "$script"; done > "$done_file"
}

install_release() {
    local dest="$OPT/releases/$VERSION"
    if [ "$(realpath "$SRC")" != "$(realpath -m "$dest")" ]; then
        rm -rf "$dest"
        mkdir -p "$dest"
        cp -a "$SRC/." "$dest/"
        rm -rf "$dest/debs"     # dépôt apt de l'ISO : inutile dans la release installée
    fi
    ln -sfn "releases/$VERSION" "$OPT/current"
}

install_wrappers() {
    mkdir -p "$SBIN"
    local name program
    while read -r name program; do
        [ -f "$SRC/$program" ] || die "manifeste : programme introuvable ($program)"
        printf '#!/bin/sh\nexec /usr/bin/python3 -I /opt/spambuntu/current/%s "$@"\n' "$program" > "$SBIN/$name"
        chmod 0755 "$SBIN/$name"
    done < <(manifest wrapper)
}

install_lua() {
    # Modules Rspamd. Le chargeur ignore un module en erreur : le filtrage standard de Rspamd continue.
    [ "$ROLE" = gateway ] || return 0
    local dir="$D/etc/rspamd/spambuntu" file
    install -d -m 0755 "$dir" "$D/etc/rspamd/local.d"
    while read -r _ file; do
        [ -f "$SRC/$file" ] || die "manifeste : module Rspamd introuvable ($file)"
        install -m 0644 "$SRC/$file" "$dir/$(basename "$file")"
    done < <(manifest lua)
    {
        echo '-- Géré par Spambuntu : ne pas modifier (install.sh, manifest.d)'
        echo 'local logger = require "rspamd_logger"'
        echo 'local function load(name)'
        echo '  local ok, err = pcall(dofile, "/etc/rspamd/spambuntu/" .. name)'
        echo '  if not ok then logger.errx(rspamd_config, "spambuntu : module %s ignoré (%s)", name, err) end'
        echo 'end'
        manifest lua | awk '$1 != "-"' | sort -s -n -k1,1 | while read -r _ file; do echo "load(\"$(basename "$file")\")"; done
    } > "$D/etc/rspamd/rspamd.local.lua"
    chmod 0644 "$D/etc/rspamd/rspamd.local.lua"
    # Ancien emplacement du module IA (0.3.0) : désormais chargé avec les autres.
    if [ -f "$D/etc/rspamd/local.d/rspamd.lua" ] && grep -q SPAMBUNTU_AI "$D/etc/rspamd/local.d/rspamd.lua"; then
        echo '-- Spambuntu : module déplacé dans /etc/rspamd/spambuntu' > "$D/etc/rspamd/local.d/rspamd.lua"
    fi
}

install_units() {
    mkdir -p "$UNITS"
    local f
    for f in "$SRC"/systemd/*; do
        case "$(basename "$f")" in
            spambuntu-sandbox-gw.service) [ "$ROLE" = gateway ] || continue ;;    # service des workers, côté passerelle
            spambuntu-sandbox-*) [ "$ROLE" = sandbox ] || continue ;;   # unités du worker
            spambuntu-boxes-*) [ "$ROLE" = boxes ] || continue ;;       # unités du nœud Boîtes
            spambuntu-webui.* | spambuntu-update-* | spambuntu-local.* | spambuntu-reseau*)   # console, mises à jour, cloisonnement, réseau : communs
                [ "$ROLE" != sandbox ] || continue ;;
            *) [ "$ROLE" = gateway ] || continue ;;                      # unités de la passerelle
        esac
        if [ -d "$f" ]; then                                         # compléments d'une unité d'Ubuntu (NOM.service.d)
            install -d -m 0755 "$UNITS/$(basename "$f")"
            install -m 0644 "$f"/*.conf "$UNITS/$(basename "$f")/"
        else
            install -m 0644 "$f" "$UNITS/$(basename "$f")"
        fi
    done
    if have_systemd; then systemctl daemon-reload; fi
}

install_sudoers() {
    [ "$ROLE" != sandbox ] || return 0      # le worker n'a pas de console : aucun droit délégué
    mkdir -p "$SUDOERS"
    local f tmp
    for f in "$SRC"/sudoers/*; do
        case "$(basename "$f")" in
            spambuntu-boxes) [ "$ROLE" = boxes ] || continue ;;      # nœud Boîtes : ce fichier et aucun autre
            *) [ "$ROLE" = gateway ] || continue ;;
        esac
        tmp="$(mktemp)"
        cp "$f" "$tmp"
        if [ -z "$D" ] && command -v visudo >/dev/null 2>&1; then
            visudo -cf "$tmp" >/dev/null || { rm -f "$tmp"; die "fichier sudoers invalide : $(basename "$f")"; }
        fi
        install -m 0440 "$tmp" "$SUDOERS/$(basename "$f")"
        rm -f "$tmp"
    done
}

install_pubkey() {
    if [ -f "$SRC/etc/update-pubkey.pem" ]; then
        install -m 0644 "$SRC/etc/update-pubkey.pem" "$ETC/update-pubkey.pem"
    elif [ ! -f "$ETC/update-pubkey.pem" ]; then
        echo "AVERTISSEMENT : aucune clé publique de signature installée, les mises à jour en ligne seront refusées" >&2
    fi
}

install_tls() {
    # Certificat auto-signé pour la console (HTTPS). Jamais écrasé s'il existe déjà.
    local dir="$ETC/tls"
    [ ! -f "$dir/console.crt" ] || return 0
    command -v openssl >/dev/null 2>&1 || die "openssl est requis pour générer le certificat de la console"
    mkd 0750 root:spambuntu "$dir"
    local host
    host="$(tr -d '[:space:]' < /etc/hostname 2>/dev/null || true)"
    host="${host:-spambuntu}"
    openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -days 3650 \
        -subj "/CN=$host" -addext "subjectAltName=DNS:$host,DNS:localhost,IP:127.0.0.1" \
        -keyout "$dir/console.key" -out "$dir/console.crt" 2>/dev/null
    chmod 0640 "$dir/console.key"
    chmod 0644 "$dir/console.crt"
    own root:spambuntu "$dir/console.key"
}

install_portal() {
    # Portail utilisateur : clé des liens signés et certificat auto-signé. Jamais écrasés.
    [ "$ROLE" = gateway ] || return 0
    local dir="$D/etc/spambuntu-portal" host
    if [ ! -s "$dir/portal.key" ]; then
        (umask 077; openssl rand -hex 32 > "$dir/portal.key")
        chmod 0640 "$dir/portal.key"
        own root:spambuntu-portal "$dir/portal.key"
    fi
    if [ ! -s "$dir/portal.crt" ]; then
        host="$(tr -d '[:space:]' < /etc/hostname 2>/dev/null || true)"
        host="${host:-spambuntu}"
        openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -days 3650 \
            -subj "/CN=$host" -addext "subjectAltName=DNS:$host" -keyout "$dir/portal.pem" -out "$dir/portal.crt" 2>/dev/null
        chmod 0640 "$dir/portal.pem"
        chmod 0644 "$dir/portal.crt"
        own root:spambuntu-portal "$dir/portal.pem"
    fi
}

install_boxes_static() {
    # Certificat de messagerie, puis configuration statique de Dovecot, Postfix, SOGo et nginx, propre à cette version.
    [ "$ROLE" = boxes ] || return 0
    install_tls_boxes
    DESTDIR="$D" bash "$SRC/boxes/configure.sh"
}

install_tls_boxes() {
    # Certificat auto-signé commun à Dovecot et Postfix. Jamais écrasé, même s'il manque l'un des deux fichiers :
    # une clé déposée par l'administrateur ne doit pas être perdue.
    local dir="$ETC/tls"
    if [ -e "$dir/mail.crt" ] || [ -e "$dir/mail.key" ]; then
        [ -e "$dir/mail.crt" ] && [ -e "$dir/mail.key" ] ||
            echo "AVERTISSEMENT : $dir/mail.crt et mail.key doivent exister tous les deux (rien n'a été modifié)" >&2
        return 0
    fi
    mkd 0750 root:spambuntu "$dir"
    local host
    host="$(tr -d "[:space:]" < /etc/hostname 2>/dev/null || true)"
    [[ "$host" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || host=spambuntu
    (umask 077; openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -days 3650 \
        -subj "/CN=${host:0:64}" -addext "subjectAltName=DNS:$host" \
        -keyout "$dir/mail.key" -out "$dir/mail.crt" 2>/dev/null) || die "création du certificat de messagerie impossible"
    chmod 0600 "$dir/mail.key"      # lu par Dovecot et Postfix en root, jamais par la console
    chmod 0644 "$dir/mail.crt"
}

install_role() {
    mkdir -p "$ETC"
    printf '%s\n' "$ROLE" > "$ETC/role"
    chmod 0644 "$ETC/role"
}

install_sandbox_config() {
    # Mises à jour du worker : à la demande (spambuntu-update), sans console ni service à redémarrer.
    if [ ! -f "$ETC/update.conf" ]; then
        install -m 0600 "$SRC/etc/update.conf.example" "$ETC/update.conf"
        sed -i 's|^restart_units = .*|restart_units =|; s|^health_url = .*|health_url = none|' "$ETC/update.conf"
    fi
}

install_motd() {
    mkdir -p "$D/etc/update-motd.d"
    install -m 0755 "$SRC/motd/90-spambuntu" "$D/etc/update-motd.d/90-spambuntu"
}

install_logrotate() {
    [ "$ROLE" != sandbox ] || return 0
    # Une strophe par répertoire de journaux déclaré dans les manifestes, avec les droits de son compte : root ne tourne jamais des
    # fichiers dans un répertoire où un compte de service peut en échanger un contre un lien.
    local tmp path owner options
    tmp="$(mktemp)"
    options="$(grep -vE '^\s*(#|$)' "$SRC/logrotate/options")"
    {
        echo "# Généré par install.sh (manifest.d, logrotate/options) : ne pas modifier"
        while read -r _ owner path; do
            case "$path" in /var/log/spambuntu | /var/log/spambuntu/*) ;; *) continue ;; esac
            printf '%s/*.log %s/*.jsonl {\n    su %s %s\n%s\n}\n' "$path" "$path" "${owner%%:*}" "${owner#*:}" "$options"
        done < <(manifest dir)
    } > "$tmp"
    install -D -m 0644 "$tmp" "$D/etc/logrotate.d/spambuntu"
    rm -f "$tmp"
}

install_config() {
    if [ ! -f "$ETC/update.conf" ]; then
        install -m 0640 "$SRC/etc/update.conf.example" "$ETC/update.conf"
        own root:spambuntu "$ETC/update.conf"
    fi
    if [ ! -f "$ETC/webui.env" ]; then
        install -m 0644 "$SRC/etc/webui.env.example" "$ETC/webui.env"
    fi
    if [ ! -f "$ETC/webui.json" ]; then
        local args=(--random --secure-cookies)
        if [ -n "${SPAMBUNTU_PASSWORD_FILE:-}" ]; then
            args+=(--password-file "$D$SPAMBUNTU_PASSWORD_FILE")
        fi
        SPAMBUNTU_WEBUI_CONF="$ETC/webui.json" python3 "$SRC/bin/spambuntu-passwd" "${args[@]}"
    fi
}

install_mail() {
    # Configuration initiale de la passerelle : aucun domaine, donc rien n'est relayé tant que
    # l'administrateur n'en a pas déclaré (jamais de relais ouvert). Rend aussi toutes les sections (spambuntu-config).
    [ -z "$D" ] || return 0
    [ -x "$SBIN/spambuntu-mail" ] || return 0
    "$SBIN/spambuntu-mail" init --no-reload
}

install_boxes() {
    # Configuration initiale des comptes : aucun domaine, donc rien n'est accepté tant que l'administrateur n'en a pas déclaré.
    [ -z "$D" ] || return 0
    "$SBIN/spambuntu-boxes" init --no-reload
    systemctl disable memcached.service || true         # remplacé par spambuntu-boxes-cache (socket réservé à SOGo)
    if [ "$START" -eq 1 ] && have_systemd; then
        systemctl stop memcached.service || true
        sysctl -q -p /etc/sysctl.d/60-spambuntu-boxes.conf || true
    fi
}

enable_services() {
    # Active les unités déclarées ; --services et l'installation les (re)démarrent aussi. La console est redémarrée
    # par le moteur de mise à jour (contrôle de santé), jamais ici pendant une mise à jour.
    [ -z "$D" ] || return 0
    local unit units
    mapfile -t units < <(manifest enable)
    # En une fois : systemd relit toutes ses unités après chaque « enable ». Une à une seulement si l'une est refusée, pour la nommer.
    systemctl enable "${units[@]}" ||
        for unit in "${units[@]}"; do systemctl enable "$unit" || echo "AVERTISSEMENT : $unit n'a pas pu être activé" >&2; done
    [ "$START" -eq 1 ] && have_systemd || return 0
    while read -r unit; do
        [ "$MODE" != services ] || [ "$unit" != spambuntu-webui.service ] || continue
        # Ne sert qu'au démarrage de la machine, où c'est elle qui exécute ce script : la relancer ici l'arrêterait en plein travail, sans fin.
        [ "$unit" != spambuntu-update-recover.service ] || continue
        case "$unit" in *.timer|*.socket) systemctl start "$unit" ;; *) systemctl restart "$unit" ;; esac ||
            echo "AVERTISSEMENT : $unit n'a pas démarré (journalctl -u $unit)" >&2
    done < <(manifest enable)
}

# Ce qui dépend seulement de la version : rejoué à l'identique à chaque installation et à chaque mise à jour.
provision() {
    create_users
    setup_dirs
    install_wrappers
    install_boxes_static
    install_units
    install_sudoers
    install_lua
    install_portal
    install_pubkey
    install_role
    install_motd
    install_logrotate
}

if [ "$MODE" = refresh ]; then
    provision
    echo "Rafraîchissement de la version $VERSION terminé (rôle : $ROLE)"
elif [ "$MODE" = services ]; then
    enable_services
elif [ "$ROLE" = sandbox ]; then
    install_packages
    provision
    mark_migrations
    install_release
    install_sandbox_config
    enable_services
    echo "Spambuntu $VERSION installé (rôle : sandbox). Prochaine étape : spambuntu-sandbox check, puis appairage avec la passerelle."
elif [ "$ROLE" = boxes ]; then
    install_packages
    provision
    mark_migrations
    install_release
    install_tls
    install_config
    install_boxes
    enable_services
    echo "Spambuntu $VERSION installé (rôle : boxes). Console : https://<adresse-ip>:8443, webmail : https://<adresse-ip>/ (certificat auto-signé)"
else
    install_packages
    provision
    mark_migrations
    install_release
    install_tls
    install_config
    install_mail
    enable_services
    echo "Spambuntu $VERSION installé. Console : https://<adresse-ip>:8443 (certificat auto-signé)"
fi
