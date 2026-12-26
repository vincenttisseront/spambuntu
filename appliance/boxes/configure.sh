#!/bin/bash
# Pose la configuration statique du nœud Boîtes : Dovecot, Postfix, webmail (SOGo, nginx) et limites du noyau. Idempotent.
#
#   boxes/configure.sh             appelé par install.sh, à l'installation et à chaque mise à jour
#   DESTDIR=/chemin boxes/configure.sh   même chose dans une arborescence (tests)
#
# Ne recharge aucun service et ne touche ni aux comptes ni aux réglages posés par « spambuntu-boxes apply ».
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
D="${DESTDIR:-}"
DOVECOT="$D/etc/dovecot"
POSTFIX="$D/etc/postfix"

own() { [ -n "$D" ] || chown "$@"; }

# --- Dovecot ---
install -d -m 0755 "$DOVECOT" "$DOVECOT/spambuntu" "$DOVECOT/spambuntu/sieve" "$DOVECOT/spambuntu/local.d"
if [ -f "$DOVECOT/dovecot.conf" ] && ! grep -q '^# Géré par Spambuntu' "$DOVECOT/dovecot.conf"; then
    [ -e "$DOVECOT/dovecot.conf.ubuntu" ] || cp -p "$DOVECOT/dovecot.conf" "$DOVECOT/dovecot.conf.ubuntu"
fi
install -m 0644 "$HERE/dovecot/dovecot.conf" "$DOVECOT/dovecot.conf"
# IPv6 désactivé dans le noyau : Dovecot refuserait de démarrer, comme nginx plus bas.
if [ -z "$D" ] && [ ! -e /proc/net/if_inet6 ]; then sed -i 's/^listen = \*, ::$/listen = */' "$DOVECOT/dovecot.conf"; fi
install -m 0644 "$HERE/dovecot/avant.sieve" "$DOVECOT/spambuntu/sieve/avant.sieve"
if [ ! -e "$DOVECOT/spambuntu/users" ]; then           # rempli par « spambuntu-boxes apply »
    install -m 0640 /dev/null "$DOVECOT/spambuntu/users"
    own root:dovecot "$DOVECOT/spambuntu/users"
fi
# Filtre compilé à l'avance : à la livraison, « vmail » ne peut pas écrire dans /etc.
if [ -z "$D" ]; then sievec "$DOVECOT/spambuntu/sieve/avant.sieve"; fi

# --- Postfix ---
install -d -m 0755 "$POSTFIX" "$POSTFIX/spambuntu"
install -m 0644 "$HERE/postfix/sender_self.regexp" "$POSTFIX/spambuntu/sender_self.regexp"
install -m 0644 "$HERE/postfix/gateway_status.regexp" "$POSTFIX/spambuntu/gateway_status.regexp"
install -m 0644 "$HERE/postfix/submission_commands.regexp" "$POSTFIX/spambuntu/submission_commands.regexp"
# Tables générées par « spambuntu-boxes apply » : vides au départ, donc aucun domaine accepté (jamais de relais ouvert).
# « held » : comptes dont les envois attendent (spambuntu-boxes-watch) ; « lists » : listes de diffusion.
for table in vmailbox_domains vmailbox virtual held lists; do
    [ -e "$POSTFIX/spambuntu/$table" ] || install -m 0644 /dev/null "$POSTFIX/spambuntu/$table"
done
if [ -f "$POSTFIX/main.cf" ] && command -v postconf >/dev/null 2>&1; then
    mapfile -t settings < <(grep -E '^[a-z0-9_-]+ *=' "$HERE/postfix/main.settings")
    postconf -c "$POSTFIX" -e "${settings[@]}"
    # Filtrage du courrier interne : vide (inactif) à l'installation, puis tenu par « spambuntu-boxes-flow ». Une mise à jour n'y touche pas.
    grep -q '^spambuntu_internal_filter *=' "$POSTFIX/main.cf" || postconf -c "$POSTFIX" -e "spambuntu_internal_filter ="
    postconf -c "$POSTFIX" -M "spambuntu-gw/unix=spambuntu-gw unix - - y - - smtp"
    postconf -c "$POSTFIX" -P "spambuntu-gw/unix/syslog_name=postfix/passerelle" \
        "spambuntu-gw/unix/smtp_delivery_status_filter=regexp:/etc/postfix/spambuntu/gateway_status.regexp"
    # Soumission par les clients : 465 (TLS immédiat, recommandé) et 587 (STARTTLS obligatoire).
    submission_service() {      # submission_service NOM OPTION=VALEUR...
        local name="$1"; shift
        postconf -c "$POSTFIX" -M "$name/inet=$name inet n - y - - smtpd"
        local option
        for option in "$@" \
            "syslog_name=postfix/$name" \
            'content_filter=$spambuntu_internal_filter' \
            "smtpd_sasl_auth_enable=yes" \
            "smtpd_command_filter=regexp:/etc/postfix/spambuntu/submission_commands.regexp" \
            "message_size_limit=52428800" \
            "smtpd_client_restrictions=permit_sasl_authenticated,reject" \
            "smtpd_sender_restrictions=check_sasl_access,texthash:/etc/postfix/spambuntu/held,reject_sender_login_mismatch" \
            "smtpd_relay_restrictions=permit_sasl_authenticated,reject" \
            "smtpd_recipient_restrictions=reject_non_fqdn_recipient,permit_sasl_authenticated,reject"; do
            postconf -c "$POSTFIX" -P "$name/inet/$option"
        done
    }
    submission_service submissions "smtpd_tls_wrappermode=yes"
    submission_service submission "smtpd_tls_security_level=encrypt"
    # Listes de diffusion : table « lists », vide tant qu'il n'y en a pas. « null_sender= » : un expéditeur vide reste vide.
    postconf -c "$POSTFIX" -M "spambuntu-list/unix=spambuntu-list unix - n n - 4 pipe user=spambuntu-partage null_sender= argv=/usr/local/sbin/spambuntu-list --recipient=\${recipient} --login=\${sasl_username} --sender=\${sender}"
elif [ -z "$D" ]; then
    echo "Erreur : Postfix n'est pas installé" >&2
    exit 1
fi

# --- Webmail : SOGo derrière nginx ---
# Mot de passe de la base : créé une fois. spambuntu-boxes-sogo.service l'applique à PostgreSQL et génère sogo.conf avant
# chaque démarrage de SOGo : les deux restent toujours d'accord, y compris après une restauration.
install -d -m 0755 "$D/etc/sogo" "$D/etc/systemd/system/sogo.service.d"
dbpass="$D/etc/spambuntu/sogo-db.password"
if [ ! -s "$dbpass" ]; then
    install -d -m 0750 "$D/etc/spambuntu"
    (umask 077; openssl rand -hex 32 > "$dbpass")
fi
if [ -f "$D/etc/sogo/sogo.conf" ] && ! grep -q 'Géré par Spambuntu' "$D/etc/sogo/sogo.conf"; then
    [ -e "$D/etc/sogo/sogo.conf.ubuntu" ] || cp -p "$D/etc/sogo/sogo.conf" "$D/etc/sogo/sogo.conf.ubuntu"
fi
install -m 0644 "$HERE/sogo/sogo.service.conf" "$D/etc/systemd/system/sogo.service.d/spambuntu.conf"

install -d -m 0755 "$D/etc/nginx/sites-available" "$D/etc/nginx/sites-enabled" "$D/etc/nginx/spambuntu"
install -m 0644 "$HERE/nginx/sogo-proxy.inc" "$D/etc/nginx/spambuntu/sogo-proxy.inc"
if [ -n "$D" ] || [ -e /proc/net/if_inet6 ]; then
    install -m 0644 "$HERE/nginx/spambuntu-boxes.conf" "$D/etc/nginx/sites-available/spambuntu-boxes.conf"
else                                                    # IPv6 désactivé dans le noyau : nginx refuserait de démarrer
    grep -v 'listen \[::\]' "$HERE/nginx/spambuntu-boxes.conf" > "$D/etc/nginx/sites-available/spambuntu-boxes.conf"
    chmod 0644 "$D/etc/nginx/sites-available/spambuntu-boxes.conf"
fi
# Port de la console, si l'administrateur l'a changé : nginx y prend le profil des téléphones.
port="$(sed -nE 's/^[[:space:]]*SPAMBUNTU_BIND[[:space:]]*=.*:([0-9]{1,5})"?[[:space:]]*$/\1/p' "$D/etc/spambuntu/webui.env" 2>/dev/null | tail -1 || true)"
[ "${port:-8443}" = 8443 ] || sed -i "s|https://127.0.0.1:8443/|https://127.0.0.1:$port/|" "$D/etc/nginx/sites-available/spambuntu-boxes.conf"
ln -sfn ../sites-available/spambuntu-boxes.conf "$D/etc/nginx/sites-enabled/spambuntu-boxes.conf"
rm -f "$D/etc/nginx/sites-enabled/default"              # page d'accueil d'Ubuntu (reste dans sites-available)

# --- Noyau ---
# Chaque client IMAP en attente (IDLE) consomme une instance inotify du compte « vmail » : la valeur par
# défaut (128) limiterait le nombre d'utilisateurs connectés.
install -d -m 0755 "$D/etc/sysctl.d"
cat > "$D/etc/sysctl.d/60-spambuntu-boxes.conf" <<'EOF'
# Géré par Spambuntu : ne pas modifier
fs.inotify.max_user_instances = 16384
fs.inotify.max_user_watches = 524288
EOF
