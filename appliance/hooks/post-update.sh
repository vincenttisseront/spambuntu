#!/bin/bash
# Exécuté APRÈS la bascule du lien « current », avant le redémarrage des services.
# Un échec déclenche le retour arrière automatique.
# Aussi exécuté depuis l'ancienne version lors d'un retour arrière (SPAMBUNTU_ROLLBACK=1) :
# on remet alors les fichiers système d'avant la mise à jour, sans défaire les migrations.
set -euo pipefail

NEW="${SPAMBUNTU_NEW_DIR:?SPAMBUNTU_NEW_DIR manquant}"

role="$(cat "${DESTDIR:-}/etc/spambuntu/role" 2>/dev/null | tr -d '[:space:]' || true)"

# Régénère les fichiers de Rspamd et de Postfix (nœud Boîtes : de Dovecot et de Postfix) avec le code de cette version, puis relance ses services.
# Une configuration refusée fait échouer la mise à jour (retour arrière) ; un service lent ou absent, non.
start_version() {
    [ -z "${DESTDIR:-}" ] || return 0
    case "$role" in
        sandbox) ;;
        boxes) /usr/local/sbin/spambuntu-boxes init --no-reload ;;
        *) /usr/local/sbin/spambuntu-config apply --no-reload ;;
    esac
    # Droits des rôles fournis, tels que cette version les définit : sans cela, une session déjà ouverte garderait ceux de l'ancienne.
    [ "$role" = sandbox ] || /usr/local/sbin/spambuntu-accounts sync > /dev/null || echo "AVERTISSEMENT : droits de la console non relus" >&2
    bash "$NEW/install.sh" --services
}

if [ -n "${SPAMBUNTU_ROLLBACK:-}" ]; then
    # Cette version reprend sa place : ses fichiers système sont remis tels qu'ils étaient avant la mise à jour (s'ils ont été
    # gardés ; ils ne le sont pas quand on revient à la version la plus récente après un retour arrière).
    bash "$NEW/install.sh" --refresh
    python3 -I "$NEW/updater/spambuntu_snapshot.py" restore "$(cat "$NEW/VERSION")" --root "${DESTDIR:-/}"
    start_version
    exit 0
fi

# Une version antérieure à la 0.4.0 ne sait pas remettre ses fichiers système : on le lui apprend avant de changer quoi que ce soit,
# car c'est son propre post-update.sh qui sera exécuté en cas de retour arrière.
old_hook="${SPAMBUNTU_OLD_DIR:-/nonexistent}/hooks/post-update.sh"
if [ -f "$old_hook" ] && ! grep -q spambuntu_snapshot "$old_hook"; then
    cat >> "$old_hook" <<'HOOK'

# Ajouté par une version plus récente : remet les fichiers système d'avant la mise à jour.
if [ -n "${SPAMBUNTU_ROLLBACK:-}" ]; then
    python3 -I "${DESTDIR:-}/var/lib/spambuntu/backups/spambuntu_snapshot.py" restore "$(cat "$NEW/VERSION")" --root "${DESTDIR:-/}"
fi
HOOK
fi

# Unités systemd, sudoers, wrappers et clé publique de cette version
bash "$NEW/install.sh" --refresh

done_file="${DESTDIR:-}/var/lib/spambuntu/migrations.done"
mkdir -p "$(dirname "$done_file")"
touch "$done_file"
shopt -s nullglob
migrations_dir="$NEW/hooks/migrations"                       # passerelle (rôle par défaut)
case "$role" in sandbox | boxes) migrations_dir="$NEW/hooks/migrations-$role" ;; esac
for migration in "$migrations_dir"/*.sh; do   # ordre alphabétique : 0001-xxx.sh, 0002-xxx.sh…
    name="$(basename "$migration")"
    if grep -qxF "$name" "$done_file"; then
        continue
    fi
    echo "Migration $name"
    bash "$migration"
    echo "$name" >> "$done_file"
done
start_version
