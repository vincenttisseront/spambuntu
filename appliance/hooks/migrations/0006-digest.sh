#!/bin/bash
# 0.4.0 : le résumé de quarantaine a sa propre section (conf.d/digest.json). Reprend les champs digest_* de mail.json, qui
# restent en place : un retour à la version précédente retrouve ses réglages. Idempotent.
set -euo pipefail

[ -z "${DESTDIR:-}" ] || exit 0
/usr/local/sbin/spambuntu-digest migrate
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl try-restart spambuntu-digest.timer          # nouvel intervalle : toutes les 5 minutes
fi
