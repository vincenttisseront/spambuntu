#!/bin/bash
# 0.3.0 : analyse IA des messages ambigus (service local + règle Rspamd). IA désactivée par défaut. Idempotent.
set -euo pipefail

[ -z "${DESTDIR:-}" ] || exit 0
id spambuntu-ai >/dev/null 2>&1 ||
    useradd --system --home-dir /var/lib/spambuntu/ai --no-create-home --shell /usr/sbin/nologin spambuntu-ai
install -d -m 0750 -o spambuntu-ai -g spambuntu-ai /var/lib/spambuntu/ai /var/log/spambuntu/ai
install -d -m 0755 -o spambuntu -g spambuntu /var/lib/spambuntu/aiconf
install -d -m 0755 -o root -g root /etc/spambuntu-ai
# Le module Rspamd est posé par install.sh --refresh (manifest.d), exécuté juste avant les migrations.
[ -s /etc/spambuntu-ai/ai.json ] || echo '{"mode": "off"}' > /etc/spambuntu-ai/ai.json
chmod 0644 /etc/spambuntu-ai/ai.json
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl enable --now spambuntu-ai.service
    systemctl reload-or-restart rspamd.service
fi
