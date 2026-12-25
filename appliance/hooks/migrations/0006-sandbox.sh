#!/bin/bash
# Sandbox : ses réglages deviennent une section de la console. Une configuration écrite à la main dans
# /etc/spambuntu-sandbox/sandbox.json est reprise (elle serait sinon remplacée par les valeurs par défaut).
set -euo pipefail
[ -z "${DESTDIR:-}" ] || exit 0
old=/etc/spambuntu-sandbox/sandbox.json
new=/etc/spambuntu/conf.d/sandbox.json
if [ -s "$old" ] && [ ! -e "$new" ] && /usr/local/sbin/spambuntu-config validate sandbox < "$old" > /dev/null 2>&1; then
    install -m 0640 -o root -g spambuntu "$old" "$new"
fi
