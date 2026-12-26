#!/bin/bash
# Passerelle et nœud Boîtes reliés, comme deux vraies machines : installe, relie, crée un domaine et un compte, appaire. Sur l'hôte, en root.
#   tools/bench/scenario_noeuds.sh [PASSERELLE] [BOITES]
set -euo pipefail
A="${1:-pa}"; B="${2:-bo}"; here="$(dirname "${BASH_SOURCE[0]}")"; bench() { "$here/bench.sh" "$@"; }
bench list | grep -q "^$A " || bench up "$A" > "/tmp/banc-$A.log" 2>&1 || { tail "/tmp/banc-$A.log"; exit 1; }
bench list | grep -q "^$B " || bench up "$B" --role boxes > "/tmp/banc-$B.log" 2>&1 || { tail "/tmp/banc-$B.log"; exit 1; }
grep AVERTISSEMENT "/tmp/banc-$A.log" "/tmp/banc-$B.log" || true
bench link "$A" "$B"
bench exec "$B" python3 -c '
import sys; sys.path.insert(0, "/opt/spambuntu/current/boxes")
import spambuntu_boxes as b, spambuntu_boxes_edit as e
c = b.load_config(); c.update(hostname="mail.boites.test", domains=["boites.test"])
e.apply_edit(c, "account.add", {"address": "jean@boites.test", "name": "Jean", "quota_mb": 500, "enabled": True, "password_hash": b.hash_password("motdepasse-de-jean")})
b.write_atomic(b.CONF_PATH, b.dump_config(b.validate(c)), 0o640, "spambuntu")'
bench exec "$B" spambuntu-boxes apply
code="$(echo '{"domains": ["boites.test"], "address": ""}' | bench exec "$A" spambuntu-nodes pair | python3 -c 'import json, sys; print(json.load(sys.stdin)["code"])')"
# Sans systemd, l'unité « .path » qui enregistre l'appairage est remplacée par une boucle.
bench exec "$A" sh -c 'setsid sh -c "while sleep 1; do spambuntu-nodes sync; done" > /dev/null 2>&1 < /dev/null &'
bench exec "$B" spambuntu-boxes-link pair --gateway 10.77.0.1 --code "$code"
