#!/bin/bash
# Exécuté DANS la machine virtuelle de « vm.sh gateway --boites BANC » : la passerelle, sous un vrai systemd, appaire un nœud Boîtes et lui envoie des ordres.
[ -f /etc/systemd/system/vm-essai.service ] || { echo "à lancer seulement dans la machine virtuelle : ce script l'éteint" >&2; exit 1; }
bad=0; ko() { echo "ÉCHEC $*"; bad=$((bad + 1)); }
echo; echo "=== DEBUT ($(uptime -p))"
for _ in $(seq 120); do [ "$(systemctl list-jobs --no-legend | grep -vc 'vm-essai\|graphical\|systemd-update-utmp-runlevel')" -gt 0 ] || break; sleep 5; done
journalctl -b --no-pager -o cat | grep -i "ordering cycle\|to break ordering" && ko "cycle de démarrage"
python3 -c '
import json
from werkzeug.security import generate_password_hash
c = json.load(open("/etc/spambuntu/webui.json")); c["password_hash"] = generate_password_hash("banc-essai-2026"); json.dump(c, open("/etc/spambuntu/webui.json", "w"))'
systemctl restart spambuntu-webui
systemctl is-active spambuntu-nodes || ko "service des nœuds"
echo; echo "CODE $(echo '{"domains": ["boites.test"], "address": ""}' | spambuntu-nodes pair | python3 -c 'import json, sys; print(json.load(sys.stdin).get("code", ""))')"
for _ in $(seq 60); do
    spambuntu-nodes list > /tmp/liste
    python3 -c 'import json; n = json.load(open("/tmp/liste"))["nodes"]; raise SystemExit(not (n and n[0]["online"] and n[0]["listening"]))' && break
    sleep 5
done
python3 -c 'import json; n = json.load(open("/tmp/liste"))["nodes"][0]; print({k: n[k] for k in ("name", "address", "online", "listening", "version", "update", "trusted")})' || ko "nœud absent"
cd /bench && python3 -c 'import vm_passerelle as v; print("\n".join(v.trials()))' | tee /tmp/essais
grep -q "^ÉCHEC" /tmp/essais && ko "ordres"; [ "$(grep -c '^OK' /tmp/essais)" = 7 ] || ko "réponses manquantes"
runuser -u spambuntu -- sudo -n /usr/local/sbin/spambuntu-nodes list | head -c 60; echo
systemctl --failed --no-legend --plain | grep -v systemd-networkd-wait-online && ko "unités en échec"
journalctl -b --no-pager -o cat -u spambuntu-nodes -u spambuntu-nodes-sync | tail -12
echo "=== FIN $bad"
sync; systemctl poweroff --no-block
