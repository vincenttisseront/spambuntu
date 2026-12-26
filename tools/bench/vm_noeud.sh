#!/bin/bash
# Exécuté DANS la machine virtuelle de « vm.sh boxes --passerelle ». Démarrage 1 : compte, appairage, ordres de la passerelle. Démarrage 2 : l'agent
# doit s'être rebranché tout seul, et la console locale être restée fermée.
[ -f /etc/systemd/system/vm-essai.service ] || { echo "à lancer seulement dans la machine virtuelle : ce script l'éteint" >&2; exit 1; }
bad=0; ko() { echo "ÉCHEC $*"; bad=$((bad + 1)); }
echo; echo "=== DEBUT ($(uptime -p))"
for _ in $(seq 120); do [ "$(systemctl list-jobs --no-legend | grep -vc 'vm-essai\|graphical\|systemd-update-utmp-runlevel')" -gt 0 ] || break; sleep 5; done
journalctl -b --no-pager -o cat | grep -i "ordering cycle\|to break ordering" && ko "cycle de démarrage"
for u in postgresql dovecot postfix sogo nginx spambuntu-webui spambuntu-local; do systemctl is-active --quiet "$u" || ko "$u : $(systemctl is-active "$u")"; done
if [ ! -f /etc/spambuntu/link/link.json ]; then
    python3 -c '
import sys; sys.path.insert(0, "/opt/spambuntu/current/boxes")
import spambuntu_boxes as b, spambuntu_boxes_edit as e
c = b.load_config(); c.update(hostname="mail.boites.test", domains=["boites.test"])
e.apply_edit(c, "account.add", {"address": "jean@boites.test", "name": "Jean", "quota_mb": 500, "enabled": True, "password_hash": b.hash_password("motdepasse-de-jean")})
b.write_atomic(b.CONF_PATH, b.dump_config(b.validate(c)), 0o640, "spambuntu")'
    spambuntu-boxes apply || ko "application"
    spambuntu-boxes-link pair --gateway 10.77.0.1 --code "$(curl -s http://10.77.0.1:8098/code)" || ko "appairage"
fi
for _ in $(seq 60); do systemctl is-active --quiet spambuntu-boxes-agent && break; sleep 2; done
systemctl is-active spambuntu-boxes-agent || ko "agent arrêté"
sleep 20; curl -s -m 900 http://10.77.0.1:8098/essais | tee /tmp/essais; grep -q "^ÉCHEC" /tmp/essais && ko "ordres"; [ "$(grep -c '^OK' /tmp/essais)" = 7 ] || ko "réponses manquantes"
curl -s --url imaps://127.0.0.1/ -k --user jean@boites.test:motdepasse-de-jean -X "LIST \"\" INBOX" || ko "IMAP"
nft list table inet spambuntu_boxes | grep "dport" ; nft list table inet spambuntu_boxes | grep -q 8443 && ko "console locale ouverte"
systemctl --failed --no-legend --plain | grep -v systemd-networkd-wait-online && ko "unités en échec"
journalctl -b --no-pager -o cat -u spambuntu-boxes-agent | tail -15
echo "=== FIN $bad"
if [ -f /bench/second ]; then sync; systemctl poweroff --no-block; else touch /bench/second; sync; systemctl reboot --no-block; fi
