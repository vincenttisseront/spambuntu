#!/bin/bash
# Exécuté DANS la machine virtuelle de « vm.sh gateway --maj ». Démarrage 1 : mise à jour par une branche, demandée comme le fait la console,
# puis une seconde coupée net pendant l'installation. Démarrage 2 : la machine doit être revenue seule à la version d'avant.
[ -f /etc/systemd/system/vm-essai.service ] || { echo "à lancer seulement dans la machine virtuelle : ce script l'éteint" >&2; exit 1; }
bad=0; ko() { echo "ÉCHEC $*"; bad=$((bad + 1)); }
echo; echo "=== DEBUT ($(uptime -p))"
for _ in $(seq 120); do [ "$(systemctl list-jobs --no-legend | grep -vc 'vm-essai\|graphical\|systemd-update-utmp-runlevel')" -gt 0 ] || break; sleep 5; done
journalctl -b --no-pager -o cat | grep -i "ordering cycle\|to break ordering" && ko "cycle de démarrage"
version() { cat /opt/spambuntu/current/VERSION; }
etat() { python3 -c 'import json, sys; print(json.load(open("/var/lib/spambuntu/update/status.json")).get(sys.argv[1]))' "$1" 2>/dev/null; }
demander() {   # branche : source choisie par root, recherche et demande faites par le compte de la console, comme depuis la page
    spambuntu-update source branch --branch "$1"
    nft insert rule inet spambuntu_local tcp_local tcp dport 8099 accept
    runuser -u spambuntu -- /usr/local/sbin/spambuntu-update check
    runuser -u spambuntu -- python3 -I -c 'import json, sys
sys.path.insert(0, "/opt/spambuntu/current/updater")
import spambuntu_update as u
c = u.Config.load(); u.write_json_atomic(c.user_dir / "apply-request.json", {"version": u.read_check(c)["latest"]["version"]})'
    runuser -u spambuntu -- sudo -n /usr/bin/systemctl start --no-block spambuntu-update-apply.service
}
if [ ! -f /bench/coupure ]; then
    systemctl is-enabled spambuntu-update-recover.service || ko "reprise non activée"
    setsid python3 /bench/fakegithub.py > /bench/fakegithub.out 2>&1 < /dev/null & sleep 5
    demander bonne
    for _ in $(seq 240); do sleep 5; case "$(etat state)" in success|failed|rolled_back) break;; esac; done
    echo "$(etat state) : $(etat message)"; [ "$(etat state)" = success ] || { ko "mise à jour"; tail -30 /var/log/spambuntu/update.log; }
    version | tee /bench/bonne; systemctl is-active spambuntu-webui.service || ko "console"
    systemctl --failed --no-legend --plain | grep -v systemd-networkd-wait-online && ko "unités en échec"
    rm -f /bench/hook; touch /bench/coupure; demander coupee
    for _ in $(seq 240); do [ ! -f /bench/hook ] || break; sleep 2; done
    [ -f /bench/hook ] || ko "la seconde installation n'a pas commencé"
    version; [ "$(version)" != "$(cat /bench/bonne)" ] || ko "bascule absente"
    echo "=== FIN $bad"; sleep 3
    echo 1 > /proc/sys/kernel/sysrq; echo b > /proc/sysrq-trigger; sleep 60       # arrêt immédiat, sans écrire ce qui attend en mémoire
fi
for _ in $(seq 240); do [ "$(etat state)" = running ] || break; sleep 5; done
echo "$(etat state) : $(etat message)"
[ "$(etat state)" = rolled_back ] || { ko "pas de retour automatique"; journalctl -b --no-pager -o cat -u spambuntu-update-recover.service | tail -20; }
version; [ "$(version)" = "$(cat /bench/bonne)" ] || ko "version inattendue"
for f in $(find /opt/spambuntu/current/ -name '*.py' | head -200); do [ -s "$f" ] || ko "fichier vide : $f"; done
for u in spambuntu-webui rspamd postfix; do systemctl is-active "$u" || ko "$u"; done
curl -sk -o /dev/null -w 'console : %{http_code}\n' https://127.0.0.1:8443/login
echo "=== FIN $bad"
sync; systemctl poweroff --no-block
