#!/bin/bash
# Exécuté DANS la machine virtuelle de vm.sh, après chaque démarrage : état réel de systemd, puis recette de la passerelle.
[ -f /etc/systemd/system/vm-essai.service ] || { echo "à lancer seulement dans la machine virtuelle : ce script l'éteint" >&2; exit 1; }
ROLE="$1"; bad=0
ko() { echo "ÉCHEC $*"; bad=$((bad + 1)); }
echo; echo "=== DEBUT ($(uptime -p))"
for _ in $(seq 60); do [ "$(systemctl list-jobs --no-legend | grep -vc 'vm-essai\|graphical\|systemd-update-utmp-runlevel')" -gt 0 ] || break; sleep 5; done
systemd-analyze 2>/dev/null | head -1
echo "-- cycles et unités sautées"
journalctl -b --no-pager -o cat | grep -i "ordering cycle\|to break ordering\|Job .* deleted" && ko "cycle de démarrage"
echo "-- unités en échec"
# L'attente du réseau d'Ubuntu dépasse son délai sous émulation : sans rapport avec Spambuntu.
failed() { systemctl --failed --no-legend --plain | grep -v systemd-networkd-wait-online; }
failed && ko "unités en échec"
echo "-- services attendus"
while read -r unit; do
    state="$(systemctl is-active "$unit")"; echo "$state $unit"
    # Exécution unique terminée, ou service dont la fonction est désactivée : arrêté sans erreur.
    [ "$state" = inactive ] && [ "$(systemctl show -p Result --value "$unit")" = success ] && continue
    [ "$state" = active ] || ko "$unit : $state ($(systemctl show -p Result --value "$unit"))"
done < <(awk '$1 == "role" { r = $2 } $1 == "enable" && r == want { print $2 }' want="$ROLE" /opt/spambuntu/current/manifest.d/*.conf | sort -u)
echo "-- refus AppArmor et durcissement"
journalctl -b --no-pager -o cat -k | grep 'apparmor="DENIED"' | sed 's/.*operation=/operation=/' | sort | uniq -c | head -20
journalctl -b --no-pager -o short -p err -u 'spambuntu*' | tail -20
if [ "$ROLE" = sandbox ]; then
    echo "-- pare-feu"; nft list ruleset | grep -c "policy drop" || ko "pare-feu absent"
    when() { systemctl show -p "$2" --value "$1"; }
    pf="$(when spambuntu-sandbox-firewall.service ActiveEnterTimestampMonotonic)"; net="$(when systemd-networkd.service ExecMainStartTimestampMonotonic)"
    echo "pare-feu à $((pf / 1000)) ms, réseau à $((net / 1000)) ms"; [ "$pf" -gt 0 ] && [ "$pf" -lt "$net" ] || ko "réseau ouvert avant le pare-feu"
fi
if [ "$ROLE" = gateway ]; then
    echo "-- table de cloisonnement"; nft list table inet spambuntu_local 2>&1 | grep -c "skuid" || ko "cloisonnement absent"
    # Services simulés du banc (DNS, serveur final, LLM), puis les mêmes recettes que dans un banc.
    for a in 203.0.113.10/24 198.51.100.20/24 192.0.2.30/24 10.20.0.1/24; do ip addr add "$a" dev lo; done
    systemctl stop systemd-resolved; rm -f /etc/resolv.conf; echo "nameserver 127.0.0.1" > /etc/resolv.conf
    grep -q passerelle.exemple.test /etc/hosts || echo "127.0.0.1 passerelle.exemple.test passerelle" >> /etc/hosts
    cd /bench || exit 1
    for p in fakedns fakesmtp fakeollama; do setsid python3 "$p.py" > "/bench/$p.out" 2>&1 < /dev/null & done
    sleep 5
    if [ ! -f /bench/pret ]; then
        printf '44d88612fea8a8f36de82e1278abb02f:68:Eicar-Test-Signature\n' > /var/lib/clamav/banc.hdb; chown clamav:clamav /var/lib/clamav/banc.hdb
        python3 setup.py || ko "réglages refusés"
        touch /bench/pret
    fi
    systemctl restart spambuntu-clamav.service || ko "ClamAV"
    for port in 11332 11342 11343 8445 25; do        # sous émulation, Rspamd met plusieurs minutes à charger ses modules
        for _ in $(seq 180); do nc -z 127.0.0.1 "$port" && break; sleep 5; done; nc -z 127.0.0.1 "$port" || ko "port $port fermé"
    done
    sleep 20
    for essai in recette parcours; do echo "-- $essai"; python3 "$essai.py" > "/bench/$essai.log" 2>&1 || ko "$essai"; tail -14 "/bench/$essai.log"; done
    echo "-- unités en échec après la recette"; failed && ko "unités en échec après la recette"
    journalctl -b --no-pager -o short -p warning -u 'spambuntu*' -u rspamd -u postfix -u clamav-daemon | tail -15 | cut -c1-240
    journalctl -b --no-pager -o cat -k | grep 'apparmor="DENIED"' | sed 's/.*operation=/operation=/' | sort | uniq -c | head
    systemctl list-timers --no-legend 'spambuntu*' | awk '{print $NF}' | tr '\n' ' '; echo
fi
echo "=== FIN $bad"
sync; systemctl poweroff --no-block
