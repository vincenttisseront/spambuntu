#!/bin/bash
# Exécuté DANS la machine virtuelle de vm.sh, après chaque démarrage : état réel de systemd, puis recette de la passerelle.
ROLE="$1"; bad=0
ko() { echo "ÉCHEC $*"; bad=$((bad + 1)); }
echo; echo "=== DEBUT ($(uptime -p))"
for _ in $(seq 60); do [ "$(systemctl list-jobs --no-legend | grep -vc 'vm-essai\|graphical\|systemd-update-utmp-runlevel')" -gt 0 ] || break; sleep 5; done
systemd-analyze 2>/dev/null | head -1
echo "-- cycles et unités sautées"
journalctl -b --no-pager -o cat | grep -i "ordering cycle\|to break ordering\|Job .* deleted" && ko "cycle de démarrage"
echo "-- unités en échec"
systemctl --failed --no-legend --plain | grep . && ko "unités en échec"
echo "-- services attendus"
while read -r unit; do
    state="$(systemctl is-active "$unit")"; echo "$state $unit"; [ "$state" = active ] || ko "$unit : $state ($(systemctl show -p Result --value "$unit"))"
done < <(awk '$1 == "role" { r = $2 } $1 == "enable" && r == want { print $2 }' want="$ROLE" /opt/spambuntu/current/manifest.d/*.conf | sort -u)
echo "-- refus AppArmor et durcissement"
journalctl -b --no-pager -o cat -k | grep 'apparmor="DENIED"' | sed 's/.*operation=/operation=/' | sort | uniq -c | head -20
journalctl -b --no-pager -o short -p err -u 'spambuntu*' | tail -20
if [ "$ROLE" = gateway ]; then
    echo "-- table de cloisonnement"; nft list table inet spambuntu_local 2>&1 | grep -c "skuid" || ko "cloisonnement absent"
    if [ ! -f /bench/pret ]; then
        ip addr add 203.0.113.10/24 dev lo; ip addr add 198.51.100.20/24 dev lo; ip addr add 192.0.2.30/24 dev lo; ip addr add 10.20.0.1/24 dev lo
    fi
    for a in 203.0.113.10/24 198.51.100.20/24 192.0.2.30/24 10.20.0.1/24; do ip addr add "$a" dev lo 2>/dev/null; done
    [ ! -f /bench/vm_avant.sh ] || . /bench/vm_avant.sh
fi
echo "=== FIN $bad"
sync; systemctl poweroff --no-block
