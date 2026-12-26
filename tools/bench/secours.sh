#!/usr/bin/env bash
# Passerelle de secours : relie deux bancs (principale, secours) et un serveur de messagerie final, chacun dans son espace réseau.
#   tools/bench/bench.sh up secp ; tools/bench/bench.sh up secs
#   tools/bench/secours.sh net [secp secs]     principale 10.77.0.1, secours 10.77.0.2, serveur final 10.77.0.9:25, expéditeur externe 198.18.77.50
#   tools/bench/secours.sh serve [refus] | halt  (« refus » : il refuse la passerelle de secours, comme un Exchange mal réglé) démarre ou arrête le serveur final (messages dans /srv/bench/sec-final/inbox)
#   tools/bench/secours.sh send IP [options]   envoie un message (send.py) à la passerelle IP (198.18.77.1 ou .2) depuis 198.18.77.50
#   tools/bench/secours.sh recette             appairage, pannes, retour : chaque message est livré une fois, les inconnus sont refusés
#   tools/bench/secours.sh clean               supprime le réseau
# Dans un banc, systemd est simulé : aucune minuterie ne tourne. Lancez « spambuntu-secours tick » vous-même (la vraie unité le fait chaque minute).
set -euo pipefail
BASE="${BENCH_BASE:-/srv/bench}"; HERE="$(cd "$(dirname "$0")" && pwd)"; FINAL="$BASE/sec-final"
# « ip » vient du système de base des bancs : l'hôte ne l'a pas forcément.
inns() { local pid="$1"; shift; nsenter -t "$pid" -n "$@"; }
ipin() { local pid="$1"; shift; nsenter -t "$pid" -n chroot "$BASE/base" ip "$@"; }
holder() { cat "$FINAL/ns"; }
case "${1:-}" in
    net)
        mkdir -p "$FINAL/inbox"
        setsid unshare -n sleep infinity > /dev/null 2>&1 < /dev/null & echo $! > "$FINAL/ns"; sleep .5
        h="$(holder)"
        ipin "$h" link set lo up; ipin "$h" link add br0 type bridge; ipin "$h" addr add 10.77.0.9/24 dev br0; ipin "$h" addr add 198.18.77.50/24 dev br0; ipin "$h" link set br0 up
        n=0
        for bench in "${2:-secp}" "${3:-secs}"; do
            n=$((n + 1)); pid="$(cat "$BASE/run/$bench/pid")"
            ipin "$h" link add "v$n" type veth peer name eth0; ipin "$h" link set eth0 netns "$pid"; ipin "$h" link set "v$n" master br0 up
            ipin "$pid" addr add "10.77.0.$n/24" dev eth0; ipin "$pid" addr add "198.18.77.$n/24" dev eth0; ipin "$pid" link set eth0 up
        done ;;
    serve)
        mkdir -p "$FINAL/inbox"
        sed -e "s#^INBOX, LOCK = .*#INBOX, LOCK = '$FINAL/inbox', threading.Lock()#" -e 's#("127.0.0.1", 2525)#("10.77.0.9", 25)#' "$HERE/fakesmtp.py" > "$FINAL/final.py"
        [ "${2:-}" != refus ] || sed -i 's/^\( *\)sender, rcpts = cmd\[10:\].*/&\n\1if self.client_address[0] == "10.77.0.2": self.say("530 5.7.57 Client was not authenticated"); continue/' "$FINAL/final.py"
        setsid nsenter -t "$(holder)" -n python3 "$FINAL/final.py" > "$FINAL/log" 2>&1 < /dev/null & echo $! > "$FINAL/pid"; sleep 1 ;;
    halt) kill "$(cat "$FINAL/pid")" ;;
    send)
        to="$2"; shift 2
        sed -e "s/smtplib.SMTP(\"127.0.0.1\"/smtplib.SMTP(\"$to\"/" "$HERE/send.py" > "$FINAL/send.py"
        inns "$(holder)" python3 "$FINAL/send.py" --ip 198.18.77.50 "$@" ;;
    recette) exec python3 "$HERE/secours_recette.py" ;;
    clean) [ ! -f "$FINAL/pid" ] || kill "$(cat "$FINAL/pid")" 2>/dev/null || true; kill "$(holder)"; rm -rf "${FINAL:?}" ;;
    *) sed -n '2,10p' "$0"; exit 2 ;;
esac
