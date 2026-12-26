#!/bin/bash
# Exécuté DANS la machine virtuelle de « vm.sh gateway|boxes --depuis ARCHIVE ». Démarrage 1 : une version publiée, réglée comme chez quelqu'un, passe à
# la version du dépôt par le programme de mise à jour de l'ANCIENNE version, demandé comme le fait la console. Démarrage 2 : tout repart seul, puis
# retour à l'ancienne version.
[ -f /etc/systemd/system/vm-essai.service ] || { echo "à lancer seulement dans la machine virtuelle : ce script l'éteint" >&2; exit 1; }
ROLE="$1"; bad=0; ko() { echo "ÉCHEC $*"; bad=$((bad + 1)); }
echo; echo "=== DEBUT ($(uptime -p))"
for _ in $(seq 120); do [ "$(systemctl list-jobs --no-legend | grep -vc 'vm-essai\|graphical\|systemd-update-utmp-runlevel')" -gt 0 ] || break; sleep 5; done
journalctl -b --no-pager -o cat | grep -i "ordering cycle\|to break ordering" && ko "cycle de démarrage"
version() { cat /opt/spambuntu/current/VERSION; }
etat() { python3 -c 'import json, sys; print(json.load(open("/var/lib/spambuntu/update/status.json")).get(sys.argv[1]))' "$1" 2>/dev/null; }
if [ "$ROLE" = boxes ]; then SERVICES="spambuntu-webui postfix dovecot sogo nginx postgresql"; else SERVICES="spambuntu-webui rspamd postfix redis-server"; fi
services() {   # $1 : quand
    for u in $SERVICES; do systemctl is-active --quiet "$u" || ko "$1 : $u est $(systemctl is-active "$u")"; done
    systemctl --failed --no-legend --plain | grep -v systemd-networkd-wait-online && ko "$1 : unités en échec"
    curl -sk -o /dev/null -w "$1, console : %{http_code}\n" https://127.0.0.1:8443/login | tee /tmp/code; grep -q 200 /tmp/code || ko "$1 : console"
    [ "$ROLE" != boxes ] || python3 - <<'PY' || ko "$1 : boîte de Jean"
import imaplib, ssl
c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
b = imaplib.IMAP4_SSL("127.0.0.1", 993, ssl_context=c, timeout=120); b.login("jean@boites.test", "motdepasse-de-jean")
n = int(b.select("INBOX")[1][0]); print("Jean se connecte,", n, "message"); assert n == 1
PY
}
reglages() { python3 -c '
import json, sys
c = json.load(open(sys.argv[1])); print(sorted(c.get("domains", []), key=str), c.get("gateway"), len(c.get("accounts", [])))' "$1"; }
CONF=/etc/spambuntu/mail.json; [ "$ROLE" != boxes ] || CONF=/etc/spambuntu/boxes.json
if [ ! -f /bench/etape ]; then
    echo "version de départ : $(version)"; version > /bench/ancienne
    if [ "$ROLE" = boxes ]; then
        python3 - <<'PY' || ko "réglages de départ"
import sys
sys.path.insert(0, "/opt/spambuntu/current/boxes")
import spambuntu_boxes as b
c = b.load_config()
c.update(hostname="mail.boites.test", domains=["boites.test"], gateway="10.0.2.2")
c["accounts"] = [{"address": "jean@boites.test", "name": "Jean", "quota_mb": 500, "enabled": True, "password_hash": b.hash_password("motdepasse-de-jean")}]
b.write_atomic(b.CONF_PATH, b.dump_config(b.validate(c)), 0o640, "spambuntu")
PY
        spambuntu-boxes apply || ko "application de départ"
        printf 'From: a@b.test\nTo: jean@boites.test\nSubject: avant\n\nbonjour\n' | /usr/lib/dovecot/dovecot-lda -d jean@boites.test || ko "message de départ"
    else
        python3 - <<'PY' || ko "réglages de départ"
import json, sys
sys.path.insert(0, "/opt/spambuntu/current/mail")
import spambuntu_mail as m
c = m.load_config(); c["domains"] = [{"name": "boites.test", "relay": "10.77.0.2"}]
m.write_config(m.CONF_PATH, json.dumps(m.validate(c), indent=2) + "\n")
PY
        spambuntu-mail apply || ko "application de départ"
    fi
    reglages "$CONF" | tee /bench/reglages
    services "avant"
    setsid python3 /bench/fakegithub.py > /bench/fakegithub.out 2>&1 < /dev/null & sleep 5
    nft insert rule inet spambuntu_local tcp_local tcp dport 8099 accept 2>/dev/null
    runuser -u spambuntu -- /usr/local/sbin/spambuntu-update check || ko "recherche"
    runuser -u spambuntu -- python3 -I -c 'import sys
sys.path.insert(0, "/opt/spambuntu/current/updater")
import spambuntu_update as u
c = u.Config.load(); u.write_json_atomic(c.user_dir / "apply-request.json", {"version": u.read_check(c)["latest"]["version"]})' || ko "demande"
    runuser -u spambuntu -- sudo -n /usr/bin/systemctl start --no-block spambuntu-update-apply.service || ko "droit de la console"
    for _ in $(seq 480); do sleep 5; case "$(etat state)" in success|failed|rolled_back) break;; esac; done
    echo "$(etat state) : $(etat message)"; [ "$(etat state)" = success ] || { ko "mise à jour"; tail -60 /var/log/spambuntu/update.log; }
    sleep 30; echo "version : $(version)"; [ "$(version)" != "$(cat /bench/ancienne)" ] || ko "version inchangée"
    grep -i "avertissement\|erreur" /var/log/spambuntu/update.log
    reglages "$CONF" > /tmp/r; diff /bench/reglages /tmp/r || ko "réglages perdus"
    services "après"
    python3 -c 'import argon2' || [ "$ROLE" = boxes ] || ko "python3-argon2 absent"
    echo "UNITES $(find /etc/systemd/system -path '*wants*' -name '*spambuntu*' -printf '%f ' | tr ' ' '\n' | sort | tr '\n' ' ')"
    rm -f /etc/cloud/cloud-init.disabled        # la nouvelle version doit démarrer avec cloud-init
    touch /bench/etape; echo "=== FIN $bad"; sync; systemctl poweroff --no-block; exit 0
fi
echo "version au second démarrage : $(version)"; [ "$(version)" != "$(cat /bench/ancienne)" ] || ko "version revenue seule"
services "second démarrage"
[ "$ROLE" = boxes ] || echo '{"domains": ["boites.test"], "address": ""}' | spambuntu-nodes pair | cut -c1-30
timeout 1500 spambuntu-update rollback || { ko "retour arrière"; tail -40 /var/log/spambuntu/update.log; }
sleep 30; echo "après le retour : $(version)"; [ "$(version)" = "$(cat /bench/ancienne)" ] || ko "retour non fait"
reglages "$CONF" > /tmp/r; diff /bench/reglages /tmp/r || ko "réglages perdus au retour"
services "retour"
echo "=== FIN $bad"
sync; systemctl poweroff --no-block
