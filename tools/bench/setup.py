"""Réglages de départ du banc : domaine exemple.fr relayé vers le serveur final, mot de passe de console connu."""
import json, subprocess

conf = "/etc/spambuntu/mail.json"
data = json.load(open(conf))
data.update(domains=[{"name": "exemple.fr", "relay": "127.0.0.1:2525"}], hostname="passerelle.exemple.test")
json.dump(data, open(conf, "w"))
subprocess.run(["spambuntu-mail", "apply"], check=True)
import sys
sys.path.insert(0, "/usr/lib/python3/dist-packages")
from werkzeug.security import generate_password_hash
p = "/etc/spambuntu/webui.json"
c = json.load(open(p))
c["password_hash"] = generate_password_hash("banc-essai-2026")
json.dump(c, open(p, "w"))
subprocess.run(["systemctl", "restart", "spambuntu-webui"], check=False)
