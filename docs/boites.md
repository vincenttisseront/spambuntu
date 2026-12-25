# Rôle « Boîtes » : plan et contrat entre les lots

Pile : Dovecot (IMAP, LMTP, Sieve, quotas), Postfix (réception depuis la passerelle, soumission 465/587), SOGo
(webmail, CalDAV, CardDAV). Paquets Ubuntu 24.04 uniquement. Aucune limite d'utilisateurs, aucune licence tierce.
ActiveSync (sogo-activesync) n'est pas installé. Le nœud Boîtes est une VM distincte de la passerelle, avec sa propre
console (pilotage depuis la passerelle : plus tard).

Flux : Internet -> passerelle -> Boîtes (port 25, réservé à la passerelle). Sortant : client -> Boîtes (465/587,
authentifié) -> relayhost = passerelle (qui signe DKIM). L'IP du nœud Boîtes est un réseau de confiance de la passerelle.

## Lots
1. Socle : rôle `boxes` (ISO, install.sh, paquets, pare-feu, TLS, unités systemd, Dovecot/Postfix).
2. Comptes : module `appliance/boxes/spambuntu_boxes.py` (comptes, alias, quotas) et sa ligne de commande.
3. SOGo : webmail, agendas, contacts.
4. Console du nœud Boîtes : comptes, alias, liaison avec la passerelle.
5. Mobiles : profil de configuration iPhone et QR code.
6. Sauvegarde et restauration.

## Contrat
- Rôle mémorisé dans `/etc/spambuntu/role` : `boxes`. Migrations propres : `hooks/migrations-boxes/`.
- Configuration : `/etc/spambuntu/boxes.json` (root:spambuntu 0640)
  `{"hostname": "", "gateway": "", "domains": ["exemple.fr"], "accounts": [{"address": "a@exemple.fr", "name": "",
  "password_hash": "{ARGON2ID}...", "quota_mb": 2048, "enabled": true}], "aliases": [{"address": "x@exemple.fr",
  "targets": ["a@exemple.fr"]}]}`
- Commande `/usr/local/sbin/spambuntu-boxes` : `init [--no-reload]`, `apply [--from-request]`, `show` (sans les
  empreintes). Demande de la console : `/var/lib/spambuntu/boxes/user/boxes-request.json`, unité
  `spambuntu-boxes-apply.service`, état `boxes-status.json` (même principe que spambuntu_mail).
- Fichiers générés par `apply` :
  `/etc/dovecot/spambuntu/users` (passwd-file : `adresse:{HASH}::::::userdb_quota_rule=*:storage=NM`),
  `/etc/postfix/spambuntu/{vmailbox_domains,vmailbox,virtual}` (format texthash),
  postconf `virtual_mailbox_domains`, `virtual_mailbox_maps`, `virtual_alias_maps`, `relayhost=[gateway]:25`, `myhostname`.
- Le lot 1 pose la configuration statique : `virtual_transport=lmtp:unix:private/dovecot-lmtp`, SASL par Dovecot,
  utilisateur `vmail`, messages dans `/var/vmail/<domaine>/<utilisateur>/`, passwd-file ci-dessus comme passdb/userdb,
  TLS dans `/etc/spambuntu/tls/`.

## Socle (lot 1)
- `boxes/configure.sh` pose `dovecot.conf` (remplace celui d'Ubuntu, sans `conf.d` : aucun compte système) et les réglages
  de `boxes/postfix/main.settings`. Réglages locaux de Dovecot : `/etc/dovecot/spambuntu/local.d/*.conf` (par exemple
  `listen = *` si IPv6 est désactivé dans le noyau). Toute modification de ces fichiers exige une migration
  (`hooks/migrations-boxes/README.md`).
- `vmail` a le numéro 5000. Messages dans `/var/vmail/<domaine>/<utilisateur>/Maildir`, filtres dans `sieve/`.
- Certificat de messagerie : `/etc/spambuntu/tls/mail.crt` et `mail.key` (root, 0600), jamais écrasés.
- IMAP 143 et ManageSieve 4190 n'écoutent que sur 127.0.0.1 (pour SOGo) ; `X-Spam: Yes` classe dans `Junk`.
- Pare-feu : `spambuntu-boxes-firewall render|apply`, relancé à chaque changement de `boxes.json`. Port 25 fermé tant que
  `gateway` est vide.
- 465/587 : un compte n'envoie que depuis son adresse ou un alias (table `virtual`) dont il est destinataire.

## Console (lot 4)
- `webui/boites.py` (blueprint `boites`, gabarits `boites_*.html`) n'est chargé que si le rôle vaut `boxes`. Les pages de
  la passerelle y répondent 404 : une nouvelle page du nœud va dans ce blueprint, qui exige une session.
- Toute modification passe par `change(edit)` : verrou, demande en attente ou configuration installée, validation, dépôt en
  0600, démarrage de l'unité. Une configuration illisible bloque les modifications (elle n'est jamais prise pour vide).
- systemd ignore un démarrage demandé pendant que l'unité tourne : `apply --from-request` recommence donc tant qu'une
  nouvelle demande est arrivée (pendant 60 s au plus). Il reste un très court instant entre la dernière vérification et
  la fin de l'unité : la console propose de relancer l'application au bout de 20 secondes.

## Mobiles (lot 5)
- `webui/mobiles.py` ; page `/comptes/<adresse>/mobile` (session exigée) : QR code, lien et réglages Android.
- `/mobile/<jeton>` est la SEULE page du nœud servie sans session (hors connexion et sonde). Jeton signé avec la clé de la
  console, valable 15 minutes, qui ne porte que l'adresse. Compte supprimé ou désactivé, nom d'hôte vide, configuration
  illisible, jeton faux ou expiré : même réponse 403. Le lien peut être ouvert plusieurs fois et figure dans le journal
  d'accès de la console ; il ne donne que l'adresse, le nom affiché, le nom du serveur et les ports.
- Le profil suppose IMAP 993, envoi 465 et SOGo sur `https://<nom d'hôte>/SOGo/dav/<adresse>/` (port 443, lot 3). Il n'est pas
  signé (iOS affiche « Non signé ») et ne contient ni mot de passe ni certificat.
- Certificat : l'auto-signé de l'installation (10 ans, sans usage « serverAuth ») ne remplit pas les exigences d'iOS
  (825 jours au plus), même approuvé à la main. La page avertit tant que `mail.crt` ou `console.crt` n'est pas reconnu par
  les autorités de la machine pour ce nom d'hôte. Une autorité privée ajoutée à la machine doit aussi l'être au téléphone.
- Le téléphone doit joindre la console (port 8443) pour télécharger le profil, puis 993, 465 et 443.
- QR code : paquet `python3-segno`, SVG sans style ni script.
