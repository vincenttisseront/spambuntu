# Rôle « Boîtes » : plan et contrat entre les lots

Pile : Dovecot (IMAP, LMTP, Sieve, quotas), Postfix (réception depuis la passerelle, soumission 465/587), SOGo
(webmail, CalDAV, CardDAV). Paquets Ubuntu 26.04 LTS uniquement. Aucune limite d'utilisateurs, aucune licence tierce.
ActiveSync (sogo-activesync) n'est pas installé. Le nœud Boîtes est une VM distincte de la passerelle, avec sa propre
console.

Base : le nœud Boîtes est en Ubuntu 26.04 (SOGo a été retiré de la 24.04) ; la passerelle et le sandbox restent en 24.04.
`install.sh --role boxes` refuse un autre système. Le bundle de mise à jour est unique : le code commun (console, mises à
jour) doit fonctionner avec Python 3.12 et 3.14. Un nœud Boîtes installé en 24.04 se réinstalle (jamais publié).

Flux : Internet -> passerelle -> Boîtes (port 25, réservé à la passerelle). Sortant : client -> Boîtes (465/587,
authentifié) -> relayhost = passerelle, qui signe avec la clé DKIM active du domaine (page Authentification) puis remet aux
destinataires. Condition : l'IP du nœud Boîtes est dans les réseaux de confiance de la passerelle ; sans elle, ni relais ni signature.

Appairage avec la passerelle et supervision du nœud : [nœuds Boîtes](noeuds-boites.md). Il fait ces réglages des deux côtés.

Comptes d'Active Directory ou d'OpenLDAP, connexion unique : [annuaire](boites-annuaire.md). Force brute, journal des connexions, double authentification : [protection des accès](boites-acces.md).
Courrier interne filtré, comptes surveillés, messages retirés après livraison : [protection du courrier](protection-courrier.md).

Boîtes partagées, partages entre utilisateurs, listes de diffusion : [partage](boites-partage.md).

Reprise d'un serveur existant : [grommunio](migration-grommunio.md) ; [IMAP, Exchange, Microsoft 365, fichiers ICS et VCF](migration-imap.md). Outlook et Thunderbird : [logiciels de messagerie](outlook.md).

## Lots
1. Socle : rôle `boxes` (ISO, install.sh, paquets, pare-feu, TLS, unités systemd, Dovecot/Postfix).
2. Comptes : module `appliance/boxes/spambuntu_boxes.py` (comptes, alias, quotas) et sa ligne de commande.
3. SOGo : webmail, agendas, contacts.
4. Console du nœud Boîtes : comptes, alias, liaison avec la passerelle.
5. Mobiles : profil de configuration iPhone et QR code.
6. Sauvegarde et restauration.

## Contrat
- Rôle mémorisé dans `/etc/spambuntu/role` : `boxes`. Comptes, répertoires, commandes et unités : `manifest.d/50-boites.conf`.
  Migrations propres : `hooks/migrations-boxes/`.
- Configuration : `/etc/spambuntu/boxes.json` (root:spambuntu 0640)
  `{"hostname": "", "gateway": "", "domains": ["exemple.fr"], "accounts": [{"address": "a@exemple.fr", "name": "",
  "password_hash": "{ARGON2ID}...", "quota_mb": 2048, "enabled": true}], "aliases": [{"address": "x@exemple.fr",
  "targets": ["a@exemple.fr"]}]}`
- Commande `/usr/local/sbin/spambuntu-boxes` : `init [--no-reload]`, `apply [--from-request]`, `show` (sans les
  empreintes). Demande de la console : `/var/lib/spambuntu/boxes/user/boxes-request.json`, unité
  `spambuntu-boxes-apply.service`, état `boxes-status.json` (même principe que spambuntu_mail).
- Fichiers générés par `apply` :
  `/etc/dovecot/spambuntu/users` (passwd-file : `adresse:{HASH}::::::userdb_quota_storage_size=NM`),
  `/etc/postfix/spambuntu/{vmailbox_domains,vmailbox,virtual}` (format texthash),
  postconf `virtual_mailbox_domains`, `virtual_mailbox_maps`, `virtual_alias_maps`, `relayhost=[gateway]:25`, `myhostname`.
- Le lot 1 pose la configuration statique : `virtual_transport=lmtp:unix:private/dovecot-lmtp`, SASL par Dovecot,
  utilisateur `vmail`, messages dans `/var/vmail/<domaine>/<utilisateur>/`, passwd-file ci-dessus comme passdb/userdb,
  TLS dans `/etc/spambuntu/tls/`.

## Socle (lot 1)
- `boxes/configure.sh` pose `dovecot.conf` (remplace celui d'Ubuntu, sans `conf.d` : aucun compte système) et les réglages
  de `boxes/postfix/main.settings`. Réglages locaux de Dovecot : `/etc/dovecot/spambuntu/local.d/*.conf` (par exemple
  `listen = *` si IPv6 est désactivé dans le noyau). Ces fichiers sont reposés à chaque mise à jour, puis les services redémarrés
  (courte coupure, sessions du webmail fermées) ; un retour arrière remet ceux d'avant (`updater/spambuntu_snapshot.py`).
- `vmail` a le numéro 5000. Messages dans `/var/vmail/<domaine>/<utilisateur>/Maildir`, filtres dans `sieve/`.
- Certificat de messagerie : `/etc/spambuntu/tls/mail.crt` et `mail.key` (root, 0600), jamais écrasés.
- IMAP 143 et ManageSieve 4190 n'écoutent que sur 127.0.0.1 (pour SOGo) ; `X-Spam: Yes` classe dans `Junk`.
- Pare-feu : `spambuntu-boxes-firewall render|apply`, relancé à chaque changement de `boxes.json`. Port 25 fermé tant que
  `gateway` est vide. Le port 8443 se ferme quand la passerelle administre le nœud (`link/link.json`, voir [console unique](noeuds.md)).
- Cloisonnement local (`spambuntu-local`, comme sur la passerelle) : le compte de la console n'ouvre rien en local que le DNS. Le port 25
  local est de confiance : sans cela, une console détournée enverrait au nom de n'importe qui et la passerelle signerait. Il n'est ouvert qu'à root
  et à Postfix ; `/usr/sbin/sendmail` qu'à root, `vmail`, `spambuntu-partage` et `spambuntu-guard` (`authorized_submit_users`). Un autre programme du nœud qui
  doit envoyer un avis passe par root, ou par 465/587 avec un compte.
- Réponses d'absence et redirections Sieve : Dovecot les confie à `spambuntu-sieve-send` (`sendmail_path`), qui écarte une réponse dont l'en-tête From n'est pas une
  adresse du compte (journal : `journalctl -t spambuntu-sieve`).
- 465/587 : un compte n'envoie que depuis son adresse ou un alias (table `virtual`) dont il est destinataire ; avec le partage, aussi depuis les boîtes partagées et les
  adresses qu'on lui a déléguées, et l'en-tête From est contrôlé.

- Dovecot 2.4 : syntaxe incompatible avec 2.3 (`%{user | domain}`, `quota_storage_size`, `sieve_script`...). Un quota de
  compte est le champ `userdb_quota_storage_size` ; une livraison peut le dépasser une fois de 10 Mo (`quota_storage_grace`).
  `dovecot_storage_version` décrit le format sur disque : ne le changer que dans une migration.
- ISO : `tools/build-iso.sh --edition boites` (sur Ubuntu 26.04) ou `tools\make-iso.ps1 -Edition Boites` (Windows, Docker).

## Mises à jour
- Nœud appairé : il prend la version de la passerelle, par la liaison, sans passer par GitHub. À la demande (page Nœuds de la passerelle), ou de lui-même si vous le choisissez. Les
  sessions du webmail sont fermées et la messagerie s'arrête quelques secondes ; le courrier reçu entre-temps attend sur la passerelle.
- En secours, sur le nœud : `sudo systemctl start spambuntu-boxes-update.service`, et `/var/log/spambuntu/update.log` pour le détail.
- Si un service de messagerie, la console ou la liaison ne marche plus dans la nouvelle version, l'ancienne revient d'elle-même en deux à trois minutes, avec le motif dans la page Mises à jour de la passerelle.
  Comptes, messages et réglages ne changent pas. Une machine arrêtée en pleine installation revient à l'ancienne version au démarrage.
- Paquets Ubuntu : le nœud les installe lui-même. S'il ne joint pas les dépôts, rien ne change et le motif cite les paquets.
- Contrat et fichiers : [console unique](noeuds.md), partie « Mises à jour ». Programme : `updater/spambuntu_update_node.py`, classe `Boxes`.

## Webmail, agendas, contacts (lot 3)
- Adresse : `https://<nœud>/` (redirigé vers `/SOGo/`), 80 redirige vers 443. nginx utilise `mail.crt` et `mail.key` ; après un
  changement de certificat : `systemctl reload nginx dovecot postfix`.
- CalDAV et CardDAV : `https://<nœud>/SOGo/dav/<adresse>/` (`Calendar/personal/`, `Contacts/personal/`) ; `/.well-known/caldav` et
  `/.well-known/carddav` y mènent. Identifiant : l'adresse complète **en minuscules** (IMAP accepte les majuscules, pas SOGo).
- `boxes/spambuntu_boxes_sogo.py init` (unité `spambuntu-boxes-sogo.service`, exigée par `sogo.service`, donc rejouée avant
  chaque démarrage de SOGo) : génère `/etc/sogo/sogo.conf`, crée le rôle, la base et les tables avec un seul processus SOGo,
  puis copie les comptes. Rien n'est créé pendant l'installation depuis l'ISO : PostgreSQL n'y tourne pas.
- Comptes : `spambuntu-boxes apply` termine par `sync`, qui remplace en une transaction la table `spambuntu_users` (comptes actifs
  seulement ; elle appartient à `postgres`, SOGo ne peut que la lire) et vide le cache : un compte désactivé perd aussitôt sa
  session. Si PostgreSQL ne répond pas, l'application échoue et tout revient à l'état précédent.
- Un alias qui ne mène qu'à un compte devient une identité d'envoi du webmail ; un alias partagé, non.
- Mot de passe de la base : `/etc/spambuntu/sogo-db.password` (root 0600). `sogo.conf` et le rôle PostgreSQL en découlent.
- Cache : `spambuntu-boxes-cache.service` (memcached sur un socket réservé à `sogo`) remplace le `memcached.service` d'Ubuntu.
- Envoi depuis le webmail : port 587 local avec le compte de l'utilisateur, donc même contrôle d'expéditeur que les clients.
- Filtres et réponse d'absence (avec dates) : ManageSieve local, script `~/sieve/sogo.sieve`. Un script activé par un autre
  logiciel est remplacé quand l'utilisateur enregistre ses préférences dans le webmail.
- Erreur « module is not defined » dans la page Courrier : le paquet `sogo-common` d'Ubuntu livre la version « node » de `punycode.js`. Elle n'empêchait rien (la
  fonction était déjà définie) ; nginx en retire la dernière ligne. La page Préférences s'ouvre à `…/Preferences`, sans `/view` : cette autre adresse
  répond 501 et reste blanche.
- Sessions inactives fermées après 12 heures ; 10 échecs de connexion bloquent le compte 5 minutes dans le webmail.
- Nombre de processus : `PREFORK=` dans `/etc/default/sogo` (10 par défaut ; une requête à la fois par processus).
- Limites connues : une invitation adressée à un collègue qui n'a encore jamais ouvert son agenda n'y est pas inscrite ; pas
  de rappels par courriel ni de changement de mot de passe dans le webmail ; supprimer un
  compte ne supprime ni ses messages ni ses agendas, mais efface les partages donnés et reçus (voir « Adresse réutilisée »).

## Adresse réutilisée
- Supprimer un compte laisse son courrier et ses agendas sur le nœud. Recréer l'adresse est refusé tant que l'administrateur n'a pas dit à qui elle va : dans le
  formulaire du compte, ou par `spambuntu-boxes-holder decide ADRESSE --same | --other` (à faire aussi avant un import qui recréerait le compte).
- `--same` : la personne retrouve tout ; la décision vaut une heure. `--other` : messages, filtres et retraits passent dans
  `/var/vmail/.comptes-supprimes/<domaine>-<nom>-<date>/boite`, avec une copie des agendas et contacts (`agendas-contacts.json`) ; l'agenda, le profil et les partages reçus
  sont ôtés du webmail. Ce dossier (root seul) n'est **pas** dans les sauvegardes et n'est jamais effacé tout seul : à vous de le supprimer.
- `/etc/spambuntu/holders.json` (`boxes/spambuntu_boxes_holders.py`, écrit par `spambuntu-boxes apply`, sauvegardé) donne un identifiant à chaque titulaire : tiré au hasard
  pour un compte de la console, celui de l'entrée pour un compte de l'annuaire, dont la réattribution garde ses propres règles ([annuaire](boites-annuaire.md)).
- Mise à l'écart : les messages sont renommés (jamais copiés ni écrasés) dans `/var/vmail/.comptes-supprimes`, écrits sur le disque avant que l'agenda ne soit retiré. Interrompue, l'adresse reste « à décider » :
  relancez la même commande. `/var/vmail` appartient à `vmail` : aucun lien n'y est suivi, et un lien à la place d'une boîte est signalé. Un programme qui agirait déjà sous ce compte ne lit pas ce dossier, mais pourrait
  le renommer ; l'opération suivante refuserait un dossier qui n'est pas à root.
- Limite : ce qui s'est passé avant l'installation de ce registre n'est pas connu. Les comptes déjà là sont réputés n'avoir jamais changé de mains.

## Sauvegarde et restauration (lot 6)
- `spambuntu-boxes-backup create | list | verify [SAUVEGARDE] | restore SAUVEGARDE [--yes]` (root ; `boxes/spambuntu_boxes_backup.py`).
  SAUVEGARDE est un nom donné par `list` ou le chemin d'un dossier. `spambuntu-boxes-backup.timer` lance `create` chaque nuit vers 2 h 30.
- Réglages : `/etc/spambuntu/backup.conf` (`destination`, `keep` = 7, `mount_point`). La destination par défaut,
  `/var/backups/spambuntu-boites`, ne protège pas d'une panne de disque : utiliser un partage monté par `/etc/fstab` et renseigner
  `mount_point` (la sauvegarde échoue s'il n'est pas monté). Partage SMB : options `uid=0,gid=0,file_mode=0600,dir_mode=0700`,
  sinon elle est refusée. Un dossier de destination par nœud.
- **Chiffrement** : désactivé tant qu'aucune clé de secours n'est confirmée (page « Sauvegardes », ou `spambuntu-boxes-backup key create` puis
  `key confirm`). La clé s'affiche une fois ; il faut en recopier la fin pour l'activer. **Conservez-la hors du nœud : si le nœud est détruit et
  que vous n'avez plus la clé, toutes les sauvegardes chiffrées sont perdues, sans recours.** `key show` la réaffiche en root tant que le nœud vit.
- Format chiffré : `sogo.dump.age` et `fichiers.tar.gz.age` (paquet Ubuntu `age`), `manifest.json` lisible (date, machine, tailles) et
  `manifest.mac`, sceau HMAC-SHA256 tiré de la clé de secours. Rien n'est écrit en clair sur la destination. Le sceau et les empreintes sont
  contrôlés avant toute restauration : une sauvegarde modifiée, fabriquée ou renommée est refusée. À la main : `age -d -i cle fichiers.tar.gz.age | tar tz`.
- La clé reste sur le nœud (`/etc/spambuntu/secrets/backup.key`, root) pour sauvegarder et restaurer sans personne ; elle n'entre jamais dans une
  sauvegarde. Le chiffrement protège donc la destination, pas un nœud dont root est compromis. Après `key create` + `key confirm`, l'ancienne clé est
  gardée (`backup-ancienne-<id>.key`) ; la console crée la première clé mais ne remplace jamais une clé en service ; l'administrateur garde aussi sa copie tant qu'il reste des sauvegardes faites avec elle.
- Une fois le chiffrement actif, une sauvegarde en clair reste lisible mais demande `--accept-clear` (ou la case de la console) : rien ne prouve son
  origine. Celles déjà faites restent en clair sur la destination jusqu'à ce que la rétention les retire.
- Contenu d'une sauvegarde en clair (dossier `boites-<date UTC>/`, 0700, fichiers 0600) : `sogo.dump` (`pg_dump -Fc`), `fichiers.tar.gz`
  (`/etc/spambuntu/`, `/var/vmail/`, `/etc/dovecot/spambuntu/local.d/`, `/etc/default/sogo`) et `manifest.json` (tailles, SHA-256).
  Tout le reste est régénéré. Sans clé de secours, elle n'est PAS chiffrée et contient empreintes et clés privées : protéger la destination.
- Chaque sauvegarde est complète (pas d'incrémental) : prévoir `keep` fois la taille des messages compressés. La messagerie reste
  en service ; les dossiers sont relus jusqu'à ce qu'aucun message n'ait bougé. `create` relit l'archive avant de la valider ; la
  rétention ne s'applique qu'après un succès et `create` s'arrête s'il reste moins de 512 Mo sur la destination.
- Un message est identifié par son dossier ET son nom : une copie Dovecot porte le même nom dans un autre dossier.
- Un lien dans `/etc/spambuntu` (certificat de certbot) est sauvegardé comme un fichier : le refaire après une restauration.
- `restore` arrête la console, SOGo, Postfix et Dovecot, extrait et contrôle tout, puis remplace les données par renommage,
  relance `spambuntu-boxes-sogo`, `pg_restore --clean --if-exists` (une transaction), `spambuntu-boxes apply` et les services. Un échec
  remet l'état précédent. Après un succès, les anciennes données restent dans des dossiers `*avant-restauration-<date>` et dans
  `/var/lib/spambuntu/backups/` (chemins affichés) : il faut donc la place des deux jeux, et les supprimer ensuite.
- Machine neuve : installer la même version avec l'ISO Boîtes, monter le partage, puis `restore <chemin>` (sauvegarde chiffrée : la clé de secours est
  demandée au clavier, ou `--key-file FICHIER` ; elle devient celle de la machine). Le mot de passe de la console
  redevient celui de la sauvegarde. Adresse IP et nom de la machine ne sont pas restaurés, ni la file d'attente de Postfix.
- Archive hostile : seuls les chemins des quatre racines sont admis ; doublons, liens physiques, périphériques et liens sortant de
  la boîte sont refusés ; propriétaires et droits viennent de listes fermées ; la clé des mises à jour et celle du journal d'audit
  de la machine sont conservées (le journal d'audit lui-même n'est pas sauvegardé). Le
  manifeste d'une sauvegarde en clair détecte un dommage, pas une falsification : la base et la configuration sont restaurées avec les droits de
  `postgres` et de root. Ne restaurer en clair que ses propres sauvegardes.
- Console : le tableau de bord lit `/var/lib/spambuntu/boxes/backup-status.json` (écrit par root) ; alerte après 48 heures.

### Restaurer une boîte, un dossier, un message, des agendas ou des contacts
- Page « Sauvegardes » (droit « Mettre à jour, sauvegarder, redémarrer »), ou en ligne de commande :
  `browse SAUVEGARDE [--account A [--folder F] [--search TEXTE]]` donne les repères des messages, puis
  `extract SAUVEGARDE --account A [--only mail|calendars|contacts] [--folder F] [--message REPÈRE]`. La messagerie reste en service.
- Rien de ce qui existe n'est remplacé ni supprimé. Un message encore présent n'est pas ajouté deux fois ; s'il a été déplacé, il reste où il est (sauf dans
  Trash ou Junk, ou s'il est demandé par son repère). `--apart` range tout dans « Restauration JJ-MM-AAAA ». Relancer n'ajoute rien.
- Agendas et contacts : ce qui manque est remis ; ce qui a changé depuis reste tel quel, sauf `--replace`.
- **Adresse qui a changé de titulaire** depuis la sauvegarde (compte de l'annuaire ou de la console) : la restauration est refusée, car ce courrier est celui de quelqu'un
  d'autre. `--other-holder`, ou la case de la console, donne votre accord ; il est inscrit au journal d'audit. Une sauvegarde plus ancienne que le registre des titulaires est
  acceptée si le compte y figurait et que rien n'indique un changement depuis.
- Compte supprimé : `--recreate` le recrée avec son mot de passe, son nom et son quota d'alors. Ses alias sont à refaire. Dans la console, il faut en plus le droit
  « Gérer les boîtes aux lettres et leurs mots de passe ».
- La base sauvegardée est ouverte à part, sous un rôle PostgreSQL provisoire sans aucun droit ailleurs : une copie fabriquée ne peut rien exécuter sur le nœud.
- Non repris par cette voie (une restauration complète les reprend) : étiquettes de couleur des messages, filtres et réponse d'absence, préférences du
  webmail, partages d'agenda.
- Quota : si les messages remis ne tiennent pas, rien n'est écrit (une boîte pleine ne reçoit plus rien).
- La sauvegarde est relue en entier à chaque restauration (empreinte contrôlée avant de remettre quoi que ce soit) : la durée dépend de sa taille.
- Parcourir s'appuie sur une liste (`/var/lib/spambuntu/boxes/restore/`, root : compte, dossier, date, expéditeur, objet) écrite pendant la sauvegarde et
  supprimée avec elle ; « Lire le contenu » la refait. Chaque consultation d'un compte depuis la console est inscrite au journal d'audit.
- La console dépose sa demande par `spambuntu-boxes-backup console` (JSON validé en root) ; `spambuntu-boxes-restore.service` l'exécute.

## Console (lot 4)
- Une fois le nœud appairé, ces pages s'ouvrent dans la console de la passerelle, sous `/boites/<nœud>` ([console unique](noeuds.md)). Celle du nœud sert de
  secours : son tableau de bord renvoie vers la passerelle.
- `webui/boites.py` (blueprint `boites`, gabarits `boites_*.html`) sert les deux consoles. Tout accès passe par le nœud de la requête (`webui/boites_noeud.py`) : `Local`
  ici, `Remote` sur la passerelle. Sur le nœud, elles s'ajoutent aux pages communes de `BOXES_PAGES` (app.py) : Administrateurs (rôles, double authentification, règles d'accès), Journal d'audit, Mon compte, Mises à jour.
  Les autres pages de la passerelle n'y sont pas chargées. Partage et listes, annuaire, connexion unique, protection du courrier et des accès, Outlook, reprise IMAP et sauvegardes n'existent encore que sur la console du nœud :
  ouvrez-la depuis la page du nœud, « Console du nœud ». Une nouvelle page du nœud va dans ce blueprint : [comment faire](developpement.md#une-page-du-nœud-boîtes-des-deux-côtés).
- Connexion **à la console** par annuaire LDAP, jetons d'API, alertes et export SIEM n'existent pas sur ce nœud ; son état est transmis à la passerelle s'il est appairé.
- Chaque modification est inscrite au journal d'audit : adresse du compte, de l'alias ou nom du domaine, jamais de mot de passe ni d'empreinte.
- Un ordre de la passerelle prend les deux mêmes verrous (`user/console.lock`, puis `apply.lock`) et fait d'abord appliquer une demande de cette console restée en attente.
- Toute modification est une modification nommée (`boxes/spambuntu_boxes_edit.py`), appliquée par `Local.edit` : verrou, demande en attente ou configuration installée, validation, dépôt en
  0600, démarrage de l'unité. Une configuration illisible bloque les modifications (elle n'est jamais prise pour vide).
- systemd ignore un démarrage demandé pendant que l'unité tourne : `apply --from-request` recommence donc tant qu'une
  nouvelle demande est arrivée (pendant 60 s au plus). Il reste un très court instant entre la dernière vérification et
  la fin de l'unité : la console propose de relancer l'application au bout de 20 secondes.

## Mobiles (lot 5)
- `webui/mobiles.py` ; page `/comptes/<adresse>/mobile` (session exigée) : QR code, lien et réglages Android.
- `/mobile/<jeton>` est la SEULE page du nœud servie sans session (hors connexion et sonde), et la seule que nginx transmet à la console : le lien utilise
  le port 443, même quand le 8443 est fermé. Ni en-tête, ni paramètre, ni corps ne passent ; une demande par seconde et par adresse. Jeton signé avec la clé de la
  console, valable 15 minutes, qui ne porte que l'adresse. Compte supprimé ou désactivé, nom d'hôte vide, configuration
  illisible, jeton faux ou expiré : même réponse 403. Le lien peut être ouvert plusieurs fois ; le journal
  d'accès de la console le masque. Il ne donne que l'adresse, le nom affiché, le nom du serveur et les ports.
- Le profil suppose IMAP 993, envoi 465 et SOGo sur `https://<nom d'hôte>/SOGo/dav/<adresse>/` (port 443, lot 3). Il n'est pas
  signé (iOS affiche « Non signé ») et ne contient ni mot de passe ni certificat.
- Certificat : l'auto-signé de l'installation (10 ans, sans usage « serverAuth ») ne remplit pas les exigences d'iOS
  (825 jours au plus), même approuvé à la main. La page avertit tant que `mail.crt` n'est pas reconnu par
  les autorités de la machine pour ce nom d'hôte. Une autorité privée ajoutée à la machine doit aussi l'être au téléphone.
- Le téléphone doit joindre les ports 443 (profil, agendas, contacts), 993 et 465.
- QR code : `webui/qrsvg.py`, comme la double authentification (paquet `python3-qrcode`), SVG sans style ni script.
