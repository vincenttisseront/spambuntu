# Changelog

Le contenu de la section d'une version est publié comme notes de release et affiché dans la
console web de l'appliance au moment de proposer la mise à jour.

## [0.6.0] - 2026-12-27

### Passerelle de secours
- **Second MX** : une seconde passerelle, appairée avec un code (page « Passerelle de secours »), recopie domaines, règles, listes et réglages de la principale, filtre de la
  même façon et livre directement à vos serveurs. Si la principale s'arrête, elle prend le relais ; si vos serveurs s'arrêtent aussi, elle garde le courrier 14 jours (réglable).
- Elle refuse les mêmes destinataires inconnus, ne relaie pour personne et n'a aucun réseau de confiance. Un réglage changé sur elle est remis à la minute suivante.
- Alerte quand elle prend le relais, quand elle ne répond plus ou quand elle ne joint pas un serveur ; ses derniers messages et sa quarantaine se consultent depuis la principale.
- La page donne les enregistrements MX à publier et les contrôle. La rupture remet les réglages d'avant, ou garde ceux de la principale pour la remplacer (voir `docs/passerelle-de-secours.md`).
- Un serveur de messagerie qui refuse la seconde passerelle fait différer le courrier au lieu de le rejeter, avec une alerte des deux côtés ; des réglages qui ne sont plus confirmés par la principale sont signalés.

### Console
- **Texte plus compact** : toute la console est 17 % plus petite, et suit toujours la taille de police réglée dans votre navigateur.
- **Réglages en assistant** : les formulaires se remplissent étape par étape, avec une case par information, une vérification à chaque étape
  et un récapitulatif avant l'enregistrement. Les domaines, les personnes à protéger et les réseaux s'ajoutent ligne par ligne.

### Réseau
- **Adresses, passerelle et DNS réglés dans la console** : page « Réseau » de la passerelle et de chaque nœud Boîtes, pour leur propre machine. IPv4 par DHCP ou fixe, IPv6 automatique, fixe ou désactivé.
- **Impossible de s'enfermer dehors** : un changement est à l'essai pendant 5 minutes. Sans confirmation depuis la nouvelle adresse, l'ancien réglage revient, même si la console ou la machine s'arrête.
- Avant d'appliquer, la page dit ce qui dépend de l'adresse (nœuds appairés, sandbox, passerelle de secours, réseaux de confiance, DNS, certificats) et quoi refaire. Une configuration écrite à la main n'est
  remplacée qu'avec votre accord. Voir `docs/reseau.md`.

### Protection du courrier d'un nœud Boîtes
- **Courrier interne filtré** : les messages entre deux boîtes du nœud passent par la passerelle appairée, qui arrête programmes malveillants et hameçonnage
  envoyés par un compte piraté. Des règles propres au courrier interne évitent de le traiter comme un message d'Internet. Passerelle arrêtée : il attend, rien n'est
  perdu, et l'administrateur est prévenu. Activé par un nouvel appairage ; sur un nœud déjà appairé, activez-le dans la page Protection.
- **Retrait après livraison** : un message reconnu dangereux trop tard est retiré des boîtes du nœud, sur votre décision ou, si vous l'activez, dès le verdict du
  sandbox ou d'un lien ouvert. Il est mis de côté, jamais détruit, et peut être remis à sa place. Un expéditeur ne peut pas faire retirer le message d'un autre.
- **Comptes surveillés** : envois en nombre inhabituels, adresses refusées en série, filtres qui expédient ou cachent le courrier. Le nœud alerte ; si vous l'activez, il met aussi
  les envois du compte en attente. Un envoi en nombre légitime s'annonce dans la même page. Désactivé au départ.
- Correction : sur un nœud appairé, une redirection vers l'extérieur d'un message venu de l'extérieur était refusée, et son auteur recevait un avis de non-remise.
- Règles : les en-têtes ajoutés par la réécriture n'étaient pas posés quand la règle appliquée n'expliquait pas sa décision.

### Protection
- **IBAN des correspondants** : la passerelle retient, sous forme d'empreintes, les IBAN que chaque correspondant a envoyés (texte, PDF, Word, Excel).
  Un IBAN différent, ou envoyé par une adresse qui imite un correspondant, est signalé : journal, bannière ou quarantaine, à choisir dans
  Analyse IA, « IBAN et échanges détournés ». Vous confirmez un IBAN en saisissant celui que le correspondant vous a dicté.
- **Échanges détournés** : une réponse dans un échange connu, depuis un domaine ressemblant ou sous le nom d'un participant, est signalée de la même façon.
- **Messages retenus expliqués en clair** : la fiche d'un message, le portail et le résumé disent pourquoi en phrases. Le destinataire lit une raison
  générale, sans détail utile à un attaquant ; le texte rédigé par l'IA ne lui est plus montré.
- **Rejeu d'une règle sur 30 jours** : avant d'enregistrer une règle entrante, voyez quels messages récents auraient eu un autre sort. La page dit quelles
  conditions ne peuvent pas être rejouées, faute de données conservées (objet, texte, pièces jointes, liens…).
- **Assistant DMARC** (Authentification) : il accompagne chaque domaine de `p=none` à `quarantine` puis `reject` d'après les rapports reçus, dit ce qui bloque, comment corriger chaque
  service d'envoi, et donne l'enregistrement à publier. Un faux rapport ne peut pas faire avancer une étape. Le contrôle DNS ne propose plus `pct`, retiré de la norme en 2026 (RFC 9989), et attend 28 jours
  de rapports au lieu de 14.
- Passerelle déjà en mode actif : les nouveaux contrôles d'imitation restent au journal tant que vous n'avez pas choisi leur effet.
- La règle fournie `policy_fraud` s'ajoute à vos règles ; elle n'a d'effet que si vous choisissez la quarantaine.
- Un nouvel IBAN est désormais signalé pendant 30 jours au lieu de 7, et n'est retenu que d'un message authentifié et livré sans marquage.
- Correction : l'effacement de la base des expéditeurs figure dans le journal d'audit, et le service en tient compte sans redémarrage.

### Archivage du courrier (désactivé par défaut)
- **Copie chiffrée de chaque message accepté**, reçu ou envoyé, dans une chaîne d'empreintes qui révèle une copie modifiée, retirée ou ajoutée. Périmètre,
  personnes exclues, durée de conservation et place se règlent dans la page « Archivage ». Horodatage par un tiers (RFC 3161) en option.
- **Le courrier passe toujours** : archive en panne ou pleine, les messages sont livrés sans copie, la page et une alerte disent lesquels.
- **Consultation réservée** à un nouveau droit, que même le rôle Administrateur n'a pas d'office (nouveau rôle « Archiviste ») : motif obligatoire, chaque
  recherche, lecture et export au journal d'audit. Export vérifiable sans l'appliance. Gels juridiques.
- Aucune conformité légale n'est revendiquée : `docs/archivage.md` dit ce que l'archive prouve, ce qu'elle ne prouve pas, et ce que votre organisation doit traiter (RGPD).
- Sauvegarde : ajoutez « Clés de l'archive » à vos sauvegardes manuelles. Sans ces clés, l'archive est illisible.

### Sensibilisation à l'hameçonnage
- **Exercices pour vos propres utilisateurs** (page « Sensibilisation », nouveau droit dédié) : cinq messages génériques, un lien vers une page du portail qui dit tout de suite que c'était un
  exercice et explique les indices. Résultats en totaux ; suivi nominatif sur motif, annoncé aux personnes. Un exercice transféré à l'adresse de signalement compte comme une réussite.
- Garde-fous fixés dans le code et contrôlés pour chaque message : destinataires et expéditeur dans vos domaines, ni texte libre, ni pièce jointe, ni autre lien (voir `docs/sensibilisation.md`).

### Nœud Boîtes
- **Protection contre la force brute** (page « Protection des accès », désactivée par défaut) : une adresse inconnue qui essaie des mots de passe est coupée par le
  pare-feu, en IMAP, à l'envoi, sur le webmail, les agendas et la console. L'adresse d'un bureau n'est jamais coupée, un logiciel resté sur l'ancien
  mot de passe n'est pas pris pour un attaquant, et la passerelle est toujours épargnée. Exceptions réglables (voir `docs/boites-acces.md`).
- **Journal des connexions et avis** : la personne est prévenue quand sa boîte s'ouvre depuis un réseau jamais utilisé ; l'administrateur, des
  blocages et des connexions suspectes.
- **Double authentification du webmail** (désactivée par défaut) : code du téléphone, codes de secours, et portail `/sso/compte` où chacun gère ses accès. Libre,
  ou obligatoire pour certains comptes ou tous. Le mot de passe d'un compte protégé n'ouvre plus ni IMAP, ni l'envoi, ni les agendas.
- **Mots de passe d'application** pour Outlook, les téléphones et les agendas : un par appareil, retiré en un clic. L'administrateur peut en créer, et réinitialiser un second facteur.
- Correction : changer les réglages de l'annuaire ou de la connexion unique relance Dovecot au lieu de le recharger ; un rechargement pouvait l'arrêter.
- **Annuaire** : les comptes, les alias et les mots de passe peuvent venir d'Active Directory ou d'OpenLDAP (LDAPS ou StartTLS, certificat toujours
  vérifié), pour l'IMAP, l'envoi, le webmail, les agendas et les contacts. Les comptes créés dans la console continuent de fonctionner. Page
  « Annuaire », désactivée par défaut (voir `docs/boites-annuaire.md`). La mise à jour installe `python3-ldap3` et `python3-jwt`.
- **Connexion unique** : le webmail s'ouvre avec le compte de l'entreprise par OpenID Connect (Keycloak, Authentik, AD FS). Un compte désactivé chez le
  fournisseur perd son webmail en cinq minutes. Les logiciels qui savent utiliser un jeton (XOAUTH2, OAUTHBEARER) peuvent être acceptés en IMAP et à l'envoi.
- **Session Windows** : avec Active Directory seul, le webmail s'ouvre sans ressaisie depuis un poste du domaine (Kerberos). Outlook et les agendas utilisent
  l'adresse et le mot de passe Windows. La mise à jour installe `python3-gssapi`.
- Webmail : l'erreur « module is not defined » de la page Courrier, due au paquet Ubuntu, est corrigée.
- **Sauvegardes chiffrées** : créez une clé de secours dans la nouvelle page « Sauvegardes », rangez-la hors du nœud et confirmez-la. Les sauvegardes suivantes
  sont chiffrées et scellées, et toute modification est détectée avant restauration. Sans cette clé, une sauvegarde chiffrée est perdue si le nœud l'est.
  Tant que vous ne créez pas de clé, rien ne change ; les anciennes sauvegardes restent lisibles.
- **Migration depuis un serveur IMAP, Exchange ou Microsoft 365** (page « Migration ») : un mot de passe par compte, un compte administrateur ou une application
  Microsoft 365. L'analyse ne modifie rien, l'import se relance sans doublons. Les identifiants restent en mémoire et sont effacés à la fin. Agendas et contacts
  s'importent par fichiers ICS et VCF. Exchange et Microsoft 365 n'ont pas encore été essayés en réel (voir `docs/migration-imap.md`).
- **Restauration fine** : remettez une boîte, un dossier, un message, des agendas ou des contacts depuis la console ou la ligne de commande, sans arrêter la
  messagerie ni toucher au reste. Un compte supprimé peut être recréé avec son mot de passe.
- **Adresse qui change de titulaire** : recréer un compte supprimé demande maintenant si c'est la même personne. Sinon, l'ancien courrier est mis de côté avant que le
  suivant n'arrive ; il lui était rendu jusqu'ici. Restaurer une sauvegarde faite du temps de l'ancien titulaire exige votre accord.
  Second facteur, mots de passe d'application et sessions de l'ancien titulaire ne passent jamais au suivant.
- **Reprise grommunio** : elle comprend désormais les boîtes partagées et leurs membres, les partages de dossiers, d'agendas et de carnets, l'envoi « de la part de » et les listes de diffusion avec
  leurs expéditeurs autorisés. Personne n'obtient plus de droits qu'avant ; ce qui n'a pas d'équivalent est nommé dans le rapport.
- Restent non repris, et listés dans le rapport : règles, transferts, réponses d'absence et dossiers publics (voir `docs/migration-grommunio.md`).
- **Boîtes partagées** : contact@ s'ouvre à plusieurs personnes avec leur propre mot de passe, dans le webmail et en IMAP, avec son agenda et son carnet. Seuls les membres
  choisis envoient en son nom. Membres ou groupes de l'annuaire se gèrent dans la page « Partage et listes » ; un membre retiré est coupé tout de suite
  (voir `docs/boites-partage.md`). Désactivé par défaut.
- **Partage entre utilisateurs** : chacun partage ses dossiers de courrier dans le webmail, et peut permettre à un collègue d'envoyer en son nom ; le message dit qui l'a écrit.
- **Listes de diffusion** : vous choisissez qui peut y écrire (membres, domaine, personnes choisies, tout le monde). Une adresse usurpée ne suffit pas, et une liste n'envoie
  jamais d'avis de non-remise.
- Partage, protection des accès, annuaire et connexion unique fonctionnent aussi sur un nœud piloté depuis la passerelle : comptes, alias et domaines s'y modifient comme avant, et supprimer un compte y efface ses partages. Si l'effacement échoue
  (base du webmail arrêtée), il est gardé en attente et refait à la modification suivante.
- Une fois le partage ou une liste en service, un compte ne peut plus afficher comme expéditeur l'adresse d'un collègue qui ne l'a pas permis.
- Supprimer un compte efface les partages qu'il avait donnés et reçus.
- Sécurité : une réponse d'absence ne part plus qu'au nom de son titulaire. Un filtre modifié pouvait la faire partir au nom d'un collègue.
- Sécurité : sur le nœud, seuls root, les filtres et les listes déposent un message sans mot de passe (`sendmail`, port 25 local). La console, le webmail et nginx ne le peuvent plus.
- **Outlook classique (Windows)** : un outil à télécharger depuis le nœud installe le connecteur libre Outlook CalDav Synchronizer, dont il
  vérifie l'empreinte et la signature, puis relie agendas, contacts et tâches. Nouvelle page « Outlook » et mode d'emploi `docs/outlook.md`.
- **Configuration automatique du courrier** pour Outlook (Autodiscover) et Thunderbird (autoconfig), avec les enregistrements DNS à créer et
  leur contrôle. Désactivée tant que vous ne l'activez pas dans la page « Outlook ».

## [0.5.0] - 2026-12-26

La passerelle devient le nœud principal : toutes les machines s'administrent et se mettent à jour depuis sa console. Les boîtes d'un serveur
grommunio se reprennent, et les mises à jour ne demandent plus d'ISO.

### À lire avant la mise à jour
Depuis la 0.4.0, mettez à jour les machines dans cet ordre :
1. **La passerelle**, depuis sa console, page « Mises à jour ». Elle ajoute un paquet Ubuntu, `python3-argon2` ; si elle ne joint pas les dépôts d'Ubuntu, l'installation s'arrête sans rien changer.
2. **Le nœud Boîtes**, depuis sa propre console, page « Mises à jour ». Relié à la main, il continue de marcher sans rien faire. Pour l'administrer depuis la passerelle, appairez-le
   ensuite (« Nœuds », « Ajouter un nœud ») en indiquant **tous** ses domaines : le courrier sortant d'un domaine non accordé est refusé.
3. **Les workers du sandbox** : ils continuent d'analyser en 0.4.0. Pour qu'ils suivent ensuite la passerelle, une mise à jour à la main et un nouvel appairage, une seule fois
   (`docs/sandbox.md`, « Workers installés avant cette fonction »).

Ensuite :
- Une machine installée avec une ISO 0.4.0 s'appaire seulement après son passage à cette version.
- **Retour à la 0.4.0** : rompez d'abord, sur la passerelle, l'appairage des nœuds Boîtes. Sur un nœud Boîtes, n'y revenez pas après une migration grommunio : les comptes repris disparaîtraient.
- **ISO Boîtes 0.4.0 : ne l'utilisez plus**, la machine peut rester figée au démarrage. Machine déjà figée : voir « Nœud Boîtes » plus bas.

### Console unique
- **Toutes les machines s'administrent depuis la passerelle.** Page « Nœuds » : la passerelle, les nœuds Boîtes et les sandbox, avec leur version et leur état. « Ajouter un nœud » donne la commande à taper sur la
  nouvelle machine et annonce son arrivée.
- Rubrique « Boîtes aux lettres » dès qu'un nœud est appairé : comptes, alias, domaines, réglages, mobiles et migration, comme sur le nœud. Un mot de passe est haché sur la passerelle : il ne va jamais sur le nœud.
- La page d'un nœud lance sa sauvegarde et sa mise à jour, et ouvre ou ferme sa propre console, qui sert de secours.
- Gérer les boîtes aux lettres est un **droit à part** (« Gérer les boîtes aux lettres et leurs mots de passe »), que seul le rôle Administrateur a d'origine : changer le mot de passe
  d'une boîte permet de la lire. Créez un rôle pour le confier à quelqu'un d'autre : sur un nœud Boîtes déjà en service, les autres rôles qui géraient les comptes perdent ce droit.
  Sauvegarde, mise à jour et console d'un nœud demandent le droit de mettre à jour la passerelle.

### Mises à jour sans ISO
- La console peut suivre **les dernières modifications d'une branche du dépôt** : liste des modifications, installation en un clic,
  retour automatique si la nouvelle version ne démarre pas. Ce code n'est pas signé : le choix est désactivé d'origine et réservé
  aux administrateurs. Les versions publiées et signées restent le réglage par défaut.
- Les **workers du sandbox** suivent la version de la passerelle : ils la reçoivent par leur canal chiffré, sans accès à internet. Ceux de la 0.4.0 : voir plus haut.
- Le **nœud Boîtes** la suit aussi, quand vous le demandez ou de lui-même.
- Après une coupure de courant en pleine installation, la version précédente est rétablie au démarrage (à partir de la prochaine mise à jour).
- `tools/publier.ps1` publie une version signée depuis Windows, sans GitHub Actions.
- Suivre une branche depuis une 0.4.0, sans passer par une version publiée : voir « Appliance déjà installée » dans le README.

### Nœud Boîtes
- **Démarrage** : la machine pouvait rester figée au démarrage, le réseau, le pare-feu et cloud-init s'attendant l'un l'autre. L'ISO Boîtes de la 0.4.0 est concernée : utilisez celle
  de la 0.5.0. Machine déjà figée : au menu de démarrage, touche `e`, ajoutez `cloud-init=disabled` à la fin de la ligne `linux`, puis Ctrl+X. Une fois connecté, tapez
  `sudo touch /etc/cloud/cloud-init.disabled` pour les démarrages suivants.
- **Migration depuis grommunio** : un script à lancer sur l'ancien serveur, puis une page « Migration » dans la console. Sont
  repris les comptes avec leur mot de passe, les alias, le courrier (dossiers, drapeaux, dates), les agendas, les tâches et les
  contacts. L'analyse préalable ne modifie rien ; l'import se relance sans écraser ce qui a changé sur le nœud.
- Non repris, listé dans le rapport : règles, transferts, réponses d'absence, partages et dossiers publics
  (voir `docs/migration-grommunio.md`).
- **Appairage avec la passerelle** en une étape : un code à usage unique règle les deux machines (domaines, destination, destinataires valides,
  courrier sortant). Les comptes créés ou supprimés sont transmis en quelques secondes. Le nœud n'obtient que les domaines accordés sur la passerelle et
  n'envoie qu'au nom de ces domaines (voir `docs/noeuds-boites.md`).
- **Supervision du nœud dans la passerelle** : services, file d'attente, disques, sauvegarde, certificats, version, avec les alertes existantes.
  Aucune donnée de messagerie n'est transmise.
- **Redirections** (filtres d'une boîte) : elles partent au nom du compte qui les a demandées, et non plus de l'auteur du message.

### Sécurité
- **Appairage d'un nœud sandbox** : une machine placée entre le nœud et la passerelle pouvait se faire passer pour elle en joignant sa propre autorité à
  la vraie. Le nœud n'accepte plus qu'un seul certificat, celui dont le code contient l'empreinte. Les nœuds déjà appairés ne sont pas à réappairer si leur réseau était sûr.

## [0.4.0] - 2026-12-25

Cette version transforme le filtre en passerelle complète : neuf moteurs, un sandbox sur machine dédiée, un portail pour les
utilisateurs et une console où tout se règle.

### À lire avant la mise à jour
- Les **programmes, scripts, raccourcis, images disque et documents à macros** reçus partent désormais en quarantaine. Réglez la
  page « Pièces jointes » si vos correspondants en envoient.
- Un message dont les pièces jointes **ne peuvent pas être analysées en entier** (plus de 200 pièces, archive de plus de 500 fichiers,
  fichier de plus de 30 Mo hors image, son et vidéo) part aussi en quarantaine. Seuils et action : « Pièces jointes », Analyse.
- La quarantaine est **purgée après 30 jours** (page Quarantaine, Conservation). Les messages déjà retenus ont 7 jours de grâce.
- ClamAV démarre si la machine a au moins 2,8 Go de mémoire ; il en occupe environ 1,3 Go et télécharge ses signatures.
- Le portail des utilisateurs écoute sur le port 8445. Tous les administrateurs doivent se reconnecter à la console.
- Les **sous-domaines** de vos domaines ne sont plus acceptés d'office : déclarez ceux qui reçoivent du courrier (page Messagerie).
- Vos règles gardent leur contenu et leur ordre ; huit règles fournies s'y ajoutent, sans effet tant qu'aucun moteur ne les demande.
- La mise à jour installe de nouveaux paquets Ubuntu : l'appliance doit joindre les dépôts.

### Moteurs d'analyse
- **Authentification** : une action par résultat SPF, DKIM, DMARC et ARC, protection de vos propres domaines, exceptions,
  transitaires ARC de confiance, signature DKIM sortante avec rotation des clés, contrôle de vos enregistrements DNS, rapports
  DMARC reçus et envoyés.
- **Pièces jointes** : politique par type réel de fichier, archives ouvertes (imbriquées, ou chiffrées quand le mot de passe est dans
  le message), analyse sans exécution des macros VBA et Excel 4, objets OLE, PDF, raccourcis et OneNote, empreintes autorisées
  ou bloquées, essai d'un fichier.
- **Antivirus et YARA** : ClamAV, une cinquantaine de règles YARA fournies, et vos propres règles.
- **Sandbox** : les fichiers sont ouverts dans une microVM jetable et sans réseau, sur une seconde machine installée avec la même
  ISO et appairée par un code. Rapport avec comportements observés, techniques ATT&CK et indicateurs. Le message est retenu
  jusqu'au verdict, ou livré avec une alerte ensuite.
- **Liens** : domaines imitateurs, adresses trompeuses, codes QR (images et PDF), listes de menaces, exploration facultative des
  pages, réécriture et contrôle au moment du clic.
- **Bannières** : avertissement placé dans le message (expéditeur externe, premier contact, usurpation possible…), bouton de
  signalement, mention légale sortante.
- **Réputation** : listes DNS avec diagnostic, clé Spamhaus DQS, résolveur local, pays, âge des domaines, premier contact,
  protection contre la récolte d'adresses, apprentissage bayésien.
- **Analyse IA** : contexte de l'expéditeur, 17 catégories, déclencheurs et exclusions, seconde lecture, un seul appel par campagne,
  évaluation du modèle sur vos messages triés.

### Règles, quarantaine et utilisateurs
- **Règles** : 45 types de condition, blocs imbriqués, redirection, copie, report, suppression, notification, préfixe d'objet, retrait
  de pièce jointe ; règles sortantes ; mode observation ; page « Tester » ; historique avec retour ; import et export ; listes et groupes.
- **Quarantaine** : index et recherche, demandes de libération, notes, conservation par dossier, reclassement.
- **Résumé** : plusieurs horaires, jours fériés, contenu, actions autorisées, présentation, français et anglais, aperçu.
- **Portail** : messages retenus, expéditeurs sûrs et bloqués, préférences ; accès par lien personnel signé.
- **Signalements** : tri des messages signalés par les utilisateurs, avec apprentissage.
- **Menaces** : personnes les plus visées, campagnes, alertes après livraison, efficacité des moteurs, export STIX.

### Messagerie et administration
- **Connexion SMTP** : profils, filtre d'entrée, limites, liste grise, contrebande SMTP neutralisée, routage avec secours, relais
  authentifié, MTA-STS et DANE, certificats, file d'attente.
- **Annuaire** : synchronisation LDAP et Active Directory, avec garde-fous contre une réponse vide.
- **Administration** : rôles, double authentification, sessions, connexion par annuaire, jetons d'API en lecture, journal d'audit chaîné.
- **Exploitation** : supervision, alertes par courriel et webhook, export SIEM (JSON, CEF), sauvegarde chiffrée et planifiée.
- **ISO** : deux installations avec un seul fichier, passerelle ou sandbox ; une seconde ISO pour le nœud Boîtes.
- **Envoi direct** : le contrôle DNS vérifie aussi le port 25 sortant, le nom de la passerelle, son nom inverse et les listes noires. Retirer
  un relais sortant lance ces contrôles, avec le SPF et DKIM de chaque domaine : le relais est conservé tant qu'un point échoue, sauf si vous
  passez outre.

### Nœud Boîtes (nouveau rôle, en préparation)
Une machine distincte, derrière la passerelle, qui héberge les boîtes aux lettres. ISO séparée, sur Ubuntu 26.04 LTS ; la passerelle et le
sandbox restent en 24.04, et l'archive de mise à jour est commune. Paquets d'Ubuntu seulement, sans limite de comptes, sans ActiveSync.
- **Courrier** : Dovecot 2.4 (IMAP, Sieve, quotas) et Postfix. Réception réservée à la passerelle ; envoi authentifié sur 465 et 587, limité
  aux adresses du compte, puis remis à la passerelle, qui le signe.
- **Webmail, agendas et contacts** : SOGo en HTTPS (CalDAV, CardDAV), filtres et réponse d'absence.
- **Console** : comptes, alias, domaines, réglages, avec les lignes à recopier sur la passerelle ; administrateurs, double authentification
  et journal d'audit, comme sur la passerelle.
- **Mobiles** : profil iPhone et iPad par QR code ou lien signé valable 15 minutes, réglages pour Android. Aucun mot de passe n'y figure.
- **Sauvegarde** : `spambuntu-boxes-backup`, chaque nuit, vers un dossier ou un partage monté, avec restauration et retour à l'état précédent
  en cas d'échec. Ces sauvegardes ne sont pas chiffrées.

### Sécurité
Deux relectures de sécurité, par des agents IA qui n'avaient pas écrit le code, ont précédé cette version. Les défauts trouvés ont
été corrigés et couverts par des tests. Principaux renforcements :
- Messages piégés (encodages mal écrits, messages emboîtés, S/MIME signé en bloc, en-têtes démesurés) : analysés comme les lit le
  poste du destinataire.
- Moteurs lents : un budget de temps commun garantit que les règles s'appliquent toujours ; à défaut, l'expéditeur doit réessayer.
- Une pièce jointe dont l'analyse n'aboutit pas part en quarantaine au lieu d'être livrée.
- Chaque service local n'est joignable que par les comptes qui en ont besoin (nftables). Le portail n'atteint ni Redis ni Rspamd.
- Un secret enregistré (jeton, mot de passe de relais ou d'annuaire) est oublié quand son serveur change.
- Une sauvegarde modifiée ne peut plus choisir ce que l'appliance exécute, et les journaux ne contiennent plus de jeton de lien.
- Seuls les domaines déclarés sont relayés : leurs sous-domaines ne le sont plus implicitement.

### Corrigé
- Une analyse IA de plus de 8 secondes faisait livrer le message **sans appliquer les règles**.
- Une règle fondée sur le score de spam pouvait être ignorée quand deux scores étaient égaux.
- Le verdict de l'analyse statique des pièces jointes n'arrivait jamais aux règles.
- Les modules Rspamd n'étaient pas mis à jour avec l'appliance.
- Postfix restait arrêté après un échec au démarrage de la machine : il est maintenant relancé.
- Le retour à la version précédente laissait en place les fichiers système de la version quittée.
- Un réglage refusé par Postfix ou Rspamd restait dans la configuration et bloquait les suivants.
- La console ne démarrait pas sur une installation neuve (module `spambuntu_ai` introuvable).

### Limites connues
- Le sandbox ouvre les fichiers sous Linux : il n'émule pas Windows. Un programme Windows est jugé par l'analyse statique,
  l'antivirus et YARA.
- Un message déjà livré ne peut pas être retiré d'une boîte aux lettres : la page Menaces alerte, l'administrateur agit.
- Console et passerelle sont encore sur la même machine (voir `docs/architecture.md`).
- Nœud Boîtes : ni annuaire LDAP, ni supervision, ni alertes, ni export SIEM dans sa console.

## [0.3.0] - 2026-11-11

### Ajouté
- Tableau de bord : compteurs et histogramme des dernières 24 h, domaines et règles les plus fréquents.
- Page « Journal » : recherche de messages (expéditeur, destinataire, IP, identifiant), métadonnées uniquement.
- Analyse IA des messages ambigus par un serveur Ollama distant (désactivée par défaut, mode « fantôme »
  disponible) : anonymisation avant envoi, contenu isolé contre l'injection de prompt, réponse JSON stricte,
  l'IA ne peut qu'ajouter du risque et jamais, seule, faire rejeter un message, budget horaire,
  disjoncteur, journal d'audit des envois, cascade petit/gros modèle.
- Page « IA » de la console : mode, serveur, jeton (écriture seule), autorité de certification privée, modèles,
  limites ; la configuration est appliquée par un service root qui teste la connexion.
- Quarantaine : l'explication de l'analyse IA est affichée ; « Légitime : libérer » et « Spam : supprimer »
  entraînent le filtre bayésien et alimentent un corpus de retours (métadonnées seulement).
- Résumé quotidien de quarantaine (désactivé par défaut) : un courrier par destinataire des domaines déclarés,
  avec, si l'adresse de la console est renseignée, des liens de libération personnels signés (3 jours, confirmation
  obligatoire, limités aux messages peu suspects).
- Quarantaine par niveau de risque : les messages dangereux (logiciel malveillant, hameçonnage, fraude au
  président ou à la facture, usurpation, demande d'identifiants ou de paiement, tentative d'injection,
  pièce jointe douteuse, score très élevé ou message non évalué) sont réservés à l'administrateur ;
  seul le courrier indésirable ordinaire peut être géré par son destinataire.
- Espace « Mes messages retenus » (lien personnel signé du résumé) : le destinataire libère ou supprime
  ses seuls messages ordinaires ; il voit le nombre de messages bloqués sans pouvoir les consulter ;
  aucun entraînement du filtre depuis cet espace.
- Libérer un message dangereux demande à l'administrateur une confirmation explicite après analyse.
- Protection contre l'usurpation d'identité : nom d'affichage d'un dirigeant protégé utilisé depuis une adresse
  externe (liste « Dirigeants » de la page Messagerie), domaines imitateurs (faute de frappe, chiffre pour lettre,
  changement d'extension) de vos domaines et d'une liste de marques extensible, alphabets mélangés (homoglyphes,
  punycode), nom de marque dans un autre domaine, courrier composé d'images seules. Une heuristique d'identité
  ne fait jamais rejeter un message à elle seule : il est retenu pour l'administrateur.
- Gestion des règles de filtrage (page « Règles », tableau façon Proofpoint) : liste ordonnée où la première règle
  qui s'applique décide du sort du message. Chaque règle a une classification, une description, des conditions
  (scores de classe spam / logiciel malveillant / hameçonnage / usurpation et fraude / courrier en masse de 0 à
  100, score Rspamd, liste de blocage ou sûre, échec DMARC « reject », règle Rspamd déclenchée, expéditeur,
  destinataire ; « toutes » ou « une des » conditions) et une action (livrer, marquer, mettre en quarantaine
  dans un dossier, rejeter, ou poursuivre en ajoutant des en-têtes). Activer / désactiver, monter / descendre,
  ajouter, modifier, cloner, supprimer ; nombre de déclenchements sur 24 h. Règles fournies : liste de
  blocage, logiciel malveillant, usurpation, hameçonnage, liste sûre, DMARC, spam certain / en quarantaine /
  probable, courrier en masse, faible priorité ; « inbound_notspam » reste toujours la dernière.
- Dossiers de quarantaine définis par les règles, réservés à l'administrateur ou accessibles au destinataire (un
  message dangereux reste réservé à l'administrateur quel que soit le dossier). Dossier, règle appliquée et
  scores par classe affichés dans la quarantaine (colonne, filtre, vue d'analyse) et dans le journal (colonne,
  filtre « Règle de filtrage », parcours).
- Listes de blocage et sûre (adresses, domaines, réseaux IP) : la liste sûre n'a d'effet que pour un expéditeur
  authentifié (SPF aligné ou DMARC) ou une adresse IP de confiance.
- En-têtes `X-Spambuntu-Rule` et `X-Spambuntu-Scores` ajoutés aux messages livrés ou retenus ; ceux envoyés par
  l'expéditeur sont supprimés. En-têtes `X-…` personnalisés par règle.
- Listes compactes (une ligne par message) avec filtres : quarantaine (expéditeur, destinataire, objet, motif de
  risque, règle, score, période, tri), journal (expéditeur, destinataire, IP, règle, score, résultat, période)
  et espace « Mes messages » (recherche, période) ; pagination ; actions en lot sur le courrier ordinaire.
- Vues dédiées à l'analyse : détail d'un message en quarantaine (verdict, jauge de score, règles déclenchées
  expliquées en français, aperçu en texte seul, pièces jointes, liens neutralisés, en-têtes) et parcours d'un
  message dans le journal (règles Rspamd puis livraison Postfix). Le destinataire dispose d'une vue détail
  limitée à un extrait en texte seul.
- Document `docs/regles-antispam.md` : correspondance entre le catalogue de règles antispam et Spambuntu
  (ce qui est natif, ajouté ou absent).

### Modifié
- Nouvelle identité visuelle de la console : barre latérale par rubriques, icônes, thème clair/sombre
  (mémorisé), polices servies par l'appliance (aucune ressource externe), vue utilisateur épurée.
  Code couleur : rouge = réservé à l'administrateur, bleu = courrier ordinaire gérable, orange = attention.
- Comportement : un message dont l'expéditeur publie une politique DMARC « reject » et échoue à l'authentification
  est désormais rejeté au SMTP (conforme à la politique du domaine). Pour le retenir en quarantaine à la place,
  modifiez la règle `inbound_dmarc` dans la page « Règles ».
- Les seuils de la page « Messagerie » restent la base du score de spam des règles (marquage = 25, quarantaine = 50,
  rejet = 100) ; les actions se règlent désormais dans la page « Règles ».
- Limites connues : pas d'action « supprimer sans notification » (Rspamd 3.8 ne la gère pas : utiliser le rejet),
  pas de listes personnelles par utilisateur, pas de détection antivirus ni de bac à sable.

## [0.2.0] - 2026-11-11

### Ajouté
- Passerelle de messagerie : Postfix reçoit le courrier des domaines déclarés, Rspamd le note
  (SPF, DKIM, DMARC, réputation, filtre bayésien), puis le courrier sain est transmis à votre
  serveur de messagerie. Aucun relais ouvert : seuls les domaines déclarés sont acceptés.
- Trois niveaux d'action réglables : marquage (en-tête `X-Spam: Yes`), quarantaine, rejet.
- Page « Quarantaine » dans la console : lire, libérer ou supprimer les messages retenus
  (chaque action est journalisée dans `/var/log/spambuntu/quarantine.log`).
- Vérification des destinataires auprès du serveur de destination (option) : une adresse inexistante est
  refusée tout de suite, sans rejet renvoyé à un expéditeur usurpé.
- TLS entrant (STARTTLS, TLS 1.2 minimum) avec un certificat auto-signé généré à l'installation.
- Page « Messagerie » dans la console : domaines, serveurs de destination, seuils, réseaux de confiance.

### Mise à jour depuis 0.1.x
- Installe Postfix, Rspamd et Redis (accès aux dépôts Ubuntu requis) et crée une configuration vide :
  rien n'est relayé tant que vous n'avez pas déclaré de domaine.

## [0.1.1] - 2026-11-10

### Corrigé
- Première release signée (la 0.1.0 n'a jamais été publiée : tests de publication à corriger).

## [0.1.0] - 2026-11-10

### Ajouté
- Mise à jour en ligne depuis la console web : détection d'une nouvelle version, installation
  en un clic, sans repasser par l'ISO.
- Vérification de la signature (Ed25519) de chaque release avant installation.
- Retour arrière automatique si la nouvelle version ne démarre pas correctement, et retour
  manuel à la version précédente depuis la console.
- Recherche quotidienne automatique de nouvelles versions.
- Console servie en HTTPS (port 8443, certificat auto-signé), mot de passe initial écrit dans
  `/root/spambuntu-console-password.txt`.
- `spambuntu-update verify` : contrôle, sans l'installer, qu'une release publiée est utilisable.
- ISO d'installation (`tools/build-iso.sh`, workflow *ISO*) basée sur Ubuntu Server 24.04.
