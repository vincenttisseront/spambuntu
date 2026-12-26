# Administration : comptes, audit, supervision, alertes, sauvegarde

Pages de la rubrique **Système** de la console, et ce qu'il faut savoir pour les exploiter.

## Comptes et rôles (page Administrateurs)

Chaque personne a son compte. Un rôle est un ensemble de droits ; une page ou un bouton n'apparaît que si le rôle en a le droit, et la
console refuse de toute façon une requête forgée.

| Rôle | Peut |
| --- | --- |
| Administrateur | tout, y compris les comptes et le journal d'audit ; pas la lecture du courrier archivé, qu'il peut se faire donner ou donner (c'est tracé) |
| Sécurité | quarantaine complète, menaces, règles et réglages ; voir l'état du système |
| Assistance | quarantaine ordinaire et journal. Un message dangereux reste visible, mais ne peut être ni libéré ni supprimé |
| Lecture seule | voir sans rien modifier |
| Sensibilisation | les exercices d'hameçonnage seulement ([sensibilisation](sensibilisation.md)) |
| Archiviste | l'archive du courrier seulement, avec un motif à chaque consultation ([archivage](archivage.md)) |

Une page que le rôle peut seulement consulter reste lisible, avec ses formulaires inactifs et sans bouton. Un nouveau composant en profite sans
rien prévoir : l'affichage est déduit du droit demandé par chaque vue.

Des rôles personnalisés se composent droit par droit. Personne ne peut donner un droit qu'il n'a pas (seule exception : la lecture de l'archive, donnée par un administrateur), et le dernier administrateur
local ne peut être ni supprimé, ni désactivé, ni rétrogradé.

* **Création et réinitialisation** : la console affiche une seule fois un mot de passe provisoire, à changer à la première connexion.
* **Mots de passe** : 12 caractères au moins par défaut ; les plus courants et ceux construits sur le nom du compte sont refusés.
* **Double authentification** : application TOTP (Aegis, FreeOTP+, Microsoft ou Google Authenticator…), activée dans *Mon compte*. Un code
  ne sert qu'une fois. Dix codes de secours remplacent le téléphone. Elle peut être rendue obligatoire pour tous.
* **Sessions** : 8 heures au plus, fermées après une heure d'inactivité (réglable), visibles et fermables à distance. Changer un mot de
  passe ferme les autres sessions du compte.
* **Échecs** : après 8 échecs en cinq minutes, une adresse est bloquée 1 minute, puis 5, 15 et 60 si elle recommence. Un compte visé depuis
  de nombreuses adresses est bloqué à son tour, sauf pour les adresses d'où il s'est déjà connecté.
* **Réseaux autorisés** : la console n'accepte pas une liste qui exclurait votre propre adresse. Les liens personnels des résumés de
  quarantaine restent accessibles.

### Connexion par annuaire

Avec l'annuaire configuré (page Annuaire), l'onglet *Annuaire* associe des groupes LDAP ou Active Directory à des rôles. Le mot de passe
est vérifié par l'annuaire et jamais enregistré. LDAPS ou StartTLS est exigé, avec un certificat valide pour le **nom** du serveur.
Un compte local de même nom passe avant ; gardez-en un pour les pannes. Si quelqu'un modifie le serveur ou la base de recherche, cette connexion
est suspendue jusqu'à ce qu'un administrateur la confirme : modifier les réglages ne suffit donc pas pour devenir administrateur. Un compte désactivé
dans l'annuaire garde sa session ouverte jusqu'à sa fin ; fermez-la dans *Sessions ouvertes* si c'est urgent.

### Accès perdu

Sur l'appliance, en root :

```bash
spambuntu-passwd                       # nouveau mot de passe du premier administrateur
spambuntu-passwd --user paul --random  # d'un autre compte (créé comme administrateur s'il n'existe pas)
spambuntu-passwd --disable-totp        # téléphone et codes de secours perdus
spambuntu-passwd --allow-all-networks  # réseau autorisé mal réglé
spambuntu-passwd --admin               # rend le rôle Administrateur
spambuntu-passwd --list                # comptes existants
```

Ces commandes lèvent aussi les blocages en cours et s'inscrivent dans le journal d'audit.

### Choix de sécurité

La console ne lit pas les condensés de mot de passe des comptes, ni les secrets TOTP : ils sont dans `/etc/spambuntu/secrets/accounts.json` (root
seul). Elle demande la vérification à `spambuntu-accounts`, programme root étroit, qui lui remet un ticket signé après une connexion complète. Créer un compte,
changer un rôle ou restaurer des comptes exige ce ticket : une console détournée ne peut pas se fabriquer d'administrateur tant qu'aucun ne se
connecte. Limite à connaître : une console détournée verrait les mots de passe saisis pendant ce temps.

Compatibilité : le compte d'une 0.3.0 (`webui.json`) devient administrateur sans action. Ce fichier garde le condensé d'un seul administrateur, lisible
par la console, pour qu'un retour à l'ancienne version reste possible.

## Journal d'audit

Connexions, échecs, refus, réglages modifiés (noms des champs, jamais leurs valeurs), quarantaine, comptes, redémarrages, sauvegardes. Toute action
faite dans la console y figure, même celle d'une page qui n'a rien prévu. Filtres et export CSV.

Chaque ligne porte une empreinte calculée avec la précédente et une clé que seul root lit. La page contrôle toute la chaîne à chaque affichage et signale
une ligne modifiée, retirée, déplacée, ou une fin coupée. Un contrôle quotidien déclenche une alerte critique. Quelqu'un qui est déjà root peut tout
recalculer : l'export SIEM garde une copie ailleurs. Conservation : 24 mois par défaut, réglable.

## Supervision

* **État** : services déclarés par les composants installés, processeur, mémoire, disques, heure, certificats, âge des signatures, connexions aux
  serveurs de messagerie, DNS, IA et SIEM (essais toutes les cinq minutes, ou à la demande).
* **File d'attente** : motifs de report, domaines ; relancer, retenir, relâcher ou supprimer des messages ou tout un domaine. La quarantaine n'y figure pas
  et ne peut pas y être modifiée. Une action par domaine épargne les messages adressés aussi à d'autres domaines.
* **Historique** : une mesure par minute, gardée huit jours. Un trou dans une courbe est une période sans mesure (machine arrêtée).
* **Journaux** : jetons et mots de passe masqués. La console et le portail n'écrivent eux-mêmes ni le jeton d'un lien personnel ni les paramètres d'une
  recherche : `journalctl` et une copie des journaux n'en contiennent pas non plus. Ceux d'avant la 0.4.0 peuvent en contenir : ces liens expirent en trois jours.
  Les journaux des moteurs (`/var/log/spambuntu/<moteur>/`) tournent chaque semaine ou à 50 Mo, huit fois, chacun avec le compte de son moteur.
* **Machine** : redémarrage, arrêt, fichier de diagnostic (sans secret, mais avec des adresses et des noms de serveurs).

### Cloisonnement local

Redis, Rspamd et les moteurs d'analyse écoutent sur la machine elle-même, sans mot de passe. Le service **Cloisonnement local** (`spambuntu-local`)
réserve chacun de ces ports aux comptes qui en ont besoin, avec des règles nftables par compte. Les comptes exposés ou qui lisent des contenus
hostiles (portail, console, antivirus, analyse des fichiers…) n'ouvrent rien d'autre en local, et aucun compte de service ne peut envoyer de courrier
par le SMTP local.

```bash
spambuntu-local status     # règles en place ?
spambuntu-local show       # règles de cette version, lisibles
systemctl restart spambuntu-local
```

* Les règles ne concernent que les connexions internes à la machine, dans une table à part (`inet spambuntu_local`) : ni ufw ni vos propres règles ne
  sont modifiés. `root` n'est jamais limité.
* `nft flush ruleset` vide aussi cette table : la page Supervision le signale, redémarrez le service. Si vous utilisez `nftables.service`, les règles
  sont reposées d'elles-mêmes après les vôtres.
* Si nftables est absent ou refuse les règles, rien n'est bloqué : le courrier passe et Supervision affiche une erreur.
* Un outil de surveillance installé sur la machine sous son propre compte ne peut pas interroger Redis ni Rspamd : utilisez l'API en lecture.
* Le compte de l'analyse IA et celui des liens gardent l'accès aux autres ports locaux : un serveur de modèles ou un proxy peut être sur la machine.

## Alertes

Une alerte par problème, un rappel (24 h), puis le retour à la normale. Un service doit manquer deux minutes de suite, un serveur distant trois. Les problèmes
proches sont regroupés (5 minutes) ; un problème critique part aussitôt. Pendant les heures calmes, seules les alertes critiques partent.

* **Courriel** : prévoyez une adresse d'un domaine protégé. Si Postfix est arrêté, l'alerte part directement vers le serveur de messagerie de ce domaine.
* **Webhook** : HTTPS, certificat vérifié, sans redirection. Teams (Workflows), Slack, Mattermost, JSON générique ou modèle personnalisé.
  Une adresse qui désigne l'appliance elle-même est refusée.
* **Pics** : ils comptent au-delà du seuil **et** de trois fois la moyenne habituelle.
* Une machine complètement arrêtée ne peut pas prévenir : surveillez-la de l'extérieur, par exemple avec l'API.

## Export SIEM

Syslog en TLS, TCP ou UDP, au format RFC 5424 (JSON) ou CEF. Flux : décisions de courrier, moteurs, audit, alertes système. Autorité privée et certificat
client possibles ; le certificat du serveur est toujours vérifié.

L'export commence à son activation. Après une coupure, il reprend au premier événement que la machine du SIEM n'a pas acquitté (accusés de réception de TCP).
Ce qu'elle a reçu puis perdu avant de l'écrire est hors de portée de syslog. Un arrêt brutal de l'appliance (coupure de courant) peut renvoyer le dernier lot :
`event_id` permet de l'écarter. UDP ne garantit rien.

## Mises à jour

* **Source** (onglet du même nom, administrateurs) : versions publiées et signées, ou dernières modifications d'une branche. Le choix est écrit par un programme root
  qui revérifie la session et l'inscrit lui-même au journal d'audit. Une console compromise ne peut jamais désigner un autre dépôt ; elle ne peut changer la source
  qu'avec la session d'un administrateur connecté depuis moins de 24 heures, et ce changement laisse une trace.
* **Suivre une branche** : root demande lui-même à GitHub le dernier commit de la branche enregistrée, et refuse si ce n'est plus celui que la page affichait (« relancez la
  recherche »). Une branche dont l'historique a été réécrit, ou revenue en arrière, est proposée comme telle.
* **Numéro de version** : une version de branche s'affiche « 0.4.0, modification f95d066 ». Une version publiée plus récente reste proposée si vous revenez aux versions publiées.
* **Échec** : si la console ne répond pas dans la nouvelle version, la précédente est rétablie toute seule et la page garde le motif.
* **Coupure** : une installation arrêtée proprement (extinction, délai dépassé) revient en arrière. Après une coupure de courant pendant les dernières étapes, la
  version précédente est rétablie au démarrage suivant (`spambuntu-update-recover.service`).
* **Workers du sandbox** : ils prennent la version de la passerelle quand ils n'ont pas d'analyse en cours ; leur état est affiché sur la même page (voir `docs/sandbox.md`).
* **Nœuds Boîtes** : à votre demande, ou d'eux-mêmes si vous le choisissez ; leur état est affiché au même endroit (voir `docs/noeuds.md`).
* **En root** : `spambuntu-update source branch --branch NOM`, `source releases`, `check`, `apply`, `rollback`, `status`.

## Sauvegarde

* **Exporter** : un fichier `.sbk` chiffré (AES-256-GCM, clé dérivée par scrypt). Sans la phrase secrète, il est perdu. Il contient toute la configuration, secrets, comptes et clés
  DKIM compris, workers du sandbox et leur autorité interne aussi ; ni courrier, ni quarantaine, ni journaux, ni rapports du sandbox.
* **Restaurer** : la page montre le contenu et les différences, puis restaure tout ou partie. Chaque élément est contrôlé, une copie est gardée, Postfix et Rspamd valident ; au moindre refus,
  tout revient en arrière. Une sauvegarde plus récente que l'appliance est refusée pour les éléments qu'elle ne connaît pas.
  Les réglages d'`update.conf` que root suit (programmes, chemins, clé publique, unités) ne se changent pas par une restauration : seulement sur l'appliance.
* **Copies automatiques** : faites avant chaque mise à jour et chaque restauration, restaurables depuis la même page.
* **Planifier** : tous les jours ou toutes les semaines, avec une copie SFTP facultative (clé SSH de l'appliance, clé du serveur à confirmer). Un échec
  déclenche une alerte ; l'essai suivant a lieu à la prochaine échéance. SMB n'est pas pris en charge.
* **Machine neuve** : installez la même version ou une plus récente, connectez-vous avec le mot de passe initial, ouvrez le fichier, restaurez, reconnectez-vous avec vos
  comptes. En ligne de commande : `spambuntu-backup restore-file sauvegarde.sbk`. Avec la même adresse IP, les workers du sandbox se reconnectent sans nouvel appairage
  (éléments « Sandbox », les réglages, et « Workers du sandbox » : l'autorité, la liste et la clé qui signe leurs mises à jour). Un worker révoqué ici le reste, même si la sauvegarde est plus ancienne.

Les comptes et les fichiers de l'appliance ne sont accessibles qu'aux rôles qui gèrent les administrateurs.

## API en lecture

Un jeton par logiciel (Administrateurs, onglet *Jetons d'API*), en lecture seule, avec date d'expiration ; 60 appels par minute.

```bash
curl -H "Authorization: Bearer spb_…" https://passerelle:8443/api/v1/status
```

| Adresse | Droit | Contenu |
| --- | --- | --- |
| `/api/v1/status` | Voir l'état du système | `status` (`ok`, `warning`, `critical`), services, disques, file, problèmes |
| `/api/v1/stats?hours=24` | Voir le tableau de bord | volumes par décision, par heure, principaux expéditeurs |
| `/api/v1/threats?hours=24` | Voir le tableau de bord | messages malveillants, hameçonnage et usurpation arrêtés (sans objet ni contenu) |
