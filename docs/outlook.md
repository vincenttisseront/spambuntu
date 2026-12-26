# Outlook et autres logiciels de messagerie

Pour le nœud Boîtes. Première partie : à donner aux utilisateurs. Seconde partie : pour l'administrateur.

## Pour l'utilisateur

Il vous faut Outlook **classique** pour Windows (2016 ou plus récent, Microsoft 365), votre adresse et votre mot de passe. Le « nouvel
Outlook » et Outlook pour Mac n'acceptent pas le connecteur : utilisez le webmail.

1. Ouvrez l'adresse donnée par votre administrateur, par exemple `https://courrier.exemple.fr/outlook/`, et téléchargez l'outil.
2. Ouvrez le fichier téléchargé, choisissez « Extraire tout », puis ouvrez « Installer » dans le dossier extrait. Windows peut
   demander une confirmation, puis une autorisation d'administrateur pour installer le connecteur.
3. Saisissez votre adresse et votre mot de passe dans la fenêtre de l'outil. Si votre webmail vous demande un code de vérification, créez d'abord un
   mot de passe d'application dans « Sécurité de mon compte » (`https://<serveur>/sso/compte`) et saisissez celui-là, ici et dans Outlook.
4. Si le compte n'est pas encore dans Outlook, l'outil l'ouvre : ajoutez votre compte (menu Fichier, « Ajouter un compte »). Si Outlook
   demande d'autoriser votre serveur à configurer le compte, vérifiez son nom, puis acceptez.
5. Quand votre courrier s'affiche, revenez à l'outil et appuyez sur Entrée. Outlook redémarre : agendas, contacts et tâches arrivent en
   quelques minutes.

**Vous veniez d'un autre serveur (grommunio, Exchange).** Créez d'abord un profil Outlook neuf : Panneau de configuration, Courrier,
« Afficher les profils », « Ajouter ». Choisissez « Toujours utiliser ce profil » et sélectionnez le nouveau. L'ancien reste disponible.

**Vous avez changé de mot de passe.** Relancez l'outil : il remplace le mot de passe du connecteur. Outlook demande lui-même celui du courrier.

**Où retrouver quoi.** Votre agenda, vos contacts et vos tâches sont dans les dossiers habituels d'Outlook. Vos autres agendas et les
agendas partagés avec vous sont des sous-dossiers du calendrier ; ceux que vous ne pouvez que lire ne renvoient rien au serveur. Une
modification dans Outlook part aussitôt ; une modification faite ailleurs arrive en 15 minutes, ou tout de suite avec « Synchroniser maintenant »
(ruban « CalDav Synchronizer »).

**Un problème ?** Le ruban « CalDav Synchronizer » affiche les rapports. Si ce ruban a disparu : Fichier, Options, Compléments, puis
réactivez-le dans « Éléments désactivés ».

## Pour l'administrateur

### Mise en route
1. Console, **Réglages** : un nom d'hôte complet. Installez un certificat d'une autorité reconnue à ce nom (`/etc/spambuntu/tls/mail.crt` et
   `mail.key`) : avec le certificat auto-signé, Outlook et le connecteur refusent de se connecter.
2. Console, **Outlook** : activez la configuration automatique et la page de l'outil. Les deux sont désactivées par défaut.
3. Créez les enregistrements DNS affichés, puis « Vérifier » :

| Nom | Type | Sert à |
| --- | --- | --- |
| `_autodiscover._tcp.<domaine>` | SRV `0 1 443 <nœud>` | Outlook |
| `autoconfig.<domaine>` | CNAME `<nœud>` | Thunderbird |
| `_imaps._tcp`, `_submissions._tcp`, `_caldavs._tcp`, `_carddavs._tcp` | SRV, ports 993, 465, 443, 443 | facultatif : mobiles, agendas |

**Supprimez `autodiscover.<domaine>`** s'il reste de l'ancien serveur : Outlook l'essaie avant le SRV. Ne le recréez pas vers le nœud, sauf
si son certificat couvre ce nom.

### Déploiement sur un parc
Le même script s'utilise sans question pour l'installation, puis dans la session de l'utilisateur :

```powershell
# Compte administrateur ou système (stratégie de groupe, Intune…)
powershell -ExecutionPolicy Bypass -File Spambuntu-Outlook.ps1 -InstallerSeulement
# Session de l'utilisateur, sans droit particulier
powershell -ExecutionPolicy Bypass -File Spambuntu-Outlook.ps1 -ConfigurerSeulement -Adresse prenom.nom@exemple.fr
# État du poste, sans rien modifier
powershell -ExecutionPolicy Bypass -File Spambuntu-Outlook.ps1 -Verifier
```

Autres options : `-Serveur`, `-Connecteur <fichier zip>`, `-HistoriqueJours <n>` (agendas ; 0 = tout), `-SansReglageTemporaire`. Si une stratégie
impose des scripts signés, signez `Spambuntu-Outlook.ps1` avec votre certificat. Prérequis du poste : .NET Framework 4.8 et Visual Studio 2010
Tools for Office Runtime ; l'outil s'arrête en les nommant s'ils manquent, il ne les installe pas.

Postes sans internet : déposez `OutlookCalDavSynchronizer-4.7.1.zip` dans la page Outlook, ou posez-le à côté du script. Ce fichier n'est pas dans
la sauvegarde du nœud : redéposez-le après une restauration sur une machine neuve.

### Ce que l'outil modifie sur le poste
- **Connecteur** : [Outlook CalDav Synchronizer](https://github.com/aluxnimm/outlookcaldavsynchronizer) 4.7.1 (AGPL), pour tous les utilisateurs du poste.
  Empreintes SHA-256 de l'archive et de l'installeur inscrites dans le script, signature de l'éditeur contrôlée par Windows. Une seule
  différence et rien n'est lancé. Le connecteur ne cherche plus lui-même ses mises à jour : elles suivent celles de Spambuntu.
- **Synchronisations** : `%LOCALAPPDATA%\CalDavSynchronizer\profiles.xml` et `<GUID>\options.xml`. Les synchronisations d'autres serveurs sont gardées ; l'original est
  copié en `.avant-spambuntu.bak`. Le mot de passe y est chiffré par Windows (DPAPI) pour cet utilisateur, au format du connecteur.
- **Dossiers d'Outlook** : l'outil ne relie jamais un sous-dossier déjà rempli ni un dossier déjà synchronisé, même avec un autre serveur ; il en crée un à côté.
  Si le dossier d'une synchronisation a disparu, elle repart de zéro dans un nouveau dossier : rien n'est effacé sur le serveur.
- **Registre, provisoirement** : `Outlook\AutoDiscover\ExcludeExplicitO365Endpoint` et `Outlook\setup\DisableOffice365SimplifiedAccountCreation`, sous
  `HKCU\Software\Microsoft\Office\<version>`. Documentés par Microsoft ([Autodiscover](https://support.microsoft.com/en-US/Outlook/outlook-2016-implementation-of-autodiscover),
  [assistant simplifié](https://support.microsoft.com/en-ca/help/3189194/how-to-disable-simplified-account-creation-in-outlook)), ils font passer Outlook par votre serveur plutôt que par
  Microsoft 365. Posés le temps d'ajouter le compte, puis retirés ; une valeur déjà présente n'est pas touchée.
  Si la fenêtre de l'outil est fermée brutalement, ils restent jusqu'au lancement suivant, qui les retire en premier.
- **Compte de courrier** : l'outil n'écrit pas dans les profils d'Outlook, dont le format n'est pas documenté. L'utilisateur ajoute le compte, Outlook lit les réglages.

### Sécurité
- `/autodiscover/autodiscover.xml`, `/mail/config-v1.1.xml`, `/.well-known/autoconfig/mail/config-v1.1.xml` et `/outlook/` sont publiques. Le service qui répond ne connaît que
  le nom du nœud et les domaines : la réponse est la même que l'adresse existe ou non. On peut en revanche savoir qu'un domaine est hébergé ici.
- XML reçu : 8 Ko au plus, DOCTYPE et entités refusés, 10 demandes par seconde et par adresse IP (rafale de 40). Sans TLS, seulement une redirection vers le nom du nœud.
- Le script est identique sur tous les nœuds. Le nom du serveur est dans `reglages.json`, lu comme une donnée et refusé s'il n'est pas un nom d'hôte.
- L'outil s'arrête si le connecteur est réglé pour ne pas vérifier les certificats (« Disable Certificate Validation »).
- Le connecteur, lui, suit les redirections du serveur en renvoyant le mot de passe : n'ajoutez pas de redirection de `/SOGo/dav/` vers un autre serveur.
- `Installer.cmd` lève la politique d'exécution pour ce seul lancement. Le script n'est pas signé.

### Fonctionnement
`spambuntu-boxes-clients apply` (unité `spambuntu-boxes-clients.service`, relancée quand `boxes.json` ou `clients.json` change) valide `/etc/spambuntu/clients.json` et écrit
`/var/lib/spambuntu/boxes/clients/`. `spambuntu-boxes-autoconf.service` répond à nginx sur un socket Unix, sous un compte jetable et sans réseau.
Changer de version du connecteur : mettre à jour les constantes de `boxes/spambuntu_boxes_clients.py` ET de `boxes/outlook/Spambuntu-Outlook.ps1`, après
avoir relu le format des options dans le code du connecteur.

### Limites
- Pas d'ActiveSync ni de MAPI : ni dossiers publics, ni annuaire commun dans le carnet d'adresses d'Outlook, ni réglage des partages (webmail).
- Règles et réponse d'absence se règlent dans le webmail.
- Boîtes partagées : dossier `Partages` du compte ; pour écrire en leur nom, voir [partage](boites-partage.md).
- Un agenda créé ou partagé plus tard n'apparaît dans Outlook qu'après un nouveau passage de l'outil.

### Essais à faire sur un poste avant de déployer
Ni Windows ni Outlook n'étaient disponibles pendant le développement. Sur un poste d'essai, avec un compte d'essai :
1. `-Verifier` : versions d'Outlook et du connecteur, prérequis, serveur joignable.
2. « Installer » depuis l'archive téléchargée : accents lisibles, avertissement de Windows, demande d'administrateur, connecteur visible dans le ruban.
3. Ajout du compte dans un profil neuf : Outlook trouve-t-il seul IMAP 993 et SMTP 465 ? Sinon, les réglages affichés à l'écran suffisent-ils ?
4. Après l'outil, les deux valeurs du registre ont disparu.
5. Créer, modifier, supprimer un rendez-vous, un contact et une tâche dans Outlook puis dans le webmail : les deux côtés suivent, sans doublon.
6. Un agenda supplémentaire et un agenda partagé en lecture seule apparaissent en sous-dossiers.
7. Accepter une invitation : l'organisateur ne reçoit qu'une réponse.
8. Relancer l'outil : aucune synchronisation en double. Changer le mot de passe, relancer : la synchronisation reprend.
9. `-InstallerSeulement` depuis votre outil de déploiement, sur Office 32 et 64 bits si vous avez les deux.
