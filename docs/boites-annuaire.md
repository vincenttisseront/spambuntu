# Nœud Boîtes : annuaire et connexion unique

Page **Configuration, Annuaire** de la console du nœud Boîtes. Tout est désactivé à l'installation : tant que rien n'est réglé, le nœud
fonctionne comme avant, avec les seuls comptes de la console.

## Comptes d'Active Directory ou d'OpenLDAP

1. Créez dans l'annuaire un compte ordinaire, sans droit particulier (« compte de lecture »).
2. Indiquez les serveurs par le nom qui figure dans leur certificat. LDAPS ou StartTLS est obligatoire et le certificat est toujours
   vérifié ; si votre autorité est privée, collez son certificat au format PEM.
3. Choisissez un modèle de filtres, puis **Tester sans enregistrer**.
4. Cochez **Utiliser les comptes de l'annuaire** et appliquez. La première synchronisation part aussitôt.

Chaque personne retenue par le filtre, et dont l'adresse appartient à un domaine déclaré, a une boîte. Elle se connecte avec son **adresse** et
son mot de passe d'annuaire : IMAP, envoi (465, 587), webmail, CalDAV, CardDAV. Outlook classique convient (IMAP et SMTP).

| Dans l'annuaire | Sur le nœud |
| --- | --- |
| `mail` | adresse du compte |
| `proxyAddresses` (AD), `mailAlternateAddress`, `mailLocalAddress` (OpenLDAP) | alias, si le domaine est déclaré |
| groupe avec une adresse | liste de distribution, si l'option est cochée (1000 membres au plus) ; membre d'une boîte partagée ou d'une [liste de diffusion](boites-partage.md), si vous l'y ajoutez |
| compte désactivé ou expiré | boîte qui reçoit toujours, sans aucune connexion possible |
| entrée supprimée ou hors du filtre | la boîte n'existe plus : son courrier est refusé, ses messages restent sur le disque |

- Un compte ou un alias **créé dans la console l'emporte** sur l'annuaire. « Rattacher les comptes de même adresse » lui donne le mot de passe de
  l'annuaire en gardant son quota et ses messages : utile après une migration.
- Une boîte appartient à la première entrée de l'annuaire qui a porté son adresse (`objectGUID`, `entryUUID`). Si l'adresse est réattribuée à
  quelqu'un d'autre, elle ne lui ouvre pas le courrier du précédent : la page le signale. `spambuntu-boxes-holder decide ADRESSE --other` met l'ancien
  courrier de côté et lui ouvre une boîte vide ; `spambuntu-boxes-identity release ADRESSE` lui donne la boîte **avec l'ancien courrier**. Dans les deux cas, synchronisez ensuite. Il en va de même quand l'adresse était celle d'un compte supprimé dans la console, dont les messages sont encore là. En revanche, si l'annuaire
  porte l'adresse d'un compte de la console **encore en service**, supprimer ce compte la donne aussitôt à l'entrée de l'annuaire, courrier compris. Si deux entrées portent la même
  adresse, celle qui a déjà la boîte la garde ; sinon aucune ne l'obtient. Une personne qui change d'adresse garde sa boîte et son identifiant ; la nouvelle adresse y mène.
- Si l'annuaire a été reconstruit, toutes les entrées changent : la synchronisation est retenue. `release --all` puis une synchronisation.
- Restaurer un compte de l'annuaire depuis une sauvegarde faite du temps d'un autre titulaire demande un accord explicite ([sauvegardes](boites.md)).

## Quand l'annuaire ne répond pas

- Le courrier continue d'arriver et les sessions ouvertes continuent. Les comptes connus restent en place.
- Une nouvelle connexion d'un compte de l'annuaire échoue de façon **temporaire** (IMAP `UNAVAILABLE`, SMTP `454`, CalDAV 500, message clair dans le
  webmail). Aucun mot de passe n'est gardé : il n'y a pas de connexion « hors ligne ». Les comptes locaux ne sont pas touchés. Prévoyez
  deux serveurs d'annuaire, et au moins un compte local.
- Une réponse vide, tronquée, ou qui perd plus de 30 % des comptes (réglable) attend votre accord.

## Ce qui coupe les accès, et quand

| Événement | Nouvelle connexion | Sessions ouvertes (IMAP, webmail) |
| --- | --- | --- |
| compte désactivé dans la console | refusée aussitôt | fermées aussitôt |
| compte désactivé, expiré ou supprimé dans l'annuaire | refusée en 2 minutes au plus, mots de passe d'application compris | fermées à la synchronisation suivante (15 minutes, réglable à partir de 5) |
| mot de passe changé dans l'annuaire | l'ancien est refusé en 2 minutes au plus | fermées à la synchronisation suivante (OpenLDAP : seulement avec le module `ppolicy`, qui date les changements) |

Pour couper tout de suite : **Synchroniser maintenant**. Certains contrôleurs de domaine acceptent eux-mêmes l'ancien mot de passe pendant une heure après un
changement (`OldPasswordAllowedPeriod` ; constaté avec Samba) : le nœud suit leur réponse.

Un mauvais mot de passe n'est présenté qu'une fois à l'annuaire par tranche de 5 minutes, et 5 échecs suspendent les essais 30 minutes : ni un logiciel resté sur
l'ancien mot de passe, ni un tiers qui essaie des mots de passe, ne verrouille le compte dans Active Directory. Gardez un seuil de verrouillage supérieur à 5, et un
délai de remise à zéro du compteur de 30 minutes au plus. Pendant la suspension, le dernier mot de passe accepté passe toujours ; un appareil neuf doit attendre.

## Connexion unique : Keycloak, Authentik, AD FS

Page **Configuration, Connexion unique**. Une personne déjà connectée chez votre fournisseur OpenID Connect ouvre son webmail sans rien ressaisir. La boîte
doit exister (console ou annuaire) : le fournisseur ne crée aucun compte. Ces réglages se combinent avec l'annuaire.

1. Renseignez le nom d'hôte de messagerie (Réglages) : les personnes doivent joindre le webmail par ce nom.
2. Chez le fournisseur, créez un client **confidentiel** (avec secret), flux « code d'autorisation », PKCE S256, adresse de retour
   `https://<nom d'hôte>/sso/retour`, retour de déconnexion `https://<nom d'hôte>/sso/connexion`.
3. Dans la console : adresse de l'émetteur, identifiant et secret du client, puis **Tester sans enregistrer**.

| | Émetteur | Champ | Remarques |
| --- | --- | --- | --- |
| Keycloak | `https://sso.exemple.fr/realms/<royaume>` | `email` | cochez « Email verified » sur les utilisateurs, ou fédérez l'annuaire avec « Trust email » |
| Authentik | `https://sso.exemple.fr/application/o/<application>/` | `email` | ajoutez `offline_access` aux étendues ; si le fournisseur annonce `email_verified: false`, corrigez sa correspondance d'étendue plutôt que de décocher le contrôle |
| AD FS | `https://adfs.exemple.fr/adfs` | `upn` ou `email` | « Exiger une adresse vérifiée » ne s'applique qu'au champ `email`, qu'AD FS n'atteste pas |

Le champ désigne le compte par son adresse, un alias personnel de l'annuaire, ou l'identifiant de l'annuaire (`sAMAccountName`, UPN). Une valeur qui désigne deux
comptes n'en ouvre aucun. Avec un champ autre que `email`, vérifiez que les personnes ne peuvent pas le choisir elles-mêmes chez le fournisseur.

- **Vérifications** : certificat, émetteur, signature (algorithmes asymétriques), destinataire, dates, `nonce`, `state` lié au navigateur, PKCE.
- **Compte désactivé chez le fournisseur** : le webmail redemande l'accord du fournisseur toutes les 5 minutes et se ferme s'il refuse. Injoignable, le fournisseur
  est toléré une heure. S'il ne délivre pas de jeton de renouvellement, la session dure 4 heures.
- **Déconnexion** : ferme le webmail ; un bouton ferme aussi la session de l'entreprise.
- **Double authentification** : si le fournisseur l'impose, décochez « Permettre aussi l'adresse et le mot de passe », sinon le mot de passe d'annuaire seul ouvre
  encore le webmail. IMAP, envoi et CalDAV utilisent toujours le mot de passe, ou un mot de passe d'application si le compte est
  [protégé](boites-acces.md#double-authentification-du-webmail).
- **Outlook classique, iPhone, clients CalDAV** : ils ne savent pas utiliser votre fournisseur. Ils se connectent avec l'adresse et le mot de passe, celui de l'annuaire ou
  celui du compte local. Avec un fournisseur seul, sans annuaire, donnez donc un mot de passe local à ces personnes.
- **Logiciels capables de XOAUTH2 ou OAUTHBEARER** : « Accepter les jetons des logiciels de messagerie ». Le jeton (JWT) doit être destiné à ce client (`aud` ou `azp`) ;
  il est aussi présenté à l'introspection du fournisseur. Une connexion IMAP déjà ouverte dure jusqu'à ce que le logiciel la ferme.

## Active Directory seul : session Windows

Sans Keycloak ni Entra, une personne connectée à son poste du domaine peut ouvrir le **webmail** sans rien saisir (Kerberos, SPNEGO). L'annuaire doit être activé.

1. Sur un contrôleur de domaine, créez un compte de service et son keytab, avec les commandes affichées dans la page **Connexion unique**. AES seulement : un keytab
   RC4 est refusé. Le mot de passe du compte ne doit plus changer ensuite, sinon refaites le keytab.
2. Déposez le keytab, indiquez les réseaux des postes du domaine, appliquez.
3. Par stratégie de groupe, placez `https://<nom d'hôte>` dans la zone **Intranet local** (Edge et Chrome la suivent ; sinon `AuthServerAllowlist`). Firefox :
   `network.negotiate-auth.trusted-uris`.

Le nom d'hôte doit être un enregistrement DNS de type A (avec un CNAME, le navigateur demande un ticket pour un autre nom), et l'heure du nœud juste à 5 minutes près.
Un poste sans ticket reçoit la page de connexion ordinaire. Hors des réseaux indiqués, la page propose seulement un bouton, parce qu'un navigateur hors du domaine
afficherait une fenêtre de mot de passe.

- Le ticket est vérifié par le service de connexion lui-même (`python3-gssapi`), pas par un module de nginx : aucune identité ne circule dans un en-tête qu'un client pourrait
  imiter. Le keytab, réduit aux clés AES de ce nœud, n'est lisible que par ce service.
- Seuls les comptes du domaine Kerberos du keytab sont admis ; un domaine approuvé est refusé (le même identifiant y désigne quelqu'un d'autre).
- Un ticket reste valable des heures après la désactivation du compte : l'annuaire est donc interrogé à chaque ouverture, et vérifie que le ticket porte bien le
  `sAMAccountName` actuel de la personne. Annuaire injoignable : la connexion attend, comme avec un mot de passe.

Ce que cela ne couvre pas :

| Usage | Avec Active Directory seul |
| --- | --- |
| Webmail | sans ressaisie (Kerberos) |
| Outlook classique (IMAP, SMTP), CalDAV et CardDAV, mobiles | adresse et mot de passe Windows, vérifiés en LDAPS ; Outlook peut le mémoriser |

Pour Outlook classique, la voie possible serait le mécanisme GSSAPI de Dovecot (`dovecot-gssapi`, SPN `imap/` et `smtp/`). Elle n'est pas livrée : nous n'avons pas pu vérifier
qu'Outlook sait l'utiliser en IMAP. Après un changement de mot de passe Windows, Outlook redemande le nouveau.

## Service de connexion

`spambuntu-boxes-sso.service` (127.0.0.1:11350, compte `spambuntu-sso`) tourne dès que l'annuaire, la connexion unique ou la [protection des accès](boites-acces.md) sont activés. Il vérifie les mots de
passe de l'annuaire et remplace la page de connexion de SOGo par la sienne (`/sso/`), y compris pour les comptes locaux (vérifiés par Dovecot).

```
IMAP, SMTP ─► Dovecot ─► fichier des comptes locaux, sinon ─► service de connexion ─► annuaire (LDAPS)
CalDAV ─► nginx (auth_request) ─► service de connexion ─► annuaire ; puis SOGo, avec un mot de passe interne
Webmail ─► /sso/ ─► service de connexion ─► POST /SOGo/connect avec un jeton opaque ─► SOGo ─► Dovecot, Postfix (XOAUTH2)
```

Choix de sécurité :
- **Pas de `SOGoTrustProxyAuthentication`.** Une fois activé, SOGo 5.12.4 tire aussi l'identité de l'en-tête `Authorization` envoyé par le client, sans
  vérifier le mot de passe (constaté sur banc : n'importe quel mot de passe ouvrait l'agenda). Aucune identité ne passe donc par un en-tête.
- **SOGo n'est pas relié directement au fournisseur d'identité** : il ne vérifie ni son certificat, ni `state`, ni l'émetteur et le destinataire des jetons.
- La session est ouverte par `/SOGo/connect`, comme avec la page d'origine : la protection anti-CSRF et la double authentification du webmail sont gardées. Le
  retour OpenID de SOGo (`/SOGo/?code=…`) n'aboutit jamais.
- Jetons opaques, dont seule l'empreinte est gardée, en mémoire (`/run`) : un redémarrage de la machine demande une nouvelle connexion.
- L'identifiant saisi n'entre jamais dans une recherche LDAP : l'entrée est retrouvée par son identifiant permanent.
- Port ouvert par systemd (`spambuntu-boxes-sso.socket`), pour qu'aucun autre compte ne le prenne pendant une relance, et réservé à nginx, SOGo et Dovecot
  (`spambuntu-local`) ; nginx ne publie que `/sso/`.

## Fichiers et commandes

`/etc/spambuntu/identity.json` (réglages), `/etc/spambuntu/secrets/identity.json` (secrets, root), `/etc/spambuntu/directory-accounts.json` (dernière liste
acceptée) : repris par la sauvegarde. `/etc/spambuntu-sso/`, `/etc/dovecot/spambuntu/identite.conf` et `/etc/nginx/spambuntu/sso.conf` sont regénérés par
`spambuntu-boxes apply`. Un secret enregistré n'est jamais réaffiché, et n'est pas réutilisé si le serveur ou le compte change.

```bash
sudo spambuntu-boxes-identity status | sync | accept | release ADRESSE | release --all
journalctl -u spambuntu-boxes-sso
```
