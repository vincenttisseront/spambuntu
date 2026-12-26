# Nœud Boîtes : boîtes partagées, partages et listes de diffusion

Page **Courrier, Partage et listes** de la console du nœud. Rien n'est activé à l'installation : tant que vous n'utilisez pas ces fonctions, le nœud se
comporte comme avant.

## Boîtes partagées (contact@, compta@…)

1. **Permettre le partage**, puis **Nouvelle boîte partagée** : créez une boîte, ou partagez un compte existant (ses messages sont gardés, son mot de
   passe n'ouvre plus rien, les partages que son titulaire avait accordés sont retirés).
2. Ajoutez des membres : une adresse par ligne, ou `groupe:ventes@exemple.fr` pour un groupe de l'annuaire qui a une adresse.

| Accès | Lire | Classer, supprimer, créer des dossiers | Envoyer au nom de la boîte |
| --- | --- | --- | --- |
| Lire seulement | oui | non | non |
| Lire et envoyer | oui | non | oui |
| Lire et classer | oui | oui | non |
| Lire, classer et envoyer | oui | oui | oui |

- **Webmail** : la boîte est sous « Autres utilisateurs », son agenda et son carnet sont ajoutés à ceux du membre. En réponse, l'expéditeur proposé est la boîte.
- **Outlook classique, Thunderbird** : la boîte apparaît dans le compte du membre, dossier `Partages/contact@exemple.fr`. Pour écrire en son nom depuis Outlook, ajoutez
  un second compte de courrier : adresse `contact@exemple.fr`, mais **identifiant et mot de passe du membre** (IMAP 993, SMTP 465).
- L'état « lu » est commun à tous les membres. Un message envoyé va dans les « Envoyés » de celui qui l'a écrit, pas dans ceux de la boîte.
- Personne ne se connecte directement à une boîte partagée. Un membre ne peut ni inviter quelqu'un, ni supprimer la boîte de réception.
- Une adresse qui a déjà servi demande, comme pour un compte, de dire si l'ancien courrier est repris ou mis de côté.
- Quota et nom se règlent sur la page de la boîte ; alias et suppression, dans Alias et Comptes.

## Partages entre utilisateurs

Chacun partage lui-même, dans le webmail, avec des personnes nommées :
- **dossier de courrier** : menu du dossier, « Partage… » (demande « Permettre le partage ») ;
- **agenda, carnet** : menu de l'agenda ou du carnet, « Partage… » (toujours disponible) ;
- **envoi en son nom** : menu de son compte de courrier, « Délégation… » (demande « Permettre d'envoyer au nom d'une autre personne »). C'est l'accord du titulaire :
  l'administrateur peut le retirer, pas le donner. Le message porte l'en-tête `Sender` de celui qui l'a envoyé ; Outlook affiche « X de la part de Y ».

L'onglet **Partages entre utilisateurs** les montre tous et permet de les retirer. Sans « Permettre d'envoyer… », le webmail propose encore « Délégation… »,
mais les envois sont refusés. Un droit « Administrer » donné sur un dossier permet à la personne de le partager à son tour.

## Listes de diffusion

| Qui peut écrire | Preuve demandée |
| --- | --- |
| Ses membres | connexion à ce nœud avec un compte membre |
| Toute personne du domaine | connexion à ce nœud avec un compte du domaine de la liste |
| Des personnes choisies | connexion avec l'un de ces comptes |
| Tout le monde | aucune |

Une adresse de membre seulement affichée dans un message venu d'internet ne suffit jamais. Membres : comptes, boîtes partagées, autres listes et groupes de l'annuaire de
ce nœud. **Une adresse extérieure est refusée** : la liste réexpédierait vers internet des messages que son serveur n'a pas écrits. Dans une liste imbriquée, seule la règle
de la première s'applique.

Une liste n'est ni un relais ni une source d'avis :
- le message repart sans expéditeur d'enveloppe : une boîte pleine ne déclenche aucun avis, ni vers un inconnu usurpé, ni avec les noms des membres. L'échec est dans le journal de Postfix ;
- sont écartés les avis de non-remise, les réponses automatiques et les messages déjà passés par une liste ;
- la passerelle appairée n'apprend que les listes ouvertes à tous : elle refuse les autres pendant la session. Avec une passerelle non appairée, un message extérieur vers
  une liste réservée est écarté **sans avis**, et noté dans le journal (`journalctl -u spambuntu-boxes-policy`).

**Courrier interne filtré par la passerelle** ([protection](protection-courrier.md)) : un message à une liste réservée part vers la passerelle adressé directement aux membres, car il
en reviendrait sans la preuve de qui l'a écrit. Il n'a donc pas l'en-tête `List-Id`, un avis de non-remise éventuel cite le membre, et la surveillance des comptes compte
chaque membre comme un destinataire : pour une grande liste, inscrivez l'auteur parmi les envois en nombre autorisés.

## Ce qui coupe un accès, et quand

| Événement | Effet |
| --- | --- |
| membre retiré, ou passé en lecture seule, dans la console | envois refusés aussitôt, même dans une session ouverte ; IMAP fermé en 2 à 3 secondes ; webmail et CalDAV à la requête suivante |
| groupe de l'annuaire modifié | à la synchronisation suivante (15 minutes, réglable à partir de 5), ou tout de suite avec « Synchroniser maintenant » |
| partage d'un dossier retiré par son auteur | nouvelle ouverture refusée aussitôt ; session fermée en moins d'une seconde |
| délégation retirée par son auteur | envoi suivant refusé |
| compte supprimé dans la console | tous ses droits, donnés et reçus, sont effacés : le recréer n'en rend aucun |
| adresse donnée à quelqu'un d'autre (`spambuntu-boxes-holder decide ADRESSE --other`, ou la console) | idem, compte disparu de l'annuaire compris ; tant qu'un accès subsiste, la décision est refusée et rien n'est déplacé |
| compte devenu boîte partagée, ou l'inverse | second facteur, mots de passe d'application et sessions du compte cessent de valoir (la « clé » du registre des titulaires change) |
| boîte de l'annuaire réattribuée (`spambuntu-boxes-identity release ADRESSE`) | idem |

Un message déjà téléchargé par un logiciel de messagerie y reste.

## Fonctionnement

- `/etc/spambuntu/sharing.json` : réglages, membres, listes (sauvegardé). Une boîte partagée est un compte ordinaire de `boxes.json` ou de l'annuaire, dont la connexion est
  bloquée tant qu'elle est partagée.
- **IMAP** (`/etc/dovecot/spambuntu/partage.conf`) : un espace de noms par boîte, désactivé par défaut ; le compte de chaque membre, dans le fichier `users`, l'active et porte son groupe.
  Les droits ne sont donc pas dans la boîte : en retirer un les retire partout, dossiers futurs compris. Les partages entre utilisateurs sont des ACL de Dovecot (`dovecot-acl`).
- **Envoi** : `spambuntu-boxes-policy.service` (compte `spambuntu-partage`, sans réseau ni accès aux messages) répond à Postfix par deux sockets : table des expéditeurs
  (`smtpd_sender_login_maps`) et milter. Le milter refuse aussi un **en-tête From ou Sender** d'un domaine du nœud qui n'appartient pas au compte. Les règles sont relues à chaque changement, les
  délégations dans la base au moment de l'envoi. **Service arrêté : plus aucun envoi n'est accepté** (réponse 4xx), et le courrier entrant attend sur la passerelle ; il repart seul et figure au
  tableau de bord.
- **Listes** : service `spambuntu-list` de `master.cf`, qui revérifie le droit d'écrire sur l'adresse finale.
- **Retrait par l'auteur** : Dovecot signale chaque changement d'ACL à `spambuntu-boxes-revoke.service`, qui ferme les sessions de la personne visée.
- `doveadm kick` (Dovecot 2.4.2) annonce « kicked » sans rien fermer quand la session a ouvert le dossier d'un autre utilisateur. `spambuntu_boxes.close_sessions` arrête donc le processus lui-même.

```bash
sudo spambuntu-boxes-sharing show
sudo spambuntu-boxes-sharing forget ADRESSE      # retire tout ce qui a été donné à cette adresse et par elle
echo '{"op": "shared.save", "args": {"address": "contact@exemple.fr", "create": "new", "name": "Contact", "members": [{"who": "jean@exemple.fr", "write": true, "send": true}]}}' \
  | sudo spambuntu-boxes-sharing change
```

**Pour la console** : `webui/boites_partage.py` sépare les opérations (`LocalNode.read()`, `LocalNode.change(op, args)`) de l'affichage. Un autre transport n'a que ces deux méthodes à
fournir à `routes(bp, kit, node)`. Les opérations de `boxes/spambuntu_boxes_sharing.py` (`OPERATIONS`) sont des fonctions pures sur les réglages ; le programme root les valide et les applique.

## Limites

- Le partage se donne à des personnes nommées ; un utilisateur ne partage pas avec un groupe de l'annuaire (la console, si, pour les boîtes partagées).
- Un dossier partagé par un collègue n'apparaît dans Outlook qu'après abonnement (« Dossiers IMAP… »). Ceux d'une boîte partagée sont abonnés d'office, sauf les dossiers créés ensuite.
- Un nom affiché entre guillemets peut contenir n'importe quel texte, même une adresse : seule l'adresse réelle de l'expéditeur est contrôlée.
- Pas de réponse d'absence propre à une boîte partagée ni à une liste.
- Rien d'autre que le journal de Postfix ne dit quel membre a envoyé un message au nom d'une boîte partagée ; aucun journal ne dit lequel a supprimé un message.
- Base du webmail arrêtée : les envois au nom d'un titulaire qui a accordé une délégation sont refusés (550), pas différés. Les autres passent.
- Un contrôle des envois bloqué sans être arrêté n'est pas relancé : Postfix diffère tout (4xx) après 30 secondes d'attente par message.
- Un utilisateur qui donne et retire sans cesse un partage à un collègue ferme à chaque fois les sessions de ce collègue ; c'est inscrit au journal (`spambuntu-boxes-revoke`).
- Outlook lui-même n'a pas été essayé : IMAP, SMTP et CalDAV l'ont été avec de vrais clients de test, le webmail au navigateur.
