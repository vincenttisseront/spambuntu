# Migrer de grommunio vers le nœud Boîtes

La reprise se fait en deux temps : un script lit le serveur grommunio et écrit un paquet, puis le nœud Boîtes importe ce paquet.
Le serveur grommunio n'est pas modifié et continue de fonctionner pendant la migration.

## Ce qui est repris

| Élément | Détail |
|---|---|
| Domaines, comptes | Ajoutés s'ils manquent. Un compte déjà présent sur le nœud n'est pas modifié. |
| Mots de passe | L'empreinte est reprise : les utilisateurs gardent leur mot de passe. |
| Alias | Repris. |
| Listes de diffusion | Reprises avec leurs expéditeurs autorisés (tous, membres, domaine, personnes choisies). |
| Boîtes partagées | Reprises avec leurs membres : ceux qui avaient accès à toute la boîte, ou à chacun de ses dossiers. L'envoi au nom de la boîte suit. |
| Partages | Dossiers de courrier, agendas et carnets partagés avec des personnes nommées ; droits d'un groupe : donnés à ses membres du moment. |
| Envoi de la part de | Repris quand le titulaire l'avait accordé (délégués d'Outlook). |
| Quotas | Celui de grommunio, relevé si les messages importés ne tiennent pas dedans. |
| Courrier | Arborescence complète, lu / suivi / répondu / transféré / brouillon, date de réception. |
| Agendas et tâches | Calendrier et Tâches vont dans l'agenda personnel, les autres agendas gardent leur nom. |
| Contacts | Carnet personnel et carnets supplémentaires. |
| Notes | Dossier de courrier « Notes ». |

## Ce qui n'est pas repris

Le rapport d'import liste, compte par compte, ce qui est à refaire à la main :

- règles de boîte et réponses d'absence, à recréer dans le webmail ;
- transferts automatiques : le nœud Boîtes les désactive volontairement (une adresse collectrice se fait avec un alias) ;
- dossiers publics, et dossiers ouverts à « tout le monde » ;
- accès à une partie seulement d'une boîte partagée : ici, elle s'ouvre en entier. Le rapport nomme les personnes et les dossiers ;
- calendrier partagé sans les tâches (ou l'inverse), quand les deux contiennent quelque chose : ils arrivent dans le même agenda ;
- « envoyer en tant que » une personne, posé par l'administrateur : elle peut l'accorder dans le webmail (Courrier, Délégation) ;
- listes de contacts Outlook, journal ;
- listes de diffusion par groupe ou classe ; membres extérieurs ; expéditeur autorisé donné par un domaine ou une adresse extérieure ;
- contenu des boîtes partagées sans dossier sur le serveur.

Un compte LDAP, sans mot de passe dans grommunio, est créé **verrouillé** : définissez son mot de passe dans la console (Comptes) avant de basculer.

L'import active le [partage](boites-partage.md) s'il en a besoin. Un second import ne rétablit pas un droit retiré sur le nœud, et ne touche plus aux membres d'une boîte déjà
partagée. Un nœud qui avait repris une liste comme alias (version précédente) garde l'alias : supprimez-le, puis relancez l'import. Avec `--user`, les listes ne sont pas reprises.

Outlook ne se connecte pas au nœud Boîtes comme à grommunio (ni MAPI ni ActiveSync) : les postes et les mobiles passent en
IMAP, SMTP, CalDAV et CardDAV.

## Avant de commencer

- Un nœud Boîtes installé et déclaré auprès de la passerelle ([boîtes](boites.md)).
- Sur le nœud, de la place pour le volume des messages sous `/var/vmail`, et autant pour le paquet.
- Un accès root au serveur grommunio.
- Une sauvegarde récente des deux machines.

## Étapes

1. Sur le nœud Boîtes, ouvrez la console, page **Migration**, et téléchargez `grommunio_export.py`.
2. Sur le serveur grommunio, en root :

   ```sh
   python3 grommunio_export.py --out /var/tmp/export-grommunio
   ```

   Options : `--domain exemple.fr`, `--user jean@exemple.fr` (répétables) pour un essai sur quelques boîtes, `--jobs N` pour
   le nombre de conversions en parallèle. Le script n'utilise que la bibliothèque standard de Python (3.6 ou plus récent).
3. Envoyez le paquet au nœud, avec le compte créé à son installation :

   ```sh
   tar -C /var/tmp/export-grommunio -cf - . | ssh COMPTE@CE-NOEUD 'cat > export-grommunio.tar'
   ```

4. Sur le nœud :

   ```sh
   sudo tar -C /var/lib/spambuntu/boxes/import --no-same-owner -xf export-grommunio.tar
   rm export-grommunio.tar
   ```

5. Dans la console, **Analyser** : rien n'est modifié. Lisez le rapport.
6. **Importer**.

En ligne de commande : `sudo spambuntu-boxes-migrate plan`, `import` (options `--user`, `--mirror`) et `status`.

## Bascule

L'import peut être relancé autant de fois que nécessaire : seul ce qui a changé est repris.

1. Quelques jours avant : export et import complets, puis essais avec quelques utilisateurs.
2. Le jour J, faites pointer la passerelle vers le nœud Boîtes pour les domaines migrés. Le nouveau courrier n'arrive alors
   plus sur grommunio.
3. Relancez l'export, le transfert et l'import pour reprendre les derniers changements.
4. Reconfigurez les postes et les mobiles.
5. Gardez le serveur grommunio éteint mais intact quelques semaines.

Ce que les utilisateurs ont modifié sur le nœud n'est jamais écrasé : un message lu, déplacé ou supprimé, un rendez-vous
modifié ou effacé restent tels quels. `--mirror` retire en plus ce qui a disparu de grommunio, et seulement ce que l'import
avait créé et que personne n'a touché depuis.

## Après l'import, ne revenez pas à la 0.4.0

La 0.4.0 refuse les empreintes reprises de grommunio (SHA512-CRYPT). Un retour arrière du nœud remettrait donc ses comptes d'avant la mise à jour : les
comptes repris disparaîtraient de la configuration, et leur courrier serait refusé (550). Les messages restent dans `/var/vmail` et la configuration
quittée dans `/var/lib/spambuntu/backups/avant-retour-*.tar.gz` : réinstaller la 0.5.0 et remettre son `boxes.json` rétablit tout. Si tous ces
mots de passe ont été changés depuis l'import, le retour arrière garde la configuration.

## Sécurité

- Le paquet contient tout le courrier et les empreintes des mots de passe. Supprimez-le des deux machines une fois la migration
  terminée : `/var/tmp/export-grommunio` sur grommunio, `/var/lib/spambuntu/boxes/import` sur le nœud.
- Le script refuse un dossier de sortie qu'un autre utilisateur pourrait modifier.
- L'import traite le paquet comme une donnée non fiable : liens refusés, chemins, adresses, empreintes et tailles vérifiés.
- Les empreintes reprises sont au format SHA512-CRYPT, moins coûteux à attaquer que l'Argon2id utilisé par le nœud. Un mot de
  passe redéfini dans la console est enregistré en Argon2id.

## Vérifié avec

grommunio (gromox 3.15) installé sur Debian 13 et un nœud Boîtes en Ubuntu 26.04, sur un petit jeu d'essai : messages
identiques à l'octet près, connexion IMAP et CalDAV avec le mot de passe d'origine, second passage après des changements des
deux côtés. Un serveur en production peut contenir des cas non rencontrés : commencez par quelques boîtes avec `--user`.
