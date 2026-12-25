# Quarantaine

Les messages retenus restent dans la file « hold » de Postfix. La console les présente dans la page **Quarantaine**, en deux
classes : **ordinaire** (gérable par son destinataire) et **à examiner** (réservé à l'administrateur : programme malveillant,
hameçonnage, fraude, usurpation, score très élevé, analyse impossible, ou dossier réservé).

## Retrouver un message

Les dossiers sont affichés en haut de la liste avec leur nombre de messages ; un point rouge signale un dossier qui contient
des messages à examiner. La recherche porte sur l'expéditeur, le destinataire, l'objet, l'identifiant de file et le Message-ID.

## Décider

| Action | Effet | Droit |
| --- | --- | --- |
| Légitime : libérer | remet le message et entraîne le filtre bayésien | libérer ou supprimer |
| Libérer après analyse | message à risque, avec confirmation | libérer un message dangereux |
| Destinataires | libère seulement pour ceux que vous cochez ; les autres gardent leur exemplaire retenu | libérer ou supprimer |
| Spam : supprimer | supprime et entraîne le filtre | libérer ou supprimer |
| Approuver / bloquer pour l'organisation | ajoute l'adresse ou le domaine aux listes de la page Règles | modifier les réglages |
| Déplacer | change le dossier ; un danger détecté réserve toujours le message, sauf si vous le levez explicitement | libérer ou supprimer |
| Notes d'analyse | visibles des administrateurs seulement | libérer ou supprimer |
| Télécharger (.eml), envoyer une copie | l'original, liens et pièces jointes actifs, vers votre poste ou une adresse de vos domaines | libérer un message dangereux |

Un expéditeur approuvé doit être authentifié pour que l'approbation ait un effet. Toute action est inscrite dans
`/var/log/spambuntu/quarantine.log` et dans les événements (`/var/log/spambuntu/quarantine/events.jsonl`).

## Demandes

L'onglet **Demandes** liste les libérations à valider et les messages réservés que des utilisateurs réclament (voir
[digest-et-portail.md](digest-et-portail.md)). Accepter remet le message au seul demandeur.

## Conservation

Onglet **Conservation** (section `quarantine`), nettoyage toutes les heures :

* 30 jours par défaut, réglables pour le courrier ordinaire, pour les messages réservés et pour chaque dossier ;
* taille maximale (4 Go par défaut) : au-delà, les messages les plus anciens sont supprimés, le courrier ordinaire d'abord,
  jamais un message de moins de 24 heures. La page signale un plafond dépassé malgré cela ;
* après une mise à jour depuis la 0.3.0, qui ne supprimait rien, les messages déjà retenus sont gardés au moins 7 jours.

## Fonctionnement

Un index SQLite (`/var/lib/spambuntu/quarantine/index.db`) évite de relire chaque message à chaque affichage. La file de
Postfix fait foi : l'index se met à jour tout seul, et se reconstruit s'il est supprimé. Il contient aussi les notes et les
reclassements : s'il est abîmé, il est mis de côté (`index.corrompu`) et les messages déjà présents sont réservés à
l'administrateur, car un reclassement a pu être perdu.

Postfix ne sait pas retirer un destinataire d'un message en file. Pour libérer un seul exemplaire, la passerelle remet une
copie identique par le service privé `spambuntu-inject` (un socket ouvert à root et à Postfix seulement), sans nouvelle
analyse, et retient que ce destinataire est servi.

```bash
spambuntu-quarantine status
spambuntu-quarantine purge --dry-run
spambuntu-quarantine release ID --to marie@exemple.fr
```

## Pour un moteur d'analyse

Le module `spambuntu_quarantine` et la commande du même nom offrent des fonctions stables, réservées à root :

| Python | Commande | Effet |
| --- | --- | --- |
| `hold(qid, folder=, reasons=, actor=, index=)` | `hold ID --folder D --reason TEXTE --actor NOM` | retient un message encore en file, puis le classe |
| `classify_message(qid, folder=, access=, reasons=, actor=, index=)` | `classify ID --folder D --access admin --reason TEXTE --actor NOM` | change le dossier, la classe et le motif |
| `act("release", qid, actor, index=, confirm_danger=True, only_folder=)` | `release ID --actor NOM --confirm-danger --if-folder D` | libère, seulement si le message est encore dans ce dossier |

`index` vient de `open_index()`. Le dossier `analyse` (« Analyse en cours ») est connu d'office. `--if-folder` évite de
libérer un message qu'un administrateur a reclassé entre-temps. Une erreur lève `QuarantineError` (`{"ok": false}`).
