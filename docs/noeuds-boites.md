# Appairer un nœud Boîtes avec la passerelle

L'appairage remplace les réglages faits à la main des deux côtés (page Messagerie de la passerelle, page Réglages du nœud).

## En une étape
1. Console de la passerelle, **Nœuds Boîtes** : indiquez les domaines accordés (et, si vous voulez, l'adresse IPv4 du nœud), puis **Générer un code**.
2. Console du nœud, **Réglages**, **Appairer avec la passerelle** : adresse de la passerelle et code.
   En ligne de commande : `sudo spambuntu-boxes-link pair --gateway 10.0.0.2 --code XXXX-…`

Le code est valable 15 minutes, une seule fois. Dix codes erronés écartent l'adresse d'où ils viennent, pas les autres. Réseau : ports 8446 et 25 du nœud vers la passerelle, port 25 de la passerelle vers le nœud ; en IPv4 et sans
traduction d'adresses entre les deux (la passerelle livre à l'adresse d'où vient la demande). Reste à faire : une clé DKIM par domaine, page Authentification.

## Ce que cela règle
| Où | Quoi |
| --- | --- |
| Passerelle | chaque domaine accordé **et** hébergé par le nœud est dirigé vers lui (port 25) ; une destination précédente est remplacée et notée au journal d'audit |
| Passerelle | adresses valides de ces domaines (comptes, alias, sous-adresses `jean+x@`) : un inconnu est refusé tout de suite (550) |
| Passerelle | adresse du nœud dans les réseaux de confiance, avec une restriction : il n'envoie qu'au nom de ces domaines |
| Nœud | passerelle déclarée : port 25 ouvert pour elle seule, courrier sortant remis à elle |

Avec une passerelle de secours (`docs/passerelle-de-secours.md`), la passerelle annonce son adresse au nœud, qui lui ouvre aussi le port 25 : elle ne peut que livrer. Le
courrier sortant du nœud passe toujours par la principale. Le nœud doit avoir la même version.

Un compte ajouté ou supprimé est transmis en quelques secondes, au plus tard à l'annonce suivante (cinq minutes). Un domaine ajouté sur le nœud attend votre accord dans la page
« Nœuds Boîtes », sauf si vous l'aviez accordé d'avance.

La liste ne sert à refuser que si elle a moins d'une heure et contient au moins une adresse du domaine. Sinon la vérification choisie dans
Connexion SMTP s'applique, et les destinataires déjà connus restent acceptés : leur courrier attend le retour du nœud.

## Ce qu'un nœud compromis ne peut pas faire
- **Ajouter un domaine ou changer une destination** : le service du port 8446 (compte `spambuntu-nodes`, sans privilège) dépose les annonces ; `spambuntu-nodes`, en root, ne retient
  que ce que l'administrateur de la passerelle a accordé (`/etc/spambuntu-nodes/nodes.json`, que ce service ne peut pas écrire).
- **Se servir de la passerelle comme relais ouvert** : une classe Postfix par nœud (`spambuntu_node_N`) passe avant `permit_mynetworks` et refuse tout expéditeur d'enveloppe hors de ses
  domaines (550), sous-domaines compris : `filiale.exemple.fr` s'accorde à part ; seuls les avis sans expéditeur passent. Une adresse affichée d'un autre domaine n'est jamais signée en DKIM pour lui.
- **Se libérer en rompant l'appairage** : si son adresse fait aussi partie d'un réseau de confiance plus large (page Messagerie), il reste connu, sans aucun domaine, et son
  courrier sortant reste refusé jusqu'à ce que **vous** rompiez l'appairage sur la passerelle. Évitez ces réseaux larges : une autre adresse du même réseau n'a aucune restriction.
- **Occuper le service** : demandes bornées avant lecture, quatre connexions par nœud, 32 pour tous les inconnus (huit par adresse, 30 secondes).
- **Changer d'adresse de confiance** : une nouvelle adresse est signalée ; elle n'est adoptée que si vous la confirmez.

Il peut toujours envoyer du courrier indésirable au nom de ses propres domaines, et refuser ou accepter des destinataires chez lui : les limites et règles du
courrier sortant de la passerelle s'appliquent.

Confiance : autorité interne propre à cette liaison ; le code contient 60 bits de secret et 100 bits de l'empreinte de l'autorité, vérifiée avant tout envoi ; clé privée créée sur
le nœud (`/etc/spambuntu/link`, root seul) ; TLS 1.3 avec certificats des deux côtés, celui du nœud étant reconnu par son empreinte.

## Supervision
Toutes les cinq minutes, le nœud transmet : version, état des services, longueur de la file, disques, date et résultat de la dernière sauvegarde, échéance des
certificats. `sudo spambuntu-boxes-link show` affiche exactement ce qui part. Jamais de message, d'objet, d'expéditeur, de mot de passe, d'empreinte, de nom de personne ni de texte
d'erreur. L'état est dans la page Nœuds Boîtes ; les alertes suivent les surveillances et les seuils de la page Alertes et export :

| Problème du nœud | Surveillance |
| --- | --- |
| service arrêté | Service arrêté |
| file trop longue, disque presque plein, certificat bientôt expiré | mêmes seuils que la passerelle |
| sauvegarde en échec, ou aucune réussie depuis 48 heures | Sauvegarde planifiée en échec |
| muet depuis 15 minutes | Serveur de messagerie injoignable |

## Messages à retirer
Chaque minute, le nœud demande aussi à la passerelle s'il y a des messages livrés à mettre de côté : voir [protection du courrier](protection-courrier.md).

## Rompre
Des deux côtés, bouton **Rompre l'appairage** (nœud : aussi `sudo spambuntu-boxes-link unpair`). Le certificat est refusé aussitôt et l'adresse quitte les réseaux de confiance (rompu depuis le nœud : sauf réseau plus large, voir plus haut). Les domaines
gardent leur destination : changez-la dans Messagerie si besoin. Rompu depuis le nœud, la passerelle déclarée avant l'appairage revient ; s'il n'y en
avait pas, le courrier sortant attend. Rompu depuis la passerelle, le nœud l'apprend à l'annonce suivante et l'affiche ; son courrier sortant est refusé d'ici là.

**Avant de revenir à une version sans appairage** (retour arrière d'une mise à jour), rompez l'appairage depuis la passerelle : sinon l'adresse du nœud
resterait dans ses réseaux de confiance, sans la restriction qui la limite à ses domaines.

## Pour les développeurs
`mail/spambuntu_nodes.py` (décisions, root), `mail/spambuntu_nodes_gw.py` (service), `config/sections/nodes.py` (tables Postfix), `boxes/spambuntu_boxes_link.py` (nœud).
Unités : `spambuntu-nodes.service`, `spambuntu-nodes-sync.{service,path,timer}` ; nœud : `spambuntu-boxes-link.{service,path,timer}`. Huit nœuds au plus. Sans appairage, le port 8446 reste
fermé et la configuration de Postfix ne change pas. Sauvegardes : `/etc/spambuntu/link` (nœud), `/etc/spambuntu-nodes` (passerelle, « Fichiers de l'appliance »).
