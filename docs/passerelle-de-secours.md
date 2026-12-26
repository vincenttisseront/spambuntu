# Passerelle de secours (second MX)

Une seconde passerelle Spambuntu, sur un autre site si possible, reçoit le courrier quand la principale ne répond plus. Elle filtre avec les mêmes réglages et livre
directement à vos serveurs de messagerie ; s'ils sont arrêtés eux aussi, elle garde le courrier et réessaie.

## Mise en place
1. Installez la seconde passerelle avec la même ISO et la même version. Donnez-lui un nom d'hôte complet (page Messagerie), par exemple `mx2.exemple.fr`.
2. Console de la principale, **Passerelle de secours**, « Cette passerelle est la principale » : durée de conservation, puis **Générer un code**.
3. Console de la seconde, même page, « Cette passerelle servira de secours » : adresse de la principale et code. En ligne de commande : `sudo spambuntu-secours join --gateway 192.0.2.10 --code XXXX-…`
4. Publiez les enregistrements MX affichés par la principale, puis **Vérifier le DNS** :

```
exemple.fr.  IN MX 10 mx1.exemple.fr.
exemple.fr.  IN MX 20 mx2.exemple.fr.
```

`mx2` a besoin d'un enregistrement A public. Si vous publiez une politique MTA-STS, ajoutez-y `mx: mx2.exemple.fr` et donnez-lui un certificat reconnu.
5. Activez les alertes sur la principale : la seconde les reprend, et c'est elle qui vous préviendra quand la principale sera arrêtée.

| Flux à ouvrir | Pourquoi |
| --- | --- |
| internet → seconde, port 25 | recevoir le courrier |
| seconde → principale, ports 8447 et 25 | recopier les réglages ; voir si la principale répond |
| seconde → serveurs de messagerie, port 25 | livrer, et vérifier les destinataires |

Un nœud Boîtes appairé à la principale ouvre lui-même son port 25 à la seconde dans les cinq minutes. Un autre serveur (Exchange…) doit accepter son adresse comme celle de la principale.
**Si la seconde ne peut pas joindre vos serveurs, elle garde le courrier au lieu de le livrer. S'ils répondent mais la refusent (« 530 », « 550 5.7.x »), elle diffère (450) : l'expéditeur garde le message et réessaie.** La page de la principale signale les deux cas.

## Ce qui est recopié
De la principale vers la seconde, en deux minutes au plus (dix pour les adresses vérifiées auprès de vos serveurs), jamais dans l'autre sens : domaines et destinations, seuils, règles, listes de l'organisation et personnelles, groupes et annuaire
synchronisé, authentification, pièces jointes, antivirus et YARA, liens, bannières, réputation, sandbox, menaces, IA, contrôles SMTP, politiques TLS, conservation de la quarantaine, alertes.

Restent propres à chaque machine : nom d'hôte, certificats, relais sortant, portail et résumé, comptes de la console, sauvegardes, export SIEM, clés DKIM, rapports DMARC, archivage, retrait après livraison. Les réseaux de confiance ne
sont pas recopiés, et ceux de la seconde sont retirés. Elle ne tient pas non plus les adresses privées (10.x, 192.168.x…) pour internes : leur courrier est filtré comme celui d'internet.

La console de la seconde refuse de modifier un réglage recopié. Changé par un autre moyen, il est remis à la minute suivante.

## Destinataires inconnus
| Situation | Réponse de la seconde passerelle |
| --- | --- |
| Adresse connue de l'annuaire ou d'un nœud Boîtes | acceptée |
| Domaine dont la principale tient la liste (annuaire strict, nœud Boîtes), adresse absente | refusée (550) |
| Liste d'un nœud Boîtes vieille de plus d'une heure | le nœud est interrogé, au lieu de refuser |
| Autre domaine | votre serveur est interrogé, comme sur la principale |
| Votre serveur ne répond pas | acceptée si la principale l'avait déjà vérifiée ; sinon différée (450), l'expéditeur réessaie |

Elle n'accepte donc pas une adresse qu'elle refusera ensuite. Exceptions, comme sur la principale : une adresse supprimée pendant la panne, et la vérification réglée sur « Aucune » (la page le signale).

## Relais et alertes
Chaque minute, la seconde essaie le port 25 de la principale et de vos serveurs. Deux essais manqués : relais noté au journal d'audit et alerte critique, envoyée par la seconde. Retour : durée et
nombre de messages dans la page. La file repart dès qu'un serveur revient.

La mise en relais ne dépend pas de ce contrôle : ce sont les expéditeurs qui choisissent le MX suivant. Même quand tout va bien, la seconde reçoit un peu de courrier, surtout du spam.

| Alerte (surveillance « Serveur de messagerie ou DNS injoignable ») | Envoyée par |
| --- | --- |
| la principale ne répond plus, relais pris | la seconde ; la principale aussi si seul son port 25 est touché |
| la seconde est muette depuis 15 minutes, ou ne joint pas un serveur | la principale |
| réglages non recopiés ou refusés | les deux |
| un serveur refuse le courrier de la seconde | les deux |
| la principale répond sans confirmer ses réglages depuis 15 minutes | la seconde |

## Ses messages
**Voir ses messages**, sur la principale : les 100 derniers retenus et analysés, mis à jour toutes les cinq minutes, en lecture seule. Pour libérer un message, ouvrez la console de la seconde.

## Rompre, revenir en arrière
Retirez d'abord le MX de la seconde et attendez sa durée de vie. Puis, dans sa console, « Ne plus être une passerelle de secours » :
- **Remettre les réglages d'avant l'appairage** : refusé tant qu'un MX la désigne ou que du courrier attend (sinon ce courrier serait refusé pour de bon) ; « Rompre quand même » passe outre.
- **Garder ceux de la principale, pour la remplacer** : si la principale est perdue. Restent à régler : réseaux de confiance, annuaire, clés DKIM, portail, appairage des nœuds Boîtes.

Rompu depuis la principale, la seconde n'est plus mise à jour ; elle filtre encore avec les derniers réglages, et le signale, jusqu'à ce que vous rompiez aussi chez elle.

## Limites
- Courrier **entrant** seulement : le courrier sortant de vos serveurs et des nœuds Boîtes attend le retour de la principale.
- Ne sont pas recopiés : l'apprentissage (filtre bayésien, habitudes des expéditeurs, IBAN connus) et les workers du sandbox. Sans worker appairé avec elle, la seconde applique votre choix « sans verdict ».
- Les liens réécrits par la seconde s'ouvrent sur le portail de la principale : ils ne marchent pas pendant sa panne.
- Les utilisateurs ne voient pas dans leur résumé ce que la seconde retient, sauf si vous y réglez un portail et un résumé.
- Un compte créé pendant une panne de la principale est refusé par la seconde si l'annuaire est strict. Limites par expéditeur et liste grise : chaque passerelle a ses compteurs.
- Archivage : la seconde ne recopie ni ce réglage ni les clés. Activez-le aussi dans sa console, sinon le courrier accepté pendant une panne n'est dans aucune archive.
- Retrait après livraison : les nœuds Boîtes n'obéissent qu'à la principale. Un message livré par la seconde et reconnu dangereux ensuite ne peut pas être retiré depuis la console.
- Une seule passerelle de secours, en IPv4 vers la principale.

## Sécurité
- La principale ne fait confiance à la seconde pour rien : aucun courrier ni réglage n'en vient, seulement un état et une liste de messages, bornés et nettoyés.
- La seconde obéit à la principale et reçoit ses secrets de filtrage (jeton du serveur d'IA, clé Spamhaus, mot de passe d'un proxy, adresse du webhook, clé de signature des liens réécrits) : protégez-la autant. Ni le mot de passe de l'annuaire, ni celui du relais sortant, ni les clés DKIM ne lui sont transmis.
- Le service du port 8447 (compte `spambuntu-secours`, sans privilège) transmet un contenu chiffré pour la seconde et signé par root : il ne peut ni le lire, ni le changer, ni rejouer une version plus
  ancienne, ni taire un changement plus de 15 minutes sans alerte sur la seconde (root signe l'état publié chaque minute). Exception : l'appairage lui-même passe par lui ; compromis à ce moment-là, il pourrait se substituer à l'une des deux machines.
- Qui peut créer un code (droit de modifier la configuration, ou console compromise) peut appairer sa propre machine et recevoir ces secrets : l'appairage est inscrit au journal d'audit.
- L'adresse annoncée aux nœuds Boîtes passe par le service du port 8446 : compromis, il pourrait leur faire ouvrir le port 25 à une autre adresse, dont le courrier arriverait sans filtrage.
- Code valable 15 minutes, une fois, 60 bits de secret et 100 bits de l'empreinte de l'autorité ; TLS 1.3 avec certificats des deux côtés ; mêmes limites de connexions que pour les nœuds Boîtes.

## Pour les développeurs
`mail/spambuntu_secours.py` (décisions, root), `mail/spambuntu_secours_gw.py` (service), `config/sections/secours.py` (Postfix), `webui/pages/secours.py`. Unités : `spambuntu-secours.service`,
`spambuntu-secours-sync.{service,path,timer}`. État : `/etc/spambuntu-secours` (sauvegardé, « Fichiers de l'appliance »), `/var/lib/spambuntu/secours-etat`. Sans appairage, le port 8447 reste fermé et la
configuration de Postfix ne change pas. Essai complet : `tools/bench/secours.sh recette`.
