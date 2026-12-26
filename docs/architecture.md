# Architecture

## Aujourd'hui (0.4.0)

Ces rôles peuvent être sur des machines différentes.

| Rôle | Ce qui y tourne | Liaison avec la passerelle |
| --- | --- | --- |
| Passerelle et gestion | Postfix, Rspamd, Redis, ClamAV, moteurs Spambuntu, console, portail, quarantaine, journaux | |
| Sandbox | worker de détonation, une microVM jetable par fichier | le worker appelle la passerelle, port 8444, TLS avec certificats des deux côtés, appairage par code depuis la console |
| Boîtes | Dovecot, SOGo, Postfix : comptes, webmail, agendas, contacts (Ubuntu 26.04, ISO distincte) | la passerelle lui livre le courrier (port 25) ; il envoie par elle, et elle signe ; il l'appelle sur le port 8446 pour recevoir ses ordres, sa version et transmettre son état (voir `docs/noeuds.md`) |
| Passerelle de secours | une seconde passerelle complète, publiée comme second MX, qui recopie les réglages de la première | elle appelle la principale, port 8447, TLS avec certificats des deux côtés, appairage par code ; elle livre directement aux serveurs de messagerie (voir `docs/passerelle-de-secours.md`) |
| IA | un serveur Ollama installé par vous | la passerelle appelle le serveur en HTTPS, avec jeton et autorité de certification privée au besoin |

Un worker peut être ajouté ou retiré sans interruption : plusieurs se partagent la file d'analyse.

### Attente et repli

* **IA** : interrogée pendant la réception du message, avec un délai maximal réglable. Passé ce délai, le message suit les
  règles sans son avis.
* **Sandbox** : le message est retenu jusqu'au verdict, dans la limite réglée, puis livré ou gardé selon votre choix ; ou
  livré tout de suite, avec une alerte si le verdict arrive ensuite et qu'il est mauvais.

## Cible : un nœud par rôle

Toutes les machines s'administrent déjà depuis la passerelle. L'objectif est de séparer aussi la **gestion** (console, quarantaine, journaux, mises à jour) de la **passerelle** (réception et
analyse), avec une seule ISO et le choix du rôle à l'installation. Le travail à prévoir :

| Sujet | Point de départ dans le code | À construire |
| --- | --- | --- |
| Configuration | sections JSON validées puis appliquées par un programme root (`spambuntu-config`) | envoi signé des sections de la gestion vers la passerelle, compte rendu d'application |
| Quarantaine | file « hold » de Postfix et index SQLite sur la passerelle | copie des messages vers la gestion, ordres de libération et de suppression à distance |
| Journaux et événements | fichiers JSON par moteur, lus par la page Menaces | transport vers la gestion, avec reprise après coupure |
| Confiance entre nœuds | autorité interne, appairage par code et révocation (sandbox) | la même mécanique pour la gestion |
| Mises à jour | la passerelle signe une copie de sa version et les workers la suivent (`spambuntu-update relay` et `node`) | la même copie, envoyée par la gestion aux passerelles, avec contrôle de compatibilité |
| Nœud IA | client Ollama complet | rôle « IA » de l'ISO : Ollama, modèles, certificat |

Pour s'intégrer sans conflit, un nouveau rôle ajoute ses manifestes (`manifest.d/`, directive
`role`), ses unités, sa liste de paquets et ses pages, sans modifier `install.sh` au-delà de la liste des rôles.

À décider avant de commencer : volume de messages attendu, GPU sous VMware (attribution directe ou vGPU), maintien d'une
installation tout-en-un pour les maquettes.
