# Archivage du courrier

Désactivé par défaut. Page **Archivage** (réglages, état) et page **Archive** (recherche, lecture, export, gels).

## Ce qui est archivé
Chaque message **accepté** par la passerelle, tel qu'elle l'a reçu : avant bannières, réécriture des liens, retrait de pièces et signature DKIM. Reçu, envoyé, mis en
quarantaine (réglable), ou accepté puis supprimé sans avis par une règle. Avec lui : enveloppe, adresse du serveur, sort, date.

Ne sont pas archivés :
- un message refusé ou différé (il n'a pas été accepté ; s'il est représenté, il sera archivé alors, parfois deux fois si le dernier essai a échoué après la copie) ;
- le courrier entre deux boîtes d'un même nœud Boîtes : il ne passe pas par la passerelle ;
- les messages de la passerelle elle-même (résumés, avis, copies libérées de la quarantaine : l'original est déjà archivé) ;
- les personnes et domaines exclus. Pour un envoi, c'est l'expéditeur d'enveloppe qui compte : si vos serveurs laissent un utilisateur en changer, il peut prendre celui d'une personne exclue. Un message qui a aussi un destinataire non exclu est archivé, liste complète des destinataires comprise ;
- ce qui a été reçu avant l'activation.

## Si l'archive est en panne ou pleine
Le message est livré. Attente maximale : 10 secondes pour le premier message face à un service muet, puis aucune pendant 30 secondes ; aucune si le service est arrêté.
Le module Rspamd note l'échec dans son journal ; toutes les cinq minutes `spambuntu-archive tick` (root) le relit, inscrit dans la chaîne une entrée « trou » (enveloppe, date, cause, sans
le contenu, perdu) et lève une alerte. Un message accepté sans aucune trace du module compte aussi comme un trou.
Cette lecture se fait sur la ligne du module, jamais sur le bilan de Rspamd : l'expéditeur en choisit une partie et pourrait y cacher un trou.
Un service resté muet peut avoir fini par écrire la copie : un trou signalé est donc parfois comblé, jamais l'inverse.

Rien n'est effacé pour faire de la place. Deux seuils arrêtent l'archivage : la taille maximale choisie, et l'espace laissé au courrier (5 Go par défaut).

## Ce que le mécanisme montre
- Un message archivé n'a pas changé : le contenu est comparé à la chaîne avant chaque lecture ou export.
- Rien n'a été retiré, ajouté ou déplacé **en amont d'un maillon dont une copie existe hors de l'appliance**. Deux façons de sortir ce maillon :
  - l'export SIEM (Alertes et export) : la dernière empreinte est émise au plus toutes les heures (`archive`, `head`) ;
  - un service d'horodatage RFC 3161 : une fois par jour, un tiers signe l'empreinte et l'heure. Il ne reçoit rien d'autre. Donnez le certificat de son autorité,
    sinon la signature n'est pas contrôlée.
- Les effacements à échéance et les trous connus figurent dans la chaîne. Le service qui écrit ne peut pas en inventer : le contrôle les compare à la liste des effacements décidés par root
  (`archive-admin/purges.jsonl`).

## Ce qu'il ne montre pas
- **Sans copie extérieure d'un maillon, qui est root sur l'appliance (ou sur l'hyperviseur) peut tout reconstruire** sans laisser de trace. Entre deux copies extérieures, la même
  limite vaut pour la période la plus récente.
- Les dates sont celles de l'horloge de l'appliance. Le tiers prouve seulement « existait avant ».
- Ni l'identité de l'expéditeur, ni la remise dans la boîte, ni la lecture par le destinataire.
- Le service d'écriture détourné peut encore remplacer un message reçu depuis le dernier ancrage (cinq minutes) : rien ne l'atteste avant.
- Que rien d'autre n'a existé : voir les trous, le périmètre et les périodes d'arrêt.
- **Aucune conformité n'est revendiquée** (NF Z42-013, ISO 14641, eIDAS, archivage à valeur probante au sens d'une certification). La valeur d'un export est appréciée par le juge.
  Pour une obligation légale précise, faites valider le dispositif par un juriste, ou utilisez un tiers archiveur.

## Ce que votre organisation doit traiter
Spambuntu ne le fait pas à votre place :
1. **Finalité et base légale** écrites ; un archivage « au cas où » n'en est pas une. Inscription au registre des traitements.
2. **Durée** justifiée par cette finalité. La valeur par défaut (365 jours) n'est qu'un exemple.
3. **Analyse d'impact** (AIPD) : à évaluer, l'archivage de tout le courrier de salariés s'y prête.
4. **Information** des utilisateurs, et des correspondants extérieurs (mentions d'information) ; consultation du comité social et économique avant la mise en service.
5. **Messages personnels et secret professionnel** : un message identifié comme personnel ne se lit pas librement. Excluez la médecine du travail, les représentants
   du personnel, les avocats, le délégué à la protection des données.
6. **Qui consulte**, pour quels motifs, et qui relit le journal d'audit.
7. **Droits des personnes** : l'accès passe par la recherche et l'export. L'effacement d'un message isolé avant son échéance **n'existe pas** : il viderait l'archive de son sens. Prévoyez la réponse à une telle demande.
8. **Gels** : un gel suspend l'effacement ; il doit être motivé et levé dès qu'il n'a plus d'objet.

## Accès
Droit « Rechercher, lire, exporter et geler le courrier archivé » (`archive.read`), porté par le rôle **Archiviste**. Le rôle Administrateur ne l'a pas : il peut le donner, c'est inscrit au
journal d'audit. Un administrateur peut donc s'attribuer ce droit : c'est tracé, pas empêché. Séparez les comptes, exportez le journal vers un SIEM.

`spambuntu-archive` (root) vérifie lui-même le ticket signé de l'archiviste, exige un motif et écrit au journal **avant** de répondre ; journal indisponible, rien n'est rendu. Une console
compromise ne lit donc l'archive que pendant qu'un archiviste est connecté. Un export est en clair ; il reste une heure au plus dans `/var/lib/spambuntu/downloads`, lisible par le compte de la console.

## Conservation
Un message est effacé le lendemain de son échéance, sauf gel. Une durée raccourcie ne s'applique qu'après sept jours : le temps de voir une erreur ou une malveillance.
Si l'horloge avance de plus de quatre jours d'un coup (machine restée éteinte, heure fausse), aucun effacement pendant sept jours, et une alerte. Si le registre des gels est illisible, rien ne s'efface.
Quand un segment (un jour) n'a plus de message, sa clé est détruite aussi. La chaîne garde numéro, date, taille et empreintes, sans donnée nominative. Désactiver l'archivage n'arrête ni la lecture ni l'effacement.

## Chiffrement
AES-256-GCM, une clé par segment, chiffrée pour une clé publique X25519. Le service qui écrit (`spambuntu-archive`) n'a que la clé publique : il ne relit pas les segments fermés.
La clé privée est dans `/etc/spambuntu-archive/keys`, root seul, **sur la même machine** : le chiffrement protège une copie de l'archive (sauvegarde, réplication) et contre un service
compromis, **pas contre le vol du disque entier** ni contre root. Chiffrez le disque de la machine virtuelle pour cela.

- **Sauvegardez les clés** : page Sauvegarde, « Clés de l'archive du courrier » (droit de gérer les administrateurs). Les sauvegardes planifiées les contiennent.
- **Copiez l'archive vous-même** : `/var/lib/spambuntu/archive` (chiffré, en ajout seul, se copie à chaud) et `/var/lib/spambuntu/archive-admin` (ancrages, gels, jetons). Elle n'est pas dans la sauvegarde de Spambuntu.
  Pour l'y remettre sur une machine neuve : arrêter `spambuntu-archive`, restaurer les clés, copier les deux répertoires avec leurs propriétaires, relancer.
- Comptez la taille du courrier brut, un peu moins grâce à la compression.

## En ligne de commande
```bash
sudo spambuntu-archive status            # état, sans donnée personnelle
sudo spambuntu-archive verify            # chaîne, présence et taille des fichiers (fait chaque jour)
sudo spambuntu-archive verify --full     # relit aussi chaque message (long)
```

## Pour les développeurs
`appliance/archive/` : `spambuntu_archive_store.py` (format, chaîne, contrôle), `spambuntu_archived.py` (service, port 11347 et socket réservé à root), `spambuntu_archive.py` (outil root),
`verifier.py` (joint aux exports), `rspamd/spambuntu_archive.lua` (post-filtre 28). Banc : `tools/bench/archive.py`.
