# Manifestes d'installation

`install.sh` lit tous les fichiers `*.conf` de ce répertoire (ordre alphabétique) pour savoir quoi créer. Un
composant déclare ce dont il a besoin dans **son propre fichier** ; rien n'est à ajouter dans `install.sh`.
Tout est idempotent et rejoué à chaque installation et à chaque mise à jour.

Une directive par ligne, champs séparés par des espaces, `#` pour un commentaire. La première directive est `role`.

| Directive | Effet |
| --- | --- |
| `role gateway`, `role sandbox` ou `role boxes` | machine concernée par ce fichier (obligatoire, en premier) |
| `user NOM RÉPERTOIRE [groupe,groupe] [NUMÉRO]` | compte système sans shell ; les groupes supplémentaires doivent exister (`-` : aucun) ; numéro imposé si le compte possède des données à restaurer ailleurs |
| `dir MODE UTILISATEUR:GROUPE CHEMIN` | répertoire |
| `wrapper NOM CHEMIN.py` | commande `/usr/local/sbin/NOM` qui lance ce programme de la version active |
| `lua ORDRE CHEMIN.lua` | module Rspamd chargé dans cet ordre ; `lua - CHEMIN.lua` installe une bibliothèque sans la charger |
| `seed MODE UTILISATEUR:GROUPE CHEMIN SOURCE` | fichier créé une seule fois (jamais écrasé) |
| `port NUMÉRO[/udp] COMPTE,COMPTE` | service local : seuls ces comptes, et root, peuvent s'y connecter (`admin/spambuntu_local.py`) |
| `confine COMPTE` | ce compte n'ouvre en local que les ports où il est cité, et le DNS |
| `enable UNITÉ` | unité systemd activée au démarrage et redémarrée après une mise à jour |

Chemins relatifs (`CHEMIN.py`, `CHEMIN.lua`, `SOURCE`) : depuis la racine de la release (`appliance/`).
