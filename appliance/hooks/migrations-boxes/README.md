# Migrations du rôle « boxes »

Même principe que `../migrations/README.md`, mais exécutées uniquement sur une machine installée avec le rôle
`boxes` (fichier `/etc/spambuntu/role`). Une installation neuve les marque toutes comme faites.

La configuration statique de Dovecot, de Postfix, de SOGo et de nginx (`appliance/boxes/`) n'en demande pas : `install.sh --refresh` la
repose à chaque mise à jour (`boxes/configure.sh`), puis les services sont redémarrés.
