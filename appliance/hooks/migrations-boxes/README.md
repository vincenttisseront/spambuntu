# Migrations du rôle « boxes »

Même principe que `../migrations/README.md`, mais exécutées uniquement sur une machine installée avec le rôle
`boxes` (fichier `/etc/spambuntu/role`). Une installation neuve ne les marque pas comme faites : elles doivent
être idempotentes.

Une version qui modifie la configuration statique de Dovecot ou de Postfix (`appliance/boxes/dovecot`,
`appliance/boxes/postfix`) doit fournir une migration :

```bash
[ -z "${DESTDIR:-}" ] || exit 0
bash /opt/spambuntu/current/boxes/configure.sh
systemctl reload dovecot.service postfix.service
```
