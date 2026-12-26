# Console unique : administrer tous les nœuds depuis la passerelle

La passerelle est le nœud principal. On l'installe d'abord, puis on ajoute les autres avec un code. Ensuite, une seule adresse, une seule connexion :
`https://<passerelle>:8443`.

| Nœud | Ajout | Administré depuis la passerelle |
| --- | --- | --- |
| Boîtes | code, saisi une fois sur le nœud | comptes, alias, domaines, réglages, reprise grommunio, sauvegarde, état, mises à jour. Le reste (partage et listes, annuaire, connexion unique, protection du courrier et des accès, Outlook, reprise IMAP, restauration) se règle encore sur la console du nœud, que sa page permet d'ouvrir |
| Sandbox | code, saisi une fois sur le worker | état, mises à jour (il n'a pas de console) |

## Ajouter une machine
1. Installez-la depuis son ISO, avec une adresse IP fixe.
2. Console de la passerelle, **Nœuds > Ajouter un nœud** : choisissez son rôle. Pour un nœud Boîtes, indiquez les domaines qu'il hébergera.
3. Tapez sur la nouvelle machine la commande affichée. La page annonce son arrivée.

Ports à ouvrir vers la passerelle : 8446 et 25 (Boîtes), 8444 (Sandbox). De la passerelle vers le nœud Boîtes : 25.

## Avec une seule adresse IP publique
Dirigez le port 25 vers la passerelle ; 443, 465, 587 et 993 vers le nœud Boîtes. Gardez les consoles (8443) sur le réseau interne.

Les postes et les téléphones, eux, joignent toujours le nœud Boîtes (443, 465, 587, 993) : seule l'administration est regroupée.

## Pour les développeurs : le contrat

### Principes
1. **Les pages viennent de la passerelle.** Le nœud ne renvoie que des données (JSON) : un nœud compromis peut mentir sur son contenu, pas injecter une page ou un script dans la console de la passerelle.
2. **Le nœud appelle, la passerelle répond.** Aucun port d'administration n'est ouvert sur le nœud : il garde une demande en attente sur le port 8446 (`POST /v1/wait`).
3. **Un ordre est signé par root**, avec la clé des versions (`/etc/spambuntu/secrets/relay.pem`), et vérifié sur le nœud avec la clé reçue à l'appairage. Le service exposé (compte `spambuntu-nodes`) transmet, il ne peut ni fabriquer, ni modifier, ni rejouer un ordre. Le code d'appairage couvre l'autorité **et** cette clé (`pki.new_code(empreinte, relay)`).
4. **Liste fermée de commandes**, chacune avec le droit qu'elle demande. Aucune commande libre, aucun chemin, aucun argument de programme.
5. **Même code des deux côtés** : les modifications sont celles de `boxes/spambuntu_boxes_edit.py`, sur la console du nœud comme à distance.

### Demander un ordre (passerelle)
`sudo spambuntu-nodes order` lit sur l'entrée standard `{"id": <nœud>, "command": …, "args": {…}, "ticket": …, "ip": …}` et répond, une fois l'ordre exécuté :
`{"ok": true, "data": {…}}` ou `{"ok": false, "error": "…", "reason": "refused|offline|timeout|version|node"}`.
Root vérifie le ticket et le droit du compte (`config.read` pour lire, `boxes.write` pour les boîtes, `system.write` pour la machine), signe, dépose l'ordre, attend le résultat, inscrit les modifications au journal d'audit
(`node.order`, avant l'envoi ; `node.order_failed` en plus s'il échoue). Jamais d'empreinte ni de valeur inattendue dans ce journal.

| `reason` | Sens |
| --- | --- |
| `refused` | demande refusée : ticket, droit, valeur, configuration que Postfix ou Dovecot n'accepte pas (l'état d'avant est remis) |
| `offline` | le nœud n'a pas attendu d'ordre depuis 60 secondes ; répondu tout de suite |
| `timeout` | pas de réponse : 60 s, 150 s pour `edit` ; ou un autre ordre occupe le nœud depuis 30 s. L'action a pu être faite : relire l'état avant de recommencer |
| `version` | les deux machines ne parlent pas le même `protocol` : seules `view`, `update` et `console` passent |
| `node` | l'exécution a échoué sur le nœud, ou sa réponse est illisible |

Comptez 200 secondes au plus (délai à donner à `kit.tool`). `error` est un texte à afficher échappé, 600 caractères au plus, qui peut venir du nœud.
Un seul ordre à la fois par nœud ; les autres attendent leur tour. `spambuntu-nodes list` dit si un nœud attend des ordres (`listening`).

### Transmettre un ordre
Texte signé (Ed25519, clé `relay.pem`) : `b"spambuntu-ordre\n"` suivi du JSON `{"actor","args","command","expires","id","issued","ip","node","serial","v":1,"wait"}`, clés triées, ASCII, sans espace. Le
nœud vérifie la signature sur le texte reçu, puis :
- `node` : l'empreinte de son certificat ;
- `serial` : strictement supérieur au dernier reçu, écrit sur le disque (fsync) **avant** l'exécution. Une réponse perdue ne fait donc jamais rejouer un ordre ;
- `issued`, `expires` (120 s), avec 5 minutes de tolérance entre les horloges ;
- `wait` : l'identifiant que le nœud a tiré au sort pour l'attente en cours ou la précédente. Sans lui, un service compromis pourrait garder un ordre et le livrer sept minutes
  plus tard ; avec lui, l'ordre meurt au bout de deux attentes, soit deux minutes au plus.

| Port 8446, certificat du nœud | Contenu |
| --- | --- |
| `POST /v1/wait` | `{"wait", "protocol"}` -> `{"id", "order", "signature"}` dès qu'un ordre arrive, ou 204 au bout de 25 s. Une attente par nœud : la nouvelle remplace l'ancienne |
| `POST /v1/result?id=<id>` | `{"answer", "certificate", "signature"}`, 8 Mo au plus ; `answer` est le texte JSON `{"ok", "data"}` ou `{"ok": false, "reason", "error"}` ; accepté une fois, seulement du nœud à qui l'ordre `id` est destiné |

Root dépose l'ordre dans `/run/spambuntu-nodes` (0750, lu par le service, jamais écrit par lui ; en mémoire, car un ordre peut porter une empreinte de mot de passe) et le retire dès la réponse.
La réponse est signée par le nœud, avec la clé de son certificat (ECDSA P-256), sur `b"spambuntu-reponse\n"`, l'identifiant de l'ordre, un saut de ligne, puis le texte : le service exposé ne
peut ni l'inventer, ni donner à un ordre la réponse d'un autre. Un nœud ne signe pas un refus quand il n'a pas pu authentifier l'ordre : root affiche ce refus comme « non signé ».
La réponse passe par le répertoire du service : root la relit champ par champ (`mail/spambuntu_nodes_orders.py`, `CLEAN`) et refuse le tout si un champ attendu est mal formé.

La console n'attend jamais plus de deux nœuds à la fois par processus : les autres pages restent servies.

### Commandes (nœud, `boxes/spambuntu_boxes_orders.py`)
| Commande | Droit | Arguments | Réponse (`data`) |
| --- | --- | --- | --- |
| `view` | lecture | | voir plus bas |
| `edit` | `boxes.write` | `name`, `args` de `spambuntu_boxes_edit` ; `settings` ne change pas `gateway` à distance | `config` après application ; l'ordre ne se termine qu'une fois les services rechargés, ou l'état d'avant remis |
| `mobile` | lecture | `address` | `path` (`/mobile/<jeton>`), `hostname`, `expires` |
| `migration` | `boxes.write` pour `plan` et `import`, lecture pour `show` | `action` | `show` : rapport de `spambuntu-boxes-migrate`, 200 comptes et 200 remarques au plus (`summary` vaut `null` sans analyse) ; sinon `running: true` |
| `backup` | `system.write` | | `started` |
| `update` | `system.write` | `now` (bool), `follow` (bool, facultatif) | `started`, `follow` : mise à jour vers la version de la passerelle lancée, suivi automatique |
| `console` | `system.write` | `open` (bool) | `console` |

Un argument inconnu, absent ou d'un autre type fait refuser l'ordre. `protocol` vaut 1. S'il diffère de celui de la passerelle, seule la mise à jour est proposée (`reason: version`).

`view` : `{"config": {…}, "version": "0.5.0", "protocol": 1, "services": [{"unit": "dovecot.service", "state": "active"}, …], "disk": {"total", "free" (Mo), "percent"} ou null, "backup": {"state": "ok|late|failed|never", "at",
"message", "last": {"at", "size"} ou null, "same_volume"}, "certificates": ["la messagerie"], "console": "open|closed", "link": {"state", "ok_at", "recipients", "approved", "waiting"}}`. `directory`, à côté de `config` : boîtes de l'annuaire que visent des alias, sans lesquelles la configuration paraîtrait incohérente. `config` est `public_view` (sans empreinte),
revalidée sur la passerelle par `spambuntu_boxes.validate` ; `null` seulement si `protocol` diffère. Libellés des services : `spambuntu_nodes.UNITS`. `certificates` : ceux qu'un téléphone refuserait. La console contrôle tout une seconde fois et ne garde que ce qu'elle affiche (`webui/boites_noeud.py`, `ORDERS`).

### Ce que l'agent peut écrire
`systemd/spambuntu-boxes-agent.service` le limite aux dossiers des comptes : `/etc/spambuntu`, Postfix, `/etc/dovecot/spambuntu`, `/var/lib/spambuntu`, et les listes de comptes du partage
(`/etc/spambuntu-partage`), de la protection des accès (`/etc/spambuntu-guard`) et du service de connexion (`/etc/spambuntu-sso`). Ni le courrier, ni nginx, ni les programmes.
- Ce qui touche au courrier après un ordre (partages d'un compte supprimé, abonnement des membres) est fait par `spambuntu-boxes-settle.service`. L'agent attend sa fin, 90 secondes au plus (elle
  continue ensuite sans lui), et ne lui laisse que la liste des comptes d'avant, sans empreinte. En échec, les comptes dont les partages n'ont pas pu être effacés restent en attente et sont repris à la modification
  suivante ; l'ordre, lui, est annoncé réussi : l'échec n'est écrit que dans le journal du nœud (`journalctl -u spambuntu-boxes-settle`).
- Une application coupée en route est terminée par `spambuntu-boxes-repair.service`.
- `tests/test_agent_ecritures.py` joue chaque modification avec chaque fonction et échoue si une écriture sort de ces dossiers, ou si l'agent lance une commande non justifiée.

Une passerelle compromise signe des ordres valides : elle peut changer les comptes, donc leurs mots de passe, mais pas choisir un fichier ni son contenu brut. Ces limites valent contre un défaut de l'agent lui-même, et
en partie seulement : il est root et peut demander à systemd de lancer une unité.

### Console locale du nœud
Fermée dès le premier ordre reçu de la passerelle (preuve que le canal marche) : le port 8443 n'est plus ouvert qu'en local. Rouverte par la passerelle, par `sudo spambuntu-boxes-link console open` sur le
nœud (secours : passerelle en panne), ou dès que l'appairage est rompu. État dans `link.json` (`"console": "auto" | "open" | "closed"`), relu par le pare-feu. Le profil des téléphones (`/mobile/<jeton>`) passe par nginx, port 443.

**Coupure pendant une modification** : l'ordre n'est pas rejoué, mais la configuration écrite sur le nœud est appliquée de nouveau au démarrage de l'agent (ou celle d'avant si Postfix ou
Dovecot la refuse) : ce que la console affiche est ce que les services appliquent.

`auto` : ouverte, jusqu'au premier ordre valide. `open` : demandée ouverte, un ordre ne la referme pas. `closed` : fermée ; elle repasse en `auto` si la passerelle refuse le certificat du nœud (appris en
30 secondes au plus). Un état ou une liaison illisible laisse la console ouverte. SSH et les connexions depuis le nœud lui-même ne sont jamais fermés : `ssh -L 8443:127.0.0.1:8443 COMPTE@NŒUD` suffit pour la joindre.

### Mises à jour
Le nœud Boîtes prend la version de la passerelle comme un worker : `GET /v1/update` et `/v1/update/bundle` sur 8446, `updater/spambuntu_update_node.py`, même signature, même contrôle de santé, même
retour automatique. À la demande (bouton) d'origine, parce qu'une mise à jour ferme les sessions du webmail ; automatique si on le choisit. L'état est transmis dans l'annonce (`update`).
`spambuntu-nodes list` donne pour chaque nœud `update` : `{"state": "current|pending|updating|failed", "version", "message", "at", "follow"}`, et au premier niveau `version`, celle de la passerelle.

### Menu de la console
`/etc/spambuntu/console-nodes.json` (root:spambuntu 0640, écrit par `spambuntu_nodes.publish_names` à chaque changement et au démarrage du service) : `{"nodes": [{"id", "name", "address"}]}`. La console le lit à chaque
page pour afficher la rubrique « Boîtes aux lettres » sans lancer de programme root. Root ne le relit jamais.

| Sur le nœud | Rôle |
| --- | --- |
| `/etc/spambuntu/link/relay.pub` | clé des versions, reçue à l'appairage. Sans elle, l'état est « échec : appairez-le de nouveau » |
| `/etc/spambuntu/link/update.json` | `{"follow": true}` : suivi automatique. Absent, illisible ou toute autre valeur : à la demande |
| `spambuntu-boxes-update.service` | une demande : `systemctl start --no-block` suffit, elle passe outre le délai d'un échec précédent |
| `spambuntu-boxes-update.timer` et `spambuntu-boxes-update-poll.service` | passage toutes les deux minutes. Unité à part : une demande faite pendant un passage n'est pas confondue avec lui |

* **Demande retenue une demi-heure** si elle ne peut pas être suivie tout de suite : passerelle muette ou qui change elle-même de version. Une sauvegarde, une restauration ou une reprise de
  messages en cours n'est jamais interrompue : la mise à jour attend sa fin.
* **La passerelle revient à une version plus ancienne** : le nœud ne la suit que sur demande ou en mode automatique.
* **Gardée si** les services qui marchaient avant marchent encore, si la console locale répond dans la nouvelle version, et si la passerelle reçoit les annonces du nœud dans cette version. Un service ou
  des annonces déjà en panne avant ne comptent pas : la mise à jour les répare peut-être. Passerelle muette : voir `docs/sandbox.md`, même règle que pour un worker.
* **Copie signée** : `spambuntu-update relay`, avant le démarrage de `spambuntu-nodes.service` et de `spambuntu-sandbox-gw.service`, donc aussi après une mise à jour ou un retour arrière. Elle existe sans
  sandbox. La clé publique est déposée dans `/etc/spambuntu-nodes/pki/relay.pub` (`pki.relay_key`).
* **Annonce** : `update` = `{"state", "version" (visée), "message" (600 caractères), "at", "follow"}`, relue par `clean_report`. `spambuntu-nodes list` donne `version` (celle de la passerelle) et, par nœud,
  `version` et `update` = `{"state": "current|pending|updating|failed", "version", "message", "at", "follow"}`, l'état étant calculé par rapport à la version de la passerelle. `message` est un texte
  venu du nœud : à échapper.

### Pages (passerelle)
| Adresse | Page |
| --- | --- |
| `/noeuds` | vue d'ensemble : passerelle, nœuds Boîtes, workers ; version, état, « Ajouter un nœud » |
| `/noeuds/ajouter` | rôle de la nouvelle machine, code, commande à taper ; `/api/noeuds/arrivee/<rôle>?depuis=<création du code>` dit quand elle est arrivée |
| `/noeuds/<id>` | un nœud Boîtes : état, domaines accordés, mise à jour, sauvegarde, console locale, rupture ; ce que seul le nœud sait est chargé à part (`/noeuds/<id>/direct`) : s'il tarde, la page est déjà là |
| `/boites/<id>/comptes`, `/alias`, `/domaines`, `/reglages`, `/migration` | les pages du nœud, servies par la passerelle |

Le blueprint `boites` passe par un « nœud » (`webui/boites_noeud.py`) : `Local` sur le nœud lui-même, `Remote` sur la passerelle. **Une nouvelle page du nœud Boîtes doit passer par lui** (`node.view()`,
`node.edit(nom, valeurs)`, `node.order(…)`) pour être utilisable des deux côtés ; elle ne lit ni n'écrit de fichier elle-même. Comment faire : [développement](developpement.md#une-page-du-nœud-boîtes-des-deux-côtés).
Sur la passerelle, un nœud qui ne répond pas donne une page qui le dit (code 200), jamais une erreur 500 : `offline`, `timeout`, `version`, `refused` et `node` ont chacun leur texte et ce qu'il faut faire. Une modification
qui n'a pas pu être faite réaffiche le formulaire (422) avec la saisie, sauf les mots de passe.
