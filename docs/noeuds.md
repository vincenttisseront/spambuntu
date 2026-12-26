# Console unique : administrer tous les nœuds depuis la passerelle

La passerelle est le nœud principal. On l'installe d'abord, puis on ajoute les autres avec un code. Ensuite, une seule adresse, une seule connexion :
`https://<passerelle>:8443`.

| Nœud | Ajout | Administré depuis la passerelle |
| --- | --- | --- |
| Boîtes | code, saisi une fois sur le nœud | comptes, alias, domaines, réglages, reprise grommunio, sauvegarde, état, mises à jour |
| Sandbox | code, saisi une fois sur le worker | état, mises à jour (il n'a pas de console) |

Les postes et les téléphones, eux, joignent toujours le nœud Boîtes (443, 465, 587, 993) : seule l'administration est regroupée.

## Contrat entre les chantiers

### Principes
1. **Les pages viennent de la passerelle.** Le nœud ne renvoie que des données (JSON) : un nœud compromis peut mentir sur son contenu, pas injecter une page ou un script dans la console de la passerelle.
2. **Le nœud appelle, la passerelle répond.** Aucun port d'administration n'est ouvert sur le nœud : il garde une demande en attente sur le port 8446 (`POST /v1/wait`).
3. **Un ordre est signé par root**, avec la clé des versions (`/etc/spambuntu/secrets/relay.pem`), et vérifié sur le nœud avec la clé reçue à l'appairage. Le service exposé (compte `spambuntu-nodes`) transmet, il ne peut ni fabriquer, ni modifier, ni rejouer un ordre. Le code d'appairage couvre l'autorité **et** cette clé (`pki.new_code(empreinte, relay)`).
4. **Liste fermée de commandes**, chacune avec le droit qu'elle demande. Aucune commande libre, aucun chemin, aucun argument de programme.
5. **Même code des deux côtés** : les modifications sont celles de `boxes/spambuntu_boxes_edit.py`, sur la console du nœud comme à distance.

### Demander un ordre (passerelle)
`sudo spambuntu-nodes order` lit sur l'entrée standard `{"id": <nœud>, "command": …, "args": {…}, "ticket": …, "ip": …}` et répond, une fois l'ordre exécuté :
`{"ok": true, "data": {…}}` ou `{"ok": false, "error": "…", "reason": "refused|offline|timeout|version|node"}`.
Root vérifie le ticket et le droit du compte (`config.read` pour lire, `config.write` pour le reste), signe, dépose l'ordre, attend le résultat, inscrit les modifications au journal d'audit
(`node.order`). `offline` : le nœud n'a pas attendu d'ordre depuis 60 secondes ; répondu tout de suite.

Texte signé : `b"spambuntu-ordre\n"` suivi du JSON canonique `{"actor","args","command","expires","id","issued","ip","node","serial","v":1}`. `node` est l'empreinte du certificat du nœud, `serial` croît
strictement (retenu par le nœud), `expires` = `issued` + 120 s, avec 5 minutes de tolérance d'horloge.

### Commandes (nœud, `boxes/spambuntu_boxes_orders.py`)
| Commande | Droit | Arguments | Réponse (`data`) |
| --- | --- | --- | --- |
| `view` | lecture | | `config` (`public_view`, sans empreinte), `version`, `protocol`, `services`, `disk`, `backup`, `certificates` (noms non reconnus), `console` (`open`/`closed`), `link` |
| `edit` | écriture | `name`, `args` de `spambuntu_boxes_edit` | `config` après application ; l'ordre ne se termine qu'une fois les services rechargés, ou l'état d'avant remis |
| `mobile` | lecture | `address` | `path` (`/mobile/<jeton>`), `hostname`, `expires` |
| `migration` | écriture pour `plan` et `import`, lecture pour `show` | `action` | rapport (`boxes-migrate`), borné |
| `backup` | écriture | | sauvegarde lancée |
| `update` | écriture | `now` (bool), `follow` (bool, facultatif) | mise à jour vers la version de la passerelle lancée |
| `console` | écriture | `open` (bool) | `console` |

`protocol` vaut 1. S'il diffère de celui de la passerelle, seule la mise à jour est proposée (`reason: version`).

### Console locale du nœud
Fermée dès le premier ordre reçu de la passerelle (preuve que le canal marche) : le port 8443 n'est plus ouvert qu'en local. Rouverte par la passerelle, par `sudo spambuntu-boxes-link console open` sur le
nœud (secours : passerelle en panne), ou dès que l'appairage est rompu. État dans `link.json` (`"console": "auto" | "open" | "closed"`). Le profil des téléphones (`/mobile/<jeton>`) passe par nginx, port 443.

### Mises à jour
Le nœud Boîtes prend la version de la passerelle comme un worker : `GET /v1/update` et `/v1/update/bundle` sur 8446, `updater/spambuntu_update_node.py`, même signature, même contrôle de santé, même
retour automatique. À la demande (bouton) d'origine, parce qu'une mise à jour ferme les sessions du webmail ; automatique si on le choisit. L'état est transmis dans l'annonce (`update`).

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
| `/noeuds/<id>` | un nœud Boîtes : état, domaines accordés, mise à jour, console locale, rupture |
| `/boites/<id>/comptes`, `/alias`, `/domaines`, `/reglages`, `/migration` | les pages du nœud, servies par la passerelle |

Le blueprint `boites` passe par un « nœud » (`webui/boites_noeud.py`) : `Local` sur le nœud lui-même, `Remote` sur la passerelle. **Une nouvelle page du nœud Boîtes doit passer par lui** (`node.view()`,
`node.edit(nom, valeurs)`, `node.order(…)`) pour être utilisable des deux côtés ; elle ne lit ni n'écrit de fichier elle-même.
