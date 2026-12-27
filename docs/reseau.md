# Réseau de la machine

Page **Réseau**, rubrique Configuration, sur la passerelle et sur chaque nœud Boîtes : chacun règle sa propre machine. Il faut le droit « Mettre à jour, sauvegarder, redémarrer »
(rôle Administrateur) ; le droit de voir l'état du système suffit pour consulter.

La page montre l'état réel (cartes, adresses, routes, DNS). Pour chaque carte Ethernet, elle règle l'IPv4 (DHCP, adresse fixe ou aucune), l'IPv6 (automatique, fixe ou désactivé), les serveurs DNS et
les domaines de recherche.

## Un changement est toujours à l'essai
1. **Modifier**, puis **Vérifier ce réglage** : la page montre l'avant et l'après, l'adresse où vous reconnecter et ce qui dépend de l'ancienne. Rien n'a encore changé.
2. **Mettre à l'essai** : le réglage s'applique cinq secondes plus tard. Vous avez **5 minutes**.
3. Reconnectez-vous à la nouvelle adresse (`https://…:8443/reseau`, avec votre mot de passe) et choisissez **Garder ce réglage**.

Sans confirmation, l'ancien réglage revient, même si la console est arrêtée ou plantée. Si la machine s'arrête pendant l'essai, il revient au démarrage, avant le réseau. Les fichiers sont remis à l'identique.
Une place d'un mégaoctet (`reserve`, à côté de `essai.json`) est gardée pendant l'essai et rendue au moment du retour : un disque qui se remplit entre-temps ne l'empêche pas.
Au clavier de la machine, `sudo spambuntu-reseau revert` y revient tout de suite.

La confirmation prouve qu'un administrateur ouvre encore la console, pas par quelle adresse : sur une machine à plusieurs cartes, elle est aussi acceptée par une carte que vous n'avez pas changée.
Pendant l'essai, la page dit si la passerelle et les serveurs DNS répondent. Pouvoir ouvrir la console ne prouve pas que le courrier passe : regardez ces lignes avant de confirmer.

## Ce qui dépend de l'adresse
La page le dit avant d'appliquer, d'après vos réglages, et le rappelle après confirmation.

| Dépendance | À faire quand l'adresse de cette machine change |
| --- | --- |
| Nœud Boîtes appairé (depuis la passerelle) | rompre et refaire l'appairage, s'il a été fait avec l'adresse et non avec un nom |
| Passerelle appairée (depuis un nœud) | dans la console de la passerelle, page Nœuds, adopter la nouvelle adresse ; le courrier attend d'ici là |
| Worker du sandbox | l'appairer de nouveau |
| Passerelle de secours | principale : refaire l'appairage ; seconde : adopter son adresse depuis la principale |
| Serveurs de messagerie, réseaux de confiance, DNS, routeur | y remplacer l'ancienne adresse |
| Certificat émis pour une adresse IP | en demander un autre |
| Postfix | rien : il est relancé |
| Pare-feu de Spambuntu | rien : aucune règle ne cite l'adresse de la machine |

## Configuration écrite à la main
Une carte qui a des réglages que la page ne connaît pas (plusieurs adresses, routes particulières, options du DHCP…) est signalée ; ils ne sont retirés qu'avec votre accord. Les autres cartes et les VLAN sont repris
tels quels. Une carte membre d'un agrégat ou d'un pont ne se règle pas ici. Si NetworkManager gère la machine, la page montre seulement l'état. Si réunir les fichiers changeait
la sécurité d'un Wi-Fi, la page refuse, sans accord possible : un `password:` seul accepte WPA2 et WPA3, mais netplan le rend en WPA2 seul. Écrit avec `auth: {key-management: sae…}`, il est repris tel quel.

Après un changement, il ne reste que `/etc/netplan/90-spambuntu.yaml` : netplan additionne ses fichiers, en garder deux donnerait deux adresses. cloud-init ne s'occupe plus du réseau
(`/etc/cloud/cloud.cfg.d/99-spambuntu-reseau.cfg`). Les fichiers remplacés sont dans `/var/lib/spambuntu/reseau/historique`. Un fichier écrit à la main pendant un essai y est rangé avant le retour. Vous pouvez encore modifier `90-spambuntu.yaml` à la main : la page le relit.

## Limites
- Ni nom de la machine, ni routes statiques, ni VLAN, ni agrégats, ni workers du sandbox.
- Une mise à jour ou un retour de version est refusé pendant un essai. Revenir à une version sans cette page garde le réseau tel qu'il est.
- Le réseau n'est pas dans les sauvegardes de la console : une restauration ne change pas l'adresse d'une machine.
- Une adresse déjà prise n'est reconnue que si elle est dans le réseau actuel de la carte.
- Une console qui n'écoute que sur une adresse (`SPAMBUNTU_BIND`) : la page refuse de retirer celle-ci.

## Pour les développeurs
`admin/spambuntu_reseau.py` (root : contrôle, essai, retour), `webui/pages/reseau.py`. Unités `spambuntu-reseau.service` (démarrage), `-essai.service`, `-retour.timer` et `.service`, `-abandon.service`. Essai en cours :
`/var/lib/spambuntu/reseau/essai.json`, qui contient les fichiers d'avant. Essai réel, coupures de courant comprises : `tools/bench/vm_reseau.py gateway|boxes`.
