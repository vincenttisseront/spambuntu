# Liens et bannières

Ce que fait la passerelle avec les liens d'un message, avant et après sa livraison, et ce qu'elle peut ajouter au message
(bannière, préfixe d'objet, mention légale). Réglages : pages **Liens** et **Bannières**, rubrique Protection.

Après une installation ou une mise à jour, seule l'analyse en **observation** est active : rien n'est modifié ni retenu.

## Mise en route conseillée

1. **Observer** quelques jours (page Liens, mode Observation). Le parcours d'un message, dans le journal, montre le verdict et ses motifs
   (`SPAMBUNTU_URL_MONITOR`). Ajoutez aux sites de confiance ce qui est signalé à tort.
2. **Activer** l'analyse, avec au moins une liste de menaces (onglet Listes).
3. **Explorer** les pages, si la passerelle peut sortir vers internet en HTTP et HTTPS.
4. **Publier le portail** : un nom DNS, un certificat reconnu, le port ouvert depuis internet. Vérifiez depuis un téléphone hors du
   réseau de l'entreprise, puis activez la **réécriture**, d'abord pour quelques destinataires.
5. Ajouter les **bannières** et le préfixe d'objet.

## Analyse à la réception

L'adresse est d'abord ramenée à ce que le navigateur ouvrirait vraiment, puis examinée. Chaque anomalie donne des points :
**suspect** à partir de 40, **dangereux** à partir de 80. Le verdict du message est celui de son lien le plus dangereux.

| Ce qui est relevé | Exemples |
| --- | --- |
| Imitation | votre domaine ou une marque avec une lettre changée ou d'un autre alphabet ; `paypal.com.verif.xyz` |
| Tromperie | le texte affiche un site, le lien en ouvre un autre ; identifiants avant « @ » ; adresse IP, éventuellement déguisée |
| Destination masquée | raccourcisseur, redirection par un site connu (la destination est analysée aussi) |
| Hébergement sans propriétaire | site ou formulaire gratuit |
| Téléchargement | programme, script, archive ; port inhabituel |
| Ciblage | l'adresse du destinataire figure dans le lien, en clair ou en base64 |
| Contenu actif | formulaire dans le message, redirection automatique, code |
| Listes | sites bloqués par vous, listes de menaces, adresse déjà reconnue dangereuse |

Les liens sont cherchés dans le texte, le HTML (boutons Outlook compris), l'objet, les messages joints, les pièces HTML et PDF, et les
**codes QR** des images et des trois premières pages des PDF. « Tester un lien » montre le détail pour une adresse.

En mode actif, un lien dangereux donne 90 points d'hameçonnage (la règle « Hameçonnage » met en quarantaine), un lien suspect 40. La
politique par verdict ajoute une demande explicite (marquer, quarantaine, rejeter), exécutée par les règles de filtrage.

Les **sites de confiance** et vos domaines ne sont ni signalés ni visités, même s'ils figurent dans une liste de menaces. N'y mettez pas
un service où chacun peut publier.

### Listes de menaces

Vingt adresses au plus, en texte (une adresse ou un domaine par ligne), fichier hosts ou CSV, compressées ou non, 48 Mo au plus. Une liste
en échec garde son contenu précédent ; l'onglet Listes montre l'erreur. Une liste ne peut pas bloquer en entier un grand service partagé
(google.com, bit.ly…), seulement ses adresses précises.

## Exploration des pages (désactivée par défaut)

La passerelle suit les redirections et lit la page d'arrivée : mot de passe demandé, marque imitée hors de son site, fichier téléchargé
(confié à l'analyse des pièces jointes), CAPTCHA, code masqué, et avis de l'IA si vous le demandez.

* **Réseaux internes hors d'atteinte.** À chaque redirection, le nom est résolu et toutes ses adresses contrôlées ; la connexion se fait
  vers l'adresse contrôlée. Réseaux privés, locaux et réservés, services de métadonnées des hébergeurs, adresses de la passerelle et ports
  autres que 80, 443, 8080 et 8443 sont refusés. Ajoutez vos plages publiques dans « Réseaux jamais contactés ».
* **Liens à effet de bord jamais visités** : désabonnement, jeton de connexion, confirmation ou invitation portant un identifiant. C'est une
  heuristique ; complétez « Sites jamais visités » si un outil métier utilise des liens à usage unique d'une autre forme.
* **Proxy sortant** : il reçoit `CONNECT adresse-ip:port`, y compris pour le port 80. Un proxy qui filtre par nom doit l'accepter.
* Les sites visités voient l'adresse IP de la passerelle. Un site peut lui montrer une page différente de celle d'un utilisateur.

## Réécriture et contrôle au clic (désactivés par défaut)

Un lien devient `https://portail/l/<site>/<jeton>`. Le nom du vrai site reste lisible ; le jeton signé contient l'adresse d'origine et
n'expire pas. Au clic, la passerelle reprend les listes du jour, les verdicts apparus depuis la livraison et, si l'exploration est active,
visite la page. Elle ouvre, avertit (vraie adresse, motifs, « Continuer » si vous le permettez) ou bloque.

* **Seul un jeton signé redirige.** Une adresse modifiée ou inventée affiche une erreur, jamais une redirection.
* **Service d'analyse arrêté** : ouvrir, avertir (par défaut) ou bloquer, selon le réglage.
* **Désactiver la réécriture** n'invalide pas les liens déjà livrés. En revanche, ils cessent de fonctionner si le portail disparaît, si
  son nom change ou si sa clé (`/etc/spambuntu-portal/portal.key`, comprise dans la sauvegarde) est perdue.
* **Plusieurs destinataires** : le message est le même pour tous. Il est réécrit dès qu'un seul est protégé, et le journal indique « l'un
  des N destinataires ». Un message transféré garde le nom du premier destinataire.
* **Journal des clics** : ce sont des données personnelles. Réglez le détail (complet, sans destinataire, aucun) et la conservation.

Laissés intacts : messages signés (S/MIME, PGP), sauf réglage contraire ; messages chiffrés, toujours ; invitations d'agenda ; messages
et fichiers joints ; vos exclusions. Leurs liens restent analysés à la réception. Un expéditeur malveillant peut signer son message pour
échapper à la réécriture : l'analyse, elle, ne dépend pas de la signature.

### DKIM, ARC et serveur de messagerie

Modifier un message casse la signature DKIM de son expéditeur : c'est inévitable. La passerelle a vérifié SPF, DKIM et DMARC **avant** de
le modifier et inscrit le résultat dans `Authentication-Results`. Sur le serveur final :

* n'y refaites pas le contrôle DMARC, ou acceptez la passerelle comme relais de confiance (connecteur entrant de Microsoft 365, « passerelle
  de messagerie entrante » de Google Workspace) ;
* ou activez le scellement ARC (page Authentification) et déclarez la passerelle comme scelleur de confiance.

Les signatures ajoutées par la passerelle (DKIM sortant, ARC) sont calculées après la modification : elles restent valides.

## Bannières

Une seule bannière par message : la première de la liste dont la condition est remplie. L'ordre fourni va de la plus grave (usurpation) à
la plus banale (expéditeur externe). Texte, couleurs, ordre et activation se règlent bannière par bannière, avec un aperçu identique au
message livré. Une règle de filtrage peut demander une bannière par son identifiant ; une bannière plus grave garde la priorité.

| Condition | Vient de |
| --- | --- |
| Usurpation possible | protection d'identité, analyse IA |
| Demande de paiement ou d'identifiants | analyse IA en mode actif |
| Lien suspect | analyse des liens en mode actif |
| Échec d'authentification | DMARC en échec, ou SPF en échec sans DKIM valide |
| Domaine récent | contrôle de l'âge des domaines (page Réputation) |
| Premier contact | mémoire des correspondants, après la période d'apprentissage |

* **Exclusions d'expéditeurs** : valables seulement si l'adresse affichée est prouvée (DMARC conforme, ou SPF ou DKIM valide pour le même domaine).
* **« Signaler ce message »** : lien signé, valable 90 jours, propre au message. Si le message avait plusieurs destinataires, la page
  demande l'adresse et vérifie qu'elle en fait partie. Demande un portail joignable.
* **Préfixe d'objet** : ajouté une seule fois par échange ; il s'applique aussi aux messages signés, dont l'objet n'est pas couvert par
  la signature.
* **Mention légale** : ajoutée aux messages envoyés vers l'extérieur par les réseaux de confiance ou les comptes authentifiés, si
  l'expéditeur est de vos domaines. Pas aux messages signés ou chiffrés, ni quand elle est déjà citée dans l'échange.
* Un message composé d'un seul fichier, sans texte, reçoit le préfixe mais pas de bannière.

## Pièces retirées

La politique des pièces jointes et les règles peuvent demander de retirer une pièce : elle est remplacée par une note en texte, le reste du
message ne change pas. Si le service est arrêté, le message est **différé** (l'expéditeur réessaie) plutôt que livré avec la pièce ; ce choix
se règle au bas de la page Liens. Si la pièce demandée est introuvable, le message est mis en quarantaine.

## En cas de panne

Le service `spambuntu-linkd` (127.0.0.1:11343) fait l'analyse, la réécriture et le contrôle au clic. S'il ne répond pas, le courrier est
livré intact, avec le symbole `SPAMBUNTU_URL_ERROR` ou `SPAMBUNTU_REWRITE_ERROR` ; seule exception : une pièce à retirer.

```bash
systemctl status spambuntu-linkd ; journalctl -u spambuntu-linkd
sudo spambuntu-links status                      # listes de menaces, outils, mode
sudo spambuntu-links portal                      # le portail répond-il à son adresse publique ?
sudo spambuntu-links check --url https://…       # verdict d'un lien, sans le visiter
```

Un en-tête `X-Spambuntu-Rewrite` indique ce qui a été modifié dans un message livré. Le contrôle « portail joignable » part de la
passerelle : il ne prouve pas que le portail est ouvert depuis internet.

## Limites

* Un code QR dessiné avec des caractères, ou placé dans une image distante, n'est pas lu.
* Un site écrit sans `http://` ni `www.` (« exemple.com/page ») n'est ni analysé ni réécrit, alors que certaines messageries le rendent
  cliquable.
* Un formulaire inclus dans un message ne fonctionne plus une fois son adresse réécrite : les données saisies n'atteignent pas le site.
* L'adresse d'une image n'est pas réécrite : les pixels de suivi ne sont pas concernés.
* Un message retenu puis libéré n'est pas réécrit, sauf si « Protéger aussi les messages retenus » est activé.

## Vérifier sur le banc d'essai

```bash
tools/bench/bench.sh up liens
tools/bench/bench.sh exec liens python3 /bench/verif_liens.py
```

Le banc installe de faux sites et autorise leur réseau par la variable `SPAMBUNTU_LINKD_TEST_NETS` de l'unité du service. Cette variable
n'est pas réglable depuis la console, qui affiche une alerte si elle est définie. Ne l'utilisez jamais en production.
