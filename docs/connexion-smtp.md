# Connexion SMTP et TLS

Page **Configuration, Connexion SMTP**. Elle règle ce qui se passe avant l'analyse d'un message : qui a le droit de se
connecter, combien de courrier il peut déposer, vers quels serveurs le courrier repart et avec quel chiffrement.

Après une mise à jour depuis la 0.3.0, rien n'est plus strict qu'avant : tous les nouveaux contrôles sont désactivés.
La démarche conseillée : charger le profil **Prudent**, regarder l'onglet **Activité** pendant une à deux semaines, puis
passer à **Équilibré**.

| Profil | Effet |
| --- | --- |
| Prudent | tout observer, aucun refus nouveau |
| Équilibré | refuser ce qui est presque sûrement malveillant, ajouter des points au reste |
| Strict | refuser les serveurs mal configurés, différer les inconnus (greylisting, contrôles approfondis) |

Un profil remplit le formulaire ; rien ne change avant « Appliquer ». Il ne touche ni aux adresses, ni au routage, ni aux exemptions.

## Contrôles

| Contrôle | Ce qui est vérifié |
| --- | --- |
| Filtre d'entrée | chaque nouvelle adresse attend la bannière quelques secondes ; celles qui parlent trop tôt, ou qui figurent dans des listes DNS au-delà du seuil, sont observées ou refusées |
| HELO absent, invalide, en adresse IP, usurpé | le nom annoncé par le serveur d'envoi ; « usurpé » : celui de la passerelle ou d'un de vos domaines |
| Nom inverse absent ou incohérent | l'adresse IP a un nom, et ce nom mène à cette adresse |
| Domaine expéditeur inexistant | ni serveur de messagerie, ni adresse dans le DNS |
| Adresses IP | toujours acceptées (échappent aux contrôles, aux limites et au greylisting) ou bloquées |
| Contrebande SMTP | fin de message non conforme servant à cacher un second message |

Cinq réactions : **désactivé** ; **observer** (visible dans l'analyse, 0 point) ; **ajouter des points** ; **différer** (erreur 450, un
vrai serveur réessaie) ; **refuser** (erreur 550). Les deux dernières agissent avant la réception du message.

Limites à connaître :

* Le filtre d'entrée ne sait qu'observer ou refuser. Avec les contrôles approfondis, le premier message d'une adresse inconnue est
  retardé : elle doit se représenter.
* Un nom inverse incohérent ne peut pas être traité plus sévèrement qu'un nom absent (limite de Postfix).
* **Contrebande SMTP : « Normaliser » par défaut**, y compris après une mise à jour : le second message caché est neutralisé, les serveurs corrects ne voient aucune différence.
* Les réseaux de confiance (page Messagerie) échappent à tout. Un serveur web hébergé ailleurs qui écrit au nom de votre domaine
  doit être ajouté aux adresses toujours acceptées avant de refuser les HELO usurpés.
* Les points de cette page s'ajoutent à ceux que Rspamd donne déjà pour l'infrastructure d'envoi (règles `HFILTER_*`).

## Limites

Connexions simultanées et par minute, destinataires par message et erreurs sont comptés par Postfix. Les limites **par heure**
(messages et destinataires par adresse IP, messages par expéditeur et par destinataire) sont comptées à la réception, sur une heure
glissante. Au-delà : observation, ou refus temporaire. Un message refusé n'est pas compté. Un message à plusieurs destinataires est
différé en entier si l'un d'eux dépasse sa limite.

**Greylisting** : le premier message d'un serveur inconnu est différé, puis accepté après le délai. Le seuil de score évite de
retarder le courrier sain. Un domaine exempté est reconnu par son nom inverse vérifié ou par SPF, jamais sur sa seule déclaration.

## Destinataires

* **Du serveur de destination** : la passerelle lui pose la question et retient la réponse. L'essai de l'onglet Routage vérifie
  qu'il refuse bien les adresses inconnues.
* **De l'annuaire** : seules les adresses connues sont acceptées, même serveur arrêté. Un domaine dont l'annuaire ne connaît
  aucune adresse reste entièrement accepté. `postmaster@` l'est toujours.
* **De l'annuaire, puis du serveur** : rien n'est refusé à tort si l'annuaire est incomplet.

**Récolte d'adresses** : au-delà d'un nombre de destinataires inconnus, l'adresse IP est coupée pendant la durée choisie.

## Routage

Le serveur principal d'un domaine se règle dans Messagerie ; les autres ici.

* **Secours** : dans l'ordre, au suivant dès que l'un ne répond plus.
* **Répartition** : au hasard, les autres servant de secours. Le choix vaut une trentaine de secondes pour un même destinataire.

« Tester la connexion » dialogue avec le serveur jusqu'au destinataire, sans envoyer de message : bannière, TLS, certificat, destinataire
de contrôle, destinataire inventé.

**Relais sortant** : serveur, port, compte et mot de passe. Le mot de passe est illisible par la console et n'est envoyé que sur une
connexion chiffrée ; il est redemandé si le serveur change.

**Passer à l'envoi direct** : videz le champ « Serveur ». La passerelle contrôle alors le port 25, son nom et son nom inverse, les listes
noires, le SPF et la signature DKIM de chaque domaine. Au moindre échec, le relais est conservé et la page liste ce qu'il faut corriger ; une
case permet de passer outre.

## TLS

| Réglage | Effet |
| --- | --- |
| Compatible | TLS 1.2 et 1.3 (réglage d'origine) |
| Moderne | suites à clés éphémères seulement |
| Ancien | accepte aussi TLS 1.0 et 1.1, pour de vieux équipements |

Pour le courrier, être trop strict chiffre moins : un serveur qui ne peut pas négocier envoie en clair.

Vers l'extérieur, l'ordre est : politique du domaine, puis MTA-STS, puis niveau général.

* **MTA-STS** : la passerelle lit la politique publiée par le destinataire (DNS et HTTPS) et exige alors un certificat valable. Les
  politiques en mode « testing » n'ont pas d'effet. Si le service local est arrêté, le courrier sortant attend son redémarrage.
* **DANE** : le certificat est comparé à celui publié dans le DNS signé. Il faut le résolveur local, utilisé aussi par Postfix
  (page Réputation) ; sinon le réglage est refusé.
* **Certificat vérifié** : indiquez le nom attendu, sinon le nom trouvé dans le DNS est accepté.

Les rapports TLS-RPT ne sont ni envoyés ni reçus : Postfix 3.8 (Ubuntu 24.04) ne les prend pas en charge. Publier votre propre politique
MTA-STS demande un site web et reste à votre charge.

## Certificats

L'onglet montre le certificat du courrier, de la console et du portail : noms, émetteur, expiration, chaîne, correspondance de la clé.

* **Importer** : certificat suivi des intermédiaires, au format PEM, et clé sans mot de passe. Une clé qui ne correspond pas, un
  certificat expiré ou une chaîne incohérente sont refusés. Les fichiers PFX se convertissent avec
  `openssl pkcs12 -in cert.pfx -nodes -out cert.pem`.
* **Demande de signature** : la clé est créée sur l'appliance et n'en sort pas. Importez ensuite le certificat reçu, sans clé.
* Moins de 30 jours avant l'expiration, la page avertit et un événement `tls / certificate` est inscrit chaque jour dans
  `/var/log/spambuntu/tls/`.

## Si un réglage est refusé

Chaque application vérifie les fichiers, recharge les services, puis ouvre une session SMTP locale. Au moindre échec, la configuration
précédente est remise en service et la page affiche la raison.

## En ligne de commande

```bash
sudo spambuntu-smtpctl relay-test --server mail.exemple.fr:25 --domain exemple.fr
sudo spambuntu-smtpctl certs
sudo spambuntu-smtpctl activity --hours 24
```
