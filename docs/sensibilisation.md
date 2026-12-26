# Sensibilisation : exercices d'hameçonnage

Page **Sensibilisation** (rubrique Menaces). Rien ne part sans une campagne créée par un compte qui a le droit « Lancer des exercices d'hameçonnage pour les
utilisateurs » (`awareness.manage`) : rôles Administrateur et Sensibilisation, ou un rôle personnalisé. Modifier les réglages ne donne pas ce droit.

## Avant de commencer
- Réglez l'adresse publique du portail (Digest et portail). Son nom doit être celui de la passerelle, ou appartenir à un domaine hébergé.
- Informez les utilisateurs, et leurs représentants, que de tels exercices ont lieu (sans dire quand). La console demande de le confirmer, elle ne peut pas le vérifier.
- Inscrivez ce traitement au registre RGPD de l'organisation. Prévenez l'assistance : elle recevra des appels.

## Déroulement
Un modèle, un domaine d'expéditeur, des destinataires, une date, un étalement. Les messages partent par lots (300 toutes les cinq minutes au plus). Le lien mène au portail, sur une page qui commence par « Ceci était
un exercice », explique les indices et ne demande rien. Un exercice transféré à l'adresse de signalement compte comme « signalé ». Transféré seul (en pièce jointe), il n'encombre pas les signalements ;
accompagné du moindre autre texte, il est aussi analysé : un vrai hameçonnage peut recopier le jeton d'un exercice.

## Garde-fous, non réglables
Dans le programme root (`appliance/awareness/spambuntu_awareness.py`), contrôlés à la création puis **pour chaque message, juste avant sa remise** :

| Règle | Comment |
| --- | --- |
| Destinataires dans les domaines hébergés | domaines relus dans la configuration appliquée ; une adresse extérieure fait refuser toute la campagne ; les sous-domaines non déclarés sont extérieurs |
| Expéditeur dans un domaine hébergé | partie locale fixée par le modèle ; refusée si c'est l'adresse d'une personne connue |
| Textes génériques | cinq modèles dans le code ; aucun texte, objet, HTML ni nom n'est lu dans la demande ; un test refuse marques, administrations et sujets anxiogènes |
| Ni pièce jointe, ni formulaire, ni image | structure exacte du message contrôlée |
| Un seul lien, vers cette passerelle | adresse du portail en https, dans un domaine de l'organisation, avec un jeton signé |
| Page d'arrivée sans saisie | aucun formulaire, champ, bouton ni lien |
| Au plus un exercice par personne et par semaine, cinq personnes au moins | sinon un total désignerait quelqu'un. « jean+x@ » et « jean@ » sont une seule personne ; si la passerelle connaît vos utilisateurs, cinq au moins doivent en faire partie |
| Trace | journal d'audit écrit avant la création ; journal indisponible, pas de campagne. En-tête `X-Spambuntu-Simulation` dans chaque message |

Root sur l'appliance peut modifier le programme : ces garde-fous arrêtent la console, un compte détourné ou une demande forgée, pas l'administrateur du système.

## Résultats
**Totaux par défaut.** À l'envoi, l'adresse est oubliée et le lien porte un numéro tiré au hasard : la base ne relie pas une personne à un clic. Les totaux restent masqués sous cinq envois.
Limites : le jeton figure dans le message reçu ; qui lirait à la fois la boîte de la personne et la base, en root, pourrait faire le lien. Qui entoure une personne d'adresses qu'il contrôle, et n'ouvre pas leurs liens, lit son résultat dans le total. Un administrateur qui observe
les totaux en direct pendant un envoi très étalé peut aussi deviner.

**Suivi nominatif** : à la création seulement, avec un motif inscrit au journal d'audit. La page le dit à la personne qui a cliqué. Noms effacés 90 jours après la fin, campagnes après 400 jours.

Un clic n'est pas toujours celui d'une personne : un antivirus de poste ou une messagerie peut ouvrir les liens. Lisez les totaux comme une tendance, jamais comme une preuve.

## Limites
- « Domaine hébergé » veut dire : déclaré dans Messagerie. Un compte qui a aussi le droit de modifier les réglages peut y ajouter un domaine qui n'est pas à vous (c'est inscrit au journal). Séparez les deux droits.
- Textes en français (page d'arrivée en français et en anglais).
- Les exercices sont remis sans analyse et sans signature DKIM par le service interne de la passerelle, vers vos serveurs. Un filtre placé derrière elle peut les retenir.
- Une redirection ou une liste de diffusion réglée sur votre serveur de messagerie peut faire suivre un exercice à l'extérieur : la passerelle ne la voit pas. N'incluez pas ces adresses.
- Les campagnes et leurs résultats ne sont pas dans la sauvegarde de Spambuntu.
