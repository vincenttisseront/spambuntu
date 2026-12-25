# Menaces, campagnes et signalements

## D'où viennent les chiffres

`spambuntu-threats.timer` relit toutes les deux minutes ce qui est nouveau dans le journal de Rspamd, les événements des moteurs, les décisions prises en quarantaine et les empreintes des messages. Une page de la console complète la base avec les dernières lignes : elle est à jour à la seconde.

La base (`/var/lib/spambuntu/threats/threats.db`, lisible par root seulement) survit à la rotation du journal. Elle contient des **métadonnées** (enveloppe, score, règle, symboles, pays) et des totaux par heure. Elle ne contient **ni objet ni contenu**, à deux exceptions près :

* l'objet du premier message d'une campagne, où noms, adresses et numéros sont masqués (réglable) ;
* les courts extraits, anonymisés, que l'IA cite comme preuves.

| Réglage (Menaces, Conservation) | Défaut |
| --- | --- |
| Métadonnées des messages | 90 jours (7 à 366) |
| Totaux par heure | 400 jours |
| Taille minimale d'une campagne, ressemblance, durée | 3 messages, 60 %, 14 jours |

Comptez environ 0,4 Go par million de messages. Mesure sur deux cœurs partagés, journal de 200 000 messages : première lecture 20 s, puis lecture des seules lignes nouvelles ; pages calculées en moins de 0,4 s.

## Vue d'ensemble

* **Menaces graves** : logiciel malveillant, usurpation et fraude, hameçonnage. Le type vient des scores par classe du moteur de règles.
* **Taux d'arrêt** : part mise en quarantaine ou rejetée.
* **Personnes les plus visées** : volume pondéré par la gravité (logiciel malveillant 10, fraude 9, hameçonnage 8, spam 1).
* **Efficacité des moteurs** : menaces relevées, dont celles qu'un moteur a été seul à voir, et messages libérés ensuite par un administrateur.
* Un refus fait par Postfix avant l'analyse (liste noire, destinataire inconnu) n'apparaît pas : Rspamd n'a pas vu le message.

## Campagnes

Les messages semblables sont réunis d'après une empreinte floue : signature des couples de mots, objet normalisé, structure HTML, domaines de liens, SHA-256 des pièces jointes. L'empreinte ne permet pas de retrouver le texte. Une campagne contient au moins une menace.

La fiche donne la chronologie, les destinataires, le sort de chaque message et les indicateurs. Actions : bloquer des expéditeurs, domaines ou adresses IP (liste de blocage des règles ; vos propres domaines sont refusés), supprimer de la quarantaine tous les messages de la campagne, exporter en CSV, JSON ou STIX 2.1.

## Fiche d'un message

Accessible depuis le journal, la quarantaine, une campagne ou une alerte : explication de la décision, lecture de l'IA avec ses preuves, résultat de chaque moteur, parcours complet.

* **Analyser avec l'IA** : seulement si le message est encore en quarantaine. Une fois livré, son contenu n'est plus sur la passerelle.
* **Rédiger une note de synthèse** : toujours possible. Le modèle ne reçoit que les faits de la fiche, sans adresse de destinataire.

## Alertes après livraison

Une alerte s'ouvre quand un message déjà livré est reconnu dangereux : verdict tardif d'un moteur, clic sur un lien dangereux, ressemblance avec des messages arrêtés, ou signalement confirmé.

**La passerelle ne peut pas retirer un message d'une boîte aux lettres.** Prévenez les destinataires, supprimez le message dans votre messagerie grâce à son Message-ID, changez les mots de passe saisis, bloquez l'expéditeur, puis marquez l'alerte comme traitée.

## Signalements

Trois entrées : le portail, la bannière d'un message et une **adresse dédiée** (`phishing@votre-domaine`).

### Adresse dédiée

Désactivée par défaut. Dans Signalements, Réglages, saisissez une adresse d'un de vos domaines. Le courrier qui lui est adressé arrive dans la console et n'est plus transmis à votre serveur. Votre serveur interne doit envoyer cette adresse vers la passerelle (connecteur ou contact externe), et son réseau doit figurer dans les réseaux de confiance.

Demandez aux utilisateurs de transférer le message **en pièce jointe**. Transféré dans le corps, il perd ses en-têtes : l'analyse est partielle et n'entraîne pas le filtre.

| Provenance | Traitement |
| --- | --- |
| Serveur interne | accepté sans filtrage : il contient par nature un message dangereux |
| Extérieur, adresse de vos domaines authentifiée | filtrage normal, puis signalement vérifié |
| Extérieur, autre | filtrage normal, puis ignoré, ou accepté « non vérifié » si vous l'autorisez |

Protections : dépôt par un compte sans droit, taille bornée, messages automatiques ignorés, limites par personne et par heure, doublons réunis en une seule fiche. Aucune réponse à une adresse extérieure ou non vérifiée.

### Tri

Chaque signalement est relu par les moteurs, puis par l'IA si elle est activée. L'adresse IP d'origine n'est pas rejouée : SPF et réputation n'y figurent pas. Votre décision peut entraîner le filtre bayésien, bloquer l'expéditeur, ouvrir une alerte si le message a été livré, et répondre à la personne (modèles modifiables).

Un message livré et signalé depuis le portail ou la bannière n'a plus de contenu sur la passerelle : seules ses traces sont montrées. Le contenu signalé est gardé 30 jours en 0600.

## Journal

Même base, donc même profondeur. Export CSV jusqu'à 20 000 lignes, filtres enregistrés par administrateur. Le parcours technique relit le journal tant qu'il existe : le détail de chaque règle n'est conservé ensuite que pour les menaces.

## Délai d'analyse de Rspamd

Rspamd abandonne par défaut un message après 8 secondes **sans évaluer les règles de filtrage** : un serveur d'IA lent suffisait à livrer un message dangereux. La section `threats` porte ce délai à 120 s (`worker-normal.inc`) et celui du relais à 150 s (`worker-proxy.inc`). Chaque moteur garde son propre délai, plus court.

## Commandes

```bash
spambuntu-threats collect                       # ce que fait la minuterie
spambuntu-threats campaigns --hours 168
spambuntu-threats export 12 --format stix
spambuntu-reports submit --recipient marie@exemple.fr --qid 4F2A... --source portail
```
