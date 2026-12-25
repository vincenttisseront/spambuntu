# Résumé de quarantaine et portail des utilisateurs

Chaque personne dont des messages sont retenus peut recevoir un **résumé par courriel** et gérer elle-même son courrier
indésirable ordinaire, depuis le résumé ou depuis un **portail** sans mot de passe. Un message dangereux (programme
malveillant, hameçonnage, usurpation, score de 12 ou plus) reste toujours réservé à l'administrateur.

Tout se règle dans la console, page **Digest et portail**. Les réglages sont enregistrés dans les sections `digest` et
`portal` (`/etc/spambuntu/conf.d/`).

## Mise en service

1. **Portail** : renseignez l'*adresse publique*, celle que les utilisateurs joignent depuis leur poste, par exemple
   `https://quarantaine.exemple.fr:8445`. Ouvrez ce port dans votre pare-feu. Sans cette adresse, le résumé part sans lien.
2. Installez un certificat reconnu (page Connexion SMTP et TLS) : avec le certificat auto-signé d'origine, les navigateurs
   affichent un avertissement.
3. **Présentation** : nom, couleur, logo, expéditeur. L'aperçu montre le courriel réel ; *Envoyer un essai* permet de le
   voir dans votre messagerie.
4. **Planification** : activez l'envoi et choisissez les horaires.

## Planification

| Réglage | Effet |
| --- | --- |
| Horaires | 1 à 12 par jour, de 5 en 5 minutes |
| Jours | jours de la semaine ; les jours fériés français peuvent être sautés (calculés, avec l'option Alsace-Moselle) |
| Fuseau | celui de l'appliance, ou un autre ; l'heure locale est respectée aux changements d'heure |
| Envoyer | seulement s'il y a du nouveau ; tant qu'il reste des messages ; toujours (écrit aussi aux adresses connues sans message) |
| Messages annoncés | depuis le dernier résumé (8 jours au plus), les dernières 24 h, 48 h, 7 jours, ou tout ce qui est retenu |

La minuterie `spambuntu-digest.timer` passe toutes les 5 minutes ; le programme décide s'il y a un envoi à faire. Un envoi
manqué parce que la passerelle était arrêtée part à son redémarrage, dans les 6 heures. Si Postfix refuse un résumé, il est
retenté pendant une heure, sans renvoyer ceux qui sont partis. *Envoyer maintenant* n'attend pas l'horaire et utilise les
réglages déjà appliqués.

## Contenu et actions

* **Dossiers inclus** : un dossier décoché n'est jamais annoncé, même par son nombre. Un nouveau dossier est inclus d'office.
* **Messages réservés** : ne rien dire, donner leur nombre, ou les lister sans possibilité de les libérer. Ce choix vaut
  aussi pour le portail.
* **Actions** : libérer, libérer et approuver l'expéditeur, bloquer l'expéditeur, supprimer, signaler, demander à
  l'administrateur (message réservé), voir tous mes messages. *Signaler* n'apparaît que si le service de signalement est installé.

Les liens sont signés, personnels et limités dans le temps (72 heures par défaut). Ouvrir un lien affiche une page de
confirmation : un antivirus ou un aperçu qui suit les liens ne déclenche rien. Un lien d'action ne sert qu'une fois ; il reste
utilisable si l'action a échoué.

**Message à plusieurs destinataires** : l'action d'un utilisateur ne porte que sur son exemplaire. Les autres gardent le leur
en quarantaine.

## Présentation

Le logo (PNG, JPEG ou SVG) est redessiné en PNG de 440 × 96 pixels au plus et joint au courriel : ni script, ni métadonnée,
ni ressource distante. L'objet accepte les variables `{nombre}`, `{date}`, `{organisation}` et `{destinataire}`. La langue
(français ou anglais) se règle par défaut, puis par domaine, adresse ou groupe ; chaque utilisateur peut choisir la sienne.

Dans un objet cité, les adresses web sont neutralisées (`hxxp://…`) et les domaines ne sont pas cliquables.

## Destinataires

* Tous, ou seulement certains domaines et groupes de l'annuaire. Une exclusion (adresse, domaine, groupe) l'emporte toujours.
* Le résumé ne part que vers les domaines protégés, jamais vers l'extérieur.
* **Boîte partagée ou liste** : `contact@exemple.fr -> marie@exemple.fr` envoie le résumé de la boîte à son responsable, qui
  agit au nom de la boîte.
* Les alias de l'annuaire sont rattachés à l'adresse principale : un seul résumé par personne.
* Vous pouvez laisser l'utilisateur choisir sa fréquence (chaque envoi, une fois par jour, une fois par semaine) et se désinscrire.

## Limites

Score maximal libérable, dossiers libérables, nombre de libérations par jour et par personne. Avec **Valider chaque
libération**, l'action de l'utilisateur devient une demande : elle arrive dans *Quarantaine*, onglet *Demandes*, et un courriel
prévient les adresses choisies (un seul message toutes les 5 minutes au plus). En cas de refus, l'utilisateur est informé, avec
votre commentaire.

Les limites sont vérifiées par un programme root à chaque action, quel que soit le chemin : le portail ne peut pas les contourner.

## Portail

| Page | Contenu |
| --- | --- |
| Accueil | demande d'un lien d'accès par courriel, valable une heure |
| Mes messages | recherche, tri, actions en lot, détail en texte seul |
| Mes listes | expéditeurs approuvés et bloqués |
| Préférences | langue, fréquence du résumé, désinscription |

* **Accès** : un lien reçu par courriel ouvre une session courte (30 minutes sans activité, 12 heures au plus), limitée à une
  boîte. La demande de lien donne la même réponse, dans le même délai, que l'adresse existe ou non. Limites : trois liens
  par heure et par boîte ; six demandes par dix minutes, et trente par heure, depuis une même adresse IP (cent depuis un réseau privé, qui peut
  cacher un proxy). Les boîtes ni connues de l'annuaire ni déjà servies par un résumé partagent un plafond de 300 liens par heure : inventer
  des adresses ne prive donc pas les vrais destinataires de leur lien.
* **Révoquer les accès** rend inutilisables tous les liens envoyés et ferme les sessions. Le contrôle des liens au clic n'est
  pas touché.
* **Listes personnelles** : elles valent pour les messages adressés à un seul destinataire, quelques secondes après la
  modification. Un expéditeur approuvé doit être authentifié (DMARC, ou SPF aligné) : une adresse usurpée n'en profite pas. Une
  adresse précise l'emporte sur un domaine. Les messageries grand public ne peuvent pas être approuvées en entier, ni vos
  propres domaines. Les décisions appartiennent aux règles `user_block` et `user_safe` : si vous les désactivez, les listes
  n'ont plus d'effet.
* **Cloisonnement** : le portail tourne sous son propre compte, ne lit que `/etc/spambuntu-portal` et n'agit que par
  `spambuntu-portalctl user …`, une commande par action et par destinataire. Sur la machine, il ne peut joindre que le service des
  liens : ni Redis, ni Rspamd, ni la console, ni le SMTP local (règles nftables, voir *Administration*, « Cloisonnement local »).
  Limite à connaître : le portail détient la clé des liens signés. S'il était compromis, il pourrait agir au nom de n'importe quel
  destinataire, dans les limites ci-dessus : jamais sur un message réservé à l'administrateur.

L'onglet **Utilisateurs** montre les listes, les préférences, le dernier résumé et les dernières actions de chacun, et permet
de les corriger.

## Mise à jour depuis la 0.3.0

Les réglages du résumé de la page Messagerie sont repris une fois, puis la page Digest et portail fait foi. Tant que l'adresse
publique du portail est vide, les liens continuent de passer par la console (libérer, voir ses messages), comme avant. Les
liens déjà envoyés restent valables jusqu'à leur expiration. Les messages déjà annoncés ne sont pas annoncés une seconde fois.
L'horaire reste 7 h 30, tous les jours, sans le délai aléatoire de 10 minutes.

## Limites connues

* Le résumé et les avis sont remis par un service interne de Postfix, sans passer par Rspamd : ils ne sont pas signés DKIM
  par la passerelle.
* L'explication donnée par l'analyse IA est dans la langue du modèle, même dans un résumé en anglais.
* Le rendu a été vérifié dans Chromium ; vérifiez-le dans vos messageries avec *Envoyer un essai*.

## Dépannage

```bash
spambuntu-digest status                      # prochain envoi, derniers envois
spambuntu-digest run --dry-run               # nombre de résumés qui partiraient
spambuntu-digest preview --recipient marie@exemple.fr
spambuntu-portalctl admin status             # certificat, service, listes
journalctl -u spambuntu-digest -u spambuntu-portal
```
