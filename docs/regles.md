# Règles de filtrage

Page « Règles » de la console (rubrique Protection). Une règle dit : *si* telles conditions sont vraies, *alors* voici ce que
devient le message. Les règles passent après tous les moteurs d'analyse (SPF, DKIM, DMARC, réputation, antivirus, sandbox, liens,
IA…) : ce sont elles qui décident.

## Comment un message est jugé

1. Le message est comparé aux règles **dans l'ordre de la liste**.
2. La première règle satisfaite décide de son sort. Les suivantes ne sont pas examinées.
3. Exception : une règle « Poursuivre » ajoute ses effets (préfixe d'objet, bannière, en-tête, copie…) et laisse la suite décider.
4. `inbound_notspam`, toujours la dernière, livre ce qu'aucune règle n'a retenu.

Le nom technique de la règle retenue s'inscrit dans l'en-tête `X-Spambuntu-Rule`, dans la quarantaine et dans le journal. La colonne
« 24 h » de la liste donne le nombre de messages concernés ; elle mène au journal filtré.

**Un message, une décision.** Un message adressé à plusieurs personnes est accepté ou refusé en une fois : une règle qui vise un
destinataire s'applique au message entier, donc à tous ses destinataires.

## Conditions

Une règle a jusqu'à 20 conditions. Elles doivent être toutes vraies, ou au moins une. Pour écrire « (A ou B) et C », ajoutez une
*alternative* à la condition A : les deux forment un bloc, marqué d'un trait bleu.

| Famille | On peut tester |
| --- | --- |
| Scores | spam, logiciel malveillant, hameçonnage, usurpation, courrier en masse (0 à 100), score Rspamd brut |
| Expéditeur | adresse affichée, adresse d'enveloppe, nom d'affichage, groupe, premier contact, liste de blocage ou sûre ; compte authentifié (sortant) |
| Destinataire | adresse, groupe, nombre de destinataires |
| Serveur d'envoi | adresse IP ou réseau, pays, nom DNS confirmé, nom HELO |
| Authentification | résultats SPF, DKIM, DMARC et ARC |
| Contenu | objet, texte, en-tête au choix, langue, taille, contenu sensible |
| Pièces jointes | présence, nombre, nom, extension (archives comprises), type MIME, taille |
| Liens | domaine, nombre |
| Verdicts | verdict d'un moteur (antivirus, YARA, sandbox, liens, IA, identité), politique d'un moteur, règle Rspamd précise |
| Moment | jours et heures de réception, à l'heure de l'appliance ; une plage peut passer minuit |

Pour un texte : contient, est égal à, commence par, se termine par, est dans une liste, correspond à une expression régulière, et leurs
négations.

À savoir :

* **Casse et accents** ne comptent pas (« FACTURE IMPAYEE » trouve « facture impayée »), ni les espaces insécables ou caractères invisibles
  glissés dans un mot. Les expressions régulières ignorent la casse, mais tiennent compte des accents.
* **Expressions régulières** : 200 caractères au plus, 60 dans l'ensemble des règles ; groupes `( )`, classes `[ ]`, `\d \w \s \b` et
  répétitions. Références arrière, assertions et répétitions imbriquées sont refusées : elles peuvent bloquer l'analyse.
  À l'enregistrement (ou à l'import), une expression nouvelle est aussi essayée sur des textes hostiles, avec un temps limité : trop lente, elle
  est refusée. Bornez alors les répétitions au plus juste, `facture.{0,200}virement` plutôt que `.{0,500}facture.*virement`. Les règles
  déjà en place ne sont pas recontrôlées.
* **Texte examiné** : les 256 premiers Ko du texte visible. Le contenu des fichiers joints (PDF, Office) n'est pas lu.
* **Information inconnue** : si le pays, la langue, SPF, DKIM, DMARC ou ARC n'a pas pu être déterminé, la condition est fausse, y compris
  avec « n'est pas ». Une panne de DNS ne déclenche donc pas « pays ≠ France ». De même pour une liste ou un groupe supprimé.
* **Langue** : estimée par Rspamd, peu fiable sur un texte court. À utiliser avec une autre condition.
* **Pays** : service `asn.rspamd.com`, interrogé par DNS.
* **Premier contact** : signalé par le suivi des correspondants (page Réputation), après sa période d'apprentissage.

### Contenu sensible

| Type | Contrôle |
| --- | --- |
| IBAN | longueur du pays et clé modulo 97 |
| Carte bancaire | Visa, Mastercard, American Express, Discover, JCB, Diners : préfixe, longueur et clé de Luhn |
| Numéro de sécurité sociale | 15 caractères, mois et clé, Corse comprise ; sans sa clé, un numéro n'est pas reconnu |
| Motif personnalisé | expression régulière |

Le seuil compte des valeurs **différentes** : le même IBAN cité trois fois compte pour un.

## Actions

| Action | Effet |
| --- | --- |
| Livrer | le message part, les règles suivantes sont ignorées |
| Marquer | livré avec `X-Spam: Yes` : le serveur de messagerie le range dans « Indésirables » |
| Quarantaine | retenu dans un dossier, réservé à l'administrateur ou accessible au destinataire |
| Rediriger | envoyé à d'autres adresses, **à la place** des destinataires |
| Rejeter | refus définitif ; l'expéditeur reçoit un avis avec votre message |
| Différer | refus temporaire ; un serveur ordinaire réessaie pendant plusieurs jours |
| Supprimer sans prévenir | l'expéditeur croit son message remis, rien n'est conservé |
| Poursuivre | seulement les effets ci-dessous, puis règle suivante |

Effets possibles sur un message livré : préfixe d'objet, bannière, retrait de pièces jointes, copie cachée. Et, quelle que soit l'action :
en-têtes ajoutés ou retirés, alerte à l'administrateur.

* **Supprimer** : Rspamd 3.8 n'a pas d'action de ce nom. Spambuntu passe par le protocole milter : Postfix répond « 250 », ne livre rien et
  note `milter-discard` dans `mail.log`. Le journal de la console montre le message comme rejeté, avec la règle.
* **Rediriger, copier, alerter hors de vos domaines** demande une case à cocher, règle par règle. Sans elle, la règle est refusée.
* **Boucles** : un message redirigé ou copié porte `X-Spambuntu-Loop`, une marque calculée avec une clé propre à l'appliance. S'il revient, il
  n'est ni redirigé ni copié une deuxième fois. Une marque fabriquée par un expéditeur est sans effet.
* **Copie cachée** : si l'adresse de copie refuse le message, l'expéditeur d'origine reçoit un avis qui la mentionne (limite du
  protocole). Utilisez une boîte interne fiable.
* **Alerte** : un courriel par adresse, sans objet ni contenu du message. Le premier part sous deux minutes, les suivants sont groupés par
  quart d'heure. Une règle en observation n'alerte pas.
* **Préfixe, bannière, retrait de pièces** : appliqués par le composant de réécriture (pages Liens et Bannières). S'il est arrêté, le message est
  livré sans ces changements. Un message libéré de la quarantaine ne les reçoit pas.

## Observation

« Observation seulement » : la règle compte les messages, ne change rien à leur sort et n'arrête pas l'évaluation. Vérifiez le résultat dans
la colonne « 24 h », puis terminez l'observation avec le bouton ▷ de la liste. À faire avant toute règle qui rejette ou supprime.

## Rejouer une règle sur 30 jours

Dans l'éditeur d'une règle entrante, « Rejouer sur 30 jours » montre ce qu'elle aurait changé, à son rang dans la liste, avant de l'enregistrer : combien de messages
auraient eu un autre sort, lequel, et des exemples. Rien n'est enregistré. Une règle désactivée ou en observation est rejouée comme si elle était active.

Le rejeu lit la base des menaces (page Menaces, « Conservation des messages ») ; aucun contenu n'est conservé en plus. Le nombre de jours réel dépend donc de ce réglage et de la date d'installation.

| Conditions | Rejeu |
| --- | --- |
| Scores, SPF, DKIM, DMARC, ARC, verdicts et politiques des moteurs, règle Rspamd, premier contact, adresse IP, pays, taille, date et heure, expéditeur d'enveloppe, destinataires (20 premiers), groupes et listes | exact |
| Adresse de l'expéditeur, adresse affichée, groupe de l'expéditeur, liste sûre, liste de blocage | jugé sur l'adresse d'enveloppe : l'adresse affichée n'est pas conservée |
| Objet, texte, en-têtes, langue, contenu sensible, nom affiché, pièces jointes, liens, nom du serveur (DNS inverse, HELO), compte authentifié | impossible : le résultat est un maximum, donné par les autres conditions |

Une règle qui ne porte que sur la dernière ligne ne peut pas être rejouée : enregistrez-la en observation. Ne sont pas rejoués : le courrier sortant et les refus faits avant les règles. Les listes et les groupes sont
ceux d'aujourd'hui. Les scores et les symboles sont ceux du jour de réception : le rejeu ne dit pas ce qu'un moteur réglé autrement aurait trouvé. Au-delà de 300 000 messages ou de 20 secondes, il s'arrête et le signale.

## Règles fournies

| Règle | Rôle |
| --- | --- |
| `inbound_blocked` | liste de blocage : rejet |
| `policy_reject` | refus décidés par les pages Authentification, Pièces jointes, Liens, Réputation |
| `inbound_malware`, `inbound_impostor`, `inbound_phish` | dangers : quarantaine de l'administrateur |
| `policy_att`, `policy_url` | quarantaines décidées par les pages Pièces jointes et Liens |
| `policy_fraud` | quarantaines décidées par la page Analyse IA, onglet « IBAN et échanges détournés » |
| `user_block` | expéditeur bloqué par le destinataire (portail) : quarantaine accessible |
| `inbound_safe` | liste sûre, expéditeur authentifié : livraison |
| `inbound_dmarc` | échec DMARC avec politique « reject » : rejet |
| `policy_auth`, `policy_rep` | quarantaines décidées par les pages Authentification et Réputation |
| `user_safe` | expéditeur sûr pour le destinataire (portail), authentifié : livraison |
| `inbound_spam_definite`, `inbound_spam`, `inbound_junk` | spam : rejet, quarantaine, marquage selon les seuils |
| `policy_tag` | marquages décidés par ces mêmes pages |
| `inbound_bulk`, `inbound_lowpriority` | courrier en masse (désactivées) |
| `inbound_notspam` | tout le reste : livraison |

Les règles `policy_…` et `user_…` n'ont d'effet que si un moteur ou un destinataire demande quelque chose. `user_safe` reste toujours après les règles
de danger : un destinataire ne peut pas faire livrer un programme malveillant.

**Modifier, supprimer, rétablir.** Une règle fournie modifiée porte « Modifiée » et se remet dans son état d'origine d'un clic. Une règle supprimée ne revient
pas aux mises à jour ; elle se rétablit au bas de la page. Trois règles ne se suppriment pas : `inbound_blocked`, `inbound_safe`, `inbound_notspam`.

**Mise à jour depuis la 0.3.0.** Vos règles gardent leur contenu et leur ordre. Les nouvelles règles `policy_…` et `user_…` s'ajoutent une seule fois, à leur
place. Si une de vos règles portait déjà un de ces noms, elle devient `<nom>_perso`.

## Courrier sortant

L'onglet « Courrier sortant » vise les messages envoyés depuis vos réseaux de confiance (page Messagerie), depuis une adresse privée ou par un utilisateur
authentifié. La liste est vide au départ : rien ne change pour ce courrier. Trois modèles s'ajoutent en observation : programme malveillant, spam (compte
compromis), données sensibles.

Un message sortant retenu n'est visible que de l'administrateur. Les messages de la passerelle elle-même (résumé de quarantaine, alertes, avis de non-remise)
ne sont jamais évalués. Un message envoyé par un de vos serveurs **vers vos propres domaines** est lui aussi « sortant » : il ne passe pas par les règles entrantes.

## Listes

* **Liste de blocage** et **liste sûre** : adresses, domaines (sous-domaines compris), réseaux IP.
* **Listes nommées** : expéditeurs, domaines, adresses IP, ou mots et expressions. Elles servent dans les conditions « est dans la liste ». Un mot est cherché
  entier : « rib » ne trouve pas « distribution ». 50 listes, 2 000 entrées chacune, 10 000 en tout.
* Chaque entrée peut porter un **commentaire** et une **date d'expiration** ; elle cesse d'agir à la fin de ce jour, sans intervention.
* Import et export CSV : `valeur;commentaire;expiration`.

## Groupes

Page « Groupes » (rubrique Configuration) : adresses et domaines réunis sous un nom, saisis ou collés depuis un tableur ou une messagerie. Les groupes de
l'annuaire LDAP y apparaissent en lecture seule ; une synchronisation est prise en compte par les règles sans redémarrage. La page montre les règles qui
utilisent chaque groupe, et refuse de supprimer un groupe utilisé.

## Tester les règles

L'onglet « Tester » analyse un message collé ou un fichier `.eml` comme s'il venait d'arriver, avec l'adresse IP, l'expéditeur et les destinataires de votre
choix. Il montre la décision, chaque règle avec ses conditions vraies ou fausses et la valeur observée, les scores par classe et les règles Rspamd déclenchées.

Le message n'est ni livré, ni journalisé, ni appris. Il passe par tous les moteurs actifs, sandbox et IA compris. Les règles testées sont celles en
service ; une règle désactivée est évaluée pour information. Indiquez la vraie adresse IP d'envoi : SPF, la réputation et le pays en dépendent.
Limite : 12 Mo et 26 secondes d'analyse.

## Historique, export, import

Les 20 dernières versions appliquées sont gardées, avec leur auteur. « Comparer » montre ce qu'un retour en arrière changerait. L'export JSON contient les règles
entrantes et sortantes et les listes nommées qu'elles utilisent ; l'import montre les différences avant d'être appliqué. Le contenu des listes de blocage et sûre et
des groupes n'est pas dans l'historique : il est dans la sauvegarde de l'appliance.

## Pour le dépannage

```bash
grep milter-discard /var/log/mail.log                 # messages supprimés sans avis
spambuntu-groups show                                 # groupes connus ; « show NOM » : ses membres
spambuntu-rules-notify run --dry-run                  # alertes en attente, sans les envoyer
grep spambuntu_rules /var/log/rspamd/rspamd.log       # erreurs du moteur de règles
```
