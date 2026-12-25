# Analyse IA et contexte de l'expéditeur

Page **Analyse IA** de la console. Deux mécanismes complémentaires, utilisables séparément :

* le **contexte de l'expéditeur** compare chaque message aux habitudes observées par la passerelle. Il fonctionne sans IA ;
* l'**analyse IA** fait lire les messages ambigus par un serveur [Ollama](https://ollama.com) que vous administrez.

## Mise en route conseillée

1. Installez Ollama sur une machine dédiée, avec un modèle rapide (3 à 8 milliards de paramètres) et, si possible, un modèle approfondi (14 milliards et plus). Placez devant lui un serveur mandataire en HTTPS qui exige un jeton : Ollama n'a pas d'authentification propre.
2. Onglet **Réglages** : adresse, jeton, autorité de certification si elle est privée, mode **Fantôme**, puis « Appliquer et tester ».
3. Onglet **Évaluation des modèles** : comparez les modèles sur les 36 messages fictifs fournis.
4. Laissez tourner deux à quatre semaines. Triez la quarantaine et les signalements comme d'habitude : l'onglet **Qualité** compare les verdicts à vos décisions.
5. Passez en mode **Actif** quand les fausses alertes sont rares.

## Quand un message est-il lu ?

| Condition | Réglage |
| --- | --- |
| Score entre le minimum et le maximum | toujours |
| Score plus bas, mais premier contact, dirigeant visé ou imité, paiement, échec d'authentification, lien ou pièce suspecte, habitude rompue | un interrupteur par cas |
| Demande d'un administrateur | bouton « Analyser avec l'IA » de la fiche d'un message retenu |

Un message déjà rejeté, ou au-dessus du score maximal, n'est jamais lu. Après une mise à jour depuis la 0.3.0, si l'IA était active, les cas supplémentaires sont **désactivés** : c'est à vous de les activer.

## Ce qui ne part jamais

Domaines d'expéditeur, adresses, groupes de l'annuaire et mots de l'objet exclus ; messages marqués privés ou confidentiels par leur auteur (en-tête `Sensitivity`). Ces exclusions valent aussi pour les demandes d'un administrateur et pour les signalements. Les groupes sont relus toutes les deux minutes.

## Ce qui part, et sous quelle forme

L'onglet **Confidentialité et exemples** montre un message fictif avant et après anonymisation, préparé par le vrai programme.

* Remplacés par des marqueurs : adresses, noms (en-têtes, destinataires, dirigeants déclarés, formules d'appel, signatures), IBAN, cartes, téléphones, adresses IP et postales, numéros d'au moins six chiffres, chemins et paramètres des liens. Le nom d'hôte d'un lien et le domaine de l'expéditeur restent : ils servent à l'analyse.
* Joints : des **faits établis** par la passerelle (authentification, ancienneté de la relation, verdicts des autres moteurs), en français et sans donnée du message.
* Jamais envoyés : les pièces jointes. Seuls leur nom, anonymisé, et leur type le sont.
* **Limite** : un nom cité au milieu d'une phrase, sans apparaître dans un en-tête, une formule d'appel ou une signature, peut rester lisible.

## Garde-fous

* L'IA **ajoute du risque**. Un verdict favorable retire un point au plus, et aucun si un fait établi est défavorable. Elle ne peut pas, seule, faire rejeter un message.
* Le message est isolé entre des délimiteurs aléatoires ; une consigne destinée à l'IA, y compris en texte invisible, compte comme un signal de risque.
* La réponse doit respecter un schéma JSON strict, sinon elle est ignorée. Une preuve citée par le modèle mais absente du message est signalée et affaiblit le verdict.
* Sous la **certitude minimale**, un verdict donne des points sans nommer de menace.
* Durée totale bornée par message (60 s au plus, les deux lectures comprises), budget horaire dont un même domaine expéditeur ne consomme qu'un quart, pause de cinq minutes après cinq échecs. En cas de panne, le courrier suit son cours sans l'IA (symbole `SPAMBUNTU_AI_ERROR`).

## Deux lectures

Avec un modèle approfondi, une seconde lecture a lieu quand le premier soupçonne ou doute (ou toujours). En cas de désaccord : le modèle approfondi décide ; ou les deux doivent voir le danger ; ou le plus sévère l'emporte.

## Campagnes : un seul appel

Un message quasi identique à un message déjà lu reprend son verdict (`SPAMBUNTU_AI_SIMILAR`). Un verdict de danger n'est repris que pour des expéditeurs de même statut : la copie d'une notification ne condamne pas l'original. Un verdict favorable exige le même domaine, les mêmes liens et les mêmes pièces.

## Exemples corrigés

Dans la fiche d'un message, « Corriger le verdict » enregistre votre jugement. Pour un message encore en quarantaine, vous pouvez en faire un **exemple** : 480 caractères anonymisés au plus, joints aux demandes proches (quatre au plus, 40 conservés). Un message qui contient des consignes destinées à l'IA est refusé.

## Contexte de l'expéditeur

| Signal | Symbole | Points « Usurpation et fraude » |
| --- | --- | --- |
| Premier contact | `SPAMBUNTU_SENDER_FIRST_CONTACT` | aucun (information) |
| Correspondant connu, adresse nouvelle | `SPAMBUNTU_SENDER_NAME_NEW_ADDRESS` | 40 |
| Adresse de réponse inhabituelle | `SPAMBUNTU_SENDER_REPLYTO_CHANGED` | 30 |
| Authentification perdue | `SPAMBUNTU_SENDER_AUTH_BREAK` | 30 |
| Deux habitudes rompues ou plus (pays, logiciel, heure, signature) | `SPAMBUNTU_SENDER_HABIT_BREAK` | 20 |
| Fausse réponse | `SPAMBUNTU_SENDER_FAKE_REPLY` | 20 |
| Fil détourné | `SPAMBUNTU_SENDER_THREAD_HIJACK` | 50 |
| Nouveau RIB | `SPAMBUNTU_SENDER_NEW_IBAN` | 50 |

La règle fournie `inbound_impostor` met en quarantaine à partir de 80 : aucun signal ne suffit seul, deux signaux forts oui.

* Par défaut, les signaux sont en **observation** : seul `SPAMBUNTU_SENDER_MONITOR` apparaît dans le journal (le premier contact est toujours publié).
* Pendant l'apprentissage (14 jours), aucun premier contact n'est signalé.
* Seul un message **livré** enrichit la base. Le courrier sortant, s'il passe par la passerelle, fait de ses destinataires des correspondants connus ; sinon, une réponse attendue peut être vue comme un premier contact.
* Un nouvel IBAN reste signalé pendant sept jours.
* La base ne contient que des empreintes calculées avec un sel propre à la passerelle (`/var/lib/spambuntu/ai/salt`, 0600).

## Fichiers et commandes

`/etc/spambuntu-ai/ai.json` (réglages), `ai.token` (0600), `/var/lib/spambuntu/ai/` (bases, exemples, évaluations), `/var/log/spambuntu/ai/ai.log` (volumes et compteurs, sans contenu) et `events.jsonl` (verdicts).

```bash
spambuntu-ai check                # le serveur répond-il dans le format attendu ?
spambuntu-ai models               # modèles installés
spambuntu-ai example              # exemple anonymisé
spambuntu-ai analyze --force < message.eml
```

## Limites connues

* La qualité dépend du modèle : évaluez-le avant de passer en mode actif. Les 36 messages fournis donnent un ordre de grandeur, pas une garantie.
* Le pays d'envoi vient d'une requête DNS à `asn.rspamd.com` ; sans elle, cette habitude n'est pas suivie.
* Le texte contenu dans une image n'est pas lu.
