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
| Fil repris par un domaine imitateur (s'ajoute au précédent) | `SPAMBUNTU_SENDER_THREAD_LOOKALIKE` | 60 |
| Fil repris sous le nom d'un participant (s'ajoute au précédent) | `SPAMBUNTU_SENDER_THREAD_NAME` | 30 |
| Nouveau RIB | `SPAMBUNTU_SENDER_NEW_IBAN` | 50 |
| RIB envoyé par un imitateur | `SPAMBUNTU_SENDER_IBAN_LOOKALIKE` | 60 |

La règle fournie `inbound_impostor` met en quarantaine à partir de 80 : aucun signal ne suffit seul, deux signaux forts oui.

* Par défaut, les signaux sont en **observation** : seul `SPAMBUNTU_SENDER_MONITOR` apparaît dans le journal (le premier contact est toujours publié).
* Pendant l'apprentissage (14 jours), aucun premier contact n'est signalé.
* Seul un message **livré** enrichit la base. Le courrier sortant, s'il passe par la passerelle, fait de ses destinataires des correspondants connus ; sinon, une réponse attendue peut être vue comme un premier contact.
* La base ne contient que des empreintes calculées avec un sel propre à la passerelle (`/var/lib/spambuntu/ai/salt`, 0600).

## IBAN et échanges détournés

Onglet « IBAN et échanges détournés ». Ces contrôles n'ont pas besoin du serveur d'IA, mais demandent que le contexte de l'expéditeur soit au moins en observation.

| Effet | IBAN inhabituel, ou échange repris par un imitateur |
| --- | --- |
| Journal | les imitations sont notées sans effet, même en mode actif ; un nouvel IBAN d'un correspondant suit le contexte de l'expéditeur. C'est le réglage d'une passerelle **déjà en mode actif avant la mise à jour**, jusqu'à votre choix |
| Signal (par défaut) | suit l'effet du contexte de l'expéditeur : journal en observation, points en mode actif |
| Bannière | symbole publié même en observation ; bannières « paiement » ou « usurpation » si la page Bannières est activée. Le symbole compte alors aussi dans le score d'usurpation |
| Quarantaine | en plus, symbole `SPAMBUNTU_POLICY_QUARANTINE_FRAUD` : la règle fournie `policy_fraud` retient le message, **même d'un expéditeur de la liste sûre** (sa boîte a pu être piratée) |

**Où l'IBAN est lu.** Objet, texte et pièces jointes, pendant 2,5 secondes au plus par message : PDF (huit pages), Word, Excel, OpenDocument, texte, HTML. La forme du compte dans le pays, la longueur et la clé sont vérifiées ; ponctuation, espaces, caractères invisibles et lettres d'un autre alphabet ne gênent pas. Des PDF piégés peuvent user ce temps : les documents suivants ne sont alors pas lus, le message n'est pas retardé. Pas lus : une image ou un PDF numérisé, un document dans une archive ou protégé, un message de plus de 3 Mo, un RIB français écrit sans son IBAN.

**Ce qui est retenu.** Une empreinte par IBAN et par correspondant (le domaine ; l'adresse complète pour une messagerie gratuite ; le client pour `onmicrosoft.com`). L'expéditeur est l'adresse lue et prouvée par Rspamd, seulement d'un message **authentifié** et **livré sans marquage**.

* Le premier IBAN d'un correspondant sert de référence : il n'est signalé que si le message annonce un changement de coordonnées. La passerelle ne peut pas savoir si ce premier IBAN est le bon.
* Un IBAN différent est signalé, puis cru après 30 jours sans refus (réglable ; 0 : jamais sans confirmation). Il est donc accepté si personne ne traite l'alerte : mettez 0 si vous les traitez toutes.
* L'IBAN d'une adresse qui imite un correspondant (domaine à une faute près, autre extension, mot ajouté, homonyme) n'est jamais cru de lui-même.
* De deux domaines ressemblants, l'imitateur est celui que la passerelle a vu en second. Si un domaine imitateur vous écrit **avant** le premier message du vrai correspondant, c'est ce dernier qui est signalé : confirmez son IBAN. Attendez quelques semaines d'apprentissage avant de choisir la quarantaine.
* Un expéditeur qui a déjà six IBAN crus (plateforme de facturation) n'est plus signalé pour un IBAN de plus.

**Vérifier un IBAN.** Appelez le correspondant à un numéro connu, puis saisissez l'IBAN qu'il dicte : la confirmation n'est acceptée que si c'est celui du message. « C'est l'un de nos comptes » évite les alertes quand un partenaire recopie votre propre IBAN. « Refuser » le signale ensuite quel que soit l'expéditeur. En quarantaine, libérez aussi le message : confirmer l'IBAN ne le libère pas.

**Échanges.** Le message répond (`In-Reply-To`, `References`) à un message vu par la passerelle depuis moins de 90 jours. Les identifiants cités sont choisis par l'expéditeur : il doit figurer dans chaque échange cité, et un message qu'il a envoyé lui-même ne l'y fait pas entrer. Deux domaines ressemblants sont tenus pour de vrais participants si vous, ou le correspondant imité, les avez réunis dans un même message. Une réponse qui recopie l'échange sans ces en-têtes n'est vue que comme « fausse réponse ». Le courrier sortant doit passer par la passerelle pour qu'elle connaisse les échanges que vous commencez.

```bash
spambuntu-ai iban-alerts                                       # alertes et décisions
echo "FR76…" | spambuntu-ai iban-decide --ref REF --as partner   # partner, own, refused, reset
```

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
