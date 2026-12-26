# Authentification : SPF, DKIM, DMARC, ARC

Page **Authentification** de la console (rubrique Protection). Elle répond à trois questions : que faire d'un message dont
l'expéditeur n'est pas prouvé, comment prouver que vos propres messages viennent de vous, et qui envoie en votre nom.

| Onglet | Contenu |
| --- | --- |
| Politiques | action pour chaque résultat SPF, DKIM, DMARC et ARC ; usurpation de vos domaines |
| Exceptions | expéditeurs mal configurés ; domaines qui doivent toujours être authentifiés |
| Signature DKIM | clés, publication, activation, rotation |
| Contrôle DNS | ce que vos domaines publient, ce qu'il faut corriger, l'enregistrement exact à copier |
| Rapports DMARC | rapports reçus (sources d'envoi, conformité) et envoyés |
| Assistant DMARC | où en est chaque domaine entre `p=none` et `p=reject`, ce qui bloque, l'enregistrement suivant |

## Politiques

| Action | Effet |
| --- | --- |
| Ne rien faire | 0 point |
| Ajouter des points | le poids choisi (0 à 20) s'ajoute au score de spam |
| Marquer, Quarantaine, Rejeter | le moteur ajoute `SPAMBUNTU_POLICY_TAG_AUTH`, `…_QUARANTINE_AUTH` ou `…_REJECT_AUTH` ; les règles `policy_tag`, `policy_auth` et `policy_reject` de la page Règles l'appliquent, à leur rang. Si vous désactivez ces règles, l'action n'a plus d'effet |
| Différer | refus temporaire (451) : l'expéditeur réessaie seul. Réservé aux contrôles « invérifiables » (DNS muet). Au plus 4 heures par message (réglable), puis le message suit le filtrage habituel. Sans Redis, rien n'est différé |

Les valeurs d'origine sont celles de Rspamd : la mise à jour ne change le sort d'aucun message.

* **Échec DMARC avec p=reject** : c'est la règle `inbound_dmarc`, modifiable ici ou dans Règles. Elle est évaluée à son rang :
  une règle placée avant (usurpation, par exemple) peut décider avant elle.
* **Échec SPF sans serveur relais ni TLS** : 3,5 points de Rspamd (`VIOLATED_DIRECT_SPF`) en plus des lignes « Échec » et « Échec
  souple ». Mettez 0 si « Ne rien faire » doit vraiment ne rien changer pour SPF.
* **DMARC l'emporte** (activé) : une redirection casse SPF, une liste casse DKIM. Si DMARC reste conforme grâce à l'autre
  contrôle, l'échec isolé ne marque pas et ne retient pas.
* Le courrier des réseaux de confiance et des comptes authentifiés n'est pas évalué.

### Usurpation de vos propres domaines

Un message venu d'internet affiche `@votre-domaine` (sous-domaines compris) sans SPF ni DKIM valable **et aligné**. Réglage
d'origine : **Observer**. Le message est repéré (`SPAMBUNTU_AUTH_OWN_SPOOF`) mais suit son chemin habituel, parce qu'un service légitime
(paie, lettres d'information, photocopieur) écrit souvent en votre nom sans être déclaré, et qu'une mise à jour ne doit
pas le bloquer.

1. Regardez les messages repérés pendant une semaine (lien vers le journal).
2. Déclarez chaque service légitime : SPF ou DKIM chez vous, ou une exception limitée à ses adresses IP.
3. Passez à **Quarantaine**.

Si le DNS ne répond pas, aucune action n'est prise.

### ARC

Une liste de diffusion ou une redirection casse SPF et DKIM. Si le transitaire figure dans **Transitaires de confiance** et
atteste (ARC) que DMARC était conforme à l'arrivée chez lui, l'échec est annulé (`SPAMBUNTU_ARC_TRUSTED`). Conditions vérifiées :

* la chaîne ARC est valide ;
* tous les scellements depuis celui du transitaire jusqu'au dernier viennent de la liste (un inconnu qui rescelle après un
  transitaire connu a pu réécrire le message : il n'est pas cru) ;
* le domaine vérifié par le transitaire est celui de l'expéditeur affiché.

La liste est vide à l'origine. **Sceller les messages transmis** utilise la clé RSA active du domaine destinataire.

## Exceptions

* **Expéditeur mal configuré** : ignore SPF, DKIM ou DMARC pour un domaine. SPF se juge sur le domaine de l'enveloppe, le reste
  sur l'adresse affichée. Indiquez les adresses d'envoi : sans elles, quiconque usurpe ce domaine profite de l'exception.
* **Exigence d'authentification** (case d'une exception) : dispense du contrôle d'usurpation. Les adresses sont obligatoires.
* **Domaine toujours authentifié** : même sans politique DMARC publiée, un message sans preuve alignée est marqué, retenu ou rejeté.

Un résultat ignoré n'apparaît plus dans l'en-tête `Authentication-Results` ; `SPAMBUNTU_AUTH_EXEMPT` garde la trace du contrôle ignoré.

## Signature DKIM

La passerelle signe le courrier remis par vos **réseaux de confiance** (page Messagerie) ou par un compte authentifié, si l'expéditeur
affiché appartient à un domaine protégé qui a une clé active.

1. **Créer la clé** : RSA 2048 convient partout. Ed25519 s'ajoute à une clé RSA, jamais à sa place : beaucoup de destinataires
   ne le vérifient pas encore.
2. **Publier** l'enregistrement affiché. S'il est refusé (plus de 255 caractères), utilisez la version découpée.
3. **Activer** : possible seulement si l'enregistrement publié correspond à la clé. Par défaut, l'activation est automatique
   (contrôle toutes les heures).

**Rotation** : « Préparer une rotation » crée la clé suivante. Une fois publiée, elle signe et l'ancienne devient « Ancienne ».
Laissez l'ancien enregistrement DNS en place pendant le recouvrement (7 jours) ; vous pouvez revenir à l'ancienne clé pendant ce
temps. Ensuite sa clé privée est effacée et la console indique que l'enregistrement peut être retiré.

**Clés privées** : `/var/lib/spambuntu/dkim/`, droits `0640 root:_rspamd`. La console ne peut pas les lire et ne les affiche jamais. Sauvegardez
ce répertoire (il contient aussi `keys.json`, l'état des clés).

En ligne de commande : `spambuntu-dkim list`, `generate`, `import`, `check`, `activate` (`--force` pour passer outre le DNS), `delete`, `tick`.

## Contrôle DNS

MX, SPF (avec le décompte réel des requêtes, « include » compris), DKIM, DMARC, MTA-STS, TLS-RPT, BIMI. Le contrôle ne modifie rien ; il
dure au plus une vingtaine de secondes et son résultat est conservé jusqu'au suivant.

Si la passerelle remet elle-même le courrier sortant (réseaux de confiance déclarés, aucun relais), la partie **Envoi direct** vérifie aussi
ce que les destinataires regardent d'elle : port 25 ouvert vers l'extérieur (connexion à Gmail puis Outlook, sans rien envoyer), nom
annoncé, nom inverse (PTR), listes noires Spamhaus et SpamCop.

* **Adresses publiques de la passerelle** : à renseigner derrière une traduction d'adresse, sinon le contrôle ne peut pas dire si le MX
  désigne la passerelle ni si SPF l'autorise. Si elles sont toutes en IPv4,
  Postfix envoie de préférence en IPv4.
* **Serveur DNS** : si votre DNS interne ne répond pas comme internet, indiquez un résolveur public.
* **Progression DMARC** : `none` avec rapports, puis `quarantine`, puis `reject`. Voir « Assistant DMARC ».
* Limites : les macros SPF (`%{i}`…) sont comptées mais pas évaluées. La politique MTA-STS n'est lue que sur une adresse publique.

## Rapports DMARC

### Recevoir

Activez la réception, choisissez une adresse sur un domaine protégé (`dmarc@exemple.fr`), puis publiez `rua=mailto:dmarc@exemple.fr` dans
l'enregistrement DMARC de chaque domaine. **Cette adresse devient automatique** : tout message qui n'est pas un rapport est supprimé et
noté dans « Messages ignorés ». Vous pouvez aussi déposer des fichiers `.xml`, `.gz` ou `.zip`.

**Sources d'envoi** regroupe les adresses par nom inverse confirmé (le nom redonne bien l'adresse), sinon par réseau voisin. Pour chaque
source non conforme : « C'est nous » (à ajouter au SPF ou à faire signer) ou « Usurpation » (exclue du taux de conformité).

L'adresse est publique, donc n'importe qui peut y écrire un faux rapport. « Émetteur non vérifié » signale un rapport dont le message
n'était pas conforme à DMARC. Protections : compte dédié sans privilège, 20 Mo décompressés et 50 000 lignes par rapport, DTD et entités XML
refusées, 3 000 rapports par jour, domaines protégés seulement. Conservation : 400 jours (réglable).

### Assistant DMARC

Il lit les rapports et le DNS, et ne publie rien : vous recopiez l'enregistrement proposé chez votre hébergeur.

| Étape | Pour passer à la suivante |
| --- | --- |
| 1. Publier `p=none` avec `rua` | l'enregistrement est visible dans le DNS |
| 2. Observer | 28 jours de rapports d'un grand destinataire, aucune source notable à identifier, aucun service légitime en échec, 98 % de conformité |
| 3. `p=quarantine` | les mêmes conditions, comptées depuis la publication de cette politique |
| 4. `p=reject` | terminé ; gardez la réception des rapports |

* **Sources** : « C'est nous » donne la correction adaptée à ce que les destinataires ont vu (signature au nom du prestataire, SPF non aligné, clé invalide, aucune preuve). Une source
  inconnue de moins de 20 messages et de moins de 1 % du total ne bloque pas l'étape : elle est comptée à part.
* **Retour en arrière** : si un service légitime échoue sous `quarantine` ou `reject`, l'assistant propose l'enregistrement de l'étape précédente.
* **Faux rapports** : l'adresse est publique. Le retour en arrière n'est conseillé que sur la foi des rapports ci-dessous. Un rapport relayé par un serveur de confiance, sans contrôle DMARC, ne vaut pas preuve : déposez-le. Seuls valident une étape les fichiers que vous déposez et les rapports envoyés, preuve DMARC à l'appui, par Google, Microsoft, Yahoo, Amazon SES, Mail.ru, Comcast,
  GMX, Web.de et Fastmail (liste `KNOWN` de `spambuntu_dmarcguide.py`). Les autres rapports prouvés comptent pour les sources et la conformité : ils peuvent retarder une étape, pas l'accélérer. Supprimez un rapport douteux
  dans « Rapports reçus ».
* **`pct` n'est plus proposé** : la norme DMARC de 2026 (RFC 9989) l'a retiré. Un destinataire à jour l'ignore et applique la politique à tous les messages : une « quarantaine à 25 % » n'est donc plus progressive. Un `pct` ou
  un `t=y` déjà publié est reconnu et expliqué. La durée de 28 jours suit la recommandation de la même norme (un mois à chaque étape).
* **Listes de diffusion** : si vos utilisateurs y écrivent, restez en `quarantine` ; la norme déconseille `reject` dans ce cas.
* Un domaine qui n'envoie aucun message n'a pas de rapports et reste à l'étape 2 : publiez directement `p=reject` et `v=spf1 -all`.

En ligne de commande : `spambuntu-dmarc guide`.

### Envoyer

Désactivé à l'origine. Chaque nuit, un rapport agrégé part vers les domaines qui publient une adresse `rua`. Il contient des adresses IP de
serveurs et des volumes, jamais d'adresse de personne ni de contenu. Utilisez un expéditeur sur un domaine signé en DKIM. Le traitement
indiqué dans ces rapports est celui que demande la politique du domaine, pas celui que vos règles ont finalement appliqué
(limite de Rspamd).

## Dépannage

| Symptôme | Piste |
| --- | --- |
| Le courrier sortant n'est pas signé | le serveur émetteur est-il dans les réseaux de confiance ? la clé est-elle « Active » ? cherchez `DKIM_SIGNED` dans le journal |
| « Marquer », « Quarantaine » ou « Rejeter » sans effet | règles `policy_tag`, `policy_auth`, `policy_reject` absentes, désactivées ou placées après une règle qui livre |
| Aucun rapport reçu | `rua` publié ? comptez 24 à 48 heures ; regardez « Messages ignorés » |
| Un enregistrement SPF fautif chez l'expéditeur n'est pas « Invalide » | Rspamd ignore les termes mal écrits et ne compte pas la limite de 10 requêtes : il juge ce qui reste |

Journaux : `/var/log/rspamd/rspamd.log`, événements `/var/log/spambuntu/auth/` et `/var/log/spambuntu/dmarc/`.
