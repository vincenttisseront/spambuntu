# Pièces jointes, antivirus et YARA

La passerelle examine chaque pièce jointe avant de livrer un message : nature réelle du fichier, contenu des archives,
macros, pièges connus, signatures ClamAV et règles YARA. Rien n'est jamais exécuté. Deux pages de la console règlent
l'ensemble, dans la rubrique Protection : **Pièces jointes** et **Antivirus et YARA**.

## Ce qui se passe pour un message

```
Rspamd ─┬─ module « antivirus » ─► clamd (socket /run/clamav/clamd.ctl)     chaque pièce jointe
        └─ spambuntu_files.lua ──► spambuntu-filed (127.0.0.1:11342)        le message entier
                                     ├─ type réel, d'après le contenu puis l'extension
                                     ├─ ouverture des archives, à plusieurs niveaux
                                     ├─ analyse statique (macros, objets, scripts, formulaires, raccourcis)
                                     ├─ règles YARA, sur le fichier et sur le code décodé
                                     ├─ empreintes SHA-256 interdites ou autorisées
                                     └─ clamd, pour ce que ClamAV ne sait pas ouvrir lui-même
```

Ces moteurs ne décident pas : ils ajoutent des symboles, et les **règles de filtrage** choisissent le sort du message. Une
règle placée plus haut (liste de blocage, par exemple) garde donc la priorité. Le courrier émis par vos serveurs internes
ou par un utilisateur authentifié n'est pas examiné, comme pour les règles.

**Si une analyse n'aboutit pas**, tout dépend de la cause (voir « Quand l'analyse n'aboutit pas ») : le message lui-même, un service
débordé ou un service arrêté. Le symbole `SPAMBUNTU_FILE_INCOMPLETE` ou `SPAMBUNTU_FILE_ERROR` figure dans son analyse. ClamAV absent
ou en erreur n'arrête jamais un message (`SPAMBUNTU_CLAMAV_ERROR`).

## Page « Pièces jointes »

### Politique

Une action par famille de fichiers : **Autoriser**, **Marquer** (en-tête `X-Spam: Yes`), **Retirer la pièce et livrer**,
**Quarantaine**, **Rejeter**. Par défaut, les programmes, scripts, raccourcis, images disque et documents à macros sont mis
en quarantaine ; tout le reste est autorisé.

* Le contenu d'une archive suit la même politique : un `.exe` dans un `.zip` est un programme.
* Le contenu et l'extension comptent tous les deux ; le plus dangereux l'emporte. Un programme renommé `.jpg` est un
  programme, et un fichier `.exe` au contenu inconnu aussi.
* Si plusieurs actions s'appliquent, la plus forte gagne : rejeter, quarantaine, retirer, marquer.
* « Retirer » concerne la pièce entière : si un seul fichier d'une archive est visé, l'archive est retirée. Le
  remplacement par un avis est fait par le service de réécriture (`spambuntu-linkd`).

**Fichiers piégés** : l'analyse additionne des indices, de 0 à 100 points. À partir de 80, le fichier est « malveillant » ;
à partir de 40, « suspect ». « Signaler » ajoute 30 points au score de logiciel malveillant du message, sans le retenir à
lui seul (la règle fournie agit à partir de 50).

| Type | Ce qui est recherché |
| --- | --- |
| Office (docx, doc, xlsm, xls…) | code VBA décompressé : lancement automatique, programme lancé, réseau, injection en mémoire, obscurcissement ; source effacée (« VBA stomping ») ; macros Excel 4.0 ; champs DDE ; modèle ou objet distant ; objets incorporés ; éditeur d'équations (CVE-2017-11882) |
| RTF | objets `\objdata`, même brouillés ; modèle distant ; lien OLE (CVE-2017-0199) |
| PDF | flux décompressés : JavaScript, lancement de programme, fichier incorporé, mots-clés camouflés |
| Raccourcis | cible et arguments d'un `.lnk`, commande cachée par des espaces, données cachées ; `.url` vers un partage ; `.rdp` |
| HTML et SVG | fichier caché et reconstitué sur le poste (« HTML smuggling »), faux formulaire de connexion, redirection, script |
| Scripts | téléchargement et exécution, PowerShell encodé (décodé puis analysé), obscurcissement |
| OneNote, `winmail.dat`, `.msg`, `.eml` | les fichiers contenus sont extraits et analysés |

### Noms et tailles

Extensions interdites ou autorisées, motifs de nom (`scan_*.zip`), taille et nombre maximaux, et trois procédés de
tromperie : extension qui ment sur le contenu, double extension, nom écrit à l'envers. Une extension autorisée ne dispense
que les fichiers dont le contenu correspond.

### Exceptions

Pour un expéditeur ou un destinataire (adresse, ou domaine avec ses sous-domaines), sur certaines familles ou toutes. Une
exception lève la politique par famille, les extensions et noms interdits, la taille et le nombre. **Elle ne lève jamais
ClamAV, YARA, les fichiers piégés, les empreintes ni les noms trompeurs.**

* Expéditeur : le message doit être authentifié (DMARC valide, ou SPF aligné).
* Destinataire : tous les destinataires du message doivent être couverts.

### Empreintes

Une empreinte **interdite** agit sur le fichier où qu'il soit, y compris dans une archive. Une empreinte **autorisée**
dispense le fichier de tout contrôle, sandbox et ClamAV compris (elle est transmise à ClamAV dans `spambuntu-autorisees.sfp`) :
réservez-la aux fausses alertes que vous avez vérifiées. Un résultat de ClamAV déjà en mémoire peut subsister 30 minutes.

### Analyse

Archives chiffrées : si le mot de passe figure dans le message (« Le mot de passe est… », `mdp:`, `password:`…), la
passerelle ouvre l'archive et contrôle son contenu. Sinon l'archive appartient à la famille « Archives et documents
chiffrés ». Les limites (niveaux, nombre de fichiers, volume, durée) protègent la passerelle des bombes de décompression ;
ce qui les dépasse n'est pas contrôlé, et l'analyse est dite incomplète.

### Quand l'analyse n'aboutit pas

| Cause | Ce qui se passe | Réglage |
| --- | --- | --- |
| **Le message** : plus de 200 pièces, trop de fichiers ou trop de volume dans les archives, trop d'imbrications, fichier plus gros que la taille analysée, temps épuisé, analyse qui échoue | Quarantaine, dossier « Pièces jointes » réservé à l'administrateur, avec le motif « analyse incomplète : … » ou « analyse impossible : … » | Quarantaine (défaut), marquer, livrer |
| **Le service est débordé** : tous les processus d'analyse sont pris et le temps a manqué | Refus temporaire (451) : le serveur de l'expéditeur réessaie. Après quatre refus du même message (Message-ID, expéditeur, destinataires ; mémoire de six heures), il est traité comme le cas précédent | aucun |
| **Le service est arrêté ou ne répond pas** | Livré sans analyse, avec `SPAMBUNTU_FILE_ERROR` ; bandeau rouge sur la page, alerte dans Supervision si le service est arrêté | Livrer (défaut), quarantaine, différer |

Une image, un son ou une vidéo plus gros que la taille analysée n'ont rien à ouvrir : ils ne rendent pas l'analyse incomplète, si leur
contenu et leur extension concordent. Un autre gros fichier légitime (plan en PDF, archive de projet) part en quarantaine : augmentez
« Taille analysée par fichier » ou « Fichiers par message », ou autorisez son empreinte.

Choisir **différer** pour un service arrêté ne perd rien si la panne est courte ; si elle dure, l'expéditeur reçoit un avis d'échec au
bout de quelques jours, selon son serveur. Une archive abîmée ou d'un format inconnu n'est pas une analyse incomplète : elle suit la
politique de la famille « Archives impossibles à contrôler ».

### Tester un fichier

Déposez un fichier ou un message `.eml` : la page montre chaque fichier trouvé, les constats de chaque moteur et ce que la
politique demanderait. Rien n'est conservé ni journalisé. En ligne de commande : `spambuntu-files scan FICHIER` et
`spambuntu-files analyze --sender A --recipient B < message.eml`.

## Page « Antivirus et YARA »

### ClamAV

ClamAV occupe environ 1,3 Go de mémoire et **ne peut pas démarrer sans signatures**, que l'ISO ne contient pas.

* **Automatique** (par défaut) : actif si la machine a au moins 2,8 Go de mémoire, à l'arrêt sinon.
* Après l'installation, la passerelle télécharge les signatures, puis démarre ClamAV d'elle-même, au plus cinq minutes après
  leur arrivée (`spambuntu-clamav.timer`). Tant qu'elles manquent, la page l'indique et les autres contrôles continuent.
* Sans accès à Internet : indiquez un proxy, ou un miroir privé tenu à jour avec `cvdupdate` (onglet Signatures).
* En mode « économe », ClamAV ne répond pas pendant qu'il relit ses signatures ; les messages reçus alors sont livrés sans
  son contrôle. Le mode « sans interruption » double la mémoire occupée pendant ce temps : prévoyez 6 Go.
* Si la mémoire vient à manquer, le noyau arrête ClamAV avant la messagerie.

Les heuristiques, programmes indésirables, macros et contenus chiffrés signalés par ClamAV ont leur propre réglage, en
observation par défaut. « Bases supplémentaires » ajoute des fichiers de signatures (`DatabaseCustomURL`).

`spambuntu-clamav status` affiche l'état en JSON, `spambuntu-clamav ensure` remet les services en accord avec la
configuration, `spambuntu-clamav update` télécharge les signatures (les deux derniers en root).

### Règles YARA

L'appliance fournit une cinquantaine de règles écrites pour elle. Chacune se désactive séparément. Vous pouvez ajouter
jusqu'à 40 jeux de règles (256 Ko chacun, 700 Ko au total), saisis dans la page ou déposés en fichier `.yar`.

* Un jeu est compilé et essayé avant d'être enregistré ; une erreur est affichée avec son numéro de ligne. Une règle qui met
  plus de 5 secondes sur 2 Mo est refusée.
* `include` est interdit. Modules permis : `pe`, `elf`, `macho`, `dex`, `dotnet`, `hash`, `math`, `time`, `string`.
* Gravité : métadonnée `gravite` ou `severity` (`malveillant`, `suspect`, `observation`, ou leurs équivalents anglais), ou
  `score` (75 et plus : malveillant ; 40 et plus : suspect) ; à défaut, celle du jeu.
* Variables : `filename`, `extension` (avec le point) et `filetype`. Les règles passent sur le fichier (`filetype` vaut son
  format : `pdf`, `ooxml-word`, `pe`, `zip`…) puis sur ce qui en est décodé : `vba`, `script`, `pdf-js`, `lnk`, `html`.

```yara
rule Leurre_Fournisseur {
    meta:
        description = "Faux bon de commande de notre fournisseur"
        gravite = "malveillant"
    strings:
        $a = "BON-CDE-2026" nocase
        $b = "Shell" nocase
    condition:
        filetype == "vba" and all of them
}
```

## Symboles utilisables dans les règles de filtrage

| Symbole | Signification |
| --- | --- |
| `SPAMBUNTU_FILE_MALICIOUS`, `SPAMBUNTU_FILE_SUSPICIOUS`, `SPAMBUNTU_FILE_PHISHING` | verdict de l'analyse statique |
| `SPAMBUNTU_FILE_DISGUISED` | extension trompeuse, double extension ou nom inversé |
| `SPAMBUNTU_FILE_TYPE_…` (`EXECUTABLE`, `SCRIPT`, `SHORTCUT`, `DISK_IMAGE`, `OFFICE_MACRO`, `PDF_ACTIVE`, `ENCRYPTED`, `UNREADABLE`, `HTML`, `ONENOTE`) | le message contient un fichier de cette famille, quelle que soit la politique |
| `SPAMBUNTU_YARA_MALWARE`, `SPAMBUNTU_YARA_SUSPICIOUS`, `SPAMBUNTU_YARA_OBSERVED` | règle YARA déclenchée, selon sa gravité |
| `SPAMBUNTU_HASH_BLOCKED`, `SPAMBUNTU_HASH_ALLOWED` | empreinte sur une liste |
| `SPAMBUNTU_CLAMAV_MALWARE`, `SPAMBUNTU_CLAMAV_DOUBTFUL` | détection de ClamAV |
| `SPAMBUNTU_POLICY_REJECT_ATT`, `SPAMBUNTU_POLICY_QUARANTINE_ATT`, `SPAMBUNTU_POLICY_TAG_ATT` | décision demandée par la politique |
| `SPAMBUNTU_FILE_INCOMPLETE`, `SPAMBUNTU_FILE_ERROR`, `SPAMBUNTU_CLAMAV_ERROR` | contrôle partiel ou absent ; l'option dit pourquoi |

## Limites

* Un document Office ou un PDF protégé par mot de passe n'est pas ouvert, même si le mot de passe est dans le message : il
  est classé « chiffré ». Le mot de passe d'une archive n'est cherché que dans le texte, pas dans une image.
* Un message chiffré par S/MIME (`smime.p7m`) n'est pas ouvert. Signé en bloc, il l'est : son contenu se lit sans clé.
* Rspamd a ses propres signaux sur les noms de fichiers (double extension, par exemple), qui comptent dans le score de
  logiciel malveillant quelle que soit cette politique. Pour livrer malgré tout, ajoutez une règle de filtrage.
* Les formats ACE et zstd ne sont pas ouverts (« impossible à contrôler »).
* L'analyse est statique : un fichier dont le comportement ne se révèle qu'à l'exécution relève du sandbox.
* Une page HTML légitime qui demande un mot de passe (messagerie sécurisée de certains prestataires) peut être jugée
  suspecte. Vérifiez-la dans « Tester un fichier », puis autorisez son empreinte ou désactivez la règle en cause.

## Fichiers et services

| Élément | Emplacement |
| --- | --- |
| Services | `spambuntu-filed`, `spambuntu-clamav` (`.service` et `.timer`), `clamav-daemon`, `clamav-freshclam` |
| Configuration produite | `/etc/spambuntu-files/`, `/etc/clamav/`, `/etc/rspamd/local.d/antivirus.conf` : ne pas modifier à la main |
| Résultats en mémoire | `/var/lib/spambuntu/files/cache.db`, effaçable sans risque |
| Événements | `/var/log/spambuntu/files/events.jsonl` : un par message avec pièce jointe, sans contenu |

Chaque analyse se fait dans un processus à part, limité en mémoire et arrêté s'il dépasse son délai. 7-Zip s'exécute dans un
répertoire privé, seul endroit où le noyau l'autorise à écrire (Landlock), sans accès au réseau. Le paquet `7zip-rar`, qui
décompresse les archives rar, vient du dépôt Ubuntu « multiverse ».
