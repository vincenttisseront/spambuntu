# Spambuntu

Passerelle antispam pour Ubuntu 24.04, administrée par une console web. Elle se place devant votre serveur de messagerie :
le MX de vos domaines pointe vers elle, elle analyse chaque message, puis transmet le courrier sain.

```
              ┌──────────────────────── passerelle ─────────────────────────┐
Internet ───► Postfix ───► Rspamd + moteurs Spambuntu ───► règles ───► votre serveur
              connexion     authentification, réputation,     │
              limites, TLS  usurpation, pièces jointes,       ├─► quarantaine ─► résumé, portail utilisateur
                            antivirus, YARA, liens, IA        └─► rejet, marquage, redirection…
                                  │            │
                                  ▼            ▼
                          VM sandbox (worker)  serveur Ollama
```

## Ce qu'elle fait

| Page de la console | Contenu | Documentation |
| --- | --- | --- |
| Tableau de bord, Journal, Menaces | courrier traité, historique, campagnes, personnes visées, efficacité des moteurs, export STIX | [menaces](docs/menaces.md) |
| Quarantaine, Signalements | tri par risque, dossiers, demandes de libération, conservation | [quarantaine](docs/quarantaine.md) |
| Règles, Groupes | règles ordonnées entrantes et sortantes, listes, essai d'un message, historique | [règles](docs/regles.md) |
| Authentification | SPF, DKIM, DMARC, ARC, signature sortante, contrôle DNS, rapports DMARC | [authentification](docs/authentification.md) |
| Pièces jointes, Antivirus et YARA | politique par type réel de fichier, archives, macros, ClamAV, YARA | [pièces jointes](docs/pieces-jointes.md) |
| Sandbox | ouverture des fichiers dans une microVM jetable, rapports | [sandbox](docs/sandbox.md) |
| Liens, Bannières | liens trompeurs, codes QR, réécriture et contrôle au clic, avertissements | [liens](docs/liens-et-bannieres.md) |
| Réputation | listes DNS, âge des domaines, premier contact, pays, apprentissage | [réputation](docs/reputation.md) |
| Analyse IA | lecture par un modèle Ollama, contexte de l'expéditeur, évaluation | [IA](docs/analyse-ia.md) |
| Digest et portail | résumé envoyé aux destinataires, listes personnelles, préférences | [digest](docs/digest-et-portail.md) |
| Archivage, Archive | copie chiffrée et chaînée du courrier, conservation, gels, export vérifiable (désactivé par défaut) | [archivage](docs/archivage.md) |
| Sensibilisation | exercices d'hameçonnage pour vos propres utilisateurs, résultats en totaux | [sensibilisation](docs/sensibilisation.md) |
| Réseau | adresses, passerelle et DNS de la machine, à l'essai avec retour automatique | [réseau](docs/reseau.md) |
| Passerelle de secours | second MX qui recopie les réglages, filtre et garde le courrier pendant une panne | [passerelle de secours](docs/passerelle-de-secours.md) |
| Connexion SMTP, Annuaire | limites, routage, TLS, MTA-STS, certificats, LDAP et Active Directory | [connexion](docs/connexion-smtp.md), [annuaire](docs/annuaire.md) |
| Administrateurs, Audit, Supervision, Alertes, Sauvegarde | rôles, double authentification, journal d'audit chaîné, SIEM | [administration](docs/administration.md) |

Par défaut, aucun domaine n'est déclaré : rien n'est relayé tant que vous n'en ajoutez pas. Sandbox, IA, réécriture des
liens, bannières et résumé sont désactivés ; l'analyse des liens et le contexte de l'expéditeur observent sans agir.

## Machines nécessaires

| Rôle | Installation | Ressources conseillées |
| --- | --- | --- |
| Passerelle | ISO, « Installer Spambuntu » | 4 processeurs, 6 à 8 Go de mémoire, 60 Go de disque |
| Sandbox (facultatif) | même ISO, « Installer Spambuntu Sandbox » | 4 processeurs, 6 Go, virtualisation matérielle exposée |
| Boîtes (facultatif) | ISO « Boîtes » (Ubuntu 26.04), « Installer Spambuntu Boites » | 4 processeurs, 8 Go, 100 Go ou plus selon le courrier : comptes, webmail, agendas, contacts ([boîtes](docs/boites.md)) |
| IA (facultatif) | un serveur Ollama à vous, joint en HTTPS | selon le modèle, un GPU en pratique |

**La passerelle est le nœud principal.** Installez-la d'abord : sa console, `https://<passerelle>:8443`, administre ensuite toutes les
autres machines. Pour en ajouter une, installez-la, puis ouvrez **Nœuds > Ajouter un nœud** : la page donne un code et la commande à
taper sur la nouvelle machine. Ordre conseillé : passerelle, Boîtes, DNS, puis sandbox. Voir [nœuds](docs/noeuds.md).

Le découpage actuel et la suite prévue sont décrits dans [docs/architecture.md](docs/architecture.md).

## Premiers pas

1. Installez la passerelle, puis ouvrez `https://<adresse-ip>:8443` avec le mot de passe de
   `/root/spambuntu-console-password.txt`. Changez-le et activez la double authentification (page **Administrateurs**).
2. **Messagerie** : domaines protégés et serveur de destination. **Connexion SMTP > Destinataires** : refus des adresses
   inconnues, par essai auprès de votre serveur ou par l'annuaire.
3. **Règles > Tester** : collez un message pour voir quelle règle s'appliquerait, sans rien envoyer.
4. **Réputation > Lancer le diagnostic** : une liste DNS qui refuse votre résolveur ne protège pas et ne le dit pas.
5. Faites pointer le MX vers la passerelle, puis regardez le **Journal** quelques jours avant de durcir les politiques.
6. Activez ensuite le résumé, l'IA et le sandbox, d'abord en observation.

## Mise en route (une seule fois)

1. **Créer la clé de signature** sur votre poste, puis déclarer le secret :
   ```bash
   tools/gen-signing-key.sh
   gh secret set UPDATE_SIGNING_KEY < ~/.spambuntu-signing/update-signing-key.pem
   git add appliance/etc/update-pubkey.pem && git commit -m "Ajoute la clé publique de signature"
   ```
   Sauvegardez la clé privée : sans elle, les appliances déjà installées ne pourront plus être
   mises à jour en ligne (réinstallation par ISO nécessaire).
2. **Dépôt privé ?** L'appliance doit alors lire les releases avec un jeton GitHub en lecture
   seule (fine-grained, permission *Contents: Read* sur ce seul dépôt), à placer dans
   `/etc/spambuntu/update.conf` (`token = …` ou `token_file = …`). Un dépôt public n'en a pas besoin.
3. **Publier une première version** (voir « Publier une version ») : sans elle, une appliance qui suit les versions publiées n'a
   rien à détecter.
4. **Générer l'ISO** (voir ci-dessous).

## Générer l'ISO d'installation

```bash
tools/build-iso.sh                  # → dist/spambuntu-<version>-amd64.iso (+ .sha256)
```

Ou, sans rien installer en local : onglet *Actions* → *ISO* → *Run workflow* (l'ISO, ~4 Go, est un
artefact du workflow : elle dépasse la limite de 2 Gio des fichiers de release GitHub).

Deux ISO : la passerelle et le sandbox reposent sur Ubuntu 24.04, le nœud Boîtes sur Ubuntu 26.04
(`tools/build-iso.sh --edition boites` sur Ubuntu 26.04 ; sous Windows avec Docker Desktop, `.\tools\make-iso.ps1 -Edition Boites`
ou `-Edition Toutes`). L'archive de mise à jour est la même partout.

C'est l'ISO officielle Ubuntu Server (téléchargée, puis vérifiée par la signature GPG de
`SHA256SUMS` et la somme SHA-256), à laquelle on ajoute la release Spambuntu, les paquets Ubuntu
nécessaires (l'installation n'a pas besoin d'internet) et deux entrées de menu : passerelle, sandbox. Le script refuse de construire une ISO sans la clé
publique de signature (`appliance/etc/update-pubkey.pem`) : une appliance sans elle refuserait
toutes les mises à jour.

À l'installation, Ubuntu demande confirmation avant d'effacer le disque et vous fait créer le compte
administrateur du système. Spambuntu est ensuite installé automatiquement ; le mot de passe initial
de la console web (`https://<adresse-ip>:8443`, certificat auto-signé) est dans
`/root/spambuntu-console-password.txt`, rappelé à la connexion. Changez-le avec `sudo spambuntu-passwd`.

Une appliance qui n'est pas installée par l'ISO s'installe depuis l'archive d'une release :
`sudo ./install.sh` (`--no-start` pour préparer une image).

**Vérifier que la chaîne de mise à jour fonctionne** (aucune installation, pas besoin d'être root) :

```bash
spambuntu-update verify        # télécharge la dernière release, contrôle la signature avec la clé de l'appliance
```

## Mises à jour en ligne

Une modification du dépôt s'installe depuis la console, sans régénérer d'ISO. L'ISO ne sert plus qu'à installer une nouvelle machine.

La page **Mises à jour > Source** propose deux façons de suivre le dépôt :

| Source | Ce qui est proposé | Confiance | Usage |
| --- | --- | --- | --- |
| **Versions publiées** (d'origine) | la dernière release GitHub | signature Ed25519 de votre clé, vérifiée avant l'installation | production |
| **Dernières modifications du dépôt** | chaque commit poussé sur la branche choisie | aucune signature : HTTPS vers GitHub et droits de votre compte GitHub | essai, développement |

Dans les deux cas, l'installation se déroule ainsi :

```
 GitHub (release signée ou branche)
        │  recherche quotidienne, à l'ouverture de la page, ou à la demande
        ▼
 console > Mises à jour > « Installer »
        ▼
 programme root : télécharge → contrôle → sauvegarde /etc/spambuntu et les fichiers système → pre-update.sh
        → bascule atomique du lien « current » → post-update.sh (unités, migrations) → redémarre → contrôle de santé
        │                                                            └─ échec : retour automatique à la version précédente
        ▼
 workers du sandbox : reprennent la version de la passerelle par leur canal chiffré, avec le même contrôle et le même retour
```

Seul un administrateur change la source, et le programme root vérifie sa session. L'adresse du dépôt se change uniquement en root, dans
`/etc/spambuntu/update.conf`.

### Appliance déjà installée (0.4.0 ou plus ancienne)

Vers une version publiée : page **Mises à jour** de sa console, « Installer ». Commencez par la passerelle, puis le nœud Boîtes depuis sa propre console, puis les workers du
sandbox, une fois à la main ([sandbox](docs/sandbox.md)). Ensuite, tout part de la passerelle.

Ces versions ne connaissent que les releases signées. Pour suivre une branche sans refaire d'ISO, lancez une fois sur la machine (passerelle ou nœud Boîtes) :

```bash
cd "$(mktemp -d)"
curl -fsSL https://github.com/vincenttisseront/spambuntu/archive/refs/heads/main.tar.gz | tar -xz --strip-components=1
sudo python3 -I appliance/updater/spambuntu_update.py source branch --branch main
sudo python3 -I appliance/updater/spambuntu_update.py apply
```

Vos réglages sont repris, et la version d'avant reste disponible pour un retour. Ensuite, tout se fait depuis la console.

Disposition sur l'appliance :

| Chemin | Rôle |
| --- | --- |
| `/opt/spambuntu/releases/<version>/` | une copie du code par version (3 conservées) |
| `/opt/spambuntu/current` → | version active (lien changé de façon atomique) |
| `/opt/spambuntu/previous` → | version précédente, pour le retour arrière |
| `/etc/spambuntu/` | configuration (jamais écrasée par une mise à jour, sauvegardée avant chaque mise à jour) |
| `/var/lib/spambuntu/` | données, état des mises à jour, sauvegardes (5 dernières) |

### Côté console

Menu **Mises à jour** : version installée, recherche, notes de la version ou liste des modifications à installer, installation avec
progression en direct (la console se reconnecte seule après son redémarrage), retour à la version précédente, version de chaque worker.
La recherche est automatique chaque jour (`spambuntu-update-check.timer`) ; l'installation est toujours déclenchée par un administrateur.

En ligne de commande, avec les mêmes garanties : `spambuntu-update check | apply | rollback | status | source`.

## Publier une version

Décrivez les changements dans `CHANGELOG.md`, section `## [Non publié]` : la console affiche ce texte avant l'installation, et
`publier.ps1` donne à la section le numéro de la version.

**Depuis Windows, sans GitHub Actions** (Docker Desktop et git suffisent) :

```powershell
.\tools\publier.ps1 -Essai             # construit et signe, n'envoie rien
.\tools\publier.ps1 -Version 0.6.0     # change VERSION, committe, pousse la branche, signe et publie la release
```

La clé de signature reste sur votre poste (`~/.spambuntu-signing`). La release n'est visible qu'une fois ses fichiers envoyés et
vérifiés. Derrière un proxy qui inspecte le HTTPS, ajoutez `-CaCert C:\chemin\proxy.pem`.

**Avec GitHub Actions** (secret `UPDATE_SIGNING_KEY`) : renommez la section `## [Non publié]` en `## [0.6.0] - AAAA-MM-JJ` et committez, puis `tools/release.sh 0.6.0` et
`git push origin main --follow-tags`. Le tag lance les tests, puis la publication. Choisissez l'une des deux méthodes : après `publier.ps1`, ce workflow échoue, sans effet sur la version publiée.

Une préversion (`0.6.0-rc.1`) n'est proposée qu'aux appliances où « Proposer aussi les préversions » est coché (`channel = beta`).
Pour obliger les appliances à passer par une version intermédiaire (migration lourde), mettez-la dans `MIN_FROM_VERSION` avant de publier.

## Sécurité

- **Versions publiées : rien n'est installé sans signature valide** (Ed25519, clé publique locale). Un compte GitHub compromis ne
  suffit pas : il faut aussi la clé de signature. L'archive est extraite avec contrôle des chemins, des liens et de la taille.
- **Suivi d'une branche : le code n'est pas signé.** Toute personne qui peut pousser sur cette branche décide de ce que l'appliance
  exécute. Ce choix est désactivé d'origine et réservé aux administrateurs ; protégez la branche et votre compte GitHub.
- La console tourne sans privilège. Elle dépose des demandes que des programmes root **revalident** entièrement avant
  d'écrire la configuration ; si Postfix ou Rspamd la refuse, l'ancienne revient.
- Le portail des utilisateurs est une application séparée, avec son propre compte système et des adresses signées.
- Chaque moteur tourne sous son propre compte, écoute seulement en local et n'ouvre aucun fichier reçu avec un programme qui
  l'exécuterait. Un moteur arrêté n'arrête pas le courrier ; Rspamd arrêté le diffère, sans jamais le livrer sans analyse.
- Rien n'est envoyé à l'extérieur sans votre accord : l'IA n'écrit qu'au serveur que vous indiquez, et les fichiers
  partent seulement vers vos propres workers.

## Retour arrière

Le retour à la version précédente remet son code, ses fichiers système (Postfix, Rspamd, services) et relance ses unités.
Vos réglages actuels sont conservés si l'ancienne version les accepte ; sinon, ceux d'avant la mise à jour reviennent, et les
vôtres restent dans `/var/lib/spambuntu/backups/`. Les migrations de données ne sont pas défaites.

Vers la 0.4.0, qui ne connaît pas l'appairage : rompez d'abord celui des nœuds Boîtes, sur la passerelle ([pourquoi](docs/noeuds-boites.md#rompre)). Ne ramenez pas un nœud Boîtes à la
0.4.0 après une [migration grommunio](docs/migration-grommunio.md) : ses comptes repris disparaîtraient.

## Développement

Voir [docs/developpement.md](docs/developpement.md). En bref :

```bash
pip install flask pytest pyyaml dnspython defusedxml cryptography ldap3 qrcode pillow
python -m pytest -q                      # tests unitaires et mise à jour de bout en bout
sudo tools/bench/bench.sh up essai       # vraie passerelle isolée, puis : exec essai python3 /bench/recette.py
```
