# Sandbox des pièces jointes

Le sandbox juge les pièces jointes à deux niveaux :

1. **Analyse statique**, sur la passerelle, en quelques millisecondes : macros, JavaScript, objets incorporés, archives,
   extensions trompeuses. Rien n'est exécuté.
2. **Détonation**, sur une seconde machine virtuelle (le *worker*) : le fichier est ouvert dans une microVM jetable, sans
   réseau, qui note ce qu'il fait. La passerelle en tire un score, un verdict et un rapport.

Tout se règle dans la console, page **Sandbox** (rubrique Menaces). Par défaut, le sandbox est désactivé.

## Mettre en service

1. **Réglages > Mode** : choisissez « Observation ». Les verdicts apparaissent dans la page et dans le symbole
   `SPAMBUNTU_SANDBOX_MONITOR`, sans effet sur le courrier.
2. Installez et appairez un worker (ci-dessous), puis activez **Détonation**.
3. Après quelques jours, si les verdicts vous conviennent, passez en « Application ». Un verdict « suspect » ou
   « malveillant » déclenche alors la règle « Logiciel malveillant ou pièce jointe dangereuse ».

## Installer un worker sous VMware

Le worker est une VM à part, installée depuis **la même ISO** que la passerelle.

1. **Créez la VM** : Linux, Ubuntu 64 bits, 4 processeurs, 6 Go de mémoire, 40 Go de disque.
2. **Exposez la virtualisation matérielle** (VM éteinte) : Modifier les paramètres > Processeur > « Exposer la virtualisation
   assistée par le matériel au système d'exploitation invité ». Dans le fichier `.vmx`, c'est la ligne
   `vhv.enable = "TRUE"`. Sans elle, tout marche en émulation logicielle, quatre à dix fois plus lentement.
   vMotion et les instantanés à chaud peuvent refuser une VM qui a cette option : c'est une limite de VMware.
3. **Démarrez sur l'ISO** et choisissez « Installer Spambuntu Sandbox ». Saisissez le compte administrateur et une adresse
   IP fixe.
4. **Vérifiez** : `sudo spambuntu-sandbox check`. Le contrôle dit quel moteur sera utilisé et ce qui manque.
5. **Essayez** : `sudo spambuntu-sandbox test` ouvre un échantillon inoffensif et affiche ce qui a été observé. Le verdict
   attendu est « Suspect » : l'échantillon est un script qui télécharge un fichier.

### Appairer

1. Console de la passerelle > Sandbox > **Workers** > « Générer un code ». Le code vaut 15 minutes et sert une fois.
2. Sur le worker, lancez la commande affichée :

   ```bash
   sudo spambuntu-sandbox pair --gateway 192.0.2.10 --code XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX
   ```

   `--name` choisit le nom affiché. `--ssh-from 192.0.2.0/24` limite l'administration SSH à un réseau.
   `--allow 192.0.2.53:udp:123` autorise une destination de plus (serveur de temps, par exemple).
3. Le worker apparaît dans l'onglet Workers.

Le code contient de quoi reconnaître la passerelle : si l'adresse est fausse ou la connexion interceptée, l'appairage
s'arrête avant d'envoyer quoi que ce soit. L'appairage pose aussi le pare-feu du worker : en entrée, SSH seulement ; en
sortie, la passerelle sur le port 8444, et rien d'autre (ni DNS, ni internet, sauf `--allow`).

**Révoquer** un worker (onglet Workers) refuse son certificat à la requête suivante ; ses analyses en cours sont confiées à
un autre. Plusieurs workers peuvent être appairés : ils se partagent la file.

La sauvegarde de l'appliance contient l'autorité interne et la liste des workers. Après une restauration sur une machine neuve qui
reprend la même adresse IP, ils se reconnectent d'eux-mêmes ; avec une autre adresse, il faut les appairer de nouveau.

### Mettre à jour les workers

Un worker n'a pas internet : c'est la passerelle qui lui donne sa version. Mettez à jour la passerelle dans la console (page
**Mises à jour**) ; chaque worker prend la même version dans les deux minutes. Si la passerelle revient à une version plus ancienne, il la suit aussi.

* **Où le voir** : onglet **Workers** et page Mises à jour. *À jour*, *Pas à jour* (en attente, ou finit son analyse),
  *Mise à jour en cours* ou *Échec de la mise à jour*, avec le motif.
* **Analyse en cours** : le worker n'en prend pas de nouvelle et attend la fin de la sienne, 15 minutes au plus. Au-delà elle est interrompue
  et la passerelle la confie de nouveau à un worker. Pendant l'installation, les fichiers attendent dans la file.
* **À la demande** : décochez « Les workers suivent la version de la passerelle » (Réglages) ; un bouton par worker apparaît dans l'onglet.
* **Version défectueuse** : le worker revient seul à sa version et l'onglet dit pourquoi. Il réessaie après 5 minutes, 15 minutes,
  1 heure, 6 heures, puis une fois par jour ; tout de suite si la passerelle change de version ou si vous cliquez sur « Réessayer ».

Le worker n'installe que ce que la passerelle a signé. Elle signe avec une clé que seul root peut lire ; le worker en reçoit la partie publique à
l'appairage, contrôlée par le code recopié (le service exposé aux workers ne peut pas en donner une autre), et vérifie la signature, puis la taille et la somme de l'archive avant d'en ouvrir quoi que ce soit. Une déclaration plus ancienne que la
dernière reçue est refusée, même bien signée. Pour appairer, le worker et la passerelle doivent toutes deux avoir cette fonction.

Une mise à jour est gardée si les services du worker tournent, si son moteur d'analyse est toujours là et si la passerelle le voit au travail dans la nouvelle version.
Le programme de l'ancienne version, encore en marche, interroge la passerelle de son côté et sert de témoin :

| La passerelle répond au témoin | Elle voit la nouvelle version | Décision |
| --- | --- | --- |
| oui | oui | gardée |
| oui | non, pendant deux minutes | la nouvelle version est en cause : retour à l'ancienne |
| non | on ne peut pas savoir | coupure réseau : gardée si ses services tournent, contrôle fini au retour de la passerelle |

**Paquets Ubuntu** : si une version demande un paquet absent du worker, rien n'est modifié et l'onglet donne la liste. Sur une machine Ubuntu 24.04 connectée :

```bash
apt-get download $(apt-cache depends --recurse --no-recommends --no-suggests --no-conflicts --no-breaks --no-replaces --no-enhances PAQUET | grep '^\w' | sort -u)
```

Copiez les `.deb` sur le worker par SSH, lancez `sudo apt install ./*.deb`, puis « Réessayer la mise à jour ».

**Workers installés avant cette fonction** (l'onglet dit qu'ils n'ont « encore jamais demandé de mise à jour ») : une seule fois, à la main. Mettez la passerelle à jour, puis :

```bash
# sur la passerelle
sudo sh -c 'cat /var/lib/spambuntu/update/relay/*.tar.gz' > worker.tar.gz && scp worker.tar.gz admin@WORKER:
# sur le worker
mkdir version && tar xzf worker.tar.gz -C version && sudo SKIP_PACKAGES=1 bash version/*/install.sh --role sandbox
```

`SKIP_PACKAGES=1` : ses paquets Ubuntu sont déjà là. Sans cela, `apt` chercherait leurs correctifs sur internet, que le worker ne joint pas, et l'installation s'arrêterait.

Appairez-le ensuite de nouveau, comme la première fois : c'est là qu'il reçoit la clé qui lui permet de vérifier les mises à jour. Dans l'onglet, son ancienne ligne
ne répond plus : révoquez-la, puis retirez-la de la liste.

**Ce que ce canal ne transporte pas** : les correctifs d'Ubuntu du worker et l'image de détonation (voir plus bas).

Sur le worker : `sudo spambuntu-update node --now` fait la demande tout de suite, `sudo spambuntu-sandbox check` donne l'état et `journalctl -u spambuntu-sandbox-update` le détail.

## Réglages

| Réglage | Par défaut | Effet |
| --- | --- | --- |
| Mode | Désactivée | Observation : sans effet sur le courrier. Application : les verdicts servent aux règles |
| Courrier sortant | Non | Analyse aussi les messages de vos serveurs et des utilisateurs authentifiés |
| Les workers suivent la version de la passerelle | Oui | Voir « Mettre à jour les workers » |
| Détonation, types envoyés | Non, tous | Ouvre le port 8444 de la passerelle pour les workers |
| Durée d'observation | 90 s | Temps laissé au fichier (quatre fois plus en émulation logicielle) |
| Mots de passe cités dans le message | Oui | Essayés sur les archives protégées, effacés à la fin de l'analyse |
| Résumé par l'IA | Oui | Sans effet si l'analyse IA est désactivée (page Analyse IA) |
| Message dont une pièce attend son verdict | Livrer | Voir « Rétention » |
| Suspect / malveillant à partir de | 60 / 95 | Score = gravité du pire comportement + un quart des autres, plafonné à 100 |
| Rapports, fichiers | 90 j, 7 j | Pendant la conservation du rapport, un fichier identique n'est pas rejoué |

### Rétention

* **Livrer tout de suite, alerter si la pièce est dangereuse** : aucun délai. Si le verdict tombe après la livraison, la page
  signale le message et ses destinataires, et un événement `late_verdict` est écrit pour les alertes et l'export SIEM.
* **Retenir jusqu'au verdict** (mode Application) : le message attend en quarantaine, dossier « Analyse en cours ». Il est
  libéré dès que rien d'anormal n'est trouvé, ou gardé dans le dossier « Retenu par le sandbox » avec le vrai motif.
  Au terme du délai, ou si l'analyse échoue, il est livré ou gardé selon votre réglage. Avec « garder », une pièce que le sandbox ne
  peut pas prendre (500 fichiers en attente, espace de 4 Go plein) ou dont l'analyse vient d'échouer fait garder le message aussitôt.

Seuls les fichiers jamais vus font attendre. Avec « livrer à l'échéance », un message n'est pas retenu quand aucun worker ne
répond. Une panne du service local (`spambuntu-sandboxd`) ne bloque jamais le courrier.

Votre décision l'emporte : un message que vous libérez, supprimez ou déplacez pendant l'analyse n'est plus touché. Si vous l'avez
libéré et que sa pièce se révèle dangereuse, la page Menaces vous alerte. Un arrêt de la passerelle ne consomme pas le délai : au
redémarrage, les workers ont encore trois minutes (ou la durée de rétention, si elle est plus courte). Un message dont l'analyse a été
perdue, après la restauration d'une sauvegarde par exemple, est traité comme au terme du délai.

Le destinataire n'est pas informé d'un message en cours d'analyse. Il ne le voit, ou n'est compté « bloqué », qu'une fois gardé.

### Avec les pièces jointes et les menaces

* **Empreinte autorisée** dans Pièces jointes : le sandbox n'analyse plus ce fichier. Pour une archive, autorisez l'empreinte de l'archive.
* **Pièce retirée** par la politique : elle n'est ni ouverte, ni attendue ; le reste du message suit son cours.
* **Type accepté** (politique ou exception) : le type seul ne rend plus le fichier suspect. Son contenu et son comportement restent jugés.
* « Tester un fichier » rappelle le verdict du sandbox quand il a déjà ouvert ce fichier.
* Page **Menaces** : un message libéré compte comme livré, une pièce jugée dangereuse compte comme hameçonnage si c'est un faux
  formulaire de connexion, comme logiciel malveillant sinon, et un verdict tombé après la livraison ouvre une alerte. Les règles font la même
  différence : symbole `SPAMBUNTU_SANDBOX_PHISHING`, ou `SPAMBUNTU_SANDBOX_MALICIOUS` et `SPAMBUNTU_SANDBOX_SUSPICIOUS`.
* Le courrier **sortant** (vos serveurs, utilisateurs authentifiés) n'est pas analysé, comme dans Pièces jointes. Le réglage
  « Analyser aussi le courrier sortant » l'ajoute : ses messages peuvent alors être retenus, puis libérés ou gardés comme les autres.
  Les messages de la passerelle elle-même (résumés, alertes) ne sont jamais analysés.

## Ce qui est observé, et ce qui ne l'est pas

La microVM est un Ubuntu 24.04 minimal. Elle n'émule pas Windows : l'analyse dépend donc du type de fichier.

| Type | Méthode |
| --- | --- |
| Office, OpenDocument, RTF | Ouverture dans LibreOffice, macros autorisées ; lecture des macros VBA, DDE, modèles distants, objets incorporés ; aperçu de la première page |
| PDF | Lecture des actions, exécution du JavaScript dans un Acrobat simulé, aperçu |
| HTML, SVG | Exécution dans un navigateur simulé : fichiers reconstruits, redirections, formulaires de mot de passe |
| JavaScript (JS, WSF, HTA) | Exécution dans un Windows Script Host simulé : commandes, téléchargements, registre |
| Shell, Python, Perl, programmes Linux | **Exécution réelle**, appels système tracés |
| PowerShell, BAT, VBS, raccourcis LNK | Lecture et désobfuscation, **sans exécution** |
| Programmes Windows (EXE, DLL, MSI) | Lecture des en-têtes, fonctions importées, sections, textes, **sans exécution** |
| Archives, images disque | Chaque fichier contenu est analysé (15 au plus, trois niveaux) |

Le code réellement exécuté voit de faux documents, de fausses clés et un faux réseau : noms de domaine, sites web (HTTPS compris)
et autres connexions reçoivent une réponse factice, et chaque demande est notée. Rien ne sort de la machine.

**Limites à connaître**

* Un programme Windows ne s'exécute pas : une charge chiffrée, sans texte ni fonction révélatrice, peut n'être que « suspecte ».
* LibreOffice n'exécute qu'une partie du VBA. Une macro qui dépend de Word ou de Windows est surtout jugée sur sa lecture.
* Un fichier qui attend une date, une action précise ou un vrai serveur peut rester inactif. « Rien d'anormal » ne veut pas
  dire « sans danger ».
* VBE et JSE (scripts encodés) sont signalés, mais pas décodés. Une archive au mot de passe inconnu est signalée non analysée.
* Les liens du message ne sont pas ouverts par le sandbox.
* Un programme qui prendrait le contrôle du noyau de la microVM pourrait fausser son propre rapport.

## Résumé par l'IA

Si l'analyse IA est configurée, le rapport est résumé en français avec un avis. Noms de fichiers, adresses, téléphones et IP sont
retirés avant l'envoi. L'IA partage le budget horaire et le disjoncteur de l'analyse des messages. Elle ne peut qu'ajouter du
risque (30 points au plus), jamais innocenter un fichier ; en mode fantôme, son avis s'affiche sans compter.

## Isolement

* Le worker n'ouvre aucun port : il demande du travail à la passerelle (TLS 1.3, certificat des deux côtés).
* Trois comptes sur le worker : celui qui parle à la passerelle (sans privilège), celui du moniteur de microVM (sans réseau ni
  clé), et un lanceur root sans réseau qui n'interprète rien de ce que rend la microVM.
* La microVM n'a pas de carte réseau. Sa racine est en lecture seule, le reste est en mémoire et disparaît. Le rapport
  sort par un disque de 8 Mo, traité comme une entrée hostile : contrôlé par le worker, puis de nouveau par la passerelle.
* Mémoire, processeurs, durée et taille des fichiers sont bornés ; l'arrêt est forcé au terme du délai.
* Moteurs, du meilleur au plus lent : Firecracker avec KVM (s'il est dans l'image), QEMU `microvm` avec KVM, QEMU en émulation
  logicielle (TCG). `spambuntu-sandbox configure --engine qemu-kvm` en impose un.

## Commandes

Sur le worker :

```bash
sudo spambuntu-sandbox status                     # état et contrôles
sudo spambuntu-sandbox test fichier.docm          # analyse locale, sans passerelle
sudo spambuntu-sandbox configure --slots 2 --memory 1536   # deux analyses à la fois
sudo spambuntu-sandbox image show
sudo spambuntu-sandbox unpair
journalctl -u spambuntu-sandbox-worker -u spambuntu-sandbox-vmm
```

Sur la passerelle : `spambuntu-sandboxctl list`, `report ID`, `workers`, et `analyze < message.eml` pour l'analyse statique.
Journaux : `/var/log/spambuntu/sandbox/` et `journalctl -u spambuntu-sandbox-gw -u spambuntu-sandboxd-verdict`.

## Image de détonation

L'ISO contient l'image (environ 280 Mo). Reconstruisez-la de temps en temps pour recevoir les correctifs d'Ubuntu :

* sous Windows : `.\tools\make-iso.ps1 -RefreshSandboxImage` produit aussi `dist\spambuntu-sandbox-image.tar` ;
* sous Ubuntu 24.04 : `sudo tools/build-sandbox-image.sh --sign-key ~/.spambuntu-signing/update-signing-key.pem`.

Copiez le fichier sur le worker, puis :

```bash
sudo spambuntu-sandbox image install spambuntu-sandbox-image.tar
```

Le worker vérifie la signature (même clé que les mises à jour) et la somme SHA-256 de chaque fichier, à l'installation puis avant
usage. Une image construite sans clé demande `--unsigned`. L'agent d'analyse, lui, est mis à jour avec Spambuntu : pas besoin de
refaire l'image à chaque version.

### Ajouter Firecracker

Firecracker n'est pas dans Ubuntu : il vient des publications officielles du projet, avec une somme épinglée. Une fois, sous Linux :

```bash
tools/build-sandbox-image.sh --pin-firecracker     # télécharge, compare à la somme publiée, écrit tools/sandbox-image/firecracker.pin
git diff tools/sandbox-image/firecracker.pin       # à relire, puis à committer
```

Les images construites ensuite contiennent Firecracker et son `jailer`. Tant que la somme n'est pas épinglée, l'image s'en passe
et le worker utilise QEMU. Firecracker n'a pas encore été essayé en conditions réelles avec Spambuntu : après l'avoir ajouté, lancez
`spambuntu-sandbox test`, et revenez à QEMU en cas de souci avec `spambuntu-sandbox configure --engine qemu-kvm`.
