# Nœud Boîtes : protection des accès

Page **Configuration, Protection des accès** de la console du nœud Boîtes. Tout est désactivé à l'installation : tant que rien n'est réglé, le
nœud fonctionne comme avant.

À la première activation, la page de connexion du webmail devient celle du [service de connexion](boites-annuaire.md#service-de-connexion) (la même
qu'avec l'annuaire) : lui seul connaît à la fois le compte et l'adresse du visiteur. Les sessions ouvertes du webmail se ferment.

## Essais de mots de passe

Courrier (IMAP), envoi (465, 587), webmail, agendas, contacts et console sont comptés ensemble. Ce qui compte est le nombre de mots de passe
**différents** refusés à une adresse (10 en 10 minutes, réglable) : un téléphone resté sur l'ancien mot de passe en répète un seul.

| D'où viennent les essais | Ce qui se passe |
| --- | --- |
| une adresse d'où personne ne s'est connecté depuis 30 jours | coupée par le pare-feu, 15 minutes, puis le double à chaque récidive, un jour au plus |
| une adresse d'où quelqu'un s'est connecté : bureau derrière une seule adresse IP, box | **jamais coupée**. Les nouveaux mots de passe sont refusés pour le seul compte visé ; celui que ce compte utilise déjà passe toujours |
| la passerelle, la machine elle-même, vos exceptions | jamais bloquées |
| de nombreuses adresses à la fois, vers un même compte | personne n'est bloqué ; l'administrateur est prévenu (60 mots de passe en une heure) |

- IPv6 : un visiteur est compté par son réseau /64. Quatre /64 bloqués dans un même /48 font bloquer le /48, sauf s'il contient une adresse connue ou
  une exception.
- Ports fermés à une adresse bloquée : 80, 443, 465, 587, 993 et la console. **SSH et le port 25 ne sont jamais touchés.**
- Débloquer : bouton de la page, ou `sudo spambuntu-boxes-access unblock 203.0.113.5` par SSH si la console vous est fermée. Ajoutez vos bureaux et le poste
  d'administration aux exceptions.
- La console garde aussi son propre blocage (8 échecs), qui agit le premier.
- Dovecot faisait attendre jusqu'à 15 secondes toutes les connexions d'une adresse après des échecs, donc tout un bureau pour un seul téléphone mal
  réglé : ce délai est retiré quand la protection est active.
- Les mots de passe des agendas et des contacts n'entrent que par `/SOGo/dav`, écrit normalement : les autres écritures que SOGo comprend (`/SOGo.woa/dav`…) ne lui
  transmettent plus d'identifiants.

### Ce que cela ne fait pas

- Une personne qui se connecte pour la première fois depuis l'adresse d'un attaquant (hôtel, opérateur mobile qui partage ses adresses) attend la fin du blocage.
- Un attaquant qui possède déjà un compte, ou un poste infecté du bureau, vient d'une adresse connue : il est ralenti compte par compte, et l'essai d'un
  même mot de passe sur beaucoup de comptes est signalé, pas bloqué.
- Pendant un refus limité à un compte, la personne ne peut pas utiliser depuis cette adresse un mot de passe **tout neuf** : débloquez-la.

## Journal et avis

Onglet **Connexions** : une ligne par heure, compte, service et adresse, gardée 90 jours (réglable). Un nom qui n'est pas celui d'une boîte n'est pas gardé : c'est
parfois un mot de passe tapé dans la mauvaise case. Les adresses IP sont des données personnelles : informez les personnes et choisissez une durée justifiée.

| Avis | Personne | Administrateur |
| --- | --- | --- |
| connexion depuis un réseau jamais utilisé (/16 en IPv4, /32 en IPv6), après 7 jours d'apprentissage, une fois par jour au plus | oui | |
| connexion depuis un réseau inconnu après 5 mots de passe refusés | oui | oui |
| second facteur activé depuis une adresse d'où personne ne s'était connecté, et un réseau que la personne n'a jamais utilisé | oui | oui |
| adresse bloquée (une fois par heure au plus), compte attaqué, essais sur de nombreux comptes | | oui |

L'avis arrive dans la boîte concernée, donc aussi chez un intrus : indiquez une adresse d'administrateur. Il n'y a pas de pays : les bases gratuites
de localisation ne sont ni à jour ni dans les dépôts Ubuntu.

## Double authentification du webmail

Onglet **Double authentification**. Un code à 6 chiffres, donné par une application du téléphone (TOTP : toutes conviennent), s'ajoute au mot de passe pour ouvrir le
webmail. Vous choisissez : personne n'y est obligé, certains comptes, ou tous.

Chaque personne la règle à `https://<nom d'hôte>/sso/compte` (lien « Sécurité de mon compte » sous la page de connexion) : activation avec un QR code, dix codes de
secours, mots de passe d'application, dernières connexions, fermeture de toutes les sessions. Un courriel la prévient de chaque changement.

| | Compte sans second facteur | Compte protégé (activé, ou exigé) |
| --- | --- | --- |
| Webmail et `/sso/compte` | mot de passe | mot de passe **et** code |
| Outlook classique, CalDav Synchronizer, téléphones (IMAP, SMTP, CalDAV, CardDAV) | mot de passe | **mot de passe d'application seulement** |
| Webmail avec un mot de passe d'application | | refusé |

- **Rendre obligatoire** coupe aussitôt Outlook et les téléphones des comptes concernés, jusqu'à ce que la personne ait créé un mot de passe d'application :
  prévenez-la avant. La console demande une confirmation. À la connexion suivante au webmail, l'activation est imposée.
- Entre l'obligation et l'activation, celui qui connaît le mot de passe peut enregistrer **son** téléphone à la place de la personne. Elle en est avertie par courriel, dans une boîte que l'intrus
  lit aussi : l'administrateur l'est donc également quand l'activation vient d'une adresse d'où personne ne s'était connecté. La page
  compte ceux qui ne l'ont pas encore fait : demandez-leur de le faire sans attendre.
- Quand une personne l'active elle-même, son mot de passe habituel cesse de fonctionner en IMAP et à l'envoi en quelques secondes (4 s constatées).
- Copieurs, logiciels métier : créez-leur un mot de passe d'application dans la console.
- **Téléphone perdu** : code de secours, sinon bouton **Réinitialiser** (ou `sudo spambuntu-boxes-access reset ADRESSE`). Vérifiez l'identité de la personne : la connexion
  suivante n'a besoin que du mot de passe. Toutes ses sessions sont fermées ; ses mots de passe d'application aussi sont retirés, sauf si vous décochez la case.
- **Compte compromis** : changez le mot de passe **puis** réinitialisez. Les pages de code ou d'activation qu'un intrus aurait laissées ouvertes ne valent plus rien. Changer le mot de passe seul ne retire pas les mots de passe d'application.
- Un mot de passe d'application ouvre le courrier, l'envoi, les agendas et les contacts, sans distinction. Un par appareil, 20 au plus.
- Un compte supprimé, ou une adresse qui change de titulaire (console, annuaire, `release`, restauration), perd second facteur, codes de secours, mots de passe d'application et sessions. Ils ne valent
  que pour la « clé » du titulaire dans `/etc/spambuntu/holders.json`, qui change aussi quand le compte revient : même si l'effacement échoue, ils n'ouvrent plus rien. La même personne qui revient les refait
  donc, de même que tout le monde après `spambuntu-boxes-identity release --all` (annuaire remplacé). Rattacher un compte de la console à l'annuaire ne change rien.
- Restaurer des messages ou recréer un compte depuis une sauvegarde ne remet jamais ces accès. La restauration complète remet ceux de la sauvegarde, avec les titulaires d'alors.
- Le nouveau titulaire ne voit pas les connexions de l'ancien dans « Sécurité de mon compte ». L'administrateur, si : le journal les garde jusqu'à la fin de sa durée. Les réseaux de l'ancien y restent « déjà vus » :
  une connexion depuis l'un d'eux ne déclenche pas l'avis « nouvel endroit ».
- Si vous désactivez toute la fonction, chacun revient à son mot de passe habituel partout, et les mots de passe d'application cessent de fonctionner. Ils reviennent si vous la
  réactivez.

### Avec la connexion unique

- **OpenID Connect** : le second facteur est celui du fournisseur ; le nœud ne demande pas de code à qui passe par lui. Imposez-le donc chez le fournisseur : le nœud ne vérifie pas
  qu'il l'a fait. L'adresse et le mot de passe, s'ils restent permis, demandent le code du nœud. Pour Outlook et les téléphones, la personne crée ses mots de passe
  d'application dans `/sso/compte`.
- **Session Windows (Kerberos)** : le code est demandé aussi. Un ticket s'obtient avec le seul mot de passe Windows, depuis n'importe quel poste qui joint le domaine : ce n'est pas
  un second facteur.
- La double authentification que SOGo propose dans ses préférences continue d'exister à part, pour le webmail seulement. Elle ne protège ni IMAP ni l'envoi. Un compte qui a les deux
  donne deux codes : arrêtez celle de SOGo.

### Choix de sécurité

- Codes : 5 essais en 10 minutes par adresse, et 20 en 30 minutes pour l'ensemble des réseaux d'où la personne n'est jamais entrée. Un attaquant qui connaît le mot de passe
  n'empêche donc pas la personne d'entrer depuis chez elle. Un code ne sert qu'une fois.
- Une session ouverte ne suffit pas pour créer un mot de passe d'application ou arrêter la double authentification : il faut un code (mot de passe avant l'activation ; connexion de
  moins de 10 minutes avec un fournisseur d'identité).
- Il n'y a pas de « se souvenir de ce navigateur » : le code est demandé à chaque connexion. Une session dure 7 jours, 12 heures sans activité.
- Le mot de passe principal d'un compte protégé quitte le fichier de Dovecot qui sert à IMAP et à l'envoi, et la table de SOGo ; il n'est plus que dans
  `/etc/dovecot/spambuntu/webmail.principal`, lu pour la seule page de connexion. Si la base des seconds facteurs est perdue, rien ne se rouvre : l'activation est redemandée.
- Base : `/var/lib/spambuntu/sso/acces.db` (compte du service de connexion, 0600). Mots de passe d'application et codes de secours : empreintes seulement. Secrets TOTP : en clair, il
  faut les connaître pour vérifier un code. La sauvegarde les contient : protégez-la.
- Service de connexion arrêté : les comptes protégés n'entrent plus nulle part ; les comptes locaux non protégés gardent IMAP et l'envoi.

## Fonctionnement

```
Dovecot (IMAP, envoi) ── politique d'authentification ──┐
service de connexion (webmail, agendas) ────────────────┼─► spambuntu-boxes-guard (127.0.0.1:11351) ─► nftables (table spambuntu_guard)
console (spambuntu-accounts, root) ─────────────────────┘                                          └─► avis ─► Postfix
```

- **Aucun journal n'est relu** (pas de fail2ban) : les adresses viennent de Dovecot et de nginx, jamais d'un texte que l'attaquant écrit. Il ne peut donc pas faire bloquer
  quelqu'un d'autre en imitant une ligne de journal.
- D'un mot de passe, le service ne reçoit que 12 bits d'une empreinte : assez pour reconnaître une répétition, pas pour le retrouver.
- **Il ne peut pas couper la messagerie** : arrêté ou muet, Dovecot et le webmail continuent sans lui et les blocages sont levés.
- Son compte (`spambuntu-guard`) n'a qu'un droit particulier, `CAP_NET_ADMIN`, pour ses règles de pare-feu. Ce droit porte sur tout le réseau de la machine : c'est le point à
  surveiller si ce programme change. Il ne lit ni les messages, ni les secrets.
- Un changement de réglage relance Dovecot (quelques secondes) : la version 2.4.2 s'arrête net si un simple rechargement change ses points d'écoute.
- Compteurs en mémoire ; adresses connues, blocages et journal dans `/var/lib/spambuntu/guard/journal.db`, non sauvegardé.

Fichiers : `/etc/spambuntu/access.json` (réglages) et `access-enrolled.json` (comptes qui ont activé un second facteur), repris par la sauvegarde ; `/etc/spambuntu-guard/`, regénéré par `spambuntu-boxes apply`.

```bash
sudo spambuntu-boxes-access status
sudo spambuntu-boxes-access unblock ADRESSE-IP
sudo spambuntu-boxes-access reset ADRESSE
journalctl -u spambuntu-boxes-guard
```
