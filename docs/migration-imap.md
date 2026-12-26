# Migrer d'un serveur IMAP, Exchange ou Microsoft 365

Console du nœud Boîtes, page **Migration**. Trois onglets : [grommunio](migration-grommunio.md), « Serveur IMAP, Exchange, Microsoft 365 » (courrier) et
« Agendas et contacts » (fichiers ICS et VCF). Le serveur d'origine n'est jamais modifié.

## Ce qui est repris

| Élément | Détail |
|---|---|
| Courrier | Dossiers, contenu à l'octet près, lu / suivi / répondu / transféré / brouillon / marqué pour suppression, date de réception. |
| Dossiers standard | Envoyés, brouillons, corbeille, indésirables et archives rejoignent ceux du nœud (attributs du serveur, sinon noms français, anglais ou allemands). |
| Comptes | Créés sur demande. Avec un mot de passe par compte, l'utilisateur garde le sien s'il a au moins 10 caractères ; sinon le compte est verrouillé. |
| Agendas, tâches, contacts | Par fichiers ICS et VCF (2.1, 3.0, 4.0), dans l'agenda et le carnet personnels. |

Non repris : règles, réponses d'absence, alias, partages, dossiers publics ou d'autres utilisateurs, étiquettes de couleur, vues d'ensemble de Gmail (« Tous les
messages »), messages de plus de 160 Mo. Un message qui a plusieurs étiquettes Gmail est repris dans chacune.

## Étapes

1. Saisissez le serveur, le mode de connexion et les comptes, une ligne chacun : `identifiant d'origine ; adresse sur ce nœud ; mot de passe`.
2. **Analyser** : connexion, dossiers, nombre et taille des messages, points à vérifier. Rien n'est écrit, ni à l'origine (dossiers ouverts en lecture seule) ni
   dans les boîtes du nœud.
3. **Importer**. Une coupure est reprise seule ; un import arrêté se relance sans doublons.
4. Basculez le domaine sur la passerelle, puis relancez l'import pour reprendre les derniers messages (cochez « Garder les identifiants » au premier passage).

Ce que l'utilisateur a fait sur le nœud n'est jamais écrasé : un message lu, rangé ou supprimé ici le reste. Un message rangé ailleurs à l'origine est
rangé ici aussi. Un message supprimé à l'origine reste ici, sauf avec `spambuntu-boxes-imap import --mirror`, qui retire seulement ce que personne n'a touché.
Le courrier reçu par les deux serveurs (double distribution) serait en double : ne distribuez qu'à un seul à la fois.

En ligne de commande : `spambuntu-boxes-imap configure < reglages.json`, `plan`, `import [--user ADRESSE] [--mirror]`, `status`, `forget`,
`files ADRESSE FICHIER… [--dry-run]`. Réglages : `{"mode": "password", "host": "imap.exemple.fr", "create": true, "accounts": [{"user": "…", "address": "…",
"password": "…"}]}` ; autres champs : `port`, `security` (`tls`, `starttls`), `ca` (PEM), `exclude`, `keep`, et ceux des modes ci-dessous.

## Modes de connexion

**Un mot de passe par compte** (`password`). Tout serveur IMAP.

**Compte administrateur** (`master`, `master_user`, `master_password`, `login`). Si le serveur le permet, un seul compte ouvre toutes les boîtes. Champ « Forme de
l'identifiant » vide : SASL PLAIN avec identité déléguée (Dovecot, Cyrus). Sinon, un modèle avec `{user}` (identifiant de la ligne), `{local}` (avant le @) et `{master}` :
`{user}*{master}` pour Dovecot, `DOMAINE\administrateur\{local}` pour Exchange (service IMAP à activer, et droit d'accès complet aux boîtes).

**Microsoft 365** (`m365`, `tenant`, `client_id`, `client_secret`). Connexion par application (OAuth 2.0), sans mot de passe d'utilisateur. D'après la
[documentation de Microsoft](https://learn.microsoft.com/en-us/exchange/client-developer/legacy-protocols/how-to-authenticate-an-imap-pop-smtp-application-by-using-oauth) :

1. Entra ID, « Inscriptions d'applications » : créez une application et un secret.
2. Autorisations d'API, « Office 365 Exchange Online », autorisation **d'application** `IMAP.AccessAsApp`, puis consentement de l'administrateur.
3. Dans PowerShell (module ExchangeOnlineManagement), avec l'identifiant d'objet lu dans « Applications d'entreprise » (pas dans « Inscriptions ») :

   ```powershell
   Connect-ExchangeOnline
   New-ServicePrincipal -AppId <ID application> -ObjectId <ID objet>
   Add-MailboxPermission -Identity jean@exemple.fr -User <ID objet> -AccessRights FullAccess
   ```

   N'accordez que les boîtes à reprendre, et supprimez l'application à la fin.

Le nœud doit joindre `login.microsoftonline.com` (443) et `outlook.office365.com` (993).

## Agendas et contacts

Exportez depuis l'ancien logiciel (Outlook : Fichier, Enregistrer le calendrier ; Outlook sur le web, Google, Thunderbird : exporter en ICS et en VCF ou vCard). 20 fichiers et
40 Mo par envoi. Importer deux fois un fichier n'ajoute rien, un élément modifié ou supprimé ici reste tel quel, et un rendez-vous déjà synchronisé par un
téléphone n'est pas doublé. Un fichier CSV n'est pas accepté.

## Sécurité

- **Identifiants** : la console les transmet au programme root par l'entrée standard et ne les réaffiche jamais. Ils sont gardés en mémoire (`/run`, root), jamais sur disque ni
  dans une sauvegarde, et effacés à la fin de l'import (sauf « Garder les identifiants »), au redémarrage, et après trois jours. Changer de serveur oblige à les ressaisir.
- **TLS** 1.2 au moins, certificat et nom toujours vérifiés, sans option pour s'en passer. Autorité interne ou certificat auto-signé : collez-le (PEM). Un serveur
  qui ne connaît que TLS 1.0 ne peut pas être repris directement.
- **Serveur d'origine non fiable** : octets, durée, nombre de dossiers et de messages bornés à chaque commande ; noms de dossiers réécrits ; écriture dans les boîtes avec
  les droits de `vmail` ; arrêt si le serveur envoie plus qu'annoncé ou s'il reste moins de 1 Go. Ses messages d'erreur ne sont pas affichés, mais
  les noms de ses dossiers le sont. Ses réponses sont lues par un programme root (Python et OpenSSL, sans privilège réduit) : ne reprenez qu'un serveur connu, et tenez le nœud à jour.
- Une adresse qui désigne le nœud lui-même (locale, ou portée par une de ses cartes réseau) est refusée : la console ne peut pas s'en servir pour atteindre ses services locaux. Elle peut en revanche faire ouvrir une
  connexion TLS vers une machine du réseau : réservez « Gérer les boîtes aux lettres et leurs mots de passe » à des personnes de confiance.
- Les messages repris ne repassent pas par l'antispam.

## Vérifié avec

Un Dovecot 2.4 séparé (TLS, STARTTLS, mot de passe par compte, compte maître par SASL et par `{user}*{master}`, XOAUTH2 avec un jeton de laboratoire) : contenu, drapeaux et
dates comparés message par message, import tué ou coupé en route puis relancé, dossier renuméroté, changements des deux côtés, message de 19 Mo. **Exchange, Microsoft 365
et Gmail n'ont pas été essayés** : commencez par une ou deux boîtes.
