# Annuaire

Page **Configuration, Annuaire**. L'appliance lit les adresses de votre organisation dans Active Directory ou LDAP, ou dans une liste
saisie à la main. Elle s'en sert pour refuser les destinataires inconnus et pour les groupes des règles de filtrage.

L'annuaire seul ne refuse rien : choisissez ensuite **Connexion SMTP, Destinataires**.

## Active Directory ou LDAP

1. Créez un compte ordinaire, sans droit particulier.
2. Indiquez les serveurs par leur nom : il doit figurer dans leur certificat. Ils sont essayés dans l'ordre.
3. Gardez LDAPS ou StartTLS. Si votre autorité est privée, collez son certificat. Sans chiffrement, un mot de passe est refusé.
4. Choisissez un modèle de filtres, puis **Tester sans enregistrer** : l'essai montre des personnes et des groupes.

| Modèle | Utilisateurs | Alias | Groupes |
| --- | --- | --- | --- |
| Active Directory | comptes, contacts et dossiers publics qui ont une adresse | `proxyAddresses` | `group` |
| OpenLDAP | `inetOrgPerson` | `mailAlternateAddress`, `mailLocalAddress` | `groupOfNames`, `groupOfUniqueNames` |

Les comptes désactivés sont gardés : les boîtes partagées d'Exchange en sont. Les groupes imbriqués sont dépliés ; le groupe principal
d'Active Directory (« Utilisateurs du domaine ») n'apparaît pas dans les membres, c'est une limite de l'annuaire.

Le mot de passe est illisible par la console. Il est redemandé si le serveur ou le compte change.

## Garde-fou

La liste précédente reste en service quand :

* l'annuaire ne répond pas, refuse le compte, ou tronque sa réponse (limite de 500 ou 1000 entrées) ;
* il ne renvoie aucune adresse ;
* le nombre d'utilisateurs baisse de plus de 30 % (réglable) : la nouvelle liste attend votre accord dans l'onglet État.

De même, désactiver l'annuaire est refusé si cela rendait d'un coup la plupart des adresses inconnues.

## Destinataires saisis

Une personne par ligne : `marie@exemple.fr ; Marie Curie ; m.curie@exemple.fr, direction@exemple.fr`. Un fichier CSV complète la liste :
colonnes adresse, nom, alias, ou l'export d'Exchange :

```powershell
Get-Recipient -ResultSize Unlimited | Select PrimarySmtpAddress,DisplayName,@{n='EmailAddresses';e={$_.EmailAddresses -join ' '}} |
  Export-Csv destinataires.csv -NoTypeInformation -Encoding UTF8
```

## Fichiers et commandes

`/var/lib/spambuntu/directory/ldap.json` : utilisateurs et groupes, lus par les autres composants. `state.json` : dernier état.

```bash
sudo spambuntu-directory status
sudo spambuntu-directory sync
sudo spambuntu-directory accept      # accepte la liste retenue par le garde-fou
```

Un échec ou une liste retenue est inscrit dans `/var/log/spambuntu/directory/`.
