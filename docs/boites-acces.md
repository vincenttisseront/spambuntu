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
| adresse bloquée (une fois par heure au plus), compte attaqué, essais sur de nombreux comptes | | oui |

L'avis arrive dans la boîte concernée, donc aussi chez un intrus : indiquez une adresse d'administrateur. Il n'y a pas de pays : les bases gratuites
de localisation ne sont ni à jour ni dans les dépôts Ubuntu.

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
- Compteurs en mémoire ; adresses connues, blocages et journal dans `/var/lib/spambuntu/guard/journal.db`, non sauvegardé.

Fichiers : `/etc/spambuntu/access.json` (réglages, repris par la sauvegarde) ; `/etc/spambuntu-guard/`, regénéré par `spambuntu-boxes apply`.

```bash
sudo spambuntu-boxes-access status
sudo spambuntu-boxes-access unblock ADRESSE
journalctl -u spambuntu-boxes-guard
```
