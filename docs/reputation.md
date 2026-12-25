# Réputation

Page **Protection, Réputation** : ce que l'on sait d'une adresse IP, d'un domaine ou d'un expéditeur avant de lire le message.

## Listes DNS

Chaque liste de Rspamd peut être désactivée ou pondérée : le poids multiplie ses points (1 : valeur d'origine). Une liste personnalisée
demande une zone, une nature (adresses IP, ou domaines et liens) et des points.

**Diagnostic en direct** interroge le point de test de chaque liste depuis l'appliance :

| Résultat | Signification |
| --- | --- |
| Répond | la liste fonctionne |
| Inutilisable, `127.255.255.254` | la liste refuse les résolveurs publics ou partagés |
| Inutilisable, réponse falsifiée | votre DNS redirige les noms inexistants : à changer |
| Attention | la liste ne reconnaît pas son point de test : arrêtée, filtrée, ou point de test abandonné |

**Clé Spamhaus DQS** : ouvre les listes Spamhaus quel que soit le résolveur et ajoute la liste des domaines tout juste apparus. La clé
n'est lisible ni par la console ni par les autres comptes. Elle sert à l'analyse, pas au filtre d'entrée de la page Connexion SMTP, dont
la configuration est lisible par tous les comptes de l'appliance.

## Résolveur DNS

* **Celui du système** : réglage d'origine.
* **Serveurs choisis** : des adresses IPv4.
* **Résolveur récursif local** (recommandé) : unbound, sur 127.0.0.10. Il interroge directement les serveurs de chaque liste. L'appliance
  doit joindre internet sur le port 53, en UDP et en TCP. Il tourne toujours, au repos s'il n'est pas choisi : le diagnostic permet
  de l'essayer avant de changer.

**Domaines internes** : ceux que seul votre DNS connaît, avec ses serveurs. « . » lui délègue tout ; DNSSEC n'est alors plus vérifié.

**Postfix utilise aussi ce résolveur** : nécessaire à DANE. Le réglage est refusé si un serveur de destination n'est plus trouvable.

## Pays et réseaux

Par pays ou par numéro d'AS : observer, ajouter des points, marquer, mettre en quarantaine, rejeter. Les trois derniers sont appliqués par
les règles de filtrage. Le pays est celui où est enregistrée l'adresse IP, pas celui de l'auteur.

## Domaines récents

L'appliance demande aux registres (RDAP, HTTPS) la date de création du domaine de l'expéditeur et de ceux des liens. Par défaut : observation.

* Un domaine jamais vu fait attendre le message une seconde au plus (réglable jusqu'à deux). Ensuite, le message continue et l'âge
  servira au suivant.
* Le résultat est gardé 2 jours pour un domaine récent, 30 jours pour un ancien.
* Certaines extensions (.de, .eu…) ne publient pas de date : leurs domaines ne sont jamais signalés.
* Seuls des noms de domaine sortent de l'appliance, et seulement vers les registres.

## Premier contact

Ajoute à l'analyse, sans points, qu'un expéditeur n'a jamais écrit à l'organisation (`organisation`) ou à ce destinataire (`destinataire`).
Rien n'est signalé pendant la période d'apprentissage (14 jours). Écrire à quelqu'un en fait un correspondant connu. Seules des empreintes
sont mémorisées, pas les adresses. Un expéditeur usurpé passe pour connu : l'authentification et la protection d'identité s'en chargent.

## Apprentissage

* **Filtre bayésien** : ne se prononce qu'après 200 spams et 200 messages légitimes. Déposez des fichiers `.eml` ou `.mbox`, ou activez
  l'apprentissage automatique. La remise à zéro est définitive.
* **Empreintes floues** : publiques (Rspamd, UDP 11335) et, en option, les vôtres, alimentées par les messages déposés.
* **Réseau neuronal** : option pour les passerelles à fort trafic.

## Symboles

| Symbole | Sens |
| --- | --- |
| `SPAMBUNTU_NEW_DOMAIN` | domaine récent : `rôle:domaine:âge`, rôle parmi expediteur, reponse, lien |
| `SPAMBUNTU_FIRST_CONTACT` | premier contact : `organisation` ou `destinataire` |
| `SPAMBUNTU_COUNTRY`, `SPAMBUNTU_ASN` | pays ou réseau surveillé |
| `SPAMBUNTU_HELO_*`, `SPAMBUNTU_RDNS_*`, `SPAMBUNTU_SENDER_DOMAIN`, `SPAMBUNTU_IP_BLOCKED` | contrôles de connexion |
| `SPAMBUNTU_RATELIMIT` | limite horaire dépassée |
| `SPAMBUNTU_POLICY_REJECT_REP`, `_QUARANTINE_REP`, `_TAG_REP` | politique demandée aux règles de filtrage |

Service local : `spambuntu-repd` (127.0.0.1, ports 11344 à 11346). Arrêté, il n'empêche pas la réception.
