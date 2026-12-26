# Protéger le courrier d'un nœud Boîtes

Trois protections s'ajoutent à l'[appairage](noeuds-boites.md). Elles se règlent dans la console du nœud, page **Protection**.

## Filtrer le courrier interne
Un message entre deux boîtes du nœud était remis tout de suite, sans qu'aucun filtre ne le voie : c'est par là qu'un compte piraté attaque ses collègues. Avec ce réglage, tout ce que
les utilisateurs envoient (logiciel de messagerie, mobile, webmail) part vers la passerelle, qui l'analyse et rend au nœud ce qui est pour lui.

Il est activé par un nouvel appairage. Un nœud déjà appairé ne change pas : activez-le dans la page Protection.

**Ce que la passerelle applique à ce courrier.** Ni l'authentification, ni la réputation, ni les règles entrantes : ce n'est pas un message d'Internet. Des règles fixes, non modifiables :

| Règle | Effet |
| --- | --- |
| `internal_malware` : antivirus, YARA, sandbox | quarantaine « Interne - malware » |
| `internal_phish` : lien d'hameçonnage | quarantaine « Interne - hameçonnage » |
| `internal_program` : programme, script, raccourci ou image disque que la page Pièces jointes arrête | quarantaine « Interne - politique » |
| `internal_policy` : pièce ou lien que vous avez choisi de **rejeter** | quarantaine « Interne - politique » |
| `internal_spam` : score au-delà du seuil de rejet | marqué, dossier Indésirables |

Rien n'est jamais rejeté. Les autres politiques par type (macros, archive chiffrée) et le retrait de pièces ne s'appliquent pas entre collègues. Un message envoyé à la fois à une
boîte et à l'extérieur subit les quatre premières règles, puis vos règles sortantes.

**Ce qui n'est pas détourné :** les réponses d'absence et les redirections Sieve (elles suivent un message déjà passé par la passerelle), les avis de non-remise du nœud. Les alias se développent sur le
nœud avant l'envoi. Il n'y a pas de boucle : seule la soumission (ports 465 et 587) est détournée, jamais ce qui arrive par le port 25.

**Passerelle arrêtée.** Le courrier interne attend dans la file du nœud et part à son retour. Au bout de quinze minutes, le tableau de bord le dit et le compte choisi reçoit un courriel, remis
sur place. Après cinq jours sans passerelle, les auteurs reçoivent un avis de non-remise. Désactiver le réglage remet tout de suite les messages en attente, sans filtrage.

**Conditions.** La passerelle doit confier au nœud tout le courrier de **tous** ses domaines. Un domaine non accordé, dirigé ailleurs ou partagé entre plusieurs serveurs (page Connexion SMTP) suspend le
filtrage de tout le courrier interne, et la page Protection dit lequel. Un message plus gros que la limite de la passerelle est refusé même entre collègues.

## Retirer un message déjà livré
Un message peut se révéler dangereux après sa livraison. Avec un nœud appairé, la passerelle le fait retirer des boîtes.

* **Vous décidez** : console de la passerelle, fiche d'un message (depuis le journal) ou Menaces, « Alertes après livraison », bouton **Retirer des boîtes**.
* **Automatique, si vous l'activez** (Menaces, « Retraits », désactivé au départ) : verdict « dangereux » du sandbox arrivé trop tard, ou page d'un lien qui se révèle dangereuse quand un destinataire
  l'ouvre. 50 retraits par heure au plus ; au-delà, l'alerte vous attend. Un message que vous avez remis n'est pas repris.

Le nœud vient chercher les demandes chaque minute par la liaison d'appairage (port 8446) ; la passerelle n'ouvre aucune connexion vers lui. Il cherche dans tous les dossiers des destinataires, alias et
redirections locales compris, puis de nouveau pendant un jour, au cas où un exemplaire attendait dans une file. Il indique combien ont été retirés et combien étaient déjà lus.

**Rien n'est détruit.** Le message est copié dans `/var/vmail/<domaine>/<utilisateur>/retraits/`, invisible en IMAP et repris par la sauvegarde, puis ôté du dossier. **Remettre dans les boîtes** (sur la passerelle, ou sur
le nœud, page Protection, « Messages retirés ») le replace dans son dossier, avec sa date et ses marques. Les copies ne sont jamais purgées ; elles ne comptent pas dans le quota.

**Accord du nœud.** « Accepter ces demandes » (page Protection du nœud) est activé par un nouvel appairage, désactivé sur un nœud déjà appairé avant cette version.

**Ce qu'on ne peut pas faire dire à la passerelle.** Chaque message qu'elle remet à un nœud reçoit un en-tête `X-Spambuntu-Id` tiré au hasard ; celui de l'expéditeur est retiré. Une demande ne porte que ce
repère. Le Message-ID ne désigne rien : un expéditeur qui copie celui d'un autre message ne fait retirer que le sien. Le nœud vérifie en plus que le repère se trouve sous la ligne « Received » écrite pour la
passerelle : recopié dans un message écrit sur le nœud, il est ignoré. Une passerelle compromise pourrait donc faire mettre de côté des messages qu'elle a remis (200 par heure au plus), pas lire une boîte
ni détruire quoi que ce soit.

Limites : un message livré avant cette version n'a pas de repère. Un exemplaire déjà copié sur un poste ou un téléphone disparaît à la prochaine synchronisation, pas avant. Une copie transférée à l'extérieur est hors
d'atteinte. Un domaine qui n'est pas sur un nœud Boîtes n'est pas concerné.

Journal d'audit : les deux consoles inscrivent la demande, le résultat et la remise.
