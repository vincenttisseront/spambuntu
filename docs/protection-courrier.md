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
