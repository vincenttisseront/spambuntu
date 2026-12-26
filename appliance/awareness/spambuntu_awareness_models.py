"""Exercices d'hameçonnage : les seuls messages que Spambuntu sait envoyer. Bibliothèque standard, partagée par l'outil root, la console et le portail.

Volontairement dans le code, et nulle part ailleurs : ni la console, ni un fichier de réglages, ni une demande forgée ne fournissent de texte, d'adresse de lien ou de
pièce jointe. Pour ajouter un modèle, respectez ces règles (tests/test_awareness.py les contrôle) :
  * une situation générique : aucune marque, aucune administration, aucune banque, aucun service ni prénom réel, ni le service informatique de l'organisation ;
  * rien d'anxiogène ni de cruel : ni sanction, ni licenciement, ni santé, ni prime ou augmentation, ni urgence familiale ;
  * jamais de demande de mot de passe, de code, de paiement ou de coordonnées : le seul geste possible est d'ouvrir le lien, qui mène à la page de sensibilisation ;
  * des indices honnêtes, expliqués sur cette page.
"""
from __future__ import annotations

SCOPE = "sensibilisation"                       # usage du jeton signé (common/spambuntu_tokens.py)
PATH = "/sensibilisation/"
HEADER = "X-Spambuntu-Simulation"               # présent dans chaque message d'exercice : l'administrateur et les outils le reconnaissent

# nom affiché, partie locale de l'expéditeur, objet, paragraphes, libellé du lien, indices montrés après le clic
MODELS = {
    "partage": {
        "title": "Document partagé", "name": "Partage de documents", "local": "partage-documents",
        "subject": "Un document vous attend",
        "text": ("Bonjour,", "Un document a été partagé avec vous. Il sera retiré ce soir.", "Ouvrez-le dès maintenant pour ne pas le perdre."),
        "link": "Ouvrir le document",
        "hints": ("Le message ne dit ni qui partage, ni quel document.", "Il vous presse : « retiré ce soir ».", "L'adresse du lien, visible au survol, n'est pas celle d'un outil de partage que vous utilisez."),
    },
    "colis": {
        "title": "Colis en attente", "name": "Suivi de livraison", "local": "suivi-livraison",
        "subject": "Votre colis n'a pas pu être remis",
        "text": ("Bonjour,", "Notre livreur est passé en votre absence. Votre colis repart demain.", "Choisissez un nouveau créneau pour le recevoir."),
        "link": "Choisir un créneau",
        "hints": ("Aucun numéro de suivi, aucun nom de transporteur ni d'expéditeur.", "Vous n'attendiez peut-être aucun colis à cette adresse.", "Un délai très court pousse à cliquer sans vérifier."),
    },
    "facture": {
        "title": "Facture à vérifier", "name": "Service facturation", "local": "service-facturation",
        "subject": "Facture en attente de votre validation",
        "text": ("Bonjour,", "Une facture à votre nom attend une validation depuis plusieurs jours.", "Merci de la vérifier aujourd'hui afin d'éviter un retard."),
        "link": "Voir la facture",
        "hints": ("Ni numéro de facture, ni montant, ni nom de fournisseur.", "Le message joue sur la peur d'un retard.", "Une vraie demande passe par l'outil ou la personne habituels : vérifiez par un autre moyen."),
    },
    "sondage": {
        "title": "Sondage interne", "name": "Enquête interne", "local": "enquete-interne",
        "subject": "Votre avis compte : deux minutes suffisent",
        "text": ("Bonjour,", "Nous préparons l'aménagement des espaces de pause et souhaitons connaître votre avis.", "Le questionnaire ferme ce soir."),
        "link": "Répondre au questionnaire",
        "hints": ("Personne ne signe le message.", "Aucune annonce préalable par les canaux habituels.", "« Ferme ce soir » : l'urgence remplace les explications."),
    },
    "reunion": {
        "title": "Compte rendu de réunion", "name": "Compte rendu", "local": "compte-rendu",
        "subject": "Compte rendu à relire avant demain",
        "text": ("Bonjour,", "Le compte rendu de la réunion est prêt. Sans remarque de votre part avant demain, il sera considéré comme validé."),
        "link": "Lire le compte rendu",
        "hints": ("Quelle réunion ? Ni date, ni sujet, ni participants.", "L'expéditeur n'est pas une personne que vous connaissez.", "Le délai est court et engage votre responsabilité."),
    },
}
