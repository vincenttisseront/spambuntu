"""Textes du portail en anglais. Le français est la langue de référence : c'est la clé de chaque traduction.

`translate(texte, langue)` traduit aussi les réponses des programmes root, qui répondent toujours en français.
"""
from __future__ import annotations

import re

EN = {
    # navigation et page d'accueil
    "Mes messages": "My messages", "Mes listes": "My lists", "Préférences": "Preferences", "Se déconnecter": "Sign out", "Aller au contenu": "Skip to content", "Menu du portail": "Portal menu",
    "Messages retenus": "Held messages", "Accéder à mes messages retenus": "Open my held messages", "Votre adresse de messagerie": "Your email address",
    "Recevoir un lien d'accès": "Send me an access link",
    "Nous vous envoyons par courriel un lien personnel, valable une heure. Aucun mot de passe n'est nécessaire.": "We email you a personal link that works for one hour. No password needed.",
    "Demande enregistrée": "Request received",
    "Si cette adresse est gérée par la passerelle, un courriel avec votre lien d'accès arrive dans quelques instants.": "If the gateway manages this address, an email with your access link will arrive shortly.",
    "Pensez à regarder dans vos courriers indésirables. Vous pouvez demander trois liens par heure.": "Check your junk folder too. You can ask for three links per hour.",
    "Demander un autre lien": "Ask for another link", "Pour consulter vos messages retenus, ouvrez le lien du dernier résumé reçu par courriel.": "To see your held messages, open the link in the latest digest you received by email.",
    "Votre session est terminée. Demandez un nouveau lien, ou ouvrez celui de votre dernier résumé.": "Your session has ended. Ask for a new link, or open the one in your latest digest.",
    "Vous êtes déconnecté.": "You are signed out.", "Le portail est fermé par votre administrateur.": "Your administrator has closed the portal.",
    "Saisissez une adresse de messagerie complète, par exemple marie@exemple.fr": "Enter a full email address, for example mary@example.com",
    "Trop de demandes : patientez quelques minutes puis recommencez.": "Too many requests: wait a few minutes and try again.",
    # erreurs
    "Action impossible": "This did not work", "Ouvrez le lien le plus récent reçu par courriel, ou contactez votre administrateur.": "Open the most recent link you received by email, or contact your administrator.",
    "Ce lien n'est pas valide": "This link is not valid", "Ce lien a expiré": "This link has expired", "Ce lien a déjà été utilisé": "This link has already been used", "Cette page n'existe pas.": "This page does not exist.",
    "La page a expiré : rechargez-la puis recommencez.": "The page has expired: reload it and try again.", "Le service ne répond pas": "The service is not responding", "Clé du portail illisible": "The portal is not configured correctly",
    "Retour à l'accueil": "Back to the start page", "Votre administrateur n'a pas ouvert cette page.": "Your administrator has not opened this page.",
    "Vos messages ne peuvent pas être affichés pour le moment. Réessayez dans quelques minutes.": "Your messages cannot be shown right now. Try again in a few minutes.",
    # liste
    "Rechercher par expéditeur ou objet": "Search by sender or subject", "Trier par": "Sort by", "Les plus récents": "Newest first", "Les plus suspects": "Most suspicious first", "Expéditeur": "Sender", "Rechercher": "Search",
    "Effacer la recherche": "Clear the search", "Tout sélectionner": "Select all", "sélectionné(s)": "selected", "Libérer": "Release", "Libérer et approuver l'expéditeur": "Release and approve sender", "Approuver l'expéditeur": "Approve sender",
    "Bloquer l'expéditeur": "Block sender", "Supprimer": "Delete", "Signaler": "Report", "Demander à l'administrateur": "Ask the administrator", "Demande en attente": "Request pending",
    "Aucun message retenu. Tout votre courrier vous a été remis.": "No held messages. All your mail has been delivered.", "Aucun message ne correspond à cette recherche.": "No message matches this search.",
    "score": "score", "supprimé le": "deleted on", "(sans objet)": "(no subject)", "Précédent": "Previous", "Suivant": "Next", "Page": "Page", "Pagination": "Pagination", "Sélectionner": "Select",
    "messages ont été bloqués par mesure de sécurité. L'administrateur les examine.": "messages were blocked for security reasons. The administrator is reviewing them.",
    "message a été bloqué par mesure de sécurité. L'administrateur l'examine.": "message was blocked for security reasons. The administrator is reviewing it.",
    "Aucun message à traiter de votre côté.": "Nothing for you to handle.",
    "Bloqués par mesure de sécurité": "Blocked for security reasons",
    "L'administrateur examine ces messages. Ne cherchez pas à les ouvrir par un autre moyen.": "The administrator is reviewing these messages. Do not try to open them another way.",
    "Ne libérez que les messages que vous attendiez et dont vous reconnaissez l'expéditeur.": "Only release messages you were expecting, from senders you recognise.",
    "Chaque libération est d'abord validée par votre administrateur.": "Your administrator approves each release first.",
    "Sélectionnez au moins un message": "Select at least one message",
    # détail
    "Retour à mes messages": "Back to my messages", "De": "From", "Reçu le": "Received", "Taille": "Size", "Pourquoi ce message est retenu": "Why this message is held", "Suppression automatique": "Automatic deletion",
    "Début du message": "Start of the message", "texte seul, sans lien ni image": "text only, no links or images", "Suite non affichée.": "The rest is not shown.", "Aucun texte lisible.": "No readable text.", "Pièces jointes": "Attachments",
    "Que faire de ce message ?": "What do you want to do with it?",
    "Vous le recevez dans votre boîte.": "You receive it in your mailbox.", "Vous le recevez, et les prochains messages de cet expéditeur ne seront plus retenus comme indésirables.": "You receive it, and future messages from this sender are no longer held as unwanted.",
    "Ce message est supprimé, et les prochains de cet expéditeur seront retenus.": "This message is deleted, and future messages from this sender will be held.", "Ce message est supprimé tout de suite.": "This message is deleted now.",
    "Vous prévenez l'administrateur que ce message est dangereux ou trompeur.": "You tell the administrator that this message is dangerous or misleading.", "L'administrateur décide s'il peut vous être remis.": "The administrator decides whether it can be delivered to you.",
    "L'expéditeur n'est pas authentifié : son adresse a pu être usurpée.": "The sender is not authenticated: the address may be forged.",
    # confirmation d'un lien du résumé
    "Confirmer : libérer ce message": "Confirm: release this message", "Confirmer : libérer et approuver l'expéditeur": "Confirm: release and approve sender", "Confirmer : bloquer l'expéditeur": "Confirm: block sender",
    "Confirmer : supprimer ce message": "Confirm: delete this message", "Confirmer : signaler ce message": "Confirm: report this message", "Confirmer : demander à l'administrateur": "Confirm: ask the administrator",
    "Oui, libérer": "Yes, release", "Oui, libérer et approuver": "Yes, release and approve", "Oui, bloquer": "Yes, block", "Oui, supprimer": "Yes, delete", "Oui, signaler": "Yes, report", "Oui, demander": "Yes, ask",
    "Rien n'est fait tant que vous n'avez pas confirmé.": "Nothing happens until you confirm.", "C'est fait": "Done", "Vous pouvez fermer cette page.": "You can close this page.", "Voir tous mes messages": "See all my messages",
    # listes
    "Expéditeurs approuvés": "Approved senders", "Expéditeurs bloqués": "Blocked senders", "Ajouter": "Add", "Retirer": "Remove", "Adresse ou domaine": "Address or domain", "Adresse": "Address",
    "Leurs messages ne sont plus retenus comme courrier indésirable, à condition que leur identité soit vérifiée. Un message dangereux reste bloqué.": "Their messages are no longer held as unwanted mail, as long as their identity is verified. Dangerous messages stay blocked.",
    "Leurs messages sont retenus dès leur arrivée. Vous les retrouvez dans « Mes messages ».": "Their messages are held on arrival. You can find them in “My messages”.",
    "Aucune entrée.": "No entries.", "entrée(s) au plus": "entries at most", "Un changement s'applique en quelques secondes aux nouveaux messages qui vous sont adressés à vous seul.": "A change applies within seconds to new messages addressed to you alone.",
    "Expéditeur ajouté": "Sender added", "Expéditeur retiré": "Sender removed", "Votre administrateur n'a pas ouvert cette liste": "Your administrator has not opened this list",
    # préférences
    "Langue": "Language", "Automatique": "Automatic", "Français": "French", "Anglais": "English", "Langue du portail et du résumé.": "Language of the portal and the digest.", "Résumé par courriel": "Email digest", "Enregistrer": "Save", "Préférences enregistrées": "Preferences saved",
    "À chaque envoi prévu": "Every scheduled digest", "Une fois par jour au plus": "Once a day at most", "Une fois par semaine au plus": "Once a week at most", "Ne plus recevoir le résumé": "Stop receiving the digest",
    "Fréquence": "Frequency", "Votre administrateur a fixé la fréquence du résumé.": "Your administrator has set the digest frequency.", "Le résumé n'est pas activé sur cette passerelle.": "The digest is not enabled on this gateway.",
    "Sans résumé, vous ne serez plus prévenu des messages retenus : ils seront supprimés à leur date d'expiration.": "Without a digest you are no longer told about held messages: they are deleted when they expire.",
    # réponses des programmes
    "Message libéré : il va vous être remis": "Message released: it is on its way to you", "Message supprimé": "Message deleted", "Message signalé à l'administrateur": "Message reported to the administrator",
    "Votre demande a été transmise à l'administrateur": "Your request has been sent to the administrator", "Votre demande est déjà en attente chez l'administrateur": "Your request is already waiting for the administrator",
    "Ce message n'est plus en quarantaine": "This message is no longer in quarantine",
    "Ce message n'est plus en quarantaine, ou vous l'avez déjà traité": "This message is no longer in quarantine, or you have already dealt with it", "Ce message n'est pas accessible depuis votre espace": "This message is not available in your space",
    "Ce message n'est pas destiné à cette adresse, ou vous l'avez déjà traité": "This message is not addressed to you, or you have already dealt with it",
    "Ce message est examiné par l'administrateur : il ne peut pas être géré depuis votre espace": "The administrator is reviewing this message: you cannot manage it here",
    "Ce message est trop suspect pour être géré depuis votre espace": "This message is too suspicious to be managed here", "Votre administrateur n'autorise pas cette action": "Your administrator does not allow this action",
    "La libération a échoué : réessayez dans quelques minutes": "The release failed: try again in a few minutes", "La suppression a échoué : réessayez dans quelques minutes": "The deletion failed: try again in a few minutes",
    "Indiquez une adresse complète : votre administrateur n'autorise pas les domaines entiers": "Enter a full address: your administrator does not allow whole domains", "Cette entrée n'est plus dans votre liste": "This entry is no longer in your list",
    "Votre administrateur n'autorise pas la désinscription": "Your administrator does not allow unsubscribing", "Votre administrateur a fixé la fréquence du résumé": "Your administrator has set the digest frequency",
    "Le signalement n'a pas pu être enregistré : réessayez plus tard": "The report could not be saved: try again later",
}

PATTERNS = tuple((re.compile(pattern), text) for pattern, text in (
    (r"Message libéré\. (.+) est ajouté à votre liste sûre, mais son domaine n'est pas authentifié : ses prochains messages pourront encore être retenus",
     r"Message released. \1 is on your approved list, but the domain is not authenticated: future messages may still be held"),
    (r"Message libéré\. (.+) est ajouté à votre liste sûre", r"Message released. \1 is on your approved list"),
    (r"(.+) est bloqué et ce message est supprimé", r"\1 is blocked and this message is deleted"),
    (r"Vous avez atteint le nombre de libérations autorisées aujourd'hui \((\d+)\)", r"You have reached today's release limit (\1)"),
    (r"« (.+) » n'est ni une adresse ni un domaine", r"“\1” is neither an address nor a domain"),
    (r"« (.+) » est un domaine de votre organisation : il ne peut pas figurer dans vos listes", r"“\1” belongs to your organisation: it cannot be in your lists"),
    (r"« (.+) » est partagé par de nombreux expéditeurs : approuvez une adresse précise", r"“\1” is shared by many senders: approve a specific address"),
    (r"Votre administrateur n'autorise pas l'approbation de « (.+) »", r"Your administrator does not allow approving “\1”"),
    (r"Votre liste est pleine \((\d+) entrées\) : retirez-en d'abord", r"Your list is full (\1 entries): remove some first"),
    (r"(\d+) message\(s\) traité\(s\)", r"\1 message(s) processed"),
    (r"(\d+) message\(s\) traité\(s\), (\d+) refusé\(s\) : (.+)", r"\1 message(s) processed, \2 refused: \3"),
))


def translate(text: str, lang: str) -> str:
    if lang != "en" or not text:
        return text
    if text in EN:
        return EN[text]
    for pattern, english in PATTERNS:
        m = pattern.fullmatch(text)
        if m:
            return m.expand(english)
    return text
