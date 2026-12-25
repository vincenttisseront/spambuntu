# Géré par Spambuntu : ne pas modifier.
# La passerelle ajoute « X-Spam: Yes » aux messages marqués : ils vont dans le dossier des indésirables.
require ["fileinto", "mailbox"];
if header :is "X-Spam" "Yes" {
    fileinto :create "Junk";
    stop;
}
