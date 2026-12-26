# Essais de l'outil Outlook sans Windows ni Outlook : lancé par tests/test_outlook.py avec PowerShell 7.
# Les classes ci-dessous reprennent la forme des contrats du connecteur 4.7.1 (noms, types, énumérations) : elles prouvent que
# XmlSerializer relit les fichiers produits. Le code du connecteur n'est pas utilisé.
param([string]$Outil, [string]$Travail)
$ErrorActionPreference = 'Stop'
. $Outil

$script:Essais = 0
function Assert($Condition, [string]$Texte) { $script:Essais++; if (-not $Condition) { throw "ÉCHEC : $Texte" } }
function Assert-Refus([scriptblock]$Bloc, [string]$Attendu) {
    $script:Essais++
    try { & $Bloc | Out-Null } catch { if ("$($_.Exception.Message)" -notmatch $Attendu) { throw "ÉCHEC : refus inattendu : $_" }; return }
    throw "ÉCHEC : aurait dû être refusé ($Attendu)"
}

Add-Type -ReferencedAssemblies 'System.Xml.XmlSerializer', 'System.Xml.ReaderWriter' -TypeDefinition @'
using System; using System.Xml.Serialization;
public enum SynchronizationMode { ReplicateOutlookIntoServer, MergeOutlookIntoServer, ReplicateServerIntoOutlook, MergeServerIntoOutlook, MergeInBothDirections }
public enum ConflictResolution { OutlookWins, ServerWins, Manual, Automatic }
public enum ServerAdapterType { [XmlEnum("Default")] WebDavHttpClientBased, GoogleTaskApi }
public enum ReminderMapping { @false, @true, JustUpcoming }
public enum DistributionListType { Sogo, VCardGroup, VCardGroupWithUid }
public enum IMServiceType { Unspecified, Skype, AIM }
public class ProxyOptions { public string ProxySalt; public string ProxyProtectedPassword; public bool ProxyUseDefault; public bool ProxyUseManual; public string ProxyUrl; public string ProxyUserName; }
[XmlInclude(typeof(EventMappingConfiguration))] [XmlInclude(typeof(ContactMappingConfiguration))] [XmlInclude(typeof(TaskMappingConfiguration))]
public abstract class MappingConfigurationBase { }
public class EventMappingConfiguration : MappingConfigurationBase {
  public ReminderMapping MapReminder; public bool MapSensitivityPrivateToClassConfidential, MapClassConfidentialToSensitivityPrivate, MapClassPublicToSensitivityPrivate,
  MapSensitivityPublicToDefault, MapAttendees, ScheduleAgentClient, SendNoAppointmentNotifications, OrganizerAsDelegate, MapBody, MapRtfBodyToXAltDesc, MapXAltDescToRtfBody,
  CreateEventsInUTC, UseIanaTz; public string EventTz; public bool IncludeHistoricalData, UseGlobalAppointmentID; public string EventCategory;
  public bool IncludeEmptyEventCategoryFilter, InvertEventCategoryFilter, IsCategoryFilterSticky, CleanupDuplicateEvents, MapCustomProperties, MapEventColorToCategory; }
public class ContactMappingConfiguration : MappingConfigurationBase {
  public bool MapAnniversary, MapBirthday, MapContactPhoto, KeepOutlookPhoto, KeepOutlookFileAs, FixPhoneNumberFormat, MapOutlookEmail1ToWork, WriteImAsImpp;
  public IMServiceType DefaultImServicType; public bool MapDistributionLists; public DistributionListType DistributionListType; }
public class TaskMappingConfiguration : MappingConfigurationBase {
  public ReminderMapping MapReminder; public bool MapReminderAsDateTime, MapPriority, MapBody, MapRecurringTasks, MapStartAndDueAsFloating; public string TaskCategory;
  public bool IsCategoryFilterSticky, IncludeEmptyTaskCategoryFilter, InvertTaskCategoryFilter, MapCustomProperties; }
public class Options {
  public bool Inactive; public string Name; public Guid Id; public string OutlookFolderEntryId, OutlookFolderStoreId, OutlookFolderAccountName;
  public bool IgnoreSynchronizationTimeRange; public int DaysToSynchronizeInThePast, DaysToSynchronizeInTheFuture; public SynchronizationMode SynchronizationMode;
  public ConflictResolution ConflictResolution; public string CalenderUrl, EmailAddress, UserName; public int SynchronizationIntervalInMinutes; public bool UseWebDavCollectionSync;
  public string Salt, ProtectedPassword; public bool UseAccountPassword; public ServerAdapterType ServerAdapterType;
  public bool CloseAfterEachRequest, PreemptiveAuthentication, ForceBasicAuthentication, EnableChangeTriggeredSynchronization, IsChunkedSynchronizationEnabled;
  public int ChunkSize = 100; public ProxyOptions ProxyOptions; public MappingConfigurationBase MappingConfiguration; public string ProfileTypeOrNull; }
public class ProfileEntry { [XmlAttribute] public string ProfileName; [XmlAttribute] public string ConfigFileName; [XmlAttribute] public string DataDirectoryName; }
// Collection Folders d'Outlook : Add(nom, type) crée le dossier.
public class FauxDossiers : System.Collections.ArrayList { public Func<string, int, object> Creer; public object Add(string nom, int type) { var d = Creer(nom, type); base.Add(d); return d; } }
public static class Relecture {
  // Un champ inconnu est une erreur ici : il serait ignoré en silence par le connecteur.
  public static T Lire<T>(string texte) {
    var s = new XmlSerializer(typeof(T));
    s.UnknownElement += (o, e) => { throw new Exception("élément inconnu : " + e.Element.Name); };
    s.UnknownAttribute += (o, e) => { if (e.Attr.Name != "xsi:type") throw new Exception("attribut inconnu : " + e.Attr.Name); };
    using (var r = new System.IO.StringReader(texte)) return (T)s.Deserialize(r); }
  public static Options[] Options(string t) { return Lire<Options[]>(t); }
  public static ProfileEntry[] Profils(string t) { return Lire<ProfileEntry[]>(t); }
}
'@

# --- Nom du serveur : une donnée, jamais du code ---
$dossier = Join-Path $Travail 'reglages'
[void](New-Item -ItemType Directory -Path $dossier)
$reglages = Join-Path $dossier 'reglages.json'
[IO.File]::WriteAllText($reglages, '{"serveur": "Courrier.Exemple.fr"}')
Assert ((Get-NomServeur '' $dossier) -ceq 'courrier.exemple.fr') 'nom lu dans reglages.json'
$temoin = Join-Path $Travail 'execute'
foreach ($hostile in "x.fr`$(New-Item '$temoin')", "x.fr'; New-Item '$temoin'; '", 'x.fr/../autre', 'x.fr:8443', "x.fr`n", 'localhost', '', '-x.fr', 'a@b.fr', '10.0.0.1/') {
    [IO.File]::WriteAllText($reglages, (@{ serveur = $hostile } | ConvertTo-Json))
    Assert-Refus { Get-NomServeur '' $dossier } 'Nom de serveur refusé'
}
foreach ($texte in '[]', 'null', '{"serveur": ["a.fr"]}', '{"autre": 1}', '{', '"a.fr"', "`$(New-Item '$temoin')") {
    [IO.File]::WriteAllText($reglages, $texte)
    Assert-Refus { Get-NomServeur '' $dossier } 'illisible|refusé'
}
[IO.File]::WriteAllText($reglages, '{"serveur": "a.fr"}' + (' ' * 5000))
Assert-Refus { Get-NomServeur '' $dossier } 'trop long'
Assert-Refus { Get-NomServeur '' (Join-Path $Travail 'absent') } 'introuvable'
Assert (-not (Test-Path $temoin)) 'aucune valeur n''est exécutée'

# --- Réponses du serveur ---
$base = 'https://courrier.exemple.fr/SOGo/dav/jean@exemple.fr/Calendar/'
function New-Reponse([string]$Chemin, [string]$Nom, [string]$Type = '<C:calendar/>', [string]$Droits = '<D:privilege><D:write-content/></D:privilege>', [string]$Proprietaire = 'jean@exemple.fr') {
    "<D:response><D:href>$Chemin</D:href><D:propstat><D:status>HTTP/1.1 200 OK</D:status><D:prop><D:resourcetype><D:collection/>$Type</D:resourcetype><D:displayname>$Nom</D:displayname>" +
    "<D:owner><D:href>/SOGo/dav/$Proprietaire/</D:href></D:owner><D:current-user-privilege-set>$Droits</D:current-user-privilege-set></D:prop></D:propstat></D:response>"
}
function New-Multistatut([string]$Contenu) {
    ConvertTo-Document ([Text.Encoding]::UTF8.GetBytes("<?xml version=`"1.0`" encoding=`"utf-8`"?><D:multistatus xmlns:D=`"DAV:`" xmlns:C=`"urn:ietf:params:xml:ns:caldav`" xmlns:R=`"urn:ietf:params:xml:ns:carddav`">$Contenu</D:multistatus>"))
}
$document = New-Multistatut ((New-Reponse '/SOGo/dav/jean@exemple.fr/Calendar/' 'Calendar' '') +
    (New-Reponse '/SOGo/dav/jean@exemple.fr/Calendar/personal/' 'Agenda personnel') +
    (New-Reponse '/SOGo/dav/jean@exemple.fr/Calendar/zoe_A_exemple_D_fr_personal/' 'Agenda' '<C:calendar/>' '<D:privilege><D:read/></D:privilege>' 'zoe@exemple.fr') +
    (New-Reponse 'https://pirate.exemple/vol/' "a\b/c`t&#8238;$('n' * 90)") +
    (New-Reponse '/SOGo/dav/jean@exemple.fr/Calendar/$(calc)/' 'x') + (New-Reponse '/SOGo/dav/jean@exemple.fr/Calendar/../' 'x') +
    (New-Reponse '/SOGo/dav/jean@exemple.fr/Calendar/personal/' 'doublon'))
$agendas = @(Read-Collections $document $base 'jean@exemple.fr')
Assert ($agendas.Count -eq 3) "trois agendas retenus ($($agendas.Count))"
Assert ($agendas[0].Personnel -and $agendas[0].Adresse -ceq "${base}personal/" -and -not $agendas[0].LectureSeule) 'agenda personnel'
Assert ($agendas[1].LectureSeule -and $agendas[1].Nom -ceq 'Agenda (zoe@exemple.fr)') 'agenda partagé en lecture seule'
Assert ($agendas[2].Adresse -ceq "${base}vol/" -and $agendas[2].Nom.Length -le 60 -and $agendas[2].Nom -notmatch '[\\/\p{C}]') 'adresse étrangère ramenée au serveur, nom nettoyé'
$document = New-Multistatut ((New-Reponse '/x/Contacts/personal/' 'Carnet' '<R:addressbook/>') + (New-Reponse '/x/Contacts/comptes/' 'Annuaire' '<R:addressbook/><R:directory/>'))
Assert (@(Read-Collections $document $base 'jean@exemple.fr' -Carnets).Count -eq 1) 'annuaire commun écarté'
Assert-Refus { ConvertTo-Document ([Text.Encoding]::UTF8.GetBytes('<!DOCTYPE a [<!ENTITY e SYSTEM "file:///etc/passwd">]><a>&e;</a>')) } 'DTD'
Assert-Refus { Read-Flux (New-Object IO.MemoryStream (, (New-Object byte[] 100))) 99 } 'trop longue'

# --- Fichiers du connecteur (DPAPI n'existe que sous Windows : remplacé) ---
function Protect-Secret([Security.SecureString]$Secret) { @{ Sel = 'c2Vs'; Chiffre = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes((ConvertFrom-Secret $Secret))) } }
$secret = New-Object Security.SecureString
foreach ($c in 'Mot & <passe> é"''$x'.ToCharArray()) { $secret.AppendChar($c) }
Assert ((ConvertFrom-Secret $secret) -ceq 'Mot & <passe> é"''$x') 'mot de passe relu'

$connecteur = Join-Path $Travail 'CalDavSynchronizer'
$fichier = Get-FichierOptions $connecteur 'Profil "é" & <1>'
Assert ((Get-FichierOptions $connecteur 'PROFIL "é" & <1>') -ceq $fichier) 'même profil sans tenir compte de la casse'
Assert ((Get-FichierOptions $connecteur 'Autre') -cne $fichier) 'un dossier par profil'
$profils = [Relecture]::Profils([IO.File]::ReadAllText((Join-Path $connecteur 'profiles.xml')))
Assert ($profils.Count -eq 2 -and $profils[0].ProfileName -ceq 'Profil "é" & <1>' -and $profils[0].ConfigFileName -ceq 'options.xml') 'profiles.xml relu'
Assert ([Guid]::Parse($profils[0].DataDirectoryName) -and $fichier.Contains($profils[0].DataDirectoryName)) 'dossier du profil'

function New-Essai([string]$Genre, [string]$Nom, [string]$Fin, [bool]$Lecture) {
    $a = New-Association (New-Object PSObject -Property @{ Adresse = "$base$Fin/"; Nom = $Nom; Personnel = ($Fin -eq 'personal'); LectureSeule = $Lecture }) $Genre
    $a.EntryId = "E-$Genre-$Fin"; $a.StoreId = 'S1'
    return $a
}
$associations = @((New-Essai 'evenements' 'Agenda <a> & "b"' 'personal' $false), (New-Essai 'taches' 'Agenda' 'personal' $false), (New-Essai 'contacts' 'Carnet' 'personal' $false),
    (New-Essai 'evenements' 'Zoé' 'zoe' $true))
Assert ((Save-Synchronisations $fichier $associations 'jean@exemple.fr' $secret 0) -eq 4) 'quatre ajouts'
$octets = [IO.File]::ReadAllBytes($fichier)
Assert ($octets[0] -eq 0x3C) 'UTF-8 sans marque d''ordre'
try { $relues = [Relecture]::Options([IO.File]::ReadAllText($fichier)) } catch { throw $_.Exception.GetBaseException() }
Assert ($relues.Count -eq 4) 'options.xml relu par XmlSerializer'
$agenda, $taches, $carnet, $partage = $relues
Assert ($agenda.Name -ceq 'Agenda <a> & "b" - agenda' -and $agenda.CalenderUrl -ceq "${base}personal/" -and $agenda.UserName -ceq 'jean@exemple.fr') 'agenda'
Assert ($agenda.SynchronizationMode -eq 'MergeInBothDirections' -and $agenda.ConflictResolution -eq 'Automatic' -and $agenda.EnableChangeTriggeredSynchronization) 'deux sens'
Assert ($agenda.IgnoreSynchronizationTimeRange -and -not $agenda.UseAccountPassword -and $agenda.ForceBasicAuthentication -and $agenda.ProxyOptions.ProxyUseDefault) 'réglages de connexion'
Assert ($agenda.MappingConfiguration -is [EventMappingConfiguration] -and $agenda.MappingConfiguration.UseGlobalAppointmentID -and -not $agenda.MappingConfiguration.ScheduleAgentClient) 'agenda : profil Sogo'
Assert ($taches.MappingConfiguration -is [TaskMappingConfiguration] -and $taches.OutlookFolderEntryId -ceq 'E-taches-personal') 'tâches'
Assert ($carnet.MappingConfiguration -is [ContactMappingConfiguration] -and $carnet.MappingConfiguration.MapDistributionLists) 'contacts'
Assert ($partage.SynchronizationMode -eq 'ReplicateServerIntoOutlook' -and -not $partage.EnableChangeTriggeredSynchronization) 'lecture seule'
Assert ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($agenda.ProtectedPassword)) -ceq (ConvertFrom-Secret $secret)) 'mot de passe en UTF-16'
Assert (@($relues | ForEach-Object { $_.Id } | Select-Object -Unique).Count -eq 4) 'identifiants distincts'

# --- Deuxième passage : rien n'est doublé, ce que l'utilisateur a réglé reste ---
$document = Read-Tableau $fichier 'ArrayOfOptions'
$document.SelectSingleNode('/ArrayOfOptions/Options[1]/SynchronizationIntervalInMinutes').InnerText = '60'
$etranger = $document.DocumentElement.AppendChild($document.CreateElement('Options'))
Add-Champs $etranger @(@('Name', 'Autre serveur'), @('CalenderUrl', 'https://autre.exemple/'))
Write-Tableau $document $fichier
$nouveau = New-Object Security.SecureString
foreach ($c in 'nouveau'.ToCharArray()) { $nouveau.AppendChar($c) }
$associations[0].EntryId = 'E-neuf'
Assert ((Save-Synchronisations $fichier $associations 'jean@exemple.fr' $nouveau 90) -eq 0) 'aucun ajout'
$encore = [Relecture]::Options([IO.File]::ReadAllText($fichier))
Assert ($encore.Count -eq 5 -and $encore[4].Name -ceq 'Autre serveur' -and -not $encore[4].ProtectedPassword) 'synchronisation étrangère intacte'
Assert ($encore[0].SynchronizationIntervalInMinutes -eq 60 -and $encore[0].OutlookFolderEntryId -ceq 'E-neuf') 'réglages gardés'
# Le connecteur garde par identifiant la liste des éléments vus : avec un autre dossier, il effacerait ceux du serveur.
Assert ($encore[0].Id -ne $agenda.Id) 'dossier changé : nouvel identifiant'
Assert ($encore[1].Id -eq $taches.Id -and $encore[2].Id -eq $carnet.Id -and $encore[3].Id -eq $partage.Id) 'dossier inchangé : même identifiant'
# Synchronisation saisie à la main : même collection écrite autrement.
Assert (Test-MemeAdresse 'https://COURRIER.exemple.fr:443/SOGo/dav/jean%40exemple.fr/Calendar/personal' "${base}personal/") 'même collection'
foreach ($autre in 'https://autre.fr/SOGo/dav/jean@exemple.fr/Calendar/personal/', "${base}zoe/", 'https://courrier.exemple.fr:8443/SOGo/dav/jean@exemple.fr/Calendar/personal/',
    'file:///SOGo/dav/jean@exemple.fr/Calendar/personal/', 'x', '') { Assert (-not (Test-MemeAdresse $autre "${base}personal/")) "autre collection : $autre" }
$document = Read-Tableau $fichier 'ArrayOfOptions'
$document.SelectSingleNode('/ArrayOfOptions/Options[1]/CalenderUrl').InnerText = 'https://courrier.exemple.fr/SOGo/dav/jean%40exemple.fr/Calendar/personal'
$document.SelectSingleNode('/ArrayOfOptions/Options[2]/CalenderUrl').InnerText = 'http://courrier.exemple.fr/SOGo/dav/jean%40exemple.fr/Calendar/personal/'
Write-Tableau $document $fichier
Assert ((Save-Synchronisations $fichier $associations 'jean@exemple.fr' $nouveau 0) -eq 0) 'saisie à la main reconnue : aucun doublon'
$manuel = [Relecture]::Options([IO.File]::ReadAllText($fichier))
Assert ($manuel[0].Id -eq $encore[0].Id -and $manuel[0].CalenderUrl -match 'jean%40') 'adresse équivalente laissée telle quelle'
Assert ($manuel[1].CalenderUrl -ceq "${base}personal/" -and $manuel[1].Id -ne $encore[1].Id) 'adresse sans TLS remplacée'
Assert ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($encore[0].ProtectedPassword)) -ceq 'nouveau') 'mot de passe remplacé'
[IO.File]::WriteAllText($fichier, 'cassé')
Assert-Refus { Save-Synchronisations $fichier $associations 'jean@exemple.fr' $secret 0 } 'laissé tel quel'
Assert ([IO.File]::ReadAllText($fichier) -ceq 'cassé') 'fichier illisible laissé en place'

# --- Dossiers d'Outlook (objets factices) ---
function New-FauxDossier([string]$Nom, [int]$Element, [int]$Nombre = 0) {
    $script:Rang++
    $sous = New-Object FauxDossiers
    $sous.Creer = { param($n, $t) New-FauxDossier $n @{ 9 = 1; 10 = 2; 13 = 3 }[$t] }
    New-Object PSObject -Property @{ Name = $Nom; EntryID = "ID$($script:Rang)"; StoreID = 'M1'; DefaultItemType = $Element; Items = (New-Object PSObject -Property @{ Count = $Nombre }); Folders = $sous }
}
$script:Rang = 0
$dossiers = @{ 9 = (New-FauxDossier 'Calendrier' 1 12); 10 = (New-FauxDossier 'Contacts' 2); 13 = (New-FauxDossier 'Tâches' 3) }
$session = New-Object PSObject -Property @{ DefaultStore = (New-Object PSObject -Property @{ StoreID = 'M1' }); Dossiers = $dossiers }
$session | Add-Member -MemberType ScriptMethod -Name GetDefaultFolder -Value { param($n) $this.Dossiers[$n] }
$session | Add-Member -MemberType ScriptMethod -Name GetFolderFromID -Value { param($e, $s) throw 'absent' }
$faux = @{ Session = $session; Compte = (New-Object PSObject -Property @{ DeliveryStore = $session.DefaultStore }) }
function Read-Accord([string]$Question) { $script:Questions++; return $false }
$script:Questions = 0
Join-Dossiers $faux $associations ''
Assert ($script:Questions -eq 1) 'question posée pour le dossier déjà rempli'
Assert ($associations[0].EntryId -cne $dossiers[9].EntryID -and $dossiers[9].Folders.Count -eq 2) 'dossier séparé et agenda partagé créés'
Assert ($associations[1].EntryId -ceq $dossiers[13].EntryID -and $associations[2].EntryId -ceq $dossiers[10].EntryID) 'dossiers par défaut'
Assert (@($associations | ForEach-Object { $_.EntryId } | Select-Object -Unique).Count -eq 4) 'un dossier par association'

# Un sous-dossier déjà rempli n'est jamais repris (son contenu serait envoyé, ou effacé par un agenda en lecture seule).
$local = $dossiers[9].Folders.Add('Fériés', 9)
$local.Items.Count = 7
$feries = New-Essai 'evenements' 'Fériés' 'feries' $true
Join-Dossiers $faux @($feries) ''
Assert ($feries.EntryId -cne $local.EntryID -and $dossiers[9].Folders[-1].Name -ceq 'Fériés (2)') 'dossier local rempli laissé de côté'
$rang = $dossiers[9].Folders.Count
Join-Dossiers $faux @($feries) ''
Assert ($dossiers[9].Folders.Count -eq $rang) 'dossier vide repris après une interruption'
function Read-Accord([string]$Question) { $script:Questions++; return $true }
$script:Questions = 0
$seul = New-Essai 'evenements' 'Agenda' 'personal' $true
Join-Dossiers $faux @($seul) ''
Assert ($script:Questions -eq 0 -and $seul.EntryId -cne $dossiers[9].EntryID) 'lecture seule : jamais le dossier par défaut'
# Dossier par défaut déjà relié à un autre serveur.
$pre = Join-Path $Travail 'pre.xml'
$document = Read-Tableau $pre 'ArrayOfOptions'
$etranger = $document.DocumentElement.AppendChild($document.CreateElement('Options'))
Add-Champs $etranger @(@('CalenderUrl', 'https://autre.exemple/'), @('OutlookFolderEntryId', $dossiers[10].EntryID))
Write-Tableau $document $pre
$carnet = New-Essai 'contacts' 'Carnet' 'personal' $false
Join-Dossiers $faux @($carnet) $pre
Assert ($carnet.EntryId -cne $dossiers[10].EntryID -and $script:Questions -eq 0) 'dossier d''un autre serveur laissé seul'

# --- Un lancement qui échoue retire d'abord les réglages temporaires du précédent ; certificats ignorés par le connecteur ---
$script:Retraits = 0; $script:Ignore = 0
function Clear-ReglagesTemporaires { $script:Retraits++ }
function Test-Administrateur { return $false }
function Get-CheminOutlook { throw 'pas d''Outlook' }
function Get-Item([string]$LiteralPath, $ErrorAction) { New-Object PSObject | Add-Member -PassThru -MemberType ScriptMethod -Name GetValue -Value { param($n, $d) $script:Ignore } }
Assert-Refus { Invoke-Configuration 'courrier.exemple.fr' 'jean@exemple.fr' } 'pas d''Outlook'
Assert ($script:Retraits -eq 1) 'réglages temporaires retirés avant tout échec'
$script:Ignore = 1
Assert-Refus { Invoke-Configuration 'courrier.exemple.fr' 'jean@exemple.fr' } 'ne pas vérifier les certificats'
Remove-Item Function:Get-Item

# --- Comptes d'Outlook ---
$comptes = @((New-Object PSObject -Property @{ SmtpAddress = 'JEAN@exemple.fr'; AccountType = 0 }))
Assert-Refus { Find-Compte (New-Object PSObject -Property @{ Accounts = $comptes }) 'jean@exemple.fr' } 'ancien compte'
$comptes += New-Object PSObject -Property @{ SmtpAddress = 'jean@exemple.fr'; AccountType = 1 }
Assert ((Find-Compte (New-Object PSObject -Property @{ Accounts = $comptes }) 'jean@exemple.fr').AccountType -eq 1) 'compte IMAP trouvé'

# --- Connecteur ---
Assert (-not (Test-Connecteur ([byte[]](1, 2, 3)))) 'empreinte fausse refusée'
Assert (-not (Test-Connecteur (New-Object byte[] $ConnecteurTaille))) 'bonne taille, contenu faux'
$faussaire = Join-Path $Travail 'faux.zip'
[IO.File]::WriteAllText($faussaire, 'x')
Assert-Refus { Get-Connecteur $faussaire 'courrier.exemple.fr' } 'empreinte différente'
if ($env:SPAMBUNTU_CONNECTEUR) {                            # archive officielle, si l'environnement de test la fournit
    $archive = [IO.File]::ReadAllBytes($env:SPAMBUNTU_CONNECTEUR)
    Assert (Test-Connecteur $archive) 'archive officielle reconnue'
    Expand-Msi $archive (Join-Path $Travail 'essai.msi')
    Assert ((Get-Item (Join-Path $Travail 'essai.msi')).Length -gt 4MB) 'installeur extrait et contrôlé'
}
"$($script:Essais) contrôles réussis"
