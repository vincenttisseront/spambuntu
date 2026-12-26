<#
.SYNOPSIS
Prépare Outlook classique (Windows) pour une messagerie Spambuntu : courrier, agendas, contacts et tâches.

.DESCRIPTION
1. Installe le connecteur libre Outlook CalDav Synchronizer (AGPL), après contrôle de son empreinte SHA-256 et de sa signature.
2. Aide à ajouter le compte de courrier : Outlook lit les réglages publiés par le serveur (Autodiscover).
3. Relie les agendas, les carnets et les tâches du serveur aux dossiers d'Outlook.

Relancer l'outil est sans danger : il complète ce qui manque et remplace le mot de passe enregistré.

Le script est le même sur tous les serveurs. Le nom du serveur vient de « reglages.json », à côté de lui, ou de -Serveur : c'est
une donnée, contrôlée puis utilisée telle quelle, jamais exécutée. Le mot de passe est demandé à l'écran, jamais en paramètre ;
il n'est écrit que chiffré par Windows (DPAPI) pour la session de l'utilisateur, au format du connecteur.

.PARAMETER Serveur
Nom du serveur de messagerie (par défaut : celui de reglages.json).

.PARAMETER Adresse
Adresse de courrier de l'utilisateur (demandée si elle est absente).

.PARAMETER Connecteur
Chemin du fichier OutlookCalDavSynchronizer-4.7.1.zip, pour un poste sans accès à internet ni au serveur.

.PARAMETER InstallerSeulement
Installe seulement le connecteur, sans question : pour un déploiement par l'administrateur (stratégie de groupe, Intune).

.PARAMETER ConfigurerSeulement
Configure Outlook dans la session de l'utilisateur, sans rien installer.

.PARAMETER Verifier
Affiche l'état du poste et du serveur, sans rien modifier.

.PARAMETER HistoriqueJours
Nombre de jours passés à synchroniser dans les agendas (0 : tout, valeur par défaut).

.PARAMETER SansReglageTemporaire
N'écrit pas les deux réglages Microsoft posés dans le registre le temps d'ajouter le compte (voir docs/outlook.md).

.EXAMPLE
powershell -ExecutionPolicy Bypass -File Spambuntu-Outlook.ps1

.EXAMPLE
powershell -ExecutionPolicy Bypass -File Spambuntu-Outlook.ps1 -InstallerSeulement
#>
[CmdletBinding()]
param(
    [string]$Serveur = '',
    [string]$Adresse = '',
    [string]$Connecteur = '',
    [switch]$InstallerSeulement,
    [switch]$ConfigurerSeulement,
    [switch]$Verifier,
    [ValidateRange(0, 36500)][int]$HistoriqueJours = 0,
    [switch]$SansReglageTemporaire
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# --- Connecteur : version et empreintes figées (mêmes valeurs dans spambuntu_boxes_clients.py) ---
$ConnecteurVersion = '4.7.1'
$ConnecteurFichier = 'OutlookCalDavSynchronizer-4.7.1.zip'
$ConnecteurTaille = 4169589
$ConnecteurSha256 = '46ae790a0518936ad1e58d3c6723f53497136d35e88b1af56c1dfe299686846c'
$ConnecteurAdresse = 'https://github.com/aluxnimm/outlookcaldavsynchronizer/releases/download/v4.7.1/OutlookCalDavSynchronizer-4.7.1.zip'
$MsiNom = 'CalDavSynchronizer.Setup.msi'
$MsiSha256 = '9624d688c832286683d40bf7b946c9c18228be2ac0d89c8772a20e91520f0fda'
$MsiSignataire = 'CN=Generalize-IT Solutions OG'

$ReponseMax = 8MB
$NomComplet = '\A(?=.{4,253}\z)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\z'
$AdresseCourrier = '\A[a-z0-9_][a-z0-9_.-]{0,63}@(?=.{4,253}\z)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\z'
$Segment = '\A[A-Za-z0-9_][A-Za-z0-9._%@-]{0,199}\z'
$MarqueTemporaire = 'HKCU:\Software\Spambuntu\Outlook'

# Dossiers et éléments d'Outlook (olDefaultFolders, olItemType)
$Genres = @{
    evenements = @{ Dossier = 9; Element = 1; Type = 'EventMappingConfiguration'; Libelle = 'agenda' }
    contacts   = @{ Dossier = 10; Element = 2; Type = 'ContactMappingConfiguration'; Libelle = 'contacts' }
    taches     = @{ Dossier = 13; Element = 3; Type = 'TaskMappingConfiguration'; Libelle = 'tâches' }
}

# ---------------------------------------------------------------------------------------------------------------- affichage

function Write-Etape([string]$Texte) { Write-Host ''; Write-Host $Texte -ForegroundColor Cyan; Write-Trace $Texte }
function Write-Info([string]$Texte) { Write-Host "  $Texte"; Write-Trace $Texte }
function Write-Attention([string]$Texte) { Write-Host "  $Texte" -ForegroundColor Yellow; Write-Trace "ATTENTION $Texte" }

function Write-Trace([string]$Texte) {
    # Journal du poste : nos messages seulement. Aucun mot de passe n'arrive jamais ici.
    try {
        $dossier = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Spambuntu'
        if (-not (Test-Path -LiteralPath $dossier)) { [void](New-Item -ItemType Directory -Path $dossier) }
        $ligne = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') + ' ' + ($Texte -replace '[\x00-\x1f]', ' ')
        [IO.File]::AppendAllText((Join-Path $dossier 'outlook.log'), $ligne + "`r`n")
    } catch { Write-Verbose 'Journal indisponible' }
}

function Read-Accord([string]$Question) {
    do { $reponse = (Read-Host "  $Question (o/n)").Trim().ToLowerInvariant() } until ($reponse -in 'o', 'oui', 'n', 'non')
    return $reponse.StartsWith('o')
}

# ---------------------------------------------------------------------------------------------------------------- contrôles

function Get-NomServeur([string]$Valeur, [string]$Dossier) {
    # Nom du serveur : paramètre, sinon fichier de réglages. Tout ce qui n'est pas un nom d'hôte complet est refusé.
    if (-not $Valeur) {
        $fichier = Join-Path $Dossier 'reglages.json'
        if (-not (Test-Path -LiteralPath $fichier)) { throw "Fichier reglages.json introuvable : extrayez toute l'archive, ou indiquez -Serveur." }
        if ((Get-Item -LiteralPath $fichier).Length -gt 4096) { throw 'Fichier reglages.json refusé : trop long.' }
        try { $donnees = [IO.File]::ReadAllText($fichier) | ConvertFrom-Json } catch { throw 'Fichier reglages.json illisible.' }
        if ($null -eq $donnees -or $donnees -isnot [Management.Automation.PSCustomObject] -or -not $donnees.PSObject.Properties['serveur']) {
            throw 'Fichier reglages.json illisible.'
        }
        if ($donnees.serveur -isnot [string]) { throw 'Nom de serveur refusé.' }
        $Valeur = $donnees.serveur
    }
    $nom = $Valeur.ToLowerInvariant()
    if ($nom -cnotmatch $NomComplet) { throw 'Nom de serveur refusé : un nom complet est attendu, par exemple courrier.exemple.fr.' }
    return $nom
}

function Test-Adresse([string]$Valeur) { return $Valeur -cmatch $AdresseCourrier }

function Get-Empreinte([byte[]]$Donnees) {
    $calcul = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($calcul.ComputeHash($Donnees)) -replace '-', '').ToLowerInvariant() } finally { $calcul.Dispose() }
}

function Test-Connecteur([byte[]]$Donnees) {
    return $null -ne $Donnees -and $Donnees.Length -eq $ConnecteurTaille -and (Get-Empreinte $Donnees) -ceq $ConnecteurSha256
}

function ConvertFrom-Secret([Security.SecureString]$Secret) {
    $pointeur = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secret)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointeur) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointeur) }
}

# ---------------------------------------------------------------------------------------------------------------- réseau

function Read-Flux($Flux, [int]$Maximum) {
    $memoire = New-Object IO.MemoryStream
    $tampon = New-Object byte[] 65536
    while (($lus = $Flux.Read($tampon, 0, $tampon.Length)) -gt 0) {
        if ($memoire.Length + $lus -gt $Maximum) { throw 'Réponse du serveur trop longue.' }
        $memoire.Write($tampon, 0, $lus)
    }
    return , $memoire.ToArray()
}

function Get-Fichier([string]$Adresse, [int]$Maximum) {
    $demande = [Net.HttpWebRequest]::Create($Adresse)
    $demande.Timeout = 30000
    $demande.ReadWriteTimeout = 60000
    $demande.UserAgent = 'Spambuntu-Outlook'
    $reponse = $demande.GetResponse()
    try {
        if ($reponse.ResponseUri.Scheme -ne 'https') { throw 'Téléchargement refusé : connexion non chiffrée.' }
        return , (Read-Flux $reponse.GetResponseStream() $Maximum)
    } finally { $reponse.Dispose() }
}

function Invoke-Dav {
    # Requête CalDAV/CardDAV authentifiée, sans suivre de redirection : le mot de passe ne va qu'au serveur choisi.
    param([string]$Adresse, [string]$Methode, [string]$Profondeur, [string]$Corps, [string]$Utilisateur, [Security.SecureString]$Secret)
    $demande = [Net.HttpWebRequest]::Create($Adresse)
    $demande.Method = $Methode
    $demande.AllowAutoRedirect = $false
    $demande.Timeout = 60000
    $demande.ReadWriteTimeout = 60000
    $demande.UserAgent = 'Spambuntu-Outlook'
    $demande.ContentType = 'application/xml; charset=utf-8'
    $demande.Headers.Add('Depth', $Profondeur)
    $demande.Headers.Add('Authorization', 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Utilisateur + ':' + (ConvertFrom-Secret $Secret))))
    try {
        $octets = [Text.Encoding]::UTF8.GetBytes($Corps)
        $demande.ContentLength = $octets.Length
        $envoi = $demande.GetRequestStream()
        try { $envoi.Write($octets, 0, $octets.Length) } finally { $envoi.Dispose() }
        $reponse = $demande.GetResponse()
    } catch [Net.WebException] {
        $erreur = $_.Exception
        if ($null -ne $erreur.Response) {
            $code = [int]$erreur.Response.StatusCode
            $erreur.Response.Dispose()
            if ($code -eq 401) { throw (New-Object UnauthorizedAccessException 'Adresse ou mot de passe refusé par le serveur.') }
            throw "Le serveur a refusé la demande (code $code)."
        }
        $cause = $erreur
        while ($null -ne $cause) {
            if ($erreur.Status -eq [Net.WebExceptionStatus]::TrustFailure -or $cause -is [Security.Authentication.AuthenticationException]) {
                throw "Le certificat du serveur n'est pas reconnu par Windows : contactez votre administrateur."
            }
            $cause = $cause.InnerException
        }
        throw "Le serveur ne répond pas ($($erreur.Status))."
    }
    try {
        if ([int]$reponse.StatusCode -ne 207) { throw "Réponse inattendue du serveur (code $([int]$reponse.StatusCode))." }
        return ConvertTo-Document (Read-Flux $reponse.GetResponseStream() $ReponseMax)
    } finally { $reponse.Dispose() }
}

function ConvertTo-Document([byte[]]$Octets) {
    # Réponse XML d'un serveur : ni DOCTYPE, ni entité, ni ressource externe.
    $reglages = New-Object Xml.XmlReaderSettings
    $reglages.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $reglages.XmlResolver = $null
    $reglages.MaxCharactersInDocument = $ReponseMax
    $flux = New-Object IO.MemoryStream (, $Octets)
    $lecteur = [Xml.XmlReader]::Create($flux, $reglages)
    try {
        $document = New-Object Xml.XmlDocument
        $document.XmlResolver = $null
        $document.Load($lecteur)
        return , $document
    } finally { $lecteur.Dispose() }
}

# ---------------------------------------------------------------------------------------------------------------- découverte

$CorpsListe = '<?xml version="1.0" encoding="utf-8"?><propfind xmlns="DAV:"><prop><resourcetype/><displayname/><owner/><current-user-privilege-set/></prop></propfind>'
$CorpsElements = '<?xml version="1.0" encoding="utf-8"?><c:calendar-query xmlns="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><prop><getetag/></prop>' +
    '<c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="{0}"/></c:comp-filter></c:filter></c:calendar-query>'

function Get-Espaces([Xml.XmlDocument]$Document) {
    $espaces = New-Object Xml.XmlNamespaceManager $Document.NameTable
    $espaces.AddNamespace('d', 'DAV:')
    $espaces.AddNamespace('cal', 'urn:ietf:params:xml:ns:caldav')
    $espaces.AddNamespace('card', 'urn:ietf:params:xml:ns:carddav')
    return , $espaces
}

function Get-NomPropre([string]$Texte, [string]$Defaut) {
    # Nom affiché dans Outlook : sans caractère de contrôle, ni séparateur de dossiers, ni marque invisible de sens d'écriture.
    $nom = ($Texte -replace '[\p{C}\\/*?"<>|:\[\]]', ' ' -replace '\s+', ' ').Trim()
    if ($nom.Length -gt 60) { $nom = $nom.Substring(0, 60).Trim() }
    if ($nom) { return $nom }
    return $Defaut
}

function Read-Collections {
    # Agendas (ou carnets) d'une réponse PROPFIND. Une adresse n'est jamais reprise telle quelle : seul le dernier élément du chemin
    # est lu, contrôlé, puis replacé sous l'adresse du compte.
    param([Xml.XmlDocument]$Document, [string]$Base, [string]$Utilisateur, [switch]$Carnets)
    $espaces = Get-Espaces $Document
    $marque = 'cal:calendar'
    if ($Carnets) { $marque = 'card:addressbook' }
    $dejaVus = @{}
    foreach ($reponse in $Document.SelectNodes('/d:multistatus/d:response', $espaces)) {
        $propriete = $reponse.SelectSingleNode("d:propstat[contains(d:status, ' 200 ')]/d:prop", $espaces)
        if ($null -eq $propriete -or $null -eq $propriete.SelectSingleNode("d:resourcetype/$marque", $espaces)) { continue }
        if ($null -ne $propriete.SelectSingleNode('d:resourcetype/card:directory', $espaces)) { continue }      # annuaire commun
        $chemin = $reponse.SelectSingleNode('d:href', $espaces)
        if ($null -eq $chemin) { continue }
        $identifiant = @($chemin.InnerText.Trim().TrimEnd('/') -split '/')[-1]
        if ($identifiant -cnotmatch $Segment -or $dejaVus.ContainsKey($identifiant)) { continue }
        $dejaVus[$identifiant] = $true
        $libelle = $propriete.SelectSingleNode('d:displayname', $espaces)
        $nom = $identifiant
        if ($null -ne $libelle) { $nom = Get-NomPropre $libelle.InnerText $identifiant }
        $proprietaire = $propriete.SelectSingleNode('d:owner/d:href', $espaces)
        $collegue = ''
        if ($null -ne $proprietaire) {
            $collegue = [Uri]::UnescapeDataString(@($proprietaire.InnerText.Trim().TrimEnd('/') -split '/')[-1]).ToLowerInvariant()
        }
        if ($collegue -eq $Utilisateur -or -not (Test-Adresse $collegue)) { $collegue = '' }
        if ($collegue) { $nom = "$nom ($collegue)" }
        $ecriture = $propriete.SelectSingleNode('d:current-user-privilege-set/d:privilege/d:write-content | d:current-user-privilege-set/d:privilege/d:write | d:current-user-privilege-set/d:privilege/d:all', $espaces)
        New-Object PSObject -Property @{
            Adresse = "$Base$identifiant/"; Nom = $nom; Personnel = ($identifiant -ceq 'personal'); LectureSeule = ($null -eq $ecriture)
        }
    }
}

function Get-Associations {
    # Ce qu'il faut relier : une ligne par dossier d'Outlook.
    param([string]$NomServeur, [string]$Utilisateur, [Security.SecureString]$Secret)
    $racine = "https://$NomServeur/SOGo/dav/$Utilisateur/"
    $acces = @{ Utilisateur = $Utilisateur; Secret = $Secret }
    $agendas = @(Read-Collections (Invoke-Dav "${racine}Calendar/" 'PROPFIND' '1' $CorpsListe @acces) "${racine}Calendar/" $Utilisateur)
    $carnets = @(Read-Collections (Invoke-Dav "${racine}Contacts/" 'PROPFIND' '1' $CorpsListe @acces) "${racine}Contacts/" $Utilisateur -Carnets)
    if (-not ($agendas | Where-Object { $_.Personnel })) { throw "Le serveur n'a renvoyé aucun agenda personnel pour cette adresse." }
    foreach ($agenda in ($agendas | Sort-Object { -not $_.Personnel }, Nom)) {
        $evenements = $true
        $taches = $agenda.Personnel
        if (-not $agenda.Personnel) {
            # Autres agendas : un dossier de tâches seulement s'il y a des tâches, un agenda sauf s'il ne contient que des tâches.
            $taches = Test-Contenu $agenda.Adresse 'VTODO' $acces
            if ($taches) { $evenements = Test-Contenu $agenda.Adresse 'VEVENT' $acces }
        }
        if ($evenements) { New-Association $agenda 'evenements' }
        if ($taches) { New-Association $agenda 'taches' }
    }
    foreach ($carnet in ($carnets | Sort-Object { -not $_.Personnel }, Nom)) { New-Association $carnet 'contacts' }
}

function Test-Contenu([string]$Adresse, [string]$Composant, [hashtable]$Acces) {
    # Un agenda partagé qui répond mal ne doit pas empêcher de relier les autres. Un mot de passe refusé, si.
    try { $document = Invoke-Dav $Adresse 'REPORT' '1' ($CorpsElements -f $Composant) @Acces }
    catch [UnauthorizedAccessException] { throw }
    catch { Write-Attention "Contenu non vérifié : $Adresse. $($_.Exception.Message)"; return $Composant -eq 'VEVENT' }
    return $null -ne $document.SelectSingleNode('/d:multistatus/d:response', (Get-Espaces $document))
}

function New-Association($Collection, [string]$Genre) {
    New-Object PSObject -Property @{
        Adresse = $Collection.Adresse; Nom = $Collection.Nom; Personnel = $Collection.Personnel; LectureSeule = $Collection.LectureSeule
        Genre = $Genre; EntryId = ''; StoreId = ''
    }
}

# ---------------------------------------------------------------------------------------------------------------- fichiers du connecteur

# Format relevé dans le code source de la version 4.7.1 (Contracts/Options.cs, DataAccess, ProfileTypes/SogoProfile) :
#   %LOCALAPPDATA%\CalDavSynchronizer\profiles.xml            un dossier par profil Outlook
#   %LOCALAPPDATA%\CalDavSynchronizer\<GUID>\options.xml      les synchronisations de ce profil
# Les deux sont des tableaux XmlSerializer, écrits en UTF-8 sous un en-tête qui annonce utf-16 : le connecteur les relit comme du texte.

function Get-DossierConnecteur {
    $cle = Get-Item -LiteralPath 'HKCU:\Software\CalDavSynchronizer' -ErrorAction SilentlyContinue
    $emplacement = 'LocalApplicationData'
    if ($null -ne $cle -and $cle.GetValue('StoreAppDataInRoamingFolder', 0) -eq 1) { $emplacement = 'ApplicationData' }
    return Join-Path ([Environment]::GetFolderPath($emplacement)) 'CalDavSynchronizer'
}

function Read-Tableau([string]$Fichier, [string]$Racine) {
    $document = New-Object Xml.XmlDocument
    $document.XmlResolver = $null
    if (Test-Path -LiteralPath $Fichier) {
        $reglages = New-Object Xml.XmlReaderSettings
        $reglages.DtdProcessing = [Xml.DtdProcessing]::Prohibit
        $lecteur = [Xml.XmlReader]::Create((New-Object IO.StringReader ([IO.File]::ReadAllText($Fichier))), $reglages)
        try { $document.Load($lecteur) } catch { throw "Fichier du connecteur illisible, laissé tel quel : $Fichier" } finally { $lecteur.Dispose() }
        if ($document.DocumentElement.LocalName -cne $Racine) { throw "Fichier du connecteur inattendu, laissé tel quel : $Fichier" }
    } else {
        $document.LoadXml("<?xml version=`"1.0`" encoding=`"utf-16`"?><$Racine xmlns:xsi=`"http://www.w3.org/2001/XMLSchema-instance`" xmlns:xsd=`"http://www.w3.org/2001/XMLSchema`" />")
    }
    return , $document
}

function Write-Tableau([Xml.XmlDocument]$Document, [string]$Fichier) {
    # Écriture dans un fichier voisin puis remplacement : une coupure ne laisse pas un fichier à moitié écrit.
    $texte = New-Object IO.StringWriter
    $Document.Save($texte)
    $temporaire = "$Fichier.spambuntu.tmp"
    [IO.File]::WriteAllText($temporaire, $texte.ToString(), (New-Object Text.UTF8Encoding $false))
    if (Test-Path -LiteralPath $Fichier) {
        $copie = "$Fichier.avant-spambuntu.bak"                 # l'original : jamais remplacé lors des lancements suivants
        if (-not (Test-Path -LiteralPath $copie)) { Copy-Item -LiteralPath $Fichier -Destination $copie }
        [IO.File]::Replace($temporaire, $Fichier, [NullString]::Value)
    } else { [IO.File]::Move($temporaire, $Fichier) }
}

function Get-FichierOptions([string]$Dossier, [string]$ProfilOutlook) {
    # Même règle que le connecteur : une entrée par profil Outlook, sans tenir compte de la casse.
    if (-not (Test-Path -LiteralPath $Dossier)) { [void](New-Item -ItemType Directory -Path $Dossier) }
    $liste = Join-Path $Dossier 'profiles.xml'
    $document = Read-Tableau $liste 'ArrayOfProfileEntry'
    $entree = $null
    foreach ($noeud in $document.DocumentElement.SelectNodes('ProfileEntry')) {
        if ([string]::Compare($noeud.GetAttribute('ProfileName'), $ProfilOutlook, [StringComparison]::OrdinalIgnoreCase) -eq 0) { $entree = $noeud; break }
    }
    if ($null -eq $entree) {
        $entree = $document.CreateElement('ProfileEntry')
        $entree.SetAttribute('ProfileName', $ProfilOutlook)
        $entree.SetAttribute('ConfigFileName', 'options.xml')
        $entree.SetAttribute('DataDirectoryName', [Guid]::NewGuid().ToString())
        [void]$document.DocumentElement.AppendChild($entree)
        Write-Tableau $document $liste
    }
    $donnees = $Dossier
    if ($entree.GetAttribute('DataDirectoryName')) { $donnees = Join-Path $Dossier $entree.GetAttribute('DataDirectoryName') }
    if (-not (Test-Path -LiteralPath $donnees)) { [void](New-Item -ItemType Directory -Path $donnees) }
    return Join-Path $donnees $entree.GetAttribute('ConfigFileName')
}

function Protect-Secret([Security.SecureString]$Secret) {
    # Options.Password : UTF-16, DPAPI de l'utilisateur, sel de 17 octets servant d'entropie, le tout en Base64.
    Add-Type -AssemblyName System.Security
    $sel = New-Object byte[] 17
    $hasard = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $hasard.GetBytes($sel) } finally { $hasard.Dispose() }
    $clair = [Text.Encoding]::Unicode.GetBytes((ConvertFrom-Secret $Secret))
    try { $chiffre = [Security.Cryptography.ProtectedData]::Protect($clair, $sel, [Security.Cryptography.DataProtectionScope]::CurrentUser) }
    finally { [Array]::Clear($clair, 0, $clair.Length) }
    return @{ Sel = [Convert]::ToBase64String($sel); Chiffre = [Convert]::ToBase64String($chiffre) }
}

function Add-Champs([Xml.XmlElement]$Parent, [object[]]$Champs) {
    foreach ($champ in $Champs) {
        $element = $Parent.OwnerDocument.CreateElement($champ[0])
        $valeur = $champ[1]
        if ($valeur -is [bool]) { $valeur = $valeur.ToString().ToLowerInvariant() }
        $element.InnerText = [string]$valeur
        [void]$Parent.AppendChild($element)
    }
}

function Set-Champ([Xml.XmlElement]$Parent, [string]$Nom, $Valeur) {
    $element = $Parent.SelectSingleNode($Nom)
    if ($null -eq $element) { Add-Champs $Parent @(, @($Nom, $Valeur)); return }
    if ($Valeur -is [bool]) { $Valeur = $Valeur.ToString().ToLowerInvariant() }
    $element.InnerText = [string]$Valeur
}

function New-Synchronisation {
    # Valeurs par défaut du profil « Sogo » du connecteur, sauf : tout l'historique, envoi immédiat des changements, 15 minutes.
    param([Xml.XmlDocument]$Document, $Association, [string]$Utilisateur, [int]$Jours)
    $xsi = 'http://www.w3.org/2001/XMLSchema-instance'
    $mode = 'MergeInBothDirections'
    if ($Association.LectureSeule) { $mode = 'ReplicateServerIntoOutlook' }
    $options = $Document.CreateElement('Options')
    Add-Champs $options @(
        @('Inactive', $false), @('Name', ('{0} - {1}' -f $Association.Nom, $Genres[$Association.Genre].Libelle)), @('Id', [Guid]::NewGuid().ToString()),
        @('OutlookFolderEntryId', $Association.EntryId), @('OutlookFolderStoreId', $Association.StoreId),
        @('IgnoreSynchronizationTimeRange', ($Jours -eq 0 -or $Association.Genre -ne 'evenements')),
        @('DaysToSynchronizeInThePast', $(if ($Jours) { $Jours } else { 365 })), @('DaysToSynchronizeInTheFuture', 730),
        @('SynchronizationMode', $mode), @('ConflictResolution', 'Automatic'), @('CalenderUrl', $Association.Adresse),
        @('EmailAddress', $Utilisateur), @('UserName', $Utilisateur), @('SynchronizationIntervalInMinutes', 15), @('UseWebDavCollectionSync', $false),
        @('Salt', ''), @('ProtectedPassword', ''), @('UseAccountPassword', $false), @('ServerAdapterType', 'Default'),
        @('CloseAfterEachRequest', $false), @('PreemptiveAuthentication', $true), @('ForceBasicAuthentication', $true),
        @('EnableChangeTriggeredSynchronization', (-not $Association.LectureSeule)), @('IsChunkedSynchronizationEnabled', $true), @('ChunkSize', 100))
    $proxy = $Document.CreateElement('ProxyOptions')
    Add-Champs $proxy @(@('ProxyUseDefault', $true), @('ProxyUseManual', $false))
    [void]$options.AppendChild($proxy)
    $correspondance = $Document.CreateElement('MappingConfiguration')
    [void]$correspondance.SetAttribute('type', $xsi, $Genres[$Association.Genre].Type)
    switch ($Association.Genre) {
        'evenements' {
            # EventTz ne sert que si UseIanaTz est vrai ; « Etc/GMT » est la valeur de repli du connecteur.
            Add-Champs $correspondance @(
                @('MapReminder', 'JustUpcoming'), @('MapSensitivityPrivateToClassConfidential', $false), @('MapClassConfidentialToSensitivityPrivate', $false),
                @('MapClassPublicToSensitivityPrivate', $false), @('MapSensitivityPublicToDefault', $false), @('MapAttendees', $true),
                @('ScheduleAgentClient', $false), @('SendNoAppointmentNotifications', $true), @('OrganizerAsDelegate', $false), @('MapBody', $true),
                @('MapRtfBodyToXAltDesc', $false), @('MapXAltDescToRtfBody', $false), @('CreateEventsInUTC', $false), @('UseIanaTz', $false),
                @('EventTz', 'Etc/GMT'), @('IncludeHistoricalData', $false), @('UseGlobalAppointmentID', $true), @('IncludeEmptyEventCategoryFilter', $false),
                @('InvertEventCategoryFilter', $false), @('IsCategoryFilterSticky', $false), @('CleanupDuplicateEvents', $false),
                @('MapCustomProperties', $false), @('MapEventColorToCategory', $false))
        }
        'contacts' {
            Add-Champs $correspondance @(
                @('MapAnniversary', $true), @('MapBirthday', $true), @('MapContactPhoto', $true), @('KeepOutlookPhoto', $false), @('KeepOutlookFileAs', $true),
                @('FixPhoneNumberFormat', $false), @('MapOutlookEmail1ToWork', $false), @('WriteImAsImpp', $false), @('DefaultImServicType', 'AIM'),
                @('MapDistributionLists', $true), @('DistributionListType', 'Sogo'))
        }
        'taches' {
            Add-Champs $correspondance @(
                @('MapReminder', 'JustUpcoming'), @('MapReminderAsDateTime', $false), @('MapPriority', $true), @('MapBody', $true), @('MapRecurringTasks', $true),
                @('MapStartAndDueAsFloating', $false), @('IsCategoryFilterSticky', $false), @('IncludeEmptyTaskCategoryFilter', $false),
                @('InvertTaskCategoryFilter', $false), @('MapCustomProperties', $false))
        }
    }
    [void]$options.AppendChild($correspondance)
    Add-Champs $options @(, @('ProfileTypeOrNull', 'Sogo'))
    return , $options
}

function Test-MemeAdresse([string]$Une, [string]$Autre) {
    # « %40 » ou « @ », barre finale, majuscules du nom d'hôte : la même collection. Une synchronisation saisie à la main doit être
    # reconnue, sinon le même agenda serait synchronisé deux fois.
    $a = $null; $b = $null
    if (-not [Uri]::TryCreate($Une, [UriKind]::Absolute, [ref]$a) -or -not [Uri]::TryCreate($Autre, [UriKind]::Absolute, [ref]$b)) { return $false }
    if ($a.Scheme -notin 'http', 'https' -or $a.Host -ne $b.Host) { return $false }
    if ($a.Port -ne $b.Port -and -not ($a.IsDefaultPort -and $b.IsDefaultPort)) { return $false }
    return [Uri]::UnescapeDataString($a.AbsolutePath).TrimEnd('/') -ceq [Uri]::UnescapeDataString($b.AbsolutePath).TrimEnd('/')
}

function Find-Synchronisation([Xml.XmlDocument]$Document, $Association) {
    foreach ($options in $Document.DocumentElement.SelectNodes('Options')) {
        $adresse = $options.SelectSingleNode('CalenderUrl')
        $correspondance = $options.SelectSingleNode('MappingConfiguration')
        if ($null -ne $adresse -and $null -ne $correspondance -and (Test-MemeAdresse $adresse.InnerText $Association.Adresse) -and
            $correspondance.GetAttribute('type', 'http://www.w3.org/2001/XMLSchema-instance') -ceq $Genres[$Association.Genre].Type) { return , $options }
    }
    return $null
}

function Save-Synchronisations {
    # Ajoute ce qui manque ; pour une synchronisation déjà là, ne change que le dossier, le mot de passe et une adresse non chiffrée.
    param([string]$Fichier, [object[]]$Associations, [string]$Utilisateur, [Security.SecureString]$Secret, [int]$Jours)
    $document = Read-Tableau $Fichier 'ArrayOfOptions'
    $ajouts = 0
    foreach ($association in $Associations) {
        $options = Find-Synchronisation $document $association
        if ($null -eq $options) {
            $options = New-Synchronisation $document $association $Utilisateur $Jours
            [void]$document.DocumentElement.AppendChild($options)
            $ajouts++
        }
        $ancienne = [string]$options.SelectSingleNode('CalenderUrl').InnerText
        $dossiers = foreach ($nom in 'OutlookFolderEntryId', 'OutlookFolderStoreId') { $noeud = $options.SelectSingleNode($nom); if ($null -ne $noeud) { $noeud.InnerText } else { '' } }
        $chiffree = $ancienne -match '\Ahttps://'
        if (-not $chiffree) { Set-Champ $options 'CalenderUrl' $association.Adresse }        # jamais de mot de passe en clair
        if (-not $chiffree -or $dossiers[0] -cne $association.EntryId -or $dossiers[1] -cne $association.StoreId) {
            # Le connecteur range sous cet identifiant la liste des éléments déjà vus. Gardée avec un autre dossier, elle lui ferait
            # croire que tout a été supprimé dans Outlook, et il viderait l'agenda du serveur. Un nouvel identifiant repart de zéro.
            Set-Champ $options 'Id' ([Guid]::NewGuid().ToString())
        }
        $protege = Protect-Secret $Secret
        Set-Champ $options 'OutlookFolderEntryId' $association.EntryId
        Set-Champ $options 'OutlookFolderStoreId' $association.StoreId
        Set-Champ $options 'UserName' $Utilisateur
        Set-Champ $options 'Salt' $protege.Sel
        Set-Champ $options 'ProtectedPassword' $protege.Chiffre
        Set-Champ $options 'UseAccountPassword' $false
    }
    Write-Tableau $document $Fichier
    return $ajouts
}

function Test-CertificatIgnore {
    # Réglage du connecteur, commun à toutes ses synchronisations : il accepte alors n'importe quel certificat.
    $cle = Get-Item -LiteralPath 'HKCU:\Software\CalDavSynchronizer' -ErrorAction SilentlyContinue
    return $null -ne $cle -and [int]$cle.GetValue('DisableCertificateValidation', 0) -ne 0
}

function Set-OptionsGenerales {
    # La version est choisie et vérifiée par cet outil : le connecteur ne propose pas de télécharger lui-même la suivante.
    $cle = 'HKCU:\Software\CalDavSynchronizer'
    if (-not (Test-Path -LiteralPath $cle)) { [void](New-Item -Path $cle -Force) }
    [void](New-ItemProperty -LiteralPath $cle -Name 'CheckForNewerVersions' -PropertyType DWord -Value 0 -Force)
    if ([Globalization.CultureInfo]::CurrentUICulture.TwoLetterISOLanguageName -eq 'fr') {
        [void](New-ItemProperty -LiteralPath $cle -Name 'CultureName' -PropertyType String -Value 'fr-FR' -Force)
    }
}

# ---------------------------------------------------------------------------------------------------------------- installation du connecteur

function Get-ValeurRegistre([string]$Cle, [string]$Nom) {
    foreach ($vue in [Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32) {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $vue)
        try {
            $ouverte = $base.OpenSubKey($Cle)
            if ($null -ne $ouverte) {
                try { $valeur = $ouverte.GetValue($Nom) } finally { $ouverte.Dispose() }
                if ($null -ne $valeur) { return $valeur }
            }
        } finally { $base.Dispose() }
    }
    return $null
}

function Get-VersionConnecteur {
    # Version installée d'après la liste des programmes de Windows, pour la machine ou pour l'utilisateur.
    $racines = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall'
    foreach ($racine in $racines) {
        foreach ($cle in @(Get-ChildItem -LiteralPath $racine -ErrorAction SilentlyContinue)) {
            $version = $null
            if ($cle.GetValue('DisplayName') -eq 'CalDavSynchronizer' -and [Version]::TryParse([string]$cle.GetValue('DisplayVersion'), [ref]$version)) { return $version }
        }
    }
    return $null
}

function Get-Manques {
    # Prérequis inscrits dans l'installeur du connecteur : .NET Framework 4.8 et l'exécution des compléments Office (VSTO).
    $net = Get-ValeurRegistre 'SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' 'Release'
    if ($null -eq $net -or [int]$net -lt 528040) { ".NET Framework 4.8 (mise à jour gratuite de Microsoft)" }
    $vsto = Get-ValeurRegistre 'SOFTWARE\Microsoft\VSTO Runtime Setup\v4R' 'Version'
    if ($null -eq $vsto) { $vsto = Get-ValeurRegistre 'SOFTWARE\Microsoft\VSTO Runtime Setup\v4' 'Version' }
    if ($null -eq $vsto) { 'Visual Studio 2010 Tools for Office Runtime (programme gratuit de Microsoft)' }
}

function Get-Connecteur([string]$Fichier, [string]$NomServeur) {
    # Archive officielle, prise dans l'ordre : fichier indiqué, fichier voisin, serveur, publication officielle. Rien n'est utilisé sans
    # l'empreinte attendue, d'où qu'il vienne.
    $voisin = Join-Path $PSScriptRoot $ConnecteurFichier
    if (-not $Fichier -and (Test-Path -LiteralPath $voisin)) { $Fichier = $voisin }
    if ($Fichier) {
        if ((Get-Item -LiteralPath $Fichier).Length -eq $ConnecteurTaille) { $donnees = [IO.File]::ReadAllBytes((Get-Item -LiteralPath $Fichier).FullName) } else { $donnees = $null }
        if (Test-Connecteur $donnees) { return , $donnees }
        throw "Fichier refusé : $Fichier n'est pas l'archive officielle $ConnecteurFichier (empreinte différente)."
    }
    foreach ($source in "https://$NomServeur/outlook/$ConnecteurFichier", $ConnecteurAdresse) {
        try { $donnees = Get-Fichier $source $ConnecteurTaille } catch { Write-Trace "Téléchargement impossible : $source"; continue }
        if (Test-Connecteur $donnees) { return , $donnees }
        Write-Attention "Fichier écarté, empreinte différente : $source"
    }
    throw "Connecteur introuvable. Téléchargez $ConnecteurFichier depuis $ConnecteurAdresse, posez-le à côté de ce script, puis relancez."
}

function Test-Administrateur {
    $identite = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal $identite).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Expand-Msi([byte[]]$Archive, [string]$Destination) {
    Add-Type -AssemblyName System.IO.Compression
    $zip = New-Object IO.Compression.ZipArchive (New-Object IO.MemoryStream (, $Archive)), ([IO.Compression.ZipArchiveMode]::Read)
    try {
        $entree = $zip.GetEntry($MsiNom)
        if ($null -eq $entree) { throw "Archive inattendue : $MsiNom n'y est pas." }
        $flux = $entree.Open()
        try { $donnees = Read-Flux $flux 32MB } finally { $flux.Dispose() }
    } finally { $zip.Dispose() }
    if ((Get-Empreinte $donnees) -cne $MsiSha256) { throw "Installeur refusé : empreinte différente." }
    [IO.File]::WriteAllBytes($Destination, $donnees)
}

function Install-Connecteur([byte[]]$Archive) {
    # Le fichier reste ouvert en lecture partagée, de son contrôle à la fin de l'installation : personne ne peut l'échanger entre-temps.
    $dossier = Join-Path ([IO.Path]::GetTempPath()) ('spambuntu-' + [Guid]::NewGuid().ToString('N'))
    [void](New-Item -ItemType Directory -Path $dossier)
    $verrou = $null
    try {
        $msi = Join-Path $dossier $MsiNom
        Expand-Msi $Archive $msi
        $verrou = New-Object IO.FileStream $msi, ([IO.FileMode]::Open), ([IO.FileAccess]::Read), ([IO.FileShare]::Read)
        if ((Get-Empreinte (Read-Flux $verrou 32MB)) -cne $MsiSha256) { throw 'Installeur refusé : le fichier a changé.' }
        $signature = Get-AuthenticodeSignature -LiteralPath $msi
        if ($signature.Status -ne 'Valid' -or @($signature.SignerCertificate.Subject -split ',\s*') -cnotcontains $MsiSignataire) {
            throw "Installeur refusé : signature non valide ($($signature.Status))."
        }
        $lancement = @{ FilePath = (Join-Path ([Environment]::SystemDirectory) 'msiexec.exe'); Wait = $true; PassThru = $true
            ArgumentList = "/i `"$msi`" /qn /norestart ALLUSERS=1" }
        if (-not (Test-Administrateur)) { $lancement.Verb = 'RunAs' }
        try { $processus = Start-Process @lancement } catch { throw "Installation annulée : l'autorisation d'administrateur est nécessaire." }
        switch ($processus.ExitCode) {
            0 { }
            { $_ -in 3010, 1641 } { Write-Attention 'Windows demandera un redémarrage.' }
            1618 { throw 'Une autre installation est en cours : relancez cet outil quand elle sera finie.' }
            default { throw "L'installation du connecteur a échoué (code Windows Installer $($processus.ExitCode))." }
        }
    } finally {
        if ($null -ne $verrou) { $verrou.Dispose() }
        Remove-Item -LiteralPath $dossier -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Confirm-Connecteur([string]$Fichier, [string]$NomServeur) {
    Write-Etape 'Connecteur agendas, contacts et tâches'
    $installee = Get-VersionConnecteur
    if ($null -ne $installee -and $installee -ge [Version]$ConnecteurVersion) { Write-Info "Déjà installé (version $installee)."; return }
    $manques = @(Get-Manques)
    if ($manques.Count) { throw "Il manque sur ce poste : $($manques -join ' ; '). Installez, puis relancez cet outil." }
    if (@(Get-Process -Name OUTLOOK -ErrorAction SilentlyContinue).Count -and -not $InstallerSeulement) { Close-Outlook }
    $archive = Get-Connecteur $Fichier $NomServeur
    Write-Info "Empreinte vérifiée. Installation de la version $ConnecteurVersion..."
    Install-Connecteur $archive
    Write-Info 'Connecteur installé.'
}

# ---------------------------------------------------------------------------------------------------------------- Outlook

function Get-CheminOutlook {
    $chemin = Get-ValeurRegistre 'SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\OUTLOOK.EXE' ''
    if ($chemin) { $chemin = ([string]$chemin).Trim('"') }
    if (-not $chemin -or -not (Test-Path -LiteralPath $chemin)) {
        throw "Outlook classique n'est pas installé sur ce poste. Le « nouvel Outlook » n'accepte pas les compléments : il ne convient pas."
    }
    return $chemin
}

function Get-BranchesOutlook([string]$Chemin) {
    # « 16.0 » pour Outlook 2016, 2019, 2021, 2024 et Microsoft 365.
    $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($Chemin).FileMajorPart
    if ($version -lt 15) { throw "Outlook $version est trop ancien : Outlook 2013 ou plus récent est nécessaire." }
    return "HKCU:\Software\Microsoft\Office\$version.0\Outlook"
}

function Close-Outlook {
    if (-not @(Get-Process -Name OUTLOOK -ErrorAction SilentlyContinue).Count) { return }
    Write-Attention 'Outlook doit être fermé : terminez vos messages en cours.'
    [void](Read-Host '  Appuyez sur Entrée pour fermer Outlook')
    try {
        $application = New-Object -ComObject Outlook.Application
        $application.Quit()
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($application)
    } catch { Write-Trace 'Fermeture par Outlook impossible' }
    $application = $null
    [GC]::Collect(); [GC]::WaitForPendingFinalizers()
    for ($i = 0; $i -lt 60; $i++) {
        if (-not @(Get-Process -Name OUTLOOK -ErrorAction SilentlyContinue).Count) { return }
        Start-Sleep -Seconds 1
    }
    while (@(Get-Process -Name OUTLOOK -ErrorAction SilentlyContinue).Count) { [void](Read-Host '  Outlook est encore ouvert. Fermez-le, puis appuyez sur Entrée') }
}

function Clear-ReglagesTemporaires {
    # Retire ce que cet outil a posé, y compris lors d'un lancement précédent interrompu. Ne touche à aucune valeur préexistante.
    $marque = Get-Item -LiteralPath $MarqueTemporaire -ErrorAction SilentlyContinue
    if ($null -eq $marque) { return }
    foreach ($ligne in @($marque.GetValue('Temporaires', @()))) {
        $cle, $nom = $ligne -split '\|', 2
        if ($cle -cmatch '\AHKCU:\\Software\\Microsoft\\Office\\1\d\.0\\Outlook\\(AutoDiscover|setup)\z') {
            Remove-ItemProperty -LiteralPath $cle -Name $nom -ErrorAction SilentlyContinue
        }
    }
    Remove-ItemProperty -LiteralPath $MarqueTemporaire -Name 'Temporaires' -ErrorAction SilentlyContinue
}

function Set-ReglagesTemporaires([string]$Branche) {
    # Deux réglages documentés par Microsoft, posés le temps d'ajouter le compte. Sans eux, Outlook interroge d'abord Microsoft 365 et
    # son assistant simplifié peut ignorer les réglages publiés par un autre serveur.
    $poses = @()
    foreach ($reglage in @("$Branche\AutoDiscover", 'ExcludeExplicitO365Endpoint'), @("$Branche\setup", 'DisableOffice365SimplifiedAccountCreation')) {
        $cle, $nom = $reglage
        if (-not (Test-Path -LiteralPath $cle)) { [void](New-Item -Path $cle -Force) }
        if ($null -eq (Get-Item -LiteralPath $cle).GetValue($nom)) { $poses += "$cle|$nom" }
    }
    if (-not $poses.Count) { return }
    if (-not (Test-Path -LiteralPath $MarqueTemporaire)) { [void](New-Item -Path $MarqueTemporaire -Force) }
    [void](New-ItemProperty -LiteralPath $MarqueTemporaire -Name 'Temporaires' -PropertyType MultiString -Value $poses -Force)
    foreach ($ligne in $poses) {
        $cle, $nom = $ligne -split '\|', 2
        [void](New-ItemProperty -LiteralPath $cle -Name $nom -PropertyType DWord -Value 1 -Force)
    }
}

function Find-Compte($Session, [string]$Utilisateur) {
    # Compte IMAP de cette adresse dans le profil ouvert. AccountType : 0 Exchange, 1 IMAP.
    $exchange = $false
    foreach ($compte in $Session.Accounts) {
        if ([string]$compte.SmtpAddress -ne $Utilisateur) { continue }
        if ($compte.AccountType -eq 1) { return $compte }
        $exchange = $true
    }
    if ($exchange) { throw "Ce profil Outlook contient encore l'ancien compte de $Utilisateur. Créez un profil neuf (voir LISEZMOI.txt, « Ancien serveur »), puis relancez." }
    return $null
}

function Connect-Outlook([string]$Chemin, [string]$Branche, [string]$NomServeur, [string]$Utilisateur) {
    # Ouvre Outlook et attend que le compte de courrier y soit. Retourne l'application, la session et le compte.
    Clear-ReglagesTemporaires
    $profils = @(Get-ChildItem -LiteralPath "$Branche\Profiles" -ErrorAction SilentlyContinue).Count
    if ($profils) {
        try { $acces = Get-CompteOuvert $Utilisateur }
        catch [Runtime.InteropServices.COMException] {
            throw "Outlook ne répond pas à l'outil. Lancez l'outil dans la même session, sans « Exécuter en tant qu'administrateur »."
        }
        if ($null -ne $acces.Compte) { return $acces }
        $acces = $null
        Close-Outlook
    }
    try {
        if (-not $SansReglageTemporaire) { Set-ReglagesTemporaires $Branche }
        Start-Process -FilePath $Chemin
        Write-Info "Ajoutez votre compte dans Outlook : à l'ouverture si Outlook le propose, sinon menu Fichier, « Ajouter un compte »."
        Write-Info "  Adresse : $Utilisateur"
        Write-Info "  Si Outlook demande d'autoriser $NomServeur à configurer le compte, acceptez."
        Write-Info "  Si Outlook demande les réglages : IMAP $NomServeur port 993 SSL/TLS ; SMTP $NomServeur port 465 SSL/TLS ;"
        Write-Info "  identifiant : l'adresse complète ; cochez l'authentification pour l'envoi."
        while ($true) {
            [void](Read-Host '  Quand votre courrier est affiché, appuyez sur Entrée')
            try { $acces = Get-CompteOuvert $Utilisateur }
            catch [Runtime.InteropServices.COMException] {      # une fenêtre d'Outlook attend une réponse
                Write-Attention "Outlook est occupé : terminez l'ajout du compte et fermez ses fenêtres de dialogue."
                continue
            }
            if ($null -ne $acces.Compte) { return $acces }
            Write-Attention "Le compte $Utilisateur n'est pas encore dans Outlook."
        }
    } finally { Clear-ReglagesTemporaires }
}

function Get-CompteOuvert([string]$Utilisateur) {
    $application = New-Object -ComObject Outlook.Application
    $session = $application.GetNamespace('MAPI')
    return @{ Application = $application; Session = $session; Compte = (Find-Compte $session $Utilisateur) }
}

function Get-DossierParDefaut($Session, $Magasin, [int]$Numero) {
    if ($Magasin.StoreID -eq $Session.DefaultStore.StoreID) { return $Session.GetDefaultFolder($Numero) }
    return $Magasin.GetDefaultFolder($Numero)
}

function Get-SousDossier($Parent, [string]$Nom, [int]$Numero, [int]$Element, [hashtable]$Pris) {
    # Sous-dossier vide du bon type portant ce nom, créé au besoin. Deux collections de même nom ont deux dossiers. Un dossier déjà
    # rempli n'est jamais repris : son contenu partirait sur le serveur ou, pour un agenda en lecture seule, serait effacé.
    for ($rang = 1; $rang -le 50; $rang++) {
        $candidat = $Nom
        if ($rang -gt 1) { $candidat = "$Nom ($rang)" }
        $trouve = $null
        foreach ($dossier in $Parent.Folders) { if ([string]$dossier.Name -eq $candidat) { $trouve = $dossier; break } }
        if ($null -eq $trouve) { return $Parent.Folders.Add($candidat, $Numero) }
        if ($trouve.DefaultItemType -eq $Element -and $trouve.Items.Count -eq 0 -and -not $Pris.ContainsKey([string]$trouve.EntryID)) { return $trouve }
    }
    throw "Impossible de créer le dossier « $Nom » dans Outlook."
}

function Join-Dossiers($Acces, [object[]]$Associations, [string]$FichierOptions) {
    # Donne à chaque association son dossier d'Outlook. Une association déjà enregistrée garde le sien.
    $magasin = $Acces.Compte.DeliveryStore
    if ($magasin.StoreID -ne $Acces.Session.DefaultStore.StoreID) {
        Write-Attention "Ce compte n'est pas le compte principal de ce profil Outlook : ses rappels ne s'afficheront pas. Un profil neuf l'évite."
    }
    $pris = @{}
    $document = $null
    if ($FichierOptions -and (Test-Path -LiteralPath $FichierOptions)) {
        $document = Read-Tableau $FichierOptions 'ArrayOfOptions'
        # Dossiers déjà reliés, à ce serveur ou à un autre : y relier une seconde collection mélangerait les deux.
        foreach ($noeud in $document.DocumentElement.SelectNodes('Options/OutlookFolderEntryId')) { if ($noeud.InnerText) { $pris[$noeud.InnerText] = $true } }
    }
    $restantes = @()
    foreach ($association in $Associations) {
        $connue = $null
        if ($null -ne $document) { $connue = Find-Synchronisation $document $association }
        $dossier = $null
        if ($null -ne $connue) {
            try { $dossier = $Acces.Session.GetFolderFromID($connue.SelectSingleNode('OutlookFolderEntryId').InnerText, $connue.SelectSingleNode('OutlookFolderStoreId').InnerText) }
            catch { $dossier = $null }                       # dossier supprimé depuis : on en choisit un autre
        }
        if ($null -eq $dossier) { $restantes += $association; continue }
        $association.EntryId = [string]$dossier.EntryID; $association.StoreId = [string]$dossier.StoreID
        $pris[$association.EntryId] = $true
    }
    foreach ($association in $restantes) {
        $genre = $Genres[$association.Genre]
        $defaut = Get-DossierParDefaut $Acces.Session $magasin $genre.Dossier
        $dossier = $defaut
        if (-not $association.Personnel -or $association.LectureSeule -or $pris.ContainsKey([string]$defaut.EntryID)) {
            $dossier = Get-SousDossier $defaut $association.Nom $genre.Dossier $genre.Element $pris
        } elseif ($defaut.Items.Count -gt 0) {
            # Un dossier déjà rempli serait envoyé au serveur : c'est à l'utilisateur de le dire.
            Write-Attention "Le dossier « $($defaut.Name) » d'Outlook contient déjà $($defaut.Items.Count) élément(s)."
            if (-not (Read-Accord 'Les envoyer aussi sur le serveur ? (non : un dossier séparé est créé)')) {
                $dossier = Get-SousDossier $defaut $association.Nom $genre.Dossier $genre.Element $pris
            }
        }
        $association.EntryId = [string]$dossier.EntryID; $association.StoreId = [string]$dossier.StoreID
        $pris[$association.EntryId] = $true
    }
}

# ---------------------------------------------------------------------------------------------------------------- déroulement

function Read-Identifiants([string]$NomServeur, [string]$Valeur) {
    # Trois essais : le serveur bloque un compte cinq minutes après dix échecs.
    $utilisateur = $Valeur.Trim().ToLowerInvariant()
    while (-not (Test-Adresse $utilisateur)) { $utilisateur = (Read-Host '  Votre adresse de courrier').Trim().ToLowerInvariant() }
    for ($essai = 1; $essai -le 3; $essai++) {
        $secret = Read-Host "  Mot de passe de $utilisateur" -AsSecureString
        if ($secret.Length -eq 0) { continue }
        try { return @{ Utilisateur = $utilisateur; Secret = $secret; Associations = @(Get-Associations $NomServeur $utilisateur $secret) } }
        catch [UnauthorizedAccessException] { Write-Attention $_.Exception.Message }
    }
    throw 'Mot de passe refusé trois fois. Vérifiez-le dans le webmail avant de recommencer.'
}

function Invoke-Configuration([string]$NomServeur, [string]$Valeur) {
    if (Test-Administrateur) { Write-Attention "Outil lancé en administrateur : Outlook doit l'être aussi, sinon ils ne pourront pas se parler." }
    Clear-ReglagesTemporaires                               # restes d'un lancement interrompu, même si celui-ci échoue plus loin
    if (Test-CertificatIgnore) {
        throw "Le connecteur est réglé pour ne pas vérifier les certificats : votre mot de passe pourrait être envoyé à un autre serveur. Ruban « CalDav Synchronizer », General Options : décochez « Disable Certificate Validation », puis relancez."
    }
    $chemin = Get-CheminOutlook
    $branche = Get-BranchesOutlook $chemin
    Write-Etape 'Votre compte'
    $acces = Read-Identifiants $NomServeur $Valeur
    foreach ($a in $acces.Associations) { Write-Info ('{0} ({1}{2})' -f $a.Nom, $Genres[$a.Genre].Libelle, $(if ($a.LectureSeule) { ', lecture seule' } else { '' })) }

    Write-Etape 'Compte de courrier'
    $outlook = Connect-Outlook $chemin $branche $NomServeur $acces.Utilisateur
    Write-Info 'Compte de courrier trouvé dans Outlook.'

    Write-Etape 'Agendas, contacts et tâches'
    $profil = [string]$outlook.Session.CurrentProfileName
    $dossier = Get-DossierConnecteur
    $options = Get-FichierOptions $dossier $profil
    Join-Dossiers $outlook $acces.Associations $options
    $outlook.Clear()
    Close-Outlook                                           # le connecteur ne relit ses fichiers qu'au démarrage d'Outlook
    $options = Get-FichierOptions $dossier $profil
    $ajouts = Save-Synchronisations $options $acces.Associations $acces.Utilisateur $acces.Secret $HistoriqueJours
    Set-OptionsGenerales
    Write-Info "$ajouts synchronisation(s) ajoutée(s), $($acces.Associations.Count - $ajouts) mise(s) à jour."
    Start-Process -FilePath $chemin
    Write-Etape 'Terminé'
    Write-Info 'Outlook redémarre. La première synchronisation peut durer plusieurs minutes ; elle est visible dans le ruban « CalDav Synchronizer ».'
}

function Show-Etat([string]$NomServeur) {
    Write-Etape "État du poste (rien n'est modifié)"
    Write-Info "Windows : $([Environment]::OSVersion.Version), PowerShell $($PSVersionTable.PSVersion)"
    try { $chemin = Get-CheminOutlook; Write-Info "Outlook : $([Diagnostics.FileVersionInfo]::GetVersionInfo($chemin).FileVersion)" } catch { Write-Attention $_.Exception.Message }
    $installee = Get-VersionConnecteur
    if ($null -eq $installee) { Write-Info 'Connecteur : non installé' } else { Write-Info "Connecteur : $installee" }
    foreach ($manque in @(Get-Manques)) { Write-Attention "Il manque : $manque" }
    foreach ($essai in @("https://$NomServeur/outlook/", 'page de cet outil'), @("https://$NomServeur/SOGo/", 'webmail')) {
        try { [void](Get-Fichier $essai[0] $ReponseMax); Write-Info "Serveur, $($essai[1]) : répond" }
        catch { Write-Attention "Serveur, $($essai[1]) : $($_.Exception.GetBaseException().Message)" }
    }
}

function Invoke-Principal {
    if ([Environment]::OSVersion.Platform -ne 'Win32NT') { throw 'Cet outil fonctionne sous Windows seulement.' }
    # Windows PowerShell 5.1 peut démarrer sans TLS 1.2.
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $nomServeur = Get-NomServeur $Serveur $PSScriptRoot
    Write-Host "Configuration d'Outlook pour $nomServeur"
    if ($Verifier) { Show-Etat $nomServeur; return }
    if (-not $ConfigurerSeulement) { Confirm-Connecteur $Connecteur $nomServeur }
    elseif ($null -eq (Get-VersionConnecteur)) { throw "Le connecteur n'est pas installé sur ce poste : demandez-le à votre administrateur." }
    if (-not $InstallerSeulement) { Invoke-Configuration $nomServeur $Adresse }
}

if ($MyInvocation.InvocationName -ne '.') {             # « . script » : charge les fonctions sans rien lancer (tests)
    try { Invoke-Principal; exit 0 }
    catch {
        Write-Host ''
        Write-Host "Interrompu : $($_.Exception.Message)" -ForegroundColor Red
        Write-Trace "ERREUR $($_.Exception.Message)"
        exit 1
    }
}
