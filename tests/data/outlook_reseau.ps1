# Requêtes réelles de l'outil vers le serveur factice de tests/test_outlook.py.
param([string]$Outil, [string]$Hote)
$ErrorActionPreference = 'Stop'
. $Outil
$secret = New-Object Security.SecureString
foreach ($c in 'secret-de-labo'.ToCharArray()) { $secret.AppendChar($c) }
foreach ($utilisateur in 'jean@exemple.fr', 'detourne@exemple.fr', 'refuse@exemple.fr') {
    try { "$utilisateur : " + ((Get-Associations $Hote $utilisateur $secret | ForEach-Object { "$($_.Genre)=$($_.Nom)" }) -join ' ; ') }
    catch { "$utilisateur : $($_.Exception.GetType().Name) $($_.Exception.Message)" }
}
