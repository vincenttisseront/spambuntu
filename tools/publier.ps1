<#
.SYNOPSIS
  Publie une version signee de Spambuntu depuis Windows, sans GitHub Actions et sans ISO.
.DESCRIPTION
  Construit et signe l'archive dans Docker avec votre cle locale, puis cree la release GitHub. Les appliances la proposent ensuite
  dans leur console, page Mises a jour. Il faut Docker Desktop, git, et un compte git autorise a pousser sur le depot.
.EXAMPLE
  .\tools\publier.ps1                       # publie la version du fichier VERSION
  .\tools\publier.ps1 -Version 0.5.0        # change VERSION, committe, pousse la branche, puis publie
  .\tools\publier.ps1 -Essai                # construit et signe sans rien envoyer
#>
param(
    [string]$Version = '',
    [string]$Key = (Join-Path $env:USERPROFILE '.spambuntu-signing\update-signing-key.pem'),
    # Autorite de certification d'un proxy d'entreprise qui inspecte le HTTPS (fichier PEM)
    [string]$CaCert = '',
    [switch]$Essai
)
$ErrorActionPreference = 'Stop'
function Fail($m) { Write-Host "ERREUR : $m" -ForegroundColor Red; exit 1 }
# Le nom ne doit pas etre << git >> : PowerShell ne distingue pas les majuscules, la fonction s'appellerait elle-meme.
function Invoke-Repo { & git.exe -C $repo @args; if ($LASTEXITCODE -ne 0) { Fail "git $($args -join ' ') a echoue." } }

$repo = Split-Path $PSScriptRoot -Parent
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Fail "Docker n'est pas installe." }
& docker info *> $null
if ($LASTEXITCODE -ne 0) { Fail "Docker Desktop ne repond pas. Demarrez-le, puis relancez." }
if (-not (Test-Path $Key)) { Fail "Cle de signature introuvable : $Key (tools/gen-signing-key.sh la cree ; -Key en indique une autre)." }
if (Invoke-Repo status --porcelain --untracked-files=no) { Fail "Des modifications ne sont pas committees." }

$file = Join-Path $repo 'VERSION'
if ($Version) {
    if ($Version -notmatch '^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$') { Fail "Version invalide : $Version (attendu 0.4.0 ou 0.4.0-rc.2)." }
    # La section << Non publie >> du CHANGELOG prend le numero de la version. ReadAllText et WriteAllText : UTF-8 sans BOM, meme sous PowerShell 5.1.
    $log = Join-Path $repo 'CHANGELOG.md'
    $text = [IO.File]::ReadAllText($log)
    if (-not $text.Contains("## [$Version]")) {
        $text = [regex]::new('(?m)^## \[Non publi.\]').Replace($text, "## [$Version] - $(Get-Date -Format 'yyyy-MM-dd')", 1)
        [IO.File]::WriteAllText($log, $text)
    }
    [IO.File]::WriteAllText($file, "$Version`n")
    Invoke-Repo add VERSION CHANGELOG.md
    if (Invoke-Repo status --porcelain --untracked-files=no) { Invoke-Repo commit -q -m "Version $Version" }
}
$current = (Get-Content $file -Raw).Trim()
$branch = (Invoke-Repo rev-parse --abbrev-ref HEAD).Trim()
$commit = (Invoke-Repo rev-parse HEAD).Trim()
if ($branch -eq 'HEAD') { Fail 'Aucune branche active : revenez sur votre branche (git switch NOM), puis relancez.' }
$keyPath = (Resolve-Path $Key).Path
$caPath = if ($CaCert) { (Resolve-Path $CaCert).Path } else { '' }
# Ce qui est signe est le commit, pas le repertoire : un fichier non committe, meme ignore par git, ne doit jamais etre publie.
$source = Join-Path $repo "dist/source-$commit.tar"
New-Item -ItemType Directory -Force (Split-Path $source) | Out-Null
Invoke-Repo -c core.autocrlf=false archive --format=tar -o $source $commit

$mounts = @('-v', "${source}:/src.tar:ro", '-v', "${keyPath}:/cle.pem:ro")
$ca = ''
if ($caPath) {
    $mounts += @('-v', "${caPath}:/usr/local/share/ca-certificates/proxy-ca.crt:ro")
    $ca = 'update-ca-certificates >/dev/null 2>&1; '
}
# PowerShell 5.1 retire les guillemets doubles de ce script : aucun texte entre guillemets doubles ne doit contenir d'espace.
$inner = @'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -q >/dev/null
apt-get install -y -q --no-install-recommends ca-certificates python3 openssl >/dev/null
__CA__
mkdir -p /work && tar -xf /src.tar -C /work && cd /work
python3 tools/publier.py --key /cle.pem ${ESSAI:+--essai}
'@.Replace('__CA__', $ca).Replace("`r", '')
$envs = @('-e', "SPAMBUNTU_COMMIT=$commit", '-e', 'GITHUB_TOKEN')
if ($Essai) { $envs += @('-e', 'ESSAI=1') }

try {
    if (-not $Essai) {
        $answer = Read-Host "Pousser la branche $branch et publier la version $current sur GitHub ? [o/N]"
        if ($answer -notmatch '^[oOyY]') { Write-Host 'Rien n''a ete publie.'; exit 0 }
        Invoke-Repo push origin "HEAD:refs/heads/$branch"
        # Jeton deja enregistre par git pour github.com : aucun nouveau jeton a creer.
        $fields = "protocol=https`nhost=github.com`n`n" | & git.exe credential fill
        $token = ($fields | Where-Object { $_ -like 'password=*' } | Select-Object -First 1) -replace '^password=', ''
        if (-not $token) { Fail "git n'a pas de jeton pour github.com : faites un premier git push, puis relancez." }
        $env:GITHUB_TOKEN = $token
    }
    & docker run --rm @mounts @envs ubuntu:24.04 bash -c $inner
    if ($LASTEXITCODE -ne 0) { Fail "la publication a echoue (voir ci-dessus)." }
} finally { Remove-Item Env:GITHUB_TOKEN, $source -ErrorAction SilentlyContinue }
