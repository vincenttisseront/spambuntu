<#
.SYNOPSIS
  Construit l'ISO Spambuntu sous Windows 10/11 avec Docker Desktop (aucun outil Linux a installer).
.DESCRIPTION
  Lance Ubuntu dans Docker, y installe xorriso & co, puis execute tools/build-iso.sh. Deux ISO distinctes :
    Passerelle (par defaut) : base Ubuntu 24.04, passerelle antispam et sandbox -> spambuntu-X.Y.Z-amd64.iso
    Boites                  : base Ubuntu 26.04, messagerie et webmail          -> spambuntu-boites-X.Y.Z-amd64.iso
    Toutes                  : les deux, l'une apres l'autre.
  Premier lancement : telecharge ~3 Go par ISO (mise en cache dans le dossier de sortie) ;
  prevoir ~12 Go de disque par ISO. Le script refuse de construire sans appliance\etc\update-pubkey.pem.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\tools\make-iso.ps1
  .\tools\make-iso.ps1 -Edition Boites
  .\tools\make-iso.ps1 -OutDir D:\iso -CaCert C:\certs\proxy.pem
#>
param(
    [ValidateSet('Passerelle', 'Boites', 'Toutes')]
    [string]$Edition = 'Passerelle',
    [string]$OutDir = (Join-Path (Split-Path $PSScriptRoot -Parent) 'dist'),
    # Autorite de certification d'un proxy d'entreprise qui inspecte le HTTPS (fichier PEM)
    [string]$CaCert = ''
)
$ErrorActionPreference = 'Stop'
function Fail($m) { Write-Host "ERREUR : $m" -ForegroundColor Red; exit 1 }

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Fail "Docker n'est pas installe. Installez Docker Desktop puis relancez." }
& docker info *> $null
if ($LASTEXITCODE -ne 0) { Fail "Docker Desktop ne repond pas. Demarrez-le, attendez qu'il soit pret, puis relancez." }

$repo = Split-Path $PSScriptRoot -Parent
if (-not (Test-Path (Join-Path $repo 'appliance\etc\update-pubkey.pem'))) {
    Fail "appliance\etc\update-pubkey.pem est absent : generez la cle (tools/gen-signing-key.sh), commitez la cle publique, puis relancez."
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$out = (Resolve-Path $OutDir).Path

$mounts = @('-v', "${repo}:/src:ro", '-v', "${out}:/out")
$ca = ''
if ($CaCert) {
    if (-not (Test-Path $CaCert)) { Fail "CaCert introuvable : $CaCert" }
    Copy-Item $CaCert (Join-Path $out '.proxy-ca.pem') -Force
    $ca = 'cp /out/.proxy-ca.pem /usr/local/share/ca-certificates/proxy-ca.crt && update-ca-certificates >/dev/null && '
}

# Le depot Windows peut avoir des fins de ligne CRLF : copie de travail normalisee en LF dans le conteneur.
$inner = @'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q --no-install-recommends ca-certificates git xorriso gnupg curl dpkg-dev python3 openssl >/dev/null
__CA__
mkdir -p /work && cd /src && tar --exclude=./.git --exclude=./dist --exclude=./.iso-cache -cf - . | tar -xf - -C /work
cd /work
grep -rIl $'\r' . 2>/dev/null | xargs -r sed -i 's/\r$//'
chmod +x tools/*.sh tools/*.py
mkdir -p /out/.iso-cache
VERSION=$(tr -d '[:space:]' < VERSION)
NAME=__NAME__-$VERSION-amd64.iso
# Nom provisoire : une construction interrompue ne laisse pas d'ISO d'apparence complete.
ISO_CACHE=/out/.iso-cache tools/build-iso.sh --edition __EDITION__ --output /out/en-cours.iso
mv -f /out/en-cours.iso "/out/$NAME"
rm -f /out/en-cours.iso.sha256
(cd /out && sha256sum "$NAME" | tee "$NAME.sha256")
'@
$inner = $inner.Replace('__CA__', $ca).Replace("`r", '')

$builds = @(
    @{ Edition = 'passerelle'; Name = 'spambuntu'; Image = 'ubuntu:24.04' },
    @{ Edition = 'boites'; Name = 'spambuntu-boites'; Image = 'ubuntu:26.04' }
) | Where-Object { $Edition -eq 'Toutes' -or $_.Edition -eq $Edition }

foreach ($b in $builds) {
    $commands = $inner.Replace('__EDITION__', $b.Edition).Replace('__NAME__', $b.Name)
    Write-Host "Construction de l'ISO $($b.Edition) dans Docker ($($b.Image))..." -ForegroundColor Cyan
    & docker run --rm @mounts $b.Image bash -c $commands
    if ($LASTEXITCODE -ne 0) { Fail "la construction de l'ISO $($b.Edition) a echoue (voir ci-dessus)." }
}
Remove-Item (Join-Path $out '.proxy-ca.pem') -Force -ErrorAction SilentlyContinue
Write-Host "Termine. ISO dans : $out" -ForegroundColor Green
Get-ChildItem $out -Filter 'spambuntu-*-amd64.iso*' | Format-Table Name, Length -AutoSize
