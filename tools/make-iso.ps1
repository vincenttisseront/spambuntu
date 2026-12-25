<#
.SYNOPSIS
  Construit l'ISO Spambuntu sous Windows 10/11 avec Docker Desktop (aucun outil Linux a installer).
.DESCRIPTION
  Lance Ubuntu 24.04 dans Docker, y installe xorriso & co, puis execute tools/build-iso.sh.
  Premier lancement : telecharge ~3 Go (ISO Ubuntu, mise en cache dans le dossier de sortie) ;
  prevoir ~15 Go de disque. L'image de detonation du noeud sandbox est construite au passage (5 a 10 minutes,
  puis mise en cache ; aucun privilege particulier dans Docker) et copiee a cote de l'ISO : elle sert a mettre a
  jour un worker deja installe (spambuntu-sandbox image install). Le script refuse de construire sans appliance\etc\update-pubkey.pem.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\tools\make-iso.ps1
  .\tools\make-iso.ps1 -OutDir D:\iso -CaCert C:\certs\proxy.pem
.EXAMPLE
  .\tools\make-iso.ps1 -RefreshSandboxImage      # reconstruit l'image de detonation avec les derniers paquets Ubuntu
#>
param(
    [string]$OutDir = (Join-Path (Split-Path $PSScriptRoot -Parent) 'dist'),
    # Autorite de certification d'un proxy d'entreprise qui inspecte le HTTPS (fichier PEM)
    [string]$CaCert = '',
    # ISO sans image de detonation (le noeud sandbox devra en recevoir une ensuite)
    [switch]$NoSandboxImage,
    # Oublie l'image de detonation en cache et la reconstruit
    [switch]$RefreshSandboxImage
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

# PowerShell 5.1 retire les guillemets doubles de ce script : aucun texte entre guillemets doubles ne doit contenir d'espace.
# Le depot Windows peut avoir des fins de ligne CRLF : copie de travail normalisee en LF dans le conteneur.
$inner = @'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q --no-install-recommends ca-certificates git xorriso gnupg curl dpkg-dev python3 openssl debootstrap squashfs-tools zstd >/dev/null
__CA__
mkdir -p /work && cd /src && tar --exclude=./.git --exclude=./dist --exclude=./.iso-cache -cf - . | tar -xf - -C /work
cd /work
grep -rIl $'\r' . 2>/dev/null | xargs -r sed -i 's/\r$//'
chmod +x tools/*.sh tools/*.py
mkdir -p /out/.iso-cache
if [[ -n ${REFRESH_SANDBOX_IMAGE:-} ]]; then rm -f /out/.iso-cache/sandbox-image-*.tar; fi
ISO_CACHE=/out/.iso-cache tools/build-iso.sh ${NO_SANDBOX_IMAGE:+--no-sandbox-image} --output /out/spambuntu-amd64.iso
if [[ -z ${NO_SANDBOX_IMAGE:-} ]]; then cp -f $(ls -t /out/.iso-cache/sandbox-image-*.tar | head -1) /out/spambuntu-sandbox-image.tar; fi
VERSION=$(tr -d '[:space:]' < VERSION)
mv -f /out/spambuntu-amd64.iso "/out/spambuntu-$VERSION-amd64.iso"
(cd /out && sha256sum "spambuntu-$VERSION-amd64.iso" | tee "spambuntu-$VERSION-amd64.iso.sha256")
rm -f /out/spambuntu-amd64.iso.sha256 /out/.proxy-ca.pem
'@
$envs = @()
$commit = ''                                              # la console compare ce commit a la branche suivie
try { $commit = (& git.exe -C $repo rev-parse HEAD) } catch { }
if ($commit) { $envs += @('-e', "SPAMBUNTU_COMMIT=$commit") }
if ($NoSandboxImage) { $envs += @('-e', 'NO_SANDBOX_IMAGE=1') }
if ($RefreshSandboxImage) { $envs += @('-e', 'REFRESH_SANDBOX_IMAGE=1') }
$inner = $inner.Replace('__CA__', $ca).Replace("`r", '')

Write-Host "Construction de l'ISO dans Docker (ubuntu:24.04)..." -ForegroundColor Cyan
& docker run --rm @mounts @envs ubuntu:24.04 bash -c $inner
if ($LASTEXITCODE -ne 0) { Fail "la construction a echoue (voir ci-dessus)." }
Write-Host "Termine. ISO dans : $out" -ForegroundColor Green
Get-ChildItem $out -Filter 'spambuntu-*-amd64.iso*' | Format-Table Name, Length -AutoSize
