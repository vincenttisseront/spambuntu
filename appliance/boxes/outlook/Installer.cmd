@echo off
rem Lance l'outil a cote de ce fichier. Aucun parametre n'est transmis.
cd /d "%~dp0"
if not exist "%~dp0Spambuntu-Outlook.ps1" (
  echo Extrayez toute l'archive avant d'ouvrir ce fichier.
  pause
  exit /b 1
)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0Spambuntu-Outlook.ps1"
pause
