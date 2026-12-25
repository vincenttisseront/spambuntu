#!/bin/bash
# 0.3.0 : protection d'identité (dirigeants, domaines imitateurs, homoglyphes).
# Rien à faire ici depuis la 0.4.0 : les modules Rspamd et leur chargeur sont posés par install.sh --refresh (manifest.d), exécuté
# juste avant, et post-update.sh applique ensuite la configuration. Une migration ne doit JAMAIS écrire rspamd.local.lua : rejouée
# depuis une ancienne version, elle désactiverait tous les moteurs ajoutés depuis. Le fichier reste pour garder la numérotation.
set -euo pipefail
