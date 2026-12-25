/* Spambuntu : fichiers d'essai inoffensifs, pour vérifier la chaîne d'analyse. */

rule Essai_EICAR {
    meta:
        description = "Fichier d'essai antivirus EICAR (inoffensif)"
        gravite = "malveillant"
        famille = "Essais"
    strings:
        $eicar = "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar in (0..1024)
}

rule Essai_Spambuntu {
    meta:
        description = "Fichier d'essai de Spambuntu (inoffensif)"
        gravite = "suspect"
        famille = "Essais"
    strings:
        $essai = "SPAMBUNTU-FICHIER-D-ESSAI-YARA"
    condition:
        $essai
}
