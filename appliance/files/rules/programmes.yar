/* Spambuntu : programmes et images disque (compression, protection, injection). Règles originales du projet. */

private rule _pe { condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 }

rule Programme_Protege {
    meta:
        description = "Programme enveloppé dans un protecteur commercial, souvent détourné pour cacher un logiciel malveillant"
        gravite = "suspect"
        famille = "Programmes"
    strings:
        $s1 = ".themida" fullword
        $s2 = ".vmp0" fullword
        $s3 = ".vmp1" fullword
        $s4 = ".enigma1" fullword
        $s5 = ".aspack" fullword
        $s6 = ".MPRESS1" fullword
        $s7 = "PEC2" fullword
    condition:
        _pe and any of ($s*) in (0..4096)
}

rule Programme_Compresse_UPX {
    meta:
        description = "Programme compressé avec UPX"
        gravite = "observation"
        famille = "Programmes"
    strings:
        $a = "UPX0"
        $b = "UPX1"
    condition:
        _pe and $a in (0..4096) and $b in (0..4096)
}

rule Programme_DotNet_Obscurci {
    meta:
        description = "Programme .NET passé par un outil d'obscurcissement"
        gravite = "suspect"
        famille = "Programmes"
    strings:
        $net = "_CorExeMain"
        $o1 = "ConfusedByAttribute"
        $o2 = "ConfuserEx"
        $o3 = "SmartAssembly.Attributes"
        $o4 = "DotfuscatorAttribute"
        $o5 = ".NET Reactor"
        $o6 = "ObfuscatedByGoliath"
    condition:
        _pe and $net and any of ($o*)
}

rule Programme_AutoIt {
    meta:
        description = "Programme fabriqué avec AutoIt, souvent employé pour cacher un logiciel malveillant"
        gravite = "suspect"
        famille = "Programmes"
    strings:
        $a = "AU3!EA06"
        $b = "This is a third-party compiled AutoIt script"
    condition:
        any of them
}

rule Programme_Injection_Processus {
    meta:
        description = "Programme capable d'injecter du code dans un autre programme"
        gravite = "suspect"
        famille = "Programmes"
    strings:
        $a1 = "VirtualAllocEx" fullword
        $a2 = "WriteProcessMemory" fullword
        $a3 = "CreateRemoteThread" fullword
        $a4 = "NtUnmapViewOfSection" fullword
        $a5 = "SetThreadContext" fullword
        $a6 = "QueueUserAPC" fullword
    condition:
        _pe and $a2 and 2 of ($a1, $a3, $a4, $a5, $a6)
}

rule Archive_Auto_Extractible_Silencieuse {
    meta:
        description = "Archive auto-extractible qui lance un programme sans rien afficher"
        gravite = "suspect"
        famille = "Programmes"
    strings:
        $setup = /\nSetup=[^\r\n]{3,200}/
        $silent = /\nSilent=1/
        $seven = ";!@Install@!UTF-8!"
        $hidden = /RunProgram="(hidcon|nowait):/ nocase
    condition:
        _pe and (($setup and $silent) or ($seven and $hidden))
}

rule Image_Disque_Programme {
    meta:
        description = "Image disque contenant un programme Windows"
        gravite = "suspect"
        famille = "Programmes"
    strings:
        $dos = "This program cannot be run in DOS mode"
    condition:
        filetype == "iso" and $dos
}

rule Rancongiciel_Note {
    meta:
        description = "Note de rançon : fichiers chiffrés, paiement en cryptomonnaie"
        gravite = "suspect"
        famille = "Programmes"
    strings:
        $a1 = /(your|all) (files|documents|data) (have been|has been|are|were) encrypted/ nocase
        $a2 = /vos (fichiers|documents|donn.{1,2}es) (ont .{1,2}t.{1,2}|sont) chiffr/ nocase
        $b1 = ".onion"
        $b2 = "bitcoin" nocase
        $b3 = /decrypt(or|ion) (tool|key|id)/ nocase
        $b4 = "monero" nocase
    condition:
        any of ($a*) and 2 of ($b*)
}

rule Programme_Python_Autonome {
    meta:
        description = "Programme Python empaqueté (PyInstaller)"
        gravite = "observation"
        famille = "Programmes"
    strings:
        $a = "pyi-windows-manifest-filename"
        $b = "PYZ-00.pyz"
        $c = "_MEIPASS2"
    condition:
        uint16(0) == 0x5A4D and any of them
}
