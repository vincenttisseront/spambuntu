/* Spambuntu : documents piégés (macros, RTF, PDF, OneNote).
   Règles originales du projet. Variables fournies par le moteur : filetype (« vba » = code des macros décompressé et
   chaînes recollées, « pdf-js », « script », « lnk », « html », sinon le format du fichier), extension, filename. */

private rule _macro { condition: filetype == "vba" }

rule Macro_Telechargeur {
    meta:
        description = "Macro qui se lance seule, télécharge un fichier puis l'exécute"
        gravite = "malveillant"
        famille = "Macros"
    strings:
        $auto1 = /\b(auto_?open|auto_?exec|document_open|workbook_open|document_close|auto_?close)\b/ nocase
        $net1 = "URLDownloadToFile" nocase
        $net2 = "XMLHTTP" nocase
        $net3 = "WinHttp" nocase
        $net4 = "Net.WebClient" nocase
        $net5 = "bitsadmin" nocase
        $run1 = "WScript.Shell" nocase
        $run2 = "Shell.Application" nocase
        $run3 = /\bShell[ (]/ nocase
        $run4 = "ShellExecute" nocase
        $run5 = "Win32_Process" nocase
    condition:
        _macro and $auto1 and any of ($net*) and any of ($run*)
}

rule Macro_PowerShell {
    meta:
        description = "Macro qui lance PowerShell en cachant sa fenêtre ou en encodant sa commande"
        gravite = "malveillant"
        famille = "Macros"
    strings:
        $ps = /\b(powershell|pwsh)\b/ nocase
        $opt1 = /-w(indowstyle)?\s+(h|1)/ nocase
        $opt2 = /-e(nc|ncodedcommand|c)?\s+[A-Za-z0-9+\/=]{16}/ nocase
        $opt3 = "-nop" nocase
        $opt4 = /-ex(ec|ecutionpolicy)?\s+bypass/ nocase
        $opt5 = "DownloadString" nocase
        $opt6 = "FromBase64String" nocase
        $opt7 = "vbHide" nocase
    condition:
        _macro and $ps and any of ($opt*)
}

rule Macro_Injection_Memoire {
    meta:
        description = "Macro qui copie du code machine en mémoire et l'exécute"
        gravite = "malveillant"
        famille = "Macros"
    strings:
        $declare = /declare\s+(ptrsafe\s+)?function/ nocase
        $alloc1 = "VirtualAlloc" nocase
        $alloc2 = "HeapCreate" nocase
        $alloc3 = "NtAllocateVirtualMemory" nocase
        $copy1 = "RtlMoveMemory" nocase
        $copy2 = "WriteProcessMemory" nocase
        $run1 = "CreateThread" nocase
        $run2 = "CallWindowProc" nocase
        $run3 = "EnumSystemLocales" nocase
        $run4 = "CreateRemoteThread" nocase
        $run5 = "EnumDateFormats" nocase
    condition:
        _macro and $declare and any of ($alloc*) and (any of ($copy*) or any of ($run*))
}

rule Macro_Desactive_Protections {
    meta:
        description = "Macro qui désactive les avertissements de sécurité d'Office"
        gravite = "malveillant"
        famille = "Macros"
    strings:
        $write = /RegWrite|SetDWORDValue|reg\s+add/ nocase
        $key1 = "VBAWarnings" nocase
        $key2 = "AccessVBOM" nocase
        $key3 = "DisableInternetFilesInPV" nocase
        $key4 = "DisableUnsafeLocationsInPV" nocase
    condition:
        _macro and $write and any of ($key*)
}

rule Macro_Autoreplication {
    meta:
        description = "Macro qui se recopie dans d'autres documents (virus de macro)"
        gravite = "malveillant"
        famille = "Macros"
    strings:
        $components = "VBComponents" nocase
        $write1 = "AddFromString" nocase
        $write2 = "InsertLines" nocase
        $write3 = ".Import" nocase
        $write4 = "OrganizerCopy" nocase
        $target1 = "NormalTemplate" nocase
        $target2 = "ActiveDocument" nocase
        $target3 = "StartupPath" nocase
        $target4 = "XLSTART" nocase
    condition:
        _macro and $components and any of ($write*) and any of ($target*)
}

rule Macro_Obscurcie {
    meta:
        description = "Macro dont le texte est découpé ou encodé pour échapper à la lecture"
        gravite = "suspect"
        famille = "Macros"
    strings:
        $hexa = /&H[0-9A-F]{2}\b/ nocase
        $xor = /\)\s*Xor\s+/ nocase
        $reverse = "StrReverse" nocase
        $mid = /Mid\$?\([^,\n]{1,60},\s*\w{1,40}\s*,\s*[12]\)/ nocase
        $asc = /Asc[BW]?\(/ nocase
        $execute = /\b(Shell|CreateObject|CallByName|ExecuteGlobal|GetObject)\b/ nocase
        $long = /[A-Za-z0-9+\/]{600}/
    condition:
        _macro and $execute and (#hexa > 80 or $reverse or $long or ($xor and $mid) or ($mid and $asc))
}

rule Macro_Evite_Analyse {
    meta:
        description = "Macro qui vérifie si elle est observée (machine virtuelle, nom d'utilisateur, fichiers récents)"
        gravite = "suspect"
        famille = "Macros"
    strings:
        $a1 = "RecentFiles.Count" nocase
        $a2 = "Win32_ComputerSystem" nocase
        $a3 = /vbox|vmware|virtualbox|qemu/ nocase
        $a4 = "sandbox" nocase
        $a5 = "UserDomain" nocase
        $a6 = "Tasks.Exists" nocase
        $a7 = /Application\.(MouseAvailable|CanPlaySounds)/ nocase
    condition:
        _macro and 2 of them
}

rule Office_Gestionnaire_MSDT {
    meta:
        description = "Document ou page qui détourne l'outil de diagnostic de Windows (faille Follina, CVE-2022-30190)"
        gravite = "malveillant"
        famille = "Documents"
    strings:
        $msdt = "ms-msdt:" nocase
        $arg1 = "IT_BrowseForFile" nocase
        $arg2 = "IT_RebrowseForFile" nocase
        $arg3 = "PCWDiagnostic" nocase
    condition:
        $msdt and any of ($arg*)
}

rule RTF_Editeur_Equations {
    meta:
        description = "Document RTF contenant un objet de l'éditeur d'équations, visé par les failles CVE-2017-11882 et CVE-2018-0802"
        gravite = "suspect"
        famille = "Documents"
    strings:
        $data = "\\objdata"
        $name = /4\s*5\s*7\s*1\s*7\s*5\s*6\s*1\s*7\s*4\s*6\s*9\s*6\s*f\s*6\s*e\s*2\s*e\s*3\s*3/ nocase
        $clsid = "02ce020000000000c000000000000046" nocase
    condition:
        filetype == "rtf" and $data and any of ($name, $clsid)
}

rule RTF_Lien_Distant {
    meta:
        description = "Document RTF qui charge un document distant à l'ouverture (procédé de la faille CVE-2017-0199)"
        gravite = "suspect"
        famille = "Documents"
    strings:
        $data = "\\objdata"
        $link = "4f4c45324c696e6b" nocase
        $moniker = "e0c9ea79f9bace118c8200aa004ba90b" nocase
        $http = "6800740074007000" nocase
    condition:
        filetype == "rtf" and $data and ($link or $moniker) and ($http or $moniker)
}

rule RTF_Fichier_Incorpore {
    meta:
        description = "Document RTF contenant un fichier incorporé (objet Package)"
        gravite = "suspect"
        famille = "Documents"
    strings:
        $data = "\\objdata"
        $package = "5061636b61676500" nocase
    condition:
        filetype == "rtf" and all of them
}

rule OneNote_Fichier_Dangereux {
    meta:
        description = "Bloc-notes OneNote cachant un programme ou un script"
        gravite = "malveillant"
        famille = "Documents"
    strings:
        $store = { E7 16 E3 BD 65 26 11 45 A4 C4 8D 4D 0B 7A 9E AC }
        $script1 = "<hta:application" nocase
        $script2 = "WScript.Shell" nocase
        $script3 = "powershell" nocase
        $script4 = "@echo off" nocase
        $script5 = "ActiveXObject" nocase
    condition:
        filetype == "onenote" and $store and (any of ($script*) or for any i in (1..#store) : (uint16(@store[i] + 36) == 0x5A4D))
}

rule PDF_Lance_Commande {
    meta:
        description = "PDF qui lance un interpréteur de commandes"
        gravite = "malveillant"
        famille = "Documents"
    strings:
        $launch = "/Launch"
        $command = /(cmd|powershell|mshta|wscript|rundll32)(\.exe)?/ nocase
    condition:
        filetype == "pdf" and $launch and $command
}

rule PDF_JavaScript_Offensif {
    meta:
        description = "JavaScript de PDF préparant une corruption de mémoire ou l'ouverture d'un fichier caché"
        gravite = "malveillant"
        famille = "Documents"
    strings:
        $spray1 = /unescape\(\s*["']%u[0-9a-f]{4}%u[0-9a-f]{4}/ nocase
        $spray2 = "%u9090" nocase
        $call1 = "Collab.collectEmailInfo"
        $call2 = "util.printf"
        $call3 = "media.newPlayer"
        $call4 = "Collab.getIcon"
        $open = /exportDataObject\s*\(\s*\{[^}]{0,200}nLaunch\s*:\s*[12]/
    condition:
        filetype == "pdf-js" and (any of ($spray*) or 2 of ($call*) or $open)
}
