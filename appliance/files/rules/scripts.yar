/* Spambuntu : scripts, commandes et raccourcis. Règles originales du projet. */

private rule _script { condition: filetype == "script" or filetype == "vba" or filetype == "lnk" or filetype == "html" or filetype == "hta" or filetype == "chm" }

rule Script_Telecharge_Execute {
    meta:
        description = "Script Windows qui télécharge un fichier, l'enregistre et le lance"
        gravite = "malveillant"
        famille = "Scripts"
    strings:
        $shell1 = "WScript.Shell" nocase
        $shell2 = "Shell.Application" nocase
        $http1 = "XMLHTTP" nocase
        $http2 = "WinHttpRequest" nocase
        $save1 = "ADODB.Stream" nocase
        $save2 = "SaveToFile" nocase
        $save3 = "ScriptFullName" nocase
    condition:
        _script and any of ($shell*) and any of ($http*) and any of ($save*)
}

rule PowerShell_Telecharge_Execute {
    meta:
        description = "PowerShell qui télécharge du code et l'exécute sans l'écrire sur le disque"
        gravite = "malveillant"
        famille = "Scripts"
    strings:
        $run1 = /\biex\b/ nocase
        $run2 = "Invoke-Expression" nocase
        $run3 = "[scriptblock]::Create" nocase
        $get1 = "DownloadString" nocase
        $get2 = "DownloadData" nocase
        $get3 = "Invoke-WebRequest" nocase
        $get4 = "Invoke-RestMethod" nocase
        $get5 = /\bi(wr|rm)\s+(-uri\s+)?['"]?https?:/ nocase
        $get6 = "OpenRead(" nocase
    condition:
        _script and any of ($run*) and any of ($get*)
}

rule PowerShell_Fenetre_Cachee {
    meta:
        description = "PowerShell lancé avec une fenêtre cachée et une commande encodée ou sans contrôle"
        gravite = "malveillant"
        famille = "Scripts"
    strings:
        $ps = /\b(powershell|pwsh)(\.exe)?\b/ nocase
        $o1 = /-w(in|indowstyle)?\s+h(idden)?/ nocase
        $o2 = /-e(nc|ncodedcommand|c)?\s+[A-Za-z0-9+\/=]{40}/ nocase
        $o3 = /-nop(rofile)?\b/ nocase
        $o4 = /-ex(ec|ecutionpolicy)?\s+(bypass|unrestricted)/ nocase
        $o5 = /-noni(nteractive)?\b/ nocase
    condition:
        _script and $ps and ($o2 or 2 of ($o*))
}

rule PowerShell_Contourne_AMSI {
    meta:
        description = "PowerShell qui désactive l'inspection antivirus de Windows (AMSI)"
        gravite = "malveillant"
        famille = "Scripts"
    strings:
        $a1 = "AmsiUtils" nocase
        $a2 = "amsiInitFailed" nocase
        $a3 = "AmsiScanBuffer" nocase
        $a4 = "amsiContext" nocase
        $b1 = "SetValue" nocase
        $b2 = "GetProcAddress" nocase
        $b3 = "VirtualProtect" nocase
        $b4 = "NonPublic,Static" nocase
    condition:
        any of ($a*) and any of ($b*)
}

rule PowerShell_Charge_Memoire {
    meta:
        description = "PowerShell qui charge un programme encodé directement en mémoire"
        gravite = "malveillant"
        famille = "Scripts"
    strings:
        $load1 = /Reflection\.Assembly\]?::Load\s*\(/ nocase
        $load2 = "GetDelegateForFunctionPointer" nocase
        $load3 = "VirtualAlloc" nocase
        $data1 = "FromBase64String" nocase
        $data2 = "GzipStream" nocase
        $data3 = "DeflateStream" nocase
        $data4 = "DownloadData" nocase
        $data5 = /-bxor/ nocase
    condition:
        _script and any of ($load*) and any of ($data*)
}

rule Script_Desactive_Defenses {
    meta:
        description = "Script qui désactive Microsoft Defender ou s'en fait exclure"
        gravite = "malveillant"
        famille = "Scripts"
    strings:
        $a1 = /Set-MpPreference\s[^\n]{0,200}-Disable\w+\s+(\$true|1)/ nocase
        $a2 = /Add-MpPreference\s+-Exclusion(Path|Process|Extension)/ nocase
        $a3 = /reg(\.exe)?\s+add\s[^\n]{0,200}DisableAntiSpyware/ nocase
        $a4 = /sc(\.exe)?\s+(stop|delete)\s+WinDefend/ nocase
    condition:
        _script and any of them
}

rule Rancongiciel_Supprime_Sauvegardes {
    meta:
        description = "Commandes d'effacement des sauvegardes, typiques d'un rançongiciel"
        gravite = "malveillant"
        famille = "Scripts"
    strings:
        $a1 = /vssadmin(\.exe)?\s+(delete\s+shadows|resize\s+shadowstorage)/ nocase
        $a2 = /wmic(\.exe)?\s+shadowcopy\s+delete/ nocase
        $a3 = /bcdedit(\.exe)?\s[^\n]{0,60}recoveryenabled\s+no/ nocase
        $a4 = /wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup)/ nocase
    condition:
        filetype != "text" and any of them
}

rule Script_Persistance {
    meta:
        description = "Script qui s'installe pour être relancé à chaque démarrage"
        gravite = "suspect"
        famille = "Scripts"
    strings:
        $a1 = /schtasks(\.exe)?\s+\/create/ nocase
        $a2 = "CurrentVersion\\Run" nocase
        $a3 = "Register-ScheduledTask" nocase
        $a4 = "Start Menu\\Programs\\Startup" nocase
        $b1 = "powershell" nocase
        $b2 = "wscript" nocase
        $b3 = "mshta" nocase
        $b4 = "rundll32" nocase
        $b5 = "%appdata%" nocase
        $b6 = "$env:appdata" nocase
    condition:
        _script and any of ($a*) and any of ($b*)
}

rule Script_JavaScript_Obscurci {
    meta:
        description = "JavaScript passé par un outil d'obscurcissement"
        gravite = "suspect"
        famille = "Scripts"
    strings:
        $name = /_0x[0-9a-f]{4,6}/
        $shift = /\['push'\]\(\w{1,20}\['shift'\]\(\)\)/
        $parse = /parseInt\(_0x[0-9a-f]{4,6}\(/
        $hexa = /\\x[0-9a-f]{2}\\x[0-9a-f]{2}\\x[0-9a-f]{2}\\x[0-9a-f]{2}/ nocase
    condition:
        _script and (#name > 40 or $shift or #parse > 3 or #hexa > 60)
}

rule Script_Commandes_Decoupees {
    meta:
        description = "Fichier de commandes dont les mots sont reconstruits caractère par caractère"
        gravite = "suspect"
        famille = "Scripts"
    strings:
        $slice = /%\w{1,40}:~\d{1,3},1%/
        $caret = /\w\^\w\^\w\^\w/
        $set = /set\s+"?\w{1,20}=/ nocase
    condition:
        filetype == "script" and (#slice > 12 or #caret > 8 and $set)
}

rule Script_Encode_Microsoft {
    meta:
        description = "Script encodé avec l'outil de Microsoft (VBE ou JSE) pour cacher son contenu"
        gravite = "suspect"
        famille = "Scripts"
    strings:
        $start = "#@~^"
        $end = "^#~@"
    condition:
        $start and $end
}

rule HTA_Execute_Commande {
    meta:
        description = "Application HTML (HTA) qui lance un programme"
        gravite = "malveillant"
        famille = "Scripts"
    strings:
        $hta = "<hta:application" nocase
        $run1 = "WScript.Shell" nocase
        $run2 = "powershell" nocase
        $run3 = "ShellExecute" nocase
        $run4 = "Win32_Process" nocase
        $run5 = /GetObject\s*\(\s*["']script:/ nocase
    condition:
        $hta and any of ($run*)
}

rule Voleur_Identifiants {
    meta:
        description = "Script qui lit les mots de passe enregistrés des navigateurs et les envoie"
        gravite = "malveillant"
        famille = "Scripts"
    strings:
        $a1 = "Login Data" nocase
        $a2 = "Local State" nocase
        $a3 = "CryptUnprotectData" nocase
        $a4 = "logins.json" nocase
        $a5 = "wallet.dat" nocase
        $b1 = "discord.com/api/webhooks" nocase
        $b2 = "api.telegram.org/bot" nocase
        $b3 = "smtp" nocase
        $b4 = "ftp" nocase
    condition:
        _script and 2 of ($a*) and any of ($b*)
}

rule Raccourci_Interpreteur {
    meta:
        description = "Raccourci Windows qui lance un interpréteur de commandes avec une charge cachée"
        gravite = "malveillant"
        famille = "Raccourcis"
    strings:
        $t1 = /\b(powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|forfiles|conhost)(\.exe)?\b/ nocase
        $t2 = /\bcmd(\.exe)?\b/ nocase
        $c1 = /https?:\/\// nocase
        $c2 = /-(e|enc|encodedcommand|w|windowstyle|nop|ex|ep)\s/ nocase
        $c3 = /\/[ckv]\s/ nocase
        $c4 = /\\\\[\w.-]+(@\w+)?\\/
        $c5 = "javascript:" nocase
        $c6 = /findstr|\bfor\s+\/f|copy\s+\/b|\bcurl\b/ nocase
    condition:
        filetype == "lnk" and filename != "" and (($t1 and any of ($c*)) or ($t2 and $c3 and ($c1 or $c4 or $c6)))
}

rule Raccourci_Volumineux {
    meta:
        description = "Raccourci Windows anormalement gros : un fichier y est probablement caché"
        gravite = "suspect"
        famille = "Raccourcis"
    condition:
        uint32(0) == 0x0000004C and uint32(4) == 0x00021401 and filesize > 100KB
}

rule Raccourci_Internet_Distant {
    meta:
        description = "Raccourci Internet qui ouvre un fichier d'un serveur distant en évitant l'avertissement de Windows"
        gravite = "malveillant"
        famille = "Raccourcis"
    strings:
        $head = "[InternetShortcut]" nocase
        $url1 = /URL\s*=\s*file:\/\/[^\/\\]/ nocase
        $url2 = /URL\s*=\s*(file:)?[\\\/]{2,5}[\w.-]+(@(ssl|\d+))?[\\\/]/ nocase
        $url3 = /URL\s*=\s*(mhtml|search-ms|ms-\w+|\w+script):/ nocase
    condition:
        $head and any of ($url*)
}

rule Raccourci_Partage_WebDAV {
    meta:
        description = "Commande qui lance un fichier depuis un partage WebDAV sur Internet"
        gravite = "malveillant"
        famille = "Raccourcis"
    strings:
        $dav1 = /\\\\[\w.-]{4,100}@(ssl|80|443|\d{2,5})\\/ nocase
        $dav2 = "\\DavWWWRoot\\" nocase
    condition:
        _script and any of them
}
