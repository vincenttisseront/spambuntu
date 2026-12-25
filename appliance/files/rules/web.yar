/* Spambuntu : pages HTML et images SVG en pièce jointe (fichiers cachés, faux formulaires). Règles originales du projet. */

private rule _page { condition: filetype == "html" or filetype == "svg" or filetype == "mhtml" or filetype == "hta" }

rule HTML_Cache_Fichier {
    meta:
        description = "Page qui contient un programme, une archive ou une image disque encodés, à reconstituer sur le poste (HTML smuggling)"
        gravite = "malveillant"
        famille = "Pages web"
    strings:
        $data1 = /["'`,](TVqQAA|TVpQAA|TVoAAA|UEsDBB|UEsDBA|N3q8ry|UmFyIR|TVNDRg|TAAAAAEUAg)[A-Za-z0-9+\/]{40}/
        $data2 = /[\[(,\s]77,\s?90,\s?144,\s?0,\s?3,/
        $make1 = "createObjectURL" nocase
        $make2 = "msSaveOrOpenBlob" nocase
        $make3 = "new Blob" nocase
        $make4 = /\bdownload\s*=/ nocase
        $make5 = "Uint8Array" nocase
    condition:
        _page and any of ($data*) and any of ($make*)
}

rule HTML_Fabrique_Fichier {
    meta:
        description = "Page qui fabrique un fichier et déclenche son téléchargement par script"
        gravite = "suspect"
        famille = "Pages web"
    strings:
        $decode1 = "atob(" nocase
        $decode2 = "fromCharCode" nocase
        $decode3 = "charCodeAt" nocase
        $blob1 = "new Blob" nocase
        $blob2 = "createObjectURL" nocase
        $blob3 = "msSaveOrOpenBlob" nocase
        $click1 = /\.click\s*\(\s*\)/ nocase
        $click2 = /\.download\s*=/ nocase
    condition:
        _page and any of ($decode*) and any of ($blob*) and any of ($click*)
}

rule Hameconnage_Connexion_Microsoft {
    meta:
        description = "Fausse page de connexion Microsoft 365 jointe au message"
        gravite = "malveillant"
        famille = "Hameçonnage"
    strings:
        $brand1 = "aadcdn.ms" nocase
        $brand2 = "logincdn.ms" nocase
        $brand3 = "microsoftonline" nocase
        $brand4 = "microsoft_logo" nocase
        $brand5 = "Office 365" nocase
        $brand6 = "Outlook Web" nocase
        $sign1 = "Sign in" nocase
        $sign2 = "Se connecter" nocase
        $sign3 = "Enter password" nocase
        $sign4 = "Entrez le mot de passe" nocase
        $field = /type\s*=\s*\\?["']?password/ nocase
        $send1 = /fetch\s*\(/ nocase
        $send2 = "XMLHttpRequest" nocase
        $send3 = /\$\.(ajax|post)/ nocase
        $send4 = /action\s*=\s*\\?["']?https?:/ nocase
        $send5 = "sendBeacon" nocase
    condition:
        _page and any of ($brand*) and any of ($sign*) and $field and any of ($send*)
}

rule Hameconnage_Document_Partage {
    meta:
        description = "Page jointe qui réclame un mot de passe pour ouvrir un document partagé (DocuSign, Adobe, DHL, WeTransfer…)"
        gravite = "malveillant"
        famille = "Hameçonnage"
    strings:
        $brand = /docusign|adobe (pdf|acrobat|reader|document)|wetransfer|dropbox|sharepoint|onedrive|\bdhl\b|fedex|chronopost|colissimo|webmail|roundcube|zimbra/ nocase
        $field = /type\s*=\s*\\?["']?password/ nocase
        $send1 = /action\s*=\s*\\?["']?https?:/ nocase
        $send2 = /(fetch|open|ajax|post)\s*\([^)]{0,200}https?:/ nocase
        $send3 = "api.telegram.org/bot" nocase
    condition:
        _page and $brand and $field and any of ($send*)
}

rule Hameconnage_Telegram {
    meta:
        description = "Page qui envoie les identifiants saisis à un robot Telegram"
        gravite = "malveillant"
        famille = "Hameçonnage"
    strings:
        $bot = "api.telegram.org/bot" nocase
        $send = "sendMessage" nocase
        $chat = "chat_id" nocase
        $field = /password|mot de passe|passwd/ nocase
    condition:
        _page and $bot and ($send or $chat) and $field
}

rule HTML_Contenu_Encode {
    meta:
        description = "Page dont le vrai contenu est encodé et n'apparaît qu'à l'ouverture"
        gravite = "suspect"
        famille = "Pages web"
    strings:
        $a1 = /document\.write(ln)?\s*\(\s*(unescape|decodeURIComponent|atob)\s*\(/ nocase
        $a2 = /(innerHTML|srcdoc)\s*=\s*(unescape|decodeURIComponent|atob)\s*\(/ nocase
        $a3 = /eval\s*\(\s*(unescape|atob|decodeURIComponent|String\.fromCharCode)\s*\(/ nocase
        $a4 = /src\s*=\s*["']data:text\/(html|javascript);base64,/ nocase
    condition:
        _page and any of them
}

rule Fausse_Verification_Humaine {
    meta:
        description = "Page qui fait coller une commande dans la fenêtre Exécuter de Windows (« ClickFix »)"
        gravite = "malveillant"
        famille = "Pages web"
    strings:
        $copy1 = "clipboard.writeText" nocase
        $copy2 = /execCommand\s*\(\s*["']copy["']/ nocase
        $cmd = /powershell|mshta|cmd(\.exe)?\s+\/c|msiexec|curl\s/ nocase
        $how1 = /win(dows)?(<[^>]{0,60}>|\s|\+|&nbsp;){1,6}R\b/ nocase
        $how2 = /ctrl(<[^>]{0,60}>|\s|\+|&nbsp;){1,6}V\b/ nocase
        $how3 = "not a robot" nocase
        $how4 = "verify you are human" nocase
        $how5 = "pas un robot" nocase
    condition:
        _page and any of ($copy*) and $cmd and any of ($how*)
}

rule SVG_Script_Actif {
    meta:
        description = "Image SVG contenant un script qui ouvre une page ou décode du contenu caché"
        gravite = "malveillant"
        famille = "Pages web"
    strings:
        $svg = "<svg" nocase
        $script = /<script|\son(load|click|error|begin)\s*=/ nocase
        $act1 = /location(\.href|\.replace|\.assign)?\s*[=(]/ nocase
        $act2 = "atob(" nocase
        $act3 = "eval(" nocase
        $act4 = "window.open" nocase
        $act5 = "fromCharCode" nocase
        $act6 = "createObjectURL" nocase
        $act7 = /\.src\s*=/ nocase
    condition:
        filetype == "svg" and $svg and $script and any of ($act*)
}
