/*
 * NOVA static detection rules for YARA-X.
 * These rules describe known-bad byte/string patterns only. They never execute
 * the scanned content. All rules are original to this project.
 */

rule Nova_EICAR_Test_File : test
{
    meta:
        description = "EICAR antivirus test file string"
        severity = "high"
        author = "NOVA"
        category = "test"
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        $eicar
}

rule Nova_PowerShell_Download_Cradle : command powershell
{
    meta:
        description = "PowerShell download-and-execute cradle"
        severity = "high"
        author = "NOVA"
        category = "loader"
    strings:
        $ps = "powershell" nocase
        $d1 = "DownloadString" nocase
        $d2 = "DownloadData" nocase
        $d3 = "Net.WebClient" nocase
        $d4 = "Invoke-WebRequest" nocase
        $d5 = "IEX" wide nocase
        $d6 = "Invoke-Expression" nocase
        $hidden = "-w hidden" nocase
        $bypass = "bypass" nocase
    condition:
        $ps and 2 of ($d*) or ($ps and $hidden and $bypass)
}

rule Nova_PowerShell_Encoded_Command : command powershell
{
    meta:
        description = "Base64 encoded PowerShell command line"
        severity = "high"
        author = "NOVA"
        category = "loader"
    strings:
        $enc1 = "-EncodedCommand" nocase
        $enc2 = "-enc " nocase
        $enc3 = "-e " nocase
        $b64 = /[A-Za-z0-9+\/]{60,}={0,2}/
    condition:
        any of ($enc*) and $b64
}

rule Nova_Office_AutoExec_Macro : document macro
{
    meta:
        description = "Office document with auto-executing macro and shell access"
        severity = "high"
        author = "NOVA"
        category = "macro"
    strings:
        $auto1 = "AutoOpen" ascii wide nocase
        $auto2 = "Document_Open" ascii wide nocase
        $auto3 = "Workbook_Open" ascii wide nocase
        $auto4 = "Auto_Open" ascii wide nocase
        $shell1 = "WScript.Shell" ascii wide nocase
        $shell2 = "Shell.Application" ascii wide nocase
        $shell3 = "CreateObject" ascii wide nocase
        $shell4 = "powershell" ascii wide nocase
        $vba = "VBA" ascii wide
    condition:
        1 of ($auto*) and 1 of ($shell*) and $vba
}

rule Nova_PDF_Active_Content : document pdf
{
    meta:
        description = "PDF containing JavaScript or launch actions"
        severity = "medium"
        author = "NOVA"
        category = "document"
    strings:
        $js = "/JavaScript"
        $js2 = "/JS"
        $open = "/OpenAction"
        $launch = "/Launch"
        $embed = "/EmbeddedFile"
    condition:
        ($js or $js2) and ($open or $launch or $embed)
}

rule Nova_Embedded_Portable_Executable : embedded
{
    meta:
        description = "Portable executable (MZ/PE) content embedded in the scanned file"
        severity = "medium"
        author = "NOVA"
        category = "embedded"
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $pe and not ($mz at 0)
}

rule Nova_Obfuscated_JS_Loader : script javascript
{
    meta:
        description = "JavaScript using evaluation plus decoding primitives"
        severity = "medium"
        author = "NOVA"
        category = "script"
    strings:
        $eval = "eval("
        $unescape = "unescape("
        $fromcharcode = "String.fromCharCode"
        $atob = "atob("
        $activex = "ActiveXObject"
        $write = "document.write"
    condition:
        $eval and 1 of ($unescape, $fromcharcode, $atob, $activex) or ($eval and $write and $atob)
}

rule Nova_Web_Shell_Markers : webshell
{
    meta:
        description = "PHP web shell style command execution markers"
        severity = "high"
        author = "NOVA"
        category = "webshell"
    strings:
        $php = "<?php"
        $post = "$_POST"
        $get = "$_GET"
        $request = "$_REQUEST"
        $exec1 = "eval("
        $exec2 = "system("
        $exec3 = "shell_exec("
        $exec4 = "passthru("
        $exec5 = "assert("
    condition:
        $php and 1 of ($post, $get, $request) and 1 of ($exec*)
}

rule Nova_Remote_Access_Tool_String : rat
{
    meta:
        description = "Strings associated with remote-access tools used in tech-support scams"
        severity = "low"
        author = "NOVA"
        category = "rat"
    strings:
        $anydesk = "AnyDesk" ascii wide nocase
        $teamviewer = "TeamViewer" ascii wide nocase
        $screenconnect = "ScreenConnect" ascii wide nocase
        $logmein = "LogMeIn" ascii wide nocase
    condition:
        1 of them
}

rule Nova_Crypto_Seed_Phrase_Prompt : phishing
{
    meta:
        description = "Text asking the reader to hand over wallet recovery secrets"
        severity = "medium"
        author = "NOVA"
        category = "phishing"
    strings:
        // Require a request verb near the secret. Merely explaining what a seed
        // phrase is must not match.
        $request = /(send me|send us|provide|enter|type|submit|paste)[^\n]{0,60}(seed phrase|recovery phrase|private key)/i
        $restore = /(seed phrase|recovery phrase|private key)[^\n]{0,40}(required|needed|to restore|to unlock|to validate)/i
    condition:
        any of them
}
