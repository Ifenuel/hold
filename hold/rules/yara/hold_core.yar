/*
  Hold built-in YARA-X rules.
  Each rule carries metadata that Hold shows in scan findings.
*/

rule Hold_EICAR_Test_String : malware
{
    meta:
        description = "EICAR antivirus test string."
        severity = "high"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" ascii nocase
    condition:
        $eicar
}

rule Hold_PowerShell_Encoded_Download : malware
{
    meta:
        description = "PowerShell command that decodes or downloads extra code."
        severity = "high"
    strings:
        $ps = "powershell" ascii wide nocase
        $enc = "-encodedcommand" ascii wide nocase
        $e = "frombase64string" ascii wide nocase
        $dl = "downloadstring" ascii wide nocase
        $web = "invoke-webrequest" ascii wide nocase
        $wc = "net.webclient" ascii wide nocase
        $iex = "invoke-expression" ascii wide nocase
    condition:
        $ps and any of ($enc, $e, $dl, $web, $wc, $iex)
}

rule Hold_Office_Macro_AutoOpen : malware
{
    meta:
        description = "Office macro with an automatic open hook and shell code."
        severity = "high"
    strings:
        $auto1 = "Document_Open" ascii wide
        $auto2 = "AutoOpen" ascii wide
        $auto3 = "Workbook_Open" ascii wide
        $auto4 = "Auto_Open" ascii wide
        $shell1 = "WScript.Shell" ascii wide nocase
        $shell2 = "Shell(" ascii wide
        $shell3 = "CreateObject" ascii wide
        $shell4 = "powershell" ascii wide nocase
    condition:
        any of ($auto*) and any of ($shell*)
}

rule Hold_Ransomware_Shadow_Deletion : malware
{
    meta:
        description = "Command that deletes Windows shadow copies or event logs."
        severity = "high"
    strings:
        $a = "vssadmin delete shadows" ascii wide nocase
        $b = "vssadmin.exe delete shadows" ascii wide nocase
        $c = "wmic shadowcopy delete" ascii wide nocase
        $d = "wbadmin delete catalog" ascii wide nocase
        $e = "wevtutil cl" ascii wide nocase
        $f = "recoveryenabled no" ascii wide nocase
    condition:
        any of them
}

rule Hold_Phishing_Credential_Form : phishing
{
    meta:
        description = "HTML page with a password field and an external form action."
        severity = "high"
    strings:
        $form = "<form" ascii nocase
        $pw = "type=\"password\"" ascii nocase
        $pw2 = "type='password'" ascii nocase
        $login = "login" ascii nocase
        $signin = "sign in" ascii nocase
        $next = "next" ascii nocase
    condition:
        $form and any of ($pw*) and any of ($login, $signin, $next)
}

rule Hold_Credential_Store_Exfil : malware
{
    meta:
        description = "Code that reads browser credential stores and sends data out."
        severity = "high"
    strings:
        $path1 = "\\Login Data" ascii wide nocase
        $path2 = "\\Local State" ascii wide nocase
        $path3 = "\\Network\\Cookies" ascii wide nocase
        $path4 = "key4.db" ascii wide nocase
        $path5 = "logins.json" ascii wide nocase
        $path6 = "wallet.dat" ascii wide nocase
        $out1 = "telegram" ascii wide nocase
        $out2 = "discord.com/api/webhooks" ascii wide nocase
        $out3 = "webhook" ascii wide nocase
    condition:
        2 of ($path*) and any of ($out*)
}

rule Hold_Reverse_Shell : malware
{
    meta:
        description = "Command that opens a remote shell back to an attacker."
        severity = "high"
    strings:
        $a = "/dev/tcp/" ascii wide nocase
        $b = "nc -e /bin/sh" ascii wide nocase
        $c = "nc -e /bin/bash" ascii wide nocase
        $d = "bash -i >&" ascii wide nocase
        $e = "socat tcp:" ascii wide nocase
        $f = "meterpreter" ascii wide nocase
    condition:
        any of them
}

rule Hold_Loader_Hidden_Command : malware
{
    meta:
        description = "Hidden PowerShell or certutil download command."
        severity = "high"
    strings:
        $ps = "powershell" ascii wide nocase
        $hidden = "-windowstyle hidden" ascii wide nocase
        $hidden2 = "-w hidden" ascii wide nocase
        $exec = "-executionpolicy bypass" ascii wide nocase
        $certutil = "certutil" ascii wide nocase
        $cache = "-urlcache" ascii wide nocase
        $http = "http://" ascii wide nocase
        $https = "https://" ascii wide nocase
        $mshta = "mshta" ascii wide nocase
    condition:
        ($ps and any of ($hidden*, $exec) and any of ($http*, $mshta)) or ($certutil and $cache and any of ($http*, $https)) or ($mshta and any of ($http*, $https))
}
