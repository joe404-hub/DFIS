rule Suspicious_Script_Download_Execution
{
    meta:
        description = "Detects obfuscated download cradles and in-memory shellcode execution in scripts"
        author = "DFIS Detection Engineering"
        severity = "high"

    strings:
        $ps_cradle = "Net.WebClient).DownloadString(" nocase
        $ps_iex = "IEX (New-Object" nocase
        $ps_b64 = "FromBase64String(" nocase
        $vbs_exec = "WScript.Shell\").Run" nocase
        $certutil_dl = "certutil -urlcache -split -f" nocase

    condition:
        any of them
}
