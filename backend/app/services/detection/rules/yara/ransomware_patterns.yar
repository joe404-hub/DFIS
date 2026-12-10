rule Ransomware_Extortion_Note
{
    meta:
        description = "Detects common ransomware extortion notes and decryption instruction phrases"
        author = "DFIS Detection Engineering"
        severity = "critical"

    strings:
        $txt1 = "All your files have been encrypted" nocase
        $txt2 = "Your network has been breached" nocase
        $txt3 = "To decrypt your files" nocase
        $txt4 = "send bitcoin to the following address" nocase
        $txt5 = "do not rename encrypted files" nocase

    condition:
        2 of them
}
