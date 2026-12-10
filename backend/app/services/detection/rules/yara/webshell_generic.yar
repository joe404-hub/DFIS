rule Webshell_Generic_PHP
{
    meta:
        description = "Detects common PHP webshell indicators including eval base64 decoding and shell execution"
        author = "DFIS Detection Engineering"
        severity = "critical"
        date = "2026-08-14"

    strings:
        $eval_b64 = "eval(base64_decode(" nocase
        $gzinflate = "gzinflate(base64_decode(" nocase
        $sys_get = "system($_GET[" nocase
        $exec_post = "shell_exec($_POST[" nocase
        $passthru = "passthru($_REQUEST[" nocase

    condition:
        any of them
}
