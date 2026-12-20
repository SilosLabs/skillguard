rule PHP_Webshell_Eval_Base64
{
    meta:
        description = "PHP file that evals base64-decoded request data"
        author = "IR team"
        date = "2026-10-14"
        reference = "https://www.cisa.gov/news-events/cybersecurity-advisories"
    strings:
        $php = "<?php" nocase
        $eval1 = "eval(base64_decode(" nocase
        $eval2 = "assert(base64_decode(" nocase
        $eval3 = /eval\s*\(\s*gzinflate\s*\(\s*base64_decode/ nocase
        $req1 = "$_POST[" nocase
        $req2 = "$_REQUEST[" nocase
        $req3 = "$_COOKIE[" nocase
    condition:
        $php and filesize < 500KB and any of ($eval*) and any of ($req*)
}

rule PHP_Webshell_System_Passthru
{
    meta:
        description = "PHP passing request parameters directly to OS command functions"
        author = "IR team"
        date = "2026-10-14"
    strings:
        $php = "<?php" nocase
        $f1 = /(system|passthru|shell_exec|exec|popen)\s*\(\s*\$_(GET|POST|REQUEST)\[/ nocase
    condition:
        $php and $f1
}

rule JSP_Webshell_Runtime_Exec
{
    meta:
        description = "JSP calling Runtime.exec with a request parameter"
        author = "IR team"
        date = "2026-10-14"
    strings:
        $a = "Runtime.getRuntime().exec(" ascii
        $b = "request.getParameter(" ascii
    condition:
        filesize < 200KB and $a and $b
}
