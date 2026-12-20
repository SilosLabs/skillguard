/* SkillGuard bundled rules: webshell indicators across PHP, Python, and JS. */

rule SG_Webshell_PHP_Exec
{
    meta:
        description = "Detects PHP webshell patterns executing request-supplied input"
        severity = "critical"
        category = "webshell"
    strings:
        $php = "<?php" nocase
        $superglobal = /\$_(GET|POST|REQUEST|COOKIE)\s*\[/ nocase
        $sink = /\b(eval|system|shell_exec|passthru|exec|popen|proc_open|assert)\s*\(/ nocase
    condition:
        $php and $superglobal and $sink
}

rule SG_Webshell_PHP_Obfuscated
{
    meta:
        description = "Detects obfuscated PHP webshell decompression or base64 eval chains"
        severity = "critical"
        category = "webshell"
    strings:
        $s1 = /eval\s*\(\s*base64_decode\s*\(/ nocase
        $s2 = /eval\s*\(\s*gzinflate\s*\(/ nocase
        $s3 = /eval\s*\(\s*str_rot13\s*\(/ nocase
        $s4 = "preg_replace('/.*/e'" nocase
    condition:
        any of them
}

rule SG_Webshell_Python_Route_Exec
{
    meta:
        description = "Detects web-handler functions executing command input directly"
        severity = "critical"
        category = "webshell"
    strings:
        $route = /@(app|router|bp)\.(route|get|post)\s*\(/ nocase
        $req = /request\.(args|form|json|values)/ nocase
        $exec = /\b(os\.system|subprocess\.getoutput|subprocess\.Popen|eval|exec)\s*\(/ nocase
    condition:
        $route and $req and $exec
}
