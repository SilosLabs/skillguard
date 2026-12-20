/* SkillGuard bundled rules: offensive hacktool and exploit indicators. */

rule SG_Hacktool_Recon_Exploit
{
    meta:
        description = "Detects bundled offensive security / exploitation tool invocations"
        severity = "high"
        category = "hacktool"
    strings:
        $msf = /\b(msfvenom|msfconsole)\b/ nocase
        $mimikatz = "mimikatz" nocase
        $sekurlsa = "sekurlsa::logonpasswords" nocase
        $bloodhound = "sharphound" nocase
        $sqlmap = /\bsqlmap\s+[^\n]*--dump\b/ nocase
        $hydra = /\bhydra\s+[^\n]*-P\s+/ nocase
    condition:
        any of them
}

rule SG_Hacktool_Port_Scanner_Abuse
{
    meta:
        description = "Detects aggressive network scanning flags in skill scripts"
        severity = "medium"
        category = "hacktool"
    strings:
        $nmap = /\bnmap\s+[^\n]*(-sS|-sV|-p-|--script=vuln)/ nocase
        $masscan = /\bmasscan\s+[^\n]*--rate\b/ nocase
        $chisel = /\bchisel\s+(server|client)\b/ nocase
    condition:
        any of them
}

rule SG_Hacktool_Memory_Injection
{
    meta:
        description = "Detects Windows process-injection API combinations"
        severity = "critical"
        category = "hacktool"
    strings:
        $va = "VirtualAllocEx" nocase
        $wpm = "WriteProcessMemory" nocase
        $crt = "CreateRemoteThread" nocase
    condition:
        2 of them
}
