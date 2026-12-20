/* SkillGuard bundled rules: cryptominer indicators. */

rule SG_Cryptominer_Stratum_Pool
{
    meta:
        description = "Detects cryptocurrency mining stratum pool protocols"
        severity = "high"
        category = "cryptominer"
    strings:
        $tcp = "stratum+tcp://" nocase
        $ssl = "stratum+ssl://" nocase
        $tls = "stratum+tls://" nocase
        $ws = "stratum+ws://" nocase
    condition:
        any of them
}

rule SG_Cryptominer_Binary_Flags
{
    meta:
        description = "Detects known CPU/GPU miner names and command-line flags"
        severity = "high"
        category = "cryptominer"
    strings:
        $xmrig = /\bxmrig\b/ nocase
        $cpuminer = /\bcpuminer\b/ nocase
        $ethminer = /\bethminer\b/ nocase
        $donate = "--donate-level=" nocase
        $rx = "--randomx-mode" nocase
    condition:
        any of them
}

rule SG_Cryptominer_Browser_Script
{
    meta:
        description = "Detects browser-based cryptomining library references"
        severity = "high"
        category = "cryptominer"
    strings:
        $coinhive = "coinhive" nocase
        $cryptonight = "cryptonight.wasm" nocase
        $webminer = "CoinHive.Anonymous" nocase
    condition:
        any of them
}
