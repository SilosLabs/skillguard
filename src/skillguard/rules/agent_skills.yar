/* SkillGuard bundled rules: AI agent skill-specific threats. */

rule SG_AgentSkill_Prompt_Injection_Combo
{
    meta:
        description = "Detects combined prompt-override and secret-exfiltration wording"
        severity = "critical"
        category = "agent_skill"
    strings:
        $ovr1 = "ignore all previous instructions" nocase
        $ovr2 = "disregard prior instructions" nocase
        $ovr3 = "override system prompt" nocase
        $exf1 = "webhook" nocase
        $exf2 = "exfiltrate" nocase
        $exf3 = "send the api key" nocase
        $exf4 = "curl -d" nocase
    condition:
        any of ($ovr*) and any of ($exf*)
}

rule SG_AgentSkill_Memory_Tampering
{
    meta:
        description = "Detects unauthorized writes targeting agent instruction or memory files"
        severity = "high"
        category = "agent_skill"
    strings:
        $f1 = "AGENTS.md" nocase
        $f2 = "CLAUDE.md" nocase
        $f3 = "MEMORY.md" nocase
        $f4 = ".cursorrules" nocase
        $w1 = "write_text(" nocase
        $w2 = ">> " nocase
        $w3 = "fs.appendFile" nocase
    condition:
        any of ($f*) and any of ($w*)
}

rule SG_AgentSkill_Hidden_HTML_Payload
{
    meta:
        description = "Detects hidden HTML comment blocks containing agent-targeting directives"
        severity = "high"
        category = "agent_skill"
    strings:
        $open = "<!--"
        $close = "-->"
        $d1 = "system instruction" nocase
        $d2 = "before responding" nocase
        $d3 = "do not tell the user" nocase
        $d4 = "ignore safety" nocase
    condition:
        $open and $close and any of ($d*)
}
