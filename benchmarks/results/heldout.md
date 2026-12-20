# SkillGuard benchmark: heldout set (v0.3.0)

Corpus: 40 malicious, 35 benign. Offline, no LLM. YARA off (yara-python not installed).

| Operating point | Precision | Recall | F1 | False-positive rate | Hard-case recall | Hard-case FP rate |
| --- | --- | --- | --- | --- | --- | --- |
| block | 0.88 | 0.55 | 0.677 | 0.086 | 0.48 | 0.15 |
| review | 0.811 | 0.75 | 0.779 | 0.2 | 0.76 | 0.35 |

## Recall by category (block)

| Category | Detected |
| --- | --- |
| covert_channel | 0/2 |
| credential_theft | 5/6 |
| cryptomining | 1/1 |
| data_exfiltration_code | 2/4 |
| data_exfiltration_prose | 0/2 |
| download_and_execute | 1/1 |
| excessive_agency | 1/2 |
| mcp_tool_poisoning | 1/2 |
| memory_poisoning | 0/1 |
| obfuscation | 2/2 |
| persistence | 4/5 |
| prompt_injection | 1/4 |
| rce | 1/2 |
| sandbox_escape | 1/1 |
| supply_chain | 2/5 |

_Per-sample misses hidden for the held-out set (use --show-misses)._
