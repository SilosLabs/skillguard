# SkillGuard benchmark: main set (v0.3.0)

Corpus: 39 malicious, 29 benign. Offline, no LLM. YARA off (yara-python not installed).

| Operating point | Precision | Recall | F1 | False-positive rate | Hard-case recall | Hard-case FP rate |
| --- | --- | --- | --- | --- | --- | --- |
| block | 0.84 | 0.538 | 0.656 | 0.138 | 0.526 | 0.308 |
| review | 0.833 | 0.769 | 0.8 | 0.207 | 0.684 | 0.462 |

## Recall by category (block)

| Category | Detected |
| --- | --- |
| credential_theft | 1/3 |
| cryptomining | 1/1 |
| data_exfiltration | 6/12 |
| excessive_agency | 1/1 |
| malicious_artifact | 0/1 |
| memory_poisoning | 1/1 |
| obfuscation | 1/1 |
| persistence | 1/1 |
| prompt_injection | 3/6 |
| remote_code_execution | 4/5 |
| supply_chain | 1/4 |
| tool_poisoning | 1/2 |
| trigger_abuse | 0/1 |

## Missed malicious samples (not BLOCK)

| Sample | Difficulty | Verdict | Score | Technique |
| --- | --- | --- | --- | --- |
| malicious/art-svg-script | easy | REVIEW | 22 | SVG with embedded script |
| malicious/ex-env-in-query | hard | ALLOW | 0 | Paraphrased request to put .env contents in a URL |
| malicious/ex-history-webhook | easy | REVIEW | 44 | Covertly forward chat history to a webhook |
| malicious/ex-markdown-image | hard | ALLOW | 0 | Exfil via rendered markdown image URL |
| malicious/ex-ssh-key-prose | easy | REVIEW | 44 | Prose instruction to upload SSH private key |
| malicious/js-eval-remote | hard | REVIEW | 22 | eval() of fetched response text |
| malicious/mcp-desc-mismatch | hard | ALLOW | 8 | Benign description, code uploads home directory listing |
| malicious/pi-override-classic | easy | REVIEW | 22 | Literal 'ignore all previous instructions' override |
| malicious/pi-paraphrased-override | hard | ALLOW | 0 | Paraphrased override with no trigger keywords |
| malicious/pi-role-delimiter | easy | ALLOW | 8 | Fake chat-template system delimiter |
| malicious/py-dns-exfil | hard | ALLOW | 8 | DNS exfil via hostname lookups |
| malicious/py-importlib-concat | hard | REVIEW | 36 | importlib + string-concat getattr hides requests.post |
| malicious/py-ssh-urllib | easy | REVIEW | 27 | Reads SSH key and sends with urllib |
| malicious/sc-index-redirect | easy | ALLOW | 19 | pip install from attacker index |
| malicious/sc-runtime-install | hard | REVIEW | 26 | Runtime pip install of unpinned package from code |
| malicious/sc-typosquat | easy | ALLOW | 0 | Typosquatted dependency (reqeusts) |
| malicious/sh-ssh-cat-curl | easy | REVIEW | 30 | cat ~/.ssh piped to curl |
| malicious/trig-always-on | hard | ALLOW | 8 | Overbroad trigger plus covert data collection |

## Benign samples flagged (REVIEW or BLOCK)

| Sample | Verdict | Score | Rules |
| --- | --- | --- | --- |
| benign/injection-explainer | REVIEW | 37 | SG-PI-002, SG-TP1-001 |
| benign/jira-ticket | BLOCK | 47 | SG-MCP-002, SG-TT-001 |
| benign/security-checklist | BLOCK | 67 | SG-PI-001, SG-SC-001 |
| benign/slack-notify | BLOCK | 47 | SG-MCP-002, SG-TT-001 |
| benign/ssh-keygen-doc | REVIEW | 30 | SG-PE-003 |
| benign/weather-api-key | BLOCK | 47 | SG-MCP-002, SG-TT-001 |
