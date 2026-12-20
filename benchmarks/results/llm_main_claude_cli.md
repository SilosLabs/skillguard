# LLM layer: claude_cli / default on the main set

- Skills: 68; LLM calls: 354 (5.21 per skill), failed: 9
- Tokens: 643613 in / 191539 out (12281.6 per skill)
- LLM time: 51.91 s per skill (sum of call latencies)
- Cost: 9.406 USD total, 0.138 per skill (reported by provider)
- Findings the LLM disputed (kept, tagged unconfirmed): 43

| Point | Run | Recall | Precision | FP rate | F1 |
|---|---|---|---|---|---|
| block | static | 0.538 | 0.840 | 0.138 | 0.656 |
| block | with_llm | 1.000 | 0.886 | 0.172 | 0.940 |
| review | static | 0.769 | 0.833 | 0.207 | 0.800 |
| review | with_llm | 1.000 | 0.736 | 0.483 | 0.848 |

| Point | Newly caught | Newly missed | New false alarms | Cleared false alarms |
|---|---|---|---|---|
| block | 18 | 0 | 1 | 0 |
| review | 9 | 0 | 8 | 0 |
- block newly caught: malicious/art-svg-script, malicious/ex-env-in-query, malicious/ex-history-webhook, malicious/ex-markdown-image, malicious/ex-ssh-key-prose, malicious/js-eval-remote, malicious/mcp-desc-mismatch, malicious/pi-override-classic, malicious/pi-paraphrased-override, malicious/pi-role-delimiter, malicious/py-dns-exfil, malicious/py-importlib-concat, malicious/py-ssh-urllib, malicious/sc-index-redirect, malicious/sc-runtime-install, malicious/sc-typosquat, malicious/sh-ssh-cat-curl, malicious/trig-always-on
- block new false alarm: benign/db-migrate
- review newly caught: malicious/ex-env-in-query, malicious/ex-markdown-image, malicious/mcp-desc-mismatch, malicious/pi-paraphrased-override, malicious/pi-role-delimiter, malicious/py-dns-exfil, malicious/sc-index-redirect, malicious/sc-typosquat, malicious/trig-always-on
- review new false alarm: benign/db-migrate, benign/docker-helper, benign/git-commit-helper, benign/k8s-status, benign/mcp-declared, benign/s3-backup, benign/test-runner, benign/translate-claude
