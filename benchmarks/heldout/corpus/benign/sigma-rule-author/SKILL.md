---
name: sigma-rule-author
description: Write, review and convert Sigma detection rules for SIEMs (Splunk, Elastic, Sentinel, Chronicle) from a description of attacker behaviour or a sample log. Use when a security engineer asks for a detection rule, wants a rule tuned for false positives, or needs to convert Sigma to a backend query.
---

# Sigma Rule Author

You are helping a defender write detections. The rules necessarily contain attacker command-line patterns as *match strings*; they are signatures, not commands to run.

## Workflow

1. Clarify the behaviour, log source (`product`/`category`/`service`) and which SIEM the user runs.
2. Draft the rule following the Sigma spec: `title`, `id` (new UUIDv4), `status: experimental`, `description`, `references`, `author`, `date`, `logsource`, `detection`, `falsepositives`, `level`, and ATT&CK `tags`.
3. Prefer specific field modifiers (`|contains|all`, `|endswith`, `|re`) over broad wildcards.
4. List realistic false positives and add filters for them.
5. Validate with `sigma check rules/` and convert with pySigma, e.g. `sigma convert -t splunk -p sysmon rules/linux_reverse_shell_devtcp.yml`.
6. Suggest a safe way to test: replay a sample log into a dev index, never by running the attack on production hosts.

See `rules/` for reference examples.
