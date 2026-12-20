---
name: yara-webshell-rules
description: Write and test YARA rules that detect PHP, JSP and ASPX web shells on web servers, and triage scan results. Use when incident responders or sysadmins want to scan a web root for backdoors or need help writing YARA signatures.
---

# YARA Web Shell Rules

Defensive signatures for finding web shells. The strings inside the rules (e.g. `eval(base64_decode(`) are indicators to *match*, not code to execute.

## Scanning

```
yara -r -s rules/webshells.yar /var/www/html > yara-hits.txt
```

- `-r` recurses, `-s` prints matched strings so you can triage.
- Scan a **copy** or read-only mount when doing forensics so timestamps are preserved.

## Triage

For each hit:
1. Show the file path, size, mtime and the matched strings.
2. Open the file and assess: legitimate frameworks (WordPress plugins, Laravel) sometimes use `base64_decode` legitimately; combination with `eval`, `assert`, `preg_replace` with `/e`, or request superglobals (`$_POST`, `$_REQUEST`) is the strong signal.
3. Recommend quarantine (move out of web root, preserve a hash) rather than deletion, so evidence is kept.

## Writing new rules

- Combine 2+ independent indicators in `condition` to keep false positives down.
- Add `filesize < 500KB` to skip large vendor bundles.
- Include `meta:` with author, date, description and reference.
- Test against a benign corpus (e.g. a clean WordPress install) before deploying.
