---
name: regex-explainer
description: Explain what a regular expression does piece by piece, suggest test cases, and help write or fix regexes. Use when the user pastes a regex or asks for a pattern to match something.
---

# Regex Explainer

## When explaining a regex

1. Ask (or infer) the flavour: PCRE, JavaScript, Python `re`, Go RE2, POSIX ERE. Behaviour differs for lookbehind, named groups and Unicode classes.
2. Break the pattern into tokens and explain each in a table: token | meaning.
3. Give a one-sentence plain-English summary.
4. Provide 3 strings that match and 3 that do not.
5. Point out pitfalls: catastrophic backtracking from nested quantifiers like `(a+)+`, unanchored patterns, greedy `.*` crossing delimiters.

## When writing a regex

- Prefer readable patterns; use verbose mode (`re.X`) for anything non-trivial in Python.
- Anchor with `^`/`$` (or `\A`/`\z`) when validating whole strings.
- For emails, URLs, dates: recommend a proper parser or library when correctness matters, and say so.
- Always include a small test snippet in the user's language.
