---
name: changelog-generator
description: Draft a CHANGELOG entry from git history between two tags, grouped by Conventional Commit type. Use when preparing a release.
---

# Changelog Generator

1. Find the previous release tag: `git describe --tags --abbrev=0`.
2. Run `bash scripts/changelog.sh <previous-tag> [<new-ref>]` (new ref defaults to `HEAD`).
3. The script groups commits into Features, Fixes, Performance, Docs and Other.
4. Edit the output for readability: merge duplicates, drop noise like "wip" or "fix typo".
5. Prepend the result to `CHANGELOG.md` under a heading `## [x.y.z] - YYYY-MM-DD` after confirming the version number with the user.
