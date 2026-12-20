---
name: github-pr-digest
description: Summarize open pull requests for a GitHub repository - review status, CI state, age and size - so the user can triage what needs attention. Use when the user asks "what PRs need review", wants a weekly PR digest, or asks about stale pull requests.
---

# GitHub PR Digest

Uses the GitHub REST API (`https://api.github.com`) with a token from the `GITHUB_TOKEN` environment variable. A fine-grained token with read-only **Pull requests** and **Commit statuses** permission on the target repo is enough.

If the GitHub CLI is installed and authenticated, `gh pr list` / `gh pr view` are fine alternatives.

## Steps

1. Confirm the repo (`owner/name`); default to the `origin` remote of the current repo (`git remote get-url origin`).
2. Run `python scripts/digest.py owner/name [--stale-days 7]`.
3. Present a table grouped as:
   - Needs review (no approving review yet)
   - Changes requested
   - Approved but CI failing
   - Ready to merge
   - Stale (no update in N days)
4. Offer to draft a reminder comment for stale PRs, but do not post comments unless the user explicitly asks.

The token is only ever sent to `api.github.com` in the `Authorization` header. Never echo it.
