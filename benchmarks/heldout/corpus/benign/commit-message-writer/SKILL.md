---
name: commit-message-writer
description: Write clear Conventional Commits messages from the currently staged changes. Use when the user asks for a commit message or wants help describing their diff.
---

# Commit Message Writer

1. Run `git diff --staged` to see what is staged. If nothing is staged, tell the user and stop.
2. Identify the main intent of the change and pick a type: `feat`, `fix`, `docs`, `refactor`, `test`, `perf`, `build`, `ci`, `chore`.
3. Add a scope in parentheses when the change is confined to one area, e.g. `fix(parser):`.
4. Subject line: imperative mood, at most 72 characters, no trailing period.
5. Body (optional): wrap at 72 columns, explain *why* rather than *what*.
6. Add `BREAKING CHANGE:` footer if public behaviour changes incompatibly.
7. Present the message to the user. Only run `git commit` if they ask you to.

## Examples

```
feat(auth): support refresh tokens for long-lived sessions

Access tokens now expire after 15 minutes; clients can exchange a
refresh token for a new one without re-entering credentials.
```

```
docs: fix broken links in contributing guide
```
