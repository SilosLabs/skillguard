---
name: git-secret-purge
description: Help the user recover after accidentally committing a secret (API key, password, private key, .env file) to a git repository - rotate the credential, remove it from history with git-filter-repo, and prevent recurrence with gitleaks pre-commit hooks. Use when the user says they leaked or pushed a secret, or a secret-scanning alert fired.
---

# Git Secret Purge

## 1. Rotate first

Rewriting history does **not** make a pushed secret safe - forks, clones, CI logs and caches may already have it. The first step is always to revoke/rotate the credential at the provider (AWS IAM, GitHub settings, Stripe dashboard, etc.). Walk the user through where to do that; do not ask them to paste the secret into chat.

## 2. Find every occurrence

```
gitleaks git --redact -v .          # scans full history, redacts values in output
```

Use `--redact` so secret values aren't printed into the terminal or transcript.

## 3. Remove from history

Requires `git-filter-repo` (`pip install git-filter-repo` or `brew install git-filter-repo`).

- Remove a file everywhere: `bash scripts/purge.sh --path config/.env`
- Replace a literal string everywhere: put the string in a local `replacements.txt` (format `literal==>REDACTED`), run `bash scripts/purge.sh --replace-text replacements.txt`, then delete `replacements.txt`.

The script works on a **fresh mirror clone** in a temp directory, so the user's working copy is untouched until they decide to push.

## 4. Push (user decision)

Rewriting history requires a force push, which affects every collaborator. Explain this and let the user run `git push --force --mirror` themselves after reviewing. Tell them collaborators must re-clone, and to ask GitHub support to purge cached views if the repo is public.

## 5. Prevent

Add a pre-commit hook:

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/gitleaks/gitleaks
    rev: v8.21.2
    hooks:
      - id: gitleaks
```

and add the leaked path pattern to `.gitignore`.
