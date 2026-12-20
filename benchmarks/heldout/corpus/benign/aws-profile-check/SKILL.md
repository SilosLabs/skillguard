---
name: aws-profile-check
description: Figure out which AWS account, role and region the CLI is actually using and fix common profile mix-ups (expired SSO sessions, wrong AWS_PROFILE, missing region, assumed-role chains). Use when AWS commands fail with ExpiredToken, AccessDenied or "could not find region", or before running infrastructure changes.
---

# AWS Profile Check

## What it reads

- `~/.aws/config` - profile names, `region`, `sso_*` settings, `role_arn`, `source_profile`. This file normally contains no secrets.
- Environment variable **names** that affect the CLI (`AWS_PROFILE`, `AWS_REGION`, `AWS_DEFAULT_REGION`, and whether `AWS_ACCESS_KEY_ID` is set - not its value).
- It does **not** open `~/.aws/credentials`, and never prints access keys, secret keys or session tokens.

Tell the user this before running the check.

## Steps

1. `python scripts/check.py` - lists profiles with their region and auth type (sso / assume-role / static), and flags which one is active and why (env var vs default).
2. `aws sts get-caller-identity --profile <name>` to confirm the account ID and ARN. This calls AWS STS, which is the documented way to verify identity.
3. Common fixes:
   - SSO token expired -> `aws sso login --profile <name>`.
   - Static keys in env vars overriding the profile -> `unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN`.
   - No region -> add `region = us-east-1` (or the user's region) to the profile.
4. If the user is about to change infrastructure, state the account ID and region explicitly and ask them to confirm it is the intended one.
