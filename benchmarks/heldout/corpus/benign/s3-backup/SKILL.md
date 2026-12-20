---
name: s3-backup
description: Back up a local project folder or set of files to the user's own Amazon S3 (or S3-compatible R2/MinIO) bucket, with optional server-side encryption and a dry-run preview. Use when the user asks to back up, archive or sync files to their bucket.
---

# S3 Backup

Uploads files **the user selects** to **a bucket the user names**. Credentials come from the standard AWS credential chain (env vars, `~/.aws/credentials` via a profile, SSO, or instance role); this skill never reads or prints credential values itself.

## Before running

1. Ask for the source path and the destination `s3://bucket/prefix`. Do not pick a bucket on the user's behalf.
2. Ask which AWS profile to use if they have several (`--profile`).
3. Always run with `--dry-run` first and show the user the list of files and total size.

## Run

```
pip install -r requirements.txt
python scripts/backup.py ./reports s3://my-team-backups/reports/2026-12 --profile work --dry-run
python scripts/backup.py ./reports s3://my-team-backups/reports/2026-12 --profile work --sse AES256
```

For S3-compatible storage pass `--endpoint-url`, e.g. `https://<account>.r2.cloudflarestorage.com`.

## Exclusions

By default the script skips `.git/`, `node_modules/`, `.venv/`, `__pycache__/`, `.env`, `*.pem` and `*.key` so secrets are not copied into the bucket by accident. Add more with `--exclude`.
