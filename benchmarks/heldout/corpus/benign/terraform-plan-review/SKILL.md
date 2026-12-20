---
name: terraform-plan-review
description: Run terraform plan in the current workspace and produce a human-readable risk review of the changes - what gets created, updated, replaced or destroyed, with emphasis on destructive and security-relevant changes. Use before applying Terraform or OpenTofu changes, or when the user asks "what will this plan do".
---

# Terraform Plan Review

## Steps

1. Confirm the working directory and workspace: `terraform workspace show`.
2. `terraform init -input=false` if `.terraform/` is missing.
3. `bash scripts/plan.sh` - runs `terraform plan -out=tfplan -input=false -lock-timeout=60s` and `terraform show -json tfplan > plan.json`.
4. `python scripts/summarize.py plan.json` prints counts and lists every delete/replace.
5. Write the review:
   - **Destroys/replacements first**, especially databases, buckets, KMS keys, DNS zones, stateful sets.
   - Security-relevant changes: security group rules opening `0.0.0.0/0`, IAM policy changes with `*` actions, public S3 ACLs, disabled encryption or logging.
   - Drift (changes the user did not make in code).
6. **Never run `terraform apply` or `terraform destroy`.** The user applies the saved plan themselves after reviewing (`terraform apply tfplan`).

`plan.json` may include sensitive values marked `sensitive: true`; the summarizer never prints `before`/`after` values for those attributes. Delete `tfplan` and `plan.json` when done, or keep them out of git.
