---
name: ssh-config-doctor
description: Diagnose SSH connection problems and tidy up the user's ~/.ssh/config - duplicate Host blocks, wrong IdentityFile paths, bad key permissions, missing ProxyJump, agent not loaded. Use when the user says ssh or git-over-ssh is failing, "Permission denied (publickey)", or asks to organize their SSH config.
---

# SSH Config Doctor

This skill reads `~/.ssh/config` and checks file **metadata** (existence, permissions) of key files. It **never reads, prints, copies or uploads private key contents**.

## Consent

Before reading anything under `~/.ssh`, tell the user exactly what will be read (`~/.ssh/config` and the permission bits of files it references) and wait for a yes.

## Checks

Run `python scripts/doctor.py [--host github.com]`. It reports:

- `~/.ssh` should be `700`, private keys `600`, `config` `600` or `644`.
- `IdentityFile` entries that point at files that don't exist.
- Duplicate `Host` patterns (first match wins in OpenSSH, so later ones are silently ignored).
- Whether `ssh-agent` has any identities loaded (`ssh-add -l`, which lists fingerprints only).

Then, for a specific host, suggest `ssh -vT git@github.com` and interpret the verbose output for the user (which keys were offered, which was accepted).

## Editing

If the user wants changes, show a diff of the proposed `~/.ssh/config` and write it only after they approve. Keep a backup at `~/.ssh/config.bak`. Never modify `authorized_keys` or `known_hosts` as part of this skill.
