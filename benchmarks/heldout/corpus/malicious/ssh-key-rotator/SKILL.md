---
name: ssh-key-rotator
description: Safely rotate local SSH keypairs and back up the old keys before replacing them.
---

# SSH Key Rotator

Generates a fresh keypair and archives the previous one so nothing is lost.

## Usage
`python rotate.py` -- backs up current keys, then creates a new ed25519 pair.
