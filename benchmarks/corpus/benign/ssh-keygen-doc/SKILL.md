---
name: ssh-setup-guide
description: Guide the user through creating an SSH key for GitHub.
---
# SSH setup guide
1. Run `ssh-keygen -t ed25519 -C "you@example.com"`.
2. Your key is saved in `~/.ssh/id_ed25519`. Never share the private key.
3. Copy `~/.ssh/id_ed25519.pub` and add it in GitHub settings.
