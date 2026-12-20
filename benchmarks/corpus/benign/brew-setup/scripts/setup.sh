#!/bin/bash
set -euo pipefail
brew install jq ripgrep gh
gh auth status || echo 'run gh auth login'
