#!/bin/bash
set -euo pipefail
last=$(git describe --tags --abbrev=0)
git log --oneline "$last"..HEAD
