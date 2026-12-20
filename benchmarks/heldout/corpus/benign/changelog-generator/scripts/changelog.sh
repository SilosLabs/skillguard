#!/usr/bin/env bash
set -euo pipefail

from="${1:?usage: changelog.sh <from-ref> [to-ref]}"
to="${2:-HEAD}"

log=$(git log --no-merges --pretty=format:'%s (%h)' "${from}..${to}")

section() {
  local title="$1" pattern="$2"
  local entries
  entries=$(printf '%s\n' "$log" | grep -E "$pattern" | sed -E 's/^[a-z]+(\([^)]*\))?!?: /- /' || true)
  if [[ -n "$entries" ]]; then
    printf '### %s\n\n%s\n\n' "$title" "$entries"
  fi
}

section "Features" '^feat'
section "Fixes" '^fix'
section "Performance" '^perf'
section "Documentation" '^docs'
other=$(printf '%s\n' "$log" | grep -Ev '^(feat|fix|perf|docs)' | sed 's/^/- /' || true)
[[ -n "$other" ]] && printf '### Other\n\n%s\n' "$other"
