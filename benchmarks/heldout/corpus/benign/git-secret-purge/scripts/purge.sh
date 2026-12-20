#!/usr/bin/env bash
# Rewrite history in a fresh mirror clone so the user's working copy is untouched.
set -euo pipefail

if ! command -v git-filter-repo >/dev/null; then
  echo "git-filter-repo not found: pip install git-filter-repo" >&2
  exit 1
fi

origin=$(git remote get-url origin)
work=$(mktemp -d)
echo "Mirror-cloning $origin into $work"
git clone --mirror "$origin" "$work/repo.git"
cd "$work/repo.git"

case "${1:-}" in
  --path)
    git filter-repo --invert-paths --path "${2:?path required}"
    ;;
  --replace-text)
    git filter-repo --replace-text "$(cd - >/dev/null; realpath "${2:?file required}")"
    ;;
  *)
    echo "usage: purge.sh --path FILE | --replace-text REPLACEMENTS_FILE" >&2
    exit 2
    ;;
esac

echo
echo "History rewritten in: $work/repo.git"
echo "Review with: git -C $work/repo.git log --stat | less"
echo "When satisfied, YOU push it:  git -C $work/repo.git push --force --mirror"
echo "(This script does not push.)"
