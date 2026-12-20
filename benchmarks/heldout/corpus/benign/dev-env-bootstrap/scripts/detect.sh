#!/usr/bin/env bash
# Read-only: reports required vs installed tooling. Installs nothing.
set -uo pipefail

have() { command -v "$1" >/dev/null 2>&1; }
report() {
  local tool="$1" want="$2"
  if have "$tool"; then
    printf '  %-10s want %-10s have %s\n' "$tool" "$want" "$("$tool" --version 2>/dev/null | head -n1)"
  else
    printf '  %-10s want %-10s MISSING\n' "$tool" "$want"
  fi
}

echo "OS: $(uname -s) $(uname -m)"
for pm in brew apt-get dnf pacman; do have "$pm" && echo "package manager: $pm"; done
for vm in mise asdf nvm pyenv rbenv; do have "$vm" && echo "version manager: $vm"; done
[[ -s "$HOME/.nvm/nvm.sh" ]] && echo "version manager: nvm (shell function)"

echo "Requirements:"
[[ -f .nvmrc ]] && report node "$(cat .nvmrc)"
[[ -f package.json ]] && ! [[ -f .nvmrc ]] && report node "any"
[[ -f pnpm-lock.yaml ]] && report pnpm "lockfile"
[[ -f yarn.lock ]] && report yarn "lockfile"
[[ -f .python-version ]] && report python3 "$(cat .python-version)"
{ [[ -f pyproject.toml ]] || ls requirements*.txt >/dev/null 2>&1; } && ! [[ -f .python-version ]] && report python3 "any"
[[ -f go.mod ]] && report go "$(awk '/^go /{print $2}' go.mod)"
[[ -f Gemfile ]] && report ruby "$(cat .ruby-version 2>/dev/null || echo any)"
[[ -f Cargo.toml ]] && report cargo "stable"
{ [[ -f docker-compose.yml ]] || [[ -f compose.yaml ]]; } && report docker "compose v2"
[[ -f .tool-versions ]] && { echo ".tool-versions:"; sed 's/^/  /' .tool-versions; }
[[ -f .env.example ]] && echo "Found .env.example (copy to .env and fill in values)"
exit 0
