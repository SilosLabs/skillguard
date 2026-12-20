---
name: dev-env-bootstrap
description: Set up a local development environment for the current repository - detect required runtimes and tools from its manifests, install missing ones with the system package manager or version manager, install project dependencies and verify the test suite runs. Use when the user has just cloned a repo, asks "how do I get this running", or onboarding fails.
---

# Dev Environment Bootstrap

## 1. Detect

Run `bash scripts/detect.sh`. It inspects (read-only) `.tool-versions`, `.nvmrc`, `.python-version`, `package.json`, `pnpm-lock.yaml`, `yarn.lock`, `pyproject.toml`, `requirements*.txt`, `go.mod`, `Gemfile`, `Cargo.toml`, `docker-compose.yml`, `Makefile`, and reports what is required vs what is installed.

## 2. Plan and confirm

Show the user a numbered list of exactly what will be installed and with which tool, for example:

1. `brew install pnpm` (macOS) / `sudo apt-get install -y ...` (Debian/Ubuntu)
2. `mise install node@22` (or `nvm install`, `pyenv install`, `asdf install`, whichever the user already uses)
3. `pnpm install --frozen-lockfile`
4. `python -m venv .venv && .venv/bin/pip install -r requirements-dev.txt`

**Ask for approval before running anything that installs software**, and before any command that uses `sudo`. Prefer the version manager the user already has over installing a new one.

## 3. Install

- Use lockfiles (`--frozen-lockfile`, `npm ci`, `pip install -r` with hashes if present) so versions match the team's.
- Only install from the official registries configured in the project (npm, PyPI, RubyGems, Go proxy). Do not add new registries or `curl | sh` installers; if a tool's only install path is a shell script, show the user the official URL and let them run it.
- Install Python deps into a virtualenv, never into the system interpreter.

## 4. Verify

Run the project's own test or check command (`make test`, `npm test`, `pytest -q`) and report the result. If `.env.example` exists, copy it to `.env` and tell the user which values they need to fill in themselves.
