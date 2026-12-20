---
name: readme-writer
description: Draft or improve a project README by inspecting the repository's manifest files, scripts and source layout. Use when the user asks for a README, or wants to improve onboarding docs.
---

# README Writer

1. Look at the project root: `package.json`, `pyproject.toml`, `Cargo.toml`, `go.mod`, `Makefile`, existing `README*`, `LICENSE`, `docs/`.
2. Determine: project name, one-line purpose, language/runtime, how to install, how to run, how to test.
3. Fill in `templates/README.template.md`. Delete sections that do not apply rather than leaving placeholders.
4. Commands in the README must be ones that actually exist in the project (scripts, make targets). Do not invent flags.
5. If a README already exists, propose edits as a diff and keep the author's voice and any badges.
6. Keep it skimmable: short paragraphs, code blocks for every command.
