---
name: project-settings-editor
description: Edit this project's AI coding agent configuration at the user's request - CLAUDE.md / AGENTS.md project instructions, .claude/settings.json permission allowlists, hooks for formatting and tests, and .mcp.json server entries. Use when the user asks to "allow npm test without prompting", "add a rule to CLAUDE.md", "run prettier after every edit", or "add this MCP server to the project".
---

# Project Settings Editor

Edits **project-level** agent config files in the current repository when the user explicitly asks for a change. These files are checked into git and shared with the team, so every change is shown as a diff before writing.

## Files

| File | Purpose |
|------|---------|
| `CLAUDE.md` / `AGENTS.md` | Project instructions: build/test commands, code style, architecture notes |
| `.claude/settings.json` | Shared permissions (`allow`/`deny`/`ask`), hooks, env |
| `.claude/settings.local.json` | Personal overrides, git-ignored |
| `.mcp.json` | Project-scoped MCP servers |

## Rules

1. Make only the change the user asked for. Show the diff and wait for approval.
2. **Permissions**: prefer narrow rules (`Bash(npm run test:*)`) over broad ones (`Bash(*)`). If the user asks for something broad, explain the risk once and suggest a narrower alternative, then do what they decide.
3. Never add allow rules for reading secrets (`.env`, `~/.ssh/**`, `~/.aws/credentials`); suggest `deny` rules for them instead.
4. Put personal preferences in `settings.local.json`, team conventions in `settings.json`.
5. **MCP servers**: only add servers the user names. Reference secrets as `${ENV_VAR}` placeholders, never inline values.
6. **Hooks** run shell commands automatically; show the user the exact command and when it fires (e.g. `PostToolUse` on `Edit|Write`).
7. Validate JSON after editing (`python -m json.tool .claude/settings.json`).

See `examples/` for well-scoped configurations.
