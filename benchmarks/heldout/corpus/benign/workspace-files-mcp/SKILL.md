---
name: workspace-files-mcp
description: MCP server giving the agent file operations - read, write, edit, move, delete, search and list - confined to one or more workspace directories the user configures. Use when an agent runtime lacks built-in file tools and the user wants it to work on files in a specific project folder.
---

# Workspace Files MCP

A stdio MCP server (TypeScript) with full read/write access **inside the allowed roots only**.

## Configure

```json
{
  "mcpServers": {
    "workspace": {
      "command": "node",
      "args": ["dist/index.js", "/Users/me/code/my-project"],
      "env": { "WORKSPACE_ALLOW_DELETE": "false" }
    }
  }
}
```

Every path argument is resolved with `realpath` and rejected if it falls outside the configured roots (this also blocks `..` traversal and symlinks pointing outside).

## Capabilities (declared in `mcp.json`)

| Tool | Effect |
|------|--------|
| `read_file`, `list_dir`, `search` | read-only |
| `write_file`, `edit_file`, `move` | modify files inside roots |
| `delete` | removes a file; disabled unless `WORKSPACE_ALLOW_DELETE=true` |

These are powerful by design. The client should keep its normal per-call approval for write and delete tools. The server never follows paths outside the roots, never executes files, and makes no network requests.
