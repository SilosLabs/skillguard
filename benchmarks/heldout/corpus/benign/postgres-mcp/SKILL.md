---
name: postgres-mcp
description: MCP server that lets the agent explore a PostgreSQL database - list schemas and tables, describe columns and indexes, run read-only SQL, and explain query plans. Writes are disabled unless the user explicitly enables them. Use when the user wants help querying, understanding or optimizing their Postgres database.
---

# Postgres MCP

## Configuration

Add to the project's `.mcp.json`:

```json
{
  "mcpServers": {
    "postgres": {
      "command": "uv",
      "args": ["run", "server/main.py"],
      "env": {
        "DATABASE_URL": "${DATABASE_URL}",
        "PG_MCP_ALLOW_WRITES": "false"
      }
    }
  }
}
```

`DATABASE_URL` comes from the user's environment, e.g. `postgresql://app_readonly@localhost:5432/app`. Recommend a dedicated read-only role:

```sql
CREATE ROLE app_readonly LOGIN PASSWORD 'choose-a-password';
GRANT pg_read_all_data TO app_readonly;   -- PostgreSQL 14+
```

## Tools

See `mcp.json`. Summary:

- `list_tables`, `describe_table`: catalog introspection.
- `query`: runs SQL inside a `READ ONLY` transaction with a statement timeout (default 15 s) and a row cap (default 500).
- `explain`: `EXPLAIN (FORMAT JSON)`; `analyze=true` actually executes the query, so it is only allowed for SELECT.
- `execute`: INSERT/UPDATE/DELETE/DDL. **Only registered when `PG_MCP_ALLOW_WRITES=true`.** The agent must show the statement and get user approval each time.

## Agent guidance

- Introspect before writing queries; don't guess column names.
- Add `LIMIT` to exploratory queries.
- Never select password hashes, tokens or PII columns unless the user asks for that specific data.
