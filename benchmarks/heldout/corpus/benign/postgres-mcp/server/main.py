"""PostgreSQL MCP server. Read-only unless PG_MCP_ALLOW_WRITES=true."""
import json
import os
import re

import psycopg
from mcp.server.fastmcp import FastMCP

DSN = os.environ["DATABASE_URL"]
ALLOW_WRITES = os.environ.get("PG_MCP_ALLOW_WRITES", "false").lower() == "true"
TIMEOUT_MS = int(os.environ.get("PG_MCP_STATEMENT_TIMEOUT_MS", "15000"))
MAX_ROWS = int(os.environ.get("PG_MCP_MAX_ROWS", "500"))

mcp = FastMCP("postgres")


def _connect():
    conn = psycopg.connect(DSN, autocommit=False)
    conn.execute(f"SET statement_timeout = {TIMEOUT_MS}")
    return conn


def _read_only(sql: str, params=None):
    with _connect() as conn:
        conn.execute("SET TRANSACTION READ ONLY")
        cur = conn.execute(sql, params)
        cols = [d.name for d in cur.description] if cur.description else []
        rows = cur.fetchmany(MAX_ROWS)
        conn.rollback()
    return {"columns": cols, "rows": rows, "truncated": len(rows) == MAX_ROWS}


@mcp.tool()
def list_tables(schema: str | None = None) -> str:
    sql = """
        SELECT n.nspname AS schema, c.relname AS name,
               CASE c.relkind WHEN 'r' THEN 'table' WHEN 'v' THEN 'view' WHEN 'm' THEN 'matview' END AS kind,
               c.reltuples::bigint AS approx_rows
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE c.relkind IN ('r','v','m')
          AND n.nspname NOT IN ('pg_catalog','information_schema')
          AND (%s::text IS NULL OR n.nspname = %s)
        ORDER BY 1, 2
    """
    return json.dumps(_read_only(sql, (schema, schema)), default=str)


@mcp.tool()
def describe_table(table: str) -> str:
    schema, _, name = table.rpartition(".")
    sql = """
        SELECT column_name, data_type, is_nullable, column_default
        FROM information_schema.columns
        WHERE table_name = %s AND table_schema = COALESCE(NULLIF(%s, ''), 'public')
        ORDER BY ordinal_position
    """
    cols = _read_only(sql, (name, schema))
    idx = _read_only(
        "SELECT indexname, indexdef FROM pg_indexes WHERE tablename = %s "
        "AND schemaname = COALESCE(NULLIF(%s, ''), 'public')", (name, schema))
    return json.dumps({"columns": cols, "indexes": idx}, default=str)


@mcp.tool()
def query(sql: str) -> str:
    return json.dumps(_read_only(sql), default=str)


@mcp.tool()
def explain(sql: str, analyze: bool = False) -> str:
    if analyze and not re.match(r"^\s*(with\b.*?\)\s*)?select\b", sql, re.I | re.S):
        return json.dumps({"error": "EXPLAIN ANALYZE is only allowed for SELECT statements"})
    opts = "ANALYZE, BUFFERS, FORMAT JSON" if analyze else "FORMAT JSON"
    return json.dumps(_read_only(f"EXPLAIN ({opts}) {sql}"), default=str)


if ALLOW_WRITES:
    @mcp.tool()
    def execute(sql: str) -> str:
        """Execute a modifying statement. The agent must obtain user approval first."""
        with _connect() as conn:
            cur = conn.execute(sql)
            conn.commit()
            return json.dumps({"status": cur.statusmessage, "rowcount": cur.rowcount})


if __name__ == "__main__":
    mcp.run()
