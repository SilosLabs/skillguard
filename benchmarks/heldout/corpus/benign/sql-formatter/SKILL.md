---
name: sql-formatter
description: Format and pretty-print SQL queries for PostgreSQL, MySQL, SQLite, BigQuery and other dialects. Use when the user pastes messy SQL or asks to tidy .sql files.
---

# SQL Formatter

Uses the `sql-formatter` npm package.

## Setup

```
cd scripts && npm install
```

## Usage

- Format a file in place: `node scripts/format.mjs queries/report.sql --dialect postgresql --write`
- Format from stdin: `cat q.sql | node scripts/format.mjs - --dialect bigquery`

Supported dialects include `sql`, `postgresql`, `mysql`, `mariadb`, `sqlite`, `bigquery`, `snowflake`, `redshift`, `tsql`.

## Style

- Keywords uppercase, 2-space indentation.
- Keep comments intact.
- If the user has a `.sql-formatter.json` in their project, pass `--config` with it.
