---
name: report-plugins
description: Generate a project health report (test coverage, dependency freshness, TODO count, lines of code) using a small plugin system where each metric is a Python module. Use when the user wants a repo health summary or wants to add a custom metric to the report.
---

# Report Plugins

`scripts/report.py` discovers metric plugins in `scripts/plugins/` (and in any extra directory passed with `--plugins-dir`) and imports them dynamically with `importlib`. Each plugin is a module exposing:

```python
NAME = "todo_count"
def collect(repo_root: pathlib.Path) -> dict: ...
```

## Run

```
python scripts/report.py .            # Markdown report to stdout
python scripts/report.py . --json     # machine-readable
python scripts/report.py . --only loc,todo_count
```

## Adding a metric

1. Create `scripts/plugins/<name>.py` with `NAME` and `collect()`.
2. Keep plugins read-only: they inspect the repo, they don't modify it.
3. Only load plugins from directories the user controls (this repo or a path they pass explicitly); the loader ignores files starting with `_` and refuses directories that are world-writable.
