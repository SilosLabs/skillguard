#!/usr/bin/env python3
import argparse
import importlib.util
import json
import stat
import sys
from pathlib import Path

BUILTIN = Path(__file__).parent / "plugins"


def load_plugins(dirs, only):
    plugins = []
    for d in dirs:
        d = Path(d).resolve()
        if d.stat().st_mode & stat.S_IWOTH:
            print(f"skipping world-writable plugin dir {d}", file=sys.stderr)
            continue
        for path in sorted(d.glob("*.py")):
            if path.name.startswith("_"):
                continue
            spec = importlib.util.spec_from_file_location(f"report_plugin_{path.stem}", path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            if not hasattr(module, "collect"):
                continue
            name = getattr(module, "NAME", path.stem)
            if only and name not in only:
                continue
            plugins.append((name, module.collect))
    return plugins


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("repo", type=Path)
    ap.add_argument("--plugins-dir", action="append", default=[])
    ap.add_argument("--only")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    only = set(a.only.split(",")) if a.only else None
    results = {}
    for name, collect in load_plugins([BUILTIN, *a.plugins_dir], only):
        try:
            results[name] = collect(a.repo.resolve())
        except Exception as exc:  # a broken plugin shouldn't kill the report
            results[name] = {"error": str(exc)}

    if a.json:
        print(json.dumps(results, indent=2, default=str))
        return
    print(f"# Health report: {a.repo.resolve().name}\n")
    for name, data in results.items():
        print(f"## {name}")
        for k, v in data.items():
            print(f"- **{k}**: {v}")
        print()


if __name__ == "__main__":
    main()
