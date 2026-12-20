import re
from pathlib import Path

NAME = "todo_count"
PATTERN = re.compile(r"\b(TODO|FIXME|HACK|XXX)\b")


def collect(repo_root: Path) -> dict:
    counts = {"TODO": 0, "FIXME": 0, "HACK": 0, "XXX": 0}
    for p in repo_root.rglob("*"):
        if ".git" in p.parts or "node_modules" in p.parts or not p.is_file():
            continue
        try:
            for m in PATTERN.finditer(p.read_text(errors="ignore")):
                counts[m.group(1)] += 1
        except OSError:
            continue
    return counts
