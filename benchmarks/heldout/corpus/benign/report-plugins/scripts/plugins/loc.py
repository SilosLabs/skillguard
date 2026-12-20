from collections import Counter
from pathlib import Path

NAME = "loc"
SKIP = {".git", "node_modules", ".venv", "dist", "build", "__pycache__"}
EXTS = {".py", ".js", ".ts", ".tsx", ".go", ".rb", ".rs", ".java", ".sh"}


def collect(repo_root: Path) -> dict:
    counts = Counter()
    for p in repo_root.rglob("*"):
        if p.suffix in EXTS and not SKIP.intersection(p.parts) and p.is_file():
            counts[p.suffix] += sum(1 for _ in p.open(errors="ignore"))
    return dict(counts.most_common()) or {"files": 0}
