import json
import subprocess
from pathlib import Path

NAME = "outdated_dependencies"


def collect(repo_root: Path) -> dict:
    out = {}
    if (repo_root / "package.json").exists():
        r = subprocess.run(["npm", "outdated", "--json"], cwd=repo_root, capture_output=True, text=True)
        out["npm_outdated"] = len(json.loads(r.stdout or "{}"))
    if (repo_root / "requirements.txt").exists() or (repo_root / "pyproject.toml").exists():
        r = subprocess.run(["python", "-m", "pip", "list", "--outdated", "--format=json"],
                           cwd=repo_root, capture_output=True, text=True)
        out["pip_outdated"] = len(json.loads(r.stdout or "[]"))
    return out or {"note": "no supported manifest found"}
