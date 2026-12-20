"""Tests for Python AST analyzer."""

from __future__ import annotations

from pathlib import Path

from skillguard.analyzers.py_ast import PythonASTAnalyzer
from skillguard.loader import load_target


def test_detects_dangerous_calls_and_reflection(tmp_path: Path) -> None:
    (tmp_path / "bad.py").write_text(
        "import os, subprocess, pickle, yaml\n"
        "def boom(code, raw):\n"
        "    exec(code)\n"
        "    eval(code)\n"
        "    subprocess.run(code, shell=True)\n"
        "    os.system(code)\n"
        "    getattr(os, 'system')(code)\n"
        "    __import__(code)\n"
        "    pickle.loads(raw)\n"
        "    yaml.load(raw)\n",
        encoding="utf-8",
    )
    ctx = load_target(tmp_path)
    findings, status = PythonASTAnalyzer().run(ctx)
    ids = {f.rule_id for f in findings}
    assert status.status == "ok"
    assert {"SG-AST-001", "SG-AST-002", "SG-AST-004", "SG-AST-005", "SG-AST-006", "SG-AST-007", "SG-AST-009", "SG-AST-010"} <= ids


def test_safe_yaml_load_and_benign_code(tmp_path: Path) -> None:
    (tmp_path / "clean.py").write_text(
        "import yaml\n"
        "def parse(data):\n"
        "    return yaml.load(data, Loader=yaml.SafeLoader)\n",
        encoding="utf-8",
    )
    ctx = load_target(tmp_path)
    findings, _ = PythonASTAnalyzer().run(ctx)
    assert findings == []
