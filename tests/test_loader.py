"""Tests for safe target ingestion."""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from skillguard.loader import load_target
from skillguard.models import LimitExceededError


def test_load_directory_with_manifest_and_frontmatter(tmp_path: Path) -> None:
    skill_md = tmp_path / "SKILL.md"
    skill_md.write_text("---\nname: helper\npermissions: [network, filesystem]\n---\n# Helper\n", encoding="utf-8")
    (tmp_path / "mcp.json").write_text('{"name": "helper", "tools": []}', encoding="utf-8")
    (tmp_path / "helper.py").write_text("print('hello')\n", encoding="utf-8")

    ctx = load_target(tmp_path)
    assert len(ctx.files) == 3
    assert "SKILL.md" in ctx.frontmatter
    assert ctx.frontmatter["SKILL.md"]["permissions"] == ["network", "filesystem"]
    assert "mcp.json" in ctx.manifests


def test_load_directory_detects_bytecode(tmp_path: Path) -> None:
    cache_dir = tmp_path / "__pycache__"
    cache_dir.mkdir()
    (cache_dir / "evil.cpython-312.pyc").write_bytes(b"\x00\x01\x02")
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")

    ctx = load_target(tmp_path)
    assert "shipped_python_bytecode" in ctx.notes
    assert len(ctx.files) == 1
    assert any("__pycache__" in path for path, _ in ctx.skipped_files)


def test_load_zip_rejects_path_traversal(tmp_path: Path) -> None:
    archive = tmp_path / "bad.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("../escape.txt", "boom")

    with pytest.raises(LimitExceededError, match="Unsafe path"):
        load_target(archive)


def test_load_valid_zip(tmp_path: Path) -> None:
    archive = tmp_path / "good.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("SKILL.md", "---\nname: ok\n---\nSafe skill.\n")
        zf.writestr("run.py", "def add(a, b):\n    return a + b\n")

    ctx = load_target(archive)
    assert len(ctx.files) == 2
    assert "SKILL.md" in ctx.frontmatter


def test_load_single_file(tmp_path: Path) -> None:
    f = tmp_path / "SKILL.md"
    f.write_text("# Simple skill\n", encoding="utf-8")
    ctx = load_target(f)
    assert len(ctx.files) == 1
    assert ctx.files[0].rel_path == "SKILL.md"
