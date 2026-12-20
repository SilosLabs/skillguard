"""Tests for 5 bundled YARA rule sets and graceful skipping."""

from __future__ import annotations

import builtins
from pathlib import Path

from skillguard.analyzers.yara_scan import YaraScanAnalyzer, collect_rule_files
from skillguard.loader import load_target


def test_bundled_yara_rule_files_present() -> None:
    names = {p.name for p in collect_rule_files()}
    assert {"malware.yar", "webshells.yar", "cryptominers.yar", "hacktools.yar", "agent_skills.yar"} <= names


def test_yara_skips_cleanly_when_missing(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "a.txt").write_text("hello", encoding="utf-8")
    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "yara":
            raise ImportError("no yara")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    findings, status = YaraScanAnalyzer().run(load_target(tmp_path))
    assert findings == []
    assert status.status == "skipped"
    assert "yara-python" in status.detail
