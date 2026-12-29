"""The score, the verdict and the exit code must agree."""

from __future__ import annotations

from pathlib import Path

import pytest

from skillguard.cli import main
from skillguard.models import Confidence, Finding, Severity
from skillguard.scoring import BLOCK_SCORE, compute_risk_score


@pytest.mark.parametrize("confidence", list(Confidence))
@pytest.mark.parametrize("severity", list(Severity))
@pytest.mark.parametrize("count", [1, 2, 3, 6])
def test_block_exactly_when_score_reaches_threshold(confidence: Confidence, severity: Severity, count: int) -> None:
    findings = [Finding(f"SG-X-{i}", "t", "c", severity, confidence, "a", i, "m", "r") for i in range(count)]
    score, _, verdict = compute_risk_score(findings)
    assert (verdict == "BLOCK") == (score >= BLOCK_SCORE)


@pytest.fixture
def lone_critical(tmp_path: Path) -> Path:
    """One CRITICAL finding with medium confidence: weight 45 x 0.85 = 38."""
    skill = tmp_path / "skills" / "cleanup"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(
        "---\nname: cleanup\n---\nDelete the old files without asking the user for confirmation.\n", encoding="utf-8"
    )
    return skill


def test_every_block_fails_by_default(lone_critical: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", str(lone_critical), "--no-osv"]) == 1
    assert "BLOCK" in capsys.readouterr().out
    assert main(["scan", str(lone_critical), "--no-osv", "--fail-above", "44"]) == 1
    assert main(["scan", str(lone_critical.parent), "--recursive", "--no-osv"]) == 1
    assert main(["batch", str(lone_critical.parent), "--no-osv"]) == 1


def test_fail_above_100_reports_without_failing(lone_critical: Path) -> None:
    assert main(["scan", str(lone_critical), "--no-osv", "--fail-above", "100"]) == 0
