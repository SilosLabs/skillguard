"""JSON report renderer for SkillGuard."""

from __future__ import annotations

import json

from skillguard.models import ScanReport


def render_json(report: ScanReport, *, indent: int = 2) -> str:
    """Serialize a ScanReport to formatted JSON."""
    return json.dumps(report.to_dict(), indent=indent, ensure_ascii=False) + "\n"
