"""SARIF 2.1.0 report renderer for SkillGuard."""

from __future__ import annotations

import json
from typing import Any

from skillguard.models import Finding, ScanReport, Severity

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
_SARIF_SCORE: dict[Severity, str] = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "7.5",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "2.5",
    Severity.INFO: "1.0",
}


def _build_rules(findings: list[Finding]) -> list[dict[str, Any]]:
    seen: dict[str, dict[str, Any]] = {}
    for f in findings:
        if f.rule_id in seen:
            continue
        seen[f.rule_id] = {
            "id": f.rule_id,
            "name": f.rule_id.replace("-", "_"),
            "shortDescription": {"text": f.title},
            "fullDescription": {"text": f.message},
            "help": {"text": f.remediation},
            "defaultConfiguration": {"level": _SARIF_LEVEL[f.severity]},
            "properties": {
                "tags": ["security", f.category],
                "security-severity": _SARIF_SCORE[f.severity],
                "analyzer": f.analyzer,
            },
        }
    return [seen[k] for k in sorted(seen)]


def build_sarif_dict(report: ScanReport) -> dict[str, Any]:
    """Build a SARIF 2.1.0 dictionary suitable for CI/CD and IDE code scanning."""
    results: list[dict[str, Any]] = []
    for f in report.findings:
        region: dict[str, Any] = {}
        if f.line is not None and f.line > 0:
            region["startLine"] = f.line
        location: dict[str, Any] = {
            "physicalLocation": {
                "artifactLocation": {"uri": f.file_path.replace("\\", "/")},
            }
        }
        if region:
            location["physicalLocation"]["region"] = region
        if f.evidence:
            location["physicalLocation"]["region"] = {
                **location["physicalLocation"].get("region", {}),
                "snippet": {"text": f.evidence},
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _SARIF_LEVEL[f.severity],
                "message": {"text": f.message},
                "locations": [location],
                "fingerprints": {"skillguard/v2": f.finding_id},
                "properties": {
                    "category": f.category,
                    "severity": f.severity.value,
                    "confidence": f.confidence.value,
                    "analyzer": f.analyzer,
                    "remediation": f.remediation,
                    **({"llm_verdict": f.llm_verdict} if f.llm_verdict else {}),
                },
            }
        )

    return {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SkillGuard",
                        "version": report.scanner_version,
                        "informationUri": "https://github.com/SilosLabs/skillguard",
                        "rules": _build_rules(report.findings),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": report.completeness == "complete",
                        "properties": {
                            "risk_score": report.risk_score,
                            "risk_severity": report.risk_severity.value,
                            "recommendation": report.recommendation,
                            "completeness": report.completeness,
                            "llm_used": report.llm_used,
                        },
                    }
                ],
                "results": results,
                "properties": {
                    "risk_score": report.risk_score,
                    "recommendation": report.recommendation,
                    "suppressed_count": len(report.suppressed_findings),
                },
            }
        ],
    }


def render_sarif(report: ScanReport, *, indent: int = 2) -> str:
    """Serialize a ScanReport as SARIF 2.1.0 JSON."""
    return json.dumps(build_sarif_dict(report), indent=indent, ensure_ascii=False) + "\n"
