"""Finding deduplication and risk scoring."""

from __future__ import annotations

from collections import Counter

from skillguard.models import Finding, Severity


# A score at or above this is always BLOCK, and BLOCK always has at least this score.
BLOCK_SCORE = 45


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Deduplicate findings and sort highest severity first."""
    seen: dict[tuple[str, str, int | None, str], Finding] = {}
    for finding in findings:
        key = finding.dedupe_key()
        existing = seen.get(key)
        if existing is None or finding.severity.rank > existing.severity.rank:
            seen[key] = finding
    return sorted(
        seen.values(),
        key=lambda f: (-f.severity.rank, -f.confidence.factor, f.file_path, f.line or 0, f.rule_id),
    )


def compute_risk_score(findings: list[Finding], *, has_bytecode: bool = False) -> tuple[int, Severity, str]:
    """Compute a 0–100 risk score with diminishing returns per rule.

    The score and the verdict always agree: any CRITICAL finding means BLOCK, so it also lifts the score to
    ``BLOCK_SCORE``. That lets a score threshold (``--fail-above 44``) catch every BLOCK.
    """
    if not findings and not has_bytecode:
        return 0, Severity.LOW, "ALLOW"

    per_rule_counts: Counter[str] = Counter()
    raw_score = 0.0
    max_sev = Severity.LOW

    for finding in findings:
        if finding.severity.rank > max_sev.rank:
            max_sev = finding.severity
        seen_count = per_rule_counts[finding.rule_id]
        per_rule_counts[finding.rule_id] += 1
        # First occurrence counts full weight; subsequent repeats decay sharply.
        decay = 1.0 if seen_count == 0 else (0.35 if seen_count == 1 else 0.15)
        raw_score += finding.severity.base_weight * finding.confidence.factor * decay

    if has_bytecode:
        raw_score += 18.0
        if max_sev.rank < Severity.HIGH.rank:
            max_sev = Severity.HIGH

    score = min(100, int(round(raw_score)))
    if max_sev is Severity.CRITICAL:
        score = max(score, BLOCK_SCORE)

    if score >= 75 or max_sev is Severity.CRITICAL:
        severity = Severity.CRITICAL if max_sev is Severity.CRITICAL or score >= 85 else Severity.HIGH
        recommendation = "BLOCK"
    elif score >= BLOCK_SCORE:
        severity = Severity.HIGH
        recommendation = "BLOCK"
    elif score >= 20:
        severity = Severity.MEDIUM
        recommendation = "REVIEW"
    else:
        severity = Severity.LOW
        recommendation = "ALLOW"

    return score, severity, recommendation


def count_by_severity(findings: list[Finding]) -> dict[str, int]:
    counts = {sev.value: 0 for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)}
    for finding in findings:
        counts[finding.severity.value] = counts.get(finding.severity.value, 0) + 1
    return counts
