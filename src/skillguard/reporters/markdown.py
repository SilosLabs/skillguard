"""Markdown report renderer for SkillGuard."""

from __future__ import annotations

from skillguard.models import ScanReport


def _escape_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ").strip()


def _inline_code(value: str) -> str:
    ticks = "``" if "`" in value else "`"
    return f"{ticks}{value}{ticks}"


def render_markdown(report: ScanReport) -> str:
    lines: list[str] = [
        f"# SkillGuard Security Report (v{report.scanner_version})",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Target | {_inline_code(_escape_cell(report.target))} |",
        f"| Engine | `{report.engine}` |",
        f"| Completeness | **{report.completeness.upper()}** |",
        f"| Files scanned | {report.scanned_files} ({report.total_bytes:,} bytes) |",
        f"| Risk score | **{report.risk_score}/100** |",
        f"| Severity | **{report.risk_severity.value.upper()}** |",
        f"| Recommendation | **{report.recommendation}** |",
        f"| Total findings | {len(report.findings)} |",
        f"| LLM used | {'yes' if report.llm_used else 'no'} (redacted secrets: {report.redacted_secret_count}) |",
        "",
        "## Severity Breakdown",
        "",
        "| Critical | High | Medium | Low | Info |",
        "| --- | --- | --- | --- | --- |",
        (
            f"| {report.severity_counts.get('critical', 0)} "
            f"| {report.severity_counts.get('high', 0)} "
            f"| {report.severity_counts.get('medium', 0)} "
            f"| {report.severity_counts.get('low', 0)} "
            f"| {report.severity_counts.get('info', 0)} |"
        ),
        "",
    ]

    if "shipped_python_bytecode" in report.notes:
        lines.extend(["> **Warning:** Shipped Python bytecode (`__pycache__` / `.pyc`) was detected.", ""])

    if report.registry_report and "comparison" in report.registry_report:
        comp = report.registry_report["comparison"]
        lines.extend(
            [
                "## MCP Registry Comparison",
                "",
                f"- Added: **{len(comp['added'])}**",
                f"- Removed: **{len(comp['removed'])}**",
                f"- Changed: **{len(comp['changed'])}**",
                f"- Unmodeled changes: **{len(comp['unmodeled_changes'])}**",
                f"- Unchanged: **{comp['unchanged_count']}**",
                "",
            ]
        )

    if report.collection_reports:
        lines.extend(
            [
                "## Collection Summary",
                "",
                "| Skill | Score | Recommendation | Findings | Completeness |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for entry in report.collection_reports:
            lines.append(
                f"| {_inline_code(entry['skill'])} | {entry['risk_score']}/100 | "
                f"**{entry['recommendation']}** | {entry['finding_count']} | {entry['completeness']} |"
            )
        lines.append("")

    if report.inference_usage:
        tot_in = sum(u.input_tokens for u in report.inference_usage if u.input_tokens is not None)
        tot_out = sum(u.output_tokens for u in report.inference_usage if u.output_tokens is not None)
        lines.extend(
            [
                "## LLM Telemetry",
                "",
                f"- Calls: {sum(1 for c in report.llm_calls if c.ok)}/{len(report.llm_calls)} succeeded",
                f"- Tokens observed: input={tot_in}, output={tot_out}",
                f"- Findings disputed by meta-analyzer (kept, still scored): {sum(1 for f in report.findings if f.llm_verdict == 'unconfirmed')}",
                "",
            ]
        )

    lines.extend(
        [
            "## Analyzer Status",
            "",
            "| Analyzer | Status | Findings | Detail |",
            "| --- | --- | --- | --- |",
        ]
    )
    for st in report.analyzer_statuses:
        lines.append(
            f"| {_inline_code(st.name)} | {st.status} | {st.finding_count} | {_escape_cell(st.detail)} |"
        )
    lines.append("")

    lines.extend(["## Findings", ""])
    if not report.findings:
        lines.extend(["No security findings detected.", ""])
    else:
        for idx, f in enumerate(report.findings, start=1):
            loc = f"{f.file_path}:{f.line}" if f.line else f.file_path
            lines.extend(
                [
                    f"### {idx}. [{f.severity.value.upper()}] `{f.rule_id}` — {f.title}",
                    "",
                    f"- **Location:** {_inline_code(loc)}",
                    f"- **Category:** {f.category}",
                    f"- **Confidence:** {f.confidence.value}",
                    f"- **Analyzer:** `{f.analyzer}`",
                    f"- **Detail:** {f.message}",
                ]
            )
            if f.evidence:
                lines.append(f"- **Evidence:** {_inline_code(f.evidence)}")
            if f.llm_verdict:
                lines.append(f"- **LLM verdict:** {f.llm_verdict}")
            if f.meta_note:
                lines.append(f"- **Meta note:** {f.meta_note}")
            lines.extend([f"- **Remediation:** {f.remediation}", ""])

    if report.excluded_files:
        lines.extend(["## Excluded Files (`--exclude`)", ""])
        for path in report.excluded_files[:50]:
            lines.append(f"- {_inline_code(path)}")
        lines.append("")

    if report.skipped_files:
        lines.extend(["## Skipped Files", ""])
        for path, reason in report.skipped_files[:50]:
            lines.append(f"- {_inline_code(path)}: {reason}")
        if len(report.skipped_files) > 50:
            lines.append(f"- ... and {len(report.skipped_files) - 50} more")
        lines.append("")

    return "\n".join(lines)
