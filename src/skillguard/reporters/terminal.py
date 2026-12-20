"""Clean terminal reporter with optional ANSI color support."""

from __future__ import annotations

import os
import sys

from skillguard.models import ScanReport, Severity

_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"

_SEV_COLOR: dict[Severity, str] = {
    Severity.CRITICAL: "\033[91;1m",
    Severity.HIGH: "\033[31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[37m",
}
_REC_COLOR: dict[str, str] = {
    "ALLOW": "\033[32;1m",
    "REVIEW": "\033[33;1m",
    "BLOCK": "\033[91;1m",
}


def _should_use_color(color: bool | None) -> bool:
    if color is not None:
        return color
    if os.environ.get("NO_COLOR"):
        return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def _paint(text: str, code: str, use_color: bool) -> str:
    return f"{code}{text}{_RESET}" if use_color else text


def render_terminal(report: ScanReport, *, color: bool | None = None) -> str:
    use_color = _should_use_color(color)
    lines: list[str] = [
        _paint(f"SkillGuard v{report.scanner_version} Report", _BOLD, use_color),
        "=" * 64,
        f"Target:         {report.target}",
        f"Engine:         {report.engine} | Completeness: {report.completeness.upper()}",
        f"Files scanned:  {report.scanned_files} ({report.total_bytes:,} bytes)",
    ]

    rec = _paint(report.recommendation, _REC_COLOR.get(report.recommendation, _BOLD), use_color)
    sev = _paint(report.risk_severity.value.upper(), _SEV_COLOR.get(report.risk_severity, ""), use_color)
    lines.append(f"Risk score:     {report.risk_score}/100 ({sev})")
    lines.append(f"Recommendation: {rec}")

    counts_line = ", ".join(
        f"{k.upper()}: {report.severity_counts.get(k, 0)}"
        for k in ("critical", "high", "medium", "low", "info")
    )
    lines.append(f"Findings:       {len(report.findings)} ({counts_line})")
    llm_unconfirmed = sum(1 for f in report.findings if f.llm_verdict == "unconfirmed")
    if llm_unconfirmed:
        lines.append(f"LLM disputed:   {llm_unconfirmed} finding(s) marked unconfirmed (kept and scored)")
    if report.llm_calls:
        ok = sum(1 for c in report.llm_calls if c.ok)
        tot_in = sum(u.input_tokens for u in report.inference_usage if u.input_tokens is not None)
        tot_out = sum(u.output_tokens for u in report.inference_usage if u.output_tokens is not None)
        tok_str = f" | tokens in={tot_in}, out={tot_out}" if report.inference_usage else ""
        lines.append(f"LLM telemetry:  {ok}/{len(report.llm_calls)} calls ok{tok_str} | redacted={report.redacted_secret_count}")
    if "shipped_python_bytecode" in report.notes:
        lines.append(_paint("Note: Shipped Python bytecode (__pycache__ / .pyc) was detected.", _SEV_COLOR[Severity.HIGH], use_color))
    for note in report.notes:
        if note not in {"shipped_python_bytecode", "caller_excluded_files"}:
            lines.append(f"Note: {note}")

    if report.registry_report and "comparison" in report.registry_report:
        comp = report.registry_report["comparison"]
        lines.append("")
        lines.append(_paint("Registry Comparison", _BOLD, use_color))
        lines.append("-" * 64)
        lines.append(
            f"  Added: {len(comp['added'])} | Removed: {len(comp['removed'])} | "
            f"Changed: {len(comp['changed'])} | Unmodeled: {len(comp['unmodeled_changes'])} | "
            f"Unchanged: {comp['unchanged_count']}"
        )

    if report.collection_reports:
        lines.append("")
        lines.append(_paint(f"Collection Skills ({len(report.collection_reports)})", _BOLD, use_color))
        lines.append("-" * 64)
        for entry in report.collection_reports:
            lines.append(
                f"  - {entry['skill']:<28} {entry['risk_score']:>3}/100  "
                f"{entry['recommendation']:<6} ({entry['finding_count']} findings, {entry['completeness']})"
            )

    lines.append("")
    lines.append(_paint("Analyzers", _BOLD, use_color))
    lines.append("-" * 64)
    for st in report.analyzer_statuses:
        status_label = st.status.upper().ljust(7)
        lines.append(f"  [{status_label}] {st.name:<28} {st.detail} ({st.finding_count})")

    if report.findings:
        lines.append("")
        lines.append(_paint("Findings", _BOLD, use_color))
        lines.append("-" * 64)
        for idx, f in enumerate(report.findings, start=1):
            sev_tag = _paint(f.severity.value.upper(), _SEV_COLOR[f.severity], use_color)
            loc = f"{f.file_path}:{f.line}" if f.line else f.file_path
            lines.append(f"{idx}. [{sev_tag}] {f.rule_id} — {f.title}")
            lines.append(f"   Location:    {loc} (confidence: {f.confidence.value}, analyzer: {f.analyzer})")
            lines.append(f"   Detail:      {f.message}")
            if f.evidence:
                lines.append(f"   Evidence:    {_paint(f.evidence, _DIM, use_color)}")
            if f.llm_verdict:
                lines.append(f"   LLM verdict: {f.llm_verdict}")
            if f.meta_note:
                lines.append(f"   Meta note:   {f.meta_note}")
            lines.append(f"   Remediation: {f.remediation}")
    else:
        lines.append("")
        lines.append(_paint("No security findings detected.", _REC_COLOR["ALLOW"], use_color))

    if report.excluded_files:
        lines.append("")
        lines.append(_paint(f"Excluded by --exclude ({len(report.excluded_files)})", _BOLD, use_color))
        lines.append("-" * 64)
        for path in report.excluded_files[:20]:
            lines.append(f"  - {path}")

    if report.skipped_files:
        lines.append("")
        lines.append(_paint(f"Skipped files ({len(report.skipped_files)})", _BOLD, use_color))
        lines.append("-" * 64)
        for path, reason in report.skipped_files[:20]:
            lines.append(f"  - {path}: {reason}")
        if len(report.skipped_files) > 20:
            lines.append(f"  ... and {len(report.skipped_files) - 20} more")

    return "\n".join(lines) + "\n"
