"""Parallel fan-out/fan-in graph workflow engine, baseline suppression, transitive & batch scanning."""

from __future__ import annotations

import json
import shutil
from collections import deque
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from skillguard import __version__
from skillguard.analyzers import build_default_analyzers
from skillguard.loader import discover_skill_children, load_target, uninspected_skips
from skillguard.meta_analyzer import run_meta_analyzer
from skillguard.models import (
    Analyzer,
    AnalyzerStatus,
    Finding,
    InferenceUsageRecord,
    LedgerEntry,
    LLMCallRecord,
    ScanContext,
    ScanReport,
    Severity,
)
from skillguard.providers import LLMClient, create_llm_client
from skillguard.scoring import BLOCK_SCORE, compute_risk_score, count_by_severity, deduplicate_findings
from skillguard.snapshot import build_manifest_snapshot
from skillguard.suppression import Baseline, load_baseline, partition_findings
from skillguard.transitive import TransitiveConfig, extract_referenced_targets


def _load_previous_snapshot(path: str | Path | None) -> dict[str, Any] | None:
    if path is None:
        return None
    p = Path(path).expanduser()
    if not p.exists() or not p.is_file():
        raise FileNotFoundError(f"Previous snapshot not found: {p}")
    data = json.loads(p.read_text(encoding="utf-8-sig"))
    if isinstance(data, dict) and isinstance(data.get("manifest_snapshot"), dict):
        return data["manifest_snapshot"]
    if isinstance(data, dict) and "tools" in data:
        return data
    raise ValueError("Previous snapshot file must be a SkillGuard JSON report or manifest_snapshot object.")


def _run_analyzer_node(
    analyzer: Analyzer,
    context: ScanContext,
) -> tuple[list[Finding], AnalyzerStatus, list[LLMCallRecord], list[InferenceUsageRecord]]:
    if not context.budget.check_deadline():
        return (
            [],
            AnalyzerStatus(analyzer.name, "partial", "skipped: workflow time budget exceeded", 0),
            [],
            [],
        )
    try:
        findings, status = analyzer.run(context)
    except Exception as exc:
        return (
            [],
            AnalyzerStatus(getattr(analyzer, "name", analyzer.__class__.__name__), "error", str(exc), 0),
            [],
            [],
        )
    calls = list(getattr(analyzer, "last_calls", []) or [])
    usage = list(getattr(analyzer, "last_usage", []) or [])
    return findings, status, calls, usage


def _execute_graph(
    context: ScanContext,
    active_analyzers: list[Analyzer],
    *,
    baseline: Baseline | None,
    show_suppressed: bool,
    max_workers: int,
) -> ScanReport:
    context.budget.record_files(len(context.files))
    context.budget.record_bytes(context.total_bytes)

    raw_findings: list[Finding] = []
    statuses: list[AnalyzerStatus] = []
    llm_calls: list[LLMCallRecord] = []
    usage_records: list[InferenceUsageRecord] = []

    worker_count = max(1, min(max_workers, len(active_analyzers) or 1))
    ordered_results: dict[str, tuple[list[Finding], AnalyzerStatus, list[LLMCallRecord], list[InferenceUsageRecord]]] = {}
    with ThreadPoolExecutor(max_workers=worker_count) as pool:
        future_map = {
            pool.submit(_run_analyzer_node, analyzer, context): analyzer.name
            for analyzer in active_analyzers
        }
        for future in as_completed(future_map):
            ordered_results[future_map[future]] = future.result()

    for analyzer in active_analyzers:
        found, status, calls, usages = ordered_results[analyzer.name]
        raw_findings.extend(found)
        statuses.append(status)
        llm_calls.extend(calls)
        usage_records.extend(usages)

    deduped = deduplicate_findings(raw_findings)
    reviewed, meta_status, meta_calls, meta_usage = run_meta_analyzer(context, deduped)
    statuses.append(meta_status)
    llm_calls.extend(meta_calls)
    usage_records.extend(meta_usage)

    # Apply baseline suppression before scoring
    active_findings, suppressed = partition_findings(
        reviewed, baseline, local_file_cache=context.local_file_cache
    )

    completeness = "complete"
    if context.excluded_files or context.budget.exhausted:
        completeness = "partial"
    if any(s.status in {"error", "partial"} for s in statuses):
        completeness = "partial"
    uninspected = uninspected_skips(context.skipped_files)
    if uninspected:
        completeness = "partial"
        shown = ", ".join(f"{p} ({r})" for p, r in uninspected[:5])
        more = f" +{len(uninspected) - 5} more" if len(uninspected) > 5 else ""
        context.ledger.append(
            LedgerEntry("finalize", ".", "partial", f"{len(uninspected)} file(s) not inspected: {shown}{more}")
        )
    if context.excluded_files:
        context.ledger.append(
            LedgerEntry("finalize", ".", "partial", f"{len(context.excluded_files)} file(s) excluded by caller")
        )
    if context.budget.exhausted:
        context.ledger.append(LedgerEntry("finalize", ".", "partial", "; ".join(context.budget.reasons)))

    has_bytecode = "shipped_python_bytecode" in context.notes
    score, severity, recommendation = compute_risk_score(active_findings, has_bytecode=has_bytecode)
    if completeness == "partial" and recommendation == "ALLOW":
        recommendation = "REVIEW"

    llm_used = any(c.ok for c in llm_calls)
    return ScanReport(
        target=context.target,
        scanner_version=__version__,
        scanned_files=len(context.files),
        total_bytes=context.total_bytes,
        risk_score=score,
        risk_severity=severity,
        recommendation=recommendation,
        findings=active_findings,
        analyzer_statuses=statuses,
        skipped_files=context.skipped_files,
        excluded_files=context.excluded_files,
        exclude_patterns=context.exclude_patterns,
        notes=context.notes,
        severity_counts=count_by_severity(active_findings),
        completeness=completeness,
        engine="parallel_graph",
        origin=context.origin,
        llm_used=llm_used,
        llm_calls=llm_calls,
        inference_usage=usage_records,
        ledger=context.ledger,
        redacted_secret_count=sum(context.redaction_counts.values()),
        manifest_snapshot=build_manifest_snapshot(context),
        suppressed_findings=suppressed if show_suppressed else [],
    )


def scan_target(
    target: str | Path,
    *,
    analyzers: Sequence[Analyzer] | None = None,
    extra_yara_dir: str | Path | None = None,
    exclude_patterns: list[str] | None = None,
    previous_snapshot_path: str | Path | None = None,
    baseline_path: str | Path | None = None,
    baseline: Baseline | None = None,
    show_suppressed: bool = False,
    skip_exact_paths: set[Path] | None = None,
    enable_osv: bool = True,
    transitive: bool = False,
    transitive_depth: int = 1,
    transitive_allow_prefixes: Sequence[str] = (),
    transitive_deny_prefixes: Sequence[str] = (),
    use_llm: bool = False,
    provider: str | None = None,
    model: str | None = None,
    llm_client: LLMClient | None = None,
    max_workers: int = 8,
) -> ScanReport:
    """Resolve input, run the parallel graph workflow, apply baseline/transitive, return ScanReport."""
    prev_snapshot = _load_previous_snapshot(previous_snapshot_path)
    active_baseline = baseline
    exact_skips: set[Path] = set(skip_exact_paths or set())
    if baseline_path is not None:
        bp = Path(baseline_path).expanduser().resolve()
        if active_baseline is None:
            active_baseline = load_baseline(bp)
        exact_skips.add(bp)

    client: LLMClient | None = llm_client
    if use_llm and client is None:
        client = create_llm_client(provider_name=provider, model=model)

    context = load_target(
        target,
        extra_yara_dir=extra_yara_dir,
        exclude_patterns=exclude_patterns,
        skip_exact_paths=exact_skips,
    )
    context.previous_manifest = prev_snapshot
    context.use_llm = use_llm and client is not None
    context.llm_client = client
    context.enable_osv = enable_osv

    active_analyzers = list(analyzers) if analyzers is not None else build_default_analyzers()
    try:
        report = _execute_graph(
            context,
            active_analyzers,
            baseline=active_baseline,
            show_suppressed=show_suppressed,
            max_workers=max_workers,
        )
        if transitive:
            _run_transitive_expansion(
                context,
                report,
                config=TransitiveConfig(
                    max_depth=max(1, transitive_depth),
                    allow_prefixes=tuple(transitive_allow_prefixes),
                    deny_prefixes=tuple(transitive_deny_prefixes),
                ),
                enable_osv=enable_osv,
                extra_yara_dir=extra_yara_dir,
                use_llm=use_llm,
                llm_client=client,
                max_workers=max_workers,
            )
        return report
    finally:
        if context.temp_dir is not None:
            shutil.rmtree(context.temp_dir, ignore_errors=True)


def _run_transitive_expansion(
    root_context: ScanContext,
    report: ScanReport,
    *,
    config: TransitiveConfig,
    enable_osv: bool,
    extra_yara_dir: str | Path | None,
    use_llm: bool,
    llm_client: LLMClient | None,
    max_workers: int,
) -> None:
    queue: deque[tuple[str, int]] = deque()
    for url in extract_referenced_targets(root_context):
        if config.allows(url):
            queue.append((url, 1))
    config.visited.add(root_context.target)

    combined_findings = list(report.findings)
    while queue:
        url, depth = queue.popleft()
        if url in config.visited:
            continue
        if len(report.transitive_sources) >= config.max_targets:
            report.transitive_truncated = True
            report.completeness = "partial"
            break
        config.visited.add(url)
        report.transitive_sources.append(url)
        try:
            child_ctx = load_target(url, extra_yara_dir=extra_yara_dir)
            child_ctx.use_llm = use_llm and llm_client is not None
            child_ctx.llm_client = llm_client
            child_ctx.enable_osv = enable_osv
            try:
                child_rep = _execute_graph(
                    child_ctx,
                    build_default_analyzers(),
                    baseline=None,
                    show_suppressed=False,
                    max_workers=max_workers,
                )
                for f in child_rep.findings:
                    combined_findings.append(
                        Finding(
                            f.rule_id, f.title, f.category, f.severity, f.confidence,
                            f"{url}::{f.file_path}", f.line, f.message, f.remediation, f.evidence, f.analyzer,
                        )
                    )
                if depth < config.max_depth:
                    for nxt in extract_referenced_targets(child_ctx):
                        if nxt not in config.visited and config.allows(nxt):
                            queue.append((nxt, depth + 1))
            finally:
                if child_ctx.temp_dir is not None:
                    shutil.rmtree(child_ctx.temp_dir, ignore_errors=True)
        except Exception as exc:
            report.notes.append(f"transitive fetch failed for {url}: {exc}")
            report.completeness = "partial"
            report.transitive_truncated = True

    if combined_findings != report.findings:
        report.findings = deduplicate_findings(combined_findings)
        has_bytecode = "shipped_python_bytecode" in report.notes
        score, sev, rec = compute_risk_score(report.findings, has_bytecode=has_bytecode)
        report.risk_score = score
        report.risk_severity = sev
        report.recommendation = "REVIEW" if (report.completeness == "partial" and rec == "ALLOW") else rec
        report.severity_counts = count_by_severity(report.findings)


def scan_collection(
    root: str | Path,
    *,
    max_skills: int = 32,
    extra_yara_dir: str | Path | None = None,
    enable_osv: bool = True,
    use_llm: bool = False,
    provider: str | None = None,
    model: str | None = None,
    llm_client: LLMClient | None = None,
    max_workers: int = 8,
    parallel_skills: int = 1,
) -> ScanReport:
    """Scan immediate child skill directories independently (optionally in parallel)."""
    children, omitted = discover_skill_children(root, max_skills=max_skills)
    if len(children) == 1 and children[0] == Path(root).expanduser().resolve():
        return scan_target(
            children[0],
            extra_yara_dir=extra_yara_dir,
            enable_osv=enable_osv,
            use_llm=use_llm,
            provider=provider,
            model=model,
            llm_client=llm_client,
            max_workers=max_workers,
        )

    def _one(child: Path) -> tuple[Path, ScanReport]:
        return child, scan_target(
            child,
            extra_yara_dir=extra_yara_dir,
            enable_osv=enable_osv,
            use_llm=use_llm,
            provider=provider,
            model=model,
            llm_client=llm_client,
            max_workers=max_workers,
        )

    results: list[tuple[Path, ScanReport]] = []
    if parallel_skills > 1 and len(children) > 1:
        with ThreadPoolExecutor(max_workers=min(parallel_skills, len(children))) as pool:
            for item in pool.map(_one, children):
                results.append(item)
    else:
        for child in children:
            results.append(_one(child))

    all_findings: list[Finding] = []
    all_calls: list[LLMCallRecord] = []
    all_usage: list[InferenceUsageRecord] = []
    summaries: list[dict[str, Any]] = []
    total_files = 0
    total_bytes = 0
    total_redacted = 0
    max_score = 0
    worst_severity = Severity.LOW
    any_partial = omitted > 0
    any_bytecode = False

    for child, rep in results:
        total_files += rep.scanned_files
        total_bytes += rep.total_bytes
        total_redacted += rep.redacted_secret_count
        max_score = max(max_score, rep.risk_score)
        if rep.risk_severity.rank > worst_severity.rank:
            worst_severity = rep.risk_severity
        if rep.completeness != "complete":
            any_partial = True
        if "shipped_python_bytecode" in rep.notes:
            any_bytecode = True
        all_calls.extend(rep.llm_calls)
        all_usage.extend(rep.inference_usage)
        for f in rep.findings:
            all_findings.append(
                Finding(
                    f.rule_id, f.title, f.category, f.severity, f.confidence,
                    f"{child.name}/{f.file_path}", f.line, f.message, f.remediation, f.evidence, f.analyzer, meta_note=f.meta_note, llm_verdict=f.llm_verdict,
                )
            )
        summaries.append(
            {
                "skill": child.name,
                "path": str(child),
                "risk_score": rep.risk_score,
                "risk_severity": rep.risk_severity.value,
                "recommendation": rep.recommendation,
                "finding_count": len(rep.findings),
                "completeness": rep.completeness,
            }
        )

    notes: list[str] = []
    if omitted:
        notes.append(f"max_skills limit ({max_skills}) reached; {omitted} child skill(s) omitted")
    if any_bytecode:
        notes.append("shipped_python_bytecode")

    recommendation = "BLOCK" if max_score >= BLOCK_SCORE or worst_severity is Severity.CRITICAL else ("REVIEW" if max_score >= 20 or any_partial else "ALLOW")
    return ScanReport(
        target=str(root),
        scanner_version=__version__,
        scanned_files=total_files,
        total_bytes=total_bytes,
        risk_score=max_score,
        risk_severity=worst_severity,
        recommendation=recommendation,
        findings=deduplicate_findings(all_findings),
        analyzer_statuses=[
            AnalyzerStatus(
                name="collection_scan",
                status="partial" if omitted else "ok",
                detail=f"scanned {len(children)} skill(s)" + (f", omitted {omitted}" if omitted else ""),
                finding_count=len(all_findings),
            )
        ],
        notes=notes,
        severity_counts=count_by_severity(all_findings),
        completeness="partial" if any_partial else "complete",
        engine="parallel_graph",
        origin={"kind": "recursive_collection", "path": str(Path(root).expanduser().resolve())},
        llm_used=any(c.ok for c in all_calls),
        llm_calls=all_calls,
        inference_usage=all_usage,
        redacted_secret_count=total_redacted,
        collection_reports=summaries,
    )


def build_langgraph_workflow() -> Any:
    """Optional LangGraph StateGraph wrapper when ``skillguard[langgraph]`` is installed."""
    from langgraph.graph import END, START, StateGraph  # type: ignore[import-untyped]

    def _run_node(state: dict[str, Any]) -> dict[str, Any]:
        report = scan_target(
            state["input_path"],
            extra_yara_dir=state.get("yara_dir"),
            exclude_patterns=state.get("exclude_patterns"),
            previous_snapshot_path=state.get("previous_snapshot"),
            baseline_path=state.get("baseline_path"),
            enable_osv=bool(state.get("enable_osv", True)),
            use_llm=bool(state.get("use_llm", False)),
            provider=state.get("provider"),
            model=state.get("model"),
        )
        return {"report": report, "risk_score": report.risk_score, "findings": report.findings}

    graph = StateGraph(dict)
    graph.add_node("scan", _run_node)
    graph.add_edge(START, "scan")
    graph.add_edge("scan", END)
    return graph.compile()
