"""Core data structures, state schema, and inspection ledger for SkillGuard."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from time import monotonic
from typing import Any, Protocol


class LimitExceededError(ValueError):
    """Raised when an input exceeds safety bounds during loading."""


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @property
    def base_weight(self) -> float:
        return _SEVERITY_WEIGHT[self]


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

_SEVERITY_WEIGHT: dict[Severity, float] = {
    Severity.INFO: 0.0,
    Severity.LOW: 3.0,
    Severity.MEDIUM: 10.0,
    Severity.HIGH: 22.0,
    Severity.CRITICAL: 45.0,
}


class Confidence(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @property
    def factor(self) -> float:
        return {"low": 0.55, "medium": 0.85, "high": 1.0}[self.value]


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    title: str
    category: str
    severity: Severity
    confidence: Confidence
    file_path: str
    line: int | None
    message: str
    remediation: str
    evidence: str = ""
    analyzer: str = ""
    finding_id: str = ""
    meta_note: str = ""
    llm_verdict: str = ""  # "" (not reviewed) | "confirmed" | "unconfirmed"

    def __post_init__(self) -> None:
        if not self.finding_id:
            import hashlib
            raw = f"{self.rule_id}|{self.file_path}|{self.line}|{self.evidence[:100]}|{self.analyzer}"
            digest = hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()[:16]
            object.__setattr__(self, "finding_id", f"sg-{digest}")

    def dedupe_key(self) -> tuple[str, str, int | None, str]:
        return (self.rule_id, self.file_path, self.line, self.evidence.strip()[:100])

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "finding_id": self.finding_id,
            "rule_id": self.rule_id,
            "title": self.title,
            "category": self.category,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "file_path": self.file_path,
            "line": self.line,
            "message": self.message,
            "remediation": self.remediation,
            "evidence": self.evidence,
            "analyzer": self.analyzer,
        }
        if self.meta_note:
            data["meta_note"] = self.meta_note
        if self.llm_verdict:
            data["llm_verdict"] = self.llm_verdict
        return data


@dataclass(slots=True)
class FileItem:
    rel_path: str
    abs_path: Path | None
    raw_bytes: bytes
    text: str | None
    is_binary: bool
    size_bytes: int
    local_only: bool = False

    @property
    def suffix(self) -> str:
        return Path(self.rel_path).suffix.lower()

    @property
    def name(self) -> str:
        return Path(self.rel_path).name

    @property
    def line_count(self) -> int:
        if not self.text:
            return 0
        return self.text.count("\n") + (0 if self.text.endswith("\n") else 1)


@dataclass(slots=True)
class AnalyzerStatus:
    name: str
    status: str  # "ok" | "skipped" | "error" | "partial"
    detail: str = ""
    finding_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "detail": self.detail,
            "finding_count": self.finding_count,
        }


@dataclass(slots=True)
class LedgerEntry:
    phase: str
    path: str
    outcome: str  # "inspected" | "excluded" | "skipped" | "partial" | "error"
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "phase": self.phase,
            "path": self.path,
            "outcome": self.outcome,
            "reason": self.reason,
        }


@dataclass(slots=True)
class LLMCallRecord:
    node: str
    provider: str
    model: str
    ok: bool
    latency_ms: float = 0.0
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "node": self.node,
            "provider": self.provider,
            "model": self.model,
            "ok": self.ok,
            "latency_ms": round(self.latency_ms, 2),
            "error": self.error,
        }


@dataclass(slots=True)
class InferenceUsageRecord:
    node: str
    provider: str
    model: str
    input_tokens: int | None = None
    output_tokens: int | None = None
    total_tokens: int | None = None
    cost_usd: float | None = None  # when the provider reports it (e.g. the Claude CLI's JSON output)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "node": self.node,
            "provider": self.provider,
            "model": self.model,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "total_tokens": self.total_tokens,
        }
        if self.cost_usd is not None:
            data["cost_usd"] = self.cost_usd
        return data


@dataclass(slots=True)
class ResourceBudget:
    max_seconds: float = 600.0
    max_bytes: int = 64 * 1024 * 1024
    max_files: int = 5_000
    started_at: float = field(default_factory=monotonic)
    scanned_bytes: int = 0
    scanned_files: int = 0
    exhausted: bool = False
    reasons: list[str] = field(default_factory=list)

    def remaining_seconds(self) -> float:
        return max(0.0, self.max_seconds - (monotonic() - self.started_at))

    def record_bytes(self, count: int) -> None:
        self.scanned_bytes += max(0, count)
        if self.scanned_bytes > self.max_bytes:
            self.exhausted = True
            self._note(f"byte budget {self.max_bytes} exceeded")

    def record_files(self, count: int) -> None:
        self.scanned_files += max(0, count)
        if self.scanned_files > self.max_files:
            self.exhausted = True
            self._note(f"file budget {self.max_files} exceeded")

    def check_deadline(self) -> bool:
        if self.remaining_seconds() <= 0:
            self.exhausted = True
            self._note(f"time budget {self.max_seconds}s exceeded")
            return False
        return True

    def _note(self, reason: str) -> None:
        if reason not in self.reasons and len(self.reasons) < 64:
            self.reasons.append(reason)


@dataclass(slots=True)
class ScanContext:
    target: str
    root_name: str
    files: list[FileItem]
    manifests: dict[str, dict[str, Any]] = field(default_factory=dict)
    frontmatter: dict[str, dict[str, Any]] = field(default_factory=dict)
    local_file_cache: dict[str, str] = field(default_factory=dict)
    llm_file_cache: dict[str, str] = field(default_factory=dict)
    redaction_counts: dict[str, int] = field(default_factory=dict)
    skipped_files: list[tuple[str, str]] = field(default_factory=list)
    excluded_files: list[str] = field(default_factory=list)
    exclude_patterns: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    ledger: list[LedgerEntry] = field(default_factory=list)
    budget: ResourceBudget = field(default_factory=ResourceBudget)
    extra_yara_dir: Path | None = None
    origin: dict[str, str] = field(default_factory=dict)
    temp_dir: Path | None = None
    previous_manifest: dict[str, Any] | None = None
    use_llm: bool = False
    llm_client: Any = None
    enable_osv: bool = True
    dependency_findings: list[dict[str, Any]] = field(default_factory=list)
    existing_findings: list[Finding] = field(default_factory=list)

    @property
    def text_files(self) -> list[FileItem]:
        return [item for item in self.files if item.text is not None and not item.is_binary]

    @property
    def python_files(self) -> list[FileItem]:
        return [item for item in self.text_files if item.suffix in {".py", ".pyw"}]

    @property
    def js_files(self) -> list[FileItem]:
        return [item for item in self.text_files if item.suffix in {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}]

    @property
    def shell_files(self) -> list[FileItem]:
        return [
            item
            for item in self.text_files
            if item.suffix in {".sh", ".bash", ".zsh", ".ksh", ".ps1"}
            or (item.text or "").startswith("#!/bin/sh")
            or (item.text or "").startswith("#!/bin/bash")
            or (item.text or "").startswith("#!/usr/bin/env bash")
            or (item.text or "").startswith("#!/usr/bin/env sh")
        ]

    @property
    def total_bytes(self) -> int:
        return sum(item.size_bytes for item in self.files)


@dataclass(slots=True)
class ScanReport:
    target: str
    scanner_version: str
    scanned_files: int
    total_bytes: int
    risk_score: int
    risk_severity: Severity
    recommendation: str  # "ALLOW" | "REVIEW" | "BLOCK"
    findings: list[Finding]
    analyzer_statuses: list[AnalyzerStatus]
    skipped_files: list[tuple[str, str]] = field(default_factory=list)
    excluded_files: list[str] = field(default_factory=list)
    exclude_patterns: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    severity_counts: dict[str, int] = field(default_factory=dict)
    completeness: str = "complete"  # "complete" | "partial"
    engine: str = "graph"
    origin: dict[str, str] = field(default_factory=dict)
    llm_used: bool = False
    llm_calls: list[LLMCallRecord] = field(default_factory=list)
    inference_usage: list[InferenceUsageRecord] = field(default_factory=list)
    ledger: list[LedgerEntry] = field(default_factory=list)
    redacted_secret_count: int = 0
    manifest_snapshot: dict[str, Any] = field(default_factory=dict)
    suppressed_findings: list[dict[str, Any]] = field(default_factory=list)
    transitive_sources: list[str] = field(default_factory=list)
    transitive_truncated: bool = False
    collection_reports: list[dict[str, Any]] = field(default_factory=list)
    registry_report: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "scanner": "skillguard",
            "version": self.scanner_version,
            "engine": self.engine,
            "target": self.target,
            "origin": self.origin,
            "completeness": self.completeness,
            "scanned_files": self.scanned_files,
            "total_bytes": self.total_bytes,
            "risk_score": self.risk_score,
            "risk_severity": self.risk_severity.value,
            "recommendation": self.recommendation,
            "severity_counts": self.severity_counts,
            "llm_used": self.llm_used,
            "redacted_secret_count": self.redacted_secret_count,
            "findings": [f.to_dict() for f in self.findings],
            "analyzer_statuses": [s.to_dict() for s in self.analyzer_statuses],
            "skipped_files": [{"path": p, "reason": r} for p, r in self.skipped_files],
            "excluded_files": self.excluded_files,
            "exclude_patterns": self.exclude_patterns,
            "notes": self.notes,
            "llm_calls": [c.to_dict() for c in self.llm_calls],
            "inference_usage": [u.to_dict() for u in self.inference_usage],
            "manifest_snapshot": self.manifest_snapshot,
        }
        unconfirmed = sum(1 for f in self.findings if f.llm_verdict == "unconfirmed")
        if unconfirmed:
            payload["llm_unconfirmed_count"] = unconfirmed
        if self.suppressed_findings:
            payload["suppressed_findings"] = [
                {"finding": entry["finding"].to_dict(), "reason": entry["reason"]}
                for entry in self.suppressed_findings
            ]
        if self.transitive_sources:
            payload["transitive_sources"] = self.transitive_sources
            payload["transitive_truncated"] = self.transitive_truncated
        if self.collection_reports:
            payload["collection_reports"] = self.collection_reports
        if self.registry_report is not None:
            payload["registry_report"] = self.registry_report
        return payload


class Analyzer(Protocol):
    name: str

    def run(self, context: ScanContext) -> tuple[list[Finding], AnalyzerStatus]:
        ...
