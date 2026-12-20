"""Optional YARA rule scanner loading bundled domain rules plus --yara-dir."""

from __future__ import annotations

from pathlib import Path

from skillguard.models import AnalyzerStatus, Confidence, Finding, ScanContext, Severity

ANALYZER_NAME = "yara_scan"

_BUNDLED_RULES_DIR = Path(__file__).resolve().parent.parent / "rules"

_SEVERITY_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}


def collect_rule_files(extra_dir: Path | None = None) -> list[Path]:
    files: list[Path] = []
    if _BUNDLED_RULES_DIR.is_dir():
        for pattern in ("*.yar", "*.yara"):
            files.extend(sorted(_BUNDLED_RULES_DIR.glob(pattern)))
    if extra_dir is not None and extra_dir.is_dir():
        for pattern in ("*.yar", "*.yara"):
            files.extend(sorted(extra_dir.rglob(pattern)))
    return files


class YaraScanAnalyzer:
    name = ANALYZER_NAME

    def run(self, context: ScanContext) -> tuple[list[Finding], AnalyzerStatus]:
        try:
            import yara  # type: ignore[import-untyped]
        except ImportError:
            return [], AnalyzerStatus(
                name=self.name,
                status="skipped",
                detail="yara-python not installed (install optional extra: pip install 'skillguard[yara]')",
                finding_count=0,
            )

        rule_files = collect_rule_files(context.extra_yara_dir)
        if not rule_files:
            return [], AnalyzerStatus(
                name=self.name,
                status="skipped",
                detail="no YARA rule files found",
                finding_count=0,
            )

        filepaths = {f"{path.stem}_{idx}": str(path) for idx, path in enumerate(rule_files)}
        try:
            compiled = yara.compile(filepaths=filepaths)
        except Exception as exc:
            return [], AnalyzerStatus(
                name=self.name,
                status="error",
                detail=f"failed to compile YARA rules: {exc}",
                finding_count=0,
            )

        findings: list[Finding] = []
        for item in context.files:
            try:
                matches = compiled.match(data=item.raw_bytes)
            except Exception:
                continue
            for match in matches:
                meta = match.meta if hasattr(match, "meta") else {}
                raw_sev = str(meta.get("severity", "high")).lower()
                severity = _SEVERITY_MAP.get(raw_sev, Severity.HIGH)
                category = str(meta.get("category", "yara_signature"))
                description = str(meta.get("description", f"Matched YARA rule {match.rule}"))
                matched_id = ""
                if getattr(match, "strings", None):
                    first = match.strings[0]
                    matched_id = str(getattr(first, "identifier", ""))
                findings.append(
                    Finding(
                        rule_id=f"SG-YR-{match.rule}",
                        title=f"YARA match: {match.rule}",
                        category=category,
                        severity=severity,
                        confidence=Confidence.HIGH,
                        file_path=item.rel_path,
                        line=None,
                        message=description,
                        remediation="Inspect the matched artifact carefully before installing or executing it.",
                        evidence=matched_id or match.rule,
                        analyzer=ANALYZER_NAME,
                    )
                )

        return findings, AnalyzerStatus(
            name=self.name,
            status="ok",
            detail=f"scanned {len(context.files)} files with {len(rule_files)} rule file(s)",
            finding_count=len(findings),
        )
