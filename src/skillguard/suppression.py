"""Baseline / false-positive suppression with evidence-bound fingerprints and glob rules."""

from __future__ import annotations

import fnmatch
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from skillguard import __version__
from skillguard.frontmatter import parse_yaml_mapping
from skillguard.models import Finding


def finding_fingerprint(
    finding: Finding,
    *,
    scanner_version: str = __version__,
    local_file_cache: dict[str, str] | None = None,
) -> str:
    """Compute an evidence-bound v2 fingerprint tied to scanner version and source line."""
    line_content = ""
    if local_file_cache and finding.file_path in local_file_cache and finding.line:
        lines = local_file_cache[finding.file_path].splitlines()
        if 1 <= finding.line <= len(lines):
            line_content = lines[finding.line - 1].strip()
    if not line_content:
        line_content = finding.evidence.strip()
    payload = f"v2|{scanner_version}|{finding.rule_id}|{finding.file_path}|{finding.line or 0}|{line_content}"
    return "sgfp2_" + hashlib.sha256(payload.encode("utf-8", errors="ignore")).hexdigest()[:32]


@dataclass(frozen=True, slots=True)
class SuppressionRule:
    rule_id: str = "*"
    file_path: str = "*"
    category: str = "*"
    message: str = "*"
    reason: str = "suppressed by baseline rule"

    def matches(self, finding: Finding) -> bool:
        return (
            fnmatch.fnmatchcase(finding.rule_id, self.rule_id)
            and fnmatch.fnmatchcase(finding.file_path.replace("\\", "/"), self.file_path)
            and fnmatch.fnmatchcase(finding.category, self.category)
            and fnmatch.fnmatchcase(finding.message, self.message)
        )


@dataclass(slots=True)
class Baseline:
    version: int = 2
    scanner_version: str = __version__
    fingerprints: dict[str, str] = field(default_factory=dict)  # fp -> reason
    rules: list[SuppressionRule] = field(default_factory=list)

    def match_reason(
        self,
        finding: Finding,
        *,
        local_file_cache: dict[str, str] | None = None,
    ) -> str | None:
        fp = finding_fingerprint(finding, scanner_version=__version__, local_file_cache=local_file_cache)
        if fp in self.fingerprints:
            return self.fingerprints[fp] or "accepted in baseline fingerprint"
        for rule in self.rules:
            if rule.matches(finding):
                return rule.reason
        return None


def partition_findings(
    findings: list[Finding],
    baseline: Baseline | None,
    *,
    local_file_cache: dict[str, str] | None = None,
) -> tuple[list[Finding], list[dict[str, Any]]]:
    """Split findings into active findings and baseline-suppressed entries."""
    if baseline is None:
        return findings, []
    active: list[Finding] = []
    suppressed: list[dict[str, Any]] = []
    for f in findings:
        reason = baseline.match_reason(f, local_file_cache=local_file_cache)
        if reason is not None:
            suppressed.append({"finding": f, "reason": reason})
        else:
            active.append(f)
    return active, suppressed


def build_baseline_dict(
    findings: list[Finding],
    *,
    local_file_cache: dict[str, str] | None = None,
    reason: str = "accepted baseline finding",
) -> dict[str, Any]:
    """Create a serializable baseline mapping for all supplied findings."""
    fps: dict[str, dict[str, Any]] = {}
    for f in findings:
        fp = finding_fingerprint(f, scanner_version=__version__, local_file_cache=local_file_cache)
        fps[fp] = {
            "rule_id": f.rule_id,
            "file_path": f.file_path,
            "line": f.line,
            "reason": reason,
        }
    return {
        "version": 2,
        "scanner_version": __version__,
        "fingerprints": fps,
        "rules": [],
    }


def save_baseline(data: dict[str, Any], path: str | Path) -> Path:
    """Write baseline as JSON or YAML (uses PyYAML when installed, JSON fallback for .yaml)."""
    dest = Path(path).expanduser()
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.suffix.lower() in {".yaml", ".yml"}:
        try:
            import yaml  # type: ignore[import-untyped]
            dest.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
            return dest
        except ImportError:
            # JSON is valid YAML 1.2
            dest.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            return dest
    dest.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return dest


def load_baseline(path: str | Path) -> Baseline:
    """Load a baseline from JSON or YAML file."""
    src = Path(path).expanduser()
    if not src.exists() or not src.is_file():
        raise FileNotFoundError(f"Baseline file does not exist: {src}")
    raw_text = src.read_text(encoding="utf-8-sig")
    if src.suffix.lower() in {".yaml", ".yml"}:
        try:
            data = json.loads(raw_text)
        except (json.JSONDecodeError, ValueError):
            data = parse_yaml_mapping(raw_text)
    else:
        data = json.loads(raw_text)
    if not isinstance(data, dict):
        raise ValueError(f"Invalid baseline structure in {src}")

    fingerprints: dict[str, str] = {}
    raw_fps = data.get("fingerprints", {})
    if isinstance(raw_fps, dict):
        for fp, meta in raw_fps.items():
            if isinstance(meta, dict):
                fingerprints[str(fp)] = str(meta.get("reason", "accepted in baseline"))
            else:
                fingerprints[str(fp)] = str(meta) if meta else "accepted in baseline"
    elif isinstance(raw_fps, list):
        for entry in raw_fps:
            if isinstance(entry, str):
                fingerprints[entry] = "accepted in baseline"
            elif isinstance(entry, dict) and entry.get("fingerprint"):
                fingerprints[str(entry["fingerprint"])] = str(entry.get("reason", "accepted in baseline"))

    rules: list[SuppressionRule] = []
    raw_rules = data.get("rules", [])
    if isinstance(raw_rules, list):
        for entry in raw_rules:
            if not isinstance(entry, dict):
                continue
            rules.append(
                SuppressionRule(
                    rule_id=str(entry.get("rule_id", "*")),
                    file_path=str(entry.get("file_path", "*")),
                    category=str(entry.get("category", "*")),
                    message=str(entry.get("message", "*")),
                    reason=str(entry.get("reason", "suppressed by baseline rule")),
                )
            )

    return Baseline(
        version=int(data.get("version", 2)),
        scanner_version=str(data.get("scanner_version", __version__)),
        fingerprints=fingerprints,
        rules=rules,
    )
