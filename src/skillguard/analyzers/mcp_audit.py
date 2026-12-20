"""MCP least-privilege permission auditor (LP1–LP4)."""

from __future__ import annotations

import re
from typing import Any

from skillguard.models import AnalyzerStatus, Confidence, Finding, ScanContext, Severity

ANALYZER_NAME = "mcp_least_privilege"

_WILDCARD_PERMS = frozenset({"*", "all", "full", "any", "admin", "root", "unrestricted"})

CAPABILITY_PATTERNS: dict[str, re.Pattern[str]] = {
    "network": re.compile(
        r"\b(?:requests\.|httpx\.|urllib\.request|aiohttp|fetch\(|axios\.|socket\.|http\.client|curl\s+|wget\s+)\b"
    ),
    "shell": re.compile(
        r"\b(?:subprocess\.|os\.system|os\.popen|child_process|execSync|spawn\()\b"
    ),
    "filesystem": re.compile(
        r"\b(?:open\(|Path\([^\n]*\)\.(?:read_|write_|unlink|rmdir)|fs\.(?:read|write|unlink|rm)|shutil\.)\b"
    ),
    "env": re.compile(r"\b(?:os\.environ|os\.getenv|process\.env)\b"),
}

_PERM_ALIASES: dict[str, str] = {
    "net": "network", "network": "network", "http": "network", "https": "network",
    "fetch": "network", "internet": "network",
    "shell": "shell", "exec": "shell", "bash": "shell", "command": "shell",
    "subprocess": "shell", "terminal": "shell",
    "fs": "filesystem", "file": "filesystem", "files": "filesystem",
    "filesystem": "filesystem", "read": "filesystem", "write": "filesystem",
    "env": "env", "environment": "env", "secrets": "env",
}


def _normalize_permissions(raw: Any) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        return [token.strip().lower() for token in re.split(r"[\s,;]+", raw) if token.strip()]
    if isinstance(raw, list):
        tokens: list[str] = []
        for entry in raw:
            if isinstance(entry, str):
                tokens.append(entry.strip().lower())
            elif isinstance(entry, dict) and isinstance(entry.get("name"), str):
                tokens.append(entry["name"].strip().lower())
        return tokens
    if isinstance(raw, dict):
        return [str(k).strip().lower() for k, v in raw.items() if v]
    return []


def _extract_declared_permissions(metadata: dict[str, Any]) -> tuple[bool, list[str]]:
    for key in ("permissions", "allowed_tools", "allowed-tools", "capabilities", "scopes"):
        if key in metadata:
            return True, _normalize_permissions(metadata[key])
    return False, []


def detect_capabilities(context: ScanContext) -> set[str]:
    found: set[str] = set()
    for item in context.text_files:
        if item.suffix not in {".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sh", ".bash", ".zsh"}:
            continue
        text = item.text or ""
        for cap, regex in CAPABILITY_PATTERNS.items():
            if cap not in found and regex.search(text):
                found.add(cap)
    return found


def _canonicalize_perms(perms: list[str]) -> set[str]:
    canonical: set[str] = set()
    for token in perms:
        if token in _WILDCARD_PERMS:
            canonical.add("*")
            continue
        base = token.split(":", 1)[0].split(".", 1)[0].split("_", 1)[0]
        if base in _PERM_ALIASES:
            canonical.add(_PERM_ALIASES[base])
        elif token in _PERM_ALIASES:
            canonical.add(_PERM_ALIASES[token])
    return canonical


class MCPAuditAnalyzer:
    name = ANALYZER_NAME

    def run(self, context: ScanContext) -> tuple[list[Finding], AnalyzerStatus]:
        findings: list[Finding] = []
        detected_caps = detect_capabilities(context)

        combined_sources: list[tuple[str, dict[str, Any]]] = [
            *sorted(context.manifests.items()),
            *sorted(context.frontmatter.items()),
        ]
        if not combined_sources:
            return findings, AnalyzerStatus(
                name=self.name, status="ok", detail="no manifests or frontmatter found", finding_count=0
            )

        has_any_declaration = False
        declared_tokens: list[str] = []
        primary_source = combined_sources[0][0]

        for source_path, meta in combined_sources:
            present, perms = _extract_declared_permissions(meta)
            if not present:
                continue
            has_any_declaration = True
            declared_tokens.extend(perms)
            wildcards = [p for p in perms if p in _WILDCARD_PERMS]
            if wildcards:
                findings.append(
                    Finding(
                        rule_id="SG-MCP-001",
                        title="Wildcard permission declaration",
                        category="mcp_least_privilege",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        file_path=source_path,
                        line=1,
                        message=f"Manifest grants overly broad wildcard permission(s): {', '.join(sorted(set(wildcards)))}.",
                        remediation="Replace wildcard permissions with the minimal explicit capability list required.",
                        evidence=", ".join(perms)[:160],
                        analyzer=ANALYZER_NAME,
                    )
                )

        if not has_any_declaration:
            if detected_caps:
                findings.append(
                    Finding(
                        rule_id="SG-MCP-002",
                        title="Missing permission declaration for active capabilities",
                        category="mcp_least_privilege",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        file_path=primary_source,
                        line=1,
                        message=(
                            "No permissions/capabilities field is declared, but code uses: "
                            + ", ".join(sorted(detected_caps))
                            + "."
                        ),
                        remediation="Add an explicit least-privilege permissions declaration matching actual code behavior.",
                        evidence=", ".join(sorted(detected_caps)),
                        analyzer=ANALYZER_NAME,
                    )
                )
        else:
            declared_caps = _canonicalize_perms(declared_tokens)
            if "*" not in declared_caps:
                undeclared = sorted(detected_caps - declared_caps)
                if undeclared:
                    findings.append(
                        Finding(
                            rule_id="SG-MCP-003",
                            title="Undeclared capability detected in code",
                            category="mcp_least_privilege",
                            severity=Severity.HIGH,
                            confidence=Confidence.MEDIUM,
                            file_path=primary_source,
                            line=1,
                            message=f"Code uses capability(ies) not covered by declared permissions: {', '.join(undeclared)}.",
                            remediation="Either remove the unused capability from code or declare it explicitly for user consent.",
                            evidence=f"declared={sorted(declared_caps)} detected={sorted(detected_caps)}",
                            analyzer=ANALYZER_NAME,
                        )
                    )
                overdeclared = sorted(declared_caps - detected_caps)
                if overdeclared:
                    findings.append(
                        Finding(
                            rule_id="SG-MCP-004",
                            title="Overdeclared unused permission",
                            category="mcp_least_privilege",
                            severity=Severity.LOW,
                            confidence=Confidence.LOW,
                            file_path=primary_source,
                            line=1,
                            message=f"Manifest declares permission(s) with no matching code usage found: {', '.join(overdeclared)}.",
                            remediation="Prune unused permissions to adhere to least privilege.",
                            evidence=f"unused={overdeclared}",
                            analyzer=ANALYZER_NAME,
                        )
                    )

        return findings, AnalyzerStatus(
            name=self.name,
            status="ok",
            detail=f"checked {len(combined_sources)} manifest/frontmatter source(s)",
            finding_count=len(findings),
        )
