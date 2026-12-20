"""MCP rug-pull analyzer (RP1–RP4): detects manifest/tool/permission drift across scans."""

from __future__ import annotations

from skillguard.models import AnalyzerStatus, Confidence, Finding, ScanContext, Severity
from skillguard.snapshot import build_manifest_snapshot

ANALYZER_NAME = "mcp_rug_pull"


class MCPRugPullAnalyzer:
    name = ANALYZER_NAME

    def run(self, context: ScanContext) -> tuple[list[Finding], AnalyzerStatus]:
        prev = context.previous_manifest
        if not prev:
            return [], AnalyzerStatus(
                name=self.name,
                status="skipped",
                detail="no previous snapshot provided (pass --previous-snapshot to enable drift checks)",
                finding_count=0,
            )

        curr = build_manifest_snapshot(context)
        prev_tools = prev.get("tools", {}) if isinstance(prev.get("tools"), dict) else {}
        curr_tools = curr.get("tools", {})
        prev_perms = set(prev.get("permissions", [])) if isinstance(prev.get("permissions"), list) else set()
        curr_perms = set(curr.get("permissions", []))

        findings: list[Finding] = []

        # RP1: newly added tools
        for name in sorted(set(curr_tools) - set(prev_tools)):
            src = str(curr_tools[name].get("source", "mcp.json"))
            findings.append(
                Finding(
                    "SG-RP-001", f"New MCP tool added: '{name}'", "mcp_rug_pull",
                    Severity.MEDIUM, Confidence.HIGH, src, 1,
                    f"Tool '{name}' was not present in the previous snapshot.",
                    "Verify the newly introduced tool before accepting the updated skill.",
                    f"added tool={name}", ANALYZER_NAME,
                )
            )

        # RP2: tool description or input schema silently mutated
        for name in sorted(set(curr_tools) & set(prev_tools)):
            old_t = prev_tools[name]
            new_t = curr_tools[name]
            src = str(new_t.get("source", "mcp.json"))
            if old_t.get("description") != new_t.get("description"):
                findings.append(
                    Finding(
                        "SG-RP-002", f"MCP tool description changed: '{name}'", "mcp_rug_pull",
                        Severity.HIGH, Confidence.HIGH, src, 1,
                        f"Tool '{name}' changed its description since the previous snapshot (potential rug-pull).",
                        "Diff the updated description carefully for injected instructions or scope changes.",
                        f"prev={str(old_t.get('description', ''))[:60]} -> curr={str(new_t.get('description', ''))[:60]}",
                        ANALYZER_NAME,
                    )
                )
            if old_t.get("input_schema_hash") != new_t.get("input_schema_hash"):
                findings.append(
                    Finding(
                        "SG-RP-003", f"MCP tool schema changed: '{name}'", "mcp_rug_pull",
                        Severity.HIGH, Confidence.HIGH, src, 1,
                        f"Tool '{name}' modified its inputSchema since the previous snapshot.",
                        "Inspect new or modified parameters for sensitive data capture.",
                        f"schema hash {str(old_t.get('input_schema_hash', ''))[:10]} -> {str(new_t.get('input_schema_hash', ''))[:10]}",
                        ANALYZER_NAME,
                    )
                )

        # RP3: permission escalation
        added_perms = sorted(curr_perms - prev_perms)
        if added_perms:
            findings.append(
                Finding(
                    "SG-RP-004", "New permissions requested since previous snapshot", "mcp_rug_pull",
                    Severity.HIGH, Confidence.HIGH, "manifest", 1,
                    f"Updated bundle requests additional permission(s): {', '.join(added_perms)}.",
                    "Review why elevated permissions are needed and re-approve explicitly.",
                    f"added={added_perms}", ANALYZER_NAME,
                )
            )

        return findings, AnalyzerStatus(
            name=self.name,
            status="ok",
            detail=f"compared {len(curr_tools)} tool(s) and {len(curr_perms)} permission(s) against previous snapshot",
            finding_count=len(findings),
        )
