"""Analyzer registry for SkillGuard."""

from __future__ import annotations

from skillguard.analyzers.agent_surface import AgentSurfaceAnalyzer
from skillguard.analyzers.artifacts import ArtifactIntegrityAnalyzer
from skillguard.analyzers.js_shell_track import JSShellTrackAnalyzer
from skillguard.analyzers.mcp_audit import MCPAuditAnalyzer
from skillguard.analyzers.mcp_rug_pull import MCPRugPullAnalyzer
from skillguard.analyzers.mcp_tool_poisoning import MCPToolPoisoningAnalyzer
from skillguard.analyzers.osv_client import OSVVulnerabilityAnalyzer
from skillguard.analyzers.py_ast import PythonASTAnalyzer
from skillguard.analyzers.py_taint import PythonTaintAnalyzer
from skillguard.analyzers.shell_parse import ShellParseAnalyzer
from skillguard.analyzers.semantic import (
    SemanticDeveloperIntentAnalyzer,
    SemanticQualityPolicyAnalyzer,
    SemanticSecurityDiscoveryAnalyzer,
)
from skillguard.analyzers.static_rules import StaticRulesAnalyzer
from skillguard.analyzers.yara_scan import YaraScanAnalyzer
from skillguard.models import Analyzer


def build_default_analyzers() -> list[Analyzer]:
    """Return the default list of independent analyzer nodes."""
    return [
        StaticRulesAnalyzer(),
        PythonASTAnalyzer(),
        PythonTaintAnalyzer(),
        JSShellTrackAnalyzer(),
        ShellParseAnalyzer(),
        AgentSurfaceAnalyzer(),
        ArtifactIntegrityAnalyzer(),
        OSVVulnerabilityAnalyzer(),
        MCPAuditAnalyzer(),
        MCPToolPoisoningAnalyzer(),
        MCPRugPullAnalyzer(),
        YaraScanAnalyzer(),
        SemanticSecurityDiscoveryAnalyzer(),
        SemanticDeveloperIntentAnalyzer(),
        SemanticQualityPolicyAnalyzer(),
    ]


__all__ = [
    "AgentSurfaceAnalyzer",
    "ArtifactIntegrityAnalyzer",
    "JSShellTrackAnalyzer",
    "MCPAuditAnalyzer",
    "MCPRugPullAnalyzer",
    "MCPToolPoisoningAnalyzer",
    "OSVVulnerabilityAnalyzer",
    "PythonASTAnalyzer",
    "PythonTaintAnalyzer",
    "SemanticDeveloperIntentAnalyzer",
    "SemanticQualityPolicyAnalyzer",
    "SemanticSecurityDiscoveryAnalyzer",
    "ShellParseAnalyzer",
    "StaticRulesAnalyzer",
    "YaraScanAnalyzer",
    "build_default_analyzers",
]
