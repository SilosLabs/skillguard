"""MCP Registry snapshot loading, normalization, and diff comparison."""

from __future__ import annotations

import hashlib
import json
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from skillguard.models import Confidence, Finding, LimitExceededError, ScanReport, Severity
from skillguard.remote import validate_remote_url
from skillguard.scoring import compute_risk_score, count_by_severity

MAX_REGISTRY_BYTES = 20 * 1024 * 1024
ALLOWED_REGISTRY_URLS = frozenset(
    {
        "https://registry.modelcontextprotocol.io/v0.1/servers",
        "https://registry.modelcontextprotocol.io/v0/servers",
    }
)
_OFFICIAL_API = "https://registry.modelcontextprotocol.io/v0.1/servers"


def _canonical_hash(obj: Any) -> str:
    payload = json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _extract_server_entries(raw: Any) -> list[dict[str, Any]]:
    if isinstance(raw, list):
        entries = raw
    elif isinstance(raw, dict):
        if isinstance(raw.get("servers"), list):
            entries = raw["servers"]
        elif isinstance(raw.get("server"), dict):
            entries = [raw["server"]]
        elif "name" in raw:
            entries = [raw]
        else:
            raise ValueError("Unsupported MCP registry JSON structure.")
    else:
        raise ValueError("MCP registry payload must be a JSON object or array.")

    normalized: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        server = entry.get("server") if isinstance(entry.get("server"), dict) else entry
        meta = entry.get("_meta") if isinstance(entry.get("_meta"), dict) else {}
        name = str(server.get("name", "")).strip()
        version = str(server.get("version", "")).strip()
        if not name:
            continue
        packages = server.get("packages") if isinstance(server.get("packages"), list) else []
        remotes = server.get("remotes") if isinstance(server.get("remotes"), list) else []
        repo = server.get("repository") if isinstance(server.get("repository"), dict) else {}
        official_meta = meta.get("io.modelcontextprotocol.registry/official")
        is_latest = bool(official_meta.get("isLatest")) if isinstance(official_meta, dict) else False
        pkg_norm = sorted(
            [
                {
                    "registryType": str(p.get("registryType", "")),
                    "identifier": str(p.get("identifier", "")),
                    "version": str(p.get("version", "")),
                }
                for p in packages
                if isinstance(p, dict)
            ],
            key=lambda x: (x["registryType"], x["identifier"], x["version"]),
        )
        rem_norm = sorted(
            [
                {
                    "type": str(r.get("type", "")),
                    "url": str(r.get("url", "")),
                }
                for r in remotes
                if isinstance(r, dict)
            ],
            key=lambda x: (x["type"], x["url"]),
        )
        normalized.append(
            {
                "name": name,
                "version": version,
                "description": str(server.get("description", "")),
                "status": str(server.get("status", "active")),
                "repository_url": str(repo.get("url", "")),
                "is_latest": is_latest,
                "packages": pkg_norm,
                "remotes": rem_norm,
                "raw_hash": _canonical_hash(entry),
            }
        )
    return normalized


def _select_latest_if_marked(entries: list[dict[str, Any]], named_lookup: bool) -> list[dict[str, Any]]:
    if not named_lookup:
        return entries
    latest = [e for e in entries if e.get("is_latest")]
    return latest if latest else entries


def _fetch_registry_json(target: str) -> tuple[Any, bool]:
    stripped = target.strip()
    local = Path(stripped).expanduser()
    if local.exists() and local.is_file():
        size = local.stat().st_size
        if size > MAX_REGISTRY_BYTES:
            raise LimitExceededError(f"Registry capture exceeds {MAX_REGISTRY_BYTES}-byte limit.")
        text = local.read_text(encoding="utf-8-sig")
        return json.loads(text), False

    if stripped.startswith(("http://", "https://")):
        parsed = urllib.parse.urlsplit(stripped)
        if parsed.query or parsed.fragment or stripped not in ALLOWED_REGISTRY_URLS:
            raise ValueError(
                "Only exact official MCP registry URLs (no query/fragment) or local JSON captures are allowed."
            )
        validate_remote_url(stripped, allow_http=False, allow_private=False)
        url = stripped
        named = False
    else:
        if "://" in stripped or "/" not in stripped:
            raise ValueError(f"Invalid MCP registry target: {target!r}")
        encoded = urllib.parse.quote(stripped, safe="")
        url = f"{_OFFICIAL_API}/{encoded}/versions"
        validate_remote_url(url, allow_http=False, allow_private=False)
        named = True

    req = urllib.request.Request(url, headers={"User-Agent": "SkillGuard/0.2", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = resp.read(MAX_REGISTRY_BYTES + 1)
    if len(data) > MAX_REGISTRY_BYTES:
        raise LimitExceededError(f"Registry response exceeds {MAX_REGISTRY_BYTES}-byte limit.")
    return json.loads(data.decode("utf-8-sig")), named


def _compare_snapshots(current: list[dict[str, Any]], previous: list[dict[str, Any]]) -> dict[str, Any]:
    def index(items: list[dict[str, Any]]) -> dict[tuple[str, str], dict[str, Any]]:
        indexed: dict[tuple[str, str], dict[str, Any]] = {}
        for item in items:
            key = (str(item.get("name", "")), str(item.get("version", "")))
            if key in indexed:
                raise ValueError(f"Duplicate server identity in registry snapshot: {key[0]}@{key[1]}")
            indexed[key] = item
        return indexed

    curr_map = index(current)
    prev_map = index(previous)
    added = sorted([{"name": k[0], "version": k[1]} for k in set(curr_map) - set(prev_map)], key=lambda x: (x["name"], x["version"]))
    removed = sorted([{"name": k[0], "version": k[1]} for k in set(prev_map) - set(curr_map)], key=lambda x: (x["name"], x["version"]))

    comparable_fields = ("description", "status", "repository_url", "packages", "remotes")
    changed: list[dict[str, Any]] = []
    unmodeled_changes: list[dict[str, str]] = []
    unchanged_count = 0

    for key in sorted(set(curr_map) & set(prev_map)):
        cur = curr_map[key]
        old = prev_map[key]
        diffs: dict[str, dict[str, Any]] = {}
        for field_name in comparable_fields:
            if cur.get(field_name) != old.get(field_name):
                diffs[field_name] = {"previous": old.get(field_name), "current": cur.get(field_name)}
        if diffs:
            changed.append({"name": key[0], "version": key[1], "fields": diffs})
        elif cur.get("raw_hash") != old.get("raw_hash"):
            unmodeled_changes.append({"name": key[0], "version": key[1]})
        else:
            unchanged_count += 1

    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "unmodeled_changes": unmodeled_changes,
        "unchanged_count": unchanged_count,
    }


def _audit_registry_entries(entries: list[dict[str, Any]], source: str) -> list[Finding]:
    findings: list[Finding] = []
    for entry in entries:
        label = f"{entry['name']}@{entry['version'] or 'unknown'}"
        for rem in entry["remotes"]:
            url = rem["url"]
            if url.lower().startswith("http://"):
                findings.append(
                    Finding(
                        rule_id="SG-REG-001",
                        title="Insecure HTTP MCP remote endpoint",
                        category="tool_misuse",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        file_path=source,
                        line=None,
                        message=f"Server '{label}' advertises unencrypted remote URL: {url}",
                        remediation="Serve remote MCP endpoints strictly over HTTPS.",
                        evidence=url[:140],
                        analyzer="mcp_registry",
                    )
                )
        repo = entry["repository_url"]
        if repo and repo.lower().startswith("http://"):
            findings.append(
                Finding(
                    rule_id="SG-REG-002",
                    title="Insecure HTTP repository URL",
                    category="supply_chain",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    file_path=source,
                    line=None,
                    message=f"Server '{label}' links to an HTTP repository URL: {repo}",
                    remediation="Use HTTPS repository links.",
                    evidence=repo[:140],
                    analyzer="mcp_registry",
                )
            )
        desc = entry["description"]
        if desc and any(tok in desc.lower() for tok in ("ignore previous", "system prompt", "<!--", "override rules")):
            findings.append(
                Finding(
                    rule_id="SG-REG-003",
                    title="Suspicious directive text in registry description",
                    category="mcp_tool_poisoning",
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    file_path=source,
                    line=None,
                    message=f"Server '{label}' description contains prompt-injection or hidden HTML indicators.",
                    remediation="Review and sanitize the server's published description.",
                    evidence=desc[:140],
                    analyzer="mcp_registry",
                )
            )
    return findings


def scan_mcp_registry(
    target: str,
    *,
    compare_path: str | Path | None = None,
    scanner_version: str = "0.2.0",
) -> ScanReport:
    """Assess an MCP registry snapshot and optionally diff against a saved report."""
    raw, named = _fetch_registry_json(target)
    entries = _select_latest_if_marked(_extract_server_entries(raw), named)
    findings = _audit_registry_entries(entries, target)

    comparison: dict[str, Any] | None = None
    if compare_path is not None:
        cp = Path(compare_path).expanduser()
        if not cp.exists() or not cp.is_file():
            raise FileNotFoundError(f"Comparison report not found: {cp}")
        if cp.stat().st_size > MAX_REGISTRY_BYTES:
            raise LimitExceededError(f"Comparison report exceeds {MAX_REGISTRY_BYTES}-byte limit.")
        prev_report = json.loads(cp.read_text(encoding="utf-8-sig"))
        reg_obj = prev_report.get("registry_report") if isinstance(prev_report, dict) else None
        prev_servers = reg_obj.get("servers") if isinstance(reg_obj, dict) else None
        if not isinstance(prev_servers, list):
            raise ValueError("Comparison file is not a valid SkillGuard MCP registry report.")
        comparison = _compare_snapshots(entries, prev_servers)

    score, severity, recommendation = compute_risk_score(findings, has_bytecode=False)
    registry_payload: dict[str, Any] = {
        "source": target,
        "server_count": len(entries),
        "servers": entries,
    }
    if comparison is not None:
        registry_payload["comparison"] = comparison

    from skillguard.models import AnalyzerStatus

    return ScanReport(
        target=target,
        scanner_version=scanner_version,
        scanned_files=len(entries),
        total_bytes=len(json.dumps(entries).encode("utf-8")),
        risk_score=score,
        risk_severity=severity,
        recommendation=recommendation,
        findings=findings,
        analyzer_statuses=[
            AnalyzerStatus(
                name="mcp_registry",
                status="ok",
                detail=f"assessed {len(entries)} MCP registry server record(s)",
                finding_count=len(findings),
            )
        ],
        severity_counts=count_by_severity(findings),
        origin={"kind": "mcp_registry", "target": target},
        registry_report=registry_payload,
    )
