"""Live dependency vulnerability lookup analyzer using OSV.dev batch API."""

from __future__ import annotations

import json
import re
import tomllib
import urllib.error
import urllib.request
from dataclasses import dataclass

from skillguard.models import AnalyzerStatus, Confidence, Finding, ScanContext, Severity

ANALYZER_NAME = "osv_vulns"
_OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
_MAX_QUERIES = 128
_QUERY_CACHE: dict[tuple[str, str, str], list[dict[str, object]]] = {}

_PINNED_PY_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*==\s*([A-Za-z0-9._+-]+)")
_EXACT_NPM_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$")


@dataclass(frozen=True, slots=True)
class DependencyRef:
    ecosystem: str  # "PyPI" | "npm"
    name: str
    version: str
    file_path: str
    line: int | None


def extract_pinned_dependencies(context: ScanContext) -> list[DependencyRef]:
    refs: list[DependencyRef] = []
    seen: set[tuple[str, str, str]] = set()

    def add(eco: str, name: str, ver: str, path: str, line: int | None) -> None:
        key = (eco, name.lower(), ver)
        if key not in seen and len(refs) < _MAX_QUERIES:
            seen.add(key)
            refs.append(DependencyRef(eco, name, ver, path, line))

    for item in context.text_files:
        low = item.name.lower()
        text = item.text or ""
        if low.startswith("requirements") and item.suffix == ".txt":
            for line_no, raw in enumerate(text.splitlines(), start=1):
                line = raw.split("#", 1)[0].strip()
                m = _PINNED_PY_RE.match(line)
                if m:
                    add("PyPI", m.group(1), m.group(2), item.rel_path, line_no)
        elif low == "pyproject.toml":
            try:
                doc = tomllib.loads(text)
            except Exception:
                continue
            deps = doc.get("project", {}).get("dependencies", [])
            if isinstance(deps, list):
                for entry in deps:
                    if isinstance(entry, str):
                        m = _PINNED_PY_RE.match(entry)
                        if m:
                            add("PyPI", m.group(1), m.group(2), item.rel_path, None)
        elif low == "package.json":
            try:
                data = json.loads(text.lstrip("\ufeff"))
            except (json.JSONDecodeError, ValueError):
                continue
            if isinstance(data, dict):
                for sec in ("dependencies", "devDependencies"):
                    block = data.get(sec)
                    if not isinstance(block, dict):
                        continue
                    for pkg, ver in block.items():
                        ver_s = str(ver).strip()
                        if _EXACT_NPM_RE.match(ver_s):
                            add("npm", str(pkg), ver_s, item.rel_path, None)
        elif low == "package-lock.json":
            try:
                data = json.loads(text.lstrip("\ufeff"))
            except (json.JSONDecodeError, ValueError):
                continue
            packages = data.get("packages") if isinstance(data, dict) else None
            if isinstance(packages, dict):
                for pkg_key, meta in packages.items():
                    if not pkg_key.startswith("node_modules/") or not isinstance(meta, dict):
                        continue
                    name = pkg_key.split("node_modules/")[-1]
                    ver_s = str(meta.get("version", "")).strip()
                    if name and _EXACT_NPM_RE.match(ver_s):
                        add("npm", name, ver_s, item.rel_path, None)
    return refs


def _query_osv_batch(deps: list[DependencyRef], timeout: float = 10.0) -> dict[tuple[str, str, str], list[dict[str, object]]]:
    results: dict[tuple[str, str, str], list[dict[str, object]]] = {}
    missing: list[DependencyRef] = []
    for dep in deps:
        key = (dep.ecosystem, dep.name.lower(), dep.version)
        if key in _QUERY_CACHE:
            results[key] = _QUERY_CACHE[key]
        else:
            missing.append(dep)

    if not missing:
        return results

    payload = {
        "queries": [
            {"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version}
            for d in missing
        ]
    }
    req = urllib.request.Request(
        _OSV_BATCH_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "SkillGuard/0.3"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = json.loads(resp.read().decode("utf-8"))

    batch_results = body.get("results", []) if isinstance(body, dict) else []
    for dep, res in zip(missing, batch_results, strict=False):
        key = (dep.ecosystem, dep.name.lower(), dep.version)
        vulns = res.get("vulns", []) if isinstance(res, dict) and isinstance(res.get("vulns"), list) else []
        _QUERY_CACHE[key] = vulns
        results[key] = vulns
    return results


class OSVVulnerabilityAnalyzer:
    name = ANALYZER_NAME

    def run(self, context: ScanContext) -> tuple[list[Finding], AnalyzerStatus]:
        if not getattr(context, "enable_osv", True):
            return [], AnalyzerStatus(self.name, "skipped", "OSV.dev lookups disabled (--no-osv)", 0)

        deps = extract_pinned_dependencies(context)
        if not deps:
            return [], AnalyzerStatus(self.name, "ok", "no pinned dependencies found", 0)

        try:
            lookup = _query_osv_batch(deps)
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError, ValueError) as exc:
            return [], AnalyzerStatus(
                self.name,
                "skipped",
                f"OSV.dev unavailable offline ({exc.__class__.__name__}); skipped {len(deps)} pinned dep(s)",
                0,
            )

        findings: list[Finding] = []
        for dep in deps:
            key = (dep.ecosystem, dep.name.lower(), dep.version)
            vulns = lookup.get(key, [])
            for vuln in vulns[:5]:
                vuln_id = str(vuln.get("id", "OSV-UNKNOWN"))
                summary = str(vuln.get("summary", f"Known vulnerability affecting {dep.name}=={dep.version}"))
                findings.append(
                    Finding(
                        rule_id=f"SG-CVE-{vuln_id}",
                        title=f"Known vulnerable dependency: {dep.name} ({dep.version})",
                        category="supply_chain",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        file_path=dep.file_path,
                        line=dep.line,
                        message=f"{vuln_id}: {summary[:180]}",
                        remediation=f"Upgrade {dep.name} to a patched release listed on https://osv.dev/vulnerability/{vuln_id}.",
                        evidence=f"{dep.ecosystem}:{dep.name}@{dep.version} ({vuln_id})",
                        analyzer=ANALYZER_NAME,
                    )
                )

        return findings, AnalyzerStatus(
            name=self.name,
            status="ok",
            detail=f"queried OSV.dev for {len(deps)} pinned dependency(ies)",
            finding_count=len(findings),
        )
