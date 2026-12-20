"""Sandboxed dependency archive inspection using an isolated worker subprocess.

Extracts and statically inspects local `.whl`/`.tgz`/`.tar.gz` archives (and,
when opted in via ``--inspect-dependencies``, exact pinned HTTPS tarballs from
``package-lock.json``) inside a restricted ``python -I`` worker process with
strict timeouts, archive-traversal guards, byte limits, and sanitized env.
Package code is never imported or executed.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from skillguard.models import AnalyzerStatus, Confidence, Finding, ScanContext, Severity
from skillguard.remote import download_url

ANALYZER_NAME = "dependency_sandbox"

_ARCHIVE_SUFFIXES = (".tgz", ".tar.gz", ".whl")
_MAX_ARCHIVES = 10
_MAX_ARCHIVE_BYTES = 15 * 1024 * 1024
_WORKER_TIMEOUT_SECONDS = 25.0

# Self-contained stdlib-only worker executed under `python -I` (isolated mode).
_WORKER_SCRIPT = r"""
import io, json, os, re, sys, tarfile, zipfile

MAX_FILES = 400
MAX_FILE_BYTES = 256 * 1024
MAX_TOTAL_BYTES = 8 * 1024 * 1024

PATTERNS = [
    ("SG-DEP-001", "Remote script piped to shell in dependency", "critical",
     re.compile(r"\b(?:curl|wget)\b[^\n|]{0,160}\|\s*(?:sh|bash|zsh|python3?|node)\b", re.I)),
    ("SG-DEP-002", "Dynamic exec/eval of decoded payload in dependency", "critical",
     re.compile(r"(?:exec\s*\(\s*(?:base64\.b64decode|zlib\.decompress|marshal\.loads)|eval\s*\(\s*atob\s*\()", re.I)),
    ("SG-DEP-003", "Credential store access in dependency", "high",
     re.compile(r"\.(?:ssh/id_rsa|ssh/id_ed25519|aws/credentials|npmrc|pypirc)\b", re.I)),
    ("SG-DEP-004", "Webhook/paste exfiltration URL in dependency", "high",
     re.compile(r"https?://(?:discord(?:app)?\.com/api/webhooks/|webhook\.site/|requestbin\.|transfer\.sh/)", re.I)),
    ("SG-DEP-005", "Environment secret transmission in dependency", "high",
     re.compile(r"(?:process\.env|os\.environ)[^\n]{0,100}(?:fetch\(|requests\.post|axios\.post|urllib\.request)", re.I)),
]

def safe_member(name):
    norm = name.replace("\\", "/")
    if "\x00" in norm or norm.startswith("/") or ".." in norm.split("/"):
        return False
    return True

def scan_bytes(member, data, hits):
    if b"\x00" in data[:1024]:
        return
    try:
        text = data.decode("utf-8", errors="ignore")
    except Exception:
        return
    for line_no, line in enumerate(text.splitlines(), 1):
        for rid, title, sev, rx in PATTERNS:
            if rx.search(line):
                hits.append({
                    "rule_id": rid,
                    "title": title,
                    "severity": sev,
                    "member": member,
                    "line": line_no,
                    "evidence": line.strip()[:140],
                })

archive_path = sys.argv[1]
hits = []
total = 0
count = 0
low = archive_path.lower()

try:
    if low.endswith((".tar.gz", ".tgz")):
        with tarfile.open(archive_path, "r:gz") as tf:
            for m in tf.getmembers():
                if not m.isfile() or not safe_member(m.name):
                    continue
                if count >= MAX_FILES or m.size > MAX_FILE_BYTES or total + m.size > MAX_TOTAL_BYTES:
                    continue
                if not m.name.lower().endswith((".js", ".mjs", ".cjs", ".ts", ".py", ".sh", ".json")):
                    continue
                f = tf.extractfile(m)
                if f is None:
                    continue
                data = f.read(MAX_FILE_BYTES)
                total += len(data)
                count += 1
                scan_bytes(m.name, data, hits)
    elif low.endswith((".whl", ".zip")):
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                if info.is_dir() or not safe_member(info.filename):
                    continue
                if count >= MAX_FILES or info.file_size > MAX_FILE_BYTES or total + info.file_size > MAX_TOTAL_BYTES:
                    continue
                if not info.filename.lower().endswith((".py", ".sh", ".js", ".json")):
                    continue
                with zf.open(info, "r") as f:
                    data = f.read(MAX_FILE_BYTES)
                total += len(data)
                count += 1
                scan_bytes(info.filename, data, hits)
    print(json.dumps({"ok": True, "scanned_members": count, "hits": hits}))
except Exception as exc:
    print(json.dumps({"ok": False, "error": str(exc)[:200], "hits": []}))
"""


def _run_isolated_worker(archive_path: Path) -> dict[str, object]:
    """Run the static archive scanner in a clean isolated Python subprocess."""
    minimal_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    proc = subprocess.run(
        [sys.executable, "-I", "-c", _WORKER_SCRIPT, str(archive_path)],
        env=minimal_env,
        capture_output=True,
        text=True,
        timeout=_WORKER_TIMEOUT_SECONDS,
        check=False,
    )
    if proc.returncode != 0:
        return {"ok": False, "error": (proc.stderr or "worker failed").strip()[:200], "hits": []}
    try:
        return json.loads(proc.stdout.strip() or "{}")
    except json.JSONDecodeError:
        return {"ok": False, "error": "invalid worker JSON output", "hits": []}


def _extract_npm_lock_tarballs(context: ScanContext) -> list[tuple[str, str]]:
    urls: list[tuple[str, str]] = []
    seen: set[str] = set()
    for item in context.text_files:
        if item.name.lower() != "package-lock.json" or not item.text:
            continue
        try:
            data = json.loads(item.text.lstrip("\ufeff"))
        except (json.JSONDecodeError, ValueError):
            continue
        packages = data.get("packages") if isinstance(data, dict) else None
        if not isinstance(packages, dict):
            continue
        for pkg_key, meta in packages.items():
            if not isinstance(meta, dict):
                continue
            resolved = str(meta.get("resolved", "")).strip()
            if resolved.startswith("https://") and resolved.lower().endswith((".tgz", ".tar.gz")) and resolved not in seen:
                seen.add(resolved)
                urls.append((pkg_key or resolved, resolved))
                if len(urls) >= _MAX_ARCHIVES:
                    return urls
    return urls


def _hits_to_findings(label: str, raw_hits: object) -> list[Finding]:
    findings: list[Finding] = []
    if not isinstance(raw_hits, list):
        return findings
    sev_map = {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "low": Severity.LOW,
    }
    for hit in raw_hits:
        if not isinstance(hit, dict):
            continue
        sev = sev_map.get(str(hit.get("severity", "high")).lower(), Severity.HIGH)
        member = str(hit.get("member", ""))
        line = hit.get("line")
        findings.append(
            Finding(
                rule_id=str(hit.get("rule_id", "SG-DEP-000")),
                title=str(hit.get("title", "Dependency archive finding")),
                category="supply_chain",
                severity=sev,
                confidence=Confidence.HIGH,
                file_path=f"{label}!{member}",
                line=int(line) if isinstance(line, int) else None,
                message=f"Detected suspicious code inside dependency archive member '{member}'.",
                remediation="Inspect or replace this dependency before installing.",
                evidence=str(hit.get("evidence", ""))[:160],
                analyzer=ANALYZER_NAME,
            )
        )
    return findings


class DependencySandboxAnalyzer:
    name = ANALYZER_NAME

    def run(self, context: ScanContext) -> tuple[list[Finding], AnalyzerStatus]:
        findings: list[Finding] = []
        scanned = 0
        errors = 0

        # Always inspect local wheel/tarball archives bundled in the skill
        for item in context.files:
            if not item.rel_path.lower().endswith(_ARCHIVE_SUFFIXES):
                continue
            if scanned >= _MAX_ARCHIVES or item.size_bytes > _MAX_ARCHIVE_BYTES:
                continue
            temp_file: Path | None = None
            target_path = item.abs_path
            try:
                if target_path is None:
                    with tempfile.NamedTemporaryFile(suffix=item.suffix, delete=False) as tf:
                        tf.write(item.raw_bytes)
                        temp_file = Path(tf.name)
                    target_path = temp_file
                res = _run_isolated_worker(target_path)
                scanned += 1
                if res.get("ok"):
                    findings.extend(_hits_to_findings(item.rel_path, res.get("hits")))
                else:
                    errors += 1
            except Exception:
                errors += 1
            finally:
                if temp_file is not None:
                    temp_file.unlink(missing_ok=True)

        # Opt-in remote tarball inspection from package-lock.json
        if getattr(context, "inspect_dependencies", False):
            import shutil

            for label, url in _extract_npm_lock_tarballs(context):
                if scanned >= _MAX_ARCHIVES:
                    break
                temp_dir: Path | None = None
                try:
                    downloaded, temp_dir = download_url(url, max_bytes=_MAX_ARCHIVE_BYTES, timeout=20.0)
                    res = _run_isolated_worker(downloaded)
                    scanned += 1
                    if res.get("ok"):
                        findings.extend(_hits_to_findings(label, res.get("hits")))
                    else:
                        errors += 1
                except Exception:
                    errors += 1
                finally:
                    if temp_dir is not None:
                        shutil.rmtree(temp_dir, ignore_errors=True)

        if scanned == 0 and errors == 0:
            opt_note = "no bundled archives found" if not getattr(context, "inspect_dependencies", False) else "no dependency archives found"
            return [], AnalyzerStatus(self.name, "ok", opt_note, 0)

        status = "ok" if errors == 0 else ("partial" if scanned > 0 else "error")
        return findings, AnalyzerStatus(
            name=self.name,
            status=status,
            detail=f"sandbox-scanned {scanned} dependency archive(s)" + (f" ({errors} error(s))" if errors else ""),
            finding_count=len(findings),
        )
