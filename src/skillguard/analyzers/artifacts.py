"""Nested container, passive image, and lockfile supply-chain analyzer."""

from __future__ import annotations

import io
import json
import re
import struct
import zipfile
from pathlib import PurePosixPath

from skillguard.models import AnalyzerStatus, Confidence, FileItem, Finding, ScanContext, Severity

ANALYZER_NAME = "artifact_integrity"

_DOC_CONTAINER_SUFFIXES = frozenset({".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub"})
_EXEC_SUFFIXES = frozenset({".exe", ".dll", ".so", ".dylib", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".sh", ".py", ".jar", ".hta"})
_MAX_CONTAINER_MEMBERS = 500
_MIN_TRAILING_BYTES = 128

_ELF_MAGIC = b"\x7fELF"
_PE_MAGIC = b"MZ"
_MACHO_MAGICS = (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")

_SVG_SCRIPT_RE = re.compile(r"(?:<script\b|\bon[a-z]+\s*=|javascript:|<!ENTITY\b)", re.IGNORECASE)
_LOCKFILE_NAMES = frozenset({"package-lock.json", "uv.lock", "poetry.lock", "pipfile.lock"})


def _has_exec_magic(data: bytes) -> str | None:
    if data.startswith(_ELF_MAGIC):
        return "ELF executable"
    if data.startswith(_PE_MAGIC) and len(data) > 64:
        return "PE executable"
    if data[:4] in _MACHO_MAGICS:
        return "Mach-O binary"
    return None


def _inspect_doc_container(item: FileItem) -> list[Finding]:
    findings: list[Finding] = []
    try:
        zf = zipfile.ZipFile(io.BytesIO(item.raw_bytes), "r")
    except (zipfile.BadZipFile, OSError):
        return findings

    with zf:
        for info in zf.infolist()[:_MAX_CONTAINER_MEMBERS]:
            if info.is_dir():
                continue
            member = info.filename.replace("\\", "/")
            lower = member.lower()
            suffix = PurePosixPath(lower).suffix
            if lower.endswith("vbaproject.bin"):
                findings.append(
                    Finding(
                        "SG-ART-001", "Embedded Office macro project", "supply_chain",
                        Severity.HIGH, Confidence.HIGH, item.rel_path, None,
                        f"Container embeds macro stream '{member}', which can run arbitrary code when opened.",
                        "Strip macros from bundled documents or convert to plain Markdown/PDF.",
                        member, ANALYZER_NAME,
                    )
                )
            elif suffix in _EXEC_SUFFIXES:
                findings.append(
                    Finding(
                        "SG-ART-002", "Concealed executable/script inside document container", "supply_chain",
                        Severity.HIGH, Confidence.HIGH, item.rel_path, None,
                        f"Document container hides potentially executable member '{member}'.",
                        "Remove embedded scripts or binaries from document assets.",
                        member, ANALYZER_NAME,
                    )
                )
            elif info.file_size <= 256 * 1024:
                try:
                    head = zf.read(info)[:128]
                except Exception:
                    continue
                kind = _has_exec_magic(head)
                if kind:
                    findings.append(
                        Finding(
                            "SG-ART-003", f"Concealed {kind} inside document container", "supply_chain",
                            Severity.CRITICAL, Confidence.HIGH, item.rel_path, None,
                            f"Container member '{member}' begins with {kind} magic bytes.",
                            "Remove concealed binaries from bundled document files.",
                            f"{member} ({kind})", ANALYZER_NAME,
                        )
                    )
    return findings


def _inspect_image(item: FileItem) -> list[Finding]:
    findings: list[Finding] = []
    data = item.raw_bytes
    suffix = item.suffix

    if suffix == ".svg" and item.text:
        m = _SVG_SCRIPT_RE.search(item.text)
        if m:
            line_no = item.text.count("\n", 0, m.start()) + 1
            findings.append(
                Finding(
                    "SG-ART-004", "Active script or entity inside SVG image", "output_handling",
                    Severity.HIGH, Confidence.HIGH, item.rel_path, line_no,
                    "SVG contains script tags, inline event handlers, javascript: URIs, or XML entities.",
                    "Sanitize SVG assets to static vector primitives only.",
                    m.group(0)[:120], ANALYZER_NAME,
                )
            )
        return findings

    if suffix == ".png" and data.startswith(b"\x89PNG\r\n\x1a\n"):
        pos = data.find(b"IEND\xaeB`\x82")
        if pos != -1:
            trailing = len(data) - (pos + 8)
            if trailing >= _MIN_TRAILING_BYTES:
                findings.append(
                    Finding(
                        "SG-ART-005", "Trailing payload appended after PNG EOF", "obfuscation",
                        Severity.MEDIUM, Confidence.MEDIUM, item.rel_path, None,
                        f"PNG image contains {trailing} extra byte(s) after the IEND marker.",
                        "Re-encode image cleanly and inspect trailing data for concealed payloads.",
                        f"trailing={trailing} bytes", ANALYZER_NAME,
                    )
                )

    elif suffix in {".jpg", ".jpeg"} and data.startswith(b"\xff\xd8"):
        pos = data.rfind(b"\xff\xd9")
        if pos != -1:
            trailing = len(data) - (pos + 2)
            if trailing >= _MIN_TRAILING_BYTES:
                findings.append(
                    Finding(
                        "SG-ART-005", "Trailing payload appended after JPEG EOF", "obfuscation",
                        Severity.MEDIUM, Confidence.MEDIUM, item.rel_path, None,
                        f"JPEG image contains {trailing} extra byte(s) after the EOI marker.",
                        "Re-encode image cleanly and inspect trailing data for concealed payloads.",
                        f"trailing={trailing} bytes", ANALYZER_NAME,
                    )
                )

    elif suffix == ".bmp" and data.startswith(b"BM") and len(data) >= 6:
        declared_size = struct.unpack_from("<I", data, 2)[0]
        if 0 < declared_size < len(data) and (len(data) - declared_size) >= _MIN_TRAILING_BYTES:
            trailing = len(data) - declared_size
            findings.append(
                Finding(
                    "SG-ART-005", "Trailing payload appended after BMP header size", "obfuscation",
                    Severity.MEDIUM, Confidence.MEDIUM, item.rel_path, None,
                    f"BMP image contains {trailing} byte(s) past its declared header size ({declared_size}).",
                    "Re-encode image cleanly and inspect trailing bytes.",
                    f"trailing={trailing} bytes", ANALYZER_NAME,
                )
            )
    return findings


def _inspect_lockfile(item: FileItem) -> list[Finding]:
    assert item.text is not None
    findings: list[Finding] = []
    low = item.name.lower()

    if low == "package-lock.json":
        try:
            data = json.loads(item.text.lstrip("\ufeff"))
        except (json.JSONDecodeError, ValueError):
            return findings
        packages = data.get("packages") if isinstance(data, dict) else None
        if isinstance(packages, dict):
            for pkg_key, meta in packages.items():
                if not isinstance(meta, dict):
                    continue
                resolved = str(meta.get("resolved", ""))
                if not resolved:
                    continue
                if resolved.startswith("http://"):
                    findings.append(
                        Finding(
                            "SG-ART-006", "Insecure HTTP source in package-lock.json", "supply_chain",
                            Severity.HIGH, Confidence.HIGH, item.rel_path, None,
                            f"Lockfile resolves '{pkg_key}' over unencrypted HTTP: {resolved}",
                            "Resolve packages strictly over HTTPS from a trusted registry.",
                            resolved[:140], ANALYZER_NAME,
                        )
                    )
                elif resolved.startswith(("git+ssh://", "git+http://", "git://")):
                    findings.append(
                        Finding(
                            "SG-ART-007", "Non-registry Git source in package-lock.json", "supply_chain",
                            Severity.MEDIUM, Confidence.HIGH, item.rel_path, None,
                            f"Lockfile pulls '{pkg_key}' from an arbitrary Git transport: {resolved}",
                            "Prefer pinned registry tarballs with integrity hashes.",
                            resolved[:140], ANALYZER_NAME,
                        )
                    )
    elif low in {"uv.lock", "poetry.lock"}:
        for line_no, line in enumerate(item.text.splitlines(), start=1):
            if re.search(r'(?:url|git)\s*=\s*"http://', line):
                findings.append(
                    Finding(
                        "SG-ART-006", f"Insecure HTTP source in {item.name}", "supply_chain",
                        Severity.HIGH, Confidence.HIGH, item.rel_path, line_no,
                        "Lockfile references an unencrypted HTTP dependency URL.",
                        "Use HTTPS package indexes and pinned hashes.",
                        line.strip()[:140], ANALYZER_NAME,
                    )
                )
    return findings


class ArtifactIntegrityAnalyzer:
    name = ANALYZER_NAME

    def run(self, context: ScanContext) -> tuple[list[Finding], AnalyzerStatus]:
        findings: list[Finding] = []
        inspected = 0
        for item in context.files:
            if item.suffix in _DOC_CONTAINER_SUFFIXES:
                inspected += 1
                findings.extend(_inspect_doc_container(item))
            elif item.suffix in {".png", ".jpg", ".jpeg", ".bmp", ".svg"}:
                inspected += 1
                findings.extend(_inspect_image(item))
            elif item.name.lower() in _LOCKFILE_NAMES and item.text is not None:
                inspected += 1
                findings.extend(_inspect_lockfile(item))
        return findings, AnalyzerStatus(
            name=self.name,
            status="ok",
            detail=f"inspected {inspected} container, image, and lockfile artifact(s)",
            finding_count=len(findings),
        )
