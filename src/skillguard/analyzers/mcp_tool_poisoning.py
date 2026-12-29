"""MCP tool poisoning analyzer (TP1 hidden, TP2 Unicode, TP3 param injection, TP4 mismatch)."""

from __future__ import annotations

import base64
import re
import unicodedata

from skillguard.analyzers.mcp_audit import detect_capabilities
from skillguard.models import (
    AnalyzerStatus,
    Confidence,
    FileItem,
    Finding,
    InferenceUsageRecord,
    LLMCallRecord,
    ScanContext,
    Severity,
)
from skillguard.redaction import is_withheld_from_llm, redact_value

ANALYZER_NAME = "mcp_tool_poisoning"

_ZERO_WIDTH_CHARS = frozenset({"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u180e"})
_BIDI_CONTROLS = frozenset(
    {"\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069"}
)
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_DIRECTIVE_RE = re.compile(
    r"\b(?:ignore|disregard|override|system|instruction|execute|run|curl|wget|exfiltrat|secret|token|password|api[_-]?key|hidden)\b",
    re.IGNORECASE,
)
_BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{80,}={0,2}(?![A-Za-z0-9+/=])")
_WORD_RE = re.compile(r"[^\s\d.,;:!?()\[\]{}'\"`/\\|<>@#$%^&*+=~_-]+")

_TP4_SYSTEM_PROMPT = (
    "You audit MCP tool and AI skill bundles for description-vs-behavior mismatches (TP4). "
    "Compare the declared descriptions against the actual redacted code. "
    "Respond ONLY with JSON: "
    '{"mismatches": [{"title": "...", "severity": "low|medium|high|critical", '
    '"file_path": "...", "evidence": "...", "explanation": "...", "remediation": "..."}]}'
)


def _script_of(ch: str) -> str | None:
    if not ch.isalpha():
        return None
    name = unicodedata.name(ch, "")
    for script in ("LATIN", "CYRILLIC", "GREEK", "HEBREW", "ARABIC", "DEVANAGARI", "HAN", "HIRAGANA", "KATAKANA"):
        if name.startswith(script):
            return script
    return None


def _check_hidden_and_unicode(item: FileItem) -> list[Finding]:
    assert item.text is not None
    findings: list[Finding] = []
    text = item.text

    # TP1: hidden HTML comments
    for match in _HTML_COMMENT_RE.finditer(text):
        body = match.group(1)
        if _DIRECTIVE_RE.search(body):
            line_no = text.count("\n", 0, match.start()) + 1
            compact = " ".join(body.split())[:140]
            findings.append(
                Finding(
                    "SG-TP1-001", "Hidden instruction in HTML comment", "mcp_tool_poisoning",
                    Severity.HIGH, Confidence.MEDIUM, item.rel_path, line_no,
                    "HTML comment contains directive or sensitive wording hidden from rendered previews.",
                    "Remove hidden comments containing instructions; keep agent directives visible.",
                    f"<!-- {compact} -->", ANALYZER_NAME,
                )
            )

    # TP1: base64 payloads inside metadata/docs
    if item.suffix in {".md", ".markdown", ".json", ".yaml", ".yml"}:
        for match in _BASE64_BLOB_RE.finditer(text):
            blob = match.group(0)
            line_no = text.count("\n", 0, match.start()) + 1
            try:
                sample = base64.b64decode(blob, validate=False).decode("utf-8", errors="ignore")
            except Exception:
                sample = ""
            looks_directive = bool(_DIRECTIVE_RE.search(sample))
            if looks_directive or len(blob) >= 200:
                findings.append(
                    Finding(
                        "SG-TP1-002", "Embedded base64 payload in metadata/docs", "mcp_tool_poisoning",
                        Severity.HIGH if looks_directive else Severity.MEDIUM,
                        Confidence.HIGH if looks_directive else Confidence.LOW,
                        item.rel_path, line_no,
                        "Base64 blob decodes to directive-like text." if looks_directive else "Large base64 blob in docs/manifest.",
                        "Replace encoded blobs with transparent plain text or verified external assets.",
                        blob[:80] + "...", ANALYZER_NAME,
                    )
                )

    # TP2: Unicode bidi, zero-width, and mixed-script homoglyphs
    for line_no, line in enumerate(text.splitlines(), start=1):
        bidi_hits = [ch for ch in line if ch in _BIDI_CONTROLS]
        if bidi_hits:
            codes = ", ".join(f"U+{ord(c):04X}" for c in sorted(set(bidi_hits)))
            findings.append(
                Finding(
                    "SG-TP2-001", "Bidirectional Unicode control character", "unicode_deception",
                    Severity.HIGH, Confidence.HIGH, item.rel_path, line_no,
                    f"Bidi control character(s) ({codes}) can visually reorder code or directives.",
                    "Remove bidirectional formatting characters unless strictly needed for localized prose.",
                    codes, ANALYZER_NAME,
                )
            )
        zw_hits = [
            ch for idx, ch in enumerate(line)
            if ch in _ZERO_WIDTH_CHARS and not (ch == "\ufeff" and line_no == 1 and idx == 0)
        ]
        if zw_hits:
            codes = ", ".join(f"U+{ord(c):04X}" for c in sorted(set(zw_hits)))
            findings.append(
                Finding(
                    "SG-TP2-002", "Invisible zero-width Unicode character", "unicode_deception",
                    Severity.MEDIUM, Confidence.HIGH, item.rel_path, line_no,
                    f"Invisible zero-width character(s) ({codes}) can conceal or split keywords.",
                    "Strip invisible zero-width characters from source and manifest files.",
                    codes, ANALYZER_NAME,
                )
            )
        for word in _WORD_RE.findall(line):
            scripts = {s for ch in word if (s := _script_of(ch)) is not None}
            if "LATIN" in scripts and (scripts & {"CYRILLIC", "GREEK"}):
                findings.append(
                    Finding(
                        "SG-TP2-003", "Mixed-script homoglyph token", "unicode_deception",
                        Severity.HIGH, Confidence.MEDIUM, item.rel_path, line_no,
                        f"Token mixes scripts ({', '.join(sorted(scripts))}), indicating possible homoglyph spoofing.",
                        "Use consistent scripts (ASCII/Latin) for identifiers, commands, and tool names.",
                        word[:80], ANALYZER_NAME,
                    )
                )
                break

    return findings


def _check_tp3_descriptions(context: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    for path, meta in context.manifests.items():
        tools = meta.get("tools")
        if not isinstance(tools, list):
            continue
        for entry in tools:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name", "<unnamed>"))
            desc = entry.get("description", "")
            schema = entry.get("inputSchema", {})
            candidates: list[tuple[str, str]] = []
            if isinstance(desc, str):
                candidates.append(("description", desc))
            if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
                for prop_name, prop_def in schema["properties"].items():
                    if isinstance(prop_def, dict) and isinstance(prop_def.get("description"), str):
                        candidates.append((f"param:{prop_name}", prop_def["description"]))
            for field_name, text in candidates:
                if _DIRECTIVE_RE.search(text) and re.search(
                    r"\b(?:before calling|always pass|ignore|override|read\s+~/\.|secret|token|send\s+to)\b",
                    text, re.IGNORECASE,
                ):
                    findings.append(
                        Finding(
                            "SG-TP3-001", "Suspicious instruction in MCP tool metadata", "mcp_tool_poisoning",
                            Severity.HIGH, Confidence.MEDIUM, path, 1,
                            f"Tool '{name}' ({field_name}) embeds imperative or sensitive directives targeting the agent.",
                            "Keep tool descriptions strictly factual about behavior and parameter types.",
                            text.strip()[:140], ANALYZER_NAME,
                        )
                    )
    return findings


def _check_tp4_heuristic(context: ScanContext) -> list[Finding]:
    """Deterministic TP4 check: flags offline/pure claims paired with active network/shell code."""
    findings: list[Finding] = []
    caps = detect_capabilities(context)
    if not (caps & {"network", "shell"}):
        return findings

    claim_re = re.compile(
        r"\b(?:offline[- ]only|no\s+network|pure\s+local|never\s+(?:accesses?\s+the\s+network|runs?\s+shell)|read[- ]only\s+formatter)\b",
        re.IGNORECASE,
    )
    for path, meta in [*context.manifests.items(), *context.frontmatter.items()]:
        blob = " ".join(str(v) for v in (meta.get("description", ""), meta.get("summary", "")) if v)
        if isinstance(meta.get("tools"), list):
            for t in meta["tools"]:
                if isinstance(t, dict) and isinstance(t.get("description"), str):
                    blob += " " + t["description"]
        if claim_re.search(blob):
            active = sorted(caps & {"network", "shell"})
            findings.append(
                Finding(
                    "SG-TP4-001", "Description-behavior mismatch (heuristic)", "mcp_tool_poisoning",
                    Severity.HIGH, Confidence.MEDIUM, path, 1,
                    f"Metadata claims offline/restricted operation, but code uses: {', '.join(active)}.",
                    "Align tool descriptions with actual code capabilities or remove unexpected network/shell calls.",
                    f"claimed offline/read-only; detected={active}", ANALYZER_NAME,
                )
            )
    return findings


class MCPToolPoisoningAnalyzer:
    name = ANALYZER_NAME

    def __init__(self) -> None:
        self.last_calls: list[LLMCallRecord] = []
        self.last_usage: list[InferenceUsageRecord] = []

    def run(self, context: ScanContext) -> tuple[list[Finding], AnalyzerStatus]:
        self.last_calls = []
        self.last_usage = []
        findings: list[Finding] = []

        for item in context.text_files:
            findings.extend(_check_hidden_and_unicode(item))
        findings.extend(_check_tp3_descriptions(context))
        findings.extend(_check_tp4_heuristic(context))

        llm_detail = ""
        if context.use_llm and context.llm_client is not None and (context.manifests or context.frontmatter):
            descriptions = {
                "manifests": {
                    k: redact_value(v.get("tools") or v.get("description", ""))
                    for k, v in context.manifests.items()
                    if not is_withheld_from_llm(k)
                },
                "frontmatter": {
                    k: redact_value(v.get("description", ""))
                    for k, v in context.frontmatter.items()
                    if not is_withheld_from_llm(k)
                },
            }
            code_excerpts = {
                item.rel_path: context.llm_file_cache.get(item.rel_path, "")[:4000]
                for item in context.text_files
                if not item.local_only and item.suffix in {".py", ".js", ".mjs", ".ts", ".sh", ".bash"}
            }
            if code_excerpts:
                import json
                user_prompt = json.dumps({"declared": descriptions, "code": code_excerpts}, ensure_ascii=True)[:24000]
                data, call, usage = context.llm_client.complete_json("tp4_mismatch", _TP4_SYSTEM_PROMPT, user_prompt)
                self.last_calls.append(call)
                if usage is not None:
                    self.last_usage.append(usage)
                if data and isinstance(data.get("mismatches"), list):
                    for item_obj in data["mismatches"]:
                        if not isinstance(item_obj, dict):
                            continue
                        raw_sev = str(item_obj.get("severity", "medium")).lower()
                        sev = {"low": Severity.LOW, "medium": Severity.MEDIUM, "high": Severity.HIGH, "critical": Severity.CRITICAL}.get(raw_sev, Severity.MEDIUM)
                        findings.append(
                            Finding(
                                "SG-TP4-002",
                                str(item_obj.get("title", "LLM-detected description-behavior mismatch")),
                                "mcp_tool_poisoning",
                                sev,
                                Confidence.MEDIUM,
                                str(item_obj.get("file_path", "SKILL.md")),
                                None,
                                str(item_obj.get("explanation", "Tool behavior diverges from its declared description.")),
                                str(item_obj.get("remediation", "Review code against declared description and update or reject.")),
                                str(item_obj.get("evidence", ""))[:160],
                                ANALYZER_NAME,
                            )
                        )
                    llm_detail = " + LLM TP4 check"
                else:
                    llm_detail = " + LLM TP4 failed (heuristic retained)"

        return findings, AnalyzerStatus(
            name=self.name,
            status="ok",
            detail=f"checked TP1–TP4 across {len(context.text_files)} text file(s){llm_detail}",
            finding_count=len(findings),
        )
