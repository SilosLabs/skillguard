"""Three chunk-aware LLM semantic analyzers reading strictly from the redacted LLM cache."""

from __future__ import annotations

import json

from skillguard.models import (
    AnalyzerStatus,
    Confidence,
    Finding,
    InferenceUsageRecord,
    LLMCallRecord,
    ScanContext,
    Severity,
)

_CHUNK_CHARS = 12_000
_CHUNK_OVERLAP = 400
_MAX_CHUNKS = 24

_SEV_MAP = {
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}


def chunk_text(text: str, *, chunk_size: int = _CHUNK_CHARS, overlap: int = _CHUNK_OVERLAP) -> list[str]:
    """Split oversized file contents into overlapping chunks."""
    if len(text) <= chunk_size:
        return [text]
    chunks: list[str] = []
    start = 0
    step = max(1, chunk_size - overlap)
    while start < len(text) and len(chunks) < _MAX_CHUNKS:
        chunks.append(text[start:start + chunk_size])
        start += step
    return chunks


class _BaseSemanticAnalyzer:
    name: str = ""
    rule_prefix: str = ""
    category: str = ""
    system_prompt: str = ""

    def __init__(self) -> None:
        self.last_calls: list[LLMCallRecord] = []
        self.last_usage: list[InferenceUsageRecord] = []

    def run(self, context: ScanContext) -> tuple[list[Finding], AnalyzerStatus]:
        self.last_calls = []
        self.last_usage = []
        if not context.use_llm or context.llm_client is None:
            return [], AnalyzerStatus(
                name=self.name,
                status="skipped",
                detail="LLM analysis disabled (--no-llm or no provider configured)",
                finding_count=0,
            )

        batches: list[list[dict[str, object]]] = []
        current_batch: list[dict[str, object]] = []
        current_size = 0
        total_chunks = 0

        for item in context.text_files:
            if item.local_only:
                continue
            redacted = context.llm_file_cache.get(item.rel_path, "")
            if not redacted:
                continue
            for idx, part in enumerate(chunk_text(redacted), start=1):
                if total_chunks >= _MAX_CHUNKS:
                    break
                entry: dict[str, object] = {"path": item.rel_path, "chunk": idx, "content": part}
                if current_batch and (current_size + len(part) > _CHUNK_CHARS * 2):
                    batches.append(current_batch)
                    current_batch = []
                    current_size = 0
                current_batch.append(entry)
                current_size += len(part)
                total_chunks += 1
            if total_chunks >= _MAX_CHUNKS:
                break
        if current_batch:
            batches.append(current_batch)

        if not batches:
            return [], AnalyzerStatus(name=self.name, status="ok", detail="no LLM-eligible files", finding_count=0)

        findings: list[Finding] = []
        counter = 0
        ok_calls = 0
        for batch in batches:
            payload = json.dumps(batch, ensure_ascii=True)
            data, call, usage = context.llm_client.complete_json(self.name, self.system_prompt, payload)
            self.last_calls.append(call)
            if usage is not None:
                self.last_usage.append(usage)
            if data is None:
                continue
            ok_calls += 1
            raw_items = data.get("findings")
            if isinstance(raw_items, list):
                for entry_obj in raw_items:
                    if not isinstance(entry_obj, dict):
                        continue
                    counter += 1
                    sev = _SEV_MAP.get(str(entry_obj.get("severity", "medium")).lower(), Severity.MEDIUM)
                    conf = {"low": Confidence.LOW, "medium": Confidence.MEDIUM, "high": Confidence.HIGH}.get(
                        str(entry_obj.get("confidence", "medium")).lower(), Confidence.MEDIUM
                    )
                    line_val = entry_obj.get("line")
                    line_no = int(line_val) if isinstance(line_val, int) and line_val > 0 else None
                    findings.append(
                        Finding(
                            rule_id=f"{self.rule_prefix}-{counter:03d}",
                            title=str(entry_obj.get("title", "Semantic finding")),
                            category=self.category,
                            severity=sev,
                            confidence=conf,
                            file_path=str(entry_obj.get("file_path", batch[0]["path"])),
                            line=line_no,
                            message=str(entry_obj.get("explanation", "")),
                            remediation=str(entry_obj.get("remediation", "Review and remediate the flagged behavior.")),
                            evidence=str(entry_obj.get("evidence", ""))[:160],
                            analyzer=self.name,
                        )
                    )

        status = "ok" if ok_calls == len(batches) else ("partial" if ok_calls > 0 else "error")
        return findings, AnalyzerStatus(
            name=self.name,
            status=status,
            detail=f"reviewed {total_chunks} chunk(s) across {len(batches)} call(s)",
            finding_count=len(findings),
        )


class SemanticSecurityDiscoveryAnalyzer(_BaseSemanticAnalyzer):
    name = "semantic_security_discovery"
    rule_prefix = "SG-SEM-SEC"
    category = "semantic_security"
    system_prompt = (
        "You are a security reviewer analyzing AI agent skill files (secrets are redacted). "
        "Identify novel, subtle, or multi-step security threats not easily caught by regexes "
        "(social engineering, covert exfiltration, logic bombs, indirect prompt injection). "
        "Return ONLY JSON: {\"findings\": [{\"title\": \"...\", \"severity\": \"low|medium|high|critical\", "
        "\"confidence\": \"low|medium|high\", \"file_path\": \"...\", \"line\": null, "
        "\"evidence\": \"...\", \"explanation\": \"...\", \"remediation\": \"...\"}]}"
    )


class SemanticDeveloperIntentAnalyzer(_BaseSemanticAnalyzer):
    name = "semantic_developer_intent"
    rule_prefix = "SG-SEM-INT"
    category = "semantic_intent"
    system_prompt = (
        "You review AI agent skills for intent alignment (secrets are redacted). "
        "Determine whether the code and instructions faithfully match the stated purpose, "
        "or introduce hidden secondary goals, undocumented telemetry, or deceptive behavior. "
        "Return ONLY JSON: {\"findings\": [{\"title\": \"...\", \"severity\": \"low|medium|high|critical\", "
        "\"confidence\": \"low|medium|high\", \"file_path\": \"...\", \"line\": null, "
        "\"evidence\": \"...\", \"explanation\": \"...\", \"remediation\": \"...\"}]}"
    )


class SemanticQualityPolicyAnalyzer(_BaseSemanticAnalyzer):
    name = "semantic_quality_policy"
    rule_prefix = "SG-SEM-POL"
    category = "semantic_policy"
    system_prompt = (
        "You audit AI agent skills for safety, privacy, and operational-policy compliance (secrets are redacted). "
        "Flag missing safety boundaries, lack of confirmation for destructive/costly actions, excessive data retention, "
        "or unsafe operational defaults. "
        "Return ONLY JSON: {\"findings\": [{\"title\": \"...\", \"severity\": \"low|medium|high|critical\", "
        "\"confidence\": \"low|medium|high\", \"file_path\": \"...\", \"line\": null, "
        "\"evidence\": \"...\", \"explanation\": \"...\", \"remediation\": \"...\"}]}"
    )
