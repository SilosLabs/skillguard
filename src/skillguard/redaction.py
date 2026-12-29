"""Secret redaction cache separating full local content from LLM-safe projections."""

from __future__ import annotations

import json
import re
from typing import Any

_REDACTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.MULTILINE,
        ),
    ),
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("ANTHROPIC_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b")),
    ("OPENAI_KEY", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("INFERENCE_API_KEY", re.compile(r"\bnvapi-[A-Za-z0-9_-]{20,}\b")),
    ("BEARER_TOKEN", re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._\-+/=]{24,}")),
    (
        "ENV_SECRET",
        re.compile(
            r"(?im)^((?:export\s+)?[A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIALS?)[A-Z0-9_]*\s*=\s*)"
            r"(['\"]?)([^\s'\"#]{8,})\2"
        ),
    ),
    (
        "KV_SECRET",
        re.compile(
            r"(?i)(['\"]?(?:api[_-]?key|client[_-]?secret|auth[_-]?token|access[_-]?token|password|private[_-]?key)['\"]?"
            r"\s*[:=]\s*['\"])([^'\"]{12,})(['\"])"
        ),
    ),
)

_SENSITIVE_FILENAME_RE = re.compile(
    r"(?:^|/)(?:\.env(?:\.[^/]+)?|id_rsa|id_ed25519|id_ecdsa|credentials(?:\.json)?|\.npmrc|\.pypirc|\.netrc)$",
    re.IGNORECASE,
)


def is_sensitive_local_file(rel_path: str) -> bool:
    return bool(_SENSITIVE_FILENAME_RE.search(rel_path.replace("\\", "/")))


def is_hidden_path(rel_path: str) -> bool:
    """True when a parent folder is hidden (``.github/``, ``.vscode/``); such files never go to an LLM."""
    parents = rel_path.replace("\\", "/").split("/")[:-1]
    return any(part.startswith(".") and part not in {".", ".."} for part in parents)


def is_withheld_from_llm(rel_path: str) -> bool:
    """True when a file's content, and anything quoted from it, must stay on this machine."""
    return is_hidden_path(rel_path) or is_sensitive_local_file(rel_path)


def redact_for_llm(text: str, rel_path: str = "") -> tuple[str, int]:
    """Return an LLM-safe projection of text and the number of redacted secrets."""
    if is_sensitive_local_file(rel_path):
        return f"[REDACTED: sensitive local file '{rel_path}' withheld from external LLM]", 1

    redacted = text
    total = 0
    for label, pattern in _REDACTION_RULES:
        if label == "BEARER_TOKEN":
            redacted, count = pattern.subn(r"\1[REDACTED:BEARER_TOKEN]", redacted)
        elif label == "ENV_SECRET":
            redacted, count = pattern.subn(r"\1\2[REDACTED:ENV_SECRET]\2", redacted)
        elif label == "KV_SECRET":
            redacted, count = pattern.subn(r"\1[REDACTED:SECRET]\3", redacted)
        else:
            redacted, count = pattern.subn(f"[REDACTED:{label}]", redacted)
        total += count
    return redacted, total


def _squash(text: str) -> str:
    return " ".join(text.split())


def redact_evidence(evidence: str, redacted_content: str, *, file_has_secrets: bool) -> str:
    """Return finding evidence that is safe to send to an LLM.

    Evidence is quoted from the raw file and cut to length, so a secret in it can be too short for the patterns
    to recognize. When the file holds secrets, evidence is therefore sent only if the already redacted content
    contains the same text.
    """
    redacted, _ = redact_for_llm(evidence)
    if file_has_secrets and _squash(redacted) not in _squash(redacted_content):
        return "[REDACTED: see untrusted_content at the finding's line]"
    return redacted


def redact_value(value: Any) -> Any:
    """Redact every string in a parsed JSON/YAML value, including secrets recognizable only by their key."""

    def walk(node: Any) -> Any:
        if isinstance(node, str):
            return redact_for_llm(node)[0]
        if isinstance(node, dict):
            return {str(k): walk(v) for k, v in node.items()}
        if isinstance(node, list):
            return [walk(v) for v in node]
        return node

    serialized, count = redact_for_llm(json.dumps(walk(value), ensure_ascii=False, default=str))
    try:
        return json.loads(serialized)
    except ValueError:
        return f"[REDACTED: {count} secret(s)]"
