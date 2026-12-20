"""Secret redaction cache separating full local content from LLM-safe projections."""

from __future__ import annotations

import re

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
