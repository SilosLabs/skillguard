"""Transitive reference extraction and allow/deny-filtered BFS traversal helper."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from skillguard.models import ScanContext
from skillguard.remote import is_git_url

_URL_RE = re.compile(r"https?://[^\s)\]>'\"`]+")
_TRAILING_PUNCT = ".,;:!?\"'`)]}"


@dataclass(slots=True)
class TransitiveConfig:
    max_depth: int = 1
    max_targets: int = 16
    allow_prefixes: tuple[str, ...] = ()
    deny_prefixes: tuple[str, ...] = ()
    visited: set[str] = field(default_factory=set)

    def allows(self, url: str) -> bool:
        if any(url.startswith(prefix) for prefix in self.deny_prefixes):
            return False
        if self.allow_prefixes and not any(url.startswith(prefix) for prefix in self.allow_prefixes):
            return False
        return True


def extract_referenced_targets(context: ScanContext) -> list[str]:
    """Extract unique referenced Git repo or .zip URLs from docs and manifests."""
    found: list[str] = []
    seen: set[str] = set()
    for item in context.text_files:
        if item.suffix not in {".md", ".markdown", ".json", ".yaml", ".yml", ".toml"}:
            continue
        for raw in _URL_RE.findall(item.text or ""):
            url = raw.rstrip(_TRAILING_PUNCT)
            if url in seen:
                continue
            if is_git_url(url) or url.lower().endswith(".zip"):
                seen.add(url)
                found.append(url)
    return found
