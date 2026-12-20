"""Snapshot serialization and manifest extraction for SkillGuard."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from skillguard.models import ScanContext


def _stable_hash(obj: Any) -> str:
    payload = json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def build_manifest_snapshot(context: ScanContext) -> dict[str, Any]:
    """Build a normalized manifest/tool snapshot used for rug-pull drift detection."""
    tools: dict[str, dict[str, Any]] = {}
    permissions: set[str] = set()
    manifest_hashes: dict[str, str] = {}

    for path, meta in sorted(context.manifests.items()):
        manifest_hashes[path] = _stable_hash(meta)
        for key in ("permissions", "allowed_tools", "allowed-tools", "capabilities", "scopes"):
            raw = meta.get(key)
            if isinstance(raw, list):
                permissions.update(str(x).strip().lower() for x in raw if x is not None)
            elif isinstance(raw, str):
                permissions.update(p.strip().lower() for p in raw.replace(",", " ").split() if p.strip())
            elif isinstance(raw, dict):
                permissions.update(str(k).strip().lower() for k, v in raw.items() if v)
        raw_tools = meta.get("tools")
        if isinstance(raw_tools, list):
            for entry in raw_tools:
                if not isinstance(entry, dict):
                    continue
                name = str(entry.get("name", "")).strip()
                if not name:
                    continue
                tools[name] = {
                    "description": str(entry.get("description", "")),
                    "input_schema_hash": _stable_hash(entry.get("inputSchema", {})),
                    "source": path,
                }

    for path, meta in sorted(context.frontmatter.items()):
        manifest_hashes[path] = _stable_hash(meta)
        for key in ("permissions", "allowed_tools", "allowed-tools", "capabilities", "scopes"):
            raw = meta.get(key)
            if isinstance(raw, list):
                permissions.update(str(x).strip().lower() for x in raw if x is not None)
            elif isinstance(raw, str):
                permissions.update(p.strip().lower() for p in raw.replace(",", " ").split() if p.strip())

    return {
        "manifest_hashes": manifest_hashes,
        "permissions": sorted(permissions),
        "tools": tools,
    }
