"""Lightweight YAML frontmatter and JSON manifest parsing with stdlib fallback."""

from __future__ import annotations

import json
import re
from typing import Any

_FRONTMATTER_RE = re.compile(r"\A(?:\ufeff)?---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", re.DOTALL)


def _strip_quotes(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value


def _parse_scalar(raw: str) -> Any:
    value = raw.strip()
    if not value or value.lower() in {"null", "none", "~"}:
        return None
    if value.lower() == "true":
        return True
    if value.lower() == "false":
        return False
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in _split_inline_list(inner)]
    if re.fullmatch(r"-?\d+", value):
        try:
            return int(value)
        except ValueError:
            return value
    if re.fullmatch(r"-?\d+\.\d+", value):
        try:
            return float(value)
        except ValueError:
            return value
    return _strip_quotes(value)


def _split_inline_list(raw: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    quote: str | None = None
    for ch in raw:
        if quote:
            current.append(ch)
            if ch == quote:
                quote = None
        elif ch in {"'", '"'}:
            quote = ch
            current.append(ch)
        elif ch == ",":
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
    tail = "".join(current).strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_simple_yaml(text: str) -> dict[str, Any]:
    """Minimal YAML subset parser for skill frontmatter when PyYAML is absent."""
    result: dict[str, Any] = {}
    lines = text.splitlines()
    current_key: str | None = None
    current_indent = 0
    block_mode: str | None = None  # "list" | "dict" | None

    for raw_line in lines:
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        stripped = raw_line.strip()

        if current_key is not None and indent > current_indent:
            if stripped.startswith("- "):
                if block_mode != "list":
                    result[current_key] = []
                    block_mode = "list"
                result[current_key].append(_parse_scalar(stripped[2:]))
                continue
            if ":" in stripped and block_mode in {None, "dict"}:
                sub_key, sub_val = stripped.split(":", 1)
                if block_mode != "dict":
                    result[current_key] = {}
                    block_mode = "dict"
                result[current_key][sub_key.strip()] = _parse_scalar(sub_val)
                continue

        current_key = None
        block_mode = None
        if ":" in stripped:
            key, val = stripped.split(":", 1)
            key = key.strip()
            val = val.strip()
            if not key:
                continue
            if not val:
                current_key = key
                current_indent = indent
                result[key] = None
            else:
                result[key] = _parse_scalar(val)

    return result


def parse_yaml_mapping(text: str) -> dict[str, Any]:
    """Parse YAML text into a dict, preferring PyYAML safe_load when available."""
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        return _parse_simple_yaml(text)

    try:
        loaded = yaml.safe_load(text)
    except Exception:
        return _parse_simple_yaml(text)
    return loaded if isinstance(loaded, dict) else {}


def extract_frontmatter(markdown_text: str) -> dict[str, Any]:
    """Extract frontmatter mapping from a Markdown document if present."""
    match = _FRONTMATTER_RE.match(markdown_text)
    if not match:
        return {}
    return parse_yaml_mapping(match.group(1))


def parse_json_mapping(text: str) -> dict[str, Any]:
    """Safely parse a JSON object; returns empty dict on invalid input or non-object."""
    try:
        cleaned = text.lstrip("\ufeff")
        loaded = json.loads(cleaned)
    except (json.JSONDecodeError, ValueError):
        return {}
    return loaded if isinstance(loaded, dict) else {}
