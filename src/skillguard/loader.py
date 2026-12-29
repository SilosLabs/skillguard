"""Safe target loader supporting dirs, files, zips, Git repos, URLs, and --exclude globs."""

from __future__ import annotations

import os
import posixpath
import re
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

from skillguard.frontmatter import extract_frontmatter, parse_json_mapping, parse_yaml_mapping
from skillguard.models import FileItem, LedgerEntry, LimitExceededError, ScanContext
from skillguard.redaction import is_hidden_path, redact_for_llm
from skillguard.remote import clone_git_repo, clone_repo_link, download_url, is_git_url, is_url, parse_repo_link

MAX_FILES = 5_000
MAX_FILE_BYTES = 1 * 1024 * 1024        # 1 MiB per file
MAX_TOTAL_BYTES = 50 * 1024 * 1024      # 50 MiB total uncompressed / ingested
MAX_ZIP_RATIO = 100

# Skip reasons that do not hide analyzable content. Shipped bytecode is scored
# separately (has_bytecode) and bytecode cache dirs carry no source. Every other
# skip (symlinks, oversized files, unreadable files) leaves content uninspected
# and must make the scan partial (fail closed).
BENIGN_SKIP_REASONS = frozenset({"Python bytecode cache directory", "shipped Python bytecode"})


def uninspected_skips(skipped: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Return skipped files whose content was NOT inspected."""
    return [(path, reason) for path, reason in skipped if reason not in BENIGN_SKIP_REASONS]

IGNORED_DIRS = frozenset({".git", "node_modules", ".venv", "venv", ".mypy_cache", ".pytest_cache"})
BYTECODE_SUFFIXES = frozenset({".pyc", ".pyo"})
MANIFEST_NAMES = frozenset({"mcp.json", "manifest.json", "plugin.json", "package.json", "skill.json", "tool.json"})
PROTECTED_MANIFESTS = frozenset({"SKILL.md", "skill.md"})
MARKDOWN_SUFFIXES = frozenset({".md", ".markdown"})


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Case-sensitive glob where '*' also matches '/'."""
    out: list[str] = ["^"]
    idx = 0
    while idx < len(pattern):
        ch = pattern[idx]
        if ch == "*":
            if idx + 1 < len(pattern) and pattern[idx + 1] == "*":
                out.append(".*")
                idx += 2
                continue
            out.append(".*")
        elif ch == "?":
            out.append(".")
        elif ch == "[":
            end = pattern.find("]", idx + 1)
            if end == -1:
                out.append(re.escape(ch))
            else:
                out.append(pattern[idx:end + 1])
                idx = end
        else:
            out.append(re.escape(ch))
        idx += 1
    out.append("$")
    return re.compile("".join(out))


def validate_exclude_patterns(patterns: list[str]) -> list[tuple[str, re.Pattern[str]]]:
    compiled: list[tuple[str, re.Pattern[str]]] = []
    for raw in patterns:
        pat = raw.strip().replace("\\", "/")
        if not pat:
            continue
        regex = _glob_to_regex(pat)
        for protected in PROTECTED_MANIFESTS:
            if regex.match(protected):
                raise ValueError(f"--exclude pattern {raw!r} cannot exclude manifest file {protected!r}.")
        compiled.append((pat, regex))
    return compiled


def _looks_binary(data: bytes) -> bool:
    if not data:
        return False
    if b"\x00" in data[:8192]:
        return True
    sample = data[:4096]
    ctrl_bytes = sum(1 for b in sample if b < 9 or (13 < b < 32))
    return (ctrl_bytes / len(sample)) > 0.25


def _decode_text(data: bytes) -> str | None:
    if _looks_binary(data):
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return data.decode("latin-1")
        except UnicodeDecodeError:
            return None


def _is_safe_rel_path(raw_name: str) -> bool:
    if "\x00" in raw_name:
        return False
    normalized = raw_name.replace("\\", "/")
    if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
        return False
    pure = PurePosixPath(normalized)
    return ".." not in pure.parts


def _register_metadata(
    item: FileItem,
    manifests: dict[str, dict[str, Any]],
    frontmatter: dict[str, dict[str, Any]],
) -> None:
    if item.text is None:
        return
    lower_name = item.name.lower()
    if lower_name in MANIFEST_NAMES:
        parsed = parse_json_mapping(item.text)
        if parsed:
            manifests[item.rel_path] = parsed
    elif lower_name in {"skill.yaml", "skill.yml", "mcp.yaml", "mcp.yml"}:
        parsed = parse_yaml_mapping(item.text)
        if parsed:
            manifests[item.rel_path] = parsed
    elif item.suffix in MARKDOWN_SUFFIXES:
        fm = extract_frontmatter(item.text)
        if fm:
            frontmatter[item.rel_path] = fm


def _make_item(rel_path: str, abs_path: Path | None, data: bytes) -> FileItem:
    is_bin = _looks_binary(data)
    text = None if is_bin else _decode_text(data)
    return FileItem(
        rel_path=rel_path,
        abs_path=abs_path,
        raw_bytes=data,
        text=text,
        is_binary=is_bin,
        size_bytes=len(data),
        local_only=is_hidden_path(rel_path),
    )


def _populate_caches(context: ScanContext) -> None:
    for item in context.files:
        if item.text is None:
            continue
        context.local_file_cache[item.rel_path] = item.text
        if item.local_only:
            context.llm_file_cache[item.rel_path] = "[WITHHELD: hidden/local-only path excluded from external LLM]"
            context.redaction_counts[item.rel_path] = 0
            continue
        redacted, count = redact_for_llm(item.text, item.rel_path)
        context.llm_file_cache[item.rel_path] = redacted
        if count:
            context.redaction_counts[item.rel_path] = count


def _load_single_file(
    path: Path,
    *,
    display_target: str,
    origin: dict[str, str],
    extra_yara_dir: Path | None,
    temp_dir: Path | None,
) -> ScanContext:
    size = path.stat().st_size
    if size > MAX_FILE_BYTES:
        raise LimitExceededError(f"File '{path.name}' ({size} bytes) exceeds {MAX_FILE_BYTES}-byte limit.")
    data = path.read_bytes()
    item = _make_item(path.name, path.resolve(), data)
    manifests: dict[str, dict[str, Any]] = {}
    frontmatter: dict[str, dict[str, Any]] = {}
    _register_metadata(item, manifests, frontmatter)
    ctx = ScanContext(
        target=display_target,
        root_name=path.name,
        files=[item],
        manifests=manifests,
        frontmatter=frontmatter,
        ledger=[LedgerEntry("ingest", item.rel_path, "inspected")],
        extra_yara_dir=extra_yara_dir,
        origin=origin,
        temp_dir=temp_dir,
    )
    _populate_caches(ctx)
    return ctx


def _load_directory(
    root: Path,
    *,
    display_target: str,
    origin: dict[str, str],
    extra_yara_dir: Path | None,
    exclude_patterns: list[str],
    skip_exact_paths: set[Path] | None,
    temp_dir: Path | None,
) -> ScanContext:
    compiled_excludes = validate_exclude_patterns(exclude_patterns)
    resolved_root = root.resolve()
    skip_set = {p.resolve() for p in (skip_exact_paths or set())}
    files: list[FileItem] = []
    skipped: list[tuple[str, str]] = []
    excluded: list[str] = []
    ledger: list[LedgerEntry] = []
    notes: list[str] = []
    manifests: dict[str, dict[str, Any]] = {}
    frontmatter: dict[str, dict[str, Any]] = {}
    total_bytes = 0
    saw_bytecode = False

    for current_dir, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        current_path = Path(current_dir)
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            dir_full = current_path / dirname
            rel_dir = dir_full.relative_to(resolved_root).as_posix()
            if dir_full.is_symlink():
                skipped.append((rel_dir, "symlink directory skipped"))
                ledger.append(LedgerEntry("ingest", rel_dir, "skipped", "symlink directory"))
                continue
            if dirname == "__pycache__":
                saw_bytecode = True
                skipped.append((rel_dir, "Python bytecode cache directory"))
                ledger.append(LedgerEntry("ingest", rel_dir, "skipped", "bytecode cache"))
                continue
            if dirname in IGNORED_DIRS:
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            full_path = current_path / filename
            rel_path = full_path.relative_to(resolved_root).as_posix()
            if full_path.is_symlink():
                skipped.append((rel_path, "symlink file skipped"))
                ledger.append(LedgerEntry("ingest", rel_path, "skipped", "symlink file"))
                continue
            if skip_set and full_path.resolve() in skip_set:
                continue
            if full_path.suffix.lower() in BYTECODE_SUFFIXES:
                saw_bytecode = True
                skipped.append((rel_path, "shipped Python bytecode"))
                ledger.append(LedgerEntry("ingest", rel_path, "skipped", "shipped bytecode"))
                continue
            if compiled_excludes and filename not in PROTECTED_MANIFESTS:
                if any(regex.match(rel_path) for _, regex in compiled_excludes):
                    excluded.append(rel_path)
                    ledger.append(LedgerEntry("scope", rel_path, "excluded", "matched --exclude"))
                    continue
            if len(files) >= MAX_FILES:
                raise LimitExceededError(f"Directory exceeds maximum file count ({MAX_FILES}).")
            try:
                size = full_path.stat().st_size
            except OSError as exc:
                skipped.append((rel_path, f"stat failed: {exc}"))
                ledger.append(LedgerEntry("ingest", rel_path, "error", str(exc)))
                continue
            if size > MAX_FILE_BYTES:
                skipped.append((rel_path, f"exceeds {MAX_FILE_BYTES}-byte per-file limit"))
                ledger.append(LedgerEntry("ingest", rel_path, "skipped", "per-file size limit"))
                continue
            if total_bytes + size > MAX_TOTAL_BYTES:
                raise LimitExceededError(f"Directory exceeds aggregate byte limit ({MAX_TOTAL_BYTES}).")
            try:
                data = full_path.read_bytes()
            except OSError as exc:
                skipped.append((rel_path, f"read failed: {exc}"))
                ledger.append(LedgerEntry("ingest", rel_path, "error", str(exc)))
                continue
            total_bytes += len(data)
            item = _make_item(rel_path, full_path, data)
            files.append(item)
            ledger.append(LedgerEntry("ingest", rel_path, "inspected"))
            _register_metadata(item, manifests, frontmatter)

    if saw_bytecode:
        notes.append("shipped_python_bytecode")
    if excluded:
        notes.append("caller_excluded_files")

    ctx = ScanContext(
        target=display_target,
        root_name=resolved_root.name,
        files=files,
        manifests=manifests,
        frontmatter=frontmatter,
        skipped_files=skipped,
        excluded_files=excluded,
        exclude_patterns=[p for p, _ in compiled_excludes],
        notes=notes,
        ledger=ledger,
        extra_yara_dir=extra_yara_dir,
        origin=origin,
        temp_dir=temp_dir,
    )
    _populate_caches(ctx)
    return ctx


def _load_zip(
    zip_path: Path,
    *,
    display_target: str,
    origin: dict[str, str],
    extra_yara_dir: Path | None,
    temp_dir: Path | None,
) -> ScanContext:
    files: list[FileItem] = []
    skipped: list[tuple[str, str]] = []
    ledger: list[LedgerEntry] = []
    notes: list[str] = []
    manifests: dict[str, dict[str, Any]] = {}
    frontmatter: dict[str, dict[str, Any]] = {}
    total_bytes = 0
    saw_bytecode = False

    try:
        archive = zipfile.ZipFile(zip_path, "r")
    except zipfile.BadZipFile as exc:
        raise ValueError(f"Invalid zip archive '{zip_path}': {exc}") from exc

    with archive:
        infos = archive.infolist()
        if len(infos) > MAX_FILES:
            raise LimitExceededError(f"Zip archive exceeds maximum member count ({MAX_FILES}).")
        for info in infos:
            if info.is_dir():
                continue
            raw_name = info.filename.replace("\\", "/")
            if not _is_safe_rel_path(raw_name):
                raise LimitExceededError(f"Unsafe path in zip archive: {raw_name!r}")
            rel_path = posixpath.normpath(raw_name)
            parts = PurePosixPath(rel_path).parts
            if "__pycache__" in parts or PurePosixPath(rel_path).suffix.lower() in BYTECODE_SUFFIXES:
                saw_bytecode = True
                skipped.append((rel_path, "shipped Python bytecode"))
                ledger.append(LedgerEntry("ingest", rel_path, "skipped", "shipped bytecode"))
                continue
            if any(part in IGNORED_DIRS for part in parts):
                continue
            unix_mode = (info.external_attr >> 16) & 0o170000
            if unix_mode == 0o120000:
                skipped.append((rel_path, "symlink entry skipped"))
                ledger.append(LedgerEntry("ingest", rel_path, "skipped", "symlink entry"))
                continue
            if info.compress_size > 0 and (info.file_size / info.compress_size) > MAX_ZIP_RATIO:
                raise LimitExceededError(f"Suspicious compression ratio in archive member: {rel_path}")
            if info.file_size > MAX_FILE_BYTES:
                skipped.append((rel_path, f"exceeds {MAX_FILE_BYTES}-byte per-file limit"))
                ledger.append(LedgerEntry("ingest", rel_path, "skipped", "per-file size limit"))
                continue
            if total_bytes + info.file_size > MAX_TOTAL_BYTES:
                raise LimitExceededError(f"Zip archive exceeds aggregate byte limit ({MAX_TOTAL_BYTES}).")
            with archive.open(info, "r") as handle:
                data = handle.read(MAX_FILE_BYTES + 1)
            if len(data) > MAX_FILE_BYTES:
                skipped.append((rel_path, f"exceeds {MAX_FILE_BYTES}-byte per-file limit"))
                ledger.append(LedgerEntry("ingest", rel_path, "skipped", "per-file size limit"))
                continue
            total_bytes += len(data)
            item = _make_item(rel_path, None, data)
            files.append(item)
            ledger.append(LedgerEntry("ingest", rel_path, "inspected"))
            _register_metadata(item, manifests, frontmatter)

    if saw_bytecode:
        notes.append("shipped_python_bytecode")

    ctx = ScanContext(
        target=display_target,
        root_name=zip_path.name,
        files=files,
        manifests=manifests,
        frontmatter=frontmatter,
        skipped_files=skipped,
        notes=notes,
        ledger=ledger,
        extra_yara_dir=extra_yara_dir,
        origin=origin,
        temp_dir=temp_dir,
    )
    _populate_caches(ctx)
    return ctx


def load_target(
    target: str | Path,
    *,
    extra_yara_dir: str | Path | None = None,
    exclude_patterns: list[str] | None = None,
    skip_exact_paths: set[Path] | None = None,
) -> ScanContext:
    """Resolve and load a directory, file, zip archive, Git repo URL, or remote URL."""
    yara_dir: Path | None = None
    if extra_yara_dir is not None:
        candidate = Path(extra_yara_dir).expanduser()
        if not candidate.exists() or not candidate.is_dir():
            raise FileNotFoundError(f"YARA rules directory does not exist: {candidate}")
        yara_dir = candidate.resolve()

    raw_target = str(target).strip()
    excludes = list(exclude_patterns or [])
    temp_dir: Path | None = None

    if is_url(raw_target):
        if excludes:
            raise ValueError("--exclude is only supported for local directory scans.")
        repo_link = parse_repo_link(raw_target)
        if repo_link is not None:
            local_path, temp_dir = clone_repo_link(repo_link)
            origin = {"kind": "git", "url": raw_target}
        elif is_git_url(raw_target):
            local_path, temp_dir = clone_git_repo(raw_target)
            origin = {"kind": "git", "url": raw_target}
        else:
            local_path, temp_dir = download_url(raw_target)
            origin = {"kind": "url", "url": raw_target}
    else:
        local_path = Path(raw_target).expanduser()
        if not local_path.exists():
            raise FileNotFoundError(f"Target does not exist: {local_path}")
        origin = {"kind": "local", "path": str(local_path.resolve())}

    try:
        if local_path.is_dir():
            return _load_directory(
                local_path,
                display_target=raw_target,
                origin=origin,
                extra_yara_dir=yara_dir,
                exclude_patterns=excludes,
                skip_exact_paths=skip_exact_paths,
                temp_dir=temp_dir,
            )
        if excludes:
            raise ValueError("--exclude is only supported for local directory scans.")
        if local_path.is_file() and local_path.suffix.lower() == ".zip":
            return _load_zip(
                local_path,
                display_target=raw_target,
                origin=origin,
                extra_yara_dir=yara_dir,
                temp_dir=temp_dir,
            )
        if local_path.is_file():
            return _load_single_file(
                local_path,
                display_target=raw_target,
                origin=origin,
                extra_yara_dir=yara_dir,
                temp_dir=temp_dir,
            )
    except Exception:
        if temp_dir is not None:
            import shutil
            shutil.rmtree(temp_dir, ignore_errors=True)
        raise

    raise ValueError(f"Unsupported target type: {local_path}")


def discover_skill_children(root: str | Path, *, max_skills: int = 32) -> tuple[list[Path], int]:
    """Return immediate child skill directories and count of omitted children if over cap."""
    if max_skills < 1:
        raise ValueError("--max-skills must be a positive integer.")
    base = Path(root).expanduser().resolve()
    if not base.exists() or not base.is_dir():
        raise FileNotFoundError(f"Collection root does not exist or is not a directory: {base}")

    # If root itself is a skill manifest, scan it as a single target
    if (base / "SKILL.md").is_file() or (base / "skill.md").is_file():
        return [base], 0

    candidates: list[Path] = []
    for child in sorted(base.iterdir()):
        if not child.is_dir() or child.is_symlink() or child.name.startswith("."):
            continue
        has_manifest = (
            (child / "SKILL.md").is_file()
            or (child / "skill.md").is_file()
            or (child / "mcp.json").is_file()
            or (child / "manifest.json").is_file()
        )
        if has_manifest:
            candidates.append(child)
    if len(candidates) <= max_skills:
        return candidates, 0
    return candidates[:max_skills], len(candidates) - max_skills
