"""SSRF-guarded remote URL downloads and safe shallow Git repository cloning."""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import socket
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from skillguard.models import LimitExceededError

MAX_REMOTE_BYTES = 50 * 1024 * 1024
DEFAULT_TIMEOUT_SECONDS = 30.0


def is_url(target: str) -> bool:
    lower = target.strip().lower()
    return lower.startswith(("http://", "https://", "git://", "ssh://", "file://"))


def is_git_url(target: str) -> bool:
    parsed = urllib.parse.urlparse(target.strip())
    if parsed.scheme in {"git", "ssh"}:
        return True
    if parsed.scheme not in {"http", "https"}:
        return False
    path = parsed.path.rstrip("/").lower()
    if path.endswith(".git"):
        return True
    host = (parsed.hostname or "").lower()
    if host in {"github.com", "gitlab.com", "bitbucket.org", "codeberg.org"}:
        segments = [s for s in path.split("/") if s]
        # Exclude raw/archive downloads
        if any(seg in {"raw", "archive", "releases", "blob", "tree"} for seg in segments):
            return False
        return len(segments) >= 2 and not path.endswith(".zip")
    return False


@dataclass(frozen=True, slots=True)
class RepoLink:
    """A web link to a folder or file inside a hosted repository."""

    repo_url: str
    ref_and_path: tuple[str, ...]  # a ref can contain "/", so it is split from the path against the real refs


def parse_repo_link(target: str) -> RepoLink | None:
    """Parse GitHub ``/tree/`` and ``/blob/`` links and GitLab ``/-/tree/`` and ``/-/blob/`` links.

    These URLs serve a web page, so downloading one would scan the site's HTML instead of the skill.
    """
    parsed = urllib.parse.urlsplit(target.strip())
    if parsed.scheme.lower() not in {"http", "https"}:
        return None
    host = (parsed.hostname or "").lower()
    segments = [urllib.parse.unquote(s) for s in parsed.path.split("/") if s]
    if host in {"github.com", "www.github.com"}:
        repo, rest = segments[:2], segments[2:]
    elif host == "gitlab.com" and "-" in segments:
        split = segments.index("-")
        repo, rest = segments[:split], segments[split + 1:]
    else:
        return None
    if len(repo) < 2 or len(rest) < 2 or rest[0] not in {"tree", "blob"}:
        return None
    repo_path = "/".join(urllib.parse.quote(s) for s in repo)
    return RepoLink(f"{parsed.scheme}://{parsed.netloc}/{repo_path}", tuple(rest[1:]))


def validate_remote_url(url: str, *, allow_http: bool = True, allow_private: bool = False) -> urllib.parse.SplitResult:
    """Validate URL scheme, credentials, and resolved IP addresses against SSRF."""
    parsed = urllib.parse.urlsplit(url.strip())
    allowed_schemes = ("https", "http") if allow_http else ("https",)
    if parsed.scheme.lower() not in allowed_schemes:
        raise ValueError(f"Unsupported or disallowed URL scheme: {parsed.scheme!r}")
    if parsed.username or parsed.password:
        raise ValueError("URLs with embedded credentials are not allowed.")
    host = parsed.hostname
    if not host:
        raise ValueError(f"URL is missing a hostname: {url!r}")

    if not allow_private:
        _assert_public_host(host)
    return parsed


def _assert_public_host(host: str) -> None:
    lower = host.lower().rstrip(".")
    if lower in {"localhost", "localhost.localdomain", "metadata.google.internal"}:
        raise ValueError(f"Blocked non-public hostname: {host!r}")
    try:
        ip_literal = ipaddress.ip_address(lower)
        _check_ip_public(ip_literal, host)
        return
    except ValueError as exc:
        if "Blocked non-public" in str(exc):
            raise
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ValueError(f"Unable to resolve hostname {host!r}: {exc}") from exc
    if not infos:
        raise ValueError(f"No DNS records found for hostname {host!r}")
    for info in infos:
        addr = ipaddress.ip_address(info[4][0])
        _check_ip_public(addr, host)


def _check_ip_public(addr: ipaddress.IPv4Address | ipaddress.IPv6Address, host: str) -> None:
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        raise ValueError(f"Blocked non-public IP {addr} for host {host!r}")


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        validate_remote_url(newurl, allow_http=True, allow_private=False)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _reject_web_page(url: str, path: str, content_type: str, head: bytes) -> None:
    """Refuse an HTML page served for a URL that doesn't name an .html file.

    A repository page, login page or "not found" page says nothing about the skill, so a verdict on it would be
    misleading.
    """
    if path.lower().endswith((".html", ".htm")):
        return
    is_html_type = content_type.split(";")[0].strip().lower() in {"text/html", "application/xhtml+xml"}
    if is_html_type or head.removeprefix(b"\xef\xbb\xbf").lstrip().lower().startswith((b"<!doctype html", b"<html")):
        raise ValueError(
            f"{url} is a web page, not a skill. Use the repository URL, a raw file URL or a .zip URL, "
            "or download the skill and scan the folder."
        )


def download_url(
    url: str,
    *,
    max_bytes: int = MAX_REMOTE_BYTES,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> tuple[Path, Path]:
    """Stream-download a remote URL into a temporary directory.

    Returns ``(downloaded_file_path, temp_dir_to_cleanup)``.
    """
    parsed = validate_remote_url(url, allow_http=True, allow_private=False)
    filename = Path(urllib.parse.unquote(parsed.path)).name or "downloaded_target"
    if not Path(filename).suffix and parsed.path.lower().endswith(".zip"):
        filename += ".zip"
    if filename in {".", "..", ""}:
        filename = "downloaded_target"

    temp_dir = Path(tempfile.mkdtemp(prefix="skillguard_url_"))
    dest = temp_dir / filename
    opener = urllib.request.build_opener(_SafeRedirectHandler())
    req = urllib.request.Request(url, headers={"User-Agent": "SkillGuard/0.2"})
    total = 0
    try:
        with opener.open(req, timeout=timeout) as resp, dest.open("wb") as handle:
            content_length = resp.headers.get("Content-Length")
            if content_length and content_length.isdigit() and int(content_length) > max_bytes:
                raise LimitExceededError(f"Remote content ({content_length} bytes) exceeds {max_bytes}-byte limit.")
            # Preserve .zip extension if server advertises zip content
            ctype = (resp.headers.get("Content-Type") or "").lower()
            if "zip" in ctype and dest.suffix.lower() != ".zip":
                new_dest = dest.with_suffix(".zip")
                handle.close()
                dest.rename(new_dest)
                dest = new_dest
                with dest.open("wb") as zip_handle:
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > max_bytes:
                            raise LimitExceededError(f"Remote download exceeded {max_bytes}-byte limit.")
                        zip_handle.write(chunk)
            else:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise LimitExceededError(f"Remote download exceeded {max_bytes}-byte limit.")
                    handle.write(chunk)
        with dest.open("rb") as downloaded:
            _reject_web_page(url, parsed.path, ctype, downloaded.read(4096))
    except Exception:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise

    return dest, temp_dir


def _directory_size(path: Path) -> int:
    total = 0
    for root, _, filenames in os.walk(path, followlinks=False):
        for name in filenames:
            fp = Path(root) / name
            if not fp.is_symlink():
                try:
                    total += fp.stat().st_size
                except OSError:
                    continue
    return total


_GIT_HARDENING = (
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.symlinks=false",
    "-c", "protocol.file.allow=never",
    "-c", "protocol.ext.allow=never",
)
_FULL_SHA_RE = re.compile(r"[0-9a-f]{40}", re.IGNORECASE)


def _run_git(args: list[str], *, timeout: float, action: str) -> str:
    env = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_TEMPLATE_DIR": "",
        "GIT_ASKPASS": "",
    }
    try:
        proc = subprocess.run(
            ["git", *_GIT_HARDENING, *args], env=env, capture_output=True, text=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired as exc:
        raise ValueError(f"Failed to {action}: timed out after {timeout:.0f} seconds") from exc
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or f"git {args[0]} failed").strip()[:300]
        raise ValueError(f"Failed to {action}: {err}")
    return proc.stdout


def split_ref(ref_and_path: tuple[str, ...], refs: set[str]) -> tuple[str, str]:
    """Split ``feature/x/skills/pdf`` into a ref and a path, preferring the longest ref that exists."""
    for size in range(len(ref_and_path), 0, -1):
        candidate = "/".join(ref_and_path[:size])
        if candidate in refs:
            return candidate, "/".join(ref_and_path[size:])
    if _FULL_SHA_RE.fullmatch(ref_and_path[0]):
        return ref_and_path[0], "/".join(ref_and_path[1:])
    raise ValueError(
        f"No branch or tag in the repository matches {'/'.join(ref_and_path)!r}. "
        "Links to a commit need its full 40-character hash."
    )


def clone_repo_link(link: RepoLink, *, timeout: float = 90.0) -> tuple[Path, Path]:
    """Clone the repository behind a folder or file link.

    Returns ``(folder_or_file_path, temp_dir_to_cleanup)``.
    """
    validate_remote_url(link.repo_url, allow_http=True, allow_private=False)
    if shutil.which("git") is None:
        raise RuntimeError("git binary is not available on PATH.")
    listing = _run_git(
        ["ls-remote", "--heads", "--tags", "--", link.repo_url], timeout=timeout, action="list repository branches"
    )
    refs = {
        name.removeprefix("refs/heads/").removeprefix("refs/tags/").removesuffix("^{}")
        for name in (line.partition("\t")[2] for line in listing.splitlines())
    }
    ref, sub_path = split_ref(link.ref_and_path, refs)
    repo_dir, temp_dir = clone_git_repo(link.repo_url, ref=ref, timeout=timeout)
    try:
        root = repo_dir.resolve()
        found = (root / sub_path).resolve()
        if not found.is_relative_to(root) or ".git" in found.relative_to(root).parts:
            raise ValueError(f"Path {sub_path!r} is outside the repository.")
        if not found.exists():
            raise ValueError(f"Path {sub_path!r} does not exist at {ref!r} in {link.repo_url}.")
    except Exception:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise
    return found, temp_dir


def clone_git_repo(
    repo_url: str,
    *,
    ref: str | None = None,
    max_bytes: int = MAX_REMOTE_BYTES,
    timeout: float = 90.0,
) -> tuple[Path, Path]:
    """Perform a hardened shallow clone into a temporary directory.

    ``ref`` is a branch, a tag or a full commit hash; the default branch is used without it.
    Returns ``(repo_dir, temp_dir_to_cleanup)``.
    """
    validate_remote_url(repo_url, allow_http=True, allow_private=False)
    if shutil.which("git") is None:
        raise RuntimeError("git binary is not available on PATH.")

    temp_dir = Path(tempfile.mkdtemp(prefix="skillguard_git_"))
    repo_dir = temp_dir / "repo"
    try:
        if ref is not None and _FULL_SHA_RE.fullmatch(ref):
            # "clone --branch" takes no commit hash
            _run_git(["init", "--quiet", "--", str(repo_dir)], timeout=timeout, action="prepare repository")
            in_repo = ["-C", str(repo_dir)]
            _run_git([*in_repo, "fetch", "--depth", "1", "--no-tags", "--", repo_url, ref], timeout=timeout, action="fetch commit")
            _run_git([*in_repo, "checkout", "--quiet", "--detach", "FETCH_HEAD"], timeout=timeout, action="check out commit")
        else:
            branch = [] if ref is None else [f"--branch={ref}"]
            _run_git(
                ["clone", "--quiet", "--depth", "1", "--single-branch", "--no-tags", *branch, "--", repo_url, str(repo_dir)],
                timeout=timeout,
                action="clone repository",
            )
        size = _directory_size(repo_dir)
        if size > max_bytes:
            raise LimitExceededError(f"Cloned repository ({size} bytes) exceeds {max_bytes}-byte limit.")
    except Exception:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise

    return repo_dir, temp_dir
