"""SSRF-guarded remote URL downloads and safe shallow Git repository cloning."""

from __future__ import annotations

import ipaddress
import os
import shutil
import socket
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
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


def clone_git_repo(
    repo_url: str,
    *,
    max_bytes: int = MAX_REMOTE_BYTES,
    timeout: float = 90.0,
) -> tuple[Path, Path]:
    """Perform a hardened shallow clone into a temporary directory.

    Returns ``(repo_dir, temp_dir_to_cleanup)``.
    """
    validate_remote_url(repo_url, allow_http=True, allow_private=False)
    if shutil.which("git") is None:
        raise RuntimeError("git binary is not available on PATH.")

    temp_dir = Path(tempfile.mkdtemp(prefix="skillguard_git_"))
    repo_dir = temp_dir / "repo"
    env = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_TEMPLATE_DIR": "",
        "GIT_ASKPASS": "",
    }
    cmd = [
        "git",
        "-c", "core.hooksPath=/dev/null",
        "-c", "core.symlinks=false",
        "-c", "protocol.file.allow=never",
        "-c", "protocol.ext.allow=never",
        "clone",
        "--depth", "1",
        "--single-branch",
        "--no-tags",
        "--",
        repo_url,
        str(repo_dir),
    ]
    try:
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout, check=False)
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "git clone failed").strip()[:300]
            raise ValueError(f"Failed to clone repository: {err}")
        size = _directory_size(repo_dir)
        if size > max_bytes:
            raise LimitExceededError(f"Cloned repository ({size} bytes) exceeds {max_bytes}-byte limit.")
    except Exception:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise

    return repo_dir, temp_dir
