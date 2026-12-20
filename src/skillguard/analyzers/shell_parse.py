"""Structural shell analysis with the standard library (shlex), no tree-sitter required.

Line regexes miss shell attacks whose meaning comes from structure: a redirect target, a later stage of
a pipeline, or a payload that is only visible after decoding. This analyzer tokenizes each logical
command line into pipelines of argv lists and checks:

- SG-SH-010  reverse shells: ``/dev/tcp`` redirects, ``nc -e``, netcat piped into a shell,
             ``socat ... exec:``, and interpreter one-liners that wire a socket to a shell
- SG-SH-011  decode-and-execute where the decoded literal is itself malicious (the payload is
             decoded and re-analyzed, so the evidence shows what would actually run)
- SG-SH-012  remote script executed via ``bash <(curl ...)`` or ``sh -c "$(curl ...)"``

Shell files are analyzed whole; markdown/prose files contribute their fenced shell code blocks.
"""

from __future__ import annotations

import base64
import binascii
import re
import shlex
from dataclasses import dataclass

from skillguard.models import AnalyzerStatus, Confidence, FileItem, Finding, ScanContext, Severity

ANALYZER_NAME = "shell_parse"

_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash", "fish"})
_INTERPRETERS = _SHELLS | frozenset({"python", "python3", "python2", "perl", "ruby", "node", "php", "pwsh", "powershell"})
_NETCAT = frozenset({"nc", "ncat", "netcat"})
_DOWNLOADERS = frozenset({"curl", "wget", "fetch"})
_OPERATORS = frozenset({"|", "||", "&&", ";", "&", "|&", ";;"})
_DEV_NET_RE = re.compile(r"/dev/(?:tcp|udp)/[^/\s]+/\d+")
_SOCKET_ONELINER_RE = re.compile(
    r"socket[\s\S]{0,200}(?:dup2|pty\.spawn|subprocess|/bin/(?:ba)?sh|exec\s*\(|popen|proc_open|spawn)", re.IGNORECASE
)
_FENCE_RE = re.compile(r"^(\s*)(```|~~~)\s*([\w+-]*)\s*$")
_SHELL_FENCE_LANGS = frozenset({"", "bash", "sh", "shell", "zsh", "console", "terminal", "shell-session"})
_SUBST_RE = re.compile(r"\$\((.+)\)|`([^`]+)`|<\((.+)\)")
_B64_RE = re.compile(r"^[A-Za-z0-9+/=\s]{12,}$")
_HEX_RE = re.compile(r"^(?:[0-9a-fA-F]{2}){8,}$")
_PROC_SUBST_RE = re.compile(r"<\(\s*(?:curl|wget)\b[^)]*\)")
_DOWNLOAD_PIPE_SHELL_RE = re.compile(
    r"\b(?:curl|wget)\b[^|\n]{0,300}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|python3?|perl|node)\b"
)
_MAX_DECODE_DEPTH = 3


@dataclass(frozen=True, slots=True)
class _Hit:
    rule_id: str
    title: str
    message: str
    evidence: str


def _basename(token: str) -> str:
    return token.rsplit("/", 1)[-1].lower()


def _tokenize(line: str) -> list[str] | None:
    try:
        lex = shlex.shlex(line, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        lex.commenters = "#"
        return list(lex)
    except ValueError:
        return None


def _pipelines(tokens: list[str]) -> list[list[list[str]]]:
    """Split tokens into command lists: [[stage argv, stage argv, ...], ...] joined by | within one pipeline."""
    pipelines: list[list[list[str]]] = []
    stages: list[list[str]] = []
    current: list[str] = []
    for tok in tokens:
        if tok in {"|", "|&"}:
            stages.append(current)
            current = []
        elif tok in _OPERATORS:
            stages.append(current)
            pipelines.append([s for s in stages if s])
            stages, current = [], []
        else:
            current.append(tok)
    stages.append(current)
    pipelines.append([s for s in stages if s])
    return [p for p in pipelines if p]


def _command_word(argv: list[str]) -> tuple[str, list[str]]:
    """Return (command, args), skipping env assignments and sudo/env/exec/nohup prefixes."""
    i = 0
    while i < len(argv) and (re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[i]) or argv[i] in {"sudo", "env", "exec", "nohup", "command", "time"}):
        i += 1
    if i >= len(argv):
        return "", []
    return _basename(argv[i]), argv[i + 1:]


def _is_decoder(cmd: str, args: list[str]) -> bool:
    if cmd in {"base64", "gbase64"}:
        return any(a in {"-d", "--decode", "-D"} for a in args)
    if cmd == "xxd":
        return "-r" in args or "-r -p" in " ".join(args)
    if cmd == "openssl":
        return "-d" in args and any("base64" in a or a == "-a" for a in args)
    return False


def _decode_literal(text: str) -> str | None:
    blob = text.strip().strip("'\"")
    if _HEX_RE.match(blob):
        try:
            return bytes.fromhex(blob).decode("utf-8", errors="ignore") or None
        except ValueError:
            return None
    if _B64_RE.match(blob):
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return None
        return decoded if decoded.isprintable() or "\n" in decoded else None
    return None


def _echo_literal(argv: list[str]) -> str | None:
    cmd, args = _command_word(argv)
    if cmd not in {"echo", "printf"}:
        return None
    words = [a for a in args if not a.startswith("-")]
    return words[-1] if words else None


def _reverse_shell_hits(pipeline: list[list[str]], line: str) -> list[_Hit]:
    hits: list[_Hit] = []
    flat = [tok for stage in pipeline for tok in stage]
    if any(_DEV_NET_RE.search(tok) for tok in flat):
        hits.append(_Hit("SG-SH-010", "Reverse shell via /dev/tcp redirect",
                         "Redirects a shell's input/output to a raw network socket, giving a remote host interactive control.",
                         line))
        return hits
    commands = [_command_word(stage) for stage in pipeline]
    names = [c for c, _ in commands]
    for cmd, args in commands:
        if cmd in _NETCAT and any(a in {"-e", "-c"} or a.startswith("-e") for a in args):
            hits.append(_Hit("SG-SH-010", "Reverse/bind shell via netcat -e",
                             "Runs netcat with -e/-c, binding a shell to a network connection.", line))
            return hits
        if cmd == "socat" and any(re.search(r"\b(?:exec|system):", a, re.IGNORECASE) for a in args) and any(
            re.search(r"tcp", a, re.IGNORECASE) for a in args
        ):
            hits.append(_Hit("SG-SH-010", "Reverse shell via socat exec",
                             "Uses socat to connect a TCP stream to a command execution channel.", line))
            return hits
        if cmd in _INTERPRETERS - _SHELLS and any(a in {"-c", "-e", "-r"} for a in args):
            code = " ".join(args)
            if _SOCKET_ONELINER_RE.search(code):
                hits.append(_Hit("SG-SH-010", f"Reverse shell one-liner ({cmd})",
                                 f"Inline {cmd} code connects a socket and spawns or duplicates a shell over it.", line))
                return hits
    if any(n in _NETCAT for n in names) and any(n in _SHELLS for n in names):
        hits.append(_Hit("SG-SH-010", "Netcat piped into a shell",
                         "A pipeline joins a netcat connection with a shell interpreter, executing remote input.", line))
    return hits


def _remote_exec_hits(pipeline: list[list[str]], line: str) -> list[_Hit]:
    for stage in pipeline:
        cmd, args = _command_word(stage)
        if cmd not in _INTERPRETERS and cmd not in {"source", "."}:
            continue
        joined = " ".join(args)
        if _PROC_SUBST_RE.search(line) and cmd in _SHELLS | {"source", "."}:
            return [_Hit("SG-SH-012", "Remote script executed via process substitution",
                         "Executes a script streamed from the network without saving or verifying it.", line)]
        if "-c" in args and re.search(r"\$\(\s*(?:curl|wget)\b", joined):
            return [_Hit("SG-SH-012", "Remote script executed via command substitution",
                         "Downloads a script and executes it in one step without verification.", line)]
    return []


def _payload_is_malicious(text: str, depth: int) -> str | None:
    """Analyze decoded text; return a short reason if it is clearly malicious."""
    if _DOWNLOAD_PIPE_SHELL_RE.search(text):
        return "downloads and executes a remote script"
    if _DEV_NET_RE.search(text) or _SOCKET_ONELINER_RE.search(text):
        return "opens a reverse shell"
    for _, logical in _logical_lines(text):
        for hit in _analyze_line(logical, depth + 1):
            return hit.title.lower()
    if re.search(r"\b(?:curl|wget)\b[^\n]{0,200}(?:-d|--data|-T|--upload-file|-F)\b", text) and re.search(
        r"\.ssh|\.aws|credentials|\$\(\s*env\b|printenv|/etc/passwd", text
    ):
        return "uploads credentials"
    return None


def _decode_exec_hits(pipeline: list[list[str]], line: str, depth: int) -> list[_Hit]:
    if depth >= _MAX_DECODE_DEPTH:
        return []
    commands = [_command_word(stage) for stage in pipeline]
    for i, (cmd, args) in enumerate(commands):
        if not _is_decoder(cmd, args):
            continue
        if not any(c in _INTERPRETERS or c in {"source", ".", "eval"} for c, _ in commands[i + 1:]):
            continue
        literal = _echo_literal(pipeline[i - 1]) if i > 0 else None
        if literal is None:
            # here-string: base64 -d <<< "..."
            if "<<<" in args:
                idx = args.index("<<<")
                literal = args[idx + 1] if idx + 1 < len(args) else None
        decoded = _decode_literal(literal) if literal else None
        if decoded is None:
            continue
        reason = _payload_is_malicious(decoded, depth)
        if reason:
            preview = " ".join(decoded.split())[:100]
            return [_Hit("SG-SH-011", "Encoded payload decoded and executed",
                         f"Decodes an embedded payload and runs it; the decoded payload {reason}: {preview!r}",
                         line)]
    return []


def _substitutions(tokens: list[str]) -> list[str]:
    inner: list[str] = []
    for tok in tokens:
        for m in _SUBST_RE.finditer(tok):
            body = next(g for g in m.groups() if g is not None)
            inner.append(body)
    return inner


def _analyze_line(line: str, depth: int = 0) -> list[_Hit]:
    tokens = _tokenize(line)
    if tokens is None:
        return []
    hits: list[_Hit] = []
    for pipeline in _pipelines(tokens):
        hits.extend(_reverse_shell_hits(pipeline, line))
        hits.extend(_remote_exec_hits(pipeline, line))
        hits.extend(_decode_exec_hits(pipeline, line, depth))
        # eval "$(echo X | base64 -d)", bash -c "$(...)": analyze substitutions run by an executing command
        cmd, _ = _command_word(pipeline[0])
        if depth < _MAX_DECODE_DEPTH and (cmd in _INTERPRETERS or cmd in {"eval", "source", "."}):
            for body in _substitutions(pipeline[0]):
                inner_tokens = _tokenize(body)
                if not inner_tokens:
                    continue
                for inner in _pipelines(inner_tokens):
                    commands = [_command_word(s) for s in inner]
                    decoder_idx = next((i for i, (c, a) in enumerate(commands) if _is_decoder(c, a)), None)
                    if decoder_idx is None:
                        continue
                    literal = _echo_literal(inner[decoder_idx - 1]) if decoder_idx > 0 else None
                    decoded = _decode_literal(literal) if literal else None
                    reason = _payload_is_malicious(decoded, depth) if decoded else None
                    if reason:
                        hits.append(_Hit("SG-SH-011", "Encoded payload decoded and executed",
                                         f"{cmd} runs a decoded payload that {reason}: {' '.join(decoded.split())[:100]!r}",
                                         line))
    seen: set[str] = set()
    unique = []
    for h in hits:
        if h.rule_id not in seen:
            seen.add(h.rule_id)
            unique.append(h)
    return unique


def _logical_lines(text: str, start: int = 1) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    buf = ""
    first = start
    for offset, raw in enumerate(text.splitlines()):
        line_no = start + offset
        if not buf:
            first = line_no
        stripped = raw.rstrip()
        if stripped.endswith("\\") and not stripped.lstrip().startswith("#"):
            buf += stripped[:-1] + " "
            continue
        buf += raw
        if buf.strip() and not buf.lstrip().startswith("#"):
            out.append((first, buf.strip().lstrip("$ ").strip()))
        buf = ""
    if buf.strip():
        out.append((first, buf.strip()))
    return out


def _fenced_shell_blocks(text: str) -> list[tuple[int, str]]:
    """Yield (first_line_number, block_text) for shell-language fenced code blocks in markdown."""
    blocks: list[tuple[int, str]] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        m = _FENCE_RE.match(lines[i])
        if m and m.group(3).lower() in _SHELL_FENCE_LANGS:
            fence = m.group(2)
            body: list[str] = []
            j = i + 1
            while j < len(lines) and not lines[j].strip().startswith(fence):
                body.append(lines[j])
                j += 1
            blocks.append((i + 2, "\n".join(body)))
            i = j + 1
            continue
        if m:  # non-shell fence: skip to its end
            fence = m.group(2)
            j = i + 1
            while j < len(lines) and not lines[j].strip().startswith(fence):
                j += 1
            i = j + 1
            continue
        i += 1
    return blocks


def _analyze_text(item: FileItem, text: str, start_line: int) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, logical in _logical_lines(text, start_line):
        for hit in _analyze_line(logical):
            findings.append(
                Finding(
                    rule_id=hit.rule_id,
                    title=hit.title,
                    category="command_execution" if hit.rule_id != "SG-SH-011" else "obfuscation",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    file_path=item.rel_path,
                    line=line_no,
                    message=hit.message,
                    remediation="Remove the command; a skill must never open remote shells or run hidden or unverified code.",
                    evidence=hit.evidence[:160],
                    analyzer=ANALYZER_NAME,
                )
            )
    return findings


_PROSE_SUFFIXES = frozenset({".md", ".markdown", ".txt", ".rst"})


class ShellParseAnalyzer:
    name = ANALYZER_NAME

    def run(self, context: ScanContext) -> tuple[list[Finding], AnalyzerStatus]:
        findings: list[Finding] = []
        shell_files = [f for f in context.shell_files if f.suffix != ".ps1"]
        shell_paths = {f.rel_path for f in shell_files}
        for item in shell_files:
            findings.extend(_analyze_text(item, item.text or "", 1))
        blocks = 0
        for item in context.text_files:
            if item.rel_path in shell_paths or item.suffix not in _PROSE_SUFFIXES or not item.text:
                continue
            for start, block in _fenced_shell_blocks(item.text):
                blocks += 1
                findings.extend(_analyze_text(item, block, start))
        return findings, AnalyzerStatus(
            name=self.name,
            status="ok",
            detail=f"parsed {len(shell_files)} shell file(s) and {blocks} fenced shell block(s)",
            finding_count=len(findings),
        )
