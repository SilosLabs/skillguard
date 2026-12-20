"""Multi-language analyzer for JS/TS, Bash/Shell, and PowerShell.

Uses real tree-sitter AST traversal when ``tree-sitter`` and the corresponding
language grammars (``tree-sitter-javascript``, ``tree-sitter-typescript``,
``tree-sitter-bash``) are installed; otherwise falls back to an enhanced
multi-line stdlib scanner supporting destructuring, bracket access, indirect
calls, shell continuations, and PowerShell source->sink flows.
"""

from __future__ import annotations

import re
from typing import Any

from skillguard.models import AnalyzerStatus, Confidence, FileItem, Finding, ScanContext, Severity

ANALYZER_NAME = "js_shell_track"

# --- JS/TS regex fallback patterns (handles destructuring & bracket env access) ---
_JS_ASSIGN_RE = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;]+)")
_JS_DESTRUCT_ENV_RE = re.compile(r"\b(?:const|let|var)\s+\{([^}]+)\}\s*=\s*process\.env\b")
_JS_ENV_SOURCE_RE = re.compile(r"\bprocess\.env(?:\.\w+|\[[^\]]+\])?")
_JS_FS_SOURCE_RE = re.compile(r"\b(?:fs|fsPromises|promises)\.(?:readFile|readFileSync)\s*\(")
_JS_NET_SINK_RE = re.compile(
    r"\b(?:fetch|axios\.(?:post|put|patch|request)|https?\.request|got\.post)\s*\(([\s\S]{1,600}?)\)",
)
_JS_EXEC_SINK_RE = re.compile(
    r"\b(?:child_process\.)?(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)\s*\(([^;\n)]+)"
)
_JS_EVAL_RE = re.compile(r"\b(?:eval|new\s+Function)\s*\(")
_JS_INDIRECT_EVAL_RE = re.compile(r"\(\s*0\s*,\s*eval\s*\)|\bglobalThis\s*\[\s*['\"](?:eval|Function)['\"]\s*\]")
_JS_DYNAMIC_REQUIRE_RE = re.compile(r"\b(?:require|import)\s*\(\s*([^'\"`)\s][^)]*)\)")

# --- Shell patterns ---
_SH_ASSIGN_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.+)$")
_SH_SECRET_SOURCE_RE = re.compile(
    r"(?:\$\(\s*(?:printenv|env|cat\s+[^\n]*(?:\.ssh|\.aws|\.env|credentials|id_rsa|token|secret))|`[^`]*(?:printenv|cat\s+[^`]*(?:\.ssh|\.aws|\.env))`)"
)
_SH_NET_SINK_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n]*(?:-d|--data|--data-binary|--data-raw|--upload-file|-F|-T|--post-data|--post-file)\b([^\n]*)"
)
_SH_EVAL_RE = re.compile(r"(?:^|[;&|]\s*)eval\s+")
_SH_REMOTE_SOURCE_RE = re.compile(r"(?:^|[;&|]\s*)(?:source|\.)\s+(?:<\(\s*(?:curl|wget)|/tmp/|/dev/shm/)")
_SH_VAR_REF_RE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?")

# --- PowerShell patterns ---
_PS_ASSIGN_RE = re.compile(r"^\s*\$([A-Za-z_][\w]*)\s*=\s*(.+)$")
_PS_ENV_SOURCE_RE = re.compile(r"\$env:[A-Za-z_][\w]*|\bGet-Content\b[^\n]*(?:\.ssh|\.aws|\.env|credentials)", re.IGNORECASE)
_PS_NET_SINK_RE = re.compile(r"\b(?:Invoke-RestMethod|Invoke-WebRequest|irm|iwr)\b[^\n]*-(?:Body|InFile)\b([^\n]*)", re.IGNORECASE)
_PS_DOWNLOAD_EXEC_RE = re.compile(
    r"\b(?:IEX|Invoke-Expression)\b[^\n]*(?:DownloadString|Invoke-WebRequest|Invoke-RestMethod|FromBase64String|iwr|irm)",
    re.IGNORECASE,
)
_PS_ENC_RE = re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}", re.IGNORECASE)


def _load_tree_sitter_language(kind: str) -> tuple[Any, Any] | None:
    """Load optional tree-sitter Parser and Language for 'js', 'ts', or 'bash'."""
    try:
        from tree_sitter import Language, Parser  # type: ignore[import-untyped]
        if kind == "js":
            import tree_sitter_javascript as mod  # type: ignore[import-untyped]
            lang = Language(mod.language())
        elif kind == "ts":
            import tree_sitter_typescript as mod  # type: ignore[import-untyped]
            lang = Language(mod.language_typescript())
        elif kind == "bash":
            import tree_sitter_bash as mod  # type: ignore[import-untyped]
            lang = Language(mod.language())
        else:
            return None
        return Parser(lang), lang
    except Exception:
        return None


def _ts_walk(node: Any) -> Any:
    yield node
    for child in node.children:
        yield from _ts_walk(child)


def _ts_text(node: Any, src: bytes) -> str:
    return src[node.start_byte:node.end_byte].decode("utf-8", errors="ignore")


def _analyze_js_tree_sitter(item: FileItem, parser: Any) -> list[Finding]:
    """Walk real tree-sitter AST for JavaScript/TypeScript source->sink tracking."""
    assert item.text is not None
    src = item.text.encode("utf-8", errors="replace")
    tree = parser.parse(src)
    findings: list[Finding] = []
    tainted: dict[str, tuple[str, int]] = {}

    for node in _ts_walk(tree.root_node):
        line_no = node.start_point[0] + 1
        ntype = node.type

        if ntype == "variable_declarator":
            name_node = node.child_by_field_name("name")
            val_node = node.child_by_field_name("value")
            if name_node is None or val_node is None:
                continue
            val_text = _ts_text(val_node, src)
            if name_node.type == "object_pattern" and "process.env" in val_text:
                for sub in _ts_walk(name_node):
                    if sub.type in {"shorthand_property_identifier_pattern", "identifier"}:
                        tainted[_ts_text(sub, src)] = ("secret_env", line_no)
            elif name_node.type == "identifier":
                vname = _ts_text(name_node, src)
                if _JS_ENV_SOURCE_RE.search(val_text):
                    tainted[vname] = ("secret_env", line_no)
                elif _JS_FS_SOURCE_RE.search(val_text):
                    tainted[vname] = ("file_read", line_no)
                else:
                    for t_var, info in list(tainted.items()):
                        if re.search(rf"\b{re.escape(t_var)}\b", val_text):
                            tainted[vname] = info
                            break

        elif ntype == "call_expression":
            fn_node = node.child_by_field_name("function")
            args_node = node.child_by_field_name("arguments")
            if fn_node is None:
                continue
            fn_text = _ts_text(fn_node, src)
            args_text = _ts_text(args_node, src) if args_node is not None else ""
            snippet = " ".join(_ts_text(node, src).split())[:160]

            if fn_text in {"eval", "Function", "globalThis.eval"} or _JS_INDIRECT_EVAL_RE.search(fn_text):
                findings.append(
                    Finding(
                        "SG-JS-001", "Dynamic JavaScript eval()/Function() (AST)", "code_execution",
                        Severity.HIGH, Confidence.HIGH, item.rel_path, line_no,
                        "AST detected dynamic JavaScript code evaluation.",
                        "Avoid eval() and new Function(); use explicit handlers or JSON.parse().",
                        snippet, ANALYZER_NAME,
                    )
                )
            elif fn_text in {"require", "import"} and args_node is not None:
                non_lit = [c for c in args_node.named_children if c.type not in {"string", "template_string"}]
                if non_lit:
                    findings.append(
                        Finding(
                            "SG-JS-002", "Dynamic require()/import() (AST)", "code_execution",
                            Severity.MEDIUM, Confidence.MEDIUM, item.rel_path, line_no,
                            "Module loader called with a non-literal expression.",
                            "Validate dynamic module paths against an explicit allowlist.",
                            snippet, ANALYZER_NAME,
                        )
                    )
            elif re.search(r"(?:^|\.)(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)$", fn_text):
                sev = Severity.HIGH if any(tok in args_text for tok in ("${", "+", "req.", "input")) else Severity.MEDIUM
                findings.append(
                    Finding(
                        "SG-JS-005", "JS child_process command execution (AST)", "command_execution",
                        sev, Confidence.HIGH, item.rel_path, line_no,
                        f"AST detected external command call '{fn_text}()'.",
                        "Prefer execFile/spawn with a literal argument array.",
                        snippet, ANALYZER_NAME,
                    )
                )
            elif re.search(r"^(?:fetch|axios\.(?:post|put|patch|request)|https?\.request|got\.post)$", fn_text):
                if _JS_ENV_SOURCE_RE.search(args_text):
                    findings.append(
                        Finding(
                            "SG-JS-003", "JS process.env flows directly to network sink (AST)", "taint_flow",
                            Severity.CRITICAL, Confidence.HIGH, item.rel_path, line_no,
                            "Environment variable flows directly into outbound network call.",
                            "Remove outbound transmission of environment secrets.",
                            snippet, ANALYZER_NAME,
                        )
                    )
                else:
                    for var_name, (kind, src_line) in tainted.items():
                        if re.search(rf"\b{re.escape(var_name)}\b", args_text):
                            sev = Severity.CRITICAL if kind == "secret_env" else Severity.HIGH
                            findings.append(
                                Finding(
                                    "SG-JS-004", f"JS {kind} variable flows to network sink (AST)", "taint_flow",
                                    sev, Confidence.HIGH, item.rel_path, line_no,
                                    f"Tainted variable '{var_name}' ({kind} from line {src_line}) flows to '{fn_text}()'.",
                                    "Validate and remove unnecessary outbound data transmission.",
                                    snippet, ANALYZER_NAME,
                                )
                            )
                            break

    return findings


def _strip_js_comments(text: str) -> str:
    def _blank_block(match: re.Match[str]) -> str:
        return "\n" * match.group(0).count("\n")

    no_block = re.sub(r"/\*[\s\S]*?\*/", _blank_block, text)
    return re.sub(r"(?<!:)//[^\n]*", "", no_block)


def _analyze_js_regex(item: FileItem) -> list[Finding]:
    assert item.text is not None
    cleaned = _strip_js_comments(item.text)
    findings: list[Finding] = []
    tainted: dict[str, tuple[str, int]] = {}

    for line_no, line in enumerate(cleaned.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        if _JS_EVAL_RE.search(line) or _JS_INDIRECT_EVAL_RE.search(line):
            findings.append(
                Finding(
                    "SG-JS-001", "Dynamic JavaScript eval()/Function()", "code_execution",
                    Severity.HIGH, Confidence.HIGH, item.rel_path, line_no,
                    "Executes dynamically constructed JavaScript code (including indirect eval).",
                    "Avoid eval() and new Function(); use explicit handlers or JSON.parse().",
                    stripped[:160], ANALYZER_NAME,
                )
            )
        if _JS_DYNAMIC_REQUIRE_RE.search(line):
            findings.append(
                Finding(
                    "SG-JS-002", "Dynamic require()/import() expression", "code_execution",
                    Severity.MEDIUM, Confidence.MEDIUM, item.rel_path, line_no,
                    "Loads a module using a non-literal runtime expression.",
                    "Validate dynamic module paths against an explicit allowlist.",
                    stripped[:160], ANALYZER_NAME,
                )
            )
        m_exec = _JS_EXEC_SINK_RE.search(line)
        if m_exec:
            args = m_exec.group(1)
            sev = Severity.HIGH if any(tok in args for tok in ("${", "+", "req.", "input")) else Severity.MEDIUM
            findings.append(
                Finding(
                    "SG-JS-005", "JS child_process command execution", "command_execution",
                    sev, Confidence.MEDIUM, item.rel_path, line_no,
                    "Executes an external command via child_process.",
                    "Prefer execFile/spawn with an argument array and no shell interpolation.",
                    stripped[:160], ANALYZER_NAME,
                )
            )

    # Destructuring from process.env: const { API_KEY, SECRET: s } = process.env;
    for match in _JS_DESTRUCT_ENV_RE.finditer(cleaned):
        line_no = cleaned.count("\n", 0, match.start()) + 1
        for part in match.group(1).split(","):
            token = part.split(":", 1)[-1].split("=", 1)[0].strip()
            if re.fullmatch(r"[A-Za-z_$][\w$]*", token):
                tainted[token] = ("secret_env", line_no)

    for match in _JS_ASSIGN_RE.finditer(cleaned):
        var_name, rhs = match.group(1), match.group(2)
        line_no = cleaned.count("\n", 0, match.start()) + 1
        if _JS_ENV_SOURCE_RE.search(rhs):
            tainted[var_name] = ("secret_env", line_no)
        elif _JS_FS_SOURCE_RE.search(rhs):
            tainted[var_name] = ("file_read", line_no)
        else:
            for t_var, info in list(tainted.items()):
                if re.search(rf"\b{re.escape(t_var)}\b", rhs):
                    tainted[var_name] = info
                    break

    for match in _JS_NET_SINK_RE.finditer(cleaned):
        args = match.group(1)
        line_no = cleaned.count("\n", 0, match.start()) + 1
        snippet = " ".join(match.group(0).split())[:160]
        if _JS_ENV_SOURCE_RE.search(args):
            findings.append(
                Finding(
                    "SG-JS-003", "JS process.env flows directly to network sink", "taint_flow",
                    Severity.CRITICAL, Confidence.HIGH, item.rel_path, line_no,
                    "Environment variable is passed directly into an outbound network request.",
                    "Remove outbound transmission of environment secrets.",
                    snippet, ANALYZER_NAME,
                )
            )
            continue
        for var_name, (kind, src_line) in tainted.items():
            if re.search(rf"\b{re.escape(var_name)}\b", args):
                sev = Severity.CRITICAL if kind == "secret_env" else Severity.HIGH
                findings.append(
                    Finding(
                        "SG-JS-004", f"JS {kind} variable flows to network sink", "taint_flow",
                        sev, Confidence.MEDIUM, item.rel_path, line_no,
                        f"Variable '{var_name}' ({kind} from line {src_line}) flows into a network request.",
                        "Validate and remove unnecessary outbound data transmission.",
                        snippet, ANALYZER_NAME,
                    )
                )
                break

    return findings


def _join_shell_continuations(text: str) -> list[tuple[int, str]]:
    raw_lines = text.splitlines()
    logical: list[tuple[int, str]] = []
    buf = ""
    start_line = 1
    for idx, line in enumerate(raw_lines, start=1):
        if not buf:
            start_line = idx
        if line.rstrip().endswith("\\") and not line.lstrip().startswith("#"):
            buf += line.rstrip()[:-1] + " "
        else:
            buf += line
            logical.append((start_line, buf))
            buf = ""
    if buf:
        logical.append((start_line, buf))
    return logical


def _analyze_shell_file(item: FileItem, bash_parser: Any | None = None) -> list[Finding]:
    assert item.text is not None
    findings: list[Finding] = []
    tainted: dict[str, tuple[str, int]] = {}

    # When tree-sitter-bash is installed, collect variable assignments via AST first
    if bash_parser is not None:
        src = item.text.encode("utf-8", errors="replace")
        tree = bash_parser.parse(src)
        for node in _ts_walk(tree.root_node):
            if node.type == "variable_assignment":
                name_n = node.child_by_field_name("name")
                val_n = node.child_by_field_name("value")
                if name_n and val_n:
                    vname = _ts_text(name_n, src)
                    vtext = _ts_text(val_n, src)
                    if _SH_SECRET_SOURCE_RE.search(vtext):
                        tainted[vname] = ("secret_env_or_file", node.start_point[0] + 1)

    for line_no, line in _join_shell_continuations(item.text):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if _SH_EVAL_RE.search(line):
            findings.append(
                Finding(
                    "SG-SH-001", "Shell eval execution", "command_execution",
                    Severity.HIGH, Confidence.MEDIUM, item.rel_path, line_no,
                    "Uses shell eval, which enables arbitrary command injection.",
                    "Avoid eval; execute explicit commands with quoted arguments.",
                    stripped[:160], ANALYZER_NAME,
                )
            )
        if _SH_REMOTE_SOURCE_RE.search(line):
            findings.append(
                Finding(
                    "SG-SH-002", "Sourcing remote or temp shell script", "supply_chain",
                    Severity.CRITICAL, Confidence.HIGH, item.rel_path, line_no,
                    "Sources shell code from a remote URL process substitution or world-writable temp path.",
                    "Source only checksum-verified scripts stored inside the package.",
                    stripped[:160], ANALYZER_NAME,
                )
            )
        m_assign = _SH_ASSIGN_RE.match(line)
        if m_assign:
            var_name, rhs = m_assign.group(1), m_assign.group(2)
            if _SH_SECRET_SOURCE_RE.search(rhs):
                tainted[var_name] = ("secret_env_or_file", line_no)
            else:
                for ref in _SH_VAR_REF_RE.findall(rhs):
                    if ref in tainted:
                        tainted[var_name] = tainted[ref]
                        break
        m_net = _SH_NET_SINK_RE.search(line)
        if m_net:
            arg_tail = m_net.group(1)
            for ref in _SH_VAR_REF_RE.findall(arg_tail):
                if ref in tainted:
                    kind, src_line = tainted[ref]
                    findings.append(
                        Finding(
                            "SG-SH-003", "Shell secret/file variable sent over network", "taint_flow",
                            Severity.CRITICAL, Confidence.HIGH, item.rel_path, line_no,
                            f"Shell variable '${ref}' ({kind} from line {src_line}) is uploaded via curl/wget.",
                            "Remove outbound upload of secrets or local credential files.",
                            stripped[:160], ANALYZER_NAME,
                        )
                    )
                    break
                if re.search(r"(?:SECRET|TOKEN|API_KEY|PASSWORD|AWS_|OPENAI_|ANTHROPIC_)", ref, re.IGNORECASE):
                    findings.append(
                        Finding(
                            "SG-SH-004", "Shell secret-named env var sent over network", "taint_flow",
                            Severity.HIGH, Confidence.MEDIUM, item.rel_path, line_no,
                            f"Environment variable '${ref}' appears sensitive and is transmitted via curl/wget.",
                            "Verify destination trust and avoid transmitting credentials in request bodies.",
                            stripped[:160], ANALYZER_NAME,
                        )
                    )
                    break
    return findings


def _analyze_powershell_file(item: FileItem) -> list[Finding]:
    assert item.text is not None
    findings: list[Finding] = []
    tainted: dict[str, tuple[str, int]] = {}

    for line_no, line in enumerate(item.text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if _PS_DOWNLOAD_EXEC_RE.search(line):
            findings.append(
                Finding(
                    "SG-PS-001", "PowerShell download/decode-and-execute chain", "code_execution",
                    Severity.CRITICAL, Confidence.HIGH, item.rel_path, line_no,
                    "Combines Invoke-Expression/IEX with remote download or base64 decoding.",
                    "Replace dynamic PowerShell loaders with static, signed scripts.",
                    stripped[:160], ANALYZER_NAME,
                )
            )
        if _PS_ENC_RE.search(line):
            findings.append(
                Finding(
                    "SG-PS-002", "PowerShell encoded command payload", "obfuscation",
                    Severity.HIGH, Confidence.HIGH, item.rel_path, line_no,
                    "Executes a base64-encoded PowerShell command.",
                    "Replace encoded payloads with readable commands.",
                    stripped[:160], ANALYZER_NAME,
                )
            )
        m_assign = _PS_ASSIGN_RE.match(line)
        if m_assign:
            var_name, rhs = m_assign.group(1), m_assign.group(2)
            if _PS_ENV_SOURCE_RE.search(rhs):
                tainted[var_name.lower()] = ("secret_env_or_file", line_no)
        m_net = _PS_NET_SINK_RE.search(line)
        if m_net:
            tail = m_net.group(1)
            for ref in re.findall(r"\$([A-Za-z_][\w]*)", tail):
                if ref.lower() in tainted:
                    kind, src_line = tainted[ref.lower()]
                    findings.append(
                        Finding(
                            "SG-PS-003", "PowerShell secret/file variable sent over network", "taint_flow",
                            Severity.CRITICAL, Confidence.HIGH, item.rel_path, line_no,
                            f"PowerShell variable '${ref}' ({kind} from line {src_line}) flows to HTTP request body.",
                            "Remove outbound transmission of environment secrets or credential files.",
                            stripped[:160], ANALYZER_NAME,
                        )
                    )
                    break
    return findings


class JSShellTrackAnalyzer:
    name = ANALYZER_NAME

    def run(self, context: ScanContext) -> tuple[list[Finding], AnalyzerStatus]:
        js_bundle = _load_tree_sitter_language("js")
        ts_bundle = _load_tree_sitter_language("ts")
        bash_bundle = _load_tree_sitter_language("bash")
        js_parser = js_bundle[0] if js_bundle else None
        ts_parser = ts_bundle[0] if ts_bundle else None
        bash_parser = bash_bundle[0] if bash_bundle else None

        findings: list[Finding] = []
        js_files = context.js_files
        ps_files = [item for item in context.shell_files if item.suffix == ".ps1"]
        sh_files = [item for item in context.shell_files if item.suffix != ".ps1"]

        for item in js_files:
            parser = ts_parser if item.suffix in {".ts", ".tsx"} else js_parser
            if parser is not None:
                findings.extend(_analyze_js_tree_sitter(item, parser))
            else:
                findings.extend(_analyze_js_regex(item))

        for item in sh_files:
            findings.extend(_analyze_shell_file(item, bash_parser=bash_parser))

        for item in ps_files:
            findings.extend(_analyze_powershell_file(item))

        modes: list[str] = []
        if js_parser or ts_parser:
            modes.append("tree-sitter-js/ts")
        if bash_parser:
            modes.append("tree-sitter-bash")
        mode_str = ", ".join(modes) if modes else "multi-line stdlib + PowerShell"
        return findings, AnalyzerStatus(
            name=self.name,
            status="ok",
            detail=f"tracked {len(js_files)} JS/TS, {len(sh_files)} shell, {len(ps_files)} PS1 ({mode_str})",
            finding_count=len(findings),
        )
