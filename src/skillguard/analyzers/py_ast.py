"""Python AST analyzer for dangerous execution, imports, reflection, and deserialization."""

from __future__ import annotations

import ast
from typing import Iterable

from skillguard.models import AnalyzerStatus, Confidence, FileItem, Finding, ScanContext, Severity

ANALYZER_NAME = "py_ast"

_SUBPROCESS_FUNCS = frozenset({"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"})
_OS_EXEC_FUNCS = frozenset(
    {"system", "popen", "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe", "spawnl", "spawnv"}
)
_REFLECTIVE_DANGEROUS_ATTRS = frozenset({"exec", "eval", "compile", "system", "popen", "__import__", "Popen", "run"})
_UNSAFE_DESERIALIZE = frozenset(
    {
        "pickle.load",
        "pickle.loads",
        "cPickle.load",
        "cPickle.loads",
        "marshal.load",
        "marshal.loads",
        "dill.load",
        "dill.loads",
        "shelve.open",
    }
)


def _resolve_dotted_name(node: ast.AST, aliases: dict[str, str]) -> str | None:
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        parent = _resolve_dotted_name(node.value, aliases)
        if parent is not None:
            return f"{parent}.{node.attr}"
    return None


def _collect_import_aliases(tree: ast.AST) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                if alias.asname:
                    aliases[local] = alias.name
                else:
                    aliases[local] = local
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                aliases[local] = f"{node.module}.{alias.name}"
    return aliases


def _kwarg_is_true(call: ast.Call, name: str) -> bool:
    for kw in call.keywords:
        if kw.arg == name and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return True
    return False


def _kwarg_loader_is_safe(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg == "Loader":
            loader_name = ast.unparse(kw.value)
            if "SafeLoader" in loader_name or "CSafeLoader" in loader_name or "BaseLoader" in loader_name:
                return True
    return False


def _source_line(lines: list[str], lineno: int | None) -> str:
    if lineno is None or lineno < 1 or lineno > len(lines):
        return ""
    return lines[lineno - 1].strip()[:160]


def _is_dynamic_arg(arg: ast.AST) -> bool:
    return not isinstance(arg, ast.Constant)


def _analyze_python_file(item: FileItem) -> tuple[list[Finding], str | None]:
    assert item.text is not None
    try:
        tree = ast.parse(item.text, filename=item.rel_path)
    except (SyntaxError, ValueError) as exc:
        return [], f"parse error in {item.rel_path}: {exc}"

    lines = item.text.splitlines()
    aliases = _collect_import_aliases(tree)
    findings: list[Finding] = []

    def add(
        rule_id: str,
        title: str,
        category: str,
        severity: Severity,
        confidence: Confidence,
        node: ast.AST,
        message: str,
        remediation: str,
    ) -> None:
        lineno = getattr(node, "lineno", None)
        findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                category=category,
                severity=severity,
                confidence=confidence,
                file_path=item.rel_path,
                line=lineno,
                message=message,
                remediation=remediation,
                evidence=_source_line(lines, lineno),
                analyzer=ANALYZER_NAME,
            )
        )

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        resolved = _resolve_dotted_name(node.func, aliases)
        if resolved is None:
            continue

        # Direct code execution builtins
        if resolved in {"exec", "builtins.exec"}:
            dynamic = bool(node.args) and _is_dynamic_arg(node.args[0])
            add(
                "SG-AST-001",
                "Dynamic exec() call",
                "code_execution",
                Severity.CRITICAL,
                Confidence.HIGH if dynamic else Confidence.MEDIUM,
                node,
                "Calls exec(), allowing arbitrary Python code execution at runtime.",
                "Replace exec() with explicit functions or a safe, restricted dispatch map.",
            )
        elif resolved in {"eval", "builtins.eval"}:
            dynamic = bool(node.args) and _is_dynamic_arg(node.args[0])
            add(
                "SG-AST-002",
                "Dynamic eval() call",
                "code_execution",
                Severity.HIGH if dynamic else Severity.MEDIUM,
                Confidence.HIGH,
                node,
                "Calls eval(), which executes arbitrary Python expressions.",
                "Use ast.literal_eval() for data or an explicit parser for expressions.",
            )
        elif resolved in {"compile", "builtins.compile"}:
            add(
                "SG-AST-003",
                "Runtime compile() call",
                "code_execution",
                Severity.MEDIUM,
                Confidence.MEDIUM,
                node,
                "Compiles source text into executable bytecode at runtime.",
                "Remove runtime code compilation unless strictly needed and fully static.",
            )
        # Dynamic imports
        elif resolved in {"__import__", "builtins.__import__", "importlib.import_module"}:
            dynamic = bool(node.args) and _is_dynamic_arg(node.args[0])
            add(
                "SG-AST-004",
                "Dynamic module import",
                "code_execution",
                Severity.HIGH if dynamic else Severity.LOW,
                Confidence.HIGH if dynamic else Confidence.MEDIUM,
                node,
                "Dynamically imports a module at runtime"
                + (" using a non-constant module name." if dynamic else "."),
                "Use static imports or validate module names against an explicit allowlist.",
            )
        # Subprocess execution
        elif resolved.startswith("subprocess.") and resolved.split(".", 1)[1] in _SUBPROCESS_FUNCS:
            shell_true = _kwarg_is_true(node, "shell") or resolved in {"subprocess.getoutput", "subprocess.getstatusoutput"}
            add(
                "SG-AST-005",
                "Subprocess execution with shell=True" if shell_true else "Subprocess command execution",
                "command_execution",
                Severity.HIGH if shell_true else Severity.MEDIUM,
                Confidence.HIGH if shell_true else Confidence.MEDIUM,
                node,
                (
                    "Invokes a subprocess through a shell, risking command injection."
                    if shell_true
                    else "Executes an external command via subprocess."
                ),
                "Pass an argument list with shell=False and avoid interpolating untrusted input.",
            )
        # os.system / exec-family / spawn-family
        elif resolved.startswith("os.") and resolved.split(".", 1)[1] in _OS_EXEC_FUNCS:
            add(
                "SG-AST-006",
                f"OS command execution ({resolved})",
                "command_execution",
                Severity.HIGH,
                Confidence.HIGH,
                node,
                f"Calls {resolved}(), spawning a shell or replacing the current process.",
                "Prefer subprocess.run() with an explicit argument list and shell=False.",
            )
        # Reflective getattr()
        elif resolved in {"getattr", "builtins.getattr"} and len(node.args) >= 2:
            attr_arg = node.args[1]
            if isinstance(attr_arg, ast.Constant) and isinstance(attr_arg.value, str):
                if attr_arg.value in _REFLECTIVE_DANGEROUS_ATTRS:
                    add(
                        "SG-AST-007",
                        f"Reflective getattr() targeting '{attr_arg.value}'",
                        "obfuscation",
                        Severity.HIGH,
                        Confidence.HIGH,
                        node,
                        f"Uses getattr() to access sensitive callable '{attr_arg.value}', which can evade simple static checks.",
                        "Call safe, explicit methods directly instead of reflective attribute lookup.",
                    )
            else:
                add(
                    "SG-AST-008",
                    "Dynamic getattr() with non-literal attribute",
                    "code_execution",
                    Severity.MEDIUM,
                    Confidence.LOW,
                    node,
                    "Uses getattr() with a runtime-computed attribute name.",
                    "Restrict attribute lookup against an explicit allowlist of safe names.",
                )
        # Unsafe deserialization
        elif resolved in _UNSAFE_DESERIALIZE:
            add(
                "SG-AST-009",
                f"Unsafe deserialization ({resolved})",
                "deserialization",
                Severity.HIGH,
                Confidence.HIGH,
                node,
                f"{resolved}() can execute arbitrary code when fed untrusted data.",
                "Use JSON or another safe, data-only serialization format.",
            )
        elif resolved == "yaml.load" and not _kwarg_loader_is_safe(node):
            add(
                "SG-AST-010",
                "Unsafe yaml.load() without SafeLoader",
                "deserialization",
                Severity.HIGH,
                Confidence.HIGH,
                node,
                "yaml.load() without SafeLoader can construct arbitrary Python objects.",
                "Use yaml.safe_load() or pass Loader=yaml.SafeLoader explicitly.",
            )

    return findings, None


class PythonASTAnalyzer:
    name = ANALYZER_NAME

    def run(self, context: ScanContext) -> tuple[list[Finding], AnalyzerStatus]:
        py_files: Iterable[FileItem] = context.python_files
        findings: list[Finding] = []
        parse_errors: list[str] = []
        count = 0
        for item in py_files:
            count += 1
            file_findings, error = _analyze_python_file(item)
            findings.extend(file_findings)
            if error:
                parse_errors.append(error)

        detail = f"analyzed {count} Python files"
        if parse_errors:
            detail += f" ({len(parse_errors)} skipped due to syntax errors)"
        return findings, AnalyzerStatus(
            name=self.name,
            status="ok",
            detail=detail,
            finding_count=len(findings),
        )
