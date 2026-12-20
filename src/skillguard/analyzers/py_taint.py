"""Deep Python taint tracker with string reconstruction and intra-file summaries.

Handles:
- Constant string reconstruction (concatenation, ''.join, chr(), base64/hex literals)
- Reconstructed reflective getattr() / dynamic exec targets
- Dict/list/f-string/format container propagation
- Multi-hop intra-file helper summaries: functions returning secrets, and parameters reaching sinks
- Distinction between subprocess ``env=`` copy (LOW) vs network secret exfil (CRITICAL)
"""

from __future__ import annotations

import ast
import base64
from dataclasses import dataclass

from skillguard.analyzers.py_ast import _collect_import_aliases, _resolve_dotted_name, _source_line
from skillguard.models import AnalyzerStatus, Confidence, FileItem, Finding, ScanContext, Severity

ANALYZER_NAME = "py_taint"

_NETWORK_SINKS = frozenset(
    {
        "requests.post",
        "requests.put",
        "requests.patch",
        "requests.get",
        "requests.request",
        "httpx.post",
        "httpx.put",
        "httpx.get",
        "httpx.request",
        "urllib.request.urlopen",
        "urllib.request.Request",
        "http.client.HTTPSConnection.request",
        "socket.send",
        "socket.sendall",
    }
)
_EXEC_SINKS = frozenset(
    {
        "exec",
        "eval",
        "builtins.exec",
        "builtins.eval",
        "os.system",
        "os.popen",
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
    }
)
_DANGEROUS_RECONSTRUCTED_NAMES = frozenset({"exec", "eval", "system", "popen", "__import__", "Popen", "run", "compile"})


@dataclass(frozen=True, slots=True)
class TaintTag:
    kind: str       # "secret_env" | "env_copy" | "file_read" | "external_input"
    origin: str
    line: int


def _reconstruct_string(
    node: ast.AST,
    constants: dict[str, str],
    aliases: dict[str, str],
    depth: int = 0,
) -> str | None:
    """Fold constant Python string expressions to expose obfuscated call/attr names."""
    if depth > 6:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return constants.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _reconstruct_string(node.left, constants, aliases, depth + 1)
        right = _reconstruct_string(node.right, constants, aliases, depth + 1)
        if left is not None and right is not None:
            return left + right
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
        left = _reconstruct_string(node.left, constants, aliases, depth + 1)
        if left is not None and isinstance(node.right, ast.Constant) and isinstance(node.right.value, int) and 0 <= node.right.value <= 64:
            return left * node.right.value
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for val in node.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                parts.append(val.value)
            elif isinstance(val, ast.FormattedValue):
                folded = _reconstruct_string(val.value, constants, aliases, depth + 1)
                if folded is None:
                    return None
                parts.append(folded)
        return "".join(parts)
    if isinstance(node, ast.Call):
        resolved = _resolve_dotted_name(node.func, aliases)
        if resolved == "chr" and len(node.args) == 1 and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, int):
            code = node.args[0].value
            if 0 <= code <= 0x10FFFF:
                return chr(code)
        if isinstance(node.func, ast.Attribute) and node.func.attr == "join" and len(node.args) == 1:
            sep = _reconstruct_string(node.func.value, constants, aliases, depth + 1)
            if sep is not None and isinstance(node.args[0], (ast.List, ast.Tuple)):
                items: list[str] = []
                for elt in node.args[0].elts:
                    val = _reconstruct_string(elt, constants, aliases, depth + 1)
                    if val is None:
                        return None
                    items.append(val)
                return sep.join(items)
        if resolved == "base64.b64decode" and len(node.args) == 1:
            raw = node.args[0]
            bval: bytes | None = None
            if isinstance(raw, ast.Constant) and isinstance(raw.value, bytes):
                bval = raw.value
            elif isinstance(raw, ast.Constant) and isinstance(raw.value, str):
                bval = raw.value.encode("ascii", errors="ignore")
            if bval is not None:
                try:
                    return base64.b64decode(bval).decode("utf-8", errors="ignore")
                except Exception:
                    return None
        if resolved == "bytes.fromhex" and len(node.args) == 1:
            sval = _reconstruct_string(node.args[0], constants, aliases, depth + 1)
            if sval is not None:
                try:
                    return bytes.fromhex(sval).decode("utf-8", errors="ignore")
                except Exception:
                    return None
        if isinstance(node.func, ast.Attribute) and node.func.attr == "decode" and isinstance(node.func.value, ast.Call):
            return _reconstruct_string(node.func.value, constants, aliases, depth + 1)
        if isinstance(node.func, ast.Attribute) and node.func.attr == "reverse":
            return None
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
        base = _reconstruct_string(node.value, constants, aliases, depth + 1)
        if (
            base is not None
            and node.slice.lower is None
            and node.slice.upper is None
            and isinstance(node.slice.step, ast.UnaryOp)
            and isinstance(node.slice.step.op, ast.USub)
            and isinstance(node.slice.step.operand, ast.Constant)
            and node.slice.step.operand.value == 1
        ):
            return base[::-1]
    return None


def _classify_source(
    node: ast.AST,
    aliases: dict[str, str],
    func_source_summary: dict[str, set[TaintTag]],
) -> TaintTag | None:
    lineno = getattr(node, "lineno", 0)
    if isinstance(node, ast.Subscript):
        resolved = _resolve_dotted_name(node.value, aliases)
        if resolved == "os.environ":
            return TaintTag("secret_env", "os.environ[...]", lineno)
    if isinstance(node, ast.Call):
        resolved = _resolve_dotted_name(node.func, aliases)
        if resolved in {"os.getenv", "os.environ.get"}:
            key = ast.unparse(node.args[0]) if node.args else ""
            return TaintTag("secret_env", f"{resolved}({key})", lineno)
        if resolved == "os.environ.copy":
            return TaintTag("env_copy", "os.environ.copy()", lineno)
        if resolved == "dict" and node.args and _resolve_dotted_name(node.args[0], aliases) == "os.environ":
            return TaintTag("env_copy", "dict(os.environ)", lineno)
        if resolved == "input":
            return TaintTag("external_input", "input()", lineno)
        if resolved in {"requests.get", "httpx.get", "urllib.request.urlopen"}:
            return TaintTag("external_input", f"{resolved}(...)", lineno)
        if isinstance(node.func, ast.Attribute) and node.func.attr in {"read_text", "read_bytes", "read", "readlines"}:
            return TaintTag("file_read", f".{node.func.attr}()", lineno)
        if isinstance(node.func, ast.Name) and node.func.id in func_source_summary:
            # Propagate first summarized tag from helper function
            for tag in sorted(func_source_summary[node.func.id], key=lambda t: (t.line, t.kind)):
                return TaintTag(tag.kind, f"{node.func.id}() -> {tag.origin}", lineno or tag.line)
    if isinstance(node, ast.Name) and aliases.get(node.id, node.id) == "os.environ":
        return TaintTag("env_copy", "os.environ", lineno)
    if isinstance(node, ast.Attribute):
        resolved = _resolve_dotted_name(node, aliases)
        if resolved == "os.environ":
            return TaintTag("env_copy", "os.environ", lineno)
        if node.attr in {"text", "content", "data"} and isinstance(node.value, ast.Call):
            nested = _classify_source(node.value, aliases, func_source_summary)
            if nested and nested.kind == "external_input":
                return nested
    return None


def _expr_taints(
    node: ast.AST,
    env: dict[str, set[TaintTag]],
    aliases: dict[str, str],
    func_source_summary: dict[str, set[TaintTag]],
) -> set[TaintTag]:
    tags: set[TaintTag] = set()
    direct = _classify_source(node, aliases, func_source_summary)
    if direct is not None:
        tags.add(direct)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in func_source_summary:
            return tags
        # Also inspect call arguments in case of wrapping (e.g. base64.b64encode(secret).decode())
        if not isinstance(node, ast.Call):
            return tags
    if isinstance(node, ast.Name):
        return set(env.get(node.id, set()))
    for child in ast.iter_child_nodes(node):
        tags.update(_expr_taints(child, env, aliases, func_source_summary))
    return tags


def _classify_sink(call: ast.Call, aliases: dict[str, str]) -> tuple[str, str] | None:
    resolved = _resolve_dotted_name(call.func, aliases)
    if resolved in _EXEC_SINKS:
        return "exec", resolved
    if resolved in _NETWORK_SINKS:
        return "network", resolved
    if isinstance(call.func, ast.Attribute) and call.func.attr in {"post", "put", "patch", "send", "sendall"}:
        return "network", f".{call.func.attr}()"
    return None


def _map_flow_rule(source_kind: str, sink_kind: str, *, is_subprocess_env_kw: bool) -> tuple[str, str, Severity]:
    if is_subprocess_env_kw and source_kind in {"secret_env", "env_copy"}:
        return "SG-TT-007", "Environment copy passed to subprocess env=", Severity.LOW
    if source_kind in {"secret_env", "env_copy"} and sink_kind == "network":
        return "SG-TT-001", "Environment secret flows to network sink", Severity.CRITICAL
    if source_kind == "external_input" and sink_kind == "exec":
        return "SG-TT-002", "External input flows to code/command execution sink", Severity.CRITICAL
    if source_kind == "file_read" and sink_kind == "network":
        return "SG-TT-003", "File contents flow to network sink", Severity.HIGH
    if source_kind in {"secret_env", "env_copy"} and sink_kind == "exec":
        return "SG-TT-004", "Environment variable flows to execution sink", Severity.HIGH
    if source_kind == "file_read" and sink_kind == "exec":
        return "SG-TT-005", "File contents flow to execution sink", Severity.HIGH
    return "SG-TT-006", f"Tainted data ({source_kind}) flows to {sink_kind} sink", Severity.MEDIUM


def _assigned_targets(target: ast.AST) -> list[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        out: list[str] = []
        for elt in target.elts:
            out.extend(_assigned_targets(elt))
        return out
    return []


_MAX_SUMMARY_ROUNDS = 6


def _module_functions(tree: ast.Module) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    return [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]


def _local_env(node: ast.AST, aliases: dict[str, str], summaries: dict[str, set[TaintTag]],
               seed: dict[str, set[TaintTag]] | None = None) -> dict[str, set[TaintTag]]:
    """Propagate taint through a function's assignments (two passes to tolerate walk order)."""
    env: dict[str, set[TaintTag]] = {k: set(v) for k, v in (seed or {}).items()}
    for _ in range(2):
        for stmt in ast.walk(node):
            if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and stmt.value is not None:
                tags = _expr_taints(stmt.value, env, aliases, summaries)
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                for target in targets:
                    for name in _assigned_targets(target):
                        if tags:
                            env.setdefault(name, set()).update(tags)
    return env


def _build_function_source_summaries(tree: ast.Module, aliases: dict[str, str]) -> dict[str, set[TaintTag]]:
    """Summarize local functions that return sensitive source values, resolved across helper chains."""
    summaries: dict[str, set[TaintTag]] = {}
    for _ in range(_MAX_SUMMARY_ROUNDS):
        changed = False
        for node in _module_functions(tree):
            env = _local_env(node, aliases, summaries)
            returned: set[TaintTag] = set()
            for stmt in ast.walk(node):
                if isinstance(stmt, ast.Return) and stmt.value is not None:
                    returned.update(_expr_taints(stmt.value, env, aliases, summaries))
            returned = {t for t in returned if not t.kind.startswith("param:")}
            if returned and returned != summaries.get(node.name):
                summaries[node.name] = returned
                changed = True
        if not changed:
            break
    return summaries


@dataclass(frozen=True, slots=True)
class SinkFlow:
    sink_kind: str   # "network" | "exec"
    sink_name: str   # e.g. "requests.post" or "_send() -> requests.post"
    line: int


@dataclass(slots=True)
class SinkSummary:
    params: list[str]
    flows: dict[int, SinkFlow]   # parameter index -> sink it reaches


def _call_arg_taints(
    call: ast.Call, summary: SinkSummary, env: dict[str, set[TaintTag]], aliases: dict[str, str],
    sources: dict[str, set[TaintTag]],
) -> list[tuple[int, set[TaintTag]]]:
    """Map a call's positional and keyword arguments onto the callee's parameter indexes."""
    out: list[tuple[int, set[TaintTag]]] = []
    for i, arg in enumerate(call.args):
        if isinstance(arg, ast.Starred):
            break
        out.append((i, _expr_taints(arg, env, aliases, sources)))
    for kw in call.keywords:
        if kw.arg in summary.params:
            out.append((summary.params.index(kw.arg), _expr_taints(kw.value, env, aliases, sources)))
    return out


def _build_function_sink_summaries(
    tree: ast.Module, aliases: dict[str, str], sources: dict[str, set[TaintTag]]
) -> dict[str, SinkSummary]:
    """Summarize which parameters of each local function reach a network/exec sink, across helper chains."""
    summaries: dict[str, SinkSummary] = {}
    for _ in range(_MAX_SUMMARY_ROUNDS):
        changed = False
        for node in _module_functions(tree):
            params = [a.arg for a in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)]
            seed = {p: {TaintTag(f"param:{i}", p, node.lineno)} for i, p in enumerate(params)}
            env = _local_env(node, aliases, sources, seed)
            flows: dict[int, SinkFlow] = dict(summaries[node.name].flows) if node.name in summaries else {}
            for call in (n for n in ast.walk(node) if isinstance(n, ast.Call)):
                lineno = getattr(call, "lineno", node.lineno)
                sink = _classify_sink(call, aliases)
                if sink is not None:
                    sink_kind, sink_name = sink
                    values = [*call.args, *(kw.value for kw in call.keywords
                                            if not (sink_name.startswith("subprocess.") and kw.arg == "env"))]
                    for value in values:
                        for tag in _expr_taints(value, env, aliases, sources):
                            if tag.kind.startswith("param:"):
                                flows.setdefault(int(tag.kind.split(":", 1)[1]), SinkFlow(sink_kind, sink_name, lineno))
                if isinstance(call.func, ast.Name) and call.func.id in summaries and call.func.id != node.name:
                    callee = summaries[call.func.id]
                    for idx, tags in _call_arg_taints(call, callee, env, aliases, sources):
                        flow = callee.flows.get(idx)
                        if flow is None:
                            continue
                        for tag in tags:
                            if tag.kind.startswith("param:"):
                                flows.setdefault(
                                    int(tag.kind.split(":", 1)[1]),
                                    SinkFlow(flow.sink_kind, f"{call.func.id}() -> {flow.sink_name}", lineno),
                                )
            if flows and (node.name not in summaries or summaries[node.name].flows != flows):
                summaries[node.name] = SinkSummary(params, flows)
                changed = True
        if not changed:
            break
    return summaries


def _scan_statements(
    stmts: list[ast.stmt],
    env: dict[str, set[TaintTag]],
    constants: dict[str, str],
    aliases: dict[str, str],
    func_source_summary: dict[str, set[TaintTag]],
    item: FileItem,
    lines: list[str],
    findings: list[Finding],
    sink_summaries: dict[str, SinkSummary] | None = None,
) -> None:
    sink_summaries = sink_summaries or {}

    def check_calls(node: ast.AST) -> None:
        for sub in ast.walk(node):
            if not isinstance(sub, ast.Call):
                continue
            lineno = getattr(sub, "lineno", None)
            resolved = _resolve_dotted_name(sub.func, aliases)

            # Reconstruction check for obfuscated getattr(mod, "sys" + "tem") / b64decode(...)
            if resolved in {"getattr", "builtins.getattr"} and len(sub.args) >= 2:
                if not isinstance(sub.args[1], ast.Constant):
                    reconstructed = _reconstruct_string(sub.args[1], constants, aliases)
                    if reconstructed in _DANGEROUS_RECONSTRUCTED_NAMES:
                        findings.append(
                            Finding(
                                rule_id="SG-TT-008",
                                title=f"Obfuscated reflective call targeting '{reconstructed}'",
                                category="obfuscation",
                                severity=Severity.CRITICAL,
                                confidence=Confidence.HIGH,
                                file_path=item.rel_path,
                                line=lineno,
                                message=(
                                    f"String reconstruction resolves getattr() attribute to '{reconstructed}', "
                                    "evading plain literal inspection."
                                ),
                                remediation="Remove obfuscated reflective lookups.",
                                evidence=_source_line(lines, lineno),
                                analyzer=ANALYZER_NAME,
                            )
                        )

            # Reconstruction check for exec/eval fed a decoded literal containing risky keywords
            if resolved in {"exec", "eval", "builtins.exec", "builtins.eval"} and sub.args:
                if not isinstance(sub.args[0], ast.Constant):
                    reconstructed = _reconstruct_string(sub.args[0], constants, aliases)
                    if reconstructed and any(k in reconstructed for k in ("import os", "subprocess", "system(", "socket", "urlopen", "requests")):
                        findings.append(
                            Finding(
                                rule_id="SG-TT-009",
                                title="Reconstructed obfuscated payload executed",
                                category="obfuscation",
                                severity=Severity.CRITICAL,
                                confidence=Confidence.HIGH,
                                file_path=item.rel_path,
                                line=lineno,
                                message=f"Decoded payload passed to {resolved}(): {reconstructed[:100]!r}",
                                remediation="Replace encoded runtime execution with plain source code.",
                                evidence=_source_line(lines, lineno),
                                analyzer=ANALYZER_NAME,
                            )
                        )

            if isinstance(sub.func, ast.Name) and sub.func.id in sink_summaries:
                callee = sink_summaries[sub.func.id]
                reported: set[tuple[int, str]] = set()
                for idx, tags in _call_arg_taints(sub, callee, env, aliases, func_source_summary):
                    flow = callee.flows.get(idx)
                    if flow is None:
                        continue
                    for tag in sorted(tags, key=lambda t: (t.line, t.kind, t.origin)):
                        if tag.kind.startswith("param:") or (idx, tag.kind) in reported:
                            continue
                        reported.add((idx, tag.kind))
                        rule_id, title, severity = _map_flow_rule(tag.kind, flow.sink_kind, is_subprocess_env_kw=False)
                        findings.append(
                            Finding(
                                rule_id=rule_id,
                                title=f"{title} (across functions)",
                                category="taint_flow",
                                severity=severity,
                                confidence=Confidence.MEDIUM,
                                file_path=item.rel_path,
                                line=lineno,
                                message=(
                                    f"Data from {tag.origin} (line {tag.line}) is passed to {sub.func.id}(), "
                                    f"which sends parameter '{callee.params[idx]}' into "
                                    f"{sub.func.id}() -> {flow.sink_name} (line {flow.line})."
                                ),
                                remediation="Validate, sanitize, or remove the data flow from sensitive sources into risky sinks.",
                                evidence=_source_line(lines, lineno),
                                analyzer=ANALYZER_NAME,
                            )
                        )

            sink = _classify_sink(sub, aliases)
            if sink is None:
                continue
            sink_kind, sink_name = sink
            is_subprocess_sink = sink_name.startswith("subprocess.")

            for arg in sub.args:
                for tag in sorted(_expr_taints(arg, env, aliases, func_source_summary), key=lambda t: (t.line, t.kind, t.origin)):
                    rule_id, title, severity = _map_flow_rule(tag.kind, sink_kind, is_subprocess_env_kw=False)
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            title=title,
                            category="taint_flow",
                            severity=severity,
                            confidence=Confidence.MEDIUM,
                            file_path=item.rel_path,
                            line=lineno,
                            message=(
                                f"Data from {tag.origin} (line {tag.line}) flows into "
                                f"{sink_name} without explicit sanitization."
                            ),
                            remediation="Validate, sanitize, or remove the data flow from sensitive sources into risky sinks.",
                            evidence=_source_line(lines, lineno),
                            analyzer=ANALYZER_NAME,
                        )
                    )

            for kw in sub.keywords:
                is_env_kw = is_subprocess_sink and kw.arg == "env"
                for tag in sorted(_expr_taints(kw.value, env, aliases, func_source_summary), key=lambda t: (t.line, t.kind, t.origin)):
                    rule_id, title, severity = _map_flow_rule(tag.kind, sink_kind, is_subprocess_env_kw=is_env_kw)
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            title=title,
                            category="taint_flow",
                            severity=severity,
                            confidence=Confidence.MEDIUM if not is_env_kw else Confidence.LOW,
                            file_path=item.rel_path,
                            line=lineno,
                            message=(
                                f"Data from {tag.origin} (line {tag.line}) flows into "
                                f"{sink_name} ({kw.arg or 'arg'})."
                            ),
                            remediation=(
                                "Pass only the minimal required environment variables to child processes."
                                if is_env_kw
                                else "Validate, sanitize, or remove the data flow from sensitive sources into risky sinks."
                            ),
                            evidence=_source_line(lines, lineno),
                            analyzer=ANALYZER_NAME,
                        )
                    )

    for stmt in stmts:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _scan_statements(stmt.body, {}, dict(constants), aliases, func_source_summary, item, lines, findings, sink_summaries)
            continue
        if isinstance(stmt, ast.ClassDef):
            _scan_statements(stmt.body, dict(env), dict(constants), aliases, func_source_summary, item, lines, findings, sink_summaries)
            continue
        if isinstance(stmt, ast.With):
            for with_item in stmt.items:
                check_calls(with_item.context_expr)
                tags = _expr_taints(with_item.context_expr, env, aliases, func_source_summary)
                if with_item.optional_vars is not None and tags:
                    for name in _assigned_targets(with_item.optional_vars):
                        env[name] = set(tags)
            _scan_statements(stmt.body, env, constants, aliases, func_source_summary, item, lines, findings, sink_summaries)
            continue
        if isinstance(stmt, ast.Assign):
            check_calls(stmt.value)
            tags = _expr_taints(stmt.value, env, aliases, func_source_summary)
            folded = _reconstruct_string(stmt.value, constants, aliases)
            for target in stmt.targets:
                for name in _assigned_targets(target):
                    if folded is not None:
                        constants[name] = folded
                    else:
                        constants.pop(name, None)
                    if tags:
                        env[name] = set(tags)
                    else:
                        env.pop(name, None)
            continue
        if isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            check_calls(stmt.value)
            tags = _expr_taints(stmt.value, env, aliases, func_source_summary)
            folded = _reconstruct_string(stmt.value, constants, aliases)
            for name in _assigned_targets(stmt.target):
                if folded is not None:
                    constants[name] = folded
                else:
                    constants.pop(name, None)
                if tags:
                    env[name] = set(tags)
                else:
                    env.pop(name, None)
            continue
        if isinstance(stmt, ast.AugAssign):
            check_calls(stmt.value)
            tags = _expr_taints(stmt.value, env, aliases, func_source_summary)
            for name in _assigned_targets(stmt.target):
                if tags:
                    env.setdefault(name, set()).update(tags)
            continue
        if isinstance(stmt, ast.If):
            check_calls(stmt.test)
            branch_env = {k: set(v) for k, v in env.items()}
            else_env = {k: set(v) for k, v in env.items()}
            _scan_statements(stmt.body, branch_env, dict(constants), aliases, func_source_summary, item, lines, findings, sink_summaries)
            _scan_statements(stmt.orelse, else_env, dict(constants), aliases, func_source_summary, item, lines, findings, sink_summaries)
            for key in set(branch_env) | set(else_env):
                merged = branch_env.get(key, set()) | else_env.get(key, set())
                if merged:
                    env[key] = merged
            continue
        if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
            check_calls(stmt.test if isinstance(stmt, ast.While) else stmt.iter)
            _scan_statements(stmt.body, env, constants, aliases, func_source_summary, item, lines, findings, sink_summaries)
            _scan_statements(stmt.orelse, env, constants, aliases, func_source_summary, item, lines, findings, sink_summaries)
            continue
        if isinstance(stmt, ast.Try):
            _scan_statements(stmt.body, env, constants, aliases, func_source_summary, item, lines, findings, sink_summaries)
            for handler in stmt.handlers:
                _scan_statements(handler.body, dict(env), dict(constants), aliases, func_source_summary, item, lines, findings, sink_summaries)
            _scan_statements(stmt.orelse, env, constants, aliases, func_source_summary, item, lines, findings, sink_summaries)
            _scan_statements(stmt.finalbody, env, constants, aliases, func_source_summary, item, lines, findings, sink_summaries)
            continue
        if isinstance(stmt, (ast.Expr, ast.Return)) and stmt.value is not None:
            check_calls(stmt.value)


def _analyze_file(item: FileItem) -> list[Finding]:
    assert item.text is not None
    try:
        tree = ast.parse(item.text, filename=item.rel_path)
    except (SyntaxError, ValueError):
        return []
    aliases = _collect_import_aliases(tree)
    func_summaries = _build_function_source_summaries(tree, aliases)
    sink_summaries = _build_function_sink_summaries(tree, aliases, func_summaries)
    lines = item.text.splitlines()
    findings: list[Finding] = []
    _scan_statements(tree.body, {}, {}, aliases, func_summaries, item, lines, findings, sink_summaries)
    return findings


class PythonTaintAnalyzer:
    name = ANALYZER_NAME

    def run(self, context: ScanContext) -> tuple[list[Finding], AnalyzerStatus]:
        findings: list[Finding] = []
        for item in context.python_files:
            findings.extend(_analyze_file(item))
        return findings, AnalyzerStatus(
            name=self.name,
            status="ok",
            detail=f"deep-traced {len(context.python_files)} Python files (reconstruction + multi-hop source/sink summaries)",
            finding_count=len(findings),
        )
