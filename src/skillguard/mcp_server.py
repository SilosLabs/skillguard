"""SkillGuard MCP server (stdio JSON-RPC 2.0 + loopback HTTP + optional FastMCP).

Exposes a single tool:
  scan_skill(target, use_llm=false, output_format="json", include_report=true)

Over HTTP transport, local paths and file:// URLs are rejected automatically so
callers cannot read arbitrary host files.
"""

from __future__ import annotations

import ipaddress
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

from skillguard import __version__
from skillguard.pipeline import scan_target
from skillguard.remote import is_url
from skillguard.reporters import render_json, render_markdown, render_terminal
from skillguard.reporters.sarif import render_sarif

_TOOL_DEF: dict[str, Any] = {
    "name": "scan_skill",
    "description": "Scan an AI agent skill (directory, file, zip, Git URL, or HTTPS URL) and return a risk verdict and findings.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "Skill target path or URL."},
            "use_llm": {"type": "boolean", "default": False},
            "output_format": {"type": "string", "enum": ["json", "markdown", "sarif", "terminal"], "default": "json"},
            "include_report": {"type": "boolean", "default": True},
        },
        "required": ["target"],
    },
}


def _validate_host_loopback(host: str) -> str:
    if host.lower() == "localhost":
        return "127.0.0.1"
    addr = ipaddress.ip_address(host)
    if not addr.is_loopback:
        raise ValueError(f"HTTP MCP transport only allows loopback binds (127.0.0.1 / ::1), got {host!r}.")
    return str(addr)


def execute_scan_skill(
    target: str,
    *,
    use_llm: bool = False,
    output_format: str = "json",
    include_report: bool = True,
    allow_local: bool = True,
) -> dict[str, Any]:
    """Execute scan_skill and return a structured MCP verdict payload."""
    cleaned = str(target).strip()
    if output_format not in {"json", "markdown", "sarif", "terminal"}:
        raise ValueError(f"Unsupported output_format: {output_format!r}")
    if not allow_local:
        if not is_url(cleaned) or cleaned.lower().startswith("file://"):
            raise ValueError("HTTP transport rejects local paths and file:// URLs; supply an https:// Git or .zip URL.")
        if not cleaned.lower().startswith("https://"):
            raise ValueError("HTTP transport accepts only https:// targets.")

    report = scan_target(cleaned, use_llm=use_llm)
    verdict: dict[str, Any] = {
        "risk_score": report.risk_score,
        "severity": report.risk_severity.value,
        "recommendation": report.recommendation,
        "safe_to_install": report.recommendation == "ALLOW" and report.completeness == "complete",
        "completeness": report.completeness,
        "llm_used": report.llm_used,
        "scan_mode": "llm+static" if report.llm_used else "static",
        "findings": [f.to_dict() for f in report.findings],
        "analyzer_statuses": [s.to_dict() for s in report.analyzer_statuses],
    }
    if include_report:
        if output_format == "json":
            verdict["report"] = render_json(report)
        elif output_format == "markdown":
            verdict["report"] = render_markdown(report)
        elif output_format == "sarif":
            verdict["report"] = render_sarif(report)
        else:
            verdict["report"] = render_terminal(report, color=False)
    return verdict


def handle_jsonrpc_message(msg: dict[str, Any], *, allow_local: bool = True) -> dict[str, Any] | None:
    """Process one MCP JSON-RPC 2.0 request and return the response object (None for notifications)."""
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    if req_id is None:
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "skillguard", "version": __version__},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": [_TOOL_DEF]}}
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        if name != "scan_skill":
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}
        try:
            payload = execute_scan_skill(
                target=str(args.get("target", "")),
                use_llm=bool(args.get("use_llm", False)),
                output_format=str(args.get("output_format", "json")),
                include_report=bool(args.get("include_report", True)),
                allow_local=allow_local,
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(payload)}], "structuredContent": payload},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": f"error: {exc}"}], "isError": True},
            }
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def run_stdio_server() -> None:
    """Serve MCP over stdio using stdlib JSON-RPC 2.0 (works without optional mcp extra)."""
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_jsonrpc_message(msg, allow_local=True)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


def run_http_server(host: str = "127.0.0.1", port: int = 8000) -> None:
    """Serve MCP JSON-RPC requests on a loopback-only HTTP interface."""
    bind_host = _validate_host_loopback(host)

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            if self.path not in {"/", "/mcp"}:
                self.send_response(404)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length > 1024 * 1024:
                self.send_response(413)
                self.end_headers()
                return
            try:
                msg = json.loads(self.rfile.read(length).decode("utf-8"))
                resp = handle_jsonrpc_message(msg, allow_local=False)
            except Exception as exc:
                resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            body = json.dumps(resp or {}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = HTTPServer((bind_host, port), Handler)
    try:
        server.serve_forever()
    finally:
        server.server_close()
