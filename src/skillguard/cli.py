"""Command-line interface for SkillGuard."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from skillguard import __version__
from skillguard.loader import load_target
from skillguard.mcp_server import run_http_server, run_stdio_server
from skillguard.models import LimitExceededError
from skillguard.pipeline import scan_collection, scan_target
from skillguard.providers import ProviderError, list_providers
from skillguard.registry import scan_mcp_registry
from skillguard.reporters import render_json, render_markdown, render_sarif, render_terminal
from skillguard.scoring import BLOCK_SCORE
from skillguard.suppression import build_baseline_dict, save_baseline


def _write_or_print(rendered: str, output: Path | None) -> int:
    if output is None:
        sys.stdout.write(rendered)
        return 0
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
        return 0
    except OSError as exc:
        print(f"error: failed to write report to {output}: {exc}", file=sys.stderr)
        return 2


def _render_report(report, fmt: str, no_color: bool) -> str:
    if fmt == "json":
        return render_json(report)
    if fmt == "markdown":
        return render_markdown(report)
    if fmt == "sarif":
        return render_sarif(report)
    return render_terminal(report, color=False if no_color else None)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skillguard",
        description="Independent security scanner for AI agent skills, MCP bundles, and registry snapshots.",
    )
    parser.add_argument("--version", action="version", version=f"skillguard {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    # scan
    sp = subparsers.add_parser("scan", help="Scan a directory, file, zip, Git repo, URL, or MCP registry.")
    sp.add_argument("target", help="Local path, .zip, Git URL, HTTP(S) URL, or MCP registry capture/server.")
    sp.add_argument("-f", "--format", choices=("terminal", "markdown", "json", "sarif"), default="terminal")
    sp.add_argument("-o", "--output", type=Path, default=None)
    sp.add_argument("--yara-dir", type=Path, default=None)
    sp.add_argument("--exclude", action="append", default=[])
    sp.add_argument("--recursive", action="store_true")
    sp.add_argument("--max-skills", type=int, default=32)
    sp.add_argument("--mcp-registry", action="store_true")
    sp.add_argument("--mcp-registry-compare", type=Path, default=None)
    sp.add_argument("--previous-snapshot", type=Path, default=None)
    sp.add_argument("--baseline", type=Path, default=None)
    sp.add_argument("--show-suppressed", action="store_true")
    sp.add_argument("--no-osv", action="store_true", help="Disable live OSV.dev CVE lookups.")
    sp.add_argument("--transitive", action="store_true", help="Follow referenced Git/zip skill URLs.")
    sp.add_argument("--transitive-depth", type=int, default=1)
    sp.add_argument("--transitive-allow-prefix", action="append", default=[])
    sp.add_argument("--transitive-deny-prefix", action="append", default=[])
    sp.add_argument("--llm", action="store_true")
    sp.add_argument("--no-llm", action="store_true")
    sp.add_argument("--provider", default=None)
    sp.add_argument("--model", default=None)
    sp.add_argument(
        "--fail-above",
        type=int,
        default=BLOCK_SCORE - 1,
        help="Exit with 1 when the risk score is above this (default: %(default)s, which fails every BLOCK).",
    )
    sp.add_argument("--fail-on-incomplete", action="store_true")
    sp.add_argument("--no-color", action="store_true")

    # batch
    bp = subparsers.add_parser("batch", help="Scan a collection of child skill directories in parallel.")
    bp.add_argument("target", help="Collection root directory.")
    bp.add_argument("--workers", type=int, default=8)
    bp.add_argument("--max-skills", type=int, default=200)
    bp.add_argument("-f", "--format", choices=("terminal", "markdown", "json", "sarif"), default="terminal")
    bp.add_argument("-o", "--output", type=Path, default=None)
    bp.add_argument("--no-osv", action="store_true")
    bp.add_argument("--llm", action="store_true")
    bp.add_argument("--provider", default=None)
    bp.add_argument("--model", default=None)
    bp.add_argument(
        "--fail-above",
        type=int,
        default=BLOCK_SCORE - 1,
        help="Exit with 1 when the risk score is above this (default: %(default)s, which fails every BLOCK).",
    )
    bp.add_argument("--no-color", action="store_true")

    # baseline
    blp = subparsers.add_parser("baseline", help="Generate a baseline suppression file for current findings.")
    blp.add_argument("target", help="Skill directory, file, or .zip archive.")
    blp.add_argument("-o", "--output", type=Path, default=Path(".skillguard-baseline.yaml"))
    blp.add_argument("--reason", default="accepted baseline finding")
    blp.add_argument("--no-osv", action="store_true")

    # mcp server
    mp = subparsers.add_parser("mcp", help="Run SkillGuard as an MCP server (stdio or loopback HTTP).")
    mp.add_argument("--transport", choices=("stdio", "http"), default="stdio")
    mp.add_argument("--host", default="127.0.0.1")
    mp.add_argument("--port", type=int, default=8000)

    # providers
    subparsers.add_parser("providers", help="List supported LLM providers.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "providers":
        for name in list_providers():
            sys.stdout.write(f"{name}\n")
        return 0

    if args.command == "mcp":
        try:
            if args.transport == "stdio":
                run_stdio_server()
            else:
                run_http_server(host=args.host, port=args.port)
            return 0
        except (ValueError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    if args.command == "baseline":
        try:
            out_abs = args.output.expanduser().resolve()
            ctx = load_target(args.target, skip_exact_paths={out_abs})
            rep = scan_target(args.target, skip_exact_paths={out_abs}, enable_osv=not args.no_osv)
            data = build_baseline_dict(rep.findings, local_file_cache=ctx.local_file_cache, reason=args.reason)
            saved = save_baseline(data, out_abs)
            sys.stdout.write(f"Wrote baseline with {len(data['fingerprints'])} fingerprint(s) to {saved}\n")
            return 0
        except (FileNotFoundError, LimitExceededError, ValueError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    if args.command == "batch":
        try:
            report = scan_collection(
                args.target,
                max_skills=args.max_skills,
                enable_osv=not args.no_osv,
                use_llm=bool(args.llm),
                provider=args.provider,
                model=args.model,
                parallel_skills=max(1, args.workers),
            )
        except (FileNotFoundError, LimitExceededError, ProviderError, ValueError, RuntimeError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if _write_or_print(_render_report(report, args.format, args.no_color), args.output) != 0:
            return 2
        return 1 if report.risk_score > args.fail_above else 0

    if args.command == "scan":
        if args.mcp_registry_compare and not args.mcp_registry:
            print("error: --mcp-registry-compare requires --mcp-registry", file=sys.stderr)
            return 2
        if args.mcp_registry and (args.recursive or args.exclude or args.transitive):
            print("error: --mcp-registry cannot be combined with --recursive, --exclude, or --transitive", file=sys.stderr)
            return 2
        if args.recursive and args.exclude:
            print("error: --exclude cannot be combined with --recursive", file=sys.stderr)
            return 2

        use_llm = bool(args.llm and not args.no_llm)
        try:
            if args.mcp_registry:
                report = scan_mcp_registry(
                    args.target, compare_path=args.mcp_registry_compare, scanner_version=__version__
                )
            elif args.recursive:
                report = scan_collection(
                    args.target,
                    max_skills=args.max_skills,
                    extra_yara_dir=args.yara_dir,
                    enable_osv=not args.no_osv,
                    use_llm=use_llm,
                    provider=args.provider,
                    model=args.model,
                )
            else:
                report = scan_target(
                    args.target,
                    extra_yara_dir=args.yara_dir,
                    exclude_patterns=args.exclude,
                    previous_snapshot_path=args.previous_snapshot,
                    baseline_path=args.baseline,
                    show_suppressed=args.show_suppressed,
                    enable_osv=not args.no_osv,
                    transitive=args.transitive,
                    transitive_depth=args.transitive_depth,
                    transitive_allow_prefixes=args.transitive_allow_prefix,
                    transitive_deny_prefixes=args.transitive_deny_prefix,
                    use_llm=use_llm,
                    provider=args.provider,
                    model=args.model,
                )
        except (FileNotFoundError, LimitExceededError, ProviderError, ValueError, RuntimeError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        if _write_or_print(_render_report(report, args.format, args.no_color), args.output) != 0:
            return 2
        if args.fail_on_incomplete and report.completeness != "complete":
            return 1
        return 1 if report.risk_score > args.fail_above else 0

    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
