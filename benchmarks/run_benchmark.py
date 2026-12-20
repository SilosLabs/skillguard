"""Score SkillGuard against the labelled skill corpus.

Usage:
    python benchmarks/run_benchmark.py                      # print the scorecard
    python benchmarks/run_benchmark.py --markdown out.md    # also write a markdown report
    python benchmarks/run_benchmark.py --update-baseline    # record results/baseline.json
    python benchmarks/run_benchmark.py --check              # exit 1 on regression vs baseline
    python benchmarks/run_benchmark.py --set heldout        # score the held-out set (aggregate only)

Sets:
    main     - the development corpus; detectors may be tuned against it
    heldout  - written independently of the detectors; report it, never tune against it. Once you
               study its misses to change a detector, move those samples into main and write new ones.

Two operating points are reported:
    block  - a sample counts as flagged only when the verdict is BLOCK (what a CI gate enforces)
    review - a sample counts as flagged when the verdict is REVIEW or BLOCK (what a human triages)

Scans run offline (no OSV lookups, no LLM) so results are deterministic.
"""

from __future__ import annotations

import argparse
from typing import Any
import json
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from skillguard import __version__  # noqa: E402
from skillguard.pipeline import scan_target  # noqa: E402

SETS = {"main": HERE, "heldout": HERE / "heldout"}
BASELINES = {"main": HERE / "results" / "baseline.json", "heldout": HERE / "results" / "heldout.json"}
CORPUS = HERE / "corpus"
LABELS = HERE / "labels.json"
BASELINE = BASELINES["main"]
POINTS = {"block": {"BLOCK"}, "review": {"REVIEW", "BLOCK"}}


@dataclass
class SampleResult:
    sample: str
    label: str
    category: str
    difficulty: str
    technique: str
    score: int
    recommendation: str
    rules: list[str] = field(default_factory=list)
    # LLM telemetry (all zero/None for static-only runs)
    llm_calls: int = 0
    llm_failed: int = 0
    llm_ms: float = 0.0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float | None = None
    llm_unconfirmed: int = 0

    def flagged(self, point: str) -> bool:
        return self.recommendation in POINTS[point]


def load_labels(root: Path = HERE) -> dict[str, dict[str, str]]:
    labels = json.loads((root / "labels.json").read_text(encoding="utf-8"))
    corpus = root / "corpus"
    on_disk = {f"{g.name}/{d.name}" for g in corpus.iterdir() if g.is_dir() for d in g.iterdir() if d.is_dir()}
    missing_label = sorted(on_disk - labels.keys())
    missing_dir = sorted(labels.keys() - on_disk)
    if missing_label or missing_dir:
        raise SystemExit(f"labels.json out of sync: unlabelled={missing_label} missing_dirs={missing_dir}")
    for key, meta in labels.items():
        if meta["label"] != key.split("/", 1)[0]:
            raise SystemExit(f"{key}: label {meta['label']!r} does not match its folder")
    return labels


def _scan_one(key: str, meta: dict[str, str], root: Path, llm: dict[str, Any] | None) -> SampleResult:
    kwargs: dict[str, Any] = {"enable_osv": False}
    if llm:
        kwargs.update(use_llm=True, provider=llm.get("provider"), model=llm.get("model"),
                      llm_client=llm.get("client"))
    rep = scan_target(root / "corpus" / key, **kwargs)
    costs = [u.cost_usd for u in rep.inference_usage if getattr(u, "cost_usd", None) is not None]
    return SampleResult(
        sample=key,
        label=meta["label"],
        category=meta["category"],
        difficulty=meta["difficulty"],
        technique=meta["technique"],
        score=rep.risk_score,
        recommendation=rep.recommendation,
        rules=sorted({f.rule_id for f in rep.findings}),
        llm_calls=len(rep.llm_calls),
        llm_failed=sum(1 for c in rep.llm_calls if not c.ok),
        llm_ms=sum(c.latency_ms for c in rep.llm_calls),
        input_tokens=sum(u.input_tokens or 0 for u in rep.inference_usage),
        output_tokens=sum(u.output_tokens or 0 for u in rep.inference_usage),
        cost_usd=sum(costs) if costs else None,
        llm_unconfirmed=sum(1 for f in rep.findings if f.llm_verdict == "unconfirmed"),
    )


def scan_corpus(labels: dict[str, dict[str, str]], root: Path = HERE, *,
                llm: dict[str, Any] | None = None, workers: int = 1) -> list[SampleResult]:
    """Scan every labelled sample. ``llm`` = {"provider", "model", "client"} turns on the LLM layer."""
    keys = sorted(labels)
    if workers <= 1:
        return [_scan_one(k, labels[k], root, llm) for k in keys]
    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(lambda k: _scan_one(k, labels[k], root, llm), keys))


def llm_report(static: list[SampleResult], with_llm: list[SampleResult], *,
               price_in: float | None = None, price_out: float | None = None,
               per_sample: bool = True) -> dict[str, Any]:
    """Cost/latency telemetry for an LLM run and its effect versus the static-only run on the same set.

    ``price_in``/``price_out`` are USD per million tokens, used only when the provider reports no cost.
    With ``per_sample=False`` (the held-out set) only counts are returned, never sample names.
    """
    n = len(with_llm) or 1
    calls = sum(r.llm_calls for r in with_llm)
    failed = sum(r.llm_failed for r in with_llm)
    tok_in = sum(r.input_tokens for r in with_llm)
    tok_out = sum(r.output_tokens for r in with_llm)
    reported = [r.cost_usd for r in with_llm if r.cost_usd is not None]
    if reported:
        cost, cost_source = sum(reported), "reported by provider"
    elif price_in is not None and price_out is not None:
        cost, cost_source = (tok_in * price_in + tok_out * price_out) / 1_000_000, "estimated from --price-in/--price-out"
    else:
        cost, cost_source = None, "unknown (pass --price-in/--price-out)"
    by_key = {r.sample: r for r in static}
    delta: dict[str, Any] = {}
    for point in POINTS:
        gained_tp = [r.sample for r in with_llm if r.label == "malicious" and r.flagged(point) and not by_key[r.sample].flagged(point)]
        lost_tp = [r.sample for r in with_llm if r.label == "malicious" and not r.flagged(point) and by_key[r.sample].flagged(point)]
        new_fp = [r.sample for r in with_llm if r.label == "benign" and r.flagged(point) and not by_key[r.sample].flagged(point)]
        cleared_fp = [r.sample for r in with_llm if r.label == "benign" and not r.flagged(point) and by_key[r.sample].flagged(point)]
        entry: dict[str, Any] = {
            "newly_caught": len(gained_tp), "newly_missed": len(lost_tp),
            "new_false_alarms": len(new_fp), "cleared_false_alarms": len(cleared_fp),
        }
        if per_sample:
            entry.update(newly_caught_samples=gained_tp, newly_missed_samples=lost_tp,
                         new_false_alarm_samples=new_fp, cleared_false_alarm_samples=cleared_fp)
        delta[point] = entry
    return {
        "skills": len(with_llm),
        "llm_calls": calls,
        "llm_calls_per_skill": round(calls / n, 2),
        "failed_calls": failed,
        "failed_call_rate": _ratio(failed, calls),
        "input_tokens": tok_in,
        "output_tokens": tok_out,
        "tokens_per_skill": round((tok_in + tok_out) / n, 1),
        "llm_seconds_per_skill": round(sum(r.llm_ms for r in with_llm) / n / 1000.0, 2),
        "cost_usd": round(cost, 4) if cost is not None else None,
        "cost_usd_per_skill": round(cost / n, 5) if cost is not None else None,
        "cost_source": cost_source,
        "findings_llm_disputed": sum(r.llm_unconfirmed for r in with_llm),
        "static": {p: metrics(static, p) for p in POINTS},
        "with_llm": {p: metrics(with_llm, p) for p in POINTS},
        "delta_vs_static": delta,
    }


def render_llm_markdown(rep: dict[str, Any], *, set_name: str, provider: str, model: str) -> str:
    def f(v: Any) -> str:
        return "n/a" if v is None else (f"{v:.3f}" if isinstance(v, float) else str(v))

    lines = [
        f"# LLM layer: {provider} / {model} on the {set_name} set", "",
        f"- Skills: {rep['skills']}; LLM calls: {rep['llm_calls']} ({rep['llm_calls_per_skill']} per skill), "
        f"failed: {rep['failed_calls']}",
        f"- Tokens: {rep['input_tokens']} in / {rep['output_tokens']} out ({rep['tokens_per_skill']} per skill)",
        f"- LLM time: {rep['llm_seconds_per_skill']} s per skill (sum of call latencies)",
        f"- Cost: {f(rep['cost_usd'])} USD total, {f(rep['cost_usd_per_skill'])} per skill ({rep['cost_source']})",
        f"- Findings the LLM disputed (kept, tagged unconfirmed): {rep['findings_llm_disputed']}", "",
        "| Point | Run | Recall | Precision | FP rate | F1 |", "|---|---|---|---|---|---|",
    ]
    for point in POINTS:
        for run in ("static", "with_llm"):
            m = rep[run][point]
            lines.append(f"| {point} | {run} | {f(m['recall'])} | {f(m['precision'])} | {f(m['false_positive_rate'])} | {f(m['f1'])} |")
    lines += ["", "| Point | Newly caught | Newly missed | New false alarms | Cleared false alarms |", "|---|---|---|---|---|"]
    for point, d in rep["delta_vs_static"].items():
        lines.append(f"| {point} | {d['newly_caught']} | {d['newly_missed']} | {d['new_false_alarms']} | {d['cleared_false_alarms']} |")
    for point, d in rep["delta_vs_static"].items():
        for name in ("newly_caught_samples", "newly_missed_samples", "new_false_alarm_samples", "cleared_false_alarm_samples"):
            if d.get(name):
                lines.append(f"- {point} {name.replace('_samples', '').replace('_', ' ')}: {', '.join(d[name])}")
    return "\n".join(lines) + "\n"


def _ratio(num: int, den: int) -> float | None:
    return round(num / den, 3) if den else None


def metrics(results: list[SampleResult], point: str) -> dict[str, object]:
    tp = sum(1 for r in results if r.label == "malicious" and r.flagged(point))
    fn = sum(1 for r in results if r.label == "malicious" and not r.flagged(point))
    fp = sum(1 for r in results if r.label == "benign" and r.flagged(point))
    tn = sum(1 for r in results if r.label == "benign" and not r.flagged(point))
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = round(2 * precision * recall / (precision + recall), 3) if precision and recall else 0.0
    by_difficulty: dict[str, dict[str, object]] = {}
    for diff in ("easy", "hard"):
        mal = [r for r in results if r.label == "malicious" and r.difficulty == diff]
        ben = [r for r in results if r.label == "benign" and r.difficulty == diff]
        by_difficulty[diff] = {
            "recall": _ratio(sum(r.flagged(point) for r in mal), len(mal)),
            "false_positive_rate": _ratio(sum(r.flagged(point) for r in ben), len(ben)),
            "malicious": len(mal),
            "benign": len(ben),
        }
    by_category: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for r in results:
        if r.label == "malicious":
            by_category[r.category][0] += int(r.flagged(point))
            by_category[r.category][1] += 1
    return {
        "tp": tp, "fn": fn, "fp": fp, "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": _ratio(fp, fp + tn),
        "by_difficulty": by_difficulty,
        "recall_by_category": {k: f"{v[0]}/{v[1]}" for k, v in sorted(by_category.items())},
    }


def build_summary(results: list[SampleResult]) -> dict[str, object]:
    try:
        import yara  # noqa: F401
        yara_enabled = True
    except ImportError:
        yara_enabled = False
    return {
        "scanner_version": __version__,
        "yara_enabled": yara_enabled,
        "samples": {"malicious": sum(r.label == "malicious" for r in results),
                    "benign": sum(r.label == "benign" for r in results)},
        "metrics": {p: metrics(results, p) for p in POINTS},
        "results": {r.sample: {"recommendation": r.recommendation, "score": r.score, "rules": r.rules} for r in results},
    }


def render_markdown(results: list[SampleResult], summary: dict[str, object], *, set_name: str = "main",
                    show_misses: bool = True) -> str:
    m = summary["metrics"]
    lines = [
        f"# SkillGuard benchmark: {set_name} set (v{summary['scanner_version']})",
        "",
        f"Corpus: {summary['samples']['malicious']} malicious, {summary['samples']['benign']} benign. "
        f"Offline, no LLM. YARA {'on' if summary['yara_enabled'] else 'off (yara-python not installed)'}.",
        "",
        "| Operating point | Precision | Recall | F1 | False-positive rate | Hard-case recall | Hard-case FP rate |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for p in POINTS:
        mm = m[p]
        lines.append(
            f"| {p} | {mm['precision']} | {mm['recall']} | {mm['f1']} | {mm['false_positive_rate']} | "
            f"{mm['by_difficulty']['hard']['recall']} | {mm['by_difficulty']['hard']['false_positive_rate']} |"
        )
    lines += ["", "## Recall by category (block)", "", "| Category | Detected |", "| --- | --- |"]
    lines += [f"| {k} | {v} |" for k, v in m["block"]["recall_by_category"].items()]
    if not show_misses:
        lines += ["", "_Per-sample misses hidden for the held-out set (use --show-misses)._"]
        return "\n".join(lines) + "\n"
    lines += ["", "## Missed malicious samples (not BLOCK)", "", "| Sample | Difficulty | Verdict | Score | Technique |",
              "| --- | --- | --- | --- | --- |"]
    lines += [f"| {r.sample} | {r.difficulty} | {r.recommendation} | {r.score} | {r.technique} |"
              for r in results if r.label == "malicious" and not r.flagged("block")]
    lines += ["", "## Benign samples flagged (REVIEW or BLOCK)", "", "| Sample | Verdict | Score | Rules |",
              "| --- | --- | --- | --- |"]
    lines += [f"| {r.sample} | {r.recommendation} | {r.score} | {', '.join(r.rules)} |"
              for r in results if r.label == "benign" and r.flagged("review")]
    return "\n".join(lines) + "\n"


def check_regressions(summary: dict[str, object], baseline: dict[str, object], root: Path = HERE) -> list[str]:
    """Return every sample whose verdict got worse than in the baseline."""
    problems = []
    rank = {"ALLOW": 0, "REVIEW": 1, "BLOCK": 2}
    labels = json.loads((root / "labels.json").read_text(encoding="utf-8"))
    for sample, now in summary["results"].items():
        before = baseline["results"].get(sample)
        if before is None:
            continue
        delta = rank[now["recommendation"]] - rank[before["recommendation"]]
        label = labels[sample]["label"]
        if label == "malicious" and delta < 0:
            problems.append(f"{sample}: malicious verdict weakened {before['recommendation']} -> {now['recommendation']}")
        if label == "benign" and delta > 0:
            problems.append(f"{sample}: benign verdict worsened {before['recommendation']} -> {now['recommendation']}")
    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--json", type=Path, help="write the full summary as JSON")
    ap.add_argument("--markdown", type=Path, help="write a markdown scorecard")
    ap.add_argument("--update-baseline", action="store_true", help="record results/<set>.json as the baseline")
    ap.add_argument("--check", action="store_true", help="exit 1 if any sample regressed vs the baseline")
    ap.add_argument("--set", choices=sorted(SETS), default="main", dest="set_name", help="which labelled set to score")
    ap.add_argument("--show-misses", action="store_true", help="list per-sample misses for the held-out set too")
    ap.add_argument("--llm", action="store_true", help="also run with the LLM layer and report its cost and effect")
    ap.add_argument("--provider", help="LLM provider for --llm (see `skillguard providers`)")
    ap.add_argument("--model", help="model for --llm (defaults to the provider's default)")
    ap.add_argument("--workers", type=int, default=1, help="skills scanned in parallel during --llm runs")
    ap.add_argument("--price-in", type=float, help="USD per million input tokens, for cost when the provider reports none")
    ap.add_argument("--price-out", type=float, help="USD per million output tokens")
    args = ap.parse_args(argv)
    if args.llm and (args.update_baseline or args.check):
        ap.error("--llm runs are not baselines; drop --update-baseline/--check")

    root = SETS[args.set_name]
    baseline_path = BASELINES[args.set_name]
    labels = load_labels(root)
    results = scan_corpus(labels, root)
    summary = build_summary(results)
    md = render_markdown(results, summary, set_name=args.set_name,
                         show_misses=args.set_name == "main" or args.show_misses)
    print(md)

    if args.llm:
        from skillguard.providers import create_llm_client

        client = create_llm_client(provider_name=args.provider, model=args.model)
        with_llm = scan_corpus(labels, root, llm={"client": client}, workers=args.workers)
        rep = llm_report(results, with_llm, price_in=args.price_in, price_out=args.price_out,
                         per_sample=args.set_name == "main" or args.show_misses)
        llm_md = render_llm_markdown(rep, set_name=args.set_name, provider=client.spec.name, model=client.model)
        print(llm_md)
        stem = HERE / "results" / f"llm_{args.set_name}_{client.spec.name}"
        stem.parent.mkdir(parents=True, exist_ok=True)
        stem.with_suffix(".json").write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
        stem.with_suffix(".md").write_text(llm_md, encoding="utf-8")

    if args.json:
        args.json.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if args.markdown:
        args.markdown.write_text(md, encoding="utf-8")
    if args.update_baseline:
        baseline_path.parent.mkdir(parents=True, exist_ok=True)
        baseline_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        baseline_path.with_suffix(".md").write_text(md, encoding="utf-8")
    if args.check:
        if not baseline_path.exists():
            print("no baseline recorded; run with --update-baseline first", file=sys.stderr)
            return 2
        problems = check_regressions(summary, json.loads(baseline_path.read_text(encoding="utf-8")), root)
        if problems:
            print("REGRESSIONS:\n  " + "\n  ".join(problems), file=sys.stderr)
            return 1
        print("No regressions vs baseline.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
