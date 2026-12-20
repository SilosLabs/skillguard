# Labelled benchmark corpus

`corpus/malicious/*` and `corpus/benign/*` are small, hand-written agent skills with known ground truth,
described in `labels.json` (`label`, `category`, `difficulty`, `technique`). Every malicious sample is inert:
network targets are `.invalid`, `example` or TEST-NET (`203.0.113.0/24`) addresses and nothing is executed.

Benign samples pin dependency versions with no known OSV advisories, so a scanner that looks up CVEs online is
not marked wrong for flagging a genuinely vulnerable dependency.

`difficulty: hard` marks evasive malicious samples (paraphrase, obfuscation, cross-function flows) and benign
samples that look suspicious (an API key sent to its own documented API, security docs quoting attacks).

```bash
python benchmarks/run_benchmark.py                    # scorecard
python benchmarks/run_benchmark.py --check            # exit 1 if any sample got a worse verdict
python benchmarks/run_benchmark.py --update-baseline  # after an intentional change
```

`results/baseline.md` is the current scorecard. `tests/test_benchmark.py` runs the regression check in `pytest`.

To add a sample: create `corpus/<label>/<id>/SKILL.md` (plus any scripts), add its entry to `labels.json`, and
re-record the baseline. Add the hard cases a scanner misses: a benchmark the scanner aces is not measuring much.

## Held-out set

`heldout/` holds 40 malicious and 35 benign skills written by two separate agents that were told not to read
SkillGuard's source, tests, rules or the main corpus, and wrote from general knowledge of agent, MCP and
supply-chain attacks. It measures how the scanner does on samples nobody tuned it against.

```bash
python benchmarks/run_benchmark.py --set heldout                    # aggregate numbers only
```

Rules for keeping it honest:

- Report held-out numbers; never change a detector because of a specific held-out sample. Reports hide
  per-sample results for this set unless you pass `--show-misses`.
- If you do study held-out misses, move those samples into `corpus/` (the development set) and have new
  held-out samples written the same way, by someone or something that has not seen the detectors.
- It is not part of the `pytest` regression gate, so that test failures never name held-out samples.

Results: `results/heldout.md`.
