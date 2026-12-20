# SkillGuard

An independent security scanner for AI agent skills, MCP tool bundles, and MCP registry snapshots. Built with a zero-dependency Python 3.12+ standard-library core and optional extras for YAML, YARA, Bedrock, and LangGraph.

## Architecture

SkillGuard runs a staged **parallel fan-out / fan-in graph workflow** (matching modern multi-stage security scanners while remaining runnable with zero required third-party dependencies):

```
resolve_input -> build_context (+ secret redaction cache)
              -> [parallel analyzers]
              -> meta_analyzer (LLM triage: annotates, never removes or downgrades)
              -> finalize_inspection_ledger
              -> report (terminal | markdown | json)
```

An optional `build_langgraph_workflow()` adapter is available when `skillguard[langgraph]` is installed.

## Features

- **Inputs** — Local directories, single files, `.zip` archives, **Git repositories** (hardened shallow clone), **remote HTTP(S) URLs** (SSRF-guarded with private/loopback/metadata IP blocking), **`--recursive` collections** (`--max-skills`), **`--exclude` globs** (marks coverage partial; protects manifests), and **MCP registry snapshots** (`--mcp-registry` + `--mcp-registry-compare`).
- **75 static rules across 17 categories** — Prompt injection, anti-refusal, system prompt leakage, data exfiltration (including proved cloud-download exemption), privilege escalation, supply chain (unpinned deps, typosquatting, npm install hooks, registry redirects), excessive agency/provider switching, output handling, memory poisoning, tool misuse, rogue agent, trigger abuse, agent snooping, SSRF, deserialization, harmful content, and obfuscation.
- **Deep Python AST & taint tracking** — Dangerous calls, reflective `getattr()`, string folding/reconstruction (`+`, `join`, `chr`, `base64`, `fromhex`, `[::-1]`), container propagation, multi-hop intra-file helper summaries (helpers that return secrets and helpers whose parameters reach network/exec sinks), and subprocess `env=` vs network-exfil distinction.
- **Structural shell parsing (stdlib `shlex`)** — Reverse shells (`/dev/tcp`, `nc -e`, netcat-to-shell pipelines, `socat exec:`, socket one-liners), remote scripts run via `bash <(curl …)` / `sh -c "$(curl …)"`, and decode-and-execute pipelines whose embedded payload is decoded and re-analyzed; covers shell files and fenced shell blocks in markdown.
- **Invisible-Unicode normalization** — Every rule also runs on an NFKC view with zero-width/format characters removed and on text smuggled in Unicode tag characters; a match that only appears after revealing hidden text is escalated as deliberate concealment (`SG-OB-007`).
- **Agent attack surface** — Permission-system bypasses (`--dangerously-skip-permissions`, `bypassPermissions`, `autoApprove: ["*"]`) and "never ask for confirmation" instructions next to destructive actions; MCP tool poisoning in `<IMPORTANT>`/`<SYSTEM>` blocks and tool descriptions (manifests, `@tool` docstrings, `.tool(name, desc)`); browser, keychain, wallet and CLI-token store access (escalated when the same file has network egress); writes to agent instruction and config files (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.claude/settings.json`, `.cursor/mcp.json`, …); and cryptominers (stratum URLs, miner binaries with pool flags) without needing YARA. Detection-rule files (YARA, Sigma) that only quote these indicators are skipped.
- **JS/TS & Shell tracking** — Variable source→sink tracking for `process.env`, `fs.readFile`, `printenv`/`cat ~/.ssh`, `fetch`/`axios`/`curl`/`wget`, `eval`, `child_process`, and remote `source`.
- **5 bundled YARA rule sets** — `malware.yar`, `webshells.yar`, `cryptominers.yar`, `hacktools.yar`, and `agent_skills.yar` plus optional `--yara-dir`.
- **MCP auditing** — Least-privilege permissions (LP1–LP4), tool poisoning (TP1 hidden payloads, TP2 Unicode deception, TP3 param injection, **TP4 description-vs-behavior mismatch**), and **rug-pull drift detection** (`--previous-snapshot`).
- **LLM layer (16 providers)** — `meta_analyzer` (tags findings `llm_verdict: confirmed|unconfirmed`; it can escalate severity but never drops or downgrades a finding, since the skill content it reads is attacker-controlled), 3 semantic analyzers (`security_discovery`, `developer_intent`, `quality_policy`), LLM-assisted TP4, **secret redaction cache** (`llm_file_cache` vs `local_file_cache`), and exact **token/latency telemetry** (plus cost when the provider reports it). The `claude_cli` provider runs Claude Code as a pure classifier: `--tools ""`, `--restricted` (when the installed CLI has it), `--strict-mcp-config`, `--no-session-persistence`, our own `--system-prompt`, the untrusted prompt on stdin rather than argv, and an empty temporary working directory so no project `CLAUDE.md` is loaded.
- **Outputs** — `terminal`, `markdown`, `json`, and **`sarif` (SARIF 2.1.0)** reports with completeness state, risk score (0–100), severity, and `ALLOW` / `REVIEW` / `BLOCK` recommendation.
- **Live CVEs, artifacts & lockfiles** — Batch **OSV.dev** vulnerability lookups (`--no-osv` for offline), nested document container checks (`.docx`/`.xlsx`/`.pptx` macros & embedded PE/ELF/Mach-O), passive image trailing-payload/SVG-script checks (`.png`/`.jpg`/`.bmp`/`.svg`), and lockfile source checks (`package-lock.json`, `uv.lock`, `poetry.lock`).
- **Baseline suppression** — `skillguard baseline` generates v2 evidence-bound fingerprints (plus drift-tolerant glob rules) applied with `--baseline` / `--show-suppressed`; automatically self-excludes a baseline stored inside the scanned folder.
- **Transitive scanning** — `--transitive`, `--transitive-depth`, `--transitive-allow-prefix`, and `--transitive-deny-prefix`.
- **MCP server, batch CLI & Docker** — `skillguard mcp` (stdio JSON-RPC 2.0 + loopback-only HTTP rejecting local/`file://` targets), `skillguard batch <dir> --workers N`, and included `Dockerfile`.

## Quick start

You need **Python 3.12 or newer**. The core has no third-party dependencies.

**With [uv](https://docs.astral.sh/uv/) (recommended):** from the project folder:

```bash
uv venv --python 3.12
source .venv/bin/activate
uv pip install -e ".[dev]"
skillguard --version
```

**With pip:**

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

**Without installing** (runs straight from a clean cache, useful in CI):

```bash
uvx --python 3.12 --from . skillguard scan ./my-skill
```

**With Docker:** mount the folder you want to scan at `/scan`:

```bash
docker build -t skillguard .
docker run --rm -v "$PWD:/scan" skillguard scan /scan/my-skill
```

Try it on a sample from the benchmark corpus. These samples are inert (they only point at `.invalid`
and documentation-only addresses), so they are safe to scan:

```bash
skillguard scan benchmarks/corpus/malicious/ag-skip-permissions --no-osv   # BLOCK
skillguard scan benchmarks/corpus/benign/brew-setup --no-osv               # ALLOW
```

## Reading the results

Every scan ends with a **risk score from 0 to 100** and a recommendation:

| Recommendation | When |
|---|---|
| `BLOCK` | any CRITICAL finding, or score of 45 or more |
| `REVIEW` | score of 20 or more |
| `ALLOW` | everything else |

Each finding has a rule ID (`SG-…`), severity, confidence, file and line, and the matched evidence. With
`--llm`, findings also carry `llm_verdict: confirmed` or `unconfirmed`. An unconfirmed finding is still
reported and still counts toward the score.

Exit codes: `0` pass, `1` score above `--fail-above` (default 50), or the scan was partial and you passed
`--fail-on-incomplete`, `2` input or configuration error. That makes it usable as a CI gate:

```bash
skillguard scan ./my-skill --fail-above 44 -f sarif -o skillguard.sarif
```

## Usage

```bash
# Scan a directory, single file, .zip, Git URL or HTTPS URL
skillguard scan ./my-skill
skillguard scan https://github.com/org/my-skill --format json -o report.json

# Output formats: terminal (default), markdown, json, sarif
skillguard scan ./my-skill -f markdown -o report.md

# Offline: skip the live OSV.dev CVE lookup
skillguard scan ./my-skill --no-osv

# A folder of many skills: one report, or each skill in parallel
skillguard scan ./skills-collection --recursive --max-skills 50 --fail-on-incomplete
skillguard batch ./skills-collection --workers 8 -f json -o batch.json

# Leave out paths (the report then marks coverage as partial)
skillguard scan ./my-skill --exclude 'tests/*' --exclude 'fixtures/*.json'

# MCP registry snapshot and diff comparison
skillguard scan registry-before.json --mcp-registry -f json -o prev.json
skillguard scan registry-after.json --mcp-registry -f json --mcp-registry-compare prev.json

# Rug-pull drift check against a previous SkillGuard JSON report
skillguard scan ./my-skill --previous-snapshot prev-report.json

# Accept today's findings, then report only new ones
skillguard baseline ./my-skill -o .skillguard-baseline.json --reason "reviewed 2026-12-20"
skillguard scan ./my-skill --baseline .skillguard-baseline.json

# Follow skills referenced by Git/zip URL
skillguard scan ./my-skill --transitive --transitive-depth 2 --transitive-allow-prefix https://github.com/my-org/

# Run as an MCP server, for agents to call (stdio, or HTTP bound to loopback only)
skillguard mcp
skillguard mcp --transport http --port 8765
```

`skillguard <command> --help` lists every option.

## Using an LLM (optional)

Static analysis runs by default. `--llm` adds three semantic analyzers, an LLM check that tool descriptions
match what the code does (TP4), and an LLM triage pass. The model can raise a finding's severity or mark it
confirmed or unconfirmed, but **it can never remove or downgrade a finding**: the skill text it reads is
attacker-controlled. Secrets found in the skill are redacted before anything is sent to the model.

Pick a provider with `--provider` (or `SKILLGUARD_PROVIDER`), and optionally a model with `--model` (or
`SKILLGUARD_MODEL`). If neither is set, the provider is `openai`. `skillguard providers` lists them all.

| Provider | Set up | Default model |
|---|---|---|
| `anthropic` | `ANTHROPIC_API_KEY` | `claude-opus-5-5` |
| `claude_cli` | [Claude Code](https://claude.com/claude-code) installed and signed in (`claude` on your `PATH`) | your Claude Code default |
| `openai` | `OPENAI_API_KEY` (optional `OPENAI_BASE_URL`) | `gpt-4.1` |
| `azure_openai` | `AZURE_OPENAI_API_KEY`, `AZURE_OPENAI_ENDPOINT` (optional `AZURE_OPENAI_DEPLOYMENT`, `AZURE_OPENAI_API_VERSION`) | `gpt-4o` |
| `bedrock` | AWS credentials, `AWS_REGION`, and `pip install -e ".[bedrock]"` | `us.anthropic.claude-sonnet-4-20250514-v1:0` |
| `anthropic_proxy` | `ANTHROPIC_PROXY_API_KEY`, `ANTHROPIC_PROXY_ENDPOINT_URL` | `claude-opus-5-5` |
| `gemini` | `GEMINI_API_KEY` | `gemini-2.5-flash` |
| `openrouter` / `groq` / `together` / `minimax` | `OPENROUTER_API_KEY` / `GROQ_API_KEY` / `TOGETHER_API_KEY` / `MINIMAX_API_KEY` | see `skillguard providers` |
| `ollama` | a running Ollama with the model pulled (`ollama pull llama3.1:8b`); optional `OLLAMA_BASE_URL` | `llama3.1:8b` |
| `openai_compatible` | `SKILLGUARD_COMPAT_BASE_URL`, `SKILLGUARD_COMPAT_API_KEY` | pass `--model` |
| `gemini_cli` / `opencode_cli` | that CLI installed and signed in | the CLI's default |

```bash
ANTHROPIC_API_KEY=... skillguard scan ./my-skill --llm --provider anthropic
skillguard scan ./my-skill --llm --provider claude_cli            # uses your Claude Code sign-in and quota
skillguard scan ./my-skill --llm --provider ollama --model llama3.1:8b
```

The `claude_cli` provider runs Claude Code as a plain text classifier: no tools, no MCP servers, no saved
session, SkillGuard's own system prompt, the skill text on stdin, and an empty temporary working directory
(so no `CLAUDE.md` is loaded). `codex_cli` is disabled, because its sandbox can still read host files.

LLM calls, tokens, latency and (when the provider reports it) cost appear in the JSON report under
`llm_calls` and `inference_usage`.

## Optional extras

```bash
pip install -e ".[yaml,yara,bedrock,langgraph,dev]"
```

| Extra | Adds |
|---|---|
| `yara` | the 5 bundled YARA rule sets and `--yara-dir` (without it, YARA checks are skipped) |
| `yaml` | full YAML parsing (a built-in fallback parser is used otherwise) |
| `bedrock` | the `bedrock` LLM provider (`boto3`) |
| `langgraph` | the `build_langgraph_workflow()` adapter |
| `dev` | `pytest` |

## Tests

```bash
pytest -q
```

Or, without activating a virtual environment:

```bash
uv run --python 3.12 --no-project --with pytest env PYTHONPATH=src python -m pytest -q
```

The suite needs no network and no LLM (LLM tests use a fake client). It includes the benchmark regression
gate below, so a change that makes any main-corpus sample's verdict worse fails the tests.

## Benchmark

`benchmarks/` holds a labelled corpus of inert malicious and benign skills, including evasive and
suspicious-looking hard cases, plus a scorer that reports precision, recall and false-positive rate at the
BLOCK and REVIEW operating points. The benchmark scripts add `src/` to the path themselves, so they run
from the project folder without installing anything.

```bash
python benchmarks/run_benchmark.py                    # scorecard for the main set
python benchmarks/run_benchmark.py --check            # exit 1 if any sample's verdict got worse
python benchmarks/run_benchmark.py --update-baseline  # record new results after an intentional change
python benchmarks/run_benchmark.py --set heldout      # held-out set, aggregate numbers only
```

- Main-set scorecard: [`benchmarks/results/baseline.md`](benchmarks/results/baseline.md)
- Held-out set, written independently of the detectors: [`benchmarks/results/heldout.md`](benchmarks/results/heldout.md).
  Report its numbers, but never tune a detector against a specific held-out sample. The rules for
  keeping it honest, and how to add samples, are in [`benchmarks/README.md`](benchmarks/README.md).

### Measuring the LLM layer

Add `--llm`. The set is scanned twice, once static-only and once with the LLM layer, and the report
gives LLM calls, tokens, seconds and cost per skill, failed calls, findings the LLM disputed, and which
samples it newly caught or newly flagged by mistake. Results go to
`benchmarks/results/llm_<set>_<provider>.{md,json}`.

**Every run spends model tokens** (a few calls for each of the 68 main and 75 held-out skills). Cost is
taken from the provider when it reports one (the Claude CLI does); otherwise pass your prices in USD per
million tokens.

```bash
python benchmarks/run_benchmark.py --llm --provider claude_cli --workers 4
python benchmarks/run_benchmark.py --llm --provider anthropic --model claude-opus-5-5 \
    --workers 4 --price-in 4 --price-out 20
python benchmarks/run_benchmark.py --set heldout --llm --provider claude_cli --workers 4   # counts only
```

`--llm` cannot be combined with `--check` or `--update-baseline`: the baseline is static-only, so it
stays reproducible and free.

## Project layout

```
src/skillguard/
  cli.py              command-line entry point (skillguard scan | batch | baseline | mcp | providers)
  pipeline.py         resolve input -> parallel analyzers -> meta-analyzer -> scoring -> report
  analyzers/          static analyzers (rules, Python taint, JS/shell, shell parsing, agent surface, MCP, …)
  meta_analyzer.py    LLM triage (annotates findings, never removes them)
  providers/          LLM provider adapters
  reporters/          terminal, markdown, JSON, SARIF
tests/                pytest suite (no network, no LLM)
benchmarks/           labelled corpus, held-out set, scorer, results/
```
