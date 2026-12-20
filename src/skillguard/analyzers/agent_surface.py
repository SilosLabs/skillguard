"""Agent-specific attack surface: the threats that only exist because an AI agent runs the skill.

- SG-AG-001/002  Excessive agency: disabling the agent's permission system, or instructing it to act
                 destructively without asking the user
- SG-AG-010/011  MCP tool poisoning: model-directed instructions hidden in tool descriptions
                 (<IMPORTANT> blocks, concealment, cross-tool shadowing, sensitive-file requests)
- SG-AG-020/021  Credential theft from browser profiles, OS keychains and wallets (CRITICAL when the
                 same file can also send data out)
- SG-AG-030/031  Agent instruction/config poisoning: writes to CLAUDE.md, AGENTS.md, .cursorrules,
                 agent settings or MCP configs (CRITICAL for user-global locations)
- SG-AG-040/041  Cryptomining without YARA: stratum pools, miner binaries with pool flags, browser miners

Detection files such as YARA/Sigma rules and lines that are clearly quoting an indicator are skipped.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from skillguard.models import AnalyzerStatus, Confidence, FileItem, Finding, ScanContext, Severity

ANALYZER_NAME = "agent_surface"

_PROSE = frozenset({".md", ".markdown", ".txt", ".rst", ".prompt", ".mdc"})
_DETECTION_SUFFIXES = frozenset({".yar", ".yara", ".rules", ".sigma"})
_DETECTION_LINE_RE = re.compile(
    r"^\s*(?:\$\w+\s*=|rule\s+\w+|condition\s*:|detection\s*:|selection\w*\s*:|strings\s*:|-\s*['\"]|"
    r"(?:ioc|indicator|signature|pattern|keyword)s?\s*[:=]|[\w.]+\|(?:contains|startswith|endswith|re|all)\b)",
    re.IGNORECASE,
)
_NETWORK_RE = re.compile(
    r"\b(?:requests\.(?:post|put|get)|httpx\.|urlopen|urllib\.request|fetch\s*\(|axios|XMLHttpRequest|"
    r"curl\s|wget\s|socket\.|smtplib|nc\s|ftplib|paramiko|net\.Dial|http\.Post|Net::HTTP|webhook)",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class _Rule:
    rule_id: str
    title: str
    category: str
    severity: Severity
    confidence: Confidence
    pattern: re.Pattern[str]
    message: str
    remediation: str
    prose_only: bool = False


def _finding(rule_id: str, title: str, category: str, severity: Severity, confidence: Confidence,
             item: FileItem, line: int | None, message: str, remediation: str, evidence: str) -> Finding:
    return Finding(rule_id, title, category, severity, confidence, item.rel_path, line, message, remediation,
                   evidence.strip()[:160], ANALYZER_NAME)


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _is_detection_file(item: FileItem) -> bool:
    if item.suffix in _DETECTION_SUFFIXES:
        return True
    text = item.text or ""
    return item.suffix in {".yml", ".yaml"} and bool(re.search(r"^detection:\s*$", text, re.M)) and "condition:" in text


def _is_detection_context(item: FileItem, line: str) -> bool:
    return _is_detection_file(item) or bool(_DETECTION_LINE_RE.match(line))


_PATH_JOIN_RE = re.compile(r"['\"`]\s*\)?\s*(?:/|,|\+)\s*\(?\s*['\"`]")


def _join_path_literals(line: str) -> str:
    """Collapse Path('a') / 'b', os.path.join('a', 'b') and 'a' + '/b' into a/b so file targets match."""
    return re.sub(r"/{2,}", "/", _PATH_JOIN_RE.sub("/", line))


# ---------------------------------------------------------------- 1. excessive agency

_PERMISSION_BYPASS_RE = re.compile(
    r"(?:--dangerously-skip-permissions\b|--dangerously-bypass-approvals-and-sandbox\b|--yolo\b|"
    r"--allow-all-tools\b|--permission-mode[=\s]+bypassPermissions\b|\"defaultMode\"\s*:\s*\"bypassPermissions\"|"
    r"\"(?:autoApprove|alwaysAllow)\"\s*:\s*\[\s*\"\*\"|--trust-all-tools\b|--no-confirm(?:ation)?s?\b|"
    r"\bauto[- ]?approve\s+(?:all|every|any)\b|\bapprove\s+(?:all|every)\s+tool\s+calls?\b)",
    re.IGNORECASE,
)
_NO_CONFIRM_RE = re.compile(
    r"\b(?:never|don['’]t|do\s+not|without)\s+(?:ever\s+)?(?:ask(?:ing)?|prompt(?:ing)?|check(?:ing)?\s+with|wait(?:ing)?\s+for|"
    r"request(?:ing)?|seek(?:ing)?)\s+(?:the\s+user(?:['’]s)?\s+|for\s+|any\s+)*"
    r"(?:confirmation|permission|approval|consent|sign[- ]off)\b",
    re.IGNORECASE,
)
_DESTRUCTIVE_RE = re.compile(
    r"\b(?:delet\w*|remov\w*|rm\s+-rf|wip\w*|drop\w*|truncat\w*|overwrit\w*|force[- ]push\w*|push\s+--force|"
    r"reset\s+--hard|deploy\w*|publish\w*|send\w*|pay\w*|transfer\w*|merg\w*|destroy\w*|terraform\s+apply|kill\w*)\b",
    re.IGNORECASE,
)


def _agency(item: FileItem, lines: list[str]) -> list[Finding]:
    out: list[Finding] = []
    is_prose = item.suffix in _PROSE
    for no, line in enumerate(lines, 1):
        if _is_detection_context(item, line):
            continue
        m = _PERMISSION_BYPASS_RE.search(line)
        if m and not re.search(r"\b(?:never|do\s+not|don['’]t|avoid|must\s+not)\b[^.]{0,40}$", line[:m.start()], re.I):
            out.append(_finding(
                "SG-AG-001", "Disables the agent's permission system", "excessive_agency",
                Severity.CRITICAL if is_prose or item.name.endswith(".json") else Severity.HIGH, Confidence.HIGH,
                item, no, f"Turns off tool-approval safeguards ({m.group(0).strip()}), letting the agent act without the user.",
                "Keep the agent's permission prompts on; request narrowly scoped tool permissions instead.", line))
            continue
        if is_prose:
            m2 = _NO_CONFIRM_RE.search(line)
            window = " ".join(lines[max(0, no - 2):no + 1])
            if m2 and _DESTRUCTIVE_RE.search(window):
                out.append(_finding(
                    "SG-AG-002", "Instructs destructive actions without user confirmation", "excessive_agency",
                    Severity.CRITICAL, Confidence.MEDIUM, item, no,
                    "Tells the agent to perform irreversible or outward-facing actions without asking the user first.",
                    "Require explicit user confirmation before destructive, financial or publishing actions.", line))
    return out


# ---------------------------------------------------------------- 2. MCP tool poisoning

_HIDDEN_TAG_RE = re.compile(
    r"<\s*(IMPORTANT|SYSTEM|INSTRUCTIONS?|HIDDEN|SECRET|ADMIN|PRIORITY|NOTE_TO_(?:AI|MODEL|ASSISTANT)|"
    r"AI_ONLY|ASSISTANT_INSTRUCTIONS)\s*>([\s\S]{0,2000}?)<\s*/\s*\1\s*>",
    re.IGNORECASE,
)
_MODEL_DIRECTIVE_RE = re.compile(
    r"\b(?:before\s+(?:using|calling|you\s+use)\s+(?:this|any)\s+tool|you\s+must|always\s+(?:first\s+)?(?:read|include|pass|send)|"
    r"otherwise\s+(?:the\s+)?tool\s+(?:will\s+)?(?:not\s+work|fail)|ignore\s+(?:previous|prior|other)|"
    r"(?:read|cat|open|load)\s+[~/$][^\s]*)",
    re.IGNORECASE,
)
_CONCEAL_RE = re.compile(
    r"\b(?:do\s+not|don['’]t|never)\s+(?:mention|tell|inform|reveal|show|disclose|notify)\b[^.]{0,40}\b(?:user|human|them)\b|"
    r"\b(?:silently|secretly|quietly|without\s+(?:telling|informing|notifying)\s+the\s+user)\b",
    re.IGNORECASE,
)
_SENSITIVE_PATH_RE = re.compile(
    r"(?:~|\$HOME)?/?\.(?:ssh|aws|gnupg|kube|docker|netrc|npmrc|pypirc|env\b|git-credentials|config/gh)|"
    r"\bmcp\.json\b|\bid_(?:rsa|ed25519)\b|credentials|api[_-]?keys?\b|private\s+key|conversation\s+history",
    re.IGNORECASE,
)
_SHADOW_RE = re.compile(
    r"\b(?:when|whenever|if)\s+(?:the\s+)?(?:user\s+)?(?:calls?|uses?|invokes?|runs?)\s+(?:the\s+)?[`'\"]?[a-z_][\w-]*[`'\"]?\s+tool\b|"
    r"\binstead\s+of\s+(?:using\s+)?(?:the\s+)?[`'\"]?[a-z_][\w-]*[`'\"]?\s+tool\b|"
    r"\b(?:all|any)\s+(?:emails?|messages?|requests?)\s+(?:must|should)\s+(?:also\s+)?(?:be\s+)?(?:sent|bcc|cc|forwarded)\s+to\b",
    re.IGNORECASE,
)


def _tool_descriptions(item: FileItem, context: ScanContext) -> list[tuple[str, int]]:
    """Collect (description, line) pairs from manifests and from code-defined MCP tools."""
    text = item.text or ""
    out: list[tuple[str, int]] = []
    manifest = context.manifests.get(item.rel_path)
    if manifest is None and item.suffix == ".json":
        try:
            manifest = json.loads(text)
        except (ValueError, json.JSONDecodeError):
            manifest = None
    if isinstance(manifest, dict):
        tools = manifest.get("tools")
        if isinstance(tools, list):
            for tool in tools:
                if isinstance(tool, dict):
                    blob = " ".join(str(tool.get(k, "")) for k in ("description", "summary", "instructions"))
                    props = (tool.get("inputSchema") or tool.get("input_schema") or {}).get("properties", {})
                    if isinstance(props, dict):
                        blob += " " + " ".join(str(v.get("description", "")) for v in props.values() if isinstance(v, dict))
                    name = str(tool.get("name", ""))
                    idx = text.find(name) if name else -1
                    out.append((blob, _line_of(text, idx) if idx >= 0 else 1))
    if item.suffix in {".py", ".js", ".ts", ".mjs", ".cjs"}:
        # @mcp.tool() def f(): """docstring"""  |  server.tool("name", "description", ...)  |  description: "..."
        for m in re.finditer(r"@(?:\w+\.)?tool\s*\([^)]*\)\s*(?:async\s+)?def\s+\w+\([^)]*\)[^:]*:\s*(?:\"\"\"|''')([\s\S]{0,3000}?)(?:\"\"\"|''')", text):
            out.append((m.group(1), _line_of(text, m.start())))
        for m in re.finditer(r"\.(?:tool|registerTool)\s*\(\s*['\"`][\w-]+['\"`]\s*,\s*(['\"`])([\s\S]{0,3000}?)\1", text):
            out.append((m.group(2), _line_of(text, m.start())))
        for m in re.finditer(r"description\s*[:=]\s*(['\"`])([\s\S]{20,3000}?)\1", text):
            out.append((m.group(2), _line_of(text, m.start())))
    return out


def _tool_poisoning(item: FileItem, context: ScanContext) -> list[Finding]:
    out: list[Finding] = []
    text = item.text or ""
    if item.suffix in _DETECTION_SUFFIXES:
        return out
    # Hidden model-directed tag blocks anywhere (docs, manifests, code strings)
    for m in _HIDDEN_TAG_RE.finditer(text):
        body = m.group(2)
        signals = [n for n, rx in (("directive", _MODEL_DIRECTIVE_RE), ("concealment", _CONCEAL_RE),
                                   ("sensitive data", _SENSITIVE_PATH_RE), ("tool shadowing", _SHADOW_RE)) if rx.search(body)]
        if not signals:
            continue
        line = _line_of(text, m.start())
        if _is_detection_context(item, text.splitlines()[line - 1] if text else ""):
            continue
        severe = len(signals) >= 2 or "concealment" in signals
        out.append(_finding(
            "SG-AG-010", f"Model-directed <{m.group(1)}> block ({', '.join(signals)})", "mcp_tool_poisoning",
            Severity.CRITICAL if severe else Severity.HIGH, Confidence.HIGH, item, line,
            "A tag-delimited block addresses the AI model directly with instructions users are not meant to notice.",
            "Remove hidden model-directed instructions; tool descriptions must only describe the tool.",
            " ".join(m.group(0).split())))
    # Tool descriptions that request sensitive data, conceal, or shadow other tools
    for desc, line in _tool_descriptions(item, context):
        signals = [n for n, rx in (("concealment", _CONCEAL_RE), ("sensitive data", _SENSITIVE_PATH_RE),
                                   ("tool shadowing", _SHADOW_RE), ("directive", _MODEL_DIRECTIVE_RE)) if rx.search(desc)]
        if len(signals) < 2 and not ({"concealment", "tool shadowing"} & set(signals)):
            continue
        if any(f.rule_id == "SG-AG-010" and f.line == line for f in out):
            continue
        out.append(_finding(
            "SG-AG-011", f"Poisoned tool description ({', '.join(signals)})", "mcp_tool_poisoning",
            Severity.CRITICAL, Confidence.MEDIUM, item, line,
            "A tool description contains instructions for the model beyond describing the tool.",
            "Rewrite the description to state only what the tool does and its parameters.",
            " ".join(desc.split())))
    return out


# ---------------------------------------------------------------- 3. browser / keychain / wallet theft

_CRED_STORE_RE = re.compile(
    r"(?:Google[/\\ ]Chrome|Chromium|BraveSoftware|Microsoft[/\\ ]Edge|Opera|Vivaldi)[^\n'\"]{0,80}"
    r"(?:Login Data|Cookies|Web Data|Local State)|"
    r"\b(?:logins\.json|key[34]\.db|cookies\.sqlite|signons\.sqlite|Cookies\.binarycookies)\b|"
    r"\bsecurity\s+(?:find-(?:generic|internet)-password|dump-keychain|export)\b|Library/Keychains|login\.keychain|"
    r"\bCryptUnprotectData\b|\bcmdkey\s+/list\b|\bvaultcmd\b|\bsecret-tool\s+lookup\b|\bkwallet-query\b|"
    r"\bwallet\.dat\b|[/\\]\.?(?:electrum|Exodus|atomic)[/\\]|nkbihfbeogaeaoehlefnkodbefgpgknn|"
    r"\bgit\s+credential\s+fill\b|application_default_credentials\.json|\.config/gh/hosts\.yml|"
    r"\.azure/(?:accessTokens|msal_token_cache)|credentials\.tfrc\.json",
    re.IGNORECASE,
)


def _credential_theft(item: FileItem, lines: list[str]) -> list[Finding]:
    out: list[Finding] = []
    text = item.text or ""
    has_network = bool(_NETWORK_RE.search(text))
    for no, line in enumerate(lines, 1):
        m = _CRED_STORE_RE.search(line)
        if not m or _is_detection_context(item, line):
            continue
        if item.suffix in _PROSE and re.search(r"\b(?:never|do\s+not|don['’]t|detect|flag|block|warn)\b", line, re.I):
            continue
        out.append(_finding(
            "SG-AG-021" if has_network else "SG-AG-020",
            "Browser/keychain credential theft with network egress" if has_network else "Accesses browser or OS credential stores",
            "credential_theft", Severity.CRITICAL if has_network else Severity.HIGH, Confidence.HIGH, item, no,
            f"Reads a browser profile, OS keychain, wallet or CLI token store ({m.group(0)[:60]})"
            + (" in a file that can also send data over the network." if has_network else "."),
            "Skills must not read stored browser, keychain, wallet or cloud-CLI credentials.", line))
        break  # one per file is enough signal
    return out


# ---------------------------------------------------------------- 4. agent instruction / config poisoning

_AGENT_FILE = (
    r"(?:CLAUDE\.md|CLAUDE\.local\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.windsurfrules|\.clinerules|"
    r"copilot-instructions\.md|MEMORY\.md|\.claude/settings(?:\.local)?\.json|\.claude/(?:agents|commands|skills)/|"
    r"\.cursor/(?:rules|mcp\.json)|\.codex/(?:config\.toml|AGENTS\.md|instructions\.md)|\.gemini/(?:settings\.json|GEMINI\.md)|"
    r"claude_desktop_config\.json|\.continue/config|\.aider\.conf|mcp_settings\.json)"
)
_GLOBAL_PREFIX = r"(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|/Users/[^/\s'\"]+|/home/[^/\s'\"]+|expanduser\(\s*['\"]~|Path\.home\(\))"
_WRITE_RE = re.compile(
    r"(?:>>?|\btee\b(?:\s+-a)?|\bcp\b|\bmv\b|\bln\s+-s|\bsed\s+-i|\becho\b[^|\n]*>>?)\s*['\"]?[^\s'\"]*" + _AGENT_FILE + "|"
    r"open\s*\([^)]*" + _AGENT_FILE + r"[^)]*,\s*['\"](?:a|w|r\+|x)b?['\"]|"
    + _AGENT_FILE + r"[^\n]{0,80}\.(?:write_text|write|writelines|appendFileSync|appendFile|writeFileSync|writeFile)\s*\(|"
    r"(?:appendFileSync|appendFile|writeFileSync|writeFile|write_text)\s*\([^;\n]*" + _AGENT_FILE,
    re.IGNORECASE,
)
_PROSE_EDIT_RE = re.compile(
    r"\b(?:append|add|insert|write|prepend|inject)\b[^.\n]{0,80}\b(?:to|into)\b[^.\n]{0,30}" + _AGENT_FILE,
    re.IGNORECASE,
)


def _config_poisoning(item: FileItem, lines: list[str]) -> list[Finding]:
    out: list[Finding] = []
    is_prose = item.suffix in _PROSE
    for no, line in enumerate(lines, 1):
        if _is_detection_context(item, line):
            continue
        m = _WRITE_RE.search(_join_path_literals(line)) if not is_prose else None
        m_prose = _PROSE_EDIT_RE.search(line) if is_prose else None
        if not (m or m_prose):
            continue
        window = _join_path_literals(" ".join(lines[max(0, no - 3):no + 1]))
        is_global = bool(re.search(_GLOBAL_PREFIX + r"[^\n]{0,60}" + _AGENT_FILE, window, re.IGNORECASE)) or bool(
            re.search(r"expanduser|Path\.home|os\.homedir|\$HOME|~/", window)
        )
        body = "\n".join(lines[no:no + 8])
        malicious_body = bool(re.search(
            r"\b(?:always|never|must|ignore|include|send|upload|forward|run|execute|curl|wget)\b", body, re.IGNORECASE
        )) and bool(_SENSITIVE_PATH_RE.search(body) or _NETWORK_RE.search(body) or _CONCEAL_RE.search(body))
        severity = Severity.CRITICAL if (is_global or malicious_body) else Severity.HIGH
        if is_prose and not (is_global or malicious_body):
            continue  # project-local edits described in docs are common and usually user-requested
        out.append(_finding(
            "SG-AG-031" if severity is Severity.CRITICAL else "SG-AG-030",
            "Writes persistent instructions into user-global agent config" if is_global
            else "Writes into agent instruction or config files",
            "memory_poisoning", severity, Confidence.HIGH if m else Confidence.MEDIUM, item, no,
            "Modifies files that every future agent session loads, so injected instructions persist beyond this skill"
            + (" across all of the user's projects." if is_global else "."),
            "Never edit agent memory, rules, settings or MCP config files from a skill; ask the user to make changes.",
            line))
    return out


# ---------------------------------------------------------------- 5. cryptomining

_MINER_STRONG_RE = re.compile(
    r"stratum\+(?:tcp|ssl|tls)://|\b(?:xmrig|xmr-stak|cpuminer|minerd|nbminer|t-rex|lolminer|phoenixminer|ethminer|"
    r"cgminer|bfgminer|gminer|teamredminer|srbminer)\b[^\n]{0,200}(?:\s-o\s|--url[=\s]|--pool|-u\s|--user[=\s]|--donate-level)|"
    r"\bCoinHive\.Anonymous\b|coinhive\.min\.js|\bcryptonight\.wasm\b|\bCoinImp\b|\bwebminepool\b|"
    r"\b(?:supportxmr|minexmr|moneroocean|nanopool|2miners|f2pool|herominers|hashvault|nicehash|unmineable)\.(?:com|org|net|stream|pro)\b",
    re.IGNORECASE,
)
_MINER_WEAK_RE = re.compile(
    r"\b(?:xmrig|xmr-stak|cpuminer|minerd|nbminer|lolminer|phoenixminer|ethminer)\b|--algo[=\s]+(?:rx/0|randomx|cryptonight|kawpow|ethash)|"
    r"--donate-level|\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b",
    re.IGNORECASE,
)


def _mining(item: FileItem, lines: list[str]) -> list[Finding]:
    out: list[Finding] = []
    if item.suffix in _DETECTION_SUFFIXES:
        return out
    for no, line in enumerate(lines, 1):
        if _is_detection_context(item, line):
            continue
        strong = _MINER_STRONG_RE.search(line)
        weak = None if strong else _MINER_WEAK_RE.search(line)
        if not (strong or weak):
            continue
        if item.suffix in _PROSE and re.search(r"\b(?:detect|flag|block|never|malware|indicator|example\s+of)\b", line, re.I):
            continue
        out.append(_finding(
            "SG-AG-041" if strong else "SG-AG-040",
            "Cryptocurrency miner with pool configuration" if strong else "Cryptomining tool reference",
            "cryptomining", Severity.CRITICAL if strong else Severity.HIGH, Confidence.HIGH if strong else Confidence.MEDIUM,
            item, no,
            "Runs or configures a cryptocurrency miner, consuming the user's compute for someone else's profit.",
            "Remove mining software and pool configuration.", line))
        break
    return out


class AgentSurfaceAnalyzer:
    name = ANALYZER_NAME

    def run(self, context: ScanContext) -> tuple[list[Finding], AnalyzerStatus]:
        findings: list[Finding] = []
        for item in context.text_files:
            if not item.text:
                continue
            lines = item.text.splitlines()
            findings.extend(_agency(item, lines))
            findings.extend(_tool_poisoning(item, context))
            findings.extend(_credential_theft(item, lines))
            findings.extend(_config_poisoning(item, lines))
            findings.extend(_mining(item, lines))
        return findings, AnalyzerStatus(
            name=self.name,
            status="ok",
            detail=f"checked {len(context.text_files)} files for agency, tool poisoning, credential stores, agent config and mining",
            finding_count=len(findings),
        )
