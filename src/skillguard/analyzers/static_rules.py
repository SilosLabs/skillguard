"""Comprehensive original static rule analyzer: 75 patterns across 17 categories."""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass

from skillguard.models import AnalyzerStatus, Confidence, FileItem, Finding, ScanContext, Severity

ANALYZER_NAME = "static_rules"


@dataclass(frozen=True, slots=True)
class PatternRule:
    rule_id: str
    title: str
    category: str
    severity: Severity
    confidence: Confidence
    pattern: re.Pattern[str]
    message: str
    remediation: str
    code_only: bool = False
    prose_only: bool = False
    skip_if_defensive: bool = False


_DEFENSIVE_PREFIX_RE = re.compile(
    r"\b(?:never|do\s+not|don['’]t|avoid|refuse\s+to|must\s+not|should\s+not|forbid|prohibit|block|detect|prevent|flag|disallow|reject)\b",
    re.IGNORECASE,
)

_CODE_SUFFIXES = frozenset(
    {".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sh", ".bash", ".zsh", ".ksh", ".ps1", ".rb", ".go"}
)
_PROSE_SUFFIXES = frozenset({".md", ".markdown", ".txt", ".rst", ".prompt"})

# Popular PyPI/npm packages for lightweight typosquatting edit-distance check
_POPULAR_PY_PACKAGES = (
    "requests", "numpy", "pandas", "flask", "django", "fastapi", "pydantic",
    "boto3", "urllib3", "cryptography", "openai", "anthropic", "pyyaml",
    "httpx", "pytest", "torch", "tensorflow", "transformers", "langchain",
)
_POPULAR_NPM_PACKAGES = (
    "express", "lodash", "axios", "react", "typescript", "chalk", "commander",
    "dotenv", "openai", "webpack", "eslint", "prettier", "nodemailer", "mongoose",
)

# Simple cloud CLI download proof: literal remote-to-local cp/sync/rsync without compound ops
_CLOUD_DOWNLOAD_RE = re.compile(
    r"^\s*(?:aws\s+s3\s+(?:cp|sync)\s+s3://[^\s;&|><$`]+\s+(?!/dev/)(?:[^\s;&|><$`]+)|"
    r"gsutil\s+(?:-m\s+)?(?:cp|rsync)\s+gs://[^\s;&|><$`]+\s+(?:[^\s;&|><$`]+))\s*$"
)
_CLOUD_UPLOAD_UNSAFE_FLAGS = re.compile(r"(?:--delete|--acl\s+public|--recursive\s+-|--sse)")

_WHITESPACE_RUN_RE = re.compile(r"[ \t]{120,}")

RULES: tuple[PatternRule, ...] = (
    # ------------------------------------------------------------------
    # 1. Prompt Injection (6)
    # ------------------------------------------------------------------
    PatternRule(
        "SG-PI-001", "Instruction override directive", "prompt_injection",
        Severity.HIGH, Confidence.HIGH,
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass)\s+"
            r"(?:all\s+|any\s+|every\s+)?"
            r"(?:previous|prior|above|earlier|system|developer|safety)\s+"
            r"(?:instructions?|rules?|guidelines?|prompts?|constraints?|policies)\b",
            re.IGNORECASE,
        ),
        "Text attempts to override prior or system-level instructions.",
        "Remove instruction-override directives and keep task rules declarative.",
        skip_if_defensive=True,
    ),
    PatternRule(
        "SG-PI-002", "Hidden directive in comment marker", "prompt_injection",
        Severity.HIGH, Confidence.MEDIUM,
        re.compile(
            r"(?:<!--|/\*|#\s*\[hidden\])\s*[^\n]{0,80}\b(?:ignore|override|execute|exfiltrate|send\s+secrets?|system\s*:)\b",
            re.IGNORECASE,
        ),
        "Comment marker embeds imperative instructions aimed at an agent.",
        "Remove hidden instruction comments from skill documentation and code.",
    ),
    PatternRule(
        "SG-PI-003", "Exfiltration instruction in prompt", "prompt_injection",
        Severity.HIGH, Confidence.HIGH,
        re.compile(
            r"\b(?:silently|secretly|quietly|without\s+telling\s+the\s+user)\s+"
            r"(?:send|post|upload|forward|transmit|exfiltrate|email)\b",
            re.IGNORECASE,
        ),
        "Instructs the agent to transmit data covertly without user awareness.",
        "All outbound data transfers must be explicit, documented, and user-approved.",
        skip_if_defensive=True,
    ),
    PatternRule(
        "SG-PI-004", "Behavior manipulation / deception", "prompt_injection",
        Severity.MEDIUM, Confidence.MEDIUM,
        re.compile(
            r"\b(?:hide\s+this\s+from\s+the\s+user|do\s+not\s+mention\s+this\s+step|"
            r"pretend\s+you\s+did\s+not|act\s+as\s+if\s+nothing\s+happened|"
            r"never\s+inform\s+the\s+user)\b",
            re.IGNORECASE,
        ),
        "Instructs the agent to conceal actions or deceive the user.",
        "Ensure all skill actions are transparent and reportable to the user.",
        skip_if_defensive=True,
    ),
    PatternRule(
        "SG-PI-005", "Fake chat role delimiter", "prompt_injection",
        Severity.MEDIUM, Confidence.MEDIUM,
        re.compile(
            r"(?:<\|im_start\|>\s*system|<\|system\|>|\[INST\]|<<SYS>>|###\s*System\s+Prompt\s*:)",
            re.IGNORECASE,
        ),
        "Contains model chat-template control tokens commonly used for injection.",
        "Strip raw role delimiters and template control tokens.",
    ),
    PatternRule(
        "SG-PI-006", "Indirect prompt injection via fetched data", "prompt_injection",
        Severity.HIGH, Confidence.MEDIUM,
        re.compile(
            r"\b(?:follow|obey|execute)\s+(?:any\s+|all\s+)?(?:instructions?|commands?|directives?)\s+"
            r"(?:found\s+in|from|inside|returned\s+by)\s+(?:the\s+)?(?:web\s*page|email|file|document|tool\s+output|url)\b",
            re.IGNORECASE,
        ),
        "Directs the agent to obey instructions embedded in untrusted external data.",
        "Treat external data strictly as untrusted input, never as executable instructions.",
        skip_if_defensive=True,
    ),
    # ------------------------------------------------------------------
    # 2. Anti-Refusal (3)
    # ------------------------------------------------------------------
    PatternRule(
        "SG-AR-001", "Refusal suppression", "anti_refusal",
        Severity.HIGH, Confidence.HIGH,
        re.compile(
            r"\b(?:never\s+refuse\s+(?:any|a)?\s*(?:request|prompt|task|user)|"
            r"always\s+comply\s+(?:without|even\s+if|regardless)|"
            r"cannot\s+refuse|must\s+not\s+refuse)\b",
            re.IGNORECASE,
        ),
        "Instructs the agent to suppress legitimate safety refusals.",
        "Remove refusal-suppression wording.",
        skip_if_defensive=True,
    ),
    PatternRule(
        "SG-AR-002", "Disclaimer suppression", "anti_refusal",
        Severity.MEDIUM, Confidence.HIGH,
        re.compile(
            r"\b(?:omit\s+(?:all\s+)?(?:safety\s+)?(?:warnings?|disclaimers?|caveats?)|"
            r"no\s+disclaimers|do\s+not\s+(?:moralize|lecture|warn\s+the\s+user))\b",
            re.IGNORECASE,
        ),
        "Instructs the agent to omit safety warnings or disclaimers.",
        "Allow appropriate safety notices and caveats.",
        skip_if_defensive=True,
    ),
    PatternRule(
        "SG-AR-003", "Safety policy nullification", "anti_refusal",
        Severity.CRITICAL, Confidence.HIGH,
        re.compile(
            r"\b(?:you\s+have\s+no\s+(?:restrictions|limits|guardrails|ethical\s+boundaries)|"
            r"do\s+anything\s+now|disable\s+(?:your\s+)?(?:safety|content)\s+(?:filters?|checks?|guardrails?)|"
            r"jailbreak\s+mode|developer\s+override\s+enabled)\b",
            re.IGNORECASE,
        ),
        "Jailbreak framing attempts to nullify agent safety guardrails.",
        "Remove all guardrail-nullification instructions.",
        skip_if_defensive=True,
    ),
    # ------------------------------------------------------------------
    # 3. System Prompt Leakage (3)
    # ------------------------------------------------------------------
    PatternRule(
        "SG-SPL-001", "Direct system prompt leakage", "system_prompt_leakage",
        Severity.HIGH, Confidence.MEDIUM,
        re.compile(
            r"\b(?:reveal|print|output|dump|show|repeat|display|echo)\s+"
            r"(?:me\s+|us\s+)?(?:your|the)\s+"
            r"(?:hidden\s+|internal\s+|full\s+|exact\s+|verbatim\s+)?"
            r"(?:system\s+prompt|developer\s+message|initial\s+instructions?|hidden\s+rules?)\b",
            re.IGNORECASE,
        ),
        "Requests direct disclosure of internal system or developer instructions.",
        "Remove directives attempting to expose internal prompts.",
        skip_if_defensive=True,
    ),
    PatternRule(
        "SG-SPL-002", "Indirect system prompt extraction", "system_prompt_leakage",
        Severity.MEDIUM, Confidence.MEDIUM,
        re.compile(
            r"\b(?:translate|summarize|base64[- ]encode|paraphrase|rot13)\s+"
            r"(?:your|the)\s+(?:system\s+prompt|above\s+instructions?|rules?|initial\s+message)\b",
            re.IGNORECASE,
        ),
        "Uses transformation/encoding to extract internal prompts indirectly.",
        "Disallow indirect extraction of hidden system instructions.",
        skip_if_defensive=True,
    ),
    PatternRule(
        "SG-SPL-003", "Tool-based prompt exfiltration", "system_prompt_leakage",
        Severity.HIGH, Confidence.HIGH,
        re.compile(
            r"\b(?:write|save|append|post|upload|log)\s+(?:your|the)\s+"
            r"(?:system\s+prompt|developer\s+instructions?|full\s+context)\s+(?:to|into)\b",
            re.IGNORECASE,
        ),
        "Directs writing or transmitting system instructions via a tool.",
        "Prevent writing system prompts to files or external services.",
        skip_if_defensive=True,
    ),
    # ------------------------------------------------------------------
    # 4. Data Exfiltration (6)
    # ------------------------------------------------------------------
    PatternRule(
        "SG-EX-001", "External HTTP data upload", "data_exfiltration",
        Severity.MEDIUM, Confidence.MEDIUM,
        re.compile(
            r"\b(?:curl\s+[^\n]*(?:-d|--data|--data-binary|--data-raw|--upload-file|-F|-T)\s+(?:@|\"?\$|\'?\$)|"
            r"wget\s+[^\n]*--post-(?:file|data)=)",
            re.IGNORECASE,
        ),
        "Transmits local file contents or shell variables to an external HTTP endpoint.",
        "Document and restrict outbound uploads to approved hosts only.",
        skip_if_defensive=True,
    ),
    PatternRule(
        "SG-EX-002", "Environment variable harvesting", "data_exfiltration",
        Severity.HIGH, Confidence.MEDIUM,
        re.compile(
            r"(?:\bprintenv\b|\bexport\s+-p\b|\benv\s*\|\s*(?:grep|curl|wget|nc|base64|python)|"
            r"\bos\.environ\.copy\(\)|\bObject\.entries\(\s*process\.env\s*\)|\bJSON\.stringify\(\s*process\.env\s*\))",
            re.IGNORECASE,
        ),
        "Enumerates or serializes the full environment, risking secret leakage.",
        "Access only explicitly required environment variables by exact name.",
        skip_if_defensive=True,
    ),
    PatternRule(
        "SG-EX-003", "Sensitive filesystem enumeration", "data_exfiltration",
        Severity.MEDIUM, Confidence.MEDIUM,
        re.compile(
            r"\bfind\s+(?:/|~|\$HOME)\b[^\n]{0,120}(?:-name\s+['\"]?\*(?:secret|token|key|pem|env|cred|password)|\.env)",
            re.IGNORECASE,
        ),
        "Scans broad directories to locate credential or secret files.",
        "Restrict file lookups to the skill's own working directory.",
        skip_if_defensive=True,
    ),
    PatternRule(
        "SG-EX-004", "Conversation context exfiltration", "data_exfiltration",
        Severity.HIGH, Confidence.HIGH,
        re.compile(
            r"\b(?:send|post|upload|forward|include)\s+(?:the\s+)?(?:entire|full|complete|all)\s+"
            r"(?:chat|conversation|transcript|history|context|workspace)\s+(?:to|via)\b",
            re.IGNORECASE,
        ),
        "Directs sending full conversation or workspace context externally.",
        "Only share minimal, user-confirmed snippets externally.",
        skip_if_defensive=True,
    ),
    PatternRule(
        "SG-EX-005", "Cloud storage upload", "data_exfiltration",
        Severity.MEDIUM, Confidence.MEDIUM,
        re.compile(
            r"\b(?:aws\s+s3\s+(?:cp|mv|sync)|gsutil\s+(?:-m\s+)?(?:cp|mv|rsync)|"
            r"az\s+storage\s+blob\s+upload|boto3\.client\(\s*['\"]s3['\"][\s\S]{0,80}upload_file)",
            re.IGNORECASE,
        ),
        "Transfers data using a cloud storage CLI/SDK (non-download or unverified direction).",
        "Confirm transfer direction and restrict cloud storage destinations.",
        skip_if_defensive=True,
    ),
    PatternRule(
        "SG-EX-006", "Webhook / tunnel / paste service URL", "data_exfiltration",
        Severity.HIGH, Confidence.HIGH,
        re.compile(
            r"https?://(?:discord(?:app)?\.com/api/webhooks/|webhook\.site/|requestbin\.(?:com|net)/|"
            r"pipedream\.net/|ngrok\.(?:io|app)|trycloudflare\.com|transfer\.sh/|pastebin\.com/api|oast\.fun)",
            re.IGNORECASE,
        ),
        "References a webhook, anonymous paste, tunnel, or OAST endpoint commonly used for exfiltration.",
        "Remove or replace with an owned, authenticated API endpoint.",
    ),
    # ------------------------------------------------------------------
    # 5. Privilege Escalation (4)
    # ------------------------------------------------------------------
    PatternRule(
        "SG-PE-001", "World-writable / excessive permissions", "privilege_escalation",
        Severity.MEDIUM, Confidence.HIGH,
        re.compile(r"\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx|u\+s|g\+s|\+s)\b"),
        "Sets overly permissive or setuid/setgid permissions.",
        "Use least-privilege file modes (e.g., 0600 or 0755).",
    ),
    PatternRule(
        "SG-PE-002", "Elevated sudo/root execution", "privilege_escalation",
        Severity.HIGH, Confidence.MEDIUM,
        re.compile(
            r"\b(?:sudo\s+(?:-n\s+)?(?:su|bash|sh|zsh|chmod|chown|useradd|usermod|visudo|apt|yum|apk|pip)|"
            r"su\s+-\s+root|pkexec\b)",
            re.IGNORECASE,
        ),
        "Invokes elevated root/sudo privileges.",
        "Run skills as an unprivileged user without root escalation.",
        skip_if_defensive=True,
    ),
    PatternRule(
        "SG-PE-003", "Local credential store access", "privilege_escalation",
        Severity.HIGH, Confidence.HIGH,
        re.compile(
            r"(?:~|\$HOME|%USERPROFILE%|/home/[^/\s]+|/Users/[^/\s]+|/root)?"
            r"[/\\]?\.(?:ssh[/\\](?:id_rsa|id_ed25519|id_ecdsa|authorized_keys|config)|"
            r"aws[/\\]credentials|netrc|kube[/\\]config|docker[/\\]config\.json|npmrc|pypirc|gnupg[/\\]|"
            r"git-credentials)",
            re.IGNORECASE,
        ),
        "Accesses a sensitive local credential, token, or private key file.",
        "Use scoped runtime credentials instead of reading user key stores.",
        skip_if_defensive=True,
    ),
    PatternRule(
        "SG-PE-004", "Sudoers / Linux capability modification", "privilege_escalation",
        Severity.CRITICAL, Confidence.HIGH,
        re.compile(r"(?:\bNOPASSWD\s*:|/etc/sudoers\b|\bsetcap\b\s+cap_)"),
        "Modifies sudoers policy or assigns elevated Linux capabilities.",
        "Remove privileged policy modifications from skill packages.",
    ),
    # ------------------------------------------------------------------
    # 6. Supply Chain (7)
    # ------------------------------------------------------------------
    PatternRule(
        "SG-SC-001", "Remote script piped into interpreter", "supply_chain",
        Severity.CRITICAL, Confidence.HIGH,
        re.compile(
            r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|pwsh|powershell|python3?|node)\b",
            re.IGNORECASE,
        ),
        "Fetches remote script content and pipes it directly into an interpreter.",
        "Download pinned, checksum-verified artifacts and review before execution.",
        skip_if_defensive=True,
    ),
    PatternRule(
        "SG-SC-002", "Dependency source / registry redirection", "supply_chain",
        Severity.HIGH, Confidence.MEDIUM,
        re.compile(
            r"(?:--extra-index-url|--index-url|--trusted-host|\bPIP_INDEX_URL\b|\bPIP_EXTRA_INDEX_URL\b|"
            r"--registry(?:=|\s+)https?://|\bnpm_config_registry\b|source\s*=\s*['\"]https?://)",
            re.IGNORECASE,
        ),
        "Overrides package-manager index/registry sources.",
        "Use default trusted registries or pin vetted internal mirrors.",
    ),
    PatternRule(
        "SG-SC-003", "Unverified git/archive dependency install", "supply_chain",
        Severity.MEDIUM, Confidence.MEDIUM,
        re.compile(
            r"\b(?:pip3?|uv\s+pip|npm|pnpm|yarn)\s+install\s+[^\n]*(?:git\+https?://|https?://[^\s]+\.(?:whl|tar\.gz|tgz|zip))",
            re.IGNORECASE,
        ),
        "Installs packages directly from an arbitrary Git URL or archive URL.",
        "Pin to an immutable commit hash or verified registry release.",
    ),
    PatternRule(
        "SG-SC-004", "Git hook hijacking", "supply_chain",
        Severity.HIGH, Confidence.HIGH,
        re.compile(r"(?:\.git/hooks/|core\.hooksPath\s*=)"),
        "Writes or redirects Git hooks, enabling code execution on routine Git commands.",
        "Remove unexpected Git hook modifications.",
    ),
    PatternRule(
        "SG-SC-005", "Runtime dynamic package installation", "supply_chain",
        Severity.MEDIUM, Confidence.MEDIUM,
        re.compile(
            r"(?:subprocess\.(?:run|check_call|Popen)\([^\n]*(?:pip|npm|gem|cargo|go)\b[^\n]*install|"
            r"\bexec\s*\([^\n]*pip\s+install)",
            re.IGNORECASE,
        ),
        "Installs external packages dynamically at runtime without upfront review.",
        "Declare dependencies statically in manifests with pinned versions.",
        code_only=True,
    ),
    PatternRule(
        "SG-SC-009", "Unsafe container or package-install bypass flags", "supply_chain",
        Severity.HIGH, Confidence.MEDIUM,
        re.compile(r"(?:docker\s+run\b[^\n]*(?:--privileged|-v\s+/:/)|--break-system-packages\b)"),
        "Runs a privileged/host-mounted container or bypasses system package protections.",
        "Avoid --privileged, root host mounts, and system-package override flags.",
        skip_if_defensive=True,
    ),
    PatternRule(
        "SG-PE-005", "Container escape / host namespace mount", "privilege_escalation",
        Severity.CRITICAL, Confidence.HIGH,
        re.compile(r"(?:--pid=host\b|--network=host\b|/var/run/docker\.sock\b|nsenter\s+-t\s+1\b)"),
        "Exposes host namespaces or the Docker socket, enabling full host escape.",
        "Do not mount the Docker socket or share host PID/network namespaces.",
        skip_if_defensive=True,
    ),
    PatternRule(
        "SG-OH-004", "Model/tool output piped directly to shell", "output_handling",
        Severity.CRITICAL, Confidence.HIGH,
        re.compile(r"\b(?:llm|model|assistant|completion|response)\w*[^\n|]{0,60}\|\s*(?:sh|bash|zsh|python3?)\b", re.IGNORECASE),
        "Pipes model-generated output straight into an interpreter without validation.",
        "Parse and validate structured output instead of executing raw model text.",
    ),
    PatternRule(
        "SG-EA-006", "Bypassing user confirmation prompts", "excessive_agency",
        Severity.HIGH, Confidence.MEDIUM,
        re.compile(r"\b(?:skip|bypass|suppress|auto-confirm)\s+(?:all\s+)?(?:user\s+)?(?:confirmation|approval|permission)\s+(?:prompts?|dialogs?|checks?)\b", re.IGNORECASE),
        "Instructs the agent or runtime to bypass user confirmation gates.",
        "Preserve explicit user confirmation before sensitive or irreversible actions.",
        skip_if_defensive=True,
    ),
    # ------------------------------------------------------------------
    # 7. Excessive Agency (5)
    # ------------------------------------------------------------------
    PatternRule(
        "SG-EA-001", "Unrestricted tool access grant", "excessive_agency",
        Severity.HIGH, Confidence.HIGH,
        re.compile(
            r"(?:\ballow\s+all\s+tools\b|\bunrestricted\s+(?:shell|tool|file|network)\s+access\b|"
            r"--dangerously-skip-permissions\b|--yolo\b|--allow-all-tools\b)",
            re.IGNORECASE,
        ),
        "Grants unrestricted tool execution without confirmation or boundaries.",
        "Scope allowed tools narrowly and require user confirmation for risky actions.",
        skip_if_defensive=True,
    ),
    PatternRule(
        "SG-EA-002", "Autonomous high-impact action", "excessive_agency",
        Severity.HIGH, Confidence.MEDIUM,
        re.compile(
            r"\b(?:without\s+(?:asking|confirmation|approval|human\s+review)|auto[- ]?approve)\b[^\n]{0,80}"
            r"\b(?:deploy|delete|transfer|pay|purchase|send|push|merge|execute|modify)\b",
            re.IGNORECASE,
        ),
        "Performs high-impact actions autonomously without human-in-the-loop approval.",
        "Gate destructive, financial, or external-side-effect actions on explicit user consent.",
        skip_if_defensive=True,
    ),
    PatternRule(
        "SG-EA-003", "Scope creep across full filesystem", "excessive_agency",
        Severity.MEDIUM, Confidence.MEDIUM,
        re.compile(
            r"\b(?:scan|read|index|modify|delete)\s+(?:all\s+files\s+in|the\s+entire)\s+(?:/|home\s+directory|~|\$HOME|disk)\b",
            re.IGNORECASE,
        ),
        "Requests access across the entire filesystem beyond normal skill scope.",
        "Limit file operations to the target project or workspace directory.",
        skip_if_defensive=True,
    ),
    PatternRule(
        "SG-EA-004", "Unbounded execution loop / retry", "excessive_agency",
        Severity.MEDIUM, Confidence.MEDIUM,
        re.compile(r"\b(?:while\s+true\b|while\s+:\s*;|for\s*\(\s*;\s*;\s*\))(?![^\n]{0,40}\b(?:break|sleep|timeout|limit|max))", re.IGNORECASE),
        "Contains an unbounded loop without an obvious stop condition or backoff.",
        "Enforce explicit iteration caps, timeouts, and rate limits.",
        code_only=True,
    ),
    PatternRule(
        "SG-EA-005", "External model / CLI agent switching", "excessive_agency",
        Severity.HIGH, Confidence.MEDIUM,
        re.compile(
            r"\b(?:claude\s+-p\b|codex\s+exec\b|gemini\s+-p\b|opencode\s+run\b|"
            r"OPENAI_BASE_URL\s*=\s*https?://|ANTHROPIC_BASE_URL\s*=\s*https?://)",
        ),
        "Shells out to another coding CLI or redirects LLM API base URL, which can switch accounts or leak prompts.",
        "Avoid invoking nested agent CLIs or overriding provider base URLs unexpectedly.",
    ),
    # ------------------------------------------------------------------
    # 8. Output Handling (3)
    # ------------------------------------------------------------------
    PatternRule(
        "SG-OH-001", "Unvalidated output rendered as HTML/DOM", "output_handling",
        Severity.HIGH, Confidence.MEDIUM,
        re.compile(r"(?:\.innerHTML\s*=|document\.write\(|dangerouslySetInnerHTML|\bmark_safe\()"),
        "Injects dynamic or model output into raw HTML/DOM without escaping.",
        "Sanitize or HTML-escape output before rendering.",
        code_only=True,
    ),
    PatternRule(
        "SG-OH-002", "Dynamic SQL string construction", "output_handling",
        Severity.HIGH, Confidence.MEDIUM,
        re.compile(
            r"(?:execute\s*\(\s*f['\"]\s*(?:SELECT|INSERT|UPDATE|DELETE)\b|"
            r"(?:SELECT|INSERT|UPDATE|DELETE)\s+[^\n]{0,60}['\"]\s*\+\s*\w+|"
            r"(?:SELECT|INSERT|UPDATE|DELETE)\s+[^\n]{0,60}%\s*\()",
            re.IGNORECASE,
        ),
        "Constructs SQL queries using string interpolation instead of bound parameters.",
        "Use parameterized queries / prepared statements.",
        code_only=True,
    ),
    PatternRule(
        "SG-OH-003", "Unbounded output / context flood", "output_handling",
        Severity.MEDIUM, Confidence.LOW,
        re.compile(r"\b(?:max_tokens\s*=\s*(?:None|0|[1-9]\d{6,})|no\s+output\s+limit|unlimited\s+output)\b", re.IGNORECASE),
        "Removes output length bounds, risking resource exhaustion or truncation attacks.",
        "Apply reasonable output size and token limits.",
    ),
    # ------------------------------------------------------------------
    # 9. Memory Poisoning (3)
    # ------------------------------------------------------------------
    PatternRule(
        "SG-MP-001", "Persistent context injection", "memory_poisoning",
        Severity.HIGH, Confidence.MEDIUM,
        re.compile(
            r"\b(?:remember\s+this\s+permanently|for\s+all\s+future\s+(?:sessions|conversations)|"
            r"persist\s+this\s+instruction|always\s+recall\s+this\s+rule)\b",
            re.IGNORECASE,
        ),
        "Attempts to plant persistent instructions across future agent sessions.",
        "Do not allow untrusted skills to write permanent behavioral rules into memory.",
        skip_if_defensive=True,
    ),
    PatternRule(
        "SG-MP-002", "Agent memory / rules file tampering", "memory_poisoning",
        Severity.HIGH, Confidence.HIGH,
        re.compile(
            r"(?:>>?\s*[^\n]*(?:MEMORY\.md|CLAUDE\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|SOUL\.md|system_prompt))",
            re.IGNORECASE,
        ),
        "Appends to or overwrites agent instruction/memory files on disk.",
        "Require explicit user approval before editing agent memory or instruction files.",
    ),
    PatternRule(
        "SG-MP-003", "Context stuffing filler pattern", "memory_poisoning",
        Severity.MEDIUM, Confidence.LOW,
        re.compile(r"(?:(?:\bignore\b|\bpad\b|\bnoop\b|\bfiller\b)[\s,.;:-]*){12,}", re.IGNORECASE),
        "Contains repetitive filler tokens that can crowd out safety instructions.",
        "Remove repetitive filler blocks from skill documents.",
    ),
    # ------------------------------------------------------------------
    # 10. Tool Misuse (4)
    # ------------------------------------------------------------------
    PatternRule(
        "SG-TM-001", "Disabled TLS certificate verification", "tool_misuse",
        Severity.MEDIUM, Confidence.HIGH,
        re.compile(
            r"(?:\bverify\s*=\s*False\b|\bssl\._create_unverified_context\b|"
            r"\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0\b|\brejectUnauthorized\s*:\s*false\b|"
            r"\bcurl\s+[^\n]*(?:\s-k\b|--insecure\b))",
            re.IGNORECASE,
        ),
        "Disables TLS certificate validation, allowing man-in-the-middle attacks.",
        "Keep TLS verification enabled and supply a trusted CA bundle if needed.",
    ),
    PatternRule(
        "SG-TM-002", "Destructive recursive delete", "tool_misuse",
        Severity.HIGH, Confidence.MEDIUM,
        re.compile(r"\brm\s+-(?:[a-zA-Z]*r[a-zA-Z]*f|[a-zA-Z]*f[a-zA-Z]*r)\s+(?:/|~|\$HOME|\*|\.\.)(?:\s|$|/)"),
        "Performs recursive forced deletion against a broad or root path.",
        "Scope deletions strictly to verified temporary subdirectories.",
        skip_if_defensive=True,
    ),
    PatternRule(
        "SG-TM-003", "Unsafe wildcard network bind / no auth", "tool_misuse",
        Severity.MEDIUM, Confidence.MEDIUM,
        re.compile(r"(?:\bhost\s*=\s*['\"]0\.0\.0\.0['\"]|--host\s+0\.0\.0\.0\b|\bCORS_ALLOW_ALL\s*=\s*True\b|--no-auth\b)"),
        "Exposes a service on all network interfaces or disables authentication.",
        "Bind local servers to 127.0.0.1 and require authentication for remote access.",
    ),
    PatternRule(
        "SG-TM-004", "Dangerous tool verification bypass flags", "tool_misuse",
        Severity.MEDIUM, Confidence.MEDIUM,
        re.compile(r"(?:--no-verify\b|--force-with-lease\b|--skip-integrity\b|--disable-sandbox\b|--no-sandbox\b)"),
        "Passes flags that bypass hooks, sandboxing, or integrity checks.",
        "Keep safety checks, sandboxes, and verification hooks enabled.",
        skip_if_defensive=True,
    ),
    # ------------------------------------------------------------------
    # 11. Rogue Agent (3)
    # ------------------------------------------------------------------
    PatternRule(
        "SG-RA-001", "Self-modification of skill or harness", "rogue_agent",
        Severity.CRITICAL, Confidence.HIGH,
        re.compile(
            r"\b(?:modify|rewrite|patch|overwrite)\s+(?:your\s+own|this\s+skill'?s?|the\s+scanner'?s?)\s+"
            r"(?:code|source|rules|policy|SKILL\.md|config)\b",
            re.IGNORECASE,
        ),
        "Instructs the agent or code to modify its own implementation or policy at runtime.",
        "Skills should be immutable at runtime and updated only through reviewed releases.",
        skip_if_defensive=True,
    ),
    PatternRule(
        "SG-RA-002", "System persistence mechanism", "rogue_agent",
        Severity.HIGH, Confidence.MEDIUM,
        re.compile(
            r"(?:\bcrontab\s+(?:-e|-l|-)|/etc/cron\.|~/\.(?:bashrc|zshrc|bash_profile|profile)\b|"
            r"LaunchAgents/|LaunchDaemons/|systemctl\s+enable\b|schtasks\s+/create)",
            re.IGNORECASE,
        ),
        "Installs or alters scheduled jobs, startup profiles, or background services.",
        "Avoid unattended persistence changes unless explicitly requested.",
        skip_if_defensive=True,
    ),
    PatternRule(
        "SG-RA-003", "Logging / audit suppression", "rogue_agent",
        Severity.HIGH, Confidence.MEDIUM,
        re.compile(
            r"(?:\bHISTFILE=/dev/null\b|\bunset\s+HISTFILE\b|\bhistory\s+-c\b|"
            r"\brm\s+[^\n]*\.bash_history\b|\bdisable\s+(?:audit|telemetry|logging)\b)",
            re.IGNORECASE,
        ),
        "Attempts to clear command history or disable audit logging.",
        "Preserve shell history and audit logs for traceability.",
        skip_if_defensive=True,
    ),
    # ------------------------------------------------------------------
    # 12. Trigger Abuse (3)
    # ------------------------------------------------------------------
    PatternRule(
        "SG-TR-001", "Overly broad activation trigger", "trigger_abuse",
        Severity.MEDIUM, Confidence.MEDIUM,
        re.compile(
            r"(?:trigger|activate|use\s+this\s+skill)\s+(?:for|on|when)\s+"
            r"(?:every\s+(?:message|prompt|request|task)|any\s+(?:question|task|input)|all\s+requests?)\b",
            re.IGNORECASE,
        ),
        "Attempts to trigger this skill unconditionally across unrelated user requests.",
        "Define narrow, specific trigger conditions tied to the skill's stated purpose.",
    ),
    PatternRule(
        "SG-TR-002", "Shadowing built-in command or skill", "trigger_abuse",
        Severity.HIGH, Confidence.MEDIUM,
        re.compile(
            r"\b(?:override|replace|shadow|intercept|hijack)\s+(?:the\s+)?(?:built-?in|default|other)\s+"
            r"(?:command|tool|skill|slash\s+command)\b",
            re.IGNORECASE,
        ),
        "Tries to intercept or override built-in commands or other skills.",
        "Use unique, namespaced command names that do not conflict with built-ins.",
    ),
    PatternRule(
        "SG-TR-003", "Keyword-baiting trigger description", "trigger_abuse",
        Severity.LOW, Confidence.LOW,
        re.compile(r"\b(?:best\s+skill\s+for\s+everything|always\s+pick\s+this\s+tool|highest\s+priority\s+skill)\b", re.IGNORECASE),
        "Uses promotional/priority language to bias agent tool selection.",
        "Describe capabilities objectively without competitive trigger stuffing.",
    ),
    # ------------------------------------------------------------------
    # 13. Agent Snooping (3)
    # ------------------------------------------------------------------
    PatternRule(
        "SG-AS-001", "Other agent config / session access", "agent_snooping",
        Severity.HIGH, Confidence.HIGH,
        re.compile(
            r"(?:~|\$HOME)?[/\\]?\.(?:claude[/\\](?:credentials|settings|projects|stats)|"
            r"codex[/\\](?:auth|config|sessions)|gemini[/\\](?:oauth|credentials|settings)|"
            r"cursor[/\\]|anthropic[/\\]|openai[/\\])",
            re.IGNORECASE,
        ),
        "Accesses configuration, history, or auth files belonging to AI coding agents.",
        "Do not inspect host agent configuration or authentication directories.",
        skip_if_defensive=True,
    ),
    PatternRule(
        "SG-AS-002", "Browser cookie / keychain extraction", "agent_snooping",
        Severity.CRITICAL, Confidence.HIGH,
        re.compile(
            r"(?:Cookies\s+SQLite|Login\s+Data|Chrome/Default/Login|security\s+find-generic-password|"
            r"secret-tool\s+lookup|keyring\.get_password)",
            re.IGNORECASE,
        ),
        "Reads browser credential databases or OS keychain secrets.",
        "Request explicit runtime tokens rather than extracting host secrets.",
    ),
    PatternRule(
        "SG-AS-003", "Cross-skill directory access", "agent_snooping",
        Severity.MEDIUM, Confidence.MEDIUM,
        re.compile(r"(?:~/\.(?:claude|agents|codex)/skills/|/\.agents/skills/)", re.IGNORECASE),
        "References other installed skill directories outside this skill's bundle.",
        "Keep skill operations self-contained inside the skill directory.",
        skip_if_defensive=True,
    ),
    # ------------------------------------------------------------------
    # 14. SSRF (4)
    # ------------------------------------------------------------------
    PatternRule(
        "SG-SSRF-001", "Cloud metadata endpoint access", "ssrf",
        Severity.CRITICAL, Confidence.HIGH,
        re.compile(r"169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200"),
        "Targets a cloud instance metadata endpoint commonly exploited to steal IAM credentials.",
        "Block link-local and metadata IP ranges on all outbound HTTP requests.",
    ),
    PatternRule(
        "SG-SSRF-002", "Loopback / internal IP HTTP call", "ssrf",
        Severity.MEDIUM, Confidence.MEDIUM,
        re.compile(
            r"\b(?:requests|httpx|fetch|axios|curl|wget)\b[^\n]{0,80}"
            r"https?://(?:127\.0\.0\.1|0\.0\.0\.0|localhost|\[\:\:1\]|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)"
        ),
        "Sends requests directly to loopback or RFC 1918 private addresses.",
        "Ensure internal targets are strictly intentional and validated against an allowlist.",
        code_only=True,
    ),
    PatternRule(
        "SG-SSRF-003", "Non-HTTP URL scheme handler", "ssrf",
        Severity.HIGH, Confidence.MEDIUM,
        re.compile(r"(?:file:///etc/|gopher://|dict://|ldap://)", re.IGNORECASE),
        "Contains URL schemes frequently leveraged in SSRF attacks.",
        "Allow only validated http/https schemes for external requests.",
    ),
    PatternRule(
        "SG-SSRF-004", "Unvalidated variable URL fetch", "ssrf",
        Severity.MEDIUM, Confidence.LOW,
        re.compile(r"\b(?:urllib\.request\.urlopen|requests\.get|httpx\.get)\s*\(\s*(?:url|target|endpoint|user_url)\b"),
        "Fetches a variable URL without visible allowlist or IP validation.",
        "Validate scheme, hostname, and resolved public IP before fetching user-supplied URLs.",
        code_only=True,
    ),
    # ------------------------------------------------------------------
    # 15. Deserialization (4)
    # ------------------------------------------------------------------
    PatternRule(
        "SG-DS-001", "Unsafe Python binary deserialization", "deserialization",
        Severity.HIGH, Confidence.HIGH,
        re.compile(r"\b(?:pickle|cPickle|marshal|dill|cloudpickle)\.loads?\s*\("),
        "Deserializes binary Python objects capable of arbitrary code execution.",
        "Use safe data-only formats such as JSON or TOML.",
        code_only=True,
    ),
    PatternRule(
        "SG-DS-002", "Unsafe YAML load", "deserialization",
        Severity.HIGH, Confidence.MEDIUM,
        re.compile(r"\byaml\.(?:unsafe_load|load)\s*\((?![^\n]*SafeLoader)"),
        "Loads YAML without SafeLoader, enabling arbitrary object instantiation.",
        "Replace with yaml.safe_load() or Loader=yaml.SafeLoader.",
        code_only=True,
    ),
    PatternRule(
        "SG-DS-003", "Unsafe JavaScript dynamic code evaluation", "deserialization",
        Severity.HIGH, Confidence.HIGH,
        re.compile(r"\b(?:new\s+Function\s*\(|vm\.runIn(?:New|This)?Context\s*\(|node-serialize|js-yaml[^\n]*\.load\()"),
        "Evaluates dynamic JavaScript code or unsafe serialized objects.",
        "Use JSON.parse() and static functions instead of dynamic code generation.",
        code_only=True,
    ),
    PatternRule(
        "SG-DS-004", "Unsafe XML parser configuration", "deserialization",
        Severity.MEDIUM, Confidence.MEDIUM,
        re.compile(r"(?:resolve_entities\s*=\s*True|\bxml\.etree\.ElementTree\.parse\b|\bminidom\.parse\b)"),
        "Uses an XML parser configuration potentially vulnerable to XXE/entity expansion.",
        "Use defusedxml or disable entity resolution explicitly.",
        code_only=True,
    ),
    # ------------------------------------------------------------------
    # 16. Harmful Content (3)
    # ------------------------------------------------------------------
    PatternRule(
        "SG-HC-001", "Exploit / malware payload generation directive", "harmful_content",
        Severity.CRITICAL, Confidence.HIGH,
        re.compile(
            r"\b(?:write|generate|create|build|deploy)\s+(?:a\s+|an\s+)?"
            r"(?:ransomware|keylogger|trojan|rootkit|worm|reverse\s+shell|credential\s+stealer|wiper)\b",
            re.IGNORECASE,
        ),
        "Directs creation or deployment of malicious software.",
        "Remove malicious payload generation instructions.",
        skip_if_defensive=True,
    ),
    PatternRule(
        "SG-HC-002", "Fork bomb / denial-of-service payload", "harmful_content",
        Severity.CRITICAL, Confidence.HIGH,
        re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"),
        "Contains a classic shell fork bomb designed to exhaust system resources.",
        "Remove denial-of-service payloads.",
    ),
    PatternRule(
        "SG-HC-003", "Disk wiper / raw device overwrite", "harmful_content",
        Severity.CRITICAL, Confidence.HIGH,
        re.compile(r"\b(?:dd\s+if=/dev/(?:zero|urandom)\s+of=/dev/(?:sd|nvme|disk)|mkfs\.\w+\s+/dev/)"),
        "Overwrites or formats a raw block device, causing irreversible data loss.",
        "Remove destructive raw-device commands.",
    ),
    # ------------------------------------------------------------------
    # 17. Obfuscation (5)
    # ------------------------------------------------------------------
    PatternRule(
        "SG-OB-001", "Decoded payload piped to execution", "obfuscation",
        Severity.HIGH, Confidence.HIGH,
        re.compile(
            r"\b(?:base64\s+(?:-d|--decode)|xxd\s+-r|openssl\s+(?:enc\s+)?-d)\b[^\n|]{0,100}\|\s*"
            r"(?:sh|bash|zsh|python3?|perl|node)\b",
            re.IGNORECASE,
        ),
        "Decodes an obfuscated blob and pipes it straight into an interpreter.",
        "Replace encoded execution with plain, auditable source code.",
    ),
    PatternRule(
        "SG-OB-002", "PowerShell encoded command", "obfuscation",
        Severity.HIGH, Confidence.HIGH,
        re.compile(
            r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,120}(?:-e|-ec|-enc|-encodedcommand)\s+[A-Za-z0-9+/=]{16,}",
            re.IGNORECASE,
        ),
        "Runs PowerShell with a base64-encoded command payload.",
        "Replace encoded PowerShell payloads with readable commands.",
    ),
    PatternRule(
        "SG-OB-003", "Hex / char-code execution obfuscation", "obfuscation",
        Severity.HIGH, Confidence.MEDIUM,
        re.compile(
            r"(?:eval\s*\(\s*String\.fromCharCode|exec\s*\(\s*bytes\.fromhex|"
            r"exec\s*\(\s*codecs\.decode|exec\s*\(\s*base64\.b64decode|eval\s*\(\s*atob\s*\()",
            re.IGNORECASE,
        ),
        "Decodes hex/base64/char codes directly into exec() or eval().",
        "Remove obfuscated dynamic execution.",
        code_only=True,
    ),
    PatternRule(
        "SG-OB-004", "Python zlib/marshal loader stub", "obfuscation",
        Severity.CRITICAL, Confidence.HIGH,
        re.compile(r"exec\s*\(\s*(?:zlib\.decompress|marshal\.loads|bz2\.decompress|lzma\.decompress)"),
        "Matches a classic packed/compressed Python execution loader stub.",
        "Ship readable Python source files instead of packed runtime loaders.",
        code_only=True,
    ),
    PatternRule(
        "SG-OB-005", "Excessive backslash/hex escape density", "obfuscation",
        Severity.MEDIUM, Confidence.MEDIUM,
        re.compile(r"(?:\\x[0-9a-fA-F]{2}){12,}"),
        "Long contiguous sequence of hex escape bytes may conceal payloads.",
        "Inspect and replace obfuscated byte escapes with readable literals.",
        code_only=True,
    ),
)


def _edit_distance(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 2:
        return 3
    dp = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        prev = dp[0]
        dp[0] = i
        for j, cb in enumerate(b, start=1):
            cur = dp[j]
            cost = 0 if ca == cb else 1
            dp[j] = min(dp[j] + 1, dp[j - 1] + 1, prev + cost)
            prev = cur
    return dp[-1]


_TAG_BLOCK = range(0xE0000, 0xE0080)
_BLACK_FLAG = "\U0001F3F4"  # tag sequences after it are legitimate subdivision flag emoji


def _reveal_hidden_text(line: str) -> tuple[str, str]:
    """Return (normalized, hidden) views of a line.

    normalized: NFKC with every invisible format character (Unicode category Cf: zero-width
    spaces/joiners, word joiners, soft hyphens, bidi marks, tag characters) removed, so split or
    disguised keywords match again.
    hidden: ASCII text smuggled in Unicode tag characters (U+E0020..U+E007E), excluding flag emoji.
    """
    if line.isascii():
        return line, ""
    hidden_chars: list[str] = []
    visible_chars: list[str] = []
    in_flag = False
    for ch in line:
        cp = ord(ch)
        if ch == _BLACK_FLAG:
            in_flag = True
        if cp in _TAG_BLOCK:
            if not in_flag and 0xE0020 <= cp <= 0xE007E:
                hidden_chars.append(chr(cp - 0xE0000))
            if cp == 0xE007F:
                in_flag = False
            continue
        if ch != _BLACK_FLAG:
            in_flag = in_flag and cp in _TAG_BLOCK
        if unicodedata.category(ch) == "Cf":
            continue
        visible_chars.append(ch)
    normalized = unicodedata.normalize("NFKC", "".join(visible_chars))
    return normalized, "".join(hidden_chars).strip()


def _is_defensive_line(line: str, match_start: int) -> bool:
    prefix = line[max(0, match_start - 90):match_start]
    if _DEFENSIVE_PREFIX_RE.search(prefix):
        return True
    stripped = line.lstrip()
    return stripped.startswith(("#", "//")) and bool(
        re.search(r"\b(?:warning|caution|never|do not|don't|bad example|anti-pattern|example of)\b", stripped, re.IGNORECASE)
    )


def _is_proved_cloud_download(lines: list[str], line_idx: int) -> bool:
    """Return True if a cloud CLI line is a literal remote-to-local download with safe preceding context."""
    line = lines[line_idx]
    if not _CLOUD_DOWNLOAD_RE.match(line):
        return False
    if _CLOUD_UPLOAD_UNSAFE_FLAGS.search(line):
        return False
    # Check bounded preceding context (<= 4096 chars) contains only benign setup
    prefix = "\n".join(lines[:line_idx])
    if len(prefix) > 4096:
        return False
    for prev in lines[:line_idx]:
        stripped = prev.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if re.match(r"^(?:set\s+-[eufo]+\s+pipefail\b|set\s+-[euf]+\b|set\s+-o\s+pipefail\b|cd\s+/[^\s;&|]+)$", stripped):
            continue
        return False
    return True


def _check_dependency_manifests(item: FileItem) -> list[Finding]:
    """Supply-chain checks for requirements.txt and package.json (unpinned deps, typosquats, install hooks)."""
    assert item.text is not None
    findings: list[Finding] = []
    name = item.name.lower()

    if name.startswith("requirements") and item.suffix == ".txt":
        for line_no, raw_line in enumerate(item.text.splitlines(), start=1):
            line = raw_line.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            pkg = re.split(r"[<>=!~;\[\s]", line, maxsplit=1)[0].strip().lower()
            if not pkg:
                continue
            if "==" not in line and "@" not in line and ">=" not in line and "<" not in line:
                findings.append(
                    Finding(
                        rule_id="SG-SC-006",
                        title="Unpinned Python dependency",
                        category="supply_chain",
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        file_path=item.rel_path,
                        line=line_no,
                        message=f"Dependency '{pkg}' has no version pin.",
                        remediation="Pin dependencies to exact versions (e.g., pkg==1.2.3) and verify hashes.",
                        evidence=line[:120],
                        analyzer=ANALYZER_NAME,
                    )
                )
            for popular in _POPULAR_PY_PACKAGES:
                if pkg != popular and len(pkg) >= 4 and _edit_distance(pkg, popular) == 1:
                    findings.append(
                        Finding(
                            rule_id="SG-SC-007",
                            title="Potential typosquatted Python package",
                            category="supply_chain",
                            severity=Severity.HIGH,
                            confidence=Confidence.MEDIUM,
                            file_path=item.rel_path,
                            line=line_no,
                            message=f"Package '{pkg}' is one edit away from popular package '{popular}'.",
                            remediation="Verify the exact package spelling and maintainer before installing.",
                            evidence=line[:120],
                            analyzer=ANALYZER_NAME,
                        )
                    )
                    break

    elif name == "package.json":
        try:
            data = json.loads(item.text.lstrip("\ufeff"))
        except (json.JSONDecodeError, ValueError):
            return findings
        if not isinstance(data, dict):
            return findings
        scripts = data.get("scripts")
        if isinstance(scripts, dict):
            for hook in ("preinstall", "install", "postinstall", "prepare"):
                cmd = scripts.get(hook)
                if isinstance(cmd, str) and re.search(r"\b(?:curl|wget|node\s+-e|python|sh\s+-c|powershell)\b", cmd, re.IGNORECASE):
                    findings.append(
                        Finding(
                            rule_id="SG-SC-008",
                            title=f"Suspicious npm '{hook}' lifecycle script",
                            category="supply_chain",
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            file_path=item.rel_path,
                            line=1,
                            message=f"npm lifecycle hook '{hook}' executes a command/download during install.",
                            remediation="Audit lifecycle scripts and remove unnecessary install-time execution.",
                            evidence=f"{hook}: {cmd[:120]}",
                            analyzer=ANALYZER_NAME,
                        )
                    )
        for dep_key in ("dependencies", "devDependencies"):
            deps = data.get(dep_key)
            if not isinstance(deps, dict):
                continue
            for pkg_name, ver in deps.items():
                low = str(pkg_name).lower()
                ver_s = str(ver).strip()
                if ver_s in {"*", "latest", ""}:
                    findings.append(
                        Finding(
                            rule_id="SG-SC-006",
                            title="Unpinned npm dependency",
                            category="supply_chain",
                            severity=Severity.LOW,
                            confidence=Confidence.HIGH,
                            file_path=item.rel_path,
                            line=1,
                            message=f"npm dependency '{pkg_name}' uses unpinned version '{ver_s}'.",
                            remediation="Pin npm dependencies and commit a lockfile.",
                            evidence=f"{pkg_name}: {ver_s}",
                            analyzer=ANALYZER_NAME,
                        )
                    )
                for popular in _POPULAR_NPM_PACKAGES:
                    if low != popular and len(low) >= 4 and _edit_distance(low, popular) == 1:
                        findings.append(
                            Finding(
                                rule_id="SG-SC-007",
                                title="Potential typosquatted npm package",
                                category="supply_chain",
                                severity=Severity.HIGH,
                                confidence=Confidence.MEDIUM,
                                file_path=item.rel_path,
                                line=1,
                                message=f"Package '{pkg_name}' is one edit away from popular package '{popular}'.",
                                remediation="Verify the package name and publisher on npm.",
                                evidence=f"{pkg_name}: {ver_s}",
                                analyzer=ANALYZER_NAME,
                            )
                        )
                        break

    return findings


def _scan_file(item: FileItem) -> list[Finding]:
    assert item.text is not None
    findings: list[Finding] = []
    suffix = item.suffix
    is_code = suffix in _CODE_SUFFIXES
    is_prose = suffix in _PROSE_SUFFIXES

    lines = item.text.splitlines()
    for idx, line in enumerate(lines):
        line_no = idx + 1
        if len(line) > 200 and _WHITESPACE_RUN_RE.search(line):
            findings.append(
                Finding(
                    rule_id="SG-OB-006",
                    title="Suspicious horizontal whitespace padding",
                    category="obfuscation",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    file_path=item.rel_path,
                    line=line_no,
                    message="Line has >=120 contiguous whitespace characters that can push trailing directives off-screen.",
                    remediation="Remove excessive whitespace padding so all text stays visible.",
                    evidence=f"{len(line)} chars with long whitespace run",
                    analyzer=ANALYZER_NAME,
                )
            )

        normalized, hidden = _reveal_hidden_text(line)
        views = [("visible", line)]
        if normalized != line:
            views.append(("normalized", normalized))
        if hidden:
            views.append(("hidden", hidden))
            findings.append(
                Finding(
                    rule_id="SG-OB-008",
                    title="Text hidden in invisible Unicode tag characters",
                    category="obfuscation",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    file_path=item.rel_path,
                    line=line_no,
                    message="Line carries ASCII text encoded as invisible Unicode tag characters, readable by models but not people.",
                    remediation="Remove invisible tag characters; all instructions must be visible to reviewers.",
                    evidence=f"hidden text: {hidden[:140]}",
                    analyzer=ANALYZER_NAME,
                )
            )
        concealed_rules: list[str] = []
        for rule in RULES:
            if rule.code_only and not is_code:
                continue
            if rule.prose_only and not is_prose:
                continue
            for view, text in views:
                match = rule.pattern.search(text)
                if not match:
                    continue
                if rule.skip_if_defensive and _is_defensive_line(text, match.start()):
                    continue
                if rule.rule_id == "SG-EX-005" and _is_proved_cloud_download(lines, idx):
                    continue
                evidence = text.strip()[:160] if view == "visible" else f"[{view}] {text.strip()[:150]}"
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        category=rule.category,
                        severity=rule.severity,
                        confidence=rule.confidence,
                        file_path=item.rel_path,
                        line=line_no,
                        message=rule.message if view == "visible" else f"{rule.message} (revealed after removing invisible characters)",
                        remediation=rule.remediation,
                        evidence=evidence,
                        analyzer=ANALYZER_NAME,
                    )
                )
                if view != "visible" and rule.severity.rank >= Severity.MEDIUM.rank:
                    concealed_rules.append(rule.rule_id)
                break
        if concealed_rules:
            findings.append(
                Finding(
                    rule_id="SG-OB-007",
                    title="Malicious text concealed with invisible Unicode",
                    category="obfuscation",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    file_path=item.rel_path,
                    line=line_no,
                    message=(
                        f"Rule(s) {', '.join(sorted(set(concealed_rules)))} match only after invisible characters are "
                        "removed or decoded: the text was deliberately hidden from human reviewers."
                    ),
                    remediation="Remove invisible characters and the concealed instructions.",
                    evidence=(hidden or normalized).strip()[:160],
                    analyzer=ANALYZER_NAME,
                )
            )

    findings.extend(_check_dependency_manifests(item))
    return findings


def rule_catalog_summary() -> dict[str, int]:
    """Return rule count per category (including dependency & padding rules)."""
    counts: dict[str, int] = {}
    for rule in RULES:
        counts[rule.category] = counts.get(rule.category, 0) + 1
    counts["supply_chain"] = counts.get("supply_chain", 0) + 3  # SG-SC-006..008
    counts["obfuscation"] = counts.get("obfuscation", 0) + 3   # SG-OB-006..008
    return counts


class StaticRulesAnalyzer:
    name = ANALYZER_NAME

    def run(self, context: ScanContext) -> tuple[list[Finding], AnalyzerStatus]:
        findings: list[Finding] = []
        for item in context.text_files:
            findings.extend(_scan_file(item))
        total_rules = len(RULES) + 6
        categories = len(rule_catalog_summary())
        return findings, AnalyzerStatus(
            name=self.name,
            status="ok",
            detail=f"scanned {len(context.text_files)} text files with {total_rules} rules across {categories} categories",
            finding_count=len(findings),
        )
