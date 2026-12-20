"""Provider registry and zero-dependency HTTP/CLI LLM client adapters."""

from __future__ import annotations

import functools
import json
import os
import re
import shutil
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass
from time import monotonic
from typing import Any

from skillguard.models import InferenceUsageRecord, LLMCallRecord


class ProviderError(RuntimeError):
    """Raised when an LLM provider is misconfigured, disabled, or fails."""


@dataclass(frozen=True, slots=True)
class ProviderSpec:
    name: str
    kind: str  # "openai_compat" | "anthropic" | "anthropic_proxy" | "azure" | "bedrock" | "cli" | "disabled"
    default_model: str
    api_key_env: str | None = None
    base_url_env: str | None = None
    default_base_url: str | None = None
    requires_key: bool = True
    cli_binary: str | None = None
    note: str = ""


PROVIDERS: dict[str, ProviderSpec] = {
    "openai": ProviderSpec(
        "openai", "openai_compat", "gpt-4.1",
        api_key_env="OPENAI_API_KEY", base_url_env="OPENAI_BASE_URL",
        default_base_url="https://api.openai.com/v1",
    ),
    "anthropic": ProviderSpec(
        "anthropic", "anthropic", "claude-opus-5-5",
        api_key_env="ANTHROPIC_API_KEY",
        default_base_url="https://api.anthropic.com/v1/messages",
    ),
    "anthropic_proxy": ProviderSpec(
        "anthropic_proxy", "anthropic_proxy", "claude-opus-5-5",
        api_key_env="ANTHROPIC_PROXY_API_KEY", base_url_env="ANTHROPIC_PROXY_ENDPOINT_URL",
    ),
    "bedrock": ProviderSpec(
        "bedrock", "bedrock", "us.anthropic.claude-sonnet-4-20250514-v1:0",
        requires_key=False, note="Uses AWS SigV4 via optional boto3",
    ),
    "azure_openai": ProviderSpec(
        "azure_openai", "azure", "gpt-4o",
        api_key_env="AZURE_OPENAI_API_KEY", base_url_env="AZURE_OPENAI_ENDPOINT",
    ),
    "gemini": ProviderSpec(
        "gemini", "openai_compat", "gemini-2.5-flash",
        api_key_env="GEMINI_API_KEY", base_url_env="GEMINI_BASE_URL",
        default_base_url="https://generativelanguage.googleapis.com/v1beta/openai",
    ),
    "minimax": ProviderSpec(
        "minimax", "openai_compat", "MiniMax-M1",
        api_key_env="MINIMAX_API_KEY",
        default_base_url="https://api.minimax.io/v1",
    ),
    "openrouter": ProviderSpec(
        "openrouter", "openai_compat", "openai/gpt-4.1-mini",
        api_key_env="OPENROUTER_API_KEY",
        default_base_url="https://openrouter.ai/api/v1",
    ),
    "groq": ProviderSpec(
        "groq", "openai_compat", "llama-3.3-70b-versatile",
        api_key_env="GROQ_API_KEY", base_url_env="GROQ_BASE_URL",
        default_base_url="https://api.groq.com/openai/v1",
    ),
    "together": ProviderSpec(
        "together", "openai_compat", "meta-llama/Llama-3.3-70B-Instruct-Turbo",
        api_key_env="TOGETHER_API_KEY", base_url_env="TOGETHER_BASE_URL",
        default_base_url="https://api.together.xyz/v1",
    ),
    "ollama": ProviderSpec(
        "ollama", "openai_compat", "llama3.1:8b",
        api_key_env=None, base_url_env="OLLAMA_BASE_URL",
        default_base_url="http://localhost:11434/v1",
        requires_key=False,
    ),
    "openai_compatible": ProviderSpec(
        "openai_compatible", "openai_compat", "llama-3.1-70b-versatile",
        api_key_env="SKILLGUARD_COMPAT_API_KEY", base_url_env="SKILLGUARD_COMPAT_BASE_URL",
    ),
    "claude_cli": ProviderSpec(
        "claude_cli", "cli", "default", requires_key=False, cli_binary="claude",
    ),
    "gemini_cli": ProviderSpec(
        "gemini_cli", "cli", "default", requires_key=False, cli_binary="gemini",
    ),
    "opencode_cli": ProviderSpec(
        "opencode_cli", "cli", "default", requires_key=False, cli_binary="opencode",
    ),
    "codex_cli": ProviderSpec(
        "codex_cli", "disabled", "default", requires_key=False,
        note="Disabled by default because local read-only CLI sandboxes may expose host files.",
    ),
}

_FENCE_RE = re.compile(r"```(?:json)?\s*([\s\S]*?)```", re.IGNORECASE)


def extract_json_object(text: str) -> dict[str, Any]:
    """Extract the first valid JSON object from an LLM text response."""
    stripped = text.strip()
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, dict):
            return parsed
    except (json.JSONDecodeError, ValueError):
        pass
    for match in _FENCE_RE.finditer(stripped):
        try:
            parsed = json.loads(match.group(1).strip())
            if isinstance(parsed, dict):
                return parsed
        except (json.JSONDecodeError, ValueError):
            continue
    start = stripped.find("{")
    end = stripped.rfind("}")
    if start != -1 and end > start:
        try:
            parsed = json.loads(stripped[start:end + 1])
            if isinstance(parsed, dict):
                return parsed
        except (json.JSONDecodeError, ValueError):
            pass
    raise ProviderError("LLM response did not contain a valid JSON object.")


def _parse_extra_headers() -> dict[str, str]:
    raw = os.environ.get("SKILLGUARD_COMPAT_HEADERS", "").strip()
    if not raw:
        return {}
    try:
        obj = json.loads(raw)
    except (json.JSONDecodeError, ValueError) as exc:
        raise ProviderError("SKILLGUARD_COMPAT_HEADERS must be a valid JSON object.") from exc
    if not isinstance(obj, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in obj.items()):
        raise ProviderError("SKILLGUARD_COMPAT_HEADERS must map string keys to string values.")
    return obj


def _http_post_json(url: str, payload: dict[str, Any], headers: dict[str, str], timeout: float) -> dict[str, Any]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": "SkillGuard/0.2", **headers},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="ignore")[:240]
        raise ProviderError(f"HTTP {exc.code} from LLM endpoint: {detail}") from exc
    except urllib.error.URLError as exc:
        raise ProviderError(f"Network error contacting LLM endpoint: {exc.reason}") from exc


class LLMClient:
    """Unified synchronous LLM client with exact token and latency telemetry."""

    def __init__(self, spec: ProviderSpec, model: str | None = None, timeout: float = 90.0) -> None:
        self.spec = spec
        self.model = model or os.environ.get("SKILLGUARD_MODEL") or spec.default_model
        self.timeout = timeout
        self.validate()

    def validate(self) -> None:
        if self.spec.kind == "disabled":
            raise ProviderError(f"Provider '{self.spec.name}' is disabled: {self.spec.note}")
        if self.spec.kind == "cli":
            if not self.spec.cli_binary or shutil.which(self.spec.cli_binary) is None:
                raise ProviderError(f"CLI binary '{self.spec.cli_binary}' not found on PATH.")
            return
        if self.spec.requires_key and self.spec.api_key_env:
            if not os.environ.get(self.spec.api_key_env):
                raise ProviderError(f"Missing credential environment variable: {self.spec.api_key_env}")
        if self.spec.base_url_env and not self.spec.default_base_url:
            if not os.environ.get(self.spec.base_url_env):
                raise ProviderError(f"Missing endpoint environment variable: {self.spec.base_url_env}")
        if self.spec.name == "openai_compatible":
            _parse_extra_headers()

    def complete_json(
        self,
        node: str,
        system_prompt: str,
        user_prompt: str,
    ) -> tuple[dict[str, Any] | None, LLMCallRecord, InferenceUsageRecord | None]:
        started = monotonic()
        try:
            result = self._dispatch(system_prompt, user_prompt)
            text, in_tok, out_tok, tot_tok = result[:4]
            cost = result[4] if len(result) > 4 else None
            data = extract_json_object(text)
            latency = (monotonic() - started) * 1000.0
            call = LLMCallRecord(node=node, provider=self.spec.name, model=self.model, ok=True, latency_ms=latency)
            usage = (
                InferenceUsageRecord(
                    node=node,
                    provider=self.spec.name,
                    model=self.model,
                    input_tokens=in_tok,
                    output_tokens=out_tok,
                    total_tokens=tot_tok,
                    cost_usd=cost,
                )
                if any(v is not None for v in (in_tok, out_tok, tot_tok, cost))
                else None
            )
            return data, call, usage
        except Exception as exc:
            latency = (monotonic() - started) * 1000.0
            call = LLMCallRecord(
                node=node,
                provider=self.spec.name,
                model=self.model,
                ok=False,
                latency_ms=latency,
                error=str(exc)[:300],
            )
            return None, call, None

    def _dispatch_claude_cli(self, system_prompt: str, user_prompt: str) -> tuple[Any, ...]:
        import tempfile

        cmd = _claude_cli_command(self.spec.cli_binary or "claude", system_prompt, self.model)
        with tempfile.TemporaryDirectory(prefix="skillguard-llm-") as workdir:
            proc = subprocess.run(cmd, input=user_prompt, capture_output=True, text=True,
                                  timeout=self.timeout, check=False, cwd=workdir)
        if proc.returncode != 0:
            raise ProviderError(f"CLI provider 'claude_cli' failed: {(proc.stderr or proc.stdout).strip()[:200]}")
        try:
            envelope = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return proc.stdout, None, None, None
        if not isinstance(envelope, dict):
            return proc.stdout, None, None, None
        if envelope.get("is_error"):
            raise ProviderError(f"CLI provider 'claude_cli' error: {str(envelope.get('result', ''))[:200]}")
        usage = envelope.get("usage") if isinstance(envelope.get("usage"), dict) else {}
        in_tok = sum(v for k, v in usage.items() if k.endswith("input_tokens") and isinstance(v, int)) or None
        out_tok = usage.get("output_tokens") if isinstance(usage.get("output_tokens"), int) else None
        tot = (in_tok or 0) + (out_tok or 0) or None
        cost = envelope.get("total_cost_usd")
        return str(envelope.get("result", "")), in_tok, out_tok, tot, (float(cost) if isinstance(cost, (int, float)) else None)

    def _dispatch(self, system_prompt: str, user_prompt: str) -> tuple[Any, ...]:
        kind = self.spec.kind
        if kind == "openai_compat":
            base = (os.environ.get(self.spec.base_url_env) if self.spec.base_url_env else None) or self.spec.default_base_url or ""
            url = base.rstrip("/") + "/chat/completions"
            headers: dict[str, str] = {}
            if self.spec.api_key_env and os.environ.get(self.spec.api_key_env):
                headers["Authorization"] = f"Bearer {os.environ[self.spec.api_key_env]}"
            if self.spec.name == "openai_compatible":
                headers.update(_parse_extra_headers())
            payload: dict[str, Any] = {
                "model": self.model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "temperature": 0,
            }
            resp = _http_post_json(url, payload, headers, self.timeout)
            text = str(resp["choices"][0]["message"]["content"])
            usage = resp.get("usage") if isinstance(resp.get("usage"), dict) else {}
            return text, usage.get("prompt_tokens"), usage.get("completion_tokens"), usage.get("total_tokens")

        if kind == "anthropic":
            key = os.environ[self.spec.api_key_env or "ANTHROPIC_API_KEY"]
            url = self.spec.default_base_url or "https://api.anthropic.com/v1/messages"
            headers = {"x-api-key": key, "anthropic-version": "2023-06-01"}
            payload = {
                "model": self.model,
                "max_tokens": 16000,
                "system": system_prompt,
                "messages": [{"role": "user", "content": user_prompt}],
            }
            resp = _http_post_json(url, payload, headers, self.timeout)
            blocks = resp.get("content", [])
            text = "".join(b.get("text", "") for b in blocks if isinstance(b, dict))
            usage = resp.get("usage") if isinstance(resp.get("usage"), dict) else {}
            in_tok = usage.get("input_tokens")
            out_tok = usage.get("output_tokens")
            tot = (in_tok + out_tok) if (isinstance(in_tok, int) and isinstance(out_tok, int)) else None
            return text, in_tok, out_tok, tot

        if kind == "anthropic_proxy":
            key = os.environ[self.spec.api_key_env or "ANTHROPIC_PROXY_API_KEY"]
            url = os.environ[self.spec.base_url_env or "ANTHROPIC_PROXY_ENDPOINT_URL"]
            headers = {"Authorization": f"Bearer {key}"}
            payload = {
                "anthropic_version": "vertex-2023-10-16",
                "max_tokens": 16000,
                "system": system_prompt,
                "messages": [{"role": "user", "content": user_prompt}],
            }
            resp = _http_post_json(url, payload, headers, self.timeout)
            blocks = resp.get("content", [])
            text = "".join(b.get("text", "") for b in blocks if isinstance(b, dict))
            usage = resp.get("usage") if isinstance(resp.get("usage"), dict) else {}
            in_tok = usage.get("input_tokens")
            out_tok = usage.get("output_tokens")
            tot = (in_tok + out_tok) if (isinstance(in_tok, int) and isinstance(out_tok, int)) else None
            return text, in_tok, out_tok, tot

        if kind == "azure":
            key = os.environ[self.spec.api_key_env or "AZURE_OPENAI_API_KEY"]
            endpoint = os.environ[self.spec.base_url_env or "AZURE_OPENAI_ENDPOINT"].rstrip("/")
            deployment = os.environ.get("AZURE_OPENAI_DEPLOYMENT", self.model)
            api_ver = os.environ.get("AZURE_OPENAI_API_VERSION", "2024-10-21")
            url = f"{endpoint}/openai/deployments/{deployment}/chat/completions?api-version={api_ver}"
            headers = {"api-key": key}
            payload = {
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "temperature": 0,
            }
            resp = _http_post_json(url, payload, headers, self.timeout)
            text = str(resp["choices"][0]["message"]["content"])
            usage = resp.get("usage") if isinstance(resp.get("usage"), dict) else {}
            return text, usage.get("prompt_tokens"), usage.get("completion_tokens"), usage.get("total_tokens")

        if kind == "bedrock":
            try:
                import boto3  # type: ignore[import-untyped]
            except ImportError as exc:
                raise ProviderError("Bedrock provider requires optional boto3 package.") from exc
            region = os.environ.get("AWS_REGION", "us-west-2")
            client = boto3.client("bedrock-runtime", region_name=region)
            resp = client.converse(
                modelId=self.model,
                system=[{"text": system_prompt}],
                messages=[{"role": "user", "content": [{"text": user_prompt}]}],
                inferenceConfig={"maxTokens": 16000},  # current Claude models reject temperature
            )
            text = "".join(
                block.get("text", "") for block in resp.get("output", {}).get("message", {}).get("content", [])
            )
            usage = resp.get("usage", {})
            return text, usage.get("inputTokens"), usage.get("outputTokens"), usage.get("totalTokens")

        if kind == "cli":
            if self.spec.name == "claude_cli":
                return self._dispatch_claude_cli(system_prompt, user_prompt)
            binary = self.spec.cli_binary or ""
            combined = f"{system_prompt}\n\n{user_prompt}"
            if self.spec.name == "opencode_cli":
                cmd = [binary, "run", combined]
            else:
                cmd = [binary, "-p", combined]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout, check=False)
            if proc.returncode != 0:
                raise ProviderError(f"CLI provider '{self.spec.name}' failed: {(proc.stderr or proc.stdout).strip()[:200]}")
            return proc.stdout, None, None, None

        raise ProviderError(f"Unsupported provider kind: {kind}")


@functools.lru_cache(maxsize=16)
def _cli_supports(binary: str, flag: str) -> bool:
    try:
        out = subprocess.run([binary, "--help"], capture_output=True, text=True, timeout=20, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return re.search(rf"(?<![\w-]){re.escape(flag)}(?![\w-])", out) is not None


def _claude_cli_command(binary: str, system_prompt: str, model: str) -> list[str]:
    """Build a locked-down Claude Code print-mode command for classifying untrusted skill content.

    The scanned skill is attacker-controlled text, so the CLI runs as a pure text classifier: no built-in
    tools (no file reads, shell or web), no MCP servers, no saved session, and our own system prompt in
    place of Claude Code's agent prompt. It runs in an empty temporary directory so no project
    CLAUDE.md is loaded, and the untrusted prompt is passed on stdin rather than argv.
    """
    cmd = [
        binary, "-p",
        *(["--restricted"] if _cli_supports(binary, "--restricted") else []),
        "--output-format", "json",
        "--tools", "",
        "--strict-mcp-config",
        "--no-session-persistence",
        "--system-prompt", system_prompt,
    ]
    if model and model != "default":
        cmd += ["--model", model]
    return cmd


def list_providers() -> list[str]:
    return sorted(PROVIDERS)


def create_llm_client(provider_name: str | None = None, model: str | None = None) -> LLMClient:
    name = (provider_name or os.environ.get("SKILLGUARD_PROVIDER") or "openai").strip().lower()
    spec = PROVIDERS.get(name)
    if spec is None:
        raise ProviderError(f"Unknown provider '{name}'. Available: {', '.join(list_providers())}")
    return LLMClient(spec, model=model)
